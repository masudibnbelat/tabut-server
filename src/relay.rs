//! Built-in share relay (v1.3.1) — CalNyx-style frame relay for
//! screen / camera share, replacing LiveKit Cloud entirely.
//!
//! Why: LiveKit Cloud imposed participant/minute limits and needed
//! a third-party SFU + API keys. This relay is self-hosted inside
//! this server, so a share runs as long as the host keeps it live
//! and costs nothing per minute. Both phones connect OUT to this
//! server over one WebSocket, so mobile-data <-> Wi-Fi (CGNAT)
//! works with no P2P path, no STUN/TURN, and no port forwarding —
//! the same property the CalNyx relay had.
//!
//! Protocol (shared with the app; see README "Share relay"):
//! * `GET /relay/share?token=<app token>` — app clients. A token
//!   that is present but invalid is rejected with 401 BEFORE the
//!   upgrade. The browser viewer connects with NO token; it
//!   joins as a web viewer and may publish its own camera/mic
//!   to the host like an app viewer (v1.5.14).
//! * First text frame (within 10 s, else the socket closes):
//!   host `{"type":"host","room_id":"...","password":"..."}`,
//!   app viewer `{"type":"join",...}`, browser
//!   `{"type":"join-web",...}`. The room + password are validated
//!   against `share_sessions` exactly like the old LiveKit token
//!   endpoint did: not revoked, not expired, Argon2 password
//!   check, then the allowed rule (host must own the session; an
//!   app viewer must be the invited peer, or anyone except the
//!   host for an open-link `"*"` session; a web viewer needs the
//!   password only).
//! * Reply: `{"type":"ready","role":"host"|"viewer"|"web",
//!   "kind":"screen"|"camera","host_username":"..."}` or
//!   `{"type":"error","message":"..."}` and the socket closes.
//! * Later text frames: `{"type":"media-state","video":bool,
//!   "mic":bool}` is forwarded to the opposite side as
//!   `{"type":"peer-media","video":bool,"mic":bool,
//!   "username":"..."}`; `{"type":"leave"}` ends this socket.
//!   The host also gets `{"type":"viewers","count":n,
//!   "app_count":n,"web_count":n}` — `count` is the TOTAL
//!   (app + browser), so a PC browser preview counts as a
//!   viewer on the host screen (v1.3.1; before that web viewers
//!   were invisible to the host and it kept saying "Waiting
//!   for a viewer…" while the PC was already watching) — plus
//!   `{"type":"peer-joined","username":"..."}` and
//!   `{"type":"peer-left","username":"..."}` for app viewers.
//!   Viewers get `{"type":"host-reconnecting"}` when the
//!   host's socket drops and `{"type":"host-back"}` when it
//!   rejoins; `{"type":"ended","message":"..."}` arrives
//!   when the session is revoked or the host stays gone
//!   past the reconnect grace (v1.3.9).
//! * Binary frames are OPAQUE to this server:
//!   `[kind u8: 1=video, 2=audio][seq u32 BE][nonce 12]
//!   [AES-256-GCM ciphertext]`. The server prepends one
//!   sender-role byte (`0`=host, `1`=viewer) and forwards: host
//!   frames to every app viewer + web viewer, app/web viewer
//!   frames to the host only (never to other viewers). Oversize
//!   frames are dropped (video > 512 KiB, audio > 64 KiB).
//! * E2E is client-side only: the key is HKDF-SHA256 over the
//!   share password (salt = room id, info = "tabut-relay-v1").
//!   This server never derives it, never decrypts a frame, and
//!   never logs a password or a frame — at most a room id, a
//!   username, and a role.
//!
//! Backpressure: text/audio use a bounded outbound channel
//! (32 frames, `try_send`); video uses a per-connection
//! latest-frame slot — a slow viewer's unsent frame is
//! overwritten by the newest one, so the picture stays
//! near-live instead of playing a stale backlog.
//!
//! One host per room: a different second host gets "share
//! already live"; the same host reconnecting replaces its
//! stale connection. A viewer may join before the host's
//! relay socket connects (the session row already exists);
//! the room shell waits, and the host learns about waiting
//! viewers when it connects. A host socket drop starts the
//! reconnect grace instead of ending the room (v1.3.9).

use crate::{auth, db, errors::ApiError, state::AppState};
use axum::{
    extract::{
        ws::{Message, WebSocket, WebSocketUpgrade},
        Query, State,
    },
    response::IntoResponse,
};
use futures_util::{SinkExt, StreamExt};
use serde::Deserialize;
use serde_json::{json, Value};
use std::{collections::HashMap, time::Duration};
use tokio::sync::{mpsc, watch};

/// Client frame kinds (first byte of a binary frame).
const FRAME_VIDEO: u8 = 1;
const FRAME_AUDIO: u8 = 2;
/// Sender-role bytes prepended by the server on forwarded frames.
const ROLE_BYTE_HOST: u8 = 0;
const ROLE_BYTE_VIEWER: u8 = 1;
/// Size caps for one client binary frame, header included.
const MAX_VIDEO_FRAME: usize = 512 * 1024;
const MAX_AUDIO_FRAME: usize = 64 * 1024;
/// Smallest legal frame: kind(1) + seq(4) + nonce(12) + GCM tag(16).
const MIN_FRAME: usize = 1 + 4 + 12 + 16;
/// Outbound queue per connection — drop-on-full, never unbounded.
const OUTBOUND_CAPACITY: usize = 32;
/// The first text frame must arrive inside this window.
const FIRST_FRAME_TIMEOUT: Duration = Duration::from_secs(10);
/// Server-initiated ping cadence (dead-socket detection).
const PING_INTERVAL: Duration = Duration::from_secs(30);
/// Text frames are tiny control JSON; anything bigger is junk.
const MAX_TEXT_FRAME: usize = 8 * 1024;
/// How long a room survives its host's socket dropping.
/// The host app retries its relay connection with backoff
/// for as long as the share is live, so a network outage
/// inside this window resumes the share instead of ending
/// it; only a host gone for the full grace ends the room
/// (and the session, so the link dies with it).
const HOST_GRACE: Duration = Duration::from_secs(600);

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RelayRole {
    Host,
    Viewer,
    Web,
}

impl RelayRole {
    fn as_str(&self) -> &'static str {
        match self {
            RelayRole::Host => "host",
            RelayRole::Viewer => "viewer",
            RelayRole::Web => "web",
        }
    }
}

/// One outbound item for a relay connection's writer side.
pub enum RelayOut {
    Text(String),
    Binary(Vec<u8>),
}

/// One live relay connection, as stored in its room.
#[derive(Clone)]
pub struct RelayConn {
    pub conn_id: String,
    pub user_id: Option<String>,
    pub username: String,
    pub role: RelayRole,
    pub tx: mpsc::Sender<RelayOut>,
    /// Latest video frame only: a slow viewer overwrites the
    /// pending frame instead of playing a stale backlog, so
    /// the picture is always near-live.
    pub video: watch::Sender<Option<Vec<u8>>>,
}

/// One relay room, keyed by share `room_id` in `AppState`.
pub struct RelayRoom {
    pub kind: String,
    pub host_user_id: String,
    pub host_username: String,
    pub host: Option<RelayConn>,
    pub viewers: Vec<RelayConn>,
    pub web_viewers: Vec<RelayConn>,
    /// When the host's socket dropped, while the room waits
    /// out the reconnect grace. `None` while a host is live.
    pub host_left_at: Option<tokio::time::Instant>,
}

impl RelayRoom {
    fn is_empty(&self) -> bool {
        self.host.is_none() && self.viewers.is_empty() && self.web_viewers.is_empty()
    }

    fn app_viewer_count(&self) -> usize {
        self.viewers
            .iter()
            .filter(|c| c.role == RelayRole::Viewer)
            .count()
    }

    fn web_viewer_count(&self) -> usize {
        self.web_viewers
            .iter()
            .filter(|c| c.role == RelayRole::Web)
            .count()
    }

    /// The `viewers` text frame for the host. `count` is the
    /// total (app + browser); newer apps read the split and
    /// show browser viewers on the host screen. Older apps
    /// ignore the split and keep their old behaviour (they
    /// only ever showed app viewers by name).
    fn viewers_frame(&self) -> String {
        json!({
            "type": "viewers",
            "count": self.app_viewer_count() + self.web_viewer_count(),
            "app_count": self.app_viewer_count(),
            "web_count": self.web_viewer_count(),
        })
        .to_string()
    }
}

/// `GET /relay/share` — upgrade, then run the relay handshake.
/// A present-but-invalid token is a 401 before the upgrade; no
/// token at all means "browser viewer candidate" and the first
/// frame decides (only `join-web` is accepted without auth).
pub async fn relay_handler(
    ws: WebSocketUpgrade,
    State(state): State<AppState>,
    Query(params): Query<HashMap<String, String>>,
) -> Result<impl IntoResponse, ApiError> {
    let user_id = match params.get("token") {
        Some(token) if !token.trim().is_empty() => {
            Some(auth::verify_token(&state.config.token_secret, token)?)
        }
        _ => None,
    };
    Ok(ws
        .max_message_size(640 * 1024)
        .max_frame_size(640 * 1024)
        .on_upgrade(move |socket| handle_relay(socket, state, user_id)))
}

/// The first text frame on a relay socket.
#[derive(Deserialize)]
struct FirstMsg {
    #[serde(rename = "type")]
    msg_type: String,
    room_id: Option<String>,
    password: Option<String>,
    password_hash: Option<String>,
}

/// A validated handshake: who this connection is and where it goes.
struct Validated {
    role: RelayRole,
    room_id: String,
    user_id: Option<String>,
    username: String,
    kind: String,
    host_user_id: String,
    host_username: String,
}

/// Validate the handshake against `share_sessions` — the same
/// checks (and the same generic answers) the old LiveKit token
/// endpoint used, so a relay join leaks nothing a token request
/// did not. Returns the client-facing error message on failure.
async fn validate(
    state: &AppState,
    user_id: &Option<String>,
    first: &FirstMsg,
) -> Result<Validated, String> {
    let role = match first.msg_type.as_str() {
        "host" => RelayRole::Host,
        "join" => RelayRole::Viewer,
        "join-web" => RelayRole::Web,
        _ => return Err("unknown relay message".to_string()),
    };
    if role != RelayRole::Web && user_id.is_none() {
        return Err("login required — log in again".to_string());
    }
    let room_id = first.room_id.clone().unwrap_or_default();
    let room_id = room_id.trim().to_string();
    let password = first.password.clone().unwrap_or_default();
    if room_id.is_empty() {
        return Err("share link is invalid or expired".to_string());
    }
    // Bound password guessing per room before the (deliberately
    // expensive) Argon2 verify. Reconnects count too — a flaky
    // mobile network can legitimately re-handshake many times —
    // so the cap is looser than a pure guess limit; the 8-char
    // random password and Argon2's cost do the real work.
    if !state
        .limiter
        .allow(&format!("relay-join:{room_id}"), 60, Duration::from_secs(600))
    {
        return Err("too many attempts — try again later".to_string());
    }
    let row: Option<(String, String, String, String, i64, i64)> = {
        let db = state.db.lock().await;
        db.query_row(
            "SELECT host_user_id, viewer_username, password_hash, kind, expires_at, revoked
             FROM share_sessions WHERE room_id = ?1",
            rusqlite::params![room_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)),
        )
        .ok()
    };
    let (host_user_id, viewer_username, password_hash, kind, expires_at, revoked) = match row {
        Some(v) => v,
        None => return Err("share link is invalid or expired".to_string()),
    };
    let now = chrono::Utc::now().timestamp();
    if revoked != 0 || now >= expires_at {
        return Err("share link is invalid or expired".to_string());
    }
    if !auth::verify_share(first.password_hash.as_deref(), Some(password.trim()), &password_hash) {
        return Err("wrong share password".to_string());
    }
    // The session kind on the wire is screen|camera; an old
    // "microphone" session is a camera share with audio.
    let kind = if kind == "camera" || kind == "microphone" {
        "camera".to_string()
    } else {
        "screen".to_string()
    };
    let (host_username, me_username) = {
        let db = state.db.lock().await;
        let host_username = db::get_user_by_id(&db, &host_user_id)
            .ok()
            .flatten()
            .map(|u| u.username)
            .unwrap_or_default();
        let me_username = match user_id {
            Some(id) => db::get_user_by_id(&db, id)
                .ok()
                .flatten()
                .map(|u| u.username)
                .unwrap_or_default(),
            None => String::new(),
        };
        (host_username, me_username)
    };
    let allowed = match role {
        RelayRole::Host => user_id.as_deref() == Some(host_user_id.as_str()),
        RelayRole::Viewer => {
            user_id.as_deref() != Some(host_user_id.as_str())
                && (viewer_username == "*" || me_username == viewer_username)
        }
        RelayRole::Web => true,
    };
    if !allowed {
        return Err("share link is invalid or expired".to_string());
    }
    let username = match role {
        RelayRole::Web => "web-viewer".to_string(),
        _ => me_username,
    };
    Ok(Validated {
        role,
        room_id,
        user_id: user_id.clone(),
        username,
        kind,
        host_user_id,
        host_username,
    })
}

async fn handle_relay(socket: WebSocket, state: AppState, user_id: Option<String>) {
    let (mut sender, mut receiver) = socket.split();
    let conn_id = uuid::Uuid::new_v4().to_string();

    // --- Handshake: first text frame within 10 s. ---
    let first = {
        let deadline = tokio::time::Instant::now() + FIRST_FRAME_TIMEOUT;
        let mut found: Option<FirstMsg> = None;
        loop {
            match tokio::time::timeout_at(deadline, receiver.next()).await {
                Ok(Some(Ok(Message::Text(text)))) => {
                    found = serde_json::from_str(&text).ok();
                    break;
                }
                // Ping/pong/binary before the handshake: ignore,
                // the deadline still applies.
                Ok(Some(Ok(Message::Ping(_)))) | Ok(Some(Ok(Message::Pong(_)))) => continue,
                _ => break,
            }
        }
        found
    };
    let first = match first {
        Some(f) => f,
        None => {
            let _ = sender
                .send(Message::Text(
                    json!({ "type": "error", "message": "relay handshake timed out" })
                        .to_string(),
                ))
                .await;
            let _ = sender.send(Message::Close(None)).await;
            return;
        }
    };
    let valid = match validate(&state, &user_id, &first).await {
        Ok(v) => v,
        Err(message) => {
            let _ = sender
                .send(Message::Text(
                    json!({ "type": "error", "message": message }).to_string(),
                ))
                .await;
            let _ = sender.send(Message::Close(None)).await;
            return;
        }
    };
    let Validated {
        role,
        room_id,
        user_id: conn_user_id,
        username,
        kind,
        host_user_id,
        host_username,
    } = valid;

    // --- Register in the room. ---
    let (tx, mut rx) = mpsc::channel::<RelayOut>(OUTBOUND_CAPACITY);
    let (video_tx, mut video_rx) = watch::channel::<Option<Vec<u8>>>(None);
    let conn = RelayConn {
        conn_id: conn_id.clone(),
        user_id: conn_user_id.clone(),
        username: username.clone(),
        role,
        tx: tx.clone(),
        video: video_tx.clone(),
    };
    let mut sends: Vec<(mpsc::Sender<RelayOut>, RelayOut)> = Vec::new();
    let mut host_conflict = false;
    {
        let mut rooms = state.relay_rooms.lock().await;
        // A second host is refused — unless it is the same
        // host reconnecting over a half-open old socket, in
        // which case the fresh connection replaces the stale
        // one (its outbound queue drops, closing its socket;
        // the stale disconnect then matches no conn_id and
        // notifies nobody).
        if role == RelayRole::Host
            && rooms
                .get(&room_id)
                .and_then(|r| r.host.as_ref())
                .map(|h| h.user_id != conn_user_id)
                .unwrap_or(false)
        {
            host_conflict = true;
        } else {
            let room = rooms.entry(room_id.clone()).or_insert_with(|| RelayRoom {
                kind: kind.clone(),
                host_user_id: host_user_id.clone(),
                host_username: host_username.clone(),
                host: None,
                viewers: Vec::new(),
                web_viewers: Vec::new(),
                host_left_at: None,
            });
            // The DB row is authoritative for kind/host identity.
            room.kind = kind.clone();
            room.host_user_id = host_user_id.clone();
            room.host_username = host_username.clone();
            let ready = RelayOut::Text(
                json!({
                    "type": "ready",
                    "role": role.as_str(),
                    "kind": kind,
                    "host_username": host_username,
                })
                .to_string(),
            );
            match role {
                RelayRole::Host => {
                    let was_away = room.host_left_at.take().is_some() || room.host.is_some();
                    room.host = Some(conn.clone());
                    sends.push((tx.clone(), ready));
                    if was_away {
                        // The host rejoined inside the grace:
                        // viewers leave their reconnecting
                        // state and frames flow again.
                        for viewer in room.viewers.iter().chain(room.web_viewers.iter()) {
                            sends.push((
                                viewer.tx.clone(),
                                RelayOut::Text(
                                    json!({ "type": "host-back" }).to_string(),
                                ),
                            ));
                        }
                    }
                    // Viewers who joined before the host connected
                    // are announced now, so the host's viewer chip
                    // and PiP state are right from the first frame.
                    for viewer in &room.viewers {
                        sends.push((
                            tx.clone(),
                            RelayOut::Text(
                                json!({ "type": "peer-joined", "username": viewer.username })
                                    .to_string(),
                            ),
                        ));
                    }
                    sends.push((tx.clone(), RelayOut::Text(room.viewers_frame())));
                }
                RelayRole::Viewer => {
                    // A reconnecting viewer replaces its stale
                    // connection instead of double-counting.
                    room.viewers
                        .retain(|c| c.user_id != conn.user_id || c.conn_id == conn.conn_id);
                    room.viewers.push(conn.clone());
                    sends.push((tx.clone(), ready));
                    if room.host.is_none() && room.host_left_at.is_some() {
                        sends.push((
                            tx.clone(),
                            RelayOut::Text(
                                json!({ "type": "host-reconnecting" }).to_string(),
                            ),
                        ));
                    }
                    if let Some(host) = &room.host {
                        sends.push((
                            host.tx.clone(),
                            RelayOut::Text(
                                json!({ "type": "peer-joined", "username": username })
                                    .to_string(),
                            ),
                        ));
                        sends.push((host.tx.clone(), RelayOut::Text(room.viewers_frame())));
                    }
                }
                RelayRole::Web => {
                    room.web_viewers.push(conn.clone());
                    sends.push((tx.clone(), ready));
                    if room.host.is_none() && room.host_left_at.is_some() {
                        sends.push((
                            tx.clone(),
                            RelayOut::Text(
                                json!({ "type": "host-reconnecting" }).to_string(),
                            ),
                        ));
                    }
                    // Tell the host a browser is watching, so its
                    // screen stops saying "Waiting for a viewer…"
                    // while the PC preview is already live.
                    if let Some(host) = &room.host {
                        sends.push((host.tx.clone(), RelayOut::Text(room.viewers_frame())));
                    }
                }
            }
        }
    }
    if host_conflict {
        let _ = sender
            .send(Message::Text(
                json!({ "type": "error", "message": "share already live" }).to_string(),
            ))
            .await;
        let _ = sender.send(Message::Close(None)).await;
        return;
    }
    // Drop our local sender clones: the room holds the only ones,
    // so removing the room closes every member's outbound queue
    // (after queued frames are delivered) and ends its socket.
    drop(conn);
    drop(tx);
    drop(video_tx);
    for (target, out) in sends {
        let _ = target.try_send(out);
    }
    tracing::info!(
        room_id = %room_id,
        role = role.as_str(),
        username = %username,
        "relay connected"
    );

    // --- Live loop: forward both directions until either ends. ---
    let mut ping = tokio::time::interval_at(
        tokio::time::Instant::now() + PING_INTERVAL,
        PING_INTERVAL,
    );
    loop {
        tokio::select! {
            incoming = receiver.next() => {
                match incoming {
                    Some(Ok(Message::Text(text))) => {
                        if text.len() > MAX_TEXT_FRAME {
                            continue;
                        }
                        if handle_text(&state, &room_id, role, &username, &text).await {
                            break; // {"type":"leave"}
                        }
                    }
                    Some(Ok(Message::Binary(data))) => {
                        forward_binary(&state, &room_id, role, data).await;
                    }
                    Some(Ok(Message::Ping(payload))) => {
                        if sender.send(Message::Pong(payload)).await.is_err() {
                            break;
                        }
                    }
                    Some(Ok(Message::Pong(_))) => {}
                    _ => break,
                }
            }
            outgoing = rx.recv() => {
                match outgoing {
                    Some(RelayOut::Text(text)) => {
                        if sender.send(Message::Text(text)).await.is_err() {
                            break;
                        }
                    }
                    Some(RelayOut::Binary(data)) => {
                        if sender.send(Message::Binary(data)).await.is_err() {
                            break;
                        }
                    }
                    // Room closed / this connection replaced.
                    None => break,
                }
            }
            changed = video_rx.changed() => {
                match changed {
                    Ok(()) => {
                        let frame = video_rx.borrow_and_update().clone();
                        if let Some(data) = frame {
                            if sender.send(Message::Binary(data)).await.is_err() {
                                break;
                            }
                        }
                    }
                    // Room closed / this connection replaced.
                    Err(_) => break,
                }
            }
            _ = ping.tick() => {
                if sender.send(Message::Ping(Vec::new())).await.is_err() {
                    break;
                }
            }
        }
    }

    on_disconnect(&state, &room_id, &conn_id, role, &username).await;
    let _ = sender.send(Message::Close(None)).await;
    tracing::info!(
        room_id = %room_id,
        role = role.as_str(),
        username = %username,
        "relay disconnected"
    );
}

/// Handle one post-handshake text frame. Returns true when the
/// connection should end (`{"type":"leave"}`).
async fn handle_text(
    state: &AppState,
    room_id: &str,
    role: RelayRole,
    username: &str,
    text: &str,
) -> bool {
    let value: Value = match serde_json::from_str(text) {
        Ok(v) => v,
        Err(_) => return false,
    };
    match value.get("type").and_then(|v| v.as_str()) {
        Some("leave") => true,
        Some("media-state") => {
            // Host state goes to every viewer; a viewer state
            // (app or link/web) goes to the host only, so the
            // host learns the link viewer's camera/mic toggles
            // exactly like an app viewer's.
            let frame = json!({
                "type": "peer-media",
                "video": value.get("video").and_then(|v| v.as_bool()).unwrap_or(false),
                "mic": value.get("mic").and_then(|v| v.as_bool()).unwrap_or(false),
                "username": username,
            })
            .to_string();
            let targets: Vec<mpsc::Sender<RelayOut>> = {
                let rooms = state.relay_rooms.lock().await;
                match rooms.get(room_id) {
                    Some(room) => match role {
                        RelayRole::Host => room
                            .viewers
                            .iter()
                            .chain(room.web_viewers.iter())
                            .map(|c| c.tx.clone())
                            .collect(),
                        RelayRole::Viewer | RelayRole::Web => room
                            .host
                            .iter()
                            .map(|c| c.tx.clone())
                            .collect(),
                    },
                    None => Vec::new(),
                }
            };
            for target in targets {
                let _ = target.try_send(RelayOut::Text(frame.clone()));
            }
            false
        }
        _ => false,
    }
}

/// Forward one opaque binary frame with the sender-role byte
/// prepended. Host -> all viewers + web; app/web viewer ->
/// host only (other viewers never receive viewer frames).
/// Oversize / malformed frames are dropped.
async fn forward_binary(state: &AppState, room_id: &str, role: RelayRole, data: Vec<u8>) {
    if data.len() < MIN_FRAME {
        return;
    }
    let within_cap = match data[0] {
        FRAME_VIDEO => data.len() <= MAX_VIDEO_FRAME,
        FRAME_AUDIO => data.len() <= MAX_AUDIO_FRAME,
        _ => false,
    };
    if !within_cap {
        return;
    }
    let mut framed = Vec::with_capacity(data.len() + 1);
    framed.push(match role {
        RelayRole::Host => ROLE_BYTE_HOST,
        _ => ROLE_BYTE_VIEWER,
    });
    framed.extend_from_slice(&data);
    let targets: Vec<(mpsc::Sender<RelayOut>, watch::Sender<Option<Vec<u8>>>)> = {
        let rooms = state.relay_rooms.lock().await;
        match rooms.get(room_id) {
            Some(room) => match role {
                RelayRole::Host => room
                    .viewers
                    .iter()
                    .chain(room.web_viewers.iter())
                    .map(|c| (c.tx.clone(), c.video.clone()))
                    .collect(),
                RelayRole::Viewer | RelayRole::Web => room
                    .host
                    .iter()
                    .map(|c| (c.tx.clone(), c.video.clone()))
                    .collect(),
            },
            None => Vec::new(),
        }
    };
    for (target, video) in targets {
        if data[0] == FRAME_VIDEO {
            // Latest wins: replace any unsent video frame so a
            // slow receiver jumps straight to the newest picture
            // instead of playing seconds of stale backlog.
            video.send_replace(Some(framed.clone()));
        } else {
            // Audio keeps the bounded queue (small, ordered).
            let _ = target.try_send(RelayOut::Binary(framed.clone()));
        }
    }
}

/// Remove this connection from its room and tell whoever needs
/// to know. A host socket dropping no longer ends the room:
/// viewers get `host-reconnecting` and the room waits out
/// HOST_GRACE for the host app's reconnect loop (an explicit
/// Stop revokes the session, which closes the room at once
/// through close_room). An app viewer leaving notifies the
/// host (peer-left + viewers); a web viewer leaving notifies
/// the host with a fresh viewers count. A connection that
/// was already replaced/removed (conn_id no longer in the
/// room) notifies nobody.
async fn on_disconnect(
    state: &AppState,
    room_id: &str,
    conn_id: &str,
    role: RelayRole,
    username: &str,
) {
    let mut sends: Vec<(mpsc::Sender<RelayOut>, RelayOut)> = Vec::new();
    let mut host_grace: Option<tokio::time::Instant> = None;
    {
        let mut rooms = state.relay_rooms.lock().await;
        let mut remove_room = false;
        if let Some(room) = rooms.get_mut(room_id) {
            match role {
                RelayRole::Host => {
                    if room
                        .host
                        .as_ref()
                        .map(|h| h.conn_id == conn_id)
                        .unwrap_or(false)
                    {
                        room.host = None;
                        if room.viewers.is_empty() && room.web_viewers.is_empty() {
                            // Nobody is waiting: the room can
                            // go now; a host that returns
                            // recreates it on join.
                            remove_room = true;
                        } else {
                            let left_at = tokio::time::Instant::now();
                            room.host_left_at = Some(left_at);
                            host_grace = Some(left_at);
                            for viewer in room.viewers.iter().chain(room.web_viewers.iter()) {
                                sends.push((
                                    viewer.tx.clone(),
                                    RelayOut::Text(
                                        json!({ "type": "host-reconnecting" }).to_string(),
                                    ),
                                ));
                            }
                        }
                    }
                }
                RelayRole::Viewer => {
                    let before = room.viewers.len();
                    room.viewers.retain(|c| c.conn_id != conn_id);
                    if room.viewers.len() != before {
                        if let Some(host) = &room.host {
                            sends.push((
                                host.tx.clone(),
                                RelayOut::Text(
                                    json!({ "type": "peer-left", "username": username })
                                        .to_string(),
                                ),
                            ));
                            sends.push((host.tx.clone(), RelayOut::Text(room.viewers_frame())));
                        }
                    }
                    remove_room = room.is_empty();
                }
                RelayRole::Web => {
                    let before = room.web_viewers.len();
                    room.web_viewers.retain(|c| c.conn_id != conn_id);
                    if room.web_viewers.len() != before {
                        if let Some(host) = &room.host {
                            // A link viewer may have been
                            // publishing camera/mic: tell the
                            // host it stopped, like peer-left.
                            sends.push((
                                host.tx.clone(),
                                RelayOut::Text(
                                    json!({ "type": "peer-media", "video": false, "mic": false, "username": username })
                                        .to_string(),
                                ),
                            ));
                            sends.push((host.tx.clone(), RelayOut::Text(room.viewers_frame())));
                        }
                    }
                    remove_room = room.is_empty();
                }
            }
        }
        if remove_room {
            rooms.remove(room_id);
        }
    }
    for (target, out) in sends {
        let _ = target.try_send(out);
    }
    if let Some(left_at) = host_grace {
        // The host app retries for as long as its share is
        // live; only a host still gone when the grace runs
        // out ends the room — and the session with it, so
        // the link cannot resurrect a share viewers already
        // saw end.
        let grace_state = state.clone();
        let grace_room = room_id.to_string();
        tokio::spawn(async move {
            tokio::time::sleep(HOST_GRACE).await;
            let expired = {
                let mut rooms = grace_state.relay_rooms.lock().await;
                match rooms.get_mut(&grace_room) {
                    Some(room)
                        if room.host.is_none() && room.host_left_at == Some(left_at) =>
                    {
                        let ended = json!({ "type": "ended", "message": "Share ended." })
                            .to_string();
                        for viewer in room.viewers.iter().chain(room.web_viewers.iter()) {
                            let _ = viewer.tx.try_send(RelayOut::Text(ended.clone()));
                        }
                        rooms.remove(&grace_room);
                        true
                    }
                    _ => false,
                }
            };
            if expired {
                crate::share::delete_session_by_room(&grace_state, &grace_room).await;
                tracing::info!(room_id = %grace_room, "relay host grace expired; share ended");
            }
        });
    }
}

/// Whether this room currently has a live host relay
/// connection. The main-socket host-death cleanup consults
/// this so a share whose relay host is alive is governed by
/// the relay grace, not by the account socket.
pub async fn host_connected(state: &AppState, room_id: &str) -> bool {
    let rooms = state.relay_rooms.lock().await;
    rooms
        .get(room_id)
        .map(|room| room.host.is_some())
        .unwrap_or(false)
}

/// Close a room from outside (session revoked, or the host's
/// account socket died past its grace window): every viewer and
/// web viewer gets `ended`, then the room — and with it every
/// member's outbound queue — is dropped, closing all sockets.
pub async fn close_room(state: &AppState, room_id: &str) {
    let targets: Vec<mpsc::Sender<RelayOut>> = {
        let mut rooms = state.relay_rooms.lock().await;
        match rooms.remove(room_id) {
            Some(room) => room
                .viewers
                .iter()
                .chain(room.web_viewers.iter())
                .map(|c| c.tx.clone())
                .collect(),
            None => return,
        }
    };
    let ended =
        json!({ "type": "ended", "message": "Share ended." }).to_string();
    for target in targets {
        let _ = target.try_send(RelayOut::Text(ended.clone()));
    }
    tracing::info!(room_id = %room_id, "relay room closed");
}
