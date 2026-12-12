//! WebSocket relay — `GET /ws?token=<token>[&device_id=<id>]`.
//!
//! The server is a postman, never a reader:
//! * Client sends `{"type":"send","to":"<username>","envelope":"<base64>","id":"<client-msg-id>"}`.
//!   `envelope` is the sender's E2EE ciphertext. The server
//!   forwards it verbatim if the recipient is online, otherwise stores it in SQLite
//!   and deletes it once its frame was accepted by the recipient's
//!   socket. It is NEVER logged and NEVER decrypted.
//!   `id` is the client's UUID `client_msg_id` (v1.0.0): the server
//!   records it in `sent_envelopes` (delivery.rs) and answers `sent`
//!   WITHOUT re-forwarding when the same id arrives again — a retry
//!   after a crash or a reconnect can never duplicate the message.
//!   v0.6.0 store-first: EVERY send is stored before the live
//!   attempt, because a dead socket can still sit in the peers map
//!   and swallow a live frame — the stored copy is the only thing
//!   that survives that. A live send that is still unacked after
//!   ~20s gets an FCM push (the recipient's socket must be dead);
//!   an ack deletes the stored copy, so an acked message is never
//!   pushed twice.
//! * Client sends `{"type":"ack","id":"<envelope-id>"}` after receiving
//!   an envelope — the stored copy (if any) is deleted.
//! * Client sends `{"type":"delivered","id":"...","to":"<sender username>"}`
//!   when an envelope reaches its device, and `{"type":"read",...}`
//!   when the chat is opened. The server forwards each to the
//!   original sender (live, or recorded for their next connect) so
//!   the sender's ticks are real — never synthesised.
//! * `{"type":"typing","to":"<username>"}` and
//!   `{"type":"signal","to":"<username>","payload":{...}}` (call
//!   setup SDP/ICE for Phase 3) are forwarded live-only, never stored
//!   — EXCEPT a call `offer` to an offline peer, which is held as a
//!   pending call (v0.6.0 push-to-ring, max 45s) and the callee is
//!   woken with a real FCM `call` push, so the closed phone rings
//!   instead of only getting a missed call. The caller is answered
//!   `signal_ringing` and keeps waiting (its 45s timer bounds the
//!   wait). A pending call that expires, or is cancelled / hung up
//!   before the callee connects, becomes a `missed-call` envelope
//!   (the v1.1.14 shape) + missed-call push; a `decline` from the
//!   callee just drops it (the callee's app records its own
//!   missed-call row). Other signal kinds to an offline peer store
//!   nothing.
//!   Signal frames also carry `from_username` (v1.1.14): `from` is
//!   the sender's user id (a UUID), which the client cannot answer
//!   to — the username is what the client routes the answer to.
//! * On connect the server immediately delivers any stored envelopes,
//!   then deletes ONLY the ones whose frame the socket accepted —
//!   anything unsent stays stored for the next connect (v0.2.0: it
//!   used to delete everything on fetch, losing messages whenever
//!   delivery broke mid-list).
//! * `{"type":"ping"}` is answered with `{"type":"pong"}` — the
//!   client heartbeat that keeps the socket (and Render's proxy)
//!   from silently dropping an idle connection.
//!
//! Presence (v0.6.0 follow-up): the server records the last-seen
//! time of EVERY frame from each peer (pings included — the client
//! pings every 25s). A peer with no frame for ~60s is treated as
//! OFFLINE for delivery even if its channel still sits in the peers
//! map: mobile NATs drop idle sockets without a close frame, so
//! `tx.send()` "succeeds" into the void and the call/message never
//! arrives — exactly what happened with both apps open in the inbox.
//! A stale peer found at delivery time has its peers entry removed
//! (same conn_id just looked up, so a fresh reconnect is never
//! clobbered) and the sender takes the offline path: stored envelope
//! + immediate FCM for messages, pending call + `call` FCM +
//! `signal_ringing` for offers. The 20s delayed unacked FCM stays
//! as a backstop for the live path.
//!
//! Frames the server sends:
//!   {"type":"message","from":"<user-id>","envelope":"...","id":"..."}
//!   {"type":"sent"|"queued","id":"..."}   — ack for a send
//!   {"type":"delivered"|"read","id":"...","from":"<reader user-id>","by":"<reader username>"}
//!   {"type":"typing","from":"<user-id>"}
//!   {"type":"signal","from":"<user-id>","from_username":"<username>","payload":{...}}
//!   {"type":"signal_ringing","to":"<username>"} — v0.6.0: an offer
//!   to an offline peer is held as a pending call and the callee is
//!   woken by FCM, so the caller keeps waiting instead of being
//!   told at once that the peer is offline.
//!   {"type":"recovery_warning","message":"..."} — sent on connect when
//!   a recovery is pending on this account (old-device warning).
//!
//! Multi-device (v1.5.0, additive — see MULTIDEVICE.md):
//! * `GET /ws?token=<token>&device_id=<id>` registers the socket
//!   under (user_id, device_id). The device must belong to the
//!   token owner AND be approved, otherwise the upgrade is
//!   answered with an immediate close: 4401 unknown device,
//!   4403 not approved / belongs to another user. No device_id
//!   means the legacy slot (device_id "") — exactly 1.4.0: one
//!   socket per user, a reconnect replacing it. A device connect
//!   replaces ONLY that device's socket.
//! * `"send"` takes optional `"to_device"`: deliver ONLY to that
//!   (user, device) — live socket if present, else the per-device
//!   offline store. Without it, the legacy path runs unchanged
//!   (legacy socket only, legacy store, FCM). A sync copy is a
//!   send to your own username with `"to_device"` of your other
//!   device and `"sync": true`; the delivered frame carries
//!   `"sync": true` so the device files it as its own sent
//!   message. Legacy clients parse frames with optString and
//!   ignore unknown keys, so the extra field is safe.
//! * `"ack"` deletes only the acking device's copies (legacy
//!   table for the legacy slot, per-device table otherwise).
//! * Receipts (`delivered` / `read`) forward to ALL live sockets
//!   of the original sender, so phone and web both update ticks.
//! * Group fan-out (see deliver_group_envelope) tries every live
//!   socket of every member and stores a copy for every slot that
//!   is not live — legacy table for the legacy slot, per-device
//!   table per device. A member with no devices behaves exactly
//!   like 1.4.0.
//! * Presence stays per-user: online when ANY socket is live.

use base64::{engine::general_purpose::STANDARD, Engine as _};
use crate::{
    db,
    delivery,
    errors::ApiError,
    state::{AppState, PendingCall, LEGACY_DEVICE_ID},
};
use axum::{
    extract::{
        ws::{CloseFrame, Message, WebSocket, WebSocketUpgrade},
        Query, State,
    },
    response::IntoResponse,
};
use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Value};
use std::collections::HashMap;
use tokio::sync::mpsc;

pub async fn ws_handler(
    ws: WebSocketUpgrade,
    State(state): State<AppState>,
    Query(params): Query<HashMap<String, String>>,
) -> Result<impl IntoResponse, ApiError> {
    let token = params
        .get("token")
        .cloned()
        .ok_or_else(|| ApiError::unauthorized("missing token — pass ?token=<token>"))?;
    let user_id = crate::auth::verify_token(&state.config.token_secret, &token)?;
    // Multi-device (v1.5.0): an explicit device_id must belong to
    // this user AND be approved. Anything else is refused with an
    // immediate WebSocket close (custom codes 4xxx, mirroring the
    // HTTP meaning): 4401 unknown device, 4403 not approved or
    // belongs to another user. No device_id = legacy slot.
    let device_id = params
        .get("device_id")
        .map(|s| s.trim().to_string())
        .unwrap_or_default();
    if !device_id.is_empty() {
        if !crate::devices::valid_device_id(&device_id) {
            let reason = "unknown device".to_string();
            return Ok(ws.on_upgrade(move |socket| async move {
                close_at_once(socket, 4401, reason).await;
            }));
        }
        let problem: Option<(u16, String)> = {
            let db = state.db.lock().await;
            match db::get_device(&db, &device_id) {
                Ok(Some(device)) if device.user_id != user_id => {
                    Some((4403, "device belongs to another user".to_string()))
                }
                Ok(Some(device)) if !device.approved => {
                    Some((4403, "device not approved".to_string()))
                }
                Ok(Some(_)) => None,
                Ok(None) => Some((4401, "unknown device".to_string())),
                Err(_) => Some((4401, "unknown device".to_string())),
            }
        };
        if let Some((code, reason)) = problem {
            return Ok(ws.on_upgrade(move |socket| async move {
                close_at_once(socket, code, reason).await;
            }));
        }
    }
    Ok(ws.on_upgrade(move |socket| handle_socket(socket, state, user_id, device_id)))
}

/// Answer an upgrade with an immediate close frame and nothing
/// else — the client learns the device was refused without ever
/// getting a usable socket.
async fn close_at_once(mut socket: WebSocket, code: u16, reason: String) {
    let _ = socket
        .send(Message::Close(Some(CloseFrame {
            code,
            reason: reason.into(),
        })))
        .await;
    let _ = socket.close().await;
}

async fn handle_socket(socket: WebSocket, state: AppState, user_id: String, device_id: String) {
    let (mut sender, mut receiver) = socket.split();
    let (tx, mut rx) = mpsc::unbounded_channel::<String>();
    // One id per connection (v1.1.26): unregister only removes
    // the peers entry when it still belongs to THIS socket.
    let conn_id = uuid::Uuid::new_v4().to_string();

    // Register this connection so other users' sends can reach it.
    // Multi-device (v1.5.0): keyed by (user, device) — a device
    // connect replaces ONLY that device's socket.
    {
        let mut peers = state.peers.lock().await;
        peers.insert(
            (user_id.clone(), device_id.clone()),
            (tx, conn_id.clone()),
        );
    }
    // Connecting proves liveness — record it so the presence check
    // does not treat a just-connected peer as stale before its
    // first 25s ping arrives.
    mark_alive(&state, &user_id, &device_id).await;
    // Connecting is activity — it resets the 30-day inactivity clock.
    {
        let db = state.db.lock().await;
        let _ = db::touch_last_active(&db, &user_id);
        if !device_id.is_empty() {
            let _ = db::touch_device_seen(
                &db,
                &device_id,
                chrono::Utc::now().timestamp(),
            );
        }
    }
    // Presence (v0.6.10): tell every connected socket this user
    // just came online, so an open chat header flips to "Online"
    // at once instead of waiting for a poll.
    {
        let username = {
            let db = state.db.lock().await;
            db::get_user_by_id(&db, &user_id)
                .ok()
                .flatten()
                .map(|u| u.username)
        };
        if let Some(username) = username {
            broadcast_presence(&state, &user_id, &username, true, None).await;
        }
    }
    tracing::info!(user_id = %user_id, "websocket connected");

    // Deliver anything stored while this user was offline, then delete
    // ONLY the envelopes whose frame the socket actually accepted.
    // (Only envelope ids / sender ids are logged — never the ciphertext.)
    // A send error stops the loop WITHOUT deleting the remainder: those
    // rows stay stored and are delivered on the next connect.
    // Multi-device (v1.5.0): the legacy slot gets the legacy table
    // (exactly 1.4.0); a device slot gets its own per-device rows,
    // and a sync copy is re-flagged "sync": true on delivery.
    let pending: Vec<db::Envelope> = if device_id.is_empty() {
        let db = state.db.lock().await;
        db::take_pending_envelopes(&db, &user_id).unwrap_or_else(|e| {
            tracing::error!(error = %e, "failed to load pending envelopes");
            Vec::new()
        })
    } else {
        // A device socket never receives the legacy store: those
        // envelopes belong to the legacy slot (the phone).
        Vec::new()
    };
    let device_pending: Vec<(String, String, String, bool)> = if device_id.is_empty() {
        Vec::new()
    } else {
        let db = state.db.lock().await;
        db::take_device_pending_envelopes(&db, &device_id).unwrap_or_else(|e| {
            tracing::error!(error = %e, "failed to load pending device envelopes");
            Vec::new()
        })
    };
    let mut sent_ids: Vec<String> = Vec::new();
    for env in &pending {
        let frame = json!({
            "type": "message",
            "from": env.from_user_id,
            "envelope": env.envelope,
            "id": env.id,
        })
        .to_string();
        if sender.send(Message::Text(frame)).await.is_err() {
            break;
        }
        sent_ids.push(env.id.clone());
    }
    if !sent_ids.is_empty() {
        let db = state.db.lock().await;
        if let Err(e) = db::delete_envelopes(&db, &sent_ids) {
            tracing::error!(error = %e, "failed to delete delivered envelopes");
        }
    }
    if !pending.is_empty() {
        tracing::info!(
            user_id = %user_id,
            sent = sent_ids.len(),
            total = pending.len(),
            "delivered stored envelopes (unsent ones stay stored)"
        );
    }
    let mut sent_device_ids: Vec<String> = Vec::new();
    for (env_id, from_user_id, envelope, sync) in &device_pending {
        let mut frame = json!({
            "type": "message",
            "from": from_user_id,
            "envelope": envelope,
            "id": env_id,
        });
        if *sync {
            frame["sync"] = json!(true);
        }
        if sender.send(Message::Text(frame.to_string())).await.is_err() {
            break;
        }
        sent_device_ids.push(env_id.clone());
    }
    if !sent_device_ids.is_empty() {
        let db = state.db.lock().await;
        if let Err(e) = db::delete_device_envelopes(&db, &device_id, &sent_device_ids) {
            tracing::error!(error = %e, "failed to delete delivered device envelopes");
        }
    }
    if !device_pending.is_empty() {
        tracing::info!(
            user_id = %user_id,
            device_id = %device_id,
            sent = sent_device_ids.len(),
            total = device_pending.len(),
            "delivered stored device envelopes (unsent ones stay stored)"
        );
    }

    // v0.6.0 push-to-ring: a call offer that arrived while this user
    // was offline waits in the pending-call store (max 45s). A fresh
    // one is forwarded as a live offer frame — same shape as a live
    // offer — so the phone can ring; an expired one becomes a
    // missed call instead of vanishing silently.
    // Multi-device (v1.5.0): the pending call is consumed ONLY by
    // the legacy slot (the phone). A device connect must not steal
    // the offer — the phone is what rings.
    let pending_call = if device_id.is_empty() {
        let mut pending_calls = state.pending_calls.lock().await;
        pending_calls.remove(&user_id)
    } else {
        None
    };
    if let Some(pc) = pending_call {
        if pc.created_at.elapsed() < std::time::Duration::from_secs(45) {
            let frame = json!({
                "type": "signal",
                "from": pc.from_user_id,
                "from_username": pc.from_username,
                "payload": pc.offer_payload,
            })
            .to_string();
            if sender.send(Message::Text(frame)).await.is_err() {
                // Socket died mid-delivery — put the call back so
                // the next connect (or the expiry path) still sees
                // it instead of the call vanishing silently.
                let mut pending_calls = state.pending_calls.lock().await;
                pending_calls.insert(user_id.clone(), pc);
            } else {
                tracing::info!(user_id = %user_id, call_id = %pc.call_id, "forwarded pending call offer on connect");
            }
        } else {
            store_missed_call(
                &state,
                &user_id,
                &pc.from_user_id,
                &pc.from_username,
                pc.is_video,
            )
            .await;
            tracing::info!(user_id = %user_id, "pending call expired — stored as missed call");
        }
    }

    // Deliver any delivered/read receipts that arrived while this
    // user was offline (recorded by delivery.rs), then delete ONLY
    // the ones whose frame the socket actually accepted.
    // The client must already know the sender username for the
    // `by` field — it is looked up here, not trusted from the wire.
    let pending_receipts: Vec<(String, String, String)> = {
        let db = state.db.lock().await;
        let _ = delivery::ensure_delivery_tables(&db);
        delivery::take_pending_receipts(&db, &user_id).unwrap_or_else(|e| {
            tracing::error!(error = %e, "failed to load pending receipts");
            Vec::new()
        })
    };
    let mut sent_receipts: Vec<(String, String, String)> = Vec::new();
    for (envelope_id, by_user_id, kind) in &pending_receipts {
        let by_username = {
            let db = state.db.lock().await;
            db::get_user_by_id(&db, by_user_id)
                .ok()
                .flatten()
                .map(|u| u.username)
                .unwrap_or_default()
        };
        let frame = json!({
            "type": kind,
            "id": envelope_id,
            "from": by_user_id,
            "by": by_username,
        })
        .to_string();
        if sender.send(Message::Text(frame)).await.is_err() {
            break;
        }
        sent_receipts.push((
            envelope_id.clone(),
            by_user_id.clone(),
            kind.clone(),
        ));
    }
    if !sent_receipts.is_empty() {
        let db = state.db.lock().await;
        if let Err(e) = delivery::delete_pending_receipts(&db, &sent_receipts) {
            tracing::error!(error = %e, "failed to delete delivered receipts");
        }
    }

    // Warn about a pending recovery (old-device warning, plan page 8).
    // Settling first: a confirmed recovery past its 24h delay takes
    // effect here instead of warning forever on a phone that never
    // logs in again, and a stale unconfirmed request expires.
    {
        let db = state.db.lock().await;
        if let Ok(notice) = crate::recovery::settle_open_recovery(&db, &user_id) {
            let frame = match notice {
                crate::recovery::RecoveryNotice::Pending { .. } => Some(json!({
                    "type": "recovery_warning",
                    "status": "pending",
                    "message": "A password recovery is pending on this account. If that was not you, cancel it from Settings.",
                })),
                crate::recovery::RecoveryNotice::Applied => Some(json!({
                    "type": "recovery_warning",
                    "status": "applied",
                    "message": "Your password recovery has taken effect. Your new password is now active.",
                })),
                crate::recovery::RecoveryNotice::None => None,
            };
            if let Some(frame) = frame {
                let _ = sender.send(Message::Text(frame.to_string())).await;
            }
        }
    }

    // Pump server->client frames from the channel.
    let mut send_task = tokio::spawn(async move {
        while let Some(frame) = rx.recv().await {
            if sender.send(Message::Text(frame)).await.is_err() {
                break;
            }
        }
    });

    // Handle client->server frames.
    let state2 = state.clone();
    let user_id2 = user_id.clone();
    let device_id2 = device_id.clone();
    let mut recv_task = tokio::spawn(async move {
        while let Some(Ok(msg)) = receiver.next().await {
            let text = match msg {
                Message::Text(t) => t,
                Message::Close(_) => break,
                Message::Ping(_) | Message::Pong(_) => {
                    // A protocol ping is proof of life too
                    // (v1.5.10). The phone's OkHttp heartbeat is
                    // a protocol ping, not a text frame — not
                    // counting it marked every app socket stale
                    // 60s after connect, so live delivery was
                    // refused and messages only surfaced on the
                    // next reconnect. (Axum still answers the
                    // ping itself.)
                    mark_alive(&state2, &user_id2, &device_id2).await;
                    continue;
                }
                _ => continue, // Binary: ignore.
            };
            if let Err(e) = handle_frame(&state2, &user_id2, &device_id2, &text).await {
                tracing::warn!(user_id = %user_id2, error = %e, "bad websocket frame");
            }
        }
    });

    // End when either direction closes, then unregister.
    tokio::select! {
        _ = &mut send_task => recv_task.abort(),
        _ = &mut recv_task => send_task.abort(),
    }
    // Presence (v0.6.10): set by the unregister block below when
    // THIS socket owned the peers entry — the user just went
    // offline. Handled after the block (not inside it) because
    // broadcast_presence locks the peers map too.
    // Multi-device (v1.5.0): the user goes offline only when NO
    // socket remains for them (legacy + all devices gone).
    let mut went_offline = false;
    let mut owned_slot = false;
    {
        let mut peers = state.peers.lock().await;
        // Only unregister when this socket still owns the entry:
        // a newer socket for the same user+device must keep working.
        let stale = peers
            .get(&(user_id.clone(), device_id.clone()))
            .map(|(_, id)| id == &conn_id)
            .unwrap_or(false);
        owned_slot = stale;
        if stale {
            peers.remove(&(user_id.clone(), device_id.clone()));
            // This socket owned the entry, so its heartbeat goes
            // too — a newer socket for the same user+device keeps its own.
            let mut last_ping = state.last_ping.lock().await;
            last_ping.remove(&(user_id.clone(), device_id.clone()));
            went_offline = !peers.keys().any(|(u, _)| u == &user_id);
        }
        // v0.6.6 — HOST DIED, END THE SHARE (grace window): if
        // this user was hosting a screen/camera share and their
        // socket does not come back (app swiped away, process
        // killed), the viewers would otherwise sit on a frozen
        // last frame forever — the host is dead, so no share-bye
        // can ever arrive. After the grace, end their shares
        // server-side: viewers get a share-bye and the session
        // is deleted. A reconnect inside the window (a network
        // blip, a fast app restart) cancels it — the share
        // survives a brief drop.
        // v1.0.7 — AUTO-RECONNECT: the grace is 30 s, not 10 s.
        // A Wi-Fi → mobile-data switch is manual (the user has
        // to turn mobile data on by hand) while the host WS
        // reconnects, so 10 s was too short to survive it.
        // Trade-off: when the host genuinely dies (app killed),
        // viewers now wait up to 30 s for "Share ended" — but
        // they see the honest "Reconnecting…" state meanwhile,
        // and the server's share-bye still ends them.
        // v1.3.9 — the grace is 600 s, matching the relay
        // host grace: the host app retries both sockets for
        // as long as its share is live, so a minutes-long
        // network outage resumes the share instead of ending
        // it. end_shares_for_host also skips rooms whose
        // relay host is still connected.
        if stale {
            let grace_state = state.clone();
            let grace_user = user_id.clone();
            tokio::spawn(async move {
                tokio::time::sleep(std::time::Duration::from_secs(600)).await;
                let still_gone = {
                    let peers = grace_state.peers.lock().await;
                    !peers.keys().any(|(u, _)| u == &grace_user)
                };
                if still_gone {
                    crate::share::end_shares_for_host(&grace_state, &grace_user)
                        .await;
                }
            });
        }
    }
    // Multi-device (v1.5.0): a device disconnect updates its own
    // last_seen_at even when the user stays online on another
    // device — the per-user presence above is separate. Only when
    // this socket owned the slot: a superseded socket closing
    // must not stamp the newer socket's activity as gone.
    if owned_slot && !device_id.is_empty() {
        let db = state.db.lock().await;
        let _ = db::touch_device_seen(&db, &device_id, chrono::Utc::now().timestamp());
    }
    if went_offline {
        // Presence (v0.6.10): record last-seen now and tell every
        // connected socket at once, so open chat headers flip to
        // "Last seen <time>" instead of showing a stale "Online".
        let (username, last_seen) = {
            let db = state.db.lock().await;
            let _ = db::touch_last_seen(&db, &user_id);
            if !device_id.is_empty() {
                let _ = db::touch_device_seen(
                    &db,
                    &device_id,
                    chrono::Utc::now().timestamp(),
                );
            }
            let username = db::get_user_by_id(&db, &user_id)
                .ok()
                .flatten()
                .map(|u| u.username);
            let last_seen = db::get_last_seen(&db, &user_id).ok().flatten();
            (username, last_seen)
        };
        if let Some(username) = username {
            broadcast_presence(&state, &user_id, &username, false, last_seen).await;
        }
    }
    tracing::info!(user_id = %user_id, "websocket disconnected");
}

/// Claim the right to send an FCM message push to this user
/// (v1.5.11): true at most once per 4 seconds per recipient.
/// A modern send is one envelope copy per device; without this
/// an offline phone would get one push per copy. The first push
/// wakes the app and its sync collects every stored copy, so
/// skipping the rest loses nothing.
async fn claim_message_push(state: &AppState, to_user_id: &str) -> bool {
    let mut map = state.last_message_push.lock().await;
    let now = std::time::Instant::now();
    if let Some(last) = map.get(to_user_id) {
        if now.duration_since(*last) < std::time::Duration::from_secs(4) {
            return false;
        }
    }
    map.insert(to_user_id.to_string(), now);
    true
}

async fn handle_frame(
    state: &AppState,
    from_user_id: &str,
    from_device_id: &str,
    text: &str,
) -> Result<(), ApiError> {
    // Any frame from this socket proves it is alive — mobile NATs
    // silently drop idle sockets, so receipt (not just pings) is
    // what keeps a peer deliverable. A peer actively messaging is
    // obviously alive even between its 25s pings.
    mark_alive(state, from_user_id, from_device_id).await;
    let value: Value =
        serde_json::from_str(text).map_err(|_| ApiError::bad_request("frame is not valid JSON"))?;
    let msg_type = value.get("type").and_then(|v| v.as_str()).unwrap_or("");
    let client_id = value
        .get("id")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();

    match msg_type {
        "ping" => {
            // Client heartbeat — answered so the client knows the
            // socket is really alive (Render's proxy / mobile NATs
            // silently drop idle sockets otherwise).
            reply_to(state, from_user_id, from_device_id, &json!({"type": "pong"})).await;
        }
        "send" => {
            let to_username = value
                .get("to")
                .and_then(|v| v.as_str())
                .ok_or_else(|| ApiError::bad_request("send needs \"to\""))?;
            let envelope = value
                .get("envelope")
                .and_then(|v| v.as_str())
                .ok_or_else(|| ApiError::bad_request("send needs \"envelope\""))?;
            if envelope.len() > 1024 * 1024 {
                return Err(ApiError::bad_request("envelope too large (max 1 MB)"));
            }
            // v1.0.0: `id` is the client's UUID `client_msg_id`.
            // A retry of the same id (offline flush, reconnect
            // replay) is answered `sent` and NOT re-forwarded or
            // re-stored — the recipient never sees a duplicate.
            let envelope_id = if client_id.is_empty() {
                uuid::Uuid::new_v4().to_string()
            } else {
                client_id.clone()
            };
            // Resolve recipient username -> user id (exact match only).
            let to_user_id = {
                let db = state.db.lock().await;
                db::get_user_by_username(&db, to_username)?
                    .map(|u| u.id)
                    .ok_or_else(|| ApiError::not_found("no such username"))?
            };
            // Multi-device (v1.5.0): optional "to_device" targets
            // ONE slot of the recipient. A sync copy is a send to
            // your OWN username with "to_device" of your other
            // device and "sync": true — the delivered frame
            // re-carries "sync": true so the device files it as
            // its own sent message. Without "to_device" the legacy
            // path runs unchanged (legacy slot only, FCM included).
            // The device must exist, belong to the recipient, and
            // be approved — an unknown/unapproved/other-user device
            // 404s, and never learns which of those it is.
            let is_sync = value
                .get("sync")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let to_device_id = match value
                .get("to_device")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                Some(device_id) => {
                    let db = state.db.lock().await;
                    match db::get_device(&db, device_id)? {
                        Some(d) if d.user_id == to_user_id && d.approved => {
                            d.device_id
                        }
                        _ => return Err(ApiError::not_found("no such device")),
                    }
                }
                None => LEGACY_DEVICE_ID.to_string(),
            };
            let is_device_send = !to_device_id.is_empty();
            {
                let db = state.db.lock().await;
                if delivery::already_seen(&db, &envelope_id) {
                    reply_to(state, from_user_id, from_device_id, &json!({"type": "sent", "id": envelope_id})).await;
                    return Ok(());
                }
                // v0.6.0 store-first: EVERY send is stored before the
                // live attempt. A dead socket can still sit in the
                // peers map — its channel accepts the frame and the
                // send task drops it when the socket write fails —
                // so "live succeeded" never proves delivery. The
                // stored copy survives that, is delivered on the
                // recipient's next connect, and is deleted on ack.
                if is_device_send {
                    delivery::store_device_envelope_dedup(
                        &db,
                        &envelope_id,
                        &to_user_id,
                        &to_device_id,
                        from_user_id,
                        envelope,
                        is_sync,
                    )?;
                } else {
                    delivery::store_envelope_dedup(&db, &envelope_id, &to_user_id, from_user_id, envelope)?;
                }
            }
            let mut frame = json!({
                "type": "message",
                "from": from_user_id,
                "envelope": envelope,
                "id": envelope_id,
            });
            if is_sync {
                frame["sync"] = json!(true);
            }
            let frame = frame.to_string();
            // Presence-gated live attempt: a slot with no frame for
            // ~60s is treated as offline (its stale peers entry is
            // removed inside) so the sender takes the offline path
            // below instead of the frame vanishing into a dead
            // socket. A device send has NO FCM path (the FCM token
            // is the phone's): offline means "queued", and the
            // device picks the stored copy up on connect.
            let online = send_to_live_slot(state, &to_user_id, &to_device_id, frame).await;
            if online {
                reply_to(state, from_user_id, from_device_id, &json!({"type": "sent", "id": envelope_id})).await;
                // v0.6.0 delayed unacked push: if the envelope is
                // still stored ~20s later the recipient never acked
                // — the socket that accepted the frame must be dead
                // — so push now. An ack in time deletes the stored
                // copy and no push is sent (no double notification).
                // The task owns its own clones; the DB guard is
                // never held across the FCM await. Device sends
                // skip this: no FCM token exists for a device.
                if !is_device_send {
                    let push_state = state.clone();
                    let push_envelope_id = envelope_id.clone();
                    let push_to_user_id = to_user_id.clone();
                    let push_from_user_id = from_user_id.to_string();
                    tokio::spawn(async move {
                        tokio::time::sleep(std::time::Duration::from_secs(20)).await;
                        let still_stored = {
                            let db = push_state.db.lock().await;
                            db::envelope_exists_any(&db, &push_envelope_id)
                        };
                        if !still_stored {
                            return;
                        }
                        let (from_username, fcm_token) = {
                            let db = push_state.db.lock().await;
                            let from_username = db::get_user_by_id(&db, &push_from_user_id)
                                .ok()
                                .flatten()
                                .map(|u| u.username)
                                .unwrap_or_default();
                            let fcm_token = delivery::get_fcm_token(&db, &push_to_user_id);
                            (from_username, fcm_token)
                        };
                        let data = vec![
                            ("type".to_string(), "message".to_string()),
                            (
                                "chat_id".to_string(),
                                format!("live-{from_username}"),
                            ),
                            ("from_user".to_string(), from_username.clone()),
                            ("preview".to_string(), "New message".to_string()),
                        ];
                        if !claim_message_push(&push_state, &push_to_user_id).await {
                            return;
                        }
                        delivery::try_send_fcm_push(
                            &push_state,
                            fcm_token,
                            &push_to_user_id,
                            "Tabut",
                            "New message",
                            &data,
                        )
                        .await;
                    });
                }
            } else {
                if is_sync {
                    // Own-device sync copy: no push — the sender's
                    // other device picks the stored copy up on
                    // connect, and pushing would notify the sender
                    // about their own message.
                    reply_to(state, from_user_id, from_device_id, &json!({"type": "queued", "id": envelope_id})).await;
                } else {
                    // Fetch the sender username + the recipient's FCM
                    // token inside the lock — then DROP the guard
                    // before the network call. The DB MutexGuard must
                    // never be held across an FCM await. The envelope
                    // is already stored (store-first above).
                    let (from_username, fcm_token) = {
                        let db = state.db.lock().await;
                        let from_username = db::get_user_by_id(&db, from_user_id)
                            .ok()
                            .flatten()
                            .map(|u| u.username)
                            .unwrap_or_default();
                        let fcm_token = delivery::get_fcm_token(&db, &to_user_id);
                        (from_username, fcm_token)
                    };
                    // Closed-app push (v0.3.0): real FCM HTTP v1 send.
                    // `chat_id` is the contract with the app's
                    // notification-tap handler ('live-<username>').
                    let data = vec![
                        ("type".to_string(), "message".to_string()),
                        (
                            "chat_id".to_string(),
                            format!("live-{from_username}"),
                        ),
                        ("from_user".to_string(), from_username.clone()),
                        ("preview".to_string(), "New message".to_string()),
                    ];
                    if claim_message_push(state, &to_user_id).await {
                    delivery::try_send_fcm_push(
                        state,
                        fcm_token,
                        &to_user_id,
                        "Tabut",
                        "New message",
                        &data,
                    )
                    .await;
                    }
                    reply_to(state, from_user_id, from_device_id, &json!({"type": "queued", "id": envelope_id})).await;
                }
            }
        }
        "delivered" | "read" => {
            // Real receipt for the ORIGINAL sender: the client sends
            // the sender's username in `to`, the server resolves it
            // to a user id (never trusts a client-supplied id) and
            // forwards {"type": kind, "id", "from": <reader id>,
            // "by": <reader username>}. Recorded too, so an offline
            // sender still gets the tick on their next connect.
            // `read` also implies `delivered` — the client shows the
            // higher of the two, so no second frame is needed.
            let to_username = value
                .get("to")
                .and_then(|v| v.as_str())
                .ok_or_else(|| ApiError::bad_request("receipt needs \"to\""))?;
            if client_id.is_empty() {
                return Err(ApiError::bad_request("receipt needs \"id\""));
            }
            let (to_user_id, by_username) = {
                let db = state.db.lock().await;
                let to_user_id = db::get_user_by_username(&db, to_username)?
                    .map(|u| u.id)
                    .ok_or_else(|| ApiError::not_found("no such username"))?;
                let by_username = db::get_user_by_id(&db, from_user_id)?
                    .map(|u| u.username)
                    .unwrap_or_default();
                (to_user_id, by_username)
            };
            {
                let db = state.db.lock().await;
                delivery::record_receipt(&db, &client_id, from_user_id, msg_type)?;
            }
            let frame = json!({
                "type": msg_type,
                "id": client_id,
                "from": from_user_id,
                "by": by_username,
            })
            .to_string();
            // Multi-device (v1.5.0): forward to ALL live sockets
            // of the original sender, so phone and web both update
            // their ticks. For a legacy-only sender this is the
            // same single socket as 1.4.0.
            let _ = send_to_all_live_slots(state, &to_user_id, frame).await;
        }
        "ack" => {
            // Recipient confirms receipt — drop any stored copy.
            // Multi-device (v1.5.0): an ack from a device deletes
            // ONLY that device's copies (its per-device rows); an
            // ack from the legacy slot deletes the legacy row. A
            // group message stored for three slots is therefore
            // acked away slot by slot, never all at once.
            if !client_id.is_empty() {
                let db = state.db.lock().await;
                if from_device_id.is_empty() {
                    db::delete_envelope(&db, &client_id)?;
                } else {
                    db::delete_device_envelope(&db, &client_id, from_device_id)?;
                }
            }
        }
        "typing" | "signal" => {
            // Live relay: `signal` carries Phase 3 call-setup
            // (SDP/ICE) — opaque to the server, like envelopes.
            // EXCEPTION: a call `offer` to an offline peer is held
            // as a pending call (v0.6.0 push-to-ring) and the callee
            // is woken with a real FCM `call` push, so the closed
            // phone rings instead of only getting a missed call.
            let to_username = value
                .get("to")
                .and_then(|v| v.as_str())
                .ok_or_else(|| ApiError::bad_request("frame needs \"to\""))?;
            // v1.1.26: the relayed frame carries `from_username`
            // (looked up from the DB, never trusted from the
            // client) so the callee never depends on the payload's
            // `from` field to know who is calling.
            let from_username = {
                let db = state.db.lock().await;
                db::get_user_by_id(&db, from_user_id)
                    .ok()
                    .flatten()
                    .map(|u| u.username)
                    .unwrap_or_default()
            };
            // NOTE (v1.3.0): browser share viewers no longer ride
            // this socket as the pseudo-user "web-viewer" — they
            // join the frame relay directly (relay.rs) and the
            // host app never signals them. "web-viewer" is not an
            // account, so addressing it here 404s like any other
            // unknown username.
            let to_user_id = {
                let db = state.db.lock().await;
                db::get_user_by_username(&db, to_username)?
                    .map(|u| u.id)
                    .ok_or_else(|| ApiError::not_found("no such username"))?
            };
            // Multi-device (v1.5.0): an explicit "to_device"
            // targets ONE slot. Calls are phone-only — a device
            // never gets a pending call or an FCM ring — so an
            // offer to an offline device is answered with an error
            // instead of silently vanishing; typing to an offline
            // device is dropped the same way a legacy typing to an
            // offline peer is (silently). The frame itself is the
            // same shape as the legacy relay.
            let to_device_id = value
                .get("to_device")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|s| s.to_string());
            if let Some(device_id) = &to_device_id {
                {
                    let db = state.db.lock().await;
                    match db::get_device(&db, device_id)? {
                        Some(d) if d.user_id == to_user_id && d.approved => {}
                        _ => return Err(ApiError::not_found("no such device")),
                    }
                }
                let mut frame = json!({ "type": msg_type, "from": from_user_id, "from_username": from_username });
                if msg_type == "signal" {
                    if let Some(payload) = value.get("payload") {
                        frame["payload"] = payload.clone();
                    }
                }
                let live = send_to_live_slot(state, &to_user_id, device_id, frame.to_string()).await;
                if !live && msg_type == "signal" {
                    reply_to(
                        state,
                        from_user_id,
                        from_device_id,
                        &json!({"type": "error", "message": "device offline"}),
                    )
                    .await;
                }
                return Ok(());
            }
            let raw_signal_kind = value
                .get("payload")
                .and_then(|p| p.get("kind"))
                .and_then(|k| k.as_str())
                .unwrap_or("");
            // The Kotlin app signals calls with livekit-* kinds while
            // this server's pending-call / push-to-ring logic keys off
            // offer/hangup/decline. Normalise here so a Kotlin invite
            // to an offline callee is held + pushed exactly like an
            // offer. The forwarded payload keeps its original kind.
            let signal_kind = match raw_signal_kind {
                "livekit-invite" => "offer",
                "livekit-ended" => "hangup",
                "livekit-decline" | "livekit-busy" => "decline",
                other => other,
            };
            let is_video = value
                .get("payload")
                .and_then(|p| p.get("isVideo"))
                .and_then(|v| v.as_bool())
                .unwrap_or(true);
            if msg_type == "signal" {
                // v0.6.0: `cancel` / `hangup` from the CALLER to a
                // peer with a matching pending call from that caller
                // converts it to a missed call (the callee never got
                // the offer live). The frame is NOT forwarded — the
                // pending call means the peer is offline, and the
                // missed-call envelope + push is the delivery.
                if signal_kind == "cancel" || signal_kind == "hangup" {
                    let pending = {
                        let mut pending_calls = state.pending_calls.lock().await;
                        match pending_calls.get(&to_user_id) {
                            Some(pc) if pc.from_user_id == from_user_id => {
                                pending_calls.remove(&to_user_id)
                            }
                            _ => None,
                        }
                    };
                    if let Some(pc) = pending {
                        store_missed_call(
                            state,
                            &to_user_id,
                            from_user_id,
                            &pc.from_username,
                            pc.is_video,
                        )
                        .await;
                        return Ok(());
                    }
                }
                // `decline` comes from the CALLEE: the pending call
                // is keyed by callee (= this sender). Delete it ONLY
                // — the callee's app records its own missed-call
                // row. The frame still forwards live below so the
                // caller stops ringing.
                if signal_kind == "decline" {
                    let mut pending_calls = state.pending_calls.lock().await;
                    if let Some(pc) = pending_calls.get(from_user_id) {
                        if pc.from_user_id == to_user_id {
                            pending_calls.remove(from_user_id);
                        }
                    }
                }
            }
            let mut frame = json!({ "type": msg_type, "from": from_user_id, "from_username": from_username });
            if msg_type == "signal" {
                if let Some(payload) = value.get("payload") {
                    frame["payload"] = payload.clone();
                }
            }
            // Presence-gated live attempt (same stale-peer rule as
            // "send"): a dead socket must NOT swallow an offer — a
            // stale callee takes the pending-call + FCM path below.
            let live = send_to_live_peer(state, &to_user_id, frame.to_string()).await;
            if msg_type == "signal" && live && signal_kind == "offer" {
                // The live offer supersedes any stored pending call
                // for this callee from this caller (connect race: the
                // peer connected after the offer was stored but
                // before the connect handler took it) — drop it so
                // the callee is never offered the same call twice.
                let mut pending_calls = state.pending_calls.lock().await;
                if let Some(pc) = pending_calls.get(&to_user_id) {
                    if pc.from_user_id == from_user_id {
                        pending_calls.remove(&to_user_id);
                    }
                }
            }
            if msg_type == "signal" && !live && signal_kind == "offer" {
                // v0.6.0 push-to-ring: hold the offer for at most
                // 45s and wake the callee with a real FCM `call`
                // push, so the closed phone rings. Do NOT store a
                // missed-call envelope at offer time — that happens
                // only if the call expires / is cancelled / hung up.
                let call_id = uuid::Uuid::new_v4().to_string();
                // Replace any existing pending call for this callee;
                // a DIFFERENT caller's call is converted to a missed
                // call first so it is not silently lost.
                let replaced = {
                    let mut pending_calls = state.pending_calls.lock().await;
                    let old = pending_calls.insert(
                        to_user_id.clone(),
                        PendingCall {
                            from_user_id: from_user_id.to_string(),
                            from_username: from_username.clone(),
                            is_video,
                            offer_payload: value
                                .get("payload")
                                .cloned()
                                .unwrap_or(json!({})),
                            created_at: std::time::Instant::now(),
                            call_id: call_id.clone(),
                        },
                    );
                    match old {
                        Some(pc) if pc.from_user_id != from_user_id => Some(pc),
                        _ => None,
                    }
                };
                if let Some(pc) = replaced {
                    store_missed_call(
                        state,
                        &to_user_id,
                        &pc.from_user_id,
                        &pc.from_username,
                        pc.is_video,
                    )
                    .await;
                }
                // v0.6.3 — SERVER-SIDE no-answer expiry. Before this,
                // a pending call only became a missed call if the
                // caller sent cancel/hangup or the callee connected
                // after 45s: if the caller's app died mid-wait (or
                // its cancel never arrived), the pending call sat in
                // memory forever and NO missed-call push was ever
                // sent — the callee saw nothing until they reopened
                // the app. This task owns the 45s bound: it removes
                // the pending call ONLY when it is still this exact
                // call (call_id match), so a callee connect, a
                // caller cancel, or a newer call replacing this one
                // all win the race and exactly one path converts it
                // to a missed call — never two.
                {
                    let expiry_state = state.clone();
                    let expiry_to_user_id = to_user_id.clone();
                    let expiry_call_id = call_id.clone();
                    tokio::spawn(async move {
                        tokio::time::sleep(std::time::Duration::from_secs(45)).await;
                        let expired = {
                            let mut pending_calls =
                                expiry_state.pending_calls.lock().await;
                            match pending_calls.get(&expiry_to_user_id) {
                                Some(pc) if pc.call_id == expiry_call_id => {
                                    pending_calls.remove(&expiry_to_user_id)
                                }
                                _ => None,
                            }
                        };
                        if let Some(pc) = expired {
                            store_missed_call(
                                &expiry_state,
                                &expiry_to_user_id,
                                &pc.from_user_id,
                                &pc.from_username,
                                pc.is_video,
                            )
                            .await;
                            tracing::info!(
                                user_id = %expiry_to_user_id,
                                call_id = %expiry_call_id,
                                "pending call expired (45s, no answer) — stored as missed call"
                            );
                        }
                    });
                }
                // Fetch the FCM token inside the lock, then DROP the
                // guard before the network call — the DB MutexGuard
                // must never be held across an FCM await.
                let fcm_token = {
                    let db = state.db.lock().await;
                    delivery::get_fcm_token(&db, &to_user_id)
                };
                // The LiveKit room rides the push too, so the
                // callee's app can ring (and answer) from the
                // push alone while its socket reconnects for
                // the held invite. The room name is not a
                // secret — joining still needs a server-minted
                // token, and the call key only ever travels
                // inside the encrypted invite.
                let room = value
                    .get("payload")
                    .and_then(|p| p.get("room"))
                    .and_then(|r| r.as_str())
                    .unwrap_or("")
                    .to_string();
                let data = vec![
                    ("type".to_string(), "call".to_string()),
                    ("from_user".to_string(), from_username.clone()),
                    ("is_video".to_string(), is_video.to_string()),
                    ("call_id".to_string(), call_id.clone()),
                    ("room".to_string(), room),
                    (
                        "chat_id".to_string(),
                        format!("live-{from_username}"),
                    ),
                ];
                delivery::try_send_fcm_push(
                    state,
                    fcm_token,
                    &to_user_id,
                    if is_video {
                        "Incoming video call"
                    } else {
                        "Incoming voice call"
                    },
                    &format!("{from_username} is calling…"),
                    &data,
                )
                .await;
                // The caller keeps waiting (its 45s timer bounds the
                // wait) — the callee's app wakes on the push and
                // connects to pick the offer up. `signal_offline`
                // (v0.4.2) is gone: it ended the call at once.
                reply_to(
                    state,
                    from_user_id,
                    from_device_id,
                    &json!({"type": "signal_ringing", "to": to_username}),
                )
                .await;
                tracing::info!(
                    to_user_id = %to_user_id,
                    is_video,
                    call_id = %call_id,
                    "stored pending call for offline peer (push-to-ring)"
                );
            }
        }
        _ => {
            reply_to(
                state,
                from_user_id,
                from_device_id,
                &json!({"type": "error", "message": "unknown frame type"}),
            )
            .await;
        }
    }
    Ok(())
}

/// Store a missed-call envelope + missed-call FCM push for a call
/// that never reached the callee (v0.6.0 push-to-ring). Shared by
/// the cancel/hangup path, the connect-expiry path and the
/// pending-call replace path, so a missed call is never silently
/// lost. The envelope shape is the contract with the v1.1.7 app:
/// base64(json {"from", "kind": "missed-call", "text", "is_video"}).
/// The caller username comes from the DB (never trust client
/// 'from'). The DB guard is dropped before the FCM await.
async fn store_missed_call(
    state: &AppState,
    to_user_id: &str,
    from_user_id: &str,
    caller_username: &str,
    is_video: bool,
) {
    let inner = json!({
        "from": caller_username,
        "kind": "missed-call",
        "text": if is_video { "Missed video call" } else { "Missed voice call" },
        "is_video": is_video,
    });
    let envelope = STANDARD.encode(inner.to_string());
    let missed_id = uuid::Uuid::new_v4().to_string();
    // Store the envelope and fetch the FCM token inside the lock,
    // then DROP the guard before the network call — the DB
    // MutexGuard must never be held across an FCM await.
    let fcm_token = {
        let db = state.db.lock().await;
        let _ = delivery::store_envelope_dedup(
            &db, &missed_id, to_user_id, from_user_id, &envelope,
        );
        delivery::get_fcm_token(&db, to_user_id)
    };
    let data = vec![
        ("type".to_string(), "missed_call".to_string()),
        ("from_user".to_string(), caller_username.to_string()),
        ("is_video".to_string(), is_video.to_string()),
        (
            "chat_id".to_string(),
            format!("live-{caller_username}"),
        ),
    ];
    delivery::try_send_fcm_push(
        state,
        fcm_token,
        to_user_id,
        "Tabut",
        if is_video {
            "Missed video call"
        } else {
            "Missed voice call"
        },
        &data,
    )
    .await;
}

/// A peer is treated as offline for delivery when no frame has been
/// received from it for this long. The client pings every 25s, so
/// 60s allows two missed beats plus margin before the server stops
/// trusting the socket. (The client itself force-reconnects after
/// 60s of silence, so the two sides agree on the threshold.)
const STALE_AFTER: std::time::Duration = std::time::Duration::from_secs(60);

/// Record that this socket is alive right now (any received frame
/// proves the socket is live — pings included). Multi-device
/// (v1.5.0): per (user, device). Also touches the device's
/// `last_seen_at`, throttled to at most once per 60s per device —
/// the DB lock is contended enough already, and frames arrive far
/// more often than that.
async fn mark_alive(state: &AppState, user_id: &str, device_id: &str) {
    {
        let mut last_ping = state.last_ping.lock().await;
        last_ping.insert(
            (user_id.to_string(), device_id.to_string()),
            std::time::Instant::now(),
        );
    }
    if device_id.is_empty() {
        return;
    }
    let now = chrono::Utc::now().timestamp();
    let db = state.db.lock().await;
    let _ = db::touch_device_seen_throttled(&db, device_id, now, 60);
}

/// Presence (v0.6.10): is this user online RIGHT NOW — a socket in
/// the peers map that has been heard from within STALE_AFTER.
/// Multi-device (v1.5.0): online when ANY of their sockets is live
/// and fresh. Same freshness rule as delivery, so the chat header
/// and the delivery path never disagree about a peer.
pub async fn is_peer_online(state: &AppState, user_id: &str) -> bool {
    let peers = state.peers.lock().await;
    let last_ping = state.last_ping.lock().await;
    peers
        .keys()
        .filter(|(u, _)| u == user_id)
        .any(|key| match last_ping.get(key) {
            Some(t) => t.elapsed() <= STALE_AFTER,
            None => false,
        })
}

/// Presence (v0.6.10): broadcast one user's online/offline change
/// to every connected socket, so an open chat header flips at once
/// instead of waiting for a poll. Best effort — a dead channel is
/// skipped, never an error. The frame shape is
/// {"type":"presence","from":"<user-id>","username":"<name>",
///  "online":bool,"last_seen_at":<unix>|null}.
async fn broadcast_presence(
    state: &AppState,
    user_id: &str,
    username: &str,
    online: bool,
    last_seen_at: Option<i64>,
) {
    let frame = json!({
        "type": "presence",
        "from": user_id,
        "username": username,
        "online": online,
        "last_seen_at": last_seen_at,
    })
    .to_string();
    let senders: Vec<mpsc::UnboundedSender<String>> = {
        let peers = state.peers.lock().await;
        peers.values().map(|(tx, _)| tx.clone()).collect()
    };
    for tx in senders {
        let _ = tx.send(frame.clone());
    }
}

/// Try a live delivery to ONE slot of one user. Returns true only
/// when the frame was accepted by a socket that has been heard
/// from recently. A slot whose last frame is older than
/// STALE_AFTER is treated as offline: its peers entry is removed
/// and false is returned so the caller takes the offline path
/// (stored envelope + immediate FCM for messages, pending call +
/// call FCM for offers).
///
/// Staleness is checked while the peers lock is held, so a
/// reconnect cannot register a fresh socket between the check and
/// the removal — the entry removed is the one just looked up, and
/// its heartbeat is cleared with it.
pub async fn send_to_live_slot(
    state: &AppState,
    to_user_id: &str,
    to_device_id: &str,
    frame: String,
) -> bool {
    let key = (to_user_id.to_string(), to_device_id.to_string());
    let mut peers = state.peers.lock().await;
    let (tx, conn_id) = match peers.get(&key) {
        Some((tx, conn_id)) => (tx.clone(), conn_id.clone()),
        None => return false,
    };
    let stale = {
        let last_ping = state.last_ping.lock().await;
        match last_ping.get(&key) {
            Some(t) => t.elapsed() > STALE_AFTER,
            // No heartbeat ever recorded — never trust the entry.
            None => true,
        }
    };
    if stale {
        peers.remove(&key);
        let mut last_ping = state.last_ping.lock().await;
        last_ping.remove(&key);
        tracing::info!(
            user_id = %to_user_id,
            device_id = %to_device_id,
            conn_id = %conn_id,
            "removing stale peer slot (no frame for 60s) — treating as offline"
        );
        return false;
    }
    tx.send(frame).is_ok()
}

/// Try a live delivery to the LEGACY slot of one user — the exact
/// 1.4.0 delivery path. All pre-1.5.0 call sites use this.
async fn send_to_live_peer(state: &AppState, to_user_id: &str, frame: String) -> bool {
    send_to_live_slot(state, to_user_id, LEGACY_DEVICE_ID, frame).await
}

/// Try a live delivery to EVERY live slot of one user (legacy +
/// all devices) — the fan-out used for receipts and group
/// messages. Returns how many sockets accepted the frame. A
/// slot that is stale is removed and does NOT count (its copy
/// is stored by the caller instead).
pub async fn send_to_all_live_slots(
    state: &AppState,
    to_user_id: &str,
    frame: String,
) -> usize {
    let keys: Vec<(String, String)> = {
        let peers = state.peers.lock().await;
        peers
            .keys()
            .filter(|(u, _)| u == to_user_id)
            .cloned()
            .collect()
    };
    let mut delivered = 0;
    for (_, device_id) in keys {
        if send_to_live_slot(state, to_user_id, &device_id, frame.clone()).await {
            delivered += 1;
        }
    }
    delivered
}

/// Deliver ONE group envelope to one member (v1.5.0, used by the
/// group fan-out in handlers.rs). The frame is the same for every
/// slot; the envelope is server-built plaintext, so every device
/// can read it. Each slot is tried live on its own: a slot that
/// is not live gets a stored copy instead — the legacy table for
/// the legacy slot (exactly 1.4.0), the per-device table for each
/// approved device. A member with no devices behaves exactly like
/// 1.4.0: one live attempt + legacy store if offline. The delivery
/// is slightly more reliable than 1.4.0's raw `tx.send`: a
/// dead/stale legacy socket now gets a stored copy instead of the
/// message vanishing (see MIGRATION.md).
pub async fn deliver_group_envelope(
    state: &AppState,
    member_id: &str,
    from_user_id: &str,
    envelope_id: &str,
    envelope: &str,
    frame: String,
) {
    // Slots to try: the legacy slot, then each approved device.
    // (Listing devices first also covers the "no devices" member:
    // the list is empty and only the legacy slot is tried.)
    let mut slots: Vec<String> = vec![LEGACY_DEVICE_ID.to_string()];
    {
        let db = state.db.lock().await;
        match db::list_approved_devices(&db, member_id) {
            Ok(devices) => {
                for d in devices {
                    slots.push(d.device_id);
                }
            }
            Err(e) => {
                // Never fail the whole fan-out on a device lookup:
                // fall back to the legacy slot alone (1.4.0).
                tracing::error!(error = %e, "failed to list devices for group delivery");
            }
        }
    }
    for device_id in slots {
        let live = send_to_live_slot(state, member_id, &device_id, frame.clone()).await;
        if live {
            continue;
        }
        let db = state.db.lock().await;
        if device_id.is_empty() {
            if let Err(e) = db::store_envelope(&db, envelope_id, member_id, from_user_id, envelope)
            {
                tracing::error!(error = %e, "failed to store group envelope (legacy)");
            }
        } else if let Err(e) = db::store_device_envelope(
            &db,
            envelope_id,
            member_id,
            &device_id,
            from_user_id,
            envelope,
            false,
        ) {
            tracing::error!(error = %e, device_id = %device_id, "failed to store group envelope (device)");
        }
    }
}

/// Send a small server frame back to one connected socket (best
/// effort) — a reply to a specific (user, device).
pub async fn reply_to(state: &AppState, user_id: &str, device_id: &str, frame: &Value) {
    let peers = state.peers.lock().await;
    if let Some((tx, _)) = peers.get(&(user_id.to_string(), device_id.to_string())) {
        let _ = tx.send(frame.to_string());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        db::Device,
        fcm::FcmClient,
        ratelimit::RateLimiter,
        state::{Config, LEGACY_DEVICE_ID},
    };
    use std::{path::PathBuf, sync::Arc};
    use tokio::sync::Mutex;

    fn test_state() -> AppState {
        let conn = db::init_db(":memory:").expect("in-memory db");
        db::ensure_device_tables(&conn).expect("device tables");
        AppState {
            db: Arc::new(Mutex::new(conn)),
            config: Arc::new(Config {
                port: 3000,
                database_path: ":memory:".to_string(),
                media_dir: PathBuf::from("/tmp"),
                token_secret: "test-secret".to_string(),
                livekit_api_key: None,
                livekit_api_secret: None,
                livekit_url: None,
            }),
            limiter: Arc::new(RateLimiter::new()),
            peers: Arc::new(Mutex::new(HashMap::new())),
            last_ping: Arc::new(Mutex::new(HashMap::new())),
            media_dir: PathBuf::from("/tmp"),
            fcm: Arc::new(FcmClient::new()),
            pending_calls: Arc::new(Mutex::new(HashMap::new())),
            share_app_viewers: Arc::new(Mutex::new(HashMap::new())),
            relay_rooms: Arc::new(Mutex::new(HashMap::new())),
            last_message_push: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    async fn seed_users(state: &AppState) {
        let db = state.db.lock().await;
        for (id, username) in [("alice-id", "alice"), ("bob-id", "bob")] {
            db::create_user(
                &db,
                &db::User {
                    id: id.to_string(),
                    username: username.to_string(),
                    password_hash: "x".to_string(),
                    dob_hash: None,
                    public_key: String::new(),
                    recovery_phrase_hash: String::new(),
                    display_name: None,
                    avatar_path: None,
                },
            )
            .unwrap();
        }
        // bob's web device, approved; alice's web device, approved.
        for (device_id, user_id) in [("web-1", "bob-id"), ("web-a", "alice-id")] {
            db::create_device(
                &db,
                &Device {
                    device_id: device_id.to_string(),
                    user_id: user_id.to_string(),
                    name: Some("Tabut Web".to_string()),
                    platform: Some("web".to_string()),
                    public_key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".to_string(),
                    approved: false,
                    created_at: 1_700_000_000,
                    last_seen_at: None,
                },
            )
            .unwrap();
            db::approve_device(&db, device_id).unwrap();
        }
    }

    /// Register a fake live socket for (user, device) and return
    /// its receiving end. The heartbeat is fresh, so delivery
    /// treats the slot as live.
    async fn add_slot(
        state: &AppState,
        user: &str,
        device: &str,
    ) -> mpsc::UnboundedReceiver<String> {
        let (tx, rx) = mpsc::unbounded_channel();
        state.peers.lock().await.insert(
            (user.to_string(), device.to_string()),
            (tx, format!("conn-{user}-{device}")),
        );
        state.last_ping.lock().await.insert(
            (user.to_string(), device.to_string()),
            std::time::Instant::now(),
        );
        rx
    }

    fn frame_of(text: &str) -> Value {
        serde_json::from_str(text).expect("frame parses")
    }

    #[tokio::test]
    async fn legacy_send_goes_to_legacy_slot_only() {
        let state = test_state();
        seed_users(&state).await;
        let mut alice_rx = add_slot(&state, "alice-id", LEGACY_DEVICE_ID).await;
        let mut bob_legacy_rx = add_slot(&state, "bob-id", LEGACY_DEVICE_ID).await;
        let mut bob_web_rx = add_slot(&state, "bob-id", "web-1").await;

        handle_frame(
            &state,
            "alice-id",
            LEGACY_DEVICE_ID,
            r#"{"type":"send","to":"bob","envelope":"AAAA","id":"m-1"}"#,
        )
        .await
        .unwrap();

        // Sender hears "sent".
        assert_eq!(
            frame_of(&alice_rx.try_recv().unwrap())["type"],
            json!("sent")
        );
        // Only the legacy slot receives the message.
        let got = frame_of(&bob_legacy_rx.try_recv().unwrap());
        assert_eq!(got["type"], json!("message"));
        assert_eq!(got["id"], json!("m-1"));
        assert!(bob_web_rx.try_recv().is_err());
        // Store-first: the legacy table holds the copy until ack.
        let db = state.db.lock().await;
        assert!(db::envelope_exists(&db, "m-1"));
        assert!(db::take_device_pending_envelopes(&db, "web-1")
            .unwrap()
            .is_empty());
    }

    #[tokio::test]
    async fn device_send_goes_to_only_that_device() {
        let state = test_state();
        seed_users(&state).await;
        let mut alice_rx = add_slot(&state, "alice-id", LEGACY_DEVICE_ID).await;
        let mut bob_legacy_rx = add_slot(&state, "bob-id", LEGACY_DEVICE_ID).await;
        let mut bob_web_rx = add_slot(&state, "bob-id", "web-1").await;

        handle_frame(
            &state,
            "alice-id",
            LEGACY_DEVICE_ID,
            r#"{"type":"send","to":"bob","to_device":"web-1","envelope":"BBBB","id":"m-2"}"#,
        )
        .await
        .unwrap();

        assert_eq!(
            frame_of(&alice_rx.try_recv().unwrap())["type"],
            json!("sent")
        );
        assert!(bob_legacy_rx.try_recv().is_err());
        let got = frame_of(&bob_web_rx.try_recv().unwrap());
        assert_eq!(got["type"], json!("message"));
        assert_eq!(got["id"], json!("m-2"));
        assert!(got.get("sync").is_none());
        // Stored ONLY in the per-device table.
        let db = state.db.lock().await;
        assert!(!db::envelope_exists(&db, "m-2"));
        assert_eq!(
            db::take_device_pending_envelopes(&db, "web-1")
                .unwrap()
                .len(),
            1
        );
    }

    #[tokio::test]
    async fn sync_send_carries_sync_flag_and_stores_it() {
        let state = test_state();
        seed_users(&state).await;
        let mut alice_web_rx = add_slot(&state, "alice-id", "web-a").await;

        handle_frame(
            &state,
            "alice-id",
            LEGACY_DEVICE_ID,
            r#"{"type":"send","to":"alice","to_device":"web-a","envelope":"CCCC","sync":true,"id":"sync-1"}"#,
        )
        .await
        .unwrap();

        let got = frame_of(&alice_web_rx.try_recv().unwrap());
        assert_eq!(got["type"], json!("message"));
        assert_eq!(got["sync"], json!(true));
        let db = state.db.lock().await;
        let rows = db::take_device_pending_envelopes(&db, "web-a").unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].0, "sync-1");
        assert!(rows[0].3); // sync flag survives storage
    }

    #[tokio::test]
    async fn device_send_to_unknown_or_unapproved_device_fails() {
        let state = test_state();
        seed_users(&state).await;
        // Unknown device.
        let err = handle_frame(
            &state,
            "alice-id",
            LEGACY_DEVICE_ID,
            r#"{"type":"send","to":"bob","to_device":"nope-1","envelope":"DDDD","id":"m-3"}"#,
        )
        .await
        .unwrap_err();
        assert_eq!(err.status, 404);
        // Unapproved device: register one for bob without approving.
        {
            let db = state.db.lock().await;
            db::create_device(
                &db,
                &Device {
                    device_id: "web-pending".to_string(),
                    user_id: "bob-id".to_string(),
                    name: None,
                    platform: Some("web".to_string()),
                    public_key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".to_string(),
                    approved: false,
                    created_at: 1,
                    last_seen_at: None,
                },
            )
            .unwrap();
        }
        let err = handle_frame(
            &state,
            "alice-id",
            LEGACY_DEVICE_ID,
            r#"{"type":"send","to":"bob","to_device":"web-pending","envelope":"DDDD","id":"m-4"}"#,
        )
        .await
        .unwrap_err();
        assert_eq!(err.status, 404);
        // And a device that belongs to someone else.
        let err = handle_frame(
            &state,
            "alice-id",
            LEGACY_DEVICE_ID,
            r#"{"type":"send","to":"bob","to_device":"web-a","envelope":"DDDD","id":"m-5"}"#,
        )
        .await
        .unwrap_err();
        assert_eq!(err.status, 404);
    }

    #[tokio::test]
    async fn device_send_offline_is_queued_and_stored() {
        let state = test_state();
        seed_users(&state).await;
        let mut alice_rx = add_slot(&state, "alice-id", LEGACY_DEVICE_ID).await;
        // bob's web device is NOT connected — no FCM exists for a
        // device, so the answer is "queued" and the copy waits.
        handle_frame(
            &state,
            "alice-id",
            LEGACY_DEVICE_ID,
            r#"{"type":"send","to":"bob","to_device":"web-1","envelope":"EEEE","id":"m-6"}"#,
        )
        .await
        .unwrap();
        assert_eq!(
            frame_of(&alice_rx.try_recv().unwrap())["type"],
            json!("queued")
        );
        let db = state.db.lock().await;
        assert_eq!(
            db::take_device_pending_envelopes(&db, "web-1")
                .unwrap()
                .len(),
            1
        );
    }

    #[tokio::test]
    async fn ack_is_scoped_per_slot() {
        let state = test_state();
        seed_users(&state).await;
        // Same envelope id stored for both of bob's slots, as a
        // group fan-out does.
        {
            let db = state.db.lock().await;
            db::store_envelope(&db, "ack-1", "bob-id", "alice-id", "AAAA").unwrap();
            db::store_device_envelope(&db, "ack-1", "bob-id", "web-1", "alice-id", "AAAA", false)
                .unwrap();
        }
        // Ack from the legacy slot deletes only the legacy row.
        handle_frame(&state, "bob-id", LEGACY_DEVICE_ID, r#"{"type":"ack","id":"ack-1"}"#)
            .await
            .unwrap();
        {
            let db = state.db.lock().await;
            assert!(!db::envelope_exists(&db, "ack-1"));
            assert!(db::device_envelope_exists(&db, "ack-1", "web-1"));
        }
        // Ack from the device deletes only the device row.
        handle_frame(&state, "bob-id", "web-1", r#"{"type":"ack","id":"ack-1"}"#)
            .await
            .unwrap();
        {
            let db = state.db.lock().await;
            assert!(!db::device_envelope_exists(&db, "ack-1", "web-1"));
        }
    }

    #[tokio::test]
    async fn group_fanout_live_legacy_stores_for_offline_device() {
        let state = test_state();
        seed_users(&state).await;
        let mut bob_legacy_rx = add_slot(&state, "bob-id", LEGACY_DEVICE_ID).await;
        // bob's web device is offline.
        let frame = json!({
            "type": "message", "from": "alice-id",
            "envelope": "AAAA", "id": "env-g1",
        })
        .to_string();
        deliver_group_envelope(&state, "bob-id", "alice-id", "env-g1", "AAAA", frame).await;
        // Legacy slot got the frame live.
        assert_eq!(
            frame_of(&bob_legacy_rx.try_recv().unwrap())["id"],
            json!("env-g1")
        );
        // The offline device still gets its stored copy.
        let db = state.db.lock().await;
        assert!(!db::envelope_exists(&db, "env-g1"));
        assert_eq!(
            db::take_device_pending_envelopes(&db, "web-1")
                .unwrap()
                .len(),
            1
        );
    }

    #[tokio::test]
    async fn group_fanout_offline_stores_for_every_slot() {
        let state = test_state();
        seed_users(&state).await;
        // Nobody connected.
        let frame = json!({
            "type": "message", "from": "alice-id",
            "envelope": "AAAA", "id": "env-g2",
        })
        .to_string();
        deliver_group_envelope(&state, "bob-id", "alice-id", "env-g2", "AAAA", frame).await;
        let db = state.db.lock().await;
        assert!(db::envelope_exists(&db, "env-g2"));
        assert_eq!(
            db::take_device_pending_envelopes(&db, "web-1")
                .unwrap()
                .len(),
            1
        );
    }

    #[tokio::test]
    async fn receipt_fans_out_to_all_slots_of_sender() {
        let state = test_state();
        seed_users(&state).await;
        let mut alice_legacy_rx = add_slot(&state, "alice-id", LEGACY_DEVICE_ID).await;
        let mut alice_web_rx = add_slot(&state, "alice-id", "web-a").await;
        handle_frame(
            &state,
            "bob-id",
            LEGACY_DEVICE_ID,
            r#"{"type":"delivered","to":"alice","id":"m-9"}"#,
        )
        .await
        .unwrap();
        for rx in [&mut alice_legacy_rx, &mut alice_web_rx] {
            let got = frame_of(&rx.try_recv().unwrap());
            assert_eq!(got["type"], json!("delivered"));
            assert_eq!(got["id"], json!("m-9"));
            assert_eq!(got["by"], json!("bob"));
        }
    }

    #[tokio::test]
    async fn ping_is_answered_on_the_same_slot() {
        let state = test_state();
        seed_users(&state).await;
        let mut alice_web_rx = add_slot(&state, "alice-id", "web-a").await;
        let mut alice_legacy_rx = add_slot(&state, "alice-id", LEGACY_DEVICE_ID).await;
        handle_frame(&state, "alice-id", "web-a", r#"{"type":"ping"}"#)
            .await
            .unwrap();
        assert_eq!(
            frame_of(&alice_web_rx.try_recv().unwrap())["type"],
            json!("pong")
        );
        // The pong goes back to the socket that pinged, not the
        // legacy slot.
        assert!(alice_legacy_rx.try_recv().is_err());
    }
}
