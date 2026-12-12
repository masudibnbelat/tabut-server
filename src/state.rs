//! Shared server state: configuration (from env) and the `AppState`
//! every handler receives (database, rate limiter, online peers).

use crate::{fcm::FcmClient, ratelimit::RateLimiter, relay::RelayRoom};
use std::{collections::HashMap, path::PathBuf, sync::Arc};
use tokio::sync::{mpsc, Mutex};

/// Multi-device (v1.5.0): a live socket is keyed by (user_id,
/// device_id). `LEGACY_DEVICE_ID` ("") is the slot a client gets
/// when it connects WITHOUT `?device_id=` — the exact 1.4.0
/// behaviour: one socket per user, replaced on reconnect. A device
/// connect replaces ONLY that device's socket, never the legacy
/// slot or another device's.
pub type PeerKey = (String, String);
pub const LEGACY_DEVICE_ID: &str = "";

#[derive(Debug, Clone)]
pub struct Config {
    pub port: u16,
    pub database_path: String,
    pub media_dir: PathBuf,
    pub token_secret: String,
    /// Self-hosted LiveKit server for 1-1 audio/video calls (v1.3.1).
    /// `None` when unset — /calls/token then returns 503 rather than
    /// minting a token for a LiveKit server that does not exist.
    /// Screen/camera share never reads these; it stays on this
    /// server's own relay (relay.rs).
    pub livekit_api_key: Option<String>,
    pub livekit_api_secret: Option<String>,
    pub livekit_url: Option<String>,
}

impl Config {
    pub fn from_env() -> Self {
        let port = std::env::var("PORT")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(3000);
        let database_path =
            std::env::var("DATABASE_PATH").unwrap_or_else(|_| "data/tabut.db".to_string());
        let media_dir = PathBuf::from(
            std::env::var("MEDIA_DIR").unwrap_or_else(|_| "data/media".to_string()),
        );
        // A missing TOKEN_SECRET must never silently become a fixed
        // default — that would let anyone forge tokens. Generate an
        // ephemeral one and warn loudly; set a real secret in production.
        let token_secret = match std::env::var("TOKEN_SECRET") {
            Ok(s) if !s.trim().is_empty() => s,
            _ => {
                tracing::warn!(
                    "TOKEN_SECRET is not set — using a random secret that changes on every restart. \
                     All tokens will stop working after a restart. Set TOKEN_SECRET in production!"
                );
                use rand::RngCore;
                let mut bytes = [0u8; 32];
                rand::thread_rng().fill_bytes(&mut bytes);
                bytes.iter().map(|b| format!("{b:02x}")).collect()
            }
        };
        let non_empty = |key: &str| {
            std::env::var(key)
                .ok()
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
        };
        let livekit_api_key = non_empty("LIVEKIT_API_KEY");
        let livekit_api_secret = non_empty("LIVEKIT_API_SECRET");
        let livekit_url = non_empty("LIVEKIT_URL");
        if livekit_api_key.is_none() || livekit_api_secret.is_none() || livekit_url.is_none() {
            tracing::warn!(
                "LIVEKIT_API_KEY / LIVEKIT_API_SECRET / LIVEKIT_URL not fully set — \
                 /calls/token will return 503 and the app's audio/video call \
                 buttons will fail until all three are set to your self-hosted \
                 LiveKit server's values. Screen/camera share is unaffected \
                 (it never uses LiveKit)."
            );
        }
        Self {
            port,
            database_path,
            media_dir,
            token_secret,
            livekit_api_key,
            livekit_api_secret,
            livekit_url,
        }
    }
}

#[derive(Clone)]
pub struct AppState {
    pub db: Arc<Mutex<rusqlite::Connection>>,
    pub config: Arc<Config>,
    pub limiter: Arc<RateLimiter>,
    /// Online users (v1.5.0: keyed by (user_id, device_id) — see
    /// `PeerKey`): (user_id, device_id) -> (channel that feeds
    /// their WebSocket, connection id). The connection id is what
    /// makes unregister safe: an OLD socket closing must not remove
    /// the entry of a NEW socket for the same user+device (v1.1.26
    /// — that race made the peer look offline, so calls/messages
    /// were not delivered live). Unregister only removes the entry
    /// when its connection id still matches this socket. The
    /// legacy slot (device_id "") behaves exactly like 1.4.0: one
    /// socket per user, replaced on reconnect.
    pub peers: Arc<Mutex<HashMap<PeerKey, (mpsc::UnboundedSender<String>, String)>>>,
    /// Last-seen heartbeat per socket (v0.6.0 presence, v1.5.0
    /// per-device): (user_id, device_id) -> Instant of the last
    /// frame received on that socket (any frame, pings included).
    /// A socket with no frame for ~60s is treated as offline for
    /// delivery even though its channel may still sit in `peers`
    /// — mobile NATs silently drop idle sockets, and the channel
    /// accepts frames into the void. Set on connect, updated on
    /// every received frame, cleared on unregister (only when this
    /// socket still owned the peers entry) and when a delivery-time
    /// check finds the socket stale.
    pub last_ping: Arc<Mutex<HashMap<PeerKey, std::time::Instant>>>,
    pub media_dir: PathBuf,
    /// FCM HTTP v1 client (v0.3.0): one reqwest client + an in-memory
    /// OAuth2 access-token cache. Never holds the DB lock — see
    /// delivery::try_send_fcm_push.
    pub fcm: Arc<FcmClient>,
    /// Pending call offers for offline callees (v0.6.0 push-to-ring):
    /// callee user id -> the waiting offer. In-memory only — a
    /// restart drops them, and the caller's 30s timer bounds the
    /// wait. On connect the stored offer is forwarded as a live
    /// signal frame; on expiry (or cancel/hangup) it becomes a
    /// missed call instead of vanishing silently.
    pub pending_calls: Arc<Mutex<HashMap<String, PendingCall>>>,
    /// App share viewers (v0.6.6): room_id -> viewer user ids, as
    /// recorded by POST /share/join. The host's Stop (revoke) and a
    /// dead host socket must END the viewers' screens — the old
    /// code only deleted the session row, so a viewer whose
    /// share-bye signal was lost (or whose host was swiped away)
    /// sat on a frozen last frame forever. notify_share_ended
    /// (share.rs) pushes a share-bye to every id here; the relay
    /// room itself is closed separately (relay::close_room), which
    /// is what ends browser viewers too. In-memory only: a restart
    /// drops it, and the viewers' own disconnect watchdogs are the
    /// fallback then.
    pub share_app_viewers: Arc<Mutex<HashMap<String, Vec<String>>>>,
    /// Live share relay rooms (v1.3.0): share room_id -> the
    /// host / app viewer / web viewer connections currently
    /// relaying encrypted frames through this server (relay.rs).
    /// In-memory only — a restart ends every live share, and the
    /// clients see their relay socket close. The durable session
    /// (who may join, password hash) stays in `share_sessions`;
    /// this map only holds the live sockets.
    pub relay_rooms: Arc<Mutex<HashMap<String, RelayRoom>>>,
    /// Last FCM message-push per recipient user id (v1.5.11).
    /// A modern send is one envelope copy PER DEVICE, so an
    /// offline recipient would otherwise get one push per copy
    /// of the same message. The first copy pushes; copies (or
    /// further messages) inside a few seconds skip — the first
    /// push already woke the phone and its sync collects all.
    pub last_message_push: Arc<Mutex<HashMap<String, std::time::Instant>>>,
}

/// A call offer waiting for an offline callee (v0.6.0 push-to-ring).
/// The offer is held for at most 30s while FCM wakes the callee's
/// app; the callee picks it up on connect as a live signal frame.
#[derive(Clone)]
pub struct PendingCall {
    pub from_user_id: String,
    pub from_username: String,
    pub is_video: bool,
    /// The original signal payload JSON (SDP offer + kind).
    pub offer_payload: serde_json::Value,
    pub created_at: std::time::Instant,
    /// UUID v4 — the app matches the FCM `call` push to the offer
    /// it picks up on connect.
    pub call_id: String,
}
