//! LiveKit call-token minting (v1.3.1).
//!
//! Tabut's WebSocket `signal` frames (see ws.rs) already carry the
//! `livekit-invite` / `livekit-accept` / `livekit-decline` /
//! `livekit-ended` / `livekit-busy` ring setup between the two
//! phones — this module only mints the short-lived LiveKit access
//! token each side needs to join the actual audio/video room.
//!
//! This is the self-hosted LiveKit story that fits the zero-cost
//! rule (README.md): point `LIVEKIT_URL` at your own `livekit-server`
//! (Docker/binary, free, open source) and set the matching
//! `LIVEKIT_API_KEY` / `LIVEKIT_API_SECRET` from that server's own
//! keys file — nothing is sent to LiveKit Cloud and no per-minute
//! bill is possible. Screen/camera share is unrelated and keeps
//! using this server's own relay (relay.rs) — never LiveKit.
//!
//! The JWT is hand-rolled (HS256), matching this codebase's existing
//! "no JWT crate" HMAC-token style (auth.rs) instead of adding a new
//! dependency just for this.

use crate::{db, errors::ApiError, handlers::require_auth, state::AppState};
use axum::{
    extract::{Query, State},
    http::{HeaderMap, StatusCode},
    Json,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use hmac::{Hmac, Mac};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::Sha256;
use std::collections::HashMap;

type HmacSha256 = Hmac<Sha256>;

/// Request body — the app sends several aliases for the same values
/// (see app `ApiClient.liveKitToken`) so every field here is optional
/// and the handler falls back sensibly. Only `room` (or `room_name`)
/// is required.
/// `participant` / `identity` / `display_name` / `username` / `is_video`
/// / `video` / `kind` are accepted (never read) only so the request
/// body round-trips without a 400 from `serde`'s strict-by-default
/// deserialization — the handler always derives identity, display
/// name and call kind from the authenticated account and `room`
/// alone, never from client-supplied fields, so one user can't mint a
/// token that impersonates another.
#[derive(Deserialize, Default)]
#[allow(dead_code)]
pub struct CallTokenReq {
    pub room: Option<String>,
    pub room_name: Option<String>,
    pub participant: Option<String>,
    pub identity: Option<String>,
    pub display_name: Option<String>,
    pub username: Option<String>,
    pub is_video: Option<bool>,
    pub video: Option<bool>,
    pub kind: Option<String>,
}

fn base64url_json(value: &Value) -> String {
    URL_SAFE_NO_PAD.encode(serde_json::to_vec(value).unwrap_or_default())
}

/// Hand-rolled LiveKit access token: a standard HS256 JWT with the
/// `video` grant LiveKit's server SDKs expect. See
/// https://docs.livekit.io/home/get-started/authentication/ for the
/// claim shapes this mirrors.
fn mint_livekit_token(
    api_key: &str,
    api_secret: &str,
    identity: &str,
    display_name: &str,
    room: &str,
) -> Result<String, ApiError> {
    let now = chrono::Utc::now().timestamp();
    let header = json!({ "alg": "HS256", "typ": "JWT" });
    let claims = json!({
        "iss": api_key,
        "sub": identity,
        "jti": identity,
        "name": display_name,
        "nbf": now - 10,
        "exp": now + 6 * 3600,
        "video": {
            "room": room,
            "roomJoin": true,
            "canPublish": true,
            "canSubscribe": true,
            "canPublishData": true,
        },
    });
    let signing_input = format!("{}.{}", base64url_json(&header), base64url_json(&claims));
    let mut mac = HmacSha256::new_from_slice(api_secret.as_bytes())
        .map_err(|_| ApiError::internal("could not sign LiveKit token"))?;
    mac.update(signing_input.as_bytes());
    let signature = URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes());
    Ok(format!("{signing_input}.{signature}"))
}

/// `POST /calls/token` — mint a LiveKit token for the authenticated
/// user to join `room`. Identity and display name always come from
/// the caller's own authenticated account (never trusted from the
/// request body) so one user can never mint a token that impersonates
/// another in LiveKit's room presence.
pub async fn call_token(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    Json(req): Json<CallTokenReq>,
) -> Result<Json<Value>, ApiError> {
    let user_id = require_auth(&state, &headers, &query)?;

    let (api_key, api_secret, url) = match (
        state.config.livekit_api_key.as_deref(),
        state.config.livekit_api_secret.as_deref(),
        state.config.livekit_url.as_deref(),
    ) {
        (Some(k), Some(s), Some(u)) if !k.is_empty() && !s.is_empty() && !u.is_empty() => {
            (k, s, u)
        }
        _ => {
            return Err(ApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "calls are not configured on this server — set LIVEKIT_API_KEY, \
                 LIVEKIT_API_SECRET and LIVEKIT_URL (your self-hosted LiveKit \
                 server, never LiveKit Cloud) and restart",
            ))
        }
    };

    let db = state.db.lock().await;
    let user = db::get_user_by_id(&db, &user_id)?
        .ok_or_else(|| ApiError::unauthorized("unknown user — log in again"))?;
    drop(db);

    let room = req
        .room
        .filter(|s| !s.trim().is_empty())
        .or(req.room_name.filter(|s| !s.trim().is_empty()))
        .ok_or_else(|| ApiError::bad_request("room (or room_name) is required"))?;
    let room = room.trim();
    if room.chars().count() > 128 || room.is_empty() {
        return Err(ApiError::bad_request("room must be 1..=128 characters"));
    }

    let identity = user.username.clone();
    let display_name = user
        .display_name
        .clone()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| user.username.clone());

    let token = mint_livekit_token(api_key, api_secret, &identity, &display_name, room)?;

    Ok(Json(json!({
        "token": token,
        "url": url,
        "room": room,
        "identity": identity,
    })))
}
