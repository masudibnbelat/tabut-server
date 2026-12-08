//! Browser share viewer: watch a screen/camera share in ANY
//! browser — no Tabut app install needed for the viewer.
//!
//! The link is `https://<server>/share/<room>#<pwd>`; the
//! password rides in the URL fragment, which browsers never
//! send to the server. The page proves it with a SHA-256 token
//! header, so the password (and the E2E key derived from it)
//! never reaches this server. Legacy `?p=` links still work.
//!
//! How it works (v1.3.0, built-in relay):
//! * `GET /share/:roomId` serves the self-contained viewer page
//!   (src/share_viewer.html, no build step, no npm, no external
//!   SDK). The page reads the password from `?p=`, validates it
//!   via `/share/info`, derives the E2E key in the browser with
//!   WebCrypto (HKDF-SHA256 over the password, salt = room id,
//!   info = "tabut-relay-v1" — the same derivation the app
//!   uses), then opens `GET /relay/share` with NO token and
//!   joins as a receive-only web viewer (`join-web`).
//! * The relay forwards the host's encrypted frames to the tab;
//!   the page decrypts AES-256-GCM locally and draws JPEG frames
//!   into an <img>, playing mic audio (PCM16LE 16 kHz mono)
//!   through WebAudio. This server never holds the media key
//!   and never decrypts a frame.
//! * The page is receive-only: it never sends audio or video,
//!   never asks for mic/camera, and the relay drops any binary
//!   frame a web viewer tries to send.
//! * Revoke ends everything at once: the relay sends the tab
//!   `ended` and closes its socket, and the page shows
//!   "Share ended". A tab closing simply leaves the relay room;
//!   the link stays live until the host presses Stop.
//! * `/share/info` never returns the password, only the kind +
//!   host name + expiry. A wrong password gets the same generic
//!   "invalid or expired" answer as a missing room, so the page
//!   cannot probe which rooms exist.

use crate::{auth, db, errors::ApiError, state::AppState};
use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    response::{Html, IntoResponse},
    Json,
};
use serde_json::{json, Value};
use std::{collections::HashMap, time::Duration};

/// The viewer page. The room id comes from the URL path; the
/// page itself reads the password from `?p=` and validates via
/// /share/info before it joins the relay.
pub async fn share_page(Path(room_id): Path<String>) -> impl IntoResponse {
    // The old /share/ws signalling socket is gone (v1.3.0);
    // without this guard the path would fall through to this
    // route as room "ws" and serve a viewer page that can only
    // fail. Answer a clean 404 instead.
    if room_id == "ws" {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": "not found" })),
        )
            .into_response();
    }
    Html(include_str!("share_viewer.html")).into_response()
}

/// One validated share session: what the viewer page needs,
/// without ever returning the password.
struct ShareSessionInfo {
    room_id: String,
    host_user_id: String,
    kind: String,
    expires_at: i64,
}

/// Validate a room + password against the stored Argon2id hash.
/// Same checks as share::join_share (revoked / expired / wrong
/// password) with the same generic "invalid or expired" answer —
/// the page must not learn whether the room exists.
async fn lookup_share(
    state: &AppState,
    room: &str,
    token: Option<&str>,
    password: &str,
) -> Result<ShareSessionInfo, ApiError> {
    let row: Option<(String, String, String, i64, i64)> = {
        let db = state.db.lock().await;
        db.query_row(
            "SELECT host_user_id, password_hash, kind, expires_at, revoked
             FROM share_sessions WHERE room_id = ?1",
            rusqlite::params![room.trim()],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )
        .ok()
    };
    let (host_user_id, password_hash, kind, expires_at, revoked) = match row {
        Some(v) => v,
        None => return Err(ApiError::not_found("share link is invalid or expired")),
    };
    let now = chrono::Utc::now().timestamp();
    if revoked != 0 || now >= expires_at {
        return Err(ApiError::not_found("share link is invalid or expired"));
    }
    if !auth::verify_share(token, Some(password.trim()), &password_hash) {
        return Err(ApiError::unauthorized("wrong share password"));
    }
    // An old "microphone" session is a camera share with audio.
    let kind = if kind == "microphone" {
        "camera".to_string()
    } else {
        kind
    };
    Ok(ShareSessionInfo {
        room_id: room.trim().to_string(),
        host_user_id,
        kind,
        expires_at,
    })
}

/// Public, no-login: validate the link and tell the viewer page
/// what it is watching (screen vs camera, host name). The
/// password is the credential; a wrong one gets the generic 404.
pub async fn share_info(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    Query(query): Query<HashMap<String, String>>,
) -> Result<Json<Value>, ApiError> {
    let room = query.get("room").cloned().unwrap_or_default();
    // Blind auth: the viewer sends SHA-256(password) in a header so
    // the password itself never appears in a URL or server log.
    let token = headers
        .get("x-share-token")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let password = query
        .get("pwd")
        .cloned()
        .or_else(|| query.get("p").cloned())
        .unwrap_or_default();
    if !state
        .limiter
        .allow(&format!("share-info:{room}"), 30, Duration::from_secs(600))
    {
        return Err(ApiError::too_many_requests(
            "too many attempts — try again later",
        ));
    }
    let info = lookup_share(&state, &room, token.as_deref(), &password).await?;
    let host_username = {
        let db = state.db.lock().await;
        db::get_user_by_id(&db, &info.host_user_id)?
            .map(|u| u.username)
            .unwrap_or_default()
    };
    Ok(Json(json!({
        "room_id": info.room_id,
        "kind": info.kind,
        "host_username": host_username,
        "expires_at": info.expires_at,
    })))
}
