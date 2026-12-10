//! Multi-device registry (v1.5.0) — Signal-style per-device keys.
//!
//! A second device (the web client) is NOT the phone's identity
//! wearing a different hat: it generates its OWN X25519 identity
//! keypair + prekeys, registers here, and only becomes usable once
//! the phone approves it. A sender then encrypts once per device
//! (see MULTIDEVICE.md). The server is still only a directory +
//! postman: it stores public keys and opaque envelopes, never does
//! crypto, never decrypts anything.
//!
//! Linking flow (the QR code IS the device_id):
//!   1. Web generates a device_id + identity keypair, calls
//!      POST /devices/register (approved=false).
//!   2. Web shows the QR `tabut://link-device/<device_id>?name=...`
//!      — the phone's LinkedDevicesStore.parse() accepts exactly
//!      `[A-Za-z0-9_-]{4,64}`, so device ids must match that.
//!   3. Phone scans and calls POST /devices/:id/approve.
//!   4. Web polls GET /devices until approved=true, uploads
//!      prekeys (POST /devices/:id/prekeys), then connects
//!      /ws?token=...&device_id=<id>.
//!
//! Endpoints (wired in main.rs):
//!   POST   /devices/register          register my device (authed)
//!   GET    /devices                   list my devices (authed)
//!   DELETE /devices/:device_id        unlink my device (authed)
//!   POST   /devices/:device_id/approve  approve my device (authed,
//!                                      called by the phone)
//!   POST   /devices/:device_id/prekeys  upload device prekeys
//!                                      (authed, mirrors /prekeys)
//!   GET    /devices/:device_id/prekeys  fetch a device's bundle
//!                                      and consume one OPK (authed,
//!                                      mirrors /prekeys/:username)
//!   GET    /users/:username/devices   approved devices of a user
//!                                      (public, rate-limited —
//!                                      what a sender encrypts for)
//!
//! The legacy /prekeys/* and /keys/* endpoints are untouched.

use crate::{
    db::{self, Device},
    errors::ApiError,
    handlers::require_auth,
    state::AppState,
};
use axum::{
    extract::{ConnectInfo, Path, Query, State},
    http::HeaderMap,
    Json,
};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use rand::Rng;
use serde::Deserialize;
use serde_json::json;
use std::{collections::HashMap, net::SocketAddr, time::Duration};

/// Max devices per account. 10 is generous (phone + web + a spare
/// or two) and bounds the per-message fan-out a sender must do.
pub const MAX_DEVICES_PER_USER: i64 = 10;

/// A device id is also a QR link code, so it must match exactly
/// what the phone's LinkedDevicesStore.parse() accepts:
/// one path segment of 4..=64 `[A-Za-z0-9_-]` characters.
pub fn valid_device_id(id: &str) -> bool {
    let len = id.chars().count();
    (4..=64).contains(&len)
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

/// A fresh server-generated device id: 32 URL-safe characters.
/// (Also a valid QR link code.)
pub fn generate_device_id() -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut rng = rand::thread_rng();
    (0..32)
        .map(|_| ALPHABET[rng.gen_range(0..ALPHABET.len())] as char)
        .collect()
}

fn valid_public_key(key: &str) -> Result<(), ApiError> {
    let k = key.trim();
    if k.is_empty() {
        return Err(ApiError::bad_request("public_key is required"));
    }
    let decoded = STANDARD
        .decode(k)
        .map_err(|_| ApiError::bad_request("public_key is not valid base64"))?;
    if decoded.len() != 32 {
        return Err(ApiError::bad_request(
            "public_key must be a 32-byte X25519 public key",
        ));
    }
    Ok(())
}

fn client_ip(addr: SocketAddr) -> String {
    addr.ip().to_string()
}

fn rate_limited(
    state: &AppState,
    key: &str,
    max: u32,
    window: Duration,
    what: &str,
) -> Result<(), ApiError> {
    if !state.limiter.allow(key, max, window) {
        return Err(ApiError::too_many_requests(format!(
            "too many {what} attempts — try again later"
        )));
    }
    Ok(())
}

fn device_json(d: &Device) -> serde_json::Value {
    json!({
        "device_id": d.device_id,
        "name": d.name,
        "platform": d.platform,
        "public_key": d.public_key,
        "approved": d.approved,
        "created_at": d.created_at,
        "last_seen_at": d.last_seen_at,
    })
}

/// POST /devices/register — register a device for my account.
/// Body: {"device_id"? (client-generated, else the server makes
/// one), "name"?, "platform"?, "public_key" (required, 32-byte
/// base64 X25519)}. A device starts UNAPPROVED: it may upload
/// prekeys, but senders cannot see it and it receives nothing
/// until the phone approves it.
#[derive(Deserialize)]
pub struct RegisterDeviceReq {
    pub device_id: Option<String>,
    pub name: Option<String>,
    pub platform: Option<String>,
    pub public_key: String,
}

pub async fn register_device(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    Json(req): Json<RegisterDeviceReq>,
) -> Result<Json<serde_json::Value>, ApiError> {
    rate_limited(
        &state,
        &format!("{}:devices:register", client_ip(addr)),
        10,
        Duration::from_secs(3600),
        "device registrations",
    )?;
    let user_id = require_auth(&state, &headers, &query)?;
    valid_public_key(&req.public_key)?;
    let device_id = match req.device_id.as_deref().map(str::trim) {
        Some(id) if !id.is_empty() => {
            if !valid_device_id(id) {
                return Err(ApiError::bad_request(
                    "device_id must be 4..=64 [A-Za-z0-9_-] characters",
                ));
            }
            id.to_string()
        }
        _ => generate_device_id(),
    };
    let name = req
        .name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.chars().take(64).collect::<String>());
    let platform = req
        .platform
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.chars().take(32).collect::<String>());
    let now = chrono::Utc::now().timestamp();
    let db = state.db.lock().await;
    if db::get_device(&db, &device_id)?.is_some() {
        return Err(ApiError::conflict("device_id is already registered"));
    }
    if db::count_devices(&db, &user_id)? >= MAX_DEVICES_PER_USER {
        return Err(ApiError::conflict(
            "too many devices (max 10) — unlink one first",
        ));
    }
    let device = Device {
        device_id: device_id.clone(),
        user_id: user_id.clone(),
        name,
        platform,
        public_key: req.public_key.trim().to_string(),
        approved: false,
        created_at: now,
        last_seen_at: None,
    };
    db::create_device(&db, &device)?;
    db::touch_last_active(&db, &user_id)?;
    tracing::info!(user_id = %user_id, device_id = %device_id, "registered device (unapproved)");
    Ok(Json(json!({
        "device_id": device.device_id,
        "name": device.name,
        "platform": device.platform,
        "approved": false,
        "created_at": device.created_at,
    })))
}

/// GET /devices — list my devices, oldest first, approved and
/// unapproved alike (the web polls this while waiting for the
/// phone to approve its device).
pub async fn list_devices(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let user_id = require_auth(&state, &headers, &query)?;
    let db = state.db.lock().await;
    let devices = db::list_devices(&db, &user_id)?;
    Ok(Json(json!({
        "devices": devices.iter().map(device_json).collect::<Vec<_>>(),
    })))
}

/// Load a device the caller owns: 404 when it does not exist,
/// 403 when it belongs to someone else.
async fn own_device(
    state: &AppState,
    user_id: &str,
    device_id: &str,
) -> Result<Device, ApiError> {
    let db = state.db.lock().await;
    let device = db::get_device(&db, device_id)?
        .ok_or_else(|| ApiError::not_found("no such device"))?;
    if device.user_id != user_id {
        return Err(ApiError::forbidden("this device belongs to another user"));
    }
    Ok(device)
}

/// DELETE /devices/:device_id — unlink my device. Deletes the
/// device, its prekeys and its pending per-device envelopes. A
/// live socket of that device keeps running until it disconnects,
/// but it will not receive anything new (its peers entry is
/// removed at once, so senders stop reaching it).
pub async fn delete_device(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    Path(device_id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let user_id = require_auth(&state, &headers, &query)?;
    let device = own_device(&state, &user_id, &device_id).await?;
    {
        // Drop its live socket entry at once (if any): a deleted
        // device must stop receiving immediately, not on disconnect.
        let mut peers = state.peers.lock().await;
        peers.remove(&(user_id.clone(), device.device_id.clone()));
        let mut last_ping = state.last_ping.lock().await;
        last_ping.remove(&(user_id.clone(), device.device_id.clone()));
    }
    let db = state.db.lock().await;
    db::delete_device(&db, &device.device_id)?;
    db::touch_last_active(&db, &user_id)?;
    tracing::info!(user_id = %user_id, device_id = %device.device_id, "deleted device");
    Ok(Json(json!({ "deleted": true })))
}

/// POST /devices/:device_id/approve — approve my device. This is
/// what the PHONE calls after scanning the link QR: only the
/// account owner can approve, and only their own device. The web
/// polls GET /devices until it sees approved=true.
pub async fn approve_device(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    Path(device_id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    rate_limited(
        &state,
        &format!("{}:devices:approve", client_ip(addr)),
        30,
        Duration::from_secs(60),
        "device approvals",
    )?;
    let user_id = require_auth(&state, &headers, &query)?;
    let device = own_device(&state, &user_id, &device_id).await?;
    let db = state.db.lock().await;
    db::approve_device(&db, &device.device_id)?;
    db::touch_last_active(&db, &user_id)?;
    tracing::info!(user_id = %user_id, device_id = %device.device_id, "approved device");
    Ok(Json(json!({
        "device_id": device.device_id,
        "approved": true,
    })))
}

// ---- Per-device prekeys (mirror of prekeys.rs) ----------------------------

/// One public key in an upload body: {id, public_key}.
#[derive(Deserialize)]
pub struct DevicePrekeyUpload {
    pub id: i64,
    pub public_key: String,
}

/// POST /devices/:device_id/prekeys — upload my device's signed
/// prekey and/or one-time prekeys. Body mirrors POST /prekeys:
/// {"signed_prekey": {"id", "public_key"}?, "one_time_prekeys":
/// [{"id", "public_key"}]}. A signed prekey REPLACES the device's
/// whole set; an OPK-only batch only adds.
#[derive(Deserialize)]
pub struct UploadDevicePrekeysReq {
    pub signed_prekey: Option<DevicePrekeyUpload>,
    #[serde(default)]
    pub one_time_prekeys: Vec<DevicePrekeyUpload>,
}

pub async fn upload_device_prekeys(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    Path(device_id): Path<String>,
    Json(req): Json<UploadDevicePrekeysReq>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let user_id = require_auth(&state, &headers, &query)?;
    if let Some(spk) = &req.signed_prekey {
        if spk.id <= 0 {
            return Err(ApiError::bad_request("signed prekey id must be > 0"));
        }
        valid_public_key(&spk.public_key)?;
    }
    for opk in &req.one_time_prekeys {
        if opk.id <= 0 {
            return Err(ApiError::bad_request(
                "one-time prekey id must be > 0",
            ));
        }
        valid_public_key(&opk.public_key)?;
    }
    if req.signed_prekey.is_none() && req.one_time_prekeys.is_empty() {
        return Err(ApiError::bad_request("nothing to upload"));
    }
    let device = own_device(&state, &user_id, &device_id).await?;
    let now = chrono::Utc::now().timestamp();
    let db = state.db.lock().await;
    if let Some(spk) = &req.signed_prekey {
        db::delete_device_prekeys(&db, &device.device_id)?;
        db::upsert_device_prekey(
            &db,
            &device.device_id,
            "signed",
            spk.id,
            spk.public_key.trim(),
            now,
        )?;
    }
    for opk in &req.one_time_prekeys {
        db::upsert_device_prekey(
            &db,
            &device.device_id,
            "onetime",
            opk.id,
            opk.public_key.trim(),
            now,
        )?;
    }
    let count = db::count_device_onetime_prekeys(&db, &device.device_id)?;
    Ok(Json(json!({ "ok": true, "onetime_count": count })))
}

/// GET /devices/:device_id/prekeys — fetch a device's bundle and
/// consume one one-time prekey, mirroring GET /prekeys/:username.
/// Requires auth (like the legacy fetch). Same 404 for an unknown
/// device, an unapproved device, or a device with no prekeys at
/// all — a sender must never learn which of those it is, and must
/// never burn the one-time keys of a device its owner has not
/// approved yet.
pub async fn fetch_device_bundle(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    Path(device_id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    rate_limited(
        &state,
        &format!("{}:devices:prekeys", client_ip(addr)),
        30,
        Duration::from_secs(60),
        "device prekey lookups",
    )?;
    let _caller = require_auth(&state, &headers, &query)?;
    let db = state.db.lock().await;
    let device = db::get_device(&db, &device_id)?
        .filter(|d| d.approved)
        .ok_or_else(|| ApiError::not_found("no prekeys for this device"))?;
    let spk = db::get_device_signed_prekey(&db, &device.device_id)?
        .ok_or_else(|| ApiError::not_found("no prekeys for this device"))?;
    // Consume the OLDEST one-time prekey (lowest id, FIFO) in the
    // same locked section as the read — two senders can never be
    // handed the same one.
    let opk = db::take_device_onetime_prekey(&db, &device.device_id)?;
    let remaining = db::count_device_onetime_prekeys(&db, &device.device_id)?;
    Ok(Json(json!({
        "device_id": device.device_id,
        "signed_prekey": {"id": spk.0, "public_key": spk.1},
        "one_time_prekey": opk.map(|(id, key)| json!({"id": id, "public_key": key})),
        "onetime_remaining": remaining,
    })))
}

/// GET /users/:username/devices — the APPROVED devices of a user:
/// [{device_id, public_key, platform, approved}]. Public and
/// rate-limited like /users/:username/public-key — this is what a
/// sender reads to encrypt once per device. An unapproved device
/// is never listed. Unknown user → 404; known user with no
/// approved devices → {"devices": []}.
pub async fn list_user_devices(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Path(username): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    rate_limited(
        &state,
        &format!("{}:devices:user", client_ip(addr)),
        30,
        Duration::from_secs(60),
        "device lookups",
    )?;
    let username = username.trim().to_lowercase();
    let db = state.db.lock().await;
    let user = db::get_user_by_username(&db, &username)?
        .ok_or_else(|| ApiError::not_found("no such username"))?;
    let devices = db::list_approved_devices(&db, &user.id)?;
    Ok(Json(json!({
        "username": username,
        "devices": devices
            .iter()
            .map(|d| {
                json!({
                    "device_id": d.device_id,
                    "public_key": d.public_key,
                    "platform": d.platform,
                    "approved": true,
                })
            })
            .collect::<Vec<_>>(),
    })))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db;

    fn mem_db() -> rusqlite::Connection {
        let conn = rusqlite::Connection::open_in_memory().expect("in-memory db");
        db::ensure_device_tables(&conn).expect("device tables");
        conn
    }

    fn test_device(id: &str, user: &str) -> Device {
        Device {
            device_id: id.to_string(),
            user_id: user.to_string(),
            name: Some("Tabut Web".to_string()),
            platform: Some("web".to_string()),
            public_key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".to_string(),
            approved: false,
            created_at: 1_700_000_000,
            last_seen_at: None,
        }
    }

    #[test]
    fn device_id_validation_matches_phone_qr_parser() {
        // The phone's LinkedDevicesStore.parse() accepts exactly
        // [A-Za-z0-9_-]{4,64} — the web's QR code IS the device_id,
        // so this must match it, character for character.
        assert!(valid_device_id("abcd"));
        assert!(valid_device_id("aB3-_x9QwErTyUiOpAsDfGhJkLzXcVbN"));
        assert!(valid_device_id(&"a".repeat(64)));
        assert!(!valid_device_id("abc")); // too short
        assert!(!valid_device_id(&"a".repeat(65))); // too long
        assert!(!valid_device_id("ab cd")); // space
        assert!(!valid_device_id("ab/cd")); // slash
        assert!(!valid_device_id("ab:cd")); // colon (URI scheme chars)
        assert!(!valid_device_id("")); // empty
        assert!(valid_device_id(&generate_device_id()));
    }

    #[test]
    fn register_list_approve_delete_roundtrip() {
        let conn = mem_db();
        let d = test_device("web-1", "user-1");
        db::create_device(&conn, &d).unwrap();
        assert_eq!(db::count_devices(&conn, "user-1").unwrap(), 1);
        let listed = db::list_devices(&conn, "user-1").unwrap();
        assert_eq!(listed.len(), 1);
        assert!(!listed[0].approved);
        // Unapproved devices are invisible to senders.
        assert!(db::list_approved_devices(&conn, "user-1").unwrap().is_empty());
        assert!(db::approve_device(&conn, "web-1").unwrap());
        assert!(db::list_approved_devices(&conn, "user-1").unwrap().len() == 1);
        assert!(db::get_device(&conn, "web-1").unwrap().unwrap().approved);
        assert!(db::delete_device(&conn, "web-1").unwrap());
        assert!(db::get_device(&conn, "web-1").unwrap().is_none());
        assert!(!db::delete_device(&conn, "web-1").unwrap());
        assert!(!db::approve_device(&conn, "web-1").unwrap());
    }

    #[test]
    fn delete_device_cascades_prekeys_and_pending() {
        let conn = mem_db();
        db::create_device(&conn, &test_device("web-2", "user-1")).unwrap();
        db::upsert_device_prekey(&conn, "web-2", "signed", 1, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", 1).unwrap();
        db::upsert_device_prekey(&conn, "web-2", "onetime", 1, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", 1).unwrap();
        db::store_device_envelope(&conn, "env-1", "user-1", "web-2", "user-9", "AAAA", false).unwrap();
        assert_eq!(db::count_device_onetime_prekeys(&conn, "web-2").unwrap(), 1);
        assert_eq!(db::take_device_pending_envelopes(&conn, "web-2").unwrap().len(), 1);
        db::delete_device(&conn, "web-2").unwrap();
        assert_eq!(db::count_device_onetime_prekeys(&conn, "web-2").unwrap(), 0);
        assert!(db::get_device_signed_prekey(&conn, "web-2").unwrap().is_none());
        assert!(db::take_device_pending_envelopes(&conn, "web-2").unwrap().is_empty());
    }

    #[test]
    fn device_prekeys_mirror_legacy_semantics() {
        let conn = mem_db();
        db::create_device(&conn, &test_device("web-3", "user-1")).unwrap();
        let key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
        // OPK-only batch adds.
        db::upsert_device_prekey(&conn, "web-3", "onetime", 2, key, 1).unwrap();
        db::upsert_device_prekey(&conn, "web-3", "onetime", 1, key, 1).unwrap();
        db::upsert_device_prekey(&conn, "web-3", "signed", 1, key, 1).unwrap();
        assert_eq!(db::count_device_onetime_prekeys(&conn, "web-3").unwrap(), 2);
        // Consume oldest first (FIFO by id), exactly once.
        let first = db::take_device_onetime_prekey(&conn, "web-3").unwrap();
        assert_eq!(first.map(|(id, _)| id), Some(1));
        let second = db::take_device_onetime_prekey(&conn, "web-3").unwrap();
        assert_eq!(second.map(|(id, _)| id), Some(2));
        assert!(db::take_device_onetime_prekey(&conn, "web-3").unwrap().is_none());
        // A new signed prekey replaces the whole set (delete + insert).
        db::upsert_device_prekey(&conn, "web-3", "onetime", 9, key, 1).unwrap();
        db::delete_device_prekeys(&conn, "web-3").unwrap();
        db::upsert_device_prekey(&conn, "web-3", "signed", 2, key, 1).unwrap();
        assert_eq!(db::count_device_onetime_prekeys(&conn, "web-3").unwrap(), 0);
        assert_eq!(
            db::get_device_signed_prekey(&conn, "web-3").unwrap().map(|(id, _)| id),
            Some(2)
        );
    }

    #[test]
    fn pending_device_envelopes_are_isolated_per_device() {
        let conn = mem_db();
        db::create_device(&conn, &test_device("phone", "user-1")).unwrap();
        db::create_device(&conn, &test_device("web-x", "user-1")).unwrap();
        // Same envelope id stored for two devices (group fan-out).
        db::store_device_envelope(&conn, "env-9", "user-1", "phone", "user-2", "AAAA", false).unwrap();
        db::store_device_envelope(&conn, "env-9", "user-1", "web-x", "user-2", "AAAA", true).unwrap();
        // Acking on the web deletes ONLY the web's copy.
        db::delete_device_envelope(&conn, "env-9", "web-x").unwrap();
        assert!(!db::device_envelope_exists(&conn, "env-9", "web-x"));
        assert!(db::device_envelope_exists(&conn, "env-9", "phone"));
        // The sync flag survives the round-trip (frame carries it).
        let phone_rows = db::take_device_pending_envelopes(&conn, "phone").unwrap();
        assert_eq!(phone_rows.len(), 1);
        assert_eq!(phone_rows[0].0, "env-9");
        assert!(!phone_rows[0].3);
        // take + delete only what was sent (caller-side rule).
        db::delete_device_envelopes(&conn, "phone", &["env-9".to_string()]).unwrap();
        assert!(db::take_device_pending_envelopes(&conn, "phone").unwrap().is_empty());
    }
}
