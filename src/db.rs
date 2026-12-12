//! SQLite schema and queries. The server database stores ONLY what the
//! plan allows — never plaintext messages, never a private key:
//!
//!   users:    id, username (unique), password_hash (Argon2id),
//!             dob_hash (Argon2id, optional, identification only),
//!             public_key, recovery_phrase_hash (legacy Argon2id —
//!             the old 12-word phrase, no longer a credential and
//!             never verified; kept so old rows stay valid),
//!             recovery_secret_hash (Argon2id of the normalised
//!             1-3 recovery words, NULL until the user sets them),
//!             created_at,
//!             display_name (optional, shown to other users),
//!             avatar_path (optional, relative path under MEDIA_DIR,
//!             e.g. "avatars/<user_id>.jpg" — served publicly at
//!             GET /users/:username/avatar),
//!             last_active_at (unix secs — 30-day inactivity rule:
//!             an account with no activity for 30 days is deleted
//!             by the hourly janitor; see delete_inactive_users),
//!             last_username_change (reserved for the Phase 4+
//!             30-day username-change rule; unused in Phase 1)
//!   envelopes: id, to_user_id, from_user_id, envelope (opaque
//!             base64 ciphertext from the sender — the server cannot
//!             read it), created_at. Deleted on delivery / ack.
//!   media:    id, owner_user_id, kind (image|video), size_bytes,
//!             created_at, downloaded (0/1). File lives on disk at
//!             <MEDIA_DIR>/<id>.bin and is kept for 7 days, re-downloadable;
//!             the janitor deletes the row and the file after the TTL.
//!   recovery_requests: id, user_id, requested_at, status
//!             (pending|confirmed|applied|cancelled|locked),
//!             attempts, new_password_hash (Argon2id, only after the
//!             words are proven), effective_at (new password becomes
//!             live 24h after confirmation, per plan page 8).
//!   groups:   id, name, creator_user_id, created_at. A group is only
//!             a named member list — messages are NOT stored as group
//!             rows; one envelope per member is relayed exactly like
//!             a 1-1 envelope (see handlers::send_group_message).
//!   group_members: (group_id, user_id) — PRIMARY KEY(group_id,
//!             user_id). Empty groups (zero members) are deleted by
//!             delete_inactive_users.
//!   identity_keys: user_id (PRIMARY KEY), public_key (base64
//!             X25519, 32 bytes), updated_at. The E2EE key directory
//!             (v1.1.4, see keys.rs) — the server stores public keys
//!             only, never private keys, never crypto.

use rusqlite::{params, Connection, OptionalExtension};

pub const RECOVERY_DELAY_SECS: i64 = 24 * 60 * 60; // 24 hours
pub const ENVELOPE_TTL_SECS: i64 = 7 * 24 * 60 * 60; // undelivered: 7 days
pub const MEDIA_TTL_SECS: i64 = 7 * 24 * 60 * 60; // media kept 7 days (re-downloadable), then deleted by the janitor
/// 30-day inactivity rule (user decision, 2026-11-29): an account with
/// no login / WebSocket / media activity for 30 days is deleted by the
/// hourly janitor, with all its envelopes, media rows and recovery
/// requests. The user must register again. NOTE: uninstalling the app
/// cannot be detected by the server — this 30-day rule IS the
/// mechanism for cleaning up abandoned accounts.
pub const INACTIVITY_TTL_SECS: i64 = 30 * 24 * 60 * 60;

pub fn init_db(path: &str) -> Result<Connection, rusqlite::Error> {
    if let Some(parent) = std::path::Path::new(path).parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)
                .map_err(|e| rusqlite::Error::ToSqlConversionFailure(Box::new(e)))?;
        }
    }
    let conn = Connection::open(path)?;
    conn.execute_batch(
        "PRAGMA journal_mode = WAL;
         PRAGMA foreign_keys = ON;
         CREATE TABLE IF NOT EXISTS users (
             id TEXT PRIMARY KEY,
             username TEXT NOT NULL UNIQUE,
             password_hash TEXT NOT NULL,
             dob_hash TEXT,
             public_key TEXT NOT NULL,
             recovery_phrase_hash TEXT NOT NULL,
             created_at INTEGER NOT NULL,
             last_active_at INTEGER,
             last_username_change INTEGER
         );
         CREATE TABLE IF NOT EXISTS envelopes (
             id TEXT PRIMARY KEY,
             to_user_id TEXT NOT NULL,
             from_user_id TEXT NOT NULL,
             envelope TEXT NOT NULL,
             created_at INTEGER NOT NULL
         );
         CREATE INDEX IF NOT EXISTS idx_envelopes_to ON envelopes(to_user_id);
         CREATE TABLE IF NOT EXISTS media (
             id TEXT PRIMARY KEY,
             owner_user_id TEXT NOT NULL,
             kind TEXT NOT NULL,
             size_bytes INTEGER NOT NULL,
             created_at INTEGER NOT NULL,
             downloaded INTEGER NOT NULL DEFAULT 0
         );
         CREATE TABLE IF NOT EXISTS recovery_requests (
             id TEXT PRIMARY KEY,
             user_id TEXT NOT NULL,
             requested_at INTEGER NOT NULL,
             status TEXT NOT NULL,
             attempts INTEGER NOT NULL DEFAULT 0,
             new_password_hash TEXT,
             effective_at INTEGER
         );
         CREATE INDEX IF NOT EXISTS idx_recovery_user ON recovery_requests(user_id);
         CREATE TABLE IF NOT EXISTS groups (
             id TEXT PRIMARY KEY,
             name TEXT NOT NULL,
             creator_user_id TEXT NOT NULL,
             created_at INTEGER NOT NULL
         );
         CREATE TABLE IF NOT EXISTS group_members (
             group_id TEXT NOT NULL,
             user_id TEXT NOT NULL,
             PRIMARY KEY (group_id, user_id)
         );
         CREATE INDEX IF NOT EXISTS idx_group_members_user ON group_members(user_id);
         -- Group invites (v1.0.4): one stable code per group — any
         -- member can create it, anyone with the link can join.
         CREATE TABLE IF NOT EXISTS group_invites (
             code TEXT PRIMARY KEY,
             group_id TEXT NOT NULL,
             created_by TEXT NOT NULL,
             created_at INTEGER NOT NULL
         );
         CREATE INDEX IF NOT EXISTS idx_group_invites_group ON group_invites(group_id);
         -- Per-group nicknames (v1.0.4): any member can nickname
         -- any member. The server is the source of truth now — the
         -- old local-only nicknames in the app are synced from here.
         CREATE TABLE IF NOT EXISTS group_nicknames (
             group_id TEXT NOT NULL,
             user_id TEXT NOT NULL,
             nickname TEXT NOT NULL,
             PRIMARY KEY (group_id, user_id)
         );",
    )?;
    // Migration for databases created before last_active_at existed:
    // adding an existing column errors, so the error is ignored on
    // purpose. Backfill from created_at so old accounts get a fair
    // 30 days from when they registered, not instant deletion.
    let _ = conn.execute(
        "ALTER TABLE users ADD COLUMN last_active_at INTEGER",
        [],
    );
    // Profile columns (same ignore-if-exists pattern as above).
    let _ = conn.execute(
        "ALTER TABLE users ADD COLUMN display_name TEXT",
        [],
    );
    let _ = conn.execute(
        "ALTER TABLE users ADD COLUMN avatar_path TEXT",
        [],
    );
    conn.execute(
        "UPDATE users SET last_active_at = created_at WHERE last_active_at IS NULL",
        [],
    )?;
    // Presence column (v0.6.10): last time the user was seen online
    // (written on WebSocket disconnect). Same ignore-if-exists
    // pattern; backfill from last_active_at so old accounts show
    // a fair last-seen instead of nothing.
    let _ = conn.execute(
        "ALTER TABLE users ADD COLUMN last_seen_at INTEGER",
        [],
    );
    conn.execute(
        "UPDATE users SET last_seen_at = last_active_at WHERE last_seen_at IS NULL",
        [],
    )?;
    // Group photo columns (v1.0.4): the photo file lives under
    // <MEDIA_DIR>/group-avatars/<group_id>.<ext>; photo_path is
    // the relative path, photo_version bumps on every change so
    // the app's `?v=` cache-buster picks the new photo up at
    // once in the list, the header and the group profile.
    // Same ignore-if-exists pattern as the columns above.
    let _ = conn.execute(
        "ALTER TABLE groups ADD COLUMN photo_path TEXT",
        [],
    );
    let _ = conn.execute(
        "ALTER TABLE groups ADD COLUMN photo_version INTEGER NOT NULL DEFAULT 0",
        [],
    );
    Ok(conn)
}

/// Mark a user active now (login, WebSocket connect, media activity).
/// Cheap single-row update; called from handlers.rs, ws.rs, media.rs.
pub fn touch_last_active(conn: &Connection, user_id: &str) -> Result<(), rusqlite::Error> {
    conn.execute(
        "UPDATE users SET last_active_at = ?1 WHERE id = ?2",
        params![chrono::Utc::now().timestamp(), user_id],
    )?;
    Ok(())
}

/// Presence (v0.6.10): the last time this user was seen ONLINE —
/// written when their WebSocket disconnects (ws.rs unregister), so
/// the chat header can show "Last seen 11:37 PM". Unlike
/// `last_active_at` (any activity, incl. a REST call), this is
/// strictly about the live socket: while connected the user is
/// online and this column is stale by design — callers must check
/// the in-memory peers map first (handlers::get_presence does).
pub fn touch_last_seen(conn: &Connection, user_id: &str) -> Result<(), rusqlite::Error> {
    conn.execute(
        "UPDATE users SET last_seen_at = ?1 WHERE id = ?2",
        params![chrono::Utc::now().timestamp(), user_id],
    )?;
    Ok(())
}

/// Last-seen unix timestamp for a user id, if ever recorded.
pub fn get_last_seen(conn: &Connection, user_id: &str) -> Result<Option<i64>, rusqlite::Error> {
    conn.query_row(
        "SELECT last_seen_at FROM users WHERE id = ?1",
        params![user_id],
        |row| row.get(0),
    )
    .optional()
    .map(|v| v.flatten())
}

/// Delete users inactive for 30+ days, cascading to everything they
/// own. A deleted user can no longer log in (get_user_by_username
/// finds nothing).
/// Returns (deleted user ids, their media ids, their avatar relative
/// paths). The caller in main.rs deletes the media + avatar FILES —
/// db.rs does not know MEDIA_DIR, so it only returns the relative
/// avatar paths (e.g. "avatars/<user_id>.jpg") for the caller to
/// remove.
pub fn delete_inactive_users(
    conn: &Connection,
) -> Result<(Vec<String>, Vec<String>, Vec<String>), rusqlite::Error> {
    let cutoff = chrono::Utc::now().timestamp() - INACTIVITY_TTL_SECS;
    let user_ids: Vec<String> = {
        let mut stmt = conn.prepare(
            "SELECT id FROM users WHERE last_active_at IS NOT NULL AND last_active_at < ?1",
        )?;
        let x = stmt
            .query_map(params![cutoff], |row| row.get(0))?
            .collect::<Result<Vec<_>, _>>()?;
        x
    };
    if user_ids.is_empty() {
        return Ok((Vec::new(), Vec::new(), Vec::new()));
    }
    let mut media_ids: Vec<String> = Vec::new();
    let mut avatar_paths: Vec<String> = Vec::new();
    for user_id in &user_ids {
        let owned: Vec<String> = {
            let mut stmt = conn.prepare("SELECT id FROM media WHERE owner_user_id = ?1")?;
            let x = stmt
                .query_map(params![user_id], |row| row.get(0))?
                .collect::<Result<Vec<_>, _>>()?;
            x
        };
        media_ids.extend(owned);
        // Remember the avatar file so the caller can delete it.
        let avatar: Option<String> = conn
            .query_row(
                "SELECT avatar_path FROM users WHERE id = ?1",
                params![user_id],
                |row| row.get(0),
            )
            .optional()?
            .flatten();
        if let Some(rel) = avatar {
            avatar_paths.push(rel);
        }
        conn.execute("DELETE FROM recovery_requests WHERE user_id = ?1", params![user_id])?;
        conn.execute(
            "DELETE FROM envelopes WHERE to_user_id = ?1 OR from_user_id = ?1",
            params![user_id],
        )?;
        // Multi-device (v1.5.0): a deleted account's devices, their
        // prekeys and their pending per-device envelopes go with it.
        conn.execute(
            "DELETE FROM pending_device_envelopes WHERE user_id = ?1",
            params![user_id],
        )?;
        conn.execute(
            "DELETE FROM device_prekeys WHERE device_id IN (SELECT device_id FROM devices WHERE user_id = ?1)",
            params![user_id],
        )?;
        conn.execute("DELETE FROM devices WHERE user_id = ?1", params![user_id])?;
        conn.execute("DELETE FROM media WHERE owner_user_id = ?1", params![user_id])?;
        conn.execute("DELETE FROM group_members WHERE user_id = ?1", params![user_id])?;
        conn.execute("DELETE FROM users WHERE id = ?1", params![user_id])?;
    }
    // Groups that lost their last member die with them.
    conn.execute(
        "DELETE FROM groups WHERE id NOT IN (SELECT group_id FROM group_members)",
        [],
    )?;
    Ok((user_ids, media_ids, avatar_paths))
}

#[derive(Debug, Clone)]
pub struct User {
    pub id: String,
    pub username: String,
    pub password_hash: String,
    pub dob_hash: Option<String>,
    pub public_key: String,
    pub recovery_phrase_hash: String,
    pub display_name: Option<String>,
    pub avatar_path: Option<String>,
}

fn row_to_user(row: &rusqlite::Row) -> rusqlite::Result<User> {
    Ok(User {
        id: row.get(0)?,
        username: row.get(1)?,
        password_hash: row.get(2)?,
        dob_hash: row.get(3)?,
        public_key: row.get(4)?,
        recovery_phrase_hash: row.get(5)?,
        display_name: row.get(6)?,
        avatar_path: row.get(7)?,
    })
}

pub fn create_user(conn: &Connection, user: &User) -> Result<(), rusqlite::Error> {
    // Registration counts as activity: last_active_at starts now.
    let now = chrono::Utc::now().timestamp();
    conn.execute(
        "INSERT INTO users (id, username, password_hash, dob_hash, public_key, recovery_phrase_hash, created_at, last_active_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        params![
            user.id,
            user.username,
            user.password_hash,
            user.dob_hash,
            user.public_key,
            user.recovery_phrase_hash,
            now,
            now,
        ],
    )?;
    Ok(())
}

pub fn get_user_by_username(conn: &Connection, username: &str) -> Result<Option<User>, rusqlite::Error> {
    conn.query_row(
        "SELECT id, username, password_hash, dob_hash, public_key, recovery_phrase_hash, display_name, avatar_path
         FROM users WHERE username = ?1",
        params![username],
        row_to_user,
    )
    .optional()
}

pub fn get_user_by_id(conn: &Connection, id: &str) -> Result<Option<User>, rusqlite::Error> {
    conn.query_row(
        "SELECT id, username, password_hash, dob_hash, public_key, recovery_phrase_hash, display_name, avatar_path
         FROM users WHERE id = ?1",
        params![id],
        row_to_user,
    )
    .optional()
}

/// Upsert an X25519 identity public key for a user id (v1.1.4,
/// E2EE key directory — see keys.rs). The server stores the key
/// only; it never does crypto. The key is stored exactly as the
/// client uploaded it (base64, validated to 32 bytes by the
/// handler before it gets here).
pub fn upsert_identity_key(
    conn: &Connection,
    user_id: &str,
    public_key: &str,
    updated_at: i64,
) -> Result<(), rusqlite::Error> {
    conn.execute(
        "INSERT INTO identity_keys (user_id, public_key, updated_at)
         VALUES (?1, ?2, ?3)
         ON CONFLICT(user_id) DO UPDATE SET
             public_key = excluded.public_key,
             updated_at = excluded.updated_at",
        params![user_id, public_key, updated_at],
    )?;
    Ok(())
}

/// Identity public key for a user id, if one was uploaded (v1.1.4).
pub fn get_identity_key(
    conn: &Connection,
    user_id: &str,
) -> Result<Option<String>, rusqlite::Error> {
    conn.query_row(
        "SELECT public_key FROM identity_keys WHERE user_id = ?1",
        params![user_id],
        |row| row.get(0),
    )
    .optional()
}

// ---------------------------------------------------------------------------
// X3DH prekeys (v1.1.7)
// ---------------------------------------------------------------------------

/// Delete a user's whole prekey set (signed + one-time). Used
/// when a new signed prekey is uploaded — a new identity session
/// means the old one-time keys are dead.
pub fn delete_prekeys(
    conn: &Connection,
    user_id: &str,
) -> Result<(), rusqlite::Error> {
    conn.execute(
        "DELETE FROM prekeys WHERE user_id = ?1",
        params![user_id],
    )?;
    Ok(())
}

/// Insert a prekey (or replace the same id — a reinstall re-uploads
/// ids 1..n with fresh keys).
pub fn upsert_prekey(
    conn: &Connection,
    user_id: &str,
    kind: &str,
    key_id: i64,
    public_key: &str,
    created_at: i64,
) -> Result<(), rusqlite::Error> {
    conn.execute(
        "INSERT INTO prekeys (user_id, kind, key_id, public_key, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5)
         ON CONFLICT(user_id, kind, key_id) DO UPDATE SET
             public_key = excluded.public_key,
             created_at = excluded.created_at",
        params![user_id, kind, key_id, public_key, created_at],
    )?;
    Ok(())
}

/// The user's signed prekey (id, public key), if one was uploaded.
pub fn get_signed_prekey(
    conn: &Connection,
    user_id: &str,
) -> Result<Option<(i64, String)>, rusqlite::Error> {
    conn.query_row(
        "SELECT key_id, public_key FROM prekeys
         WHERE user_id = ?1 AND kind = 'signed' LIMIT 1",
        params![user_id],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )
    .optional()
}

/// How many one-time prekeys a user has left.
pub fn count_onetime_prekeys(
    conn: &Connection,
    user_id: &str,
) -> Result<i64, rusqlite::Error> {
    conn.query_row(
        "SELECT COUNT(*) FROM prekeys WHERE user_id = ?1 AND kind = 'onetime'",
        params![user_id],
        |row| row.get(0),
    )
}

/// Take (and delete) the OLDEST one-time prekey — the fetch
/// consumes it, so two senders never get the same one. The caller
/// holds the DB lock, so the select + delete are atomic.
pub fn take_onetime_prekey(
    conn: &Connection,
    user_id: &str,
) -> Result<Option<(i64, String)>, rusqlite::Error> {
    let found: Option<(i64, String)> = conn
        .query_row(
            "SELECT key_id, public_key FROM prekeys
             WHERE user_id = ?1 AND kind = 'onetime'
             ORDER BY key_id ASC LIMIT 1",
            params![user_id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;
    if let Some((id, _)) = &found {
        conn.execute(
            "DELETE FROM prekeys
             WHERE user_id = ?1 AND kind = 'onetime' AND key_id = ?2",
            params![user_id, id],
        )?;
    }
    Ok(found)
}

/// Recovery-words hash for a user id (the Argon2id hash of the
/// normalised 1-3 words, stored in users.recovery_secret_hash —
/// the column name is from the earlier "secret" naming; the value
/// IS the words). None when the account never set words. The
/// words themselves are never stored anywhere.
pub fn get_recovery_words_hash(
    conn: &Connection,
    user_id: &str,
) -> Result<Option<String>, rusqlite::Error> {
    use rusqlite::OptionalExtension;
    conn.query_row(
        "SELECT recovery_secret_hash FROM users WHERE id = ?1",
        params![user_id],
        |row| row.get::<_, Option<String>>(0),
    )
    .optional()
    .map(|row| row.flatten())
}

/// Set a user's public display name (1..=32 chars, validated by the
/// handler). Pass None to clear it back to the username.
pub fn set_display_name(
    conn: &Connection,
    user_id: &str,
    name: Option<&str>,
) -> Result<(), rusqlite::Error> {
    conn.execute(
        "UPDATE users SET display_name = ?1 WHERE id = ?2",
        params![name, user_id],
    )?;
    Ok(())
}

/// Change a user's username. All relations use the stable user id,
/// never the username, so this is one row: the name + the change
/// timestamp (last_username_change is reserved for a future 30-day
/// change rule — written now, not enforced yet). Returns false when
/// no such user id exists. The UNIQUE constraint on username is the
/// backstop against races; callers check taken-ness first.
pub fn set_username(
    conn: &Connection,
    user_id: &str,
    new_username: &str,
) -> Result<bool, rusqlite::Error> {
    let changed = conn.execute(
        "UPDATE users SET username = ?1, last_username_change = ?2 WHERE id = ?3",
        params![new_username, chrono::Utc::now().timestamp(), user_id],
    )?;
    Ok(changed > 0)
}

/// Store the relative avatar path (e.g. "avatars/<user_id>.jpg").
pub fn set_avatar_path(
    conn: &Connection,
    user_id: &str,
    path: &str,
) -> Result<(), rusqlite::Error> {
    conn.execute(
        "UPDATE users SET avatar_path = ?1 WHERE id = ?2",
        params![path, user_id],
    )?;
    Ok(())
}

/// Clear a stale avatar path: the file is gone (e.g. a Render
/// restart wiped it) but the DB still claims an avatar, so
/// has_avatar would lie forever. v0.4.0.
pub fn clear_avatar_path(
    conn: &Connection,
    user_id: &str,
) -> Result<(), rusqlite::Error> {
    conn.execute(
        "UPDATE users SET avatar_path = NULL WHERE id = ?1",
        params![user_id],
    )?;
    Ok(())
}

pub fn set_password(conn: &Connection, user_id: &str, new_hash: &str) -> Result<(), rusqlite::Error> {
    conn.execute(
        "UPDATE users SET password_hash = ?1 WHERE id = ?2",
        params![new_hash, user_id],
    )?;
    Ok(())
}

// ---- Groups ---------------------------------------------------------------

/// One group row + one group_members row per id. `member_ids` must
/// already include the creator (the handler adds them).
pub fn create_group(
    conn: &Connection,
    id: &str,
    name: &str,
    creator_id: &str,
    member_ids: &[String],
) -> Result<(), rusqlite::Error> {
    let now = chrono::Utc::now().timestamp();
    conn.execute(
        "INSERT INTO groups (id, name, creator_user_id, created_at) VALUES (?1, ?2, ?3, ?4)",
        params![id, name, creator_id, now],
    )?;
    for uid in member_ids {
        conn.execute(
            "INSERT OR IGNORE INTO group_members (group_id, user_id) VALUES (?1, ?2)",
            params![id, uid],
        )?;
    }
    Ok(())
}

#[derive(Debug, Clone)]
pub struct GroupInfo {
    pub group_id: String,
    pub name: String,
    pub members: Vec<String>,
    pub created_at: i64,
    /// Relative photo path under MEDIA_DIR, e.g.
    /// "group-avatars/<group_id>.webp". None = no photo yet.
    pub photo_path: Option<String>,
    /// Bumps on every photo change / removal — the app's
    /// `?v=` cache-buster, so all three places (list, header,
    /// profile) show the new photo at once.
    pub photo_version: i64,
    /// (username, nickname) pairs, as stored.
    pub nicknames: Vec<(String, String)>,
    /// The creator's username — the group's admin in the app.
    pub creator: String,
}

/// One group's members + nicknames, shared by
/// [get_groups_for_user] and [get_group] so both build the same
/// [GroupInfo] from the same rows.
fn group_info_for(
    conn: &Connection,
    id: &str,
    name: &str,
    created_at: i64,
    photo_path: Option<String>,
    photo_version: i64,
    creator: &str,
) -> Result<GroupInfo, rusqlite::Error> {
    let members = {
        let mut stmt = conn.prepare(
            "SELECT u.username FROM group_members gm
             JOIN users u ON u.id = gm.user_id
             WHERE gm.group_id = ?1 ORDER BY u.username ASC",
        )?;
        let x = stmt
            .query_map(params![id], |row| row.get::<_, String>(0))?
            .collect::<Result<Vec<_>, _>>()?;
        x
    };
    let nicknames = get_group_nicknames(conn, id)?;
    Ok(GroupInfo {
        group_id: id.to_string(),
        name: name.to_string(),
        members,
        created_at,
        photo_path,
        photo_version,
        nicknames,
        creator: creator.to_string(),
    })
}

/// All groups a user belongs to, newest first, with member usernames.
pub fn get_groups_for_user(
    conn: &Connection,
    user_id: &str,
) -> Result<Vec<GroupInfo>, rusqlite::Error> {
    // Scope the statement so its borrow of `conn` ends before the
    // per-group member queries below (same pattern as
    // take_pending_envelopes).
    let rows = {
        let mut stmt = conn.prepare(
            "SELECT g.id, g.name, g.created_at, g.photo_path, g.photo_version, cu.username FROM groups g
             JOIN group_members gm ON gm.group_id = g.id
             JOIN users cu ON cu.id = g.creator_user_id
             WHERE gm.user_id = ?1 ORDER BY g.created_at DESC",
        )?;
        let x = stmt
            .query_map(params![user_id], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, Option<String>>(3)?,
                    row.get::<_, i64>(4)?,
                    row.get::<_, String>(5)?,
                ))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        x
    };
    let mut out = Vec::new();
    for (id, name, created_at, photo_path, photo_version, creator) in rows {
        out.push(group_info_for(
            conn,
            &id,
            &name,
            created_at,
            photo_path,
            photo_version,
            &creator,
        )?);
    }
    Ok(out)
}

/// One group by id (any member may read it) — name, members,
/// photo and nicknames, the same shape as [get_groups_for_user].
pub fn get_group(
    conn: &Connection,
    group_id: &str,
) -> Result<Option<GroupInfo>, rusqlite::Error> {
    let row = conn
        .query_row(
            "SELECT g.id, g.name, g.created_at, g.photo_path, g.photo_version, cu.username
             FROM groups g JOIN users cu ON cu.id = g.creator_user_id WHERE g.id = ?1",
            params![group_id],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, Option<String>>(3)?,
                    row.get::<_, i64>(4)?,
                    row.get::<_, String>(5)?,
                ))
            },
        )
        .optional()?;
    match row {
        None => Ok(None),
        Some((id, name, created_at, photo_path, photo_version, creator)) => Ok(Some(
            group_info_for(conn, &id, &name, created_at, photo_path, photo_version, &creator)?,
        )),
    }
}

/// Rename a group. Any member may do it (v1.0.4: no admin gate).
pub fn rename_group(
    conn: &Connection,
    group_id: &str,
    name: &str,
) -> Result<(), rusqlite::Error> {
    conn.execute(
        "UPDATE groups SET name = ?1 WHERE id = ?2",
        params![name, group_id],
    )?;
    Ok(())
}

/// Add one member. INSERT OR IGNORE, so re-adding a removed
/// member (or adding someone already in) is a plain success.
pub fn add_group_member(
    conn: &Connection,
    group_id: &str,
    user_id: &str,
) -> Result<(), rusqlite::Error> {
    conn.execute(
        "INSERT OR IGNORE INTO group_members (group_id, user_id) VALUES (?1, ?2)",
        params![group_id, user_id],
    )?;
    Ok(())
}

/// Remove one member (leave is the same call with your own id).
pub fn remove_group_member(
    conn: &Connection,
    group_id: &str,
    user_id: &str,
) -> Result<(), rusqlite::Error> {
    conn.execute(
        "DELETE FROM group_members WHERE group_id = ?1 AND user_id = ?2",
        params![group_id, user_id],
    )?;
    Ok(())
}

/// Per-group nicknames, as (username, nickname) pairs.
pub fn get_group_nicknames(
    conn: &Connection,
    group_id: &str,
) -> Result<Vec<(String, String)>, rusqlite::Error> {
    let mut stmt = conn.prepare(
        "SELECT u.username, n.nickname FROM group_nicknames n
         JOIN users u ON u.id = n.user_id
         WHERE n.group_id = ?1 ORDER BY u.username ASC",
    )?;
    let x = stmt
        .query_map(params![group_id], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(x)
}

/// Set a member's nickname in a group. An empty nickname clears
/// it (the row is deleted, so the username shows again).
pub fn set_group_nickname(
    conn: &Connection,
    group_id: &str,
    user_id: &str,
    nickname: &str,
) -> Result<(), rusqlite::Error> {
    if nickname.is_empty() {
        conn.execute(
            "DELETE FROM group_nicknames WHERE group_id = ?1 AND user_id = ?2",
            params![group_id, user_id],
        )?;
    } else {
        conn.execute(
            "INSERT INTO group_nicknames (group_id, user_id, nickname) VALUES (?1, ?2, ?3)
             ON CONFLICT(group_id, user_id) DO UPDATE SET nickname = excluded.nickname",
            params![group_id, user_id, nickname],
        )?;
    }
    Ok(())
}

/// One stable invite code per group (v1.0.4): the first member to
/// ask creates it, later asks get the same code back — the link
/// never changes, so a shared QR keeps working.
pub fn get_or_create_group_invite(
    conn: &Connection,
    group_id: &str,
    created_by: &str,
    code: &str,
) -> Result<String, rusqlite::Error> {
    let existing: Option<String> = conn
        .query_row(
            "SELECT code FROM group_invites WHERE group_id = ?1",
            params![group_id],
            |row| row.get(0),
        )
        .optional()?;
    if let Some(code) = existing {
        return Ok(code);
    }
    conn.execute(
        "INSERT INTO group_invites (code, group_id, created_by, created_at) VALUES (?1, ?2, ?3, ?4)",
        params![code, group_id, created_by, chrono::Utc::now().timestamp()],
    )?;
    Ok(code.to_string())
}

/// Group id for an invite code, or None when the code is unknown.
pub fn get_group_id_by_invite_code(
    conn: &Connection,
    code: &str,
) -> Result<Option<String>, rusqlite::Error> {
    conn.query_row(
        "SELECT group_id FROM group_invites WHERE code = ?1",
        params![code],
        |row| row.get(0),
    )
    .optional()
}

/// Set a group's photo path and bump the version; returns the new
/// version so the app can build the `?v=` URL at once.
pub fn set_group_photo(
    conn: &Connection,
    group_id: &str,
    rel_path: &str,
) -> Result<i64, rusqlite::Error> {
    conn.execute(
        "UPDATE groups SET photo_path = ?1, photo_version = photo_version + 1 WHERE id = ?2",
        params![rel_path, group_id],
    )?;
    let version: i64 = conn.query_row(
        "SELECT photo_version FROM groups WHERE id = ?1",
        params![group_id],
        |row| row.get(0),
    )?;
    Ok(version)
}

/// Clear a group's photo (path NULL, version bumped so the cached
/// photo is dropped everywhere). Returns the old relative path,
/// if any, so the caller can delete the file.
pub fn clear_group_photo(
    conn: &Connection,
    group_id: &str,
) -> Result<Option<String>, rusqlite::Error> {
    let old: Option<String> = conn
        .query_row(
            "SELECT photo_path FROM groups WHERE id = ?1",
            params![group_id],
            |row| row.get(0),
        )
        .optional()?
        .flatten();
    conn.execute(
        "UPDATE groups SET photo_path = NULL, photo_version = photo_version + 1 WHERE id = ?1",
        params![group_id],
    )?;
    Ok(old)
}

/// A group's stored photo (relative path, version), or None when
/// it has no photo.
pub fn get_group_photo(
    conn: &Connection,
    group_id: &str,
) -> Result<Option<(String, i64)>, rusqlite::Error> {
    conn.query_row(
        "SELECT photo_path, photo_version FROM groups WHERE id = ?1 AND photo_path IS NOT NULL",
        params![group_id],
        |row| Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?)),
    )
    .optional()
}

/// User ids of a group's members (sender excluded by the caller).
pub fn get_group_member_ids(
    conn: &Connection,
    group_id: &str,
) -> Result<Vec<String>, rusqlite::Error> {
    let mut stmt = conn.prepare(
        "SELECT user_id FROM group_members WHERE group_id = ?1",
    )?;
    let x = stmt
        .query_map(params![group_id], |row| row.get::<_, String>(0))?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(x)
}

pub fn is_group_member(
    conn: &Connection,
    group_id: &str,
    user_id: &str,
) -> Result<bool, rusqlite::Error> {
    let n: i64 = conn.query_row(
        "SELECT COUNT(*) FROM group_members WHERE group_id = ?1 AND user_id = ?2",
        params![group_id, user_id],
        |row| row.get(0),
    )?;
    Ok(n > 0)
}

pub fn get_group_name(
    conn: &Connection,
    group_id: &str,
) -> Result<Option<String>, rusqlite::Error> {
    conn.query_row(
        "SELECT name FROM groups WHERE id = ?1",
        params![group_id],
        |row| row.get(0),
    )
    .optional()
}

// ---- Envelopes (offline relay) ------------------------------------------

#[derive(Debug, Clone)]
pub struct Envelope {
    pub id: String,
    pub from_user_id: String,
    pub envelope: String,
    pub created_at: i64,
}

pub fn store_envelope(
    conn: &Connection,
    id: &str,
    to_user_id: &str,
    from_user_id: &str,
    envelope: &str,
) -> Result<(), rusqlite::Error> {
    conn.execute(
        "INSERT INTO envelopes (id, to_user_id, from_user_id, envelope, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5)",
        params![id, to_user_id, from_user_id, envelope, chrono::Utc::now().timestamp()],
    )?;
    Ok(())
}

/// Fetch all pending envelopes for a user. Fetch ONLY — nothing is
/// deleted here. The caller MUST delete exactly the envelopes it
/// actually sent (see [`delete_envelopes`]); deleting on fetch lost
/// every envelope after the first failed send, because the rows
/// were already gone when delivery broke mid-list.
pub fn take_pending_envelopes(conn: &Connection, to_user_id: &str) -> Result<Vec<Envelope>, rusqlite::Error> {
    // Scope the prepared statement so its borrow of `conn` ends before
    // the caller deletes rows (rusqlite borrows the connection
    // immutably while a statement is alive).
    let mut stmt = conn.prepare(
        "SELECT id, from_user_id, envelope, created_at FROM envelopes
         WHERE to_user_id = ?1 ORDER BY created_at ASC",
    )?;
    let rows = stmt
        .query_map(params![to_user_id], |row| {
            Ok(Envelope {
                id: row.get(0)?,
                from_user_id: row.get(1)?,
                envelope: row.get(2)?,
                created_at: row.get(3)?,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(rows)
}

/// Delete exactly the given envelope ids — call only for envelopes
/// whose frame was actually accepted by the socket. Anything not
/// listed stays stored for the next connect.
pub fn delete_envelopes(conn: &Connection, ids: &[String]) -> Result<(), rusqlite::Error> {
    for id in ids {
        conn.execute("DELETE FROM envelopes WHERE id = ?1", params![id])?;
    }
    Ok(())
}

pub fn delete_envelope(conn: &Connection, id: &str) -> Result<(), rusqlite::Error> {
    conn.execute("DELETE FROM envelopes WHERE id = ?1", params![id])?;
    Ok(())
}

/// True when an envelope with this id is still stored (not yet
/// acked / deleted). Used by the v0.6.0 delayed unacked push: a
/// live send whose envelope is still stored 20s later was never
/// acked, so the recipient's socket must be dead.
pub fn envelope_exists(conn: &Connection, id: &str) -> bool {
    let n: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM envelopes WHERE id = ?1",
            params![id],
            |row| row.get(0),
        )
        .unwrap_or(0);
    n > 0
}

/// Like envelope_exists, but across BOTH stores (v1.5.11):
/// device copies live in pending_device_envelopes, and the
/// delayed-unacked push must see those too. envelope_exists
/// keeps its legacy-table meaning for its existing callers.
pub fn envelope_exists_any(conn: &Connection, id: &str) -> bool {
    if envelope_exists(conn, id) {
        return true;
    }
    let n: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM pending_device_envelopes WHERE envelope_id = ?1",
            params![id],
            |row| row.get(0),
        )
        .unwrap_or(0);
    n > 0
}

// ---- Media ---------------------------------------------------------------

pub fn store_media(
    conn: &Connection,
    id: &str,
    owner_user_id: &str,
    kind: &str,
    size_bytes: i64,
) -> Result<(), rusqlite::Error> {
    conn.execute(
        "INSERT INTO media (id, owner_user_id, kind, size_bytes, created_at, downloaded)
         VALUES (?1, ?2, ?3, ?4, ?5, 0)",
        params![id, owner_user_id, kind, size_bytes, chrono::Utc::now().timestamp()],
    )?;
    Ok(())
}

/// Media rows are NOT deleted on download: a file stays on disk and
/// re-downloadable until the 7-day TTL (MEDIA_TTL_SECS) expires, when
/// the janitor deletes the row and the file. `downloaded` is only a
/// marker (1 = downloaded at least once).
pub fn get_media(conn: &Connection, id: &str) -> Result<Option<(String, String, i64)>, rusqlite::Error> {
    conn.query_row(
        "SELECT owner_user_id, kind, size_bytes FROM media WHERE id = ?1",
        params![id],
        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
    )
    .optional()
}

/// Mark a media row as downloaded (at least once). The row and the
/// file stay in place until the janitor removes them after the TTL.
pub fn mark_media_downloaded(conn: &Connection, id: &str) -> Result<(), rusqlite::Error> {
    conn.execute(
        "UPDATE media SET downloaded = 1 WHERE id = ?1",
        params![id],
    )?;
    Ok(())
}

pub fn delete_media(conn: &Connection, id: &str) -> Result<(), rusqlite::Error> {
    conn.execute("DELETE FROM media WHERE id = ?1", params![id])?;
    Ok(())
}

// ---- Recovery ------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct RecoveryRequest {
    pub id: String,
    pub user_id: String,
    pub requested_at: i64,
    pub status: String,
    pub new_password_hash: Option<String>,
    pub effective_at: Option<i64>,
}

fn row_to_recovery(row: &rusqlite::Row) -> rusqlite::Result<RecoveryRequest> {
    Ok(RecoveryRequest {
        id: row.get(0)?,
        user_id: row.get(1)?,
        requested_at: row.get(2)?,
        status: row.get(3)?,
        new_password_hash: row.get(4)?,
        effective_at: row.get(5)?,
    })
}

pub fn create_recovery_request(conn: &Connection, id: &str, user_id: &str) -> Result<(), rusqlite::Error> {
    conn.execute(
        "INSERT INTO recovery_requests (id, user_id, requested_at, status, attempts)
         VALUES (?1, ?2, ?3, 'pending', 0)",
        params![id, user_id, chrono::Utc::now().timestamp()],
    )?;
    Ok(())
}

/// Latest open (pending/confirmed) recovery request for a user, if any.
pub fn get_open_recovery(conn: &Connection, user_id: &str) -> Result<Option<RecoveryRequest>, rusqlite::Error> {
    conn.query_row(
        "SELECT id, user_id, requested_at, status, new_password_hash, effective_at
         FROM recovery_requests WHERE user_id = ?1 AND status IN ('pending', 'confirmed')
         ORDER BY requested_at DESC LIMIT 1",
        params![user_id],
        row_to_recovery,
    )
    .optional()
}

pub fn confirm_recovery(
    conn: &Connection,
    id: &str,
    new_password_hash: &str,
    effective_at: i64,
) -> Result<(), rusqlite::Error> {
    conn.execute(
        "UPDATE recovery_requests SET status = 'confirmed', new_password_hash = ?1, effective_at = ?2 WHERE id = ?3",
        params![new_password_hash, effective_at, id],
    )?;
    Ok(())
}

pub fn apply_recovery(conn: &Connection, id: &str) -> Result<(), rusqlite::Error> {
    conn.execute(
        "UPDATE recovery_requests SET status = 'applied' WHERE id = ?1",
        params![id],
    )?;
    Ok(())
}

pub fn cancel_recovery(conn: &Connection, id: &str) -> Result<(), rusqlite::Error> {
    conn.execute(
        "UPDATE recovery_requests SET status = 'cancelled' WHERE id = ?1",
        params![id],
    )?;
    Ok(())
}

/// Hourly janitor: drop envelopes older than 7 days and media rows older
/// than 7 days (downloaded or not — their files are removed by the
/// caller in main.rs).
/// Returns (envelope_ids_deleted, stale_media_ids) so files can be cleaned.
pub fn cleanup_stale(conn: &Connection) -> Result<(usize, Vec<String>), rusqlite::Error> {
    let now = chrono::Utc::now().timestamp();
    let env_deleted = conn.execute(
        "DELETE FROM envelopes WHERE created_at < ?1",
        params![now - ENVELOPE_TTL_SECS],
    )?;
    // Multi-device (v1.5.0): per-device pending envelopes age out
    // on the same 7-day rule as the legacy envelopes table.
    let _ = conn.execute(
        "DELETE FROM pending_device_envelopes WHERE created_at < ?1",
        params![now - ENVELOPE_TTL_SECS],
    );
    let stale: Vec<String> = {
        let mut stmt = conn.prepare(
            "SELECT id FROM media WHERE created_at < ?1",
        )?;
        let x = stmt
            .query_map(params![now - MEDIA_TTL_SECS], |row| row.get(0))?
            .collect::<Result<Vec<_>, _>>()?;
        x
    };
    for id in &stale {
        conn.execute("DELETE FROM media WHERE id = ?1", params![id])?;
    }
    Ok((env_deleted, stale))
}

// ---------------------------------------------------------------------------
// Multi-device (v1.5.0) — Signal-style per-device keys, additive only.
// ---------------------------------------------------------------------------
//
// The legacy single-device path (users.public_key, identity_keys,
// prekeys, envelopes) is untouched: a client that sends no device
// information never reads or writes these tables. New tables:
//
//   devices: one row per linked device. `approved` starts 0: a
//     device may register + upload prekeys, but it receives nothing
//     and its public key is not listed to senders until the phone
//     approves it (POST /devices/:id/approve, after scanning the
//     link QR whose code IS the device_id).
//   device_prekeys: per-device mirror of `prekeys` — signed prekey
//     (kind 'signed', id 1) + one-time prekeys (kind 'onetime').
//     Same semantics: a signed prekey replaces the device's whole
//     set; an OPK-only batch only adds.
//   pending_device_envelopes: per-device offline store. One row per
//     (envelope, device): the same envelope id may be stored for
//     several devices of one user, and acking on one device deletes
//     only that device's row. `sync` marks a sender self-echo copy
//     (the frame delivered to the device carries "sync": true).
//
// The server never decrypts anything here either — public keys and
// opaque envelopes only, exactly like the legacy tables.

/// DDL for the multi-device tables. Called once at startup in
/// main.rs, right after ensure_prekeys_table — also safe to call on
/// an existing database (IF NOT EXISTS).
pub fn ensure_device_tables(conn: &Connection) -> Result<(), rusqlite::Error> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS devices (
             device_id TEXT PRIMARY KEY,
             user_id TEXT NOT NULL,
             name TEXT,
             platform TEXT,
             public_key TEXT NOT NULL,
             approved INTEGER NOT NULL DEFAULT 0,
             created_at INTEGER NOT NULL,
             last_seen_at INTEGER
         );
         CREATE INDEX IF NOT EXISTS idx_devices_user ON devices(user_id);
         CREATE TABLE IF NOT EXISTS device_prekeys (
             device_id TEXT NOT NULL,
             kind TEXT NOT NULL,
             key_id INTEGER NOT NULL,
             public_key TEXT NOT NULL,
             created_at INTEGER NOT NULL,
             PRIMARY KEY (device_id, kind, key_id)
         );
         CREATE TABLE IF NOT EXISTS pending_device_envelopes (
             envelope_id TEXT NOT NULL,
             user_id TEXT NOT NULL,
             device_id TEXT NOT NULL,
             from_user_id TEXT NOT NULL,
             envelope TEXT NOT NULL,
             sync INTEGER NOT NULL DEFAULT 0,
             created_at INTEGER NOT NULL,
             PRIMARY KEY (envelope_id, device_id)
         );
         CREATE INDEX IF NOT EXISTS idx_device_env_device ON pending_device_envelopes(device_id);
         CREATE TABLE IF NOT EXISTS pending_links (
             code TEXT PRIMARY KEY,
             device_id TEXT NOT NULL,
             name TEXT,
             platform TEXT,
             public_key TEXT NOT NULL,
             created_at INTEGER NOT NULL,
             expires_at INTEGER NOT NULL,
             approved_user_id TEXT,
             approved_username TEXT,
             token TEXT,
             token_expires_at INTEGER,
             approved_at INTEGER
         );
         CREATE INDEX IF NOT EXISTS idx_pending_links_device ON pending_links(device_id);",
    )
}

/// One linked device.
#[derive(Debug, Clone)]
pub struct Device {
    pub device_id: String,
    pub user_id: String,
    pub name: Option<String>,
    pub platform: Option<String>,
    pub public_key: String,
    pub approved: bool,
    pub created_at: i64,
    pub last_seen_at: Option<i64>,
}

fn row_to_device(row: &rusqlite::Row) -> rusqlite::Result<Device> {
    Ok(Device {
        device_id: row.get(0)?,
        user_id: row.get(1)?,
        name: row.get(2)?,
        platform: row.get(3)?,
        public_key: row.get(4)?,
        approved: row.get::<_, i64>(5)? != 0,
        created_at: row.get(6)?,
        last_seen_at: row.get(7)?,
    })
}

pub fn create_device(conn: &Connection, device: &Device) -> Result<(), rusqlite::Error> {
    conn.execute(
        "INSERT INTO devices (device_id, user_id, name, platform, public_key, approved, created_at, last_seen_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        params![
            device.device_id,
            device.user_id,
            device.name,
            device.platform,
            device.public_key,
            if device.approved { 1 } else { 0 },
            device.created_at,
            device.last_seen_at,
        ],
    )?;
    Ok(())
}

pub fn get_device(conn: &Connection, device_id: &str) -> Result<Option<Device>, rusqlite::Error> {
    conn.query_row(
        "SELECT device_id, user_id, name, platform, public_key, approved, created_at, last_seen_at
         FROM devices WHERE device_id = ?1",
        params![device_id],
        row_to_device,
    )
    .optional()
}

/// All of one user's devices, oldest first (registration order).
pub fn list_devices(conn: &Connection, user_id: &str) -> Result<Vec<Device>, rusqlite::Error> {
    let mut stmt = conn.prepare(
        "SELECT device_id, user_id, name, platform, public_key, approved, created_at, last_seen_at
         FROM devices WHERE user_id = ?1 ORDER BY created_at ASC",
    )?;
    let rows = stmt
        .query_map(params![user_id], row_to_device)?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(rows)
}

/// Only the APPROVED devices of a user — the ones a sender may
/// encrypt for. An unapproved device is invisible to senders.
pub fn list_approved_devices(
    conn: &Connection,
    user_id: &str,
) -> Result<Vec<Device>, rusqlite::Error> {
    let mut stmt = conn.prepare(
        "SELECT device_id, user_id, name, platform, public_key, approved, created_at, last_seen_at
         FROM devices WHERE user_id = ?1 AND approved != 0 ORDER BY created_at ASC",
    )?;
    let rows = stmt
        .query_map(params![user_id], row_to_device)?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(rows)
}

pub fn count_devices(conn: &Connection, user_id: &str) -> Result<i64, rusqlite::Error> {
    conn.query_row(
        "SELECT COUNT(*) FROM devices WHERE user_id = ?1",
        params![user_id],
        |row| row.get(0),
    )
}

/// Approve a device (phone scanned the link QR). Returns false
/// when the device does not exist.
pub fn approve_device(conn: &Connection, device_id: &str) -> Result<bool, rusqlite::Error> {
    let n = conn.execute(
        "UPDATE devices SET approved = 1 WHERE device_id = ?1",
        params![device_id],
    )?;
    Ok(n > 0)
}

/// One QR-first link attempt (server 1.5.4): the web shows a QR
/// before anyone logs in; the phone's approval turns this row
/// into a real approved device plus a one-time session token the
/// web collects by polling /link/status.
#[derive(Debug, Clone)]
pub struct PendingLink {
    pub code: String,
    pub device_id: String,
    pub name: Option<String>,
    pub platform: Option<String>,
    pub public_key: String,
    pub created_at: i64,
    pub expires_at: i64,
    pub approved_user_id: Option<String>,
    pub approved_username: Option<String>,
    pub token: Option<String>,
    pub token_expires_at: Option<i64>,
    pub approved_at: Option<i64>,
}

fn row_to_pending_link(row: &rusqlite::Row) -> rusqlite::Result<PendingLink> {
    Ok(PendingLink {
        code: row.get(0)?,
        device_id: row.get(1)?,
        name: row.get(2)?,
        platform: row.get(3)?,
        public_key: row.get(4)?,
        created_at: row.get(5)?,
        expires_at: row.get(6)?,
        approved_user_id: row.get(7)?,
        approved_username: row.get(8)?,
        token: row.get(9)?,
        token_expires_at: row.get(10)?,
        approved_at: row.get(11)?,
    })
}

const PENDING_LINK_COLS: &str = "code, device_id, name, platform, public_key, created_at, expires_at, approved_user_id, approved_username, token, token_expires_at, approved_at";

pub fn create_pending_link(conn: &Connection, link: &PendingLink) -> Result<(), rusqlite::Error> {
    conn.execute(
        &format!("INSERT INTO pending_links ({PENDING_LINK_COLS}) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, NULL, NULL, NULL, NULL, NULL)"),
        params![
            link.code,
            link.device_id,
            link.name,
            link.platform,
            link.public_key,
            link.created_at,
            link.expires_at
        ],
    )?;
    Ok(())
}

pub fn get_pending_link(conn: &Connection, code: &str) -> Result<Option<PendingLink>, rusqlite::Error> {
    conn.query_row(
        &format!("SELECT {PENDING_LINK_COLS} FROM pending_links WHERE code = ?1"),
        params![code],
        row_to_pending_link,
    )
    .optional()
}

pub fn approve_pending_link(
    conn: &Connection,
    code: &str,
    user_id: &str,
    username: &str,
    token: &str,
    token_expires_at: i64,
    now: i64,
) -> Result<bool, rusqlite::Error> {
    let n = conn.execute(
        "UPDATE pending_links SET approved_user_id = ?2, approved_username = ?3, token = ?4, token_expires_at = ?5, approved_at = ?6 WHERE code = ?1 AND approved_user_id IS NULL",
        params![code, user_id, username, token, token_expires_at, now],
    )?;
    Ok(n > 0)
}

pub fn delete_pending_link(conn: &Connection, code: &str) -> Result<(), rusqlite::Error> {
    conn.execute("DELETE FROM pending_links WHERE code = ?1", params![code])?;
    Ok(())
}

/// Drop a device's older link attempts (the web refreshes its QR
/// with a fresh code for the same device).
pub fn delete_pending_links_for_device(conn: &Connection, device_id: &str) -> Result<(), rusqlite::Error> {
    conn.execute(
        "DELETE FROM pending_links WHERE device_id = ?1",
        params![device_id],
    )?;
    Ok(())
}

/// Housekeeping: expired links, plus approved links whose token
/// was never collected (10 minutes is plenty for one poll).
pub fn cleanup_pending_links(conn: &Connection, now: i64) -> Result<(), rusqlite::Error> {
    conn.execute(
        "DELETE FROM pending_links WHERE expires_at < ?1 OR (approved_at IS NOT NULL AND approved_at < ?1 - 600)",
        params![now],
    )?;
    Ok(())
}

/// Delete a device and everything that belongs to it (its prekeys
/// and its pending per-device envelopes). Returns false when the
/// device does not exist.
pub fn delete_device(conn: &Connection, device_id: &str) -> Result<bool, rusqlite::Error> {
    conn.execute(
        "DELETE FROM device_prekeys WHERE device_id = ?1",
        params![device_id],
    )?;
    conn.execute(
        "DELETE FROM pending_device_envelopes WHERE device_id = ?1",
        params![device_id],
    )?;
    let n = conn.execute(
        "DELETE FROM devices WHERE device_id = ?1",
        params![device_id],
    )?;
    Ok(n > 0)
}

/// Record that a device was seen (connect / frame / disconnect).
/// Throttled by the caller (at most ~once a minute per device).
pub fn touch_device_seen(
    conn: &Connection,
    device_id: &str,
    now: i64,
) -> Result<(), rusqlite::Error> {
    conn.execute(
        "UPDATE devices SET last_seen_at = ?1 WHERE device_id = ?2",
        params![now, device_id],
    )?;
    Ok(())
}

/// Same, but self-throttling: writes only when the stored value
/// is older than `min_interval_secs` (or unset). Called from the
/// per-frame heartbeat path, where a plain UPDATE on every frame
/// would take the DB lock far more often than the timestamp is
/// worth. One conditional UPDATE per call at most.
pub fn touch_device_seen_throttled(
    conn: &Connection,
    device_id: &str,
    now: i64,
    min_interval_secs: i64,
) -> Result<(), rusqlite::Error> {
    conn.execute(
        "UPDATE devices SET last_seen_at = ?1
         WHERE device_id = ?2
           AND (last_seen_at IS NULL OR last_seen_at <= ?3)",
        params![now, device_id, now - min_interval_secs],
    )?;
    Ok(())
}

// ---- Per-device prekeys (mirror of the legacy prekey fns) ---------------

/// Delete a device's whole prekey set (signed + one-time). Used
/// when a new signed prekey is uploaded for the device.
pub fn delete_device_prekeys(
    conn: &Connection,
    device_id: &str,
) -> Result<(), rusqlite::Error> {
    conn.execute(
        "DELETE FROM device_prekeys WHERE device_id = ?1",
        params![device_id],
    )?;
    Ok(())
}

pub fn upsert_device_prekey(
    conn: &Connection,
    device_id: &str,
    kind: &str,
    key_id: i64,
    public_key: &str,
    created_at: i64,
) -> Result<(), rusqlite::Error> {
    conn.execute(
        "INSERT INTO device_prekeys (device_id, kind, key_id, public_key, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5)
         ON CONFLICT(device_id, kind, key_id) DO UPDATE SET
             public_key = excluded.public_key,
             created_at = excluded.created_at",
        params![device_id, kind, key_id, public_key, created_at],
    )?;
    Ok(())
}

pub fn get_device_signed_prekey(
    conn: &Connection,
    device_id: &str,
) -> Result<Option<(i64, String)>, rusqlite::Error> {
    conn.query_row(
        "SELECT key_id, public_key FROM device_prekeys
         WHERE device_id = ?1 AND kind = 'signed' LIMIT 1",
        params![device_id],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )
    .optional()
}

pub fn count_device_onetime_prekeys(
    conn: &Connection,
    device_id: &str,
) -> Result<i64, rusqlite::Error> {
    conn.query_row(
        "SELECT COUNT(*) FROM device_prekeys WHERE device_id = ?1 AND kind = 'onetime'",
        params![device_id],
        |row| row.get(0),
    )
}

/// Take (and delete) the OLDEST one-time prekey — the fetch
/// consumes it, so two senders never get the same one. The caller
/// holds the DB lock, so the select + delete are atomic.
pub fn take_device_onetime_prekey(
    conn: &Connection,
    device_id: &str,
) -> Result<Option<(i64, String)>, rusqlite::Error> {
    let found: Option<(i64, String)> = conn
        .query_row(
            "SELECT key_id, public_key FROM device_prekeys
             WHERE device_id = ?1 AND kind = 'onetime'
             ORDER BY key_id ASC LIMIT 1",
            params![device_id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;
    if let Some((id, _)) = &found {
        conn.execute(
            "DELETE FROM device_prekeys
             WHERE device_id = ?1 AND kind = 'onetime' AND key_id = ?2",
            params![device_id, id],
        )?;
    }
    Ok(found)
}

// ---- Per-device pending envelopes ----------------------------------------

pub fn store_device_envelope(
    conn: &Connection,
    id: &str,
    user_id: &str,
    device_id: &str,
    from_user_id: &str,
    envelope: &str,
    sync: bool,
) -> Result<(), rusqlite::Error> {
    conn.execute(
        "INSERT OR IGNORE INTO pending_device_envelopes
         (envelope_id, user_id, device_id, from_user_id, envelope, sync, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![
            id,
            user_id,
            device_id,
            from_user_id,
            envelope,
            if sync { 1 } else { 0 },
            chrono::Utc::now().timestamp()
        ],
    )?;
    Ok(())
}

/// A stored per-device envelope: (envelope_id, from_user_id,
/// envelope, sync).
pub fn take_device_pending_envelopes(
    conn: &Connection,
    device_id: &str,
) -> Result<Vec<(String, String, String, bool)>, rusqlite::Error> {
    // Fetch ONLY — nothing is deleted here. The caller MUST delete
    // exactly the envelopes it actually sent (see
    // delete_device_envelopes); same rule as the legacy table.
    let mut stmt = conn.prepare(
        "SELECT envelope_id, from_user_id, envelope, sync FROM pending_device_envelopes
         WHERE device_id = ?1 ORDER BY created_at ASC",
    )?;
    let rows = stmt
        .query_map(params![device_id], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, i64>(3)? != 0,
            ))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(rows)
}

/// Delete exactly the given envelope ids FOR THIS DEVICE — call
/// only for envelopes whose frame was actually accepted by the
/// device's socket. Other devices' copies of the same envelope id
/// are untouched (that is the whole point of the per-device store).
pub fn delete_device_envelopes(
    conn: &Connection,
    device_id: &str,
    ids: &[String],
) -> Result<(), rusqlite::Error> {
    for id in ids {
        conn.execute(
            "DELETE FROM pending_device_envelopes WHERE envelope_id = ?1 AND device_id = ?2",
            params![id, device_id],
        )?;
    }
    Ok(())
}

/// Delete one device's copy of one envelope (ack path).
pub fn delete_device_envelope(
    conn: &Connection,
    envelope_id: &str,
    device_id: &str,
) -> Result<(), rusqlite::Error> {
    conn.execute(
        "DELETE FROM pending_device_envelopes WHERE envelope_id = ?1 AND device_id = ?2",
        params![envelope_id, device_id],
    )?;
    Ok(())
}

/// True when a stored copy of an envelope exists for a device.
/// Diagnostic/test helper (the ack path deletes unconditionally,
/// so production never needs the check).
#[allow(dead_code)]
pub fn device_envelope_exists(
    conn: &Connection,
    envelope_id: &str,
    device_id: &str,
) -> bool {
    let n: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM pending_device_envelopes WHERE envelope_id = ?1 AND device_id = ?2",
            params![envelope_id, device_id],
            |row| row.get(0),
        )
        .unwrap_or(0);
    n > 0
}
