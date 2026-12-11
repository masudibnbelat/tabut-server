<div align="center">

# Tabut Server

**The relay behind Tabut — it delivers encrypted envelopes and stores nothing it can read.**

Rust + Axum · SQLite · WebSocket relay · multi-device E2EE · screen/camera share relay

![Rust](https://img.shields.io/badge/Rust-Axum-orange?logo=rust)
![SQLite](https://img.shields.io/badge/SQLite-embedded-blue?logo=sqlite)
![E2EE](https://img.shields.io/badge/E2EE-server--blind-green)
![Version](https://img.shields.io/badge/version-1.5.7-blue)

</div>

---

## What Tabut Server is

Tabut Server is a **postman, not a reader**. Clients encrypt on-device;
the server routes sealed envelopes between devices, parks them while a
recipient is offline, and deletes them on delivery. It never holds a
private key and never sees plaintext.

| Stored on the server                                                                                  | Never stored                          |
| ----------------------------------------------------------------------------------------------------- | ------------------------------------- |
| Username, Argon2id password hash                                                                      | Plaintext messages                    |
| Public key bundles (per user + per device)                                                            | Private keys                          |
| Argon2id hash of the 12-word recovery phrase                                                          | Passwords (hashes only)               |
| Sealed E2EE envelopes, **only while the recipient is offline** — deleted on delivery/ack (max 7 days) | Message content of any kind           |
| Encrypted media blobs — deleted after download (max 7 days)                                           | Anything decrypted, opened, or logged |

**Zero-cost rule:** no paid service anywhere. Production runs on
Render's free tier; call media uses LiveKit Cloud's free plan
(a self-hosted LiveKit works identically — the server only mints
tokens). Target scale: 10–100 users.

## Run locally

```bash
# 1. Rust toolchain (once): https://rustup.rs  (stable, 1.75+)
# 2. Configure
cp .env.example .env        # set a real TOKEN_SECRET: openssl rand -hex 32
# 3. Run (creates data/tabut.db on first start)
cargo run
curl http://localhost:3000/health
# {"status":"ok","version":"1.5.7","phase":1}
```

Release build: `cargo build --release`.

## Environment variables

| Variable                   | Default                | Notes                                                                                               |
| -------------------------- | ---------------------- | --------------------------------------------------------------------------------------------------- |
| `PORT`                     | `3000`                 | Listens on `0.0.0.0:$PORT`.                                                                         |
| `DATABASE_PATH`            | `data/tabut.db`        | SQLite file — the whole server state.                                                               |
| `MEDIA_DIR`                | `data/media`           | Encrypted blobs, chunk staging, avatars.                                                            |
| `TOKEN_SECRET`             | _(random per restart)_ | **Required in production.** `openssl rand -hex 32`. Unset = tokens die on every restart, by design. |
| `RUST_LOG`                 | `info`                 | Log filter (tracing EnvFilter syntax).                                                              |
| `GITHUB_BACKUP_TOKEN`      | _(none)_               | Fine-grained PAT, Contents read+write on one private repo. DB backup disabled without it.           |
| `GITHUB_BACKUP_REPO`       | _(none)_               | `owner/repo` of the private backup repo.                                                            |
| `BACKUP_KEY`               | _(none)_               | 64 hex chars (`openssl rand -hex 32`). Never change it afterwards.                                  |
| `LIVEKIT_API_KEY`          | _(none)_               | LiveKit API key. `/calls/token` returns 503 until all three `LIVEKIT_*` vars are set.               |
| `LIVEKIT_API_SECRET`       | _(none)_               | Matching LiveKit secret. Server-side only.                                                          |
| `LIVEKIT_URL`              | _(none)_               | LiveKit WebSocket URL, e.g. `wss://your-project.livekit.cloud`.                                     |
| `FCM_PROJECT_ID`           | _(none)_               | Firebase project id for push. Push disabled until both `FCM_*` vars are set.                        |
| `FCM_SERVICE_ACCOUNT_JSON` | _(none)_               | Firebase service-account JSON (whole file contents). Server-side secret.                            |
| `GITHUB_RELEASE_REPO`      | `masudibnbelat/tabut`  | Repo whose latest release `GET /app/latest` reports.                                                |

## Deploy (Render)

1. Create a **Web Service** from this repo (Rust environment).
2. Build command: `cargo build --release` · Start command: `./target/release/buraq-server`
   (the binary still carries the project's original internal name).
3. Set the environment variables above — at minimum `TOKEN_SECRET`,
   the three backup vars, the three `LIVEKIT_*` vars, and the two
   `FCM_*` vars.
4. Deploy, then check `GET /health` — it must report the version you
   just shipped. Free-tier cold starts take ~30–60s; clients retry
   through them.

> **Ephemeral disk:** Render free wipes the container disk on
> redeploy. The encrypted backup below exists for exactly this —
> without it, every redeploy deletes all accounts.

### Encrypted backup

After every registration, hourly, and on shutdown, the server backs
the database up **AES-256-GCM-encrypted** to a private GitHub repo
(`buraq.db.enc`, plus `avatars.enc` for profile pictures), and
restores it on boot when the local DB is missing or empty. Media
files are not backed up. Without the three backup variables the
server logs `DB backup DISABLED` and runs normally — until the next
redeploy wipes it.

## Accounts

- **Username:** 5–32 chars, lowercase `a-z`, digits, `.` and `_`,
  never starting with a digit. **Password:** 8–128 chars (the phone
  app uses digits-only, ≥4 — enforced client-side).
- **Recovery:** 12-word phrase, shown once at registration; only its
  Argon2id hash is stored. Recovery needs the phrase + a 24h wait;
  the old device can cancel.
- **30-day inactivity rule:** an account with no server activity for
  30 days is auto-deleted (hourly janitor) — user row, devices,
  pending envelopes, media, avatar, group memberships. The username
  becomes free again. Any real use (login, WebSocket connect, media,
  stories, share) resets the clock. No pre-deletion warning is sent.
- **Tokens** live 30 days (`Authorization: Bearer <token>`, or
  `?token=` for `/ws` and media download).

## Rate limits

Per **real client IP** — the last `X-Forwarded-For` entry behind
Render's proxy, socket peer otherwise (v1.5.7; before this, every
visitor shared the proxy's IP and one busy landing tab could burn
the global QR-link budget). Over the limit → `429` with a plain
message. Limits are in-memory; a restart clears them.

| Route                                                                      | Limit                           |
| -------------------------------------------------------------------------- | ------------------------------- |
| `POST /register`                                                           | 5 / hour                        |
| `POST /login`                                                              | 10 / 10 min (per IP + username) |
| `POST /link/start`                                                         | 120 / hour                      |
| `GET /link/status`                                                         | 600 / min                       |
| `POST /devices/register`                                                   | 10 / hour                       |
| User lookups (`exists`, `public-key`, `profile`, `presence`, device lists) | 30 / min                        |
| `POST /recovery/*`                                                         | 5 / hour                        |

## Multi-device E2EE

Signal-style per-device keys: every device (phone, each browser)
has its own X25519 identity + prekeys and becomes usable only after
approval. Senders encrypt once per recipient device; the server
fans sealed envelopes out to every live slot and queues the rest.

- **QR sign-in:** `POST /link/start` parks a pending link (192-bit
  one-time code, 10-minute life). The web shows it as a QR; the
  phone scans and calls `POST /link/approve`, which creates the
  device approved and hands the browser a session token exactly
  once. A web-only account's first device is auto-approved as its
  primary (v1.5.6).
- **Sync copies:** `"send"` accepts `"to_device"` (deliver to one
  device) and `"sync": true` (a copy to your own other devices,
  filed as sent-by-me).
- **Receipts** fan out to all of the sender's live sockets; group
  messages fan out to every slot of every member.
- Legacy clients with no device information get the original
  single-slot behaviour — old app versions keep working.

Full protocol spec: **`MULTIDEVICE.md`** · deploy/rollback notes:
**`MIGRATION.md`**.

## Screen & camera share

Share rides this server's own WebSocket frame relay (`src/relay.rs`)
— no SFU, no per-minute cap. Frames are AES-256-GCM ciphertext the
server forwards unread (key = HKDF over the share password, derived
client-side; the server stores only the password's Argon2id hash).
Browser viewers join receive-only through the watch page
(`GET /share/:roomId`). Honest limit: it's a JPEG frame relay
(~5–8 fps, ~1–2s latency), not WebRTC — in exchange, no third party
ever touches the stream.

**Blind-auth links (app v3.0+):** the share password travels in the
URL fragment and only its SHA-256 token reaches the server, so the
server cannot derive the media key even from its own database.

## Calls

1-1 audio/video calls use LiveKit for media; this server only mints
the join token (`POST /calls/token`, identity always from the
authenticated account — never from the request body) while ring
setup rides the `/ws` signal frames. Without the three `LIVEKIT_*`
vars the route answers 503 instead of faking a token.

## API

Base URL locally: `http://localhost:3000`. Auth: Bearer token
unless noted.

| Method & path                                                                                                              | Auth       | What it does                                                              |
| -------------------------------------------------------------------------------------------------------------------------- | ---------- | ------------------------------------------------------------------------- |
| `GET /health`                                                                                                              | —          | `{"status":"ok","version":"1.5.7","phase":1}`                             |
| `GET /app/latest`                                                                                                          | —          | Latest Android release (version, APK sizes) for the web download card     |
| `POST /register` · `POST /login` · `POST /auth/user-form`                                                                  | —          | Create account / log in / one-form login-or-register                      |
| `POST /account/delete`                                                                                                     | Bearer     | Delete account (recovery words required)                                  |
| `GET /users/:username/exists` · `/public-key` · `/profile` · `/presence` · `/avatar`                                       | —          | Exact-username lookups (no listing, anti-spam)                            |
| `POST /users/me/display-name` · `/users/me/username` · `/users/me/avatar` · `/users/me/fcm-token`                          | Bearer     | Own profile updates                                                       |
| `POST /recovery/start` · `/confirm` · `/cancel` · `GET /recovery/status`                                                   | — / Bearer | 12-word recovery flow (24h delay, cancellable)                            |
| `GET /ws?token=…[&device_id=…]`                                                                                            | token      | Message + signal relay (legacy slot or linked device)                     |
| `POST /devices/register` · `GET /devices` · `DELETE /devices/:id` · `POST /devices/:id/approve`                            | Bearer     | Device lifecycle                                                          |
| `POST /devices/:id/prekeys` · `GET /devices/:id/prekeys`                                                                   | Bearer / — | Upload / fetch a device bundle (consumes one one-time prekey)             |
| `GET /users/:username/devices`                                                                                             | —          | A user's approved devices (what senders encrypt for)                      |
| `POST /link/start` · `GET /link/status` · `POST /link/approve`                                                             | — / Bearer | QR sign-in flow                                                           |
| `POST /groups` · `GET /groups/mine` · `POST /groups/:id/messages`                                                          | Bearer     | Groups: create, list, send                                                |
| `POST /groups/:id/rename` · `/nickname` · `/members` · `/leave` · `/invite` · `GET /groups/:id`                            | Bearer     | Group management                                                          |
| `GET /invite/:username` · `GET /invite-group/:code` · `GET /group-invite/:code`                                            | —          | Invite landing pages                                                      |
| `POST /media/upload?kind=…` · `GET /media/:id`                                                                             | Bearer     | Chunked encrypted-media upload / download (deleted after delivery window) |
| `POST /stories` · `GET /stories/feed` · `GET /stories/:id/media` · `/thumb` · `/view` · `/viewers` · `DELETE /stories/:id` | Bearer     | Stories                                                                   |
| `POST /share/create` · `/join` · `/revoke` · `GET /share/info` · `GET /share/:roomId`                                      | Bearer / — | Screen/camera share sessions + browser watch page                         |
| `GET /relay/share`                                                                                                         | token / —  | Share frame relay WebSocket (browser viewers: no token, receive-only)     |
| `POST /calls/token`                                                                                                        | Bearer     | LiveKit join token for a 1-1 call                                         |
| `POST /keys` · `GET /keys/:username` · `POST /prekeys` · `GET /prekeys/:username` · `GET /prekeys/me`                      | Bearer / — | Legacy key/prekey endpoints (pre-multi-device clients)                    |
| `POST /receipts`                                                                                                           | Bearer     | Delivery/read receipts                                                    |

## Project layout

```
tabut-server/
├── Cargo.toml
├── .env.example
├── MULTIDEVICE.md        # multi-device protocol spec
├── MIGRATION.md          # deploy / rollback notes
├── systemd/              # optional VPS unit
└── src/
    ├── main.rs           # routes, janitor, startup
    ├── handlers.rs       # auth, users, groups, recovery
    ├── devices.rs        # devices, prekeys, QR link flow
    ├── ws.rs             # WebSocket relay + fan-out
    ├── relay.rs          # screen/camera share frame relay
    ├── share.rs          # share sessions + watch page
    ├── media.rs          # chunked encrypted media
    ├── stories.rs        # stories
    ├── calls.rs          # LiveKit token minting
    ├── backup.rs         # encrypted DB backup/restore
    ├── ratelimit.rs      # per-real-IP rate limiter
    ├── fcm.rs            # push notifications
    └── db.rs             # SQLite schema + queries
```

## Versions

| Piece        | Version                         |
| ------------ | ------------------------------- |
| Tabut Server | **1.5.7**                       |
| Phone app    | v3.14.4 (GitHub release v3.8.3) |
| Tabut Web    | v1.4.30                         |

Deploy order when server + web change together: **server first**,
then web — and confirm `GET /health` reports the new version
before calling the deploy done.
