# Multi-device (server 1.5.0) — Signal-style per-device keys

Tabut 1.5.0 adds a second device (the web client) as a **real second
device with its own X25519 identity + prekeys** — the Signal model —
while keeping every 1.4.0 client working byte-identically. The server
stays what it always was: a directory of public keys and a postman
for opaque envelopes. **It never does crypto and never decrypts
anything.**

> Scope: this document is the server-side spec for the **phone-app**
> and **web** implementers. The 1.5.0 server is done; the web
> TypeScript E2EE and the Kotlin phone-app per-device encryption are
> separate next steps.

## 0. The one idea

A user is not one key any more — they are a **set of devices**, each
with its own identity:

- **Legacy slot** — the phone, device id `""`. Everything 1.4.0 did
  lives here: the single X25519 identity key (`/keys`), the single
  prekey set (`/prekeys`), the single socket (`/ws?token=`), the
  single FCM token. A client that sends no device information gets
  exactly 1.4.0 behaviour.
- **Device slots** — each extra device has its own `device_id`, its
  own X25519 identity keypair, its own signed + one-time prekeys,
  its own socket (`/ws?token=...&device_id=<id>`), its own offline
  envelope store. A sender encrypts **once per device**.

The phone app's existing ratchet (`E2eeService.kt`, app 3.13.6) is
keyed per peer username; per-device support means keying the same
machinery per **(peer username, device id)** and fetching a bundle
per device (Section 4).

## 1. Device ids

- Format: `[A-Za-z0-9_-]{4,64}` — exactly what the phone's
  `LinkedDevicesStore.parse()` accepts. The server enforces it on
  register and on `/ws`.
- A client may generate its own id, or omit `device_id` on register
  and the server generates a random 32-character one.
- **The QR code IS the device id.** The web shows
  `tabut://link-device/<device_id>?name=<name>` and the phone
  scanner accepts it as a link code. No separate pairing token.
- Max **10 devices per user** (register returns 409 past that).

## 2. Linking flow (phone approves the web)

```
web:  generate X25519 identity keypair (private key NEVER leaves the web)
web:  POST /devices/register  {device_id?, name, platform, public_key}
        -> {device_id, name, platform, approved:false, created_at}
web:  show QR  tabut://link-device/<device_id>?name=<name>
      poll GET /devices until approved == true
phone: scan QR -> POST /devices/:device_id/approve   (authed, own device only)
web:  POST /devices/:device_id/prekeys  {signed_prekey, one_time_prekeys}
web:  connect /ws?token=...&device_id=<device_id>
```

- A device starts **unapproved**. While unapproved it is invisible
  to senders (`GET /users/:username/devices` lists approved only,
  `GET /devices/:id/prekeys` 404s) and its `/ws` is refused with
  close code **4403**. Approval is the phone's job — only the
  account owner can approve, and only their own device (403
  otherwise).
- Approving is a deliberate tap on the phone, not automatic: a
  stolen password alone must never silently add a second device
  that receives the user's messages.
- Unlink any time: `DELETE /devices/:device_id` removes the device,
  its prekeys and its pending envelopes, and drops its live socket
  entry at once (a deleted device stops receiving immediately).
- `GET /devices` lists the caller's own devices, approved and
  unapproved, oldest first — this is what the web polls while
  waiting for approval.

## 3. HTTP endpoints (new in 1.5.0)

Auth is the same as everywhere else: `Authorization: Bearer <token>`
or `?token=<token>`. Errors use the standard `{"error": "..."}`
shape.

| Method & path | Auth | What it does |
|---|---|---|
| `POST /devices/register` | Bearer | Register a device. Body `{device_id?, name?, platform?, public_key}` — `public_key` is the device's X25519 identity public key, base64 of exactly 32 bytes (required). Returns `{device_id, name, platform, approved:false, created_at}`. 400 bad id/key, 409 duplicate id or >10 devices. Rate-limited 10/hour/IP. |
| `GET /devices` | Bearer | Own devices: `{devices:[{device_id, name, platform, public_key, approved, created_at, last_seen_at}]}`. |
| `DELETE /devices/:device_id` | Bearer | Unlink own device (+ its prekeys + pending envelopes). 404 missing, 403 another user's. Returns `{deleted:true}`. |
| `POST /devices/:device_id/approve` | Bearer | Approve own device (the phone after scanning the QR). 404/403 as above. Returns `{device_id, approved:true}`. Rate-limited 30/min/IP. |
| `POST /devices/:device_id/prekeys` | Bearer | Upload the device's prekeys — **mirrors `POST /prekeys` exactly**: body `{signed_prekey:{id, public_key}?, one_time_prekeys:[{id, public_key}]}`; a signed prekey **replaces** the device's whole set, an OPK-only batch only adds. Returns `{ok:true, onetime_count}`. |
| `GET /devices/:device_id/prekeys` | Bearer | Fetch the device's bundle and **consume the oldest one-time prekey atomically** — mirrors `GET /prekeys/:username`. Returns `{device_id, signed_prekey:{id, public_key}, one_time_prekey:{id, public_key}|null, onetime_remaining}`. Unknown device, unapproved device, or no prekeys all answer **404** (same answer — a sender must never learn which). Rate-limited 30/min/IP. |
| `GET /users/:username/devices` | — | The **approved** devices of a user: `{username, devices:[{device_id, public_key, platform, approved:true}]}`. Public, rate-limited 30/min/IP (like `/users/:username/public-key`). No prekey material here — this is what a sender reads to encrypt once per device. Unknown user → 404; known user with none → `{devices: []}`. |

The legacy endpoints are untouched: `/prekeys/*` and `/keys/*`
keep serving the phone's single identity exactly as in 1.4.0.

## 4. Per-device X3DH / Double Ratchet (client-side)

The server stores public keys and forwards opaque envelopes. All
crypto is the client's, using the exact wire format the phone app
already uses — `E2eeService.kt` in the Tabut app 3.13.6
(`app/src/main/kotlin/com/example/app/data/remote/E2eeService.kt`):

- **Wire format** — `pack()`: prefix `e2ee3.<spkId>.<opkId>.` when
  a signed prekey was used, else `e2ee2.`, then
  `b64url(dhPub) + "." + counter + "." + b64url(nonce) + "." +
  b64url(ciphertext) + "." + b64url(tag)`. AES-256-GCM.
- **X3DH sender** — `tryX3dhInit`: DH1 = X25519(ownPriv, spkPub),
  DH2 = X25519(ekPriv, peerIdentityPub), DH3 = X25519(ekPriv, spkPub),
  DH4 = X25519(ekPriv, opkPub) if present; SK = HKDF(concat,
  salt=null, info=`"tabut-x3dh-v1"`, 32); root = HKDF(SK, null,
  info=`"tabut-ratchet-root-v2"`, 32).
- **X3DH receiver** — `x3dhReceiverSecret`: DH1 = X25519(spkPriv,
  senderIdentity), DH2 = X25519(ownPriv, senderDh), DH3 =
  X25519(spkPriv, senderDh), DH4 = X25519(opkPriv, senderDh).
- **Static 1-1 key** — HKDF(X25519(ownPriv, peerPub), salt=null,
  info=`"tabut-e2ee-v1"`, 32).
- **Prekey top-up** — `ensurePrekeys` (signed prekey id 1 +
  one-time prekeys); the web must do the same for its own device
  id, uploading via `POST /devices/:device_id/prekeys`.

**Sending a 1-1 message to a multi-device user (sender's job):**

1. `GET /users/<them>/devices` → their approved devices
   (each with its `public_key` = that device's identity key).
2. For **each** device: `GET /devices/<id>/prekeys` → that
   device's bundle (consumes one OPK — one bundle per device, not
   one shared bundle).
3. Run the X3DH + ratchet init **once per device** with that
   device's identity key and bundle — the same `encryptFor`
   machinery, keyed per (peer username, device id) instead of per
   peer username alone. The result is one envelope per device.
4. Send each envelope as its own `"send"` frame with
   `"to_device": "<id>"` (Section 5). **Also** send the legacy
   envelope (encrypted for the phone's identity via `/prekeys/<them>`
   + `/keys/<them>`) as a plain `"send"` with no `to_device` — the
   phone's legacy slot is not a device and is only reached that way.
5. **Sync (your own other devices):** for each of your own other
   devices, send a copy as `{"type":"send","to":<own username>,
   "to_device":<own other device id>,"envelope":<sync envelope>,
   "sync":true,"id":<a DISTINCT client_msg_id>}`. The envelope is
   encrypted for that device (same per-device machinery — the
   device is just another recipient). The server delivers it like
   any addressed send, and the delivered frame carries
   `"sync": true` so the device files it as its own sent message
   instead of an incoming one. **The sync copy MUST use a different
   `id` from the primary send** — the server dedups on `id`
   (Section 5), so reusing the primary send's id would silently
   swallow the sync copy.

**Receiving:** a device decrypts with its own identity key + its
own prekeys, exactly as the phone does today. A `"sync": true`
frame is filed as sent-by-me, never rendered as incoming.

**Groups:** group envelopes are server-built plaintext (base64
JSON), so every device reads them with no extra crypto — the
server fans each group message out to **all** of a member's slots
(live) and stores a copy per slot that is offline. Group sending
from a device needs no change: `POST /groups/:id/messages` works
from any authed client. (Phone-side group crypto uses
`encryptGroupDetailed` / `encryptGroupWithSelf` /
`decryptGroup` — unchanged by 1.5.0.)

## 5. WebSocket frames (1.5.0 additions)

Connect: `GET /ws?token=<token>&device_id=<id>`.

- **No `device_id`** → the legacy slot (`""`), exactly 1.4.0: one
  socket per user, a reconnect replacing it.
- **With `device_id`** → the socket registers under
  `(user_id, device_id)`. The device must exist, belong to the
  token owner, **and be approved**, otherwise the upgrade is
  answered with an immediate close and nothing else:
  - `4401` — unknown device (bad format or no such device id)
  - `4403` — device belongs to another user, or not approved yet
- A legacy connect replaces **only** the legacy slot; a device
  connect replaces **only** that device's socket. Phone and web
  stay connected at the same time — neither steals the other's
  live delivery any more (1.4.0 kept one socket per user, last
  connect winning).

### `"send"` — optional `"to_device"`, optional `"sync"`

```jsonc
// to one device only (a per-device envelope from Section 4)
{"type":"send","to":"duckyou","to_device":"duck-web",
 "envelope":"<opaque, base64>","id":"<client_msg_id>"}
// sync copy to your own other device
{"type":"send","to":"professor","to_device":"prof-web",
 "envelope":"<opaque>","sync":true,"id":"<distinct client_msg_id>"}
// legacy (no to_device) — unchanged 1.4.0 behaviour
{"type":"send","to":"duckyou","envelope":"<opaque>","id":"<client_msg_id>"}
```

- With `"to_device"`: deliver **only** to that (user, device) —
  live socket if present, else store in that device's offline
  store. The device must exist, belong to the recipient, and be
  approved, else the send fails with `404 "no such device"` (the
  sender never learns which of those three it is). Reply is
  `{"type":"sent","id":...}` when live, `{"type":"queued","id":...}`
  when stored.
- **No FCM on the device path.** The FCM token is the phone's;
  there is no push token for a device. An offline device's copy
  simply waits for its next connect. (The legacy path keeps its
  existing immediate + 20s-delayed FCM behaviour unchanged.)
- Without `"to_device"`: the legacy path, unchanged — legacy
  socket only, legacy offline store, FCM.
- **Dedup:** the server dedups on `id` (`client_msg_id`) across
  both paths — one shared `sent_envelopes` table. A retry of the
  same id is answered `"sent"` and is NOT re-forwarded or
  re-stored, whichever slot it targeted first. (This is why a sync
  copy needs its own distinct id.)
- **Delivered frame:** `{"type":"message","from":<sender id>,
  "envelope":<opaque>,"id":<envelope id>,"sync":true?}` — the
  `"sync"` field appears only on sync copies. It is an **additive**
  field: legacy clients parse frames with `JSONObject.optString`
  (`TabutSocket.kt`, app 3.13.6) and ignore unknown keys, so a
  1.4.0 phone is unaffected by a frame that carries it.
- The server never inspects envelope contents — it stores and
  forwards opaque strings only.

### `"ack"` — scoped to the acking socket

```jsonc
{"type":"ack","id":"<envelope id>"}
```

Deletes **only** that socket's stored copies: the legacy table
for the legacy slot, the per-device table for a device slot. A
group message stored for three slots is acked away slot by slot,
never all at once.

### On connect — pending envelopes

- Legacy slot: the legacy pending envelopes, exactly as 1.4.0.
- Device slot: that device's pending envelopes, each re-flagged
  `"sync": true` when it was stored as a sync copy.
- Only the copies whose frame the socket accepted are deleted;
  the rest stay stored for the next connect.

### Receipts (`"delivered"` / `"read"`) — fan out to all slots

```jsonc
{"type":"delivered","to":"<sender username>","id":"<envelope id>"}
```

The receipt is forwarded to **all live sockets** of the original
sender (legacy + devices), so phone and web both update their
ticks. For a legacy-only sender this is the same single socket as
1.4.0. The receipt is also recorded, so an offline sender still
gets it on their next connect (whichever socket connects first
picks it up, then it is deleted — same as 1.4.0; see Known
limitations). `POST /receipts` behaves the same way.

### Typing / signal — `"to_device"` honoured

```jsonc
{"type":"typing","to":"duckyou","to_device":"duck-web"}
{"type":"signal","to":"duckyou","to_device":"duck-web","payload":{...}}
```

With `"to_device"` the frame goes only to that slot (404 for an
unknown/unapproved/other-user device). **Calls are phone-only:**
a signal offer to an offline device is answered
`{"type":"error","message":"device offline"}` — no pending call,
no FCM ring; a device never rings. Without `"to_device"` the
legacy path runs unchanged, including the pending-call (45s) +
FCM push-to-ring for an offline phone.

### Groups — fan-out to every slot

For each member, the server tries **every** live slot (legacy +
devices) and stores a copy for every slot that is not live —
legacy table for the legacy slot, per-device table per device. A
member with no devices behaves exactly like 1.4.0 (one live
attempt + legacy store if offline). This covers group messages
(`POST /groups/:id/messages`) and the `group-meta` /
`group-event` fan-outs (rename, add/remove, photo, nickname).

One reliability note: 1.4.0's group fan-out did a raw channel
send with no freshness check, so a dead/stale legacy socket
silently swallowed the message. 1.5.0 routes group delivery
through the same 60s-freshness check as 1-1 delivery, so a stale
socket now gets a stored copy instead — strictly more reliable,
same observable behaviour for healthy clients.

### Presence — per user, not per device

`is_peer_online` / the `"presence"` broadcast stay per-user: a
user is online when **any** of their sockets is live and fresh.
The user goes offline (presence broadcast + `last_seen_at`) only
when **no** socket remains for them. `devices.last_seen_at` is
updated per device on connect, on any frame (throttled to ~once
a minute), and on disconnect.

## 6. New tables (SQLite, `CREATE TABLE IF NOT EXISTS`)

No existing table is altered. Rollback = redeploy the 1.4.0
binary; the new tables are ignored (see MIGRATION.md).

```sql
devices (device_id TEXT PRIMARY KEY, user_id TEXT NOT NULL,
         name TEXT, platform TEXT, public_key TEXT,
         approved INTEGER NOT NULL DEFAULT 0,
         created_at INTEGER, last_seen_at INTEGER)

device_prekeys (device_id TEXT NOT NULL, kind TEXT NOT NULL,
         key_id INTEGER NOT NULL, public_key TEXT NOT NULL,
         created_at INTEGER,
         PRIMARY KEY(device_id, kind, key_id))
-- kind = "signed" (id 1, replaced as a whole on upload) or
-- "onetime" (consumed FIFO, lowest id first), mirroring `prekeys`.

pending_device_envelopes (
         envelope_id TEXT NOT NULL, user_id TEXT NOT NULL,
         device_id TEXT NOT NULL, from_user_id TEXT NOT NULL,
         envelope TEXT NOT NULL, sync INTEGER NOT NULL DEFAULT 0,
         created_at INTEGER,
         PRIMARY KEY(envelope_id, device_id))
-- `sync` is a deliberate extra column beyond the original
-- 1.5.0 sketch: a stored sync copy must still deliver with
-- "sync": true, and the flag has to live somewhere. It is
-- server-side bookkeeping only — never shown to any client
-- except as the "sync" frame field.
```

Janitor: per-device envelopes older than 7 days are deleted with
the legacy ones; deleting an inactive user (30-day rule) also
deletes their devices, device prekeys and per-device envelopes.

## 7. Known limitations (documented, not bugs)

- **Pending receipts go to whichever socket connects first.**
  The `delivery_receipts` table is still keyed per user, not per
  slot — an offline sender's pending receipts are delivered once,
  to the first socket that connects, then deleted. Live receipts
  fan out to all slots; only the stored-and-replayed case is
  first-socket-wins.
- **No FCM for devices.** A web device that is closed gets no
  push; it learns about new messages on its next connect (or by
  polling). The phone's FCM token is per-user and belongs to the
  legacy slot.
- **Calls are phone-only.** No pending call, no ring, no LiveKit
  offer is ever routed to a device socket.
- **A device never receives the legacy store.** Envelopes sent
  before a device was linked, or sent without `to_device`, live
  only in the legacy table and are only ever delivered to the
  legacy slot. Old messages are not backfilled — by design (the
  user said old messages are not required; only current messages
  and anything from now on).
- **One socket per (user, device).** A second browser tab
  connecting as the same device replaces the first tab's socket,
  exactly like the legacy slot.
- **The phone's buddy list does not sync.** Buddies are a local
  Room DB on the phone with no server endpoint — unchanged by
  1.5.0. The web builds its people list from `/groups/mine`
  members instead (as Tabut Web 1.0.1 already does).

## 8. What the server does NOT do

- No crypto, no key generation for clients, no decryption, no
  plaintext reading. Envelopes are opaque strings.
- No device-to-device sync of message history, contacts, or
  settings — sync is per-message, via the sender's explicit sync
  copies.
- No change to registration, login, recovery, stories, share,
  media, or calls for legacy clients.
