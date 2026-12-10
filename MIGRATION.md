# Migrating to 1.5.0 (multi-device)

## Deploy — like any 1.4.0 release

1. Build the 1.5.0 binary (`cargo build --release`) and deploy it
   exactly as 1.4.0 was deployed (same Render service, same env,
   same `DATABASE_PATH`).
2. On first boot the server creates three new tables with
   `CREATE TABLE IF NOT EXISTS` (`devices`, `device_prekeys`,
   `pending_device_envelopes` — see MULTIDEVICE.md §6). A 1.4.0
   database gains the tables on first boot; a database that
   already has them is untouched.
3. `/health` reports `{"status":"ok","version":"1.5.0","phase":1}`.
4. No data migration, no backfill, no config change, no new env
   var. No existing table is altered (no `ALTER`, no dropped
   columns), no existing route changes shape.

## Compatibility — old clients keep working unchanged

- A client that sends no device information experiences **exactly
  1.4.0 behaviour**: `/register`, `/login`, `/ws?token=` (no
  `device_id`), `/prekeys/*`, `/keys/*`, `/groups/*`, `/stories/*`,
  `/share/*`, `/calls/token`, `/media/*`, `/recovery/*`,
  `/receipts`, FCM — all unchanged in request shape, response
  shape, and behaviour.
- Old phone app versions (any version that works against 1.4.0)
  keep working against 1.5.0 with no update.
- The one deliberate behaviour change, and it is strictly more
  reliable: group fan-out now routes through the same 60s
  freshness check as 1-1 delivery. In 1.4.0 a dead/stale legacy
  socket silently swallowed a group message (raw channel send,
  no liveness check). In 1.5.0 that socket's copy is stored
  instead and delivered on reconnect. For healthy clients the
  observable behaviour is identical (live delivery, same frame).

## Rollback — redeploy the 1.4.0 binary

1. Deploy the 1.4.0 binary against the same database.
2. The 1.4.0 code never reads the three new tables, so they sit
   unused. **No data loss**: users, envelopes, groups, stories,
   media, recovery state are all in the untouched 1.4.0 tables.
3. Devices registered while 1.5.0 was live are simply ignored by
   1.4.0 (their rows stay in `devices` and work again if 1.5.0
   is redeployed). Per-device envelopes stored while 1.5.0 was
   live are never delivered by 1.4.0 — they were addressed to
   devices 1.4.0 does not know about, and they expire with the
   7-day janitor like any other stored envelope.
4. Re-deploying 1.5.0 later picks everything up again — the
   tables are `CREATE IF NOT EXISTS`, so nothing is lost or
   duplicated.

## After deploy — what to check

- `/health` shows `1.5.0`.
- Log in from the phone (legacy path) and send a 1-1 message to
  another phone — delivered live, as before.
- Register a device (`POST /devices/register`), approve it from
  the phone, list it (`GET /devices`), upload + fetch its prekeys
  — see MULTIDEVICE.md §3 for the exact calls.
- Connect `/ws?token=...&device_id=<id>` and send a message
  `to_device` — the device receives it and the phone does not.
