# Ludo Meme server

Game server, wallet ledger, phone-number + PIN login and push sender for the Ludo Meme (agon) Android app.
Plain Node 22 (no build step), two dependencies (`pg`, `ws`), no Firebase, no SMS, no third-party account needed to run it.

## What is built and what is not

| Area | State |
|---|---|
| Ludo (2-4 players) and Checkers rules, turn clocks, forfeits, resign, draw offers, chat, spectators, reconnect/resume | Built and unit tested |
| Practice games against robots (stake 0) | Built and tested |
| Matchmaking queues, private rooms with codes, lobby ready/start | Built and tested |
| Number + PIN login, lockout, new-device recovery code, refresh-token rotation, device revoke | Built and tested |
| Wallet ledger: stake holds, settlement, fee, draw refunds, idempotent postings | Built; maths + flow tested in memory, **SQL not yet run on Postgres** (see "Prove it" below) |
| Deposits and signed withdrawals | Built behind switches that are **off**. No real payment provider adapter (see below) |
| Push: Web Push + VAPID worker for UnifiedPush endpoints | Built and tested (encryption round trip, SSRF guard); not tried against a real distributor |
| Protocol v2 (app contract: envelope, idempotency keys, device challenges + Key Attestation, two-step enrolment, step-up + signed withdrawals, claims, challenges/rematch, support attachments, WS v2 frames) | Built; covered by `test/contract.test.js` over real HTTP on the memory store |
| Clubs create/join/leave, tournament register/unregister, KYC submission | Built (KYC is a manual-review queue). **Tournament brackets are not built**: `queue.join mode=tournament` answers `unavailable` |
| Admin tool | **Not built** |
| SasPay integration | **Not built.** Needs SasPay's API documentation |

Tests: `npm test` runs 99 tests plus 10 database tests that are skipped unless you point them at a Postgres.

See `REMAINING.md` for the open work list.

## Prove it before trusting it (30 minutes)

1. `npm install` then `npm test` (should show 89 pass, 10 skipped).
2. Create a **staging** Supabase project, run `db/schema.sql` in its SQL editor (use a fresh project: the script
   uses `create table if not exists`, so a pre-existing `profiles` or `wallets` table with other columns would be left as is).
3. `DATABASE_URL=... RUN_DB_TESTS=1 npm run test:db` against that staging database. This is the only check of the money SQL:
   all-or-nothing holds, double settlement, double webhook, two matches racing for one wallet, and that the app role cannot read other people's rows.
   **Do not enable `PAID_PLAY_ENABLED` until this passes.**

## Protocol v2 settings (new)
| Variable | Meaning |
|---|---|
| `ATTESTATION_MODE` | `enforce` (default in production), `log`, or `off` (default elsewhere). Enforce verifies the Android Key Attestation chain of every newly registered key |
| `ATTESTATION_ROOTS` | Comma-separated SHA-256 fingerprints (hex) of the trusted attestation root certificates. **Required in production when enforcing**; take them from Google's published roots |
| `PIN_LENGTH` | 6 to 12, default 6; sent to the app in `/config` with a list of at least 100 blocked PIN hashes |
| `BLOCKED_VERSIONS` | Comma-separated app versions answered with `unsupported_version` |
| `PUBLIC_BASE_URL` | Used to build attachment upload URLs |

Hashing is **scrypt**, not Argon2id as the contract names: Node 22 has no built-in Argon2. Swap it in `src/auth/pin.js` if you add a native module.
The WebSocket authenticates with `Authorization: Bearer` and `X-Device-Id` headers; the old `?token=` query is gone.

## Run locally without a database

`STORE=memory npm start` (needs `npm install` once). Nothing is saved and paid play is off. Add `ALLOW_MOCK_PAYMENTS=true
PAYMENTS_ENABLED=true PAID_PLAY_ENABLED=true` to try deposits and stakes with fake money. The app refuses plain `http`, so to
point a phone at a local server use an HTTPS tunnel.

## Deploy to Render (Frankfurt)

1. **Supabase**: new project in an EU region. Run `db/schema.sql`. Copy the *Transaction pooler* connection string (port 6543).
2. **JWT secret**: the app talks to Supabase directly for wallet, profile and notifications, so Supabase must accept the tokens
   this server signs. Set `JWT_SECRET` to the project's JWT secret (Project Settings > API). Newer Supabase projects use
   asymmetric signing keys; check in your dashboard that the legacy shared secret is still available, otherwise tokens will be
   rejected by Supabase (the server itself works either way). **Verify this on staging first.**
3. Put this folder in a Git repo, then Render > New > Blueprint. Fill the `sync: false` values. `PIN_PEPPER` is generated once;
   copy it somewhere safe, changing it later invalidates every PIN.
4. `npm run vapid` locally to create push keys; set `VAPID_PUBLIC_KEY`, `VAPID_PRIVATE_KEY` and `VAPID_SUBJECT` on the service. The push sender runs inside the same process (`RUN_WORKER=true`); `npm run worker` still works if you prefer a separate service.
5. In the Android app's `local.properties` (staging): `STAGING_API_BASE_URL=https://<api>.onrender.com/v1`,
   `STAGING_WS_URL=wss://<api>.onrender.com/ws`, plus the Supabase URL and anon key.
6. Fill `core.app_config` (countries with mobile-money networks, `stake_tiers`, `wallet_limits`, `wallet_fees`), for example:
   `update core.app_config set value = '{"ludo":[500,1000,2000],"checkers":[500,1000]}' where key='stake_tiers';`
7. Commit the `package-lock.json` that `npm install` creates, then change the build command to `npm ci --omit=dev`.

Use a **paid** Render instance: free ones sleep after 15 minutes. Keep **one** instance (see Scaling).

## How a restart is survived
Every state change saves the match to the database. On SIGTERM the server saves all live matches, closes sockets with
code 1012, and exits; on boot it reloads them. Players' apps reconnect and send `match.resume`. Each restored turn clock gets at
least 8 seconds, so nobody is penalised for a deploy. Payments and settlement are retried until they succeed; if settlement
still fails the log shows `FINISH FAILED - needs manual reconciliation` with the match id.

## Security model (short)
- PIN: 6-12 digits, weak PINs refused, scrypt (memory-hard) + a secret pepper, constant-time compare. Five wrong tries lock a
  number for 15 minutes, doubling to 24 h; unknown numbers lock identically so numbers cannot be probed.
- Without SMS the server cannot know someone owns a number. A number becomes **verified only when a real payment arrives from it**;
  unverified accounts cannot withdraw. A new device needs the recovery code and cannot withdraw for 72 hours.
- Withdrawals need the PIN again, a one-time challenge, and a signature from the phone's hardware-backed key (no replay possible).
- Refresh tokens rotate; reusing an old one revokes the whole chain. Revoked devices lose their sockets and sessions.
- Money paths are idempotent and use row locks in a fixed order. Production refuses to start with weak secrets or mock payments.
- Push endpoints are user-supplied URLs: https only, no IPs/localhost/odd ports, and every resolved address is checked before sending.

## Known limitations and decisions that are yours
- **Lockout can be abused**: anyone can lock a known number by guessing wrong 5 times. The usual fix is per-device allowances; not done yet.
- **Number squatting** is handled by claims: several unverified holders may share a number, and the first verified payment from it displaces the others.
- **Attestation** is verified (chain, challenge, hardware level) only with `ATTESTATION_MODE` on and roots configured; test the real Pixel chain on staging first.
- **Not built**: tournament brackets, per-game stats in `profiles.stats`, Argon2id, `dice`/`moved` `match.event` frames. The Postgres store passes a statement-by-statement check against the schema but was not run end-to-end here (no Node driver offline): run `npm run test:db` on staging.
- **Fee 10%, 72 h device delay, PIN length, `timed` mode (treated as 15-second turns, 4 pawns)** are my placeholders. Decide them.
- **One instance only**: matches live in memory (and the DB). Running two instances would split players. Scaling later needs
  room routing or shared pub/sub.
- **Dice** use the OS secure random generator. If you need provable fairness, add commit-reveal later.
- **Leaderboards** are computed live by views; fine for thousands of players, add caching beyond that.
- **Payments**: `src/wallet/provider.js` fails closed. A SasPay adapter must be written from their documentation (routes, request
  signing, webhook format, the field carrying the payer's number).

## App changes still needed (the server is ahead of the app)
The server now follows the app's `docs/contract/*` (schema revision 2). Remaining checks are on a real device and staging:
1. Run the app against a staging server with `ATTESTATION_MODE=log` first and read the log for attestation problems before enforcing.
2. Confirm Supabase realtime on the `user_id` columns of `wallets`, `notifications` and `profiles`.
3. Confirm the Android build (not run here).
