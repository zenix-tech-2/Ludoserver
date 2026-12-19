# Remaining work (for the next update)

Status after the protocol v2 update: 99 tests (89 pass, 10 database tests skipped without a Postgres). The app's Android build was not run.

## 1. Must verify before going live
- [ ] Run `DATABASE_URL=... RUN_DB_TESTS=1 npm run test:db` on a staging Postgres. `src/store/pg.js` was only checked statement by statement against `db/schema.sql` (all 169 statements prepare); it has never run end to end because the Node `pg` driver could not be installed offline.
- [ ] Apply `db/schema.sql` to a fresh staging Supabase project (it applies twice cleanly on plain Postgres with `anon`/`authenticated` roles created).
- [ ] Confirm Supabase realtime works on the new generated `user_id` columns of `wallets`, `notifications`, `profiles`, and on the views the app reads.
- [ ] Set `ATTESTATION_ROOTS` (SHA-256 fingerprints of Google's Key Attestation roots). Start with `ATTESTATION_MODE=log`, test a real Pixel chain, then switch to `enforce`.
- [ ] Build and run the Android app against staging: sign-up, ack, login, new device, step-up, signed withdrawal, WebSocket lobby and a live match.
- [ ] Do not enable `PAID_PLAY_ENABLED` until the database tests pass.

## 2. Not built
- [ ] **Tournament brackets.** Registration and unregistration work (entry fee goes through the ledger); `queue.join mode=tournament` returns `unavailable`. Needs bracket creation, match scheduling, prize payout.
- [ ] **Per-game stats** in `profiles.stats` (only totals are tracked).
- [ ] **`dice` and `moved` `match.event` frames** from `ws.asyncapi.yaml`.
- [ ] **Argon2id.** PIN and recovery-code hashing is scrypt (Node 22 has no built-in Argon2). Swap in `src/auth/pin.js` if a native module is acceptable.
- [ ] **Payment provider adapter** (SasPay): `src/wallet/provider.js` fails closed; needs their API docs (request signing, webhook format, payer-number field).
- [ ] **Admin tool**: KYC review queue, withdrawal review/approval, support replies from staff, displaced-account review (`players.review_required`).
- [ ] **Club chat and club messages endpoints** (tables and views exist, no write route).

## 3. Known limits and decisions that are yours
- One server instance only: live matches are in memory (and saved to the DB). Two instances would split players; scaling needs room routing or shared pub/sub.
- Lockout can be abused: anyone can lock a known number with wrong PINs (per-device counters reduce but do not remove this).
- Missing `Idempotency-Key` returns `invalid_key` (400) because the contract's error enum has no dedicated code.
- Placeholders to decide: 10% fee, 72 h new-device delay, 24 h destination cooldown, `timed` mode (15 s turns), 60 s offer lifetime.
- Dice use the OS secure random generator; add commit-reveal if provable fairness is needed.
- Leaderboards are live views; add caching beyond a few thousand players.

## 4. Test gaps
- The old HTTP tests were replaced by `test/contract.test.js`. Not re-covered yet: push registration (safe https endpoints), region block on signup, a full paid-match money loop through the manager (the memory store refuses paid holds), restart restore over WebSocket.
- No automated test for `pg.js` beyond the skipped database tests; add tests for tickets, clubs, tournaments, offers and withdrawals there.
