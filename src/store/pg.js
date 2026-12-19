// All SQL lives here. Money operations run inside one transaction with row locks taken in a fixed order.
import { tx } from '../db.js';
import { randomBytes } from 'node:crypto';
import { ApiError } from '../util.js';

const destinationSelect = `select id, msisdn, country, network, to_char(verified_at at time zone 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"') as verified_at,
  to_char(cooldown_until at time zone 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"') as cooldown_until, name_match, registered_name from core.destinations`;
/** Keep the denormalised copy the app reads from public.profiles in step with core.destinations. */
async function syncDestinations(c, playerId) {
  await c.query(
    `update public.profiles set payout_destinations = coalesce((select jsonb_agg(to_jsonb(d)) from (${destinationSelect} where player_id = $1 order by verified_at) d), '[]'::jsonb) where id = $1`,
    [playerId],
  );
}

const uniq = (e, name) => e.code === '23505' && (!name || String(e.constraint ?? '').includes(name));

export function createPgRepo(pool) {
  const q = (text, params) => pool.query(text, params);
  const one = async (text, params) => (await pool.query(text, params)).rows[0] ?? null;
  const T = (fn) => tx(pool, fn);

  return {
    pool,
    ready: () => q('select 1'),

    // ---------------------------------------------------------------- auth
    throttleGet: (hash) => one('select failed, locked_until from core.auth_throttle where phone_hash = $1', [hash]),
    async throttleFail(hash, lockFn) {
      // Insert-or-increment is one atomic statement, so two simultaneous first failures cannot both record "1".
      return T(async (c) => {
        const failed = (await c.query(
          `insert into core.auth_throttle (phone_hash, failed, updated_at) values ($1, 1, now())
           on conflict (phone_hash) do update set failed = core.auth_throttle.failed + 1, updated_at = now() returning failed`, [hash])).rows[0].failed;
        const secs = lockFn(failed);
        const lockedUntil = secs ? new Date(Date.now() + secs * 1000) : null;
        await c.query('update core.auth_throttle set locked_until = $2 where phone_hash = $1', [hash, lockedUntil]);
        return { failed, lockedUntil };
      });
    },
    async throttleClear(hash) {
      await q('delete from core.auth_throttle where phone_hash = $1', [hash]);
    },

    // players. A number may carry several unverified claimants; at most one verified owner (partial unique index).
    async playersByPhone(phone) {
      return (await q(
        `select p.id, p.phone, p.status, p.phone_verified_at, p.created_at, c.pin_hash, c.recovery_hash
         from core.players p join core.credentials c on c.player_id = p.id
         where p.phone = $1 and p.status = 'active' order by (p.phone_verified_at is not null) desc, p.created_at`, [phone])).rows;
    },
    async playerByPhone(phone) {
      return (await this.playersByPhone(phone))[0] ?? null;
    },
    playerById: (id) =>
      one(
        `select p.id, p.phone, p.status, p.phone_verified_at, p.created_at, c.pin_hash, c.recovery_hash
         from core.players p join core.credentials c on c.player_id = p.id where p.id = $1`,
        [id],
      ),
    async createPlayer({ phone, pinHash, recoveryHash, country, dob, claim = false }) {
      return T(async (c) => {
        await c.query('select pg_advisory_xact_lock(hashtext($1))', [phone]);
        const holders = (await c.query(`select phone_verified_at from core.players where phone = $1 and status in ('active','suspended')`, [phone])).rows;
        if (holders.some((h) => h.phone_verified_at)) throw new ApiError(claim ? 'forbidden' : 'phone_taken', claim ? 403 : 409);
        if (holders.length && !claim) throw new ApiError('phone_taken', 409);
        if (claim && holders.length >= 3) throw new ApiError('rate_limit', 429, { retry_after_s: 3600 });
        const id = (await c.query(`insert into core.players (phone, status) values ($1, 'pending') returning id`, [phone])).rows[0].id;
        await c.query('insert into core.credentials (player_id, pin_hash, recovery_hash) values ($1,$2,$3)', [id, pinHash, recoveryHash]);
        await c.query('insert into public.profiles (id, country, date_of_birth, phone) values ($1,$2,$3,$4)', [id, country ?? null, dob ?? null, phone]);
        await c.query('insert into public.wallets (player_id) values ($1)', [id]);
        return id;
      });
    },
    async playerActivate(id) {
      await q(`update core.players set status = 'active' where id = $1 and status = 'pending'`, [id]);
    },
    async playerDelete(id) {
      await q(`delete from core.players where id = $1 and status = 'pending'`, [id]);
    },
    async setPin(id, pinHash) {
      await q('update core.credentials set pin_hash = $2, pin_changed_at = now() where player_id = $1', [id, pinHash]);
    },
    async setRecovery(id, hash) {
      await q('update core.credentials set recovery_hash = $2 where player_id = $1', [id, hash]);
    },

    // two-step enrolment: signup, claim, recover and regenerate all end at /auth/recovery/ack
    enrolmentCreate: (e) =>
      one(
        `insert into core.enrolments (ticket_hash, kind, player_id, device, new_pin_hash, recovery_hash, restricted, expires_at)
         values ($1,$2,$3,$4,$5,$6,$7,$8) returning *`,
        [e.ticketHash, e.kind, e.playerId, JSON.stringify(e.device), e.newPinHash ?? null, e.recoveryHash, !!e.restricted, e.expiresAt],
      ),
    enrolmentTake: (ticketHash) =>
      one('update core.enrolments set used_at = now() where ticket_hash = $1 and used_at is null and expires_at > now() returning *', [ticketHash]),
    async enrolmentSweep() {
      // Abandoned signups: the account never became active, so remove it entirely.
      await q(`delete from core.players p using core.enrolments e where e.player_id = p.id and e.used_at is null and e.expires_at < now() and p.status = 'pending'`);
      await q(`delete from core.enrolments where expires_at < now() - interval '1 day'`);
      await q('delete from core.challenges where expires_at < now() - interval \'1 hour\'');
      await q(`delete from core.idempotency where created_at < now() - interval '48 hours'`);
    },

    // devices
    deviceFind: (playerId, deviceId) => one('select * from core.devices where player_id = $1 and device_id = $2 and revoked_at is null', [playerId, deviceId]),
    deviceById: (id) => one('select * from core.devices where id = $1', [id]),
    async deviceCount(playerId) {
      return (await one('select count(*)::int as n from core.devices where player_id = $1 and revoked_at is null', [playerId])).n;
    },
    async deviceUpsert({ playerId, deviceId, model, keyId, publicKey, attestation, trustedAt, withdrawAfter }) {
      return T(async (c) => {
        const row = (await c.query(
          `insert into core.devices (player_id, device_id, model, key_id, public_key, attestation, trusted_at, restricted_until)
           values ($1,$2,$3,$4,$5,$6,$7,$8)
           on conflict (player_id, device_id) do update set revoked_at = null, last_seen_at = now(),
             model = coalesce($3, core.devices.model), key_id = coalesce($4, core.devices.key_id),
             public_key = coalesce($5, core.devices.public_key), attestation = coalesce($6, core.devices.attestation),
             trusted_at = $7, restricted_until = $8
           returning *`,
          [playerId, deviceId, model ?? null, keyId ?? null, publicKey ?? null, attestation ? JSON.stringify(attestation) : null, trustedAt ?? null, withdrawAfter ?? null],
        )).rows[0];
        await c.query('update public.profiles set device_withdraw_after = $2 where id = $1', [playerId, withdrawAfter ?? null]);
        return row;
      });
    },
    async deviceTouch(id) {
      await q('update core.devices set last_seen_at = now() where id = $1', [id]);
    },
    deviceList: async (playerId) => (await q('select * from core.devices where player_id = $1 and revoked_at is null order by last_seen_at desc', [playerId])).rows,
    /** Returns the revoked device row, or null if there was no such active device. Its sessions die with it. */
    async deviceRevoke(playerId, deviceId) {
      return T(async (c) => {
        const d = (await c.query('update core.devices set revoked_at = now(), endpoint = null, p256dh = null, auth_secret = null where player_id = $1 and device_id = $2 and revoked_at is null returning *', [playerId, deviceId])).rows[0];
        if (!d) return null;
        await c.query('update core.sessions set revoked_at = now() where device_row_id = $1 and revoked_at is null', [d.id]);
        return d;
      });
    },
    async devicePush(playerId, deviceId, { transport, endpoint, p256dh, auth, locale, appVersion }) {
      const r = await q(
        `update core.devices set transport = $3, endpoint = $4, p256dh = $5, auth_secret = $6, locale = coalesce($7, locale),
           app_version = coalesce($8, app_version), last_seen_at = now()
         where player_id = $1 and device_id = $2 and revoked_at is null`,
        [playerId, deviceId, transport, endpoint, p256dh, auth, locale ?? null, appVersion ?? null],
      );
      return r.rowCount > 0;
    },

    // sessions
    async sessionCreate({ familyId, playerId, deviceRowId, refreshHash, expiresAt }) {
      return (await one('insert into core.sessions (family_id, player_id, device_row_id, refresh_hash, expires_at) values ($1,$2,$3,$4,$5) returning id', [familyId, playerId, deviceRowId, refreshHash, expiresAt])).id;
    },
    sessionGet: (id) => one('select * from core.sessions where id = $1', [id]),
    sessionByRefresh: (hash) => one('select * from core.sessions where refresh_hash = $1', [hash]),
    async sessionRotate(oldId, { familyId, playerId, deviceRowId, refreshHash, expiresAt }) {
      return T(async (c) => {
        const used = await c.query('update core.sessions set revoked_at = now() where id = $1 and revoked_at is null returning id', [oldId]);
        if (!used.rowCount) return null; // someone else already rotated this token
        return (await c.query('insert into core.sessions (family_id, player_id, device_row_id, refresh_hash, expires_at) values ($1,$2,$3,$4,$5) returning id', [familyId, playerId, deviceRowId, refreshHash, expiresAt])).rows[0].id;
      });
    },
    async sessionRevoke(id) {
      await q('update core.sessions set revoked_at = now() where id = $1 and revoked_at is null', [id]);
    },
    async sessionRevokeFamily(familyId) {
      await q('update core.sessions set revoked_at = now() where family_id = $1 and revoked_at is null', [familyId]);
    },
    async sessionRevokeAll(playerId, exceptId = null) {
      await q('update core.sessions set revoked_at = now() where player_id = $1 and revoked_at is null and ($2::uuid is null or id <> $2::uuid)', [playerId, exceptId]);
    },
    /** 'ok' | 'device_revoked' | 'session_expired' */
    async sessionState(id) {
      const r = await one(
        `select s.revoked_at, s.expires_at <= now() as expired, d.revoked_at as dev_revoked, d.id as dev_id, p.status
         from core.sessions s left join core.devices d on d.id = s.device_row_id join core.players p on p.id = s.player_id where s.id = $1`, [id]);
      if (!r) return 'session_expired';
      if (r.dev_revoked || !r.dev_id) return 'device_revoked';
      return r.revoked_at || r.expired || r.status !== 'active' ? 'session_expired' : 'ok';
    },
    async sessionActive(id) {
      return (await this.sessionState(id)) === 'ok';
    },

    // device and withdrawal challenges (32-byte single-use nonces)
    async challengeCreate(c) {
      try {
        return await one(
          `insert into core.challenges (kind, device_id, player_id, session_id, key_id, intent_id, nonce, canonical, step_digest, expires_at)
           values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) returning *`,
          [c.kind, c.deviceId, c.playerId ?? null, c.sessionId ?? null, c.keyId ?? null, c.intentId ?? null, c.nonce, c.canonical ?? null, c.stepDigest ?? null, c.expiresAt],
        );
      } catch (e) {
        if (uniq(e)) throw new ApiError('challenge_used', 403);
        throw e;
      }
    },
    challengeGet: (id) => one('select * from core.challenges where id = $1', [id]),
    challengeTake: (id, kind, deviceId) =>
      one('update core.challenges set used_at = now() where id = $1 and kind = $2 and device_id = $3 and used_at is null and expires_at > now() returning *', [id, kind, deviceId]),

    // idempotency: the row is inserted first, so two concurrent identical requests cannot both run
    async idemBegin(principal, operation, key, digest) {
      const ins = await one('insert into core.idempotency (principal, operation, key, body_digest) values ($1,$2,$3,$4) on conflict do nothing returning key', [principal, operation, key, digest]);
      if (ins) return { state: 'new' };
      const cur = await one('select body_digest, status, response from core.idempotency where principal = $1 and operation = $2 and key = $3', [principal, operation, key]);
      if (!cur) return { state: 'busy' };
      if (cur.body_digest !== digest) return { state: 'conflict' };
      if (cur.status == null) return { state: 'busy' };
      return { state: 'replay', status: cur.status, response: cur.response };
    },
    async idemFinish(principal, operation, key, status, response) {
      await q('update core.idempotency set status = $4, response = $5 where principal = $1 and operation = $2 and key = $3', [principal, operation, key, status, JSON.stringify(response)]);
    },
    async idemAbort(principal, operation, key) {
      await q('delete from core.idempotency where principal = $1 and operation = $2 and key = $3 and status is null', [principal, operation, key]);
    },

    // ---------------------------------------------------------------- profile, wallet, notifications
    async profileGet(id) {
      const p = await one(
        `select pr.*, pl.phone as phone_, pl.phone_verified_at as verified_at_ from public.profiles pr join core.players pl on pl.id = pr.id where pr.id = $1`, [id]);
      if (!p) return null;
      const { phone_, verified_at_, ...rest } = p;
      return { ...rest, user_id: id, phone: phone_, phone_verified_at: verified_at_, payout_destinations: await this.destinationsList(id) };
    },
    async profileUpdate(id, f) {
      try {
        return await one(
          `update public.profiles set username = coalesce($2, username), avatar_id = coalesce($3, avatar_id),
             country = coalesce($4, country), language = coalesce($6, language),
             date_of_birth = coalesce(date_of_birth, $5::date) where id = $1 returning *`,
          [id, f.username ?? null, f.avatar_id ?? null, f.country ?? null, f.date_of_birth ?? null, f.language ?? null],
        );
      } catch (e) {
        if (uniq(e, 'username')) throw new ApiError('username_taken', 409);
        throw e;
      }
    },
    async searchUsers(term, selfId, limit = 20) {
      return (await q(
        `select id, username, avatar_id, level from public.profiles
         where username is not null and username ilike $1 and id <> $2 order by username limit $3`,
        [term.replace(/[%_\\]/g, '\\$&') + '%', selfId, limit],
      )).rows;
    },
    walletGet: (id) => one('select balance, locked, available, daily_withdrawal_remaining from public.wallets where player_id = $1', [id]),
    async notify({ playerId, type, title, body, data }) {
      await q('insert into public.notifications (player_id, type, title, body, message, data) values ($1,$2,$3,$4,coalesce($4,$3),$5)', [playerId, type, title ?? null, body ?? null, JSON.stringify(data ?? {})]);
    },
    async configAll() {
      const rows = (await q('select key, value from core.app_config')).rows;
      return Object.fromEntries(rows.map((r) => [r.key, r.value]));
    },
    limitsGet: (id) => one('select * from core.responsible_limits where player_id = $1', [id]),
    /**
     * Lower limits apply immediately; a higher limit waits 24 hours (applied by the worker).
     * Self-exclusion can only be extended, never shortened.
     */
    async limitsSet(id, { daily, weekly, excludeUntil }) {
      await T(async (c) => {
        await c.query('insert into core.responsible_limits (player_id) values ($1) on conflict do nothing', [id]);
        const cur = (await c.query('select * from core.responsible_limits where player_id = $1 for update', [id])).rows[0];
        const apply = (next, now) => (next == null ? [now, null] : now == null || next <= now ? [next, null] : [now, next]);
        const [d, pd] = apply(daily ?? null, cur.daily_deposit);
        const [w, pw] = apply(weekly ?? null, cur.weekly_deposit);
        await c.query(
          `update core.responsible_limits set daily_deposit = $2, weekly_deposit = $3,
             pending_daily = coalesce($4, case when $6::bigint is null then pending_daily end),
             pending_weekly = coalesce($5, case when $7::bigint is null then pending_weekly end),
             pending_at = case when $4::bigint is not null or $5::bigint is not null then now() else pending_at end,
             self_excluded_until = case when $8::timestamptz is null then self_excluded_until
               else greatest(coalesce(self_excluded_until, '-infinity'), $8::timestamptz) end,
             updated_at = now() where player_id = $1`,
          [id, d, w, pd, pw, daily ?? null, weekly ?? null, excludeUntil ?? null],
        );
        await c.query(
          `update public.profiles set daily_deposit_limit = $2, weekly_deposit_limit = $3,
             self_excluded = (select coalesce(self_excluded_until > now(), false) from core.responsible_limits where player_id = $1),
             self_excluded_until = (select self_excluded_until from core.responsible_limits where player_id = $1) where id = $1`,
          [id, d, w],
        );
      });
    },
    async limitsApplyPending() {
      await q(`update core.responsible_limits set daily_deposit = coalesce(pending_daily, daily_deposit),
                 weekly_deposit = coalesce(pending_weekly, weekly_deposit), pending_daily = null, pending_weekly = null, pending_at = null
               where pending_at is not null and pending_at < now() - interval '24 hours'`);
      await q(`update public.profiles p set daily_deposit_limit = l.daily_deposit, weekly_deposit_limit = l.weekly_deposit
               from core.responsible_limits l where l.player_id = p.id and (p.daily_deposit_limit is distinct from l.daily_deposit or p.weekly_deposit_limit is distinct from l.weekly_deposit)`);
      await q(`update public.profiles set self_excluded = false, self_excluded_until = null where self_excluded and self_excluded_until <= now()`);
    },
    async depositsSince(playerId, hours) {
      return (await one(`select coalesce(sum(amount),0)::bigint as total from core.deposits where player_id = $1 and status in ('pending','success') and created_at > now() - make_interval(hours => $2::int)`, [playerId, hours])).total;
    },
    async depositSetProvider(id, { reference, checkoutUrl, otpRequired }) {
      await q('update core.deposits set provider_reference = coalesce($2, provider_reference), checkout_url = $3, otp_required = $4, updated_at = now() where id = $1', [id, reference ?? null, checkoutUrl ?? null, !!otpRequired]);
    },
    async ticketCreate({ playerId, category, subject, message, matchId, txId, phone, attachmentId }) {
      return T(async (c) => {
        const id = (await c.query(
          `insert into core.support_tickets (player_id, category, subject, message, match_id, tx_id, contact_phone) values ($1,$2,$3,$4,$5,$6,$7) returning id`,
          [playerId ?? null, category ?? 'account', subject, message, matchId ?? null, txId ?? null, phone ?? null])).rows[0].id;
        if (attachmentId && playerId) await c.query('update core.attachments set ticket_id = $1 where id = $2 and player_id = $3', [id, attachmentId, playerId]);
        return id;
      });
    },
    async ticketList(playerId) {
      const rows = (await q('select * from core.support_tickets where player_id = $1 order by created_at desc limit 60', [playerId])).rows;
      return rows.map((r) => ({ ...r, replies: [] }));
    },
    async ticketGet(id, playerId) {
      const t = await one('select * from core.support_tickets where id = $1 and player_id = $2', [id, playerId]);
      if (!t) return null;
      t.replies = (await q('select message, from_staff, created_at from core.support_replies where ticket_id = $1 order by created_at', [id])).rows;
      return t;
    },
    async ticketReply(id, playerId, message, attachmentId = null) {
      return T(async (c) => {
        const t = (await c.query('select * from core.support_tickets where id = $1 and player_id = $2 for update', [id, playerId])).rows[0];
        if (!t) return null;
        await c.query('insert into core.support_replies (ticket_id, from_staff, message) values ($1, false, $2)', [id, message]);
        if (attachmentId) await c.query('update core.attachments set ticket_id = $1 where id = $2 and player_id = $3', [id, attachmentId, playerId]);
        await c.query(`update core.support_tickets set status = case when status = 'closed' then 'open' else status end where id = $1`, [id]);
        t.replies = (await c.query('select message, from_staff, created_at from core.support_replies where ticket_id = $1 order by created_at', [id])).rows;
        return t;
      });
    },
    attachmentCreate: ({ playerId, size, expiresAt }) => one('insert into core.attachments (player_id, size, expires_at) values ($1,$2,$3) returning id, player_id, size, expires_at', [playerId, size, expiresAt]),
    async attachmentUpload(id, data) {
      const r = await q('update core.attachments set data = $2, uploaded_at = now() where id = $1 and data is null and expires_at > now() and size >= $3', [id, data, data.length]);
      return r.rowCount > 0;
    },
    async attachmentOwned(id, playerId) {
      return !!(await one('select 1 as ok from core.attachments where id = $1 and player_id = $2 and data is not null', [id, playerId]));
    },
    async deletionRequest(id) {
      await q('insert into core.account_requests (player_id, kind) values ($1, $2)', [id, 'delete']);
    },

    // friends
    async friendRequest(from, to) {
      if (from === to) throw new ApiError('illegal');
      const [low, high] = from < to ? [from, to] : [to, from];
      await q('insert into core.friendships (low, high, requester) values ($1,$2,$3) on conflict do nothing', [low, high, from]);
    },
    async friendAccept(me, other) {
      const [low, high] = me < other ? [me, other] : [other, me];
      const r = await q(`update core.friendships set status = 'accepted' where low = $1 and high = $2 and requester <> $3 and status = 'pending'`, [low, high, me]);
      return r.rowCount > 0;
    },
    async friendRemove(me, other) {
      const [low, high] = me < other ? [me, other] : [other, me];
      await q('delete from core.friendships where low = $1 and high = $2', [low, high]);
    },

    async areFriends(a, b) {
      const [low, high] = a < b ? [a, b] : [b, a];
      return !!(await one(`select 1 as ok from core.friendships where low = $1 and high = $2 and status = 'accepted'`, [low, high]));
    },
    async clubCreate({ ownerId, name, description, avatarId, inviteOnly }) {
      return T(async (c) => {
        if ((await c.query('select 1 from core.clubs where lower(name) = lower($1)', [name])).rowCount) throw new ApiError('invalid_request', 409);
        const club = (await c.query('insert into core.clubs (name, description, avatar_id, invite_only, owner_id) values ($1,$2,$3,$4,$5) returning *', [name, description ?? null, avatarId ?? '0', !!inviteOnly, ownerId])).rows[0];
        await c.query(`insert into core.club_members (club_id, player_id, role) values ($1,$2,'owner')`, [club.id, ownerId]);
        return club;
      });
    },
    async clubJoin(id, playerId) {
      const c = await one('select invite_only from core.clubs where id = $1', [id]);
      if (!c) throw new ApiError('not_found', 404);
      if (c.invite_only) throw new ApiError('forbidden', 403);
      await q('insert into core.club_members (club_id, player_id) values ($1,$2) on conflict do nothing', [id, playerId]);
    },
    async clubLeave(id, playerId) {
      const r = await q('delete from core.club_members where club_id = $1 and player_id = $2', [id, playerId]);
      if (!r.rowCount) throw new ApiError('not_found', 404);
    },
    /** The entry fee leaves the balance through the ledger in the same transaction as the entry. */
    async tournamentRegister(id, playerId) {
      return T(async (c) => {
        const x = (await c.query('select * from core.tournaments where id = $1 for update', [id])).rows[0];
        if (!x) throw new ApiError('not_found', 404);
        if (x.status !== 'open') throw new ApiError('forbidden', 403);
        if ((await c.query('select 1 from core.tournament_entries where tournament_id = $1 and player_id = $2', [id, playerId])).rowCount) return;
        const n = (await c.query('select count(*)::int as n from core.tournament_entries where tournament_id = $1', [id])).rows[0].n;
        if (n >= x.max_players) throw new ApiError('forbidden', 403);
        const w = (await c.query('select balance, locked from public.wallets where player_id = $1 for update', [playerId])).rows[0];
        if (!w || w.balance - w.locked < x.entry_fee) throw new ApiError('insufficient_balance', 402);
        if (x.entry_fee > 0) {
          const nb = (await c.query('update public.wallets set balance = balance - $2, updated_at = now() where player_id = $1 returning balance', [playerId, x.entry_fee])).rows[0].balance;
          await c.query(`insert into core.ledger_entries (player_id, kind, amount, balance_after, ref_type, ref_id) values ($1,'tournament_entry',$2,$3,'tournament',$4)`, [playerId, -x.entry_fee, nb, id]);
        }
        await c.query('insert into core.tournament_entries (tournament_id, player_id) values ($1,$2)', [id, playerId]);
      });
    },
    async tournamentUnregister(id, playerId) {
      return T(async (c) => {
        const x = (await c.query('select * from core.tournaments where id = $1 for update', [id])).rows[0];
        if (!x) throw new ApiError('not_found', 404);
        const e = await c.query('delete from core.tournament_entries where tournament_id = $1 and player_id = $2', [id, playerId]);
        if (!e.rowCount) throw new ApiError('not_found', 404);
        if (x.status !== 'open') throw new ApiError('forbidden', 403); // rolls the delete back
        if (x.entry_fee > 0) {
          await c.query('select 1 from public.wallets where player_id = $1 for update', [playerId]);
          const nb = (await c.query('update public.wallets set balance = balance + $2, updated_at = now() where player_id = $1 returning balance', [playerId, x.entry_fee])).rows[0].balance;
          await c.query(`insert into core.ledger_entries (player_id, kind, amount, balance_after, ref_type, ref_id) values ($1,'tournament_refund',$2,$3,'tournament',$4) on conflict do nothing`, [playerId, x.entry_fee, nb, id]);
        }
      });
    },
    async kycSubmit(playerId, data) {
      await T(async (c) => {
        await c.query('insert into core.kyc_submissions (player_id, data) values ($1,$2)', [playerId, JSON.stringify(data)]);
        await c.query(`update public.profiles set kyc_status = 'pending', kyc_rejection_reason = null where id = $1`, [playerId]);
      });
    },

    // one-on-one offers (challenges and rematches)
    offerCreate: (o) =>
      one('insert into core.offers (sender, recipient, game, tier_id, stake, expires_at) values ($1,$2,$3,$4,$5,$6) returning *', [o.sender, o.recipient, o.game, o.tierId, o.stake, o.expiresAt]),
    async offerGet(id, playerId) {
      await q(`update core.offers set status = 'expired' where id = $1 and status = 'pending' and expires_at <= now()`, [id]);
      return one('select * from core.offers where id = $1 and (sender = $2 or recipient = $2)', [id, playerId]);
    },
    async offerSet(id, patch) {
      await q('update core.offers set status = coalesce($2, status), match_id = coalesce($3, match_id) where id = $1', [id, patch.status ?? null, patch.match_id ?? null]);
    },

    // ---------------------------------------------------------------- matches
    async matchSave(j, practice) {
      await q(
        `insert into core.matches (id, game, status, practice, stake, max_players, mode, rules, state, seq, started_at, updated_at)
         values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10, to_timestamp($11::double precision / 1000.0), now())
         on conflict (id) do update set status = $3, state = $9, seq = $10,
           started_at = coalesce(core.matches.started_at, to_timestamp($11::double precision / 1000.0)), updated_at = now()`,
        [j.id, j.game, j.status, practice, j.stake, j.maxPlayers, j.mode, JSON.stringify(j.rules ?? {}), JSON.stringify(j), j.seq, j.startedAt ?? null],
      );
    },
    async matchPlayers(matchId, rows) {
      for (const r of rows) {
        await q('insert into core.match_players (match_id, player_id, seat) values ($1,$2,$3) on conflict (match_id, player_id) do update set seat = $3', [matchId, r.userId, r.seat]);
      }
    },
    async matchEvent(matchId, seq, frame) {
      await q('insert into core.match_events (match_id, seq, frame) values ($1,$2,$3) on conflict do nothing', [matchId, seq, JSON.stringify(frame)]);
    },
    async matchEvents(matchId, playerId) {
      const ok = await one('select 1 as ok from core.match_players where match_id = $1 and player_id = $2', [matchId, playerId]);
      if (!ok) return null;
      return (await q('select frame from core.match_events where match_id = $1 order by seq', [matchId])).rows.map((r) => r.frame);
    },
    matchFinal: (matchId) => one('select status, final_frame from core.matches where id = $1', [matchId]),
    async matchFinish(matchId, frame, results, status = 'over') {
      await T(async (c) => {
        // Only the first call changes anything, so a retry cannot count a win twice.
        const done = await c.query(`update core.matches set status = $2, final_frame = $3, ended_at = now(), state = null, updated_at = now() where id = $1 and status in ('lobby','live') returning id`, [matchId, status, JSON.stringify(frame)]);
        if (!done.rowCount) return;
        for (const r of results) {
          await c.query('update core.match_players set result = $3, payout = $4 where match_id = $1 and player_id = $2', [matchId, r.userId, r.result, r.payout]);
          await c.query(
            `update public.profiles set matches = matches + 1, wins = wins + $2,
               total_winnings = total_winnings + $3,
               streak = case when $2 = 1 then streak + 1 else 0 end,
               best_streak = greatest(best_streak, case when $2 = 1 then streak + 1 else best_streak end),
               win_rate = round(((wins + $2)::numeric / (matches + 1)) * 100, 1),
               level = 1 + ((matches + 1) / 10)
             where id = $1`,
            [r.userId, r.result === 'win' ? 1 : 0, r.payout],
          );
        }
      });
    },
    async liveMatches() {
      return (await q(`select id, practice, state from core.matches where status in ('lobby','live') and state is not null`)).rows;
    },
    async matchParticipants(matchId) {
      const m = await one('select game, stake, mode, max_players from core.matches where id = $1', [matchId]);
      if (!m) return null;
      const players = (await q('select player_id from core.match_players where match_id = $1 order by seat', [matchId])).rows.map((r) => r.player_id);
      return { ...m, players };
    },
    async abandonMatch(matchId) {
      await q(`update core.matches set status = 'abandoned', state = null, ended_at = now() where id = $1 and status in ('lobby','live')`, [matchId]);
    },

    // rooms
    async roomCreate({ code, matchId, hostId }) {
      try {
        return (await one('insert into core.rooms (code, match_id, host_id) values ($1,$2,$3) returning id', [code, matchId, hostId])).id;
      } catch (e) {
        if (uniq(e, 'code')) return null;
        throw e;
      }
    },
    roomByCode: (code) => one(`select id, code, match_id, host_id, status from core.rooms where code = $1 and expires_at > now()`, [code]),
    async roomSet(id, status) {
      await q('update core.rooms set status = $2 where id = $1', [id, status]);
    },
    async roomsExpire() {
      await q(`update core.rooms set status = 'closed' where status = 'open' and expires_at < now()`);
    },

    // ---------------------------------------------------------------- stakes
    async holdStakes(matchId, playerIds, stake) {
      await T(async (c) => {
        for (const id of [...playerIds].sort()) {
          const w = (await c.query('select balance, locked from public.wallets where player_id = $1 for update', [id])).rows[0];
          if (!w || w.balance - w.locked < stake) throw new ApiError('insufficient_balance', 402, { player_id: id });
          await c.query('update public.wallets set locked = locked + $2, updated_at = now() where player_id = $1', [id, stake]);
          await c.query('insert into core.stake_holds (match_id, player_id, amount) values ($1,$2,$3)', [matchId, id, stake]);
        }
      });
    },

    /**
     * Settle holds for a finished match. `rows` = [{userId, payout}], kind = 'settle' | 'release'.
     * Idempotent: only holds still in status 'held' are touched, so a repeated call changes nothing.
     */
    async settleStakes(matchId, kind, rows, fee) {
      await T(async (c) => {
        const ordered = [...rows].sort((a, b) => (a.userId < b.userId ? -1 : 1));
        for (const r of ordered) {
          const hold = (await c.query(`select amount from core.stake_holds where match_id = $1 and player_id = $2 and status = 'held' for update`, [matchId, r.userId])).rows[0];
          if (!hold) continue;
          if (kind === 'release') {
            await c.query('update public.wallets set locked = locked - $2, updated_at = now() where player_id = $1', [r.userId, hold.amount]);
            await c.query(`update core.stake_holds set status = 'released', settled_at = now() where match_id = $1 and player_id = $2`, [matchId, r.userId]);
            continue;
          }
          let w = (await c.query('update public.wallets set balance = balance - $2, locked = locked - $2, updated_at = now() where player_id = $1 returning balance', [r.userId, hold.amount])).rows[0];
          await c.query(`insert into core.ledger_entries (player_id, kind, amount, balance_after, ref_type, ref_id) values ($1,'stake',$2,$3,'match',$4) on conflict do nothing`, [r.userId, -hold.amount, w.balance, matchId]);
          if (r.payout > 0) {
            w = (await c.query('update public.wallets set balance = balance + $2, updated_at = now() where player_id = $1 returning balance', [r.userId, r.payout])).rows[0];
            await c.query(`insert into core.ledger_entries (player_id, kind, amount, balance_after, ref_type, ref_id, fee) values ($1,'winnings',$2,$3,'match',$4,$5) on conflict do nothing`, [r.userId, r.payout, w.balance, matchId, fee]);
          }
          await c.query(`update core.stake_holds set status = 'consumed', settled_at = now() where match_id = $1 and player_id = $2`, [matchId, r.userId]);
        }
        if (kind === 'settle' && fee > 0) await c.query('insert into core.platform_ledger (match_id, fee) values ($1,$2) on conflict do nothing', [matchId, fee]);
      });
    },

    // ---------------------------------------------------------------- deposits and withdrawals
    async depositCreate({ playerId, amount, fee, country, network, msisdn, provider, providerReference, checkoutUrl, otpRequired, key }) {
      try {
        return await one(
          `insert into core.deposits (player_id, amount, fee, country, network, msisdn, provider, provider_reference, checkout_url, otp_required, idempotency_key)
           values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11) returning *`,
          [playerId, amount, fee, country, network, msisdn, provider, providerReference ?? null, checkoutUrl ?? null, !!otpRequired, key],
        );
      } catch (e) {
        if (uniq(e, 'idempotency') || uniq(e, 'deposits_player_id_idempotency_key_key')) return one('select * from core.deposits where player_id = $1 and idempotency_key = $2', [playerId, key]);
        throw e;
      }
    },
    depositGet: (id, playerId) => one('select * from core.deposits where id = $1 and player_id = $2', [id, playerId]),
    depositByReference: (ref) => one('select * from core.deposits where provider_reference = $1', [ref]),
    /**
     * Credit exactly once. `payer` is the number the provider says the money came from. A payment from the account's own
     * number verifies it (displacing unverified claimants of the same number) and registers it as a payout destination
     * with a cooldown before the first withdrawal to it.
     */
    async depositSucceeded(id, payer, { delayHours = 24 } = {}) {
      return T(async (c) => {
        const d = (await c.query('select * from core.deposits where id = $1 for update', [id])).rows[0];
        if (!d || d.status !== 'pending') return false;
        await c.query(`update core.deposits set status = 'success', updated_at = now() where id = $1`, [id]);
        const w = (await c.query('update public.wallets set balance = balance + $2, updated_at = now() where player_id = $1 returning balance', [d.player_id, d.amount])).rows[0];
        await c.query(`insert into core.ledger_entries (player_id, kind, amount, balance_after, ref_type, ref_id, fee) values ($1,'deposit',$2,$3,'deposit',$4,$5) on conflict do nothing`, [d.player_id, d.amount, w.balance, id, d.fee]);
        const p = (await c.query('select phone, phone_verified_at from core.players where id = $1 for update', [d.player_id])).rows[0];
        // Serialise per number; if another account verified it first (two claimants paying at once) this one still gets
        // its money but is not verified: the partial unique index would otherwise abort the whole credit.
        if (p) await c.query('select pg_advisory_xact_lock(hashtext($1))', [p.phone]);
        const lost = p && !p.phone_verified_at && (await c.query(`select 1 from core.players where phone = $1 and id <> $2 and phone_verified_at is not null and status in ('active','suspended')`, [p.phone, d.player_id])).rowCount > 0;
        if (p && p.phone === payer && !lost) {
          if (!p.phone_verified_at) {
            await c.query('update core.players set phone_verified_at = now() where id = $1', [d.player_id]);
            await c.query('update public.profiles set phone_verified_at = now() where id = $1', [d.player_id]);
            const gone = (await c.query(
              `update core.players set status = 'closed', displaced_at = now(), review_required = true
               where phone = $1 and id <> $2 and phone_verified_at is null and status in ('active','suspended') returning id`, [p.phone, d.player_id])).rows;
            for (const g of gone) await c.query('update core.sessions set revoked_at = now() where player_id = $1 and revoked_at is null', [g.id]);
          }
          if (d.msisdn === payer) {
            await c.query(
              `insert into core.destinations (id, player_id, msisdn, country, network, verified_at, cooldown_until)
               values ($1,$2,$3,$4,$5, now(), now() + make_interval(hours => $6::int)) on conflict (player_id, msisdn, network) do nothing`,
              [`dest_${randomBytes(8).toString('hex')}`, d.player_id, payer, d.country, d.network, delayHours],
            );
            await syncDestinations(c, d.player_id);
          }
        }
        return true;
      });
    },
    async depositFailed(id, status = 'failed') {
      await q(`update core.deposits set status = $2, updated_at = now() where id = $1 and status = 'pending'`, [id, status]);
    },
    destinationGet: (playerId, id) => one('select * from core.destinations where player_id = $1 and id = $2', [playerId, id]),
    async destinationsList(playerId) {
      return (await q(destinationSelect + ' where player_id = $1 order by verified_at', [playerId])).rows;
    },
    /** One atomic step: idempotent replay, consume the signed challenge exactly once, hold the funds, record the withdrawal. */
    async withdrawalCreate({ playerId, amount, fee, country, network, msisdn, destinationId, deviceRowId, intentId, challengeId }) {
      return T(async (c) => {
        const dup = (await c.query('select * from core.withdrawals where player_id = $1 and intent_id = $2', [playerId, intentId])).rows[0];
        if (dup) return dup;
        const used = await c.query(
          `update core.challenges set used_at = now() where id = $1 and kind = 'withdrawal' and player_id = $2 and intent_id = $3 and used_at is null and expires_at > now() returning id`,
          [challengeId, playerId, intentId]);
        if (!used.rowCount) throw new ApiError('challenge_used', 403);
        const w = (await c.query('select balance, locked from public.wallets where player_id = $1 for update', [playerId])).rows[0];
        if (!w || w.balance - w.locked < amount + fee) throw new ApiError('insufficient_balance', 402);
        await c.query('update public.wallets set locked = locked + $2, updated_at = now() where player_id = $1', [playerId, amount + fee]);
        return (await c.query(
          `insert into core.withdrawals (player_id, amount, fee, country, network, msisdn, destination_id, device_row_id, intent_id, idempotency_key)
           values ($1,$2,$3,$4,$5,$6,$7,$8,$9::uuid,$9::uuid::text) returning *`,
          [playerId, amount, fee, country, network, msisdn, destinationId, deviceRowId, intentId])).rows[0];
      });
    },
    withdrawalByIntent: (playerId, intentId) => one('select * from core.withdrawals where player_id = $1 and intent_id = $2', [playerId, intentId]),
    withdrawalGet: (id, playerId) => one('select * from core.withdrawals where id = $1 and player_id = $2', [id, playerId]),
    async withdrawalCancel(id, playerId) {
      return T(async (c) => {
        const w = (await c.query(`select * from core.withdrawals where id = $1 and player_id = $2 and status = 'pending_review' for update`, [id, playerId])).rows[0];
        if (!w) return false;
        await c.query(`update core.withdrawals set status = 'cancelled', updated_at = now() where id = $1`, [id]);
        await c.query('update public.wallets set locked = locked - $2, updated_at = now() where player_id = $1', [playerId, w.amount + w.fee]);
        return true;
      });
    },

    // ---------------------------------------------------------------- push worker
    async unpushed(limit = 50) {
      return (await q(
        `select n.id, n.player_id, n.type, n.title, n.body, n.data, d.id as device_row_id, d.endpoint, d.p256dh, d.auth_secret as auth
         from public.notifications n
         left join core.devices d on d.player_id = n.player_id and d.endpoint is not null and d.revoked_at is null
         where n.pushed_at is null and n.created_at > now() - interval '1 day' order by n.created_at limit $1`,
        [limit],
      )).rows;
    },
    async markPushed(ids) {
      if (ids.length) await q('update public.notifications set pushed_at = now() where id = any($1::uuid[])', [ids]);
    },
    async deviceDropPush(id) {
      await q('update core.devices set endpoint = null, p256dh = null, auth_secret = null, transport = null where id = $1', [id]);
    },
  };
}
