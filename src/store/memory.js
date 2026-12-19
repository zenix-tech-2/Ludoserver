// In-memory repository for local development and tests. NOT for production: nothing is persisted and
// paid play / payments are unavailable unless ALLOW_MOCK_PAYMENTS is set. Start the server with STORE=memory.
// It implements the same interface as store/pg.js (see that file for the SQL equivalents).
import { randomUUID } from 'node:crypto';
import { ApiError } from '../util.js';

export function createMemoryRepo() {
  const S = {
    players: new Map(), throttle: new Map(), devices: new Map(), sessions: new Map(), profiles: new Map(), wallets: new Map(),
    notes: [], matches: new Map(), challenges: new Map(), enrolments: new Map(), idem: new Map(), destinations: new Map(),
    offers: new Map(), tickets: new Map(), attachments: new Map(), clubs: new Map(), tournaments: new Map(), kyc: [], friendships: new Map(),
  };
  const t = (d) => (d ? new Date(d) : null);
  const live = (p) => p.status === 'active' || p.status === 'suspended';
  const repo = {
    S,
    ready: async () => true,

    // ------------------------------------------------------------ throttle
    async throttleGet(h) {
      return S.throttle.get(h) ?? null;
    },
    async throttleFail(h, lockFn) {
      const failed = (S.throttle.get(h)?.failed ?? 0) + 1;
      const secs = lockFn(failed);
      const lockedUntil = secs ? new Date(Date.now() + secs * 1000) : null;
      S.throttle.set(h, { failed, locked_until: lockedUntil });
      return { failed, lockedUntil };
    },
    async throttleClear(h) {
      S.throttle.delete(h);
    },

    // ------------------------------------------------------------ players
    async playersByPhone(phone) {
      return [...S.players.values()].filter((p) => p.phone === phone && p.status === 'active').sort((a, b) => (b.phone_verified_at ? 1 : 0) - (a.phone_verified_at ? 1 : 0) || a.created_at - b.created_at);
    },
    async playerByPhone(phone) {
      return (await this.playersByPhone(phone))[0] ?? null;
    },
    async playerById(id) {
      return S.players.get(id) ?? null;
    },
    async createPlayer({ phone, pinHash, recoveryHash, country, dob, claim = false }) {
      const holders = [...S.players.values()].filter((p) => p.phone === phone && live(p));
      if (holders.some((p) => p.phone_verified_at)) throw new ApiError(claim ? 'forbidden' : 'phone_taken', claim ? 403 : 409);
      if (holders.length && !claim) throw new ApiError('phone_taken', 409);
      if (claim && holders.length >= 3) throw new ApiError('rate_limit', 429, { retry_after_s: 3600 });
      const id = randomUUID();
      S.players.set(id, { id, phone, status: 'pending', phone_verified_at: null, pin_hash: pinHash, recovery_hash: recoveryHash, created_at: Date.now() });
      S.profiles.set(id, { id, user_id: id, username: null, avatar_id: '0', country, date_of_birth: dob, kyc_status: 'not_started', level: 1, matches: 0, wins: 0, win_rate: 0, best_streak: 0, total_winnings: 0, language: null, status: 'active' });
      S.wallets.set(id, { player_id: id, balance: 0, locked: 0, available: 0 });
      return id;
    },
    async playerActivate(id) {
      const p = S.players.get(id);
      if (p?.status === 'pending') p.status = 'active';
    },
    async playerDelete(id) {
      S.players.delete(id);
      S.profiles.delete(id);
      S.wallets.delete(id);
    },
    async setPin(id, h) {
      S.players.get(id).pin_hash = h;
    },
    async setRecovery(id, h) {
      S.players.get(id).recovery_hash = h;
    },

    // ------------------------------------------------------------ enrolments (two-step signup / recovery)
    async enrolmentCreate(e) {
      const row = { id: randomUUID(), ticket_hash: e.ticketHash, kind: e.kind, player_id: e.playerId, device: e.device, new_pin_hash: e.newPinHash ?? null, recovery_hash: e.recoveryHash, restricted: !!e.restricted, expires_at: e.expiresAt, used_at: null };
      S.enrolments.set(row.ticket_hash, row);
      return row;
    },
    async enrolmentTake(ticketHash) {
      const e = S.enrolments.get(ticketHash);
      if (!e || e.used_at || new Date(e.expires_at) <= new Date()) return null;
      e.used_at = new Date();
      return e;
    },
    async enrolmentSweep() {
      for (const [k, e] of S.enrolments) {
        if (new Date(e.expires_at) > new Date() || e.used_at) continue;
        S.enrolments.delete(k);
        const p = S.players.get(e.player_id);
        if (p?.status === 'pending') await this.playerDelete(p.id);
      }
    },

    // ------------------------------------------------------------ devices
    async deviceFind(playerId, deviceId) {
      return [...S.devices.values()].find((d) => d.player_id === playerId && d.device_id === deviceId && !d.revoked_at) ?? null;
    },
    async deviceById(id) {
      return S.devices.get(id) ?? null;
    },
    async deviceCount(playerId) {
      return [...S.devices.values()].filter((d) => d.player_id === playerId && !d.revoked_at).length;
    },
    async deviceUpsert({ playerId, deviceId, model, keyId, publicKey, attestation, trustedAt, withdrawAfter }) {
      let d = [...S.devices.values()].find((x) => x.player_id === playerId && x.device_id === deviceId);
      if (!d) {
        d = { id: randomUUID(), player_id: playerId, device_id: deviceId, created_at: new Date() };
        S.devices.set(d.id, d);
      }
      Object.assign(d, { model: model ?? d.model ?? null, key_id: keyId ?? d.key_id ?? null, public_key: publicKey ?? d.public_key ?? null, attestation: attestation ?? d.attestation ?? null, trusted_at: t(trustedAt), restricted_until: t(withdrawAfter), revoked_at: null, last_seen_at: new Date() });
      return d;
    },
    async deviceTouch(id) {
      const d = S.devices.get(id);
      if (d) d.last_seen_at = new Date();
    },
    async deviceList(playerId) {
      return [...S.devices.values()].filter((d) => d.player_id === playerId && !d.revoked_at);
    },
    async deviceRevoke(playerId, deviceId) {
      const d = [...S.devices.values()].find((x) => x.player_id === playerId && x.device_id === deviceId && !x.revoked_at);
      if (!d) return null;
      d.revoked_at = new Date();
      d.endpoint = d.p256dh = d.auth_secret = null;
      for (const s of S.sessions.values()) if (s.device_row_id === d.id) s.revoked_at ??= new Date();
      return d;
    },
    async devicePush(playerId, deviceId, f) {
      const d = await this.deviceFind(playerId, deviceId);
      if (!d) return false;
      Object.assign(d, f);
      return true;
    },

    // ------------------------------------------------------------ sessions
    async sessionCreate({ familyId, playerId, deviceRowId, refreshHash, expiresAt }) {
      const id = randomUUID();
      S.sessions.set(id, { id, family_id: familyId, player_id: playerId, device_row_id: deviceRowId, refresh_hash: refreshHash, expires_at: expiresAt, revoked_at: null });
      return id;
    },
    async sessionGet(id) {
      return S.sessions.get(id) ?? null;
    },
    async sessionByRefresh(h) {
      return [...S.sessions.values()].find((s) => s.refresh_hash === h) ?? null;
    },
    async sessionRotate(oldId, n) {
      const o = S.sessions.get(oldId);
      if (o.revoked_at) return null;
      o.revoked_at = new Date();
      return this.sessionCreate(n);
    },
    async sessionRevoke(id) {
      const s = S.sessions.get(id);
      if (s) s.revoked_at ??= new Date();
    },
    async sessionRevokeFamily(f) {
      for (const s of S.sessions.values()) if (s.family_id === f) s.revoked_at ??= new Date();
    },
    async sessionRevokeAll(playerId, except) {
      for (const s of S.sessions.values()) if (s.player_id === playerId && s.id !== except) s.revoked_at ??= new Date();
    },
    /** 'ok' | 'device_revoked' | 'session_expired' */
    async sessionState(id) {
      const s = S.sessions.get(id);
      if (!s || s.revoked_at || new Date(s.expires_at) <= new Date()) return s && S.devices.get(s.device_row_id)?.revoked_at ? 'device_revoked' : 'session_expired';
      const d = S.devices.get(s.device_row_id);
      if (!d || d.revoked_at) return 'device_revoked';
      const p = S.players.get(s.player_id);
      return p && p.status === 'active' ? 'ok' : 'session_expired';
    },
    async sessionActive(id) {
      return (await this.sessionState(id)) === 'ok';
    },

    // ------------------------------------------------------------ challenges (device registration + withdrawals)
    async challengeCreate(c) {
      const row = { id: randomUUID(), kind: c.kind, device_id: c.deviceId, player_id: c.playerId ?? null, session_id: c.sessionId ?? null, key_id: c.keyId ?? null, intent_id: c.intentId ?? null, nonce: c.nonce, canonical: c.canonical ?? null, step_digest: c.stepDigest ?? null, expires_at: c.expiresAt, used_at: null };
      if (row.intent_id && [...S.challenges.values()].some((x) => x.intent_id === row.intent_id)) throw new ApiError('challenge_used', 403);
      if (row.step_digest && [...S.challenges.values()].some((x) => x.step_digest === row.step_digest)) throw new ApiError('challenge_used', 403);
      S.challenges.set(row.id, row);
      return row;
    },
    async challengeGet(id) {
      return S.challenges.get(id) ?? null;
    },
    /** Marks a device challenge used and returns it, or null if unknown, used, expired or for another device. */
    async challengeTake(id, kind, deviceId) {
      const c = S.challenges.get(id);
      if (!c || c.kind !== kind || c.device_id !== deviceId || c.used_at || new Date(c.expires_at) <= new Date()) return null;
      c.used_at = new Date();
      return c;
    },

    // ------------------------------------------------------------ idempotency
    async idemBegin(principal, operation, key, digest) {
      const k = `${principal}|${operation}|${key}`;
      const cur = S.idem.get(k);
      if (!cur) {
        S.idem.set(k, { digest, status: null, response: null });
        return { state: 'new' };
      }
      if (cur.digest !== digest) return { state: 'conflict' };
      if (cur.status === null) return { state: 'busy' };
      return { state: 'replay', status: cur.status, response: cur.response };
    },
    async idemFinish(principal, operation, key, status, response) {
      const cur = S.idem.get(`${principal}|${operation}|${key}`);
      if (cur) Object.assign(cur, { status, response });
    },
    async idemAbort(principal, operation, key) {
      S.idem.delete(`${principal}|${operation}|${key}`);
    },

    // ------------------------------------------------------------ profile
    async profileGet(id) {
      const p = S.profiles.get(id);
      if (!p) return null;
      const pl = S.players.get(id);
      return { ...p, phone: pl?.phone, phone_verified_at: pl?.phone_verified_at ?? null, payout_destinations: await this.destinationsList(id) };
    },
    async profileUpdate(id, f) {
      const p = S.profiles.get(id);
      if (f.username && [...S.profiles.values()].some((x) => x.id !== id && x.username?.toLowerCase() === f.username.toLowerCase())) throw new ApiError('username_taken', 409);
      if (f.username) p.username = f.username;
      if (f.avatar_id) p.avatar_id = f.avatar_id;
      if (f.country) p.country = f.country;
      if (f.language) p.language = f.language;
      if (f.date_of_birth && !p.date_of_birth) p.date_of_birth = f.date_of_birth;
      return p;
    },
    async searchUsers(term, selfId) {
      return [...S.profiles.values()].filter((p) => p.id !== selfId && S.players.get(p.id)?.status === 'active' && p.username?.toLowerCase().startsWith(term.toLowerCase())).slice(0, 20);
    },
    async walletGet(id) {
      return S.wallets.get(id) ?? null;
    },
    async notify(n) {
      S.notes.push({ ...n, id: randomUUID(), created_at: new Date() });
    },
    async configAll() {
      return {
        countries: [{ code: 'CM', name: 'Cameroun', dial_code: '237', phone_lengths: [9], is_active: true, networks: [] }],
        wallet_limits: {},
        stake_tiers: { ludo: [], checkers: [] },
        ...(S.config ?? {}),
      };
    },
    async limitsGet() {
      return null;
    },
    async limitsSet() {},
    async limitsApplyPending() {},
    async depositSetProvider() {},
    async deletionRequest() {},

    // ------------------------------------------------------------ support
    async ticketCreate({ playerId, category, subject, message, matchId, txId, phone }) {
      const id = randomUUID();
      S.tickets.set(id, { id, player_id: playerId ?? null, category, subject, message, status: 'open', match_id: matchId ?? null, tx_id: txId ?? null, contact_phone: phone ?? null, created_at: new Date(), replies: [] });
      return id;
    },
    async ticketList(playerId) {
      return [...S.tickets.values()].filter((x) => x.player_id === playerId).sort((a, b) => b.created_at - a.created_at);
    },
    async ticketGet(id, playerId) {
      const x = S.tickets.get(id);
      return x && x.player_id === playerId ? x : null;
    },
    async ticketReply(id, playerId, message) {
      const x = S.tickets.get(id);
      if (!x || x.player_id !== playerId) return null;
      x.replies.push({ message, from_staff: false, created_at: new Date() });
      if (x.status === 'closed') x.status = 'open';
      return x;
    },
    async attachmentCreate({ playerId, size, expiresAt }) {
      const a = { id: randomUUID(), player_id: playerId, size, expires_at: expiresAt, data: null, uploaded_at: null };
      S.attachments.set(a.id, a);
      return a;
    },
    async attachmentUpload(id, data) {
      const a = S.attachments.get(id);
      if (!a || a.data || new Date(a.expires_at) <= new Date() || data.length > a.size) return false;
      a.data = data;
      a.uploaded_at = new Date();
      return true;
    },
    async attachmentOwned(id, playerId) {
      const a = S.attachments.get(id);
      return !!a && a.player_id === playerId && !!a.data;
    },

    // ------------------------------------------------------------ social
    async friendRequest(from, to) {
      if (from === to || !S.players.has(to)) throw new ApiError('not_found', 404);
      const k = [from, to].sort().join('|');
      if (!S.friendships.has(k)) S.friendships.set(k, { requester: from, status: 'pending' });
    },
    async friendAccept(me, other) {
      const f = S.friendships.get([me, other].sort().join('|'));
      if (!f || f.status !== 'pending' || f.requester === me) return false;
      f.status = 'accepted';
      return true;
    },
    async friendRemove(me, other) {
      S.friendships.delete([me, other].sort().join('|'));
    },
    async areFriends(a, b) {
      return S.friendships.get([a, b].sort().join('|'))?.status === 'accepted';
    },
    async clubCreate({ ownerId, name, description, avatarId, inviteOnly }) {
      if ([...S.clubs.values()].some((c) => c.name.toLowerCase() === name.toLowerCase())) throw new ApiError('invalid_request', 409);
      const c = { id: randomUUID(), name, description, avatar_id: avatarId, invite_only: !!inviteOnly, owner_id: ownerId, members: new Map([[ownerId, 'owner']]) };
      S.clubs.set(c.id, c);
      return c;
    },
    async clubJoin(id, playerId) {
      const c = S.clubs.get(id);
      if (!c) throw new ApiError('not_found', 404);
      if (c.invite_only) throw new ApiError('forbidden', 403);
      c.members.set(playerId, c.members.get(playerId) ?? 'member');
    },
    async clubLeave(id, playerId) {
      const c = S.clubs.get(id);
      if (!c || !c.members.has(playerId)) throw new ApiError('not_found', 404);
      c.members.delete(playerId);
    },
    async tournamentRegister(id, playerId) {
      const x = S.tournaments.get(id);
      if (!x) throw new ApiError('not_found', 404);
      if (x.status !== 'open') throw new ApiError('forbidden', 403);
      if (x.entries.has(playerId)) return;
      if (x.entries.size >= x.max_players) throw new ApiError('forbidden', 403);
      const w = S.wallets.get(playerId);
      if (w.balance - w.locked < x.entry_fee) throw new ApiError('insufficient_balance', 402);
      w.balance -= x.entry_fee;
      w.available = w.balance - w.locked;
      x.entries.add(playerId);
    },
    async tournamentUnregister(id, playerId) {
      const x = S.tournaments.get(id);
      if (!x || !x.entries.has(playerId)) throw new ApiError('not_found', 404);
      if (x.status !== 'open') throw new ApiError('forbidden', 403);
      x.entries.delete(playerId);
      const w = S.wallets.get(playerId);
      w.balance += x.entry_fee;
      w.available = w.balance - w.locked;
    },
    async kycSubmit(playerId, data) {
      S.kyc.push({ playerId, data });
      S.profiles.get(playerId).kyc_status = 'pending';
    },

    // ------------------------------------------------------------ offers (one-on-one challenges and rematches)
    async offerCreate(o) {
      const row = { id: randomUUID(), sender: o.sender, recipient: o.recipient, game: o.game, tier_id: o.tierId, stake: o.stake, status: 'pending', expires_at: o.expiresAt, match_id: null };
      S.offers.set(row.id, row);
      return row;
    },
    async offerGet(id, playerId) {
      const o = S.offers.get(id);
      if (!o || (o.sender !== playerId && o.recipient !== playerId)) return null;
      if (o.status === 'pending' && new Date(o.expires_at) <= new Date()) o.status = 'expired';
      return o;
    },
    async offerSet(id, patch) {
      Object.assign(S.offers.get(id), patch);
    },

    // ------------------------------------------------------------ matches (the memory store keeps only what the game layer needs)
    async matchSave(j) {
      S.matches.set(j.id, j);
    },
    async matchPlayers() {},
    async matchEvent() {},
    async matchEvents() {
      return [];
    },
    async matchFinal() {
      return null;
    },
    async matchFinish() {},
    async matchParticipants() {
      return [];
    },
    async liveMatches() {
      return [];
    },
    async abandonMatch() {},
    async roomCreate() {
      return randomUUID();
    },
    async roomByCode() {
      return null;
    },
    async roomSet() {},
    async roomsExpire() {},
    async holdStakes() {
      throw new ApiError('disabled', 503);
    },
    async settleStakes() {},
    async unpushed() {
      return [];
    },
    async markPushed() {},
    async deviceDropPush() {},
  };
  Object.assign(repo, moneyAndRooms(S, repo));
  return repo;
}

function moneyAndRooms(S, repo) {
  const deposits = new Map();
  const withdrawals = new Map();
  const holds = new Map(); // `${match}:${player}` -> {amount, status}
  const rooms = new Map();
  const ledger = [];
  const post = (playerId, kind, amount, refType, refId, fee = 0) => {
    const key = `${playerId}|${kind}|${refType}|${refId}`;
    if (ledger.some((l) => l.key === key)) return;
    ledger.push({ key, playerId, kind, amount, fee, balance_after: S.wallets.get(playerId).balance });
  };
  const sync = (w) => {
    w.available = w.balance - w.locked;
  };
  return {
    ledger,
    deposits,
    withdrawals,
    async destinationAdd({ playerId, msisdn, country, network, delayHours = 24 }) {
      const k = `${playerId}|${msisdn}|${network}`;
      let d = S.destinations.get(k);
      if (!d) {
        const now = Date.now();
        d = { id: `dest_${randomUUID().replaceAll('-', '').slice(0, 16)}`, player_id: playerId, msisdn, country, network, verified_at: new Date(now), cooldown_until: new Date(now + delayHours * 3600000), registered_name: null, name_match: null };
        S.destinations.set(k, d);
      }
      return d;
    },
    async destinationGet(playerId, id) {
      return [...S.destinations.values()].find((d) => d.player_id === playerId && d.id === id) ?? null;
    },
    async destinationsList(playerId) {
      return [...S.destinations.values()].filter((d) => d.player_id === playerId).map((d) => ({ id: d.id, msisdn: d.msisdn, country: d.country, network: d.network, verified_at: d.verified_at.toISOString(), cooldown_until: d.cooldown_until.toISOString(), name_match: d.name_match, registered_name: d.registered_name }));
    },
    async depositCreate(o) {
      const dup = [...deposits.values()].find((d) => d.player_id === o.playerId && d.idempotency_key === o.key);
      if (dup) return dup;
      const d = { id: randomUUID(), player_id: o.playerId, amount: o.amount, fee: o.fee, country: o.country, network: o.network, msisdn: o.msisdn, status: 'pending', provider: o.provider, provider_reference: null, checkout_url: null, otp_required: false, idempotency_key: o.key, created_at: new Date() };
      deposits.set(d.id, d);
      return d;
    },
    async depositGet(id, playerId) {
      const d = deposits.get(id);
      return d && d.player_id === playerId ? d : null;
    },
    async depositByReference(ref) {
      return [...deposits.values()].find((d) => d.provider_reference === ref) ?? null;
    },
    async depositSetProvider(id, { reference, checkoutUrl, otpRequired }) {
      Object.assign(deposits.get(id), { provider_reference: reference ?? deposits.get(id).provider_reference, checkout_url: checkoutUrl ?? null, otp_required: !!otpRequired });
    },
    async depositSucceeded(id, payer, { delayHours = 24 } = {}) {
      const d = deposits.get(id);
      if (!d || d.status !== 'pending') return false;
      d.status = 'success';
      const w = S.wallets.get(d.player_id);
      w.balance += d.amount;
      sync(w);
      post(d.player_id, 'deposit', d.amount, 'deposit', id, d.fee);
      const p = S.players.get(d.player_id);
      if (p.phone === payer) {
        const wasVerified = !!p.phone_verified_at;
        p.phone_verified_at ??= new Date();
        if (!wasVerified) {
          // Verified settlement from this exact number displaces unverified subjects holding it (never a verified one).
          for (const o of S.players.values()) {
            if (o.id === p.id || o.phone !== p.phone || o.phone_verified_at || !live(o)) continue;
            Object.assign(o, { status: 'closed', displaced_at: new Date(), review_required: true });
            for (const s of S.sessions.values()) if (s.player_id === o.id) s.revoked_at ??= new Date();
          }
        }
        if (d.msisdn === payer) await this.destinationAdd({ playerId: p.id, msisdn: payer, country: d.country, network: d.network, delayHours });
      }
      return true;
    },
    async depositFailed(id, status = 'failed') {
      const d = deposits.get(id);
      if (d?.status === 'pending') d.status = status;
    },
    async depositsSince(playerId) {
      return [...deposits.values()].filter((d) => d.player_id === playerId && ['pending', 'success'].includes(d.status)).reduce((a, d) => a + d.amount, 0);
    },
    /**
     * One atomic step: idempotent replay, consume the signed challenge exactly once, hold the funds, record the withdrawal.
     * `challengeId` must be an unused, unexpired withdrawal challenge for this intent; otherwise nothing changes.
     */
    async withdrawalCreate({ playerId, amount, fee, country, network, msisdn, destinationId, deviceRowId, intentId, challengeId }) {
      const dup = [...withdrawals.values()].find((w) => w.player_id === playerId && w.intent_id === intentId);
      if (dup) return dup;
      const c = S.challenges.get(challengeId);
      if (!c || c.kind !== 'withdrawal' || c.player_id !== playerId || c.intent_id !== intentId || c.used_at || new Date(c.expires_at) <= new Date()) throw new ApiError('challenge_used', 403);
      const w = S.wallets.get(playerId);
      if (!w || w.balance - w.locked < amount + fee) throw new ApiError('insufficient_balance', 402);
      c.used_at = new Date();
      w.locked += amount + fee;
      sync(w);
      const r = { id: randomUUID(), player_id: playerId, amount, fee, country, network, msisdn, destination_id: destinationId, status: 'pending_review', device_row_id: deviceRowId, intent_id: intentId, created_at: new Date() };
      withdrawals.set(r.id, r);
      return r;
    },
    async withdrawalByIntent(playerId, intentId) {
      return [...withdrawals.values()].find((w) => w.player_id === playerId && w.intent_id === intentId) ?? null;
    },
    async withdrawalGet(id, playerId) {
      const w = withdrawals.get(id);
      return w && w.player_id === playerId ? w : null;
    },
    async withdrawalCancel(id, playerId) {
      const r = withdrawals.get(id);
      if (!r || r.player_id !== playerId || r.status !== 'pending_review') return false;
      r.status = 'cancelled';
      const w = S.wallets.get(playerId);
      w.locked -= r.amount + r.fee;
      sync(w);
      return true;
    },
    async holdStakes(matchId, ids, stake) {
      for (const id of ids) {
        const w = S.wallets.get(id);
        if (!w || w.balance - w.locked < stake) throw new ApiError('insufficient_balance', 402, { player_id: id });
      }
      for (const id of ids) {
        const w = S.wallets.get(id);
        w.locked += stake;
        sync(w);
        holds.set(`${matchId}:${id}`, { amount: stake, status: 'held' });
      }
    },
    async settleStakes(matchId, kind, rows, fee) {
      for (const r of rows) {
        const h = holds.get(`${matchId}:${r.userId}`);
        if (!h || h.status !== 'held') continue;
        const w = S.wallets.get(r.userId);
        if (kind === 'release') {
          w.locked -= h.amount;
          h.status = 'released';
        } else {
          w.balance -= h.amount;
          w.locked -= h.amount;
          post(r.userId, 'stake', -h.amount, 'match', matchId);
          if (r.payout > 0) {
            w.balance += r.payout;
            post(r.userId, 'winnings', r.payout, 'match', matchId, fee);
          }
          h.status = 'consumed';
        }
        sync(w);
      }
      if (kind === 'settle') ledger.push({ key: `fee|${matchId}`, kind: 'platform_fee', amount: fee });
    },
    async roomCreate({ code, matchId, hostId }) {
      if (rooms.has(code)) return null;
      const r = { id: randomUUID(), code, match_id: matchId, host_id: hostId, status: 'open' };
      rooms.set(code, r);
      return r.id;
    },
    async roomByCode(code) {
      return rooms.get(code) ?? null;
    },
    async roomSet(id, status) {
      for (const r of rooms.values()) if (r.id === id) r.status = status;
    },
  };
}
