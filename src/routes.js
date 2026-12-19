// HTTP routes, schema revision 2 (docs/contract/openapi.yaml in the app repository).
// Route options: open = no bearer token, optional = token used if present, exempt = skips version/maintenance/key checks,
// raw = body is not JSON, idem = replay the stored response for the same Idempotency-Key + body.
import { createHash, randomBytes } from 'node:crypto';
import { ApiError, isUuid, normalizePhone, b64u, sha256hex } from './util.js';
import { verifyJwt } from './auth/tokens.js';
import { blockedPinHashes } from './auth/pin.js';
import { expandTiers } from './wallet/tiers.js';
import { canonicalIntent, verifyIntentSignature, toE164 } from './wallet/withdraw.js';
import { parseEndpoint } from './push/ssrf.js';
import { stripJpeg } from './jpeg.js';

const USERNAME = /^[\p{L}\p{N}_.-]{3,16}$/u;
const SAFE_ID = /^[A-Za-z0-9_-]{1,100}$/;
const money = (v) => (Number.isInteger(v) && v > 0 && v <= 100_000_000 ? v : null);
const text = (v, max) => String(v ?? '').trim().slice(0, max);
const iso = (d) => new Date(d).toISOString();
const DEPOSIT_TTL_MS = 15 * 60 * 1000;

export function buildRoutes({ cfg, repo, auth, game, provider, log = console, now = () => Date.now() }) {
  const R = [];
  const add = (method, path, opts, handler) => R.push({ method, path, ...opts, handler });
  const OPEN = { open: true };

  const conf = () => game.config();
  const fees = (c) => ({ deposit_percent: 0, withdraw_percent: 0, withdraw_flat: 0, ...(c.wallet_fees ?? {}) });
  function quote(type, amount, c) {
    const f = fees(c);
    const lim = c.wallet_limits?.[type === 'deposit' ? 'deposit' : 'withdraw'] ?? {};
    if (lim.min && amount < lim.min) throw new ApiError('invalid_request', 400);
    if (lim.max && amount > lim.max) throw new ApiError('invalid_request', 400);
    const fee = type === 'deposit' ? Math.ceil((amount * f.deposit_percent) / 100) : Math.ceil((amount * f.withdraw_percent) / 100) + f.withdraw_flat;
    return { amount, fee, you_pay: amount + fee, you_receive: amount };
  }
  function pick(c, country, network) {
    const co = (c.countries ?? []).find((x) => x.code === String(country).toUpperCase() && x.is_active !== false);
    if (!co) throw new ApiError('invalid_country', 400);
    const net = (co.networks ?? []).find((n) => n.code === network && n.is_active !== false);
    if (!net) throw new ApiError('invalid_method', 400);
    return { co, net };
  }
  const region = () => {
    if (cfg.regionBlocked) throw new ApiError('forbidden', 403);
  };

  // ------------------------------------------------------------ public
  add('GET', '/config', { ...OPEN, exempt: true }, async () => {
    const c = await conf();
    return {
      min_app_version: cfg.minAppVersion,
      blocked_versions: cfg.blockedVersions ?? [],
      maintenance: cfg.maintenance,
      region_blocked: cfg.regionBlocked,
      server_time: iso(now()),
      min_age: cfg.minAge,
      pin_length: cfg.pinLength,
      blocked_pin_hashes: blockedPinHashes(cfg.pinLength),
      countries: c.countries ?? [],
      wallet_limits: c.wallet_limits ?? {},
      stake_tiers: { ludo: expandTiers(c.stake_tiers?.ludo, 'ludo', cfg.feePercent), checkers: expandTiers(c.stake_tiers?.checkers, 'checkers', cfg.feePercent) },
      paid_play: cfg.paidPlayEnabled,
      payments: cfg.paymentsEnabled,
      payouts: cfg.payoutsEnabled,
      feature_flags: { disable_pinning: false, ...(c.feature_flags ?? {}) },
      push: { vapid_public_key: cfg.vapidPublic || null },
    };
  });

  add('POST', '/auth/device-challenge', { ...OPEN, limit: 30 }, (x) => auth.deviceChallenge(x.body, x.deviceId));
  add('POST', '/auth/signup', { ...OPEN, limit: 10 }, (x) => (region(), auth.signup(x.body, x.deviceId)));
  add('POST', '/auth/claim', { ...OPEN, limit: 10 }, (x) => (region(), auth.claim(x.body, x.deviceId)));
  add('POST', '/auth/login', { ...OPEN, limit: 20 }, (x) => auth.login(x.body, x.deviceId));
  add('POST', '/auth/refresh', { ...OPEN, limit: 60 }, (x) => auth.refresh(x.body.refresh_token));
  add('POST', '/auth/recover', { ...OPEN, limit: 10 }, (x) => auth.recover(x.body, x.deviceId));
  add('POST', '/auth/recovery/ack', { ...OPEN, limit: 20 }, (x) => auth.ack(x.body));

  add('POST', '/webhooks/payments', { ...OPEN, exempt: true, raw: true, limit: 300 }, async (x) => {
    const ev = provider.verifyWebhook({ rawBody: x.raw, headers: x.req.headers });
    if (!ev) throw new ApiError('not_found', 404);
    const dep = await repo.depositByReference(ev.reference);
    if (!dep) return {};
    if (ev.status === 'success') await repo.depositSucceeded(dep.id, ev.payer, { delayHours: cfg.destinationDelayHours });
    else await repo.depositFailed(dep.id, ev.status === 'expired' ? 'expired' : 'failed');
    return {};
  });

  // ------------------------------------------------------------ session, PIN, recovery, devices
  add('POST', '/auth/logout', {}, async (x) => (await auth.logout(x.user.sid), {}));
  add('POST', '/auth/pin/change', { limit: 10 }, (x) => auth.changePin(x.user.id, x.user.sid, x.body));
  add('POST', '/auth/recovery/regenerate', { limit: 10 }, (x) => auth.regenerate(x.user.id, x.user.sid, x.body));
  add('POST', '/auth/step-up', { limit: 10 }, (x) => auth.stepUp(x.user.id, x.user.sid, x.body));
  add('GET', '/devices', {}, async (x) => ({ devices: await auth.devices(x.user.id) }));
  add('DELETE', '/devices/:id', {}, async (x) => {
    if (!isUuid(x.params.id)) throw new ApiError('not_found', 404);
    if (x.params.id === x.user.deviceId) throw new ApiError('forbidden', 403); // sign out instead
    if (!(await auth.revokeDevice(x.user.id, x.params.id))) throw new ApiError('not_found', 404);
    return {};
  });

  // Push registration: UnifiedPush endpoint + Web Push keys (no Firebase anywhere). Only this session's own device.
  add('PUT', '/devices', { limit: 30 }, async (x) => {
    const b = x.body;
    const deviceId = String(b.device_id ?? '');
    if (deviceId !== x.user.deviceId) throw new ApiError('forbidden', 403);
    if (!['unifiedpush', 'polling', 'none'].includes(b.transport)) throw new ApiError('invalid_request', 400);
    let endpoint = null;
    let p256dh = null;
    let authKey = null;
    if (b.transport === 'unifiedpush') {
      try {
        endpoint = parseEndpoint(b.endpoint).toString();
      } catch {
        throw new ApiError('invalid_request', 400);
      }
      const k = Buffer.from(String(b.p256dh ?? ''), 'base64url');
      const a = Buffer.from(String(b.auth ?? ''), 'base64url');
      if (k.length !== 65 || k[0] !== 4 || a.length !== 16) throw new ApiError('invalid_request', 400);
      p256dh = String(b.p256dh);
      authKey = String(b.auth);
    }
    const locale = ['en', 'fr'].includes(b.locale) ? b.locale : null;
    const ok = await repo.devicePush(x.user.id, deviceId, { transport: b.transport, endpoint, p256dh, auth: authKey, locale, appVersion: text(b.app_version, 20) || null });
    if (!ok) throw new ApiError('device_revoked', 401);
    return {};
  });

  // ------------------------------------------------------------ profile, search
  const patchProfile = async (x) => {
    const b = x.body;
    const f = {};
    if (b.username !== undefined) {
      f.username = text(b.username, 40);
      if (!USERNAME.test(f.username)) throw new ApiError('invalid_request', 400);
    }
    if (b.avatar_id !== undefined) f.avatar_id = text(b.avatar_id, 4);
    if (b.country) f.country = text(b.country, 2).toUpperCase();
    if (b.language !== undefined) {
      if (!['en', 'fr'].includes(b.language)) throw new ApiError('invalid_request', 400);
      f.language = b.language;
    }
    if (b.date_of_birth) {
      if (!/^\d{4}-\d{2}-\d{2}$/.test(b.date_of_birth) || Number.isNaN(Date.parse(b.date_of_birth))) throw new ApiError('invalid_request', 400);
      f.date_of_birth = b.date_of_birth; // only applied when none is stored; the age gate also applies
      const age = (now() - Date.parse(b.date_of_birth)) / (365.25 * 86400000);
      if (age < cfg.minAge) throw new ApiError('forbidden', 403);
    }
    await repo.profileUpdate(x.user.id, f);
    return {};
  };
  add('PATCH', '/profile', { limit: 30 }, patchProfile);
  add('POST', '/profile', { limit: 30 }, patchProfile);

  add('GET', '/users/search', { limit: 60 }, async (x) => {
    const q = text(x.query.q, 16);
    if (q.length < 3) return { users: [] };
    const online = (id) => game.online?.(id) ?? false;
    return { users: (await repo.searchUsers(q, x.user.id)).map((u) => ({ user_id: u.id, username: u.username, avatar_id: u.avatar_id, online: online(u.id), level: u.level })) };
  });

  // ------------------------------------------------------------ wallet
  add('GET', '/wallet/quote', { limit: 60 }, async (x) => {
    const type = x.query.type === 'withdraw' ? 'withdraw' : x.query.type === 'deposit' ? 'deposit' : null;
    const amount = money(Number.parseInt(x.query.amount, 10));
    if (!type || !amount) throw new ApiError('invalid_request', 400);
    return quote(type, amount, await conf());
  });

  const depositView = (d) => {
    const out = { deposit_id: d.id, status: d.status, otp_required: !!d.otp_required, expires_at: iso(new Date(d.created_at ?? now()).getTime() + DEPOSIT_TTL_MS) };
    if (d.checkout_url) out.checkout_url = d.checkout_url;
    if (d.instructions) out.instructions = d.instructions;
    if (d.status === 'failed' || d.status === 'expired') out.reason = d.status;
    return out;
  };

  add('POST', '/wallet/deposits', { idem: true, limit: 20 }, async (x) => {
    if (!cfg.paymentsEnabled) throw new ApiError('unavailable', 503);
    const b = x.body;
    const amount = money(b.amount);
    if (!amount) throw new ApiError('invalid_request', 400);
    const c = await conf();
    const { co, net } = pick(c, b.country, b.network);
    const q = quote('deposit', amount, c);
    const msisdn = toE164(b.phone, co.dial_code);
    const player = await repo.playerById(x.user.id);
    // An unverified number may only pay from itself; a verified settlement is what proves ownership.
    if (!msisdn || (!player.phone_verified_at && msisdn !== player.phone)) throw new ApiError('invalid_customer', 400);
    if (net.otp_required && !b.otp) throw new ApiError('prepayment_otp_missing', 400);
    const prof = await repo.profileGet(x.user.id);
    if (prof.self_excluded && (!prof.self_excluded_until || new Date(prof.self_excluded_until) > new Date(now()))) throw new ApiError('self_excluded', 403);
    if (prof.daily_deposit_limit && (await repo.depositsSince(x.user.id, 24)) + amount > prof.daily_deposit_limit) throw new ApiError('limit_reached', 403);
    if (prof.weekly_deposit_limit && (await repo.depositsSince(x.user.id, 168)) + amount > prof.weekly_deposit_limit) throw new ApiError('limit_reached', 403);
    const dep = await repo.depositCreate({ playerId: x.user.id, amount, fee: q.fee, country: co.code, network: net.code, msisdn, provider: provider.name, key: x.key });
    if (dep.provider_reference || dep.status !== 'pending') return depositView(dep); // an idempotent replay
    let res;
    try {
      res = await provider.createDeposit({ deposit: dep, player, otp: b.otp });
    } catch (e) {
      await repo.depositFailed(dep.id);
      throw e instanceof ApiError ? e : new ApiError('unavailable', 502);
    }
    await repo.depositSetProvider(dep.id, { reference: res.reference, checkoutUrl: res.checkoutUrl, otpRequired: res.otpRequired });
    if (res.status === 'success') await repo.depositSucceeded(dep.id, res.payer ?? msisdn, { delayHours: cfg.destinationDelayHours });
    return depositView({ ...dep, status: res.status === 'success' ? 'success' : 'pending', checkout_url: res.checkoutUrl, otp_required: res.otpRequired, instructions: res.instructions });
  });

  const myDeposit = async (x) => {
    if (!isUuid(x.params.id)) throw new ApiError('not_found', 404);
    const d = await repo.depositGet(x.params.id, x.user.id);
    if (!d) throw new ApiError('not_found', 404);
    return d;
  };
  add('GET', '/wallet/deposits/:id', { limit: 120 }, async (x) => depositView(await myDeposit(x)));
  add('POST', '/wallet/deposits/:id/confirm-otp', { limit: 10 }, async (x) => {
    const d = await myDeposit(x);
    if (d.status !== 'pending') return {};
    const r = await provider.confirmOtp({ deposit: d, otp: text(x.body.otp, 12) });
    await repo.depositSetProvider(d.id, { reference: d.provider_reference, checkoutUrl: d.checkout_url, otpRequired: false });
    if (r.status === 'success') await repo.depositSucceeded(d.id, r.payer ?? d.msisdn, { delayHours: cfg.destinationDelayHours });
    return {};
  });
  add('POST', '/wallet/deposits/:id/cancel', { limit: 10 }, async (x) => {
    const d = await myDeposit(x);
    if (d.status === 'pending') await repo.depositFailed(d.id, 'cancelled');
    return {};
  });
  add('POST', '/wallet/deposits/:id/retry', { limit: 10 }, async (x) => {
    const d = await myDeposit(x);
    if (d.status !== 'pending' || d.provider_reference) return depositView(d);
    const player = await repo.playerById(x.user.id);
    const res = await provider.createDeposit({ deposit: d, player });
    await repo.depositSetProvider(d.id, { reference: res.reference, checkoutUrl: res.checkoutUrl, otpRequired: res.otpRequired });
    if (res.status === 'success') await repo.depositSucceeded(d.id, res.payer ?? d.msisdn, { delayHours: cfg.destinationDelayHours });
    return depositView({ ...d, status: res.status === 'success' ? 'success' : 'pending', checkout_url: res.checkoutUrl, otp_required: res.otpRequired });
  });

  // ---- withdrawals: PIN step-up (bound to the intent) -> server nonce -> hardware key signature -> one atomic hold
  const needPayouts = () => {
    if (!cfg.payoutsEnabled) throw new ApiError('payout_not_enabled', 503);
  };
  const readIntent = (b) => {
    const amount = money(b.amount);
    const fee = Number.isInteger(b.fee) && b.fee >= 0 ? b.fee : null;
    if (!amount || fee === null || !SAFE_ID.test(String(b.destination_id ?? '')) || !isUuid(b.intent_id) || typeof b.key_id !== 'string' || typeof b.step_up_token !== 'string' || b.step_up_token.length > 2000) throw new ApiError('invalid_request', 400);
    return { amount, fee, destination_id: b.destination_id, intent_id: b.intent_id, key_id: b.key_id, canonical: canonicalIntent({ amount, destination_id: b.destination_id, fee }) };
  };
  /** The step-up token must belong to this user, session, key and exactly this intent. */
  const checkStepUp = (b, i, user) => {
    const step = verifyJwt(b.step_up_token, cfg.jwtSecret, { aud: 'step-up', now: now() });
    if (!step || step.purpose !== 'withdraw') throw new ApiError('challenge_expired', 401);
    if (step.sub !== user.id || step.sid !== user.sid || step.key_id !== i.key_id || step.intent_id !== i.intent_id || step.intent !== sha256hex(i.canonical)) throw new ApiError('intent_mismatch', 403);
    return step;
  };
  async function eligibility(userId, dev, dest, amount) {
    if (!dev || dev.revoked_at || !dev.public_key) throw new ApiError('key_unavailable', 403);
    const until = dev.restricted_until ?? dev.trusted_at;
    if (until && new Date(until).getTime() > now()) throw new ApiError('cooldown', 403);
    if (!dest) throw new ApiError('invalid_destination', 400);
    if (new Date(dest.cooldown_until).getTime() > now()) throw new ApiError('cooldown', 403);
    const [player, prof] = await Promise.all([repo.playerById(userId), repo.profileGet(userId)]);
    if (!player.phone_verified_at || prof.kyc_status !== 'approved') throw new ApiError('verification_required', 403);
    void amount;
  }

  add('POST', '/withdrawals/challenge', { limit: 12 }, async (x) => {
    needPayouts();
    const i = readIntent(x.body);
    const step = checkStepUp(x.body, i, x.user);
    const dev = await repo.deviceById(x.user.did);
    if (!dev || dev.key_id !== i.key_id) throw new ApiError('invalid_key', 403);
    const c = await conf();
    if (quote('withdraw', i.amount, c).fee !== i.fee) throw new ApiError('intent_mismatch', 400);
    await eligibility(x.user.id, dev, await repo.destinationGet(x.user.id, i.destination_id), i.amount);
    const nonce = randomBytes(32);
    const expiresAt = new Date(Math.min(now() + cfg.challengeTtlS * 1000, step.exp * 1000));
    const ch = await repo.challengeCreate({ kind: 'withdrawal', deviceId: dev.device_id, playerId: x.user.id, sessionId: x.user.sid, keyId: i.key_id, intentId: i.intent_id, nonce, canonical: i.canonical, stepDigest: sha256hex(x.body.step_up_token), expiresAt });
    return { challenge_id: ch.id, nonce: b64u(nonce), expires_at: expiresAt.toISOString(), key_id: i.key_id, intent: { amount: i.amount, destination_id: i.destination_id, fee: i.fee } };
  });

  add('POST', '/wallet/withdrawals', { idem: true, limit: 10 }, async (x) => {
    needPayouts();
    const b = x.body;
    const i = readIntent(b);
    if (x.key !== i.intent_id) throw new ApiError('invalid_key', 400); // the idempotency key IS the intent id
    if (!SAFE_ID.test(String(b.challenge_id ?? '')) || typeof b.intent_signature !== 'string') throw new ApiError('invalid_request', 400);
    const done = await repo.withdrawalByIntent(x.user.id, i.intent_id);
    if (done) return { withdrawal_id: done.id, status: done.status };
    checkStepUp(b, i, x.user);
    const ch = await repo.challengeGet(b.challenge_id);
    if (!ch || ch.kind !== 'withdrawal' || ch.player_id !== x.user.id) throw new ApiError('challenge_used', 403);
    if (ch.used_at) throw new ApiError('challenge_used', 403);
    if (new Date(ch.expires_at).getTime() <= now()) throw new ApiError('challenge_expired', 401);
    if (ch.session_id !== x.user.sid || ch.key_id !== i.key_id || ch.intent_id !== i.intent_id || ch.canonical !== i.canonical || ch.step_digest !== sha256hex(b.step_up_token)) throw new ApiError('intent_mismatch', 403);
    const dev = await repo.deviceById(x.user.did);
    if (!dev || dev.key_id !== i.key_id) throw new ApiError('invalid_key', 403);
    if (!verifyIntentSignature(dev.public_key, Buffer.from(ch.nonce), i.canonical, b.intent_signature)) throw new ApiError('invalid_key', 403);
    const c = await conf();
    if (quote('withdraw', i.amount, c).fee !== i.fee) throw new ApiError('intent_mismatch', 400);
    const dest = await repo.destinationGet(x.user.id, i.destination_id);
    await eligibility(x.user.id, dev, dest, i.amount);
    const w = await repo.withdrawalCreate({ playerId: x.user.id, amount: i.amount, fee: i.fee, country: dest.country, network: dest.network, msisdn: dest.msisdn, destinationId: dest.id, deviceRowId: dev.id, intentId: i.intent_id, challengeId: ch.id });
    return { withdrawal_id: w.id, status: w.status };
  });
  add('GET', '/wallet/withdrawals/:id', { limit: 120 }, async (x) => {
    if (!isUuid(x.params.id)) throw new ApiError('not_found', 404);
    const w = await repo.withdrawalGet(x.params.id, x.user.id);
    if (!w) throw new ApiError('not_found', 404);
    const out = { withdrawal_id: w.id, status: w.status };
    if (w.status === 'failed' || w.status === 'cancelled') out.reason = w.status;
    return out;
  });
  add('POST', '/wallet/withdrawals/:id/cancel', { limit: 20 }, async (x) => {
    if (!isUuid(x.params.id) || !(await repo.withdrawalCancel(x.params.id, x.user.id))) throw new ApiError('not_found', 404);
    return {};
  });

  // ------------------------------------------------------------ rooms, challenges, replay
  add('POST', '/rooms', { idem: true, limit: 20 }, (x) => game.createRoom(x.user.id, x.body));
  add('POST', '/rooms/join', { idem: true, limit: 30 }, (x) => game.joinRoom(x.user.id, x.body.code));
  add('GET', '/matches/:id/replay', { limit: 30 }, async (x) => {
    const frames = isUuid(x.params.id) ? await repo.matchEvents(x.params.id, x.user.id) : null;
    if (!frames) throw new ApiError('not_found', 404);
    return { v: 2, events: frames };
  });

  const offerView = (o) => {
    const out = { id: o.id, game: o.game, tier_id: o.tier_id, stake: o.stake, status: o.status, expires_at: iso(o.expires_at) };
    if (o.match_id) out.match_id = o.match_id;
    return out;
  };
  const sendOffer = async (sender, recipient, tierId) => {
    if (!isUuid(recipient) || recipient === sender) throw new ApiError('invalid_request', 400);
    if (!(await repo.areFriends(sender, recipient))) throw new ApiError('forbidden', 403);
    const tier = await game.findTier(tierId);
    if (!tier || tier.players !== 2) throw new ApiError('invalid_request', 400);
    await game.assertFunds(sender, tier.stake);
    const o = await repo.offerCreate({ sender, recipient, game: tier.game, tierId: tier.tier_id, stake: tier.stake, expiresAt: new Date(now() + cfg.offerTtlS * 1000) });
    await repo.notify({ playerId: recipient, type: 'match', title: 'Challenge', body: null, data: { offer_id: o.id } }).catch(() => {});
    return offerView(o);
  };
  add('POST', '/challenges', { idem: true, limit: 20 }, (x) => sendOffer(x.user.id, x.body.user_id, String(x.body.tier_id ?? '')));
  add('POST', '/matches/:id/rematch', { idem: true, limit: 20 }, async (x) => {
    const m = isUuid(x.params.id) ? await game.finishedMatch(x.params.id) : null;
    if (!m || !m.players.includes(x.user.id) || m.players.length !== 2) throw new ApiError('match_not_found', 404);
    return sendOffer(x.user.id, m.players.find((p) => p !== x.user.id), m.tier_id);
  });
  const myOffer = async (x) => {
    const o = isUuid(x.params.id) ? await repo.offerGet(x.params.id, x.user.id) : null;
    if (!o) throw new ApiError('not_found', 404);
    return o;
  };
  add('GET', '/challenges/:id', { limit: 120 }, async (x) => offerView(await myOffer(x)));
  add('POST', '/challenges/:id/accept', { idem: true, limit: 20 }, async (x) => {
    const o = await myOffer(x);
    if (o.recipient !== x.user.id) throw new ApiError('forbidden', 403);
    if (o.status === 'accepted') return offerView(o);
    if (o.status === 'expired' || o.status !== 'pending') throw new ApiError('offer_expired', 410);
    const matchId = await game.startOffer(o);
    await repo.offerSet(o.id, { status: 'accepted', match_id: matchId });
    return offerView({ ...o, status: 'accepted', match_id: matchId });
  });
  add('POST', '/challenges/:id/decline', { idem: true, limit: 20 }, async (x) => {
    const o = await myOffer(x);
    if (o.recipient !== x.user.id) throw new ApiError('forbidden', 403);
    if (o.status === 'pending') await repo.offerSet(o.id, { status: 'declined' });
    return offerView({ ...o, status: o.status === 'pending' ? 'declined' : o.status });
  });

  // ------------------------------------------------------------ social
  add('POST', '/friends/requests', { limit: 30 }, async (x) => {
    if (!isUuid(x.body.user_id)) throw new ApiError('invalid_request', 400);
    await repo.friendRequest(x.user.id, x.body.user_id);
    await repo.notify({ playerId: x.body.user_id, type: 'friend', title: 'Friend request', body: null, data: { from: x.user.id } }).catch(() => {});
    return {};
  });
  add('POST', '/friends/requests/:id/:op', { limit: 60 }, async (x) => {
    if (!isUuid(x.params.id)) throw new ApiError('invalid_request', 400);
    if (x.params.op === 'accept') {
      if (!(await repo.friendAccept(x.user.id, x.params.id))) throw new ApiError('not_found', 404);
    } else if (x.params.op === 'decline') await repo.friendRemove(x.user.id, x.params.id);
    else throw new ApiError('not_found', 404);
    return {};
  });
  add('POST', '/clubs', { limit: 5 }, async (x) => {
    const b = x.body;
    const name = text(b.name, 40);
    if (name.length < 3 || typeof b.invite_only !== 'boolean') throw new ApiError('invalid_request', 400);
    await repo.clubCreate({ ownerId: x.user.id, name, description: text(b.description, 300), avatarId: text(b.avatar_id, 4) || '0', inviteOnly: b.invite_only });
    return {};
  });
  add('POST', '/clubs/:id/:op', { limit: 30 }, async (x) => {
    if (!isUuid(x.params.id)) throw new ApiError('not_found', 404);
    if (x.params.op === 'join') await repo.clubJoin(x.params.id, x.user.id);
    else if (x.params.op === 'leave') await repo.clubLeave(x.params.id, x.user.id);
    else throw new ApiError('not_found', 404);
    return {};
  });
  add('POST', '/tournaments/:id/:op', { limit: 20 }, async (x) => {
    if (!isUuid(x.params.id)) throw new ApiError('not_found', 404);
    if (x.params.op === 'register') await repo.tournamentRegister(x.params.id, x.user.id);
    else if (x.params.op === 'unregister') await repo.tournamentUnregister(x.params.id, x.user.id);
    else throw new ApiError('not_found', 404);
    return {};
  });
  add('POST', '/kyc', { limit: 5 }, async (x) => {
    const need = ['full_name', 'id_type', 'id_number', 'dob', 'doc_front_path', 'doc_back_path', 'selfie_path'];
    const data = {};
    for (const k of need) {
      const v = x.body[k];
      if (typeof v !== 'string' || !v.trim() || v.length > 300) throw new ApiError('invalid_request', 400);
      data[k] = v.trim();
    }
    await repo.kycSubmit(x.user.id, data);
    return {};
  });

  // ------------------------------------------------------------ support
  const ticketView = (t) => ({
    id: t.id, status: t.status, created_at: iso(t.created_at), subject: t.subject, message: t.message,
    replies: (t.replies ?? []).map((r) => ({ message: r.message, created_at: iso(r.created_at) })),
  });
  const CATS = ['wallet', 'match', 'account', 'social', 'account_recovery'];
  add('POST', '/support/tickets', { optional: true, open: true, limit: 10 }, async (x) => {
    const b = x.body;
    const category = CATS.includes(b.category) ? b.category : null;
    const subject = text(b.subject, 100);
    const message = text(b.message, 2000);
    if (!category || !subject || !message) throw new ApiError('invalid_request', 400);
    // Unauthenticated tickets are for account recovery only and echo nothing about any account.
    if (!x.user && category !== 'account_recovery') throw new ApiError('session_expired', 401);
    const phone = b.phone ? normalizePhone(b.phone) : null;
    if (!x.user && !phone) throw new ApiError('invalid_request', 400);
    if (x.user && b.attachment_id && !(await repo.attachmentOwned(String(b.attachment_id), x.user.id))) throw new ApiError('invalid_request', 400);
    const id = await repo.ticketCreate({ playerId: x.user?.id ?? null, category, subject, message, matchId: text(b.match_id, 64) || null, txId: text(b.tx_id, 64) || null, phone, attachmentId: x.user ? b.attachment_id ?? null : null });
    return x.user ? ticketView((await repo.ticketGet(id, x.user.id)) ?? { id, status: 'open', created_at: now(), subject, message }) : { id, status: 'open' };
  });
  add('GET', '/support/tickets', { limit: 60 }, async (x) => ({ tickets: (await repo.ticketList(x.user.id)).map(ticketView) }));
  add('GET', '/support/tickets/:id', { limit: 60 }, async (x) => {
    const t = isUuid(x.params.id) ? await repo.ticketGet(x.params.id, x.user.id) : null;
    if (!t) throw new ApiError('not_found', 404);
    return ticketView(t);
  });
  add('POST', '/support/tickets/:id/replies', { limit: 20 }, async (x) => {
    const message = text(x.body.message, 2000);
    if (!isUuid(x.params.id) || !message) throw new ApiError('invalid_request', 400);
    if (x.body.attachment_id && !(await repo.attachmentOwned(String(x.body.attachment_id), x.user.id))) throw new ApiError('invalid_request', 400);
    const t = await repo.ticketReply(x.params.id, x.user.id, message, x.body.attachment_id ?? null);
    if (!t) throw new ApiError('not_found', 404);
    return ticketView(t);
  });
  add('POST', '/support/attachments', { limit: 10 }, async (x) => {
    const size = x.body.size;
    if (x.body.content_type !== 'image/jpeg' || !Number.isInteger(size) || size < 1 || size > 3_000_000) throw new ApiError('invalid_request', 400);
    const a = await repo.attachmentCreate({ playerId: x.user.id, size, expiresAt: new Date(now() + 10 * 60 * 1000) });
    const base = cfg.publicBaseUrl || `https://${x.req.headers.host}`;
    return { id: a.id, upload_url: `${base}/v1/support/uploads/${a.id}`, expires_at: iso(a.expires_at) };
  });
  // The one unauthenticated upload: an unguessable single-use id, a JPEG, EXIF and other metadata removed.
  add('PUT', '/support/uploads/:id', { ...OPEN, exempt: true, raw: true, maxBody: 3_000_000, limit: 20 }, async (x) => {
    const clean = isUuid(x.params.id) ? stripJpeg(x.raw) : null;
    if (!clean) throw new ApiError('invalid_request', 400);
    if (!(await repo.attachmentUpload(x.params.id, clean))) throw new ApiError('not_found', 404);
    return {};
  });

  // ------------------------------------------------------------ safer play, account
  add('POST', '/responsible/limits', { limit: 20 }, async (x) => {
    const b = x.body;
    const lim = (v) => {
      if (v == null || v === '') return null;
      if (!Number.isInteger(v) || v < 0 || v > 100_000_000) throw new ApiError('invalid_request', 400);
      return v;
    };
    if (b.cooloff_hours != null && ![24, 168, 720].includes(b.cooloff_hours)) throw new ApiError('invalid_request', 400);
    if (b.self_exclude_days != null && ![30, 90, 180].includes(b.self_exclude_days)) throw new ApiError('invalid_request', 400);
    const until = b.cooloff_hours ? new Date(now() + b.cooloff_hours * 3600000) : b.self_exclude_days ? new Date(now() + b.self_exclude_days * 86400000) : null;
    await repo.limitsSet(x.user.id, { daily: lim(b.daily_deposit_limit), weekly: lim(b.weekly_deposit_limit), excludeUntil: until });
    return {};
  });
  add('POST', '/account/delete-request', { limit: 3 }, async (x) => (await repo.deletionRequest(x.user.id), {}));

  void log;
  void createHash;
  return R;
}
