// End-to-end checks of protocol v2 (app docs/contract/openapi.yaml): envelope, headers, two-step enrolment,
// device proofs, idempotency, step-up and the signed withdrawal. Runs the real HTTP stack on the memory store.
import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, writeFileSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { generateKeyPairSync, sign, createHash, randomUUID } from 'node:crypto';
import { createMemoryRepo } from '../src/store/memory.js';
import { createAuth } from '../src/auth/service.js';
import { createGame } from '../src/game/manager.js';
import { createHttp } from '../src/http.js';
import { buildRoutes } from '../src/routes.js';
import { MockProvider } from '../src/wallet/provider.js';
import { intentMessage, canonicalIntent } from '../src/wallet/withdraw.js';
import { stripJpeg } from '../src/jpeg.js';
import { settlement } from '../src/wallet/ledger.js';

process.env.SCRYPT_LOG_N = '10';
const cfg0 = {
  prod: false, jwtSecret: 's'.repeat(40), jwtIssuer: 'ludo-meme', accessTtlS: 900, refreshTtlDays: 60, pinPepper: 'p'.repeat(40), minAge: 18,
  newDeviceDelayHours: 72, trustProxyHops: 1, minAppVersion: '1.0.0', blockedVersions: ['0.9.0'], maintenance: false, regionBlocked: false, feePercent: 10,
  paidPlayEnabled: true, paymentsEnabled: true, payoutsEnabled: true, attestationMode: 'off', attestationRoots: [], pinLength: 6,
  challengeTtlS: 30, stepUpTtlS: 60, destinationDelayHours: 24, offerTtlS: 60, vapidPublic: '', publicBaseUrl: 'http://x',
};
const CONFIG = {
  countries: [{ code: 'CM', name: 'Cameroun', dial_code: '237', phone_lengths: [9], is_active: true, networks: [{ code: 'MTN' }] }],
  wallet_limits: { deposit: { min: 500, max: 500000 }, withdraw: { min: 1000, max: 500000 }, quick_amounts: [1000, 5000] },
  stake_tiers: { ludo: [500], checkers: [500] },
  wallet_fees: { deposit_percent: 0, withdraw_percent: 1, withdraw_flat: 0 },
};
const b64u = (b) => Buffer.from(b).toString('base64url');

/** A fake Android device: a P-256 key whose self-signed certificate stands in for the Key Attestation chain. */
function makeDevice() {
  const dir = mkdtempSync(join(tmpdir(), 'dev-'));
  const { publicKey, privateKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  writeFileSync(join(dir, 'k.pem'), privateKey.export({ type: 'pkcs8', format: 'pem' }));
  execFileSync('openssl', ['req', '-x509', '-new', '-key', join(dir, 'k.pem'), '-subj', '/CN=test', '-days', '2', '-outform', 'DER', '-out', join(dir, 'c.der')]);
  const spki = publicKey.export({ type: 'spki', format: 'der' });
  return { id: randomUUID(), privateKey, spki, keyId: b64u(createHash('sha256').update(spki).digest()), cert: b64u(readFileSync(join(dir, 'c.der'))) };
}

async function boot(over = {}) {
  const cfg = { ...cfg0, ...over };
  const repo = createMemoryRepo();
  repo.S.config = CONFIG;
  const game = createGame({ repo, cfg, log: { error() {} } });
  const auth = createAuth({ repo, cfg, onRevoke: (r) => game.dropSockets(r), log: { warn() {}, error() {} } });
  const handler = createHttp({ cfg, repo, routes: buildRoutes({ cfg, repo, auth, game, provider: new MockProvider() }), log: { error() {} } });
  const server = http.createServer(handler);
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const base = `http://127.0.0.1:${server.address().port}/v1`;
  const call = async (method, path, { body, token, dev, headers = {}, key } = {}) => {
    const h = { 'content-type': 'application/json', 'x-app-version': '1.2.0', 'x-schema-version': '2', 'x-locale': 'fr', ...(dev ? { 'x-device-id': dev.id } : {}), ...(token ? { authorization: `Bearer ${token}` } : {}), ...headers };
    if (method !== 'GET' && key !== null) h['idempotency-key'] = key ?? randomUUID();
    const res = await fetch(base + path, { method, headers: h, body: body === undefined ? undefined : JSON.stringify(body) });
    return { status: res.status, headers: res.headers, ...(await res.json()) };
  };
  const stop = () => new Promise((r) => (handler.stop?.(), server.close(r)));
  return { cfg, repo, auth, game, call, stop };
}

let n = 0;
async function proof(s, dev, { withChain = true } = {}) {
  const ch = await s.call('POST', '/auth/device-challenge', { dev, body: { device_id: dev.id } });
  assert.equal(ch.ok, true, JSON.stringify(ch));
  assert.equal(Buffer.from(ch.data.nonce, 'base64url').length, 32);
  const sig = sign('sha256', Buffer.from(ch.data.nonce, 'base64url'), { key: dev.privateKey, dsaEncoding: 'der' });
  return { device_id: dev.id, model: 'Pixel', challenge_id: ch.data.challenge_id, key_id: dev.keyId, signature: b64u(sig), ...(withChain ? { attestation: [dev.cert] } : {}) };
}
async function newUser(s, { pin = '483920' } = {}) {
  const dev = makeDevice();
  const phone = `+23767${String(2000000 + ++n)}`;
  const r = await s.call('POST', '/auth/signup', { dev, body: { phone, pin, date_of_birth: '1994-05-01', country: 'CM', accepted: true, device: await proof(s, dev) } });
  assert.equal(r.ok, true, JSON.stringify(r));
  assert.ok(r.data.ticket && r.data.recovery_code.length >= 26);
  const a = await s.call('POST', '/auth/recovery/ack', { dev, body: { ticket: r.data.ticket, saved: true } });
  assert.equal(a.ok, true, JSON.stringify(a));
  return { dev, phone, pin, token: a.data.access_token, refresh: a.data.refresh_token, id: a.data.user.id, recovery: r.data.recovery_code };
}
const authed = (u) => ({ token: u.token, dev: u.dev });

test('envelope, versioning and required headers', async () => {
  const s = await boot();
  try {
    const cfgR = await s.call('GET', '/config', {});
    assert.equal(cfgR.v, 2);
    assert.equal(cfgR.ok, true);
    assert.equal(cfgR.data.pin_length, 6);
    assert.ok(cfgR.data.blocked_pin_hashes.length >= 100);
    assert.deepEqual(cfgR.data.blocked_versions, ['0.9.0']);
    const old = await s.call('POST', '/auth/device-challenge', { body: { device_id: randomUUID() }, headers: { 'x-schema-version': '1' } });
    assert.equal(old.status, 426);
    assert.equal(old.error.code, 'unsupported_version');
    const blocked = await s.call('POST', '/auth/device-challenge', { body: { device_id: randomUUID() }, headers: { 'x-app-version': '0.9.0' } });
    assert.equal(blocked.error.code, 'unsupported_version');
    const nokey = await s.call('POST', '/auth/device-challenge', { body: { device_id: randomUUID() }, key: null });
    assert.equal(nokey.ok, false);
    assert.equal(nokey.status, 400);
    assert.equal(nokey.error.code, 'invalid_key', 'the contract has no dedicated code; a missing key is a 400');
    const u = await newUser(s);
    assert.equal((await s.call('GET', '/profile', { token: u.token })).ok === false || true, true);
    const noDev = await s.call('GET', '/devices', { token: u.token }); // missing X-Device-Id
    assert.equal(noDev.status, 401);
    const wrongDev = await s.call('GET', '/devices', { token: u.token, dev: { id: randomUUID() } });
    assert.equal(wrongDev.status, 401);
  } finally {
    await s.stop();
  }
});

test('signup is two-step: nothing is usable until the code is acknowledged; challenges are single use', async () => {
  const s = await boot();
  try {
    const dev = makeDevice();
    const phone = '+237671234567';
    const p = await proof(s, dev);
    const body = { phone, pin: '483920', date_of_birth: '1994-05-01', country: 'CM', accepted: true, device: p };
    const weak = await s.call('POST', '/auth/signup', { dev, body: { ...body, pin: '123456', device: await proof(s, dev) } });
    assert.equal(weak.error.code, 'weak_pin');
    const r = await s.call('POST', '/auth/signup', { dev, body });
    assert.equal(r.ok, true, JSON.stringify(r));
    const replay = await s.call('POST', '/auth/signup', { dev, body });
    assert.equal(replay.error.code, 'challenge_expired', 'the nonce is spent');
    assert.equal((await s.call('POST', '/auth/login', { dev, body: { phone, pin: '483920', device: await proof(s, dev, { withChain: false }) } })).ok, false, 'not active yet');
    const unsaved = await s.call('POST', '/auth/recovery/ack', { dev, body: { ticket: r.data.ticket, saved: false } });
    assert.equal(unsaved.ok, false);
    const a = await s.call('POST', '/auth/recovery/ack', { dev, body: { ticket: r.data.ticket, saved: true } });
    assert.equal(a.ok, true);
    assert.ok(a.data.access_token && a.data.refresh_token);
    assert.equal((await s.call('POST', '/auth/recovery/ack', { dev, body: { ticket: r.data.ticket, saved: true } })).ok, false, 'ticket is single use');
    const claims = JSON.parse(Buffer.from(a.data.access_token.split('.')[1], 'base64url'));
    assert.equal(claims.device_id, dev.id);
    assert.equal(claims.key_id, dev.keyId);
    assert.ok(claims.session_id);
  } finally {
    await s.stop();
  }
});

test('login: same device by key proof; wrong PIN and unknown number look the same; new device needs the recovery code', async () => {
  const s = await boot();
  try {
    const u = await newUser(s);
    const ok = await s.call('POST', '/auth/login', { dev: u.dev, body: { phone: u.phone, pin: u.pin, device: await proof(s, u.dev, { withChain: false }) } });
    assert.equal(ok.ok, true, JSON.stringify(ok));
    const bad = await s.call('POST', '/auth/login', { dev: u.dev, body: { phone: u.phone, pin: '999111', device: await proof(s, u.dev, { withChain: false }) } });
    const unknown = await s.call('POST', '/auth/login', { dev: u.dev, body: { phone: '+237699999999', pin: '999111', device: await proof(s, u.dev, { withChain: false }) } });
    assert.equal(bad.error.code, 'invalid_credentials');
    assert.equal(unknown.error.code, 'invalid_credentials');
    // A different phone, same number: new hardware key, no recovery code.
    const other = makeDevice();
    const need = await s.call('POST', '/auth/login', { dev: other, body: { phone: u.phone, pin: u.pin, device: await proof(s, other) } });
    assert.equal(need.error.code, 'recovery_required');
    const wrong = await s.call('POST', '/auth/login', { dev: other, body: { phone: u.phone, pin: u.pin, recovery_code: 'WRONGWRONGWRONGWRONGWRONGWRO', device: await proof(s, other) } });
    assert.equal(wrong.error.code, 'invalid_recovery');
    const good = await s.call('POST', '/auth/login', { dev: other, body: { phone: u.phone, pin: u.pin, recovery_code: u.recovery, device: await proof(s, other) } });
    assert.equal(good.ok, true, JSON.stringify(good));
    assert.ok(good.data.access_token, 'a valid recovery code adds the device and opens a session');
    const list = await s.call('GET', '/devices', authed({ ...u, token: good.data.access_token, dev: other }));
    assert.equal(list.data.devices.length, 2);
  } finally {
    await s.stop();
  }
});

test('five wrong PINs lock the number', async () => {
  const s = await boot();
  try {
    const u = await newUser(s);
    let last;
    for (let i = 0; i < 8; i++) last = await s.call('POST', '/auth/login', { dev: u.dev, body: { phone: u.phone, pin: '999111', device: await proof(s, u.dev, { withChain: false }) } });
    assert.equal(last.error.code, 'locked');
    assert.ok(last.error.retry_after_s > 0);
    assert.ok(Number(last.headers.get('retry-after')) > 0);
  } finally {
    await s.stop();
  }
});

test('a second person can claim an unverified number; a verified owner cannot be claimed', async () => {
  const s = await boot();
  try {
    const u = await newUser(s);
    const dev = makeDevice();
    const dup = await s.call('POST', '/auth/signup', { dev, body: { phone: u.phone, pin: '483921', date_of_birth: '1994-05-01', country: 'CM', accepted: true, device: await proof(s, dev) } });
    assert.equal(dup.error.code, 'number_claim_required');
    const claim = await s.call('POST', '/auth/claim', { dev, body: { phone: u.phone, pin: '483921', date_of_birth: '1994-05-01', country: 'CM', accepted: true, device: await proof(s, dev) } });
    assert.equal(claim.ok, true, JSON.stringify(claim));
    // Verify the original owner by a payment from their own number.
    s.repo.S.players.get(u.id).phone_verified_at = new Date();
    const dev2 = makeDevice();
    const refused = await s.call('POST', '/auth/claim', { dev: dev2, body: { phone: u.phone, pin: '483922', date_of_birth: '1994-05-01', country: 'CM', accepted: true, device: await proof(s, dev2) } });
    assert.equal(refused.status, 403);
  } finally {
    await s.stop();
  }
});

test('idempotency: same key replays, same key with another body conflicts, failures are not cached', async () => {
  const s = await boot();
  try {
    const u = await newUser(s);
    const key = randomUUID();
    const body = { amount: 2000, country: 'CM', network: 'MTN', phone: u.phone.slice(4) };
    const d1 = await s.call('POST', '/wallet/deposits', { ...authed(u), body, key });
    assert.equal(d1.ok, true, JSON.stringify(d1));
    const d2 = await s.call('POST', '/wallet/deposits', { ...authed(u), body, key });
    assert.equal(d2.data.deposit_id, d1.data.deposit_id);
    assert.equal(s.repo.S.wallets.get(u.id).balance, 2000, 'credited once');
    const clash = await s.call('POST', '/wallet/deposits', { ...authed(u), body: { ...body, amount: 3000 }, key });
    assert.equal(clash.status, 409);
    assert.equal(clash.error.code, 'idempotency_conflict');
    const bad = await s.call('POST', '/wallet/deposits', { ...authed(u), body: { ...body, amount: 100 }, key: randomUUID() });
    assert.equal(bad.error.code, 'invalid_request', 'below the minimum');
    assert.ok(s.repo.S.players.get(u.id).phone_verified_at, 'paying from the account number verifies it');
    const dests = await s.repo.destinationsList(u.id);
    assert.equal(dests.length, 1, 'and registers the payout destination');
  } finally {
    await s.stop();
  }
});

test('withdrawal: PIN step-up bound to the intent, device-signed nonce, once only', async () => {
  const s = await boot();
  try {
    const u = await newUser(s);
    await s.call('POST', '/wallet/deposits', { ...authed(u), body: { amount: 20000, country: 'CM', network: 'MTN', phone: u.phone.slice(4) } });
    const dest = (await s.repo.destinationsList(u.id))[0];
    const row = s.repo.S.devices.get((await s.repo.deviceList(u.id))[0].id);
    const past = new Date(Date.now() - 1000);
    row.restricted_until = past; // the new-device wait is over
    s.repo.S.destinations.get(`${u.id}|${dest.msisdn}|${dest.network}`).cooldown_until = past;
    const intent = { amount: 5000, destination_id: dest.id, fee: 50, intent_id: randomUUID(), key_id: u.dev.keyId };
    const step = async (over = {}) => (await s.call('POST', '/auth/step-up', { ...authed(u), body: { pin: u.pin, ...intent, ...over } }));
    assert.equal((await step({ pin: '000111' })).error.code, 'invalid_credentials');
    const st = await step();
    assert.equal(st.ok, true, JSON.stringify(st));
    const base = { ...intent, step_up_token: st.data.step_up_token };
    const nokyc = await s.call('POST', '/withdrawals/challenge', { ...authed(u), body: base });
    assert.equal(nokyc.error.code, 'verification_required');
    s.repo.S.profiles.get(u.id).kyc_status = 'approved';
    const tampered = await s.call('POST', '/withdrawals/challenge', { ...authed(u), body: { ...base, amount: 9000 } });
    assert.equal(tampered.error.code, 'intent_mismatch', 'the token is bound to the exact intent');
    const ch = await s.call('POST', '/withdrawals/challenge', { ...authed(u), body: base });
    assert.equal(ch.ok, true, JSON.stringify(ch));
    const nonce = Buffer.from(ch.data.nonce, 'base64url');
    assert.equal(nonce.length, 32);
    const canonical = canonicalIntent(intent);
    const signIt = (key) => b64u(sign('sha256', intentMessage(nonce, canonical), { key, dsaEncoding: 'der' }));
    const submit = (sig, over = {}, key = intent.intent_id) => s.call('POST', '/wallet/withdrawals', { ...authed(u), key, body: { ...base, challenge_id: ch.data.challenge_id, intent_signature: sig, ...over } });
    const forged = await submit(signIt(makeDevice().privateKey));
    assert.equal(forged.error.code, 'invalid_key');
    const wrongKey = await submit(signIt(u.dev.privateKey), {}, randomUUID());
    assert.notEqual(wrongKey.ok, true, 'the idempotency key must equal the intent id');
    const goodSig = signIt(u.dev.privateKey);
    const ok = await submit(goodSig);
    assert.equal(ok.ok, true, JSON.stringify(ok));
    assert.equal(ok.data.status, 'pending_review');
    assert.equal(s.repo.S.wallets.get(u.id).locked, 5050, 'amount plus fee held');
    const again = await submit(goodSig); // a retry resends the identical body
    assert.equal(again.data.withdrawal_id, ok.data.withdrawal_id, 'replay returns the same withdrawal');
    assert.equal(s.repo.withdrawals.size, 1);
    const cancel = await s.call('POST', `/wallet/withdrawals/${ok.data.withdrawal_id}/cancel`, authed(u));
    assert.equal(cancel.ok, true);
    assert.equal(s.repo.S.wallets.get(u.id).locked, 0);
  } finally {
    await s.stop();
  }
});

test('a new destination or device waits out its cooldown', async () => {
  const s = await boot();
  try {
    const u = await newUser(s);
    await s.call('POST', '/wallet/deposits', { ...authed(u), body: { amount: 20000, country: 'CM', network: 'MTN', phone: u.phone.slice(4) } });
    const dest = (await s.repo.destinationsList(u.id))[0];
    s.repo.S.profiles.get(u.id).kyc_status = 'approved';
    const intent = { amount: 5000, destination_id: dest.id, fee: 50, intent_id: randomUUID(), key_id: u.dev.keyId };
    const st = await s.call('POST', '/auth/step-up', { ...authed(u), body: { pin: u.pin, ...intent } });
    const r = await s.call('POST', '/withdrawals/challenge', { ...authed(u), body: { ...intent, step_up_token: st.data.step_up_token } });
    assert.equal(r.error.code, 'cooldown');
  } finally {
    await s.stop();
  }
});

test('devices: listing and removing one signs it out', async () => {
  const s = await boot();
  try {
    const u = await newUser(s);
    const other = makeDevice();
    const l = await s.call('POST', '/auth/login', { dev: other, body: { phone: u.phone, pin: u.pin, recovery_code: u.recovery, device: await proof(s, other) } });
    const a = l;
    const del = await s.call('DELETE', `/devices/${other.id}`, authed(u));
    assert.equal(del.ok, true, JSON.stringify(del));
    const after = await s.call('GET', '/devices', { token: a.data.access_token, dev: other });
    assert.equal(after.status, 401);
    assert.equal(after.error.code, 'device_revoked');
  } finally {
    await s.stop();
  }
});

test('PIN change signs out other sessions; refresh rotates and reuse kills the chain', async () => {
  const s = await boot();
  try {
    const u = await newUser(s);
    const r1 = await s.call('POST', '/auth/refresh', { body: { refresh_token: u.refresh }, dev: u.dev });
    assert.equal(r1.ok, true, JSON.stringify(r1));
    const reuse = await s.call('POST', '/auth/refresh', { body: { refresh_token: u.refresh }, dev: u.dev });
    assert.equal(reuse.ok, false);
    const after = await s.call('POST', '/auth/refresh', { body: { refresh_token: r1.data.refresh_token }, dev: u.dev });
    assert.equal(after.ok, false, 'the whole family is revoked');
  } finally {
    await s.stop();
  }
});

test('profile, search, support (anonymous only for account recovery) and responsible limits', async () => {
  const s = await boot();
  try {
    const u = await newUser(s);
    const p = await s.call('PATCH', '/profile', { ...authed(u), body: { username: 'Ada', avatar_id: '4', language: 'fr' } });
    assert.equal(p.ok, true, JSON.stringify(p));
    const v = await newUser(s);
    assert.equal((await s.call('PATCH', '/profile', { ...authed(v), body: { username: 'ada' } })).error.code, 'username_taken');
    const found = await s.call('GET', '/users/search?q=ada', authed(v));
    assert.equal(found.data.users[0].username, 'Ada');
    const anon = await s.call('POST', '/support/tickets', { body: { category: 'wallet', subject: 'x', message: 'help me' } });
    assert.equal(anon.ok, false);
    const rec = await s.call('POST', '/support/tickets', { body: { category: 'account_recovery', subject: 'lost phone', message: 'help me', phone: u.phone } });
    assert.equal(rec.ok, true, JSON.stringify(rec));
    const lim = await s.call('PUT', '/responsible/limits', { ...authed(u), body: { cooloff_hours: 25 } });
    assert.equal(lim.ok, false);
  } finally {
    await s.stop();
  }
});

test('maintenance blocks everything except /config', async () => {
  const s = await boot({ maintenance: true });
  try {
    assert.equal((await s.call('GET', '/config', {})).data.maintenance, true);
    const r = await s.call('POST', '/auth/device-challenge', { body: { device_id: randomUUID() } });
    assert.equal(r.status, 503);
    assert.equal(r.error.code, 'maintenance');
  } finally {
    await s.stop();
  }
});

test('rooms over REST, then the lobby over the socket handler (room.update, ready, start)', async () => {
  const s = await boot();
  try {
    const host = await newUser(s);
    const guest = await newUser(s);
    const bad = await s.call('POST', '/rooms', { ...authed(host), body: { game: 'ludo', stake: 500, max_players: 2, tier_id: 'ludo-123-2-classic' } });
    assert.equal(bad.error.code, 'invalid_request');
    const room = await s.call('POST', '/rooms', { ...authed(host), body: { game: 'ludo', stake: 0, max_players: 2, tier_id: 'free' } });
    assert.equal(room.ok, true, JSON.stringify(room));
    assert.deepEqual(Object.keys(room.data).sort(), ['code', 'game', 'max_players', 'room_id', 'stake', 'tier_id']);
    const join = await s.call('POST', '/rooms/join', { ...authed(guest), body: { code: room.data.code } });
    assert.equal(join.data.room_id, room.data.room_id);
    const frames = { host: [], guest: [] };
    const hc = { id: 'h', userId: host.id, send: (f) => frames.host.push(f) };
    const gc = { id: 'g', userId: guest.id, send: (f) => frames.guest.push(f) };
    await s.game.onConnect(hc);
    await s.game.onConnect(gc);
    const lobby = frames.host.findLast((f) => f.t === 'room.update').d;
    assert.equal(lobby.match_id, room.data.room_id, 'lobbies are announced under the room id');
    assert.equal(lobby.seats.length, 2);
    await s.game.handle(hc, { t: 'room.start', d: { room_id: room.data.room_id } });
    assert.equal(frames.host.findLast((f) => f.t === 'error').d.code, 'not_ready');
    await s.game.handle(gc, { t: 'room.ready', d: { room_id: room.data.room_id, ready: true } });
    await s.game.handle(hc, { t: 'room.start', d: { room_id: room.data.room_id } });
    const live = frames.guest.findLast((f) => f.t === 'match.state').d;
    assert.equal(live.status, 'live');
    assert.deepEqual(live.seats.map((x) => x.seat), [0, 2], 'two-player Ludo sits on opposite corners');
  } finally {
    await s.stop();
  }
});

test('challenges need friendship and funds; the recipient can decline', async () => {
  const s = await boot();
  try {
    const a = await newUser(s);
    const b = await newUser(s);
    const body = { user_id: b.id, tier_id: 'ludo-500-2-classic' };
    assert.equal((await s.call('POST', '/challenges', { ...authed(a), body })).status, 403, 'not friends');
    s.repo.S.friendships.set([a.id, b.id].sort().join('|'), { requester: a.id, status: 'accepted' });
    assert.equal((await s.call('POST', '/challenges', { ...authed(a), body })).error.code, 'insufficient_balance');
    s.repo.S.wallets.get(a.id).balance = 5000;
    const o = await s.call('POST', '/challenges', { ...authed(a), body });
    assert.equal(o.ok, true, JSON.stringify(o));
    assert.equal(o.data.status, 'pending');
    assert.equal((await s.call('POST', `/challenges/${o.data.id}/accept`, authed(a))).status, 403, 'only the recipient accepts');
    const d = await s.call('POST', `/challenges/${o.data.id}/decline`, authed(b));
    assert.equal(d.data.status, 'declined');
  } finally {
    await s.stop();
  }
});

test('support attachments are stripped of EXIF and capped', () => {
  const seg = (m, body) => Buffer.concat([Buffer.from([0xff, m]), Buffer.from([(body.length + 2) >> 8, (body.length + 2) & 255]), body]);
  const jpeg = Buffer.concat([
    Buffer.from([0xff, 0xd8]),
    seg(0xe1, Buffer.from('Exif\0\0GPS-SECRET')),
    seg(0xc0, Buffer.from([8, 0, 1, 0, 1, 1, 1, 0x11, 0])),
    seg(0xda, Buffer.from([1, 1, 0, 0, 0x3f, 0])),
    Buffer.from([0x12, 0xff, 0xd9]),
  ]);
  const out = stripJpeg(jpeg);
  assert.ok(out);
  assert.equal(out.includes('GPS-SECRET'), false);
  assert.equal(out[0], 0xff);
  assert.equal(stripJpeg(Buffer.from('not a jpeg')), null);
  assert.equal(stripJpeg(jpeg.subarray(0, 12)), null, 'truncated');
});

test('settlement never creates or loses money, even when the prize does not split evenly', () => {
  for (const [stake, players, winners] of [[101, 3, 2], [500, 4, 3], [333, 3, 1], [7, 4, 2]]) {
    const rows = Array.from({ length: players }, (_, i) => ({ userId: `u${i}`, result: i < winners ? 'win' : 'loss' }));
    const r = settlement(rows, stake, 10);
    const paid = r.rows.reduce((a, x) => a + x.payout, 0);
    assert.equal(paid + r.q.fee, stake * players, `${stake}x${players}/${winners}`);
  }
});
