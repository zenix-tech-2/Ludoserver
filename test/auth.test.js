import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { blockedPinHashes, validatePin, hashSecret, verifySecret, newRecoveryCode, normalizeRecoveryCode } from '../src/auth/pin.js';
import { lockSeconds } from '../src/auth/lockout.js';
import { signJwt, verifyJwt, accessToken, stepUpToken, newRefreshToken } from '../src/auth/tokens.js';

const PEPPER = 'p'.repeat(40);
const cfg = { jwtSecret: 's'.repeat(40), jwtIssuer: 'ludo-meme', accessTtlS: 900 };

test('PIN policy: 6 to 12 digits, no common or patterned PINs', () => {
  assert.equal(validatePin('483920'), null);
  for (const bad of ['12345', '1234567', 'abcdef', '12 456', '48392']) assert.equal(validatePin(bad), 'pin_format', bad);
  for (const weak of ['123456', '000000', '777777', '234567', '987654', '482482', '696969', '890123']) assert.equal(validatePin(weak), 'pin_weak', weak);
  assert.equal(validatePin(undefined), 'pin_format');
  assert.equal(validatePin('90351712', 8), null, 'the length is configurable');
  assert.equal(validatePin('483920', 8), 'pin_format');
  const blocked = blockedPinHashes(6);
  assert.ok(blocked.length >= 100);
  assert.ok(blocked.every((h) => /^[0-9a-f]{64}$/.test(h)));
  assert.ok(blocked.includes(createHash('sha256').update('123456').digest('hex')));
});

test('PIN hash verifies, rejects wrong PIN and wrong pepper, and is salted', async () => {
  const h = await hashSecret('483920', PEPPER, 12);
  assert.match(h, /^s1\$12\$8\$1\$/);
  assert.equal(await verifySecret('483920', h, PEPPER), true);
  assert.equal(await verifySecret('483921', h, PEPPER), false);
  assert.equal(await verifySecret('483920', h, 'q'.repeat(40)), false);
  assert.notEqual(h, await hashSecret('483920', PEPPER, 12));
  assert.equal(await verifySecret('483920', 'garbage', PEPPER), false);
});

test('recovery codes carry 128+ bits and normalise', () => {
  const c = newRecoveryCode();
  assert.ok(c.length >= 26, 'at least 128 bits from a 30-symbol alphabet');
  assert.match(c, /^[A-Z0-9]+$/);
  assert.notEqual(c, newRecoveryCode());
  assert.equal(normalizeRecoveryCode(c.toLowerCase().replace(/(.{5})/g, '$1-')), c);
});

test('lockout: free attempts, then 15 min doubling to a 24 h cap', () => {
  assert.deepEqual([1, 4, 5, 6, 7, 8].map(lockSeconds), [0, 0, 900, 1800, 3600, 7200]);
  assert.equal(lockSeconds(50), 86400);
});

test('JWT round trip, tamper, alg none, expiry and audience', () => {
  const now = 1_800_000_000_000;
  const t = accessToken(cfg, { sub: 'u1', sid: 's1', did: 'd1' }, now);
  const claims = verifyJwt(t, cfg.jwtSecret, { aud: 'authenticated', now: now + 1000 });
  assert.equal(claims.sub, 'u1');
  assert.equal(claims.role, 'authenticated');
  assert.equal(verifyJwt(t, 'x'.repeat(40), { now }), null);
  assert.equal(verifyJwt(t, cfg.jwtSecret, { now: now + 901 * 1000 }), null, 'expired');
  assert.equal(verifyJwt(t, cfg.jwtSecret, { aud: 'step-up', now }), null, 'wrong audience');
  const [h, b, s] = t.split('.');
  const forged = Buffer.from(JSON.stringify({ ...JSON.parse(Buffer.from(b, 'base64url')), sub: 'admin' })).toString('base64url');
  assert.equal(verifyJwt(`${h}.${forged}.${s}`, cfg.jwtSecret, { now }), null);
  const none = `${Buffer.from('{"alg":"none"}').toString('base64url')}.${b}.`;
  assert.equal(verifyJwt(none, cfg.jwtSecret, { now }), null);
  assert.equal(verifyJwt('a.b', cfg.jwtSecret), null);
  assert.equal(claims.session_id, 's1');
  assert.equal(claims.device_id, 'd1');
  const su = stepUpToken(cfg, { sub: 'u1', sid: 's1', keyId: 'k1', intentId: 'i1', intentDigest: 'dg' }, now).token;
  const sc = verifyJwt(su, cfg.jwtSecret, { aud: 'step-up', now });
  assert.equal(sc.sub, 'u1');
  assert.equal(verifyJwt(su, cfg.jwtSecret, { aud: 'authenticated', now }), null, 'a step-up token is not an access token');
  assert.equal(verifyJwt(su, cfg.jwtSecret, { aud: 'step-up', now: now + 61_000 }), null, 'expires after 60 s');
});

test('refresh tokens are random and stored only as a hash', () => {
  const a = newRefreshToken();
  const b = newRefreshToken();
  assert.notEqual(a.token, b.token);
  assert.equal(a.hash.length, 64);
  assert.notEqual(a.hash, a.token);
});
