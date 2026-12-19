import test from 'node:test';
import assert from 'node:assert/strict';
import { createECDH, randomBytes } from 'node:crypto';
import { quoteMatch, settlement } from '../src/wallet/ledger.js';
import { generateVapidKeys, encryptPayload, decryptPayload, vapidHeader, sendWebPush } from '../src/push/webpush.js';

test('quote: pot, fee (rounded down) and prize add up', () => {
  assert.deepEqual(quoteMatch(500, 2, 10), { stake: 500, players: 2, pot: 1000, fee: 100, prize: 900 });
  const q = quoteMatch(150, 3, 10); // pot 450, fee 45
  assert.equal(q.fee + q.prize, q.pot);
  const odd = quoteMatch(333, 3, 10); // pot 999, fee 99.9 -> 99
  assert.equal(odd.fee, 99);
  assert.equal(odd.prize, 900);
  assert.throws(() => quoteMatch(-1, 2, 10));
  assert.throws(() => quoteMatch(100, 5, 10));
});

test('settlement: winner is paid the prize, every seat loses its stake, money is conserved', () => {
  const s = settlement([{ seat: 0, result: 'loss' }, { seat: 1, result: 'win' }], 500, 10);
  assert.equal(s.kind, 'settle');
  const consumed = s.rows.reduce((a, r) => a + r.consumed, 0);
  const paid = s.rows.reduce((a, r) => a + r.payout, 0);
  assert.equal(consumed, 1000);
  assert.equal(paid, 900);
  assert.equal(consumed - paid, s.q.fee);
});

test('settlement: draw releases stakes and charges no fee', () => {
  const s = settlement([{ seat: 0, result: 'draw' }, { seat: 1, result: 'draw' }], 500, 10);
  assert.equal(s.kind, 'release');
  assert.equal(s.q.fee, 0);
  assert.ok(s.rows.every((r) => r.payout === 0 && r.consumed === 0));
});

test('web push: encrypt then decrypt returns the payload; wrong auth secret fails', () => {
  const ua = createECDH('prime256v1');
  ua.generateKeys();
  const sub = { p256dh: ua.getPublicKey().toString('base64url'), auth: randomBytes(16).toString('base64url') };
  const msg = encryptPayload(JSON.stringify({ type: 'match_found', id: 'abc' }), sub);
  assert.equal(msg[20], 65);
  const keys = { privateKey: ua.getPrivateKey().toString('base64url'), publicKey: sub.p256dh, auth: sub.auth };
  assert.equal(decryptPayload(msg, keys), '{"type":"match_found","id":"abc"}');
  assert.throws(() => decryptPayload(msg, { ...keys, auth: randomBytes(16).toString('base64url') }));
  assert.throws(() => encryptPayload('x'.repeat(5000), sub), /payload_too_large/);
});

test('web push: VAPID header carries a signed ES256 JWT for the push service origin', () => {
  const v = generateVapidKeys();
  const h = vapidHeader('https://ntfy.sh/upABC123', { ...v, subject: 'mailto:ops@example.com' }, 1_800_000_000_000);
  const m = h.match(/^vapid t=([\w-]+)\.([\w-]+)\.([\w-]+), k=([\w-]+)$/);
  assert.ok(m);
  assert.equal(m[4], v.publicKey);
  const claims = JSON.parse(Buffer.from(m[2], 'base64url'));
  assert.equal(claims.aud, 'https://ntfy.sh');
  assert.equal(claims.sub, 'mailto:ops@example.com');
  assert.equal(Buffer.from(m[3], 'base64url').length, 64);
});

test('web push: sendWebPush reports dead subscriptions as gone', async () => {
  const ua = createECDH('prime256v1');
  ua.generateKeys();
  const sub = { endpoint: 'https://push.example/abc', p256dh: ua.getPublicKey().toString('base64url'), auth: randomBytes(16).toString('base64url') };
  const vapid = { ...generateVapidKeys(), subject: 'mailto:a@b.c' };
  let seen;
  const gone = await sendWebPush(sub, { type: 'x' }, vapid, {
    topic: 'turn',
    urgency: 'high',
    fetchImpl: async (url, init) => {
      seen = { url, init };
      return { status: 410 };
    },
  });
  assert.equal(gone.gone, true);
  assert.equal(seen.init.headers['Content-Encoding'], 'aes128gcm');
  assert.equal(seen.init.headers.Urgency, 'high');
  const ok = await sendWebPush(sub, { type: 'x' }, vapid, { fetchImpl: async () => ({ status: 201 }) });
  assert.equal(ok.ok, true);
});
