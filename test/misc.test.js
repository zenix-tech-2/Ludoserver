import test from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync, sign } from 'node:crypto';
import { isPrivateIp, parseEndpoint, assertPublicHost } from '../src/push/ssrf.js';
import { canonicalIntent, newNonce, intentMessage, verifyIntentSignature, toE164 } from '../src/wallet/withdraw.js';
import { semverLt, clientIp } from '../src/http.js';
import { loadConfig } from '../src/config.js';

test('SSRF guard: private, loopback, link-local and mapped addresses are rejected', async () => {
  for (const ip of ['127.0.0.1', '10.1.2.3', '192.168.0.9', '172.16.5.5', '169.254.169.254', '100.64.0.1', '0.0.0.0', '::1', 'fd00::1', 'fe80::1', '::ffff:10.0.0.1', '224.0.0.1']) assert.equal(isPrivateIp(ip), true, ip);
  for (const ip of ['8.8.8.8', '1.1.1.1', '2606:4700:4700::1111', '172.32.0.1']) assert.equal(isPrivateIp(ip), false, ip);
  assert.equal(parseEndpoint('https://ntfy.sh/topic').hostname, 'ntfy.sh');
  assert.throws(() => parseEndpoint('https://[::1]/x'));
  await assert.rejects(assertPublicHost('https://evil.example/x', async () => [{ address: '10.0.0.1' }]), /private_address/);
  await assert.rejects(assertPublicHost('https://evil.example/x', async () => [{ address: '8.8.8.8' }, { address: '127.0.0.1' }]), /private_address/, 'one bad address is enough');
  await assert.doesNotReject(assertPublicHost('https://ntfy.sh/x', async () => [{ address: '8.8.8.8' }]));
});

test('withdrawal signatures: nonce || canonical intent, valid, tampered, wrong key, garbage', () => {
  const { publicKey, privateKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const spki = publicKey.export({ type: 'spki', format: 'der' }).toString('base64');
  const nonce = newNonce();
  assert.equal(nonce.length, 32);
  const intent = canonicalIntent({ amount: 5000, destination_id: 'dest_abc', fee: 50 });
  assert.equal(intent, '{"amount":5000,"destination_id":"dest_abc","fee":50}');
  const sig = sign('sha256', intentMessage(nonce, intent), { key: privateKey, dsaEncoding: 'der' }).toString('base64url');
  assert.equal(verifyIntentSignature(spki, nonce, intent, sig), true);
  assert.equal(verifyIntentSignature(spki, nonce, intent.replace('5000', '9000'), sig), false);
  assert.equal(verifyIntentSignature(spki, newNonce(), intent, sig), false, 'a different nonce');
  const other = generateKeyPairSync('ec', { namedCurve: 'P-256' }).publicKey.export({ type: 'spki', format: 'der' }).toString('base64');
  assert.equal(verifyIntentSignature(other, nonce, intent, sig), false);
  assert.equal(verifyIntentSignature(spki, nonce, intent, 'AAAA'), false);
  assert.equal(verifyIntentSignature('not-a-key', nonce, intent, sig), false);
});

test('phone normalisation to E.164', () => {
  assert.equal(toE164('670000001', '237'), '+237670000001');
  assert.equal(toE164('0670000001', '237'), '+237670000001');
  assert.equal(toE164('+237 670 000 001', '237'), '+237670000001');
  assert.equal(toE164('12', '237'), null);
  assert.equal(toE164('', '237'), null);
});

test('version compare and client IP behind the proxy', () => {
  assert.equal(semverLt('1.2.0', '1.10.0'), true);
  assert.equal(semverLt('1.2.0', '1.2.0'), false);
  assert.equal(semverLt('2.0', '1.9.9'), false);
  const req = (xff) => ({ headers: { 'x-forwarded-for': xff }, socket: { remoteAddress: '10.9.9.9' } });
  assert.equal(clientIp(req('6.6.6.6, 203.0.113.7'), 1), '203.0.113.7', 'a spoofed left-hand entry is ignored');
  assert.equal(clientIp({ headers: {}, socket: { remoteAddress: '1.2.3.4' } }, 1), '1.2.3.4');
});

test('production config refuses weak or unsafe settings', () => {
  const ok = { NODE_ENV: 'production', DATABASE_URL: 'postgres://x', JWT_SECRET: 'j'.repeat(40), PIN_PEPPER: 'p'.repeat(40), ATTESTATION_ROOTS: 'ab'.repeat(32) };
  assert.equal(loadConfig(ok).prod, true);
  assert.throws(() => loadConfig({ ...ok, JWT_SECRET: 'short' }), /JWT_SECRET/);
  assert.throws(() => loadConfig({ ...ok, PIN_PEPPER: '' }), /PIN_PEPPER/);
  assert.throws(() => loadConfig({ ...ok, ALLOW_MOCK_PAYMENTS: 'true' }), /MOCK/);
  assert.throws(() => loadConfig({ ...ok, DATABASE_URL: '' }), /DATABASE_URL/);
  assert.throws(() => loadConfig({ ...ok, ATTESTATION_ROOTS: '' }), /ATTESTATION/);
  assert.equal(loadConfig({}).attestationMode, 'off');
  assert.equal(loadConfig(ok).attestationMode, 'enforce');
  assert.equal(loadConfig({}).paidPlayEnabled, false, 'money features default to off');
  assert.equal(loadConfig({}).payoutsEnabled, false);
});
