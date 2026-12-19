// RFC 8291 (aes128gcm message encryption) + RFC 8292 (VAPID) using only node:crypto.
import { createECDH, createCipheriv, createDecipheriv, createPrivateKey, hkdfSync, randomBytes, sign } from 'node:crypto';

const b64u = (b) => Buffer.from(b).toString('base64url');
const fromB64u = (s) => Buffer.from(s, 'base64url');
const RS = 4096;

export function generateVapidKeys() {
  const ecdh = createECDH('prime256v1');
  ecdh.generateKeys();
  return { publicKey: b64u(ecdh.getPublicKey()), privateKey: b64u(ecdh.getPrivateKey()) };
}

/** Encrypt `plaintext` for a subscription { p256dh, auth } (both base64url). */
export function encryptPayload(plaintext, sub, { salt = randomBytes(16), ephemeral } = {}) {
  const ua = fromB64u(sub.p256dh);
  const secret = fromB64u(sub.auth);
  const as = ephemeral ?? createECDH('prime256v1');
  if (!ephemeral) as.generateKeys();
  const asPublic = as.getPublicKey();
  const shared = as.computeSecret(ua);
  const keyInfo = Buffer.concat([Buffer.from('WebPush: info\0'), ua, asPublic]);
  const ikm = Buffer.from(hkdfSync('sha256', shared, secret, keyInfo, 32));
  const cek = Buffer.from(hkdfSync('sha256', ikm, salt, Buffer.from('Content-Encoding: aes128gcm\0'), 16));
  const nonce = Buffer.from(hkdfSync('sha256', ikm, salt, Buffer.from('Content-Encoding: nonce\0'), 12));
  const data = Buffer.concat([Buffer.from(plaintext), Buffer.from([2])]); // 0x02 = last record
  if (data.length + 16 > RS) throw new Error('payload_too_large');
  const cipher = createCipheriv('aes-128-gcm', cek, nonce);
  const body = Buffer.concat([cipher.update(data), cipher.final(), cipher.getAuthTag()]);
  const header = Buffer.alloc(21);
  salt.copy(header, 0);
  header.writeUInt32BE(RS, 16);
  header[20] = asPublic.length;
  return Buffer.concat([header, asPublic, body]);
}

/** Inverse of encryptPayload, used by tests (and handy for debugging). */
export function decryptPayload(message, { privateKey, publicKey, auth }) {
  const salt = message.subarray(0, 16);
  const idLen = message[20];
  const asPublic = message.subarray(21, 21 + idLen);
  const body = message.subarray(21 + idLen);
  const ecdh = createECDH('prime256v1');
  ecdh.setPrivateKey(fromB64u(privateKey));
  const ua = fromB64u(publicKey);
  const shared = ecdh.computeSecret(asPublic);
  const keyInfo = Buffer.concat([Buffer.from('WebPush: info\0'), ua, asPublic]);
  const ikm = Buffer.from(hkdfSync('sha256', shared, fromB64u(auth), keyInfo, 32));
  const cek = Buffer.from(hkdfSync('sha256', ikm, salt, Buffer.from('Content-Encoding: aes128gcm\0'), 16));
  const nonce = Buffer.from(hkdfSync('sha256', ikm, salt, Buffer.from('Content-Encoding: nonce\0'), 12));
  const decipher = createDecipheriv('aes-128-gcm', cek, nonce);
  decipher.setAuthTag(body.subarray(body.length - 16));
  const plain = Buffer.concat([decipher.update(body.subarray(0, body.length - 16)), decipher.final()]);
  return plain.subarray(0, plain.lastIndexOf(2)).toString();
}

export function vapidHeader(endpoint, { publicKey, privateKey, subject }, now = Date.now()) {
  const pub = fromB64u(publicKey);
  const key = createPrivateKey({
    key: { kty: 'EC', crv: 'P-256', d: privateKey, x: b64u(pub.subarray(1, 33)), y: b64u(pub.subarray(33, 65)) },
    format: 'jwk',
  });
  const head = b64u(JSON.stringify({ typ: 'JWT', alg: 'ES256' }));
  const body = b64u(JSON.stringify({ aud: new URL(endpoint).origin, exp: Math.floor(now / 1000) + 12 * 3600, sub: subject }));
  const sig = sign('sha256', Buffer.from(`${head}.${body}`), { key, dsaEncoding: 'ieee-p1363' });
  return `vapid t=${head}.${body}.${b64u(sig)}, k=${publicKey}`;
}

/** Send one push. Returns { status, gone } where gone means the subscription is dead and must be deleted. */
export async function sendWebPush(sub, payload, vapid, { ttl = 120, urgency = 'normal', topic, fetchImpl = fetch } = {}) {
  const body = encryptPayload(JSON.stringify(payload), sub);
  const headers = {
    Authorization: vapidHeader(sub.endpoint, vapid),
    'Content-Encoding': 'aes128gcm',
    'Content-Type': 'application/octet-stream',
    TTL: String(ttl),
    Urgency: urgency,
  };
  if (topic) headers.Topic = String(topic).slice(0, 32);
  const res = await fetchImpl(sub.endpoint, { method: 'POST', headers, body, signal: AbortSignal.timeout(10000) });
  return { status: res.status, gone: res.status === 404 || res.status === 410, ok: res.status >= 200 && res.status < 300 };
}
