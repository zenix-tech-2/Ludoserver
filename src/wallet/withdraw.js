import { createPublicKey, verify, randomBytes } from 'node:crypto';

const SAFE_ID = /^[A-Za-z0-9_-]{1,100}$/;

/** Canonical UTF-8 intent, no whitespace, exactly this field order (CHANGES.md): {"amount":500,"destination_id":"dest_1","fee":5} */
export function canonicalIntent({ amount, destination_id, fee }) {
  if (!Number.isInteger(amount) || amount <= 0 || !Number.isInteger(fee) || fee < 0 || !SAFE_ID.test(String(destination_id))) throw new Error('bad_intent');
  return `{"amount":${amount},"destination_id":"${destination_id}","fee":${fee}}`;
}
export const newNonce = () => randomBytes(32);

/** The phone signs the 32 raw nonce bytes followed by the canonical intent bytes (ECDSA-SHA256, DER). Never double-hashed. */
export const intentMessage = (nonce, canonical) => Buffer.concat([nonce, Buffer.from(canonical, 'utf8')]);

/** Android Keystore signs with SHA256withECDSA (DER encoded); the public key is stored as base64 SPKI. */
export function verifyIntentSignature(publicKeyB64, nonce, canonical, signatureB64) {
  try {
    const key = createPublicKey({ key: Buffer.from(publicKeyB64, 'base64'), format: 'der', type: 'spki' });
    return verify('sha256', intentMessage(nonce, canonical), { key, dsaEncoding: 'der' }, Buffer.from(signatureB64, 'base64url'));
  } catch {
    return false;
  }
}

/** Phone numbers the app sends are national digits or +E.164; the account key is always E.164. */
export function toE164(raw, dialCode) {
  const s = String(raw ?? '').replace(/[\s\-().]/g, '');
  if (/^\+[1-9]\d{7,14}$/.test(s)) return s;
  const digits = s.replace(/^0+/, '').replace(/\D/g, '');
  const e = `+${String(dialCode ?? '').replace(/\D/g, '')}${digits}`;
  return /^\+[1-9]\d{7,14}$/.test(e) ? e : null;
}
