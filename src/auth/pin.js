import { scrypt as scryptCb, randomBytes, createHmac, createHash, timingSafeEqual, randomInt } from 'node:crypto';
import { promisify } from 'node:util';

const scrypt = promisify(scryptCb);
const MAXMEM = 256 * 1024 * 1024;

// Common PINs (6-digit forms); longer or shorter lengths are derived from the same seeds by `commonPins`.
const SEEDS = [
  '123456', '654321', '000000', '111111', '222222', '333333', '444444', '555555', '666666', '777777', '888888',
  '999999', '121212', '112233', '123123', '123321', '159753', '147258', '369369', '696969', '010101', '101010',
  '112211', '102030', '123654', '987654', '456789', '789456', '135790', '246810', '520520', '131313', '202020',
  '000001', '123000', '654123', '111222', '121314', '223344', '332211', '098765', '246246', '135135',
  '159357', '258369', '741852', '963852', '852456', '147369', '753951', '951753', '321654', '112358', '314159',
  '271828', '121233', '112112', '123789', '789123', '456123', '654987', '987123', '123987', '100000', '200000',
  '300000', '500000', '000123', '001122', '110011', '120120', '123412', '234234', '345345', '456456', '567567',
  '678678', '789789', '890890', '901901', '010203', '020406', '050505', '070707', '080808', '090909', '191919',
  '212121', '232323', '242424', '252525', '262626', '272727', '282828', '292929', '303030', '404040', '505050',
  '606060', '707070', '808080', '909090', '112200', '445566', '556677', '667788', '778899',
];
const commonCache = new Map();
/** At least 100 weak PINs of exactly `length` digits (SHA-256 fingerprints of these go to the app in /config). */
export function commonPins(length) {
  if (commonCache.has(length)) return commonCache.get(length);
  const out = new Set();
  const fit = (seed) => {
    let v = seed;
    while (v.length < length) v += seed;
    return v.slice(0, length);
  };
  for (const seed of SEEDS) out.add(fit(seed));
  for (let d = 0; d < 10; d++) out.add(String(d).repeat(length));
  for (let d = 0; d < 10; d++) {
    out.add(Array.from({ length }, (_, i) => (d + i) % 10).join(''));
    out.add(Array.from({ length }, (_, i) => (d - i + 100) % 10).join(''));
  }
  for (let a = 0; a < 10 && out.size < 140; a++) for (let b = 0; b < 10; b++) out.add(fit(`${a}${b}`));
  const list = [...out];
  if (list.length < 100) throw new Error('weak PIN list too short');
  commonCache.set(length, list);
  return list;
}
export const pinFingerprint = (pin) => createHash('sha256').update(pin).digest('hex');
export const blockedPinHashes = (length) => [...new Set(commonPins(length).map(pinFingerprint))].sort();

/** Same rules the app enforces (core/security/Policy.kt acceptablePin). Returns null when acceptable. */
export function validatePin(pin, length = 6) {
  if (typeof pin !== 'string' || !/^\d+$/.test(pin) || pin.length !== length) return 'pin_format';
  for (let n = 1; n <= length / 2; n++) if (length % n === 0 && pin.slice(0, n).repeat(length / n) === pin) return 'pin_weak';
  const steps = [];
  for (let i = 1; i < pin.length; i++) steps.push((((pin.charCodeAt(i) - pin.charCodeAt(i - 1)) % 10) + 10) % 10);
  if (steps.every((x) => x === 1) || steps.every((x) => x === 9)) return 'pin_weak';
  if (new Set(blockedPinHashes(length)).has(pinFingerprint(pin))) return 'pin_weak';
  return null;
}

const prehash = (secret, pepper) => createHmac('sha256', pepper).update(secret).digest();

/** Memory-hard hash of (HMAC-pepper of secret). Format: s1$logN$r$p$salt$hash */
export async function hashSecret(secret, pepper, logN = 15) {
  const salt = randomBytes(16);
  const r = 8;
  const p = 1;
  const key = await scrypt(prehash(secret, pepper), salt, 32, { N: 2 ** logN, r, p, maxmem: MAXMEM });
  return ['s1', logN, r, p, salt.toString('base64url'), key.toString('base64url')].join('$');
}

export async function verifySecret(secret, stored, pepper) {
  const parts = String(stored ?? '').split('$');
  if (parts.length !== 6 || parts[0] !== 's1') return false;
  const [, logN, r, p, salt, hash] = parts;
  const expect = Buffer.from(hash, 'base64url');
  const key = await scrypt(prehash(secret, pepper), Buffer.from(salt, 'base64url'), expect.length, {
    N: 2 ** Number(logN),
    r: Number(r),
    p: Number(p),
    maxmem: MAXMEM,
  });
  return timingSafeEqual(key, expect);
}

let dummy;
/** Burn the same CPU as a real verification so an unknown number cannot be told apart by timing. */
export async function burnVerify(pepper, logN = 15) {
  dummy ??= await hashSecret('000000-dummy', pepper, logN);
  await verifySecret('not-the-secret', dummy, pepper);
}

const ALPHABET = 'ABCDEFGHJKMNPQRSTVWXYZ23456789'; // 30 symbols, no 0 O 1 I L U
/** 27 symbols x log2(30) = 132 bits. Letters and digits only so the app's [A-Za-z0-9_-]{20,128} check passes. */
export function newRecoveryCode() {
  let raw = '';
  for (let i = 0; i < 27; i++) raw += ALPHABET[randomInt(ALPHABET.length)];
  return raw;
}
export const normalizeRecoveryCode = (v) => String(v ?? '').toUpperCase().replace(/[^A-Z0-9]/g, '');
