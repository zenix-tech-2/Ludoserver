import { createHmac, randomBytes, timingSafeEqual } from 'node:crypto';
import { sha256hex } from '../util.js';

const enc = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');
const mac = (data, secret) => createHmac('sha256', secret).update(data).digest();

/** HS256 JWT. The app and Supabase (RLS, Storage, Realtime) accept it when signed with the project JWT secret. */
export function signJwt(claims, secret) {
  const head = enc({ alg: 'HS256', typ: 'JWT' });
  const body = enc(claims);
  return `${head}.${body}.${mac(`${head}.${body}`, secret).toString('base64url')}`;
}

/** Returns the claims, or null for anything wrong: bad shape, wrong alg, bad signature, expired, wrong audience. */
export function verifyJwt(token, secret, { aud, now = Date.now() } = {}) {
  if (typeof token !== 'string' || token.length > 4096) return null;
  const parts = token.split('.');
  if (parts.length !== 3) return null;
  let head;
  let claims;
  try {
    head = JSON.parse(Buffer.from(parts[0], 'base64url').toString());
    claims = JSON.parse(Buffer.from(parts[1], 'base64url').toString());
  } catch {
    return null;
  }
  if (head?.alg !== 'HS256') return null;
  const want = mac(`${parts[0]}.${parts[1]}`, secret);
  const got = Buffer.from(parts[2], 'base64url');
  if (got.length !== want.length || !timingSafeEqual(got, want)) return null;
  if (typeof claims.exp !== 'number' || claims.exp * 1000 <= now) return null;
  if (aud && claims.aud !== aud) return null;
  return claims;
}

/**
 * Access token. `session_id` and `device_id` are the claim names the gateway/RLS read (CHANGES.md); `sid`/`did` are the
 * internal session and device-row ids this server also uses. `device_id` is the app's device UUID.
 */
export function accessToken(cfg, { sub, sid, did, deviceId, keyId, phone }, now = Date.now()) {
  const iat = Math.floor(now / 1000);
  return signJwt({ iss: cfg.jwtIssuer, aud: 'authenticated', role: 'authenticated', sub, session_id: sid, device_id: deviceId ?? did, key_id: keyId, phone, sid, did, iat, exp: iat + cfg.accessTtlS }, cfg.jwtSecret);
}

/** Short-lived proof that the PIN was just re-entered, bound to the user, session, key and one canonical intent. */
export function stepUpToken(cfg, { sub, sid, keyId, intentId, intentDigest }, now = Date.now(), ttlS = 60) {
  const iat = Math.floor(now / 1000);
  return { token: signJwt({ iss: cfg.jwtIssuer, aud: 'step-up', sub, sid, key_id: keyId, intent_id: intentId, intent: intentDigest, purpose: 'withdraw', iat, exp: iat + ttlS }, cfg.jwtSecret), expiresAt: (iat + ttlS) * 1000 };
}

export function newRefreshToken() {
  const token = randomBytes(32).toString('base64url');
  return { token, hash: sha256hex(token) };
}
export const hashRefresh = (token) => sha256hex(String(token));
