import { randomUUID, createHash, timingSafeEqual, randomInt } from 'node:crypto';

export class ApiError extends Error {
  /** @param {string} code machine code the app maps to a message @param {number} status HTTP status */
  constructor(code, status = 400, extra = undefined) {
    super(code);
    this.code = code;
    this.status = status;
    this.extra = extra;
  }
}

export const uuid = () => randomUUID();
export const sha256hex = (s) => createHash('sha256').update(s).digest('hex');
export const nowIso = (ms = Date.now()) => new Date(ms).toISOString();

export function safeEqual(a, b) {
  const x = Buffer.from(String(a));
  const y = Buffer.from(String(b));
  if (x.length !== y.length) {
    timingSafeEqual(x, x); // keep timing roughly flat
    return false;
  }
  return timingSafeEqual(x, y);
}

/** Cryptographically secure RNG used for dice, coin flips and picks. Injectable for tests. */
export const secureRng = {
  die: () => randomInt(1, 7),
  pick: (n) => randomInt(0, n),
};

export const isUuid = (v) => typeof v === 'string' && /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(v);

export const E164 = /^\+[1-9]\d{7,14}$/;
export const normalizePhone = (v) => {
  const s = String(v ?? '').replace(/[\s\-().]/g, '');
  return E164.test(s) ? s : null;
};

export const clampInt = (v, lo, hi, d) => {
  const n = Number.parseInt(v, 10);
  return Number.isFinite(n) ? Math.min(hi, Math.max(lo, n)) : d;
};

// ---------------------------------------------------------------- wire contract (docs/contract/openapi.yaml, schema revision 2)
export const b64u = (buf) => Buffer.from(buf).toString('base64url');
export const sha256b64u = (buf) => createHash('sha256').update(buf).digest('base64url');

/** Error codes the app understands (openapi Error.code). Anything else is translated by `wireCode`. */
export const WIRE_CODES = new Set(['invalid_credentials', 'recovery_required', 'invalid_recovery', 'number_claim_required', 'weak_pin', 'locked', 'rate_limit', 'device_revoked', 'session_expired', 'invalid_key', 'integrity', 'key_unavailable', 'cooldown', 'challenge_expired', 'challenge_used', 'intent_mismatch', 'verification_required', 'invalid_destination', 'invalid_customer', 'invalid_method', 'invalid_country', 'no_route_available', 'no_exchange_rate', 'currency_country_mismatch', 'wallet_frozen', 'merchant_suspended', 'payout_not_enabled', 'ip_not_whitelisted', 'insufficient_balance', 'idempotency_conflict', 'prepayment_otp_missing', 'self_excluded', 'limit_reached', 'username_taken', 'maintenance', 'unsupported_version', 'invalid_request', 'forbidden', 'not_found', 'match_not_found', 'match_over', 'not_your_turn', 'illegal_move', 'offer_expired', 'unavailable']);
const WIRE_MAP = {
  disabled: 'unavailable', internal: 'unavailable', not_available: 'unavailable', try_again: 'unavailable',
  '401': 'session_expired',
  bad_json: 'invalid_request', invalid_amount: 'invalid_request', invalid_stake: 'invalid_request', invalid_game: 'invalid_request',
  invalid_username: 'invalid_request', invalid_birthdate: 'invalid_request', invalid_phone: 'invalid_request', invalid_ticket: 'invalid_request',
  illegal: 'invalid_request', method_not_allowed: 'invalid_request', too_large: 'invalid_request', unknown_frame: 'invalid_request',
  device_required: 'invalid_request', proof_required: 'invalid_request', bad_endpoint: 'invalid_request', bad_keys: 'invalid_request',
  amount_too_low: 'invalid_request', amount_too_high: 'invalid_request', idempotency_required: 'invalid_key', invalid_key_id: 'invalid_key',
  pin_format: 'weak_pin', pin_weak: 'weak_pin', underage: 'forbidden', account_closed: 'forbidden', region_blocked: 'forbidden',
  phone_taken: 'number_claim_required', new_device: 'recovery_required', update_required: 'unsupported_version',
  room_not_found: 'not_found', room_full: 'forbidden', room_closed: 'forbidden', not_host: 'forbidden', not_ready: 'forbidden',
  not_enough_players: 'forbidden', match_in_progress: 'forbidden',
  step_up_required: 'verification_required', kyc_required: 'verification_required',
  challenge_invalid: 'challenge_used', bad_signature: 'invalid_key', device_key_required: 'key_unavailable', device_restricted: 'cooldown',
  destination_not_verified: 'invalid_destination', insufficient_funds: 'insufficient_balance',
};
export function wireCode(code, status = 400) {
  if (WIRE_CODES.has(code)) return code;
  if (WIRE_MAP[code]) return WIRE_MAP[code];
  return status >= 500 ? 'unavailable' : 'invalid_request';
}
