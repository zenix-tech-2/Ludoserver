// Phone number + PIN authentication, protocol v2. No SMS anywhere. See README "Security model" and
// docs/contract/CHANGES.md in the app for the requirements this implements.
//
// Flow summary
//   POST /auth/device-challenge   -> 32 random bytes, valid 30 s, single use
//   POST /auth/signup | /auth/claim | /auth/recover | /auth/recovery/regenerate
//                                 -> { ticket, recovery_code } (code shown once, only its hash is stored)
//   POST /auth/recovery/ack       -> activates / replaces credentials and returns the first session
//   POST /auth/login | /auth/refresh | /auth/pin/change -> Session { access_token, refresh_token, expires_in, user:{id,phone} }
import { createHmac, randomBytes, randomUUID } from 'node:crypto';
import { ApiError, normalizePhone, isUuid, b64u, sha256hex } from '../util.js';
import { validatePin, hashSecret, verifySecret, burnVerify, newRecoveryCode, normalizeRecoveryCode } from './pin.js';
import { lockSeconds } from './lockout.js';
import { accessToken, stepUpToken, newRefreshToken, hashRefresh } from './tokens.js';
import { verifyDeviceProof } from './attest.js';
import { canonicalIntent } from '../wallet/withdraw.js';

const SAFE_ID = /^[A-Za-z0-9_-]{1,100}$/;
const ENROL_TTL_MS = 10 * 60 * 1000;
const ageOn = (dob, now) => {
  const d = new Date(dob + 'T00:00:00Z');
  if (!/^\d{4}-\d{2}-\d{2}$/.test(dob) || Number.isNaN(d.getTime()) || d.getTime() > now) return -1;
  const n = new Date(now);
  let age = n.getUTCFullYear() - d.getUTCFullYear();
  if (n.getUTCMonth() < d.getUTCMonth() || (n.getUTCMonth() === d.getUTCMonth() && n.getUTCDate() < d.getUTCDate())) age--;
  return age;
};

export function createAuth({ repo, cfg, now = () => Date.now(), onRevoke = () => {}, log = console }) {
  const hashPhone = (phone) => createHmac('sha256', cfg.pinPepper).update('phone:' + phone).digest('hex');
  const hashDevice = (id) => createHmac('sha256', cfg.pinPepper).update('device:' + id).digest('hex');
  const logN = Number(process.env.SCRYPT_LOG_N ?? 15);
  const iso = (ms) => new Date(ms).toISOString();

  // ------------------------------------------------------------ throttling (per number and per device)
  async function guard(...hashes) {
    for (const h of hashes) {
      const t = await repo.throttleGet(h);
      if (t?.locked_until && new Date(t.locked_until).getTime() > now()) {
        throw new ApiError('locked', 429, { retry_after_s: Math.ceil((new Date(t.locked_until).getTime() - now()) / 1000) });
      }
    }
  }
  /** Count a failure against every key; the account's own inbox is told when it locks. Always throws. */
  async function failed(hashes, code = 'invalid_credentials', playerId = null) {
    let until = null;
    for (const h of hashes) {
      const r = await repo.throttleFail(h, lockSeconds);
      if (r.lockedUntil && (!until || r.lockedUntil > until)) until = r.lockedUntil;
    }
    if (until) {
      if (playerId) await repo.notify({ playerId, type: 'system', title: 'Sign-in attempts blocked', body: 'There were several failed sign-in attempts on your account. If this was not you, change your PIN.', data: {} }).catch(() => {});
      throw new ApiError('locked', 429, { retry_after_s: Math.ceil((new Date(until).getTime() - now()) / 1000) });
    }
    throw new ApiError(code, 401);
  }
  const clear = async (...hashes) => {
    for (const h of hashes) await repo.throttleClear(h);
  };

  // ------------------------------------------------------------ device challenge and proof
  const cleanProof = (d, headerId) => {
    const id = String(d?.device_id ?? headerId ?? '');
    if (!isUuid(id) || (headerId && headerId !== id)) throw new ApiError('invalid_request', 400);
    if (!SAFE_ID.test(String(d?.challenge_id ?? ''))) throw new ApiError('invalid_request', 400);
    return { ...d, device_id: id, model: String(d?.model ?? '').slice(0, 64) || 'Android' };
  };

  async function deviceChallenge(body, headerId) {
    const id = String(body?.device_id ?? '');
    if (!isUuid(id) || (headerId && headerId !== id)) throw new ApiError('invalid_request', 400);
    const nonce = randomBytes(32);
    const expiresAt = new Date(now() + cfg.challengeTtlS * 1000);
    const c = await repo.challengeCreate({ kind: 'device', deviceId: id, nonce, expiresAt });
    return { challenge_id: c.id, nonce: b64u(nonce), expires_at: expiresAt.toISOString() };
  }

  /** Consumes the challenge. Failures here do not depend on the number, so they reveal nothing about accounts. */
  async function takeChallenge(proof) {
    const c = await repo.challengeTake(proof.challenge_id, 'device', proof.device_id);
    if (!c) throw new ApiError('challenge_expired', 401);
    return c;
  }
  const chainPresent = (proof) => Array.isArray(proof.attestation) && proof.attestation.length > 0;
  const verify = (proof, challenge, known) => verifyDeviceProof(proof, challenge, known, cfg, log);

  // ------------------------------------------------------------ sessions
  async function open(player, deviceRow, familyId = randomUUID()) {
    const r = newRefreshToken();
    const sid = await repo.sessionCreate({ familyId, playerId: player.id, deviceRowId: deviceRow.id, refreshHash: r.hash, expiresAt: new Date(now() + cfg.refreshTtlDays * 86400000) });
    return session(player, deviceRow, sid, r.token);
  }
  const session = (player, deviceRow, sid, refreshToken) => ({
    access_token: accessToken(cfg, { sub: player.id, sid, did: deviceRow.id, deviceId: deviceRow.device_id, keyId: deviceRow.key_id, phone: player.phone }, now()),
    refresh_token: refreshToken,
    expires_in: cfg.accessTtlS,
    token_type: 'bearer',
    user: { id: player.id, phone: player.phone },
  });

  const withdrawAfter = (row) => row.restricted_until ?? row.trusted_at ?? row.created_at;
  const delayDate = () => new Date(now() + cfg.newDeviceDelayHours * 3600000);

  async function issue({ kind, player, proof, hash, recoveryCode, newPinHash, restricted }) {
    const ticket = b64u(randomBytes(32));
    await repo.enrolmentCreate({
      ticketHash: sha256hex(ticket), kind, playerId: player.id,
      device: { device_id: proof.device_id, model: proof.model, key_id: proof.keyId, public_key: proof.publicKey, attestation: proof.attestation },
      newPinHash: newPinHash ?? null, recoveryHash: hash, restricted: !!restricted, expiresAt: new Date(now() + ENROL_TTL_MS),
    });
    return { ticket, recovery_code: recoveryCode };
  }

  async function enrol(kind, { phone, pin, date_of_birth, country, accepted, device }, headerId) {
    const p = normalizePhone(phone);
    if (!p) throw new ApiError('invalid_request', 400);
    if (accepted !== true) throw new ApiError('invalid_request', 400);
    const bad = validatePin(pin, cfg.pinLength);
    if (bad) throw new ApiError('weak_pin', 400);
    const age = ageOn(String(date_of_birth ?? ''), now());
    if (age < 0) throw new ApiError('invalid_request', 400);
    if (age < cfg.minAge) throw new ApiError('forbidden', 403);
    const proof = cleanProof(device, headerId);
    const dh = hashDevice(proof.device_id);
    await guard(dh);
    const ch = await takeChallenge(proof);
    if (!chainPresent(proof)) throw new ApiError('invalid_key', 403); // a new account always enrols a freshly attested key
    const v = verify(proof, ch, null);
    const recovery = newRecoveryCode();
    const id = await repo.createPlayer({
      phone: p, claim: kind === 'claim',
      pinHash: await hashSecret(pin, cfg.pinPepper, logN),
      recoveryHash: await hashSecret(normalizeRecoveryCode(recovery), cfg.pinPepper, logN),
      country: country ? String(country).toUpperCase().slice(0, 2) : null, dob: date_of_birth,
    });
    const player = await repo.playerById(id);
    return issue({ kind, player, proof: { ...proof, ...v }, hash: player.recovery_hash, recoveryCode: recovery });
  }

  return {
    hashPhone,
    deviceChallenge,
    signup: (b, h) => enrol('signup', b, h),
    claim: (b, h) => enrol('claim', b, h),

    async login({ phone, pin, device, recovery_code }, headerId) {
      const p = normalizePhone(phone);
      const proof = cleanProof(device, headerId);
      if (!p || typeof pin !== 'string' || !/^\d{1,32}$/.test(pin)) throw new ApiError('invalid_credentials', 401);
      const hash = hashPhone(p);
      const dh = hashDevice(proof.device_id);
      await guard(hash, dh);
      const ch = await takeChallenge(proof);
      let fresh = null;
      if (chainPresent(proof)) fresh = verify(proof, ch, null); // number independent: no oracle
      const candidates = await repo.playersByPhone(p);
      if (!candidates.length) {
        await burnVerify(cfg.pinPepper, logN);
        return failed([hash, dh]);
      }
      let player = null;
      for (const c of candidates) if (!player && (await verifySecret(pin, c.pin_hash, cfg.pinPepper))) player = c;
      if (!player) return failed([hash, dh], 'invalid_credentials', candidates[0].id);

      let row = await repo.deviceFind(player.id, proof.device_id);
      if (fresh && row && row.key_id === fresh.keyId) {
        await repo.deviceTouch(row.id); // same hardware key re-attested
      } else if (fresh) {
        // new device, or the key was invalidated: the recovery code is required, and withdrawals wait.
        if (!recovery_code) throw new ApiError('recovery_required', 403);
        if (!(await verifySecret(normalizeRecoveryCode(recovery_code), player.recovery_hash, cfg.pinPepper))) return failed([hash, dh], 'invalid_recovery', player.id);
        row = await repo.deviceUpsert({ playerId: player.id, deviceId: proof.device_id, model: proof.model, keyId: fresh.keyId, publicKey: fresh.publicKey, attestation: fresh.attestation, trustedAt: new Date(now()), withdrawAfter: delayDate() });
        await repo.notify({ playerId: player.id, type: 'system', title: 'New device', body: 'A new device signed in to your account. If this was not you, change your PIN now.', data: { device_id: proof.device_id } });
      } else {
        // known key: the signature must verify against the key stored at enrolment
        if (!row) return failed([hash, dh], 'invalid_credentials', player.id);
        try {
          verify(proof, ch, row);
        } catch {
          return failed([hash, dh], 'invalid_credentials', player.id);
        }
        await repo.deviceTouch(row.id);
      }
      await clear(hash, dh);
      return open(player, row);
    },

    /** Signup / claim / recovery / renewal: a one-time ticket; credentials change only after the app acknowledges the code. */
    async ack({ ticket, saved }) {
      if (saved !== true || typeof ticket !== 'string' || ticket.length > 200) throw new ApiError('invalid_request', 400);
      const e = await repo.enrolmentTake(sha256hex(ticket));
      if (!e) throw new ApiError('session_expired', 401);
      const player = await repo.playerById(e.player_id);
      if (!player) throw new ApiError('session_expired', 401);
      const d = e.device;
      if (e.kind === 'signup' || e.kind === 'claim') {
        await repo.playerActivate(player.id);
      } else if (e.kind === 'recover') {
        await repo.setPin(player.id, e.new_pin_hash);
        await repo.setRecovery(player.id, e.recovery_hash);
        await repo.sessionRevokeAll(player.id);
        await clear(hashPhone(player.phone));
        await repo.notify({ playerId: player.id, type: 'system', title: 'PIN reset', body: 'Your PIN was reset with your recovery code. Withdrawals are paused on the new device for a while.', data: {} });
      } else if (e.kind === 'regenerate') {
        await repo.setRecovery(player.id, e.recovery_hash);
      }
      let row = await repo.deviceFind(player.id, d.device_id);
      if (e.kind !== 'regenerate' || !row) {
        const restricted = e.kind === 'recover' || e.kind === 'claim' ? delayDate() : new Date(now());
        row = await repo.deviceUpsert({ playerId: player.id, deviceId: d.device_id, model: d.model, keyId: d.key_id, publicKey: d.public_key, attestation: d.attestation, trustedAt: new Date(now()), withdrawAfter: restricted });
      }
      return open({ ...player, phone: player.phone }, row);
    },

    async refresh(token) {
      const s = typeof token === 'string' && token.length < 200 ? await repo.sessionByRefresh(hashRefresh(token)) : null;
      if (!s) throw new ApiError('session_expired', 401);
      if (s.revoked_at) {
        await repo.sessionRevokeFamily(s.family_id); // a used token came back: assume theft, kill the whole chain
        throw new ApiError('session_expired', 401);
      }
      if (new Date(s.expires_at).getTime() <= now()) throw new ApiError('session_expired', 401);
      const dev = await repo.deviceById(s.device_row_id);
      if (!dev || dev.revoked_at) throw new ApiError('device_revoked', 401);
      const player = await repo.playerById(s.player_id);
      if (!player || player.status !== 'active') throw new ApiError('session_expired', 401);
      const r = newRefreshToken();
      const sid = await repo.sessionRotate(s.id, { familyId: s.family_id, playerId: s.player_id, deviceRowId: s.device_row_id, refreshHash: r.hash, expiresAt: new Date(now() + cfg.refreshTtlDays * 86400000) });
      if (!sid) {
        await repo.sessionRevokeFamily(s.family_id);
        throw new ApiError('session_expired', 401);
      }
      return session(player, dev, sid, r.token);
    },

    async logout(sid) {
      if (sid) await repo.sessionRevoke(sid);
    },

    async changePin(playerId, sid, { pin, new_pin }) {
      const player = await repo.playerById(playerId);
      const hash = hashPhone(player.phone);
      await guard(hash);
      const bad = validatePin(new_pin, cfg.pinLength);
      if (bad) throw new ApiError('weak_pin', 400);
      if (!(await verifySecret(String(pin ?? ''), player.pin_hash, cfg.pinPepper))) return failed([hash], 'invalid_credentials', playerId);
      const cur = await repo.sessionGet(sid);
      await repo.setPin(playerId, await hashSecret(new_pin, cfg.pinPepper, logN));
      await repo.sessionRevokeAll(playerId);
      onRevoke({ playerId });
      await clear(hash);
      const row = await repo.deviceById(cur.device_row_id);
      return open(player, row);
    },

    /** Forgot PIN: needs the recovery code, a new PIN and a device proof. Only the ack replaces the credentials. */
    async recover({ phone, recovery_code, new_pin, device }, headerId) {
      const p = normalizePhone(phone);
      if (!p) throw new ApiError('invalid_credentials', 401);
      const proof = cleanProof(device, headerId);
      const bad = validatePin(new_pin, cfg.pinLength);
      if (bad) throw new ApiError('weak_pin', 400); // before the code is checked, so it says nothing about the code
      if (typeof recovery_code !== 'string' || recovery_code.length < 20 || recovery_code.length > 128) throw new ApiError('invalid_recovery', 401);
      const hash = hashPhone(p);
      const dh = hashDevice(proof.device_id);
      await guard(hash, dh);
      const ch = await takeChallenge(proof);
      if (!chainPresent(proof)) throw new ApiError('invalid_key', 403);
      const v = verify(proof, ch, null);
      const candidates = await repo.playersByPhone(p);
      if (!candidates.length) {
        await burnVerify(cfg.pinPepper, logN);
        return failed([hash, dh], 'invalid_recovery');
      }
      let player = null;
      for (const c of candidates) if (!player && (await verifySecret(normalizeRecoveryCode(recovery_code), c.recovery_hash, cfg.pinPepper))) player = c;
      if (!player) return failed([hash, dh], 'invalid_recovery', candidates[0].id);
      const fresh = newRecoveryCode();
      return issue({
        kind: 'recover', player, proof: { ...proof, ...v }, recoveryCode: fresh, restricted: true,
        hash: await hashSecret(normalizeRecoveryCode(fresh), cfg.pinPepper, logN),
        newPinHash: await hashSecret(new_pin, cfg.pinPepper, logN),
      });
    },

    /** Signed in and remembers the PIN: issue a replacement recovery code (takes effect on ack). */
    async regenerate(playerId, sid, { pin }) {
      const player = await repo.playerById(playerId);
      const hash = hashPhone(player.phone);
      await guard(hash);
      if (!(await verifySecret(String(pin ?? ''), player.pin_hash, cfg.pinPepper))) return failed([hash], 'invalid_credentials', playerId);
      const cur = await repo.sessionGet(sid);
      const dev = await repo.deviceById(cur.device_row_id);
      const fresh = newRecoveryCode();
      await clear(hash);
      return issue({
        kind: 'regenerate', player, recoveryCode: fresh,
        proof: { device_id: dev.device_id, model: dev.model, keyId: dev.key_id, publicKey: dev.public_key, attestation: null },
        hash: await hashSecret(normalizeRecoveryCode(fresh), cfg.pinPepper, logN),
      });
    },

    /** Re-enter the PIN to authorise one withdrawal intent. The token is bound to session, key and the exact intent. */
    async stepUp(playerId, sid, { pin, amount, destination_id, fee, key_id, intent_id }) {
      if (!Number.isInteger(amount) || amount <= 0 || !Number.isInteger(fee) || fee < 0 || !SAFE_ID.test(String(destination_id ?? '')) || !isUuid(intent_id) || typeof key_id !== 'string') throw new ApiError('invalid_request', 400);
      const player = await repo.playerById(playerId);
      const cur = await repo.sessionGet(sid);
      const dev = await repo.deviceById(cur.device_row_id);
      if (!dev || dev.key_id !== key_id) throw new ApiError('invalid_key', 403);
      const hash = hashPhone(player.phone);
      await guard(hash);
      if (!(await verifySecret(String(pin ?? ''), player.pin_hash, cfg.pinPepper))) return failed([hash], 'invalid_credentials', playerId);
      await clear(hash);
      const { token, expiresAt } = stepUpToken(cfg, { sub: playerId, sid, keyId: key_id, intentId: intent_id, intentDigest: sha256hex(canonicalIntent({ amount, destination_id, fee })) }, now(), cfg.stepUpTtlS);
      return { step_up_token: token, expires_at: iso(expiresAt) };
    },

    async devices(playerId) {
      return (await repo.deviceList(playerId)).map((d) => ({ device_id: d.device_id, model: d.model ?? d.label ?? 'Android', last_seen_at: iso(new Date(d.last_seen_at ?? d.created_at).getTime()), key_id: d.key_id ?? '', withdraw_after: iso(new Date(withdrawAfter(d) ?? now()).getTime()) }));
    },
    async revokeDevice(playerId, deviceId) {
      const row = await repo.deviceRevoke(playerId, deviceId);
      if (!row) return false;
      onRevoke({ playerId, deviceRowId: row.id });
      await repo.notify({ playerId, type: 'system', title: 'Device removed', body: 'A device was removed from your account.', data: { device_id: deviceId } }).catch(() => {});
      return true;
    },
  };
}
