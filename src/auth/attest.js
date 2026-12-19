// Device proof: possession of a hardware-backed EC P-256 key, bound to a server challenge.
//
// New key  : the app sends the Android Key Attestation chain (leaf first) and signs the challenge nonce.
//            We check the key id, the chain links, (when ATTESTATION_MODE=enforce) the pinned attestation root,
//            the attestation challenge, the hardware security level, then the possession signature.
// Known key: no chain; the signature must verify against the public key stored when the device was enrolled.
//
// The signature is ECDSA-SHA256 (DER) over the raw 32 nonce bytes, unpadded base64url, exactly what DeviceKeys.sign produces.
import { X509Certificate, createPublicKey, verify, createHash } from 'node:crypto';
import { ApiError, sha256b64u } from '../util.js';

const ATTESTATION_OID = Buffer.from('2b06010401d679020111', 'hex'); // 1.3.6.1.4.1.11129.2.1.17

function tlv(buf, off) {
  if (off >= buf.length) throw new Error('der');
  const tag = buf[off];
  let len = buf[off + 1];
  let head = 2;
  if (len & 0x80) {
    const n = len & 0x7f;
    if (n < 1 || n > 4) throw new Error('der');
    len = 0;
    for (let i = 0; i < n; i++) len = len * 256 + buf[off + 2 + i];
    head = 2 + n;
  }
  const start = off + head;
  if (start + len > buf.length) throw new Error('der');
  return { tag, start, end: start + len };
}

/** Reads the first fields of the Android KeyDescription extension. Returns null if the extension is absent or malformed. */
export function keyDescription(certDer) {
  const at = certDer.indexOf(ATTESTATION_OID);
  if (at < 0) return null;
  try {
    let t = tlv(certDer, at + ATTESTATION_OID.length);
    if (t.tag === 0x01) t = tlv(certDer, t.end); // optional BOOLEAN critical
    if (t.tag !== 0x04) return null; // OCTET STRING wrapping the extension value
    const octets = certDer.subarray(t.start, t.end);
    const seq = tlv(octets, 0);
    let off = seq.start;
    const next = () => {
      const e = tlv(octets, off);
      off = e.end;
      return e;
    };
    const int = (e) => octets.subarray(e.start, e.end).reduce((a, b) => a * 256 + b, 0);
    const version = int(next());
    const attestationLevel = int(next());
    next(); // keymasterVersion / keyMintVersion
    const keymasterLevel = int(next());
    const challenge = next();
    return { version, attestationLevel, keymasterLevel, challenge: Buffer.from(octets.subarray(challenge.start, challenge.end)) };
  } catch {
    return null;
  }
}

const fp = (hex) => String(hex).replace(/[^0-9a-f]/gi, '').toUpperCase();

/** Verifies a certificate chain (leaf first). Returns the parsed certificates. */
export function checkChain(chain, { mode, roots }) {
  if (!Array.isArray(chain) || chain.length < 1 || chain.length > 6) throw new ApiError('invalid_key', 403);
  let certs;
  try {
    certs = chain.map((c) => new X509Certificate(Buffer.from(String(c), 'base64url')));
  } catch {
    throw new ApiError('invalid_key', 403);
  }
  if (mode === 'off') return certs;
  const now = Date.now();
  for (let i = 0; i < certs.length; i++) {
    if (new Date(certs[i].validFrom).getTime() > now + 86400000 || new Date(certs[i].validTo).getTime() < now) throw new ApiError('invalid_key', 403);
    const issuer = certs[i + 1] ?? certs[i]; // the last certificate must be self-signed
    if (!certs[i].verify(issuer.publicKey)) throw new ApiError('invalid_key', 403);
  }
  if (mode === 'enforce') {
    const rootFp = fp(certs.at(-1).fingerprint256);
    if (!roots.some((r) => fp(r) === rootFp)) throw new ApiError('invalid_key', 403);
  }
  return certs;
}

/**
 * @param proof     the DeviceProof object from the request
 * @param challenge { nonce: Buffer(32) } already consumed by the caller
 * @param known     { public_key (base64 SPKI DER), key_id } stored for this device, or null
 * @param cfg       { attestationMode: 'off'|'log'|'enforce', attestationRoots: string[] }
 * @returns { keyId, publicKey (base64 SPKI DER), attestation: string[]|null, fresh: boolean }
 */
export function verifyDeviceProof(proof, challenge, known, cfg, log = console) {
  const keyId = String(proof?.key_id ?? '');
  const signature = String(proof?.signature ?? '');
  if (!/^[A-Za-z0-9_-]{43}$/.test(keyId) || !/^[A-Za-z0-9_-]{16,200}$/.test(signature)) throw new ApiError('invalid_key', 403);
  const chain = Array.isArray(proof.attestation) ? proof.attestation : [];
  let spki;
  let fresh = false;
  if (chain.length === 0) {
    if (!known?.public_key || known.key_id !== keyId) throw new ApiError('invalid_key', 403);
    spki = Buffer.from(known.public_key, 'base64');
  } else {
    fresh = true;
    const certs = checkChain(chain, { mode: cfg.attestationMode, roots: cfg.attestationRoots ?? [] });
    spki = certs[0].publicKey.export({ type: 'spki', format: 'der' });
    if (sha256b64u(spki) !== keyId) throw new ApiError('invalid_key', 403);
    if (cfg.attestationMode !== 'off') {
      const kd = keyDescription(certs[0].raw);
      const problem = !kd ? 'no attestation extension' : !kd.challenge.equals(challenge.nonce) ? 'challenge mismatch' : kd.attestationLevel < 1 || kd.keymasterLevel < 1 ? 'software-only key' : null;
      if (problem) {
        if (cfg.attestationMode === 'enforce') throw new ApiError(problem === 'software-only key' ? 'key_unavailable' : 'invalid_key', 403);
        log.warn?.('device attestation problem (not enforced):', problem);
      }
    }
  }
  let ok = false;
  try {
    const key = createPublicKey({ key: spki, format: 'der', type: 'spki' });
    if (key.asymmetricKeyType !== 'ec' || key.asymmetricKeyDetails?.namedCurve !== 'prime256v1') throw new Error('curve');
    ok = verify('sha256', challenge.nonce, { key, dsaEncoding: 'der' }, Buffer.from(signature, 'base64url'));
  } catch {
    ok = false;
  }
  if (!ok) throw new ApiError('invalid_key', 403);
  return { keyId, publicKey: spki.toString('base64'), attestation: fresh ? chain.map(String) : null, fresh };
}

export const digest = (s) => createHash('sha256').update(String(s)).digest('hex');
