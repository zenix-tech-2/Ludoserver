import { createHash } from 'node:crypto';
import { ApiError, wireCode, isUuid } from './util.js';
import { verifyJwt } from './auth/tokens.js';

const HEADERS = { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'no-referrer' };
const MAX_BODY = 64 * 1024;
const SCHEMA = 2;

export function semverLt(a, b) {
  const x = String(a).split('.').map((n) => parseInt(n, 10) || 0);
  const y = String(b).split('.').map((n) => parseInt(n, 10) || 0);
  for (let i = 0; i < 3; i++) if ((x[i] ?? 0) !== (y[i] ?? 0)) return (x[i] ?? 0) < (y[i] ?? 0);
  return false;
}

/** Fixed-window limiter: allow(key, max) is true for the first `max` calls per window. */
export function createLimiter(windowMs = 60000, now = Date.now) {
  const hits = new Map();
  const sweep = setInterval(() => {
    for (const [k, v] of hits) if (v.reset <= now()) hits.delete(k);
  }, windowMs);
  sweep.unref?.();
  return {
    allow(key, max) {
      const t = now();
      let h = hits.get(key);
      if (!h || h.reset <= t) hits.set(key, (h = { n: 0, reset: t + windowMs }));
      return ++h.n <= max;
    },
    stop: () => clearInterval(sweep),
  };
}

/** Client address as seen by the load balancer: Render appends the real client to X-Forwarded-For. */
export function clientIp(req, hops = 1) {
  const parts = String(req.headers['x-forwarded-for'] ?? '').split(',').map((s) => s.trim()).filter(Boolean);
  return parts.length ? parts[Math.max(0, parts.length - hops)] : req.socket.remoteAddress ?? 'unknown';
}

async function readBody(req, max = MAX_BODY) {
  const chunks = [];
  let size = 0;
  for await (const c of req) {
    size += c.length;
    if (size > max) throw new ApiError('too_large', 413);
    chunks.push(c);
  }
  return Buffer.concat(chunks);
}

function compile(path) {
  const keys = [];
  const re = new RegExp('^' + path.replace(/:[a-z]+/g, (m) => (keys.push(m.slice(1)), '([A-Za-z0-9._-]+)')) + '/?$');
  return { re, keys };
}

/**
 * routes: [{ method, path, auth?: boolean, sensitive?: boolean, limit?: number (per minute per IP), raw?: boolean, handler(ctx) }]
 * A handler returns the `data` of the success envelope.
 */
export function createHttp({ cfg, repo, routes, log = console, now = Date.now }) {
  const table = routes.map((r) => ({ ...r, ...compile('/v1' + r.path) }));
  const limiter = createLimiter(60000, now);

  const send = (res, status, body, extra = {}) => {
    const payload = JSON.stringify(body);
    res.writeHead(status, { ...HEADERS, 'Content-Length': Buffer.byteLength(payload), ...extra });
    res.end(payload);
  };
  const fail = (res, e) => {
    const extra = e.extra ?? {};
    const body = { v: SCHEMA, ok: false, error: { code: wireCode(e.code, e.status), ...extra } };
    send(res, e.status, body, e.status === 429 && extra.retry_after_s ? { 'Retry-After': String(Math.min(86400, Math.max(1, extra.retry_after_s))) } : {});
  };

  async function handler(req, res) {
    const url = new URL(req.url, 'http://x');
    try {
      if (url.pathname === '/healthz') {
        if (url.searchParams.get('deep')) await repo.ready();
        return send(res, 200, { ok: true });
      }
      const ip = clientIp(req, cfg.trustProxyHops);
      if (!limiter.allow(`ip:${ip}`, 240)) throw new ApiError('rate_limit', 429, { retry_after_s: 30 });

      const route = table.find((r) => r.method === req.method && r.re.test(url.pathname));
      if (!route) throw new ApiError(table.some((r) => r.re.test(url.pathname)) ? 'method_not_allowed' : 'not_found', table.some((r) => r.re.test(url.pathname)) ? 405 : 404);
      if (route.limit && !limiter.allow(`r:${route.method}:${route.path}:${ip}`, route.limit)) throw new ApiError('rate_limit', 429, { retry_after_s: 60 });

      const appVersion = String(req.headers['x-app-version'] ?? '');
      const schema = req.headers['x-schema-version'];
      if (!route.exempt) {
        if (cfg.maintenance) throw new ApiError('maintenance', 503);
        if (schema !== undefined && String(schema) !== String(SCHEMA)) throw new ApiError('unsupported_version', 426);
        if (appVersion && (semverLt(appVersion, cfg.minAppVersion) || (cfg.blockedVersions ?? []).includes(appVersion))) throw new ApiError('unsupported_version', 426);
      }

      const m = route.re.exec(url.pathname);
      const params = Object.fromEntries(route.keys.map((k, i) => [k, m[i + 1]]));
      const deviceHeader = String(req.headers['x-device-id'] ?? '');
      let user = null;
      if (!route.open || (route.optional && req.headers.authorization)) {
        const token = /^Bearer (.+)$/.exec(req.headers.authorization ?? '')?.[1];
        const claims = token && verifyJwt(token, cfg.jwtSecret, { aud: 'authenticated' });
        if (!claims) throw new ApiError('session_expired', 401);
        // Revoked sessions and devices are rejected immediately, even before the token expires.
        const state = await repo.sessionState(claims.session_id ?? claims.sid);
        if (state !== 'ok') throw new ApiError(state, 401);
        if (claims.device_id && deviceHeader !== claims.device_id) throw new ApiError('device_revoked', 401);
        user = { id: claims.sub, sid: claims.session_id ?? claims.sid, did: claims.did, deviceId: claims.device_id, keyId: claims.key_id };
        if (!route.limit && !limiter.allow(`u:${user.id}:${req.method === 'GET' ? 'r' : 'w'}`, req.method === 'GET' ? 120 : 60)) throw new ApiError('rate_limit', 429, { retry_after_s: 30 });
      }

      let raw = Buffer.alloc(0);
      let body = {};
      if (req.method === 'POST' || req.method === 'PUT' || req.method === 'PATCH') {
        raw = await readBody(req, route.maxBody);
        if (raw.length && !route.raw) {
          try {
            body = JSON.parse(raw.toString('utf8'));
          } catch {
            throw new ApiError('bad_json', 400);
          }
          if (body === null || typeof body !== 'object' || Array.isArray(body)) throw new ApiError('bad_json', 400);
        }
      }
      // Idempotency-Key is mandatory on every mutation (openapi). `idem` routes also replay the original response.
      const keyHeader = String(req.headers['idempotency-key'] ?? '').slice(0, 80);
      const mutation = req.method !== 'GET' && !route.exempt && !route.raw;
      if (mutation && !route.nokey && !isUuid(keyHeader)) throw new ApiError('invalid_key', 400);
      const ctx = {
        req, body, raw, params, user, ip,
        query: Object.fromEntries(url.searchParams),
        deviceId: String(req.headers['x-device-id'] ?? ''),
        appVersion,
        locale: String(req.headers['x-locale'] ?? '').slice(0, 8),
        key: keyHeader || null,
      };
      if (route.idem && user && ctx.key) {
        const op = `${req.method} ${route.path}`;
        const digest = createHash('sha256').update(raw).digest('hex');
        const begin = await repo.idemBegin(user.id, op, ctx.key, digest);
        if (begin.state === 'conflict') throw new ApiError('idempotency_conflict', 409);
        if (begin.state === 'busy') throw new ApiError('idempotency_conflict', 409);
        if (begin.state === 'replay') return send(res, begin.status, begin.response);
        try {
          const out = { v: SCHEMA, ok: true, data: (await route.handler(ctx)) ?? {} };
          await repo.idemFinish(user.id, op, ctx.key, 200, out);
          return send(res, 200, out);
        } catch (e) {
          await repo.idemAbort(user.id, op, ctx.key).catch(() => {});
          throw e;
        }
      }
      const data = await route.handler(ctx);
      return send(res, 200, { v: SCHEMA, ok: true, data: data ?? {} });
    } catch (e) {
      if (e instanceof ApiError) return fail(res, e);
      log.error('request failed', req.method, url.pathname, e);
      return send(res, 500, { v: SCHEMA, ok: false, error: { code: 'unavailable' } });
    }
  }
  handler.stop = limiter.stop;
  return handler;
}
