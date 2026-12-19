// Background worker: web-push delivery and housekeeping. Runs as its own Render service.
import { sendWebPush } from './push/webpush.js';
import { assertPublicHost } from './push/ssrf.js';

const URGENT = new Set(['match_found', 'your_turn', 'tournament_start']);

/** Deliver pending notifications. Payloads carry only a type and an id; the app fetches details after signing in. */
export async function pushOnce({ repo, cfg, send = sendWebPush, checkHost = assertPublicHost, log = console }) {
  if (!cfg.vapidPublic || !cfg.vapidPrivate || !cfg.vapidSubject) return { skipped: true };
  const rows = await repo.unpushed(100);
  const byNote = new Map();
  for (const r of rows) (byNote.get(r.id) ?? byNote.set(r.id, []).get(r.id)).push(r);
  const done = [];
  let sent = 0;
  for (const [id, devices] of byNote) {
    for (const d of devices) {
      if (!d.endpoint) continue;
      try {
        await checkHost(d.endpoint);
        const res = await send({ endpoint: d.endpoint, p256dh: d.p256dh, auth: d.auth }, { type: d.type, id }, { publicKey: cfg.vapidPublic, privateKey: cfg.vapidPrivate, subject: cfg.vapidSubject }, { urgency: URGENT.has(d.type) ? 'high' : 'normal', ttl: URGENT.has(d.type) ? 60 : 3600, topic: d.type });
        if (res.gone) await repo.deviceDropPush(d.device_row_id);
        else if (res.ok) sent++;
      } catch (e) {
        if (e.message === 'private_address') await repo.deviceDropPush(d.device_row_id);
        else log.error('push failed', e.message);
      }
    }
    done.push(id); // best effort by design: the in-app inbox always has the notification
  }
  await repo.markPushed(done);
  return { notifications: done.length, sent };
}

export async function housekeeping(repo) {
  await repo.limitsApplyPending();
  await repo.roomsExpire();
}

/** Push delivery + housekeeping loop. Returns a stop function. Runs inside the API process by default. */
export function startBackground({ repo, cfg, log = console, every = 2000 }) {
  let stopping = false;
  let lastHouse = 0;
  (async () => {
    while (!stopping) {
      try {
        await pushOnce({ repo, cfg, log });
        if (Date.now() - lastHouse > 60000) {
          lastHouse = Date.now();
          await housekeeping(repo);
        }
      } catch (e) {
        log.error('background tick failed', e.message);
      }
      await new Promise((r) => setTimeout(r, every));
    }
  })();
  return () => {
    stopping = true;
  };
}

// Standalone mode (`npm run worker`) for anyone who prefers a separate service.
if (import.meta.url === `file://${process.argv[1]}`) {
  // Loaded here so tests can import pushOnce without the database driver installed.
  const { loadConfig } = await import('./config.js');
  const { createPool } = await import('./db.js');
  const { createPgRepo } = await import('./store/pg.js');
  const cfg = loadConfig();
  const stop = startBackground({ repo: createPgRepo(createPool(cfg)), cfg });
  console.log('worker started; push', cfg.vapidPublic ? 'configured' : 'NOT configured (set VAPID_* keys)');
  process.on('SIGTERM', () => (stop(), setTimeout(() => process.exit(0), 500)));
  process.on('SIGINT', () => (stop(), setTimeout(() => process.exit(0), 500)));
}
