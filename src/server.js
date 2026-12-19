import http from 'node:http';
import { randomUUID } from 'node:crypto';
import { WebSocketServer } from 'ws';
import { loadConfig } from './config.js';
import { createPool } from './db.js';
import { createPgRepo } from './store/pg.js';
import { createMemoryRepo } from './store/memory.js';
import { createAuth } from './auth/service.js';
import { createGame } from './game/manager.js';
import { createHttp, createLimiter, clientIp, semverLt } from './http.js';
import { buildRoutes } from './routes.js';
import { createProvider } from './wallet/provider.js';
import { verifyJwt } from './auth/tokens.js';
import { attachSocket } from './ws.js';
import { startBackground } from './worker.js';

const cfg = loadConfig();
if (process.env.STORE === 'memory' && cfg.prod) throw new Error('STORE=memory is for local development only');
const repo = process.env.STORE === 'memory' ? createMemoryRepo() : createPgRepo(createPool(cfg));
if (process.env.STORE === 'memory') console.warn('RUNNING WITH THE IN-MEMORY STORE: nothing is saved, paid play is off');
if (!cfg.prod && !cfg.jwtSecret) cfg.jwtSecret = 'dev-only-secret-dev-only-secret-0000';
if (!cfg.prod && !cfg.pinPepper) cfg.pinPepper = 'dev-only-pepper-dev-only-pepper-0000';

const provider = createProvider(cfg);
const game = createGame({ repo, cfg });
const auth = createAuth({ repo, cfg, onRevoke: (r) => game.dropSockets(r) });
const handler = createHttp({ cfg, repo, routes: buildRoutes({ cfg, repo, auth, game, provider }) });
const server = http.createServer(handler);
server.keepAliveTimeout = 65000; // longer than the load balancer's idle timeout
server.headersTimeout = 66000;

const wss = new WebSocketServer({ noServer: true, maxPayload: cfg.wsMaxPayload, perMessageDeflate: false });
const upgrades = createLimiter(60000);
const perUser = new Map();

server.on('upgrade', async (req, socket, head) => {
  const reject = (status, text) => {
    socket.write(`HTTP/1.1 ${status} ${text}\r\nConnection: close\r\n\r\n`);
    socket.destroy();
  };
  try {
    const url = new URL(req.url, 'http://x');
    if (!['/ws', '/v1/ws'].includes(url.pathname)) return reject(404, 'Not Found');
    if (!upgrades.allow(clientIp(req, cfg.trustProxyHops), 60)) return reject(429, 'Too Many Requests');
    if (cfg.maintenance) return reject(503, 'Service Unavailable');
    const v = String(req.headers['x-app-version'] ?? '');
    if (v && semverLt(v, cfg.minAppVersion)) return reject(426, 'Upgrade Required');
    // Credentials travel in headers only, never in the URL (URLs end up in proxy logs).
    const bearer = /^Bearer (.+)$/.exec(String(req.headers.authorization ?? ''))?.[1] ?? '';
    const claims = verifyJwt(bearer, cfg.jwtSecret, { aud: 'authenticated' });
    if (!claims) return reject(401, 'Unauthorized');
    if (String(req.headers['x-device-id'] ?? '') !== claims.device_id) return reject(401, 'Unauthorized');
    if ((await repo.sessionState(claims.sid)) !== 'ok') return reject(401, 'Unauthorized');
    if ((perUser.get(claims.sub) ?? 0) >= 3) return reject(429, 'Too Many Requests');
    wss.handleUpgrade(req, socket, head, (ws) => {
      perUser.set(claims.sub, (perUser.get(claims.sub) ?? 0) + 1);
      ws.on('close', () => {
        const left = (perUser.get(claims.sub) ?? 1) - 1;
        if (left <= 0) perUser.delete(claims.sub);
        else perUser.set(claims.sub, left);
      });
      attachSocket(ws, { userId: claims.sub, game, id: randomUUID(), deviceRowId: claims.did });
    });
  } catch (e) {
    console.error('upgrade failed', e.message);
    reject(400, 'Bad Request');
  }
});

const restored = await game.boot();
server.listen(cfg.port, '0.0.0.0', () => console.log(`listening on :${cfg.port}, restored ${restored} live match(es), paid play ${cfg.paidPlayEnabled ? 'ON' : 'off'}`));
const stopBackground = cfg.runWorker ? startBackground({ repo, cfg }) : () => {};
const sweeper = setInterval(() => Promise.resolve().then(async () => { await repo.enrolmentSweep?.(); await game.sweep(); }).catch((e) => console.error('sweep', e.message)), 10 * 60 * 1000);
sweeper.unref();

let stopping = false;
async function shutdown(signal) {
  if (stopping) return;
  stopping = true;
  console.log(`${signal}: saving matches and closing`);
  const hard = setTimeout(() => process.exit(1), cfg.shutdownGraceMs);
  hard.unref();
  server.close();
  stopBackground();
  try {
    await game.flush(); // every live match is written to the database before we go
  } catch (e) {
    console.error('flush failed', e.message);
  }
  for (const ws of wss.clients) ws.close(1012, 'restart'); // "service restart": the app reconnects and resumes
  setTimeout(() => process.exit(0), 500);
}
process.on('SIGTERM', () => shutdown('SIGTERM'));
process.on('SIGINT', () => shutdown('SIGINT'));
process.on('unhandledRejection', (e) => console.error('unhandledRejection', e));
