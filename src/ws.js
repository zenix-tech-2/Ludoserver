// Per-connection WebSocket behaviour, written against a minimal ws-like object so it can be tested without a network.
import { randomUUID } from 'node:crypto';
import { wireCode } from './util.js';
const MAX_BUFFERED = 1024 * 1024;
const SEEN_MAX = 256;

export function attachSocket(ws, { userId, game, id, deviceRowId = null, now = Date.now, setTimer = setInterval, clearTimer = clearInterval, log = console }) {
  const conn = {
    id,
    userId,
    deviceRowId,
    match: null,
    close: (code, reason) => ws.close(code, reason),
    user: null,
    send(frame) {
      if (ws.readyState !== 1) return;
      if (ws.bufferedAmount > MAX_BUFFERED) return ws.terminate(); // a client that cannot keep up is dropped; it can resume
      const out = { v: 2, id: randomUUID(), ...frame };
      if (out.t === 'error' && out.d) out.d = { ...out.d, code: wireCode(out.d.code) };
      ws.send(JSON.stringify(out));
    },
  };

  // 20 frames of burst, refilled at 10 per second: far above what a human can do, well below a flood.
  let tokens = 20;
  let last = now();
  const allow = () => {
    const t = now();
    tokens = Math.min(20, tokens + ((t - last) / 1000) * 10);
    last = t;
    if (tokens < 1) return false;
    tokens -= 1;
    return true;
  };

  const seen = new Set();
  let alive = true;
  ws.on('pong', () => (alive = true));
  const beat = setTimer(() => {
    if (!alive) return ws.terminate();
    alive = false;
    try {
      ws.ping();
    } catch {
      ws.terminate();
    }
  }, 15000);
  beat.unref?.();

  ws.on('message', (data, isBinary) => {
    if (isBinary) return;
    if (!allow()) return ws.close(1008, 'rate');
    let frame;
    try {
      frame = JSON.parse(data.toString('utf8'));
    } catch {
      return; // ignore garbage
    }
    if (!frame || typeof frame !== 'object') return;
    if (frame.v !== 2) return conn.send({ t: 'error', d: { code: 'unsupported_version', ref: frame.id }, seq: 0 });
    if (typeof frame.id === 'string') {
      // Intents are deduplicated by id so a client retry never acts twice.
      if (seen.has(frame.id)) return;
      seen.add(frame.id);
      if (seen.size > SEEN_MAX) seen.delete(seen.values().next().value);
    }
    game.handle(conn, frame).catch((e) => log.error('socket handler failed', e));
  });
  ws.on('close', () => {
    clearTimer(beat);
    game.onClose(conn);
  });
  ws.on('error', () => {});
  game.onConnect(conn).catch((e) => log.error('onConnect failed', e));
  return conn;
}
