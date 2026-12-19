import test from 'node:test';
import assert from 'node:assert/strict';
import { EventEmitter } from 'node:events';
import { attachSocket } from '../src/ws.js';
import { pushOnce } from '../src/worker.js';

class FakeWs extends EventEmitter {
  readyState = 1;
  bufferedAmount = 0;
  sent = [];
  pings = 0;
  send(s) {
    this.sent.push(JSON.parse(s));
  }
  ping() {
    this.pings++;
  }
  terminate() {
    this.terminated = true;
    this.readyState = 3;
  }
  close(code) {
    this.closed = code;
    this.readyState = 3;
    this.emit('close');
  }
}
const harness = (clock = { t: 0 }) => {
  const calls = [];
  const game = { handle: async (c, f) => void calls.push(f), onClose: () => calls.push('closed'), onConnect: async () => void calls.push('connected') };
  const ws = new FakeWs();
  let beat;
  const conn = attachSocket(ws, { userId: 'u1', game, id: 'c1', now: () => clock.t, setTimer: (fn) => ((beat = fn), { unref() {} }), clearTimer() {}, log: { error() {} } });
  return { ws, calls, conn, beat: () => beat() };
};
const msg = (o) => Buffer.from(JSON.stringify(o));

test('frames are parsed and forwarded; binary and garbage are ignored', () => {
  const h = harness();
  assert.deepEqual(h.calls, ['connected']);
  h.ws.emit('message', msg({ v: 2, id: 'a', t: 'ping' }), false);
  h.ws.emit('message', Buffer.from([1, 2, 3]), true);
  h.ws.emit('message', Buffer.from('{oops'), false);
  assert.deepEqual(h.calls, ['connected', { v: 2, id: 'a', t: 'ping' }]);
  h.conn.send({ t: 'pong' });
  assert.equal(h.ws.sent[0].t, 'pong');
  assert.equal(h.ws.sent[0].v, 2);
  assert.match(h.ws.sent[0].id, /^[0-9a-f-]{36}$/);
});

test('v2 only; repeated intent ids are acted on once; error codes use the wire vocabulary', () => {
  const h = harness();
  h.ws.emit('message', msg({ t: 'ping' }), false); // no version
  assert.equal(h.ws.sent.at(-1).d.code, 'unsupported_version');
  h.ws.emit('message', msg({ v: 2, id: 'x', t: 'queue.leave' }), false);
  h.ws.emit('message', msg({ v: 2, id: 'x', t: 'queue.leave' }), false); // client retry
  assert.equal(h.calls.filter((c) => c.id === 'x').length, 1);
  h.conn.send({ t: 'error', d: { code: 'pin_weak' } });
  assert.equal(h.ws.sent.at(-1).d.code, 'weak_pin');
});

test('a flood is cut off with close code 1008, normal play is not', () => {
  const clock = { t: 0 };
  const h = harness(clock);
  for (let i = 0; i < 20; i++) {
    clock.t += 150; // ~6.6 per second, like a very fast human
    h.ws.emit('message', msg({ v: 2, t: 'ping' }), false);
  }
  assert.equal(h.ws.closed, undefined);
  for (let i = 0; i < 60; i++) h.ws.emit('message', msg({ v: 2, t: 'ping' }), false); // no time passes
  assert.equal(h.ws.closed, 1008);
});

test('heartbeat drops a connection that stops answering; a pong keeps it', () => {
  const h = harness();
  h.beat();
  assert.equal(h.ws.pings, 1);
  h.ws.emit('pong');
  h.beat();
  assert.equal(h.ws.pings, 2);
  assert.equal(h.ws.terminated, undefined);
  h.beat(); // no pong since the last ping
  assert.equal(h.ws.terminated, true);
});

test('slow readers are disconnected instead of buffering without limit; closed sockets are never written to', () => {
  const h = harness();
  h.ws.bufferedAmount = 5 * 1024 * 1024;
  h.conn.send({ t: 'match.state' });
  assert.equal(h.ws.terminated, true);
  assert.equal(h.ws.sent.length, 0);
  h.ws.readyState = 3;
  h.conn.send({ t: 'x' });
  assert.equal(h.ws.sent.length, 0);
});

test('closing notifies the game once', () => {
  const h = harness();
  h.ws.emit('close');
  assert.equal(h.calls.filter((c) => c === 'closed').length, 1);
});

const rows = (...r) => r;
const cfgOn = { vapidPublic: 'pub', vapidPrivate: 'priv', vapidSubject: 'mailto:a@b.c' };
test('push worker: sends minimal payloads, drops dead and private endpoints, marks everything handled', async () => {
  const dropped = [];
  let marked;
  const repo = {
    unpushed: async () => rows(
      { id: 'n1', type: 'match_found', device_row_id: 'd1', endpoint: 'https://ntfy.sh/a', p256dh: 'k', auth: 'a' },
      { id: 'n1', type: 'match_found', device_row_id: 'd2', endpoint: 'https://gone.example/b', p256dh: 'k', auth: 'a' },
      { id: 'n2', type: 'match_result', device_row_id: 'd3', endpoint: 'https://evil.example/c', p256dh: 'k', auth: 'a' },
      { id: 'n3', type: 'friend_request', device_row_id: null, endpoint: null },
    ),
    deviceDropPush: async (id) => void dropped.push(id),
    markPushed: async (ids) => void (marked = ids),
  };
  const seen = [];
  const send = async (sub, payload, vapid, opts) => {
    seen.push({ url: sub.endpoint, payload, opts });
    return sub.endpoint.includes('gone') ? { gone: true, ok: false } : { ok: true, gone: false };
  };
  const checkHost = async (u) => {
    if (u.includes('evil')) throw new Error('private_address');
  };
  const r = await pushOnce({ repo, cfg: cfgOn, send, checkHost, log: { error() {} } });
  assert.deepEqual(r, { notifications: 3, sent: 1 });
  assert.deepEqual(dropped.sort(), ['d2', 'd3']);
  assert.deepEqual(marked, ['n1', 'n2', 'n3']);
  assert.deepEqual(seen[0].payload, { type: 'match_found', id: 'n1' }, 'no names, amounts or text in the push');
  assert.equal(seen[0].opts.urgency, 'high');
});

test('push worker does nothing until VAPID keys are configured (notifications stay queued)', async () => {
  let touched = false;
  const repo = { unpushed: async () => (touched = true), markPushed: async () => (touched = true) };
  assert.deepEqual(await pushOnce({ repo, cfg: { vapidPublic: '', vapidPrivate: '', vapidSubject: '' } }), { skipped: true });
  assert.equal(touched, false);
});

test('background loop runs a tick immediately and stops when asked', async () => {
  const { startBackground } = await import('../src/worker.js');
  let ticks = 0;
  const repo = { unpushed: async () => (ticks++, []), markPushed: async () => {}, limitsApplyPending: async () => {}, roomsExpire: async () => {} };
  const stop = startBackground({ repo, cfg: { vapidPublic: 'a', vapidPrivate: 'b', vapidSubject: 'c' }, every: 10, log: { error() {} } });
  await new Promise((r) => setTimeout(r, 60));
  stop();
  const seen = ticks;
  await new Promise((r) => setTimeout(r, 60));
  assert.ok(seen >= 2, `ran ${seen} times`);
  assert.ok(ticks <= seen + 1, 'stopped');
});
