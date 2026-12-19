import test from 'node:test';
import assert from 'node:assert/strict';
import { createGame } from '../src/game/manager.js';
import { ApiError } from '../src/util.js';
import { LiveMatch } from '../src/game/match.js';

function world({ paid = true, dice = [] } = {}) {
  let t = 1_800_000_000_000;
  const timers = new Set();
  const calls = [];
  const wallets = new Map();
  const rooms = new Map();
  const saved = new Map();
  const failHold = new Set();
  const repo = {
    calls,
    wallets,
    saved,
    profileGet: async (id) => ({ id, username: `User-${id}`, avatar_id: '3' }),
    configAll: async () => ({ stake_tiers: { ludo: [500, { stake: 1000, players: [2] }], checkers: [500] } }),
    walletGet: async (id) => wallets.get(id) ?? { balance: 0, locked: 0 },
    holdStakes: async (m, ids, stake) => {
      for (const id of ids) if (failHold.has(id) || (wallets.get(id)?.balance ?? 0) - (wallets.get(id)?.locked ?? 0) < stake) throw new ApiError('insufficient_balance', 402, { player_id: id });
      for (const id of ids) wallets.get(id).locked += stake;
      calls.push(['hold', ids.length, stake]);
    },
    settleStakes: async (m, kind, rows, fee) => {
      calls.push(['settle', kind, rows.map((r) => [r.userId, r.payout]), fee]);
      for (const r of rows) {
        const w = wallets.get(r.userId);
        w.locked -= 500;
        if (kind === 'settle') w.balance += r.payout - 500;
      }
    },
    matchSave: async (j) => void saved.set(j.id, j),
    matchPlayers: async () => {},
    matchEvent: async () => {},
    matchFinish: async (id, frame, results) => void calls.push(['finish', results.length]),
    matchFinal: async () => null,
    liveMatches: async () => [...saved.values()].filter((j) => j.status === 'live').map((j) => ({ id: j.id, practice: false, state: JSON.parse(JSON.stringify(j)) })),
    abandonMatch: async () => {},
    roomCreate: async ({ code, matchId }) => {
      rooms.set(code, { id: `room-${code}`, code, match_id: matchId, status: 'open' });
      return `room-${code}`;
    },
    roomByCode: async (c) => rooms.get(c) ?? null,
    roomSet: async (id, status) => void calls.push(['room', status]),
    notify: async () => {},
  };
  const cfg = { feePercent: 10, paidPlayEnabled: paid };
  const game = createGame({
    repo,
    cfg,
    now: () => t,
    setTimer: (fn, ms) => {
      const h = { at: t + ms, fn };
      timers.add(h);
      return h;
    },
    clearTimer: (h) => timers.delete(h),
    rng: { die: () => (dice.length ? dice.shift() : 3), pick: (n) => 0 % n },
    log: { error: () => {} },
  });
  const advance = async (ms) => {
    const end = t + ms;
    for (;;) {
      const next = [...timers].filter((h) => h.at <= end).sort((a, b) => a.at - b.at)[0];
      if (!next) break;
      t = Math.max(t, next.at);
      timers.delete(next);
      next.fn();
      await Promise.resolve();
    }
    t = end;
    await new Promise((r) => setImmediate(r));
  };
  const flush = () => new Promise((r) => setImmediate(r));
  return { game, repo, wallets, advance, flush, saved, failHold };
}
const conn = (userId) => {
  const frames = [];
  return { id: `${userId}-${Math.random()}`, userId, frames, send: (f) => frames.push(f), last: (t) => [...frames].reverse().find((f) => f.t === t), all: (t) => frames.filter((f) => f.t === t) };
};
const fund = (w, id, balance) => w.wallets.set(id, { balance, locked: 0 });

test('stake 0 starts a practice game against robots straight away', async () => {
  const w = world();
  const c = conn('u1');
  await w.game.handle(c, { t: 'queue.join', d: { mode: 'free', game: 'ludo', stake: 0, players: 3 }, id: 'n1' });
  const s = c.last('match.state').d;
  assert.equal(s.status, 'live');
  assert.equal(s.seats.length, 3);
  assert.deepEqual(s.seats.map((x) => x.user_id), ['u1', 'bot:1', 'bot:2']);
  assert.equal(s.stake, null);
  // Starting another one abandons the first instead of erroring.
  await w.game.handle(c, { t: 'queue.join', d: { mode: 'free', game: 'checkers', stake: 0, players: 2 }, id: 'n2' });
  assert.equal(c.last('match.state').d.game, 'checkers');
});

test('paid play is refused until the owner switches it on', async () => {
  const w = world({ paid: false });
  const c = conn('u1');
  fund(w, 'u1', 5000);
  await w.game.handle(c, { t: 'queue.join', d: { mode: 'public', tier_id: 'ludo-500-2-classic', game: 'ludo', stake: 500, players: 2 } });
  assert.equal(c.last('error').d.code, 'disabled');
});

test('stake must be a configured tier, and you must be able to afford it', async () => {
  const w = world();
  const c = conn('u1');
  fund(w, 'u1', 800);
  await w.game.handle(c, { t: 'queue.join', d: { mode: 'public', tier_id: 'ludo-123-2-classic', game: 'ludo', stake: 123, players: 2 } });
  assert.equal(c.last('error').d.code, 'invalid_request');
  await w.game.handle(c, { t: 'queue.join', d: { mode: 'public', tier_id: 'ludo-1000-2-classic', game: 'ludo', stake: 1000, players: 2 } });
  assert.equal(c.last('error').d.code, 'insufficient_balance');
  await w.game.handle(c, { t: 'queue.join', d: { mode: 'public', tier_id: 'ludo-1000-3-classic', game: 'ludo', stake: 1000, players: 3 } });
  assert.equal(c.last('error').d.code, 'invalid_request', 'the 1000 tier only exists for 2 players');
  await w.game.handle(c, { t: 'queue.join', d: { mode: 'free', game: 'poker', stake: 0 } });
  assert.equal(c.last('error').d.code, 'invalid_request');
});

test('two funded players are paired, stakes are held, both get match.found then the board', async () => {
  const w = world();
  const a = conn('a');
  const b = conn('b');
  fund(w, 'a', 2000);
  fund(w, 'b', 2000);
  await w.game.handle(a, { t: 'queue.join', d: { mode: 'public', tier_id: 'ludo-500-2-classic', game: 'ludo', stake: 500, players: 2 } });
  assert.equal(a.last('queue.status').d.waiting, 1);
  assert.equal(a.last('match.found'), undefined);
  await w.game.handle(b, { t: 'queue.join', d: { mode: 'public', tier_id: 'ludo-500-2-classic', game: 'ludo', stake: 500, players: 2 } });
  for (const c of [a, b]) {
    const found = c.last('match.found').d;
    assert.equal(found.stake, 500);
    assert.equal(found.pot, 1000);
    assert.equal(found.seats.length, 2);
    const state = c.last('match.state').d;
    assert.equal(state.status, 'live');
    assert.equal(state.prize, 900);
    assert.equal(state.match_id, found.match_id);
  }
  assert.deepEqual(w.repo.calls[0], ['hold', 2, 500]);
  assert.equal(w.wallets.get('a').locked, 500);
  // a is now busy
  await w.game.handle(a, { t: 'queue.join', d: { mode: 'public', tier_id: 'ludo-500-2-classic', game: 'ludo', stake: 500, players: 2 } });
  assert.equal(a.last('error').d.code, 'match_in_progress');
});

test('if one player cannot pay at start they are dropped and the other goes back to the queue', async () => {
  const w = world();
  const a = conn('a');
  const b = conn('b');
  fund(w, 'a', 2000);
  fund(w, 'b', 2000);
  await w.game.handle(a, { t: 'queue.join', d: { mode: 'public', tier_id: 'ludo-500-2-classic', game: 'ludo', stake: 500, players: 2 } });
  w.failHold.add('b'); // b spent the money between joining and starting
  await w.game.handle(b, { t: 'queue.join', d: { mode: 'public', tier_id: 'ludo-500-2-classic', game: 'ludo', stake: 500, players: 2 } });
  assert.equal(b.last('error').d.code, 'insufficient_balance');
  assert.equal(a.last('match.found'), undefined);
  assert.equal(w.game.queues.get('ludo|500|2|classic').length, 1, 'a is still waiting');
  assert.equal(w.game.userMatch.has('b'), false);
});

test('finishing a paid match settles the winner and frees both players', async () => {
  const w = world({ dice: [1] });
  const a = conn('a');
  const b = conn('b');
  fund(w, 'a', 2000);
  fund(w, 'b', 2000);
  await w.game.handle(a, { t: 'queue.join', d: { mode: 'public', tier_id: 'ludo-500-2-classic', game: 'ludo', stake: 500, players: 2 } });
  await w.game.handle(b, { t: 'queue.join', d: { mode: 'public', tier_id: 'ludo-500-2-classic', game: 'ludo', stake: 500, players: 2 } });
  const m = [...w.game.matches.values()][0];
  m.goal = 1;
  m.engine.goal = 1;
  m.engine.pawns[m.current][0] = 56;
  const mover = m.seats[m.current].userId;
  const who = mover === 'a' ? a : b;
  await w.game.handle(who, { t: 'ludo.roll', d: {} });
  await w.game.handle(who, { t: 'ludo.move', d: { piece: 0 } });
  await w.flush();
  await w.advance(100);
  assert.equal(m.status, 'over');
  const settle = w.repo.calls.find((c) => c[0] === 'settle');
  assert.equal(settle[1], 'settle');
  assert.equal(settle[3], 100);
  assert.deepEqual(settle[2].find((r) => r[0] === mover), [mover, 900]);
  assert.equal(w.wallets.get(mover).balance, 2400);
  assert.equal(w.wallets.get(mover === 'a' ? 'b' : 'a').balance, 1500);
  assert.equal(w.game.userMatch.size, 0);
  assert.ok(w.repo.calls.some((c) => c[0] === 'finish'));
});

test('rooms: create, join by code, lobby snapshots, ready, host starts', async () => {
  const w = world();
  fund(w, 'host', 3000);
  fund(w, 'guest', 3000);
  const r = await w.game.createRoom('host', { tier_id: 'ludo-500-2-classic', game: 'ludo', stake: 500, max_players: 2, rules: { pieces_to_win: 2 } });
  assert.match(r.code, /^[A-Z2-9]{6}$/);
  const h = conn('host');
  await w.game.onConnect(h);
  assert.equal(h.last('room.update').d.status, 'lobby');
  const j = await w.game.joinRoom('guest', r.code.toLowerCase());
  assert.equal(j.room_id, r.room_id);
  const g = conn('guest');
  await w.game.onConnect(g);
  assert.equal(h.last('room.update').d.seats.length, 2);
  await w.game.handle(h, { t: 'room.start', d: { room_id: r.room_id } });
  assert.equal(h.last('error').d.code, 'not_ready');
  await w.game.handle(g, { t: 'room.ready', d: { room_id: r.room_id, ready: true } });
  assert.equal(h.last('room.update').d.seats[1].ready, true);
  await w.game.handle(g, { t: 'room.start', d: { room_id: r.room_id } });
  assert.equal(g.last('error').d.code, 'not_host');
  await w.game.handle(h, { t: 'room.start', d: { room_id: r.room_id } });
  assert.equal(g.last('match.state').d.status, 'live');
  assert.equal(g.last('match.state').d.pieces_to_win, 2);
  assert.deepEqual(w.repo.calls.filter((c) => c[0] === 'room'), [['room', 'started']]);
  await assert.rejects(w.game.joinRoom('x', r.code), { code: 'room_not_found' });
  await assert.rejects(w.game.joinRoom('guest', 'NOPE22'), { code: 'room_not_found' });
});

test('leaving a lobby removes you; an empty lobby disappears', async () => {
  const w = world();
  fund(w, 'host', 3000);
  const r = await w.game.createRoom('host', { tier_id: 'checkers-500-2-classic', game: 'checkers', stake: 500 });
  const h = conn('host');
  await w.game.onConnect(h);
  await w.game.handle(h, { t: 'room.leave', d: { room_id: r.room_id } });
  assert.equal(w.game.matches.size, 0);
  assert.equal(w.game.userMatch.has('host'), false);
});

test('a dropped player can resume; strangers cannot; unknown matches report not found', async () => {
  const w = world();
  const c = conn('u1');
  await w.game.handle(c, { t: 'queue.join', d: { mode: 'free', game: 'ludo', stake: 0, players: 2 } });
  const id = c.last('match.state').d.match_id;
  w.game.onClose(c);
  const c2 = conn('u1');
  await w.game.handle(c2, { t: 'match.resume', d: { match_id: id, last_seq: 3 } });
  assert.equal(c2.last('match.state').d.seats[0].connected, true);
  const stranger = conn('x');
  await w.game.handle(stranger, { t: 'match.resume', d: { match_id: id } });
  assert.equal(stranger.last('error').d.code, 'match_not_found');
  await w.game.handle(stranger, { t: 'match.resume', d: { match_id: 'nope' } });
  assert.equal(stranger.last('error').d.code, 'match_not_found');
});

test('spectators can watch live paid matches but not act, and practice games are private', async () => {
  const w = world();
  const a = conn('a');
  const b = conn('b');
  fund(w, 'a', 2000);
  fund(w, 'b', 2000);
  await w.game.handle(a, { t: 'queue.join', d: { mode: 'public', tier_id: 'ludo-500-2-classic', game: 'ludo', stake: 500, players: 2 } });
  await w.game.handle(b, { t: 'queue.join', d: { mode: 'public', tier_id: 'ludo-500-2-classic', game: 'ludo', stake: 500, players: 2 } });
  const id = a.last('match.state').d.match_id;
  const s = conn('watcher');
  await w.game.handle(s, { t: 'spectate.join', d: { match_id: id } });
  assert.equal(s.last('match.state').d.spectators, 1);
  await w.game.handle(s, { t: 'ludo.roll', d: {} });
  assert.equal(s.last('error').d.code, 'illegal_move');
  await w.game.handle(s, { t: 'chat.react', d: { emoji_id: 2 } });
  assert.equal(a.last('match.event').d.type, 'chat');
  const p = conn('solo');
  await w.game.handle(p, { t: 'queue.join', d: { mode: 'free', game: 'ludo', stake: 0, players: 2 } });
  const peek = conn('peeker');
  await w.game.handle(peek, { t: 'spectate.join', d: { match_id: p.last('match.state').d.match_id } });
  assert.equal(peek.last('error').d.code, 'match_not_found');
});

test('abuse: unknown frames and garbage payloads are rejected, not crashed on', async () => {
  const w = world();
  const c = conn('u1');
  await w.game.handle(c, { t: 'drop.table', d: {} });
  assert.equal(c.last('error').d.code, 'unknown_frame');
  await w.game.handle(c, { t: 'ludo.roll', d: {} });
  assert.equal(c.last('error').d.code, 'match_not_found');
  await w.game.handle(c, null);
  await w.game.handle(c, { t: 'queue.join', d: 'x' });
  assert.equal(c.last('error').d.code, 'invalid_request');
  await w.game.handle(c, { t: 'ping' });
  assert.equal(c.last('pong').t, 'pong');
});

test('after a restart, live matches are restored from the database and players can resume', async () => {
  const w = world();
  const a = conn('a');
  const b = conn('b');
  fund(w, 'a', 2000);
  fund(w, 'b', 2000);
  await w.game.handle(a, { t: 'queue.join', d: { mode: 'public', tier_id: 'ludo-500-2-classic', game: 'ludo', stake: 500, players: 2 } });
  await w.game.handle(b, { t: 'queue.join', d: { mode: 'public', tier_id: 'ludo-500-2-classic', game: 'ludo', stake: 500, players: 2 } });
  const id = a.last('match.state').d.match_id;
  await w.game.flush();
  assert.equal(w.saved.get(id).status, 'live');
  const fresh = world();
  fresh.saved.set(id, w.saved.get(id));
  assert.equal(await fresh.game.boot(), 1);
  assert.equal(fresh.game.userMatch.get('a'), id);
  const a2 = conn('a');
  await fresh.game.handle(a2, { t: 'match.resume', d: { match_id: id, last_seq: 0 } });
  assert.equal(a2.last('match.state').d.status, 'live');
  void LiveMatch;
});
