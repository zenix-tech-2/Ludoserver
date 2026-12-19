import test from 'node:test';
import assert from 'node:assert/strict';
import { LiveMatch } from '../src/game/match.js';

function makeDeps({ dice = [], picks = [] } = {}) {
  let t = 1_800_000_000_000;
  const timers = new Set();
  const log = { events: [], finished: [], begun: [], persisted: 0 };
  const deps = {
    now: () => t,
    setTimer: (fn, ms) => {
      const h = { at: t + ms, fn };
      timers.add(h);
      return h;
    },
    clearTimer: (h) => timers.delete(h),
    rng: { die: () => (dice.length ? dice.shift() : 3), pick: (n) => (picks.length ? picks.shift() % n : 0) },
    hooks: {
      begin: async (m) => void log.begun.push(m.id),
      event: (m, f) => log.events.push(f),
      finish: (m, st, reason) => log.finished.push({ st, reason }),
      persist: () => void log.persisted++,
    },
    log,
    advance(ms) {
      const end = t + ms;
      for (;;) {
        const next = [...timers].filter((h) => h.at <= end).sort((a, b) => a.at - b.at)[0];
        if (!next) break;
        t = Math.max(t, next.at);
        timers.delete(next);
        next.fn();
      }
      t = end;
    },
    pending: () => timers.size,
  };
  return deps;
}
const conn = (userId) => {
  const frames = [];
  return { id: `${userId}-${Math.random()}`, userId, frames, send: (f) => frames.push(f), last: (t) => [...frames].reverse().find((f) => f.t === t) };
};

async function lobby(deps, { game = 'ludo', n = 2, stake = 0, goal = 4 } = {}) {
  const m = new LiveMatch({ id: 'm1', game, stake, maxPlayers: n, goal, turnMs: 30000, mode: 'classic', feePercent: 10 }, deps);
  const conns = [];
  for (let i = 0; i < n; i++) {
    m.addPlayer({ userId: `u${i}`, name: `P${i}`, avatar: String(i), host: i === 0 });
    const c = conn(`u${i}`);
    conns.push(c);
    m.attach(c);
    if (i > 0) m.setReady(`u${i}`);
  }
  await m.start('u0');
  return { m, conns };
}

test('lobby rules: host-only start, readiness, capacity, snapshot shape', async () => {
  const deps = makeDeps();
  const m = new LiveMatch({ id: 'm1', game: 'ludo', stake: 0, maxPlayers: 2, goal: 4, turnMs: 30000, mode: 'classic', feePercent: 10 }, deps);
  m.addPlayer({ userId: 'a', name: 'A', avatar: '1', host: true });
  m.addPlayer({ userId: 'b', name: 'B', avatar: '2' });
  assert.throws(() => m.addPlayer({ userId: 'c', name: 'C' }), { code: 'room_full' });
  await assert.rejects(m.start('b'), { code: 'not_host' });
  await assert.rejects(m.start('a'), { code: 'not_ready' });
  m.setReady('b');
  const c = conn('a');
  m.attach(c);
  const d = c.last('room.update').d;
  assert.equal(d.status, 'lobby');
  assert.equal(d.match_id, 'm1');
  assert.equal(d.seats.length, 2);
  assert.equal(d.seats[0].host, true);
  assert.equal(d.seats[1].ready, true);
  await m.start('a');
  const live = c.last('match.state').d;
  assert.equal(live.status, 'live');
  assert.equal(live.turn.phase, 'roll');
  assert.equal(live.seats[0].pieces.length, 4);
});

test('only the player whose turn it is may roll, and only legal pawns may move', async () => {
  const deps = makeDeps({ dice: [6, 6] });
  const { m } = await lobby(deps);
  assert.equal(m.current, 0);
  assert.throws(() => m.roll('u1'), { code: 'not_your_turn' });
  assert.throws(() => m.movePawn('u0', { piece: 0 }), { code: 'illegal_move' }); // not rolled yet
  m.roll('u0');
  assert.throws(() => m.roll('u0'), { code: 'illegal_move' }); // already rolled
  assert.equal(m.snapshot().turn.phase, 'move');
  assert.deepEqual(m.snapshot().legal, [0, 1, 2, 3]);
  m.movePawn('u0', { piece: 2 });
  assert.equal(m.snapshot().seats[0].pieces[2], 1);
  assert.equal(m.current, 0, 'a six gives another roll');
});

test('reaching the goal ends the game: winner paid prize, stakes settled, final frame sent to all', async () => {
  const deps = makeDeps({ dice: [1] });
  const { m, conns } = await lobby(deps, { stake: 500, goal: 1 });
  assert.deepEqual(deps.log.begun, ['m1'], 'stakes are held before play starts');
  m.engine.pawns[0] = [56, 0, 0, 0];
  m.roll('u0');
  m.movePawn('u0', { piece: 0 });
  assert.equal(m.status, 'over');
  const over = conns[1].last('match.over');
  assert.equal(over.d.reason, 'home');
  assert.deepEqual(over.d.result, [
    { seat: 0, user_id: 'u0', result: 'win', payout: 900 },
    { seat: 2, user_id: 'u1', result: 'loss', payout: 0 },
  ]);
  assert.equal(over.d.fee, 100);
  assert.equal(deps.log.finished[0].st.kind, 'settle');
  assert.throws(() => m.roll('u0'), { code: 'match_over' });
  assert.equal(deps.pending(), 0, 'no timers left running');
});

test('three consecutive timeouts forfeit the match', async () => {
  const deps = makeDeps({ dice: [2, 4, 1, 5, 3, 2, 4, 1, 3, 3, 2, 5, 1, 4, 2, 3] });
  const { m, conns } = await lobby(deps);
  let guard = 0;
  while (m.status === 'live' && guard++ < 40) {
    if (m.current === 2) {
      // The other player keeps playing normally.
      if (m.engine.dice === null) m.roll('u1');
      if (m.engine.options.length) m.movePawn('u1', { piece: m.engine.options[0] });
      else deps.advance(1500);
    } else {
      deps.advance(31000); // u0 never acts
    }
  }
  assert.equal(m.status, 'over');
  assert.equal(conns[0].last('match.over').d.reason, 'timeout');
  assert.equal(conns[0].last('match.over').d.result.find((r) => r.seat === 0).result, 'loss');
});

test('a player who acts resets their timeout count', async () => {
  const deps = makeDeps({ dice: [3, 3, 3, 3, 3, 3] });
  const { m } = await lobby(deps);
  deps.advance(30100); // u0 times out once: auto roll (3, no legal move), then pass
  deps.advance(2000);
  assert.equal(m.seats[0].timeouts, 1);
  assert.equal(m.current, 2);
  m.roll('u1');
  deps.advance(1500);
  assert.equal(m.current, 0);
});

test('3-player game continues after one player resigns; last player standing wins', async () => {
  const deps = makeDeps({ dice: [3, 3, 3, 3, 3] });
  const { m, conns } = await lobby(deps, { n: 3 });
  const before = m.current;
  const quitter = before === 0 ? 1 : 0; // resign someone who is NOT on turn
  m.resign(`u${quitter}`);
  assert.equal(m.status, 'live');
  assert.equal(m.current, before, 'turn is not disturbed');
  assert.equal(m.seats[quitter].out, true);
  const other = [0, 1, 2].find((s) => s !== before && s !== quitter);
  m.resign(`u${other}`);
  assert.equal(m.status, 'over');
  const rows = conns[before].last('match.over').d.result;
  assert.equal(rows.find((r) => r.seat === before).result, 'win');
});

test('resigning on your own turn hands the win to the opponent', async () => {
  const deps = makeDeps();
  const { m, conns } = await lobby(deps);
  m.resign('u0');
  assert.equal(conns[1].last('match.over').d.reason, 'resigned');
  assert.equal(conns[1].last('match.over').d.result[1].result, 'win');
});

test('checkers: legal move accepted, illegal rejected, draw by agreement releases stakes', async () => {
  const deps = makeDeps({ picks: [0] });
  const { m, conns } = await lobby(deps, { game: 'checkers', stake: 200 });
  assert.equal(m.current, 0);
  const snap = m.snapshot();
  assert.equal(snap.pieces.length, 24);
  assert.equal(snap.legal.length, 7);
  assert.throws(() => m.moveDisc('u1', snap.legal[0]), { code: 'not_your_turn' });
  assert.throws(() => m.moveDisc('u0', { from: [5, 0], path: [[2, 0]] }), { code: 'illegal_move' });
  m.moveDisc('u0', snap.legal[0]);
  assert.equal(m.current, 1);
  m.drawOffer('u1');
  assert.equal(conns[0].last('match.event').d.type, 'draw.offer');
  assert.equal(conns[1].frames.some((f) => f.t === 'match.event' && f.d.type === 'draw.offer'), false, 'offerer is not prompted');
  m.drawRespond('u0', true);
  assert.equal(m.status, 'over');
  assert.equal(deps.log.finished[0].st.kind, 'release');
  assert.deepEqual(conns[0].last('match.over').d.result.map((r) => r.result), ['draw', 'draw']);
});

test('checkers timeout plays a legal move for the idle player and forfeits after three', async () => {
  const deps = makeDeps({ picks: [0, 0, 0, 0, 0, 0, 0, 0, 0, 0] });
  const { m } = await lobby(deps, { game: 'checkers' });
  let guard = 0;
  while (m.status === 'live' && guard++ < 30) {
    if (m.current === 1) m.moveDisc('u1', m.snapshot().legal[0]);
    else deps.advance(30100);
  }
  assert.equal(m.status, 'over');
  assert.equal(m.overFrame.d.reason, 'timeout');
});

test('spectators get snapshots but cannot act; reconnecting players get the newest state', async () => {
  const deps = makeDeps({ dice: [6] });
  const { m, conns } = await lobby(deps);
  const spy = conn('watcher');
  m.attach(spy);
  assert.equal(spy.last('match.state').d.spectators, 1);
  assert.throws(() => m.roll('watcher'), { code: 'not_your_turn' });
  assert.throws(() => m.chat('watcher', 'chat.quick', { phrase_id: 1 }), { code: 'illegal_move' });
  m.chat('watcher', 'chat.react', { emoji_id: 3 });
  assert.equal(conns[0].last('match.event').d.type, 'chat');
  // u0 drops and comes back
  m.detach(conns[0]);
  assert.equal(m.snapshot().seats[0].connected, false);
  const again = conn('u0');
  m.attach(again);
  m.resume(again);
  assert.equal(again.last('match.state').d.seats[0].connected, true);
  assert.equal(again.last('match.state').seq, m.seq);
});

test('chat is rate limited and validated', async () => {
  const deps = makeDeps();
  const { m, conns } = await lobby(deps);
  m.chat('u0', 'chat.quick', { phrase_id: 2 });
  m.chat('u0', 'chat.quick', { phrase_id: 3 }); // within 1.5 s: dropped
  assert.equal(conns[1].frames.filter((f) => f.t === 'match.event' && f.d.type === 'chat').length, 1);
  deps.advance(2000);
  assert.throws(() => m.chat('u0', 'chat.quick', { phrase_id: 'x' }), { code: 'illegal_move' });
});

test('sequence numbers only ever increase for match.state frames', async () => {
  const deps = makeDeps({ dice: [6, 6, 2, 3, 3, 3, 3] });
  const { m, conns } = await lobby(deps);
  m.roll('u0');
  m.movePawn('u0', { piece: 0 });
  m.roll('u0');
  m.movePawn('u0', { piece: 0 });
  const seqs = conns[1].frames.filter((f) => f.t === 'match.state').map((f) => f.seq);
  assert.deepEqual(seqs, [...seqs].sort((a, b) => a - b));
  assert.equal(new Set(seqs).size, seqs.length);
});

test('a restarted server restores a live match and the clock resumes after a grace period', async () => {
  const deps = makeDeps({ dice: [2, 2, 2] });
  const { m } = await lobby(deps);
  m.engine.pawns[0][1] = 20;
  const saved = JSON.parse(JSON.stringify(m.serialize()));
  const deps2 = makeDeps({ dice: [2, 2, 2] });
  const r = LiveMatch.restore(saved, deps2);
  assert.equal(r.status, 'live');
  assert.equal(r.snapshot().seats[0].pieces[1], 20);
  assert.equal(r.seats.every((s) => s.conns.size === 0), true);
  assert.equal(deps2.pending(), 1, 'one timer is armed');
  deps2.advance(30100); // the remaining clock runs out (never sooner than 8 s after a restart)
  assert.equal(r.snapshot().turn.dice === 2 || r.current === 2, true);
  assert.equal(r.seatAt(saved.engine.current).timeouts, 1);
});

test('practice robots play their own turns and a human can finish a game against them', async () => {
  const deps = makeDeps({ dice: [3, 3, 3, 3, 3, 3, 3, 3], picks: [0, 0, 0] });
  const m = new LiveMatch({ id: 'p1', game: 'ludo', stake: 0, maxPlayers: 2, goal: 4, turnMs: 30000, mode: 'classic', feePercent: 10 }, deps);
  m.addPlayer({ userId: 'me', name: 'Me', avatar: '1', host: true });
  m.addPlayer({ userId: 'bot:1', name: 'Robot 1', avatar: '2', bot: true });
  const c = conn('me');
  m.attach(c);
  await m.start('me');
  assert.equal(m.practice, true);
  assert.equal(m.current, 0);
  m.roll('me'); // 3: no legal move, passes to the robot after the pause
  deps.advance(1500);
  assert.equal(m.current, 2);
  deps.advance(800); // robot rolls on its own (3, no move)
  deps.advance(1500);
  assert.equal(m.current, 0, 'turn comes back to the human');
  assert.equal(m.seats[1].timeouts, 0, 'robots never accrue timeouts');
});

test('checkers robot answers a human move on its own', async () => {
  const deps = makeDeps({ picks: [0] });
  const m = new LiveMatch({ id: 'p2', game: 'checkers', stake: 0, maxPlayers: 2, goal: 4, turnMs: 30000, mode: 'classic', feePercent: 10, rules: { difficulty: 2 } }, deps);
  m.addPlayer({ userId: 'me', name: 'Me', avatar: '1', host: true });
  m.addPlayer({ userId: 'bot:1', name: 'Robot', avatar: '2', bot: true });
  await m.start('me');
  assert.equal(m.current, 0);
  m.moveDisc('me', m.snapshot().legal[0]);
  assert.equal(m.current, 1);
  deps.advance(1100);
  assert.equal(m.current, 0);
  assert.ok(m.snapshot().legal.length > 0);
});
