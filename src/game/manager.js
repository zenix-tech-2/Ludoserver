// Owns every live match in this process: queues, rooms, spectators, persistence and settlement.
// The WebSocket layer only forwards frames to `handle`, so everything here is testable without sockets.
import { LiveMatch, MODES } from './match.js';
import { ApiError, uuid, secureRng, clampInt } from '../util.js';
import { expandTiers } from '../wallet/tiers.js';

const CODE_CHARS = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
const GAMES = new Set(['ludo', 'checkers']);
const FRAME_TYPES = new Set(['ludo.roll', 'ludo.move', 'checkers.move', 'match.resign', 'match.draw.offer', 'match.draw.respond', 'chat.quick', 'chat.react']);

export function createGame({ repo, cfg, now = Date.now, setTimer = setTimeout, clearTimer = clearTimeout, rng = secureRng, log = console }) {
  const matches = new Map(); // id -> LiveMatch
  const userMatch = new Map(); // userId -> match id (lobby or live)
  const queues = new Map(); // key -> [{conn, user}]
  const saveTimers = new Map();
  const chains = new Map(); // per-match ordered DB writes
  let configCache = { at: 0, value: null };

  const config = async () => {
    if (!configCache.value || now() - configCache.at > 30000) configCache = { at: now(), value: await repo.configAll(), };
    return configCache.value;
  };
  const chain = (id, fn) => {
    const next = (chains.get(id) ?? Promise.resolve()).then(fn).catch((e) => log.error('db write failed', id, e.message));
    chains.set(id, next);
    return next;
  };
  const humans = (m) => m.seats.filter((s) => !s.bot);
  const retry = async (fn, tries = 8) => {
    for (let i = 0; ; i++) {
      try {
        return await fn();
      } catch (e) {
        if (i >= tries) throw e;
        await new Promise((r) => setTimer(r, Math.min(30000, 500 * 2 ** i)));
      }
    }
  };

  // ---------------------------------------------------------------- hooks given to every LiveMatch
  const hooks = {
    persist(m) {
      if (saveTimers.has(m.id)) return;
      saveTimers.set(m.id, setTimer(() => {
        saveTimers.delete(m.id);
        if (m.status !== 'over') chain(m.id, () => repo.matchSave(m.serialize(), m.practice));
      }, 300));
    },
    event(m, frame) {
      if (m.practice || (frame.t !== 'match.state' && frame.t !== 'match.over')) return;
      chain(m.id, () => repo.matchEvent(m.id, frame.seq, frame));
    },
    async begin(m) {
      const ids = humans(m).map((s) => s.userId);
      if (m.stake > 0 && !m.practice) await repo.holdStakes(m.id, ids, m.stake);
      await chain(m.id, () => repo.matchSave(m.serialize(), m.practice));
      if (!m.practice) await repo.matchPlayers(m.id, humans(m).map((s) => ({ userId: s.userId, seat: s.seat })));
    },
    finish(m, st, reason) {
      for (const s of humans(m)) if (userMatch.get(s.userId) === m.id) userMatch.delete(s.userId);
      const rows = st.rows.map((r) => ({ userId: m.seatAt(r.seat).userId, result: r.result, payout: r.payout, bot: !!m.seatAt(r.seat).bot }));
      void (async () => {
        try {
          if (!m.practice && m.stake > 0) await retry(() => repo.settleStakes(m.id, st.kind, rows.filter((r) => !r.bot), st.q.fee));
          await retry(() => repo.matchFinish(m.id, m.overFrame, m.practice ? [] : rows.filter((r) => !r.bot)));
          if (!m.practice) {
            for (const r of rows) {
              await repo.notify({ playerId: r.userId, type: 'match_result', title: r.result === 'win' ? 'You won' : r.result === 'draw' ? 'Draw' : 'You lost', body: r.payout ? `+${r.payout} FCFA` : null, data: { match_id: m.id, reason } }).catch(() => {});
            }
          }
        } catch (e) {
          log.error('FINISH FAILED - needs manual reconciliation', m.id, e.message);
        }
        setTimer(() => matches.delete(m.id), 60000);
      })();
    },
  };
  const deps = { now, setTimer, clearTimer, rng, hooks };

  // ---------------------------------------------------------------- helpers
  async function loadUser(conn) {
    if (conn.user) return conn.user;
    const p = await repo.profileGet(conn.userId);
    conn.user = { id: conn.userId, name: p?.username || 'Player', avatar: p?.avatar_id ?? '0', selfExcluded: !!(p?.self_excluded && (!p.self_excluded_until || new Date(p.self_excluded_until) > new Date(now()))) };
    return conn.user;
  }
  const newMatch = (o) => {
    const mode = MODES[o.mode] ? o.mode : 'classic';
    const goal = clampInt(o.rules?.pieces_to_win, 1, 4, MODES[mode].goal);
    const m = new LiveMatch({ id: uuid(), game: o.game, stake: o.stake, maxPlayers: o.maxPlayers, goal, turnMs: MODES[mode].turnS * 1000, mode, feePercent: cfg.feePercent, rules: o.rules ?? {} }, deps);
    matches.set(m.id, m);
    return m;
  };
  const seatInfo = (m) => m.seats.map((s) => ({ seat: s.seat, user_id: s.userId, name: s.name, avatar: s.avatar }));
  async function assertCanPlayForMoney(user, stake) {
    if (stake <= 0) return;
    if (!cfg.paidPlayEnabled) throw new ApiError('disabled', 503);
    if (user.selfExcluded) throw new ApiError('self_excluded', 403);
    const w = await repo.walletGet(user.id);
    if (!w || w.balance - w.locked < stake) throw new ApiError('insufficient_balance', 402);
  }

  // ---------------------------------------------------------------- catalogue helpers (REST uses these too)
  async function findTier(tierId) {
    const c = await config();
    for (const g of GAMES) {
      const t = expandTiers(c.stake_tiers?.[g], g, cfg.feePercent).find((x) => x.tier_id === tierId);
      if (t) return { ...t, game: g };
    }
    return null;
  }
  const tierIdOf = (m) => (m.stake > 0 ? `${m.game}-${m.stake}-${m.maxPlayers}-${m.mode}` : null);
  const roomShape = (m) => ({ room_id: m.roomId, code: m.code, tier_id: tierIdOf(m) ?? 'free', game: m.game, stake: m.stake, max_players: m.maxPlayers });
  const userConns = new Map(); // userId -> Set(conn): who is online right now
  const online = (id) => (userConns.get(id)?.size ?? 0) > 0;
  const assertFunds = async (userId, stake) => assertCanPlayForMoney(await loadUser({ userId }), stake);
  const roomMatch = (conn, d) => {
    const id = String(d?.room_id ?? '');
    const m = [...matches.values()].find((x) => (x.roomId === id || x.id === id) && x.seatOf(conn.userId));
    if (!m) throw new ApiError('room_not_found', 404);
    return m;
  };

  // ---------------------------------------------------------------- queue
  function queueLeave(conn) {
    for (const [key, list] of queues) {
      const i = list.findIndex((e) => e.conn === conn);
      if (i >= 0) {
        list.splice(i, 1);
        if (!list.length) queues.delete(key);
        else statusAll(key);
      }
    }
  }
  /** Leave a lobby (room.leave, or the socket closing while only a lobby is open). */
  function leaveLobby(conn, m) {
    if (!m || m.status !== 'lobby') return;
    m.detach(conn);
    m.removePlayer(conn.userId);
    if (userMatch.get(conn.userId) === m.id) userMatch.delete(conn.userId);
    if (conn.match === m) conn.match = null;
    if (!humans(m).length) {
      matches.delete(m.id);
      chain(m.id, () => repo.abandonMatch(m.id));
      if (m.roomId) repo.roomSet(m.roomId, 'closed').catch(() => {});
    }
  }
  function statusAll(key) {
    const list = queues.get(key) ?? [];
    const [, , players] = key.split('|');
    for (const e of list) e.conn.send({ t: 'queue.status', d: { players: Number(players), waiting: list.length, seats: list.map((x) => ({ avatar: x.user.avatar })), eta_s: Math.max(5, (Number(players) - list.length) * 15) }, seq: 0 });
  }

  async function queueJoin(conn, d) {
    const user = await loadUser(conn);
    const t0 = now();
    conn.joins = (conn.joins ?? []).filter((t) => t0 - t < 60000); // 6 joins per minute per connection
    if (conn.joins.length >= 6) throw new ApiError('rate_limit', 429);
    conn.joins.push(t0);
    const mode = String(d?.mode ?? '');
    const game = String(d?.game ?? '');
    if (!GAMES.has(game)) throw new ApiError('invalid_request', 400);
    const stake = Number.isInteger(d?.stake) && d.stake >= 0 ? d.stake : -1;
    if (stake < 0) throw new ApiError('invalid_request', 400);
    const players = game === 'checkers' ? 2 : clampInt(d?.players, 2, 4, 2);
    if (mode === 'tournament') throw new ApiError('unavailable', 503); // brackets are not built yet; registration only
    if (mode === 'private') return joinPrivate(conn, user, d);
    if (!['public', 'free'].includes(mode)) throw new ApiError('invalid_request', 400);
    const existing = userMatch.get(user.id);
    if (existing) {
      const old = matches.get(existing);
      if (old?.practice && old.status !== 'over') await abandon(old);
      else if (old && old.status !== 'over') throw new ApiError('match_in_progress', 409);
    }
    if (mode === 'free' || stake === 0) return startPractice(conn, user, game, players, d);

    const tier = await findTier(String(d?.tier_id ?? ''));
    if (!tier || tier.game !== game || tier.stake !== stake || tier.players !== players) throw new ApiError('invalid_request', 400);
    await assertCanPlayForMoney(user, stake);
    queueLeave(conn);
    const key = `${game}|${stake}|${players}|${tier.mode}`;
    const list = queues.get(key) ?? [];
    const dup = list.findIndex((e) => e.user.id === user.id); // the same account on a second socket replaces the first
    if (dup >= 0) list.splice(dup, 1);
    list.push({ conn, user });
    queues.set(key, list);
    statusAll(key);
    await tryMatch(key, game, stake, players, tier.mode);
  }

  function joinPrivate(conn, user, d) {
    const id = String(d?.room_id ?? '');
    const m = [...matches.values()].find((x) => x.roomId === id && x.status === 'lobby' && x.seatOf(user.id));
    if (!m) throw new ApiError('room_not_found', 404);
    conn.match = m;
    m.attach(conn);
  }

  async function tryMatch(key, game, stake, players, mode) {
    const list = queues.get(key);
    if (!list || list.length < players) return;
    const group = list.splice(0, players);
    if (!list.length) queues.delete(key);
    const m = newMatch({ game, stake, maxPlayers: players, mode });
    for (const e of group) {
      m.addPlayer({ userId: e.user.id, name: e.user.name, avatar: e.user.avatar, host: m.seats.length === 0 });
      userMatch.set(e.user.id, m.id);
      e.conn.match = m;
    }
    for (const s of m.seats) s.ready = true;
    try {
      await m.start();
    } catch (e) {
      // Put everyone back except the player who could not pay, and tell them.
      matches.delete(m.id);
      const bad = e.extra?.player_id;
      for (const s of m.seats) userMatch.delete(s.userId);
      for (const entry of group) {
        entry.conn.match = null;
        if (entry.user.id === bad || !(e instanceof ApiError)) entry.conn.send({ t: 'error', d: { code: e.code ?? 'internal' }, seq: 0 });
        else (queues.get(key) ?? queues.set(key, []).get(key)).unshift(entry);
      }
      if (!(e instanceof ApiError)) log.error('match start failed', e);
      statusAll(key);
      return tryMatch(key, game, stake, players, mode);
    }
    const pot = stake * players;
    const prize = pot - Math.floor((pot * cfg.feePercent) / 100);
    for (const e of group) {
      if (userMatch.get(e.user.id) !== m.id) continue;
      e.conn.send({ t: 'match.found', d: { match_id: m.id, game, mode, players, seats: seatInfo(m), stake, pot, prize, countdown_s: 0 }, seq: 0 });
      m.attach(e.conn);
    }
  }

  async function startPractice(conn, user, game, players, d) {
    queueLeave(conn);
    const m = newMatch({ game, stake: 0, maxPlayers: game === 'checkers' ? 2 : players, mode: 'classic', rules: { difficulty: clampInt(d?.difficulty, 0, 2, 1), pieces_to_win: clampInt(d?.pieces_to_win, 1, 4, 4) } });
    m.addPlayer({ userId: user.id, name: user.name, avatar: user.avatar, host: true });
    for (let i = 1; i < m.maxPlayers; i++) m.addPlayer({ userId: `bot:${i}`, name: `Robot ${i}`, avatar: String((i * 2) % 12), bot: true });
    userMatch.set(user.id, m.id);
    conn.match = m;
    m.attach(conn);
    await m.start();
  }

  async function abandon(m) {
    m.clearTimer();
    m.status = 'over';
    for (const s of humans(m)) if (userMatch.get(s.userId) === m.id) userMatch.delete(s.userId);
    matches.delete(m.id);
    await chain(m.id, () => repo.abandonMatch(m.id));
  }

  // ---------------------------------------------------------------- rooms (REST creates and joins; the socket runs the lobby)
  async function createRoom(userId, o) {
    const game = String(o?.game ?? '');
    if (!GAMES.has(game)) throw new ApiError('invalid_request', 400);
    const stake = Number.isInteger(o?.stake) && o.stake >= 0 ? o.stake : -1;
    if (stake < 0) throw new ApiError('invalid_request', 400);
    const maxPlayers = game === 'checkers' ? 2 : clampInt(o?.max_players, 2, 4, 2);
    const user = await loadUser({ userId });
    if (userMatch.has(userId)) throw new ApiError('match_in_progress', 409);
    let mode = 'classic';
    if (stake > 0) {
      const tier = await findTier(String(o?.tier_id ?? ''));
      if (!tier || tier.game !== game || tier.stake !== stake || tier.players !== maxPlayers) throw new ApiError('invalid_request', 400);
      mode = tier.mode;
    }
    await assertCanPlayForMoney(user, stake);
    const m = newMatch({ game, stake, maxPlayers, mode, rules: game === 'ludo' ? { pieces_to_win: clampInt(o?.rules?.pieces_to_win, 1, 4, MODES[mode].goal) } : {} });
    m.addPlayer({ userId, name: user.name, avatar: user.avatar, host: true });
    let code;
    let roomId = null;
    for (let i = 0; i < 6 && !roomId; i++) {
      code = Array.from({ length: 6 }, () => CODE_CHARS[rng.pick(CODE_CHARS.length)]).join('');
      await chain(m.id, () => repo.matchSave(m.serialize(), false));
      roomId = await repo.roomCreate({ code, matchId: m.id, hostId: userId });
    }
    if (!roomId) {
      matches.delete(m.id);
      throw new ApiError('try_again', 503);
    }
    m.code = code;
    m.roomId = roomId;
    userMatch.set(userId, m.id);
    attachOnline(userId, m);
    return roomShape(m);
  }

  async function joinRoom(userId, code) {
    const room = await repo.roomByCode(String(code ?? '').toUpperCase());
    const m = room && matches.get(room.match_id);
    if (!room || !m || room.status !== 'open' || m.status !== 'lobby') throw new ApiError('room_not_found', 404);
    const user = await loadUser({ userId });
    const existing = userMatch.get(userId);
    if (existing && existing !== m.id) throw new ApiError('match_in_progress', 409);
    await assertCanPlayForMoney(user, m.stake);
    m.addPlayer({ userId, name: user.name, avatar: user.avatar });
    userMatch.set(userId, m.id);
    attachOnline(userId, m);
    return roomShape(m);
  }

  /** A player who is already connected when the lobby or match is created gets attached without reconnecting. */
  function attachOnline(userId, m) {
    for (const c of userConns.get(userId) ?? []) {
      c.match = m;
      m.attach(c);
    }
  }

  // ---------------------------------------------------------------- one-on-one offers (challenges and rematches)
  async function startOffer(o) {
    const tier = await findTier(o.tier_id);
    if (!tier) throw new ApiError('invalid_request', 400);
    const [a, b] = [await loadUser({ userId: o.sender }), await loadUser({ userId: o.recipient })];
    for (const u of [a, b]) {
      if (userMatch.has(u.id)) throw new ApiError('match_in_progress', 409);
      await assertCanPlayForMoney(u, tier.stake);
    }
    const m = newMatch({ game: tier.game, stake: tier.stake, maxPlayers: 2, mode: tier.mode });
    m.addPlayer({ userId: a.id, name: a.name, avatar: a.avatar, host: true });
    m.addPlayer({ userId: b.id, name: b.name, avatar: b.avatar });
    for (const s of m.seats) s.ready = true;
    m.offerStart = true; // starts as soon as both players are connected
    await chain(m.id, () => repo.matchSave(m.serialize(), false));
    userMatch.set(a.id, m.id);
    userMatch.set(b.id, m.id);
    for (const id of [a.id, b.id]) {
      await repo.notify({ playerId: id, type: 'match', title: 'Match ready', body: null, data: { match_id: m.id } }).catch(() => {});
      attachOnline(id, m);
    }
    await maybeStartOffer(m);
    return m.id;
  }
  async function maybeStartOffer(m) {
    if (!m.offerStart || m.status !== 'lobby' || !m.seats.every((s) => s.conns.size > 0)) return;
    m.offerStart = false;
    try {
      await m.start();
    } catch (e) {
      m.offerStart = false;
      for (const s of m.seats) for (const c of s.conns) c.send({ t: 'error', d: { code: e.code ?? 'internal' }, seq: 0 });
    }
  }

  async function finishedMatch(id) {
    const m = matches.get(id);
    if (m?.status === 'over') return { players: humans(m).map((s) => s.userId), tier_id: tierIdOf(m) };
    const row = await repo.matchParticipants(id);
    if (!row?.players?.length || !(row.stake > 0)) return null;
    return { players: row.players, tier_id: `${row.game}-${row.stake}-${row.players.length}-${row.mode ?? 'classic'}` };
  }

  // ---------------------------------------------------------------- socket events
  async function onConnect(conn) {
    (userConns.get(conn.userId) ?? userConns.set(conn.userId, new Set()).get(conn.userId)).add(conn);
    const id = userMatch.get(conn.userId);
    const m = id && matches.get(id);
    if (m && m.status === 'lobby') {
      conn.match = m;
      m.attach(conn); // a room lobby: the app sends nothing on open, so attach for them
      await maybeStartOffer(m);
    }
  }

  async function resume(conn, d) {
    const id = String(d?.match_id ?? '');
    const m = matches.get(id) ?? [...matches.values()].find((x) => x.roomId === id);
    if (m) {
      if (m.seatOf(conn.userId)) {
        if (conn.match && conn.match !== m) conn.match.detach(conn);
        conn.match = m;
        m.attach(conn);
        return;
      }
      throw new ApiError('match_not_found', 404);
    }
    const done = await repo.matchFinal(id);
    if (done?.final_frame) return conn.send(done.final_frame);
    throw new ApiError('match_not_found', 404);
  }

  async function spectate(conn, d) {
    const m = matches.get(String(d?.match_id ?? ''));
    if (!m || m.status !== 'live' || m.practice || m.seatOf(conn.userId)) throw new ApiError('match_not_found', 404);
    conn.match = m;
    conn.spectating = true;
    m.attach(conn);
  }

  async function handle(conn, frame) {
    const t = String(frame?.t ?? '');
    const d = frame?.d && typeof frame.d === 'object' ? frame.d : {};
    try {
      if (t === 'ping') return conn.send({ t: 'pong', d: {}, seq: 0 });
      if (t === 'queue.join') return await queueJoin(conn, d);
      if (t === 'queue.leave') return queueLeave(conn);
      if (t === 'match.resume') return await resume(conn, d);
      if (t === 'spectate.join') return await spectate(conn, d);
      if (t === 'spectate.leave') {
        conn.match?.detach(conn);
        conn.match = null;
        conn.spectating = false;
        return;
      }
      if (t === 'room.leave') return leaveLobby(conn, roomMatch(conn, d));
      if (t === 'room.ready') return roomMatch(conn, d).setReady(conn.userId, typeof d.ready === 'boolean' ? d.ready : undefined);
      if (t === 'room.kick') {
        const m = roomMatch(conn, d);
        if (!m.seatOf(conn.userId)?.host) throw new ApiError('not_host', 403);
        const target = m.seats.find((s) => s.seat === d.seat);
        if (!target || target.userId === conn.userId || m.status !== 'lobby') throw new ApiError('illegal_move', 400);
        const gone = [...target.conns];
        m.removePlayer(target.userId);
        if (userMatch.get(target.userId) === m.id) userMatch.delete(target.userId);
        for (const c of gone) {
          c.match = null;
          c.send(m.stateFrame(m.seq)); // they see a lobby they are no longer in
        }
        return;
      }
      if (t === 'room.start') {
        const m = roomMatch(conn, d);
        await m.start(conn.userId);
        if (m.roomId) await repo.roomSet(m.roomId, 'started');
        return;
      }
      const m = conn.match ?? matches.get(userMatch.get(conn.userId));
      if (!FRAME_TYPES.has(t)) throw new ApiError('unknown_frame', 400);
      if (!m) throw new ApiError('match_not_found', 404);
      if (conn.spectating && t !== 'chat.react') throw new ApiError('illegal_move', 400);
      switch (t) {
        case 'ludo.roll': return m.roll(conn.userId);
        case 'ludo.move': return m.movePawn(conn.userId, d);
        case 'checkers.move': return m.moveDisc(conn.userId, d);
        case 'match.resign': return m.resign(conn.userId);
        case 'match.draw.offer': return m.drawOffer(conn.userId);
        case 'match.draw.respond': return m.drawRespond(conn.userId, d.accept === true);
        default: return m.chat(conn.userId, t, d);
      }
    } catch (e) {
      if (e instanceof ApiError) return conn.send({ t: 'error', d: { code: e.code }, seq: 0 });
      log.error('frame failed', t, e);
      conn.send({ t: 'error', d: { code: 'internal' }, seq: 0 });
    }
  }

  function onClose(conn) {
    // A live match keeps running and the player may resume; queues and lobbies are left automatically.
    userConns.get(conn.userId)?.delete(conn);
    queueLeave(conn);
    const m = conn.match;
    if (m?.status === 'lobby' && !conn.spectating && !(m.seatOf(conn.userId)?.conns.size > 1) && !m.roomId) leaveLobby(conn, m);
    else m?.detach(conn);
  }

  /** Close every socket of a player (or one device) after a revocation. */
  function dropSockets({ playerId, deviceRowId }) {
    for (const c of [...(userConns.get(playerId) ?? [])]) if (!deviceRowId || c.deviceRowId === deviceRowId) c.close?.(4401, 'revoked');
  }

  // ---------------------------------------------------------------- lifecycle
  async function boot() {
    for (const row of await repo.liveMatches()) {
      try {
        const m = LiveMatch.restore(row.state, deps);
        matches.set(m.id, m);
        for (const s of humans(m)) if (!s.out) userMatch.set(s.userId, m.id);
      } catch (e) {
        log.error('could not restore match', row.id, e.message);
      }
    }
    return matches.size;
  }

  /** Housekeeping: drop lobbies nobody started within two hours. */
  async function sweep() {
    for (const m of [...matches.values()]) {
      if (m.status === 'lobby' && now() - m.createdAt > 2 * 3600 * 1000) await abandon(m);
    }
  }

  /** Save every live match right now (called on SIGTERM before Render stops the instance). */
  async function flush() {
    for (const h of saveTimers.values()) clearTimer(h);
    saveTimers.clear();
    await Promise.all([...matches.values()].filter((m) => m.status !== 'over').map((m) => chain(m.id, () => repo.matchSave(m.serialize(), m.practice))));
    await Promise.all([...chains.values()]);
  }

  return { queueJoin, queueLeave, createRoom, joinRoom, handle, onConnect, onClose, boot, flush, sweep, matches, userMatch, queues, config, findTier, assertFunds, finishedMatch, startOffer, online, dropSockets };
}
