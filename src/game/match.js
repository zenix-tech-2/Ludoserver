// One live match (or lobby). Server-authoritative: players send intentions, this class validates them
// against the rule engine, advances the game and broadcasts a full snapshot (`match.state`) every time.
// All time and randomness come from `deps`, so the whole thing is deterministic under test.

import * as Ludo from '../engine/ludo.js';
import * as Checkers from '../engine/checkers.js';
import { ApiError, nowIso } from '../util.js';
import { settlement } from '../wallet/ledger.js';

export const MODES = {
  classic: { goal: 4, turnS: 30 },
  quick: { goal: 2, turnS: 15 }, // matches the app: "quick" = 2 pawns home, 15 s turns
  timed: { goal: 4, turnS: 15 }, // ASSUMPTION: the app does not define "timed"; confirm with the owner
};
export const MAX_TIMEOUTS = 3;
/** Physical seats the app expects (BoardMap.seats): two-player Ludo sits opposite, never 0 and 1. Fixed when the match starts. */
export const LUDO_SEATS = { 2: [0, 2], 3: [0, 1, 2], 4: [0, 1, 2, 3] };
const CHAT_GAP_MS = 3000;
const CHAT_MAX_ID = 7;
const ROLL_SHOW_MS = 1400; // pause so players can see a roll that has no legal move
const AUTO_MOVE_MS = 1100;

export class LiveMatch {
  /**
   * @param {{id:string, game:'ludo'|'checkers', stake:number, maxPlayers:number, goal:number, turnMs:number,
   *          mode:string, feePercent:number, rules?:object, code?:string}} opts
   * @param {object} deps { now, setTimer, clearTimer, rng, hooks }
   */
  constructor(opts, deps) {
    Object.assign(this, { stake: 0, mode: 'classic', rules: {}, ...opts });
    this.deps = deps;
    this.status = 'lobby'; // lobby | live | over
    this.seats = [];
    this.seq = 0;
    this.engine = null;
    this.deadline = 0;
    this.timer = null;
    this.auto = false;
    this.drawFrom = null;
    this.watchers = new Set();
    this.overFrame = null;
    this.startedAt = null;
    this.chatAt = new Map();
    this.createdAt = deps.now();
  }

  get checkers() {
    return this.game === 'checkers';
  }
  seatAt(n) {
    return this.seats.find((s) => s.seat === n) ?? null;
  }
  seatOf(userId) {
    return this.seats.find((s) => s.userId === userId) ?? null;
  }
  get current() {
    return this.engine?.current ?? 0;
  }

  // ---------------------------------------------------------------- lobby
  addPlayer({ userId, name, avatar, host = false, bot = false }) {
    if (this.status !== 'lobby') throw new ApiError('room_closed', 409);
    if (this.seatOf(userId)) return this.seatOf(userId);
    if (this.seats.length >= this.maxPlayers) throw new ApiError('room_full', 409);
    const seat = { seat: this.seats.length, userId, name, avatar: String(avatar ?? '0'), host, ready: host || bot, bot, timeouts: 0, out: false, conns: new Set() };
    this.seats.push(seat);
    if (this.seats.length === 1) seat.host = true;
    this.touch();
    return seat;
  }

  removePlayer(userId) {
    if (this.status !== 'lobby') return false;
    const i = this.seats.findIndex((s) => s.userId === userId);
    if (i < 0) return false;
    this.seats.splice(i, 1);
    this.seats.forEach((s, k) => (s.seat = k));
    if (this.seats.length && !this.seats.some((s) => s.host)) {
      this.seats[0].host = true;
      this.seats[0].ready = true;
    }
    this.touch();
    return true;
  }

  setReady(userId, ready) {
    const s = this.seatOf(userId);
    if (!s || this.status !== 'lobby' || s.host) return;
    s.ready = typeof ready === 'boolean' ? ready : !s.ready;
    this.touch();
  }

  /** Host starts a lobby, or the matchmaker starts a freshly paired match. */
  async start(userId = null) {
    if (this.status !== 'lobby') throw new ApiError('room_closed', 409);
    if (userId !== null && !this.seatOf(userId)?.host) throw new ApiError('not_host', 403);
    if (this.seats.length < 2 || (this.checkers && this.seats.length !== 2)) throw new ApiError('not_enough_players', 409);
    if (!this.seats.every((s) => s.ready)) throw new ApiError('not_ready', 409);
    if (!this.checkers) this.seats.forEach((st, i) => (st.seat = LUDO_SEATS[this.seats.length][i]));
    this.status = 'starting'; // blocks double starts while stakes are held
    try {
      await this.deps.hooks.begin?.(this);
    } catch (e) {
      this.status = 'lobby';
      throw e;
    }
    this.status = 'live';
    this.startedAt = this.deps.now();
    if (this.checkers) {
      this.engine = Checkers.create(this.deps.rng.pick(2));
    } else {
      this.engine = Ludo.create(this.seats.map((s) => s.seat), this.goal);
      this.engine.current = this.engine.seats[this.deps.rng.pick(this.engine.seats.length)];
    }
    this.beginTurn();
  }

  // ---------------------------------------------------------------- connections
  attach(conn) {
    const seat = this.seatOf(conn.userId);
    if (seat) seat.conns.add(conn);
    else this.watchers.add(conn);
    if (this.status === 'over') this.send(conn, this.overFor(conn.userId));
    else this.touch(); // everyone, including the new connection, gets a fresh snapshot
  }

  detach(conn) {
    const seat = this.seatOf(conn.userId);
    const removed = seat ? seat.conns.delete(conn) : this.watchers.delete(conn);
    if (removed && this.status !== 'over') this.touch();
  }

  /** Send the newest snapshot (or the final result) to one connection. */
  resume(conn) {
    this.send(conn, this.seatOf(conn.userId) ? this.statusFrame() : this.overFrame ?? this.stateFrame(this.seq, true));
  }

  statusFrame() {
    if (this.overFrame) return this.overFrame;
    return this.stateFrame(this.seq);
  }

  // ---------------------------------------------------------------- player intentions
  roll(userId) {
    const s = this.requireTurn(userId);
    if (this.checkers) throw new ApiError('illegal_move');
    if (this.engine.dice !== null) throw new ApiError('illegal_move');
    void s;
    this.doRoll();
  }

  movePawn(userId, d) {
    const s = this.requireTurn(userId);
    if (this.checkers || this.engine.dice === null) throw new ApiError('illegal_move');
    const pawn = Number.isInteger(d?.piece) ? d.piece : -1;
    this.doMove(pawn, s);
  }

  moveDisc(userId, d) {
    this.requireTurn(userId);
    if (!this.checkers) throw new ApiError('illegal_move');
    this.drawFrom = null;
    this.playDisc({ from: d?.from, path: d?.path }, false);
  }

  resign(userId) {
    const s = this.seatOf(userId);
    if (!s || this.status !== 'live' || s.out) throw new ApiError('illegal_move');
    this.forfeit(s.seat, 'resigned');
  }

  drawOffer(userId) {
    const s = this.seatOf(userId);
    if (!this.checkers || this.status !== 'live' || !s) throw new ApiError('not_available');
    if (this.drawFrom !== null) return;
    this.drawFrom = s.seat;
    const other = this.seatAt(1 - s.seat);
    for (const c of other.conns) this.send(c, { t: 'match.event', d: { type: 'draw.offer', seat: s.seat }, seq: this.seq });
  }

  drawRespond(userId, accept) {
    const s = this.seatOf(userId);
    if (!this.checkers || this.status !== 'live' || !s || this.drawFrom === null || this.drawFrom === s.seat) return;
    this.drawFrom = null;
    if (accept) this.finish(this.seats.map((x) => ({ seat: x.seat, result: 'draw' })), 'agreement');
  }

  chat(userId, kind, d) {
    const s = this.seatOf(userId);
    const now = this.deps.now();
    const key = kind === 'chat.quick' ? 'phrase_id' : 'emoji_id';
    const id = d?.[key];
    if (!Number.isInteger(id) || id < 0 || id > CHAT_MAX_ID) throw new ApiError('illegal_move');
    if (!s && kind !== 'chat.react') throw new ApiError('illegal_move');
    if (now - (this.chatAt.get(userId) ?? 0) < CHAT_GAP_MS) return; // rate limit applies only to valid messages
    this.chatAt.set(userId, now);
    this.broadcastRaw({ t: 'match.event', d: { type: 'chat', seat: s ? s.seat : -1, [key]: id }, seq: this.seq });
  }

  // ---------------------------------------------------------------- turn engine
  requireTurn(userId) {
    const s = this.seatOf(userId);
    if (this.status === 'over') throw new ApiError('match_over');
    if (this.status !== 'live' || !s || s.out || s.seat !== this.current) throw new ApiError('not_your_turn');
    return s;
  }

  later(ms, fn) {
    this.clearTimer();
    this.timer = this.deps.setTimer(() => {
      this.timer = null;
      if (this.status === 'live') fn();
    }, Math.max(0, ms));
  }
  clearTimer() {
    if (this.timer) this.deps.clearTimer(this.timer);
    this.timer = null;
  }

  beginTurn() {
    this.auto = false;
    this.deadline = this.deps.now() + this.turnMs;
    this.broadcast();
    if (this.seatAt(this.current)?.bot) return this.botTurn();
    this.later(this.turnMs, () => (this.checkers ? this.onDiscTimeout() : this.onRollTimeout()));
  }

  /** Practice robots: act after a human-looking pause. Robots never time out. */
  botTurn() {
    if (this.checkers) {
      this.later(1050, () => this.playDisc(Checkers.robotMove(this.engine.discs, this.engine.moves, this.rules.difficulty ?? 1, this.deps.rng), true));
    } else {
      this.later(760, () => this.doRoll());
    }
  }

  doRoll() {
    const r = Ludo.roll(this.engine, this.deps.rng.die());
    this.broadcast();
    if (!r.options.length) this.later(ROLL_SHOW_MS, () => this.pass(r.die === 6 && !r.tripleSix));
    else if (this.auto || this.seatAt(this.current).bot) this.later(AUTO_MOVE_MS, () => this.doMove(Ludo.autoPick(this.engine), this.seatAt(this.current)));
    else this.later(Math.max(this.deadline - this.deps.now(), 1600), () => this.onMoveTimeout());
  }

  doMove(pawn, s) {
    let r;
    try {
      r = Ludo.move(this.engine, pawn);
    } catch (e) {
      throw new ApiError(e.code ?? 'illegal_move');
    }
    if (!this.auto && !s.bot) s.timeouts = 0;
    if (r.win) {
      this.broadcast();
      this.finishWinner(s.seat, 'home');
      return;
    }
    this.pass(r.again);
  }

  pass(again) {
    const s = this.seatAt(this.current);
    if (!this.auto && s) s.timeouts = 0;
    Ludo.advance(this.engine, again);
    this.beginTurn();
  }

  onRollTimeout() {
    const s = this.seatAt(this.current);
    this.auto = true;
    if (++s.timeouts >= MAX_TIMEOUTS) return this.forfeit(s.seat, 'timeout');
    this.doRoll();
  }

  onMoveTimeout() {
    const s = this.seatAt(this.current);
    this.auto = true;
    if (++s.timeouts >= MAX_TIMEOUTS) return this.forfeit(s.seat, 'timeout');
    this.doMove(Ludo.autoPick(this.engine), s);
  }

  playDisc(request, auto) {
    const s = this.seatAt(this.current);
    let res;
    try {
      res = Checkers.play(this.engine, request);
    } catch (e) {
      throw new ApiError(e.code ?? 'illegal_move');
    }
    if (!auto) s.timeouts = 0;
    if (res.over) {
      this.broadcast();
      const o = res.over;
      if (o.result === 'draw') this.finish(this.seats.map((x) => ({ seat: x.seat, result: 'draw' })), o.reason);
      else this.finishWinner(o.winner, o.reason);
      return;
    }
    this.beginTurn();
  }

  onDiscTimeout() {
    const s = this.seatAt(this.current);
    if (++s.timeouts >= MAX_TIMEOUTS) return this.forfeit(s.seat, 'timeout');
    this.playDisc(Checkers.autoPick(this.engine, this.deps.rng), true);
  }

  botResume() {
    const e = this.engine;
    if (this.checkers || e.dice === null) return this.botTurn();
    if (!e.options.length) return this.later(ROLL_SHOW_MS, () => this.pass(e.dice === 6 && e.sixes !== 3));
    this.later(AUTO_MOVE_MS, () => this.doMove(Ludo.autoPick(e), this.seatAt(this.current)));
  }

  /** Called after a restart: act on whatever the clock says. */
  onDeadline() {
    if (this.checkers) return this.onDiscTimeout();
    const e = this.engine;
    if (e.dice === null) return this.onRollTimeout();
    if (!e.options.length) return this.pass(e.dice === 6 && e.sixes !== 3);
    return this.onMoveTimeout();
  }

  // ---------------------------------------------------------------- ending
  forfeit(seatNo, reason) {
    const s = this.seatAt(seatNo);
    if (!s || s.out || this.status !== 'live') return;
    s.out = true;
    if (this.checkers) {
      this.finishWinner(1 - seatNo, reason);
      return;
    }
    const wasCurrent = this.current === seatNo;
    const left = Ludo.eliminate(this.engine, seatNo);
    if (left.length === 1) {
      this.broadcast();
      this.finishWinner(left[0], reason);
      return;
    }
    if (wasCurrent) this.beginTurn();
    else this.broadcast();
  }

  finishWinner(winner, reason) {
    this.finish(this.seats.map((s) => ({ seat: s.seat, result: s.seat === winner ? 'win' : 'loss' })), reason);
  }

  finish(rows, reason) {
    if (this.status === 'over') return;
    this.status = 'over';
    this.clearTimer();
    const st = settlement(rows, this.stake, this.feePercent);
    const result = st.rows.map((r) => ({ seat: r.seat, user_id: this.seatAt(r.seat).userId, result: r.result, payout: r.payout }));
    this.settlement = st;
    this.overFrame = {
      t: 'match.over',
      d: { match_id: this.id, reason, result, stake: this.stake, pot: st.q.pot, fee: st.q.fee },
      seq: ++this.seq,
    };
    for (const c of this.allConns()) this.send(c, this.overFor(c.userId));
    this.deps.hooks.event?.(this, this.overFrame);
    this.deps.hooks.finish?.(this, st, reason);
  }

  // ---------------------------------------------------------------- output
  snapshot(pub = false) {
    const e = this.engine;
    const live = this.status === 'live' || this.status === 'over';
    const ludoTurn = !this.checkers && e;
    const seats = this.seats.map((s) => ({
      seat: s.seat,
      ...(pub ? {} : { user_id: s.userId }),
      name: s.name,
      avatar: s.avatar,
      connected: s.conns.size > 0,
      timeouts: s.timeouts,
      pieces: ludoTurn ? [...e.pawns[s.seat]] : [],
      home: ludoTurn ? e.pawns[s.seat].filter((p) => p === Ludo.HOME).length : 0,
      captured: !e ? 0 : this.checkers ? Checkers.captured(e, s.seat) : e.captures[s.seat],
      ready: s.ready,
      host: s.host,
    }));
    const q = this.stake > 0 ? { stake: this.stake, pot: this.stake * this.seats.length } : {};
    const base = {
      match_id: this.status === 'lobby' || this.status === 'starting' ? this.roomId ?? this.id : this.id,
      game: this.game,
      status: this.status === 'starting' ? 'lobby' : this.status === 'over' ? 'finished' : this.status,
      seq: this.seq,
      server_time: nowIso(this.deps.now()),
      stake: this.stake > 0 ? this.stake : null,
      pot: q.pot ?? null,
      prize: this.stake > 0 ? this.stake * this.seats.length - Math.floor((this.stake * this.seats.length * this.feePercent) / 100) : null,
      pieces_to_win: this.goal,
      seats,
      spectators: this.watchers.size,
      no_progress: this.checkers && e ? e.noProgress : 0,
      turn: { seat: 0, phase: 'roll', dice: null, sixes: 0, deadline: '', must_capture: false },
      pieces: [],
      legal: [],
    };
    if (!live || !e) return base;
    base.turn = {
      seat: e.current,
      phase: this.checkers || e.dice !== null ? 'move' : 'roll',
      dice: this.checkers ? null : e.dice,
      sixes: this.checkers ? 0 : e.sixes,
      deadline: nowIso(this.deadline),
      must_capture: this.checkers ? e.moves.some((m) => m.captures.length > 0) : false,
    };
    if (this.checkers) {
      base.pieces = e.discs;
      base.legal = e.moves;
    } else {
      base.legal = e.dice !== null ? e.options : [];
    }
    if (pub) base.legal = [];
    return base;
  }

  /** The final frame as one connection should see it: `payout` is that player's own winnings. */
  overFor(userId) {
    const mine = this.overFrame.d.result.find((r) => r.user_id === userId);
    return { ...this.overFrame, d: { ...this.overFrame.d, payout: mine?.payout ?? 0 } };
  }

  send(conn, frame) {
    try {
      conn.send(frame);
    } catch {
      /* a dead socket is cleaned up by its own close handler */
    }
  }
  allConns() {
    const out = [...this.watchers];
    for (const s of this.seats) out.push(...s.conns);
    return out;
  }
  broadcastRaw(frame) {
    for (const c of this.allConns()) this.send(c, frame);
  }
  /** A lobby is announced as room.update (match_id = room id); everything after the start is match.state. */
  stateFrame(seq, pub = false) {
    return { t: this.status === 'lobby' || this.status === 'starting' ? 'room.update' : 'match.state', d: this.snapshot(pub), seq };
  }
  broadcast() {
    const frame = this.stateFrame(++this.seq);
    const pubFrame = this.watchers.size ? this.stateFrame(frame.seq, true) : null;
    for (const s of this.seats) for (const c of s.conns) this.send(c, frame);
    for (const c of this.watchers) this.send(c, pubFrame);
    this.deps.hooks.event?.(this, frame);
    this.deps.hooks.persist?.(this);
  }
  /** Lobby/connection changes: bump the sequence and send a fresh snapshot. */
  touch() {
    if (this.status !== 'over') this.broadcast();
  }

  // ---------------------------------------------------------------- persistence
  /** True when only robots remain connected-capable (used to clean up abandoned practice games). */
  get practice() {
    return this.seats.some((s) => s.bot);
  }

  serialize() {
    return {
      id: this.id,
      game: this.game,
      stake: this.stake,
      maxPlayers: this.maxPlayers,
      goal: this.goal,
      turnMs: this.turnMs,
      mode: this.mode,
      feePercent: this.feePercent,
      rules: this.rules,
      code: this.code ?? null,
      roomId: this.roomId ?? null,
      offerStart: !!this.offerStart,
      status: this.status === 'starting' ? 'lobby' : this.status,
      seq: this.seq,
      deadline: this.deadline,
      auto: this.auto,
      startedAt: this.startedAt,
      seats: this.seats.map((s) => ({ seat: s.seat, userId: s.userId, name: s.name, avatar: s.avatar, host: s.host, ready: s.ready, bot: !!s.bot, timeouts: s.timeouts, out: s.out })),
      engine: this.engine,
    };
  }

  static restore(j, deps) {
    const m = new LiveMatch(
      { id: j.id, game: j.game, stake: j.stake, maxPlayers: j.maxPlayers, goal: j.goal, turnMs: j.turnMs, mode: j.mode, feePercent: j.feePercent, rules: j.rules, code: j.code },
      deps,
    );
    m.status = j.status;
    m.roomId = j.roomId ?? undefined;
    m.offerStart = !!j.offerStart;
    m.seq = j.seq;
    m.deadline = j.deadline;
    m.auto = !!j.auto;
    m.startedAt = j.startedAt;
    m.engine = j.engine;
    m.seats = j.seats.map((s) => ({ ...s, conns: new Set() }));
    if (m.status === 'live') {
      // Give everyone a grace period to reconnect after a restart before the clock acts for them.
      const wait = Math.max(j.deadline - deps.now(), 8000);
      m.deadline = deps.now() + wait;
      if (m.seatAt(m.current)?.bot) m.botResume();
      else m.later(wait, () => m.onDeadline());
    }
    return m;
  }
}
