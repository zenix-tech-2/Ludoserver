// Authoritative Ludo rules. Mirrors the app's BoardMap + practice referee so server and client agree.
//
// Pawn progress: 0 = in base, 1..51 = shared track, 52..56 = own home column, 57 = home.
// Track squares are 0..51. Each seat enters at a start offset; the client rotates the whole board
// so the local player is always drawn at the bottom, which does not change any of this arithmetic.

export const HOME = 57;
export const TRACK = 52;

export class RuleError extends Error {
  constructor(code) {
    super(code);
    this.code = code;
  }
}

/** Start square of a seat. Must match BoardMap.team(): in a 2-player game seat 1 sits opposite seat 0. */
export const startOffset = (seat, count) => (count === 2 ? (seat === 0 ? 39 : 13) : (39 + 13 * seat) % 52);
/** Start squares and the star squares 8 steps after them are safe: no captures there. */
export const isSafe = (index) => index >= 0 && index <= 51 && (index % 13 === 0 || index % 13 === 8);
export const trackIndex = (seat, count, p) => {
  if (!(p >= 1 && p <= 51)) throw new RuleError('bad_progress');
  return (startOffset(seat, count) + p - 1) % TRACK;
};

/** @param {number[]} seats seat numbers, e.g. [0,1] @param {number} goal pawns needed home to win (1..4) */
export function create(seats, goal) {
  if (seats.length < 2 || seats.length > 4) throw new RuleError('bad_players');
  const pawns = {};
  const captures = {};
  for (const s of seats) {
    pawns[s] = [0, 0, 0, 0];
    captures[s] = 0;
  }
  return {
    game: 'ludo',
    count: seats.length,
    goal: Math.min(4, Math.max(1, goal | 0)),
    seats: [...seats], // seats still in the game
    pawns,
    captures,
    current: seats[0],
    sixes: 0,
    dice: null,
    options: [],
  };
}

export function legalPawns(state, dice) {
  const out = [];
  state.pawns[state.current].forEach((p, i) => {
    if (p === 0 ? dice === 6 : p + dice <= HOME) out.push(i);
  });
  return out;
}

/** Record a die roll for the current seat. Three sixes in a row forfeit the turn (no legal moves). */
export function roll(state, die) {
  if (state.dice !== null) throw new RuleError('already_rolled');
  if (!Number.isInteger(die) || die < 1 || die > 6) throw new RuleError('bad_die');
  state.dice = die;
  state.sixes = die === 6 ? state.sixes + 1 : 0;
  state.options = state.sixes === 3 ? [] : legalPawns(state, die);
  return { die, options: state.options, tripleSix: state.sixes === 3 };
}

/** Move one pawn by the rolled value. Returns what happened; the caller decides whether to pass the turn. */
export function move(state, pawn) {
  if (state.dice === null) throw new RuleError('not_rolled');
  if (!state.options.includes(pawn)) throw new RuleError('illegal_move');
  const seat = state.current;
  const dice = state.dice;
  const mine = state.pawns[seat];
  const from = mine[pawn];
  const to = from === 0 ? 1 : from + dice;
  mine[pawn] = to;
  let captured = 0;
  if (to <= 51) {
    const index = trackIndex(seat, state.count, to);
    if (!isSafe(index)) {
      for (const other of state.seats) {
        if (other === seat) continue;
        const theirs = state.pawns[other];
        for (let k = 0; k < 4; k++) {
          if (theirs[k] >= 1 && theirs[k] <= 51 && trackIndex(other, state.count, theirs[k]) === index) {
            theirs[k] = 0;
            captured++;
          }
        }
      }
    }
  }
  state.captures[seat] += captured;
  const home = mine.filter((p) => p === HOME).length;
  const win = home >= state.goal;
  // Extra roll after a six, a capture or a pawn reaching home (unless the game just ended).
  const again = !win && (to === HOME || dice === 6 || captured > 0);
  state.options = [];
  return { pawn, from, to, captured, home, win, again };
}

const nextSeat = (state) => state.seats[(state.seats.indexOf(state.current) + 1) % state.seats.length];

/** End the current roll/move cycle. `again` keeps the same seat (extra roll). */
export function advance(state, again) {
  state.dice = null;
  state.options = [];
  if (!again) {
    state.sixes = 0;
    state.current = nextSeat(state);
  }
}

/** Remove a seat (forfeit). Returns the remaining seats. */
export function eliminate(state, seat) {
  if (!state.seats.includes(seat)) return state.seats;
  const wasCurrent = state.current === seat;
  const next = wasCurrent ? nextSeat(state) : state.current;
  state.seats = state.seats.filter((s) => s !== seat);
  state.pawns[seat] = [0, 0, 0, 0];
  if (wasCurrent) {
    state.current = next;
    state.dice = null;
    state.options = [];
    state.sixes = 0;
  }
  return state.seats;
}

/** Deterministic auto-play used when a player times out: finish a pawn, else enter, else the furthest pawn. */
export function autoPick(state) {
  const dice = state.dice;
  const mine = state.pawns[state.current];
  let best = state.options[0];
  let bestScore = -1;
  for (const i of state.options) {
    const p = mine[i];
    const score = p + dice === HOME ? 150 : p === 0 ? 60 : p;
    if (score > bestScore) {
      best = i;
      bestScore = score;
    }
  }
  return best;
}
