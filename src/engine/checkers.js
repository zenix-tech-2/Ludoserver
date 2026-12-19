// Authoritative 8x8 English draughts. Mirrors the app's practice referee.
// Seat 0 starts at the bottom (rows 5-7) and moves up; seat 1 starts at the top (rows 0-2) and moves down.
// Captures are mandatory, multi-jumps are taken in full, a man that is crowned mid-jump stops there.

import { RuleError } from './ludo.js';

export const DRAW_AFTER = 40; // consecutive king moves without a capture

export function initialDiscs() {
  const discs = [];
  for (let r = 0; r <= 7; r++) {
    for (let c = 0; c <= 7; c++) {
      if ((r + c) % 2 === 1 && (r < 3 || r > 4)) discs.push({ id: `${r}:${c}`, seat: r > 4 ? 0 : 1, row: r, col: c, king: false });
    }
  }
  return discs;
}

const same = (a, b) => a[0] === b[0] && a[1] === b[1];
const inside = (p) => p[0] >= 0 && p[0] <= 7 && p[1] >= 0 && p[1] <= 7;
const at = (discs, sq) => discs.find((d) => d.row === sq[0] && d.col === sq[1]);

/** All legal moves for a seat: captures if any exist, otherwise simple steps. */
export function available(discs, seat) {
  const steps = [];
  const jumps = [];
  for (const piece of discs.filter((d) => d.seat === seat)) {
    const start = [piece.row, piece.col];
    const search = (pos, rest, path, taken) => {
      let found = false;
      const crowned = !piece.king && path.length > 0 && (pos[0] === 0 || pos[0] === 7);
      if (!crowned) {
        const dirs = piece.king ? [-1, 1] : [seat === 0 ? -1 : 1];
        for (const dr of dirs) {
          for (const dc of [-1, 1]) {
            const next = [pos[0] + dr, pos[1] + dc];
            if (!inside(next)) continue;
            const hit = at(rest, next);
            if (!hit) {
              if (path.length === 0) steps.push({ from: start, path: [next], captures: [] });
              continue;
            }
            const landing = [next[0] + dr, next[1] + dc];
            if (hit.seat !== seat && inside(landing) && !at(rest, landing)) {
              found = true;
              search(landing, rest.filter((d) => d !== hit), [...path, landing], [...taken, next]);
            }
          }
        }
      }
      if (!found && taken.length > 0) jumps.push({ from: start, path, captures: taken });
    };
    search(start, discs.filter((d) => d !== piece), [], []);
  }
  return jumps.length ? jumps : steps;
}

export function create(firstSeat = 0) {
  const discs = initialDiscs();
  return { game: 'checkers', discs, current: firstSeat, noProgress: 0, moves: available(discs, firstSeat), over: null };
}

function applyMove(discs, move) {
  const man = at(discs, move.from);
  const [row, col] = move.path[move.path.length - 1];
  const far = man.seat === 0 ? 0 : 7;
  return [
    ...discs.filter((d) => d !== man && !move.captures.some((c) => c[0] === d.row && c[1] === d.col)),
    { ...man, row, col, king: man.king || row === far },
  ];
}

/** Play a move requested by the current seat. The request must equal one of the legal moves. */
export function play(state, request) {
  if (state.over) throw new RuleError('match_over');
  const move = state.moves.find((m) => same(m.from, request?.from ?? []) && JSON.stringify(m.path) === JSON.stringify(request?.path));
  if (!move) throw new RuleError('illegal_move');
  const man = at(state.discs, move.from);
  state.noProgress = !man.king || move.captures.length ? 0 : state.noProgress + 1;
  state.discs = applyMove(state.discs, move);
  state.current = 1 - state.current;
  state.moves = available(state.discs, state.current);
  if (state.noProgress >= DRAW_AFTER) state.over = { result: 'draw', reason: 'board' };
  else if (!state.moves.length) state.over = { result: 'win', winner: 1 - state.current, reason: 'board' };
  return { move, over: state.over };
}

export const captured = (state, seat) => 12 - state.discs.filter((d) => d.seat !== seat).length;

/** Auto-play for a timed-out seat. */
export const autoPick = (state, rng) => state.moves[rng.pick(state.moves.length)];

const score = (position) =>
  position.reduce((sum, d) => {
    const value = d.king ? 175 : 100 + (d.seat === 1 ? d.row : 7 - d.row);
    return sum + (d.seat === 1 ? value : -value);
  }, 0);

/**
 * Robot move for the practice opponent (always seat 1). level 0 random, 1 greedy, 2 looks two replies ahead.
 * Same evaluation as the app's offline practice referee.
 */
export function robotMove(discs, moves, level, rng) {
  if (level === 0 || moves.length === 1) return moves[rng.pick(moves.length)];
  let best = moves[0];
  let bestScore = -Infinity;
  for (const m of moves) {
    const next = applyMove(discs, m);
    let v;
    if (level === 1) v = score(next);
    else {
      const replies = available(next, 0);
      v = replies.length
        ? Math.min(...replies.map((r) => {
            const after = applyMove(next, r);
            const mine = available(after, 1);
            return mine.length ? Math.max(...mine.map((x) => score(applyMove(after, x)))) : -10000;
          }))
        : 10000;
    }
    if (v > bestScore) {
      best = m;
      bestScore = v;
    }
  }
  return best;
}
