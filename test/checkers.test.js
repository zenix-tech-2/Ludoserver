import test from 'node:test';
import assert from 'node:assert/strict';
import * as C from '../src/engine/checkers.js';
import { secureRng } from '../src/util.js';

const disc = (seat, row, col, king = false) => ({ id: `${row}:${col}`, seat, row, col, king });
const stateWith = (discs, current = 0) => ({ game: 'checkers', discs, current, noProgress: 0, moves: C.available(discs, current), over: null });

test('initial position has 12 discs each and seat 0 has 7 opening moves', () => {
  const s = C.create(0);
  assert.equal(s.discs.filter((d) => d.seat === 0).length, 12);
  assert.equal(s.discs.filter((d) => d.seat === 1).length, 12);
  assert.equal(s.moves.length, 7);
  assert.ok(s.moves.every((m) => m.captures.length === 0));
});

test('captures are mandatory', () => {
  const s = stateWith([disc(0, 5, 2), disc(1, 4, 3), disc(1, 0, 1), disc(0, 7, 0)]);
  assert.equal(s.moves.length, 1);
  assert.deepEqual(s.moves[0].captures, [[4, 3]]);
  assert.deepEqual(s.moves[0].path, [[3, 4]]);
  assert.throws(() => C.play(s, { from: [5, 2], path: [[4, 1]] }), { code: 'illegal_move' });
});

test('multi-jump must be taken in full and removes every captured disc', () => {
  const s = stateWith([disc(0, 6, 1), disc(1, 5, 2), disc(1, 3, 4), disc(1, 0, 7)]);
  assert.equal(s.moves.length, 1);
  assert.deepEqual(s.moves[0].path, [[4, 3], [2, 5]]);
  C.play(s, s.moves[0]);
  assert.equal(s.discs.filter((d) => d.seat === 1).length, 1);
  assert.deepEqual(s.discs.find((d) => d.seat === 0), { id: '6:1', seat: 0, row: 2, col: 5, king: false });
});

test('a man reaching the far row is crowned and the jump stops there', () => {
  const s = stateWith([disc(0, 2, 1), disc(1, 1, 2), disc(1, 1, 4), disc(1, 7, 6)]);
  assert.deepEqual(s.moves[0].path, [[0, 3]]); // would be able to continue as a king, but must stop
  C.play(s, s.moves[0]);
  assert.equal(s.discs.find((d) => d.seat === 0).king, true);
});

test('a king moves and captures backwards', () => {
  const s = stateWith([disc(0, 3, 2, true), disc(1, 4, 3), disc(1, 0, 7)]);
  assert.deepEqual(s.moves[0].captures, [[4, 3]]);
});

test('the player with no moves loses', () => {
  // Seat 1 has a single man on the last row that can never move; seat 0 makes any move.
  const s = stateWith([disc(1, 7, 6), disc(0, 5, 0, true)], 0);
  assert.ok(s.moves.length > 0);
  const { over } = C.play(s, s.moves[0]);
  assert.deepEqual(over, { result: 'win', winner: 0, reason: 'board' });
  assert.throws(() => C.play(s, { from: [0, 0], path: [[1, 1]] }), { code: 'match_over' });
});

test('40 king moves without a capture is a draw', () => {
  const s = stateWith([disc(0, 7, 0, true), disc(1, 0, 7, true)], 0);
  s.noProgress = 39;
  C.play(s, s.moves[0]);
  assert.deepEqual(s.over, { result: 'draw', reason: 'board' });
});

test('capture counter and auto-pick work', () => {
  const s = C.create(0);
  assert.equal(C.captured(s, 0), 0);
  const m = C.autoPick(s, secureRng);
  assert.ok(s.moves.includes(m));
});
