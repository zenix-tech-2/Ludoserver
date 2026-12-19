import test from 'node:test';
import assert from 'node:assert/strict';
import * as L from '../src/engine/ludo.js';

test('start offsets match the app (BoardMap.team): 2 players are opposite, 3-4 follow seat order', () => {
  assert.deepEqual([0, 1].map((s) => L.startOffset(s, 2)), [39, 13]);
  assert.deepEqual([0, 1, 2, 3].map((s) => L.startOffset(s, 4)), [39, 0, 13, 26]);
  assert.deepEqual([0, 1, 2].map((s) => L.startOffset(s, 3)), [39, 0, 13]);
});

test('safe squares are start squares and the stars 8 steps after them', () => {
  const safe = [...Array(52).keys()].filter(L.isSafe);
  assert.deepEqual(safe, [0, 8, 13, 21, 26, 34, 39, 47]);
  assert.equal(L.isSafe(-1), false);
  assert.equal(L.isSafe(52), false);
});

test('a pawn needs a six to leave base, then enters on its start square', () => {
  const s = L.create([0, 1], 4);
  L.roll(s, 5);
  assert.deepEqual(s.options, []);
  L.advance(s, false);
  assert.equal(s.current, 1);
  L.roll(s, 6);
  assert.deepEqual(s.options, [0, 1, 2, 3]);
  const r = L.move(s, 0);
  assert.equal(r.to, 1);
  assert.equal(r.again, true); // a six rolls again
  assert.equal(L.trackIndex(1, 2, 1), 13);
});

test('capture sends an opponent pawn back to base and grants an extra roll', () => {
  const s = L.create([0, 1], 4);
  s.pawns[0][0] = 3; // seat 0 index 41
  s.pawns[1][2] = 30; // seat 1 index (13+29)%52 = 42
  L.roll(s, 1);
  const r = L.move(s, 0);
  assert.equal(r.captured, 1);
  assert.equal(r.again, true);
  assert.equal(s.pawns[1][2], 0);
  assert.equal(s.captures[0], 1);
});

test('no capture on a safe star square', () => {
  const s = L.create([0, 1], 4);
  s.pawns[0][0] = 8; // moves to p=9 -> index 47 (safe)
  s.pawns[1][0] = 35; // seat 1 index (13+34)%52 = 47
  L.roll(s, 1);
  const r = L.move(s, 0);
  assert.equal(r.captured, 0);
  assert.equal(s.pawns[1][0], 35);
});

test('no capture inside the home column', () => {
  const s = L.create([0, 1], 4);
  s.pawns[0][0] = 51;
  s.pawns[1][0] = 52;
  L.roll(s, 2);
  assert.equal(L.move(s, 0).captured, 0);
});

test('exact roll is required to reach home; overshoot is illegal', () => {
  const s = L.create([0, 1], 4);
  s.pawns[0][1] = 55;
  L.roll(s, 3);
  assert.deepEqual(s.options, []);
  L.advance(s, false);
  L.advance(s, false); // back to seat 0
  L.roll(s, 2);
  assert.deepEqual(s.options, [1]);
  const r = L.move(s, 1);
  assert.equal(r.to, L.HOME);
  assert.equal(r.again, true);
});

test('three sixes in a row forfeit the turn', () => {
  const s = L.create([0, 1], 4);
  s.pawns[0][0] = 10;
  L.roll(s, 6);
  L.move(s, 0);
  L.advance(s, true);
  L.roll(s, 6);
  L.move(s, 0);
  L.advance(s, true);
  const third = L.roll(s, 6);
  assert.equal(third.tripleSix, true);
  assert.deepEqual(s.options, []);
});

test('moving an illegal pawn or moving before rolling is rejected', () => {
  const s = L.create([0, 1], 4);
  assert.throws(() => L.move(s, 0), { code: 'not_rolled' });
  L.roll(s, 3);
  assert.throws(() => L.move(s, 0), { code: 'illegal_move' });
  assert.throws(() => L.roll(s, 4), { code: 'already_rolled' });
});

test('goal of N pawns home ends the game', () => {
  const s = L.create([0, 1], 2);
  s.pawns[0] = [57, 56, 0, 0];
  L.roll(s, 1);
  const r = L.move(s, 1);
  assert.equal(r.win, true);
  assert.equal(r.again, false);
});

test('eliminating a seat keeps turn order and clears its pawns', () => {
  const s = L.create([0, 1, 2], 4);
  s.pawns[1] = [5, 6, 0, 0];
  L.eliminate(s, 1);
  assert.deepEqual(s.seats, [0, 2]);
  assert.deepEqual(s.pawns[1], [0, 0, 0, 0]);
  L.advance(s, false);
  assert.equal(s.current, 2);
  L.advance(s, false);
  assert.equal(s.current, 0);
});

test('auto-play prefers finishing, then entering, then the furthest pawn', () => {
  const s = L.create([0, 1], 4);
  s.pawns[0] = [0, 20, 55, 3];
  L.roll(s, 2);
  assert.equal(L.autoPick(s), 2);
  const t = L.create([0, 1], 4);
  t.pawns[0] = [0, 20, 0, 3];
  L.roll(t, 6);
  assert.equal(L.autoPick(t), 0); // entering a pawn beats advancing one
  const u = L.create([0, 1], 4);
  u.pawns[0] = [0, 20, 0, 3];
  L.roll(u, 2);
  assert.equal(L.autoPick(u), 1); // otherwise the furthest pawn
});
