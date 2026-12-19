// Runs against a REAL Postgres (use a staging database, never production):
//   DATABASE_URL=postgres://... RUN_DB_TESTS=1 npm run test:db
// It applies db/schema.sql, then exercises the money paths with real transactions and row locks.
// Test rows use phone numbers starting +99900 and are deleted at the end.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { randomUUID } from 'node:crypto';

const enabled = process.env.RUN_DB_TESTS === '1' && process.env.DATABASE_URL;
const t = enabled ? test : test.skip;

let pool;
let repo;
const made = [];

async function player(balance) {
  const phone = `+99900${String(Math.floor(Math.random() * 1e8)).padStart(8, '0')}`;
  const id = await repo.createPlayer({ phone, pinHash: 's1$x', recoveryHash: 's1$y', country: 'CM', dob: '1990-01-01' });
  made.push(id);
  await pool.query('update public.wallets set balance = $2 where player_id = $1', [id, balance]);
  return id;
}
const wallet = async (id) => (await pool.query('select balance, locked from public.wallets where player_id = $1', [id])).rows[0];
const newMatch = async () => {
  const id = randomUUID();
  await pool.query(`insert into core.matches (id, game, status, max_players) values ($1, 'ludo', 'live', 2)`, [id]);
  return id;
};

t('setup: schema applies twice without error', async () => {
  const { createPool } = await import('../src/db.js');
  const { createPgRepo } = await import('../src/store/pg.js');
  const { loadConfig } = await import('../src/config.js');
  pool = createPool(loadConfig({ DATABASE_URL: process.env.DATABASE_URL, DATABASE_SSL: process.env.DATABASE_SSL ?? 'require' }));
  repo = createPgRepo(pool);
  const sql = await readFile(new URL('../db/schema.sql', import.meta.url), 'utf8');
  await pool.query(sql);
  await pool.query(sql);
});

t('holds are all-or-nothing: if the second player cannot pay, the first is not charged', async () => {
  const a = await player(2000);
  const b = await player(100);
  const m = await newMatch();
  await assert.rejects(repo.holdStakes(m, [a, b], 500), { code: 'insufficient_balance' });
  assert.deepEqual(await wallet(a), { balance: 2000, locked: 0 });
  assert.equal((await pool.query('select count(*)::int n from core.stake_holds where match_id = $1', [m])).rows[0].n, 0);
});

t('a winner is paid, the loser pays, the fee is booked, and a repeated settlement changes nothing', async () => {
  const a = await player(2000);
  const b = await player(2000);
  const m = await newMatch();
  await repo.holdStakes(m, [a, b], 500);
  assert.deepEqual(await wallet(a), { balance: 2000, locked: 500 });
  const rows = [{ userId: a, payout: 900 }, { userId: b, payout: 0 }];
  await repo.settleStakes(m, 'settle', rows, 100);
  await repo.settleStakes(m, 'settle', rows, 100); // retry after a crash
  assert.deepEqual(await wallet(a), { balance: 2400, locked: 0 });
  assert.deepEqual(await wallet(b), { balance: 1500, locked: 0 });
  assert.equal((await pool.query('select fee from core.platform_ledger where match_id = $1', [m])).rows[0].fee, 100);
  assert.equal((await pool.query(`select count(*)::int n from core.ledger_entries where ref_id = $1`, [m])).rows[0].n, 3);
});

t('a draw releases both holds without moving money', async () => {
  const a = await player(1000);
  const b = await player(1000);
  const m = await newMatch();
  await repo.holdStakes(m, [a, b], 500);
  await repo.settleStakes(m, 'release', [{ userId: a, payout: 0 }, { userId: b, payout: 0 }], 0);
  assert.deepEqual(await wallet(a), { balance: 1000, locked: 0 });
});

t('concurrency: two matches racing for the same wallet cannot both be funded', async () => {
  const a = await player(600);
  const b = await player(5000);
  const c = await player(5000);
  const [m1, m2] = [await newMatch(), await newMatch()];
  const results = await Promise.allSettled([repo.holdStakes(m1, [a, b], 500), repo.holdStakes(m2, [a, c], 500)]);
  assert.equal(results.filter((r) => r.status === 'fulfilled').length, 1);
  assert.equal((await wallet(a)).locked, 500);
});

t('a deposit credits once even when the webhook is delivered twice, and verifies the phone only for the paying number', async () => {
  const a = await player(0);
  const phone = (await pool.query('select phone from core.players where id = $1', [a])).rows[0].phone;
  const d = await repo.depositCreate({ playerId: a, amount: 3000, fee: 0, country: 'CM', network: 'MTN', msisdn: phone, provider: 'test', key: randomUUID() });
  const [x, y] = await Promise.all([repo.depositSucceeded(d.id, phone), repo.depositSucceeded(d.id, phone)]);
  assert.deepEqual([x, y].sort(), [false, true]);
  assert.equal((await wallet(a)).balance, 3000);
  assert.ok((await pool.query('select phone_verified_at from core.players where id = $1', [a])).rows[0].phone_verified_at);
  const e = await player(0);
  const d2 = await repo.depositCreate({ playerId: e, amount: 1000, fee: 0, country: 'CM', network: 'MTN', msisdn: '+99900000001', provider: 'test', key: randomUUID() });
  await repo.depositSucceeded(d2.id, '+99900000001');
  assert.equal((await pool.query('select phone_verified_at from core.players where id = $1', [e])).rows[0].phone_verified_at, null, 'money from a different number does not verify this account');
});

t('the app role can read only its own rows (RLS and views)', async (ctx) => {
  const roles = (await pool.query(`select rolname from pg_roles where rolname = 'authenticated'`)).rows;
  if (!roles.length) return ctx.skip('not a Supabase database');
  const a = await player(1000);
  const b = await player(2000);
  const c = await pool.connect();
  try {
    await c.query('begin');
    await c.query('set local role authenticated');
    await c.query(`select set_config('request.jwt.claim.sub', $1, true)`, [a]);
    assert.equal((await c.query('select * from public.wallets')).rows.length, 1);
    assert.equal((await c.query('select * from public.wallets')).rows[0].balance, 1000);
    assert.equal((await c.query('select * from public.profiles')).rows.length, 1);
    await assert.rejects(c.query('select * from core.credentials'), /permission denied/);
    await assert.rejects(c.query('update public.wallets set balance = 999999'), /permission denied/);
    void b;
  } finally {
    await c.query('rollback');
    c.release();
  }
});

t('claims: several unverified holders may share a number; a verified payment displaces them and registers the destination', async () => {
  const phone = `+99901${String(Math.floor(Math.random() * 1e7)).padStart(7, '0')}`;
  const mk = async (claim) => {
    const id = await repo.createPlayer({ phone, pinHash: 's1$x', recoveryHash: 's1$y', country: 'CM', dob: '1990-01-01', claim });
    made.push(id);
    await repo.playerActivate(id);
    return id;
  };
  const owner = await mk(false);
  const claimant = await mk(true);
  await assert.rejects(repo.createPlayer({ phone, pinHash: 'x', recoveryHash: 'y', country: 'CM', dob: '1990-01-01' }), { code: 'phone_taken' });
  assert.equal((await repo.playersByPhone(phone)).length, 2);
  const d = await repo.depositCreate({ playerId: owner, amount: 2000, fee: 0, country: 'CM', network: 'MTN', msisdn: phone, provider: 'test', key: randomUUID() });
  assert.equal(await repo.depositSucceeded(d.id, phone, { delayHours: 24 }), true);
  const rows = await repo.playersByPhone(phone);
  assert.deepEqual(rows.map((r) => r.id), [owner], 'the unverified claimant was displaced');
  await assert.rejects(repo.createPlayer({ phone, pinHash: 'x', recoveryHash: 'y', country: 'CM', dob: '1990-01-01', claim: true }), { code: 'forbidden' });
  void claimant;
  const dests = await repo.destinationsList(owner);
  assert.equal(dests.length, 1);
  assert.match(dests[0].id, /^dest_/);
  const prof = await repo.profileGet(owner);
  assert.equal(prof.payout_destinations.length, 1);
  assert.equal(prof.phone, phone);
});

t('enrolment tickets, device challenges, idempotency keys and throttles are single-use and race-safe', async () => {
  const id = await player(0);
  const e = await repo.enrolmentCreate({ ticketHash: randomUUID(), kind: 'signup', playerId: id, device: { device_id: 'd' }, recoveryHash: 'h', expiresAt: new Date(Date.now() + 60000) });
  const takes = await Promise.all([repo.enrolmentTake(e.ticket_hash), repo.enrolmentTake(e.ticket_hash)]);
  assert.equal(takes.filter(Boolean).length, 1);
  const dev = randomUUID();
  const ch = await repo.challengeCreate({ kind: 'device', deviceId: dev, nonce: Buffer.alloc(32, 7), expiresAt: new Date(Date.now() + 30000) });
  const got = await Promise.all([repo.challengeTake(ch.id, 'device', dev), repo.challengeTake(ch.id, 'device', dev)]);
  assert.equal(got.filter(Boolean).length, 1);
  const states = await Promise.all([1, 2, 3].map(() => repo.idemBegin('p', 'op', randomUUID().slice(0, 8) + 'same', 'dg')));
  assert.ok(states.every((r) => r.state === 'new'), 'different keys do not collide');
  const k = randomUUID();
  const two = await Promise.all([repo.idemBegin('p', 'op', k, 'dg'), repo.idemBegin('p', 'op', k, 'dg')]);
  assert.deepEqual(two.map((r) => r.state).sort(), ['busy', 'new']);
  await repo.idemFinish('p', 'op', k, 200, { ok: true });
  assert.equal((await repo.idemBegin('p', 'op', k, 'dg')).state, 'replay');
  assert.equal((await repo.idemBegin('p', 'op', k, 'other')).state, 'conflict');
  const h = randomUUID();
  const fails = await Promise.all([1, 2, 3, 4, 5].map(() => repo.throttleFail(h, () => 0)));
  assert.deepEqual(fails.map((f) => f.failed).sort(), [1, 2, 3, 4, 5], 'concurrent failures are all counted');
  await repo.throttleClear(h);
});

t('cleanup', async () => {
  await pool.query(`delete from core.stake_holds where player_id = any($1::uuid[])`, [made]);
  await pool.query(`delete from core.ledger_entries where player_id = any($1::uuid[])`, [made]);
  await pool.query(`delete from core.destinations where player_id = any($1::uuid[])`, [made]);
  await pool.query(`delete from core.deposits where player_id = any($1::uuid[])`, [made]);
  await pool.query(`delete from core.matches where id in (select match_id from core.platform_ledger) or status = 'live' and max_players = 2 and created_at > now() - interval '10 minutes'`);
  await pool.query(`delete from core.players where id = any($1::uuid[])`, [made]);
  await pool.end();
});
