import pg from 'pg';

// bigint (int8) arrives as a string by default; amounts here are whole FCFA far below 2^53.
pg.types.setTypeParser(20, (v) => Number(v));
pg.types.setTypeParser(1700, (v) => Number(v)); // numeric (win_rate)

export function createPool(cfg) {
  const ssl = cfg.databaseSsl === 'off' ? false : { rejectUnauthorized: cfg.databaseSsl === 'verify' };
  const pool = new pg.Pool({
    connectionString: cfg.databaseUrl,
    max: cfg.dbPoolMax,
    ssl,
    idleTimeoutMillis: 30000,
    connectionTimeoutMillis: 8000,
    statement_timeout: 15000,
  });
  pool.on('error', (e) => console.error('pg pool error', e.message));
  return pool;
}

export async function tx(pool, fn) {
  const c = await pool.connect();
  try {
    await c.query('begin');
    const out = await fn(c);
    await c.query('commit');
    return out;
  } catch (e) {
    await c.query('rollback').catch(() => {});
    throw e;
  } finally {
    c.release();
  }
}
