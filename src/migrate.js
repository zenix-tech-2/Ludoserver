// Applies db/schema.sql (idempotent). Usage: DATABASE_URL=... npm run migrate
import { readFile } from 'node:fs/promises';
import { loadConfig } from './config.js';
import { createPool } from './db.js';

const cfg = loadConfig();
if (!cfg.databaseUrl) throw new Error('DATABASE_URL is required');
const pool = createPool(cfg);
const sql = await readFile(new URL('../db/schema.sql', import.meta.url), 'utf8');
await pool.query(sql);
console.log('schema applied');
await pool.end();
