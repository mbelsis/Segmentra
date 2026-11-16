import pg from 'pg';

import { env } from '../lib/env.js';

const { Pool } = pg;

const envInt = (name: string, def: number, min: number) => {
  const n = Number(process.env[name]);
  return Number.isFinite(n) && n >= min ? Math.floor(n) : def;
};

/** Connections of the shared query pool (SEGMENTRA_DB_POOL_MAX, default 20). */
export const DB_POOL_MAX = envInt('SEGMENTRA_DB_POOL_MAX', 20, 1);
/**
 * Longest wait for a free pooled connection (SEGMENTRA_DB_CONNECTION_TIMEOUT_MS, default 30 s). Without a bound, a pool
 * that is exhausted (e.g. by a handler that holds a client while waiting for another one) hangs every request forever;
 * with it, the request fails with an error and the pool recovers.
 */
export const DB_CONNECTION_TIMEOUT_MS = envInt('SEGMENTRA_DB_CONNECTION_TIMEOUT_MS', 30_000, 100);

export const pool = new Pool({
  connectionString: env.DATABASE_URL,
  max: DB_POOL_MAX,
  connectionTimeoutMillis: DB_CONNECTION_TIMEOUT_MS
});

// An idle pooled connection that PostgreSQL drops (restart, failover, pg_terminate_backend) emits 'error' on the pool.
// Unhandled, that is an uncaught exception and the whole API exits. Log it: the pool replaces the connection.
pool.on('error', (e) => {
  // eslint-disable-next-line no-console
  console.error('[db] idle connection error (the pool will reconnect):', (e as any)?.code ?? '', e?.message ?? e);
});
