import { Router } from 'express';

import { pool } from '../db/pool.js';

export const healthRouter = Router();

/** How long the database check may take before the API reports itself unhealthy. */
const DB_CHECK_TIMEOUT_MS = 3000;

/**
 * Liveness + readiness: 200 `{ ok: true }` only when the database answers `SELECT 1` within a few seconds, 503 otherwise
 * (an exhausted pool or an unreachable database makes the API useless, so a container healthcheck should see it).
 */
healthRouter.get('/', async (_req, res) => {
  let timer: NodeJS.Timeout | undefined;
  try {
    await Promise.race([
      pool.query('SELECT 1'),
      new Promise((_, reject) => {
        timer = setTimeout(() => reject(new Error('database check timed out')), DB_CHECK_TIMEOUT_MS);
      })
    ]);
    res.json({ ok: true, db: 'ok' });
  } catch (e) {
    res.status(503).json({ ok: false, db: 'unavailable', error: (e as Error)?.message === 'database check timed out' ? 'timeout' : 'error' });
  } finally {
    if (timer) clearTimeout(timer);
  }
});
