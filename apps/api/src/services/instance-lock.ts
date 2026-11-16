import pg from 'pg';

import { env } from '../lib/env.js';

/**
 * "Primary instance" election and per-run ownership, on ONE dedicated PostgreSQL connection (never the shared pool).
 *
 * Only one API process is supported per database (single-instance topology). A second process started on the same
 * database by accident (rolling restart, `--scale`, a dev copy) must not break the first one:
 *
 *  - The primary holds a session advisory lock. Only the primary runs restart recovery (interrupted deployments,
 *    expiries, sessions, secret sweep) and the interval jobs. A process that does not get the lock serves requests,
 *    logs a loud warning and retries periodically; it takes over (recovery + jobs) when the holder dies, because
 *    PostgreSQL releases a dead session's locks.
 *  - Every deployment run takes an "owner" advisory lock for its id on the same connection while it executes. Recovery
 *    and the stale-host timeout leave alone runs whose owner lock is held by another live session, so a second process
 *    never fails the first one's running deployments.
 */

const PRIMARY_KEY = 'segmentra-primary-instance';
const ownerKey = (kind: string, id: string) => `segmentra-owner:${kind}:${id}`;

const envInt = (name: string, def: number, min: number) => {
  const n = Number(process.env[name]);
  return Number.isFinite(n) && n >= min ? Math.floor(n) : def;
};

/** How often a non-primary process retries to become primary. */
const RETRY_MS = envInt('SEGMENTRA_INSTANCE_LOCK_RETRY_MS', 30_000, 1000);
/** How soon a process that lost its connection tries to reconnect (it keeps its runs; see claimOwnership). */
const RECONNECT_MS = envInt('SEGMENTRA_INSTANCE_LOCK_RECONNECT_MS', 5_000, 500);

type Handlers = {
  /** Called when this process becomes primary AFTER startInstanceLock returned (takeover or regained lock). */
  onAcquired?: () => void | Promise<void>;
  /** Called when this process stops being primary (its connection was lost). */
  onLost?: () => void;
};

let client: pg.Client | null = null;
let primary = false;
let stopped = false;
let timer: NodeJS.Timeout | null = null;
let handlers: Handlers = {};
let warnedNotPrimary = false;
/** Owner keys this process wants to hold (re-taken after a reconnect). */
const wanted = new Set<string>();
/** Owner keys currently held on `client`. */
const held = new Set<string>();
let chain: Promise<unknown> = Promise.resolve();

/** Serialise everything that uses the client (connect, lock, unlock) so state never interleaves. */
function serial<T>(fn: () => Promise<T>): Promise<T> {
  const p = chain.then(fn, fn);
  chain = p.catch(() => undefined);
  return p;
}

export function isPrimaryInstance(): boolean {
  return primary;
}

function lost(c: pg.Client, why: unknown) {
  if (client !== c) return;
  client = null;
  held.clear();
  const wasPrimary = primary;
  primary = false;
  // eslint-disable-next-line no-console
  console.error(`[instance-lock] lost the instance-lock connection (${(why as any)?.message ?? why}).` +
    (wasPrimary ? ' This process is no longer the primary instance: background jobs are paused until it is again.' : ''));
  if (wasPrimary) {
    try { handlers.onLost?.(); } catch { /* ignore */ }
  }
  schedule(RECONNECT_MS);
}

function schedule(ms: number) {
  if (stopped) return;
  if (timer) clearTimeout(timer);
  timer = setTimeout(() => {
    timer = null;
    void attempt(true);
  }, ms);
  timer.unref?.();
}

async function connect(): Promise<pg.Client> {
  const c = new pg.Client({ connectionString: env.DATABASE_URL, connectionTimeoutMillis: 10_000, keepAlive: true });
  c.on('error', (e) => lost(c, e));
  c.on('end', () => lost(c, 'connection ended'));
  await c.connect();
  await c.query(`SET application_name = 'segmentra-instance-lock'`).catch(() => undefined);
  return c;
}

async function attempt(notify: boolean): Promise<boolean> {
  let becamePrimary = false;
  const result = await serial(async () => {
    if (stopped) return primary;
    try {
      if (!client) {
        client = await connect();
        // Runs of this process that were executing while the connection was gone: hold their owner locks again.
        for (const k of wanted) {
          const r = await client.query('SELECT pg_try_advisory_lock(hashtextextended($1, 0)) AS ok', [k]);
          if (r.rows[0]?.ok) held.add(k);
          // eslint-disable-next-line no-console
          else console.error(`[instance-lock] ${k} is now held by another process`);
        }
      }
      if (!primary) {
        const r = await client.query('SELECT pg_try_advisory_lock(hashtextextended($1, 0)) AS ok', [PRIMARY_KEY]);
        if (r.rows[0]?.ok) {
          primary = true;
          warnedNotPrimary = false;
          // eslint-disable-next-line no-console
          console.log('[instance-lock] this process is the primary instance (runs recovery and background jobs)');
          becamePrimary = true;
        } else {
          if (!warnedNotPrimary) {
            warnedNotPrimary = true;
            // eslint-disable-next-line no-console
            console.warn(
              '[instance-lock] WARNING: another Segmentra API process holds the primary lock on this database. Only ONE API ' +
                'instance per database is supported. This process serves requests but runs no recovery and no background ' +
                `jobs (expiry, scheduled deployments, session restore...). Retrying every ${Math.round(RETRY_MS / 1000)} s.`
            );
          }
          schedule(RETRY_MS);
        }
      }
    } catch (e) {
      // eslint-disable-next-line no-console
      console.error('[instance-lock] could not reach the database:', (e as Error)?.message ?? e);
      const c = client;
      client = null;
      held.clear();
      if (c) c.end().catch(() => undefined);
      schedule(primary ? RECONNECT_MS : RETRY_MS);
    }
    return primary;
  });
  // Outside the serialised section: the takeover tasks themselves use this connection (isOwnedElsewhere ...).
  if (notify && becamePrimary && primary) {
    try { await handlers.onAcquired?.(); } catch (e) {
      // eslint-disable-next-line no-console
      console.error('[instance-lock] takeover tasks failed:', e);
    }
  }
  return result;
}

/**
 * Try once to become the primary instance (returns the result) and keep retrying in the background when not.
 * `handlers.onAcquired` runs for every LATER acquisition (takeover), not for this first attempt.
 */
export async function startInstanceLock(h: Handlers = {}): Promise<boolean> {
  handlers = h;
  stopped = false;
  return attempt(false);
}

/** Hold the owner lock of a run (e.g. a deployment) while this process executes it. Best effort. */
export async function claimOwnership(kind: string, id: string): Promise<void> {
  const k = ownerKey(kind, id);
  wanted.add(k);
  await serial(async () => {
    if (!client || held.has(k)) return;
    try {
      const r = await client.query('SELECT pg_try_advisory_lock(hashtextextended($1, 0)) AS ok', [k]);
      if (r.rows[0]?.ok) held.add(k);
    } catch { /* the connection is gone; re-taken on reconnect */ }
  });
}

export async function releaseOwnership(kind: string, id: string): Promise<void> {
  const k = ownerKey(kind, id);
  wanted.delete(k);
  await serial(async () => {
    if (!client || !held.has(k)) return;
    held.delete(k);
    try {
      await client.query('SELECT pg_advisory_unlock(hashtextextended($1, 0))', [k]);
    } catch { /* gone with the connection anyway */ }
  });
}

/**
 * True when ANOTHER live process owns the run. Unknown (no connection) counts as owned elsewhere, so callers never
 * fail or clean up a run they cannot prove is orphaned.
 */
export async function isOwnedElsewhere(kind: string, id: string): Promise<boolean> {
  const k = ownerKey(kind, id);
  if (wanted.has(k)) return false;
  return serial(async () => {
    if (!client) return true;
    try {
      const r = await client.query('SELECT pg_try_advisory_lock(hashtextextended($1, 0)) AS ok', [k]);
      if (!r.rows[0]?.ok) return true;
      await client.query('SELECT pg_advisory_unlock(hashtextextended($1, 0))', [k]);
      return false;
    } catch {
      return true;
    }
  });
}

/** Release the primary lock and every owner lock (shutdown). */
export async function stopInstanceLock(): Promise<void> {
  stopped = true;
  if (timer) clearTimeout(timer);
  timer = null;
  await serial(async () => {
    const c = client;
    client = null;
    primary = false;
    held.clear();
    if (c) await c.end().catch(() => undefined);
  });
}
