import { pool } from '../db/pool.js';
import { runWithConcurrency } from './compliance-drift-util.js';
import { tryAcquireHostLock } from './host-lock.js';
import { checkHostCompliance } from '../routes/compliance.js';

/** Thrown when a live drift check for a report is requested while another one is still reading the hosts. */
export class LiveDriftInProgressError extends Error {
  constructor() {
    super('a live drift check for another report is still running');
    this.name = 'LiveDriftInProgressError';
  }
}

let liveDriftRunning = false;

/** True while a report's live drift check is reading the hosts in this process. */
export const liveDriftInProgress = () => liveDriftRunning;

type CheckFn = (hostId: string) => Promise<any>;
type LockFn = (hostId: string) => Promise<(() => Promise<void>) | null>;

export const BUSY_HOST_MESSAGE = 'busy: a deployment or session was running on the host, so it was not checked';

/**
 * Live drift for a set of hosts: reads each host over SSH (a few at a time) and compares it with its last deployment.
 * One run at a time (LiveDriftInProgressError otherwise): every run opens SSH to every managed host.
 * Each host is read under its firewall lock, taken only if free (a person started this, so the main lock pool is
 * used and the background jobs keep their reserve): a host with a deployment or session in progress is recorded as
 * `unknown` instead of "drifted" while its rules are changing. A report is immutable, so a wrong "drifted" would stay.
 * `check` and `lock` are injectable for tests.
 */
export async function runLiveDrift(hostIds: string[], opts: { check?: CheckFn; lock?: LockFn } = {}) {
  if (liveDriftRunning) throw new LiveDriftInProgressError();
  liveDriftRunning = true;
  try {
    const check: CheckFn = opts.check ?? checkHostCompliance;
    const lock: LockFn = opts.lock ?? ((id) => tryAcquireHostLock(id, { mainPool: true }));
    const results = await runWithConcurrency(hostIds, 4, async (id) => {
      const release = await lock(id);
      if (!release) {
        const { rows } = await pool.query(`SELECT hostname FROM hosts WHERE id = $1`, [id]);
        return { hostId: id, hostname: rows[0]?.hostname ?? id, status: 'unknown', message: BUSY_HOST_MESSAGE };
      }
      try {
        return await check(id);
      } finally {
        await release().catch(() => undefined);
      }
    });
    const counts: Record<string, number> = {};
    for (const r of results) counts[r.status] = (counts[r.status] ?? 0) + 1;
    return {
      checked: results.length,
      counts,
      hosts: results.map((r) => ({ hostname: r.hostname, status: r.status, reason: r.reason ?? null, message: r.message ?? null, error: r.error ?? null, persistence: r.persistence?.state ?? null, activeSession: r.activeSession?.kind ?? null })),
    };
  } finally {
    liveDriftRunning = false;
  }
}
