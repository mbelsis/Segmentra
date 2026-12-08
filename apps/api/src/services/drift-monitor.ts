import { pool } from '../db/pool.js';
import { createAuditEvent } from './audit.js';
import { runWithConcurrency } from './compliance-drift-util.js';
import { tryAcquireHostLock } from './host-lock.js';
import { sendNotification } from './notifications.js';

/**
 * Scheduled drift detection. Every SEGMENTRA_DRIFT_CHECK_INTERVAL_MINUTES the primary instance reads the live Segmentra
 * rules of every enabled host that has a deployed policy (the same read-only SSH check as Inventory -> Check Compliance)
 * and stores the result in host_drift_status. A host that BECOMES drifted gets one audit event
 * (COMPLIANCE_DRIFT_DETECTED) and is named in one COMPLIANCE_DRIFT notification per run; a host that is compliant again
 * gets COMPLIANCE_DRIFT_RESOLVED. Nothing is changed on the hosts: repairing drift stays a deployment.
 *
 * Each host is checked under its firewall lock (tryAcquireHostLock): a host with a deployment, learning session or
 * policy test in progress is skipped for this run instead of being reported as drifted while its rules are changing.
 */

export const DRIFT_CHECK_MIN_MINUTES = 5;
export const DRIFT_CHECK_MAX_MINUTES = 7 * 24 * 60;
/** Hosts checked at once. Kept below the 4 connections of the try-lock pool, which the automatic restores also use. */
const DRIFT_CHECK_CONCURRENCY = 2;
const NOTIFIED_HOSTS_MAX = 50;

/** Minutes between scheduled drift checks; 0 (the default) turns them off. Out-of-range values are clamped. */
export function driftCheckIntervalMinutes(raw = process.env.SEGMENTRA_DRIFT_CHECK_INTERVAL_MINUTES): number {
  if (raw == null || String(raw).trim() === '') return 0;
  const n = Number(raw);
  if (!Number.isFinite(n) || n <= 0) return 0;
  return Math.min(DRIFT_CHECK_MAX_MINUTES, Math.max(DRIFT_CHECK_MIN_MINUTES, Math.floor(n)));
}

export interface DriftCheckResult {
  hostId: string;
  hostname: string;
  status: 'compliant' | 'drifted' | 'unknown' | 'error';
  reason?: string | null;
  message?: string | null;
  error?: string | null;
  activeSession?: unknown;
}

export interface DriftTransition {
  kind: 'detected' | 'resolved' | 'none';
  /** What to store: a conclusive status, or null when the check could not conclude (previous status is kept). */
  store: 'compliant' | 'drifted' | null;
}

/** What a check result means given the stored status (exported for tests). */
export function driftTransition(previous: string | null | undefined, result: Pick<DriftCheckResult, 'status' | 'activeSession'>): DriftTransition {
  // A log-only session replaces the deployed rules on purpose; never count that as drift.
  if (result.activeSession) return { kind: 'none', store: null };
  if (result.status === 'drifted') return { kind: previous === 'drifted' ? 'none' : 'detected', store: 'drifted' };
  if (result.status === 'compliant') return { kind: previous === 'drifted' ? 'resolved' : 'none', store: 'compliant' };
  return { kind: 'none', store: null };
}

export interface DriftRunSummary {
  checked: number;
  skippedBusy: number;
  compliant: number;
  drifted: number;
  inconclusive: number;
  newlyDrifted: string[];
  resolved: string[];
}

type CheckFn = (hostId: string) => Promise<DriftCheckResult>;
type LockFn = (hostId: string) => Promise<(() => Promise<void>) | null>;
interface DriftRunOptions { check?: CheckFn; lock?: LockFn; triggeredBy?: string | null }

let running: Promise<DriftRunSummary> | null = null;

/** True while a drift run is in progress in this process. */
export function driftRunInProgress(): boolean {
  return running !== null;
}

/**
 * One drift run over all eligible hosts. Calls made while a run is in progress get that run's result.
 * `check` and `lock` are injectable for tests; the default is the live compliance check.
 */
export function runDriftMonitor(opts: DriftRunOptions = {}): Promise<DriftRunSummary> {
  if (running) return running;
  running = doRun(opts).finally(() => {
    running = null;
  });
  return running;
}

async function doRun(opts: DriftRunOptions): Promise<DriftRunSummary> {
  const check: CheckFn = opts.check ?? (async (id) => (await import('../routes/compliance.js')).checkHostCompliance(id));

  // Enabled hosts whose latest successful deployment is still in place (not removed by an expiry REMOVE).
  const { rows: hosts } = await pool.query(
    `SELECT h.id, h.hostname, s.status AS previous_status
       FROM hosts h
       JOIN LATERAL (
         SELECT dh.expiry_status
           FROM deployment_hosts dh
           JOIN deployments d ON d.id = dh.deployment_id
          WHERE dh.host_id = h.id AND dh.status = 'SUCCEEDED'
          ORDER BY COALESCE(dh.applied_at, dh.finished_at, d.finished_at, d.created_at) DESC
          LIMIT 1
       ) last ON true
       LEFT JOIN host_drift_status s ON s.host_id = h.id
      WHERE h.enabled = true AND h.mgmt_ip IS NOT NULL AND COALESCE(last.expiry_status, '') <> 'REMOVED'
      ORDER BY h.hostname, h.id`
  );

  const summary: DriftRunSummary = { checked: 0, skippedBusy: 0, compliant: 0, drifted: 0, inconclusive: 0, newlyDrifted: [], resolved: [] };
  const detected: Array<{ hostId: string; hostname: string; reason: string | null; message: string | null }> = [];

  await runWithConcurrency(hosts, DRIFT_CHECK_CONCURRENCY, async (host: any) => {
    let release: (() => Promise<void>) | null = null;
    try {
      release = await (opts.lock ?? tryAcquireHostLock)(host.id);
      if (!release) {
        summary.skippedBusy++;
        return;
      }
      const result = await check(host.id);
      summary.checked++;
      const t = driftTransition(host.previous_status, result);
      if (t.store === null) {
        summary.inconclusive++;
        const note = result.error ?? result.message ?? result.status;
        await pool.query(`UPDATE host_drift_status SET checked_at = now(), last_error = $2 WHERE host_id = $1`, [host.id, String(note).slice(0, 1000)]);
        return;
      }
      summary[t.store]++;
      await pool.query(
        `INSERT INTO host_drift_status (host_id, status, reason, message, checked_at, drifted_since, last_error)
         VALUES ($1, $2, $3, $4, now(), CASE WHEN $2 = 'drifted' THEN now() END, NULL)
         ON CONFLICT (host_id) DO UPDATE SET
           status = EXCLUDED.status, reason = EXCLUDED.reason, message = EXCLUDED.message, checked_at = now(), last_error = NULL,
           drifted_since = CASE WHEN EXCLUDED.status = 'drifted' THEN COALESCE(host_drift_status.drifted_since, now()) END`,
        [host.id, t.store, result.reason ?? null, result.message ? String(result.message).slice(0, 2000) : null]
      );
      if (t.kind === 'none') return;
      const action = t.kind === 'detected' ? 'COMPLIANCE_DRIFT_DETECTED' : 'COMPLIANCE_DRIFT_RESOLVED';
      await createAuditEvent({
        actorUserId: null,
        action,
        entityType: 'host',
        entityId: host.id,
        metadata: { hostname: host.hostname, source: opts.triggeredBy ? 'manual_run' : 'scheduled_check', reason: result.reason ?? null, message: result.message ?? null },
      });
      if (t.kind === 'detected') {
        summary.newlyDrifted.push(host.hostname);
        detected.push({ hostId: host.id, hostname: host.hostname, reason: result.reason ?? null, message: result.message ?? null });
      } else {
        summary.resolved.push(host.hostname);
      }
    } catch (e: any) {
      summary.inconclusive++;
      // eslint-disable-next-line no-console
      console.error(`[Drift Monitor] ${host.hostname}:`, e?.message ?? e);
    } finally {
      await release?.().catch(() => undefined);
    }
  });

  if (detected.length > 0) {
    await sendNotification({
      eventType: 'COMPLIANCE_DRIFT',
      subject: detected.length === 1
        ? `Firewall drift detected on ${detected[0].hostname}`
        : `Firewall drift detected on ${detected.length} hosts`,
      body: {
        hostCount: detected.length,
        hostnames: detected.slice(0, NOTIFIED_HOSTS_MAX).map((d) => d.hostname),
        hosts: detected.slice(0, NOTIFIED_HOSTS_MAX),
        truncated: detected.length > NOTIFIED_HOSTS_MAX,
        message: 'The live Segmentra rules on these hosts no longer match the last deployment. Redeploy to repair, or open Inventory -> Active Rules to compare.',
      },
    }).catch((e) => {
      // eslint-disable-next-line no-console
      console.error('[Drift Monitor] notification failed:', e?.message ?? e);
    });
  }
  return summary;
}

/** Stored drift status of all hosts that have one, drifted first (GET /api/compliance/drift). */
export async function listDriftStatus(): Promise<any[]> {
  const { rows } = await pool.query(
    `SELECT s.host_id AS "hostId", h.hostname, s.status, s.reason, s.message, s.checked_at AS "checkedAt",
            s.drifted_since AS "driftedSince", s.last_error AS "lastError"
       FROM host_drift_status s
       JOIN hosts h ON h.id = s.host_id
      ORDER BY (s.status = 'drifted') DESC, h.hostname`
  );
  return rows;
}
