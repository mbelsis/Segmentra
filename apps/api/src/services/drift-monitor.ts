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
 *
 * A host the check could not read (SSH unreachable, broken credential, no comparable baseline) keeps its stored status,
 * but it must not look freshly checked: checked_at is the time of the last CONCLUSIVE result and only last_error is
 * written. listUnreadableHosts() returns those hosts (and the ones that never had a conclusive result, which have no
 * row) for GET /api/compliance/drift, and a run records one COMPLIANCE_DRIFT_UNREADABLE audit event for the hosts
 * that became unreadable in it and names them in the run's notification. They are never counted as drifted.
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
  /** Hostnames that could be read (or had no failed check) before and could not be read in this run. */
  newlyUnreadable: string[];
}

type CheckFn = (hostId: string) => Promise<DriftCheckResult>;
type LockFn = (hostId: string) => Promise<(() => Promise<void>) | null>;
interface DriftRunOptions { check?: CheckFn; lock?: LockFn; triggeredBy?: string | null }

let running: Promise<DriftRunSummary> | null = null;

const SYSTEM_ENTITY_ID = '00000000-0000-0000-0000-000000000000';

/**
 * Hosts without a host_drift_status row that the last run of this process could not read, with the error. The table
 * only takes conclusive statuses, so the error of a host that never had one lives here; after a restart the next run
 * fills it again (until then such a host is listed without an error text).
 */
let skippedSessions = new Set<string>();
let unreadableWithoutRow = new Map<string, string>();
/** When the last run of this process finished. */
let lastRunFinishedAt: Date | null = null;

/** Enabled hosts whose latest successful deployment is still in place (not removed by an expiry REMOVE). */
const ELIGIBLE_HOSTS_FROM = `
       FROM hosts h
       JOIN LATERAL (
         SELECT dh.expiry_status, COALESCE(dh.applied_at, dh.finished_at, d.finished_at, d.created_at) AS deployed_at
           FROM deployment_hosts dh
           JOIN deployments d ON d.id = dh.deployment_id
          WHERE dh.host_id = h.id AND dh.status = 'SUCCEEDED'
          ORDER BY COALESCE(dh.applied_at, dh.finished_at, d.finished_at, d.created_at) DESC
          LIMIT 1
       ) last ON true
       LEFT JOIN host_drift_status s ON s.host_id = h.id
      WHERE h.enabled = true AND h.mgmt_ip IS NOT NULL AND COALESCE(last.expiry_status, '') <> 'REMOVED'`;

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

  const { rows: hosts } = await pool.query(
    `SELECT h.id, h.hostname, s.status AS previous_status, s.last_error AS previous_error
     ${ELIGIBLE_HOSTS_FROM}
      ORDER BY h.hostname, h.id`
  );

  const summary: DriftRunSummary = { checked: 0, skippedBusy: 0, compliant: 0, drifted: 0, inconclusive: 0, newlyDrifted: [], resolved: [], newlyUnreadable: [] };
  const detected: Array<{ hostId: string; hostname: string; reason: string | null; message: string | null }> = [];
  const becameUnreadable: Array<{ hostId: string; hostname: string; error: string }> = [];
  const previousWithoutRow = unreadableWithoutRow;
  const sessions = new Set<string>();
  const nowWithoutRow = new Map<string, string>();

  // The check of `host` did not conclude. `expected`: a log-only session is running, which is not a failure to report.
  const recordUnreadable = async (host: any, note: string, expected: boolean) => {
    if (expected) {
      const id = String(host.id);
      sessions.add(id);
      const before = previousWithoutRow.get(id);
      if (host.previous_status == null && before !== undefined) nowWithoutRow.set(id, before);
      return;
    }
    const error = String(note).slice(0, 1000);
    // checked_at stays: it is the time of the last conclusive result.
    await pool.query(`UPDATE host_drift_status SET last_error = $2 WHERE host_id = $1`, [host.id, error]);
    const hadRow = host.previous_status != null;
    if (!hadRow) nowWithoutRow.set(String(host.id), error);
    const knownBefore = hadRow ? host.previous_error != null : previousWithoutRow.has(String(host.id));
    if (!knownBefore) becameUnreadable.push({ hostId: host.id, hostname: host.hostname, error });
  };

  await runWithConcurrency(hosts, DRIFT_CHECK_CONCURRENCY, async (host: any) => {
    let release: (() => Promise<void>) | null = null;
    let concluded = false;
    try {
      release = await (opts.lock ?? tryAcquireHostLock)(host.id);
      if (!release) {
        summary.skippedBusy++;
        // Not read in this run: what the previous run found still stands.
        const before = previousWithoutRow.get(String(host.id));
        if (before !== undefined && host.previous_status == null) nowWithoutRow.set(String(host.id), before);
        return;
      }
      const result = await check(host.id);
      summary.checked++;
      const t = driftTransition(host.previous_status, result);
      if (t.store === null) {
        summary.inconclusive++;
        await recordUnreadable(host, result.error ?? result.message ?? result.status, !!result.activeSession);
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
      concluded = true;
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
      // Not when the result was already stored and only the audit event failed.
      if (!concluded) await recordUnreadable(host, e?.message ?? String(e), false).catch(() => undefined);
    } finally {
      await release?.().catch(() => undefined);
    }
  });

  // Hosts the check no longer covers (disabled, policy removed on expiry): their last result says nothing any more.
  await pool.query(
    `DELETE FROM host_drift_status WHERE NOT (host_id IN (SELECT h.id ${ELIGIBLE_HOSTS_FROM}))`
  );

  skippedSessions = sessions;
  unreadableWithoutRow = nowWithoutRow;
  lastRunFinishedAt = new Date();
  summary.newlyUnreadable = becameUnreadable.map((u) => u.hostname);

  if (becameUnreadable.length > 0) {
    // One event per run, not one per host: an outage of the management network would otherwise write hundreds.
    await createAuditEvent({
      actorUserId: null,
      action: 'COMPLIANCE_DRIFT_UNREADABLE',
      entityType: 'system',
      entityId: SYSTEM_ENTITY_ID,
      metadata: {
        source: opts.triggeredBy ? 'manual_run' : 'scheduled_check',
        hostCount: becameUnreadable.length,
        hosts: becameUnreadable.slice(0, NOTIFIED_HOSTS_MAX),
        truncated: becameUnreadable.length > NOTIFIED_HOSTS_MAX,
      },
    }).catch((e) => {
      // eslint-disable-next-line no-console
      console.error('[Drift Monitor] audit event failed:', e?.message ?? e);
    });
  }

  if (detected.length > 0 || becameUnreadable.length > 0) {
    const unreadableText = `${becameUnreadable.length} host${becameUnreadable.length === 1 ? '' : 's'} could not be checked`;
    await sendNotification({
      eventType: 'COMPLIANCE_DRIFT',
      subject: detected.length === 0
        ? `Firewall drift check: ${unreadableText}`
        : detected.length === 1
          ? `Firewall drift detected on ${detected[0].hostname}`
          : `Firewall drift detected on ${detected.length} hosts`,
      body: {
        hostCount: detected.length,
        hostnames: detected.slice(0, NOTIFIED_HOSTS_MAX).map((d) => d.hostname),
        hosts: detected.slice(0, NOTIFIED_HOSTS_MAX),
        truncated: detected.length > NOTIFIED_HOSTS_MAX,
        // Hosts that could be read before and not in this run: their rules are no longer being verified.
        unreadableCount: becameUnreadable.length,
        unreadableHosts: becameUnreadable.slice(0, NOTIFIED_HOSTS_MAX).map((u) => ({ hostname: u.hostname, error: u.error })),
        message: [
          ...(detected.length > 0 ? ['The live Segmentra rules on these hosts no longer match the last deployment. Redeploy to repair, or open Inventory -> Active Rules to compare.'] : []),
          ...(becameUnreadable.length > 0 ? [`${unreadableText}: their rules are not being verified until the check can read them again.`] : []),
        ].join(' '),
      },
    }).catch((e) => {
      // eslint-disable-next-line no-console
      console.error('[Drift Monitor] notification failed:', e?.message ?? e);
    });
  }
  return summary;
}

export interface UnreadableHost {
  hostId: string;
  hostname: string;
  /** Why the last check did not conclude; null when no check of this host has finished yet. */
  error: string | null;
  /** The stored status, which is the last conclusive result and may be out of date; null when there never was one. */
  status: 'compliant' | 'drifted' | null;
  /** When that conclusive result was read. */
  lastConclusiveAt: string | Date | null;
}

/**
 * Which eligible hosts count as "could not be checked" (exported for tests). `rows`: eligible hosts with a failed last
 * check or without a stored result. A host without a result is listed when the last run of this process could not
 * read it, or when a run has finished since its policy was deployed (so the run saw it and stored nothing); a host
 * deployed after the last run is simply waiting for the next one.
 */
export function selectUnreadable(
  rows: Array<{ hostId: string; hostname: string; status: string | null; lastError: string | null; checkedAt: string | Date | null; deployedAt: string | Date | null }>,
  ctx: { sessions?: Set<string>; withoutRow: Map<string, string>; lastRunAt: Date | null }
): UnreadableHost[] {
  const out: UnreadableHost[] = [];
  for (const r of rows) {
    const status = r.status === 'compliant' || r.status === 'drifted' ? r.status : null;
    if (status) {
      if (r.lastError != null) out.push({ hostId: r.hostId, hostname: r.hostname, error: r.lastError, status, lastConclusiveAt: r.checkedAt });
      continue;
    }
    const known = ctx.withoutRow.get(String(r.hostId));
    const seenByARun = ctx.lastRunAt !== null && (r.deployedAt == null || new Date(r.deployedAt).getTime() < ctx.lastRunAt.getTime());
    if (known !== undefined || (seenByARun && !ctx.sessions?.has(String(r.hostId)))) out.push({ hostId: r.hostId, hostname: r.hostname, error: known ?? null, status: null, lastConclusiveAt: null });
  }
  return out;
}

/** Hosts the drift check should cover but could not read (GET /api/compliance/drift, `unreadable`). */
export async function listUnreadableHosts(): Promise<UnreadableHost[]> {
  const { rows } = await pool.query(
    `SELECT h.id AS "hostId", h.hostname, s.status, s.last_error AS "lastError", s.checked_at AS "checkedAt", last.deployed_at AS "deployedAt",
            (SELECT max(checked_at) FROM host_drift_status) AS "lastStoredAt"
     ${ELIGIBLE_HOSTS_FROM}
        AND (s.host_id IS NULL OR s.last_error IS NOT NULL)
      ORDER BY h.hostname, h.id`
  );
  // After a restart nothing is known in memory: the newest stored result says when a run last got through.
  const stored = rows[0]?.lastStoredAt ? new Date(rows[0].lastStoredAt) : null;
  const lastRunAt = lastRunFinishedAt && stored ? (lastRunFinishedAt > stored ? lastRunFinishedAt : stored) : lastRunFinishedAt ?? stored;
  return selectUnreadable(rows, { sessions: skippedSessions, withoutRow: unreadableWithoutRow, lastRunAt });
}

/** Stored drift status of the hosts the check covers, drifted first (GET /api/compliance/drift). */
export async function listDriftStatus(): Promise<any[]> {
  const { rows } = await pool.query(
    `SELECT s.host_id AS "hostId", h.hostname, s.status, s.reason, s.message, s.checked_at AS "checkedAt",
            s.drifted_since AS "driftedSince", s.last_error AS "lastError"
     ${ELIGIBLE_HOSTS_FROM}
        AND s.host_id IS NOT NULL
      ORDER BY (s.status = 'drifted') DESC, h.hostname`
  );
  return rows;
}
