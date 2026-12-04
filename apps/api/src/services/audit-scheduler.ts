import { randomUUID } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { firewallBackend } from '@segmentra/compiler';

import {
  UNVERIFIED_LOG_SOURCE_MESSAGE, cleanupAuditSessionArtifacts, resolveAutoBackend, restoreAuditSession, retrieveAuditLogs, type AuditLogSource,
  type AuditSshHost
} from '@segmentra/executor';

import { HOST_LOCK_TIMEOUT_MS, acquireHostLock, deploymentSucceededSince, tryAcquireHostLock, type HostLockRelease } from './host-lock.js';
import { pool } from '../db/pool.js';
import { createAuditEvent } from './audit.js';
import { SESSION_LOG_LIMITS, aggregateFirewallLogFile, type AggregatedSessionLog } from './log-parser.js';
import { sendNotification } from './notifications.js';
import { getSshCredentialForHost, sshAuthFields, type MaterializedSshCredential } from './ssh-credentials.js';

/**
 * Firewall audit session lifecycle (firewall_audit_sessions.status has no CHECK constraint):
 *   PENDING   – row created, host not yet switched to log-only mode
 *   RUNNING   – log-only policy active; the scheduler restores it at scheduled_restore_at.
 *               A failed restore keeps the session RUNNING and pushes scheduled_restore_at
 *               out with exponential backoff; attempt bookkeeping lives in log_data.restore.
 *   COMPLETED / CANCELLED – original rules restored
 *   FAILED    – audit never changed the host (no backup taken) or could not be started
 *
 * Restores are claimed with a lease (restore_lease_token / restore_lease_until, migration 041) so the scheduler does
 * not queue the same session again while a run is waiting for the host lock or restoring, and then re-checked under
 * the host lock: a run proceeds only if the session is still PENDING/RUNNING and its lease token is still the one it
 * claimed. Every restore holds the host lock until its final status write, so two runs can never overlap.
 */

const envMs = (name: string, def: number, min: number) => {
  const n = Number(process.env[name]);
  return Number.isFinite(n) && n >= min ? Math.floor(n) : def;
};
const SSH_COMMAND_TIMEOUT_MS = envMs('SEGMENTRA_SSH_COMMAND_TIMEOUT_MS', 5 * 60 * 1000, 1000);

/**
 * Restore lease: longer than the longest wait for the host lock plus the restore itself (credential lookup, restore,
 * log retrieval with its kernel-log fallbacks: a few SSH commands, each bounded by the SSH command timeout) plus a
 * margin, so a lease never runs out while its run is still legitimately in progress.
 */
export function auditRestoreLeaseMs(lockTimeoutMs = HOST_LOCK_TIMEOUT_MS, sshCommandTimeoutMs = SSH_COMMAND_TIMEOUT_MS): number {
  return lockTimeoutMs + 4 * sshCommandTimeoutMs + 5 * 60 * 1000;
}
const LEASE_MS = auditRestoreLeaseMs();
export const MAX_BACKOFF_MINUTES = 60;
export const NOTIFY_AFTER_ATTEMPTS = 3;
const STALE_PENDING_MINUTES = 15;

/** Minutes until the next restore attempt after `attempts` failures (2, 4, 8, ... capped at 60). Shared by both session kinds. */
export function restoreBackoffMinutes(attempts: number): number {
  return Math.min(2 ** Math.min(Math.max(1, attempts), 6), MAX_BACKOFF_MINUTES);
}

/** Restore failures that are notified: the third, then every tenth (both session kinds). */
export function shouldNotifyRestoreFailure(attempts: number): boolean {
  return attempts === NOTIFY_AFTER_ATTEMPTS || (attempts > NOTIFY_AFTER_ATTEMPTS && attempts % 10 === 0);
}

/** Audit event written by the background jobs (no user): never fails the caller. */
export async function systemAudit(action: string, entityType: string, entityId: string, metadata: Record<string, unknown>): Promise<void> {
  try {
    await createAuditEvent({ actorUserId: null, action, entityType, entityId, metadata: { ...metadata, actor: 'system' } });
  } catch (e: any) {
    // eslint-disable-next-line no-console
    console.error(`[Audit] Could not record ${action} for ${entityType} ${entityId}:`, e?.message ?? e);
  }
}

/**
 * Log-only (learning / policy test) sessions switch enforcement off on the hosts, so every start is notified (product
 * decision: operators may start them, but not silently). Fire and forget.
 */
export function notifySessionStarted(info: { kind: 'learning' | 'policy_test'; hosts: string[]; durationMinutes: number; startedBy: string | null; sessionIds: string[]; policy?: string }): void {
  if (info.hosts.length === 0) return;
  const what = info.kind === 'learning' ? 'Firewall learning' : 'Policy test';
  void sendNotification({
    eventType: 'FIREWALL_SESSION_STARTED',
    subject: `${what} started on ${info.hosts.length} host${info.hosts.length === 1 ? '' : 's'} (log-only, enforcement off for ${info.durationMinutes} min)`,
    body: {
      kind: info.kind,
      hostCount: info.hosts.length,
      hosts: info.hosts.slice(0, 100),
      durationMinutes: info.durationMinutes,
      startedBy: info.startedBy,
      sessionIds: info.sessionIds.slice(0, 100),
      ...(info.policy ? { policy: info.policy } : {}),
      impact: 'The hosts run a log-only policy: traffic is logged and accepted until the session ends and the original rules are restored'
    }
  }).catch((e) => {
    // eslint-disable-next-line no-console
    console.error('[Sessions] Failed to send session-start notification:', e);
  });
}

/**
 * Resolve the firewall backend of a host set to `auto` (or unset) before a session (G-14), the way readiness and
 * deployments do: detect it over SSH and persist it while the host is still `auto`. Throws when it cannot be detected;
 * a session must never guess (the compiler would treat `auto` as nftables).
 */
export async function resolveSessionBackend(
  host: { id: string; hostname: string; mgmt_ip: unknown; ssh_port?: number | null; firewall_backend?: string | null },
  cred: MaterializedSshCredential
): Promise<string> {
  const current = host.firewall_backend ?? '';
  if (['iptables', 'nftables', 'firewalld', 'ufw'].includes(current)) return current;
  const ip = host.mgmt_ip ? String(host.mgmt_ip).split('/')[0] : '';
  if (!ip) throw new Error(`host ${host.hostname} has no management IP`);
  const target = { hostname: host.hostname, ip, port: Number(host.ssh_port) || 22, ...sshAuthFields(cred) };
  let detected: string | null = null;
  let why = '';
  try {
    // Same detection as deployments and readiness (executor's resolveAutoBackend).
    detected = await resolveAutoBackend({ ...target, backend: 'auto' });
  } catch (e: any) {
    if (e?.message === 'missing_ssh_credential') throw e;
    why = e?.message ? `: ${e.message}` : '';
  }
  if (!detected || !['iptables', 'nftables', 'firewalld', 'ufw'].includes(detected)) {
    throw new Error(`Cannot detect the firewall backend of ${host.hostname} (it is set to auto)${why}. Run Check Readiness or choose the backend in Inventory before starting a session.`);
  }
  await pool.query(
    `UPDATE hosts SET firewall_backend = $1, updated_at = now() WHERE id = $2 AND (firewall_backend IS NULL OR firewall_backend = 'auto')`,
    [detected, host.id]
  );
  host.firewall_backend = detected;
  return detected;
}

/**
 * After a deployment replaced a session's rules the backup is not put back, but the session's rsyslog drop-in and
 * policy file must still go (G-12), or kernel lines keep being diverted into the old session file. Best effort;
 * returns a warning text on failure.
 */
export async function cleanupSessionArtifacts(host: AuditSshHost, session: { log_file_path?: string | null }): Promise<string | null> {
  try {
    const r = await cleanupAuditSessionArtifacts(host, session.log_file_path ? { logFilePath: session.log_file_path } : {});
    if (!r.success) return `cleanup of the session files failed: ${String(r.stderr || r.stdout || '').trim().slice(0, 300)}`;
    return null;
  } catch (e: any) {
    return `cleanup of the session files failed: ${e?.message ?? String(e)}`;
  }
}

export type CollectedSessionLog = { log: AggregatedSessionLog; logSource?: AuditLogSource; warning?: string };

const emptyLog = (): AggregatedSessionLog => ({
  entries: [], entryCount: 0, flows: [], flowCount: 0, flowsTruncated: false, droppedFlowEntries: 0, lineCount: 0, bytesRead: 0, sampleLines: [], truncated: false
});

/**
 * Download a session's log file and aggregate it into flows with bounded memory (G-01): the file goes to a private
 * temporary directory (the download stops at SESSION_LOG_LIMITS.maxBytes on this side too, whatever the host sends), is
 * streamed through the parser and deleted. Never throws: a retrieval or parse problem is returned as `warning`, so a
 * restored session can still be closed. `remove` (default 'auto'): see retrieveAuditLogs; a peek during a running
 * session passes false, so it can never delete the log a concurrent Stop / restore is about to collect.
 */
export async function collectSessionLog(
  host: AuditSshHost,
  remoteLogPath: string,
  tag: string,
  opts: { remove?: boolean | 'auto' } = {}
): Promise<CollectedSessionLog> {
  let dir: string | null = null;
  try {
    dir = fs.mkdtempSync(path.join(os.tmpdir(), `segmentra-${tag}-`));
    const localLogPath = path.join(dir, 'session.log');
    const retrieved = await retrieveAuditLogs(host, remoteLogPath, localLogPath, { maxBytes: SESSION_LOG_LIMITS.maxBytes, remove: opts.remove ?? 'auto' });
    const downloadTruncated = Boolean(retrieved.truncated);
    if (!retrieved.success || !fs.existsSync(localLogPath)) {
      const why = (retrieved.stderr || retrieved.stdout || `exit code ${retrieved.exitCode}`).trim().split('\n').slice(-3).join(' ').slice(0, 500);
      return { log: emptyLog(), logSource: retrieved.logSource, warning: `The session log could not be retrieved: ${why}` };
    }
    const log = await aggregateFirewallLogFile(localLogPath);
    if (downloadTruncated) log.truncated = true;
    const notes: string[] = [];
    if (log.truncated) notes.push(`the log was larger than ${Math.round(SESSION_LOG_LIMITS.maxBytes / 1024 / 1024)} MB; only its beginning was analysed`);
    if (log.flowsTruncated) notes.push(`more than ${SESSION_LOG_LIMITS.maxFlows} distinct flows; ${log.droppedFlowEntries} entries of further flows were only counted`);
    const warnings = [
      ...(notes.length ? [`Log capped: ${notes.join('; ')}`] : []),
      // Lines from /var/log/messages or /var/log/syslog: local users can forge them (finding 10).
      ...(retrieved.logSource === 'mixed-log-file' ? [`Unverified log source: ${UNVERIFIED_LOG_SOURCE_MESSAGE}`] : [])
    ];
    return { log, logSource: retrieved.logSource, ...(warnings.length ? { warning: warnings.join('; ') } : {}) };
  } catch (e: any) {
    return { log: emptyLog(), warning: `The session log could not be collected: ${e?.message ?? String(e)}` };
  } finally {
    if (dir) {
      try { fs.rmSync(dir, { recursive: true, force: true }); } catch { /* ignore */ }
    }
  }
}

export type RestoreOutcome =
  | { success: true; flows: unknown[]; entryCount: number; restoreSkipped?: boolean; logWarning?: string }
  | { success: false; error: string; attempts: number; nextAttemptAt: string | null };

export function buildAuditHost(
  host: { hostname: string; mgmt_ip: unknown; ssh_port?: number | null; firewall_backend?: string | null },
  cred: MaterializedSshCredential
): AuditSshHost {
  const ip = host.mgmt_ip ? String(host.mgmt_ip).split('/')[0] : '';
  if (!ip) throw new Error(`host ${host.hostname} has no management IP`);
  return {
    hostname: host.hostname,
    ip,
    port: Number(host.ssh_port) || 22,
    ...sshAuthFields(cred),
    backend: firewallBackend(host.firewall_backend)
  };
}

/**
 * A session row (session columns + the host's) with the backend the session started with (session_backend, migration
 * 057) in place of the host's current one: the backup was taken with that backend, so the restore must use it too.
 * Sessions started before 057 have none and keep the host's backend.
 */
export function withSessionBackend<T extends { firewall_backend?: string | null; session_backend?: string | null }>(session: T): T {
  return session.session_backend ? { ...session, firewall_backend: session.session_backend } : session;
}

function restoreState(session: any): { attempts: number } {
  const ld = typeof session.log_data === 'string' ? safeJson(session.log_data) : session.log_data;
  return { attempts: Number(ld?.restore?.attempts ?? 0) };
}

function safeJson(s: string): any {
  try {
    return JSON.parse(s);
  } catch {
    return null;
  }
}

/**
 * Record a failed restore: session stays RUNNING, next attempt is scheduled with exponential
 * backoff, and a notification is sent once the failure repeats.
 */
async function recordRestoreFailure(session: any, error: string, leaseToken: string | null): Promise<{ attempts: number; nextAttemptAt: string }> {
  const attempts = restoreState(session).attempts + 1;
  const backoffMinutes = restoreBackoffMinutes(attempts);
  const nextAttemptAt = new Date(Date.now() + backoffMinutes * 60_000);

  await pool.query(
    `UPDATE firewall_audit_sessions
        SET status = 'RUNNING',
            scheduled_restore_at = $2,
            log_data = COALESCE(log_data, '{}'::jsonb) || jsonb_build_object('restore', $3::jsonb),
            restore_lease_until = CASE WHEN restore_lease_token = $4 THEN NULL ELSE restore_lease_until END,
            restore_lease_token = CASE WHEN restore_lease_token = $4 THEN NULL ELSE restore_lease_token END
      WHERE id = $1 AND status IN ('PENDING', 'RUNNING')`,
    [
      session.id,
      nextAttemptAt,
      JSON.stringify({
        attempts,
        lastError: error.slice(0, 2000),
        lastAttemptAt: new Date().toISOString(),
        nextAttemptAt: nextAttemptAt.toISOString()
      }),
      leaseToken
    ]
  );

  // eslint-disable-next-line no-console
  console.error(
    `[Audit] Restore of session ${session.id} (${session.hostname}) failed (attempt ${attempts}); retrying at ${nextAttemptAt.toISOString()}: ${error}`
  );

  if (shouldNotifyRestoreFailure(attempts)) {
    void sendNotification({
      eventType: 'AUDIT_RESTORE_FAILED',
      subject: `Firewall audit restore failing on ${session.hostname} (${attempts} attempts)`,
      body: {
        kind: 'learning',
        host: session.hostname,
        sessionId: session.id,
        attempts,
        lastError: error.slice(0, 500),
        nextAttemptAt: nextAttemptAt.toISOString(),
        impact: 'Host is still running the log-only (allow-all) audit policy'
      }
    }).catch((e) => {
      // eslint-disable-next-line no-console
      console.error('[Audit] Failed to send restore-failure notification:', e);
    });
  }

  return { attempts, nextAttemptAt: nextAttemptAt.toISOString() };
}

/**
 * Claim a session for restoring: sets a fresh lease token. The scheduler (onlyIfDue) only claims a due session whose
 * lease is free; an explicit API call (restore/cancel, failed start) takes the lease over, and an earlier claimer that
 * is still waiting for the host lock then backs off when it sees the token changed. Returns the claimed row or null.
 */
async function claimSession(sessionId: string, opts: { onlyIfDue: boolean }): Promise<{ row: any; token: string } | null> {
  const token = randomUUID();
  const { rows } = await pool.query(
    `UPDATE firewall_audit_sessions fas
        SET restore_lease_token = $2,
            restore_lease_until = now() + ($3::bigint * interval '1 millisecond')
       FROM hosts h
      WHERE fas.id = $1
        AND h.id = fas.host_id
        AND (fas.status = 'RUNNING' OR (fas.status = 'PENDING' AND fas.backup_path IS NOT NULL))
        AND (
          $4::boolean = false
          OR (
            (fas.restore_lease_until IS NULL OR fas.restore_lease_until <= now())
            AND (
              (fas.status = 'RUNNING' AND fas.scheduled_restore_at <= now())
              OR (fas.status = 'PENDING' AND fas.started_at < now() - ($5::int * interval '1 minute'))
            )
          )
        )
      RETURNING fas.*, h.hostname, h.mgmt_ip, h.ssh_port, h.firewall_backend`,
    [sessionId, token, LEASE_MS, opts.onlyIfDue, STALE_PENDING_MINUTES]
  );
  return rows[0] ? { row: rows[0], token } : null;
}

/** Give up a lease without changing anything else (only if it is still ours). */
async function releaseLease(sessionId: string, token: string): Promise<void> {
  await pool.query(
    `UPDATE firewall_audit_sessions SET restore_lease_token = NULL, restore_lease_until = NULL
      WHERE id = $1 AND restore_lease_token = $2`,
    [sessionId, token]
  );
}

const entryCount = (logData: any): number => {
  const ld = typeof logData === 'string' ? safeJson(logData) : logData;
  if (typeof ld?.entryCount === 'number') return ld.entryCount;
  return Array.isArray(ld?.entries) ? ld.entries.length : 0;
};

/** Keys of a stored session log written by collection (the rest of log_data is bookkeeping). */
const LOG_KEYS = ['entries', 'entryCount', 'flows', 'flowCount', 'flowsTruncated', 'droppedFlowEntries', 'lineCount', 'bytesRead', 'sampleLines', 'truncated', 'log_source', 'logWarning'];

/**
 * The log_data written when a restore succeeds. Logs already stored with more entries than this run collected (an
 * earlier collection, or a run whose retrieval came back short) are kept rather than replaced by fewer.
 */
export function finalAuditLogData(
  existing: any,
  collected: { entries: unknown[]; flows: unknown[]; [k: string]: unknown },
  extra: Record<string, unknown> = {}
): Record<string, unknown> {
  const prev = typeof existing === 'string' ? safeJson(existing) : existing;
  const keepPrevious = entryCount(prev) > entryCount(collected);
  const base: Record<string, unknown> = keepPrevious
    ? Object.fromEntries(LOG_KEYS.filter((k) => prev[k] !== undefined).map((k) => [k, prev[k]]))
    : { ...collected };
  if (keepPrevious) {
    base.entries = Array.isArray(prev.entries) ? prev.entries : [];
    base.flows = Array.isArray(prev.flows) ? prev.flows : [];
  }
  return { ...base, ...extra };
}

/**
 * Restore the original firewall rules of an audit session and (optionally) collect its logs.
 * Never throws for SSH/restore failures: those are recorded and retried by the scheduler.
 * Returns null when the session is not (or no longer) restorable by this call: not found, not due, already restored,
 * claimed by another run, or (lockMode 'try') its host lock is taken.
 */
export async function restoreAuditSessionById(
  sessionId: string,
  opts: { finalStatus: 'COMPLETED' | 'CANCELLED'; collectLogs: boolean; onlyIfDue?: boolean; hostLockHeld?: boolean; lockMode?: 'wait' | 'try' }
): Promise<RestoreOutcome | null> {
  const claim = await claimSession(sessionId, { onlyIfDue: opts.onlyIfDue ?? false });
  if (!claim) return null;
  const { token } = claim;
  let session = claim.row;

  // Firewall changes on one host are serialized with deployments and other sessions (see host-lock.ts).
  let releaseHostLock: HostLockRelease;
  if (opts.hostLockHeld) {
    releaseHostLock = async () => {};
  } else if (opts.lockMode === 'try') {
    const r = await tryAcquireHostLock(session.host_id);
    if (!r) {
      await releaseLease(session.id, token);
      return null;
    }
    releaseHostLock = r;
  } else {
    try {
      releaseHostLock = await acquireHostLock(session.host_id);
    } catch (e: any) {
      const error = e?.message ?? String(e);
      const f = await recordRestoreFailure(session, error, token);
      return { success: false, error, ...f };
    }
  }
  let cred: MaterializedSshCredential | null = null;
  try {
    // Re-check under the host lock: another run may have restored it (or taken the claim over) while we waited.
    const fresh = await pool.query(
      `SELECT fas.*, h.hostname, h.mgmt_ip, h.ssh_port, h.firewall_backend
         FROM firewall_audit_sessions fas JOIN hosts h ON h.id = fas.host_id
        WHERE fas.id = $1 AND fas.restore_lease_token = $2
          AND (fas.status = 'RUNNING' OR (fas.status = 'PENDING' AND fas.backup_path IS NOT NULL))`,
      [session.id, token]
    );
    if (!fresh.rows[0]) return null;
    session = fresh.rows[0];

    cred = await getSshCredentialForHost(session.host_id);
    const host = buildAuditHost(withSessionBackend(session), cred);

    // The backup is the state from before this session started. If a deployment succeeded on the host since,
    // that deployment already replaced the log-only rules; putting the backup back would silently undo it.
    const replacedByDeployment = await deploymentSucceededSince(session.host_id, session.started_at);
    if (!replacedByDeployment) {
      const restoreResult = await restoreAuditSession(host, session.backup_path);
      if (!restoreResult.success) {
        const error = (restoreResult.stderr || restoreResult.stdout || 'restore failed').trim();
        const f = await recordRestoreFailure(session, error, token);
        return { success: false, error, ...f };
      }
    }

    // Rules are restored (or a deployment replaced them): from here on the session is closed whatever happens to its
    // logs. A retrieval or parse problem becomes a warning on the session, never a failed restore (G-01).
    // The log is collected BEFORE a skipped restore's cleanup, which deletes the log file from the host.
    let collected: CollectedSessionLog | null = null;
    if (opts.collectLogs && session.log_file_path) {
      collected = await collectSessionLog(host, session.log_file_path, `audit-${session.id}`);
      if (collected.warning) {
        // eslint-disable-next-line no-console
        console.error(`[Audit] Logs of session ${session.id} (${session.hostname}): ${collected.warning}`);
      }
    }
    const cleanupWarning = replacedByDeployment ? await cleanupSessionArtifacts(host, session) : null;
    const prev = restoreState(session);
    const warnings = [collected?.warning, cleanupWarning].filter((w): w is string => !!w);
    const logData = finalAuditLogData(
      session.log_data,
      collected ? { ...collected.log, ...(collected.logSource ? { log_source: collected.logSource } : {}) } : { entries: [], flows: [] },
      {
        ...(replacedByDeployment ? { restoreSkipped: 'Restore skipped: a deployment succeeded on this host after the session started and replaced the audit rules; the original rules were not restored over it.' } : {}),
        ...(prev.attempts > 0 ? { restore: { attempts: prev.attempts + 1, succeededAt: new Date().toISOString() } } : {}),
        ...(warnings.length ? { logWarning: warnings.join('; ') } : {})
      }
    );

    // Still under the host lock and conditional on the claim: a session another run finished is never written again.
    const written = await pool.query(
      `UPDATE firewall_audit_sessions
          SET status = $3, restored_at = now(), log_data = $1, restore_lease_token = NULL, restore_lease_until = NULL
        WHERE id = $2 AND status IN ('PENDING', 'RUNNING')
        RETURNING id`,
      [JSON.stringify(logData), session.id, opts.finalStatus]
    );
    if (!written.rows[0]) return null;

    const storedFlows = logData.flows as unknown[];
    return {
      success: true,
      flows: storedFlows,
      entryCount: entryCount(logData),
      restoreSkipped: replacedByDeployment,
      ...(warnings.length ? { logWarning: warnings.join('; ') } : {})
    };
  } catch (e: any) {
    const error = e?.message ?? String(e);
    const f = await recordRestoreFailure(session, error, token);
    return { success: false, error, ...f };
  } finally {
    cred?.cleanup();
    await releaseHostLock();
  }
}

/**
 * Check for expired audit sessions and restore them.
 * Called periodically (every minute). Failed restores are retried with backoff.
 */
let auditTickRunning = false;

export async function processExpiredAuditSessions(): Promise<void> {
  // A pass can take longer than the 1-minute interval (several hosts, slow SSH): never run two at once.
  if (auditTickRunning) return;
  auditTickRunning = true;
  try {
    await processExpiredAuditSessionsOnce();
  } finally {
    auditTickRunning = false;
  }
}

async function processExpiredAuditSessionsOnce(): Promise<void> {
  // Sessions that never got a backup and were abandoned mid-start changed nothing: mark FAILED.
  const abandoned = await pool.query(
    `UPDATE firewall_audit_sessions fas
        SET status = 'FAILED',
            log_data = COALESCE(log_data, '{}'::jsonb) || '{"error":"audit start did not complete"}'::jsonb
       FROM hosts h
      WHERE h.id = fas.host_id AND fas.status = 'PENDING' AND fas.backup_path IS NULL
        AND fas.started_at < now() - ($1::int * interval '1 minute')
      RETURNING fas.id, h.hostname`,
    [STALE_PENDING_MINUTES]
  );
  for (const r of abandoned.rows) {
    await systemAudit('FIREWALL_LEARNING_INTERRUPTED_RECOVERY', 'firewall_audit_session', r.id, {
      hostname: r.hostname, outcome: 'failed_no_changes', message: 'start did not complete before the host was changed; marked FAILED'
    });
  }

  const { rows } = await pool.query(
    `SELECT fas.id, fas.status, h.hostname FROM firewall_audit_sessions fas JOIN hosts h ON h.id = fas.host_id
      WHERE ((fas.status = 'RUNNING' AND fas.scheduled_restore_at <= now())
             OR (fas.status = 'PENDING' AND fas.backup_path IS NOT NULL
                 AND fas.started_at < now() - ($1::int * interval '1 minute')))
        AND (fas.restore_lease_until IS NULL OR fas.restore_lease_until <= now())
      ORDER BY fas.scheduled_restore_at ASC`,
    [STALE_PENDING_MINUTES]
  );

  for (const row of rows) {
    try {
      // Hosts whose lock is taken (a deployment, a manual restore) are skipped and retried on the next pass.
      const outcome = await restoreAuditSessionById(row.id, { finalStatus: 'COMPLETED', collectLogs: true, onlyIfDue: true, lockMode: 'try' });
      if (!outcome) continue;
      const interrupted = row.status === 'PENDING';
      // System audit trail of when enforcement came back (or did not): G-02.
      await systemAudit(
        outcome.success
          ? (interrupted ? 'FIREWALL_LEARNING_INTERRUPTED_RECOVERY' : 'FIREWALL_LEARNING_AUTO_RESTORE')
          : 'FIREWALL_LEARNING_RESTORE_FAILED',
        'firewall_audit_session',
        row.id,
        outcome.success
          ? { hostname: row.hostname, automatic: true, interruptedStart: interrupted, entryCount: outcome.entryCount, restoreSkipped: !!outcome.restoreSkipped, ...(outcome.logWarning ? { logWarning: outcome.logWarning } : {}) }
          : { hostname: row.hostname, automatic: true, interruptedStart: interrupted, error: outcome.error.slice(0, 1000), attempts: outcome.attempts, nextAttemptAt: outcome.nextAttemptAt }
      );
    } catch (error: any) {
      // Unexpected (e.g. DB) error: leave the session RUNNING so the next tick retries.
      // eslint-disable-next-line no-console
      console.error(`[Audit Scheduler] Error restoring session ${row.id}:`, error?.message ?? error);
    }
  }
}

/**
 * Startup (G-07): a restore lease left by a process that died would keep its session log-only until the lease runs out
 * (up to ~55 min). A lease whose host lock is free right now belongs to no running restore (every restore holds the host
 * lock until it has written its result), so it is cleared and the session is due again at once. A lease whose host lock
 * is taken may be a live restore (of this or another instance) and is left alone. Returns the number cleared.
 */
export async function clearStaleAuditRestoreLeases(): Promise<number> {
  const { rows } = await pool.query(
    `SELECT id, host_id, restore_lease_token FROM firewall_audit_sessions
      WHERE restore_lease_token IS NOT NULL AND status IN ('PENDING', 'RUNNING')`
  );
  let cleared = 0;
  for (const r of rows) {
    const release = await tryAcquireHostLock(r.host_id).catch(() => null);
    if (!release) continue;
    try {
      const res = await pool.query(
        `UPDATE firewall_audit_sessions SET restore_lease_token = NULL, restore_lease_until = NULL
          WHERE id = $1 AND restore_lease_token = $2`,
        [r.id, r.restore_lease_token]
      );
      cleared += res.rowCount ?? 0;
    } finally {
      await release();
    }
  }
  if (cleared > 0) {
    // eslint-disable-next-line no-console
    console.log(`[Audit] Cleared ${cleared} stale restore lease(s) left by a previous process`);
  }
  return cleared;
}
