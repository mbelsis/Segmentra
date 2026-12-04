import { firewallBackend } from '@segmentra/compiler';

import { restoreAuditSession, type AuditLogSource, type AuditSshHost } from '@segmentra/executor';

import { pool } from '../db/pool.js';
import {
  cleanupSessionArtifacts, collectSessionLog, restoreBackoffMinutes, shouldNotifyRestoreFailure, systemAudit, withSessionBackend
} from '../services/audit-scheduler.js';
import { ACTIVE_TEST_SESSION_STATUSES, acquireHostLock, deploymentSucceededSince, tryAcquireHostLock, type HostLockRelease } from '../services/host-lock.js';
import { sendNotification } from '../services/notifications.js';
import { getSshCredentialForHost, sshAuthFields, type MaterializedSshCredential } from '../services/ssh-credentials.js';

/** Statuses of a policy test session that still own the host's firewall (defined with the learning ones in host-lock.ts). */
export { ACTIVE_TEST_SESSION_STATUSES };

/** Throws when the host has no management address (String(null) would make "null" the SSH target). */
export function buildAuditHost(
  host: { hostname: string; mgmt_ip: unknown; ssh_port?: number | null; firewall_backend?: string | null },
  cred: MaterializedSshCredential
): AuditSshHost {
  const ip = host.mgmt_ip ? String(host.mgmt_ip).trim().split('/')[0] : '';
  if (!ip) throw new Error(`host ${host.hostname} has no management IP`);
  return {
    hostname: host.hostname,
    ip,
    port: host.ssh_port || 22,
    ...sshAuthFields(cred),
    backend: firewallBackend(host.firewall_backend)
  };
}

/**
 * Record a restore failure while leaving the session in RUNNING so the expiry job retries it (G-02): the next
 * automatic attempt waits with the learning sessions' backoff (restore_retry_at: 2, 4, 8 ... 60 minutes; Stop can retry
 * at any time), the error and attempt count are kept in raw_log_data (`restore_error`, `restore`), and the third and
 * every tenth failure are notified (AUDIT_RESTORE_FAILED, kind policy_test).
 */
export async function markRestoreFailed(
  sessionId: string,
  error: string,
  extra: Record<string, unknown> = {}
): Promise<{ attempts: number; nextAttemptAt: string | null }> {
  // Only a session that still owns the host's firewall: a duplicate or late run must never move a COLLECTING /
  // COMPLETED / FAILED session back to RUNNING. Callers hold the host lock, so the count read here is current.
  const attemptsSoFar = await storedAttempts(sessionId);
  const { rows } = await pool.query(
    `UPDATE policy_test_sessions p
       SET status = 'RUNNING',
           scheduled_end_at = LEAST(COALESCE(p.scheduled_end_at, now()), now()),
           restore_retry_at = now() + ($5::int * interval '1 minute'),
           raw_log_data = COALESCE(p.raw_log_data, '{}'::jsonb)
             || jsonb_build_object(
                  'restore_error', $2::text,
                  'restore_failed_at', now()::text,
                  'restore', jsonb_build_object(
                    'attempts', $6::int,
                    'lastError', left($2::text, 2000),
                    'lastAttemptAt', now()::text,
                    'nextAttemptAt', (now() + ($5::int * interval '1 minute'))::text))
             || $3::jsonb
     FROM hosts h
     WHERE p.id = $1 AND h.id = p.host_id AND p.status = ANY($4::text[])
     RETURNING (p.raw_log_data->'restore'->>'attempts')::int AS attempts, p.restore_retry_at, h.hostname`,
    [sessionId, error.slice(0, 4000), JSON.stringify(extra), ACTIVE_TEST_SESSION_STATUSES, restoreBackoffMinutes(attemptsSoFar + 1), attemptsSoFar + 1]
  );
  const r = rows[0];
  if (!r) return { attempts: 0, nextAttemptAt: null };
  const attempts = Number(r.attempts) || 1;
  const nextAttemptAt = r.restore_retry_at ? new Date(r.restore_retry_at).toISOString() : null;
  // eslint-disable-next-line no-console
  console.error(`[Policy Test] Restore of session ${sessionId} (${r.hostname}) failed (attempt ${attempts}); next automatic attempt at ${nextAttemptAt}: ${error}`);
  if (shouldNotifyRestoreFailure(attempts)) {
    void sendNotification({
      eventType: 'AUDIT_RESTORE_FAILED',
      subject: `Policy test restore failing on ${r.hostname} (${attempts} attempts)`,
      body: {
        kind: 'policy_test',
        host: r.hostname,
        sessionId,
        attempts,
        lastError: error.slice(0, 500),
        nextAttemptAt,
        impact: 'Host is still running the log-only (allow-all) policy test rules'
      }
    }).catch((e) => {
      // eslint-disable-next-line no-console
      console.error('[Policy Test] Failed to send restore-failure notification:', e);
    });
  }
  return { attempts, nextAttemptAt };
}

async function storedAttempts(sessionId: string): Promise<number> {
  const { rows } = await pool.query(`SELECT COALESCE((raw_log_data->'restore'->>'attempts')::int, 0) AS n FROM policy_test_sessions WHERE id = $1`, [sessionId]);
  return Number(rows[0]?.n ?? 0);
}

export type RestoreAndCollectResult =
  | { ok: true; entryCount: number; flowCount: number; startFailed: boolean; logSource?: AuditLogSource; restoreSkipped?: boolean; logWarning?: string; truncated?: boolean }
  /** notActive: another run (Stop, expiry, recovery) already restored it; busy: lockMode 'try' and the host lock is taken. */
  | { ok: false; error: string; notActive?: boolean; busy?: boolean; status?: string; attempts?: number; nextAttemptAt?: string | null };

const SESSION_WITH_HOST = `SELECT pts.*, h.hostname, h.mgmt_ip, h.ssh_port, h.firewall_backend
                             FROM policy_test_sessions pts JOIN hosts h ON h.id = pts.host_id`;

/**
 * Restore a host's original rules for a test session, then retrieve and parse logs.
 * On restore failure the session is kept RUNNING (with the error recorded) so the
 * background expiry job retries; it is never reported as finished.
 *
 * Stop, the expiry job and interrupted-start recovery all come through here, and the claim is the host lock plus a
 * re-read of the row once it is held: only a session still in `expectStatuses` is restored, and every status write is
 * conditional on it. A second caller that waited for the lock therefore sees COLLECTING/FAILED/COMPLETED and returns
 * `notActive` instead of putting the backup back again, re-pulling logs and overwriting raw_log_data.
 *
 * `session` needs at least `id`; the row is re-read under the lock.
 */
export async function restoreAndCollectSession(
  session: { id: string; host_id: string; hostname?: string },
  opts: { hostLockHeld?: boolean; lockMode?: 'wait' | 'try'; expectStatuses?: readonly string[] } = {}
): Promise<RestoreAndCollectResult> {
  const expect = [...(opts.expectStatuses ?? ['RUNNING'])];
  // Serialized with deployments and audit sessions on the same host (see services/host-lock.ts).
  let releaseHostLock: HostLockRelease;
  if (opts.hostLockHeld) {
    releaseHostLock = async () => {};
  } else if (opts.lockMode === 'try') {
    const r = await tryAcquireHostLock(session.host_id);
    if (!r) return { ok: false, busy: true, error: `host ${session.hostname ?? session.host_id} is busy (another firewall operation holds its lock)` };
    releaseHostLock = r;
  } else {
    try {
      releaseHostLock = await acquireHostLock(session.host_id);
    } catch (e: any) {
      const msg = `Failed to restore session on ${session.hostname ?? session.host_id}: ${e?.message ?? String(e)}`;
      const f = await markRestoreFailed(session.id, msg);
      return { ok: false, error: msg, ...f };
    }
  }
  const held: { cred: MaterializedSshCredential | null } = { cred: null };
  try {
    const { rows } = await pool.query(`${SESSION_WITH_HOST} WHERE pts.id = $1`, [session.id]);
    const current = rows[0];
    if (!current || !expect.includes(current.status)) {
      return { ok: false, notActive: true, status: current?.status, error: `session is no longer ${expect.join('/')}${current ? ` (it is ${current.status})` : ''}` };
    }
    session = current;
    return await restoreLocked(current, expect, (c) => { held.cred = c; });
  } catch (e: any) {
    const msg = `Failed to restore session on ${session.hostname}: ${e?.message ?? String(e)}`;
    const f = await markRestoreFailed(session.id, msg);
    return { ok: false, error: msg, ...f };
  } finally {
    held.cred?.cleanup();
    await releaseHostLock();
  }
}

/** The restore itself; the caller holds the host lock and has checked that the session is in `expect`. */
async function restoreLocked(session: any, expect: string[], onCred: (c: MaterializedSshCredential) => void): Promise<RestoreAndCollectResult> {
  const cred = await getSshCredentialForHost(session.host_id);
  onCred(cred);
  // Restored with the backend the test started with (its backup's), even if the host's backend changed meanwhile.
  const auditHost = buildAuditHost(withSessionBackend(session), cred);

  // A deployment that succeeded after the test started already replaced the test rules; the backup is older
  // than it, so restoring would silently undo that deployment.
  const replacedByDeployment = await deploymentSucceededSince(session.host_id, session.started_at);
  if (session.backup_path && !replacedByDeployment) {
    const restore = await restoreAuditSession(auditHost, session.backup_path);
    if (!restore.success) {
      const msg = `Failed to restore original rules on ${session.hostname}: ${(restore.stderr || restore.stdout || `exit code ${restore.exitCode}`).trim()}`;
      const f = await markRestoreFailed(session.id, msg);
      return { ok: false, error: msg, ...f };
    }
  }

  // The host's rules are restored (or a deployment replaced them). From here on the session is closed whatever
  // happens to the logs: a log problem is a warning, never a reason to stay RUNNING and restore again (G-01).
  const startFailed = Boolean(session.raw_log_data?.start_failed);
  // The log is collected BEFORE a skipped restore's cleanup, which deletes the log file from the host.
  const collected = !startFailed && session.log_file_path
    ? await collectSessionLog(auditHost, session.log_file_path, `policy-test-${session.id}`)
    : null;
  const cleanupWarning = replacedByDeployment ? await cleanupSessionArtifacts(auditHost, session) : null;
  const restoreInfo = session.raw_log_data?.restore?.attempts
    ? { restore: { attempts: Number(session.raw_log_data.restore.attempts) + 1, succeededAt: new Date().toISOString() } }
    : {};
  const skippedInfo = replacedByDeployment
    ? { restoreSkipped: 'Restore skipped: a deployment succeeded on this host after the test started and replaced the test rules; the original rules were not restored over it.' }
    : {};

  if (startFailed) {
    // The test never started successfully; rules are now restored, so close it out as FAILED.
    await pool.query(
      `UPDATE policy_test_sessions
         SET status = 'FAILED', completed_at = now(), restore_retry_at = NULL,
             raw_log_data = (COALESCE(raw_log_data, '{}'::jsonb) - 'restore_error') || jsonb_build_object('restored_at', now()::text) || $3::jsonb
       WHERE id = $1 AND status = ANY($2::text[])`,
      [session.id, expect, JSON.stringify({ ...restoreInfo, ...skippedInfo, ...(cleanupWarning ? { logWarning: cleanupWarning } : {}) })]
    );
    return { ok: true, entryCount: 0, flowCount: 0, startFailed: true, restoreSkipped: replacedByDeployment };
  }

  const warnings = [collected?.warning, cleanupWarning].filter((w): w is string => !!w);
  const logData = {
    ...(collected?.log ?? { entries: [], entryCount: 0, flows: [], flowCount: 0 }),
    ...(collected?.logSource ? { log_source: collected.logSource } : {}),
    ...(warnings.length ? { logWarning: warnings.join('; ') } : {}),
    ...restoreInfo,
    ...skippedInfo,
    restored_at: new Date().toISOString(),
  };
  try {
    await pool.query(
      `UPDATE policy_test_sessions
         SET status = 'COLLECTING', completed_at = now(), restore_retry_at = NULL, raw_log_data = $2
       WHERE id = $1 AND status = ANY($3::text[])`,
      [session.id, JSON.stringify(logData), expect]
    );
  } catch (e: any) {
    // Even the bounded log could not be stored: close the session without it rather than restoring again.
    const warning = `The collected log could not be stored: ${e?.message ?? String(e)}`;
    await pool.query(
      `UPDATE policy_test_sessions
         SET status = 'COLLECTING', completed_at = now(), restore_retry_at = NULL, raw_log_data = $2
       WHERE id = $1 AND status = ANY($3::text[])`,
      [session.id, JSON.stringify({ entries: [], entryCount: 0, flows: [], flowCount: 0, logWarning: warning, ...restoreInfo, ...skippedInfo }), expect]
    );
    warnings.push(warning);
  }
  return {
    ok: true,
    entryCount: collected?.log.entryCount ?? 0,
    flowCount: collected?.log.flowCount ?? 0,
    startFailed: false,
    logSource: collected?.logSource,
    restoreSkipped: replacedByDeployment,
    truncated: collected?.log.truncated || collected?.log.flowsTruncated || false,
    ...(warnings.length ? { logWarning: warnings.join('; ') } : {}),
  };
}

export type InterruptedRecovery =
  | { outcome: 'busy' }          // the start is still running (it holds the host lock)
  | { outcome: 'not_interrupted' } // no longer DEPLOYING/PENDING once we had the lock
  | { outcome: 'failed_no_changes' } // no backup was recorded: the host's rules were not replaced
  | { outcome: 'restored' }
  | { outcome: 'restore_failed'; error: string }; // left RUNNING + start_failed: the expiry job keeps retrying

/**
 * A policy test is DEPLOYING (or PENDING) only while its start request runs, and that request holds the host lock from
 * before the row is inserted until it is RUNNING or FAILED. So a DEPLOYING session whose host lock is free was abandoned:
 * the API stopped in the middle of the start, possibly after the log-only (allow-all) policy reached the host. Restore
 * its backup like a failed start; without a backup the rules were never replaced and the session is simply FAILED.
 */
export async function recoverInterruptedTestSession(sessionId: string, reason = 'the API stopped while the test was starting'): Promise<InterruptedRecovery> {
  const first = await pool.query(`SELECT host_id FROM policy_test_sessions WHERE id = $1`, [sessionId]);
  if (!first.rows[0]) return { outcome: 'not_interrupted' };
  const release = await tryAcquireHostLock(first.rows[0].host_id);
  if (!release) return { outcome: 'busy' };
  try {
    const { rows } = await pool.query(`${SESSION_WITH_HOST} WHERE pts.id = $1 AND pts.status IN ('PENDING', 'DEPLOYING')`, [sessionId]);
    const session = rows[0];
    if (!session) return { outcome: 'not_interrupted' };
    if (!session.backup_path) {
      await pool.query(
        `UPDATE policy_test_sessions
            SET status = 'FAILED', completed_at = now(),
                raw_log_data = COALESCE(raw_log_data, '{}'::jsonb) || jsonb_build_object('start_error', $2::text, 'interrupted', true)
          WHERE id = $1`,
        [session.id, `Start interrupted (${reason}) before the host's rules were backed up; nothing was changed`]
      );
      return { outcome: 'failed_no_changes' };
    }
    const flagged = await pool.query(
      `UPDATE policy_test_sessions
          SET raw_log_data = COALESCE(raw_log_data, '{}'::jsonb)
                || jsonb_build_object('start_failed', true, 'interrupted', true, 'start_error', $2::text)
        WHERE id = $1 RETURNING raw_log_data`,
      [session.id, `Start interrupted (${reason}); restoring the backup taken at start`]
    );
    session.raw_log_data = flagged.rows[0]?.raw_log_data ?? { start_failed: true };
    const result = await restoreAndCollectSession(session, { hostLockHeld: true, expectStatuses: ['PENDING', 'DEPLOYING'] });
    return result.ok ? { outcome: 'restored' } : { outcome: 'restore_failed', error: result.error };
  } finally {
    await release();
  }
}

/** Find and recover every abandoned DEPLOYING/PENDING test (run at startup and by the expiry job). */
export async function recoverInterruptedTestSessions(): Promise<Array<{ id: string; hostname: string; result: InterruptedRecovery }>> {
  const { rows } = await pool.query(`${SESSION_WITH_HOST} WHERE pts.status IN ('PENDING', 'DEPLOYING') ORDER BY pts.started_at`);
  const out: Array<{ id: string; hostname: string; result: InterruptedRecovery }> = [];
  for (const s of rows) {
    const result = await recoverInterruptedTestSession(s.id);
    if (result.outcome !== 'busy' && result.outcome !== 'not_interrupted') out.push({ id: s.id, hostname: s.hostname, result });
  }
  return out;
}

let expiryTickRunning = false;

/**
 * One pass of the policy-test expiry job (startup and every minute): recover interrupted starts, then restore every
 * RUNNING session past its scheduled end (failed restores are retried here once their restore_retry_at backoff has
 * passed). Automatic restores, their failures and interrupted-start recoveries are audited with a system actor. Passes never overlap in this process: a restore can take longer than the interval. Hosts whose lock is taken
 * are skipped and retried on the next pass instead of blocking the job; across processes the claim in
 * restoreAndCollectSession (host lock + status re-check) keeps a session from being restored twice.
 * Returns false when skipped because the previous pass is still running.
 */
export async function processExpiredTestSessions(): Promise<boolean> {
  if (expiryTickRunning) return false;
  expiryTickRunning = true;
  try {
    try {
      for (const r of await recoverInterruptedTestSessions()) {
        // eslint-disable-next-line no-console
        console.log(`[Policy Test] Interrupted start of session ${r.id} (${r.hostname}): ${r.result.outcome}${'error' in r.result ? ` — ${r.result.error}` : ''}`);
        await systemAudit('POLICY_TEST_INTERRUPTED_RECOVERY', 'policy_test_session', r.id, {
          hostname: r.hostname, outcome: r.result.outcome, ...('error' in r.result ? { error: r.result.error.slice(0, 1000) } : {})
        });
      }
    } catch (e) {
      // eslint-disable-next-line no-console
      console.error('[Policy Test] Error recovering interrupted test sessions:', e);
    }
    const { rows } = await pool.query(
      `SELECT pts.id, pts.host_id, h.hostname
         FROM policy_test_sessions pts JOIN hosts h ON h.id = pts.host_id
        WHERE pts.status = 'RUNNING' AND pts.scheduled_end_at <= now()
          AND (pts.restore_retry_at IS NULL OR pts.restore_retry_at <= now())
        ORDER BY pts.scheduled_end_at`
    );
    for (const session of rows) {
      const result = await restoreAndCollectSession(session, { lockMode: 'try' });
      if (result.ok) {
        // eslint-disable-next-line no-console
        console.log(`[Policy Test] Auto-restored ${session.hostname}, collected ${result.entryCount} entries, ${result.flowCount} flows`);
        await systemAudit('POLICY_TEST_AUTO_RESTORE', 'policy_test_session', session.id, {
          hostname: session.hostname, automatic: true, entryCount: result.entryCount, flowCount: result.flowCount,
          restoreSkipped: !!result.restoreSkipped, startFailed: result.startFailed, ...(result.logWarning ? { logWarning: result.logWarning } : {})
        });
      } else if (!result.busy && !result.notActive) {
        // eslint-disable-next-line no-console
        console.error(`[Policy Test] Restore failed for session ${session.id} (${session.hostname}); will retry: ${result.error}`);
        await systemAudit('POLICY_TEST_RESTORE_FAILED', 'policy_test_session', session.id, {
          hostname: session.hostname, automatic: true, error: result.error.slice(0, 1000), attempts: result.attempts, nextAttemptAt: result.nextAttemptAt
        });
      }
    }
    return true;
  } finally {
    expiryTickRunning = false;
  }
}
