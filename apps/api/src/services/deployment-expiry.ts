import { acquireHostLock, HOST_LOCK_TIMEOUT_MS, tryAcquireHostLock } from './host-lock.js';
import { removeSegmentraPolicy, type SshHostInfo } from '@segmentra/executor';
import { firewallBackend } from '@segmentra/compiler';

import { pool } from '../db/pool.js';
import { claimDeploymentForStart, closeUnstartableRevert, runDeploymentInBackground, versionChangedSinceApproval } from '../routes/deployments.js';
import { createAuditEvent } from './audit.js';
import { appliedAt, SUPERSEDING_SQL } from './deployment-applied.js';
import { sendNotification } from './notifications.js';
import { getSshCredentialForHost, sshAuthFields, type MaterializedSshCredential } from './ssh-credentials.js';

/**
 * Policy expiry processor (runs every minute from index.ts).
 *
 * Each expired deployment is claimed atomically (expired=false -> true, expiry_started_at set) before anything is done,
 * so concurrent ticks / API instances never process one twice. Its status becomes EXPIRED and its outcome is stored only
 * when the action has finished: a claim without an outcome (the API stopped mid-action) is processed again at startup
 * (recoverInterruptedExpiries) or after its lease ran out, and per-host work already recorded is not repeated. The
 * expiry action was authorised
 * when the original deployment was created/approved, so automatic actions run as "system"
 * (actor NULL in the audit log):
 *
 *  - NOTIFY_ONLY: mark EXPIRED + notify.
 *  - REMOVE:      remove Segmentra's nft table / iptables chains from every host that still runs
 *                 this deployment's policy; per-host result in deployment_hosts.expiry_*.
 *  - REVERT:      per host, redeploy the version that was last actually applied on it before the
 *                 expiring one, of whatever policy set (every deployment replaces the host's whole
 *                 Segmentra ruleset; see PREVIOUS_PER_HOST_SQL), one system-created deployment per
 *                 previous deployment (no new approval, but the version must still be APPROVED or
 *                 DEPLOYED and its rules must still match what was approved).
 *
 * "Applied" means deployment_hosts.applied_at (migration 054, see deployment-applied.ts), never finished_at. Only a
 * recorded success of a later deployment counts as replacing the expiring rules on a host; one that is still running
 * there is waited for on the host lock (REMOVE here, the revert deployment in the executor), so its outcome decides.
 *
 * The outcome is stored in deployments.expiry_outcome (jsonb).
 */

const DEPLOYABLE_VERSION_STATUSES = ['APPROVED', 'DEPLOYED'];

/**
 * A host row whose deployment's rules may be on the host: SUCCEEDED, or an earlier attempt with an unknown outcome
 * (deployment_hosts.may_be_applied: interrupted by a restart/shutdown, stale-host timeout, the run failed while the host
 * was being deployed, Ansible "applied but not reachable afterwards"). The flag is sticky: a host reset to PENDING by
 * retry-failed, or SKIPPED afterwards, may still carry the rules of that earlier attempt. RUNNING hosts are not counted
 * (their outcome is being recorded).
 */
const MAY_RUN_RULES_SQL = (h: string) => `(${h}.status = 'SUCCEEDED' OR (${h}.status <> 'RUNNING' AND ${h}.may_be_applied = true))`;

/**
 * Deployments whose rules may be on hosts and so must expire: any status (QUEUED after a refused retry, FAILED,
 * PAUSED, SCHEDULED, CANCELLED, PARTIAL, SUCCEEDED) with at least one host that may run its rules, except while it is
 * being executed (status RUNNING, or a host still RUNNING: that host's outcome is not known yet; it is claimed on a later
 * tick). The start claim (claimDeploymentForStart) refuses deployments that are expired or whose expiry started, and
 * this claim refuses RUNNING ones, so a start and an expiry never both win (both are single-row conditional UPDATEs).
 */
export const EXPIRABLE_SQL = (alias: string) =>
  `(${alias}.status NOT IN ('RUNNING', 'EXPIRED')
    AND EXISTS (SELECT 1 FROM deployment_hosts edh WHERE edh.deployment_id = ${alias}.id AND ${MAY_RUN_RULES_SQL('edh')})
    AND NOT EXISTS (SELECT 1 FROM deployment_hosts erh WHERE erh.deployment_id = ${alias}.id AND erh.status = 'RUNNING'))`;

/** Same set for the "expiring soon" warning, plus deployments running right now (they will expire too). */
export const EXPIRING_SOON_SQL = (alias: string) =>
  `(${alias}.status <> 'EXPIRED'
    AND (${alias}.status = 'RUNNING'
         OR EXISTS (SELECT 1 FROM deployment_hosts edh WHERE edh.deployment_id = ${alias}.id AND ${MAY_RUN_RULES_SQL('edh')})))`;

/** True when the host row may carry the deployment's rules (see MAY_RUN_RULES_SQL). */
export function mayRunRules(h: { status: string; may_be_applied?: boolean | null }): boolean {
  return h.status === 'SUCCEEDED' || (h.status !== 'RUNNING' && h.may_be_applied === true);
}
const REMOVE_SSH_TIMEOUT_MS = 2 * 60 * 1000;
const MAX_PER_TICK = 20;
/**
 * A started expiry whose heartbeat is older than this is taken over (its process died). Longer than the longest
 * legitimate gap between heartbeats: a host-lock wait plus one REMOVE over SSH.
 */
const EXPIRY_LEASE_MS = HOST_LOCK_TIMEOUT_MS + REMOVE_SSH_TIMEOUT_MS + 10 * 60 * 1000;

/** Expiries processed side by side (each holds at most one connection of the host-lock pool). */
const MAX_CONCURRENT_EXPIRIES = 5;

/** True while a tick or the startup recovery reads which deployments to process. */
let selecting = false;
/** Expiries this process is working on or has queued (never taken over by its own tick). */
const inProgress = new Set<string>();

type ExpiryOutcome = {
  action: string;
  result: string;
  processedAt: string;
  message: string;
  revertDeploymentId?: string;
  /** Every revert deployment (one per previous deployment the hosts ran); revertDeploymentId is the first. */
  revertDeploymentIds?: string[];
  revertToVersionId?: string;
  revertToVersionNumber?: number | null;
  revertSourceDeploymentId?: string;
  hostCounts?: Record<string, number>;
};

interface ExpiringHost {
  host_id: string;
  status: string;
  /** FAILED with an unknown outcome: the rules may be on the host. */
  may_be_applied: boolean;
  /** Per-host expiry result recorded by an earlier (interrupted) attempt, if any. */
  expiry_status: string | null;
  expiry_message?: string | null;
  persistence_status?: string | null;
  hostname: string;
  mgmt_ip: string | null;
  ssh_port: number | null;
  firewall_backend: string | null;
  /** Backend the rules were deployed to (migration 071); null for older deployments. */
  applied_backend?: string | null;
  /** false: disabled in the inventory; REMOVE does not connect to it. */
  enabled?: boolean;
  superseded_by: string | null;
}

function truncate(msg: string, max = 500): string {
  const m = String(msg ?? '').trim();
  return m.length > max ? `${m.slice(0, max)}…` : m;
}

async function setHostExpiry(deploymentId: string, hostId: string, status: string, message: string) {
  await pool.query(
    `UPDATE deployment_hosts SET expiry_status=$3, expiry_message=$4, expiry_processed_at=now()
     WHERE deployment_id=$1 AND host_id=$2`,
    [deploymentId, hostId, status, truncate(message)]
  );
}

/** Finish the expiry: outcome stored and status EXPIRED in one statement (until then the claim can be resumed). */
async function saveOutcome(deploymentId: string, outcome: ExpiryOutcome) {
  await pool.query(
    `UPDATE deployments SET expiry_outcome=$2::jsonb, status='EXPIRED', expiry_heartbeat_at=now() WHERE id=$1`,
    [deploymentId, JSON.stringify(outcome)]
  );
}

async function heartbeat(deploymentId: string) {
  await pool.query(`UPDATE deployments SET expiry_heartbeat_at=now() WHERE id=$1`, [deploymentId]).catch(() => undefined);
}

/**
 * Hosts of the deployment, with the newest other deployment that replaced its rules (if any; SUPERSEDING_SQL: a recorded
 * success only, so a skip because of it is final). A later deployment still running on the host is not a reason to skip:
 * REMOVE waits for it on the host lock and looks again, a REVERT deployment does the same before it deploys the host.
 * A later deployment with the host still PENDING (paused) is not waited for: the expiry acts on the host, and when that
 * deployment is resumed its pending host applies its own rules again.
 */
async function loadHosts(dep: any): Promise<ExpiringHost[]> {
  const { rows } = await pool.query(
    `SELECT dh.host_id, dh.status, dh.may_be_applied, dh.expiry_status, dh.expiry_message, dh.persistence_status, dh.applied_backend, h.hostname, h.mgmt_ip, h.ssh_port, h.firewall_backend, h.enabled,
            (${SUPERSEDING_SQL}) AS superseded_by
     FROM deployment_hosts dh
     JOIN deployments d ON d.id = dh.deployment_id
     JOIN hosts h ON h.id = dh.host_id
     WHERE dh.deployment_id = $1
     ORDER BY h.hostname ASC`,
    [dep.id]
  );
  return rows as ExpiringHost[];
}

async function notifyExpiry(dep: any, outcome: ExpiryOutcome, extra: Record<string, unknown> = {}) {
  const label = `${dep.policy_set_name} v${dep.version_number}`;
  const subjects: Record<string, string> = {
    NOTIFIED: `Policy expired: ${label}`,
    REMOVED: `Policy expired and removed from all hosts: ${label}`,
    REMOVE_PARTIAL: `Policy expired — live removal or boot cleanup incomplete: ${label}`,
    REMOVE_FAILED: `Policy expired — automatic removal FAILED: ${label}`,
    NOTHING_TO_REMOVE: `Policy expired — no hosts needed removal: ${label}`,
    REMOVE_NOT_VERIFIED: `Policy expired — NOT removed, outcome on its hosts is unknown: ${label}`,
    NOTHING_TO_REVERT: `Policy expired — hosts already run the version they ran before, nothing to revert: ${label}`,
    REVERT_STARTED: `Policy expired — reverting to v${outcome.revertToVersionNumber ?? '?'}: ${label}`,
    NO_PREVIOUS_VERSION: `Policy expired — no previous version to revert to: ${label}`,
    REVERT_NOT_DEPLOYABLE: `Policy expired — previous version is not deployable, revert skipped: ${label}`,
    REVERT_VERSION_CHANGED: `Policy expired — previous version changed since its approval, revert refused: ${label}`,
    REVERT_NOT_STARTED: `Policy expired — automatic revert could not start: ${label}`,
    NO_HOSTS: `Policy expired — no hosts still run this policy: ${label}`,
    ERROR: `Policy expired — automatic ${outcome.action} action failed: ${label}`,
  };
  await sendNotification({
    eventType: 'POLICY_EXPIRED',
    subject: subjects[outcome.result] ?? `Policy expired: ${label}`,
    body: {
      deploymentId: dep.id,
      policySetName: dep.policy_set_name,
      versionNumber: dep.version_number,
      expiryAction: outcome.action,
      expiredAt: dep.expires_at,
      result: outcome.result,
      message: outcome.message,
      ...(outcome.revertDeploymentId ? { revertDeploymentId: outcome.revertDeploymentId } : {}),
      ...(outcome.revertDeploymentIds && outcome.revertDeploymentIds.length > 1 ? { revertDeploymentIds: outcome.revertDeploymentIds } : {}),
      ...(outcome.hostCounts ? { hostCounts: outcome.hostCounts } : {}),
      ...extra,
    },
  });
}

/** Id of the newest other deployment that replaced the rules of `dep` on the host, if any. */
async function findSupersedingDeployment(dep: any, hostId: string): Promise<string | null> {
  const { rows } = await pool.query(
    `SELECT (${SUPERSEDING_SQL}) AS id
       FROM deployment_hosts dh JOIN deployments d ON d.id = dh.deployment_id
      WHERE dh.deployment_id = $1 AND dh.host_id = $2`,
    [dep.id, hostId]
  );
  return rows[0]?.id ?? null;
}

/**
 * Message prefix of a host REMOVE left alone because this deployment's outcome on it is unknown (never SUCCEEDED, only
 * may_be_applied) while an earlier, still valid deployment's policy may be what the host runs.
 */
export const REMOVE_UNKNOWN_OUTCOME_PREFIX = 'Not removed (outcome unknown):';

/** True for a host row whose rules MAY be on the host but were never confirmed there (see MAY_RUN_RULES_SQL). */
export function outcomeUnknown(h: { status: string; may_be_applied?: boolean | null }): boolean {
  return mayRunRules(h) && h.status !== 'SUCCEEDED';
}

export function removeUnknownOutcomeMessage(prev: Pick<PreviousRow, 'deployment_id' | 'version_number' | 'policy_set_name'>): string {
  return `${REMOVE_UNKNOWN_OUTCOME_PREFIX} this deployment never reported success on the host, so it is not known whether its rules ` +
    `or those of ${prev.policy_set_name ? `"${prev.policy_set_name}" ` : ''}v${prev.version_number ?? '?'} (deployment ${prev.deployment_id}, still valid) are in place. ` +
    'Removing Segmentra\'s rules would also remove that policy, so nothing was changed. Verify the host (Active Rules / drift check), then redeploy the policy it should run or remove the expired rules by hand.';
}

/** Overall REMOVE result (pure; unit-tested). `unverified`: hosts left alone, see REMOVE_UNKNOWN_OUTCOME_PREFIX. */
export function bootRemoval(p?: { status: string; warnings: string[]; state?: string | null }) {
  if (p?.status === 'removed') return { status: 'removed', message: 'Removed from boot configuration' };
  const reason = p?.warnings.join(' | ') || p?.state || p?.status || 'no executor report';
  return { status: 'unknown', message: 'Boot cleanup unverified. Rules may return after reboot | ' + reason };
}

export function summarizeRemove(c: { removed: number; failed: number; skipped: number; unverified: number; bootUnverified?: number }): { result: string; message: string } {
  const attempted = c.removed + c.failed;
  const unverifiedNote = c.unverified
    ? ` ${c.unverified} host(s) were NOT touched: this deployment's outcome on them is unknown and an earlier, still valid policy may be what they run; verify them and redeploy or clean up by hand.`
    : '';
  if (attempted === 0) {
    return c.unverified
      ? { result: 'REMOVE_NOT_VERIFIED', message: `Nothing was removed.${unverifiedNote}` }
      : { result: 'NOTHING_TO_REMOVE', message: 'No host still ran this policy; nothing was removed.' };
  }
  const result = c.failed === 0 ? (c.unverified || c.bootUnverified ? 'REMOVE_PARTIAL' : 'REMOVED') : c.removed === 0 ? 'REMOVE_FAILED' : 'REMOVE_PARTIAL';
  return {
    result,
    message: `Removed Segmentra rules from ${c.removed}/${attempted} host(s)${c.skipped ? `, ${c.skipped} skipped` : ''}.` +
      (c.failed ? ' Hosts where removal failed still enforce the expired policy and need manual cleanup.' : '') + unverifiedNote +
      (c.bootUnverified ? ' Boot cleanup unverified on ' + c.bootUnverified + ' host(s). Check saved firewall rules before reboot.' : ''),
  };
}

/** REMOVE never connects to a host that is disabled in the inventory; the leftover rules are reported as a failure. */
export const REMOVE_HOST_DISABLED_MESSAGE = 'host is disabled; temporary rules were not removed';

export async function handleRemove(dep: any, hosts: ExpiringHost[]): Promise<{ outcome: ExpiryOutcome; details: Record<string, unknown> }> {
  const counts = { removed: 0, failed: 0, skipped: 0, unverified: 0 };
  const failures: string[] = [];
  const bootUnverified: string[] = [];
  const unverifiedHosts: string[] = [];
  // Disabled means Segmentra leaves the host alone (deployments and the REVERT deployment skip it too). FAILED, not
  // SKIPPED: the expired rules may still be enforced there, and the notification must say so.
  const failDisabled = async (h: ExpiringHost) => {
    counts.failed++;
    failures.push(`${h.hostname}: ${REMOVE_HOST_DISABLED_MESSAGE}`);
    await setHostExpiry(dep.id, h.host_id, 'FAILED', REMOVE_HOST_DISABLED_MESSAGE);
    await createAuditEvent({
      actorUserId: null,
      action: 'POLICY_EXPIRY_REMOVE_FAILED',
      entityType: 'DEPLOYMENT',
      entityId: dep.id,
      metadata: {
        automatic: true, reason: 'host_disabled', hostId: h.host_id, hostname: h.hostname,
        policySetName: dep.policy_set_name, versionNumber: dep.version_number, exitCode: null, message: REMOVE_HOST_DISABLED_MESSAGE,
      },
    });
  };

  // Hosts on which this deployment never SUCCEEDED (only may_be_applied: timeout, restart, lost connection): whether its
  // rules or the previous deployment's are on the host is not known. REMOVE deletes Segmentra's whole table / chains, so
  // it would also delete that earlier policy. Where an earlier, still valid deployment exists (same rule as REVERT:
  // PREVIOUS_PER_HOST_SQL), the host is left alone and reported; without one there is nothing else to lose and the
  // (possibly applied) expired rules are removed as before.
  const unknownIds = hosts.filter((h) => !h.expiry_status && outcomeUnknown(h) && !h.superseded_by).map((h) => h.host_id);
  const keepFor = new Map<string, PreviousRow>();
  if (unknownIds.length > 0) {
    const prevRes = await pool.query(PREVIOUS_PER_HOST_SQL, [dep.id, unknownIds]);
    for (const r of prevRes.rows as PreviousRow[]) keepFor.set(String(r.host_id), r);
  }

  // A host that is busy (deployment, learning or test session) goes to the end of the queue and is waited for there, so
  // it does not hold up the hosts that are free.
  const queue = [...hosts];
  const deferred = new Set<string>();
  for (let h = queue.shift(); h; h = queue.shift()) {
    // Resumed after an interruption: hosts already done are counted, not processed again (FAILED ones are retried).
    if (h.expiry_status === 'REMOVED') {
      counts.removed++;
      if (h.persistence_status !== 'removed') bootUnverified.push(h.hostname);
      continue;
    }
    if (h.expiry_status === 'SKIPPED') {
      if (String(h.expiry_message ?? '').startsWith(REMOVE_UNKNOWN_OUTCOME_PREFIX)) { counts.unverified++; unverifiedHosts.push(h.hostname); }
      else counts.skipped++;
      continue;
    }
    await heartbeat(dep.id);
    // SUCCEEDED hosts, and FAILED ones whose outcome is unknown (the rules may be on the host).
    if (!mayRunRules(h)) {
      counts.skipped++;
      await setHostExpiry(dep.id, h.host_id, 'SKIPPED', `Policy was not applied to this host (host status ${h.status})`);
      continue;
    }
    if (h.superseded_by) {
      counts.skipped++;
      await setHostExpiry(dep.id, h.host_id, 'SKIPPED', `Rules were replaced by later deployment ${h.superseded_by}; not removed`);
      continue;
    }
    const keep = keepFor.get(h.host_id);
    if (keep) {
      const message = removeUnknownOutcomeMessage(keep);
      counts.unverified++;
      unverifiedHosts.push(h.hostname);
      await setHostExpiry(dep.id, h.host_id, 'SKIPPED', message);
      await createAuditEvent({
        actorUserId: null,
        action: 'POLICY_EXPIRY_REMOVE_SKIPPED',
        entityType: 'DEPLOYMENT',
        entityId: dep.id,
        metadata: {
          automatic: true, reason: 'outcome_unknown', hostId: h.host_id, hostname: h.hostname, hostStatus: h.status,
          policySetName: dep.policy_set_name, versionNumber: dep.version_number,
          previousDeploymentId: keep.deployment_id, previousVersionNumber: keep.version_number, message: truncate(message),
        },
      });
      continue;
    }
    if (h.enabled === false) { await failDisabled(h); continue; }

    // Serialize with deployments and learning/test sessions on this host (see host-lock.ts), and look again for a
    // deployment that replaced these rules while we waited: removing the table would then remove the newer policy.
    // A lock timeout (another long deployment/session on the host) fails just this host: the deployment is already
    // marked EXPIRED, so aborting here would leave the remaining hosts unprocessed with no per-host record.
    let releaseHostLock: () => Promise<void>;
    try {
      if (!deferred.has(h.host_id) && queue.length > 0) {
        const free = await tryAcquireHostLock(h.host_id, { mainPool: true }).catch(() => null);
        if (!free) {
          deferred.add(h.host_id);
          queue.push(h);
          continue;
        }
        releaseHostLock = free;
      } else {
        releaseHostLock = await acquireHostLock(h.host_id);
      }
      await heartbeat(dep.id);
    } catch (e: any) {
      const message = truncate(`Removal not attempted: ${e?.message ?? String(e)}`);
      counts.failed++;
      failures.push(`${h.hostname}: ${truncate(message, 200)}`);
      await setHostExpiry(dep.id, h.host_id, 'FAILED', message);
      await createAuditEvent({
        actorUserId: null,
        action: 'POLICY_EXPIRY_REMOVE_FAILED',
        entityType: 'DEPLOYMENT',
        entityId: dep.id,
        metadata: { automatic: true, hostId: h.host_id, hostname: h.hostname, policySetName: dep.policy_set_name, versionNumber: dep.version_number, exitCode: null, message },
      });
      continue;
    }
    try {
    const supersedingNow = await findSupersedingDeployment(dep, h.host_id);
    if (supersedingNow) {
      counts.skipped++;
      await setHostExpiry(dep.id, h.host_id, 'SKIPPED', `Rules were replaced by later deployment ${supersedingNow}; not removed`);
      continue;
    }
    // Disabled while this run waited for the lock.
    const enabledNow = (await pool.query(`SELECT enabled FROM hosts WHERE id = $1`, [h.host_id])).rows[0]?.enabled;
    if (enabledNow === false) { await failDisabled(h); continue; }

    let cred: MaterializedSshCredential | null = null;
    let boot = bootRemoval();
    let success = false;
    let message: string;
    let exitCode: number | null = null;
    try {
      if (!h.mgmt_ip) throw new Error('host has no management IP');
      cred = await getSshCredentialForHost(h.host_id);
      const recorded = h.applied_backend ?? h.firewall_backend;
      const sshHost: SshHostInfo = {
        hostname: h.hostname,
        ip: String(h.mgmt_ip),
        port: Number(h.ssh_port) || 22,
        ...sshAuthFields(cred),
        // The backend the rules were deployed to, not today's inventory value: it may have been changed since.
        backend: recorded && recorded !== 'auto' ? firewallBackend(recorded) : 'auto',
      };
      const r = await removeSegmentraPolicy(sshHost, { timeoutMs: REMOVE_SSH_TIMEOUT_MS, verifyNothingLeft: true });
      success = r.success;
      exitCode = r.exitCode;
      const lastErr = String(r.stderr || '').trim().split('\n').filter(Boolean).pop() ?? '';
      message = r.success ? 'Segmentra rules removed' : `Removal failed (exit ${r.exitCode})${lastErr ? `: ${lastErr}` : ''}`;
      if (success) {
        boot = bootRemoval(r.persistence);
        message += ' (' + boot.message + ')';
      }
    } catch (e: any) {
      message = `Removal failed: ${e?.message ?? String(e)}`;
    } finally {
      cred?.cleanup();
    }

    if (success) {
      counts.removed++;
      if (boot.status !== 'removed') bootUnverified.push(h.hostname);
      // Save both outcomes together so an interrupted expiry cannot lose the warning.
      await pool.query(
        `UPDATE deployment_hosts SET expiry_status='REMOVED', expiry_message=$3, expiry_processed_at=now(),
                persistence_status=$4, persistence_method=NULL, persistence_message=$5
         WHERE deployment_id=$1 AND host_id=$2`,
        [dep.id, h.host_id, truncate(message), boot.status, truncate(boot.message, 2000)]
      );
    } else {
      await setHostExpiry(dep.id, h.host_id, 'FAILED', message);
      counts.failed++;
      failures.push(`${h.hostname}: ${truncate(message, 200)}`);
    }
    await createAuditEvent({
      actorUserId: null,
      action: success ? 'POLICY_EXPIRY_RULES_REMOVED' : 'POLICY_EXPIRY_REMOVE_FAILED',
      entityType: 'DEPLOYMENT',
      entityId: dep.id,
      metadata: {
        automatic: true,
        hostId: h.host_id,
        hostname: h.hostname,
        policySetName: dep.policy_set_name,
        versionNumber: dep.version_number,
        exitCode,
        message: truncate(message),
      },
    });
    } finally {
      await releaseHostLock();
    }
  }

  if (bootUnverified.length) Object.assign(counts, { bootUnverified: bootUnverified.length });
  const { result, message } = summarizeRemove(counts);
  return {
    outcome: { action: 'REMOVE', result, processedAt: new Date().toISOString(), message, hostCounts: { total: hosts.length, ...counts } },
    details: { ...(bootUnverified.length ? { bootUnverified } : {}), ...(failures.length ? { failures } : {}), ...(unverifiedHosts.length ? { hostsNotRemovedOutcomeUnknown: unverifiedHosts } : {}) },
  };
}

/**
 * Per host of the expiring deployment ($1; hosts $2): the other deployment, of whatever policy set (the compiler
 * replaces the host's whole Segmentra ruleset on every deployment, so what the host ran before may come from another
 * set), whose rules were applied on that host most recently BEFORE the expiring deployment's rules (applied_at, not
 * creation time: see deployment-applied.ts), whatever its status is now (an EXPIRED notify-only or a CANCELLED deployment
 * still left its rules). Left out:
 *   - deployments whose own expiry time has passed or is less than a minute away — putting those back would re-apply an
 *     expired policy, so the host gets the version applied before them instead (or none: NO_PREVIOUS_VERSION);
 *   - host rows whose rules an expiry REMOVE took off the host afterwards: REMOVE deletes Segmentra's whole table /
 *     chains, so it ends the row it expired AND every earlier one on that host (REMOVED_AFTER_SQL). A host whose last
 *     state before the expiring deployment was "removed" therefore has no previous version, the same way Active Rules
 *     (routes/troubleshoot.ts) shows no current policy for it; REVERT never reaches behind a REMOVE.
 * The previous deployment may be of the SAME version as the expiring one (`same_version`): the host then already ran
 * this version before, and going further back would downgrade it. handleRevert leaves such a host alone when that
 * deployment is permanent, and puts the version back with that deployment's own expiry when it is temporary.
 */
const REMOVED_AFTER_SQL = (h: string, d: string) => `
  EXISTS (SELECT 1 FROM deployment_hosts rm
           WHERE rm.host_id = ${h}.host_id AND rm.expiry_status = 'REMOVED'
             AND rm.expiry_processed_at >= ${appliedAt(h, d)})`;

export const PREVIOUS_PER_HOST_SQL = `
  SELECT DISTINCT ON (dhp.host_id)
         dhp.host_id, d.id AS deployment_id, d.policy_version_id, pv.version_number, pv.status AS version_status,
         d.expires_at, d.expiry_action, ps.name AS policy_set_name, d.base_policy_version_id, d.addon_policy_version_ids,
         (d.policy_version_id = de.policy_version_id
          AND d.base_policy_version_id IS NOT DISTINCT FROM de.base_policy_version_id
          AND d.addon_policy_version_ids = de.addon_policy_version_ids) AS same_version
    FROM deployment_hosts dhe
    JOIN deployments de ON de.id = dhe.deployment_id
    JOIN deployment_hosts dhp ON dhp.host_id = dhe.host_id AND dhp.deployment_id <> dhe.deployment_id
                             AND dhp.status = 'SUCCEEDED' AND COALESCE(dhp.expiry_status, '') <> 'REMOVED'
    JOIN deployments d ON d.id = dhp.deployment_id
    JOIN policy_versions pv ON pv.id = d.policy_version_id
    JOIN policy_sets ps ON ps.id = pv.policy_set_id
   WHERE dhe.deployment_id = $1
     AND dhe.host_id = ANY($2::uuid[])
     AND NOT (${REMOVED_AFTER_SQL('dhp', 'd')})
     AND (d.expires_at IS NULL OR (d.expired = false AND d.expires_at > now() + interval '1 minute'))
     AND ${appliedAt('dhp', 'd')} < ${appliedAt('dhe', 'de')}
   ORDER BY dhp.host_id, ${appliedAt('dhp', 'd')} DESC`;

export interface PreviousRow {
  host_id: string;
  deployment_id: string;
  policy_version_id: string;
  base_policy_version_id?: string | null;
  addon_policy_version_ids?: string[];
  version_number: number | null;
  version_status: string;
  expires_at: Date | string | null;
  expiry_action: string | null;
  /** Policy set of the previous version (may differ from the expiring deployment's). */
  policy_set_name?: string | null;
  /** The previous deployment applied the same version as the expiring one (the host already ran it before). */
  same_version?: boolean | null;
}

/** REVERT: the host already ran the expiring version, through a permanent deployment, before the expiring one. */
export function alreadyOnPrevious(prev: Pick<PreviousRow, 'same_version' | 'expires_at'>): boolean {
  return prev.same_version === true && !prev.expires_at;
}

/** One revert per previous deployment: hosts that ran the same previous deployment are reverted together. */
export function groupByPrevious(rows: PreviousRow[]): Array<{ prev: PreviousRow; hostIds: string[] }> {
  const groups = new Map<string, { prev: PreviousRow; hostIds: string[] }>();
  for (const r of rows) {
    const key = String(r.deployment_id);
    const g = groups.get(key);
    if (g) g.hostIds.push(String(r.host_id));
    else groups.set(key, { prev: r, hostIds: [String(r.host_id)] });
  }
  return [...groups.values()];
}

/** Per-host expiry messages of REVERT; their prefixes let a resumed attempt summarise what an earlier one did. */
export const REVERT_NO_PREVIOUS_MESSAGE = 'No previous version to revert to; expired policy is still enforced';
export const REVERT_REFUSED_NOT_DEPLOYABLE = 'Revert refused (previous version not deployable)';
export const REVERT_REFUSED_CHANGED = 'Revert refused (previous version changed since its approval)';
export const REVERT_ALREADY_ON_PREVIOUS = 'No revert needed: already on the version it ran before';
/** Host message / failure text of a revert deployment that can never start (see closeUnstartableRevert). */
export const REVERT_UNSTARTABLE_MESSAGE =
  'Not started: the revert deployment can no longer be started (its own expiry time, inherited from the deployment it would put back, has passed). ' +
  'It was closed; the expired policy is still enforced on this host. Deploy or remove a policy manually.';

export interface RevertGroup {
  deploymentId: string;
  versionId: string;
  versionNumber: number | null;
  /** Set only when the previous version belongs to another policy set than the expiring deployment. */
  policySetName?: string | null;
  hostCount: number;
  started: boolean;
  /** Not started and closed (FAILED): it can never start (past its inherited expiry). Never "start it manually". */
  unstartable?: boolean;
  sourceDeploymentId?: string;
  expiresAt?: string | null;
  expiryAction?: string | null;
}

/** Overall REVERT result from the revert deployments and the per-host refusals (pure; unit-tested). */
export function summarizeRevert(s: {
  total: number;
  groups: RevertGroup[];
  noPrevious: number;
  refusedNotDeployable: number;
  refusedChanged: number;
  refusalDetail?: string;
  /** Hosts left alone because they already ran this version (permanently) before the expiring deployment. */
  alreadyOnPrevious?: number;
}): { result: string; message: string } {
  const started = s.groups.filter((g) => g.started);
  const unstartable = s.groups.filter((g) => !g.started && g.unstartable);
  const notStarted = s.groups.filter((g) => !g.started && !g.unstartable);
  const refused = s.refusedNotDeployable + s.refusedChanged;
  const already = s.alreadyOnPrevious ?? 0;
  const notes: string[] = [];
  const unstartableNote = unstartable.length
    ? `Revert deployment(s) ${unstartable.map((g) => g.deploymentId).join(', ')} could not be started and were closed (their own expiry time, inherited from the deployment they would put back, has passed); the expired policy is still enforced on their hosts: deploy or remove a policy manually.`
    : '';
  if (notStarted.length && started.length) {
    notes.push(`Revert deployment(s) ${notStarted.map((g) => g.deploymentId).join(', ')} could not be started automatically; start them manually.`);
  }
  if (unstartableNote && (started.length || notStarted.length)) notes.push(unstartableNote);
  if (already) notes.push(`${already} host(s) already ran this version before the expired deployment and were left as they are.`);
  if (s.noPrevious) notes.push(`${s.noPrevious} host(s) had no previous version and keep the expired policy.`);
  if (refused && s.groups.length) {
    notes.push(`${refused} host(s) keep the expired policy: their previous version is not deployable or changed since its approval.`);
  }
  const tail = notes.length ? ` ${notes.join(' ')}` : '';
  const describe = (g: RevertGroup) =>
    `${g.policySetName ? `"${g.policySetName}" ` : ''}v${g.versionNumber ?? '?'} to ${g.hostCount} host(s) via deployment ${g.deploymentId}` +
    (g.expiresAt ? ` (expires ${new Date(g.expiresAt).toISOString()} with action ${g.expiryAction ?? 'NOTIFY_ONLY'}, like the deployment it puts back)` : '');

  if (started.length) return { result: 'REVERT_STARTED', message: `Redeploying ${started.map(describe).join('; ')}.${tail}` };
  if (notStarted.length) {
    return {
      result: 'REVERT_NOT_STARTED',
      message: `Revert deployment(s) ${notStarted.map((g) => g.deploymentId).join(', ')} created but could not be started automatically; start them manually.${tail}`,
    };
  }
  if (unstartable.length) return { result: 'REVERT_NOT_STARTED', message: `${unstartableNote}${tail}` };
  if (refused) {
    const changedOnly = s.refusedChanged > 0 && s.refusedNotDeployable === 0;
    return {
      result: changedOnly ? 'REVERT_VERSION_CHANGED' : 'REVERT_NOT_DEPLOYABLE',
      message: (changedOnly
        ? 'The previous version\'s rules no longer match what was approved; revert refused. The expired policy is still enforced.'
        : 'The previous version is not deployable (it must be APPROVED or DEPLOYED, with the rules that were approved); revert skipped. The expired policy is still enforced.') +
        (s.refusalDetail ? ` ${s.refusalDetail}` : '') + tail,
    };
  }
  if (s.noPrevious) {
    return {
      result: 'NO_PREVIOUS_VERSION',
      message: 'No previous version to revert to. The expired policy is still enforced on its hosts; deploy or remove a policy manually.' +
        (already ? ` (${already} other host(s) already ran this version before and were left as they are.)` : ''),
    };
  }
  if (already) {
    return {
      result: 'NOTHING_TO_REVERT',
      message: `Nothing to revert: ${already} host(s) already ran this version, through a deployment that does not expire, before the expired deployment. They keep it.`,
    };
  }
  return { result: 'NO_HOSTS', message: 'No host still runs this policy; nothing to revert.' };
}

/** Label of the previous version: its policy set is named when it is not the expiring deployment's. */
function previousLabel(dep: any, prev: PreviousRow): string {
  const other = prev.policy_set_name && prev.policy_set_name !== dep.policy_set_name ? `"${prev.policy_set_name}" ` : '';
  return `${other}v${prev.version_number}`;
}

/**
 * Start a QUEUED revert deployment. `unstartable`: the claim was refused and the deployment was still QUEUED, which for
 * a revert deployment (no approval, never claimed by an expiry) means its inherited expires_at has passed, e.g. when an
 * interrupted expiry is resumed after a long outage. Nobody can start it later either (Start answers
 * deployment_expired), so it is closed as FAILED and its hosts on the expired deployment go from REVERT_QUEUED to
 * FAILED (closeUnstartableRevert) instead of waiting forever.
 */
async function startRevertDeployment(id: string): Promise<{ started: boolean; unstartable?: boolean }> {
  // Pre-authorised by the original deployment: start without a new approval.
  if (await claimDeploymentForStart(id, ['QUEUED'])) {
    runDeploymentInBackground(id, undefined, '[Policy Expiry Revert]');
    return { started: true };
  }
  const closed = await closeUnstartableRevert(id, REVERT_UNSTARTABLE_MESSAGE);
  if (closed) return { started: false, unstartable: true };
  // Not QUEUED any more: somebody started (or cancelled) it meanwhile; its own outcome is recorded by that run.
  const cur = await pool.query(`SELECT status FROM deployments WHERE id = $1`, [id]);
  return { started: Boolean(cur.rows[0]) && cur.rows[0].status !== 'QUEUED' };
}

/**
 * Create the revert deployment of one group (hosts that ran the same previous deployment `prev`) and mark its hosts
 * REVERT_QUEUED, in one transaction.
 *
 * Expiry of what is put back: when `prev` was itself temporary (expires_at still in the future; PREVIOUS_PER_HOST_SQL
 * never returns an expired one), the revert deployment inherits its expires_at and expiry_action, so the version expires
 * on its original schedule. Supersede rule (unchanged, SUPERSEDING_SQL): when `prev` later expires, its hosts count as
 * superseded by the revert deployment (applied later), so `prev` itself does nothing there; the revert deployment
 * expires at the same moment and runs the action instead (REVERT then looks past `prev`'s version).
 */
async function createRevertDeployment(dep: any, prev: PreviousRow, groupHosts: ExpiringHost[]): Promise<any> {
  const notes = `Automatic revert: deployment ${dep.id} expired`;
  const hostIds = groupHosts.map((h) => h.host_id);
  const inheritExpiry = prev.expires_at ? { expiresAt: prev.expires_at, action: prev.expiry_action || 'NOTIFY_ONLY' } : null;
  const client = await pool.connect();
  let revertDep: any;
  try {
    await client.query('BEGIN');
    const ins = await client.query(
      `INSERT INTO deployments (policy_version_id, mode, target_query, target_count, created_by, status,
                                requires_approval, notes, revert_of_deployment_id, expires_at, expiry_action,
                                base_policy_version_id, addon_policy_version_ids)
       VALUES ($1, 'FULL', $2, $3, $4, 'QUEUED', false, $5, $6, $7, $8,
               (SELECT p.base_policy_version_id FROM deployments p WHERE p.id = $9),
               COALESCE((SELECT p.addon_policy_version_ids FROM deployments p WHERE p.id = $9), '{}'))
       RETURNING *`,
      [prev.policy_version_id, { tags: [], vlans: [], hosts: hostIds }, hostIds.length, dep.created_by ?? null, notes, dep.id,
        inheritExpiry?.expiresAt ?? null, inheritExpiry?.action ?? 'NOTIFY_ONLY', prev.deployment_id]
    );
    revertDep = ins.rows[0];
    await client.query(
      `INSERT INTO deployment_hosts (deployment_id, host_id) SELECT $1, unnest($2::uuid[]) ON CONFLICT DO NOTHING`,
      [revertDep.id, hostIds]
    );
    await client.query(
      `UPDATE deployment_hosts SET expiry_status='REVERT_QUEUED', expiry_message=$3, expiry_processed_at=now()
       WHERE deployment_id=$1 AND host_id = ANY($2::uuid[])`,
      [dep.id, hostIds, `Reverting to ${previousLabel(dep, prev)} via deployment ${revertDep.id}`]
    );
    await client.query('COMMIT');
  } catch (e) {
    await client.query('ROLLBACK').catch(() => {});
    throw e;
  } finally {
    client.release();
  }

  await createAuditEvent({
    actorUserId: null,
    action: 'DEPLOYMENT_CREATED',
    entityType: 'DEPLOYMENT',
    entityId: revertDep.id,
    metadata: {
      automatic: true,
      reason: notes,
      revertOfDeploymentId: dep.id,
      revertSourceDeploymentId: prev.deployment_id,
      policySetName: prev.policy_set_name ?? dep.policy_set_name,
      policyVersionNumber: prev.version_number,
      expiredPolicySetName: dep.policy_set_name,
      expiredVersionNumber: dep.version_number,
      deploymentMode: 'FULL',
      targetType: 'Hosts',
      targetHosts: groupHosts.map((h) => h.hostname),
      targetCount: hostIds.length,
      onBehalfOfUserId: dep.created_by ?? null,
      ...(inheritExpiry ? { expiresAt: new Date(inheritExpiry.expiresAt).toISOString(), expiryAction: inheritExpiry.action, expiryInheritedFrom: prev.deployment_id } : {}),
    },
  });
  return revertDep;
}

export async function handleRevert(dep: any, hosts: ExpiringHost[]): Promise<{ outcome: ExpiryOutcome; details: Record<string, unknown> }> {
  const groups: RevertGroup[] = [];

  // Resumed after an interruption: revert deployments the earlier attempt created are reused (started when still
  // QUEUED), never created twice; their hosts are REVERT_QUEUED already.
  const existing = await pool.query(
    `SELECT d.id, d.status, d.started_at, d.policy_version_id, pv.version_number, d.target_count, d.expires_at, d.expiry_action,
            ps.name AS policy_set_name
       FROM deployments d JOIN policy_versions pv ON pv.id = d.policy_version_id JOIN policy_sets ps ON ps.id = pv.policy_set_id
      WHERE d.revert_of_deployment_id = $1
      ORDER BY d.created_at ASC`,
    [dep.id]
  );
  for (const r of existing.rows) {
    // FAILED without ever having started: closed as unstartable by an earlier attempt.
    const st = r.status === 'QUEUED'
      ? await startRevertDeployment(String(r.id))
      : r.status === 'FAILED' && !r.started_at ? { started: false, unstartable: true } : { started: true };
    groups.push({
      deploymentId: String(r.id), versionId: String(r.policy_version_id), versionNumber: r.version_number,
      policySetName: r.policy_set_name && r.policy_set_name !== dep.policy_set_name ? r.policy_set_name : null,
      hostCount: Number(r.target_count) || 0, started: st.started, ...(st.unstartable ? { unstartable: true } : {}), expiresAt: r.expires_at ? new Date(r.expires_at).toISOString() : null,
      expiryAction: r.expires_at ? r.expiry_action : null,
    });
  }

  // Hosts not handled by an earlier attempt.
  const todo = hosts.filter((h) => !h.expiry_status);
  for (const h of todo) {
    if (!mayRunRules(h)) {
      await setHostExpiry(dep.id, h.host_id, 'SKIPPED', `Policy was not applied to this host (host status ${h.status})`);
    } else if (h.superseded_by) {
      await setHostExpiry(dep.id, h.host_id, 'SKIPPED', `Rules were replaced by later deployment ${h.superseded_by}; not reverted`);
    }
  }
  const candidates = todo.filter((h) => mayRunRules(h) && !h.superseded_by);

  let refusalDetail: string | undefined;
  let firstRefused: PreviousRow | undefined;
  if (candidates.length > 0) {
    // What each host actually ran before (per host: hosts may have got their previous version through different
    // deployments, or different previous versions).
    const prevRes = await pool.query(PREVIOUS_PER_HOST_SQL, [dep.id, candidates.map((h) => h.host_id)]);
    const prevRows = prevRes.rows as PreviousRow[];
    const withPrev = new Set(prevRows.map((r) => String(r.host_id)));
    for (const h of candidates) {
      if (!withPrev.has(h.host_id)) await setHostExpiry(dep.id, h.host_id, 'SKIPPED', REVERT_NO_PREVIOUS_MESSAGE);
    }

    // Hosts that already ran this version before, through a deployment that does not expire: nothing to put back.
    // Going further back (the version before that) would downgrade them.
    const settled = prevRows.filter((r) => alreadyOnPrevious(r));
    for (const r of settled) {
      await setHostExpiry(dep.id, String(r.host_id), 'SKIPPED',
        `${REVERT_ALREADY_ON_PREVIOUS} (${previousLabel(dep, r)}, applied by deployment ${r.deployment_id}, which does not expire); left as it is`);
    }

    for (const g of groupByPrevious(prevRows.filter((r) => !alreadyOnPrevious(r)))) {
      await heartbeat(dep.id);
      const prev = g.prev;
      const groupHosts = candidates.filter((h) => g.hostIds.includes(h.host_id));
      let refusal: { code: string; message: string } | null = null;
      if (!DEPLOYABLE_VERSION_STATUSES.includes(prev.version_status)) {
        refusal = {
          code: 'version_not_deployable',
          message: `${REVERT_REFUSED_NOT_DEPLOYABLE}: ${previousLabel(dep, prev)} is ${prev.version_status} (must be APPROVED or DEPLOYED); the expired policy is still enforced`,
        };
      } else if (await versionChangedSinceApproval(String(prev.policy_version_id))) {
        refusal = {
          code: 'version_changed_since_approval',
          message: `${REVERT_REFUSED_CHANGED}: the rules of ${previousLabel(dep, prev)} no longer match what was approved; the expired policy is still enforced`,
        };
      }
      if (refusal) {
        for (const h of groupHosts) await setHostExpiry(dep.id, h.host_id, 'SKIPPED', refusal.message);
        refusalDetail ??= refusal.message.replace(/^Revert refused \([^)]*\): /, '');
        firstRefused ??= prev;
        await createAuditEvent({
          actorUserId: null,
          action: 'POLICY_EXPIRY_REVERT_REFUSED',
          entityType: 'DEPLOYMENT',
          entityId: dep.id,
          metadata: {
            automatic: true,
            reason: refusal.code,
            message: refusal.message,
            policySetName: dep.policy_set_name,
            versionNumber: dep.version_number,
            revertToVersionId: prev.policy_version_id,
            revertToVersionNumber: prev.version_number,
            revertToPolicySetName: prev.policy_set_name ?? dep.policy_set_name,
            revertSourceDeploymentId: prev.deployment_id,
            hosts: groupHosts.map((h) => h.hostname),
          },
        });
        continue;
      }
      const revertDep = await createRevertDeployment(dep, prev, groupHosts);
      const st = await startRevertDeployment(String(revertDep.id));
      groups.push({
        deploymentId: String(revertDep.id), versionId: String(prev.policy_version_id), versionNumber: prev.version_number,
        policySetName: prev.policy_set_name && prev.policy_set_name !== dep.policy_set_name ? prev.policy_set_name : null,
        hostCount: groupHosts.length, started: st.started, ...(st.unstartable ? { unstartable: true } : {}), sourceDeploymentId: String(prev.deployment_id),
        expiresAt: prev.expires_at ? new Date(prev.expires_at).toISOString() : null,
        expiryAction: prev.expires_at ? prev.expiry_action ?? 'NOTIFY_ONLY' : null,
      });
    }
  }

  // Summarise from what is recorded on the hosts (also covers what an interrupted earlier attempt did).
  const recorded = await pool.query(
    `SELECT host_id, expiry_status, expiry_message FROM deployment_hosts WHERE deployment_id = $1`,
    [dep.id]
  );
  const msgs = recorded.rows.filter((r: any) => r.expiry_status === 'SKIPPED').map((r: any) => String(r.expiry_message ?? ''));
  const hostnameOf = new Map(hosts.map((h) => [h.host_id, h.hostname]));
  const withoutPrevious = recorded.rows
    .filter((r: any) => r.expiry_status === 'SKIPPED' && String(r.expiry_message ?? '').startsWith(REVERT_NO_PREVIOUS_MESSAGE))
    .map((r: any) => hostnameOf.get(String(r.host_id)) ?? String(r.host_id));
  const summary = summarizeRevert({
    total: hosts.length,
    groups,
    noPrevious: msgs.filter((m: string) => m.startsWith(REVERT_NO_PREVIOUS_MESSAGE)).length,
    refusedNotDeployable: msgs.filter((m: string) => m.startsWith(REVERT_REFUSED_NOT_DEPLOYABLE)).length,
    refusedChanged: msgs.filter((m: string) => m.startsWith(REVERT_REFUSED_CHANGED)).length,
    alreadyOnPrevious: msgs.filter((m: string) => m.startsWith(REVERT_ALREADY_ON_PREVIOUS)).length,
    refusalDetail,
  });
  const reverting = groups.reduce((n, g) => n + g.hostCount, 0);
  const first = groups[0];
  return {
    outcome: {
      action: 'REVERT',
      result: summary.result,
      processedAt: new Date().toISOString(),
      message: summary.message,
      ...(first
        ? {
            revertDeploymentId: first.deploymentId,
            revertDeploymentIds: groups.map((g) => g.deploymentId),
            revertToVersionId: first.versionId,
            revertToVersionNumber: first.versionNumber,
            ...(first.sourceDeploymentId ? { revertSourceDeploymentId: first.sourceDeploymentId } : {}),
          }
        : firstRefused
          ? { revertToVersionId: firstRefused.policy_version_id, revertToVersionNumber: firstRefused.version_number, revertSourceDeploymentId: firstRefused.deployment_id }
          : {}),
      ...(summary.result === 'NO_HOSTS' ? {} : { hostCounts: { total: hosts.length, reverting, skipped: hosts.length - reverting } }),
    },
    // Named in the notification when some hosts were reverted and others had nothing to go back to.
    details: groups.length && withoutPrevious.length ? { hostsWithoutPreviousVersion: withoutPrevious } : {},
  };
}

/**
 * Unexpired REVERT deployments whose expiry would put `versionId` back on at least one host (archive check, fix for
 * "archived the version a pending revert needs"). Same per-host rule as the revert itself (PREVIOUS_PER_HOST_SQL), over
 * the hosts that may run the deployment's rules and are not superseded; like the revert, of any policy set.
 */
export async function pendingRevertsToVersion(versionId: string): Promise<Array<{ id: string; expires_at: string }>> {
  const { rows: deps } = await pool.query(
    `SELECT d.id, d.expires_at, NULL::uuid[] AS needed FROM deployments d
      WHERE d.expiry_action = 'REVERT' AND d.expired = false AND d.expires_at IS NOT NULL
        AND ${EXPIRING_SOON_SQL('d')}
      UNION ALL
     SELECT d.id, d.expires_at, ARRAY[r.policy_version_id, r.base_policy_version_id] || r.addon_policy_version_ids AS needed
       FROM deployments r JOIN deployments d ON d.id = r.revert_of_deployment_id
      WHERE r.status IN ('QUEUED', 'SCHEDULED', 'PAUSED', 'RUNNING')
      ORDER BY expires_at ASC`
  );
  const out: Array<{ id: string; expires_at: string }> = [];
  const needsVersion = (ids: (string | null | undefined)[]) => ids.some((id) => id?.toLowerCase() === versionId.toLowerCase());
  for (const d of deps) {
    if (d.needed) {
      if (needsVersion(d.needed)) out.push({ id: String(d.id), expires_at: d.expires_at });
      continue;
    }
    const hostRes = await pool.query(
      `SELECT dh.host_id FROM deployment_hosts dh JOIN deployments d ON d.id = dh.deployment_id
        WHERE dh.deployment_id = $1 AND ${MAY_RUN_RULES_SQL('dh')} AND (${SUPERSEDING_SQL}) IS NULL`,
      [d.id]
    );
    const hostIds = hostRes.rows.map((r: any) => String(r.host_id));
    if (hostIds.length === 0) continue;
    const prev = await pool.query(PREVIOUS_PER_HOST_SQL, [d.id, hostIds]);
    // Hosts that keep what they run (alreadyOnPrevious) need no revert deployment, so they need no version either.
    if (prev.rows.some((r: PreviousRow) => !alreadyOnPrevious(r) && needsVersion([r.policy_version_id, r.base_policy_version_id, ...(r.addon_policy_version_ids ?? [])]))) out.push({ id: String(d.id), expires_at: d.expires_at });
  }
  return [...new Map(out.map((d) => [d.id, d])).values()];
}

type ExpiryRunOptions = { resume?: boolean; force?: boolean };

/**
 * Claim + process one expired deployment. Returns false if someone else claimed it first.
 * `resume`: take over a claim whose action never finished (startup recovery with `force`, or an expired lease).
 */
export async function processExpiredDeployment(deploymentId: string, opts: ExpiryRunOptions = {}): Promise<boolean> {
  if (inProgress.has(deploymentId)) return false;
  inProgress.add(deploymentId); // before the claim: two callers in this process never both take over one claim
  try {
    return await claimAndRun(deploymentId, opts);
  } finally {
    inProgress.delete(deploymentId);
  }
}

async function claimAndRun(deploymentId: string, opts: ExpiryRunOptions): Promise<boolean> {
  const claim = opts.resume
    ? await pool.query(
        `UPDATE deployments SET expiry_heartbeat_at=now(), expiry_started_at=COALESCE(expiry_started_at, now())
         WHERE id=$1 AND expired=true AND expiry_outcome IS NULL AND expiry_started_at IS NOT NULL
           AND ($2::boolean OR expiry_heartbeat_at IS NULL OR expiry_heartbeat_at < now() - ($3::bigint * interval '1 millisecond'))
         RETURNING id`,
        [deploymentId, opts.force === true, EXPIRY_LEASE_MS]
      )
    : await pool.query(
        `UPDATE deployments SET expired=true, expiry_started_at=now(), expiry_heartbeat_at=now()
         WHERE id=$1 AND expired=false AND ${EXPIRABLE_SQL('deployments')}
           AND expires_at IS NOT NULL AND expires_at <= now()
         RETURNING id`,
        [deploymentId]
      );
  if (!claim.rows[0]) return false;
  return runExpiry(deploymentId, opts.resume === true);
}

/** Jobs waiting for one of the MAX_CONCURRENT_EXPIRIES slots, shared by all ticks and the startup recovery. */
const waiting: Array<() => Promise<void>> = [];
let activeSlots = 0;

function fillSlots(): void {
  while (activeSlots < MAX_CONCURRENT_EXPIRIES && waiting.length > 0) {
    const job = waiting.shift()!;
    activeSlots++;
    void job().finally(() => {
      activeSlots--;
      fillSlots();
    });
  }
}

/**
 * Process one expiry as soon as a slot is free. Several run side by side, because a REMOVE may wait for a busy host's
 * lock (up to SEGMENTRA_HOST_LOCK_TIMEOUT_MS) and must not hold up the others. The id is reserved at once, so a later
 * tick does not pick it again. Resolves to false (after logging) on an error.
 */
function enqueueExpiry(deploymentId: string, opts: ExpiryRunOptions = {}): Promise<boolean> {
  inProgress.add(deploymentId);
  return new Promise((resolve) => {
    waiting.push(async () => {
      let done = false;
      try {
        done = await claimAndRun(deploymentId, opts);
      } catch (e) {
        // eslint-disable-next-line no-console
        console.error(`[Policy Expiry] Error ${opts.resume ? 'resuming' : 'processing'} deployment ${deploymentId}:`, e);
      } finally {
        inProgress.delete(deploymentId);
        resolve(done);
      }
    });
    fillSlots();
  });
}

async function runExpiry(deploymentId: string, resumed: boolean): Promise<boolean> {
  const { rows } = await pool.query(
    `SELECT d.*, pv.version_number, pv.policy_set_id, ps.name AS policy_set_name
     FROM deployments d
     JOIN policy_versions pv ON pv.id = d.policy_version_id
     JOIN policy_sets ps ON ps.id = pv.policy_set_id
     WHERE d.id=$1`,
    [deploymentId]
  );
  const dep = rows[0];
  const action: string = dep?.expiry_action || 'NOTIFY_ONLY';
  if (resumed) {
    // eslint-disable-next-line no-console
    console.warn(`[Policy Expiry] Resuming the interrupted ${action} expiry of deployment ${deploymentId}`);
  }
  // Hosts this deployment never started (QUEUED/SCHEDULED/PAUSED when it expired) are not deployed any more, and the
  // scheduler must not pick it up (the start claim refuses it anyway: expired=true).
  await pool.query(
    `UPDATE deployment_hosts SET status='SKIPPED', finished_at=now(), message=$2
      WHERE deployment_id=$1 AND status IN ('PENDING', 'PAUSED')`,
    [deploymentId, 'Not deployed: the deployment expired before this host was deployed']
  );
  await pool.query(`UPDATE deployments SET scheduled_at=NULL WHERE id=$1 AND scheduled_at IS NOT NULL`, [deploymentId]);

  let outcome: ExpiryOutcome;
  let details: Record<string, unknown> = {};
  try {
    if (action === 'REMOVE' || action === 'REVERT') {
      const hosts = await loadHosts(dep);
      ({ outcome, details } = action === 'REMOVE' ? await handleRemove(dep, hosts) : await handleRevert(dep, hosts));
    } else {
      outcome = { action, result: 'NOTIFIED', processedAt: new Date().toISOString(), message: 'Deployment expired. The policy is still enforced on its hosts (notify-only).' };
    }
  } catch (e: any) {
    outcome = { action, result: 'ERROR', processedAt: new Date().toISOString(), message: truncate(`Automatic ${action} failed: ${e?.message ?? String(e)}`) };
    // eslint-disable-next-line no-console
    console.error(`[Policy Expiry] ${action} for deployment ${deploymentId} failed:`, e);
  }

  // Audit first, then the outcome: a crash in between repeats the (idempotent) action and the audit event, it never
  // loses it.
  await createAuditEvent({
    actorUserId: null,
    action: 'POLICY_EXPIRED',
    entityType: 'DEPLOYMENT',
    entityId: deploymentId,
    metadata: {
      automatic: true,
      policySetName: dep?.policy_set_name,
      versionNumber: dep?.version_number,
      expiryAction: action,
      result: outcome.result,
      message: outcome.message,
      ...(resumed ? { resumedAfterInterruption: true } : {}),
      ...(outcome.revertDeploymentId ? { revertDeploymentId: outcome.revertDeploymentId } : {}),
      ...(outcome.hostCounts ? { hostCounts: outcome.hostCounts } : {}),
    },
  });
  await saveOutcome(deploymentId, outcome);
  await notifyExpiry(dep, outcome, details);
  // eslint-disable-next-line no-console
  console.log(`[Policy Expiry] Deployment ${deploymentId} (${dep?.policy_set_name} v${dep?.version_number}) expired: ${action} -> ${outcome.result}`);
  return true;
}

/**
 * Startup (primary instance): finish every expiry a previous process claimed but never completed. Their action is
 * resumed (REMOVE skips hosts already done, REVERT reuses an existing revert deployment).
 */
export async function recoverInterruptedExpiries(): Promise<number> {
  // Shares the tick's selection guard: started in the background after the HTTP server listens (index.ts), so a tick
  // that fires meanwhile sees the flag (taken before any await); a tick that is selecting is waited for. Once the ids
  // are reserved (inProgress) ticks may run alongside: a slow host in here does not hold up other expiries.
  while (selecting) await new Promise((r) => setTimeout(r, 1000));
  selecting = true;
  let runs: Array<Promise<boolean>>;
  try {
    const { rows } = await pool.query(
      `SELECT id FROM deployments
        WHERE expired = true AND expiry_outcome IS NULL AND expiry_started_at IS NOT NULL
        ORDER BY expiry_started_at ASC`
    );
    runs = rows.map((r) => String(r.id)).filter((id) => !inProgress.has(id)).map((id) => enqueueExpiry(id, { resume: true, force: true }));
  } finally {
    selecting = false;
  }
  return (await Promise.all(runs)).filter(Boolean).length;
}

/** Send "expiring soon" warnings (24 hours before expiry), at most once per 24h per deployment. */
async function sendExpiringSoonWarnings() {
  const { rows: expiringSoon } = await pool.query(
    `SELECT d.id, d.expires_at, d.expiry_action, pv.version_number, ps.name as policy_set_name
     FROM deployments d
     JOIN policy_versions pv ON pv.id = d.policy_version_id
     JOIN policy_sets ps ON ps.id = pv.policy_set_id
     WHERE d.expires_at IS NOT NULL
       AND d.expires_at > now()
       AND d.expires_at <= now() + interval '24 hours'
       AND d.expired = false
       AND ${EXPIRING_SOON_SQL('d')}
       AND (d.expiring_soon_notified_at IS NULL OR d.expiring_soon_notified_at < now() - interval '24 hours')
       AND NOT EXISTS (
         -- warnings sent before migration 048 (no claim column yet)
         SELECT 1 FROM notification_log nl
         WHERE nl.event_type = 'POLICY_EXPIRING_SOON'
           AND nl.payload::text LIKE '%' || d.id::text || '%'
           AND nl.created_at > now() - interval '24 hours'
       )`
  );

  for (const dep of expiringSoon) {
    // Claim before sending: two ticks (or processes) never both send the warning.
    const claimed = await pool.query(
      `UPDATE deployments SET expiring_soon_notified_at = now()
        WHERE id = $1 AND (expiring_soon_notified_at IS NULL OR expiring_soon_notified_at < now() - interval '24 hours')
        RETURNING id`,
      [dep.id]
    );
    if (!claimed.rows[0]) continue;
    const hoursLeft = Math.round((new Date(dep.expires_at).getTime() - Date.now()) / 3600000);
    await sendNotification({
      eventType: 'POLICY_EXPIRING_SOON',
      subject: `Policy expiring ${hoursLeft < 1 ? 'in under an hour' : `in ${hoursLeft}h`}: ${dep.policy_set_name} v${dep.version_number}`,
      body: {
        deploymentId: dep.id,
        policySetName: dep.policy_set_name,
        versionNumber: dep.version_number,
        expiresAt: dep.expires_at,
        expiryAction: dep.expiry_action,
        hoursRemaining: hoursLeft,
      },
    });
  }
}

/** One tick of the expiry job. Errors in one deployment never stop the others. Resolves when what it started is done. */
export async function processExpiredDeployments(): Promise<number> {
  if (selecting) return 0; // the startup recovery or another tick is choosing its deployments
  selecting = true;
  let runs: Array<Promise<boolean>> = [];
  try {
    // Expiries of an earlier tick that are still waiting for a host count towards the limit.
    const room = Math.max(0, MAX_PER_TICK - inProgress.size);
    // Claims whose process died without finishing (lease expired) are resumed first.
    const stale = await pool.query(
      `SELECT id FROM deployments
        WHERE expired = true AND expiry_outcome IS NULL AND expiry_started_at IS NOT NULL
          AND (expiry_heartbeat_at IS NULL OR expiry_heartbeat_at < now() - ($1::bigint * interval '1 millisecond'))
          AND NOT (id = ANY($2::uuid[]))
        ORDER BY expiry_started_at ASC
        LIMIT $3`,
      [EXPIRY_LEASE_MS, [...inProgress], room]
    );
    const due = await pool.query(
      `SELECT id FROM deployments
       WHERE expires_at IS NOT NULL AND expires_at <= now() AND expired = false
         AND ${EXPIRABLE_SQL('deployments')}
         AND NOT (id = ANY($1::uuid[]))
       ORDER BY expires_at ASC
       LIMIT $2`,
      [[...inProgress], room]
    );
    runs = [
      ...stale.rows.map((r) => enqueueExpiry(String(r.id), { resume: true })),
      ...due.rows.map((r) => enqueueExpiry(String(r.id))),
    ];
  } finally {
    selecting = false;
  }
  // Not after the runs: one that waits for a busy host would hold the warnings back.
  try {
    await sendExpiringSoonWarnings();
  } catch (e) {
    // eslint-disable-next-line no-console
    console.error('[Policy Expiry] Error sending expiring-soon warnings:', e);
  }
  return (await Promise.all(runs)).filter(Boolean).length;
}
