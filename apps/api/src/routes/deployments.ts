import { execFile } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';

import { Router } from 'express';
import { z } from 'zod';

import { compileHostPolicy, firewallBackend, type FirewallBackend, type RuleDirection } from '@segmentra/compiler';
import { DEFAULT_ANSIBLE_TIMEOUT_MS, SEGMENTRA_MANAGER_PY } from '@segmentra/executor';
import { ansibleRunPrintsMarkers, ansibleRunStarted, parseAnsibleHostMarkers, parseAnsibleRecap, runAnsiblePlaybook, runSshDeployment, checkHostReadiness, checkHostPersistence, checkPrivateKey, persistenceSummary, readHostFirewallRules, type AnsibleAgentKey, type AnsibleHostMarkers, type AnsibleHostOutcome, type PersistenceResult, type SshHost, type SshHostInfo } from '@segmentra/executor';

import { PolicyLayerError, baseVersionProblem, currentBaseVersionId, layeredRuleRows } from '../services/policy-layers.js';
import { isSameProjectRule, sourceSetName } from '../services/host-projects.js';
import { automaticRefreshProblem } from '../services/blueprint-auto-update.js';
import { addonVersionsOfHost, addonScopeIssues, addonVersionIdsForDeployment, addonVersionProblem, loadAddonContext, normalizeAddonIds, versionIsAddon, withAddons } from '../services/policy-addons.js';
import { pool } from '../db/pool.js';
import { env } from '../lib/env.js';
import { clampPagination, countHostStatuses, finalDeploymentStatus, hostDeploymentTimeoutMs, isSafeAnsibleUsername, type FinalDeploymentStatus, type HostStatusCounts } from '../lib/deployment-status.js';
import { versionContentHash } from '../lib/policy-editors.js';
import { requireAuth, requireRole } from '../middleware/auth.js';
import { addDestinationSets, compilerDestination, getProtectedDestinations } from '../services/forward-rules.js';
import { getDockerCompileInput } from '../services/swarm.js';
import { acquireHostLock, acquireHostLocks } from '../services/host-lock.js';
import { createAuditEvent } from '../services/audit.js';
import { checkFirstDeploymentReadiness, FIRST_POLICY_HOST_SQL } from '../services/deployment-readiness.js';
import { REVERT_SUPERSEDED_PREFIX, revertSupersededMessage, supersededRevertHosts, UNKNOWN_OUTCOME_APPLIED_AT_SQL } from '../services/deployment-applied.js';
import { getSshCredentialForHost, loadSshCredential, materializeSshCredential, sshAuthFields, type MaterializedSshCredential } from '../services/ssh-credentials.js';
import { checkDeploymentSafety } from '../services/safety-check.js';
import { hostSshPorts, isDeploymentHighRisk } from '../services/high-risk.js';
import { selfApprovalAllowed } from '../services/approval-setting.js';
import { notifyDeploymentEvent, operationalLogRetentionDays } from '../services/notifications.js';
import { getManagementVlanCidrs, isManagementVlanError } from '../services/management-vlan.js';
import { claimOwnership, isOwnedElsewhere, isPrimaryInstance, releaseOwnership } from '../services/instance-lock.js';

export const deploymentsRouter = Router();
deploymentsRouter.use(requireAuth);

// Stale host timeout (default >= 60 min, env SEGMENTRA_HOST_DEPLOYMENT_TIMEOUT_MS); see hostDeploymentTimeoutMs.
const HOST_DEPLOYMENT_TIMEOUT_MS = hostDeploymentTimeoutMs(process.env, DEFAULT_ANSIBLE_TIMEOUT_MS);

/** Policy version statuses that may be deployed. */
const DEPLOYABLE_VERSION_STATUSES = ['APPROVED', 'DEPLOYED'];

/** Deployments currently being executed by this process (guards resume while a run is winding down). */
const activeExecutions = new Set<string>();

function truncateMessage(msg: string, max = 500): string {
  const m = msg.trim();
  return m.length > max ? `${m.slice(0, max)}…` : m;
}

/** Mark the policy version DEPLOYED once a deployment of it has fully succeeded. */
/**
 * When an automatic expiry REVERT deployment finishes, record the outcome on the hosts of the
 * deployment that expired (they show REVERT_QUEUED until then). A host the revert left alone because a later deployment
 * had replaced the expired rules meanwhile (REVERT_SUPERSEDED_PREFIX) is SKIPPED there, like at expiry time.
 */
/** Prefix of the expiry message written on the expired deployment's host when its automatic revert failed. */
export const REVERT_FAILED_PREFIX = 'Automatic revert failed: ';

/**
 * SQL ($1 = the expired deployment): refresh the revert part of its stored expiry outcome from its host rows, after a
 * revert deployment recorded (or, on a retry, corrected) its result. Only an outcome that is already stored: a claim
 * without one is still being processed and must stay resumable (expiry_outcome IS NULL is the "unfinished" marker).
 */
export const REFRESH_REVERT_OUTCOME_SQL = `
  UPDATE deployments e
     SET expiry_outcome = e.expiry_outcome || jsonb_build_object(
           'revertHostCounts', (SELECT jsonb_build_object(
                                  'reverted', COUNT(*) FILTER (WHERE x.expiry_status = 'REVERTED'),
                                  'failed', COUNT(*) FILTER (WHERE x.expiry_status = 'FAILED'),
                                  'queued', COUNT(*) FILTER (WHERE x.expiry_status = 'REVERT_QUEUED'),
                                  'skipped', COUNT(*) FILTER (WHERE x.expiry_status = 'SKIPPED'))
                                 FROM deployment_hosts x WHERE x.deployment_id = e.id),
           'revertOutcomeUpdatedAt', now()::text)
   WHERE e.id = $1 AND e.expiry_outcome IS NOT NULL AND e.expiry_action = 'REVERT'`;

async function recordRevertOutcome(revertDeploymentId: string): Promise<void> {
  try {
    const upd = await pool.query(
      `UPDATE deployment_hosts orig
          SET expiry_status = CASE WHEN rev.status = 'SUCCEEDED' THEN 'REVERTED'
                                   WHEN rev.status = 'SKIPPED' AND rev.message LIKE $2::text || '%' THEN 'SKIPPED'
                                   ELSE 'FAILED' END,
              expiry_message = CASE WHEN rev.status = 'SUCCEEDED'
                                    THEN 'Previous version redeployed by deployment ' || d.id::text
                                    WHEN rev.status = 'SKIPPED' AND rev.message LIKE $2::text || '%' THEN rev.message
                                    ELSE $3::text || COALESCE(rev.message, rev.status) END,
              expiry_processed_at = now()
         FROM deployments d
         JOIN deployment_hosts rev ON rev.deployment_id = d.id
        WHERE d.id = $1
          AND d.revert_of_deployment_id IS NOT NULL
          AND orig.deployment_id = d.revert_of_deployment_id
          AND orig.host_id = rev.host_id
          -- Still waiting for the revert, or an earlier attempt of this revert deployment failed there and it was
          -- retried (retry-failed): the retry's result replaces the recorded failure.
          AND (orig.expiry_status = 'REVERT_QUEUED'
               OR (orig.expiry_status = 'FAILED' AND orig.expiry_message LIKE $3::text || '%'))
          AND rev.status IN ('SUCCEEDED', 'FAILED', 'SKIPPED')
        RETURNING orig.deployment_id`,
      [revertDeploymentId, REVERT_SUPERSEDED_PREFIX, REVERT_FAILED_PREFIX]
    );
    const expiredId = upd.rows[0]?.deployment_id;
    if (expiredId) await pool.query(REFRESH_REVERT_OUTCOME_SQL, [expiredId]);
  } catch (e) {
    // eslint-disable-next-line no-console
    console.error('[expiry] could not record revert outcome:', (e as Error)?.message ?? e);
  }
}

async function markVersionDeployed(client: { query: (text: string, params?: any[]) => Promise<unknown> }, deploymentId: string) {
  await client.query(
    `UPDATE policy_versions SET status='DEPLOYED'
     WHERE id=(SELECT policy_version_id FROM deployments WHERE id=$1) AND status='APPROVED'`,
    [deploymentId]
  );
}

/** Thrown (and answered with 409) when a version's rules no longer match what was approved. */
export class VersionChangedSinceApprovalError extends Error {
  readonly code = 'version_changed_since_approval';
  constructor(versionLabel = 'The policy version') {
    super(`${versionLabel} no longer matches what was approved: its rules, its interface scope or the base policy set it builds on changed after the approval (approved_rules_hash mismatch). Nothing was deployed; submit and approve the version again.`);
    this.name = 'VersionChangedSinceApprovalError';
  }
}

/**
 * True when the version has a stored approval hash (policy_versions.approved_rules_hash, written at approve) and its
 * current content hashes differently. Versions approved before the hash existed (NULL) are not checked.
 */
export async function versionChangedSinceApproval(
  versionId: string,
  db: { query: (text: string, values?: any[]) => Promise<{ rows: any[] }> } = pool
): Promise<boolean> {
  const { rows } = await db.query(`SELECT approved_rules_hash FROM policy_versions WHERE id = $1`, [versionId]);
  const stored = rows[0]?.approved_rules_hash;
  if (!stored) return false;
  const current = await versionContentHash(db, versionId);
  return current !== stored;
}

/**
 * Fail a deployment that could not be (fully) started. Never overwrites CANCELLED/PAUSED (only `fromStatuses`, default
 * RUNNING/QUEUED). When some hosts already SUCCEEDED (an earlier run, a retry or resume that failed to start), the
 * status is PARTIAL instead of FAILED: those hosts run the policy, so the deployment stays retryable and expires like any
 * other (the error is kept in progress). Hosts that were being deployed when the run failed are FAILED with
 * may_be_applied (outcome unknown) and applied_at = the start of that attempt (see deployment-applied.ts). The deployment
 * that actually moved is audited (DEPLOYMENT_FINISHED, result FAILED/PARTIAL; system actor unless `actorUserId` is given)
 * and notified (DEPLOYMENT_FAILED).
 */
async function failDeployment(
  deploymentId: string,
  message: string,
  opts: { fromStatuses?: string[]; actorUserId?: string | null; reason?: string; hostMessage?: string } = {}
) {
  const upd = await pool.query(
    `UPDATE deployments
        SET status = CASE WHEN EXISTS (SELECT 1 FROM deployment_hosts s WHERE s.deployment_id = $1 AND s.status = 'SUCCEEDED')
                          THEN 'PARTIAL' ELSE 'FAILED' END,
            finished_at=now(), progress=$2
     WHERE id=$1 AND status = ANY($3::text[])
     RETURNING id, status, created_at, started_at, mode`,
    [deploymentId, JSON.stringify({ phase: 'failed', error: message }), opts.fromStatuses ?? ['RUNNING', 'QUEUED']]
  );
  const moved = Boolean(upd.rows[0]);
  await pool.query(
    `UPDATE deployment_hosts SET status='FAILED', finished_at=now(), message=$2,
            may_be_applied = may_be_applied OR status = 'RUNNING',
            applied_at = CASE WHEN status = 'RUNNING' THEN ${UNKNOWN_OUTCOME_APPLIED_AT_SQL} ELSE applied_at END
     WHERE deployment_id=$1
       AND (status = 'RUNNING' OR (status = 'PENDING' AND ($3::boolean OR EXISTS (SELECT 1 FROM deployments WHERE id=$1 AND status='FAILED'))))`,
    [deploymentId, truncateMessage(opts.hostMessage ?? message), moved]
  );
  if (!moved) return;
  try {
    await createAuditEvent({
      actorUserId: opts.actorUserId ?? null,
      action: 'DEPLOYMENT_FINISHED',
      entityType: 'DEPLOYMENT',
      entityId: deploymentId,
      metadata: {
        result: upd.rows[0].status,
        error: truncateMessage(message),
        reason: opts.reason ?? 'start_failed',
        deploymentMode: upd.rows[0].mode,
        createdAt: upd.rows[0].created_at,
        startedAt: upd.rows[0].started_at,
        finishedAt: new Date().toISOString()
      }
    });
  } catch (e) {
    // eslint-disable-next-line no-console
    console.error(`[deployments] could not audit the failure of deployment ${deploymentId}:`, (e as Error)?.message ?? e);
  }
  notifyDeploymentEvent('DEPLOYMENT_FAILED', deploymentId, { error: truncateMessage(message), ...(opts.reason ? { reason: opts.reason } : {}) });
  // An automatic expiry REVERT that failed to start (e.g. host lock timeout) must not leave the expired deployment's
  // hosts REVERT_QUEUED forever.
  await recordRevertOutcome(deploymentId);
}

/**
 * Close an automatic expiry REVERT deployment that is still QUEUED but can never start (its start claim was refused:
 * past its inherited expiry time). It becomes FAILED, its hosts FAILED with `message`, and the hosts of the expired
 * deployment go from REVERT_QUEUED to FAILED (recordRevertOutcome, through failDeployment), audited and notified.
 * Returns false when it is not a QUEUED revert deployment (nothing is changed then).
 */
export async function closeUnstartableRevert(revertDeploymentId: string, message: string): Promise<boolean> {
  const { rows } = await pool.query(
    `SELECT 1 FROM deployments WHERE id=$1 AND status='QUEUED' AND revert_of_deployment_id IS NOT NULL`,
    [revertDeploymentId]
  );
  if (!rows[0]) return false;
  await failDeployment(revertDeploymentId, message, { fromStatuses: ['QUEUED'], reason: 'revert_not_startable' });
  const after = await pool.query(`SELECT status FROM deployments WHERE id=$1`, [revertDeploymentId]);
  return after.rows[0]?.status === 'FAILED' || after.rows[0]?.status === 'PARTIAL';
}

/**
 * Ansible doesn't return a live ruleset hash, so read the host's Segmentra state once after a
 * successful run and store it as the drift baseline (same read/normalization as compliance).
 * Best-effort: on failure the baseline stays NULL and compliance reports 'unknown'.
 */
async function recordLiveBaseline(deploymentId: string, host: any, backend?: FirewallBackend): Promise<{ unreachable?: string }> {
  if (!host?.mgmt_ip) return {};
  let cred: MaterializedSshCredential | null = null;
  try {
    cred = await getSshCredentialForHost(host.id);
    const read = await readHostFirewallRules({
      hostname: host.hostname,
      ip: String(host.mgmt_ip),
      port: host.ssh_port || 22,
      ...sshAuthFields(cred),
      backend: backend ?? 'auto'
    });
    if (read.success && read.rulesHash) {
      await pool.query(
        `UPDATE deployment_hosts SET applied_live_hash=$3 WHERE deployment_id=$1 AND host_id=$2`,
        [deploymentId, host.id, read.rulesHash]
      );
    } else if (!read.success && /ssh: connect to host|Connection timed out|Connection refused|No route to host|kex_exchange_identification|Connection closed by/i.test(String(read.error ?? ''))) {
      // A new SSH connection fails right after the apply: the policy most likely locked
      // Segmentra out (the Ansible run itself reused its already-open connection).
      return { unreachable: String(read.error).trim().split('\n').pop() };
    }
  } catch (e) {
    // eslint-disable-next-line no-console
    console.warn(`[deployments] could not record live baseline for ${host.hostname}:`, (e as Error)?.message ?? e);
  } finally {
    cred?.cleanup();
  }
  return {};
}

/** deployment_hosts.persistence_* values for a reboot persistence result (NULLs when not reported). */
function persistenceColumns(p: PersistenceResult | undefined): [string | null, string | null, string | null] {
  if (!p) return [null, null, null];
  return [p.status, p.method, truncateMessage(persistenceSummary(p), 2000)];
}

/**
 * Ansible runs the same host scripts (persist) but its output is not parsed: read the reboot
 * persistence state of the host afterwards with a read-only check and store it. Best-effort.
 */
async function recordPersistence(deploymentId: string, host: any, backend?: FirewallBackend): Promise<void> {
  if (!host?.mgmt_ip || !backend) return;
  let cred: MaterializedSshCredential | null = null;
  try {
    cred = await getSshCredentialForHost(host.id);
    const p = await checkHostPersistence(
      { hostname: host.hostname, ip: String(host.mgmt_ip), port: host.ssh_port || 22, ...sshAuthFields(cred), backend },
      backend
    );
    const [status, method, message] = persistenceColumns(p);
    await pool.query(
      `UPDATE deployment_hosts SET persistence_status=$3, persistence_method=$4, persistence_message=$5
       WHERE deployment_id=$1 AND host_id=$2`,
      [deploymentId, host.id, status, method, p.error ? truncateMessage(`${message ?? ''} (check failed: ${p.error})`, 2000) : message]
    );
  } catch (e) {
    // eslint-disable-next-line no-console
    console.warn(`[deployments] could not record reboot persistence for ${host.hostname}:`, (e as Error)?.message ?? e);
  } finally {
    cred?.cleanup();
  }
}

/** Names of a deployment's targets, for audit metadata. */
async function resolveTargetNames(targetQuery: any): Promise<{ tags: string[]; vlans: string[]; hosts: string[]; targetType: string }> {
  const tq = targetQuery || {};
  const names: { tags: string[]; vlans: string[]; hosts: string[] } = { tags: [], vlans: [], hosts: [] };
  if (Array.isArray(tq.tags) && tq.tags.length > 0) {
    const r = await pool.query(`SELECT name FROM tags WHERE id = ANY($1::uuid[])`, [tq.tags]);
    names.tags = r.rows.map((x: any) => x.name);
  }
  if (Array.isArray(tq.vlans) && tq.vlans.length > 0) {
    const r = await pool.query(`SELECT name FROM vlans WHERE id = ANY($1::uuid[])`, [tq.vlans]);
    names.vlans = r.rows.map((x: any) => x.name);
  }
  if (Array.isArray(tq.hosts) && tq.hosts.length > 0) {
    const r = await pool.query(`SELECT hostname FROM hosts WHERE id = ANY($1::uuid[])`, [tq.hosts]);
    names.hosts = r.rows.map((x: any) => x.hostname);
  }
  const types: string[] = [];
  if (names.tags.length > 0) types.push('Tags');
  if (names.vlans.length > 0) types.push('VLANs');
  if (names.hosts.length > 0) types.push('Hosts');
  return { ...names, targetType: types.join(', ') || 'Unknown' };
}

/**
 * Finalize a deployment once none of its hosts is PENDING/RUNNING/PAUSED. Shared by the executor, the stale-host
 * timeout and restart recovery so they all compute the status the same way (finalDeploymentStatus). The status update
 * is conditional on `fromStatuses` (never overwrites CANCELLED/PAUSED/EXPIRED); only the caller that actually moved
 * the deployment records the audit event, notification and revert outcome.
 */
async function finalizeDeployment(
  deploymentId: string,
  opts: { fromStatuses: string[]; completedVia?: string; ipAddress?: string }
): Promise<{ finalized: boolean; status: FinalDeploymentStatus | null; counts: HostStatusCounts }> {
  const hostStatusRes = await pool.query(
    `SELECT status, COUNT(*) AS count FROM deployment_hosts WHERE deployment_id=$1 GROUP BY status`,
    [deploymentId]
  );
  const counts = countHostStatuses(hostStatusRes.rows);
  const status = finalDeploymentStatus(counts);
  if (!status) return { finalized: false, status: null, counts };

  const upd = await pool.query(
    `UPDATE deployments SET status=$2, finished_at=now()
     WHERE id=$1 AND status = ANY($3::text[])
     RETURNING id`,
    [deploymentId, status, opts.fromStatuses]
  );
  if (!upd.rows[0]) return { finalized: false, status, counts };
  if (status === 'SUCCEEDED') await markVersionDeployed(pool, deploymentId);

  try {
    const depRes = await pool.query(
      `SELECT d.*, ps.name as policy_set_name, pv.version_number, u.id as user_id
       FROM deployments d
       LEFT JOIN policy_versions pv ON d.policy_version_id = pv.id
       LEFT JOIN policy_sets ps ON pv.policy_set_id = ps.id
       LEFT JOIN users u ON d.created_by = u.id
       WHERE d.id=$1`,
      [deploymentId]
    );
    const dep = depRes.rows[0];
    if (dep) {
      const t = await resolveTargetNames(dep.target_query);
      await createAuditEvent({
        // An automatic expiry revert was not run by a person: its creation is audited as system too.
        actorUserId: dep.revert_of_deployment_id ? null : dep.user_id || null,
        action: 'DEPLOYMENT_FINISHED',
        entityType: 'DEPLOYMENT',
        entityId: deploymentId,
        ipAddress: opts.ipAddress,
        metadata: {
          policySetName: dep.policy_set_name || 'Unknown',
          policyVersionNumber: dep.version_number || null,
          deploymentMode: dep.mode,
          targetType: t.targetType,
          targetTags: t.tags,
          targetVlans: t.vlans,
          targetHosts: t.hosts,
          result: status,
          createdAt: dep.created_at,
          startedAt: dep.started_at,
          finishedAt: new Date().toISOString(),
          hostCounts: { total: counts.total, succeeded: counts.succeeded, failed: counts.failed, skipped: counts.skipped },
          ...(opts.completedVia ? { completedVia: opts.completedVia } : {})
        }
      });
    }
  } catch (e) {
    // eslint-disable-next-line no-console
    console.error(`[deployments] could not record the finish of deployment ${deploymentId}:`, (e as Error)?.message ?? e);
  }
  notifyDeploymentEvent(status === 'SUCCEEDED' ? 'DEPLOYMENT_COMPLETED' : 'DEPLOYMENT_FAILED', deploymentId, opts.completedVia ? { completedVia: opts.completedVia } : undefined);
  await recordRevertOutcome(deploymentId);
  return { finalized: true, status, counts };
}

/**
 * Check for and timeout stale host deployments that have been RUNNING for too long.
 * Exported so index.ts can call it periodically. A host's clock (started_at) starts once its host lock is held, and
 * hosts of a deployment that this process is still executing are never failed here: the executor records their real
 * outcome. So this only catches hosts left behind by another (crashed) process.
 */
export async function checkAndTimeoutStaleHosts() {
  // Only the primary instance times hosts out, and never those of a run another live process owns (instance-lock.ts).
  if (!isPrimaryInstance()) return 0;
  const timeoutThreshold = new Date(Date.now() - HOST_DEPLOYMENT_TIMEOUT_MS);
  const minutes = Math.round(HOST_DEPLOYMENT_TIMEOUT_MS / 60000);

  const candidates = await pool.query(
    `SELECT DISTINCT deployment_id FROM deployment_hosts
     WHERE status='RUNNING' AND started_at IS NOT NULL AND started_at < $1
       AND NOT (deployment_id = ANY($2::uuid[]))`,
    [timeoutThreshold, [...activeExecutions]]
  );
  const orphaned: string[] = [];
  for (const r of candidates.rows) {
    const id = String(r.deployment_id);
    if (activeExecutions.has(id)) continue;
    if (await isOwnedElsewhere('deployment', id)) continue;
    orphaned.push(id);
  }
  if (orphaned.length === 0) return 0;

  const staleHosts = await pool.query(
    `UPDATE deployment_hosts
     SET status='FAILED', finished_at=now(), message=$3, may_be_applied=true, applied_at=${UNKNOWN_OUTCOME_APPLIED_AT_SQL}
     WHERE status='RUNNING'
       AND started_at IS NOT NULL
       AND started_at < $1
       AND deployment_id = ANY($2::uuid[])
     RETURNING deployment_id, host_id`,
    [timeoutThreshold, orphaned, `Deployment timeout: Host did not respond within ${minutes} minutes (outcome unknown: the policy may or may not have been applied; run a drift check or retry)`]
  );

  const deploymentIds = [...new Set(staleHosts.rows.map((r: any) => String(r.deployment_id)))];
  for (const deploymentId of deploymentIds) {
    if (activeExecutions.has(deploymentId)) continue;
    await finalizeDeployment(deploymentId, { fromStatuses: ['RUNNING'], completedVia: 'timeout_check' });
  }
  return staleHosts.rows.length;
}

/** Message for hosts whose run was cut short by a restart: the rules may or may not be on the host. */
export const INTERRUPTED_HOST_MESSAGE =
  'Interrupted by API restart: outcome unknown (the policy may or may not have been applied). Check the host (Active Rules / drift check) or retry.';

/** Message for hosts of an interrupted run that had not been started: nothing was changed on them. */
const NOT_STARTED_HOST_MESSAGE = 'Not deployed: the run was interrupted by an API restart before this host was started. Retry to deploy it.';

/**
 * Stop an ansible-playbook of this deployment that a previous (crashed) API process left running in the runner, so a
 * retry cannot overlap it without a host lock. Best effort: the playbook's own unattended revert still protects the host
 * if it was stopped mid-apply.
 */
function killOrphanPlaybook(deploymentId: string): Promise<void> {
  if (!/^[0-9a-f-]+$/i.test(deploymentId)) return Promise.resolve();
  return new Promise((resolve) => {
    // The runner image has no procps (pkill): walk /proc. The id is passed as $1, so this shell's own command line
    // never contains the full pattern.
    const script =
      'pat="/bundles/$1/inventory.ini"; for d in /proc/[0-9]*; do pid=${d#/proc/}; [ "$pid" = "$$" ] && continue; ' +
      'if tr "\\000" " " < "$d/cmdline" 2>/dev/null | grep -qF "$pat"; then kill -TERM "$pid" 2>/dev/null && echo "$pid"; fi; done; exit 0';
    execFile(
      'docker',
      ['exec', env.ANSIBLE_RUNNER_CONTAINER, 'sh', '-c', script, 'segmentra-stop-playbook', deploymentId],
      { timeout: 15_000 },
      (err, stdout) => {
        if (String(stdout ?? '').trim()) {
          // eslint-disable-next-line no-console
          console.warn(`[deployments] stopped a leftover ansible-playbook of deployment ${deploymentId} (pids ${String(stdout).trim().split(/\s+/).join(', ')})`);
        }
        if (err) {
          // eslint-disable-next-line no-console
          console.warn(`[deployments] could not check for a leftover playbook of ${deploymentId}:`, err.message);
        }
        resolve();
      }
    );
  });
}

/**
 * Startup / takeover recovery (primary instance only): deployments left RUNNING by a process that is gone (its owner lock,
 * see instance-lock.ts, is free) would otherwise stay RUNNING forever with their remaining hosts PENDING. Their
 * RUNNING/PENDING hosts are failed ("outcome unknown") and the deployment is finalized like a normal run (retry-failed
 * picks the hosts up). A host that was mid-deploy when a PAUSED or CANCELLED deployment's process died is failed too
 * (PENDING hosts of a PAUSED deployment stay for resume; a PAUSED deployment whose hosts all finished is finalized).
 * Runs owned by another live process are never touched.
 */
export async function recoverInterruptedDeployments(): Promise<number> {
  const message = INTERRUPTED_HOST_MESSAGE;
  const { rows } = await pool.query(
    `SELECT d.id, d.status,
            (SELECT er.executor_type FROM execution_runs er WHERE er.deployment_id = d.id AND er.finished_at IS NULL
              ORDER BY er.started_at DESC LIMIT 1) AS open_executor
     FROM deployments d
     WHERE (d.status IN ('RUNNING', 'PAUSED')
            OR (d.status = 'CANCELLED' AND EXISTS (SELECT 1 FROM deployment_hosts x WHERE x.deployment_id = d.id AND x.status = 'RUNNING')))
       AND NOT (d.id = ANY($1::uuid[]))`,
    [[...activeExecutions]]
  );
  let recovered = 0;
  for (const row of rows) {
    const id = String(row.id);
    if (activeExecutions.has(id)) continue;
    try {
      if (await isOwnedElsewhere('deployment', id)) continue;
      if (row.open_executor === 'ansible_cli') await killOrphanPlaybook(id);
      await pool.query(
        `UPDATE execution_runs SET status='DONE', finished_at=now(), exit_code=COALESCE(exit_code, 1)
         WHERE deployment_id=$1 AND finished_at IS NULL`,
        [id]
      ).catch(() => { /* best effort */ });
      if (row.status === 'PAUSED' || row.status === 'CANCELLED') {
        await pool.query(
          `UPDATE deployment_hosts SET status='FAILED', finished_at=now(), message=$2, may_be_applied=true,
                  applied_at=${UNKNOWN_OUTCOME_APPLIED_AT_SQL}
           WHERE deployment_id=$1 AND status='RUNNING'`,
          [id, message]
        );
        if (row.status === 'PAUSED') await finalizeDeployment(id, { fromStatuses: ['PAUSED'], completedVia: 'restart_recovery' });
        // A cancelled expiry REVERT whose last host was still being deployed: that host has its outcome only now.
        else await recordRevertOutcome(id);
        continue;
      }
      await pool.query(
        `UPDATE deployment_hosts SET status='FAILED', finished_at=now(),
                message = CASE WHEN status = 'RUNNING' THEN $2 ELSE $3 END,
                may_be_applied = may_be_applied OR status = 'RUNNING',
                applied_at = CASE WHEN status = 'RUNNING' THEN ${UNKNOWN_OUTCOME_APPLIED_AT_SQL} ELSE applied_at END
         WHERE deployment_id=$1 AND status IN ('RUNNING', 'PENDING')`,
        [id, message, NOT_STARTED_HOST_MESSAGE]
      );
      const r = await finalizeDeployment(id, { fromStatuses: ['RUNNING'], completedVia: 'restart_recovery' });
      if (r.finalized) {
        recovered++;
        await updateProgress(id, { phase: 'failed', error: message, warnings: [message] });
      }
    } catch (e) {
      // eslint-disable-next-line no-console
      console.error(`[deployments] could not recover interrupted deployment ${id}:`, (e as Error)?.message ?? e);
    }
  }
  if (recovered > 0) {
    // eslint-disable-next-line no-console
    console.log(`[deployments] recovered ${recovered} deployment(s) interrupted by an API restart`);
  }
  return recovered;
}

/** Deployment ids this process is executing right now (shutdown, secret sweep). */
export function activeDeploymentIds(): string[] {
  return [...activeExecutions];
}

const PROCESS_STARTED_AT = Date.now() - Math.round(process.uptime() * 1000);
/** A temp key dir of a process that is still alive is left alone unless it is older than this. */
const TEMP_KEY_MAX_AGE_MS = 12 * 60 * 60 * 1000;

function pidAlive(pid: number): boolean {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (e: any) {
    return e?.code === 'EPERM';
  }
}

/**
 * Remove decrypted credentials left behind by runs that ended without their own cleanup (crash, kill -9, OOM):
 *  - under BUNDLES_DIR/<deployment>/: `.secrets/` and `host_vars/` (Ansible) and `ssh_key_*` files (older versions),
 *    for every deployment not executed by this process and not owned by another live API process;
 *  - `segmentra-key-*` / `segmentra-keycheck-*` temp dirs of processes that are gone (or from before this process
 *    started, when the pid was reused, e.g. pid 1 in a container).
 * At shutdown (`onlyDeployments` + `ownTempFiles`), only the given deployments and this process's own temp keys.
 */
export async function sweepStaleSecrets(opts: { onlyDeployments?: string[]; ownTempFiles?: boolean } = {}): Promise<{ removed: number }> {
  let removed = 0;
  const rm = (p: string) => {
    try {
      fs.rmSync(p, { recursive: true, force: true });
      removed++;
    } catch { /* best effort */ }
  };

  const base = path.resolve(env.BUNDLES_DIR);
  let entries: fs.Dirent[] = [];
  try { entries = fs.readdirSync(base, { withFileTypes: true }); } catch { /* no bundles dir yet */ }
  for (const ent of entries) {
    if (!ent.isDirectory() || !/^[0-9a-f-]{36}$/i.test(ent.name)) continue;
    const id = ent.name;
    const dir = path.join(base, id);
    // Look first: the ownership check below costs two queries, and nearly every directory has nothing to remove.
    let files: string[] = [];
    try { files = fs.readdirSync(dir); } catch { /* gone */ }
    const leftovers = files.filter((f) => f === '.secrets' || f === 'host_vars' || /^ssh_key_/.test(f));
    if (leftovers.length === 0) continue;
    if (opts.onlyDeployments) {
      if (!opts.onlyDeployments.includes(id)) continue;
    } else {
      if (activeExecutions.has(id)) continue;
      if (await isOwnedElsewhere('deployment', id)) continue;
    }
    for (const f of leftovers) rm(path.join(dir, f));
  }

  const tmp = os.tmpdir();
  let tmpEntries: string[] = [];
  try { tmpEntries = fs.readdirSync(tmp); } catch { /* none */ }
  for (const name of tmpEntries) {
    if (!/^segmentra-(key|keycheck)-/.test(name)) continue;
    const dir = path.join(tmp, name);
    let st: fs.Stats;
    try { st = fs.statSync(dir); } catch { continue; }
    if (!st.isDirectory()) continue;
    let inner: string[] = [];
    try { inner = fs.readdirSync(dir); } catch { /* unreadable */ }
    // ssh_key_<credential>_<pid>_<ms>
    const owners = inner.map((f) => /^ssh_key_.*_(\d+)_(\d+)$/.exec(f)).filter(Boolean).map((m) => ({ pid: Number(m![1]), at: Number(m![2]) }));
    let stale: boolean;
    if (opts.ownTempFiles) {
      stale = owners.some((o) => o.pid === process.pid);
    } else if (owners.length > 0) {
      stale = owners.every((o) =>
        (o.pid === process.pid ? o.at < PROCESS_STARTED_AT : !pidAlive(o.pid)) || Date.now() - o.at > TEMP_KEY_MAX_AGE_MS
      );
    } else {
      // Empty or key-check dirs carry no pid: only those from before this process started.
      stale = st.mtimeMs < PROCESS_STARTED_AT;
    }
    if (stale) rm(dir);
  }
  return { removed };
}

/** Deployment statuses in which nothing runs or will run without a new start (retry-failed moves back to QUEUED). */
const BUNDLE_PRUNE_STATUSES = ['SUCCEEDED', 'PARTIAL', 'FAILED', 'CANCELLED', 'EXPIRED'];

/**
 * Daily retention (index.ts, with the operational logs): remove BUNDLES_DIR/<deployment> (rule files, inventory, run
 * logs) of deployments that ended more than SEGMENTRA_OPERATIONAL_LOG_RETENTION_DAYS ago. Never the directory of a
 * QUEUED, SCHEDULED, RUNNING or PAUSED deployment, of a run this or another live process executes, or one without a
 * deployment row. A later retry writes a new bundle; the log route answers with empty logs for a removed one.
 */
export async function pruneOldBundles(opts: { retentionDays?: number } = {}): Promise<{ removed: number }> {
  const days = opts.retentionDays ?? operationalLogRetentionDays();
  const base = path.resolve(env.BUNDLES_DIR);
  let entries: fs.Dirent[] = [];
  try { entries = fs.readdirSync(base, { withFileTypes: true }); } catch { /* no bundles dir yet */ }
  const ids = entries.filter((e) => e.isDirectory() && /^[0-9a-f-]{36}$/i.test(e.name)).map((e) => e.name);
  let removed = 0;
  for (let i = 0; i < ids.length; i += 500) {
    const { rows } = await pool.query(
      `SELECT id FROM deployments
        WHERE id::text = ANY($1::text[]) AND status = ANY($2::text[])
          AND COALESCE(finished_at, created_at) < now() - make_interval(days => $3::int)`,
      [ids.slice(i, i + 500).map((id) => id.toLowerCase()), BUNDLE_PRUNE_STATUSES, days]
    );
    for (const r of rows as any[]) {
      const id = String(r.id);
      if (!/^[0-9a-f-]{36}$/i.test(id) || activeExecutions.has(id)) continue;
      if (await isOwnedElsewhere('deployment', id)) continue;
      // Retried since the list was read: it is in use again.
      const still = await pool.query(`SELECT 1 FROM deployments WHERE id=$1 AND status = ANY($2::text[])`, [id, BUNDLE_PRUNE_STATUSES]);
      if (!still.rows[0] || activeExecutions.has(id)) continue;
      try {
        fs.rmSync(path.join(base, id), { recursive: true, force: true });
        removed++;
      } catch { /* best effort; tried again tomorrow */ }
    }
  }
  return { removed };
}

let shuttingDown = false;

/**
 * Graceful shutdown (SIGTERM/SIGINT): no new host is started from now on (the SSH executor stops before its next host,
 * like a pause). After the grace period, call `interruptActiveDeployments` to record what could not finish.
 */
export function beginDeploymentShutdown(): void {
  shuttingDown = true;
}

/**
 * Record the runs of this process that are still executing at shutdown: their RUNNING/PENDING hosts are failed with
 * "outcome unknown", the deployment is finalized, a leftover playbook is stopped. Returns the number of runs.
 */
export async function interruptActiveDeployments(): Promise<number> {
  const ids = [...activeExecutions];
  const message = INTERRUPTED_HOST_MESSAGE.replace('API restart', 'API shutdown');
  for (const id of ids) {
    try {
      await killOrphanPlaybook(id);
      await pool.query(
        `UPDATE deployment_hosts SET status='FAILED', finished_at=now(),
                message = CASE WHEN status = 'RUNNING' THEN $2 ELSE $3 END,
                may_be_applied = may_be_applied OR status = 'RUNNING',
                applied_at = CASE WHEN status = 'RUNNING' THEN ${UNKNOWN_OUTCOME_APPLIED_AT_SQL} ELSE applied_at END
         WHERE deployment_id=$1 AND (status='RUNNING' OR (status='PENDING' AND EXISTS (SELECT 1 FROM deployments WHERE id=$1 AND status='RUNNING')))`,
        [id, message, NOT_STARTED_HOST_MESSAGE.replace('API restart', 'API shutdown')]
      );
      await pool.query(
        `UPDATE execution_runs SET status='DONE', finished_at=now(), exit_code=COALESCE(exit_code, 1)
         WHERE deployment_id=$1 AND finished_at IS NULL`,
        [id]
      ).catch(() => undefined);
      await finalizeDeployment(id, { fromStatuses: ['RUNNING', 'PAUSED'], completedVia: 'shutdown' });
    } catch (e) {
      // eslint-disable-next-line no-console
      console.error(`[deployments] could not record the interrupted run of ${id} at shutdown:`, (e as Error)?.message ?? e);
    }
  }
  return ids.length;
}

const createDeploymentSchema = z.object({
  policyVersionId: z.string().guid(),
  mode: z.enum(['CANARY', 'PROGRESSIVE', 'FULL']),
  targetQuery: z.object({
    tags: z.array(z.string().guid()).optional().default([]),
    vlans: z.array(z.string().guid()).optional().default([]),
    hosts: z.array(z.string().guid()).optional().default([])
  }),
  canarySize: z.number().int().min(1).max(100000).optional(),
  batchSize: z.number().int().min(1).max(100000).optional(),
  // ISO 8601 date-times WITH a timezone offset ("2026-03-18T11:46:00Z", "...+01:00"); the UI sends UTC. A naive value
  // would be read in the server's local time, so it is refused (see parseZonedDate).
  scheduledAt: z.string().min(1).optional(),
  expiresAt: z.string().min(1).optional(),
  expiryAction: z.enum(['NOTIFY_ONLY', 'REMOVE', 'REVERT']).optional().default('NOTIFY_ONLY'), // What to do on expiry
});

/**
 * SEGMENTRA_EXPIRY_REMOVE_ADMIN_ONLY=true: only admins may create a deployment with expiryAction REMOVE. Such a
 * deployment strips Segmentra's rules from its hosts when it expires, which is otherwise possible for one operator with
 * no second person involved (removing rules by hand is admin-only). Off by default: no extra approval step, so small
 * teams keep one simple flow; installations that separate duties turn it on.
 */
export function expiryRemoveAdminOnly(envVars: Record<string, string | undefined> = process.env): boolean {
  return String(envVars.SEGMENTRA_EXPIRY_REMOVE_ADMIN_ONLY ?? '').trim().toLowerCase() === 'true';
}

/** Clock skew tolerated for a schedule "now" chosen in a browser. */
const SCHEDULE_SKEW_MS = 60_000;

/**
 * How late (minutes) a scheduled run may still start, e.g. after an API outage or a late approval
 * (SEGMENTRA_SCHEDULE_MAX_LATENESS_MINUTES, default 60; 0 = no limit). A change planned for a maintenance window must
 * not silently run in business hours: a later run fails with an audit event and a notification instead.
 */
export function scheduleMaxLatenessMs(envVars: Record<string, string | undefined> = process.env): number {
  const raw = envVars.SEGMENTRA_SCHEDULE_MAX_LATENESS_MINUTES;
  const n = raw === undefined || raw === '' ? NaN : Number(raw);
  return Number.isFinite(n) && n >= 0 ? Math.floor(n * 60_000) : 60 * 60_000;
}

/** ISO 8601 date-time with an explicit offset (Z or ±hh:mm / ±hhmm); null when missing an offset or invalid. */
export function parseZonedDate(value: string): Date | null {
  const v = String(value).trim();
  const m = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):\d{2}(:\d{2}(\.\d{1,9})?)?(Z|[+-]\d{2}:?\d{2})$/i.exec(v);
  if (!m) return null;
  // Date() rolls an impossible day over (31 February becomes 3 March): refuse it instead.
  const [year, month, day, hour] = [Number(m[1]), Number(m[2]), Number(m[3]), Number(m[4])];
  if (month < 1 || month > 12 || day < 1 || day > new Date(Date.UTC(year, month, 0)).getUTCDate() || hour > 23) return null;
  const d = new Date(v);
  return Number.isNaN(d.getTime()) ? null : d;
}

/**
 * Validate the schedule / expiry of a new deployment. Returns an error (code + message) or the parsed dates.
 * scheduledAt must not be in the past (beyond a small clock skew); expiresAt must be after max(now, scheduledAt).
 */
export function validateDeploymentTimes(
  input: { scheduledAt?: string; expiresAt?: string },
  now: Date = new Date()
): { ok: true; scheduledAt: Date | null; expiresAt: Date | null } | { ok: false; error: string; message: string } {
  const scheduledAt = input.scheduledAt ? parseZonedDate(input.scheduledAt) : null;
  if (input.scheduledAt && !scheduledAt) {
    return { ok: false, error: 'invalid_scheduled_at', message: 'Invalid scheduled date: use an ISO 8601 date-time with a timezone offset (for example 2030-01-01T12:00:00Z).' };
  }
  const expiresAt = input.expiresAt ? parseZonedDate(input.expiresAt) : null;
  if (input.expiresAt && !expiresAt) {
    return { ok: false, error: 'invalid_expires_at', message: 'Invalid expiry date: use an ISO 8601 date-time with a timezone offset (for example 2030-01-01T12:00:00Z).' };
  }
  if (scheduledAt && scheduledAt.getTime() < now.getTime() - SCHEDULE_SKEW_MS) {
    return { ok: false, error: 'scheduled_at_in_past', message: 'The scheduled date is in the past. Choose a future time, or create the deployment without a schedule and start it manually.' };
  }
  if (expiresAt) {
    const floor = Math.max(now.getTime(), scheduledAt?.getTime() ?? 0);
    if (expiresAt.getTime() <= floor) {
      return {
        ok: false,
        error: 'expires_at_too_early',
        message: scheduledAt ? 'The expiry date must be after the scheduled start.' : 'The expiry date must be in the future.'
      };
    }
  }
  return { ok: true, scheduledAt, expiresAt };
}

export type OutOfScopeReason = 'not_in_scope' | 'joined_after_approval' | 'scope_changed_after_approval'
  | 'addon_joined_after_approval' | 'addon_scope_changed_after_approval';
export interface ScopeCheck {
  scopeType: string | null;
  policySetName: string | null;
  /** The policy set's scope (type / tag / VLAN) changed after the version was approved, or it has no approval time. */
  scopeChangedAfterApproval: boolean;
  outside: Array<{ id: string; hostname: string; reason: OutOfScopeReason; addonName?: string }>;
}

/**
 * Target hosts (of `hostIds`) that are outside the policy set scope AS IT WAS WHEN THE VERSION WAS APPROVED. Such
 * deployments need a deployment approval (second person). A host is inside only when
 *   - the version has an approval time and the policy set's scope_type / tag / VLAN did not change after it
 *     (policy_sets.scope_changed_at, trigger of migration 051) — otherwise every host is outside
 *     ("scope_changed_after_approval"); and
 *   - it is a member of the scope (TAG = has the scope tag, VLAN = is in the scope VLAN, HOST_LIST = in the set's host
 *     list) — otherwise "not_in_scope"; and
 *   - it was already a member when the version was approved (host_tags.assigned_at, hosts.vlan_assigned_at,
 *     policy_set_hosts.assigned_at <= approved_at) — otherwise "joined_after_approval".
 * So an operator who rewrites the scope or tags hosts into it cannot deploy to them without a second person. Memberships
 * from before migration 051 count as old ('-infinity'). An unknown scope type or a scope without its tag/VLAN puts every
 * host outside. All comparisons are done in SQL (microsecond timestamps).
 */
/**
 * `addonVersionIds` (deployments.addon_policy_version_ids): hosts an add-on policy applies to although they were not in
 * the add-on's scope when it was approved count as outside too (reasons addon_*), unless already outside for the
 * policy set itself. Same approval, same coverage rules.
 */
export async function hostsOutsideScope(policyVersionId: string, hostIds: string[], addonVersionIds: string[] | null = []): Promise<ScopeCheck> {
  const check = await hostsOutsideOwnScope(policyVersionId, hostIds);
  const addon = await addonScopeIssues(pool, addonVersionIds, hostIds);
  if (addon.length === 0) return check;
  const have = new Set(check.outside.map((h) => h.id));
  return { ...check, outside: [...check.outside, ...addon.filter((h) => !have.has(h.id))] };
}

async function hostsOutsideOwnScope(policyVersionId: string, hostIds: string[]): Promise<ScopeCheck> {
  const setRes = await pool.query(
    `SELECT ps.id, ps.name, ps.scope_type, ps.scope_tag_id, ps.scope_vlan_id,
            (pv.approved_at IS NULL OR (ps.scope_changed_at IS NOT NULL AND ps.scope_changed_at > pv.approved_at)) AS scope_changed_after_approval
       FROM policy_versions pv JOIN policy_sets ps ON ps.id = pv.policy_set_id WHERE pv.id = $1`,
    [policyVersionId]
  );
  const set = setRes.rows[0];
  if (!set || hostIds.length === 0) {
    return { scopeType: set?.scope_type ?? null, policySetName: set?.name ?? null, scopeChangedAfterApproval: set?.scope_changed_after_approval === true, outside: [] };
  }
  const { rows } = await pool.query(
    `SELECT h.id, h.hostname, m.member_since IS NOT NULL AS member,
            (m.member_since IS NOT NULL AND pv.approved_at IS NOT NULL AND m.member_since <= pv.approved_at) AS member_at_approval
       FROM hosts h
       CROSS JOIN policy_versions pv
       CROSS JOIN LATERAL (
         SELECT CASE $3::text
                  WHEN 'TAG' THEN (SELECT ht.assigned_at FROM host_tags ht WHERE ht.host_id = h.id AND ht.tag_id = $4::uuid)
                  WHEN 'VLAN' THEN (CASE WHEN h.vlan_id = $5::uuid THEN h.vlan_assigned_at END)
                  WHEN 'HOST_LIST' THEN (SELECT psh.assigned_at FROM policy_set_hosts psh WHERE psh.policy_set_id = $6 AND psh.host_id = h.id)
                  ELSE NULL
                END AS member_since
       ) m
      WHERE h.id = ANY($1::uuid[]) AND pv.id = $2
      ORDER BY h.hostname`,
    [hostIds, policyVersionId, set.scope_type, set.scope_tag_id ?? null, set.scope_vlan_id ?? null, set.id]
  );
  const changed = set.scope_changed_after_approval === true;
  const outside: ScopeCheck['outside'] = [];
  for (const r of rows as any[]) {
    const reason: OutOfScopeReason | null = !r.member
      ? 'not_in_scope'
      : changed
        ? 'scope_changed_after_approval'
        : r.member_at_approval ? null : 'joined_after_approval';
    // A scope that changed after the approval: every target needs the approval, members or not.
    if (reason) outside.push({ id: String(r.id), hostname: String(r.hostname), reason });
  }
  return { scopeType: set.scope_type, policySetName: set.name, scopeChangedAfterApproval: changed, outside };
}

/** Approval reason text for the hosts outside the scope (pure; unit-tested). */
export function outOfScopeReason(scope: Pick<ScopeCheck, 'scopeType' | 'policySetName' | 'outside'> & { scopeChangedAfterApproval?: boolean }): string {
  const list = (hosts: Array<{ hostname: string }>) => {
    const names = hosts.map((h) => h.hostname);
    return names.slice(0, 10).join(', ') + (names.length > 10 ? ` and ${names.length - 10} more` : '');
  };
  const set = `policy set "${scope.policySetName ?? '?'}"`;
  const type = scope.scopeType ?? 'unknown';
  // Add-on policies (services/policy-addons.ts): one line per add-on.
  const isAddonReason = (h: { reason?: string }) => h.reason === 'addon_joined_after_approval' || h.reason === 'addon_scope_changed_after_approval';
  const addonParts: string[] = [];
  const byAddon = new Map<string, Array<{ hostname: string }>>();
  for (const h of scope.outside as Array<{ hostname: string; reason?: string; addonName?: string }>) {
    if (!isAddonReason(h)) continue;
    const key = h.addonName ?? '?';
    byAddon.set(key, [...(byAddon.get(key) ?? []), h]);
  }
  for (const [name, hosts] of byAddon) {
    addonParts.push(`${hosts.length} target host(s) get the rules of add-on policy "${name}" but were not in its scope when it was approved: ${list(hosts)}`);
  }
  const own = (scope.outside as Array<{ hostname: string; reason?: string }>).filter((h) => !isAddonReason(h));
  if (scope.scopeChangedAfterApproval) {
    return [`The ${type} scope of ${set} changed after this version was approved (or the version has no approval time): ` +
      `${own.length} target host(s) need a deployment approval: ${list(own)}`, ...addonParts].join('\n');
  }
  const parts: string[] = [];
  const notIn = own.filter((h) => h.reason !== 'joined_after_approval');
  const joined = own.filter((h) => h.reason === 'joined_after_approval');
  if (notIn.length) parts.push(`${notIn.length} target host(s) outside the ${type} scope of ${set}: ${list(notIn)}`);
  if (joined.length) parts.push(`${joined.length} target host(s) joined the ${type} scope of ${set} after this version was approved: ${list(joined)}`);
  return [...parts, ...addonParts].join('\n');
}

/**
 * Hosts outside the scope that an approval did not cover (pure; unit-tested). `approvedIds` is
 * deployments.approved_out_of_scope_host_ids: the hosts outside the scope when the deployment was approved. NULL (an
 * approval from before migration 054) covers everything, as before.
 */
export function outOfScopeNotCoveredByApproval(outsideIds: string[], approvedIds: string[] | null | undefined): string[] {
  if (approvedIds === null || approvedIds === undefined) return [];
  const covered = new Set(approvedIds.map(String));
  return outsideIds.filter((id) => !covered.has(String(id)));
}

/**
 * SQL ($1 = deployment, $2 = its add-on version ids, $3 = host ids): the hosts that came under an add-on policy AFTER
 * the deployment was approved (they joined the add-on's scope, or its scope changed, after deployments.approved_at).
 * The approval stores host ids only, so a host approved as outside the policy set's own scope would otherwise also be
 * covered for an add-on it was tagged into afterwards. One row per host (its first add-on in rule order).
 */
export const ADDON_REASON_AFTER_DEPLOYMENT_APPROVAL_SQL = `
  SELECT DISTINCT ON (h.id) h.id, h.hostname, ps.name AS addon_name,
         (ps.scope_changed_at IS NOT NULL AND ps.scope_changed_at > d.approved_at) AS scope_changed
    FROM deployments d
    JOIN policy_versions pv ON pv.id = ANY($2::uuid[])
    JOIN policy_sets ps ON ps.id = pv.policy_set_id
    CROSS JOIN hosts h
    CROSS JOIN LATERAL (
      SELECT CASE ps.scope_type
               WHEN 'TAG' THEN (SELECT ht.assigned_at FROM host_tags ht WHERE ht.host_id = h.id AND ht.tag_id = ps.scope_tag_id)
               WHEN 'VLAN' THEN (CASE WHEN h.vlan_id = ps.scope_vlan_id THEN h.vlan_assigned_at END)
               WHEN 'HOST_LIST' THEN (SELECT psh.assigned_at FROM policy_set_hosts psh WHERE psh.policy_set_id = ps.id AND psh.host_id = h.id)
               ELSE NULL
             END AS member_since
    ) m
   WHERE d.id = $1 AND d.approved_at IS NOT NULL AND h.id = ANY($3::uuid[]) AND m.member_since IS NOT NULL
     AND (m.member_since > d.approved_at OR (ps.scope_changed_at IS NOT NULL AND ps.scope_changed_at > d.approved_at))
   ORDER BY h.id, lower(ps.name), ps.id`;

/**
 * Re-check, right before a deployment starts (start, the scheduled run, resume; retry-failed requeues and goes through
 * start), that its remaining hosts are still within the policy set scope (the scope or the hosts' tags/VLAN may have
 * changed since creation). Needs an approval (again):
 *   - an unapproved deployment that now has hosts outside the scope;
 *   - an approved one with hosts outside the scope that the approval did not cover (approved_out_of_scope_host_ids:
 *     the out-of-scope hosts at approval time; an approval given for another reason, e.g. high risk, covers none),
 *     or with a covered host that came under an add-on policy after the approval
 *     (ADDON_REASON_AFTER_DEPLOYMENT_APPROVAL_SQL). The approval is withdrawn (audited) and a new one is needed.
 * The deployment is switched to "requires approval" with the reason recorded; a PAUSED one (resume) goes back to QUEUED,
 * the only state an approval accepts: after the approval, Start deploys its remaining hosts. Automatic expiry reverts
 * are exempt (they put back what was deployed before). Returns the reason when the start must wait for an approval,
 * null otherwise.
 */
async function scopeApprovalNeededAtStart(deploymentId: string): Promise<string | null> {
  const found = await scopeNotApproved(deploymentId);
  if (!found) return null;
  const { dep, scope, reason } = found;
  const upd = await pool.query(
    `UPDATE deployments SET requires_approval=true, approved_by=NULL, approved_at=NULL, approved_out_of_scope_host_ids=NULL,
            out_of_scope_host_ids=$4::uuid[],
            status = CASE WHEN status = 'PAUSED' THEN 'QUEUED' ELSE status END,
            approval_reason = CASE WHEN approval_reason IS NULL OR approval_reason = '' THEN $2
                                   WHEN position($2 in approval_reason) > 0 THEN approval_reason
                                   ELSE approval_reason || E'\n' || $2 END
      WHERE id=$1 AND approved_by IS NOT DISTINCT FROM $3::uuid AND status IN ('QUEUED', 'SCHEDULED', 'PAUSED')
      RETURNING requires_approval`,
    [deploymentId, reason, dep.approved_by ?? null, scope.outside.map((h) => h.id)]
  );
  if (upd.rows[0] && (!dep.requires_approval || dep.approved_by)) {
    await createAuditEvent({
      actorUserId: null,
      action: 'DEPLOYMENT_APPROVAL_REQUIRED',
      entityType: 'DEPLOYMENT',
      entityId: deploymentId,
      metadata: {
        reason, outOfScopeHosts: scope.outside.map((h) => h.hostname), scopeType: scope.scopeType,
        joinedScopeAfterApproval: scope.outside.filter((h) => h.reason === 'joined_after_approval').map((h) => h.hostname),
        scopeChangedAfterApproval: scope.scopeChangedAfterApproval,
        ...(dep.approved_by ? { approvalWithdrawn: true, previousApprovedBy: dep.approved_by } : {})
      }
    }).catch(() => undefined);
  }
  return reason;
}

/**
 * The hosts of a deployment (its PENDING ones, or `onlyHostIds` of them) that are outside the scope without an approval
 * that covers them; null when there are none. Read-only.
 */
async function scopeNotApproved(deploymentId: string, onlyHostIds?: string[]): Promise<{
  dep: any; scope: ScopeCheck; hosts: ScopeCheck['outside']; reason: string;
} | null> {
  if (onlyHostIds && onlyHostIds.length === 0) return null;
  const depRes = await pool.query(
    `SELECT policy_version_id, requires_approval, approved_by, approved_out_of_scope_host_ids, revert_of_deployment_id,
            addon_policy_version_ids
       FROM deployments WHERE id=$1`,
    [deploymentId]
  );
  const dep = depRes.rows[0];
  if (!dep || dep.revert_of_deployment_id) return null;
  const hostRes = await pool.query(
    `SELECT host_id FROM deployment_hosts WHERE deployment_id=$1 AND status='PENDING'`,
    [deploymentId]
  );
  const only = onlyHostIds ? new Set(onlyHostIds.map(String)) : null;
  const hostIds = hostRes.rows.map((r: any) => String(r.host_id)).filter((id) => !only || only.has(id));
  const scope = await hostsOutsideScope(dep.policy_version_id, hostIds, dep.addon_policy_version_ids ?? []);
  if (scope.outside.length === 0) return null;
  let reason: string;
  let needing = scope.outside;
  if (dep.approved_by) {
    const uncovered = new Set(outOfScopeNotCoveredByApproval(scope.outside.map((h) => h.id), dep.approved_out_of_scope_host_ids));
    // Covered by id, but for another reason than the one that arose since: an add-on the host came under later.
    const coveredIds = scope.outside.map((h) => h.id).filter((id) => !uncovered.has(id));
    const addonIds = normalizeAddonIds(dep.addon_policy_version_ids);
    const laterAddon = new Map<string, { reason: OutOfScopeReason; addonName: string }>();
    if (coveredIds.length > 0 && addonIds.length > 0) {
      const later = await pool.query(ADDON_REASON_AFTER_DEPLOYMENT_APPROVAL_SQL, [deploymentId, addonIds, coveredIds]);
      for (const r of later.rows as any[]) {
        laterAddon.set(String(r.id), {
          reason: r.scope_changed === true ? 'addon_scope_changed_after_approval' : 'addon_joined_after_approval',
          addonName: String(r.addon_name)
        });
      }
    }
    if (uncovered.size === 0 && laterAddon.size === 0) return null;
    // One entry per host: a host covered for its own reason is listed with the add-on reason the approval did not see.
    needing = scope.outside
      .filter((h) => uncovered.has(h.id) || laterAddon.has(h.id))
      .map((h) => (uncovered.has(h.id) ? h : { ...h, ...laterAddon.get(h.id)! }));
    reason = `${outOfScopeReason({ ...scope, outside: needing })}\n` +
      'The earlier approval did not cover these hosts; a new approval is needed.';
  } else {
    reason = outOfScopeReason(scope);
  }
  return { dep, scope, hosts: needing, reason };
}

/** Hosts the create-time safety check looks at (see safetySampleHostIds). */
export const SAFETY_CHECK_SAMPLE_SIZE = 5;

/**
 * The targets the create-time safety check compiles for: the first SAFETY_CHECK_SAMPLE_SIZE by id. Sorted, so the same
 * target set always gets the same sample (the target queries return ids in no particular order, and a FULL deployment
 * was refused or accepted depending on which hosts happened to come first).
 */
export function safetySampleHostIds(targetIds: string[]): string[] {
  return [...new Set(targetIds.map(String))].sort().slice(0, SAFETY_CHECK_SAMPLE_SIZE);
}

/**
 * Message of the 400 `safety_check_failed`, saying what failed. The check refuses for three reasons, none of which is
 * "a rule blocks management SSH" (the compiled baseline accepts management SSH before any policy rule): the policy does
 * not compile for a checked host, the management VLAN setting is unusable, or the version is gone.
 */
export function safetyCheckFailureMessage(
  check: { errors: string[]; errorKinds?: string[] },
  sample: { checked: number; targets: number }
): string {
  const kinds = new Set(check.errorKinds ?? []);
  const detail = check.errors.slice(0, 3).join('; ') + (check.errors.length > 3 ? `; and ${check.errors.length - 3} more` : '');
  const of = sample.targets > sample.checked ? `${sample.checked} of the ${sample.targets} target hosts were checked` : `all ${sample.targets} target host(s) were checked`;
  if (kinds.has('management_vlan_invalid')) {
    return `The deployment was not created: the management VLAN setting cannot be used, so management SSH access could not be guaranteed. ${detail}`;
  }
  if (kinds.has('compile_error')) {
    return `The deployment was not created: the policy does not compile for ${check.errors.length} of the hosts checked (${of}). ${detail}`;
  }
  return `The deployment was not created: the safety check failed (${of}). ${detail}`;
}

async function resolveTargets(q: { tags: string[]; vlans: string[]; hosts: string[] }) {
  const ids = new Set<string>();
  
  // Only include enabled hosts
  if (q.hosts.length) {
    const r = await pool.query(
      `SELECT id FROM hosts WHERE id = ANY($1::uuid[]) AND enabled=true`,
      [q.hosts]
    );
    r.rows.forEach((x) => ids.add(x.id));
  }

  if (q.tags.length) {
    const r = await pool.query(
      `SELECT DISTINCT h.id
       FROM hosts h
       JOIN host_tags ht ON ht.host_id=h.id
       WHERE ht.tag_id = ANY($1::uuid[]) AND h.enabled=true`,
      [q.tags]
    );
    r.rows.forEach((x) => ids.add(x.id));
  }

  if (q.vlans.length) {
    const r = await pool.query(`SELECT id FROM hosts WHERE vlan_id = ANY($1::uuid[]) AND enabled=true`, [q.vlans]);
    r.rows.forEach((x) => ids.add(x.id));
  }

  return [...ids];
}

deploymentsRouter.post('/deployments', requireRole('operator', 'admin'), async (req, res) => {
  const parsed = createDeploymentSchema.safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: 'invalid_body' });
  const b = parsed.data;
  const r = await createDeploymentRecord(b, { username: req.auth!.username, roles: req.auth!.roles, ip: req.ip });
  return res.status(r.status).json(r.body);
});

export type CreateDeploymentInput = z.infer<typeof createDeploymentSchema>;

/**
 * Creates a deployment (QUEUED, or SCHEDULED with a schedule) with every check of POST /deployments, on behalf of
 * `actor`. Returns the HTTP status and body the route answers with. Also used by the project template auto-update
 * (services/blueprint-auto-update.ts) with `startWhenNoApproval`, so an automatic run passes exactly the same checks.
 */
export async function createDeploymentRecord(
  b: CreateDeploymentInput,
  actor: { username: string; roles: string[]; ip?: string },
  opts: { startWhenNoApproval?: boolean; automatic?: string } = {}
): Promise<{ status: number; body: any }> {
  const reply = (status: number, body: any) => ({ status, body });


  if (b.expiresAt && b.expiryAction === 'REMOVE' && expiryRemoveAdminOnly() && !actor.roles.includes('admin')) {
    return reply(403, {
      error: 'expiry_remove_requires_admin',
      message: 'On this installation only an admin can create a deployment whose expiry removes the rules from the hosts. Choose Notify Only or Revert, or ask an admin.',
    });
  }

  // Validate that the policy version is APPROVED (or already DEPLOYED elsewhere)
  const versionRes = await pool.query(`SELECT status FROM policy_versions WHERE id=$1`, [b.policyVersionId]);
  if (!versionRes.rows[0]) {
    return reply(404, { error: 'policy_version_not_found' });
  }
  if (!DEPLOYABLE_VERSION_STATUSES.includes(versionRes.rows[0].status)) {
    return reply(400, {
      error: 'policy_version_not_approved',
      message: `Policy version must be APPROVED or DEPLOYED to deploy. Current status: ${versionRes.rows[0].status}`
    });
  }
  // What is deployed must be what was approved (approved_rules_hash, stored at approve).
  if (await versionChangedSinceApproval(b.policyVersionId)) {
    const e = new VersionChangedSinceApprovalError();
    return reply(409, { error: e.code, message: e.message });
  }

  // Policy layering: the base set's newest approved version is fixed for this deployment now.
  let basePolicyVersionId: string | null = null;
  try {
    basePolicyVersionId = await currentBaseVersionId(pool, b.policyVersionId);
  } catch (e) {
    if (e instanceof PolicyLayerError) return reply(e.status, { error: e.code, message: e.message });
    throw e;
  }
  if (basePolicyVersionId && (await versionChangedSinceApproval(basePolicyVersionId))) {
    const e = new VersionChangedSinceApprovalError('The base policy version');
    return reply(409, { error: e.code, message: e.message });
  }

  const times = validateDeploymentTimes({ scheduledAt: b.scheduledAt, expiresAt: b.expiresAt });
  if (!times.ok) return reply(400, { error: times.error, message: times.message });

  // A dangling management VLAN setting would widen the baseline SSH rule to any source: refuse up front.
  try {
    await getManagementVlanCidrs();
  } catch (e) {
    if (isManagementVlanError(e)) return reply(409, { error: e.code, message: e.message });
    throw e;
  }

  const targetIds = await resolveTargets(b.targetQuery);
  
  if (targetIds.length === 0) {
    return reply(400, { error: 'no_targets', message: 'No enabled hosts match the target query' });
  }

  // Add-on policies (services/policy-addons.ts): the newest approved version of every add-on set with a target host in
  // its scope is fixed for this deployment now. An add-on policy itself is never deployed.
  if (await versionIsAddon(pool, b.policyVersionId)) {
    return reply(409, {
      error: 'addon_policy_not_deployable',
      message: 'This is an add-on policy: it is not deployed by itself. Its rules are added whenever the servers in its scope are deployed with their own policy.'
    });
  }
  const addonPolicyVersionIds = await addonVersionIdsForDeployment(pool, b.policyVersionId, targetIds);
  for (const addonId of addonPolicyVersionIds) {
    if (await versionChangedSinceApproval(addonId)) {
      const e = new VersionChangedSinceApprovalError('An add-on policy version');
      return reply(409, { error: e.code, message: e.message });
    }
  }

  // Targets outside the policy set's scope are allowed, but need a deployment approval by a second person.
  const scope = await hostsOutsideScope(b.policyVersionId, targetIds, addonPolicyVersionIds);

  // Evaluate high-risk status based on policy version and target count
  // Note: This re-evaluates in case target count changes the risk level
  // The base version and the add-on versions put their rules on the same hosts, so they are judged too.
  const risk = await isDeploymentHighRisk({
    policyVersionId: b.policyVersionId,
    basePolicyVersionId,
    addonPolicyVersionIds,
    targetCount: targetIds.length,
    // A rule opening the targets' own (custom) SSH port to any source is high-risk for this deployment.
    extraSensitivePorts: await hostSshPorts(targetIds)
  });
  const isHighRisk = risk.highRisk;
  
  // Update policy version's is_high_risk flag if it changed (the deployed version's own rules only)
  if (risk.main) {
    await pool.query(
      `UPDATE policy_versions SET is_high_risk=true WHERE id=$1`,
      [b.policyVersionId]
    );
  }

  // Safety check: verify SSH access will be preserved (with 10s timeout to avoid blocking)
  let safetyCheck: Awaited<ReturnType<typeof checkDeploymentSafety>> | null = null;
  // The check did not finish (10 s limit) or failed: the deployment is still created (the unattended revert protects
  // the hosts), but the response and the audit event say that the lockout analysis was not done.
  let safetyCheckSkipped = false;
  try {
    safetyCheck = await Promise.race([
      checkDeploymentSafety({
        policyVersionId: b.policyVersionId,
        hostIds: safetySampleHostIds(targetIds), // a fixed sample of the targets, to limit latency
        userIp: actor.ip
      }),
      new Promise<never>((_, reject) => setTimeout(() => reject(new Error('safety_check_timeout')), 10000))
    ]);
  } catch (e: any) {
    // eslint-disable-next-line no-console
    console.warn(`[Safety Check] Skipped: ${e.message}`);
    safetyCheckSkipped = true;
  }

  // For FULL mode deployments, require SSH access to be preserved (only if check completed)
  if (safetyCheck && b.mode === 'FULL' && !safetyCheck.sshAccessPreserved && safetyCheck.errors.length > 0) {
    return reply(400, {
      error: 'safety_check_failed',
      message: safetyCheckFailureMessage(safetyCheck, { checked: safetySampleHostIds(targetIds).length, targets: targetIds.length }),
      safetyCheck
    });
  }

  // For other modes, warn but allow (user can proceed with caution)
  if (safetyCheck && !safetyCheck.sshAccessPreserved && safetyCheck.errors.length > 0) {
    // eslint-disable-next-line no-console
    console.warn(`[Safety Check] Deployment ${b.policyVersionId} may block SSH access:`, safetyCheck.errors);
  }
  
  // Get user ID
  const userRes = await pool.query(`SELECT id FROM users WHERE username=$1 LIMIT 1`, [actor.username]);
  const userId = userRes.rows[0]?.id || null;

  // Get policy set and version info
  const policyInfoRes = await pool.query(
    `SELECT ps.name as policy_set_name, pv.version_number
     FROM policy_versions pv
     JOIN policy_sets ps ON ps.id = pv.policy_set_id
     WHERE pv.id=$1`,
    [b.policyVersionId]
  );
  const policyInfo = policyInfoRes.rows[0];

  // Resolve target names
  const targetNames: { tags: string[]; vlans: string[]; hosts: string[] } = { tags: [], vlans: [], hosts: [] };
  
  if (b.targetQuery.tags && b.targetQuery.tags.length > 0) {
    const tagRes = await pool.query(`SELECT name FROM tags WHERE id = ANY($1::uuid[])`, [b.targetQuery.tags]);
    targetNames.tags = tagRes.rows.map((r: any) => r.name);
  }
  
  if (b.targetQuery.vlans && b.targetQuery.vlans.length > 0) {
    const vlanRes = await pool.query(`SELECT name FROM vlans WHERE id = ANY($1::uuid[])`, [b.targetQuery.vlans]);
    targetNames.vlans = vlanRes.rows.map((r: any) => r.name);
  }
  
  if (b.targetQuery.hosts && b.targetQuery.hosts.length > 0) {
    const hostRes = await pool.query(`SELECT hostname FROM hosts WHERE id = ANY($1::uuid[])`, [b.targetQuery.hosts]);
    targetNames.hosts = hostRes.rows.map((r: any) => r.hostname);
  }

  // Determine target type
  const targetTypes: string[] = [];
  if (targetNames.tags.length > 0) targetTypes.push('Tags');
  if (targetNames.vlans.length > 0) targetTypes.push('VLANs');
  if (targetNames.hosts.length > 0) targetTypes.push('Hosts');
  const targetType = targetTypes.join(', ') || 'Unknown';

  const { expiresAt } = times;
  let scheduledAt = times.scheduledAt;
  const expiryAction = b.expiryAction ?? 'NOTIFY_ONLY';
  // A schedule (even "now", within the clock skew) is run by the scheduler; without one the deployment waits for Start.
  let status = scheduledAt ? 'SCHEDULED' : 'QUEUED';

  // High-risk deployments, and deployments to hosts outside the policy set scope, need a second person
  // (approver/admin) to approve before they can start.
  const approvalReasons: string[] = [];
  approvalReasons.push(...risk.reasons);
  if (scope.outside.length > 0) approvalReasons.push(outOfScopeReason(scope));
  const requiresApproval = approvalReasons.length > 0;
  const approvalReason = requiresApproval ? approvalReasons.join('\n') : null;
  // An automatic run (project template auto-update) is handed to the scheduler, which starts it with all its checks.
  // One that needs an approval is only created: it waits for the approval and for a person to start it.
  if (opts.startWhenNoApproval && !requiresApproval && !scheduledAt) {
    scheduledAt = new Date();
    status = 'SCHEDULED';
  }

  const client = await pool.connect();
  let deployment: any;
  try {
    await client.query('BEGIN');
    const { rows } = await client.query(
      `INSERT INTO deployments (policy_version_id, mode, target_query, target_count, created_by, canary_size, batch_size, scheduled_at, status, expires_at, expiry_action, automatic_update, requires_approval, approval_reason, base_policy_version_id, addon_policy_version_ids, out_of_scope_host_ids)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$16,$12,$13,$14,$15::uuid[],$17::uuid[])
       RETURNING *`,
      [b.policyVersionId, b.mode, b.targetQuery, targetIds.length, userId, b.canarySize ?? null, b.batchSize ?? null, scheduledAt, status, expiresAt, expiryAction, requiresApproval, approvalReason, basePolicyVersionId, addonPolicyVersionIds, Boolean(opts.automatic), scope.outside.map((h) => h.id)]
    );
    deployment = rows[0];
    await client.query(
      `INSERT INTO deployment_hosts (deployment_id, host_id)
       SELECT $1, unnest($2::uuid[]) ON CONFLICT DO NOTHING`,
      [deployment.id, targetIds]
    );
    await client.query('COMMIT');
  } catch (e) {
    await client.query('ROLLBACK').catch(() => {});
    throw e;
  } finally {
    client.release();
  }

  // Create audit event for deployment creation
  await createAuditEvent({
    actorUserId: userId,
    action: 'DEPLOYMENT_CREATED',
    entityType: 'DEPLOYMENT',
    entityId: deployment.id,
    ipAddress: actor.ip,
    metadata: {
      policySetName: policyInfo?.policy_set_name || 'Unknown',
      policyVersionNumber: policyInfo?.version_number || null,
      deploymentMode: b.mode,
      targetType: targetType,
      targetTags: targetNames.tags,
      targetVlans: targetNames.vlans,
      targetHosts: targetNames.hosts,
      targetCount: targetIds.length,
      createdAt: deployment.created_at,
      canarySize: b.canarySize || null,
      batchSize: b.batchSize || null,
      isHighRisk,
      requiresApproval,
      ...(safetyCheckSkipped ? { safetyCheckSkipped: true } : {}),
      ...(opts.automatic ? { automatic: opts.automatic } : {}),
      ...(approvalReason ? { approvalReason } : {}),
      ...(scope.outside.length ? {
        outOfScopeHosts: scope.outside.map((h) => h.hostname),
        joinedScopeAfterApproval: scope.outside.filter((h) => h.reason === 'joined_after_approval').map((h) => h.hostname),
        scopeChangedAfterApproval: scope.scopeChangedAfterApproval,
        policySetScopeType: scope.scopeType
      } : {}),
      ...(scheduledAt ? { scheduledAt: scheduledAt.toISOString() } : {}),
      ...(expiresAt ? { expiresAt: expiresAt.toISOString(), expiryAction } : {})
    }
  });

  // The lockout analysis (warnings included) is returned so the UI can show it; FULL refuses on errors above.
  return reply(201, { deployment, safetyCheck, ...(safetyCheckSkipped ? { safetyCheckSkipped: true } : {}) });
}

// Who created deployments: feeds the "Created by" filter.
deploymentsRouter.get('/deployments/creators', requireRole('viewer', 'operator', 'approver', 'admin'), async (_req, res) => {
  const { rows } = await pool.query(
    `SELECT u.username, u.display_name, COUNT(*)::int AS deployments
       FROM deployments d JOIN users u ON u.id = d.created_by
      GROUP BY u.username, u.display_name ORDER BY u.username`
  );
  res.json({ creators: rows });
});

deploymentsRouter.get('/deployments', requireRole('viewer', 'operator', 'approver', 'admin'), async (req, res) => {
  // Check for stale hosts before returning deployments
  await checkAndTimeoutStaleHosts();
  
  // Parse query parameters
  const search = req.query.search as string | undefined;
  const mode = req.query.mode as string | undefined;
  const status = req.query.status as string | undefined;
  const tag = req.query.tag as string | undefined;
  const vlan = req.query.vlan as string | undefined;
  const createdBy = req.query.createdBy as string | undefined;
  const fromDate = req.query.fromDate as string | undefined;
  const toDate = req.query.toDate as string | undefined;
  const sortBy = (req.query.sortBy as string) || 'created_at';
  const sortOrder = (req.query.sortOrder as string) || 'DESC';
  // page >= 1, 1 <= limit <= 100 (negative/zero values used to produce a negative OFFSET/LIMIT -> 500)
  const { page, limit, offset } = clampPagination(req.query.page, req.query.limit, { defaultLimit: 50, maxLimit: 100 });

  // Build WHERE clause
  const conditions: string[] = [];
  const params: any[] = [];
  let paramIndex = 1;

  // Search by policy name and version ("Web servers v3"), deployment ID or policy version ID
  if (search) {
    conditions.push(`(d.id::text ILIKE $${paramIndex} OR d.policy_version_id::text ILIKE $${paramIndex}
      OR d.policy_version_id IN (
        SELECT spv.id FROM policy_versions spv JOIN policy_sets sps ON sps.id = spv.policy_set_id
        WHERE sps.name || ' v' || spv.version_number ILIKE $${paramIndex}
      ))`);
    params.push(`%${search}%`);
    paramIndex++;
  }

  // Filter by mode
  if (mode && ['CANARY', 'PROGRESSIVE', 'FULL'].includes(mode)) {
    conditions.push(`d.mode = $${paramIndex}`);
    params.push(mode);
    paramIndex++;
  }

  // Filter by status
  if (status) {
    conditions.push(`d.status = $${paramIndex}`);
    params.push(status);
    paramIndex++;
  }

  // Filter by creator (username)
  if (createdBy) {
    conditions.push(`d.created_by IN (SELECT id FROM users WHERE username = $${paramIndex})`);
    params.push(createdBy);
    paramIndex++;
  }

  // Filter by date range
  if (fromDate) {
    conditions.push(`d.created_at >= $${paramIndex}::timestamptz`);
    params.push(fromDate);
    paramIndex++;
  }
  if (toDate) {
    conditions.push(`d.created_at <= $${paramIndex}::timestamptz`);
    params.push(toDate);
    paramIndex++;
  }

  // Filter by tag (requires join with hosts and host_tags)
  if (tag) {
    conditions.push(`EXISTS (
      SELECT 1 FROM deployment_hosts dh2
      JOIN hosts h2 ON h2.id = dh2.host_id
      JOIN host_tags ht ON ht.host_id = h2.id
      JOIN tags t ON t.id = ht.tag_id
      WHERE dh2.deployment_id = d.id AND t.name = $${paramIndex}
    )`);
    params.push(tag);
    paramIndex++;
  }

  // Filter by VLAN (requires join with hosts)
  if (vlan) {
    conditions.push(`EXISTS (
      SELECT 1 FROM deployment_hosts dh3
      JOIN hosts h3 ON h3.id = dh3.host_id
      JOIN vlans v ON v.id = h3.vlan_id
      WHERE dh3.deployment_id = d.id AND (v.name = $${paramIndex} OR v.vlan_tag::text = $${paramIndex})
    )`);
    params.push(vlan);
    paramIndex++;
  }

  const whereClause = conditions.length > 0 ? `WHERE ${conditions.join(' AND ')}` : '';

  // Validate sortBy and sortOrder
  const validSortColumns = ['created_at', 'started_at', 'finished_at', 'status', 'mode', 'target_count'];
  const sortColumn = validSortColumns.includes(sortBy) ? sortBy : 'created_at';
  const sortDir = sortOrder.toUpperCase() === 'ASC' ? 'ASC' : 'DESC';

  // Get total count for pagination
  const countRes = await pool.query(`SELECT COUNT(*) as total FROM deployments d ${whereClause}`, params);
  const total = parseInt(countRes.rows[0].total, 10);

  // Get paginated results with creator username
  const query = `
    SELECT d.*, u.username as created_by_username, ua.username as approved_by_username,
           ps.name as policy_set_name, pv.version_number
    FROM deployments d
    LEFT JOIN users u ON u.id = d.created_by
    LEFT JOIN users ua ON ua.id = d.approved_by
    LEFT JOIN policy_versions pv ON pv.id = d.policy_version_id
    LEFT JOIN policy_sets ps ON ps.id = pv.policy_set_id
    ${whereClause}
    ORDER BY d.${sortColumn} ${sortDir}
    LIMIT $${paramIndex} OFFSET $${paramIndex + 1}
  `;
  params.push(limit, offset);
  
  const { rows } = await pool.query(query, params);
  
  res.json({ 
    deployments: rows,
    pagination: {
      page,
      limit,
      total,
      totalPages: Math.ceil(total / limit)
    }
  });
});

deploymentsRouter.get('/deployments/:deploymentId', requireRole('viewer', 'operator', 'approver', 'admin'), async (req, res) => {
  const { rows } = await pool.query(
    `SELECT d.*, u.username AS created_by_username, u.display_name AS created_by_display_name,
            ua.username AS approved_by_username, ps.name AS policy_set_name, pv.version_number,
            bps.name AS base_policy_set_name, bpv.version_number AS base_version_number,
            (SELECT COALESCE(json_agg(json_build_object('versionId', apv.id, 'versionNumber', apv.version_number, 'policySetId', aps.id, 'policySetName', aps.name)
                                      ORDER BY lower(aps.name), aps.id), '[]'::json)
               FROM policy_versions apv JOIN policy_sets aps ON aps.id = apv.policy_set_id
              WHERE apv.id = ANY(d.addon_policy_version_ids)) AS addon_policies
     FROM deployments d
     LEFT JOIN users u ON u.id = d.created_by
     LEFT JOIN users ua ON ua.id = d.approved_by
     LEFT JOIN policy_versions pv ON pv.id = d.policy_version_id
     LEFT JOIN policy_sets ps ON ps.id = pv.policy_set_id
     LEFT JOIN policy_versions bpv ON bpv.id = d.base_policy_version_id
     LEFT JOIN policy_sets bps ON bps.id = bpv.policy_set_id
     WHERE d.id=$1`,
    [req.params.deploymentId]
  );
  if (!rows[0]) return res.status(404).json({ error: 'not_found' });
  res.json({ deployment: rows[0] });
});

deploymentsRouter.get('/deployments/:deploymentId/hosts', requireRole('viewer', 'operator', 'approver', 'admin'), async (req, res) => {
  // Check for stale hosts before returning host status
  await checkAndTimeoutStaleHosts();
  
  const { rows } = await pool.query(
    `SELECT dh.*, h.hostname, h.mgmt_ip
     FROM deployment_hosts dh
     JOIN hosts h ON h.id = dh.host_id
     WHERE dh.deployment_id=$1
     ORDER BY h.hostname ASC`,
    [req.params.deploymentId]
  );
  res.json({ hosts: rows });
});

deploymentsRouter.get('/deployments/:deploymentId/artifacts', requireRole('viewer', 'operator', 'approver', 'admin'), async (req, res) => {
  // No server filesystem paths in API responses: only the bundle's name (its deployment id) is returned.
  const { rows } = await pool.query(
    `SELECT id, bundle_path, bundle_hash, manifest, created_at
     FROM deployment_artifacts
     WHERE deployment_id=$1
     ORDER BY created_at DESC`,
    [req.params.deploymentId]
  );
  res.json({
    artifacts: rows.map(({ bundle_path, ...r }: any) => ({ ...r, bundle_name: bundle_path ? path.basename(String(bundle_path)) : null }))
  });
});

deploymentsRouter.get('/executions/:executionId/logs', requireRole('viewer', 'operator', 'approver', 'admin'), async (req, res) => {
  const { rows } = await pool.query(
    `SELECT stdout_path, stderr_path FROM execution_runs WHERE id=$1`,
    [req.params.executionId]
  );
  if (!rows[0]) return res.status(404).json({ error: 'not_found' });
  const stdout = rows[0].stdout_path && fs.existsSync(rows[0].stdout_path) ? fs.readFileSync(rows[0].stdout_path, 'utf8') : '';
  const stderr = rows[0].stderr_path && fs.existsSync(rows[0].stderr_path) ? fs.readFileSync(rows[0].stderr_path, 'utf8') : '';
  res.json({ stdout, stderr });
});

/** Quote a string as a YAML double-quoted scalar (JSON strings are valid YAML 1.2 double-quoted scalars). */
function yamlQuote(value: string): string {
  return JSON.stringify(value);
}

/** Inventory hostnames double as file names (host_rules/, host_vars/); refuse anything odd. */
const SAFE_INVENTORY_NAME = /^[A-Za-z0-9][A-Za-z0-9._-]*$/;

/**
 * Why `hostname` cannot be an Ansible inventory name (null = it can). Ansible reads a host's variables from the first of
 * host_vars/<name>, <name>.yml, <name>.yaml, <name>.json that exists, and the passwords of host X are written to
 * host_vars/X.yml: a host called "X.yml" would be handed X's login and sudo password (its own X.yml.yml is never read).
 * Without such names no host's candidates can be another host's file. (host_rules/ files cannot collide:
 * `<host>.<extension>` of one host is never `<other host>.<extension>` of another for the extensions written there.)
 */
export function ansibleInventoryNameProblem(hostname: string): string | null {
  if (!SAFE_INVENTORY_NAME.test(hostname)) return `Hostname "${hostname}" cannot be used as an Ansible inventory name`;
  if (/\.(ya?ml|json)$/i.test(hostname)) {
    return `Hostname "${hostname}" cannot be deployed with the Ansible executor (a name ending in .yml, .yaml or .json would be mixed up with another host's settings file). Rename the host or use the SSH Direct executor.`;
  }
  return null;
}

/**
 * Write the per-host Ansible connection secrets. Key credentials are materialised once per
 * credential into <bundle>/.secrets/ (0600, dir 0700) exactly as stored — a passphrase-protected
 * key stays encrypted on disk — and referenced by runner path from the inventory. Passwords
 * never go into the INI inventory or onto a command line: the login password and the sudo
 * (become) password live in <bundle>/host_vars/<inventory_name>.yml (0600) as !unsafe strings
 * so Jinja never templates them. Key passphrases are never written anywhere: the playbook runs
 * under ssh-agent in the runner and the passphrase reaches ssh-add only through the environment
 * (see agentKeys() and runAnsiblePlaybook). Everything is removed by cleanup() after the run.
 */
export class AnsibleSecrets {
  private readonly secretsDir: string;
  private readonly hostVarsDir: string;
  private readonly keyByCred = new Map<string, MaterializedSshCredential>();
  private readonly files = new Set<string>();
  private readonly agentKeyList: AnsibleAgentKey[] = [];

  constructor(private readonly bundleDir: string, private readonly deploymentId: string) {
    this.secretsDir = path.join(bundleDir, '.secrets');
    this.hostVarsDir = path.join(bundleDir, 'host_vars');
  }

  private writeHostVars(inventoryName: string, vars: Record<string, string>) {
    // Also here, next to the write itself: a name that Ansible could read as another host's file never gets secrets.
    if (ansibleInventoryNameProblem(inventoryName)) throw new Error('invalid_inventory_name');
    fs.mkdirSync(this.hostVarsDir, { recursive: true, mode: 0o700 });
    const file = path.join(this.hostVarsDir, `${inventoryName}.yml`);
    const yaml = `---\n${Object.entries(vars).map(([k, v]) => `${k}: !unsafe ${yamlQuote(v)}`).join('\n')}\n`;
    fs.writeFileSync(file, yaml, { encoding: 'utf8', mode: 0o600 });
    fs.chmodSync(file, 0o600);
    this.files.add(file);
  }

  /** Passphrase-protected keys to load into the run's ssh-agent (runner paths). */
  agentKeys(): AnsibleAgentKey[] {
    return [...this.agentKeyList];
  }

  private readonly planned = new Map<string, { id: string; inventoryName: string; port: number }>();

  /**
   * Check, without decrypting or writing anything, that the host has a usable credential (bundle generation). The
   * secrets are written only by materializeAll(), right before the playbook runs (after the host locks are held), so
   * they are on disk for as short a time as possible.
   */
  async prepare(host: { id: string; inventoryName: string; port: number }): Promise<void> {
    const cred = await loadSshCredential(host.id);
    if (!cred) throw new Error('missing_ssh_credential');
    if (!isSafeAnsibleUsername(String(cred.username ?? ''))) throw new Error('invalid_ssh_username');
    if (!Number.isInteger(host.port) || host.port < 1 || host.port > 65535) throw new Error('invalid_ssh_port');
    this.planned.set(host.inventoryName, host);
  }

  /** Write the secrets of every prepared host. Per-host errors are returned (those hosts must not run). */
  async materializeAll(): Promise<{ vars: Map<string, string>; errors: Map<string, string> }> {
    const vars = new Map<string, string>();
    const errors = new Map<string, string>();
    for (const [name, host] of this.planned) {
      try {
        vars.set(name, await this.connectionVarsFor(host));
      } catch (e: any) {
        errors.set(name, e?.message ?? String(e));
      }
    }
    return { vars, errors };
  }

  /** Returns the inventory connection vars for the host (no secrets inline). Throws missing_ssh_credential. */
  async connectionVarsFor(host: { id: string; inventoryName: string; port: number }): Promise<string> {
    const cred = await loadSshCredential(host.id);
    if (!cred) throw new Error('missing_ssh_credential');
    const username = String(cred.username ?? '');
    // The INI value is templated by Ansible: only plain login names (same rule as the SSH executor), never `{`, `%`,
    // quotes, `=`, whitespace (Jinja / extra-variable injection).
    if (!isSafeAnsibleUsername(username)) throw new Error('invalid_ssh_username');
    if (!Number.isInteger(host.port) || host.port < 1 || host.port > 65535) throw new Error('invalid_ssh_port');
    const vars = [`ansible_user=${username}`, `ansible_port=${host.port}`];
    const authMethod = String(cred.auth_method ?? 'KEY').toUpperCase();

    if (authMethod === 'PASSWORD') {
      const m = await materializeSshCredential(cred);
      if (m.authMethod !== 'password') throw new Error('unexpected_credential_type');
      // The playbook escalates with become/sudo on every task. become password: the configured
      // sudo password (login or separate); with "sudo without password" the login password is
      // still provided (Ansible only sends it when sudo prompts).
      const become = m.sudo.mode === 'PASSWORD' ? m.sudo.password : m.password;
      this.writeHostVars(host.inventoryName, { ansible_password: m.password, ansible_become_password: become });
      vars.push('ansible_connection=ssh');
      return vars.join(' ');
    }

    const credKey = String(cred.id ?? username);
    let m = this.keyByCred.get(credKey);
    if (!m) {
      fs.mkdirSync(this.secretsDir, { recursive: true, mode: 0o700 });
      m = await materializeSshCredential(cred, this.secretsDir);
      this.keyByCred.set(credKey, m);
      if (m.authMethod === 'key' && m.keyPassphrase) {
        // ssh matches the agent's key through the public half next to the (encrypted) key file.
        const check = await checkPrivateKey(fs.readFileSync(m.privateKeyPath, 'utf8'), m.keyPassphrase);
        if (!check.ok || !check.publicKey) throw new Error('invalid_key_or_passphrase');
        const pubPath = `${m.privateKeyPath}.pub`;
        fs.writeFileSync(pubPath, `${check.publicKey}\n`, { encoding: 'utf8', mode: 0o600 });
        this.files.add(pubPath);
        this.agentKeyList.push({
          keyPath: `/bundles/${this.deploymentId}/.secrets/${path.basename(m.privateKeyPath)}`,
          passphrase: m.keyPassphrase
        });
      }
    }
    if (m.authMethod !== 'key') throw new Error('unexpected_credential_type');
    const runnerKeyPath = `/bundles/${this.deploymentId}/.secrets/${path.basename(m.privateKeyPath)}`;
    vars.push(`ansible_ssh_private_key_file=${runnerKeyPath}`);
    if (m.sudo.mode === 'PASSWORD') this.writeHostVars(host.inventoryName, { ansible_become_password: m.sudo.password });
    return vars.join(' ');
  }

  /** Delete every key file and host_vars file written for this run (best effort, idempotent). */
  cleanup() {
    for (const m of this.keyByCred.values()) m.cleanup();
    this.keyByCred.clear();
    this.agentKeyList.length = 0;
    for (const f of this.files) {
      try { fs.rmSync(f, { force: true }); } catch { /* best effort */ }
    }
    this.files.clear();
    for (const d of [this.secretsDir, this.hostVarsDir]) {
      try { fs.rmSync(d, { recursive: true, force: true }); } catch { /* best effort */ }
    }
  }
}

/** Bundle files are only for the API and the runner: 0600 files in 0700 directories. */
function writeBundleFile(file: string, content: string) {
  fs.writeFileSync(file, content, { encoding: 'utf8', mode: 0o600 });
  try { fs.chmodSync(file, 0o600); } catch { /* best effort */ }
}

/**
 * Integrity hash of a bundle: SHA-256 over the manifest and every rule file (name + content, sorted by name), so it
 * changes when any deployed rule text does, not only the manifest.
 */
export function computeBundleHash(manifestJson: string, files: Array<{ name: string; content: string }>): string {
  const h = crypto.createHash('sha256');
  h.update(`manifest\0${manifestJson}\0`, 'utf8');
  for (const f of [...files].sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0))) {
    h.update(`file\0${f.name}\0${Buffer.byteLength(f.content, 'utf8')}\0`, 'utf8');
    h.update(f.content, 'utf8');
  }
  return h.digest('hex');
}

/** Message of a host getting its first policy that the readiness check of this run did not cover. */
export const READINESS_NOT_CHECKED_MESSAGE =
  'Not deployed: readiness was not checked for this host (it is getting its first policy and was not checked when this run started, for example because it was disabled then). Retry to check and deploy it.';

/**
 * SQL ($1 = deployment, $2 = host ids the readiness check of this run covered, $3 = message): fail the PENDING hosts
 * getting their first policy that the check did not cover. Run after disabled hosts were SKIPPED and before the hosts to
 * deploy are read, so a host enabled after the check is never deployed unchecked.
 */
export const FAIL_UNCHECKED_FIRST_POLICY_HOSTS_SQL = `
  UPDATE deployment_hosts dh SET status='FAILED', finished_at=now(), message=$3
   WHERE dh.deployment_id=$1 AND dh.status='PENDING'
     AND NOT (dh.host_id = ANY($2::uuid[]))
     AND ${FIRST_POLICY_HOST_SQL('dh.host_id')}
  RETURNING dh.host_id`;

async function generateBundle(deploymentId: string, opts: { ansible: boolean; readinessCheckedHostIds?: string[] } = { ansible: true }) {
  // Validate deploymentId to prevent path traversal
  if (!/^[0-9a-f-]+$/i.test(deploymentId)) {
    throw new Error('Invalid deployment ID format');
  }
  const bundleDir = path.join(env.BUNDLES_DIR, deploymentId);
  // Verify the resolved path is within BUNDLES_DIR
  const resolvedBundle = path.resolve(bundleDir);
  const resolvedBase = path.resolve(env.BUNDLES_DIR);
  if (!resolvedBundle.startsWith(resolvedBase)) {
    throw new Error('Invalid bundle path');
  }
  const hostRulesDir = path.join(bundleDir, 'host_rules');
  fs.mkdirSync(hostRulesDir, { recursive: true, mode: 0o700 });
  for (const d of [bundleDir, hostRulesDir]) {
    try { fs.chmodSync(d, 0o700); } catch { /* best effort */ }
  }
  // Fails the run (with its message) before anything is compiled when the management VLAN setting is dangling.
  const mgmtSshCidrs = await getManagementVlanCidrs();
  // Database time before any inventory is read: a change after it may be missing from the rules (deployment_hosts.compiled_at).
  const compiledAt: Date | null = (await pool.query(`SELECT clock_timestamp() AS at`)).rows[0]?.at ?? null;

  const depRes = await pool.query(`SELECT * FROM deployments WHERE id=$1`, [deploymentId]);
  const dep = depRes.rows[0];
  if (!dep) throw new Error('deployment_not_found');

  // Only process enabled hosts - mark disabled hosts as SKIPPED
  await pool.query(
    `UPDATE deployment_hosts
     SET status='SKIPPED', finished_at=now(), message='Host is disabled'
     WHERE deployment_id=$1
     AND status='PENDING'
     AND host_id IN (SELECT id FROM hosts WHERE enabled=false)`,
    [deploymentId]
  );

  // Compulsory readiness before a host's first policy: only hosts the check of this run covered.
  const unchecked = await pool.query(FAIL_UNCHECKED_FIRST_POLICY_HOSTS_SQL, [deploymentId, opts.readinessCheckedHostIds ?? [], READINESS_NOT_CHECKED_MESSAGE]);
  if (unchecked.rows.length > 0) {
    // eslint-disable-next-line no-console
    console.warn(`[deployments] ${unchecked.rows.length} host(s) of deployment ${deploymentId} not deployed: readiness not checked for their first policy`);
  }

  // Only hosts still waiting to be deployed (supports resume and retry-failed)
  const hostRows = await pool.query(
    `SELECT h.id, h.hostname, h.mgmt_ip, h.ssh_port, h.ssh_listen_port, h.firewall_backend
     FROM deployment_hosts dh
     JOIN hosts h ON h.id = dh.host_id
     WHERE dh.deployment_id=$1 AND h.enabled=true AND dh.status='PENDING'
     ORDER BY h.hostname ASC`,
    [deploymentId]
  );

  const vRes = await pool.query(
    `SELECT interface_scope_type, interface_scope_roles, interface_scope_names
     FROM policy_versions WHERE id=$1`,
    [dep.policy_version_id]
  );
  const v = vRes.rows[0];
  if (!v) throw new Error('policy_version_not_found');

  // The version's rules, on top of the base version recorded for this deployment (policy layering).
  const rRes = { rows: await layeredRuleRows(pool, String(dep.policy_version_id), dep.base_policy_version_id ?? null) };
  // Add-on policies recorded for this deployment; which of them apply is decided per host (withAddons, below).
  const addonCtx = await loadAddonContext(pool, String(dep.policy_version_id), hostRows.rows.map((h: any) => String(h.id)), normalizeAddonIds(dep.addon_policy_version_ids));

  const policyInterfaceScope =
    v.interface_scope_type === 'ALL_INTERFACES'
      ? { type: 'ALL_INTERFACES' as const }
      : v.interface_scope_type === 'INTERFACE_NAME'
        ? { type: 'INTERFACE_NAME' as const, names: (v.interface_scope_names ?? []) as string[] }
        : { type: 'INTERFACE_ROLE' as const, roles: (v.interface_scope_roles ?? []) as string[] };

  // resolved sets shared across hosts
  const sets: Record<string, string[]> = {};
  for (const rule of rRes.rows as any[]) {
    // Same-project TAG sources differ per host: resolved in the host loop (sameProjectSets).
    if (rule.source_type === 'CIDR' || isSameProjectRule(rule)) continue;
    const setName = sourceSetName(rule);
    if (sets[setName]) continue;

    let ips: string[] = [];
    if (rule.source_type === 'HOST') {
      const h = await pool.query(`SELECT mgmt_ip FROM hosts WHERE id=$1`, [rule.source_value]);
      if (h.rows[0]?.mgmt_ip) ips = [String(h.rows[0].mgmt_ip)];
    } else if (rule.source_type === 'TAG') {
      const q = await pool.query(
        `SELECT h.mgmt_ip FROM hosts h
         JOIN host_tags ht ON ht.host_id=h.id
         WHERE ht.tag_id=$1 AND h.mgmt_ip IS NOT NULL AND h.enabled=true
         ORDER BY h.mgmt_ip`,
        [rule.source_value]
      );
      ips = q.rows.map((x) => String(x.mgmt_ip));
    } else if (rule.source_type === 'VLAN') {
      const q = await pool.query(
        `SELECT mgmt_ip FROM hosts WHERE vlan_id=$1 AND mgmt_ip IS NOT NULL AND enabled=true ORDER BY mgmt_ip`,
        [rule.source_value]
      );
      ips = q.rows.map((x) => String(x.mgmt_ip));
    }
    sets[setName] = ips;
  }
  // FORWARD rule destinations (gateways): dst_* sets
  await addDestinationSets(rRes.rows, sets);

  const manifest = {
    deployment_id: deploymentId,
    policy_version_id: dep.policy_version_id,
    interface_scope: policyInterfaceScope,
    target_count: dep.target_count
  };
  writeBundleFile(path.join(bundleDir, 'manifest.json'), JSON.stringify(manifest, null, 2));

  // Inventory lines without the connection vars: those (and the secret files) are added by writeInventory().
  const inventoryEntries: Array<{ hostId: string; name: string; head: string; tail: string }> = [];
  const ruleFiles: Array<{ name: string; content: string }> = [];
  const hostPolicyHashes: Map<string, string> = new Map(); // host_id -> policy hash
  const hostPolicyFiles: Map<string, { path: string; ip6Path?: string; backend: FirewallBackend; addonIds: string[]; compiledAt: Date | null }> = new Map();
  writeBundleFile(path.join(bundleDir, 'segmentra-manager.py'), SEGMENTRA_MANAGER_PY);
  const ansibleSecrets = opts.ansible ? new AnsibleSecrets(bundleDir, deploymentId) : null;

  const totalHosts = hostRows.rows.length;
  await updateProgress(deploymentId, { phase: 'checking', checked: 0, totalToCheck: totalHosts, deployed: 0, totalToDeploy: totalHosts, warnings: [] });

  const warnings: string[] = [];
  let checkedCount = 0;
  try {
  for (const h of hostRows.rows as any[]) {
      const ifsRes = await pool.query(`SELECT name, role, enabled FROM host_interfaces WHERE host_id=$1`, [h.id]);

      // Auto-detect backend if set to 'auto' or null
      let backend: FirewallBackend;
      if (h.firewall_backend && h.firewall_backend !== 'auto') {
        backend = firewallBackend(h.firewall_backend);
      } else if (h.firewall_backend === 'auto' || !h.firewall_backend) {
        // Perform auto-detection via SSH (KEY or PASSWORD credential, host-scoped preferred)
        let materialized: MaterializedSshCredential | null = null;
        try {
          if (!h.mgmt_ip) throw new Error('Host has no management IP; set one or choose a firewall backend explicitly');
          materialized = await getSshCredentialForHost(h.id);
          const sshHostInfo: SshHostInfo = {
            hostname: h.hostname,
            ip: String(h.mgmt_ip),
            port: h.ssh_port || 22,
            ...sshAuthFields(materialized)
          };
          const readinessResult = await checkHostReadiness(sshHostInfo);
          if (!readinessResult.ready || readinessResult.backend === 'unknown') {
            throw new Error(`Host readiness failed: ${readinessResult.errors.join('; ')}`);
          }
          backend = readinessResult.backend;

          // Update host's firewall_backend if auto-detected
          await pool.query(
            `UPDATE hosts SET firewall_backend=$1 WHERE id=$2`,
            [readinessResult.backend, h.id]
          );
        } catch (detectionError: any) {
          if (detectionError?.message === 'missing_ssh_credential') throw detectionError;
          // eslint-disable-next-line no-console
          console.warn(`[Auto-detection failed for ${h.hostname}]`, detectionError.message);
          const message = truncateMessage(`Firewall detection failed: ${detectionError.message}`);
          warnings.push(`${h.hostname}: ${message}`);
          await pool.query(`UPDATE deployment_hosts SET status='FAILED', finished_at=now(), message=$3 WHERE deployment_id=$1 AND host_id=$2`, [deploymentId, h.id, message]);
          continue;
        } finally {
          materialized?.cleanup();
        }
      } else {
        backend = 'nftables';
      }

      checkedCount++;
      await updateProgress(deploymentId, { phase: 'checking', checked: checkedCount, totalToCheck: totalHosts, deployed: 0, totalToDeploy: totalHosts, currentHost: h.hostname, warnings });

      // This host's rules and address sets: the version's (layered) rules plus the add-on policies it is in scope of.
      const hostLayer = await withAddons(pool, addonCtx, String(h.id), rRes.rows as any[], sets);
      const rules = (hostLayer.rows as any[]).map((r) => {
        const ruleScope =
          r.interface_scope_type === 'ALL_INTERFACES'
            ? { type: 'ALL_INTERFACES' as const }
            : r.interface_scope_type === 'INTERFACE_NAME'
              ? { type: 'INTERFACE_NAME' as const, names: (r.interface_scope_names ?? []) as string[] }
              : r.interface_scope_type === 'INTERFACE_ROLE'
                ? { type: 'INTERFACE_ROLE' as const, roles: (r.interface_scope_roles ?? []) as string[] }
                : undefined;
        const remote = r.source_type === 'CIDR'
          ? ({ kind: 'CIDR' as const })
          : ({ kind: 'SET' as const, setName: sourceSetName(r) });
        return {
          id: r.id, // compiler tie-break key (same order as ORDER BY order_index, id)
          orderIndex: Number(r.order_index),
          direction: (r.direction ?? 'IN') as RuleDirection,
          action: r.action,
          protocol: r.protocol,
          ports: r.ports,
          sourceType: r.source_type,
          sourceValue: r.source_value,
          logMode: r.log_mode,
          comment: r.comment,
          usePolicyInterfaceScope: Boolean(r.use_policy_interface_scope),
          interfaceScope: ruleScope,
          remote,
          ...compilerDestination(r)
        };
      });
      // IoT devices assigned to this host as a gateway: forwarded traffic to them is default-deny.
      const protectedDestinations = await getProtectedDestinations(h.id);

      let compiled: ReturnType<typeof compileHostPolicy>;
      try {
        compiled = compileHostPolicy({
          host: {
            id: h.id,
            hostname: h.hostname,
            mgmtIp: h.mgmt_ip ? String(h.mgmt_ip) : null,
            sshPort: h.ssh_port ? Number(h.ssh_port) : undefined,
            sshListenPort: h.ssh_listen_port ? Number(h.ssh_listen_port) : undefined,
            firewallBackend: backend,
            interfaces: ifsRes.rows.map((i: any) => ({ name: i.name, role: i.role, enabled: i.enabled }))
          },
          policyInterfaceScope,
          rules,
          sets: hostLayer.sets,
          baseline: { mgmtSshCidrs },
          protectedDestinations,
          ...(await getDockerCompileInput(h.id))
        });
      } catch (compileError: any) {
        if (compileError?.name !== 'CompileError') throw compileError;
        // Invalid policy for this host: fail just this host with a clear message and keep going.
        const message = truncateMessage(`Policy compile error: ${compileError.message}`);
        warnings.push(`${h.hostname}: ${message}`);
        await pool.query(
          `UPDATE deployment_hosts SET status='FAILED', finished_at=now(), message=$3
           WHERE deployment_id=$1 AND host_id=$2`,
          [deploymentId, h.id, message]
        );
        continue;
      }

      // Ansible credential check (host-scoped credential first, KEY or PASSWORD); secrets are written later.
      if (ansibleSecrets) {
        const nameProblem = ansibleInventoryNameProblem(String(h.hostname));
        if (nameProblem) {
          const message = nameProblem;
          warnings.push(`${h.hostname}: ${message}`);
          await pool.query(
            `UPDATE deployment_hosts SET status='FAILED', finished_at=now(), message=$3
             WHERE deployment_id=$1 AND host_id=$2`,
            [deploymentId, h.id, message]
          );
          continue;
        }
        try {
          await ansibleSecrets.prepare({ id: h.id, inventoryName: h.hostname, port: Number(h.ssh_port) || 22 });
        } catch (credError: any) {
          const message = truncateMessage(`SSH credential error: ${credError?.message ?? String(credError)}`);
          warnings.push(`${h.hostname}: ${message}`);
          await pool.query(
            `UPDATE deployment_hosts SET status='FAILED', finished_at=now(), message=$3
             WHERE deployment_id=$1 AND host_id=$2`,
            [deploymentId, h.id, message]
          );
          continue;
        }
      }

      const ext = compiled.backend === 'nftables' ? 'nft' : compiled.backend === 'iptables' ? 'iptables' : `${compiled.backend}.json`;
      const policyFileHostPath = path.join(hostRulesDir, `${h.hostname}.${ext}`);
      writeBundleFile(policyFileHostPath, compiled.text);
      ruleFiles.push({ name: `host_rules/${h.hostname}.${ext}`, content: compiled.text });
      let ip6PolicyFileHostPath: string | undefined;
      if (compiled.ip6tablesRules) {
        ip6PolicyFileHostPath = path.join(hostRulesDir, `${h.hostname}.ip6tables`);
        writeBundleFile(ip6PolicyFileHostPath, compiled.ip6tablesRules);
        ruleFiles.push({ name: `host_rules/${h.hostname}.ip6tables`, content: compiled.ip6tablesRules });
      }
      hostPolicyFiles.set(h.id, {
        path: policyFileHostPath,
        addonIds: addonVersionsOfHost(addonCtx, String(h.id)).map((v) => v.versionId),
        ip6Path: ip6PolicyFileHostPath,
        backend: compiled.backend,
        compiledAt
      });

      // Hash of the compiled artifact (covers the ip6tables file too); shown, not compared with live state
      const policyHash = compiled.sha256;
      hostPolicyHashes.set(h.id, policyHash);

      // Ansible runner sees bundle at /bundles/<deploymentId>/...
      const policyFileRunnerPath = `/bundles/${deploymentId}/host_rules/${h.hostname}.${ext}`;

      // ansible_host comes from an inet column; refuse anything else before it goes into the (templated) inventory.
      if (ansibleSecrets && net.isIP(String(h.mgmt_ip ?? '')) === 0) {
        const message = `Management IP "${String(h.mgmt_ip ?? '')}" cannot be used in the Ansible inventory`;
        warnings.push(`${h.hostname}: ${message}`);
        hostPolicyFiles.delete(h.id);
        hostPolicyHashes.delete(h.id);
        await pool.query(
          `UPDATE deployment_hosts SET status='FAILED', finished_at=now(), message=$3
           WHERE deployment_id=$1 AND host_id=$2`,
          [deploymentId, h.id, message]
        );
        continue;
      }
      const ip6Var = ip6PolicyFileHostPath ? ` segmentra_ip6_policy_file=/bundles/${deploymentId}/host_rules/${h.hostname}.ip6tables` : '';
      inventoryEntries.push({
        hostId: h.id,
        name: String(h.hostname),
        head: `${h.hostname} ansible_host=${String(h.mgmt_ip)}`,
        tail: `ansible_become=yes ansible_become_method=sudo segmentra_backend=${compiled.backend} segmentra_manager_script=/bundles/${deploymentId}/segmentra-manager.py segmentra_policy_file=${policyFileRunnerPath}${ip6Var}`
      });
  }
  } catch (e) {
    // Never leave decrypted credentials behind when bundle generation fails.
    ansibleSecrets?.cleanup();
    throw e;
  }

  // Bundle hash: manifest + every rule file of this run (see computeBundleHash).
  const manifestJson = JSON.stringify(manifest);
  const bundleHash = computeBundleHash(manifestJson, ruleFiles);

  /**
   * Ansible only, called once the host locks are held: write the connection secrets and inventory.ini. Hosts whose
   * secrets cannot be written are left out of the inventory and returned (the caller fails them).
   */
  const writeInventory = async (hostIds: string[]): Promise<{ failed: Map<string, string> }> => {
    const failed = new Map<string, string>();
    if (!ansibleSecrets) return { failed };
    const { vars, errors } = await ansibleSecrets.materializeAll();
    const lines = ['[all]'];
    for (const e of inventoryEntries) {
      if (!hostIds.includes(e.hostId)) continue;
      const err = errors.get(e.name);
      const v = vars.get(e.name);
      if (err || v === undefined) {
        failed.set(e.hostId, truncateMessage(`SSH credential error: ${err ?? 'no connection settings'}`));
        continue;
      }
      lines.push(`${e.head} ${v} ${e.tail}`);
    }
    writeBundleFile(path.join(bundleDir, 'inventory.ini'), lines.join('\n') + '\n');
    return { failed };
  };

  // artifacts row
  await pool.query(
    `INSERT INTO deployment_artifacts (deployment_id, bundle_path, bundle_hash, manifest)
     VALUES ($1,$2,$3,$4)`,
    [deploymentId, bundleDir, bundleHash, manifest]
  );

  return {
    bundleDir,
    hostPolicyHashes,
    hostPolicyFiles,
    automaticUpdate: dep.automatic_update === true,
    hostRows: hostRows.rows as any[],
    warnings,
    cleanupSecrets: () => ansibleSecrets?.cleanup(),
    ansibleAgentKeys: () => ansibleSecrets?.agentKeys() ?? [],
    writeInventory
  };
}

export type RolloutFailure = { position: number; hostname: string };

/**
 * SSH executor: a failed host whose new rules may be on it (deployment_hosts.may_be_applied): the apply command was sent
 * (runSshDeployment's applyAttempted) and the previous state is not known to be back (rolledBack: immediate rollback
 * succeeded, or the automatic revert fired and finished). Covers a lost or uncancellable revert, a failed rollback, a
 * host unreachable after the apply whose revert did not finish, and an exception after the apply.
 */
export function sshFailureMayBeApplied(r: { success: boolean; applyAttempted?: boolean; rolledBack?: boolean }): boolean {
  return !r.success && r.applyAttempted === true && r.rolledBack !== true;
}

/**
 * Ansible executor: whether a host of a finished run counts as deployed. A PLAY RECAP "ok" is not enough when the run
 * failed as a whole: a playbook that ends early (every host of one batch failed or was unreachable) leaves the hosts of
 * the batches after it with failed=0 unreachable=0 although nothing ran on them. Then the host needs the playbook's own
 * "applied" marker (parseAnsibleRecap). Exit code 0 means no host failed, so every host ran every task.
 */
export function ansibleHostSucceeded(o: { timedOut?: boolean; exitCode: number; outcome?: { ok: boolean; applied?: boolean } }): boolean {
  if (o.timedOut) return false;
  if (!o.outcome) return o.exitCode === 0;
  return o.outcome.ok && (o.outcome.applied === true || o.exitCode === 0);
}

/**
 * Ansible executor: a FAILED host whose new rules may be on it (deployment_hosts.may_be_applied), as
 * sshFailureMayBeApplied for the SSH executor.
 *   - Timed-out run (the playbook was killed, possibly between the apply and the cancel of its unattended revert): a
 *     host without a recap line, or with a recap "ok", may carry the rules.
 *   - The playbook recorded the failure itself (failureOutcome): "restored" (rollback succeeded, or the unattended
 *     revert fired and finished) and "unchanged" (the revert could not be armed) are known outcomes; "unknown" is not.
 *   - Otherwise the host dropped out of the playbook (unreachable, for which Ansible runs no rescue): unknown when its
 *     revert was armed (the firewall was about to change), not applied when it failed before that (prepare play: wrong
 *     password, host down from the start, missing tool) or was never reached.
 *   - No recap at all although the playbook had started (the docker client died): unknown for every host of the run.
 *     A run that never started a play (no access to Docker, key not loaded) changed nothing.
 *   - `markersPrinted: false` (a runner image older than the API, whose playbook prints no markers): a recap "ok" on a
 *     failed run cannot be told from "never reached", so it is unknown.
 */
export function ansibleFailureMayBeApplied(o: {
  timedOut?: boolean;
  outcome?: { ok: boolean; armed?: boolean; failureOutcome?: 'unchanged' | 'restored' | 'unknown' };
  runStarted?: boolean;
  markersPrinted?: boolean;
}): boolean {
  if (o.timedOut) return !o.outcome || o.outcome.ok === true;
  if (!o.outcome) return o.runStarted === true;
  if (o.outcome.failureOutcome) return o.outcome.failureOutcome === 'unknown';
  if (o.outcome.ok && o.markersPrinted === false) return true;
  return o.outcome.armed === true;
}

/** Reason of a host with a recap "ok" on a failed run whose playbook prints no markers (see ansibleFailureMayBeApplied). */
export const ANSIBLE_OLD_RUNNER_MESSAGE =
  'ansible_failed: the run failed for other hosts and the Ansible runner image is older than the API, so the result for this host cannot be read. Rebuild the runner (docker compose up -d --build) and check the host.';

/** Message of a host the playbook never got to (see ansibleHostSucceeded): nothing was changed on it. */
export const ANSIBLE_NOT_REACHED_MESSAGE =
  'Not deployed: the Ansible run stopped before it reached this host (every host of an earlier batch failed or was unreachable). Retry to deploy it.';

/** Seconds until the playbook's unattended revert fires (apply-firewall.yml seg_revert_delay; apply-manager.yml). */
const ANSIBLE_REVERT_DELAY_S = 120;
const ANSIBLE_MANAGER_REVERT_DELAY_S = 180;
const ANSIBLE_REVERT_GRACE_S = 60;

/**
 * Ansible executor: a host whose unattended revert may still be armed after the playbook ended: it was armed and the
 * host then left the playbook without finishing and without a rescue (unreachable during the apply, or the run was
 * killed). The host lock must outlive that revert, or a deployment started right away would be rolled back by it.
 */
export function ansibleRevertMayBeArmed(m: { armed: boolean; applied: boolean; failureOutcome?: string } | undefined): boolean {
  return !!m && m.armed && !m.applied && !m.failureOutcome;
}

/**
 * The rollout position of every host of a deployment that was, or is about to be, deployed: hostname order over the
 * hosts an earlier (paused) run finished AND the hosts of this run together. The order never depends on when a host
 * finished, so a host keeps its canary / batch place across pause and resume (a host that failed before anything was
 * deployed, e.g. in bundle generation, would otherwise count as the canary after a resume).
 * `failedNow`: hosts of this run that already failed (they never got a rule file).
 */
export async function rolloutPositions(
  deploymentId: string,
  runHostIds: string[],
  failedNow: string[],
  db: { query: (text: string, params?: any[]) => Promise<{ rows: any[] }> } = pool
): Promise<{ positionOf: Map<string, number>; failures: RolloutFailure[] }> {
  const { rows } = await db.query(
    `SELECT dh.host_id, h.hostname, dh.status FROM deployment_hosts dh JOIN hosts h ON h.id = dh.host_id
      WHERE dh.deployment_id = $1 AND (dh.status IN ('SUCCEEDED', 'FAILED') OR dh.host_id = ANY($2::uuid[]))
      ORDER BY h.hostname ASC, h.id ASC`,
    [deploymentId, runHostIds]
  );
  const inRun = new Set(runHostIds.map(String));
  const failed = new Set(failedNow.map(String));
  const positionOf = new Map<string, number>(rows.map((r: any, i: number) => [String(r.host_id), i]));
  const failures = rows
    .filter((r: any) => (inRun.has(String(r.host_id)) ? failed.has(String(r.host_id)) : r.status === 'FAILED'))
    .map((r: any) => ({ position: positionOf.get(String(r.host_id))!, hostname: String(r.hostname) }));
  return { positionOf, failures };
}

/**
 * Rollout gate before deploying the host at `nextPosition` (0-based position in the rollout). Returns the halt reason,
 * or null to go on.
 *   CANARY: positions 0..canarySize-1 are the canary (default 1). A failure of any canary host — deployed in the loop or
 *           failed earlier, e.g. in bundle generation — halts everything not deployed yet.
 *   PROGRESSIVE: batches of batchSize positions (default 5). A failure in a batch lets the rest of that batch go on and
 *           halts the rollout before the first host of a later batch.
 *   FULL: never halts.
 */
export function rolloutHaltReason(o: { mode: string; canarySize: number; batchSize: number; failures: RolloutFailure[]; nextPosition: number }): string | null {
  if (o.mode === 'CANARY') {
    const f = o.failures.find((x) => x.position < o.canarySize);
    return f ? `canary host ${f.hostname} failed (canary size ${o.canarySize})` : null;
  }
  if (o.mode === 'PROGRESSIVE') {
    const batch = Math.floor(o.nextPosition / o.batchSize);
    const f = o.failures.find((x) => Math.floor(x.position / o.batchSize) < batch);
    return f ? `a host in batch ${Math.floor(f.position / o.batchSize) + 1} (batch size ${o.batchSize}) failed (${f.hostname})` : null;
  }
  return null;
}

/** SQL expression (on a deployments row): its own expiry time has passed. */
export const PAST_EXPIRY_SQL = '(expires_at IS NOT NULL AND expires_at <= now())';

/** Message of hosts a run did not start because the deployment's expiry time passed while it was running. */
export const EXPIRED_DURING_RUN_MESSAGE = 'Not deployed: the deployment passed its expiry time while it was running';

/**
 * Skip every host of a running deployment that has not been started, once its expiry time has passed. Not a
 * "Rollout halted:" message: retry-failed must not pick these hosts up (a retry is refused past the expiry anyway).
 */
async function skipHostsPastExpiry(deploymentId: string): Promise<number> {
  const r = await pool.query(
    `UPDATE deployment_hosts SET status='SKIPPED', finished_at=now(), message=$2
      WHERE deployment_id=$1 AND status='PENDING'
        AND EXISTS (SELECT 1 FROM deployments WHERE id=$1 AND status='RUNNING' AND ${PAST_EXPIRY_SQL})
      RETURNING host_id`,
    [deploymentId, EXPIRED_DURING_RUN_MESSAGE]
  );
  return r.rows.length;
}

async function updateProgress(deploymentId: string, progress: Record<string, any>) {
  await pool.query(`UPDATE deployments SET progress = $2 WHERE id = $1`, [deploymentId, JSON.stringify(progress)]);
}

/**
 * Atomically move a deployment into RUNNING. Only succeeds when the deployment is in one of
 * `fromStatuses` and, if it requires approval, has been approved. Returns the claimed row or null.
 */
export async function claimDeploymentForStart(deploymentId: string, fromStatuses: string[], extraWhere = ''): Promise<any | null> {
  const { rows } = await pool.query(
    `UPDATE deployments
     SET status='RUNNING', started_at=COALESCE(started_at, now()), finished_at=NULL, scheduled_at=NULL, progress=$3
     WHERE id=$1 AND status = ANY($2::text[])
       AND (requires_approval = false OR approved_by IS NOT NULL)
       -- Never start a deployment that has expired or whose expiry has been claimed (deployment-expiry.ts claims only
       -- non-RUNNING deployments, so exactly one of the two conditional UPDATEs wins).
       AND expired = false AND expiry_started_at IS NULL
       AND (expires_at IS NULL OR expires_at > now())
       ${extraWhere}
     RETURNING *`,
    [deploymentId, fromStatuses, JSON.stringify({ phase: 'starting', checked: 0, totalToCheck: 0, deployed: 0, totalToDeploy: 0, warnings: [] })]
  );
  // Owned by this process from the claim on (every caller goes on to executeDeploymentStart, which removes it when the
  // run ends), so the stale-host job, restart recovery, /start and /retry-failed never see it as orphaned.
  if (rows[0]) {
    activeExecutions.add(deploymentId);
    // Visible to other API processes: they must not treat this run as orphaned (see instance-lock.ts).
    await claimOwnership('deployment', deploymentId);
  }
  return rows[0] ?? null;
}

/** Fail one host this run has not started yet. */
async function failPendingHost(deploymentId: string, hostId: string, message: string): Promise<void> {
  await pool.query(
    `UPDATE deployment_hosts SET status='FAILED', finished_at=now(), message=$3
     WHERE deployment_id=$1 AND host_id=$2 AND status='PENDING'`,
    [deploymentId, hostId, truncateMessage(message)]
  );
}

/** Undo the in-process ownership of a claimed deployment that will not be executed (see claimDeploymentForStart). */
async function abandonClaim(deploymentId: string): Promise<void> {
  activeExecutions.delete(deploymentId);
  await releaseOwnership('deployment', deploymentId);
}

export interface DeploymentStartOptions {
  /** Hosts the first-deployment readiness check of this start covered (checkFirstDeploymentReadiness().checkedHostIds). */
  readinessCheckedHostIds?: string[];
}

/**
 * Core deployment execution logic, shared by POST /start, /resume and the scheduled-deployment job.
 * The caller must already have claimed the deployment (status RUNNING) via claimDeploymentForStart.
 * Only hosts in PENDING state are deployed.
 *
 * Returns { ok, exitCode, executionId } on success.
 * Throws on failure (caller is responsible for error handling, e.g. failDeployment()).
 *
 * @param ipAddress - optional IP of the requesting user (for audit trail)
 * @param opts.readinessCheckedHostIds - hosts the first-deployment readiness check covered; a PENDING host getting its
 *   first policy that is not in it is failed, never deployed (FAIL_UNCHECKED_FIRST_POLICY_HOSTS_SQL)
 */
export async function executeDeploymentStart(
  deploymentId: string,
  ipAddress?: string,
  opts: DeploymentStartOptions = {}
): Promise<{ ok: boolean; exitCode: number; executionId: string | null }> {
  activeExecutions.add(deploymentId);
  await claimOwnership('deployment', deploymentId);
  try {
    return await executeDeploymentStartInner(deploymentId, ipAddress, opts);
  } finally {
    activeExecutions.delete(deploymentId);
    await releaseOwnership('deployment', deploymentId);
  }
}

async function executeDeploymentStartInner(
  deploymentId: string,
  ipAddress?: string,
  opts: DeploymentStartOptions = {}
): Promise<{ ok: boolean; exitCode: number; executionId: string | null }> {
    // Check for and timeout stale hosts before starting
    await checkAndTimeoutStaleHosts();

    // Re-check at execution time that the policy version is still deployable
    const versionRes = await pool.query(
      `SELECT pv.status, d.policy_version_id FROM deployments d JOIN policy_versions pv ON pv.id = d.policy_version_id WHERE d.id=$1`,
      [deploymentId]
    );
    if (!versionRes.rows[0]) throw new Error('deployment_not_found');
    if (!DEPLOYABLE_VERSION_STATUSES.includes(versionRes.rows[0].status)) {
      throw new Error(`Policy version is ${versionRes.rows[0].status}; only APPROVED or DEPLOYED versions can be deployed`);
    }
    // Manual start, resume, scheduled run and expiry revert all come through here.
    if (await versionChangedSinceApproval(String(versionRes.rows[0].policy_version_id))) {
      throw new VersionChangedSinceApprovalError();
    }
    // Policy layering: the base version recorded at creation must still be deployable and unchanged.
    const baseRow = await pool.query(`SELECT base_policy_version_id FROM deployments WHERE id=$1`, [deploymentId]);
    const baseProblem = await baseVersionProblem(pool, baseRow.rows[0]?.base_policy_version_id ?? null, (id) => versionChangedSinceApproval(id));
    if (baseProblem) throw new Error(baseProblem);
    // Add-on policies: the versions recorded at creation must still be approved, unchanged add-ons.
    const addonRow = await pool.query(`SELECT addon_policy_version_ids FROM deployments WHERE id=$1`, [deploymentId]);
    const addonProblem = await addonVersionProblem(pool, addonRow.rows[0]?.addon_policy_version_ids ?? [], (id) => versionChangedSinceApproval(id));
    if (addonProblem) throw new Error(addonProblem);

    // Get executor setting
    const executorRes = await pool.query(
      `SELECT value FROM system_settings WHERE key='deployment_executor'`
    );
    const executor = executorRes.rows[0]?.value ?? 'ansible';

    // Hosts stay PENDING until their own deployment begins (so the stale-timeout only applies to hosts actually running)
    const { bundleDir, hostPolicyHashes, hostPolicyFiles, automaticUpdate, hostRows, warnings, cleanupSecrets, ansibleAgentKeys, writeInventory } =
      await generateBundle(deploymentId, { ansible: executor !== 'ssh', readinessCheckedHostIds: opts.readinessCheckedHostIds });
    try {

    // Which add-on rules a host gets, and whether it is in scope, was decided when the bundle was compiled, minutes
    // after the check at Start when readiness ran over SSH. A host tagged meanwhile must not get rules nobody approved.
    const unapproved = await scopeNotApproved(deploymentId, [...hostPolicyFiles.keys()]);
    for (const h of unapproved?.hosts ?? []) {
      const message = truncateMessage(`Not deployed: the host's policy scope changed after this deployment was checked, and that needs an approval. ${unapproved!.reason}`);
      await failPendingHost(deploymentId, h.id, message);
      warnings.push(`${h.hostname}: ${message}`);
      hostPolicyFiles.delete(h.id);
      hostPolicyHashes.delete(h.id);
    }

    const deployableHosts = hostRows.filter((h: any) => hostPolicyFiles.has(h.id));
    const deployHostCount = deployableHosts.length;
    await updateProgress(deploymentId, { phase: 'deploying', checked: deployHostCount, totalToCheck: deployHostCount, deployed: 0, totalToDeploy: deployHostCount, warnings });

    // One pair of log files per run (execution_runs row), so a retry never overwrites an earlier run's logs.
    const logBase = executor === 'ssh' ? 'ssh' : 'ansible';
    let stdoutPath = path.join(bundleDir, `${logBase}.stdout.log`);
    let stderrPath = path.join(bundleDir, `${logBase}.stderr.log`);
    const useRunLogs = (runId: string) => {
      stdoutPath = path.join(bundleDir, `${logBase}.${runId}.stdout.log`);
      stderrPath = path.join(bundleDir, `${logBase}.${runId}.stderr.log`);
      for (const f of [stdoutPath, stderrPath]) writeBundleFile(f, '');
    };

    let ok = false;
    let exitCode = 1;
    let executionId: string | null = null;

    if (deployHostCount === 0) {
      // Nothing to deploy (all hosts skipped or failed to compile)
      ok = false;
      exitCode = 1;
    } else if (executor === 'ssh') {
    // SSH Direct executor
    const executionIdRes = await pool.query(
      `INSERT INTO execution_runs (deployment_id, executor_type, command)
       VALUES ($1,'ssh_direct',$2)
       RETURNING id`,
      [deploymentId, 'ssh/scp direct execution']
    );
    executionId = executionIdRes.rows[0].id;
    useRunLogs(String(executionId));

    const allStdout: string[] = [];
    const allStderr: string[] = [];
    let deployedCount = 0;
    let anyFailed = false;

    // CANARY / PROGRESSIVE rollout gates (see rolloutHaltReason). Each host has a fixed position in the rollout (see
    // rolloutPositions) — including those that already failed during bundle generation (backend detection, compile
    // error), which count as failures at their position. Halted hosts are SKIPPED with a "Rollout halted:" message and are picked up
    // again by retry-failed.
    const runHostIds = hostRows.map((h: any) => String(h.id));
    const rolloutRes = await pool.query(`SELECT mode, canary_size, batch_size, revert_of_deployment_id FROM deployments WHERE id=$1`, [deploymentId]);
    const isExpiryRevert = Boolean(rolloutRes.rows[0]?.revert_of_deployment_id);
    const rolloutMode = String(rolloutRes.rows[0]?.mode ?? 'FULL');
    const canarySize = Math.max(1, Number(rolloutRes.rows[0]?.canary_size) || 1);
    const batchSize = Math.max(1, Number(rolloutRes.rows[0]?.batch_size) || 5);
    const { positionOf, failures: rolloutFailures } = await rolloutPositions(
      deploymentId,
      runHostIds,
      hostRows.filter((h: any) => !hostPolicyFiles.has(h.id)).map((h: any) => String(h.id))
    );
    const haltRollout = async (reason: string) => {
      const message = truncateMessage(`Rollout halted: ${reason}`);
      await pool.query(
        `UPDATE deployment_hosts SET status='SKIPPED', finished_at=now(), message=$2
         WHERE deployment_id=$1 AND status='PENDING'`,
        [deploymentId, message]
      );
      warnings.push(message);
      allStdout.push(`=== ${message} ===\n`);
    };

    try {
      for (const h of deployableHosts) {
        // Rollout gate: a failed canary host, or a failed host in an earlier batch, stops the rollout here.
        const halt = rolloutHaltReason({ mode: rolloutMode, canarySize, batchSize, failures: rolloutFailures, nextPosition: positionOf.get(String(h.id)) ?? 0 });
        if (halt) {
          await haltRollout(halt);
          break;
        }
        // Stop between hosts if the deployment was paused/stopped/cancelled
        const statusCheck = await pool.query(`SELECT status, ${PAST_EXPIRY_SQL} AS past_expiry FROM deployments WHERE id = $1`, [deploymentId]);
        // The deployment's own expiry time passed during the run: no further host gets the (now expired) policy. The
        // hosts already deployed are handled by the expiry job once this run has finalized.
        if (statusCheck.rows[0]?.past_expiry === true && statusCheck.rows[0]?.status === 'RUNNING') {
          const n = await skipHostsPastExpiry(deploymentId);
          warnings.push(`${EXPIRED_DURING_RUN_MESSAGE} (${n} host(s))`);
          allStdout.push(`=== ${EXPIRED_DURING_RUN_MESSAGE} (${n} host(s) not deployed) ===\n`);
          break;
        }
        if (shuttingDown) {
          allStdout.push(`=== ${h.hostname} ===\nNot processed (API shutting down)\n`);
          continue; // recorded by interruptActiveDeployments
        }
        if (statusCheck.rows[0]?.status !== 'RUNNING') {
          allStdout.push(`=== ${h.hostname} ===\nNot processed (deployment ${statusCheck.rows[0]?.status ?? 'missing'})\n`);
          continue; // remaining hosts stay PENDING (resume) or were SKIPPED by /stop
        }

        await updateProgress(deploymentId, { phase: 'deploying', checked: deployHostCount, totalToCheck: deployHostCount, deployed: deployedCount, totalToDeploy: deployHostCount, currentHost: h.hostname, warnings });

        // Serialize with other firewall changes on this host (audit/test sessions, other deployments). Held until the
        // outcome is recorded, so a session restoring an older backup can tell whether this deployment succeeded.
        // Taken BEFORE the host is claimed: the wait (up to SEGMENTRA_HOST_LOCK_TIMEOUT_MS) must not count towards the
        // stale-host timeout, which starts with started_at.
        let result: { success: boolean; stdout: string; stderr: string; exitCode: number; liveRulesHash?: string; skipped?: boolean; persistence?: PersistenceResult; rolledBack?: boolean; applyAttempted?: boolean };
        let releaseHostLock: () => Promise<void> = async () => {};
        let lockError: string | null = null;
        try {
          releaseHostLock = await acquireHostLock(h.id);
        } catch (e: any) {
          lockError = e?.message ?? String(e);
        }

        // Automatic expiry revert: with the host lock held (a deployment that was running on the host when the expiry
        // was processed has recorded its outcome now), leave the host alone when a later deployment replaced the expired
        // rules: putting the previous version back would remove the newer policy.
        if (isExpiryRevert && !lockError) {
          let supersededBy: string | undefined;
          try {
            supersededBy = (await supersededRevertHosts(deploymentId, [String(h.id)])).get(String(h.id));
            if (supersededBy) {
              await pool.query(
                `UPDATE deployment_hosts SET status='SKIPPED', finished_at=now(), message=$3
                 WHERE deployment_id=$1 AND host_id=$2 AND status='PENDING'`,
                [deploymentId, h.id, revertSupersededMessage(supersededBy)]
              );
              allStdout.push(`=== ${h.hostname} ===\n${revertSupersededMessage(supersededBy)}\n`);
            }
          } catch (e) {
            await releaseHostLock();
            throw e;
          }
          if (supersededBy) {
            await releaseHostLock();
            continue;
          }
        }

        // Claim this host: RUNNING with its own started_at, only if still PENDING and the deployment still RUNNING
        // (it may have been paused or stopped while we waited for the lock).
        let claimed = false;
        try {
          if (automaticUpdate) {
            // Only this host is left out: the others of the update are not affected by its last policy.
            const refused = await automaticRefreshProblem(deploymentId, h.id, hostPolicyFiles.get(h.id)!.addonIds);
            if (refused) {
              await failPendingHost(deploymentId, h.id, refused);
              warnings.push(`${h.hostname}: ${refused}`);
              allStderr.push(`=== ${h.hostname} ===\n${refused}\n`);
              anyFailed = true;
              deployedCount++;
              rolloutFailures.push({ position: positionOf.get(String(h.id)) ?? 0, hostname: String(h.hostname) });
              continue; // the finally below releases the host lock
            }
          }
          const claim = await pool.query(
            `UPDATE deployment_hosts SET status='RUNNING', started_at=now(), finished_at=NULL, message=NULL,
                    applied_backend = CASE WHEN may_be_applied THEN COALESCE(applied_backend, $3) ELSE $3 END
             WHERE deployment_id=$1 AND host_id=$2 AND status='PENDING'
               AND EXISTS (SELECT 1 FROM deployments WHERE id=$1 AND status='RUNNING' AND NOT ${PAST_EXPIRY_SQL})
             RETURNING host_id`,
            [deploymentId, h.id, hostPolicyFiles.get(h.id)!.backend]
          );
          claimed = Boolean(claim.rows[0]);
        } finally {
          if (!claimed) await releaseHostLock();
        }
        if (!claimed) {
          // Expired while this host waited for its lock (a no-op when the claim failed for another reason).
          const n = await skipHostsPastExpiry(deploymentId);
          if (n > 0) {
            warnings.push(`${EXPIRED_DURING_RUN_MESSAGE} (${n} host(s))`);
            allStdout.push(`=== ${EXPIRED_DURING_RUN_MESSAGE} (${n} host(s) not deployed) ===\n`);
          }
          continue;
        }

        try {
        const policyFile = hostPolicyFiles.get(h.id)!;
        let cred: MaterializedSshCredential | null = null;
        try {
          if (lockError) throw new Error(lockError);
          if (!h.mgmt_ip) throw new Error('Host has no management IP');
          // Private temp dir (os.tmpdir(), removed by cleanup()), never the shared bundles volume.
          cred = await getSshCredentialForHost(h.id);
          const sshHost: SshHost = {
            hostname: h.hostname,
            ip: String(h.mgmt_ip),
            port: h.ssh_port || 22,
            ...sshAuthFields(cred),
            policyFilePath: policyFile.path,
            ip6PolicyFilePath: policyFile.ip6Path,
            backend: policyFile.backend
          };
          const results = await runSshDeployment({ hosts: [sshHost] });
          result = results[0] ?? { success: false, stdout: '', stderr: 'no result returned', exitCode: 1 };
        } catch (e: any) {
          result = { success: false, stdout: '', stderr: e?.message ?? String(e), exitCode: 1 };
        } finally {
          cred?.cleanup();
        }

        allStdout.push(`=== ${h.hostname} ===\n${result.stdout}\n`);
        allStderr.push(`=== ${h.hostname} ===\n${result.stderr}\n`);

        if (!result.success) anyFailed = true;
        const policyHash = result.success ? hostPolicyHashes.get(h.id) || null : null;
        const liveHash = result.success ? (result.liveRulesHash ?? null) : null;
        const lastErrLine = String(result.stderr || '').trim().split('\n').filter(Boolean).pop() ?? '';
        const message = result.success ? 'ok' : truncateMessage(`ssh_failed${lastErrLine ? `: ${lastErrLine}` : ''}`);
        // Record the real outcome for this host (even if the deployment was paused meanwhile). A failure after the apply
        // command was sent, without a confirmed rollback, may have left the new rules on the host (sshFailureMayBeApplied).
        const [persistStatus, persistMethod, persistMessage] = persistenceColumns(result.persistence);
        await pool.query(
          `UPDATE deployment_hosts
           SET status=$2, finished_at=now(), message=$3, applied_hash=$5, applied_live_hash=$6,
               persistence_status=$7, persistence_method=$8, persistence_message=$9, rollback_performed=$10,
               may_be_applied = may_be_applied OR $11::boolean,
               applied_addon_version_ids = CASE WHEN $2 = 'SUCCEEDED' THEN $12::uuid[] ELSE NULL END,
               applied_backend = CASE WHEN $2 = 'SUCCEEDED' OR $11::boolean THEN $13 ELSE applied_backend END,
               compiled_at = CASE WHEN $2 = 'SUCCEEDED' THEN $14::timestamptz ELSE compiled_at END,
               applied_at = CASE WHEN $2 = 'SUCCEEDED' THEN now()
                                 WHEN $11::boolean THEN ${UNKNOWN_OUTCOME_APPLIED_AT_SQL}
                                 ELSE applied_at END
           WHERE deployment_id=$1 AND host_id=$4`,
          [deploymentId, result.success ? 'SUCCEEDED' : 'FAILED', message, h.id, policyHash, liveHash, persistStatus, persistMethod, persistMessage, !result.success && result.rolledBack === true, sshFailureMayBeApplied(result), policyFile.addonIds, policyFile.backend, policyFile.compiledAt]
        );
        } finally {
          await releaseHostLock();
        }
        deployedCount++;
        if (!result.success) rolloutFailures.push({ position: positionOf.get(String(h.id)) ?? 0, hostname: String(h.hostname) });
      }
      if (shuttingDown) {
        // Hosts this run will not start any more: record them now, so the run finalizes before the process exits.
        await pool.query(
          `UPDATE deployment_hosts SET status='FAILED', finished_at=now(), message=$2
           WHERE deployment_id=$1 AND status='PENDING' AND EXISTS (SELECT 1 FROM deployments WHERE id=$1 AND status='RUNNING')`,
          [deploymentId, NOT_STARTED_HOST_MESSAGE.replace('API restart', 'API shutdown')]
        );
        anyFailed = true;
      }
    } catch (e) {
      // The deployment is failed by the caller; the run must not stay open in the history.
      await pool.query(
        `UPDATE execution_runs SET exit_code=1, finished_at=now(), status='DONE' WHERE id=$1 AND finished_at IS NULL`,
        [executionId]
      ).catch(() => undefined);
      throw e;
    } finally {
      writeBundleFile(stdoutPath, allStdout.join('\n'));
      writeBundleFile(stderrPath, allStderr.join('\n'));
    }

    ok = !anyFailed;
    exitCode = ok ? 0 : 1;

    await pool.query(
      `UPDATE execution_runs
       SET exit_code=$2, stdout_path=$3, stderr_path=$4, finished_at=now(), status='DONE'
       WHERE id=$1`,
      [executionId, exitCode, stdoutPath, stderrPath]
    );
    } else {
    // Ansible executor (default) — deploys every host in the inventory in one run
    const executionIdRes = await pool.query(
      `INSERT INTO execution_runs (deployment_id, executor_type, command)
       VALUES ($1,'ansible_cli',$2)
       RETURNING id`,
      [deploymentId, 'docker exec ... ansible-playbook']
    );
    executionId = executionIdRes.rows[0].id;
    useRunLogs(String(executionId));

    let bundleHostIds: string[] = deployableHosts.map((h: any) => h.id);
    const closeExecutionRun = () => pool.query(
      `UPDATE execution_runs SET exit_code=1, finished_at=now(), status='DONE' WHERE id=$1 AND finished_at IS NULL`,
      [executionId]
    );

    // Serialize with other firewall changes on every host of this run (audit/test sessions, other deployments), until the
    // outcome of each host is recorded (see services/host-lock.ts). Taken BEFORE the hosts are marked RUNNING: the lock
    // wait must not count towards the stale-host timeout (started_at). A lock timeout fails the run (failDeployment).
    let releaseHostLocks: () => Promise<void>;
    try {
      releaseHostLocks = await acquireHostLocks(bundleHostIds);
    } catch (e) {
      await closeExecutionRun().catch(() => {});
      throw e;
    }
    let marked: { rows: any[] };
    try {
      // The lock wait can be long: when the deployment's own expiry time passed meanwhile, nothing is deployed.
      const expiryCheck = await pool.query(`SELECT status, ${PAST_EXPIRY_SQL} AS past_expiry FROM deployments WHERE id=$1`, [deploymentId]);
      if (expiryCheck.rows[0]?.past_expiry === true && expiryCheck.rows[0]?.status === 'RUNNING') {
        const n = await skipHostsPastExpiry(deploymentId);
        warnings.push(`${EXPIRED_DURING_RUN_MESSAGE} (${n} host(s))`);
        bundleHostIds = [];
      }
      // Automatic expiry revert: with the host locks held, leave out hosts on which a later deployment replaced the
      // expired rules meanwhile (see the SSH executor above).
      const revertRes = await pool.query(`SELECT revert_of_deployment_id FROM deployments WHERE id=$1`, [deploymentId]);
      if (revertRes.rows[0]?.revert_of_deployment_id) {
        const superseded = await supersededRevertHosts(deploymentId, bundleHostIds);
        for (const [hostId, by] of superseded) {
          await pool.query(
            `UPDATE deployment_hosts SET status='SKIPPED', finished_at=now(), message=$3
             WHERE deployment_id=$1 AND host_id=$2 AND status='PENDING'`,
            [deploymentId, hostId, revertSupersededMessage(by)]
          );
        }
        bundleHostIds = bundleHostIds.filter((id) => !superseded.has(id));
      }
      if (automaticUpdate) {
        const refusedIds = new Set<string>();
        for (const id of bundleHostIds) {
          const refused = await automaticRefreshProblem(deploymentId, id, hostPolicyFiles.get(id)!.addonIds);
          if (!refused) continue;
          refusedIds.add(id);
          await failPendingHost(deploymentId, id, refused);
          warnings.push(`${deployableHosts.find((h: any) => h.id === id)?.hostname ?? id}: ${refused}`);
        }
        bundleHostIds = bundleHostIds.filter((id) => !refusedIds.has(id));
      }
      // Secrets only now, with the host locks held and right before the playbook (never during the lock wait).
      // No host left (expired, or every host superseded): no secret is written at all.
      const inv = bundleHostIds.length > 0 ? await writeInventory(bundleHostIds) : { failed: new Map<string, string>() };
      for (const [hostId, message] of inv.failed) {
        const hn = deployableHosts.find((h: any) => h.id === hostId)?.hostname ?? hostId;
        warnings.push(`${hn}: ${message}`);
        await pool.query(
          `UPDATE deployment_hosts SET status='FAILED', finished_at=now(), message=$3
           WHERE deployment_id=$1 AND host_id=$2 AND status='PENDING'`,
          [deploymentId, hostId, message]
        );
      }
      bundleHostIds = bundleHostIds.filter((id) => !inv.failed.has(id));
      marked = await pool.query(
        `UPDATE deployment_hosts SET status='RUNNING', started_at=now(), finished_at=NULL, message=NULL
         WHERE deployment_id=$1 AND host_id = ANY($2::uuid[]) AND status='PENDING'
           AND EXISTS (SELECT 1 FROM deployments WHERE id=$1 AND status='RUNNING')
         RETURNING host_id`,
        [deploymentId, bundleHostIds]
      );
      // Which backend's rules a host may carry from here on (expiry REMOVE; see migration 071).
      for (const { host_id: id } of marked.rows) {
        await pool.query(
          `UPDATE deployment_hosts SET applied_backend = CASE WHEN may_be_applied THEN COALESCE(applied_backend, $3) ELSE $3 END
           WHERE deployment_id=$1 AND host_id=$2`,
          [deploymentId, id, hostPolicyFiles.get(id)?.backend ?? null]
        );
      }
    } catch (e) {
      cleanupSecrets();
      await closeExecutionRun().catch(() => undefined);
      await releaseHostLocks();
      throw e;
    }
    if (marked.rows.length === 0) {
      // Paused or stopped while waiting for the host locks (or, for an expiry revert, every host was superseded): don't
      // run the playbook (PENDING hosts stay for resume).
      await releaseHostLocks();
      cleanupSecrets();
      await closeExecutionRun();
      ok = false;
      exitCode = 1;
    } else {
    let result: Awaited<ReturnType<typeof runAnsiblePlaybook>>;
    // Printed by the playbook in its per-host marker lines; a managed host never sees it (see parseAnsibleHostMarkers).
    const runToken = crypto.randomBytes(16).toString('hex');
    try {
    try {
      result = await runAnsiblePlaybook({
        runnerContainer: env.ANSIBLE_RUNNER_CONTAINER,
        inventoryPath: `/bundles/${deploymentId}/inventory.ini`,
        // Local view of the bundle: the run copies the API's pinned known_hosts there for the runner.
        bundleDir: path.join(env.BUNDLES_DIR, deploymentId),
        playbookPath: `/runner/playbooks/apply-firewall.yml`,
        agentKeys: ansibleAgentKeys(),
        runToken,
        knownHostTargets: deployableHosts
          .filter((h: any) => bundleHostIds.includes(h.id) && h.mgmt_ip)
          .map((h: any) => ({ host: String(h.mgmt_ip), port: Number(h.ssh_port) || 22 })),
        stdoutPath,
        stderrPath
      });
    } finally {
      // Key files and password host_vars are only needed while the playbook runs.
      cleanupSecrets();
    }

    exitCode = result.exitCode;
    ok = exitCode === 0;
    const playbookEndedAt = Date.now();
    if (result.knownHostsWarning) warnings.push(`Host keys: ${result.knownHostsWarning}`);

    await pool.query(
      `UPDATE execution_runs
       SET exit_code=$2, stdout_path=$3, stderr_path=$4, finished_at=now(), status='DONE'
       WHERE id=$1`,
      [executionId, exitCode, stdoutPath, stderrPath]
    );

    // Per-host outcome from the PLAY RECAP and the playbook's marker lines: the play does not abort other hosts when
    // one fails (any_errors_fatal: false), so a non-zero exit code alone must not fail every host; and a recap "ok"
    // alone must not pass a host the playbook never got to (ansibleHostSucceeded).
    let runStdout = '';
    try { runStdout = fs.readFileSync(stdoutPath, 'utf8'); } catch { /* fall back to exit code */ }
    let recap = new Map<string, AnsibleHostOutcome>();
    let markers = new Map<string, AnsibleHostMarkers>();
    try {
      recap = parseAnsibleRecap(runStdout, runToken);
      markers = parseAnsibleHostMarkers(runStdout, runToken);
    } catch { /* fall back to exit code */ }
    const runStarted = ansibleRunStarted(runStdout);
    const markersPrinted = ansibleRunPrintsMarkers(runStdout, runToken);
    // A run that never reached a host (no recap, for example no access to the Docker socket) only explains itself on stderr.
    let lastStderrLine = '';
    try { lastStderrLine = fs.readFileSync(stderrPath, 'utf8').trim().split('\n').filter(Boolean).pop() ?? ''; } catch { /* no log, keep the bare message */ }
    // Failed without any result although plays had started: the docker client died and the playbook may still be
    // running in the runner. Stop it before the host locks are released.
    if (!result.timedOut && !ok && recap.size === 0 && runStarted) await killOrphanPlaybook(deploymentId);

    // Update every host that was in this run's inventory. Don't filter on status='RUNNING':
    // a long run may have been marked FAILED by the stale-host timeout or PAUSED meanwhile,
    // but the playbook result is the real outcome. Hosts SKIPPED by a stop are left alone.
    let armedRevertWaitS = 0;
    for (const hostId of bundleHostIds) {
      const hostname = deployableHosts.find((h: any) => h.id === hostId)?.hostname;
      const outcome = hostname ? recap.get(String(hostname)) : undefined;
      const hostOk = ansibleHostSucceeded({ timedOut: result.timedOut, exitCode, outcome });
      if (!hostOk && hostname && ansibleRevertMayBeArmed(markers.get(String(hostname)))) {
        const managed = ['firewalld', 'ufw'].includes(String(hostPolicyFiles.get(hostId)?.backend));
        armedRevertWaitS = Math.max(armedRevertWaitS, (managed ? ANSIBLE_MANAGER_REVERT_DELAY_S : ANSIBLE_REVERT_DELAY_S) + ANSIBLE_REVERT_GRACE_S);
      }
      if (hostOk) {
        await pool.query(
          `UPDATE deployment_hosts
           SET status='SUCCEEDED', finished_at=now(), message='ok', applied_hash=$3, applied_at=now(), applied_addon_version_ids=$4::uuid[],
               applied_backend=$5, compiled_at=$6::timestamptz
           WHERE deployment_id=$1 AND host_id=$2 AND status <> 'SKIPPED'`,
          [deploymentId, hostId, hostPolicyHashes.get(hostId) || null, hostPolicyFiles.get(hostId)!.addonIds, hostPolicyFiles.get(hostId)!.backend, hostPolicyFiles.get(hostId)!.compiledAt]
        );
        const baseline = await recordLiveBaseline(deploymentId, deployableHosts.find((h: any) => h.id === hostId), hostPolicyFiles.get(hostId)?.backend);
        if (!baseline.unreachable) {
          await recordPersistence(deploymentId, deployableHosts.find((h: any) => h.id === hostId), hostPolicyFiles.get(hostId)?.backend);
        }
        if (baseline.unreachable) {
          // The playbook verified a fresh SSH connection before cancelling its unattended revert, so this is a later
          // loss of access: report the possible lockout instead of a success.
          await pool.query(
            `UPDATE deployment_hosts SET status='FAILED', message=$3, may_be_applied=true, applied_at=COALESCE(applied_at, now())
             WHERE deployment_id=$1 AND host_id=$2 AND status='SUCCEEDED'`,
            [deploymentId, hostId, truncateMessage(`Policy applied, but the host is not reachable over a new SSH connection afterwards (possible lockout; the playbook's automatic revert was already cancelled after its own connection check). Check the host or restore access with scripts/restore-previous-policy.sh: ${baseline.unreachable}`)]
          );
        }
      } else {
        // The new rules may be on the host: see ansibleFailureMayBeApplied.
        const unknown = ansibleFailureMayBeApplied({ timedOut: result.timedOut, outcome, runStarted, markersPrinted });
        // Recap "ok" on a failed run without the playbook's "applied" marker.
        const cutShort = !result.timedOut && outcome?.ok === true;
        const why = outcome?.error ? `ansible_failed: ${outcome.error}`
          : result.timedOut ? `ansible_failed: ${result.error ?? 'timed out'}`
          : cutShort ? (!markersPrinted ? ANSIBLE_OLD_RUNNER_MESSAGE : unknown ? 'ansible_failed: the run ended before this host was finished' : ANSIBLE_NOT_REACHED_MESSAGE)
          : !outcome && lastStderrLine ? `ansible_failed: ${lastStderrLine}`
          : 'ansible_failed';
        await pool.query(
          `UPDATE deployment_hosts
           SET status='FAILED', finished_at=now(), message=$3,
               may_be_applied = may_be_applied OR $4::boolean,
               applied_backend = CASE WHEN $4::boolean THEN $5 ELSE applied_backend END,
               applied_at = CASE WHEN $4::boolean THEN ${UNKNOWN_OUTCOME_APPLIED_AT_SQL} ELSE applied_at END
           WHERE deployment_id=$1 AND host_id=$2 AND status <> 'SKIPPED'`,
          [deploymentId, hostId, truncateMessage(unknown ? `Outcome unknown (the policy may or may not have been applied; run a drift check or retry): ${why}` : why), unknown, hostPolicyFiles.get(hostId)?.backend ?? null]
        );
      }
    }
    // The outcomes are recorded; keep the host locks until an unattended revert the playbook left armed has fired
    // (ansibleRevertMayBeArmed). The SSH executor waits the same way (settleRevert).
    const releaseAt = playbookEndedAt + armedRevertWaitS * 1000;
    if (armedRevertWaitS > 0 && Date.now() < releaseAt) {
      // eslint-disable-next-line no-console
      console.warn(`[deployments] ${deploymentId}: a host left the playbook with its unattended revert armed; holding the host locks for up to ${armedRevertWaitS}s`);
      while (Date.now() < releaseAt && !shuttingDown) await new Promise((r) => setTimeout(r, 1000));
    }
    } finally {
      await releaseHostLocks();
    }
    }
    }

    // A host disabled between the "skip disabled hosts" step of the bundle and its host list was left PENDING by
    // both; nothing would ever finish it, and the run would stay RUNNING. (PENDING hosts of a paused run are kept.)
    await pool.query(
      `UPDATE deployment_hosts SET status='SKIPPED', finished_at=now(), message='Host is disabled'
       WHERE deployment_id=$1 AND status='PENDING'
         AND host_id IN (SELECT id FROM hosts WHERE enabled=false)
         AND EXISTS (SELECT 1 FROM deployments WHERE id=$1 AND status='RUNNING')`,
      [deploymentId]
    );

    // Finalize (same rule as the stale-host timeout and restart recovery). Don't finalize while hosts are still pending
    // (paused run) and never overwrite CANCELLED/PAUSED/EXPIRED.
    // PAUSED is included: a pause that arrived while the last host (or the whole Ansible run) was finishing must not
    // leave a deployment PAUSED with nothing left to resume.
    const fin = await finalizeDeployment(deploymentId, { fromStatuses: ['RUNNING', 'PAUSED', 'FAILED', 'PARTIAL', 'SUCCEEDED'], ipAddress });

    if (!fin.finalized) {
      // A cancelled automatic revert: hosts that finished after the cancel get their outcome on the expired deployment.
      await recordRevertOutcome(deploymentId);
      const cur = await pool.query(`SELECT status FROM deployments WHERE id=$1`, [deploymentId]);
      await updateProgress(deploymentId, { phase: String(cur.rows[0]?.status ?? 'stopped').toLowerCase(), checked: deployHostCount, totalToCheck: deployHostCount, deployed: fin.counts.succeeded + fin.counts.failed, totalToDeploy: deployHostCount, warnings });
      return { ok, exitCode, executionId };
    }

    await updateProgress(deploymentId, { phase: 'complete', checked: deployHostCount, totalToCheck: deployHostCount, deployed: deployHostCount, totalToDeploy: deployHostCount, warnings });

    return { ok, exitCode, executionId };
    } finally {
      // Idempotent: also covers errors thrown before the playbook ran.
      cleanupSecrets();
    }
}

/** Run a claimed deployment in the background; on error fail it (without clobbering CANCELLED/PAUSED). */
export function runDeploymentInBackground(deploymentId: string, ipAddress?: string, logPrefix = '[Deployment Start Error]', opts: DeploymentStartOptions = {}) {
  setTimeout(async () => {
    try {
      await executeDeploymentStart(deploymentId, ipAddress, opts);
    } catch (error: any) {
      // eslint-disable-next-line no-console
      console.error(logPrefix, error);
      try {
        await failDeployment(deploymentId, error?.message || 'Deployment start failed', error?.code === 'version_changed_since_approval' ? { reason: error.code } : {});
      } catch (e) {
        // eslint-disable-next-line no-console
        console.error('[Deployment] Failed to record deployment failure', e);
      }
    }
  }, 0);
}

/** Explain why a deployment could not be claimed for start. */
async function explainNotStartable(deploymentId: string, res: import('express').Response, allowed: string[]) {
  const depCheck = await pool.query(
    `SELECT status, requires_approval, approved_by, approval_reason,
            (expired OR expiry_started_at IS NOT NULL OR (expires_at IS NOT NULL AND expires_at <= now())) AS past_expiry
       FROM deployments WHERE id=$1`,
    [deploymentId]
  );
  const dep = depCheck.rows[0];
  if (!dep) return res.status(404).json({ error: 'not_found' });
  if (dep.past_expiry) {
    return res.status(409).json({ error: 'deployment_expired', message: 'This deployment has passed its expiry time; it cannot be started, resumed or retried. Create a new deployment.' });
  }
  if (allowed.includes(dep.status) && dep.requires_approval && !dep.approved_by) {
    return res.status(409).json({
      error: 'deployment_requires_approval',
      message: `This deployment needs an approval: an approver or admin (other than its creator) must approve it before it can start.${dep.approval_reason ? ` Reason: ${dep.approval_reason}` : ''}`,
      ...(dep.approval_reason ? { approvalReason: dep.approval_reason } : {})
    });
  }
  return res.status(409).json({ error: 'not_startable', message: `Deployment is ${dep.status}; expected one of ${allowed.join(', ')}` });
}

deploymentsRouter.post('/deployments/:deploymentId/start', requireRole('operator', 'admin'), async (req, res) => {
  const deploymentId = req.params.deploymentId;

  if (activeExecutions.has(deploymentId)) {
    return res.status(409).json({ error: 'deployment_still_running', message: 'A previous run of this deployment is still finishing. Try again in a moment.' });
  }

  // Validate the policy version is still deployable before claiming
  const verRes = await pool.query(
    `SELECT pv.status FROM deployments d JOIN policy_versions pv ON pv.id = d.policy_version_id WHERE d.id=$1`,
    [deploymentId]
  );
  if (!verRes.rows[0]) return res.status(404).json({ error: 'not_found' });
  if (!DEPLOYABLE_VERSION_STATUSES.includes(verRes.rows[0].status)) {
    return res.status(409).json({
      error: 'policy_version_not_approved',
      message: `The policy version is ${verRes.rows[0].status}; only APPROVED or DEPLOYED versions can be deployed.`
    });
  }

  // No SSH to the hosts for a deployment that could not start anyway.
  const startable = await pool.query(
    `SELECT d.policy_version_id FROM deployments d
      WHERE d.id=$1 AND d.status = ANY($2::text[]) AND (d.requires_approval = false OR d.approved_by IS NOT NULL)
        AND d.expired = false AND d.expiry_started_at IS NULL AND (d.expires_at IS NULL OR d.expires_at > now())`,
    [deploymentId, ['QUEUED', 'SCHEDULED']]
  );
  if (!startable.rows[0]) return explainNotStartable(deploymentId, res, ['QUEUED', 'SCHEDULED']);

  // What is deployed must be what was approved (checked again when the run starts).
  if (await versionChangedSinceApproval(String(startable.rows[0].policy_version_id))) {
    const e = new VersionChangedSinceApprovalError();
    return res.status(409).json({ error: e.code, message: e.message });
  }

  // Targets that left the policy set scope since creation (scope or host tags/VLAN changed) need an approval first.
  const scopeReason = await scopeApprovalNeededAtStart(deploymentId);
  if (scopeReason) {
    return res.status(409).json({
      error: 'deployment_requires_approval',
      message: `This deployment now needs an approval by an approver or admin (other than its creator): ${scopeReason}`,
      approvalReason: scopeReason
    });
  }

  try {
    await getManagementVlanCidrs();
  } catch (e) {
    if (isManagementVlanError(e)) return res.status(409).json({ error: e.code, message: e.message });
    throw e;
  }

  // Compulsory before a host's first policy; nothing has touched a host yet if this refuses.
  const readiness = await checkFirstDeploymentReadiness(deploymentId);
  if (readiness.blocked.length > 0) {
    return res.status(409).json({
      error: 'readiness_blocked',
      message: `${readiness.blocked.length} host(s) getting their first policy failed the readiness check: ${readiness.blocked.map((h) => h.hostname).join(', ')}. Nothing was deployed.`,
      blocked: readiness.blocked
    });
  }
  const acceptNotes = req.body?.acceptReadinessNotes === true;
  if (readiness.notes.length > 0 && !acceptNotes) {
    return res.status(409).json({
      error: 'readiness_notes',
      message: `Rules would be lost on reboot on ${readiness.notes.map((h) => h.hostname).join(', ')}. Start again accepting this, or make them survive a reboot first.`,
      notes: readiness.notes
    });
  }

  // The readiness check can take minutes (SSH to every new host): a host may have left the scope, or come under an
  // add-on policy, meanwhile.
  const scopeReasonNow = await scopeApprovalNeededAtStart(deploymentId);
  if (scopeReasonNow) {
    return res.status(409).json({
      error: 'deployment_requires_approval',
      message: `This deployment now needs an approval by an approver or admin (other than its creator): ${scopeReasonNow}`,
      approvalReason: scopeReasonNow
    });
  }

  // Atomically claim QUEUED/SCHEDULED -> RUNNING (prevents double-start and enforces approval)
  const claimed = await claimDeploymentForStart(deploymentId, ['QUEUED', 'SCHEDULED']);
  if (!claimed) return explainNotStartable(deploymentId, res, ['QUEUED', 'SCHEDULED']);

  // Once claimed the run must happen (the claim marks it as owned by this process), even if the audit write fails.
  try {
    await createAuditEvent({
      actorUserId: req.auth!.userId ?? null,
      action: 'DEPLOYMENT_STARTED',
      entityType: 'DEPLOYMENT',
      entityId: deploymentId,
      ipAddress: req.ip,
      ...(readiness.notes.length > 0 ? { metadata: { readinessNotesAccepted: readiness.notes } } : {})
    });
    notifyDeploymentEvent('DEPLOYMENT_STARTED', deploymentId, { startedBy: req.auth!.username });
  } finally {
    runDeploymentInBackground(deploymentId, req.ip, undefined, { readinessCheckedHostIds: readiness.checkedHostIds });
  }

  // Return 202 Accepted immediately — execution happens in background
  res.status(202).json({ ok: true, message: 'Deployment started. Monitor progress on the deployment detail page.', deploymentId });
});

/** `expectedApprovalReason`: deployment.approval_reason as shown to the approver; the approval is refused when it changed. */
const approveDeploymentSchema = z.object({ expectedApprovalReason: z.string().nullable().optional() });

/**
 * Approve a high-risk deployment (second person). Approver must not be the deployment creator.
 */
deploymentsRouter.post('/deployments/:deploymentId/approve', requireRole('approver', 'admin'), async (req, res) => {
  const deploymentId = req.params.deploymentId;
  const approverId = req.auth!.userId;
  if (!approverId) return res.status(401).json({ error: 'user_not_found' });
  const body = approveDeploymentSchema.safeParse(req.body ?? {});
  if (!body.success) return res.status(400).json({ error: 'invalid_body', details: body.error.issues });

  const depRes = await pool.query(`SELECT status, created_by, requires_approval, approved_by, policy_version_id, addon_policy_version_ids,
                                          approval_reason, out_of_scope_host_ids FROM deployments WHERE id=$1`, [deploymentId]);
  const dep = depRes.rows[0];
  if (!dep) return res.status(404).json({ error: 'not_found' });
  if (!dep.requires_approval) return res.status(409).json({ error: 'approval_not_required', message: 'This deployment does not require approval.' });
  if (dep.approved_by) return res.status(409).json({ error: 'already_approved', message: 'This deployment has already been approved.' });
  // Separation of duties, unless an admin turned it off for a small team (services/approval-setting.ts).
  const selfApproved = !!dep.created_by && dep.created_by === approverId;
  if (selfApproved && !(await selfApprovalAllowed())) {
    return res.status(403).json({
      error: 'cannot_approve_own_deployment',
      message: 'You cannot approve a deployment you created. A different approver is required for separation of duties.'
    });
  }

  // What the approval covers: the hosts outside the policy set scope right now (all of the deployment's hosts, so a
  // retry of a failed one is covered too). A host that leaves the scope later needs a new approval (see
  // scopeApprovalNeededAtStart).
  const allHosts = await pool.query(`SELECT host_id FROM deployment_hosts WHERE deployment_id=$1`, [deploymentId]);
  const scopeNow = await hostsOutsideScope(String(dep.policy_version_id), allHosts.rows.map((r: any) => String(r.host_id)), dep.addon_policy_version_ids ?? []);

  // Never approve hosts the approver was not shown: the reason on record names the ones known when it was written.
  const shown: string[] | null = dep.out_of_scope_host_ids;
  const reasonNow = scopeNow.outside.length ? outOfScopeReason(scopeNow) : '';
  const notShown = shown
    ? scopeNow.outside.filter((h) => !shown.map(String).includes(h.id))
    : String(dep.approval_reason ?? '').includes(reasonNow) ? [] : scopeNow.outside;
  if (notShown.length > 0 && ['QUEUED', 'SCHEDULED'].includes(dep.status)) {
    const upd = await pool.query(
      `UPDATE deployments
          SET out_of_scope_host_ids=$2::uuid[],
              approval_reason = CASE WHEN approval_reason IS NULL OR approval_reason = '' THEN $3
                                     WHEN position($3 in approval_reason) > 0 THEN approval_reason
                                     ELSE approval_reason || E'\n' || $3 END
        WHERE id=$1 AND approved_by IS NULL
        RETURNING approval_reason`,
      [deploymentId, scopeNow.outside.map((h) => h.id), reasonNow]
    );
    return res.status(409).json({
      error: 'approval_scope_changed',
      message: `Not approved: more hosts are outside the policy's scope than this deployment said when you opened it. ${reasonNow}. Review the updated reason, then approve again.`,
      approvalReason: upd.rows[0]?.approval_reason ?? reasonNow
    });
  }
  // The page was opened before the reason changed (another approver's attempt, or a refused Start).
  if (body.data.expectedApprovalReason !== undefined && (body.data.expectedApprovalReason ?? '') !== (dep.approval_reason ?? '')) {
    return res.status(409).json({
      error: 'approval_scope_changed',
      message: 'Not approved: the reason this deployment needs an approval changed after you opened it. Review the updated reason, then approve again.',
      approvalReason: dep.approval_reason ?? null
    });
  }

  const { rows } = await pool.query(
    `UPDATE deployments SET approved_by=$2, approved_at=now(), approved_out_of_scope_host_ids=$3::uuid[]
     WHERE id=$1 AND requires_approval=true AND approved_by IS NULL AND status IN ('QUEUED', 'SCHEDULED')
       AND approval_reason IS NOT DISTINCT FROM $4
     RETURNING *`,
    [deploymentId, approverId, scopeNow.outside.map((h) => h.id), dep.approval_reason ?? null]
  );
  if (!rows[0]) {
    return res.status(409).json({ error: 'not_approvable', message: `Deployment is ${dep.status}; only QUEUED or SCHEDULED deployments can be approved.` });
  }

  await createAuditEvent({
    actorUserId: approverId,
    action: 'DEPLOYMENT_APPROVED',
    entityType: 'DEPLOYMENT',
    entityId: deploymentId,
    ipAddress: req.ip,
    metadata: {
      approvedBy: req.auth!.username,
      ...(selfApproved ? { selfApproved: true } : {}),
      ...(rows[0].approval_reason ? { approvalReason: rows[0].approval_reason } : {}),
      ...(scopeNow.outside.length ? { outOfScopeHostsApproved: scopeNow.outside.map((h) => h.hostname) } : {})
    }
  });

  res.json({ deployment: rows[0] });
});

deploymentsRouter.post('/deployments/:deploymentId/pause', requireRole('operator', 'admin'), async (req, res) => {
  const deploymentId = req.params.deploymentId;

  // Atomically pause only a RUNNING deployment
  const upd = await pool.query(`UPDATE deployments SET status='PAUSED' WHERE id=$1 AND status='RUNNING' RETURNING id`, [deploymentId]);
  if (!upd.rows[0]) {
    const depRes = await pool.query(`SELECT status FROM deployments WHERE id=$1`, [deploymentId]);
    if (!depRes.rows[0]) return res.status(404).json({ error: 'deployment_not_found' });
    return res.status(409).json({ error: 'deployment_not_running', message: `Cannot pause deployment with status: ${depRes.rows[0].status}` });
  }

  await createAuditEvent({
    actorUserId: req.auth!.userId ?? null,
    action: 'DEPLOYMENT_PAUSED',
    entityType: 'DEPLOYMENT',
    entityId: deploymentId,
    ipAddress: req.ip,
    metadata: { by: req.auth!.username }
  });

  // Hosts not yet started stay PENDING (deployed on resume). A host currently being deployed
  // finishes and records its real result; the executor stops before the next host.
  res.json({ ok: true });
});

deploymentsRouter.post('/deployments/:deploymentId/resume', requireRole('operator', 'admin'), async (req, res) => {
  const deploymentId = req.params.deploymentId;

  if (activeExecutions.has(deploymentId)) {
    return res.status(409).json({ error: 'deployment_still_stopping', message: 'The deployment is still finishing its current host. Try again in a moment.' });
  }

  // Legacy: hosts paused by older versions go back to PENDING so they are redeployed
  await pool.query(
    `UPDATE deployment_hosts SET status='PENDING', started_at=NULL, finished_at=NULL, message=NULL
     WHERE deployment_id=$1 AND status='PAUSED'
       AND EXISTS (SELECT 1 FROM deployments WHERE id=$1 AND status='PAUSED')`,
    [deploymentId]
  );

  const pausedRes = await pool.query(`SELECT status FROM deployments WHERE id=$1`, [deploymentId]);
  let readinessCheckedHostIds: string[] = [];
  if (pausedRes.rows[0]?.status === 'PAUSED') {
    // Same scope re-check as Start: hosts that left the scope since the approval (or creation) need an approval first.
    // The deployment then goes back to QUEUED; once approved, Start deploys its remaining hosts.
    const scopeReason = await scopeApprovalNeededAtStart(deploymentId);
    if (scopeReason) {
      return res.status(409).json({
        error: 'deployment_requires_approval',
        message: `This deployment now needs an approval by an approver or admin (other than its creator), then Start to deploy its remaining hosts: ${scopeReason}`,
        approvalReason: scopeReason
      });
    }
    try {
      await getManagementVlanCidrs();
    } catch (e) {
      if (isManagementVlanError(e)) return res.status(409).json({ error: e.code, message: e.message });
      throw e;
    }
    // Compulsory before a host's first policy, as at Start (a host may have been enabled since). The notes were
    // accepted when the deployment was started; the ones found now are recorded (audit) and accepted the same way.
    const readiness = await checkFirstDeploymentReadiness(deploymentId);
    if (readiness.blocked.length > 0) {
      return res.status(409).json({
        error: 'readiness_blocked',
        message: `${readiness.blocked.length} host(s) getting their first policy failed the readiness check: ${readiness.blocked.map((h) => h.hostname).join(', ')}. Nothing was deployed.`,
        blocked: readiness.blocked
      });
    }
    if (readiness.notes.length > 0) {
      await createAuditEvent({
        actorUserId: req.auth!.userId ?? null,
        action: 'DEPLOYMENT_READINESS_NOTES',
        entityType: 'DEPLOYMENT',
        entityId: deploymentId,
        ipAddress: req.ip,
        metadata: { readinessNotes: readiness.notes, acceptedOn: 'resume' }
      });
    }
    readinessCheckedHostIds = readiness.checkedHostIds;
    // Again: the readiness check can take minutes (see Start).
    const scopeReasonNow = await scopeApprovalNeededAtStart(deploymentId);
    if (scopeReasonNow) {
      return res.status(409).json({
        error: 'deployment_requires_approval',
        message: `This deployment now needs an approval by an approver or admin (other than its creator), then Start to deploy its remaining hosts: ${scopeReasonNow}`,
        approvalReason: scopeReasonNow
      });
    }
  }

  const claimed = await claimDeploymentForStart(deploymentId, ['PAUSED']);
  if (!claimed) {
    const depRes = await pool.query(
      `SELECT status, (expired OR expiry_started_at IS NOT NULL OR (expires_at IS NOT NULL AND expires_at <= now())) AS past_expiry
         FROM deployments WHERE id=$1`,
      [deploymentId]
    );
    if (!depRes.rows[0]) return res.status(404).json({ error: 'deployment_not_found' });
    if (depRes.rows[0].past_expiry) {
      return res.status(409).json({ error: 'deployment_expired', message: 'This deployment has passed its expiry time; it cannot be resumed. Create a new deployment.' });
    }
    return res.status(409).json({ error: 'deployment_not_paused', message: `Cannot resume deployment with status: ${depRes.rows[0].status}` });
  }

  try {
    await createAuditEvent({
      actorUserId: req.auth!.userId ?? null,
      action: 'DEPLOYMENT_RESUMED',
      entityType: 'DEPLOYMENT',
      entityId: deploymentId,
      ipAddress: req.ip,
      metadata: { by: req.auth!.username }
    });
  } finally {
    res.json({ ok: true });
    runDeploymentInBackground(deploymentId, req.ip, '[Deployment Resume Error]', { readinessCheckedHostIds });
  }
});

/**
 * Stop/cancel a deployment. Works for SCHEDULED, QUEUED, RUNNING and PAUSED deployments.
 * Hosts that have not started (PENDING) are marked SKIPPED. A host being deployed right now (RUNNING; with the Ansible
 * executor every host of the playbook run) is left alone: the executor records its real outcome, because the policy
 * may already be applied. Nothing on a host is aborted.
 */
async function cancelDeployment(req: import('express').Request, res: import('express').Response) {
  const deploymentId = req.params.deploymentId;

  const upd = await pool.query(
    `UPDATE deployments SET status='CANCELLED', finished_at=now()
     WHERE id=$1 AND status IN ('SCHEDULED', 'QUEUED', 'RUNNING', 'PAUSED')
     RETURNING id`,
    [deploymentId]
  );
  if (!upd.rows[0]) {
    const depRes = await pool.query(`SELECT status FROM deployments WHERE id=$1`, [deploymentId]);
    if (!depRes.rows[0]) return res.status(404).json({ error: 'deployment_not_found' });
    return res.status(409).json({ error: 'deployment_not_stoppable', message: `Cannot stop deployment with status: ${depRes.rows[0].status}` });
  }

  const skipped = await pool.query(
    `UPDATE deployment_hosts SET status='SKIPPED', finished_at=now(), message='Deployment stopped by user'
     WHERE deployment_id=$1 AND status IN ('PENDING', 'PAUSED')
     RETURNING host_id`,
    [deploymentId]
  );
  const stillRunning = await pool.query(
    `SELECT COUNT(*)::int AS n FROM deployment_hosts WHERE deployment_id=$1 AND status='RUNNING'`,
    [deploymentId]
  );

  await createAuditEvent({
    actorUserId: req.auth!.userId,
    action: 'DEPLOYMENT_CANCELLED',
    entityType: 'DEPLOYMENT',
    entityId: deploymentId,
    ipAddress: req.ip,
    metadata: { by: req.auth!.username, hostsSkipped: skipped.rowCount ?? skipped.rows.length, hostsStillRunning: stillRunning.rows[0]?.n ?? 0 }
  });

  // A cancelled automatic expiry REVERT: its skipped hosts must not stay REVERT_QUEUED on the expired deployment.
  await recordRevertOutcome(deploymentId);

  res.json({ ok: true, hostsSkipped: skipped.rowCount ?? skipped.rows.length, hostsStillRunning: stillRunning.rows[0]?.n ?? 0 });
}

deploymentsRouter.post('/deployments/:deploymentId/stop', requireRole('operator', 'admin'), cancelDeployment);
deploymentsRouter.post('/deployments/:deploymentId/cancel', requireRole('operator', 'admin'), cancelDeployment);

deploymentsRouter.post('/deployments/:deploymentId/retry-failed', requireRole('operator', 'admin'), async (req, res) => {
  const deploymentId = req.params.deploymentId;
  // Never run a deployment twice at once: its previous run may still be winding down after finalizing.
  if (activeExecutions.has(deploymentId)) {
    return res.status(409).json({ error: 'deployment_still_running', message: 'The previous run of this deployment is still finishing. Try again in a moment.' });
  }
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const upd = await client.query(
      `UPDATE deployments
       SET status='QUEUED', finished_at=NULL, scheduled_at=NULL,
           progress=$2
       WHERE id=$1 AND status IN ('FAILED', 'PARTIAL')
         AND COALESCE(expired, false) = false -- an expiry (REMOVE/REVERT) may be running on it
         AND expiry_started_at IS NULL
         -- past its expiry time: a retry would put an expired policy (back) on hosts, and the start would refuse it
         AND (expires_at IS NULL OR expires_at > now())
       RETURNING *`,
      [deploymentId, JSON.stringify({ phase: 'queued', checked: 0, totalToCheck: 0, deployed: 0, totalToDeploy: 0, warnings: [] })]
    );
    if (!upd.rows[0]) {
      await client.query('ROLLBACK');
      // On the same client: never wait for a second pooled connection while holding one.
      const depRes = await client.query(
        `SELECT status, (COALESCE(expired, false) OR expiry_started_at IS NOT NULL OR (expires_at IS NOT NULL AND expires_at <= now())) AS past_expiry
           FROM deployments WHERE id=$1`,
        [deploymentId]
      );
      if (!depRes.rows[0]) return res.status(404).json({ error: 'deployment_not_found' });
      if (depRes.rows[0].past_expiry) {
        return res.status(409).json({ error: 'deployment_expired', message: 'This deployment has passed its expiry time; it cannot be retried. Create a new deployment.' });
      }
      return res.status(409).json({ error: 'not_retryable', message: `Only FAILED or PARTIAL deployments can be retried (current status: ${depRes.rows[0].status}).` });
    }
    const hosts = await client.query(
      `UPDATE deployment_hosts SET status='PENDING', started_at=NULL, finished_at=NULL, message=NULL
       WHERE deployment_id=$1
         AND (status='FAILED' OR (status='SKIPPED' AND message LIKE 'Rollout halted:%'))
       RETURNING host_id`,
      [deploymentId]
    );
    await createAuditEvent({
      actorUserId: req.auth!.userId ?? null,
      action: 'DEPLOYMENT_RETRY_REQUESTED',
      entityType: 'DEPLOYMENT',
      entityId: deploymentId,
      ipAddress: req.ip,
      metadata: { by: req.auth!.username, hostsReset: hosts.rowCount ?? hosts.rows.length }
    }, client);
    await client.query('COMMIT');
    res.json({ ok: true, deployment: upd.rows[0], hostsReset: hosts.rowCount ?? hosts.rows.length });
  } catch (e) {
    await client.query('ROLLBACK').catch(() => {});
    throw e;
  } finally {
    client.release();
  }
});

/** SQL: the user `u` (alias) still has a role that may start deployments (same roles as POST /deployments/:id/start). */
const CAN_DEPLOY_SQL = (u: string) =>
  `EXISTS (SELECT 1 FROM user_roles ur JOIN roles r ON r.id = ur.role_id WHERE ur.user_id = ${u}.id AND r.name IN ('operator', 'admin'))`;

/**
 * Fail scheduled deployments that can no longer run as planned: more than the maximum lateness past their time (API
 * outage, late approval), whose creator is deactivated or deleted (A-12), or whose creator no longer has the operator or
 * admin role (the scheduler starts the run on their behalf), or that passed their own expiry time before they started
 * (the start claim refuses those, and with a lateness limit of 0 nothing else would ever close them). Audited (system)
 * and notified. Deployments whose expiry has been claimed are left to the expiry job.
 */
async function failUnrunnableSchedules(): Promise<number> {
  const latenessMs = scheduleMaxLatenessMs();
  const { rows } = await pool.query(
    `SELECT d.id, d.scheduled_at, d.expires_at, d.created_by, u.username, u.is_active,
            (u.id IS NOT NULL AND ${CAN_DEPLOY_SQL('u')}) AS can_deploy,
            (d.expires_at IS NOT NULL AND d.expires_at <= now() AND d.expiry_started_at IS NULL) AS past_expiry
       FROM deployments d LEFT JOIN users u ON u.id = d.created_by
      WHERE d.status IN ('SCHEDULED', 'QUEUED') AND d.scheduled_at IS NOT NULL AND d.scheduled_at <= now()
        AND d.expired = false
        AND (u.id IS NULL OR u.is_active = false OR NOT ${CAN_DEPLOY_SQL('u')}
             OR ($1::bigint > 0 AND d.scheduled_at < now() - ($1::bigint * interval '1 millisecond'))
             OR (d.expires_at IS NOT NULL AND d.expires_at <= now() AND d.expiry_started_at IS NULL))
      ORDER BY d.scheduled_at ASC
      LIMIT 50`,
    [latenessMs]
  );
  let failed = 0;
  for (const r of rows) {
    const creatorGone = !r.username || r.is_active === false;
    const creatorUnauthorized = !creatorGone && r.can_deploy !== true;
    const pastExpiry = !creatorGone && !creatorUnauthorized && r.past_expiry === true;
    const reason = creatorGone ? 'creator_inactive' : creatorUnauthorized ? 'creator_not_authorized' : pastExpiry ? 'deployment_expired' : 'schedule_missed';
    const message = creatorGone
      ? `Scheduled deployment not started: its creator ${r.username ? `"${r.username}" is deactivated` : 'no longer exists'}. Create a new deployment or retry it as an active user.`
      : creatorUnauthorized
      ? `Scheduled deployment not started: its creator "${r.username}" no longer has the operator or admin role. Create a new deployment or retry it as an operator.`
      : pastExpiry
      ? `Scheduled deployment not started: its expiry time (${new Date(r.expires_at).toISOString()}) passed before it started. Create a new deployment.`
      : `Scheduled deployment not started: it is more than ${Math.round(latenessMs / 60000)} minute(s) past its scheduled time (${new Date(r.scheduled_at).toISOString()}), for example after an API outage or a late approval. Retry it to run it now.`;
    try {
      await failDeployment(String(r.id), message, { fromStatuses: ['SCHEDULED', 'QUEUED'], reason });
      failed++;
    } catch (e) {
      // eslint-disable-next-line no-console
      console.error(`[Scheduled Deployments] could not fail deployment ${r.id}:`, (e as Error)?.message ?? e);
    }
  }
  return failed;
}

/**
 * Close deployments without a schedule that can never run any more: QUEUED (waiting for an approval or a start) or
 * PAUSED, past their own expiry time, with no host that may carry their rules. Start, resume and retry refuse them and
 * the expiry job only takes deployments with rules to remove or revert, so they would stay open for ever.
 */
export async function failExpiredUnstarted(): Promise<number> {
  const { rows } = await pool.query(
    `SELECT d.id, d.status, d.expires_at FROM deployments d
      WHERE d.status IN ('QUEUED', 'PAUSED') AND d.scheduled_at IS NULL
        AND d.expired = false AND d.expiry_started_at IS NULL AND d.expires_at IS NOT NULL AND d.expires_at <= now()
        AND NOT EXISTS (SELECT 1 FROM deployment_hosts dh WHERE dh.deployment_id = d.id
                           AND (dh.status IN ('SUCCEEDED', 'RUNNING') OR dh.may_be_applied = true))
      ORDER BY d.expires_at ASC
      LIMIT 50`
  );
  let failed = 0;
  for (const r of rows) {
    if (activeExecutions.has(String(r.id))) continue;
    try {
      await failDeployment(
        String(r.id),
        `Deployment not ${r.status === 'PAUSED' ? 'resumed' : 'started'}: its expiry time (${new Date(r.expires_at).toISOString()}) passed. Create a new deployment.`,
        { fromStatuses: [String(r.status)], reason: 'deployment_expired' }
      );
      failed++;
    } catch (e) {
      // eslint-disable-next-line no-console
      console.error(`[Scheduled Deployments] could not close expired deployment ${r.id}:`, (e as Error)?.message ?? e);
    }
  }
  return failed;
}

/**
 * Process scheduled deployments that are ready to start.
 * Called periodically by background job.
 * Each candidate is atomically claimed right before it runs, so concurrent workers / a manual
 * /start can never run the same deployment twice.
 * Returns count of deployments processed.
 */
export async function processScheduledDeployments(): Promise<number> {
  await failUnrunnableSchedules();
  await failExpiredUnstarted();

  // Candidates only; the authoritative check is the per-row claim below.
  const scheduledRes = await pool.query(
    `SELECT id FROM deployments
     WHERE status IN ('SCHEDULED', 'QUEUED') AND scheduled_at IS NOT NULL AND scheduled_at <= now()
       AND (requires_approval = false OR approved_by IS NOT NULL)
       AND expired = false
       AND expiry_started_at IS NULL AND (expires_at IS NULL OR expires_at > now())
     ORDER BY scheduled_at ASC
     LIMIT 10`
  );

  let processedCount = 0;
  for (const row of scheduledRes.rows) {
    // Hosts that left the policy set scope since creation: the run waits for an approval instead.
    try {
      const scopeReason = await scopeApprovalNeededAtStart(row.id);
      if (scopeReason) {
        // eslint-disable-next-line no-console
        console.warn(`[Scheduled Deployments] deployment ${row.id} now needs an approval: ${scopeReason}`);
        continue;
      }
    } catch (e) {
      // eslint-disable-next-line no-console
      console.error(`[Scheduled Deployments] scope check failed for ${row.id}:`, (e as Error)?.message ?? e);
      continue;
    }

    const claimed = await claimDeploymentForStart(
      row.id,
      ['SCHEDULED', 'QUEUED'],
      'AND scheduled_at IS NOT NULL AND scheduled_at <= now()'
    );
    if (!claimed) continue; // started, cancelled or changed by someone else meanwhile

    try {
      await createAuditEvent({
        actorUserId: null,
        action: 'DEPLOYMENT_STARTED',
        entityType: 'DEPLOYMENT',
        entityId: row.id,
        metadata: { startedBy: 'scheduler', onBehalfOfUserId: claimed.created_by ?? null }
      }).catch((e) => {
        // eslint-disable-next-line no-console
        console.error(`[Scheduled Deployments] could not audit the start of ${row.id}:`, e?.message ?? e);
      });
      // What runs must be what was approved; checked before anything touches a host (again in executeDeploymentStart).
      if (await versionChangedSinceApproval(String(claimed.policy_version_id))) throw new VersionChangedSinceApprovalError();
      // Nobody is there to answer at run time: a host that is not ready fails the run. Notes are recorded and accepted,
      // because a firewall change that was planned for a maintenance window should not silently not happen.
      const readiness = await checkFirstDeploymentReadiness(row.id);
      if (readiness.blocked.length > 0) {
        throw new Error(`Readiness check failed: ${readiness.blocked.map((h) => `${h.hostname}: ${h.messages.join('; ')}`).join(' | ')}`);
      }
      if (readiness.notes.length > 0) {
        await createAuditEvent({
          actorUserId: null,
          action: 'DEPLOYMENT_READINESS_NOTES',
          entityType: 'DEPLOYMENT',
          entityId: row.id,
          metadata: { readinessNotes: readiness.notes }
        });
      }
      notifyDeploymentEvent('DEPLOYMENT_STARTED', row.id, { startedBy: 'scheduler' });
      const result = await executeDeploymentStart(row.id, undefined, { readinessCheckedHostIds: readiness.checkedHostIds });
      // eslint-disable-next-line no-console
      console.log(`[Scheduled Deployments] Auto-started deployment ${row.id} — ok=${result.ok}, exitCode=${result.exitCode}`);
    } catch (error: any) {
      // eslint-disable-next-line no-console
      console.error(`[Scheduled Deployments] Failed to auto-start deployment ${row.id}:`, error.message);
      // Mark the deployment as FAILED so it doesn't remain in a stuck state
      await failDeployment(row.id, error.message || 'Scheduled deployment start failed', {
        reason: error?.code === 'version_changed_since_approval' ? error.code : 'scheduled_start_failed'
      });
    } finally {
      // The claim registered the run in this process; a failure before executeDeploymentStart (readiness) must not leave
      // it there, or retry-failed answers "still running" until the API restarts.
      await abandonClaim(row.id);
    }

    processedCount++;
  }

  return processedCount;
}
