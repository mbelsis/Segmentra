import { pool } from '../db/pool.js';

/**
 * When a deployment's rules reached a host (deployment_hosts row `x`, deployments row `y`).
 *
 * deployment_hosts.applied_at (migration 054) is written when the host row becomes SUCCEEDED and whenever
 * may_be_applied is set (the time of that attempt), and by nothing else. finished_at is NOT that time: retry-failed
 * clears it, and cancel, a rollout halt and the expiry job stamp it when they mark a host SKIPPED. The fallbacks only
 * serve rows from before the column existed that the migration could not backfill.
 */
export const appliedAt = (x: string, y: string) => `COALESCE(${x}.applied_at, ${x}.finished_at, ${y}.finished_at, ${y}.created_at)`;

/**
 * SET value of applied_at for a host row whose attempt ended with an unknown outcome (it was RUNNING: restart, shutdown,
 * stale-host timeout, failed run, Ansible timeout, SSH apply without a confirmed rollback): the rules may have reached
 * the host at any moment from started_at on. The start of the attempt is used because the host lock was taken before
 * it: a deployment that succeeded on the host after this attempt lost its lock is then always later, also when the
 * unknown outcome is only recorded afterwards (recovery).
 */
export const UNKNOWN_OUTCOME_APPLIED_AT_SQL = 'COALESCE(started_at, now())';

/**
 * Correlated subquery (needs `dh` = a deployment's host row, `d` = its deployment): the newest other deployment whose
 * rules replaced it on that host, i.e. that SUCCEEDED there after `dh` was applied (also when its own deployment later
 * failed partially or expired). Ordered by when the rules were APPLIED, not when the deployment was created: an older
 * deployment that is started (scheduled, resumed, retried) after a newer one is what the host runs now.
 *
 * Only a recorded success supersedes. A later deployment that is still RUNNING or PENDING on the host has replaced
 * nothing yet (it may fail, roll back or be cancelled), so it is never a reason to leave the expired rules in place:
 * the expiry action waits for it on the host lock and looks again (REMOVE in deployment-expiry.ts, the revert deployment
 * in the executor, see supersededRevertHosts). `excludeDeployment` (SQL expression) leaves one more deployment out.
 */
export function supersedingSql(excludeDeployment?: string): string {
  return `
  SELECT d2.id FROM deployment_hosts dh2
    JOIN deployments d2 ON d2.id = dh2.deployment_id
   WHERE dh2.host_id = dh.host_id AND dh2.deployment_id <> dh.deployment_id${excludeDeployment ? ` AND dh2.deployment_id <> ${excludeDeployment}` : ''}
     AND dh2.status = 'SUCCEEDED' AND ${appliedAt('dh2', 'd2')} > ${appliedAt('dh', 'd')}
   ORDER BY ${appliedAt('dh2', 'd2')} DESC
   LIMIT 1`;
}

export const SUPERSEDING_SQL = supersedingSql();

/** Message prefix of a revert deployment's host that was not reverted because a later deployment replaced the rules. */
export const REVERT_SUPERSEDED_PREFIX = 'Not reverted:';

export function revertSupersededMessage(supersedingDeploymentId: string): string {
  return `${REVERT_SUPERSEDED_PREFIX} the expired rules were replaced by later deployment ${supersedingDeploymentId}`;
}

/** SQL of supersededRevertHosts ($1 = revert deployment, $2 = host ids). */
export const SUPERSEDED_REVERT_HOSTS_SQL = `
  SELECT dh.host_id, (${supersedingSql('r.id')}) AS superseded_by
    FROM deployments r
    JOIN deployment_hosts dh ON dh.deployment_id = r.revert_of_deployment_id
    JOIN deployments d ON d.id = dh.deployment_id
   WHERE r.id = $1 AND dh.host_id = ANY($2::uuid[])`;

/**
 * For an automatic expiry REVERT deployment: its hosts (of `hostIds`) on which another deployment succeeded after the
 * expired deployment's rules were applied, with that deployment's id. Call it with the host lock(s) held, right before
 * the host is deployed: redeploying the previous version there would replace the newer policy. A deployment that was
 * still running when the expiry was processed has recorded its outcome by then (it held the lock). Not a revert: empty.
 */
export async function supersededRevertHosts(revertDeploymentId: string, hostIds: string[]): Promise<Map<string, string>> {
  const out = new Map<string, string>();
  if (hostIds.length === 0) return out;
  const { rows } = await pool.query(SUPERSEDED_REVERT_HOSTS_SQL, [revertDeploymentId, hostIds]);
  for (const r of rows as any[]) {
    if (r.superseded_by) out.set(String(r.host_id), String(r.superseded_by));
  }
  return out;
}
