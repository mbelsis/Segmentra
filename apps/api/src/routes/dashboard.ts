import { Router } from 'express';

import { EXPIRING_SOON_SQL } from '../services/deployment-expiry.js';
import { pool } from '../db/pool.js';
import { requireAuth, requireRole } from '../middleware/auth.js';

export const dashboardRouter = Router();
// Every role may read the dashboard; the check is explicit so it does not depend on where the router is mounted.
dashboardRouter.use(requireAuth, requireRole('viewer', 'operator', 'approver', 'admin'));

dashboardRouter.get('/dashboard/stats', async (_req, res) => {
  // Total deployments
  const totalRes = await pool.query(`SELECT COUNT(*) as count FROM deployments`);
  const totalDeployments = parseInt(totalRes.rows[0].count, 10);

  // Running/active deployments
  const runningRes = await pool.query(
    `SELECT COUNT(*) as count FROM deployments WHERE status IN ('QUEUED', 'RUNNING')`
  );
  const runningDeployments = parseInt(runningRes.rows[0].count, 10);
  // Of those, the ones not started yet (QUEUED), and how many of them wait for an approval.
  const queuedRes = await pool.query(
    `SELECT COUNT(*)::int AS queued,
            COUNT(*) FILTER (WHERE requires_approval = true AND approved_by IS NULL)::int AS waiting
       FROM deployments WHERE status = 'QUEUED'`
  );
  const queuedDeployments = queuedRes.rows[0]?.queued ?? 0;
  const awaitingApprovalDeployments = queuedRes.rows[0]?.waiting ?? 0;

  // Status breakdown
  const statusRes = await pool.query(
    `SELECT status, COUNT(*) as count 
     FROM deployments 
     GROUP BY status 
     ORDER BY count DESC`
  );
  const statusBreakdown = statusRes.rows.map((r) => ({
    status: r.status,
    count: parseInt(r.count, 10)
  }));

  // Most active deployers (users who created deployments)
  const deployersRes = await pool.query(
    `SELECT 
       u.id,
       u.username,
       u.display_name,
       COUNT(d.id) as deployment_count
     FROM users u
     JOIN deployments d ON d.created_by = u.id
     GROUP BY u.id, u.username, u.display_name
     ORDER BY deployment_count DESC
     LIMIT 10`
  );
  const topDeployers = deployersRes.rows.map((r) => ({
    userId: r.id,
    username: r.username,
    displayName: r.display_name,
    deploymentCount: parseInt(r.deployment_count, 10)
  }));

  // Recent deployments (last 10)
  const recentRes = await pool.query(
    `SELECT 
       d.id,
       d.status,
       d.mode,
       d.target_count,
       d.created_at,
       d.finished_at,
       u.username as created_by_username,
       pv.version_number,
       ps.name as policy_set_name
     FROM deployments d
     LEFT JOIN users u ON d.created_by = u.id
     LEFT JOIN policy_versions pv ON d.policy_version_id = pv.id
     LEFT JOIN policy_sets ps ON pv.policy_set_id = ps.id
     ORDER BY d.created_at DESC
     LIMIT 10`
  );

  // Current running deployments with progress
  const currentRes = await pool.query(
    `SELECT 
       d.id,
       d.status,
       d.mode,
       d.target_count,
       d.created_at,
       d.started_at,
       (d.requires_approval = true AND d.approved_by IS NULL) AS awaiting_approval,
       ps.name as policy_set_name,
       pv.version_number,
       COUNT(DISTINCT dh.host_id) as total_hosts,
       COUNT(DISTINCT CASE WHEN dh.status = 'SUCCEEDED' THEN dh.host_id END) as succeeded_hosts,
       COUNT(DISTINCT CASE WHEN dh.status = 'FAILED' THEN dh.host_id END) as failed_hosts,
       COUNT(DISTINCT CASE WHEN dh.status = 'RUNNING' THEN dh.host_id END) as running_hosts,
       COUNT(DISTINCT CASE WHEN dh.status = 'SKIPPED' THEN dh.host_id END) as skipped_hosts
     FROM deployments d
     LEFT JOIN policy_versions pv ON d.policy_version_id = pv.id
     LEFT JOIN policy_sets ps ON pv.policy_set_id = ps.id
     LEFT JOIN deployment_hosts dh ON dh.deployment_id = d.id
     WHERE d.status IN ('QUEUED', 'RUNNING')
     GROUP BY d.id, d.status, d.mode, d.target_count, d.created_at, d.started_at, d.requires_approval, d.approved_by, ps.name, pv.version_number
     ORDER BY d.created_at DESC
     LIMIT 50`
  );

  const currentDeployments = currentRes.rows.map((r) => ({
    id: r.id,
    status: r.status,
    mode: r.mode,
    targetCount: parseInt(r.target_count || 0, 10),
    createdAt: r.created_at,
    startedAt: r.started_at,
    awaitingApproval: r.awaiting_approval === true,
    policySetName: r.policy_set_name,
    versionNumber: r.version_number,
    totalHosts: parseInt(r.total_hosts || 0, 10),
    succeededHosts: parseInt(r.succeeded_hosts || 0, 10),
    failedHosts: parseInt(r.failed_hosts || 0, 10),
    runningHosts: parseInt(r.running_hosts || 0, 10),
    skippedHosts: parseInt(r.skipped_hosts || 0, 10),
    // Hosts with an outcome, SKIPPED included: a skipped host will not run any more.
    progressPercent:
      r.total_hosts > 0
        ? Math.round(
            ((parseInt(r.succeeded_hosts || 0, 10) + parseInt(r.failed_hosts || 0, 10) + parseInt(r.skipped_hosts || 0, 10)) /
              parseInt(r.total_hosts, 10)) *
              100
          )
        : 0
  }));

  // Success rate: SUCCEEDED over every deployment that reached a terminal outcome (SUCCEEDED, FAILED, PARTIAL,
  // CANCELLED). PARTIAL and CANCELLED count as not successful and are returned separately so the UI can show them.
  // EXPIRED is left out: it says the deployment's lifetime ended, not how the deployment went.
  const finishedRes = await pool.query(
    `SELECT
       COUNT(*) FILTER (WHERE status = 'SUCCEEDED') as succeeded,
       COUNT(*) FILTER (WHERE status = 'FAILED') as failed,
       COUNT(*) FILTER (WHERE status = 'PARTIAL') as partial,
       COUNT(*) FILTER (WHERE status = 'CANCELLED') as cancelled
     FROM deployments`
  );
  const outcomes = {
    succeeded: parseInt(finishedRes.rows[0].succeeded || 0, 10),
    failed: parseInt(finishedRes.rows[0].failed || 0, 10),
    partial: parseInt(finishedRes.rows[0].partial || 0, 10),
    cancelled: parseInt(finishedRes.rows[0].cancelled || 0, 10),
  };
  const finished = outcomes.succeeded + outcomes.failed + outcomes.partial + outcomes.cancelled;
  const successRate = computeSuccessRate(outcomes);

  // Deployment activity over time (last 30 days), one row per UTC day; date is a plain 'YYYY-MM-DD' string.
  const activityRes = await pool.query(
    `SELECT
       to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD') as date,
       COUNT(*) as total,
       COUNT(*) FILTER (WHERE status = 'SUCCEEDED') as succeeded,
       COUNT(*) FILTER (WHERE status = 'FAILED') as failed,
       COUNT(*) FILTER (WHERE status = 'PARTIAL') as partial,
       COUNT(*) FILTER (WHERE status = 'CANCELLED') as cancelled,
       COUNT(*) FILTER (WHERE status IN ('QUEUED', 'RUNNING')) as running
     FROM deployments
     WHERE created_at >= NOW() - INTERVAL '30 days'
     GROUP BY 1
     ORDER BY 1 ASC`
  );
  const deploymentActivity = activityRes.rows.map((r) => ({
    date: String(r.date),
    total: parseInt(r.total, 10),
    succeeded: parseInt(r.succeeded || 0, 10),
    failed: parseInt(r.failed || 0, 10),
    partial: parseInt(r.partial || 0, 10),
    cancelled: parseInt(r.cancelled || 0, 10),
    running: parseInt(r.running || 0, 10)
  }));

  // === Additional stats ===

  // Total managed hosts
  const hostsRes = await pool.query(`SELECT COUNT(*)::int as total, COUNT(*) FILTER (WHERE enabled = true)::int as enabled FROM hosts`);
  const totalHosts = hostsRes.rows[0].total;
  const enabledHosts = hostsRes.rows[0].enabled;

  // IoT assets in use (disabled ones are not counted)
  const iotRes = await pool.query(`SELECT COUNT(*)::int as total FROM iot_assets WHERE enabled = true`);
  const totalIotAssets = iotRes.rows[0].total;

  // Total policy sets and versions
  const policyCountRes = await pool.query(`SELECT COUNT(*)::int as sets FROM policy_sets`);
  const totalPolicySets = policyCountRes.rows[0].sets;

  // Most deployed policy set (by number of successful deployments)
  const mostDeployedRes = await pool.query(
    `SELECT ps.name, COUNT(d.id)::int as deploy_count
     FROM deployments d
     JOIN policy_versions pv ON pv.id = d.policy_version_id
     JOIN policy_sets ps ON ps.id = pv.policy_set_id
     WHERE d.status = 'SUCCEEDED'
     GROUP BY ps.name
     ORDER BY deploy_count DESC
     LIMIT 1`
  );
  const mostDeployedPolicy = mostDeployedRes.rows[0] ? { name: mostDeployedRes.rows[0].name, deployCount: mostDeployedRes.rows[0].deploy_count } : null;

  // Last security audit
  const lastAuditRes = await pool.query(
    `SELECT metadata, timestamp FROM audit_events
     WHERE action = 'SECURITY_AUDIT_RUN'
     ORDER BY timestamp DESC LIMIT 1`
  );
  const lastSecurityAudit = lastAuditRes.rows[0] ? {
    timestamp: lastAuditRes.rows[0].timestamp,
    summary: typeof lastAuditRes.rows[0].metadata === 'string' ? JSON.parse(lastAuditRes.rows[0].metadata)?.summary : lastAuditRes.rows[0].metadata?.summary,
  } : null;

  // Pending approvals count
  const pendingApprovalsRes = await pool.query(
    `SELECT COUNT(*)::int as count FROM policy_versions WHERE status = 'PENDING_APPROVAL'`
  );
  const pendingApprovals = pendingApprovalsRes.rows[0].count;

  // Expiring deployments (within 7 days)
  const expiringRes = await pool.query(
    `SELECT COUNT(*)::int as count FROM deployments d
     WHERE d.expires_at > now() AND d.expires_at <= now() + interval '7 days' AND d.expired = false
     AND ${EXPIRING_SOON_SQL('d')}`
  );
  const expiringDeployments = expiringRes.rows[0].count;

  res.json({
    totalDeployments,
    runningDeployments,
    // Part of runningDeployments: not started yet, and those of them that wait for an approval.
    queuedDeployments,
    awaitingApprovalDeployments,
    successRate,
    // Counts behind successRate (finished = all four).
    deploymentOutcomes: { ...outcomes, finished },
    statusBreakdown,
    topDeployers,
    recentDeployments: recentRes.rows,
    currentDeployments,
    deploymentActivity,
    // New stats
    totalHosts,
    enabledHosts,
    totalIotAssets,
    totalPolicySets,
    mostDeployedPolicy,
    lastSecurityAudit,
    pendingApprovals,
    expiringDeployments,
  });
});



/** Percentage of SUCCEEDED among deployments with a terminal outcome (SUCCEEDED, FAILED, PARTIAL, CANCELLED); 0 when none. */
export function computeSuccessRate(o: { succeeded: number; failed: number; partial: number; cancelled: number }): number {
  const finished = o.succeeded + o.failed + o.partial + o.cancelled;
  return finished > 0 ? Math.round((o.succeeded / finished) * 100) : 0;
}
