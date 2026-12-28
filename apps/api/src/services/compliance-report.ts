import crypto from 'node:crypto';

import { pool } from '../db/pool.js';
import { env } from '../lib/env.js';
import { ALLOW_SELF_APPROVAL_KEY } from './approval-setting.js';
import { computeIotCoverage } from './iot-coverage.js';

/**
 * Compliance evidence reports (docs/compliance-reports.md).
 *
 * A report is a point-in-time snapshot of what Segmentra knows: inventory coverage, change control, deployments, drift,
 * access, credentials, audit trail, IoT, Kubernetes and Docker Swarm. The sections are mapped to controls of PCI DSS
 * v4.0, ISO/IEC 27001:2022, SOC 2 and the HIPAA Security Rule. The mapping is informational: it says which of
 * Segmentra's data supports a control and where attention is needed. It is not an audit opinion or a certification.
 */

export const REPORT_VERSION = 1;
export const FRAMEWORK_IDS = ['pci-dss-4', 'iso-27001-2022', 'soc2', 'hipaa'] as const;
export type FrameworkId = (typeof FRAMEWORK_IDS)[number];
const LIST_LIMIT = 500;

export type ReportParams = {
  frameworks: FrameworkId[];
  from: Date;
  to: Date;
  /** A managed host whose last successful deployment is older than this is "stale". */
  staleDays: number;
  /** A policy set without an approval for this long counts as not reviewed. */
  reviewDays: number;
  /** SSH credential secrets older than this are flagged for rotation. */
  credentialMaxAgeDays: number;
  /** Accounts without a login for this long are flagged. */
  inactiveUserDays: number;
  /** Also read every managed host over SSH and compare its live rules with the last deployment (slow). */
  liveDrift: boolean;
};

export const DEFAULT_PARAMS = { staleDays: 90, reviewDays: 180, credentialMaxAgeDays: 365, inactiveUserDays: 90 };

/**
 * ok / attention / info as before; not_assessed = the check behind the metric was not run for this report (e.g. the
 * live drift check); no_data = there is nothing to measure (e.g. no enabled hosts), so the metric is no evidence.
 */
type MetricStatus = 'ok' | 'attention' | 'info' | 'not_assessed' | 'no_data';
const UNASSESSED: MetricStatus[] = ['not_assessed', 'no_data'];
export type Metric = { id: string; label: string; value: number | string | null; status: MetricStatus; detail?: string };

const days = (ms: number) => Math.floor(ms / 86_400_000);
const pct = (n: number, d: number): number | null => (d === 0 ? null : Math.round((n / d) * 1000) / 10);

/**
 * Audit actions that record authentication and account/authorisation changes. PCI DSS 10.2.1 (and the matching
 * ISO/HIPAA controls) needs user access, failed access attempts and changes to authentication to be logged; the
 * report only states evidence when such events were recorded in the period.
 */
export const AUTH_EVENT_ACTIONS = [
  'LOGIN_SUCCESS', 'LOGIN_FAILED', 'LOGIN_RATE_LIMITED', 'LOGOUT', 'PASSWORD_CHANGE', 'BOOTSTRAP_ADMIN_CREATED',
  'LDAP_USER_PROVISIONED', 'LDAP_ROLES_SYNCED', 'LDAP_SETTINGS_UPDATE', 'AD_GROUP_ROLE_MAP_ADD', 'AD_GROUP_ROLE_MAP_DELETE',
  'EXECUTOR_SETTING_UPDATE', 'MANAGEMENT_VLAN_UPDATE',
] as const;

/** Administrative / credential events: these prefixes plus the exact actions below (names Segmentra really writes). */
export const PRIVILEGED_ACTION_PREFIX_RE = '^(USER_|SSH_CREDENTIAL_|K8S_CLUSTER_|INTEGRATION_|NOTIFICATION_|BACKUP_)';
export const PRIVILEGED_ACTIONS = [
  'PASSWORD_CHANGE', 'BOOTSTRAP_ADMIN_CREATED', 'LDAP_USER_PROVISIONED', 'LDAP_ROLES_SYNCED', 'LDAP_SETTINGS_UPDATE',
  'AD_GROUP_ROLE_MAP_ADD', 'AD_GROUP_ROLE_MAP_DELETE', 'EXECUTOR_SETTING_UPDATE', 'MANAGEMENT_VLAN_UPDATE',
  'MANAGEMENT_VLAN_SUBNET_CHANGE', 'APPROVAL_SETTING_UPDATE',
];
const cap = <T>(rows: T[]): { rows: T[]; truncated: boolean } => ({ rows: rows.slice(0, LIST_LIMIT), truncated: rows.length > LIST_LIMIT });

// ---- evidence collection ----------------------------------------------------------------------------------------

export async function collectEvidence(p: ReportParams, now = new Date()) {
  const q = async (sql: string, params: any[] = []) => (await pool.query(sql, params)).rows as any[];

  // Inventory and coverage
  const hosts = await q(`SELECT h.id, h.hostname, h.enabled, h.firewall_backend, h.swarm_cluster, h.docker_published_ports,
                                COALESCE((SELECT array_agg(t.name ORDER BY t.name) FROM host_tags ht JOIN tags t ON t.id = ht.tag_id WHERE ht.host_id = h.id), '{}') AS tags
                           FROM hosts h ORDER BY h.hostname`);
  const last = await q(
    `SELECT DISTINCT ON (dh.host_id) dh.host_id, COALESCE(dh.finished_at, d.finished_at, d.created_at) AS at, dh.expiry_status,
            pv.version_number, ps.name AS policy_set
       FROM deployment_hosts dh
       JOIN deployments d ON d.id = dh.deployment_id
       JOIN policy_versions pv ON pv.id = d.policy_version_id
       JOIN policy_sets ps ON ps.id = pv.policy_set_id
      WHERE dh.status = 'SUCCEEDED'
      ORDER BY dh.host_id, COALESCE(dh.finished_at, d.finished_at, d.created_at) DESC`
  );
  const lastBy = new Map(last.map((r) => [r.host_id, r]));
  const enabled = hosts.filter((h) => h.enabled);
  const hostRows = enabled.map((h) => {
    const l = lastBy.get(h.id);
    const removed = l?.expiry_status === 'REMOVED';
    const ageDays = l ? days(now.getTime() - new Date(l.at).getTime()) : null;
    const state = !l ? 'unmanaged' : removed ? 'unmanaged' : ageDays! > p.staleDays ? 'stale' : 'managed';
    return {
      hostname: h.hostname, backend: h.firewall_backend, tags: h.tags, state,
      reason: !l ? 'no successful deployment' : removed ? 'policy removed by the expiry action' : null,
      lastDeployedAt: l?.at ?? null, ageDays, policySet: l?.policy_set ?? null, policyVersion: l?.version_number ?? null,
    };
  });
  const managed = hostRows.filter((h) => h.state === 'managed' || h.state === 'stale');
  const unmanaged = hostRows.filter((h) => h.state === 'unmanaged');
  const stale = hostRows.filter((h) => h.state === 'stale');
  const byBackend: Record<string, number> = {};
  for (const h of enabled) byBackend[h.firewall_backend] = (byBackend[h.firewall_backend] ?? 0) + 1;

  // Policy sets and review
  const sets = await q(
    `SELECT ps.id, ps.name, ps.scope_type,
            (SELECT max(pv.approved_at) FROM policy_versions pv WHERE pv.policy_set_id = ps.id AND pv.approved_at IS NOT NULL) AS last_approved_at,
            (SELECT count(*)::int FROM policy_versions pv WHERE pv.policy_set_id = ps.id AND pv.status IN ('APPROVED','DEPLOYED')) AS approved_versions
       FROM policy_sets ps ORDER BY ps.name`
  );
  const notReviewed = sets
    .map((s) => ({ name: s.name, scope: s.scope_type, lastApprovedAt: s.last_approved_at, ageDays: s.last_approved_at ? days(now.getTime() - new Date(s.last_approved_at).getTime()) : null }))
    .filter((s) => s.ageDays === null || s.ageDays > p.reviewDays);
  const versionsByStatus = Object.fromEntries((await q(`SELECT status, count(*)::int AS n FROM policy_versions GROUP BY status`)).map((r) => [r.status, r.n]));

  // Change control in the period
  const changes = await q(
    `SELECT ps.name AS policy_set, pv.version_number, pv.status, pv.is_high_risk, pv.submitted_at, pv.approved_at, pv.rejected_at,
            su.username AS submitted_by, au.username AS approved_by, cu.username AS created_by,
            (pv.approved_by IS NOT NULL AND (pv.approved_by = pv.submitted_by OR pv.approved_by = pv.created_by
               OR EXISTS (SELECT 1 FROM policy_version_editors e WHERE e.policy_version_id = pv.id AND e.user_id = pv.approved_by))) AS self_approved
       FROM policy_versions pv
       JOIN policy_sets ps ON ps.id = pv.policy_set_id
       LEFT JOIN users su ON su.id = pv.submitted_by
       LEFT JOIN users au ON au.id = pv.approved_by
       LEFT JOIN users cu ON cu.id = pv.created_by
      WHERE (pv.submitted_at >= $1 AND pv.submitted_at <= $2) OR (pv.approved_at >= $1 AND pv.approved_at <= $2) OR (pv.rejected_at >= $1 AND pv.rejected_at <= $2)
      ORDER BY COALESCE(pv.approved_at, pv.submitted_at) DESC`,
    [p.from, p.to]
  );
  const approvedInPeriod = changes.filter((c) => c.approved_at && new Date(c.approved_at) >= p.from && new Date(c.approved_at) <= p.to);
  const latencies = approvedInPeriod.filter((c) => c.submitted_at).map((c) => (new Date(c.approved_at).getTime() - new Date(c.submitted_at).getTime()) / 3_600_000);
  const pendingNow = await q(`SELECT ps.name AS policy_set, pv.version_number, pv.submitted_at FROM policy_versions pv JOIN policy_sets ps ON ps.id = pv.policy_set_id WHERE pv.status = 'PENDING_APPROVAL' ORDER BY pv.submitted_at`);
  const pendingOld = pendingNow.filter((r) => r.submitted_at && days(now.getTime() - new Date(r.submitted_at).getTime()) >= 7);

  // Deployments in the period
  const deps = await q(
    `SELECT d.id, d.status, d.created_at, d.finished_at, d.requires_approval, d.approved_at, ps.name AS policy_set, pv.version_number, u.username AS created_by,
            (SELECT count(*)::int FROM deployment_hosts dh WHERE dh.deployment_id = d.id AND dh.status = 'FAILED') AS failed_hosts,
            (SELECT count(*)::int FROM deployment_hosts dh WHERE dh.deployment_id = d.id AND dh.rollback_performed) AS rollbacks
       FROM deployments d JOIN policy_versions pv ON pv.id = d.policy_version_id JOIN policy_sets ps ON ps.id = pv.policy_set_id LEFT JOIN users u ON u.id = d.created_by
      WHERE d.created_at >= $1 AND d.created_at <= $2 ORDER BY d.created_at DESC`,
    [p.from, p.to]
  );
  const depByStatus: Record<string, number> = {};
  for (const d of deps) depByStatus[d.status] = (depByStatus[d.status] ?? 0) + 1;
  const depFailures = deps.filter((d) => d.status !== 'SUCCEEDED' && ['FAILED', 'PARTIAL'].includes(d.status) || d.failed_hosts > 0);

  // Security audit (latest scan)
  const scan = (await q(`SELECT summary, created_at FROM security_audit_results ORDER BY created_at DESC LIMIT 1`))[0];
  const scanSummary = scan ? (typeof scan.summary === 'string' ? JSON.parse(scan.summary) : scan.summary) : null;

  // Audit trail
  const auditTotals = (await q(`SELECT count(*)::int AS events, count(DISTINCT actor_user_id)::int AS actors, min(timestamp) AS first_at, max(timestamp) AS last_at FROM audit_events WHERE timestamp >= $1 AND timestamp <= $2`, [p.from, p.to]))[0];
  const auditByAction = await q(`SELECT action, count(*)::int AS n FROM audit_events WHERE timestamp >= $1 AND timestamp <= $2 GROUP BY action ORDER BY n DESC, action LIMIT 60`, [p.from, p.to]);
  const privileged = (await q(
    `SELECT count(*)::int AS n FROM audit_events WHERE timestamp >= $1 AND timestamp <= $2 AND (action ~ $3 OR action = ANY($4::text[]))`,
    [p.from, p.to, PRIVILEGED_ACTION_PREFIX_RE, PRIVILEGED_ACTIONS]))[0].n;
  const authEvents = await q(
    `SELECT action, count(*)::int AS n FROM audit_events WHERE timestamp >= $1 AND timestamp <= $2 AND action = ANY($3::text[]) GROUP BY action ORDER BY action`,
    [p.from, p.to, [...AUTH_EVENT_ACTIONS]]);
  const authByAction: Record<string, number> = Object.fromEntries(authEvents.map((r) => [r.action, r.n]));
  const authTotal = authEvents.reduce((n, r) => n + r.n, 0);

  // Separation of duties (services/approval-setting.ts): whether authors may approve their own changes now, how many
  // approvals in the period were recorded as self-approved, and how often the setting was changed in the period.
  const selfApprovalSetting = (await q(`SELECT value FROM system_settings WHERE key = $1`, [ALLOW_SELF_APPROVAL_KEY]))[0]?.value === 'true';
  const selfApprovalCounts = (await q(
    `SELECT count(*) FILTER (WHERE action IN ('POLICY_APPROVE', 'DEPLOYMENT_APPROVED') AND metadata->>'selfApproved' = 'true')::int AS self_approved,
            count(*) FILTER (WHERE action = 'APPROVAL_SETTING_UPDATE')::int AS setting_changes
       FROM audit_events
      WHERE timestamp >= $1 AND timestamp <= $2 AND action IN ('POLICY_APPROVE', 'DEPLOYMENT_APPROVED', 'APPROVAL_SETTING_UPDATE')`,
    [p.from, p.to]))[0] ?? { self_approved: 0, setting_changes: 0 };

  // Access
  const users = await q(
    `SELECT u.username, u.is_active, u.last_login_at, u.created_at, COALESCE((SELECT array_agg(r.name ORDER BY r.name) FROM user_roles ur JOIN roles r ON r.id = ur.role_id WHERE ur.user_id = u.id), '{}') AS roles
       FROM users u ORDER BY u.username`
  );
  const activeUsers = users.filter((u) => u.is_active);
  const inactiveUsers = activeUsers.filter((u) => {
    const ref = u.last_login_at ?? u.created_at;
    return days(now.getTime() - new Date(ref).getTime()) > p.inactiveUserDays;
  }).map((u) => ({ username: u.username, roles: u.roles, lastLoginAt: u.last_login_at, ageDays: days(now.getTime() - new Date(u.last_login_at ?? u.created_at).getTime()), neverLoggedIn: !u.last_login_at }));
  const roleCounts: Record<string, number> = {};
  for (const u of activeUsers) for (const r of u.roles) roleCounts[r] = (roleCounts[r] ?? 0) + 1;
  const ldap = (await q(`SELECT enabled FROM ldap_settings ORDER BY created_at DESC LIMIT 1`))[0];

  // Credentials
  const creds = await q(
    `SELECT c.name, c.auth_method, c.scope_type, c.created_at,
            GREATEST(c.created_at, COALESCE((SELECT max(COALESCE(s.rotated_at, s.created_at)) FROM secret_store s WHERE s.id IN (c.private_key_secret_id, c.password_secret_id)), c.created_at)) AS secret_at
       FROM ssh_credentials c ORDER BY c.name`
  );
  const credRows = creds.map((c) => ({ name: c.name, auth: c.auth_method, scope: c.scope_type, secretAt: c.secret_at, ageDays: days(now.getTime() - new Date(c.secret_at).getTime()) }));
  const oldCreds = credRows.filter((c) => c.ageDays > p.credentialMaxAgeDays);

  // IoT
  const assets = await q(
    `SELECT a.name, a.asset_type, a.criticality, a.zone, a.ip_address, a.enabled,
            (SELECT count(*)::int FROM iot_asset_gateways g WHERE g.asset_id = a.id) AS gateways
       FROM iot_assets a ORDER BY (a.criticality = 'critical') DESC, a.name`
  );
  const enabledAssets = assets.filter((a) => a.enabled);
  const unprotectedAssets = enabledAssets.filter((a) => a.gateways === 0);
  const gwCount = (await q(`SELECT count(DISTINCT ht.host_id)::int AS n FROM host_tags ht JOIN tags t ON t.id = ht.tag_id WHERE t.name = 'iot-gateway'`))[0].n;
  const assetsByCrit: Record<string, number> = {};
  for (const a of enabledAssets) assetsByCrit[a.criticality] = (assetsByCrit[a.criticality] ?? 0) + 1;

  const cov = await computeIotCoverage();
  const covRows = cov.assets.map((a) => ({
    name: a.name, type: a.assetType, criticality: a.criticality, zone: a.zone, ip: a.ip, state: a.state,
    gateways: a.gateways.map((g) => g.hostname).join(';'), cleartext: a.cleartextAllowed.join('; '),
  }));

  // Kubernetes
  // TLS is unverified when the admin switched it off OR the stored kubeconfig disables it itself (the same
  // effective value routes/kubernetes.ts uses for every connection).
  const clusters = await q(
    `SELECT name, cni, (credentials_secret_id IS NOT NULL) AS has_credentials,
            (COALESCE(tls_skip_verify, false) OR COALESCE(kubeconfig_tls_skip_verify, false)) AS effective_tls_skip_verify, enabled
       FROM k8s_clusters ORDER BY name`
  );
  // One record per (cluster, namespace, name): the APPLIED one when there is one (it owns the live object,
  // and its live_state is what k8s_drift reports), otherwise the newest. A manifest that was only
  // generated after the applied one must not hide it.
  const k8sPolicies = await q(
    `SELECT DISTINCT ON (cluster_id, namespace, policy_name) status, live_state FROM k8s_network_policies
      WHERE status <> 'SUPERSEDED'
      ORDER BY cluster_id, namespace, policy_name, (status = 'APPLIED') DESC, created_at DESC, id DESC`
  );
  const k8sByStatus: Record<string, number> = {};
  for (const r of k8sPolicies) k8sByStatus[r.status] = (k8sByStatus[r.status] ?? 0) + 1;

  // Docker / Swarm
  const swarmHosts = enabled.filter((h) => h.swarm_cluster);
  const swarmByCluster: Record<string, number> = {};
  for (const h of swarmHosts) swarmByCluster[h.swarm_cluster] = (swarmByCluster[h.swarm_cluster] ?? 0) + 1;

  // Optional live drift
  let drift: any = null;
  if (p.liveDrift) {
    const { runLiveDrift } = await import('./compliance-drift.js');
    drift = await runLiveDrift(enabled.filter((h) => lastBy.has(h.id)).map((h) => h.id));
  }

  return {
    inventory: { hostsTotal: hosts.length, hostsEnabled: enabled.length, managed: managed.length, unmanaged: unmanaged.length, stale: stale.length, byBackend, hosts: cap(hostRows),
      // Lists of their own: the first 500 hosts by name may hold none of them.
      unmanagedHosts: cap(hostRows.filter((h) => h.state === 'unmanaged')), staleHosts: cap(hostRows.filter((h) => h.state === 'stale')) },
    policy: { policySets: sets.length, withApproved: sets.filter((s) => s.approved_versions > 0).length, versionsByStatus, notReviewed: cap(notReviewed), notReviewedCount: notReviewed.length, reviewDays: p.reviewDays },
    changes: {
      versionsTouched: changes.length, approvedInPeriod: approvedInPeriod.length,
      rejectedInPeriod: changes.filter((c) => c.rejected_at && new Date(c.rejected_at) >= p.from && new Date(c.rejected_at) <= p.to).length,
      highRiskApproved: approvedInPeriod.filter((c) => c.is_high_risk).length,
      selfApproved: changes.filter((c) => c.self_approved).length,
      avgApprovalHours: latencies.length ? Math.round((latencies.reduce((a, b) => a + b, 0) / latencies.length) * 10) / 10 : null,
      pendingNow: pendingNow.length, pendingOlderThan7d: pendingOld.length,
      rows: cap(changes.map((c) => ({ policySet: c.policy_set, version: c.version_number, status: c.status, highRisk: c.is_high_risk, createdBy: c.created_by, submittedBy: c.submitted_by, approvedBy: c.approved_by, submittedAt: c.submitted_at, approvedAt: c.approved_at, selfApproved: c.self_approved }))),
    },
    deployments: {
      total: deps.length, byStatus: depByStatus,
      withFailedHosts: deps.filter((d) => d.failed_hosts > 0).length, rollbacks: deps.reduce((n, d) => n + d.rollbacks, 0),
      requiringApproval: deps.filter((d) => d.requires_approval).length,
      failures: cap(depFailures.map((d) => ({ id: d.id, at: d.created_at, policySet: d.policy_set, version: d.version_number, status: d.status, failedHosts: d.failed_hosts, rollbacks: d.rollbacks, by: d.created_by }))),
    },
    selfApproval: { allowed: selfApprovalSetting, approvalsInPeriod: selfApprovalCounts.self_approved ?? 0, settingChangesInPeriod: selfApprovalCounts.setting_changes ?? 0 },
    posture: { lastScanAt: scan?.created_at ?? null, scanAgeDays: scan ? days(now.getTime() - new Date(scan.created_at).getTime()) : null, summary: scanSummary },
    audit: { events: auditTotals.events, actors: auditTotals.actors, firstAt: auditTotals.first_at, lastAt: auditTotals.last_at, privilegedEvents: privileged, authEvents: authTotal, authByAction, byAction: auditByAction.map((r) => ({ action: r.action, count: r.n })) },
    access: { users: users.length, active: activeUsers.length, roleCounts, admins: roleCounts['admin'] ?? 0, ldapEnabled: !!ldap?.enabled, inactiveDays: p.inactiveUserDays, inactive: cap(inactiveUsers), inactiveCount: inactiveUsers.length },
    credentials: { ssh: credRows.length, maxAgeDays: p.credentialMaxAgeDays, older: cap(oldCreds), olderCount: oldCreds.length, all: cap(credRows) },
    iot: { assets: enabledAssets.length, gateways: gwCount, byCriticality: assetsByCrit, coverage: { summary: cov.summary, zones: cov.zones }, coverageRows: cap(covRows), notProtectedRows: cap(covRows.filter((a) => a.state !== 'PROTECTED')), cleartextRows: cap(covRows.filter((a) => a.cleartext)),
      unprotectedCount: unprotectedAssets.length, unprotected: cap(unprotectedAssets.map((a) => ({ name: a.name, type: a.asset_type, criticality: a.criticality, zone: a.zone, ip: a.ip_address }))), all: cap(assets.map((a) => ({ name: a.name, type: a.asset_type, criticality: a.criticality, zone: a.zone, ip: a.ip_address, enabled: a.enabled, gateways: a.gateways }))) },
    kubernetes: { clusters: clusters.length, withCredentials: clusters.filter((c) => c.has_credentials).length, tlsNotVerified: clusters.filter((c) => c.effective_tls_skip_verify).length, cniUnknown: clusters.filter((c) => c.cni === 'unknown').length, policiesByStatus: k8sByStatus, driftedPolicies: k8sPolicies.filter((r) => r.status === 'APPLIED' && ['DRIFTED', 'MISSING'].includes(r.live_state)).length },
    swarm: { nodes: swarmHosts.length, clusters: swarmByCluster, withPublishedPortEnforcement: swarmHosts.filter((h) => h.docker_published_ports).length },
    drift,
  };
}

type Evidence = Awaited<ReturnType<typeof collectEvidence>>;

/** Detail sentence of the self_approval metric (counts only, no names; exported for tests). */
export function selfApprovalDetail(sa: { allowed: boolean; approvalsInPeriod: number; settingChangesInPeriod: number }): string {
  const n = sa.approvalsInPeriod;
  const approvals = `${n === 0 ? 'no' : n} self-approved ${n === 1 ? 'approval' : 'approvals'} in the period`;
  const changes = sa.settingChangesInPeriod > 0 ? `; the setting was changed ${sa.settingChangesInPeriod} ${sa.settingChangesInPeriod === 1 ? 'time' : 'times'} in the period` : '';
  return sa.allowed
    ? `Users may approve their own changes (setting on); ${approvals}${changes}`
    : n === 0
      ? `Separation of duties is enforced; no self-approved changes in the period${changes}`
      : `Separation of duties is enforced now (setting off); ${approvals}${changes}`;
}

// ---- metrics ----------------------------------------------------------------------------------------------------

export function buildMetrics(e: Evidence, p: ReportParams): Record<string, Metric> {
  const m: Record<string, Metric> = {};
  const add = (id: string, label: string, value: number | string | null, status: MetricStatus, detail?: string) => { m[id] = { id, label, value, status, detail }; };
  const covered = e.inventory.managed;
  const noHosts = e.inventory.hostsEnabled === 0;
  add('coverage', 'Enabled hosts under a deployed Segmentra policy (%)', pct(covered, e.inventory.hostsEnabled),
    noHosts ? 'no_data' : e.inventory.unmanaged === 0 ? 'ok' : 'attention',
    noHosts ? 'no enabled hosts in the inventory: coverage cannot be measured' : `${covered} of ${e.inventory.hostsEnabled} enabled hosts (${e.inventory.unmanaged} without a successful deployment)`);
  add('stale_hosts', `Hosts not deployed for more than ${p.staleDays} days`, covered === 0 ? null : e.inventory.stale,
    covered === 0 ? 'no_data' : e.inventory.stale === 0 ? 'ok' : 'attention', covered === 0 ? 'no host has a deployed policy' : undefined);
  add('policy_sets_reviewed', `Policy sets approved within ${p.reviewDays} days`, e.policy.policySets - e.policy.notReviewedCount,
    e.policy.policySets === 0 ? 'no_data' : e.policy.notReviewedCount === 0 ? 'ok' : 'attention',
    e.policy.policySets === 0 ? 'no policy sets defined' : `${e.policy.notReviewedCount} of ${e.policy.policySets} policy sets have no approval in that time`);
  add('changes_approved', 'Policy versions approved in the period', e.changes.approvedInPeriod, 'info');
  add('self_approvals', 'Versions approved by someone who edited or submitted them', e.changes.selfApproved, e.changes.selfApproved === 0 ? 'ok' : 'attention',
    e.selfApproval?.allowed ? 'allowed by the self-approval setting; see the measurement on separation of duties' : 'Segmentra refuses these while the self-approval setting is off; any number above zero needs explaining');
  // Evidence without this part (older callers) is read as "setting off, nothing recorded".
  const sa = e.selfApproval ?? { allowed: false, approvalsInPeriod: 0, settingChangesInPeriod: 0 };
  add('self_approval', 'Separation of duties: self-approved policy versions and deployments in the period', sa.approvalsInPeriod, !sa.allowed && sa.approvalsInPeriod === 0 ? 'ok' : 'attention', selfApprovalDetail(sa));
  add('pending_old', 'Approvals waiting more than 7 days', e.changes.pendingOlderThan7d, e.changes.pendingOlderThan7d === 0 ? 'ok' : 'attention');
  add('high_risk_approved', 'High-risk versions approved in the period', e.changes.highRiskApproved, 'info');
  add('deployments_failed', 'Deployments with failed hosts in the period', e.deployments.withFailedHosts, e.deployments.withFailedHosts === 0 ? 'ok' : 'attention', `${e.deployments.total} deployments, ${e.deployments.rollbacks} automatic rollbacks`);
  add('security_scan_age', 'Days since the last security audit scan', e.posture.scanAgeDays, e.posture.scanAgeDays === null ? 'attention' : e.posture.scanAgeDays <= 30 ? 'ok' : 'attention',
    e.posture.summary ? `latest findings: ${e.posture.summary.critical ?? 0} critical, ${e.posture.summary.high ?? 0} high, ${e.posture.summary.medium ?? 0} medium` : 'no scan recorded');
  add('security_critical', 'Critical or high findings in the latest scan', e.posture.summary ? (e.posture.summary.critical ?? 0) + (e.posture.summary.high ?? 0) : null, !e.posture.summary ? 'attention' : (e.posture.summary.critical ?? 0) + (e.posture.summary.high ?? 0) === 0 ? 'ok' : 'attention');
  add('audit_events', 'Audit events recorded in the period', e.audit.events, e.audit.events > 0 ? 'ok' : 'attention', `${e.audit.actors} distinct users; ${e.audit.privilegedEvents} administrative or credential events`);
  const auth = e.audit.authByAction ?? {};
  add('auth_events', 'Authentication and account events recorded in the period (logins, failed logins, password and directory changes)', e.audit.authEvents ?? 0,
    (e.audit.authEvents ?? 0) > 0 ? 'ok' : 'attention',
    (e.audit.authEvents ?? 0) > 0
      ? Object.entries(auth).map(([a, n]) => `${a}: ${n}`).join(', ')
      : 'no authentication events in the period (versions before audit round 6 did not record logins)');
  add('active_users', 'Active user accounts', e.access.active, 'info', Object.entries(e.access.roleCounts).map(([r, n]) => `${r}: ${n}`).join(', '));
  add('admins', 'Active administrator accounts', e.access.admins, e.access.admins <= 5 ? 'ok' : 'attention');
  add('inactive_users', `Active accounts without login for more than ${p.inactiveUserDays} days`, e.access.inactiveCount, e.access.inactiveCount === 0 ? 'ok' : 'attention');
  add('old_credentials', `SSH credentials not rotated for more than ${p.credentialMaxAgeDays} days`, e.credentials.olderCount, e.credentials.olderCount === 0 ? 'ok' : 'attention', `${e.credentials.ssh} SSH credentials`);
  add('iot_unprotected', 'Enabled IoT/OT assets without a protecting gateway', e.iot.unprotectedCount, e.iot.assets === 0 ? 'info' : e.iot.unprotectedCount === 0 ? 'ok' : 'attention', `${e.iot.assets} assets, ${e.iot.gateways} gateways`);
  const protectedAssets = e.iot.coverage.summary.PROTECTED;
  add('iot_coverage', 'Enabled IoT/OT assets protected by a deployed gateway (%)', pct(protectedAssets, e.iot.assets), e.iot.assets === 0 ? 'no_data' : protectedAssets === e.iot.assets ? 'ok' : 'attention',
    e.iot.assets === 0 ? 'no IoT/OT assets registered' : `${protectedAssets} of ${e.iot.assets} protected; ${e.iot.coverage.summary.PENDING_DEPLOY} deploy pending, ${e.iot.coverage.summary.GATEWAY_NOT_DEPLOYED} gateway not deployed, ${e.iot.coverage.summary.NO_IP} without IP, ${e.iot.coverage.summary.NO_GATEWAY} without gateway`);
  const cleartextAssets = e.iot.coverageRows.rows.filter((r: any) => r.cleartext).length;
  add('iot_cleartext', 'IoT/OT assets that allow a cleartext protocol (Modbus, DNP3, MQTT, ...)', cleartextAssets, 'info', 'cleartext protocols have no encryption or authentication by design: restrict who can reach them');
  add('k8s_tls', 'Kubernetes clusters with TLS verification disabled', e.kubernetes.tlsNotVerified, e.kubernetes.tlsNotVerified === 0 ? 'ok' : 'attention', `${e.kubernetes.clusters} clusters`);
  add('k8s_drift', 'Kubernetes policies that drifted from Segmentra\'s manifest or are missing in the cluster (last check)', e.kubernetes.driftedPolicies, e.kubernetes.driftedPolicies === 0 ? 'ok' : 'attention');
  add('swarm_nodes', 'Docker Swarm nodes managed', e.swarm.nodes, 'info', e.swarm.nodes ? `${e.swarm.withPublishedPortEnforcement} with published-port enforcement` : undefined);
  if (e.drift && !(e.drift.checked > 0)) {
    add('drift', 'Hosts whose live rules differ from the last deployment', null, 'no_data', 'the live drift check ran but no host with a deployed policy was checked');
  } else if (e.drift) {
    const c = e.drift.counts;
    add('drift', 'Hosts whose live rules differ from the last deployment', c.drifted ?? 0,
      (c.drifted ?? 0) === 0 && (c.error ?? 0) === 0 && (c.unknown ?? 0) === 0 ? 'ok' : 'attention',
      `checked ${e.drift.checked} hosts over SSH: ${c.compliant ?? 0} match, ${c.drifted ?? 0} drifted, ${c.unknown ?? 0} unknown, ${c.error ?? 0} unreachable`);
  } else {
    add('drift', 'Live drift check', null, 'not_assessed', 'not run for this report (enable the live drift check to read every host over SSH)');
  }
  return m;
}

// ---- frameworks ---------------------------------------------------------------------------------------------------

/**
 * requires: metrics without which the control cannot be evidenced (a not_assessed / no_data value there makes the
 * control not_assessed / no_data, never "evidence"). partialUnless: the control is only partly evidenced
 * ("partial", with partialGap as the reason) unless that metric is ok.
 */
type ControlDef = { id: string; title: string; note: string; metrics: string[]; gap?: string; requires?: string[]; partialUnless?: string; partialGap?: string };

const AUTH_LOGGING_GAP = 'No authentication events (logins, failed logins, logouts, password and directory changes) were recorded in the period, '
  + 'so the audit trail only evidences administrative changes. Segmentra records them from audit round 6 on; earlier periods are not covered.';
type FrameworkDef = { id: FrameworkId; name: string; version: string; controls: ControlDef[] };

export const FRAMEWORKS: FrameworkDef[] = [
  {
    id: 'pci-dss-4', name: 'PCI DSS', version: 'v4.0',
    controls: [
      { id: '1.2.1', title: 'Configuration standards for network security controls are defined and maintained', note: 'Approved, versioned policy sets deployed to the hosts', metrics: ['coverage', 'policy_sets_reviewed'], requires: ['coverage', 'policy_sets_reviewed'] },
      { id: '1.2.2', title: 'Changes to network connections and security control configurations are approved and managed', note: 'Approval workflow with separation of duties; deployments and rollbacks recorded', metrics: ['changes_approved', 'self_approvals', 'self_approval', 'pending_old', 'high_risk_approved'] },
      { id: '1.2.7', title: 'Network security control configurations are reviewed at least once every six months', note: 'Policy sets without a recent approval are listed', metrics: ['policy_sets_reviewed'] },
      { id: '1.3.1', title: 'Inbound traffic to the cardholder data environment is restricted', note: 'Segmentra policies recorded as deployed to the managed hosts; whether they are in force is only verified by the live drift check', metrics: ['coverage', 'stale_hosts', 'drift'], requires: ['coverage', 'drift'] },
      { id: '1.3.2', title: 'Outbound traffic from the cardholder data environment is restricted', note: '', metrics: [], gap: 'Segmentra enforces inbound default-deny. Outbound traffic is allowed unless explicit OUT rules exist, and there is no outbound default-deny.' },
      { id: '6.5.1', title: 'Changes to system components follow change-control procedures', note: 'Same evidence as 1.2.2', metrics: ['changes_approved', 'self_approvals', 'self_approval', 'deployments_failed'] },
      { id: '8.2.6', title: 'Inactive user accounts are removed or disabled', note: 'Accounts without a recent login are listed', metrics: ['inactive_users'] },
      { id: '10.2.1', title: 'Audit logs capture user access and administrative actions', note: 'Audit trail of logins, failed logins, changes, approvals, deployments and credential changes', metrics: ['audit_events', 'auth_events'], partialUnless: 'auth_events', partialGap: AUTH_LOGGING_GAP },
    ],
  },
  {
    id: 'iso-27001-2022', name: 'ISO/IEC 27001', version: '2022 (Annex A)',
    controls: [
      { id: 'A.8.20', title: 'Networks security', note: 'Host firewall policies deployed and verified (live drift check)', metrics: ['coverage', 'stale_hosts', 'drift'], requires: ['coverage', 'drift'] },
      { id: 'A.8.22', title: 'Segregation of networks', note: 'Policies scoped by tag or VLAN; IoT/OT assets behind gateways; Kubernetes NetworkPolicies', metrics: ['coverage', 'iot_unprotected', 'iot_coverage', 'k8s_drift'], requires: ['coverage'] },
      { id: 'A.8.9', title: 'Configuration management', note: 'Versioned configuration, drift detection, staleness', metrics: ['stale_hosts', 'drift', 'k8s_drift'], requires: ['stale_hosts', 'drift'] },
      { id: 'A.8.32', title: 'Change management', note: 'Approvals, separation of duties, deployment outcomes', metrics: ['changes_approved', 'self_approvals', 'self_approval', 'pending_old', 'deployments_failed'] },
      { id: 'A.5.3', title: 'Segregation of duties', note: 'Whether the author of a change may approve it (a setting, off by default) and how often that happened', metrics: ['self_approvals', 'self_approval'] },
      { id: 'A.8.2', title: 'Privileged access rights', note: 'Administrator accounts and credential rotation', metrics: ['admins', 'old_credentials', 'inactive_users'] },
      { id: 'A.8.15', title: 'Logging', note: 'Audit trail of user access and administrative actions', metrics: ['audit_events', 'auth_events'], partialUnless: 'auth_events', partialGap: AUTH_LOGGING_GAP },
      { id: 'A.8.16', title: 'Monitoring activities', note: '', metrics: [], gap: 'Segmentra records changes, not network traffic. Continuous monitoring of allowed and blocked connections is not provided (firewall learning runs on demand only).' },
    ],
  },
  {
    id: 'soc2', name: 'SOC 2', version: 'Trust Services Criteria (2017, rev. 2022)',
    controls: [
      { id: 'CC6.1', title: 'Logical access security measures protect information assets', note: 'Role-based access, account hygiene, credential rotation', metrics: ['active_users', 'admins', 'inactive_users', 'old_credentials'] },
      { id: 'CC6.3', title: 'Access is granted, modified and removed using role-based, least-privilege principles', note: 'Roles viewer, operator, approver, admin; inactive accounts listed', metrics: ['active_users', 'inactive_users'] },
      { id: 'CC6.6', title: 'Boundary protection against threats from outside the system', note: 'Host firewall policies deployed by Segmentra; IoT and Kubernetes segmentation', metrics: ['coverage', 'iot_unprotected', 'iot_coverage', 'iot_cleartext', 'k8s_tls'], requires: ['coverage'] },
      { id: 'CC7.2', title: 'Components are monitored for anomalies and security events', note: 'Security audit scans of the policy set and drift detection (not traffic monitoring)', metrics: ['security_scan_age', 'security_critical', 'drift'] },
      { id: 'CC8.1', title: 'Changes are authorised, designed, tested, approved and implemented', note: 'Approval workflow, impact analysis, canary deployments, rollbacks', metrics: ['changes_approved', 'self_approvals', 'self_approval', 'high_risk_approved', 'deployments_failed'] },
    ],
  },
  {
    id: 'hipaa', name: 'HIPAA Security Rule', version: '45 CFR 164.3xx',
    controls: [
      { id: '164.312(a)(1)', title: 'Access control: technical policies for access to systems holding ePHI', note: 'Role-based access to the firewall management and host firewall policies', metrics: ['coverage', 'active_users', 'inactive_users'], requires: ['coverage'] },
      { id: '164.312(b)', title: 'Audit controls: record and examine activity in systems', note: 'Audit trail with actor, time, source address and details, including logins', metrics: ['audit_events', 'auth_events'], partialUnless: 'auth_events', partialGap: AUTH_LOGGING_GAP },
      { id: '164.312(c)(1)', title: 'Integrity: protect information from improper alteration', note: 'Configuration integrity of the firewall rules (drift detection)', metrics: ['drift', 'stale_hosts'], requires: ['drift'] },
      { id: '164.308(a)(1)(ii)(D)', title: 'Information system activity review', note: 'Security audit scans and audit events (including logins) can be reviewed', metrics: ['security_scan_age', 'audit_events', 'auth_events'], partialUnless: 'auth_events', partialGap: AUTH_LOGGING_GAP },
      { id: '164.308(a)(4)', title: 'Information access management', note: 'Roles, approvals, separation of duties', metrics: ['active_users', 'self_approvals', 'self_approval', 'inactive_users'] },
      { id: '164.312(e)(1)', title: 'Transmission security', note: '', metrics: [], gap: 'Segmentra restricts who can connect, it does not encrypt or inspect traffic. Transmission security needs other controls.' },
    ],
  },
];

export type ControlStatus = 'evidence' | 'attention' | 'gap' | 'partial' | 'not_assessed' | 'no_data';
export type ControlResult = { id: string; title: string; status: ControlStatus; note: string; metrics: Metric[]; gap?: string };

/**
 * Control status, in this order: gap (Segmentra has no evidence); attention (a metric needs attention);
 * not_assessed / no_data (a required metric, or every metric, was not assessed / had nothing to measure);
 * partial (the partialUnless metric is not ok; the reason goes into `gap`); otherwise evidence.
 */
export function evaluateFramework(def: FrameworkDef, metrics: Record<string, Metric>) {
  const controls: ControlResult[] = def.controls.map((c) => {
    if (c.gap) return { id: c.id, title: c.title, status: 'gap', note: c.note, metrics: [], gap: c.gap };
    const ms = c.metrics.map((id) => metrics[id]).filter(Boolean);
    const base = { id: c.id, title: c.title, note: c.note, metrics: ms };
    if (ms.some((x) => x.status === 'attention' && x.id !== c.partialUnless)) return { ...base, status: 'attention' };
    const unassessed = [...(c.requires ?? []).map((id) => metrics[id]).filter(Boolean), ...(ms.every((x) => UNASSESSED.includes(x.status)) ? ms : [])]
      .filter((x) => UNASSESSED.includes(x.status));
    if (unassessed.length > 0) {
      const status: ControlStatus = unassessed.some((x) => x.status === 'not_assessed') ? 'not_assessed' : 'no_data';
      return { ...base, status, gap: `Not assessed: ${unassessed.map((x) => `${x.label} (${x.detail ?? x.status})`).join('; ')}` };
    }
    if (c.partialUnless && metrics[c.partialUnless]?.status !== 'ok') return { ...base, status: 'partial', gap: c.partialGap };
    return { ...base, status: 'evidence' };
  });
  const n = (st: ControlStatus) => controls.filter((c) => c.status === st).length;
  return {
    id: def.id, name: def.name, version: def.version, controls,
    summary: { evidence: n('evidence'), attention: n('attention'), gap: n('gap'), partial: n('partial'), notAssessed: n('not_assessed'), noData: n('no_data') },
  };
}

export const DISCLAIMER =
  'This report is evidence generated from the data Segmentra holds at the time it was created. The mapping to framework controls shows which of that data supports a control ' +
  'and where attention is needed; it is not an audit opinion, an assessment or a certification, and it does not cover controls outside Segmentra (physical, personnel, ' +
  'encryption, outbound filtering and so on). Confirm the mapping with your assessor.';

export async function buildReport(p: ReportParams, who: { username: string }, now = new Date()) {
  const evidence = await collectEvidence(p, now);
  const metrics = buildMetrics(evidence, p);
  const frameworks = FRAMEWORKS.filter((f) => p.frameworks.includes(f.id)).map((f) => evaluateFramework(f, metrics));
  const content = {
    reportVersion: REPORT_VERSION,
    generatedAt: now.toISOString(),
    generatedBy: who.username,
    period: { from: p.from.toISOString(), to: p.to.toISOString() },
    parameters: { staleDays: p.staleDays, reviewDays: p.reviewDays, credentialMaxAgeDays: p.credentialMaxAgeDays, inactiveUserDays: p.inactiveUserDays, liveDrift: p.liveDrift },
    disclaimer: DISCLAIMER,
    metrics: Object.values(metrics),
    frameworks,
    evidence,
  };
  const summary = summaryFromContent(content)!;
  return { content, summary, sha256: contentHash(content), hmac: contentHmac(content) };
}

/**
 * The summary shown in the report list and detail, derived from the report content. The detail route uses it on the
 * stored snapshot, so the summary it returns is covered by the integrity check (the `summary` column is not).
 * null when the content does not have the expected parts.
 */
export function summaryFromContent(content: any): { frameworks: any[]; attentionMetrics: number; hosts: { enabled: number; managed: number; unmanaged: number; stale: number } } | null {
  const inv = content?.evidence?.inventory;
  if (!Array.isArray(content?.frameworks) || !Array.isArray(content?.metrics) || !inv) return null;
  return {
    frameworks: content.frameworks.map((f: any) => ({ id: f.id, name: f.name, ...f.summary })),
    attentionMetrics: content.metrics.filter((x: any) => x?.status === 'attention').length,
    hosts: { enabled: inv.hostsEnabled, managed: inv.managed, unmanaged: inv.unmanaged, stale: inv.stale },
  };
}

// ---- integrity ----------------------------------------------------------------------------------------------------

export function canonicalJson(v: unknown): string {
  if (v === undefined) return 'null';
  if (Array.isArray(v)) return `[${v.map(canonicalJson).join(',')}]`;
  if (v && typeof v === 'object') {
    return `{${Object.keys(v as object).sort().map((k) => `${JSON.stringify(k)}:${canonicalJson((v as any)[k])}`).join(',')}}`;
  }
  return JSON.stringify(v);
}
export const contentHash = (content: unknown) => crypto.createHash('sha256').update(canonicalJson(JSON.parse(JSON.stringify(content))), 'utf8').digest('hex');

const REPORT_HMAC_INFO = 'segmentra compliance report integrity v1';

/**
 * Key of the report HMAC: derived (HKDF-SHA256, own label) from the application key-encryption key, the same key
 * material services/crypto.ts uses (SEGMENTRA_KEK_B64, or the SHA-256 of JWT_SECRET when unset). Someone who can
 * write to the database but does not have the KEK cannot recompute it. Changing the KEK makes older reports fail
 * the keyed check (their SHA-256 still matches; the result says so).
 */
function reportHmacKey(): Buffer {
  let kek: Buffer;
  if (env.SEGMENTRA_KEK_B64) {
    kek = Buffer.from(env.SEGMENTRA_KEK_B64, 'base64');
    if (kek.length !== 32) throw new Error('SEGMENTRA_KEK_B64 must be 32 bytes (base64)');
  } else {
    kek = crypto.createHash('sha256').update(env.JWT_SECRET, 'utf8').digest();
  }
  return Buffer.from(crypto.hkdfSync('sha256', kek, Buffer.alloc(0), REPORT_HMAC_INFO, 32));
}

/** HMAC-SHA256 (keyed with the KEK-derived report key) of the canonical JSON of the content. */
export const contentHmac = (content: unknown) =>
  crypto.createHmac('sha256', reportHmacKey()).update(canonicalJson(JSON.parse(JSON.stringify(content))), 'utf8').digest('hex');

export type ReportIntegrity = {
  sha256: string;
  /** The stored content is unchanged: HMAC (and SHA-256) match, or for a legacy report the SHA-256 matches. */
  verified: boolean;
  algorithm: 'hmac-sha256' | 'sha256';
  /** Report created before keyed integrity (migration 049): only the unkeyed SHA-256 can be checked. */
  legacy: boolean;
  sha256Matches: boolean;
  hmacMatches: boolean | null;
  message: string;
};

/**
 * What the integrity values cover; repeated in the HTML output and in the JSON response (`integrity.scope`). CSV
 * files carry no copy (a leading text row would break consumers that expect the header first); a CSV download
 * states its result in the X-Segmentra-Report-Integrity header and is refused when the check fails.
 */
export const INTEGRITY_SCOPE =
  'The SHA-256 and HMAC cover the stored report content (the JSON snapshot: metrics, controls and evidence). They do not cover the title, '
  + 'not the summary, period and author shown in the list of reports (an opened report takes them from the content), '
  + 'and not the audit_events CSV dataset, which is regenerated from the audit log at download time.';

const hexEqual = (a: string, b: string) => {
  const x = Buffer.from(String(a), 'utf8');
  const y = Buffer.from(String(b), 'utf8');
  return x.length === y.length && crypto.timingSafeEqual(x, y);
};

/**
 * Re-check a stored report. `hmacRequired`: this report is not one of the genuine legacy reports (those recorded in
 * compliance_reports_legacy by migration 056, i.e. created without an HMAC before keyed integrity existed), so a
 * missing HMAC means the row was forged or tampered with (inserted or altered without the HMAC to downgrade to the
 * recomputable SHA-256), not a genuinely old report.
 */
export function verifyReportIntegrity(
  row: { content_sha256: string; content_hmac?: string | null },
  content: unknown,
  opts: { hmacRequired?: boolean } = {}
): ReportIntegrity {
  const sha256Matches = hexEqual(contentHash(content), row.content_sha256);
  if (!row.content_hmac && opts.hmacRequired) {
    return {
      sha256: row.content_sha256, verified: false, algorithm: 'sha256', legacy: false, sha256Matches, hmacMatches: null,
      message: 'MISMATCH: the keyed HMAC is missing from a report created after keyed integrity was introduced (the stored report was altered)',
    };
  }
  if (!row.content_hmac) {
    return {
      sha256: row.content_sha256, verified: sha256Matches, algorithm: 'sha256', legacy: true, sha256Matches, hmacMatches: null,
      message: sha256Matches
        ? 'legacy integrity: unkeyed SHA-256 matches (detects accidental changes; someone with database write access could recompute it)'
        : 'MISMATCH: the stored report was altered (SHA-256)',
    };
  }
  let hmacMatches = false;
  try {
    hmacMatches = hexEqual(contentHmac(content), row.content_hmac);
  } catch {
    hmacMatches = false;
  }
  const verified = hmacMatches && sha256Matches;
  return {
    sha256: row.content_sha256, verified, algorithm: 'hmac-sha256', legacy: false, sha256Matches, hmacMatches,
    message: verified
      ? 'verified (HMAC-SHA256 keyed with the installation key)'
      : sha256Matches
        ? 'MISMATCH: the keyed HMAC does not match (the report was altered and re-hashed, or the installation key changed)'
        : 'MISMATCH: the stored report was altered',
  };
}

// ---- CSV ----------------------------------------------------------------------------------------------------------

/** Cells starting with = + - @ are prefixed so spreadsheet programs do not evaluate them. */
function csvCell(v: unknown): string {
  let s = v === null || v === undefined ? '' : v instanceof Date ? v.toISOString() : typeof v === 'object' ? JSON.stringify(v) : String(v);
  if (/^[=+\-@\t\r]/.test(s)) s = `'${s}`;
  return /[",\n\r]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}
export function toCsv(columns: string[], rows: Array<Record<string, unknown>>): string {
  return [columns.join(','), ...rows.map((r) => columns.map((c) => csvCell(r[c])).join(','))].join('\r\n') + '\r\n';
}

export const AUDIT_CSV_MAX_ROWS = 20000;
export const CSV_DATASETS = ['controls', 'metrics', 'hosts', 'changes', 'deployment_failures', 'users_inactive', 'credentials', 'iot_assets', 'iot_coverage', 'audit_events'] as const;
/** Datasets with account and SSH credential details: admins only (the metrics and control statuses stay visible to all). */
export const ADMIN_ONLY_DATASETS: readonly string[] = ['users_inactive', 'credentials'];

/** Metrics whose detail text lists the accounts per role (admins only). */
const ROLE_COUNT_METRICS: readonly string[] = ['active_users'];

/** Placeholder for a detail section that is shown to admins only. */
const REDACTED_ROWS = { rows: [] as unknown[], truncated: false, redacted: true };

/**
 * The report content as a non-admin sees it: account details (inactive accounts with roles and last login, role
 * counts) and SSH credential details (name, method, scope, secret age) are removed; counts in the metrics and the
 * control statuses stay. Applied on read to a copy: the stored snapshot and its SHA-256 / HMAC are unchanged (the
 * integrity check runs on the stored content before this).
 */
export function redactReportContent(content: any, isAdmin: boolean): any {
  if (isAdmin || !content?.evidence) return content;
  const copy = JSON.parse(JSON.stringify(content));
  const ev = copy.evidence;
  if (ev.access) {
    ev.access.inactive = { ...REDACTED_ROWS };
    ev.access.roleCounts = {};
    ev.access.redacted = true;
  }
  if (ev.credentials) {
    ev.credentials.older = { ...REDACTED_ROWS };
    ev.credentials.all = { ...REDACTED_ROWS };
    ev.credentials.redacted = true;
  }
  // The role counts are also the detail text of the active_users metric, which is copied into every control using it.
  const blank = (m: any) => {
    if (m && ROLE_COUNT_METRICS.includes(m.id)) delete m.detail;
  };
  for (const m of Array.isArray(copy.metrics) ? copy.metrics : []) blank(m);
  for (const f of Array.isArray(copy.frameworks) ? copy.frameworks : []) {
    for (const c of Array.isArray(f?.controls) ? f.controls : []) {
      for (const m of Array.isArray(c?.metrics) ? c.metrics : []) blank(m);
    }
  }
  return copy;
}

export async function csvDataset(content: any, dataset: string, reportRow: { period_from: Date; period_to: Date }): Promise<string | null> {
  const ev = content.evidence;
  switch (dataset) {
    case 'controls':
      return toCsv(['framework', 'control', 'title', 'status', 'evidence', 'gap'], content.frameworks.flatMap((f: any) => f.controls.map((c: any) => ({
        framework: `${f.name} ${f.version}`, control: c.id, title: c.title, status: c.status,
        evidence: c.metrics.map((m: Metric) => `${m.label}: ${m.value ?? 'n/a'}${m.detail ? ` (${m.detail})` : ''}`).join(' | '), gap: c.gap ?? '',
      }))));
    case 'metrics':
      return toCsv(['id', 'label', 'value', 'status', 'detail'], content.metrics);
    case 'hosts':
      return toCsv(['hostname', 'backend', 'tags', 'state', 'reason', 'lastDeployedAt', 'ageDays', 'policySet', 'policyVersion'], ev.inventory.hosts.rows.map((h: any) => ({ ...h, tags: (h.tags ?? []).join(';') })));
    case 'changes':
      return toCsv(['policySet', 'version', 'status', 'highRisk', 'createdBy', 'submittedBy', 'approvedBy', 'submittedAt', 'approvedAt', 'selfApproved'], ev.changes.rows.rows);
    case 'deployment_failures':
      return toCsv(['id', 'at', 'policySet', 'version', 'status', 'failedHosts', 'rollbacks', 'by'], ev.deployments.failures.rows);
    case 'users_inactive':
      return toCsv(['username', 'roles', 'lastLoginAt', 'ageDays', 'neverLoggedIn'], ev.access.inactive.rows.map((u: any) => ({ ...u, roles: u.roles.join(';') })));
    case 'credentials':
      return toCsv(['name', 'auth', 'scope', 'secretAt', 'ageDays'], ev.credentials.all.rows);
    case 'iot_assets':
      return toCsv(['name', 'type', 'criticality', 'zone', 'ip', 'enabled', 'gateways'], ev.iot.all.rows);
    case 'iot_coverage':
      return toCsv(['name', 'type', 'criticality', 'zone', 'ip', 'state', 'gateways', 'cleartext'], ev.iot.coverageRows.rows);
    case 'audit_events': {
      // Regenerated from the append-only audit log for the report's period (the report stores aggregates only), so
      // it is NOT covered by the report's SHA-256/HMAC. At most AUDIT_CSV_MAX_ROWS rows; the file says so when cut.
      const { rows } = await pool.query(
        `SELECT a.timestamp, u.username AS actor, a.action, a.entity_type, a.entity_id, host(a.ip_address) AS ip, a.metadata
           FROM audit_events a LEFT JOIN users u ON u.id = a.actor_user_id
          WHERE a.timestamp >= $1 AND a.timestamp <= $2 ORDER BY a.timestamp, a.id LIMIT $3`,
        [reportRow.period_from, reportRow.period_to, AUDIT_CSV_MAX_ROWS + 1]
      );
      const truncated = rows.length > AUDIT_CSV_MAX_ROWS;
      const note = `NOTE: regenerated from the audit log at ${new Date().toISOString()}; not covered by the report SHA-256/HMAC; `
        + (truncated ? `TRUNCATED to the first ${AUDIT_CSV_MAX_ROWS} events of the period: use GET /api/audit for the rest` : `${rows.length} events (limit ${AUDIT_CSV_MAX_ROWS})`);
      // The note is the last row (in the timestamp column) so the file keeps one header and a fixed column count.
      return toCsv(['timestamp', 'actor', 'action', 'entity_type', 'entity_id', 'ip', 'metadata'], [...rows.slice(0, AUDIT_CSV_MAX_ROWS), { timestamp: note }]);
    }
    default:
      return null;
  }
}

// ---- HTML ---------------------------------------------------------------------------------------------------------

/**
 * Policy of the printable report: no scripts, no external resources, no forms, no <base>. Sent as the response header
 * and repeated as the first element of <head>, because the UI opens the page as a blob: URL, which does not get the
 * response header (it inherits the application's policy where there is one; the development server has none).
 */
export const REPORT_HTML_CSP = "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'";

const esc = (v: unknown) => String(v ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]!));
const fmtDate = (v: unknown) => (v ? esc(new Date(String(v)).toISOString().replace('T', ' ').slice(0, 16) + ' UTC') : '-');

export function renderHtml(r: { id: string; title: string; content_sha256: string; created_at: Date }, content: any, integrity: boolean | ReportIntegrity): string {
  const intact = typeof integrity === 'boolean' ? integrity : integrity.verified;
  const integrityText = typeof integrity === 'boolean'
    ? (intact ? 'verified' : 'MISMATCH: the stored report was altered')
    : integrity.message;
  const table = (cols: Array<[string, (row: any) => unknown]>, rows: any[], max = 50, emptyText = 'None', total = 0) =>
    rows.length === 0
      ? `<p class="muted">${esc(emptyText)}</p>`
      : `<table><thead><tr>${cols.map(([h]) => `<th>${esc(h)}</th>`).join('')}</tr></thead><tbody>${rows.slice(0, max).map((row) => `<tr>${cols.map(([, f]) => `<td>${esc(f(row))}</td>`).join('')}</tr>`).join('')}</tbody></table>${Math.max(rows.length, total) > max ? `<p class="muted">${esc(Math.max(rows.length, total) - max)} more rows: see the CSV dataset${total > LIST_LIMIT ? ` (it lists at most ${LIST_LIMIT})` : ''}.</p>` : ''}`;
  const ev = content.evidence;
  // Reports made before these lists existed have only the capped list of all hosts / assets: the counts decide the text.
  const NOT_LISTED = (n: number) => `${n} in total, not listed: this older report kept only the first ${LIST_LIMIT} rows by name.`;
  const hostsIn = (state: 'unmanaged' | 'stale') => (state === 'unmanaged' ? ev.inventory.unmanagedHosts : ev.inventory.staleHosts)?.rows
    ?? ev.inventory.hosts.rows.filter((h: any) => h.state === state);
  const notProtected = ev.iot.notProtectedRows?.rows ?? ev.iot.coverageRows.rows.filter((a: any) => a.state !== 'PROTECTED');
  const notProtectedCount = Object.entries(ev.iot.coverage.summary as Record<string, number>).reduce((n, [state, count]) => (state === 'PROTECTED' || state === 'total' ? n : n + Number(count)), 0);
  const cleartext = ev.iot.cleartextRows?.rows ?? ev.iot.coverageRows.rows.filter((a: any) => a.cleartext);
  const badge = (s: string) => `<span class="b ${esc(s)}">${esc(({ evidence: 'Evidence', attention: 'Attention', gap: 'Not covered', ok: 'OK', info: 'Info', partial: 'Partial', not_assessed: 'Not assessed', no_data: 'No data' } as Record<string, string>)[s] ?? s)}</span>`;
  const fw = content.frameworks.map((f: any) => `
    <h2>${esc(f.name)} <small>${esc(f.version)}</small></h2>
    <p class="muted">${esc(f.summary.evidence)} with supporting evidence, ${esc(f.summary.partial ?? 0)} partly evidenced, ${esc(f.summary.attention)} need attention, ${esc((f.summary.notAssessed ?? 0) + (f.summary.noData ?? 0))} not assessed or without data, ${esc(f.summary.gap)} not covered by Segmentra.</p>
    <table><thead><tr><th>Control</th><th>Requirement (summary)</th><th>Status</th><th>Segmentra evidence</th></tr></thead><tbody>
    ${f.controls.map((c: any) => `<tr><td class="nowrap">${esc(c.id)}</td><td>${esc(c.title)}</td><td>${badge(c.status)}</td><td>${
      c.status === 'gap' ? esc(c.gap) : `${c.gap ? `<p class="muted">${esc(c.gap)}</p>` : ''}${esc(c.note)}<ul>${c.metrics.map((m: Metric) => `<li>${badge(m.status)} ${esc(m.label)}: <strong>${esc(m.value ?? 'n/a')}</strong>${m.detail ? ` <span class="muted">(${esc(m.detail)})</span>` : ''}</li>`).join('')}</ul>`}</td></tr>`).join('')}
    </tbody></table>`).join('');
  return `<!doctype html><html lang="en"><head><meta http-equiv="Content-Security-Policy" content="${esc(REPORT_HTML_CSP)}"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>${esc(r.title)}</title>
<style>
 :root{color-scheme:light dark;--bg:#fdfcf9;--fg:#2b2118;--mut:#78644e;--line:#e0d6c6;--ok:#3f5a26;--att:#a63d2f;--gap:#6b5a45;--card:#f7f4ef}
 @media (prefers-color-scheme:dark){:root{--bg:#1d1913;--fg:#efe7da;--mut:#b6a58d;--line:#3a3226;--ok:#9bc27a;--att:#e58a7c;--gap:#c9b79c;--card:#27221a}}
 body{background:var(--bg);color:var(--fg);font:14px/1.5 system-ui,sans-serif;margin:0;padding:24px;max-width:1100px;margin-inline:auto}
 h1{font-size:24px;margin:0 0 4px} h2{font-size:18px;margin:28px 0 6px;border-bottom:1px solid var(--line);padding-bottom:4px} small{color:var(--mut);font-weight:normal}
 table{border-collapse:collapse;width:100%;margin:8px 0 12px} th,td{border:1px solid var(--line);padding:6px 8px;text-align:left;vertical-align:top} th{background:var(--card)}
 .muted{color:var(--mut)} .nowrap{white-space:nowrap} ul{margin:4px 0 0 18px;padding:0}
 .b{display:inline-block;padding:0 6px;border-radius:4px;font-size:12px;border:1px solid var(--line)} .b.evidence,.b.ok{color:var(--ok)} .b.attention{color:var(--att)} .b.gap,.b.partial,.b.not_assessed,.b.no_data{color:var(--gap)}
 .cards{display:flex;flex-wrap:wrap;gap:10px;margin:12px 0}.card{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:8px 12px;min-width:150px}.card strong{display:block;font-size:20px}
 .note{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:10px 12px}
 @media print{body{padding:0} h2{break-after:avoid} tr{break-inside:avoid}}
</style></head><body>
<h1>${esc(r.title)}</h1>
<p class="muted">Period ${fmtDate(content.period.from)} to ${fmtDate(content.period.to)} · generated ${fmtDate(content.generatedAt)} by ${esc(content.generatedBy)} · report ${esc(r.id)}<br>
SHA-256 <code>${esc(r.content_sha256)}</code> · integrity ${intact ? `<span class="b ok">${esc(integrityText)}</span>` : `<span class="b attention">${esc(integrityText)}</span>`}<br>
<span class="muted">${esc(INTEGRITY_SCOPE)}</span></p>
<div class="note">${esc(content.disclaimer)}</div>
<div class="cards">
 <div class="card"><strong>${esc(ev.inventory.managed)}/${esc(ev.inventory.hostsEnabled)}</strong>hosts under a deployed policy</div>
 <div class="card"><strong>${esc(ev.changes.approvedInPeriod)}</strong>versions approved in the period</div>
 <div class="card"><strong>${esc(ev.changes.selfApproved)}</strong>self-approvals</div>
 <div class="card"><strong>${esc(ev.audit.events)}</strong>audit events</div>
 <div class="card"><strong>${esc(ev.iot.unprotectedCount ?? ev.iot.unprotected.rows.length)}/${esc(ev.iot.assets)}</strong>IoT assets without a gateway</div>
</div>
${fw}
<h2>Measurements</h2>
${table([['Measurement', (m) => m.label], ['Value', (m) => m.value ?? 'n/a'], ['Status', (m) => m.status], ['Detail', (m) => m.detail ?? '']], content.metrics, 100)}
<h2>Hosts without a deployed policy</h2>
${table([['Host', (h) => h.hostname], ['Backend', (h) => h.backend], ['Reason', (h) => h.reason]], hostsIn('unmanaged'), 50, ev.inventory.unmanaged > 0 ? NOT_LISTED(ev.inventory.unmanaged) : 'Every enabled host has a successful deployment.', ev.inventory.unmanaged)}
<h2>Stale hosts</h2>
${table([['Host', (h) => h.hostname], ['Last deployed', (h) => fmtDate(h.lastDeployedAt)], ['Days', (h) => h.ageDays], ['Policy', (h) => `${h.policySet} v${h.policyVersion}`]], hostsIn('stale'), 50, ev.inventory.stale > 0 ? NOT_LISTED(ev.inventory.stale) : `No host is older than ${content.parameters.staleDays} days.`, ev.inventory.stale)}
<h2>Policy sets not approved recently</h2>
${table([['Policy set', (s) => s.name], ['Last approved', (s) => fmtDate(s.lastApprovedAt)], ['Days', (s) => s.ageDays ?? 'never']], ev.policy.notReviewed.rows, 50, `All policy sets were approved within ${content.parameters.reviewDays} days.`, ev.policy.notReviewedCount)}
<h2>Changes in the period</h2>
<p class="muted">${esc(ev.changes.versionsTouched)} versions submitted, approved or rejected; ${esc(ev.changes.approvedInPeriod)} approved (average ${esc(ev.changes.avgApprovalHours ?? 'n/a')} h from submission); ${esc(ev.changes.highRiskApproved)} high-risk; ${esc(ev.changes.pendingNow)} waiting now.${ev.selfApproval ? ` ${esc(selfApprovalDetail(ev.selfApproval))}.` : ''}</p>
${table([['Policy set', (c) => c.policySet], ['Ver.', (c) => c.version], ['Status', (c) => c.status], ['Submitted by', (c) => c.submittedBy], ['Approved by', (c) => c.approvedBy], ['Approved', (c) => fmtDate(c.approvedAt)], ['High risk', (c) => (c.highRisk ? 'yes' : '')], ['Self-approved', (c) => (c.selfApproved ? 'YES' : '')]], ev.changes.rows.rows, 40)}
<h2>Deployments with failures</h2>
<p class="muted">${esc(ev.deployments.total)} deployments in the period (${Object.entries(ev.deployments.byStatus).map(([k, v]) => `${esc(k)}: ${esc(v)}`).join(', ') || 'none'}); ${esc(ev.deployments.rollbacks)} automatic rollbacks.</p>
${table([['When', (d) => fmtDate(d.at)], ['Policy', (d) => `${d.policySet} v${d.version}`], ['Status', (d) => d.status], ['Failed hosts', (d) => d.failedHosts], ['Rollbacks', (d) => d.rollbacks], ['By', (d) => d.by]], ev.deployments.failures.rows, 40, 'No failed deployments in the period.')}
<h2>IoT / OT protection</h2>
<p class="muted">${esc(ev.iot.assets)} enabled assets and ${esc(ev.iot.gateways)} gateways. Protected = every assigned gateway runs rules compiled after the assignment (derived from Segmentra's records, not a live check). ${Object.entries(ev.iot.coverage.summary).map(([k, v]) => `${esc(k)}: ${esc(v)}`).join(', ')}.</p>
${table([['Zone', (z) => z.zone], ['Assets', (z) => z.assets], ['Protected', (z) => z.PROTECTED], ['Deploy pending', (z) => z.PENDING_DEPLOY], ['Gateway not deployed', (z) => z.GATEWAY_NOT_DEPLOYED], ['No IP', (z) => z.NO_IP], ['No gateway', (z) => z.NO_GATEWAY]], ev.iot.coverage.zones, 50, 'No IoT assets are registered.')}
${table([['Asset', (a) => a.name], ['Type', (a) => a.type], ['Criticality', (a) => a.criticality], ['Zone', (a) => a.zone], ['IP', (a) => a.ip], ['State', (a) => a.state], ['Gateways', (a) => a.gateways]], notProtected, 50, ev.iot.assets === 0 ? '' : notProtectedCount > 0 ? NOT_LISTED(notProtectedCount) : 'Every enabled IoT asset is protected.', notProtectedCount)}
${cleartext.length > 0 ? `<p class="muted">Assets that allow cleartext protocols (no encryption or authentication by design):</p>${table([['Asset', (a) => a.name], ['Zone', (a) => a.zone], ['Cleartext protocols allowed', (a) => a.cleartext]], cleartext, 50)}` : ''}
<h2>Access and credentials</h2>
<p class="muted">${esc(ev.access.active)} active accounts${ev.access.redacted ? '' : ` (${Object.entries(ev.access.roleCounts).map(([k, v]) => `${esc(k)}: ${esc(v)}`).join(', ')})`}; directory login ${ev.access.ldapEnabled ? 'enabled' : 'not enabled'}; ${esc(ev.credentials.ssh)} SSH credentials.</p>
${ev.access.redacted || ev.credentials.redacted ? '<p class="muted">Account and SSH credential details are shown to administrators only; the counts are in the measurements above.</p>' : `${table([['Account', (u) => u.username], ['Roles', (u) => (u.roles ?? []).join(', ')], ['Last login', (u) => (u.neverLoggedIn ? 'never' : fmtDate(u.lastLoginAt))], ['Days', (u) => u.ageDays]], ev.access.inactive.rows, 30, `No active account is inactive for more than ${content.parameters.inactiveUserDays} days.`)}
${table([['SSH credential', (c) => c.name], ['Method', (c) => c.auth], ['Scope', (c) => c.scope], ['Secret age (days)', (c) => c.ageDays]], ev.credentials.older.rows, 30, `No SSH credential is older than ${content.parameters.credentialMaxAgeDays} days.`)}`}
<h2>Kubernetes and Docker Swarm</h2>
<p class="muted">${esc(ev.kubernetes.clusters)} Kubernetes clusters (${esc(ev.kubernetes.withCredentials)} with stored credentials, ${esc(ev.kubernetes.tlsNotVerified)} with TLS verification disabled, ${esc(ev.kubernetes.cniUnknown)} with an unknown CNI); policies: ${Object.entries(ev.kubernetes.policiesByStatus).map(([k, v]) => `${esc(k)} ${esc(v)}`).join(', ') || 'none'}; ${esc(ev.kubernetes.driftedPolicies)} drifted or missing at the last check.<br>
${esc(ev.swarm.nodes)} Docker Swarm nodes${ev.swarm.nodes ? ` (${esc(ev.swarm.withPublishedPortEnforcement)} enforcing policy on published ports)` : ''}.</p>
${ev.drift ? `<h2>Live drift check</h2><p class="muted">${esc(ev.drift.checked)} hosts read over SSH: ${Object.entries(ev.drift.counts).map(([k, v]) => `${esc(k)} ${esc(v)}`).join(', ')}.</p>${table([['Host', (d) => d.hostname], ['Status', (d) => d.status], ['Message', (d) => d.message ?? d.error ?? '']], ev.drift.hosts.filter((d: any) => d.status !== 'compliant'), 50, 'Every checked host matches its last deployment.')}` : ''}
<h2>Audit trail</h2>
<p class="muted">${esc(ev.audit.events)} events by ${esc(ev.audit.actors)} users between ${fmtDate(ev.audit.firstAt)} and ${fmtDate(ev.audit.lastAt)}; ${esc(ev.audit.privilegedEvents)} administrative or credential events; ${esc(ev.audit.authEvents ?? 'n/a')} authentication events. The full list is the <code>audit_events</code> CSV dataset (regenerated at download, at most ${AUDIT_CSV_MAX_ROWS} events, not covered by the integrity values).</p>
${table([['Action', (a) => a.action], ['Events', (a) => a.count]], ev.audit.byAction, 30)}
<p class="muted">Generated by Segmentra. Save as PDF from the browser's print dialog.</p>
</body></html>`;
}
