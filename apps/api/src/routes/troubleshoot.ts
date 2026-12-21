import { layeredRuleRows } from '../services/policy-layers.js';
import { addonMembership, addonRowsForHost, addonVersionsOfHost, loadAddonContext, normalizeAddonIds } from '../services/policy-addons.js';
import { acquireHostLock, activeFirewallSession, describeActiveSession } from '../services/host-lock.js';
import { Router } from 'express';
import { z } from 'zod';
import { pool } from '../db/pool.js';
import { requireAuth, requireRole } from '../middleware/auth.js';
import { compileHostPolicy, type SwarmProfile } from '@segmentra/compiler';
import { startAuditSession, deployLogOnlyPolicy } from '@segmentra/executor';
import { buildAuditHost, notifySessionStarted, resolveSessionBackend, restoreAuditSessionById } from '../services/audit-scheduler.js';
import { cidrContains, hostIpOnly, isValidIp, portSpecIncludes } from '../services/ip-utils.js';
import { pagedSessionLog, sessionLogPage, sessionLogPageSql, sessionLogSummarySql } from '../services/log-parser.js';
import { getManagementVlanCidrs, isManagementVlanError } from '../services/management-vlan.js';
import { createSourceResolver } from '../services/source-resolver.js';
import { createDestinationResolver, gatewaysProtecting, getProtectedDestinations } from '../services/forward-rules.js';
import { getDockerCompileInput } from '../services/swarm.js';
import { getSshCredentialForHost, type MaterializedSshCredential } from '../services/ssh-credentials.js';
import { managementSshSources } from '../services/safety-check.js';
import { SESSION_TRAFFIC_RESTRICTED_MESSAGE, canSeeSessionTraffic, redactSessionLog, redactSessionRow, withoutHostPaths } from '../lib/session-data-access.js';
import { createAuditEvent } from '../services/audit.js';
import { isSameProjectRule, sameProjectTagAddresses } from '../services/host-projects.js';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';

export const troubleshootRouter = Router();
troubleshootRouter.use(requireAuth, requireRole('viewer', 'operator', 'approver', 'admin'));

// Helper function to check if an IP matches a CIDR (IPv4/IPv6; "any" matches everything)
function ipMatchesCidr(ip: string, cidr: string): boolean {
  const target = String(ip).split('/')[0];
  return String(cidr ?? '')
    .split(',')
    .map((c) => c.trim())
    .some((c) => (/^(any|\*)$/i.test(c) ? true : cidrContains(c, target)));
}

// Search policies by IP address
troubleshootRouter.get('/policies/by-ip', async (req, res) => {
  const ip = String(req.query.ip ?? '').trim();
  if (!ip) {
    return res.status(400).json({ error: 'ip_required', message: 'IP address query parameter is required' });
  }

  // Set-based (three queries, however many rules exist):
  //  1. the deployment currently active on every enabled host (latest successful one, not removed by expiry),
  //  2. the hosts / tags / VLANs the IP belongs to (TAG and VLAN only count ENABLED hosts, like the
  //     deployment compiler and services/source-resolver.ts; HOST is the host's mgmt_ip),
  //  3. the CIDR/HOST/TAG/VLAN-sourced rules of relevant versions: not ARCHIVED, or still active on a host.
  // A host's ruleset is its deployment's own version plus that deployment's base version (policy layering) and the
  // recorded add-on versions whose scope contains the host, so a rule counts as deployed through any of the three.
  // `policy_outdated`: the out-of-date check found that this deployment no longer matches today's inventory.
  const currentRes = await pool.query(
    `SELECT cur.*, (st.host_id IS NOT NULL) AS policy_outdated FROM (
       SELECT DISTINCT ON (dh.host_id)
              d.id, d.status, d.created_at, d.started_at, d.finished_at, d.policy_version_id,
              d.base_policy_version_id, d.addon_policy_version_ids,
              dh.host_id, h.hostname, h.mgmt_ip, dh.status AS host_status, dh.expiry_status
         FROM deployment_hosts dh
         JOIN deployments d ON d.id = dh.deployment_id
         JOIN hosts h ON h.id = dh.host_id
        WHERE dh.status = 'SUCCEEDED' AND h.enabled = true
        ORDER BY dh.host_id, COALESCE(dh.applied_at, dh.finished_at, d.finished_at, d.created_at) DESC
     ) cur
     LEFT JOIN host_policy_staleness st ON st.host_id = cur.host_id AND st.deployment_id = cur.id AND st.status <> 'current'
     WHERE cur.expiry_status IS DISTINCT FROM 'REMOVED'
     ORDER BY cur.hostname`
  );
  const currentByVersion = await hostsByEnforcedVersion(currentRes.rows);

  const ipOnly = ip.split('/')[0];
  const ipHostsRes = isValidIp(ipOnly)
    ? await pool.query(
        `SELECT h.id, h.enabled, h.vlan_id,
                COALESCE(array_agg(ht.tag_id::text) FILTER (WHERE ht.tag_id IS NOT NULL), '{}') AS tag_ids
           FROM hosts h
           LEFT JOIN host_tags ht ON ht.host_id = h.id
          WHERE h.mgmt_ip IS NOT NULL AND host(h.mgmt_ip) = host($1::inet)
          GROUP BY h.id`,
        [ipOnly]
      )
    : { rows: [] as any[] };
  const ipHostIds = new Set<string>();
  const ipTagIds = new Set<string>();
  const ipVlanIds = new Set<string>();
  for (const h of ipHostsRes.rows) {
    ipHostIds.add(String(h.id));
    if (h.enabled !== true) continue;
    for (const t of h.tag_ids as string[]) ipTagIds.add(String(t));
    if (h.vlan_id) ipVlanIds.add(String(h.vlan_id));
  }

  // HOST / TAG / VLAN rules are matched in SQL (only the ones that name something the IP belongs to are read).
  // CIDR values are free text ("any", lists), so they are matched here, over a bounded number of rows; the
  // response says so (`truncated`) when a bound was reached instead of silently returning part of the answer.
  const lower = (s: Set<string>) => [...s].map((v) => v.toLowerCase());
  const ipHostIdsLower = new Set(lower(ipHostIds));
  const ipTagIdsLower = new Set(lower(ipTagIds));
  const ipVlanIdsLower = new Set(lower(ipVlanIds));
  const rulesRes = await pool.query(
    `SELECT pr.id, pr.order_index, pr.action, pr.protocol, pr.ports, pr.source_type, pr.source_value, pr.source_same_project,
            pr.destination_type, pr.destination_value, pr.direction, pr.comment,
            pv.id as version_id, pv.version_number, pv.status as version_status,
            ps.id as policy_set_id, ps.name as policy_set_name
     FROM policy_rules pr
     JOIN policy_versions pv ON pv.id = pr.policy_version_id
     JOIN policy_sets ps ON ps.id = pv.policy_set_id
     WHERE (pr.source_type = 'CIDR'
            OR (pr.source_type = 'HOST' AND lower(btrim(pr.source_value)) = ANY($2::text[]))
            OR (pr.source_type = 'TAG' AND lower(btrim(pr.source_value)) = ANY($3::text[]))
            OR (pr.source_type = 'VLAN' AND lower(btrim(pr.source_value)) = ANY($4::text[])))
       AND (pv.status <> 'ARCHIVED' OR pv.id = ANY($1::uuid[]))
     ORDER BY ps.name, pv.version_number DESC, pr.order_index, pr.id
     LIMIT $5`,
    [[...currentByVersion.keys()], lower(ipHostIds), lower(ipTagIds), lower(ipVlanIds), BY_IP_MAX_SCANNED_RULES + 1]
  );
  const scanTruncated = rulesRes.rows.length > BY_IP_MAX_SCANNED_RULES;

  const matchingRules: any[] = [];
  let resultsTruncated = false;
  for (const rule of scanTruncated ? rulesRes.rows.slice(0, BY_IP_MAX_SCANNED_RULES) : rulesRes.rows) {
    // HOST / TAG / VLAN rows were already matched by the query; the same test is repeated here so the result
    // never depends on the query alone.
    const value = String(rule.source_value ?? '');
    const ref = value.trim().toLowerCase();
    const matches =
      rule.source_type === 'CIDR' ? ipMatchesCidr(ip, value)
        : rule.source_type === 'HOST' ? ipHostIdsLower.has(ref)
          : rule.source_type === 'TAG' ? ipTagIdsLower.has(ref)
            : rule.source_type === 'VLAN' ? ipVlanIdsLower.has(ref)
              : false;
    if (!matches) continue;
    if (matchingRules.length >= BY_IP_MAX_RESULTS) {
      resultsTruncated = true;
      break;
    }
    matchingRules.push(rule);
  }

  // For each matching rule: the hosts where its version is the one currently active (a deploy replaces the
  // host's whole Segmentra ruleset).
  const results = matchingRules.map((rule: any) => {
    const deploymentsRes = { rows: currentByVersion.get(String(rule.version_id).toLowerCase()) ?? [] };

    return {
      rule: {
        id: rule.id,
        orderIndex: rule.order_index,
        action: rule.action,
        protocol: rule.protocol,
        ports: rule.ports,
        sourceType: rule.source_type,
        sourceValue: rule.source_value,
        sourceSameProject: rule.source_same_project === true,
        destinationType: rule.destination_type ?? null,
        destinationValue: rule.destination_value ?? null,
        direction: rule.direction,
        comment: rule.comment
      },
      policyVersion: {
        id: rule.version_id,
        versionNumber: rule.version_number,
        status: rule.version_status,
        policySetName: rule.policy_set_name
      },
      deployedHosts: deploymentsRes.rows.map((d: any) => ({
        hostId: d.host_id,
        hostname: d.hostname,
        mgmtIp: d.mgmt_ip,
        deploymentId: d.id,
        deploymentStatus: d.status,
        hostDeploymentStatus: d.host_status,
        deployedAt: d.created_at,
        // How the rule reached the host: its deployment's own version, the base policy or an add-on policy.
        layer: d.layer,
        policyOutdated: d.policy_outdated === true
      }))
    };
  });

  const outdatedHostnames = [...new Set(results.flatMap((r) => r.deployedHosts.filter((h: any) => h.policyOutdated).map((h: any) => String(h.hostname))))];
  const notes = byIpNotes(outdatedHostnames);

  res.json({
    ip,
    results,
    notes,
    // True when a listed host's deployed rules are known to differ from what today's inventory compiles to.
    uncertain: outdatedHostnames.length > 0,
    ...(scanTruncated || resultsTruncated
      ? {
          truncated: true,
          notice: resultsTruncated
            ? `More than ${BY_IP_MAX_RESULTS} rules match this address: only the first ${BY_IP_MAX_RESULTS} are shown.`
            : `Only the first ${BY_IP_MAX_SCANNED_RULES} rules were searched: the result may be incomplete.`
        }
      : {})
  });
});

/**
 * Hosts per policy version that is part of their current ruleset. `current`: one row per host, its current deployment
 * (policy_version_id, base_policy_version_id, addon_policy_version_ids, host_id). Each returned row is the deployment
 * row plus `layer` ('own' | 'base' | 'addon'). Add-on membership is read for all hosts in one query and limited, per
 * host, to the add-on versions its own deployment recorded (as GET /hosts/:hostId/policies does).
 */
export async function hostsByEnforcedVersion(current: any[], db: { query: (text: string, values?: any[]) => Promise<{ rows: any[] }> } = pool): Promise<Map<string, any[]>> {
  const byVersion = new Map<string, any[]>();
  const add = (versionId: string, row: any, layer: 'own' | 'base' | 'addon') => {
    const key = versionId.toLowerCase();
    const list = byVersion.get(key) ?? [];
    if (!byVersion.has(key)) byVersion.set(key, list);
    if (!list.some((x) => String(x.host_id) === String(row.host_id))) list.push({ ...row, layer });
  };
  const recorded = new Map<string, { row: any; addonIds: Set<string> }>();
  for (const d of current) {
    add(String(d.policy_version_id), d, 'own');
    if (d.base_policy_version_id) add(String(d.base_policy_version_id), d, 'base');
    const addonIds = normalizeAddonIds(d.addon_policy_version_ids);
    if (addonIds.length) recorded.set(String(d.host_id).toLowerCase(), { row: d, addonIds: new Set(addonIds) });
  }
  if (recorded.size > 0) {
    const allAddonIds = [...new Set([...recorded.values()].flatMap((r) => [...r.addonIds]))];
    const members = await addonMembership(db, allAddonIds, [...recorded.values()].map((r) => String(r.row.host_id)));
    for (const m of members) {
      const rec = recorded.get(m.hostId.toLowerCase());
      if (rec && rec.addonIds.has(m.versionId.toLowerCase())) add(m.versionId, rec.row, 'addon');
    }
  }
  return byVersion;
}

/** Notes of GET /policies/by-ip (exported for tests). */
export function byIpNotes(outdatedHostnames: string[]): string[] {
  const notes = ['Tag, VLAN and host sources are matched against today\'s inventory. A host keeps the addresses it was deployed with until it is redeployed.'];
  if (outdatedHostnames.length > 0) {
    const shown = outdatedHostnames.slice(0, 10).join(', ');
    notes.push(
      `The deployed rules of ${outdatedHostnames.length === 1 ? shown : `${outdatedHostnames.length} listed hosts (${shown}${outdatedHostnames.length > 10 ? ', ...' : ''})`} are out of date: ` +
        'the inventory changed after the deployment, so what the host enforces may differ from this answer until it is redeployed.'
    );
  }
  return notes;
}

/** GET /policies/by-ip: rules read from the database, and matches returned, at most. */
export const BY_IP_MAX_SCANNED_RULES = 50_000;
export const BY_IP_MAX_RESULTS = 1000;
/** GET /hosts/:hostId/policies: deployments returned (newest first; the current one is always included). */
export const HOST_POLICIES_DEFAULT_LIMIT = 50;
export const HOST_POLICIES_MAX_LIMIT = 200;

// Get policies deployed to a specific host
troubleshootRouter.get('/hosts/:hostId/policies', async (req, res) => {
  const hostId = req.params.hostId;

  // Verify host exists
  const hostRes = await pool.query(`SELECT * FROM hosts WHERE id=$1`, [hostId]);
  if (!hostRes.rows[0]) {
    return res.status(404).json({ error: 'host_not_found' });
  }
  const host = hostRes.rows[0];
  // A learning / policy-test session replaces the deployed rules with log-only ones while it runs (G-15).
  const activeSession = await activeFirewallSession(hostId);

  // The host's active policy is its latest successful deployment (each deploy replaces the whole
  // Segmentra ruleset), unless the expiry REMOVE action stripped it afterwards. Decided over ALL of the host's
  // deployments, whatever part of the history is returned below.
  const latestOkRes = await pool.query(
    `SELECT d.id, dh.expiry_status
       FROM deployment_hosts dh
       JOIN deployments d ON d.id = dh.deployment_id
      WHERE dh.host_id = $1 AND dh.status = 'SUCCEEDED'
      ORDER BY COALESCE(dh.applied_at, dh.finished_at, d.created_at) DESC, d.created_at DESC
      LIMIT 1`,
    [hostId]
  );
  const latestOk = latestOkRes.rows[0];
  const currentDeploymentId: string | null = latestOk && latestOk.expiry_status !== 'REMOVED' ? latestOk.id : null;

  // The newest deployments that include this host (?limit=, default HOST_POLICIES_DEFAULT_LIMIT), plus the current
  // one when it is older than those: a host that was deployed to hundreds of times does not load its whole history.
  const parsedLimit = parseInt(String(req.query.limit ?? ''), 10);
  const historyLimit = Number.isFinite(parsedLimit)
    ? Math.min(HOST_POLICIES_MAX_LIMIT, Math.max(1, parsedLimit))
    : HOST_POLICIES_DEFAULT_LIMIT;
  const DEPLOYMENTS_SQL = `SELECT DISTINCT d.*, pv.version_number, pv.status as version_status,
            ps.id as policy_set_id, ps.name as policy_set_name,
            dh.status as host_deployment_status, dh.started_at, dh.finished_at, dh.message,
            dh.expiry_status, COALESCE(dh.applied_at, dh.finished_at) AS host_finished_at
     FROM deployments d
     JOIN deployment_hosts dh ON dh.deployment_id = d.id
     JOIN policy_versions pv ON pv.id = d.policy_version_id
     JOIN policy_sets ps ON ps.id = pv.policy_set_id
     WHERE dh.host_id = $1`;
  const pageRes = await pool.query(`${DEPLOYMENTS_SQL} ORDER BY d.created_at DESC LIMIT $2`, [hostId, historyLimit + 1]);
  const historyTruncated = pageRes.rows.length > historyLimit;
  const deploymentRows: any[] = historyTruncated ? pageRes.rows.slice(0, historyLimit) : pageRes.rows;
  if (currentDeploymentId && !deploymentRows.some((d) => d.id === currentDeploymentId)) {
    const curRes = await pool.query(`${DEPLOYMENTS_SQL} AND d.id = $2`, [hostId, currentDeploymentId]);
    if (curRes.rows[0]) deploymentRows.unshift(curRes.rows[0]);
  }

  // Rules of all returned versions in ONE query (not one query per deployment).
  const versionIds = [...new Set(deploymentRows.flatMap((d) => [String(d.policy_version_id), ...(d.base_policy_version_id ? [String(d.base_policy_version_id)] : [])]))];
  const baseLabels = new Map<string, { name: string; versionNumber: number }>();
  const baseIds = [...new Set(deploymentRows.filter((d) => d.base_policy_version_id).map((d) => String(d.base_policy_version_id)))];
  if (baseIds.length) {
    const b = await pool.query(
      `SELECT pv.id, pv.version_number, ps.name FROM policy_versions pv JOIN policy_sets ps ON ps.id = pv.policy_set_id WHERE pv.id = ANY($1::uuid[])`,
      [baseIds]
    );
    for (const r of b.rows) baseLabels.set(String(r.id), { name: String(r.name), versionNumber: Number(r.version_number) });
  }
  const allRulesRes = versionIds.length
    ? await pool.query(
        `SELECT * FROM policy_rules WHERE policy_version_id = ANY($1::uuid[]) ORDER BY policy_version_id, order_index ASC, id ASC`,
        [versionIds]
      )
    : { rows: [] as any[] };
  const rulesByVersion = new Map<string, any[]>();
  for (const r of allRulesRes.rows) {
    const key = String(r.policy_version_id);
    const list = rulesByVersion.get(key);
    if (list) list.push(r);
    else rulesByVersion.set(key, [r]);
  }

  // Add-on policies each deployment recorded, limited to those this host is in scope of now.
  const addonByDeployment = new Map<string, { rows: any[]; versions: Array<{ versionId: string; versionNumber: number; policySetName: string }> }>();
  for (const dep of deploymentRows as any[]) {
    const ids = normalizeAddonIds(dep.addon_policy_version_ids);
    if (ids.length === 0) continue;
    const ctx = await loadAddonContext(pool, String(dep.policy_version_id), [hostId], ids);
    addonByDeployment.set(String(dep.id), { rows: addonRowsForHost(ctx, hostId, rulesByVersion.get(String(dep.policy_version_id)) ?? []), versions: addonVersionsOfHost(ctx, hostId) });
  }

  const results = deploymentRows.map((dep: any) => {
    // Base layer first (policy layering), then the version's own rules, then the add-on policies.
    const baseId = dep.base_policy_version_id ? String(dep.base_policy_version_id) : null;
    const base = baseId ? baseLabels.get(baseId) ?? null : null;
    const rulesRes = {
      rows: [
        ...(baseId ? (rulesByVersion.get(baseId) ?? []).map((r: any) => ({ ...r, layer: 'base' })) : []),
        ...(rulesByVersion.get(String(dep.policy_version_id)) ?? []).map((r: any) => ({ ...r, layer: 'own' })),
        ...(addonByDeployment.get(String(dep.id))?.rows ?? []),
      ],
    };

    return {
      deployment: {
        id: dep.id,
        status: dep.status,
        mode: dep.mode,
        createdAt: dep.created_at,
        startedAt: dep.started_at,
        finishedAt: dep.finished_at
      },
      policyVersion: {
        id: dep.policy_version_id,
        versionNumber: dep.version_number,
        status: dep.version_status,
        policySetName: dep.policy_set_name
      },
      basePolicyVersion: base ? { id: baseId, versionNumber: base.versionNumber, policySetName: base.name } : null,
      addonPolicies: (addonByDeployment.get(String(dep.id))?.versions ?? []).map((v) => ({ id: v.versionId, versionNumber: v.versionNumber, policySetName: v.policySetName })),
      hostDeploymentStatus: dep.host_deployment_status,
      hostDeploymentMessage: dep.message,
      current: dep.id === currentDeploymentId,
      // The current deployment's rules are not enforced while a log-only session runs on the host.
      enforced: dep.id === currentDeploymentId && !activeSession,
      rules: rulesRes.rows.map((r: any) => ({
        id: r.id,
        orderIndex: r.order_index,
        action: r.action,
        protocol: r.protocol,
        ports: r.ports,
        sourceType: r.source_type,
        sourceValue: r.source_value,
        sourceSameProject: r.source_same_project === true,
        destinationType: r.destination_type ?? null,
        destinationValue: r.destination_value ?? null,
        direction: r.direction,
        comment: r.comment,
        layer: r.layer,
        ...(r.layer === 'addon' ? { addonPolicySetName: r.addon_policy_set_name, addonVersionNumber: r.addon_version_number } : {})
      }))
    };
  });

  res.json({
    host: { id: host.id, hostname: host.hostname, mgmtIp: host.mgmt_ip },
    historyLimit,
    historyTruncated,
    activeSession: activeSession ? { kind: activeSession.kind, id: activeSession.id, status: activeSession.status } : null,
    ...(activeSession ? { notice: `A ${activeSession.kind === 'learning' ? 'firewall learning session' : 'policy test'} (${activeSession.status}) runs on this host: it enforces nothing (log-only rules accept all traffic) until the session ends and the original rules are restored.` } : {}),
    policies: results
  });
});

// Get hosts that have a specific policy version deployed
troubleshootRouter.get('/policy-versions/:versionId/hosts', async (req, res) => {
  const versionId = req.params.versionId;

  // Verify policy version exists
  const versionRes = await pool.query(
    `SELECT pv.*, ps.name as policy_set_name
     FROM policy_versions pv
     JOIN policy_sets ps ON ps.id = pv.policy_set_id
     WHERE pv.id = $1`,
    [versionId]
  );
  if (!versionRes.rows[0]) {
    return res.status(404).json({ error: 'policy_version_not_found' });
  }
  const version = versionRes.rows[0];

  // Find all deployments of this policy version
  const deploymentsRes = await pool.query(
    `SELECT d.id, d.status, d.created_at, d.started_at, d.finished_at,
            dh.host_id, h.hostname, h.mgmt_ip, dh.status as host_status, dh.message
     FROM deployments d
     JOIN deployment_hosts dh ON dh.deployment_id = d.id
     JOIN hosts h ON h.id = dh.host_id
     WHERE d.policy_version_id = $1 AND h.enabled = true
     ORDER BY h.hostname ASC`,
    [versionId]
  );

  // Group by host (a host might appear in multiple deployments)
  const hostMap = new Map();
  for (const row of deploymentsRes.rows) {
    if (!hostMap.has(row.host_id)) {
      hostMap.set(row.host_id, {
        host: {
          id: row.host_id,
          hostname: row.hostname,
          mgmtIp: row.mgmt_ip
        },
        deployments: []
      });
    }
    hostMap.get(row.host_id).deployments.push({
      deploymentId: row.id,
      deploymentStatus: row.status,
      hostDeploymentStatus: row.host_status,
      message: row.message,
      createdAt: row.created_at,
      startedAt: row.started_at,
      finishedAt: row.finished_at
    });
  }

  res.json({
    policyVersion: {
      id: version.id,
      versionNumber: version.version_number,
      status: version.status,
      policySetName: version.policy_set_name
    },
    hosts: Array.from(hostMap.values())
  });
});

type SimRule = {
  id: string;
  order_index: number;
  direction: string;
  action: 'ALLOW' | 'DENY';
  protocol: string;
  ports: string | null;
  source_type: string;
  source_value: string;
  source_same_project?: boolean | null;
  destination_type?: string | null;
  destination_value?: string | null;
  comment: string | null;
};

/** The policy actually enforced on a host: its most recent successful deployment (each deployment replaces the
 *  whole Segmentra table). The version's approval status does not matter: archiving a version does not remove its
 *  rules from the hosts. A deployment whose rules were removed by the expiry action (REMOVE) no longer enforces
 *  anything, so the host is treated as having no deployed policy. */
async function effectivePolicyForHost(hostId: string) {
  const { rows } = await pool.query(
    `SELECT d.policy_version_id, d.base_policy_version_id, d.addon_policy_version_ids, d.id AS deployment_id, d.status AS deployment_status, dh.expiry_status,
            pv.version_number, pv.status AS version_status, ps.name AS policy_set_name
       FROM deployments d
       JOIN deployment_hosts dh ON dh.deployment_id = d.id
       JOIN policy_versions pv ON pv.id = d.policy_version_id
       JOIN policy_sets ps ON ps.id = pv.policy_set_id
      WHERE dh.host_id = $1 AND dh.status = 'SUCCEEDED'
      ORDER BY COALESCE(dh.applied_at, dh.finished_at, d.finished_at, d.created_at) DESC
      LIMIT 1`,
    [hostId]
  );
  if (rows[0]?.expiry_status === 'REMOVED') return null;
  if (!rows[0]) return null;
  // Including the base layer this deployment put on the host (policy layering).
  const layered = await layeredRuleRows(pool, String(rows[0].policy_version_id), rows[0].base_policy_version_id ?? null);
  const addonIds = normalizeAddonIds(rows[0].addon_policy_version_ids);
  if (addonIds.length) layered.push(...addonRowsForHost(await loadAddonContext(pool, String(rows[0].policy_version_id), [hostId], addonIds), hostId, layered));
  return { policy: rows[0], rules: layered as SimRule[] };
}

/** What is known about how far a host's real ruleset may differ from the deployment the simulator evaluates. */
export interface DeployedStateCaveat {
  /** host_policy_staleness row of the evaluated deployment when it is not 'current'. */
  stale: { status: string; outdated_since: string | Date | null } | null;
  /** Start of a later attempt that failed after its rules may have reached the host (may_be_applied). */
  maybeAppliedAt: string | Date | null;
}

async function deployedStateCaveat(hostId: string): Promise<DeployedStateCaveat> {
  const { rows } = await pool.query(
    `WITH last AS (
       SELECT d.id, dh.expiry_status, COALESCE(dh.applied_at, dh.finished_at, d.finished_at, d.created_at) AS at
         FROM deployments d
         JOIN deployment_hosts dh ON dh.deployment_id = d.id
        WHERE dh.host_id = $1 AND dh.status = 'SUCCEEDED'
        ORDER BY COALESCE(dh.applied_at, dh.finished_at, d.finished_at, d.created_at) DESC
        LIMIT 1
     )
     SELECT (SELECT json_build_object('status', s.status, 'outdated_since', s.outdated_since)
               FROM host_policy_staleness s
               JOIN last ON last.id = s.deployment_id
              WHERE s.host_id = $1 AND s.status <> 'current' AND last.expiry_status IS DISTINCT FROM 'REMOVED') AS stale,
            (SELECT max(COALESCE(dh.applied_at, dh.started_at, d.created_at))
               FROM deployment_hosts dh
               JOIN deployments d ON d.id = dh.deployment_id
              WHERE dh.host_id = $1 AND dh.may_be_applied = true AND dh.status <> 'SUCCEEDED'
                AND COALESCE(dh.applied_at, dh.started_at, d.created_at) > COALESCE((SELECT at FROM last), '-infinity'::timestamptz)) AS maybe_applied_at`,
    [hostId]
  );
  const stale = rows[0]?.stale ?? null;
  return { stale: typeof stale === 'string' ? JSON.parse(stale) : stale, maybeAppliedAt: rows[0]?.maybe_applied_at ?? null };
}

const isoOf = (d: string | Date | null | undefined): string | null => {
  if (!d) return null;
  const t = new Date(d);
  return Number.isNaN(t.getTime()) ? null : t.toISOString();
};

/** Simulator notes for a host whose real ruleset may differ from the deployment that was evaluated (exported for tests). */
export function deployedStateNotes(hostname: string, c: DeployedStateCaveat): string[] {
  const notes: string[] = [];
  if (c.stale?.status === 'outdated') {
    const since = isoOf(c.stale.outdated_since);
    notes.push(`${hostname}'s deployed rules are out of date${since ? ` since ${since}` : ''}: the inventory changed after the deployment. The answer shows what a redeployment would enforce; the host still has the addresses it was deployed with`);
  } else if (c.stale) {
    notes.push(`${hostname}'s deployed version no longer compiles with today's inventory, so the answer may differ from what the host enforces`);
  }
  if (c.maybeAppliedAt) {
    const at = isoOf(c.maybeAppliedAt);
    notes.push(`A later deployment to ${hostname} failed${at ? ` (${at})` : ''} after its rules may already have been applied: the host may enforce that deployment's rules, not the ones evaluated here`);
  }
  return notes;
}

/** Management SSH sources of the baseline (services/management-vlan.ts; throws when the setting is dangling). */
const managementCidrs = () => getManagementVlanCidrs();

/**
 * The compiler's Docker Swarm baseline (packages/compiler swarmAllows / swarmOutAllows) for one packet: 'in' = from
 * `peerIp` to this node, 'out' = from this node to `peerIp`. Returns the baseline label when it accepts the packet
 * (the peer is another node of the swarm and the port is a cluster port), else null. ESP cannot be simulated.
 */
export function swarmBaselineMatch(
  swarm: SwarmProfile | null | undefined,
  way: 'in' | 'out',
  peerIp: string,
  protocol: string,
  port: number | null
): string | null {
  if (!swarm || port === null) return null;
  if (!swarm.peerCidrs.some((p) => cidrContains(p, peerIp))) return null;
  const allows: Array<[string, string, number]> = way === 'in'
    ? [
        ...(swarm.role === 'manager' ? [['swarm_manager', 'tcp', 2377] as [string, string, number]] : []),
        ['swarm_gossip_tcp', 'tcp', 7946], ['swarm_gossip_udp', 'udp', 7946], ['swarm_vxlan', 'udp', 4789]
      ]
    : [['swarm_out_manager', 'tcp', 2377], ['swarm_out_gossip_tcp', 'tcp', 7946], ['swarm_out_gossip_udp', 'udp', 7946], ['swarm_out_vxlan', 'udp', 4789]];
  return allows.find(([, proto, p]) => proto === protocol && p === port)?.[0] ?? null;
}

// Simulate communication between two IPs.
// Follows the compiled firewall: rules are evaluated in order_index order and the FIRST match
// wins. Inbound on the destination: management SSH baseline first, default DROP. Outbound on
// the source: default ACCEPT. A host without a deployed policy does not filter traffic.
// Tag / VLAN / host sources and add-on membership are resolved against TODAY's inventory, while a host keeps the
// address sets it was deployed with: when the out-of-date check or a failed later deployment says the two may
// differ, the response carries a note and `uncertain: true` (deployedStateNotes). The decision itself is unchanged.
troubleshootRouter.post('/simulate-communication', requireRole('operator', 'admin'), async (req, res) => {
  const sourceIp = String(req.body.sourceIp ?? '').trim();
  const sourcePort = req.body.sourcePort ? parseInt(String(req.body.sourcePort), 10) : null;
  const destIp = String(req.body.destIp ?? '').trim();
  const destPortRaw = req.body.destPort ? parseInt(String(req.body.destPort), 10) : null;
  const destPort = destPortRaw !== null && Number.isFinite(destPortRaw) ? destPortRaw : null;
  const protocol = String(req.body.protocol ?? 'tcp').toLowerCase();

  if (!sourceIp || !destIp) {
    return res.status(400).json({ error: 'source_ip_and_dest_ip_required', message: 'Source IP and destination IP are required' });
  }
  if (!isValidIp(sourceIp) || !isValidIp(destIp)) {
    return res.status(400).json({ error: 'invalid_ip', message: 'Source and destination must be valid IP addresses' });
  }
  if (!['tcp', 'udp', 'icmp'].includes(protocol)) {
    return res.status(400).json({ error: 'invalid_protocol', message: 'protocol must be tcp, udp or icmp' });
  }
  if (destPort !== null && (destPort < 1 || destPort > 65535)) {
    return res.status(400).json({ error: 'invalid_port' });
  }

  // Compared as addresses (another spelling of an IPv6 address finds the same host), like /policies/by-ip.
  // Several hosts can share a management address (different SSH ports behind a NAT gateway): the first is evaluated
  // and the response says which one and names the others.
  const sharedAddressNotes: string[] = [];
  const findHost = async (ip: string) => {
    const { rows } = await pool.query(
      `SELECT id, hostname, mgmt_ip, ssh_port, ssh_listen_port FROM hosts WHERE mgmt_ip IS NOT NULL AND host(mgmt_ip) = host($1::inet) ORDER BY enabled DESC, hostname LIMIT 6`,
      [ip]
    );
    if (rows.length > 1) {
      const others = rows.slice(1, 5).map((h: any) => `${h.hostname} (SSH port ${h.ssh_port ?? 22})`).join(', ');
      sharedAddressNotes.push(`Several hosts use the address ${ip}: ${rows[0].hostname} was evaluated, not ${others}${rows.length > 5 ? ' and others' : ''}`);
    }
    return rows[0] ?? null;
  };
  const sourceHost = await findHost(sourceIp);
  const destHost = await findHost(destIp);
  // A host with an active learning / policy-test session runs log-only rules that accept everything (G-15).
  const sourceSession = sourceHost ? await activeFirewallSession(sourceHost.id) : null;
  const destSession = destHost ? await activeFirewallSession(destHost.id) : null;

  const resolve = createSourceResolver();
  const notes: string[] = [...sharedAddressNotes];
  // Set when the deployed ruleset of an evaluated host may differ from what was evaluated.
  let uncertain = false;
  const noteDeployedState = async (host: { id: string; hostname: string }) => {
    const stateNotes = deployedStateNotes(host.hostname, await deployedStateCaveat(String(host.id)));
    if (stateNotes.length > 0) uncertain = true;
    notes.push(...stateNotes);
  };

  // `onHostId`: the host whose ruleset the rule is in (a "same project only" source is resolved for it).
  const ruleMatches = async (rule: SimRule, remoteIp: string, onHostId: string): Promise<boolean> => {
    if (rule.protocol !== 'any' && rule.protocol !== protocol) return false;
    if (rule.ports && String(rule.ports).trim()) {
      if (protocol !== 'tcp' && protocol !== 'udp') return false;
      if (destPort === null) {
        notes.push(`Rule #${rule.order_index} restricts ports (${rule.ports}); no destination port given, so it was treated as not matching`);
        return false;
      }
      if (!portSpecIncludes(rule.ports, destPort)) return false;
    }
    const addrs = isSameProjectRule(rule)
      ? (await sameProjectTagAddresses(pool, String(rule.source_value), onHostId)).map((a) => hostIpOnly(a)).filter((a): a is string => !!a)
      : await resolve(rule.source_type, rule.source_value);
    return addrs.some((a) => cidrContains(a, remoteIp));
  };

  const ruleInfoOf = (rule: SimRule, policy: any, host: any, appliesTo: 'source' | 'destination' | 'gateway') => ({
    rule: {
      id: rule.id,
      orderIndex: rule.order_index,
      action: rule.action,
      protocol: rule.protocol,
      ports: rule.ports,
      sourceType: rule.source_type,
      sourceValue: rule.source_value,
      sourceSameProject: rule.source_same_project === true,
      destinationType: rule.destination_type ?? null,
      destinationValue: rule.destination_value ?? null,
      direction: rule.direction,
      comment: rule.comment
    },
    policyVersion: {
      id: policy.policy_version_id,
      versionNumber: policy.version_number,
      status: policy.version_status,
      policySetName: policy.policy_set_name
    },
    host: { id: host.id, hostname: host.hostname, mgmtIp: host.mgmt_ip },
    appliesTo,
    direction: appliesTo === 'source' ? 'OUT' : appliesTo === 'gateway' ? 'FORWARD' : 'IN'
  });

  const blockingRules: any[] = [];
  const allowingRules: any[] = [];
  const allRules: any[] = [];

  type SideResult = {
    managed: boolean;
    decision: 'ALLOW' | 'DENY';
    decidedBy: 'rule' | 'baseline' | 'default_policy' | 'no_policy';
    defaultAction: 'ACCEPT' | 'DROP' | null;
    matchedRule: any | null;
    policyVersion: any | null;
  };

  // Outbound on the source host (default ACCEPT).
  let sourceSide: SideResult = { managed: false, decision: 'ALLOW', decidedBy: 'no_policy', defaultAction: null, matchedRule: null, policyVersion: null };
  if (sourceHost && sourceSession) {
    notes.push(`${sourceHost.hostname} is in a log-only ${sourceSession.kind === 'learning' ? 'firewall learning session' : 'policy test'} (${sourceSession.status}): it accepts all traffic until the session ends; its deployed policy is not evaluated`);
  } else if (sourceHost) {
    await noteDeployedState(sourceHost);
    const eff = await effectivePolicyForHost(sourceHost.id);
    if (eff) {
      sourceSide = { managed: true, decision: 'ALLOW', decidedBy: 'default_policy', defaultAction: 'ACCEPT', matchedRule: null, policyVersion: eff.policy };
      // Swarm nodes always reach their peers on the cluster ports, ahead of OUT rules (compiler swarm_out_* baseline).
      const swarmOut = swarmBaselineMatch((await getDockerCompileInput(sourceHost.id)).swarm, 'out', destIp, protocol, destPort);
      if (swarmOut) {
        sourceSide = { ...sourceSide, decision: 'ALLOW', decidedBy: 'baseline' };
        notes.push(`Docker Swarm baseline (${swarmOut}) on ${sourceHost.hostname} accepts this traffic to a peer node before any policy rule`);
      }
      for (const rule of eff.rules) {
        if (rule.direction !== 'OUT' && rule.direction !== 'BOTH') continue;
        if (!(await ruleMatches(rule, destIp, String(sourceHost.id)))) continue;
        const info = ruleInfoOf(rule, eff.policy, sourceHost, 'source');
        allRules.push(info);
        (rule.action === 'DENY' ? blockingRules : allowingRules).push(info);
        if (sourceSide.decidedBy !== 'baseline' && !sourceSide.matchedRule) {
          sourceSide = { ...sourceSide, decision: rule.action, decidedBy: 'rule', matchedRule: info };
        }
      }
    }
  }

  // Inbound on the destination host (baseline first, default DROP).
  let destSide: SideResult = { managed: false, decision: 'ALLOW', decidedBy: 'no_policy', defaultAction: null, matchedRule: null, policyVersion: null };
  if (destHost && destSession) {
    notes.push(`${destHost.hostname} is in a log-only ${destSession.kind === 'learning' ? 'firewall learning session' : 'policy test'} (${destSession.status}): it accepts all traffic until the session ends; its deployed policy is not evaluated`);
  } else if (destHost) {
    await noteDeployedState(destHost);
    const eff = await effectivePolicyForHost(destHost.id);
    if (eff) {
      destSide = { managed: true, decision: 'DENY', decidedBy: 'default_policy', defaultAction: 'DROP', matchedRule: null, policyVersion: eff.policy };
      // Ports published by containers are filtered in FORWARD (DNAT), which is not simulated.
      const docker = await getDockerCompileInput(destHost.id);
      if (docker.swarm || docker.dockerPublishedPorts) {
        notes.push(`${destHost.hostname} runs Docker: the answer is for services of the host itself. Traffic to a port published by a container is forwarded (DNAT) and is not evaluated here`);
      }
      const sshPort = Number(destHost.ssh_listen_port) || Number(destHost.ssh_port) || 22;
      let mgmt: string[];
      try {
        mgmt = await managementCidrs();
      } catch (e) {
        if (!isManagementVlanError(e)) throw e;
        return res.status(409).json({ error: 'management_vlan_invalid', message: (e as Error).message });
      }
      // The compiler's sources, including its per-family "any" fallbacks (e.g. an IPv6 host with a v4-only management VLAN).
      const mgmtSources = managementSshSources(mgmt, destHost.mgmt_ip ? String(destHost.mgmt_ip) : null).sources;
      const baselineSsh =
        protocol === 'tcp' && destPort === sshPort && mgmtSources.some((c) => cidrContains(c, sourceIp));
      if (baselineSsh) {
        destSide = { ...destSide, decision: 'ALLOW', decidedBy: 'baseline' };
        notes.push(`Management SSH baseline (tcp/${sshPort}) accepts this traffic before any policy rule`);
      } else {
        // Swarm nodes always accept the cluster ports from their peers, ahead of policy rules (compiler swarm_* baseline).
        const swarmIn = swarmBaselineMatch((await getDockerCompileInput(destHost.id)).swarm, 'in', sourceIp, protocol, destPort);
        if (swarmIn) {
          destSide = { ...destSide, decision: 'ALLOW', decidedBy: 'baseline' };
          notes.push(`Docker Swarm baseline (${swarmIn}) on ${destHost.hostname} accepts this traffic from a peer node before any policy rule`);
        }
      }
      for (const rule of eff.rules) {
        if (rule.direction !== 'IN' && rule.direction !== 'BOTH') continue;
        if (!(await ruleMatches(rule, sourceIp, String(destHost.id)))) continue;
        const info = ruleInfoOf(rule, eff.policy, destHost, 'destination');
        allRules.push(info);
        (rule.action === 'DENY' ? blockingRules : allowingRules).push(info);
        if (destSide.decidedBy !== 'baseline' && !destSide.matchedRule) {
          destSide = { ...destSide, decision: rule.action, decidedBy: 'rule', matchedRule: info };
        }
      }
    }
  }

  // Forwarded through a managed gateway: when the destination is an IoT device assigned to a
  // gateway, that gateway's FORWARD rules are evaluated in order (first match wins) and traffic
  // no rule allows is dropped (protected-device default deny). The simulator assumes the traffic
  // is actually routed through the gateway.
  const resolveDst = createDestinationResolver();
  type GatewayResult = SideResult & { gateway: { id: string; hostname: string; mgmtIp: string | null }; protectedAsset: { id: string; name: string } };
  const gatewayResults: GatewayResult[] = [];
  for (const gw of await gatewaysProtecting(destIp)) {
    const gwSession = await activeFirewallSession(gw.id);
    if (gwSession) notes.push(`Gateway ${gw.hostname} is in a log-only ${gwSession.kind === 'learning' ? 'firewall learning session' : 'policy test'} (${gwSession.status}): it forwards all traffic until the session ends`);
    if (!gwSession) await noteDeployedState(gw);
    const eff = gwSession ? null : await effectivePolicyForHost(gw.id);
    const gwHost = { id: gw.id, hostname: gw.hostname, mgmt_ip: gw.mgmt_ip };
    let r: GatewayResult = {
      managed: !!eff,
      decision: eff ? 'DENY' : 'ALLOW',
      decidedBy: eff ? 'default_policy' : 'no_policy',
      defaultAction: eff ? 'DROP' : null,
      matchedRule: null,
      policyVersion: eff?.policy ?? null,
      gateway: { id: gw.id, hostname: gw.hostname, mgmtIp: gw.mgmt_ip },
      protectedAsset: { id: gw.asset_id, name: gw.asset_name }
    };
    if (eff) {
      for (const rule of eff.rules) {
        if (rule.direction !== 'FORWARD' || !rule.destination_type) continue;
        if (!(await ruleMatches(rule, sourceIp, String(gwHost.id)))) continue;
        const dsts = await resolveDst(rule.destination_type, String(rule.destination_value ?? ''));
        if (!dsts.some((a) => cidrContains(a, destIp))) continue;
        const info = ruleInfoOf(rule, eff.policy, gwHost, 'gateway');
        allRules.push(info);
        (rule.action === 'DENY' ? blockingRules : allowingRules).push(info);
        if (!r.matchedRule) r = { ...r, decision: rule.action, decidedBy: 'rule', matchedRule: info };
      }
      notes.push(
        `${destIp} is protected IoT device "${gw.asset_name}" behind gateway ${gw.hostname}: forwarded traffic to it is denied unless a FORWARD rule allows it ` +
          '(assumes the traffic is routed through the gateway and the gateway was deployed after the device was assigned)'
      );
    } else {
      notes.push(`${destIp} is IoT device "${gw.asset_name}" assigned to gateway ${gw.hostname}, but no policy is deployed on that gateway: forwarded traffic is not filtered`);
    }
    gatewayResults.push(r);
  }
  // FORWARD rules to other destinations (a subnet, a host) are compiled on their gateways too, but nothing says which
  // gateway this traffic passes, so they are not evaluated.
  if (gatewayResults.length === 0) {
    const fwd = await pool.query(
      `SELECT EXISTS (
         SELECT 1 FROM policy_rules pr
          WHERE pr.direction = 'FORWARD'
            AND EXISTS (SELECT 1 FROM deployments d WHERE d.policy_version_id = pr.policy_version_id OR d.base_policy_version_id = pr.policy_version_id)
       ) AS any_forward`
    );
    if (fwd.rows[0]?.any_forward === true) {
      notes.push(`FORWARD rules on gateways are evaluated only for registered IoT devices: ${destIp} is not one, so a gateway between these addresses may still filter this traffic`);
    }
  }
  const gatewayDeny = gatewayResults.find((g) => g.decision === 'DENY') ?? null;

  const wouldBlock = sourceSide.decision === 'DENY' || destSide.decision === 'DENY' || !!gatewayDeny;
  let blockingRule: any = null;
  let reason: string;
  if (!sourceSide.managed && !destSide.managed && !gatewayResults.some((g) => g.managed)) {
    reason = 'allowed (no policy)';
  } else if (sourceSide.decision === 'DENY') {
    blockingRule = sourceSide.matchedRule;
    reason = `blocked outbound on ${sourceHost.hostname} by rule #${sourceSide.matchedRule?.rule.orderIndex}`;
  } else if (destSide.decision === 'DENY') {
    blockingRule = destSide.matchedRule;
    reason = destSide.decidedBy === 'rule'
      ? `blocked inbound on ${destHost.hostname} by rule #${destSide.matchedRule?.rule.orderIndex}`
      : `blocked inbound on ${destHost.hostname} by the default DROP policy (no rule matched)`;
  } else if (gatewayDeny) {
    blockingRule = gatewayDeny.matchedRule;
    reason = gatewayDeny.decidedBy === 'rule'
      ? `blocked while forwarded through gateway ${gatewayDeny.gateway.hostname} by FORWARD rule #${gatewayDeny.matchedRule?.rule.orderIndex}`
      : `blocked while forwarded through gateway ${gatewayDeny.gateway.hostname}: ${destIp} is a protected device and no FORWARD rule allows this traffic`;
  } else {
    reason = 'allowed';
  }
  if (sourceHost || destHost) notes.push('Interface scopes are not considered by the simulator');

  res.json({
    sourceIp,
    sourcePort,
    destIp,
    destPort,
    protocol,
    sourceHost: sourceHost ? { id: sourceHost.id, hostname: sourceHost.hostname, mgmtIp: sourceHost.mgmt_ip, activeSession: sourceSession } : null,
    destHost: destHost ? { id: destHost.id, hostname: destHost.hostname, mgmtIp: destHost.mgmt_ip, activeSession: destSession } : null,
    wouldBlock,
    verdict: wouldBlock ? 'blocked' : 'allowed',
    reason,
    blockingRule,
    source: sourceSide,
    destination: destSide,
    gateways: gatewayResults,
    blockingRules,
    allowingRules,
    allRules,
    // The deployed rules of an evaluated host may differ from what was evaluated (see the notes).
    uncertain,
    notes: Array.from(new Set(notes))
  });
});

// Firewall Audit Endpoints

/** Hosts one learning start may switch to log-only mode (env SEGMENTRA_LEARNING_MAX_HOSTS, default 50): G-04. */
export const LEARNING_MAX_HOSTS = (() => {
  const n = Number(process.env.SEGMENTRA_LEARNING_MAX_HOSTS);
  return Number.isFinite(n) && n >= 1 ? Math.floor(n) : 50;
})();

const startAuditSchema = z.object({
  hosts: z.array(z.string().guid()).min(1).max(LEARNING_MAX_HOSTS, `at most ${LEARNING_MAX_HOSTS} hosts per learning start (SEGMENTRA_LEARNING_MAX_HOSTS)`),
  durationMinutes: z.number().int().min(1).max(1440) // Max 24 hours
});

type AuditStartResult = {
  hostId: string;
  hostname: string | null;
  status: 'RUNNING' | 'FAILED' | 'RESTORE_PENDING';
  sessionId: string | null;
  error?: string;
};

// Start audit session(s). Every host is processed independently; the response lists the
// outcome per host (HTTP 201 if all started, 207 if any failed).
troubleshootRouter.post('/audit/start', requireRole('operator', 'admin'), async (req, res) => {
  const parsed = startAuditSchema.safeParse(req.body);
  if (!parsed.success) {
    return res.status(400).json({ error: 'invalid_body', message: parsed.error.message });
  }
  const { hosts: hostIds, durationMinutes } = parsed.data;
  const userId = req.auth!.userId ?? null;

  const hostRes = await pool.query(
    `SELECT h.*,
            (SELECT array_agg(json_build_object('name', hi.name, 'role', hi.role, 'enabled', hi.enabled))
             FROM host_interfaces hi WHERE hi.host_id = h.id) as interfaces
     FROM hosts h
     WHERE h.id = ANY($1::uuid[]) AND h.enabled = true`,
    [hostIds]
  );

  const results: AuditStartResult[] = [];
  const found = new Set(hostRes.rows.map((h: any) => h.id));
  for (const id of new Set(hostIds)) {
    if (!found.has(id)) results.push({ hostId: id, hostname: null, status: 'FAILED', sessionId: null, error: 'host not found or disabled' });
  }

  const sessions: any[] = [];
  const scheduledRestoreAt = new Date(Date.now() + durationMinutes * 60 * 1000);
  let mgmtSshCidrs: string[];
  try {
    mgmtSshCidrs = await managementCidrs();
  } catch (e) {
    if (!isManagementVlanError(e)) throw e;
    return res.status(409).json({ error: 'management_vlan_invalid', message: `${(e as Error).message} No host was changed.` });
  }

  // An unexpected error while one host is being started (the database going away, ...) must not skip the audit
  // events and the notification of the hosts that were already switched to log-only mode: the loop's error is
  // kept, the events are written, and only then is the request answered with the error.
  let loopError: unknown = null;
  let inProgress: { hostId: string; hostname: string; sessionId: string | null } | null = null;
  try {
  for (const host of hostRes.rows) {
    inProgress = null;
    if (!host.mgmt_ip) {
      results.push({ hostId: host.id, hostname: host.hostname, status: 'FAILED', sessionId: null, error: 'host has no management IP' });
      continue;
    }

    const logFilePath = `/var/log/segmentra-audit-${host.hostname}-${Date.now()}.log`;

    // Serialize with deployments and other sessions on this host for the whole start (see services/host-lock.ts).
    let releaseHostLock: () => Promise<void>;
    try {
      releaseHostLock = await acquireHostLock(host.id);
    } catch (e: any) {
      results.push({ hostId: host.id, hostname: host.hostname, status: 'FAILED', sessionId: null, error: e?.message ?? String(e) });
      continue;
    }

    // Only one learning OR policy-test session per host: checked under the host lock, across both kinds. A second
    // session would back up the first one's log-only rules and put them back when it ends (leaving the host open).
    let sessionRes;
    try {
      const busy = await activeFirewallSession(host.id);
      if (busy) {
        results.push({ hostId: host.id, hostname: host.hostname, status: 'FAILED', sessionId: null, error: describeActiveSession(busy) });
        await releaseHostLock();
        continue;
      }
      // Create DB record FIRST so the scheduler can restore if we crash mid-way
      sessionRes = await pool.query(
        `INSERT INTO firewall_audit_sessions
         (host_id, status, duration_minutes, started_at, scheduled_restore_at, backup_path, log_file_path, created_by)
         VALUES ($1, 'PENDING', $2, now(), $3, NULL, $4, $5)
         RETURNING *`,
        [host.id, durationMinutes, scheduledRestoreAt, logFilePath, userId]
      );
    } catch (e: any) {
      // Nothing was changed on this host (no session row, no SSH): it fails, the other hosts go on.
      await releaseHostLock().catch(() => {});
      results.push({ hostId: host.id, hostname: host.hostname, status: 'FAILED', sessionId: null, error: `could not record the session: ${e?.message ?? String(e)}` });
      continue;
    }
    const sessionId = sessionRes.rows[0].id;
    inProgress = { hostId: host.id, hostname: host.hostname, sessionId };
    let cred: MaterializedSshCredential | null = null;
    let backupPath: string | null = null;
    let policyFilePath: string | null = null;

    try {
      cred = await getSshCredentialForHost(host.id);
      // A host set to `auto` gets its backend detected (and stored) first; a session must not guess it (G-14).
      await resolveSessionBackend(host, cred);
      const auditHost = buildAuditHost(host, cred);
      // The restore must use the backend the backup is taken with, even if the host's backend is changed meanwhile.
      await pool.query(`UPDATE firewall_audit_sessions SET session_backend = $2 WHERE id = $1`, [sessionId, auditHost.backend]);

      // Start audit session (backup rules, configure logging)
      const startResult = await startAuditSession(auditHost, logFilePath);
      if (startResult.backupPath) {
        backupPath = startResult.backupPath;
        await pool.query(`UPDATE firewall_audit_sessions SET backup_path = $2 WHERE id = $1`, [sessionId, backupPath]);
      }
      if (!startResult.success) {
        throw new Error(`Failed to start audit: ${(startResult.stderr || '').trim()}`);
      }

      // Compile log-only policy
      const compiled = compileHostPolicy({
        host: {
          id: host.id,
          hostname: host.hostname,
          mgmtIp: String(host.mgmt_ip),
          firewallBackend: auditHost.backend,
          interfaces: (host.interfaces || []).map((i: any) => ({ name: i.name, role: i.role, enabled: i.enabled })),
          sshPort: Number(host.ssh_port) || 22,
          sshListenPort: host.ssh_listen_port ? Number(host.ssh_listen_port) : undefined
        },
        policyInterfaceScope: { type: 'ALL_INTERFACES' as const },
        rules: [],
        sets: {},
        baseline: { mgmtSshCidrs },
        logOnlyMode: true,
        // Gateways: log forwarded traffic to their protected devices (accepted while learning)
        protectedDestinations: await getProtectedDestinations(host.id),
        ...(await getDockerCompileInput(host.id))
      });

      policyFilePath = path.join(os.tmpdir(), `audit_policy_${host.id}_${Date.now()}.${compiled.backend === 'nftables' ? 'nft' : 'iptables'}`);
      // iptables: the ip6tables fragment is deployed too, so IPv6 is captured (D-11)
      const deployResult = await deployLogOnlyPolicy(auditHost, compiled.text, policyFilePath, { ip6PolicyText: compiled.ip6tablesRules });
      if (!deployResult.success) {
        throw new Error(`Failed to deploy log-only policy: ${(deployResult.stderr || '').trim()}`);
      }

      await pool.query(`UPDATE firewall_audit_sessions SET status = 'RUNNING' WHERE id = $1`, [sessionId]);
      sessions.push({ ...sessionRes.rows[0], status: 'RUNNING', backup_path: backupPath });
      results.push({ hostId: host.id, hostname: host.hostname, status: 'RUNNING', sessionId });
    } catch (error: any) {
      const message = error?.message ?? String(error);
      if (backupPath) {
        // The host may already be modified: hand the session to the restore path. If the
        // immediate restore fails, the session stays RUNNING and the scheduler retries.
        await pool.query(`UPDATE firewall_audit_sessions SET status = 'RUNNING', scheduled_restore_at = now() WHERE id = $1`, [sessionId]);
        const outcome = await restoreAuditSessionById(sessionId, { finalStatus: 'CANCELLED', collectLogs: false, hostLockHeld: true });
        if (outcome?.success) {
          await pool.query(
            `UPDATE firewall_audit_sessions
                SET status = 'FAILED', log_data = COALESCE(log_data, '{}'::jsonb) || jsonb_build_object('error', $2::text)
              WHERE id = $1`,
            [sessionId, message]
          );
          results.push({ hostId: host.id, hostname: host.hostname, status: 'FAILED', sessionId, error: `${message} (original rules restored)` });
        } else {
          results.push({
            hostId: host.id,
            hostname: host.hostname,
            status: 'RESTORE_PENDING',
            sessionId,
            error: `${message}; immediate restore failed (${outcome && !outcome.success ? outcome.error : 'session busy'}) — the scheduler will keep retrying`
          });
        }
      } else {
        // Nothing was changed on the host.
        await pool.query(
          `UPDATE firewall_audit_sessions
              SET status = 'FAILED', log_data = COALESCE(log_data, '{}'::jsonb) || jsonb_build_object('error', $2::text)
            WHERE id = $1`,
          [sessionId, message]
        );
        results.push({ hostId: host.id, hostname: host.hostname, status: 'FAILED', sessionId, error: message });
      }
    } finally {
      cred?.cleanup();
      if (policyFilePath) {
        try { if (fs.existsSync(policyFilePath)) fs.unlinkSync(policyFilePath); } catch { /* ignore */ }
      }
      await releaseHostLock();
    }
    inProgress = null;
  }
  } catch (e) {
    loopError = e;
    const message = (e as any)?.message ?? String(e);
    // The host being started when the error happened: its session row exists and its outcome is unknown here
    // (the host may already be in log-only mode; the scheduler restores a session left PENDING / RUNNING).
    const cur = inProgress as { hostId: string; hostname: string; sessionId: string | null } | null;
    if (cur && !results.some((r) => r.hostId === cur.hostId)) {
      results.push({
        hostId: cur.hostId,
        hostname: cur.hostname,
        status: 'FAILED',
        sessionId: cur.sessionId,
        error: `start interrupted: ${message}. The host may already be in log-only mode; check the session and stop it if it is still active.`
      });
    }
    // eslint-disable-next-line no-console
    console.error('[Learning] Start interrupted:', message);
  }

  // Firewall learning puts hosts into log-only (allow-all) mode, so every start is audited.
  for (const r of results) {
    if (!r.sessionId) continue;
    const event = {
      actorUserId: userId,
      action: r.status === 'RUNNING' ? 'FIREWALL_LEARNING_START' : 'FIREWALL_LEARNING_START_FAILED',
      entityType: 'firewall_audit_session',
      entityId: r.sessionId,
      ipAddress: req.ip,
      metadata: { hostId: r.hostId, hostname: r.hostname, durationMinutes, status: r.status, error: r.error }
    };
    if (!loopError) {
      await createAuditEvent(event);
      continue;
    }
    // After an interrupted start every remaining event is still attempted.
    await createAuditEvent(event).catch((auditError: any) => {
      // eslint-disable-next-line no-console
      console.error(`[Learning] Could not write ${event.action} for session ${r.sessionId}:`, auditError?.message ?? auditError);
    });
  }

  const started = results.filter((r) => r.status === 'RUNNING');
  notifySessionStarted({
    kind: 'learning',
    hosts: started.map((r) => r.hostname ?? r.hostId),
    durationMinutes,
    startedBy: req.auth!.username ?? null,
    sessionIds: started.map((r) => r.sessionId!).filter(Boolean)
  });

  const failed = results.filter((r) => r.status !== 'RUNNING').length;
  if (loopError) {
    return res.status(500).json({
      error: 'learning_start_interrupted',
      message: `The start was interrupted by an error (${(loopError as any)?.message ?? String(loopError)}). ${started.length} host(s) are in log-only mode and are listed in results; hosts not listed were not changed.`,
      sessions,
      results,
      summary: { requested: new Set(hostIds).size, started: started.length, failed }
    });
  }
  res.status(failed === 0 ? 201 : 207).json({
    sessions,
    results,
    summary: { requested: new Set(hostIds).size, started: results.length - failed, failed }
  });
});

const SESSION_UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

// List audit sessions. Paginated (?limit= default 50, max 200, &offset=; optional ?hostId=); log_data holds only a summary here (counts,
// errors, warnings): never the collected entries/flows (G-01). Logs: GET /audit/sessions/:id(/logs), paged.
troubleshootRouter.get('/audit/sessions', async (req, res) => {
  const limit = z.coerce.number().int().min(1).max(200).catch(50).parse(req.query.limit ?? 50);
  const offset = z.coerce.number().int().min(0).max(1_000_000).catch(0).parse(req.query.offset ?? 0);
  const hostId = req.query.hostId ? String(req.query.hostId) : null;
  if (hostId && !SESSION_UUID.test(hostId)) return res.status(400).json({ error: 'invalid_host_id' });
  const where = hostId ? 'WHERE fas.host_id = $3' : '';
  const [{ rows }, countRes] = await Promise.all([
    pool.query(
      `SELECT fas.id, fas.host_id, fas.status, fas.duration_minutes, fas.started_at, fas.scheduled_restore_at,
              fas.restored_at, fas.backup_path, fas.log_file_path, fas.created_by, fas.created_at,
              ${sessionLogSummarySql('fas.log_data')} AS log_data,
              fas.log_data->'restore'->>'lastError' AS restore_error,
              h.hostname, h.mgmt_ip
         FROM firewall_audit_sessions fas
         JOIN hosts h ON h.id = fas.host_id
        ${where}
        ORDER BY fas.created_at DESC, fas.id
        LIMIT $1 OFFSET $2`,
      hostId ? [limit + 1, offset, hostId] : [limit + 1, offset]
    ),
    pool.query(`SELECT count(*)::int AS n FROM firewall_audit_sessions fas ${hostId ? 'WHERE fas.host_id = $1' : ''}`, hostId ? [hostId] : []),
  ]);
  const visible = canSeeSessionTraffic(req.auth) ? rows.slice(0, limit) : rows.slice(0, limit).map((r: any) => withoutHostPaths(r));
  res.json({ sessions: visible, total: countRes.rows[0]?.n ?? 0, limit, offset, hasMore: rows.length > limit });
});

// Get audit session details. log_data is paged: ?entryOffset=&entryLimit= (default 100, max 1000) and
// ?flowOffset=&flowLimit= (default 1000, max 5000); entryCount / flowCount give the totals.
troubleshootRouter.get('/audit/sessions/:id', async (req, res) => {
  if (!SESSION_UUID.test(req.params.id)) return res.status(400).json({ error: 'invalid_id' });
  const page = sessionLogPage(req.query as Record<string, unknown>);
  const { rows } = await pool.query(
    `SELECT fas.id, fas.host_id, fas.status, fas.duration_minutes, fas.started_at, fas.scheduled_restore_at,
            fas.restored_at, fas.backup_path, fas.log_file_path, fas.created_by, fas.created_at,
            fas.log_data->'restore'->>'lastError' AS restore_error,
            ${sessionLogPageSql('fas.log_data', 'log', 2)},
            h.hostname, h.mgmt_ip, h.firewall_backend
       FROM firewall_audit_sessions fas
       JOIN hosts h ON h.id = fas.host_id
      WHERE fas.id = $1`,
    [req.params.id, page.entryOffset, page.entryLimit, page.flowOffset, page.flowLimit]
  );
  if (!rows[0]) {
    return res.status(404).json({ error: 'not_found' });
  }
  const { log_meta: _m, log_entries: _e, log_flows: _f, ...session } = rows[0];
  const full = { ...session, log_data: pagedSessionLog(rows[0], 'log', page) };
  // Viewers: status and counts only, no captured traffic or host paths.
  res.json({ session: canSeeSessionTraffic(req.auth) ? full : redactSessionRow(full, 'log_data') });
});

// Manually trigger restore
troubleshootRouter.post('/audit/sessions/:id/restore', requireRole('operator', 'admin'), async (req, res) => {
  const outcome = await restoreAuditSessionById(req.params.id, { finalStatus: 'COMPLETED', collectLogs: true });
  if (!outcome) {
    return res.status(404).json({ error: 'not_found', message: 'Session not found or not running' });
  }
  await createAuditEvent({
    actorUserId: req.auth!.userId ?? null,
    action: outcome.success ? 'FIREWALL_LEARNING_RESTORE' : 'FIREWALL_LEARNING_RESTORE_FAILED',
    entityType: 'firewall_audit_session',
    entityId: req.params.id,
    ipAddress: req.ip,
    metadata: outcome.success
      ? { entryCount: outcome.entryCount, restoreSkipped: !!outcome.restoreSkipped, ...(outcome.logWarning ? { logWarning: outcome.logWarning } : {}) }
      : { error: outcome.error, attempts: outcome.attempts }
  });
  if (!outcome.success) {
    return res.status(502).json({
      error: 'restore_failed',
      message: `${outcome.error}. The session remains RUNNING and will be retried automatically.`,
      attempts: outcome.attempts,
      nextAttemptAt: outcome.nextAttemptAt
    });
  }
  res.json({
    success: true,
    // The 200 busiest flows; all of them: GET /audit/sessions/:id/logs
    flows: outcome.flows.slice(0, 200),
    flowCount: outcome.flows.length,
    entryCount: outcome.entryCount,
    restoreSkipped: !!outcome.restoreSkipped,
    logWarning: outcome.logWarning ?? null,
    message: outcome.restoreSkipped
      ? 'Restore skipped: a deployment succeeded on this host after the session started and replaced the learning rules; the original rules were not put back over it.'
      : 'Original rules restored.'
  });
});

// Get parsed log data (paged like the detail endpoint).
troubleshootRouter.get('/audit/sessions/:id/logs', async (req, res) => {
  if (!SESSION_UUID.test(req.params.id)) return res.status(400).json({ error: 'invalid_id' });
  const page = sessionLogPage(req.query as Record<string, unknown>);
  const { rows } = await pool.query(
    `SELECT ${sessionLogPageSql('fas.log_data', 'log', 2)} FROM firewall_audit_sessions fas WHERE fas.id = $1`,
    [req.params.id, page.entryOffset, page.entryLimit, page.flowOffset, page.flowLimit]
  );
  if (!rows[0]) {
    return res.status(404).json({ error: 'not_found' });
  }
  const logData = pagedSessionLog(rows[0], 'log', page);
  res.json(canSeeSessionTraffic(req.auth) ? { logData } : { logData: redactSessionLog(logData), restricted: true, message: SESSION_TRAFFIC_RESTRICTED_MESSAGE });
});

// Cancel running session
troubleshootRouter.post('/audit/sessions/:id/cancel', requireRole('operator', 'admin'), async (req, res) => {
  const outcome = await restoreAuditSessionById(req.params.id, { finalStatus: 'CANCELLED', collectLogs: false });
  if (!outcome) {
    return res.status(404).json({ error: 'not_found', message: 'Session not found or not running' });
  }
  await createAuditEvent({
    actorUserId: req.auth!.userId ?? null,
    action: outcome.success ? 'FIREWALL_LEARNING_CANCEL' : 'FIREWALL_LEARNING_CANCEL_FAILED',
    entityType: 'firewall_audit_session',
    entityId: req.params.id,
    ipAddress: req.ip,
    metadata: outcome.success ? { restoreSkipped: !!outcome.restoreSkipped } : { error: outcome.error, attempts: outcome.attempts }
  });
  if (!outcome.success) {
    return res.status(502).json({
      error: 'cancel_failed',
      message: `Could not restore the original firewall rules: ${outcome.error}. The session remains RUNNING and the restore will be retried automatically.`,
      attempts: outcome.attempts,
      nextAttemptAt: outcome.nextAttemptAt
    });
  }
  res.json({ success: true, restoreSkipped: !!outcome.restoreSkipped });
});
