import { currentBaseVersionIdOrNull, layeredRuleRows } from './policy-layers.js';
import { compileHostPolicy, firewallBackend, type RuleDirection } from '@segmentra/compiler';

import { pool } from '../db/pool.js';
import { createAuditEvent } from './audit.js';
import { addDestinationSets, compilerDestination, getProtectedDestinations } from './forward-rules.js';
import { getManagementVlanCidrs } from './management-vlan.js';
import { sendNotification } from './notifications.js';
import { getDockerCompileInput } from './swarm.js';
import { isSameProjectRule, sourceSetName } from './host-projects.js';
import { loadAddonContext, withAddons, type AddonContext } from './policy-addons.js';

/**
 * Out-of-date policies. Tags, VLANs, hosts and IoT assets in rules are resolved to addresses when a deployment is
 * compiled, so the rules ON a host are a snapshot: when a host later joins the tag `web`, the hosts that allow `web`
 * keep the old address list until they are deployed again. This service finds those hosts without touching them: for
 * every enabled host it recompiles the version the host currently runs with today's inventory (same input as the
 * deployment bundle, generateBundle in routes/deployments.ts) and compares the hash with the one recorded at
 * deployment (deployment_hosts.applied_hash). A different hash means a redeployment would change the host's rules.
 *
 * Nothing is deployed from here: the result is stored (host_policy_staleness), newly outdated hosts get an audit event
 * and one POLICY_OUT_OF_DATE notification per run, and an operator redeploys through the normal deployment flow.
 * A compiler change in a new Segmentra version also changes the hash; the message says so.
 */

export const STALENESS_DEFAULT_MINUTES = 10;
const STALENESS_MAX_MINUTES = 24 * 60;
const NOTIFIED_HOSTS_MAX = 50;

/** Minutes between checks (SEGMENTRA_POLICY_STALENESS_INTERVAL_MINUTES, default 10, 0 = off, at most 1440). */
export function stalenessIntervalMinutes(raw = process.env.SEGMENTRA_POLICY_STALENESS_INTERVAL_MINUTES): number {
  if (raw == null || String(raw).trim() === '') return STALENESS_DEFAULT_MINUTES;
  const n = Number(raw);
  if (!Number.isFinite(n) || n < 0) return STALENESS_DEFAULT_MINUTES;
  if (n === 0) return 0;
  return Math.min(STALENESS_MAX_MINUTES, Math.max(1, Math.floor(n)));
}

export type StalenessStatus = 'current' | 'outdated' | 'error';

export interface HostStaleness {
  hostId: string;
  hostname: string;
  deploymentId: string;
  policyVersionId: string;
  policySetId: string;
  policySetName: string;
  versionNumber: number;
  status: StalenessStatus;
  appliedHash: string | null;
  expectedHash: string | null;
  message: string | null;
}

export const OUTDATED_MESSAGE =
  'A redeployment would change the rules on this host: the inventory its policy refers to (tag or VLAN members, addresses, interfaces, the management VLAN) changed since it was deployed, or Segmentra was upgraded';

function scope(type: string | null, roles: unknown, names: unknown) {
  return type === 'ALL_INTERFACES'
    ? { type: 'ALL_INTERFACES' as const }
    : type === 'INTERFACE_NAME'
      ? { type: 'INTERFACE_NAME' as const, names: (names ?? []) as string[] }
      : type === 'INTERFACE_ROLE'
        ? { type: 'INTERFACE_ROLE' as const, roles: (roles ?? []) as string[] }
        : undefined;
}

/** Version-level compile input: interface scope, rules and the resolved address sets (as generateBundle builds them). */
async function versionInput(versionId: string) {
  const vRes = await pool.query(
    `SELECT interface_scope_type, interface_scope_roles, interface_scope_names FROM policy_versions WHERE id=$1`,
    [versionId]
  );
  const v = vRes.rows[0];
  if (!v) return null;
  // Layered on the base version a deployment created today would use: a newer approved base version makes the
  // hosts of every set built on it out of date.
  const rRes = { rows: await layeredRuleRows(pool, versionId, await currentBaseVersionIdOrNull(pool, versionId)) };
  const sets: Record<string, string[]> = {};
  for (const rule of rRes.rows as any[]) {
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
      ips = q.rows.map((x: any) => String(x.mgmt_ip));
    } else if (rule.source_type === 'VLAN') {
      const q = await pool.query(
        `SELECT mgmt_ip FROM hosts WHERE vlan_id=$1 AND mgmt_ip IS NOT NULL AND enabled=true ORDER BY mgmt_ip`,
        [rule.source_value]
      );
      ips = q.rows.map((x: any) => String(x.mgmt_ip));
    }
    sets[setName] = ips;
  }
  await addDestinationSets(rRes.rows, sets);
  const toRule = (r: any) => ({
    id: r.id,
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
    interfaceScope: scope(r.interface_scope_type, r.interface_scope_roles, r.interface_scope_names),
    remote: r.source_type === 'CIDR'
      ? ({ kind: 'CIDR' as const })
      : ({ kind: 'SET' as const, setName: sourceSetName(r) }),
    ...compilerDestination(r),
  });
  const rules = (rRes.rows as any[]).map(toRule);
  const policyInterfaceScope = scope(v.interface_scope_type, v.interface_scope_roles, v.interface_scope_names)
    ?? { type: 'INTERFACE_ROLE' as const, roles: (v.interface_scope_roles ?? []) as string[] };
  return { policyInterfaceScope, rules, sets, ruleRows: rRes.rows as any[], toRule };
}

/** What a comparison of the recorded and the recompiled hash means (exported for tests). */
export function judgeStaleness(appliedHash: string | null, compiled: { sha256?: string; error?: string }): Pick<HostStaleness, 'status' | 'expectedHash' | 'message'> {
  if (compiled.error) return { status: 'error', expectedHash: null, message: `The deployed version no longer compiles for this host: ${compiled.error}` };
  const expected = compiled.sha256 ?? null;
  if (appliedHash && expected && appliedHash === expected) return { status: 'current', expectedHash: expected, message: null };
  return { status: 'outdated', expectedHash: expected, message: OUTDATED_MESSAGE };
}

/**
 * Staleness of every enabled host that runs a deployed policy (latest successful deployment, not removed by an expiry
 * REMOVE, with a recorded hash and an explicit firewall backend). Read-only: database and compiler only.
 */
export async function computeStaleness(): Promise<HostStaleness[]> {
  const { rows } = await pool.query(
    `SELECT h.id AS host_id, h.hostname, h.mgmt_ip, h.ssh_port, h.ssh_listen_port, h.firewall_backend,
            cur.deployment_id, cur.applied_hash, cur.policy_version_id, pv.version_number, ps.id AS policy_set_id, ps.name AS policy_set_name
       FROM hosts h
       JOIN LATERAL (
         SELECT dh.deployment_id, dh.applied_hash, dh.expiry_status, d.policy_version_id
           FROM deployment_hosts dh
           JOIN deployments d ON d.id = dh.deployment_id
          WHERE dh.host_id = h.id AND dh.status = 'SUCCEEDED'
          ORDER BY COALESCE(dh.applied_at, dh.finished_at, d.finished_at, d.created_at) DESC
          LIMIT 1
       ) cur ON true
       JOIN policy_versions pv ON pv.id = cur.policy_version_id
       JOIN policy_sets ps ON ps.id = pv.policy_set_id
      WHERE h.enabled = true AND cur.applied_hash IS NOT NULL AND COALESCE(cur.expiry_status, '') <> 'REMOVED'
        AND h.firewall_backend IS NOT NULL AND h.firewall_backend <> 'auto'
      ORDER BY ps.name, pv.version_number, h.hostname`
  );
  if (rows.length === 0) return [];

  // A dangling management VLAN makes every compile refuse; report it once per host instead of throwing.
  let mgmtSshCidrs: string[] | null = null;
  let mgmtError: string | null = null;
  try {
    mgmtSshCidrs = await getManagementVlanCidrs();
  } catch (e: any) {
    mgmtError = e?.message ?? String(e);
  }

  const versions = new Map<string, Awaited<ReturnType<typeof versionInput>>>();
  // Add-on policies as a deployment created today would add them: a newer approved add-on version, or a host that
  // entered or left an add-on's scope, makes the host out of date. One context per deployed version.
  const addonContexts = new Map<string, AddonContext>();
  const hostsOfVersion = new Map<string, string[]>();
  for (const r of rows as any[]) hostsOfVersion.set(String(r.policy_version_id), [...(hostsOfVersion.get(String(r.policy_version_id)) ?? []), String(r.host_id)]);
  const out: HostStaleness[] = [];
  for (const r of rows as any[]) {
    const base = {
      hostId: r.host_id, hostname: r.hostname, deploymentId: r.deployment_id, policyVersionId: r.policy_version_id,
      policySetId: r.policy_set_id, policySetName: r.policy_set_name, versionNumber: Number(r.version_number), appliedHash: r.applied_hash as string | null,
    };
    let compiled: { sha256?: string; error?: string };
    if (mgmtError || !mgmtSshCidrs) {
      compiled = { error: mgmtError ?? 'management VLAN unavailable' };
    } else {
      if (!versions.has(r.policy_version_id)) versions.set(r.policy_version_id, await versionInput(r.policy_version_id));
      const input = versions.get(r.policy_version_id);
      if (!input) {
        compiled = { error: 'policy version not found' };
      } else {
        try {
          const ifs = await pool.query(`SELECT name, role, enabled FROM host_interfaces WHERE host_id=$1`, [r.host_id]);
          const versionKey = String(r.policy_version_id);
          if (!addonContexts.has(versionKey)) addonContexts.set(versionKey, await loadAddonContext(pool, versionKey, hostsOfVersion.get(versionKey) ?? [], 'current'));
          const hostLayer = await withAddons(pool, addonContexts.get(versionKey)!, String(r.host_id), input.ruleRows, input.sets);
          const result = compileHostPolicy({
            host: {
              id: r.host_id,
              hostname: r.hostname,
              mgmtIp: r.mgmt_ip ? String(r.mgmt_ip) : null,
              sshPort: r.ssh_port ? Number(r.ssh_port) : undefined,
              sshListenPort: r.ssh_listen_port ? Number(r.ssh_listen_port) : undefined,
              firewallBackend: firewallBackend(r.firewall_backend),
              interfaces: ifs.rows.map((i: any) => ({ name: i.name, role: i.role, enabled: i.enabled })),
            },
            policyInterfaceScope: input.policyInterfaceScope,
            rules: hostLayer.addonRows.length ? hostLayer.rows.map(input.toRule) : input.rules,
            sets: hostLayer.sets,
            baseline: { mgmtSshCidrs },
            protectedDestinations: await getProtectedDestinations(r.host_id),
            ...(await getDockerCompileInput(r.host_id)),
          });
          compiled = { sha256: result.sha256 };
        } catch (e: any) {
          if (e?.name !== 'CompileError') throw e;
          compiled = { error: e.message };
        }
      }
    }
    out.push({ ...base, ...judgeStaleness(base.appliedHash, compiled) });
  }
  return out;
}

export interface StalenessRunSummary {
  checked: number;
  current: number;
  outdated: number;
  errors: number;
  newlyOutdated: string[];
}

let running: Promise<StalenessRunSummary> | null = null;

/** Compute, store and report (audit + one notification for hosts that became outdated). Never overlaps itself. */
export function runStalenessCheck(opts: { compute?: () => Promise<HostStaleness[]> } = {}): Promise<StalenessRunSummary> {
  if (running) return running;
  running = doRun(opts.compute ?? computeStaleness).finally(() => {
    running = null;
  });
  return running;
}

async function doRun(compute: () => Promise<HostStaleness[]>): Promise<StalenessRunSummary> {
  const results = await compute();
  const prev = await pool.query(`SELECT host_id, deployment_id, status FROM host_policy_staleness`);
  const before = new Map<string, { deployment_id: string; status: string }>((prev.rows as any[]).map((p) => [p.host_id, p]));
  const summary: StalenessRunSummary = { checked: results.length, current: 0, outdated: 0, errors: 0, newlyOutdated: [] };
  const fresh: HostStaleness[] = [];

  for (const r of results) {
    if (r.status === 'current') summary.current++;
    else if (r.status === 'outdated') summary.outdated++;
    else summary.errors++;
    const was = before.get(r.hostId);
    // Its own try: a host (or deployment) deleted since the compute step fails the foreign key, and must not cost the
    // other hosts their result or the notification.
    try {
    const becameOutdated = r.status !== 'current' && !(was && was.status !== 'current' && was.deployment_id === r.deploymentId);
    await pool.query(
      `INSERT INTO host_policy_staleness (host_id, deployment_id, status, applied_hash, expected_hash, message, checked_at, outdated_since)
       VALUES ($1, $2, $3, $4, $5, $6, now(), CASE WHEN $3 <> 'current' THEN now() END)
       ON CONFLICT (host_id) DO UPDATE SET
         deployment_id = EXCLUDED.deployment_id, status = EXCLUDED.status, applied_hash = EXCLUDED.applied_hash,
         expected_hash = EXCLUDED.expected_hash, message = EXCLUDED.message, checked_at = now(),
         outdated_since = CASE WHEN EXCLUDED.status = 'current' THEN NULL
                               WHEN host_policy_staleness.deployment_id = EXCLUDED.deployment_id THEN COALESCE(host_policy_staleness.outdated_since, now())
                               ELSE now() END`,
      [r.hostId, r.deploymentId, r.status, r.appliedHash, r.expectedHash, r.message]
    );
    if (becameOutdated) {
      fresh.push(r);
      summary.newlyOutdated.push(r.hostname);
      await createAuditEvent({
        actorUserId: null,
        action: 'POLICY_OUT_OF_DATE',
        entityType: 'host',
        entityId: r.hostId,
        metadata: { hostname: r.hostname, deploymentId: r.deploymentId, policySetName: r.policySetName, versionNumber: r.versionNumber, status: r.status, message: r.message },
      });
    }
    } catch (e: any) {
      if (e?.code === '23503') continue; // deleted meanwhile
      // eslint-disable-next-line no-console
      console.error(`[Policy Staleness] could not store the result of ${r.hostname}:`, e?.message ?? e);
    }
  }
  // Hosts that no longer run a deployed policy (disabled, removed on expiry): drop their row.
  const seen = results.map((r) => r.hostId);
  await pool.query(`DELETE FROM host_policy_staleness WHERE NOT (host_id = ANY($1::uuid[]))`, [seen]);

  if (fresh.length > 0) {
    await sendNotification({
      eventType: 'POLICY_OUT_OF_DATE',
      subject: fresh.length === 1
        ? `Deployed policy is out of date on ${fresh[0].hostname}`
        : `Deployed policy is out of date on ${fresh.length} hosts`,
      body: {
        hostCount: fresh.length,
        hostnames: fresh.slice(0, NOTIFIED_HOSTS_MAX).map((f) => f.hostname),
        hosts: fresh.slice(0, NOTIFIED_HOSTS_MAX).map((f) => ({ hostname: f.hostname, policySetName: f.policySetName, versionNumber: f.versionNumber, status: f.status })),
        truncated: fresh.length > NOTIFIED_HOSTS_MAX,
        message: `${OUTDATED_MESSAGE}. Redeploy the version to these hosts to bring their rules up to date.`,
      },
    }).catch((e) => {
      // eslint-disable-next-line no-console
      console.error('[Policy Staleness] notification failed:', e?.message ?? e);
    });
  }
  return summary;
}

/** Stored result: hosts that are not current, with what they run (GET /api/compliance/outdated). */
export async function listOutdatedHosts(): Promise<any[]> {
  const { rows } = await pool.query(
    `SELECT s.host_id AS "hostId", h.hostname, s.status, s.message, s.checked_at AS "checkedAt", s.outdated_since AS "outdatedSince",
            s.deployment_id AS "deploymentId", d.policy_version_id AS "policyVersionId", pv.version_number AS "versionNumber",
            pv.status AS "versionStatus", ps.id AS "policySetId", ps.name AS "policySetName"
       FROM host_policy_staleness s
       JOIN hosts h ON h.id = s.host_id
       JOIN deployments d ON d.id = s.deployment_id
       JOIN policy_versions pv ON pv.id = d.policy_version_id
       JOIN policy_sets ps ON ps.id = pv.policy_set_id
      WHERE s.status <> 'current'
      ORDER BY ps.name, pv.version_number, h.hostname`
  );
  return rows;
}
