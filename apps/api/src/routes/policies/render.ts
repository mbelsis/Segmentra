import { currentBaseVersionIdOrNull, layeredRuleRows } from '../../services/policy-layers.js';
import { Router } from 'express';

import { compileHostPolicy, firewallBackend, type RuleDirection } from '@segmentra/compiler';

import { pool } from '../../db/pool.js';
import { requireAuth, requireRole } from '../../middleware/auth.js';
import { addDestinationSets, compilerDestination, getProtectedDestinations } from '../../services/forward-rules.js';
import { getDockerCompileInput } from '../../services/swarm.js';
import { getManagementVlanCidrs, isManagementVlanError } from '../../services/management-vlan.js';
import { RULE_ORDER_SQL } from '../../lib/policy-editors.js';
import { isSameProjectRule, sourceSetName } from '../../services/host-projects.js';
import { type AddonSelection, loadAddonContext, deploymentAddons, withAddons } from '../../services/policy-addons.js';

export const policyRenderRouter = Router();
policyRenderRouter.use(requireAuth);

/** The base version and the add-on versions a preview uses: those of `deploymentId` when given, else today's. */
async function layersForRender(versionId: string, hostId: string, deploymentId: string | null): Promise<{ baseId: string | null; addonIds: AddonSelection }> {
  if (deploymentId && /^[0-9a-f-]{36}$/i.test(deploymentId)) {
    const d = await pool.query(`SELECT d.base_policy_version_id, d.addon_policy_version_ids, dh.applied_addon_version_ids
      FROM deployments d JOIN deployment_hosts dh ON dh.deployment_id = d.id
      WHERE d.id = $1 AND d.policy_version_id = $2 AND dh.host_id = $3`, [deploymentId, versionId, hostId]);
    if (d.rows[0]) return { baseId: d.rows[0].base_policy_version_id ?? null, addonIds: deploymentAddons(d.rows[0]) };
  }
  return { baseId: await currentBaseVersionIdOrNull(pool, versionId), addonIds: 'current' };
}

policyRenderRouter.get('/policy-versions/:versionId/render/host/:hostId', requireRole('operator', 'approver', 'admin'), async (req, res) => {
  const { versionId, hostId } = req.params;

  const layers = await layersForRender(versionId, hostId, typeof req.query.deploymentId === 'string' ? req.query.deploymentId : null);
  const [hostRes, ifRes, vRes, rRes] = await Promise.all([
    pool.query(`SELECT id, hostname, mgmt_ip, ssh_port, ssh_listen_port, firewall_backend FROM hosts WHERE id=$1`, [hostId]),
    pool.query(`SELECT name, role, enabled FROM host_interfaces WHERE host_id=$1`, [hostId]),
    pool.query(
      `SELECT interface_scope_type, interface_scope_roles, interface_scope_names
       FROM policy_versions WHERE id=$1`,
      [versionId]
    ),
    // With the base set's newest approved version underneath (policy layering), as a deployment created now would.
    // ?deploymentId= (Active Rules): the base version that deployment of this version recorded instead.
    layeredRuleRows(pool, versionId, layers.baseId).then((rows) => ({ rows })),
  ]);

  if (!hostRes.rows[0] || !vRes.rows[0]) return res.status(404).json({ error: 'not_found' });

  const backendRaw = String(hostRes.rows[0].firewall_backend ?? 'auto');
  const backend = firewallBackend(backendRaw);

  const v = vRes.rows[0];
  const policyInterfaceScope =
    v.interface_scope_type === 'ALL_INTERFACES'
      ? { type: 'ALL_INTERFACES' as const }
      : v.interface_scope_type === 'INTERFACE_NAME'
        ? { type: 'INTERFACE_NAME' as const, names: (v.interface_scope_names ?? []) as string[] }
        : { type: 'INTERFACE_ROLE' as const, roles: (v.interface_scope_roles ?? []) as string[] };

  // Resolve TAG/VLAN/HOST to concrete IP lists and compile to nft sets (per-host bundle later)
  const sets: Record<string, string[]> = {};
  async function resolveRemote(ruleRow: any): Promise<{ kind: 'CIDR' } | { kind: 'SET'; setName: string }> {
    if (ruleRow.source_type === 'CIDR') return { kind: 'CIDR' };

    const setName = sourceSetName(ruleRow);
    // Same-project TAG sources are added after every shared set (below), as generateBundle does.
    if (sets[setName] || isSameProjectRule(ruleRow)) return { kind: 'SET', setName };

    let ips: string[] = [];
    if (ruleRow.source_type === 'HOST') {
      const h = await pool.query(`SELECT mgmt_ip FROM hosts WHERE id=$1`, [ruleRow.source_value]);
      if (h.rows[0]?.mgmt_ip) ips = [String(h.rows[0].mgmt_ip)];
    } else if (ruleRow.source_type === 'TAG') {
      const q = await pool.query(
        `SELECT h.mgmt_ip FROM hosts h
         JOIN host_tags ht ON ht.host_id=h.id
         WHERE ht.tag_id=$1 AND h.mgmt_ip IS NOT NULL AND h.enabled=true
         ORDER BY h.mgmt_ip`,
        [ruleRow.source_value]
      );
      ips = q.rows.map((x) => String(x.mgmt_ip));
    } else if (ruleRow.source_type === 'VLAN') {
      const q = await pool.query(
        `SELECT mgmt_ip FROM hosts WHERE vlan_id=$1 AND mgmt_ip IS NOT NULL AND enabled=true ORDER BY mgmt_ip`,
        [ruleRow.source_value]
      );
      ips = q.rows.map((x) => String(x.mgmt_ip));
    }

    // Same as the deployment bundle (generateBundle in routes/deployments.ts): a TAG/VLAN/HOST selector that currently
    // resolves to no address compiles to an empty set (the rule matches nothing), so the preview shows exactly what a
    // deployment would apply instead of failing with a 500.
    sets[setName] = ips;
    return { kind: 'SET', setName };
  }

  // Sets are resolved one rule after the other, in rule order: the compiler declares them in insertion order, so
  // resolving them concurrently would give a ruleset (and hash) that differs from the deployment bundle's.
  const remotes = new Map<string, Awaited<ReturnType<typeof resolveRemote>>>();
  for (const r of rRes.rows) remotes.set(r.id, await resolveRemote(r));

  await addDestinationSets(rRes.rows, sets);
  // Plus the add-on policies this host is in scope of, exactly as generateBundle adds them.
  const addonCtx = await loadAddonContext(pool, versionId, [hostId], layers.addonIds);
  const hostLayer = await withAddons(pool, addonCtx, hostId, rRes.rows, sets);

  const rules = await Promise.all(
    hostLayer.rows.map(async (r) => {
    const ruleScope =
      r.interface_scope_type === 'ALL_INTERFACES'
        ? { type: 'ALL_INTERFACES' as const }
        : r.interface_scope_type === 'INTERFACE_NAME'
          ? { type: 'INTERFACE_NAME' as const, names: (r.interface_scope_names ?? []) as string[] }
          : r.interface_scope_type === 'INTERFACE_ROLE'
            ? { type: 'INTERFACE_ROLE' as const, roles: (r.interface_scope_roles ?? []) as string[] }
            : undefined;

    const remote = remotes.get(r.id) ?? (r.source_type === 'CIDR' ? { kind: 'CIDR' as const } : { kind: 'SET' as const, setName: sourceSetName(r) });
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
  })
  );
  const protectedDestinations = await getProtectedDestinations(hostId);

  // Management VLAN (SSH baseline): same helper as the deployment bundle, so a dangling setting fails the preview
  // the way it fails a deployment instead of silently showing SSH open to any source.
  let mgmtSshCidrs: string[];
  try {
    mgmtSshCidrs = await getManagementVlanCidrs();
  } catch (e) {
    if (!isManagementVlanError(e)) throw e;
    return res.status(422).json({ error: 'management_vlan_invalid', message: (e as Error).message });
  }

  let compiled: ReturnType<typeof compileHostPolicy>;
  try {
  compiled = compileHostPolicy({
    host: {
      id: hostRes.rows[0].id,
      hostname: hostRes.rows[0].hostname,
      mgmtIp: hostRes.rows[0].mgmt_ip ? String(hostRes.rows[0].mgmt_ip) : null,
      sshPort: hostRes.rows[0].ssh_port ? Number(hostRes.rows[0].ssh_port) : undefined,
      sshListenPort: hostRes.rows[0].ssh_listen_port ? Number(hostRes.rows[0].ssh_listen_port) : undefined,
      firewallBackend: backend,
      interfaces: ifRes.rows.map((i) => ({ name: i.name, role: i.role, enabled: i.enabled }))
    },
    policyInterfaceScope,
    rules,
    sets: hostLayer.sets,
    baseline: { mgmtSshCidrs },
    protectedDestinations,
    ...(await getDockerCompileInput(hostId))
  });
  } catch (e: any) {
    // The bundle fails just that host with this message; the preview reports it the same way instead of a 500.
    if (e?.name !== 'CompileError') throw e;
    return res.status(422).json({ error: 'compile_error', message: `Policy compile error: ${e.message}` });
  }

  res.json({ backend: compiled.backend, sha256: compiled.sha256, text: compiled.text });
});

