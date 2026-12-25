import { currentBaseVersionIdOrNull, layeredRuleRows } from './policy-layers.js';
import net from 'node:net';

import { compileHostPolicy, managementSshPort, firewallBackend, rulesetSizeWarning, type InterfaceScope, type PolicyRule } from '@segmentra/compiler';
import { pool } from '../db/pool.js';
import {
  cidrContains,
  cidrsOverlap,
  hostIpOnly,
  isValidCidr,
  isValidIp,
  portSpecIncludes,
} from './ip-utils.js';
import { createSourceResolver } from './source-resolver.js';
import { isSameProjectRule, sourceSetName } from './host-projects.js';
import { loadAddonContext, withAddons } from './policy-addons.js';
import { getManagementVlanCidrs, isManagementVlanError } from './management-vlan.js';
import { addDestinationSets, compilerDestination, getProtectedDestinations } from './forward-rules.js';
import { getDockerCompileInput } from './swarm.js';

export type SafetyErrorKind = 'compile_error' | 'management_vlan_invalid' | 'policy_version_not_found';

export interface SafetyCheckResult {
  safe: boolean;
  warnings: string[];
  errors: string[];
  sshAccessPreserved: boolean;
  /**
   * What each kind of entry in `errors` is about (deduplicated): `compile_error` (the policy does not compile for a
   * checked host), `management_vlan_invalid` (the management VLAN setting is dangling), `policy_version_not_found`.
   * None of them means "a rule blocks management SSH": the compiled baseline accepts it before any policy rule.
   */
  errorKinds: SafetyErrorKind[];
  blockingRules: Array<{
    ruleIndex: number;
    action: string;
    source: string;
    protocol: string;
    ports?: string;
    comment?: string;
  }>;
}

/**
 * Sources the compiler's management-SSH baseline accepts on the SSH port, per address family —
 * an exact mirror of prepareMgmt() in packages/compiler/src/compile.ts:
 *  - every management CIDR (of either family);
 *  - SSH from ANY IPv4 source when no management CIDR is configured at all, or when the host's
 *    mgmt_ip is IPv4 and no IPv4 management CIDR exists (fallbackV4);
 *  - SSH from ANY IPv6 source likewise (fallbackV6), e.g. an IPv6 mgmt_ip with a v4-only management VLAN.
 */
export function managementSshSources(
  mgmtSshCidrs: string[],
  mgmtIp: string | null | undefined
): { sources: string[]; v4: string[]; v6: string[]; fallbackV4: boolean; fallbackV6: boolean } {
  const valid = mgmtSshCidrs.map((c) => String(c).trim()).filter((c) => isValidCidr(c));
  const v4 = valid.filter((c) => net.isIP(c.split('/')[0]) === 4);
  const v6 = valid.filter((c) => net.isIP(c.split('/')[0]) === 6);
  const ip = mgmtIp ? String(mgmtIp).replace(/\/\d+$/, '').trim() : '';
  const family = ip ? net.isIP(ip) : 0;
  const none = valid.length === 0;
  const fallbackV4 = none || (family === 4 && v4.length === 0);
  const fallbackV6 = none || (family === 6 && v6.length === 0);
  const sources = [...v4, ...v6, ...(fallbackV4 ? ['0.0.0.0/0'] : []), ...(fallbackV6 ? ['::/0'] : [])];
  return { sources, v4, v6, fallbackV4, fallbackV6 };
}

function scopeOf(type: string | null | undefined, roles: unknown, names: unknown): InterfaceScope | undefined {
  if (type === 'ALL_INTERFACES') return { type: 'ALL_INTERFACES' };
  if (type === 'INTERFACE_NAME') return { type: 'INTERFACE_NAME', names: (names ?? []) as string[] };
  if (type === 'INTERFACE_ROLE') return { type: 'INTERFACE_ROLE', roles: (roles ?? []) as string[] };
  return undefined;
}

/**
 * Check whether deploying a policy version would preserve SSH access from the management
 * network, by evaluating the ordered rules against what the compiler emits: the inbound
 * management-SSH baseline comes before policy rules, and the output path accepts loopback and
 * established/related traffic before any OUT rule (nftables, iptables and UFW in the compiled
 * chains; firewalld in its own filter_OUTPUT before policies), so OUT/BOTH DENY rules cannot drop
 * the replies of management SSH.
 * Returns safety check result with warnings/errors.
 */
export async function checkDeploymentSafety(params: {
  policyVersionId: string;
  hostIds: string[];
  userIp?: string; // Optional: check if current user's IP would be blocked
}): Promise<SafetyCheckResult> {
  const result: SafetyCheckResult = {
    safe: true,
    warnings: [],
    errors: [],
    sshAccessPreserved: false,
    errorKinds: [],
    blockingRules: []
  };
  const addKind = (k: SafetyErrorKind) => { if (!result.errorKinds.includes(k)) result.errorKinds.push(k); };

  // Get management VLAN CIDRs (same source the deployment compiler uses for its baseline). A dangling setting (VLAN
  // deleted, subnet cleared) is an error: deployments refuse it instead of widening SSH to any source.
  let mgmtSshCidrs: string[] = [];
  try {
    mgmtSshCidrs = await getManagementVlanCidrs();
  } catch (e) {
    if (!isManagementVlanError(e)) throw e;
    result.errors.push(e.message);
    addKind('management_vlan_invalid');
    result.safe = false;
    return result;
  }

  if (mgmtSshCidrs.length === 0) {
    result.warnings.push(
      'No management VLAN subnet configured: the compiler falls back to allowing the SSH port from any source. ' +
        'Configure a management VLAN to restrict SSH and enable precise lockout analysis.'
    );
  }

  // Get policy version
  const policyRes = await pool.query(
    `SELECT interface_scope_type, interface_scope_roles, interface_scope_names
     FROM policy_versions WHERE id=$1`,
    [params.policyVersionId]
  );
  if (!policyRes.rows[0]) {
    result.errors.push('Policy version not found');
    addKind('policy_version_not_found');
    result.safe = false;
    return result;
  }

  const policy = policyRes.rows[0];
  const policyInterfaceScope =
    policy.interface_scope_type === 'ALL_INTERFACES'
      ? { type: 'ALL_INTERFACES' as const }
      : policy.interface_scope_type === 'INTERFACE_NAME'
        ? { type: 'INTERFACE_NAME' as const, names: (policy.interface_scope_names ?? []) as string[] }
        : { type: 'INTERFACE_ROLE' as const, roles: (policy.interface_scope_roles ?? []) as string[] };

  // Get rules, in evaluation order
  const rulesRes = { rows: await layeredRuleRows(pool, params.policyVersionId, await currentBaseVersionIdOrNull(pool, params.policyVersionId)) };

  // Resolve every rule's remote side to concrete addresses (same semantics as deployment).
  const resolve = createSourceResolver();
  const evalRules: EvalRule[] = [];
  // FORWARD rules filter traffic routed THROUGH the host; they never affect SSH to the host
  // itself, so they are only compiled (validated), not part of the lockout analysis.
  const forwardRows: any[] = [];
  const sets: Record<string, string[]> = {};
  const toEval = (r: any, addrs: string[], sameProject: boolean): EvalRule => ({
    id: r.id,
    orderIndex: Number(r.order_index),
    direction: (r.direction ?? 'IN') as 'IN' | 'OUT' | 'BOTH',
    action: r.action,
    protocol: r.protocol,
    ports: r.ports,
    sourceType: r.source_type,
    sourceValue: r.source_value,
    comment: r.comment,
    addrs,
    sameProject,
    usePolicyInterfaceScope: Boolean(r.use_policy_interface_scope),
    interfaceScope: scopeOf(r.interface_scope_type, r.interface_scope_roles, r.interface_scope_names),
  });
  for (const r of rulesRes.rows as any[]) {
    // "Same project only" sources differ per host: resolved in the host loop below.
    const sameProject = isSameProjectRule(r);
    const addrs = sameProject ? [] : await resolve(r.source_type, r.source_value);
    const setName = sourceSetName(r);
    if (r.source_type !== 'CIDR' && !sameProject) sets[setName] = addrs;
    if (r.direction === 'FORWARD') {
      forwardRows.push(r);
      continue;
    }
    evalRules.push(toEval(r, addrs, sameProject));
  }
  await addDestinationSets(forwardRows, sets);
  // Add-on policies the checked hosts are in scope of (services/policy-addons.ts), as a deployment would add them.
  const addonCtx = await loadAddonContext(pool, params.policyVersionId, params.hostIds, 'current');

  const userIp = params.userIp ? hostIpOnly(params.userIp.replace(/^::ffff:(?=\d+\.)/i, '')) : null;
  let allHostsPreserved = params.hostIds.length > 0;

  // Check each host
  for (const hostId of params.hostIds) {
    const hostRes = await pool.query(
      `SELECT h.id, h.hostname, h.mgmt_ip, h.ssh_port, h.ssh_listen_port, h.firewall_backend,
              COALESCE(json_agg(json_build_object('name', hi.name, 'role', hi.role, 'enabled', hi.enabled)) FILTER (WHERE hi.id IS NOT NULL), '[]') as interfaces
       FROM hosts h
       LEFT JOIN host_interfaces hi ON hi.host_id = h.id
       WHERE h.id=$1
       GROUP BY h.id`,
      [hostId]
    );

    if (!hostRes.rows[0]) continue;
    const host = hostRes.rows[0];
    // The port sshd listens on (hosts behind a port forward: ssh_listen_port), which is what the baseline rule opens.
    const sshPort = managementSshPort({ sshPort: host.ssh_port, sshListenPort: host.ssh_listen_port });

    // This host's "same project only" sets, and the rules as they evaluate on this host.
    const hostLayer = await withAddons(pool, addonCtx, String(host.id), rulesRes.rows as any[], sets);
    const projectSets = hostLayer.sets;
    const hostForwardRows = [...forwardRows, ...hostLayer.addonRows.filter((r: any) => r.direction === 'FORWARD')];
    const addonEval: EvalRule[] = [];
    for (const r of hostLayer.addonRows) {
      if (r.direction === 'FORWARD') continue;
      const sameProject = isSameProjectRule(r);
      addonEval.push(toEval(r, sameProject ? [] : await resolve(r.source_type, r.source_value), sameProject));
    }
    const hostRules: EvalRule[] = [...evalRules, ...addonEval].map((r) => r.sameProject
      ? { ...r, addrs: (projectSets[sourceSetName({ source_type: r.sourceType, source_value: r.sourceValue, source_same_project: true })] ?? []).map((a) => hostIpOnly(a)).filter((a): a is string => !!a) }
      : r);

    // 1) The policy must compile for this host at all (incl. FORWARD rules and protected devices).
    try {
      const protectedDestinations = await getProtectedDestinations(host.id);
      const compiled = compileHostPolicy({
        host: {
          id: host.id,
          hostname: host.hostname,
          mgmtIp: host.mgmt_ip ? String(host.mgmt_ip) : null,
          firewallBackend: firewallBackend(host.firewall_backend),
          interfaces: typeof host.interfaces === 'string' ? JSON.parse(host.interfaces) : (host.interfaces || []),
          sshPort,
        },
        policyInterfaceScope,
        rules: (hostRules.map((r) => ({
          id: r.id, // compiler tie-break key (same order as ORDER BY order_index, id)
          orderIndex: r.orderIndex,
          direction: r.direction,
          action: r.action,
          protocol: r.protocol,
          ports: r.ports,
          sourceType: r.sourceType,
          sourceValue: r.sourceValue,
          logMode: 'NONE' as const,
          comment: r.comment,
          // Same interface-scope resolution as the deployment compile (routes/deployments.ts).
          usePolicyInterfaceScope: r.usePolicyInterfaceScope,
          interfaceScope: r.interfaceScope,
          remote: r.sourceType === 'CIDR' ? { kind: 'CIDR' as const } : { kind: 'SET' as const, setName: sourceSetName({ source_type: r.sourceType, source_value: r.sourceValue, source_same_project: r.sameProject }) },
        })) as PolicyRule[]).concat(hostForwardRows.map((r: any) => ({
          id: r.id,
          orderIndex: Number(r.order_index),
          direction: 'FORWARD' as const,
          action: r.action,
          protocol: r.protocol,
          ports: r.ports,
          sourceType: r.source_type,
          sourceValue: r.source_value,
          logMode: 'NONE' as const,
          comment: r.comment,
          usePolicyInterfaceScope: Boolean(r.use_policy_interface_scope),
          interfaceScope: scopeOf(r.interface_scope_type, r.interface_scope_roles, r.interface_scope_names),
          remote: r.source_type === 'CIDR' ? { kind: 'CIDR' as const } : { kind: 'SET' as const, setName: sourceSetName(r) },
          ...compilerDestination(r),
        }))),
        sets: hostLayer.sets,
        baseline: { mgmtSshCidrs },
        protectedDestinations,
        ...(await getDockerCompileInput(host.id)),
      });
      // iptables / UFW have no address sets: one rule between two large tags becomes sources x destinations lines.
      const sizeWarning = rulesetSizeWarning(compiled, host.hostname);
      if (sizeWarning) result.warnings.push(sizeWarning);
    } catch (e: any) {
      result.errors.push(`Host ${host.hostname}: policy does not compile: ${e?.message ?? String(e)}`);
      addKind('compile_error');
      result.safe = false;
      allHostsPreserved = false;
      continue;
    }

    // Exactly the sources the compiled management-SSH baseline accepts for this host.
    const mgmt = managementSshSources(mgmtSshCidrs, host.mgmt_ip ? String(host.mgmt_ip) : null);
    if (mgmtSshCidrs.length > 0 && (mgmt.fallbackV4 || mgmt.fallbackV6)) {
      result.warnings.push(
        `Host ${host.hostname}: its management IP is IPv${mgmt.fallbackV6 ? 6 : 4} but the management VLAN has no ` +
          `IPv${mgmt.fallbackV6 ? 6 : 4} subnet, so the compiler allows SSH over IPv${mgmt.fallbackV6 ? 6 : 4} from any source`
      );
    }

    // 2) Inbound SSH. The compiler emits the management baseline (accept tcp/<sshPort> from the
    //    management CIDRs, or from anywhere when none are configured) BEFORE policy rules, so
    //    inbound DENY rules cannot cut management SSH. Report DENYs that target it anyway, since
    //    they will block SSH from every non-management source.
    for (const r of hostRules) {
      if (r.action !== 'DENY' || r.direction === 'OUT') continue;
      if (!protoCoversTcp(r.protocol) || !portSpecIncludes(r.ports, sshPort)) continue;
      const hitsMgmt = mgmt.sources.some((m) => r.addrs.some((a) => cidrsOverlap(a, m)));
      if (hitsMgmt) {
        result.warnings.push(
          `Host ${host.hostname}: rule #${r.orderIndex} denies inbound SSH (tcp/${sshPort}) from ${describe(r)}; ` +
            'management SSH stays open via the baseline rule, other sources will be blocked'
        );
      }
    }

    // 3) Outbound replies need no check: the compiled output path accepts established/related traffic before any
    //    OUT rule on every backend, so an OUT/BOTH DENY only blocks connections the host itself opens.


    // 4) The caller's own IP (proper CIDR containment, first match wins).
    if (userIp && isValidIp(userIp)) {
      const inbound = firstMatch(hostRules, (r) => r.direction !== 'OUT' && r.addrs.some((a) => cidrContains(a, userIp)));
      const userInMgmt = mgmt.sources.some((m) => cidrContains(m, userIp));
      if (inbound && inbound.action === 'DENY') {
        result.warnings.push(
          `Host ${host.hostname}: your IP (${userIp}) is denied inbound by rule #${inbound.orderIndex}` +
            (userInMgmt ? ' (management SSH remains allowed by the baseline)' : '')
        );
      } else if (!inbound && !userInMgmt) {
        result.warnings.push(
          `Host ${host.hostname}: your IP (${userIp}) is not in the management network and no rule allows it; ` +
            'inbound traffic from it (including SSH) will be dropped by the default policy'
        );
      }
    }
  }

  result.sshAccessPreserved = allHostsPreserved && result.errors.length === 0;
  return result;
}

type EvalRule = {
  id: string;
  orderIndex: number;
  direction: 'IN' | 'OUT' | 'BOTH';
  action: 'ALLOW' | 'DENY';
  protocol: 'tcp' | 'udp' | 'icmp' | 'any';
  ports: string | null;
  sourceType: 'CIDR' | 'TAG' | 'VLAN' | 'HOST';
  sourceValue: string;
  comment: string | null;
  addrs: string[];
  /** TAG source limited to the host's own project (addrs are filled per host). */
  sameProject: boolean;
  usePolicyInterfaceScope: boolean;
  interfaceScope?: InterfaceScope;
};

function protoCoversTcp(protocol: string): boolean {
  return protocol === 'tcp' || protocol === 'any';
}

function describe(r: EvalRule): string {
  const ports = r.ports ? `/${r.ports}` : '';
  return `${r.sourceType}:${r.sourceValue}${r.sameProject ? ' (same project)' : ''} ${r.protocol}${ports}`;
}

function firstMatch(rules: EvalRule[], pred: (r: EvalRule) => boolean): EvalRule | undefined {
  return rules.find(pred);
}
