import net from 'node:net';

import { pool } from '../db/pool.js';

/**
 * Evaluates if a policy version is high-risk based on heuristics:
 * - Wide interface scope + many targets
 * - Very broad source (internet-like) to sensitive ports
 * - Opening management/administrative access beyond the management VLAN
 * - Big "any/any" style rules
 * - FORWARD allows from a very broad source to devices behind a gateway (IoT/OT)
 * - FORWARD between two broad networks, the destination resolved when it is a VLAN / TAG / HOST / IoT asset
 * - Several ALLOW rules from the same very broad source that together cover a wide port range (splitWidePortRules)
 * Sensitive ports are SENSITIVE_PORTS plus the SSH ports hosts are managed on (`extraSensitivePorts`).
 */
export async function isPolicyVersionHighRisk(params: {
  policyVersionId: string;
  // Optional: how many hosts this will target (deployment target_count)
  targetCount?: number;
  /** Run the queries on this client (e.g. inside the caller's transaction) instead of the pool. */
  db?: RiskDb;
  /**
   * Ports that count as sensitive next to SENSITIVE_PORTS: the ssh_port values of the hosts the version targets.
   * Omitted = the distinct ssh_port values of all enabled hosts (read here), which covers every possible target.
   */
  extraSensitivePorts?: number[];
  /**
   * Addresses of non-CIDR FORWARD destinations, keyed by forwardDestinationKey(type, value). Omitted = resolved
   * here with `db` (resolveForwardDestinationsForRisk).
   */
  forwardDestinations?: Map<string, string[]>;
}): Promise<boolean> {
  const { policyVersionId, targetCount } = params;
  const db = params.db ?? pool;

  // 1) Load policy version + rules
  const [vRes, rRes] = await Promise.all([
    db.query(
      `SELECT interface_scope_type
       FROM policy_versions
       WHERE id = $1`,
      [policyVersionId]
    ),
    db.query(
      `SELECT action, protocol, ports, source_type, source_value, direction, destination_type, destination_value
       FROM policy_rules
       WHERE policy_version_id = $1`,
      [policyVersionId]
    )
  ]);

  const version = vRes.rows[0];
  if (!version) return false;
  const rules = rRes.rows;

  // 2) Heuristic 1: ALL_INTERFACES + many targets
  if (
    version.interface_scope_type === 'ALL_INTERFACES' &&
    typeof targetCount === 'number' &&
    targetCount >= 20 // tune threshold
  ) {
    return true;
  }

  const extraSensitivePorts = params.extraSensitivePorts ?? (await enabledHostSshPorts(db));
  const forwardDestinations = params.forwardDestinations ?? (await resolveForwardDestinationsForRisk(db, rules));

  // "Internet-wide" sources: the address list (normalised, see parseCidrForRisk) covers at least as much as a /8
  // (IPv4) or a /16 (IPv6), in total, so 0.0.0.0/000 or two /9 halves count like 0.0.0.0/0.
  function isVeryBroadCidr(value: string): boolean {
    return isVeryBroadSource(value);
  }

  // "sensitive" ports to watch (you can expand/tune)
  function allowsSensitivePort(ports: string | null): boolean {
    return explicitPortsIncludeSensitive(ports, extraSensitivePorts);
  }

  // Get management VLAN CIDRs for SSH access check
  const mgmtVlanRes = await db.query(
    `SELECT value FROM system_settings WHERE key='management_vlan_id'`
  );
  const mgmtVlanId = mgmtVlanRes.rows[0]?.value || null;
  const mgmtCidrs = new Set<string>();
  if (mgmtVlanId) {
    const vlanRes = await db.query(`SELECT subnet FROM vlans WHERE id=$1`, [mgmtVlanId]);
    if (vlanRes.rows[0]?.subnet) {
      mgmtCidrs.add(vlanRes.rows[0].subnet);
    }
  }

  // Helper to check if a CIDR source is (only) the management VLAN, compared in normalised form
  const mgmtKeys = new Set([...mgmtCidrs].map((c) => cidrKey(c)).filter((k): k is string => !!k));
  function isManagementCidr(value: string): boolean {
    const parts = String(value).split(',').map((c) => c.trim()).filter(Boolean);
    return parts.length > 0 && parts.every((c) => {
      const k = cidrKey(c);
      return k !== null && mgmtKeys.has(k);
    });
  }

  // 3) The port thresholds below are per rule; rules that only together open "every port" count the same.
  if (splitWidePortRules(rules)) return true;

  // 4) Scan rules for various high-risk patterns
  for (const r of rules) {
    const action: string = r.action;
    const proto: string = r.protocol;
    const ports: string | null = r.ports;
    const sourceType: string = r.source_type;
    const sourceValue: string = r.source_value;

    // Only consider ALLOW rules for "opening things up"
    if (action !== 'ALLOW') continue;

    // (0) FORWARD: opening protected devices (IoT/OT behind a gateway) to "anywhere". Any
    //     FORWARD destination may be a protected device (IOT_ASSET, or a TAG/VLAN/CIDR/HOST
    //     covering one), so a very broad source is high-risk whatever the destination.
    if (r.direction === 'FORWARD' && sourceType === 'CIDR' && isVeryBroadCidr(sourceValue)) {
      return true;
    }

    // (a) Very broad CIDR to sensitive ports
    if (
      sourceType === 'CIDR' &&
      isVeryBroadCidr(sourceValue) &&
      (allowsSensitivePort(ports) || isWidePortRange(ports))
    ) {
      return true;
    }

    // (a2) tcp/udp with NO port restriction from anywhere = every port of that protocol
    if (
      (proto === 'tcp' || proto === 'udp') &&
      (!ports || !String(ports).trim() || isWidePortRange(ports)) &&
      sourceType === 'CIDR' &&
      isVeryBroadCidr(sourceValue)
    ) {
      return true;
    }

    // (b) Any/any style
    if (
      proto === 'any' &&
      (isWidePortRange(ports) || !ports) &&
      (sourceType === 'CIDR' && isVeryBroadCidr(sourceValue))
    ) {
      return true;
    }

    // (c) SSH/management ports from "anywhere" (not just mgmt VLAN). A rule without ports (tcp with no ports, or
    //     protocol any) opens every port, the sensitive ones included. Outbound rules only count with explicit
    //     sensitive ports (as before): "allow out any to X" does not open management access to this host.
    const inbound = (r.direction ?? 'IN') !== 'OUT';
    const coversSensitive = (proto === 'tcp' && allowsSensitivePort(ports)) || (inbound && coversSensitivePortsWithoutList(proto, ports));
    if (coversSensitive) {
      if (sourceType === 'CIDR') {
        // If it's a very broad CIDR or not the management VLAN, it's high-risk
        if (isVeryBroadCidr(sourceValue) || !isManagementCidr(sourceValue)) {
          return true;
        }
      } else if (sourceType === 'TAG' || sourceType === 'VLAN') {
        // TAG/VLAN sources that aren't the management VLAN are potentially risky
        // For now, we'll be conservative and mark TAG/VLAN sources as risky for SSH
        // (could be refined to check if the TAG/VLAN is the management VLAN)
        return true;
      }
    }

    // (d) FORWARD between broad networks: a source of at least a /16 (IPv4) or /48 (IPv6) routed to "any" or to a
    //     destination of at least that size, whatever the ports (the gateway opens one large network to another).
    //     A VLAN / TAG / HOST / IoT asset destination counts by the addresses it resolves to (a VLAN's subnet).
    if (r.direction === 'FORWARD' && sourceType === 'CIDR' && isBroadForwardCidr(sourceValue)) {
      const destination = r.destination_type === 'CIDR'
        ? String(r.destination_value ?? '')
        : (forwardDestinations.get(forwardDestinationKey(r.destination_type, r.destination_value)) ?? []).join(',');
      if (isBroadForwardCidr(destination)) return true;
    }
  }

  return false;
}

type RiskDb = { query: (text: string, params?: any[]) => Promise<{ rows: any[] }> };

/**
 * High-risk for a DEPLOYMENT: the deployed version, or the base version or an add-on version recorded with it
 * (services/policy-layers.ts, policy-addons.ts). Their rules reach the same hosts, so they are judged with the same
 * target count and SSH ports. `main` is the deployed version alone (the only one whose is_high_risk flag the caller
 * may set); `reasons` is the text for deployments.approval_reason, naming the layer.
 */
export async function isDeploymentHighRisk(params: {
  policyVersionId: string;
  basePolicyVersionId?: string | null;
  addonPolicyVersionIds?: string[] | null;
  targetCount?: number;
  extraSensitivePorts?: number[];
  db?: RiskDb;
}): Promise<{ highRisk: boolean; main: boolean; reasons: string[] }> {
  const db = params.db ?? pool;
  const judge = (policyVersionId: string) =>
    isPolicyVersionHighRisk({ policyVersionId, targetCount: params.targetCount, extraSensitivePorts: params.extraSensitivePorts, db });
  const reasons: string[] = [];
  const main = await judge(params.policyVersionId);
  if (main) reasons.push('High-risk policy version or target count');
  const layers = [
    ...(params.basePolicyVersionId ? [{ id: String(params.basePolicyVersionId), kind: 'base policy' }] : []),
    ...(params.addonPolicyVersionIds ?? []).map((id) => ({ id: String(id), kind: 'add-on policy' })),
  ];
  for (const layer of layers) {
    if (!(await judge(layer.id))) continue;
    const { rows } = await db.query(
      `SELECT ps.name, pv.version_number FROM policy_versions pv JOIN policy_sets ps ON ps.id = pv.policy_set_id WHERE pv.id = $1`,
      [layer.id]
    );
    reasons.push(`High-risk rules or target count in ${layer.kind} "${rows[0]?.name ?? layer.id}"${rows[0] ? ` v${rows[0].version_number}` : ''}`);
  }
  // The layers end up in one ruleset: ports split over them open as much as in one version. Only when no layer is
  // high-risk alone (then the deployment needs its approval anyway).
  if (reasons.length === 0 && layers.length > 0) {
    const { rows } = await db.query(
      `SELECT action, protocol, ports, source_type, source_value, direction FROM policy_rules WHERE policy_version_id = ANY($1::uuid[])`,
      [[params.policyVersionId, ...layers.map((l) => l.id)]]
    );
    if (splitWidePortRules(rows)) {
      reasons.push(`The policy, its base policy and its add-on policies together open more than ${WIDE_PORT_COUNT} ports to a very broad source`);
    }
  }
  return { highRisk: reasons.length > 0, main, reasons };
}

/**
 * True when ALLOW rules from one very broad CIDR source, same direction and protocol (tcp / udp), together list more
 * than WIDE_PORT_COUNT ports: one rule with those ports would be high-risk, so the same ports split over several
 * rules are too. A BOTH rule counts for IN and for OUT. Rules without a port list are judged per rule.
 */
export function splitWidePortRules(
  rules: Array<{ action?: string | null; protocol?: string | null; ports?: string | null; source_type?: string | null; source_value?: string | null; direction?: string | null }>
): boolean {
  const groups = new Map<string, string[]>();
  for (const r of rules) {
    if (r.action !== 'ALLOW' || r.source_type !== 'CIDR') continue;
    if (r.protocol !== 'tcp' && r.protocol !== 'udp') continue;
    const ports = String(r.ports ?? '').trim();
    const source = String(r.source_value ?? '');
    if (!ports || !isVeryBroadSource(source)) continue;
    const direction = r.direction ?? 'IN';
    for (const d of direction === 'BOTH' ? ['IN', 'OUT'] : [direction]) {
      const key = `${d}|${r.protocol}|${broadSourceKey(source)}`;
      const list = groups.get(key);
      if (list) list.push(ports);
      else groups.set(key, [ports]);
    }
  }
  for (const list of groups.values()) {
    if (list.length > 1 && isWidePortRange(list.join(','))) return true;
  }
  return false;
}

/** One key for the same source however it is written: any / *, or the sorted normalised CIDRs. */
function broadSourceKey(value: string): string {
  const parts = String(value).split(',').map((c) => c.trim()).filter(Boolean);
  if (parts.some((c) => /^(any|\*)$/i.test(c))) return 'any';
  return [...new Set(parts.map((c) => cidrKey(c) ?? c.toLowerCase()))].sort().join(',');
}

/** Ports whose exposure beyond the management VLAN makes a version high-risk (SSH, databases, RDP). */
export const SENSITIVE_PORTS = [22, 5432, 3306, 1433, 3389];

/** A port list covering more than this many ports counts as "every port" (wide), however it is written. */
export const WIDE_PORT_COUNT = 10000;

/** Ranges of an explicit port list ("22", "20-25,80"); parts that are not a port or range are ignored. */
function portRanges(ports: string | null | undefined): Array<[number, number]> {
  if (!ports) return [];
  const out: Array<[number, number]> = [];
  for (const p of String(ports).split(',').map((x) => x.trim()).filter(Boolean)) {
    const [a, b] = p.split('-').map((x) => parseInt(x.trim(), 10));
    if (Number.isNaN(a)) continue;
    const end = b === undefined || Number.isNaN(b) ? a : b;
    out.push([Math.max(0, Math.min(a, end)), Math.min(65535, Math.max(a, end))]);
  }
  return out;
}

/** How many distinct ports (0-65535) an explicit port list covers; overlapping ranges count once. */
export function coveredPortCount(ports: string | null | undefined): number {
  const ranges = portRanges(ports).sort((x, y) => x[0] - y[0]);
  let total = 0;
  let end = -1;
  for (const [a, b] of ranges) {
    if (b <= end) continue;
    total += b - Math.max(a, end + 1) + 1;
    end = b;
  }
  return total;
}

/**
 * True when an explicit port list covers more than WIDE_PORT_COUNT ports in total: "1-65535", and equally
 * "1-21,23-65535" or any other list that leaves out a few ports. Null/empty = no explicit list = false.
 */
export function isWidePortRange(ports: string | null | undefined): boolean {
  return coveredPortCount(ports) > WIDE_PORT_COUNT;
}

/**
 * True when an explicit port list ("22", "20-25,80") includes a sensitive port: SENSITIVE_PORTS or one of
 * `extraSensitivePorts` (the SSH ports of the hosts concerned). Null/empty = no explicit list = false.
 */
export function explicitPortsIncludeSensitive(ports: string | null | undefined, extraSensitivePorts: readonly number[] = []): boolean {
  const sensitive = [...SENSITIVE_PORTS, ...extraSensitivePorts.map(Number).filter((n) => Number.isInteger(n) && n > 0 && n <= 65535)];
  return portRanges(ports).some(([a, end]) => sensitive.some((s) => s >= a && s <= end));
}

/**
 * The distinct SSH ports of enabled hosts: the one Segmentra connects to, and the one sshd listens on behind a port
 * forward (ssh_listen_port). Opening one of them is opening management access.
 */
export async function enabledHostSshPorts(db: RiskDb = pool): Promise<number[]> {
  const { rows } = await db.query(`SELECT DISTINCT p AS ssh_port FROM hosts, unnest(ARRAY[ssh_port, ssh_listen_port]) AS p WHERE enabled = true AND p IS NOT NULL`);
  return rows.map((r: any) => Number(r.ssh_port)).filter((n: number) => Number.isInteger(n) && n > 0 && n <= 65535);
}

/** The SSH ports of the given hosts (deployment targets), for `extraSensitivePorts`. */
export async function hostSshPorts(hostIds: string[], db: RiskDb = pool): Promise<number[]> {
  if (hostIds.length === 0) return [];
  const { rows } = await db.query(`SELECT DISTINCT p AS ssh_port FROM hosts, unnest(ARRAY[ssh_port, ssh_listen_port]) AS p WHERE id = ANY($1::uuid[]) AND p IS NOT NULL`, [hostIds]);
  return rows.map((r: any) => Number(r.ssh_port)).filter((n: number) => Number.isInteger(n) && n > 0 && n <= 65535);
}

export function forwardDestinationKey(type: string | null | undefined, value: string | null | undefined): string {
  return `${String(type ?? '').toUpperCase()}:${String(value ?? '').trim().toLowerCase()}`;
}

/**
 * Addresses of the non-CIDR FORWARD destinations of `rules`, with the semantics of services/forward-rules.ts
 * (VLAN: its subnet, else its enabled hosts and IoT assets; TAG: enabled hosts and IoT assets carrying it; HOST:
 * mgmt_ip; IOT_ASSET: its address), read through `db` so rows written in the caller's transaction are seen.
 * A reference that is not a uuid or no longer exists resolves to nothing.
 */
export async function resolveForwardDestinationsForRisk(
  db: RiskDb,
  rules: Array<{ direction?: string | null; destination_type?: string | null; destination_value?: string | null }>
): Promise<Map<string, string[]>> {
  const out = new Map<string, string[]>();
  const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
  for (const r of rules) {
    const type = String(r.destination_type ?? '').toUpperCase();
    if (r.direction !== 'FORWARD' || !type || type === 'CIDR') continue;
    const key = forwardDestinationKey(type, r.destination_value);
    if (out.has(key)) continue;
    const id = String(r.destination_value ?? '').trim();
    let addresses: unknown[] = [];
    if (uuid.test(id)) {
      if (type === 'VLAN') {
        const v = await db.query(`SELECT subnet FROM vlans WHERE id = $1::uuid`, [id]);
        if (v.rows[0]?.subnet) addresses = [v.rows[0].subnet];
        else {
          addresses = (await db.query(
            `SELECT host(mgmt_ip) AS ip FROM hosts WHERE vlan_id = $1::uuid AND mgmt_ip IS NOT NULL AND enabled = true
             UNION ALL
             SELECT ip_address AS ip FROM iot_assets WHERE vlan_id = $1::uuid AND ip_address IS NOT NULL AND enabled = true`,
            [id]
          )).rows.map((x: any) => x.ip);
        }
      } else if (type === 'TAG') {
        addresses = (await db.query(
          `SELECT host(h.mgmt_ip) AS ip FROM hosts h JOIN host_tags ht ON ht.host_id = h.id
            WHERE ht.tag_id = $1::uuid AND h.mgmt_ip IS NOT NULL AND h.enabled = true
           UNION ALL
           SELECT ia.ip_address AS ip FROM iot_assets ia JOIN iot_asset_tags iat ON iat.asset_id = ia.id
            WHERE iat.tag_id = $1::uuid AND ia.ip_address IS NOT NULL AND ia.enabled = true`,
          [id]
        )).rows.map((x: any) => x.ip);
      } else if (type === 'HOST') {
        addresses = (await db.query(`SELECT host(mgmt_ip) AS ip FROM hosts WHERE id = $1::uuid AND mgmt_ip IS NOT NULL`, [id])).rows.map((x: any) => x.ip);
      } else if (type === 'IOT_ASSET') {
        addresses = (await db.query(`SELECT ip_address AS ip FROM iot_assets WHERE id = $1::uuid AND ip_address IS NOT NULL`, [id])).rows.map((x: any) => x.ip);
      }
    }
    out.set(key, addresses.map((a) => String(a ?? '').trim()).filter((a) => parseCidrForRisk(a) !== null));
  }
  return out;
}

/**
 * True when a rule without a port list opens every sensitive port: tcp with no ports, or protocol any (= tcp and
 * udp, every port). udp and icmp never cover the (tcp) sensitive ports.
 */
export function coversSensitivePortsWithoutList(protocol: string | null | undefined, ports: string | null | undefined): boolean {
  const noPorts = ports === null || ports === undefined || String(ports).trim() === '';
  if (protocol === 'any') return true;
  return protocol === 'tcp' && noPorts;
}

/** FORWARD "broad network" threshold: any / *, or a list covering at least a /16 (IPv4) or a /48 (IPv6). */
export function isBroadForwardCidr(value: string): boolean {
  return coversAtLeast(value, 16, 48);
}

type ParsedCidr = { family: 4 | 6; start: bigint; size: bigint };

/**
 * Parse an address or CIDR the way the compiler applies it (prefix as a number, host bits masked off).
 * Returns null for anything that is not an address/CIDR.
 */
export function parseCidrForRisk(raw: string): ParsedCidr | null {
  const [addr, prefixText, ...rest] = String(raw).trim().split('/');
  if (rest.length) return null;
  if (addr.includes('%')) return null;
  const family = net.isIP(addr);
  if (family !== 4 && family !== 6) return null;
  const bits = family === 4 ? 32 : 128;
  if (prefixText !== undefined && !/^\d{1,3}$/.test(prefixText)) return null;
  const prefix = prefixText === undefined ? bits : Number(prefixText);
  if (prefix < 0 || prefix > bits) return null;
  const value = family === 4 ? ipv4ToBigInt(addr) : ipv6ToBigInt(addr);
  if (value === null) return null;
  const size = 1n << BigInt(bits - prefix);
  return { family, start: (value / size) * size, size };
}

/** Normalised text of a CIDR (family, network, prefix size), for comparisons. */
export function cidrKey(raw: string): string | null {
  const p = parseCidrForRisk(raw);
  return p ? `${p.family}:${p.start}:${p.size}` : null;
}

/**
 * True when a CIDR source value (one CIDR, a comma-separated list, or any / *) covers, in total and after merging
 * overlaps, at least a /8 of IPv4 or a /16 of IPv6.
 */
export function isVeryBroadSource(value: string): boolean {
  return coversAtLeast(value, 8, 16);
}

/** A CIDR list (or any / *) covering, after merging overlaps, at least a /v4Prefix of IPv4 or a /v6Prefix of IPv6. */
function coversAtLeast(value: string, v4Prefix: number, v6Prefix: number): boolean {
  if (!value) return false;
  const parts = String(value).split(',').map((c) => c.trim()).filter(Boolean);
  if (parts.some((c) => /^(any|\*)$/i.test(c))) return true;
  const byFamily: Record<4 | 6, Array<[bigint, bigint]>> = { 4: [], 6: [] };
  for (const c of parts) {
    const p = parseCidrForRisk(c);
    if (p) byFamily[p.family].push([p.start, p.start + p.size]);
  }
  const covered = (ranges: Array<[bigint, bigint]>) => {
    ranges.sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0));
    let total = 0n;
    let curStart: bigint | null = null;
    let curEnd = 0n;
    for (const [s, e] of ranges) {
      if (curStart === null || s > curEnd) {
        if (curStart !== null) total += curEnd - curStart;
        curStart = s;
        curEnd = e;
      } else if (e > curEnd) {
        curEnd = e;
      }
    }
    if (curStart !== null) total += curEnd - curStart;
    return total;
  };
  return covered(byFamily[4]) >= 1n << BigInt(32 - v4Prefix) || covered(byFamily[6]) >= 1n << BigInt(128 - v6Prefix);
}

function ipv4ToBigInt(addr: string): bigint | null {
  const parts = addr.split('.').map((x) => Number(x));
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return null;
  return parts.reduce((acc, n) => (acc << 8n) + BigInt(n), 0n);
}

function ipv6ToBigInt(addr: string): bigint | null {
  let a = addr;
  // embedded IPv4 tail (::ffff:10.0.0.1)
  const v4 = /(\d+\.\d+\.\d+\.\d+)$/.exec(a);
  if (v4) {
    const n = ipv4ToBigInt(v4[1]);
    if (n === null) return null;
    a = a.slice(0, -v4[1].length) + `${(n >> 16n).toString(16)}:${(n & 0xffffn).toString(16)}`;
  }
  const halves = a.split('::');
  if (halves.length > 2) return null;
  const head = halves[0] ? halves[0].split(':') : [];
  const tail = halves.length === 2 && halves[1] ? halves[1].split(':') : [];
  const missing = 8 - head.length - tail.length;
  if (halves.length === 1 ? missing !== 0 : missing < 0) return null;
  const groups = [...head, ...Array(halves.length === 2 ? missing : 0).fill('0'), ...tail];
  if (groups.length !== 8) return null;
  let out = 0n;
  for (const g of groups) {
    if (!/^[0-9a-fA-F]{1,4}$/.test(g)) return null;
    out = (out << 16n) + BigInt(parseInt(g, 16));
  }
  return out;
}
