import net from 'node:net';

import { pool } from '../db/pool.js';

/**
 * Evaluates if a policy version is high-risk based on heuristics:
 * - Wide interface scope + many targets
 * - Very broad source (internet-like) to sensitive ports
 * - Opening management/administrative access beyond the management VLAN
 * - Big "any/any" style rules
 * - FORWARD allows from a very broad source to devices behind a gateway (IoT/OT)
 */
export async function isPolicyVersionHighRisk(params: {
  policyVersionId: string;
  // Optional: how many hosts this will target (deployment target_count)
  targetCount?: number;
  /** Run the queries on this client (e.g. inside the caller's transaction) instead of the pool. */
  db?: { query: (text: string, params?: any[]) => Promise<{ rows: any[] }> };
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

  // Helper: parse ports into ranges
  function isWidePortRange(ports: string | null): boolean {
    if (!ports) return false;
    const p = ports.trim();
    if (!p) return false;
    // quick checks – you can tighten this later
    if (p === '1-65535' || p === '0-65535') return true;
    // multiple entries: "22,80,443" or "1-65535,8080"
    const parts = p.split(',').map(x => x.trim());
    return parts.some(part => part === '1-65535' || part === '0-65535');
  }

  // "Internet-wide" sources: the address list (normalised, see parseCidrForRisk) covers at least as much as a /8
  // (IPv4) or a /16 (IPv6), in total, so 0.0.0.0/000 or two /9 halves count like 0.0.0.0/0.
  function isVeryBroadCidr(value: string): boolean {
    return isVeryBroadSource(value);
  }

  // "sensitive" ports to watch (you can expand/tune)
  const sensitivePorts = new Set(['22', '5432', '3306', '1433', '3389']);
  function allowsSensitivePort(ports: string | null): boolean {
    if (!ports) return false;
    const parts = ports.split(',').map(x => x.trim());
    for (const p of parts) {
      if (sensitivePorts.has(p)) return true;
      // Check for ranges that include sensitive ports (e.g., "20-25" includes 22)
      if (p.includes('-')) {
        const [start, end] = p.split('-').map(x => parseInt(x.trim(), 10));
        if (!isNaN(start) && !isNaN(end)) {
          for (const sensitivePort of Array.from(sensitivePorts).map(Number)) {
            if (sensitivePort >= start && sensitivePort <= end) return true;
          }
        }
      }
    }
    return false;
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

  // 3) Scan rules for various high-risk patterns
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

    // (c) SSH/management ports from "anywhere" (not just mgmt VLAN)
    if (proto === 'tcp' && allowsSensitivePort(ports)) {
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
  }

  return false;
}

type ParsedCidr = { family: 4 | 6; start: bigint; size: bigint };

/**
 * Parse an address or CIDR the way the compiler applies it (prefix as a number, host bits masked off).
 * Returns null for anything that is not an address/CIDR.
 */
export function parseCidrForRisk(raw: string): ParsedCidr | null {
  const [addr, prefixText, ...rest] = String(raw).trim().split('/');
  if (rest.length) return null;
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
  return covered(byFamily[4]) >= 1n << 24n || covered(byFamily[6]) >= 1n << 112n;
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
