import crypto from 'node:crypto';
import { isIP } from 'node:net';

export type FirewallBackend = 'nftables' | 'iptables' | 'firewalld' | 'ufw';

export function firewallBackend(value: unknown): FirewallBackend {
  if (value === 'iptables' || value === 'firewalld' || value === 'ufw') return value;
  return 'nftables';
}

export type InterfaceScope =
  | { type: 'ALL_INTERFACES' }
  | { type: 'INTERFACE_ROLE'; roles: string[] }
  | { type: 'INTERFACE_NAME'; names: string[] };

export type RuleDirection = 'IN' | 'OUT' | 'BOTH' | 'FORWARD';

export type DestinationType = 'CIDR' | 'TAG' | 'VLAN' | 'HOST' | 'IOT_ASSET';

export type PolicyRule = {
  /**
   * Stable rule id (database id), optional. Only used to break ties between rules with the same orderIndex,
   * so the compiled output never depends on the order the rules were passed in (see sortRules).
   */
  id?: string | null;
  orderIndex: number;
  /**
   * IN/OUT/BOTH: traffic to/from the host itself (input/output chains).
   * FORWARD: traffic routed THROUGH the host (forward chain); requires `destination`.
   * Interface scopes do not apply to FORWARD rules.
   */
  direction: RuleDirection;
  action: 'ALLOW' | 'DENY';
  protocol: 'tcp' | 'udp' | 'icmp' | 'any';
  ports?: string | null;
  sourceType: 'CIDR' | 'TAG' | 'VLAN' | 'HOST';
  sourceValue: string; // CIDR string OR UUID for tag/vlan/host
  logMode: 'NONE' | 'LOG' | 'LOG_RATE_LIMITED';
  comment?: string | null;
  usePolicyInterfaceScope: boolean;
  interfaceScope?: InterfaceScope;
  remote: { kind: 'CIDR' } | { kind: 'SET'; setName: string };
  /** FORWARD rules only: destination type/value as stored on the rule. */
  destinationType?: DestinationType | null;
  /** CIDR (or comma-separated CIDRs / "any") for destinationType CIDR; otherwise the entity id. */
  destinationValue?: string | null;
  /**
   * FORWARD rules only (required there, must be absent otherwise): CIDR = use destinationValue,
   * SET = resolved addresses in `sets[setName]` (and `${setName}_v6` in nft).
   */
  destination?: { kind: 'CIDR' } | { kind: 'SET'; setName: string } | null;
};

export type Host = {
  id: string;
  hostname: string;
  mgmtIp: string | null;
  firewallBackend: FirewallBackend;
  interfaces: Array<{ name: string; role: string; enabled: boolean }>;
  /** SSH port Segmentra connects to (inventory). Used for the management baseline rule unless sshListenPort is set. Defaults to 22. */
  sshPort?: number | null;
  /**
   * Port sshd listens on on the host itself, when it differs from the port Segmentra connects to (a port forward
   * through a NAT gateway or bastion: Segmentra dials gateway:2222, the host's sshd listens on 22). The management
   * baseline rule filters on the host, so it must name this port. Unset / null: sshPort is used.
   */
  sshListenPort?: number | null;
};

/**
 * Docker Swarm node profile. A Swarm node must always reach its peers on the cluster ports,
 * otherwise the overlay network breaks (nodes keep showing Ready while traffic through the routing
 * mesh fails), so these are allowed in the baseline, ahead of any policy rule.
 */
export type SwarmProfile = {
  role: 'manager' | 'worker';
  /** Addresses (IPs/CIDRs) of the OTHER nodes of the same swarm. */
  peerCidrs: string[];
  /** Overlay networks created with --opt encrypted use IPsec ESP (IP protocol 50) between nodes. */
  encryptedOverlay?: boolean;
};

export type CompileInput = {
  host: Host;
  policyInterfaceScope: InterfaceScope;
  rules: PolicyRule[];
  sets: Record<string, string[]>; // setName -> IP/CIDR elements (IPv4 and/or IPv6)
  baseline: {
    mgmtSshCidrs: string[];
  };
  logOnlyMode?: boolean; // When true, log all traffic but don't block
  /**
   * Verdict for inbound traffic no rule matched (default 'DROP'). With 'ACCEPT'
   * the nft input chain policy is accept and the iptables SEGMENTRA-IN chain
   * ends with RETURN (the rest of INPUT and its policy decide).
   */
  defaultInputAction?: 'DROP' | 'ACCEPT';
  /**
   * Addresses (IPs/CIDRs) of devices protected by this host acting as a gateway (IoT assets
   * assigned to it). Forwarded traffic TO these addresses is dropped unless a FORWARD rule
   * allows it; other forwarded traffic is not affected. Forwarding is only filtered when the
   * host has FORWARD rules or protected destinations; otherwise the output is unchanged.
   */
  protectedDestinations?: string[];
  /** Docker Swarm node: always allow the cluster ports from the other nodes (see SwarmProfile). */
  swarm?: SwarmProfile | null;
  /**
   * Apply the inbound (IN/BOTH) rules also to traffic that Docker publishes with DNAT (published
   * container ports and the Swarm routing mesh). Those packets are forwarded, never reach INPUT,
   * so INPUT rules cannot restrict them. Traffic from Docker's own bridges is not affected, and
   * unmatched DNAT traffic follows defaultInputAction. Not applied in log-only mode.
   */
  dockerPublishedPorts?: boolean;
};

export type CompileOutput = {
  backend: FirewallBackend;
  /**
   * nft -f script (nftables, replaces only table inet segmentra) or an
   * `iptables-restore --noflush` fragment declaring only the SEGMENTRA-IN /
   * SEGMENTRA-OUT (and, when forwarding is filtered, SEGMENTRA-FWD) chains
   * (iptables, IPv4 only). The executor adds the INPUT/OUTPUT(/FORWARD) jumps.
   */
  text: string;
  /** sha256 of `text`; for iptables of `text + '\n#ip6\n' + ip6tablesRules` (both families are one artifact). */
  sha256: string;
  /**
   * iptables backend only: `ip6tables-restore --noflush` fragment for IPv6 traffic.
   * Undefined for the nftables backend (the inet table covers both families).
   */
  ip6tablesRules?: string;
};

/** Thrown when policy input is invalid or cannot be compiled safely. */
export class CompileError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'CompileError';
  }
}

/** Name of the nftables table Segmentra owns. Nothing outside this table is touched. */
export const NFT_TABLE_NAME = 'segmentra';

function sha256(text: string): string {
  return crypto.createHash('sha256').update(text, 'utf8').digest('hex');
}

// ---------------------------------------------------------------------------
// Validation / sanitization helpers
// ---------------------------------------------------------------------------

type Family = 4 | 6;
type Addr = { text: string; family: Family };

function ipv4ToInt(a: string): number {
  return a.split('.').reduce((acc, o) => ((acc << 8) | Number(o)) >>> 0, 0) >>> 0;
}
function intToIpv4(n: number): string {
  return [24, 16, 8, 0].map((s) => (n >>> s) & 255).join('.');
}

function ipv6ToBigInt(addr: string): bigint {
  let s = addr;
  if (s.includes('.')) {
    const i = s.lastIndexOf(':');
    const n = ipv4ToInt(s.slice(i + 1));
    s = s.slice(0, i + 1) + (n >>> 16).toString(16) + ':' + (n & 0xffff).toString(16);
  }
  let groups: string[];
  if (s.includes('::')) {
    const [head, tail] = s.split('::');
    const h = head ? head.split(':') : [];
    const t = tail ? tail.split(':') : [];
    groups = [...h, ...Array(8 - h.length - t.length).fill('0'), ...t];
  } else {
    groups = s.split(':');
  }
  return groups.reduce((acc, g) => (acc << 16n) | BigInt(parseInt(g, 16)), 0n);
}

function bigIntToIpv6(n: bigint): string {
  const groups: number[] = [];
  for (let i = 7; i >= 0; i--) groups.push(Number((n >> BigInt(i * 16)) & 0xffffn));
  // Find the longest run of zero groups (length >= 2) to compress
  let bestStart = -1;
  let bestLen = 0;
  for (let i = 0; i < 8; ) {
    if (groups[i] !== 0) { i++; continue; }
    let j = i;
    while (j < 8 && groups[j] === 0) j++;
    if (j - i > bestLen && j - i >= 2) { bestStart = i; bestLen = j - i; }
    i = j;
  }
  const hex = groups.map((g) => g.toString(16));
  if (bestStart === -1) return hex.join(':');
  const left = hex.slice(0, bestStart).join(':');
  const right = hex.slice(bestStart + bestLen).join(':');
  return `${left}::${right}`;
}

/**
 * Strictly parse an IPv4/IPv6 address with optional prefix length.
 * Host bits are masked off so nft interval sets accept the element.
 */
function parseAddr(raw: string, what: string): Addr {
  const value = String(raw ?? '').trim();
  const m = /^([0-9A-Fa-f.:]+)(?:\/(\d{1,3}))?$/.exec(value);
  if (!m) throw new CompileError(`Invalid ${what}: "${value}"`);
  const ip = m[1];
  const family = isIP(ip);
  if (family !== 4 && family !== 6) throw new CompileError(`Invalid ${what}: "${value}"`);
  const max = family === 4 ? 32 : 128;
  if (m[2] === undefined) {
    return { family, text: family === 4 ? ip : bigIntToIpv6(ipv6ToBigInt(ip)) };
  }
  const prefix = Number(m[2]);
  if (!Number.isInteger(prefix) || prefix < 0 || prefix > max) {
    throw new CompileError(`Invalid prefix length in ${what}: "${value}"`);
  }
  if (family === 4) {
    const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
    return { family, text: `${intToIpv4((ipv4ToInt(ip) & mask) >>> 0)}/${prefix}` };
  }
  const mask = prefix === 0 ? 0n : ((1n << 128n) - 1n) ^ ((1n << BigInt(128 - prefix)) - 1n);
  return { family, text: `${bigIntToIpv6(ipv6ToBigInt(ip) & mask)}/${prefix}` };
}

/**
 * Sanitize/validate a single CIDR/IP value. Never returns an empty string and
 * never allows separators; throws CompileError on anything that is not a
 * strict IPv4/IPv6 address with optional prefix.
 */
function sanitizeCidr(value: string): string {
  return parseAddr(value, 'address').text;
}

/**
 * Parse a CIDR-type rule source/destination. Accepts a single address, a comma-separated
 * list of addresses, or the keyword "any" (returns null = no address match).
 */
function parseAddrList(value: string, what: string): Addr[] | null {
  const v = String(value ?? '').trim();
  if (/^(any|\*)$/i.test(v)) return null;
  const parts = v.split(',').map((p) => p.trim()).filter((p) => p.length > 0);
  if (parts.length === 0) throw new CompileError(`Invalid ${what}: "${v}"`);
  return dedupeAddrs(parts.map((p) => parseAddr(p, what)));
}

function dedupeAddrs(addrs: Addr[]): Addr[] {
  const seen = new Set<string>();
  return addrs.filter((a) => (seen.has(a.text) ? false : (seen.add(a.text), true)));
}

/** Network (as bigint) and prefix length of a normalized address. */
function addrNet(a: Addr): { net: bigint; prefix: number } {
  const [ip, p] = a.text.split('/');
  const max = a.family === 4 ? 32 : 128;
  return { net: a.family === 4 ? BigInt(ipv4ToInt(ip)) : ipv6ToBigInt(ip), prefix: p === undefined ? max : Number(p) };
}

/** True when `inner` lies entirely inside `outer` (same family). */
function addrContains(outer: Addr, inner: Addr): boolean {
  if (outer.family !== inner.family) return false;
  const o = addrNet(outer);
  const i = addrNet(inner);
  if (o.prefix > i.prefix) return false;
  const bits = BigInt(outer.family === 4 ? 32 : 128);
  const hostBits = bits - BigInt(o.prefix);
  return i.net >> hostBits === o.net >> hostBits;
}

/**
 * Drop every address that is fully covered by another address of the same list (e.g. 10.1.0.0/16 next to 10.0.0.0/8).
 * Older nft versions refuse overlapping intervals in an anonymous set (`{ 10.0.0.0/8, 10.1.0.0/16 }`), and for iptables
 * the covered entry is only a redundant rule. The matched traffic is unchanged; the remaining order is the input order.
 */
function collapseCovered(addrs: Addr[]): Addr[] {
  const list = dedupeAddrs(addrs);
  return list.filter((a, i) => !list.some((b, j) => j !== i && addrContains(b, a) && (addrNet(b).prefix < addrNet(a).prefix || j < i)));
}

const PORTS_RE = /^\d{1,5}(-\d{1,5})?(\s*,\s*\d{1,5}(-\d{1,5})?)*$/;

/** Validate a port spec and return merged, sorted [low, high] ranges. */
function parsePorts(spec: string): Array<[number, number]> {
  const s = String(spec).trim();
  if (!PORTS_RE.test(s)) throw new CompileError(`Invalid port specification: "${s}"`);
  const ranges: Array<[number, number]> = s.split(',').map((p) => {
    const [a, b] = p.trim().split('-');
    const lo = Number(a);
    const hi = b === undefined ? lo : Number(b);
    if (lo < 1 || lo > 65535 || hi < 1 || hi > 65535) {
      throw new CompileError(`Port out of range (1-65535): "${p.trim()}"`);
    }
    if (lo > hi) throw new CompileError(`Invalid port range (low > high): "${p.trim()}"`);
    return [lo, hi];
  });
  ranges.sort((x, y) => x[0] - y[0]);
  const merged: Array<[number, number]> = [];
  for (const r of ranges) {
    const last = merged[merged.length - 1];
    if (last && r[0] <= last[1] + 1) last[1] = Math.max(last[1], r[1]);
    else merged.push([r[0], r[1]]);
  }
  return merged;
}

const IFACE_RE = /^[A-Za-z0-9_.:@-]{1,15}$/;
function validateInterfaceName(name: string): string {
  if (!IFACE_RE.test(String(name))) throw new CompileError(`Invalid interface name: "${name}"`);
  return name;
}

const SET_NAME_RE = /^[A-Za-z][A-Za-z0-9_]{0,63}$/;
function validateSetName(name: string): string {
  if (!SET_NAME_RE.test(String(name))) throw new CompileError(`Invalid set name: "${name}"`);
  return name;
}

/**
 * Byte limits of the free-text fields the backends accept. They are UTF-8 BYTE limits in the kernel /
 * netlink attributes, not character limits, so a comment in Greek, CJK or with emoji must be cut by bytes.
 *  - nft rule comment: 128 bytes (NFTNL_UDATA_COMMENT_MAXLEN).
 *  - nft log prefix: 127 bytes + NUL (NF_LOG_PREFIXLEN 128); the text is "<body>: ", so body <= 125.
 *  - iptables --log-prefix: 29 bytes; body <= 27 (+ ": ").
 *  - iptables --comment: 255 bytes (XT_MAX_COMMENT_LEN 256 incl. NUL).
 */
/** User rule comments are pre-cut to this; every use site then applies its own limit (with margin). */
const RULE_COMMENT_MAX_BYTES = 120;
const NFT_COMMENT_MAX_BYTES = 120;
const NFT_LOG_PREFIX_BODY_MAX_BYTES = 120;
const IPT_LOG_PREFIX_BODY_MAX_BYTES = 27;
const IPT_COMMENT_MAX_BYTES = 255;

/** Cut a string to at most `maxBytes` UTF-8 bytes without splitting a code point (or surrogate pair). */
export function truncateUtf8(value: string, maxBytes: number): string {
  let bytes = 0;
  let out = '';
  for (const ch of value) { // iterates by code point: a surrogate pair is one step
    const cp = ch.codePointAt(0)!;
    const n = cp < 0x80 ? 1 : cp < 0x800 ? 2 : cp < 0x10000 ? 3 : 4;
    if (bytes + n > maxBytes) break;
    bytes += n;
    out += ch;
  }
  return out;
}

/**
 * Strip quotes, backslashes, `$`, newlines and control chars; limit to `maxBytes` UTF-8 bytes.
 * `$` starts a variable reference even inside a quoted nft string (`log prefix "a $b"` fails to load).
 */
function sanitizeText(value: string | null | undefined, maxBytes: number): string {
  const cleaned = String(value ?? '')
    // Lone surrogates would be encoded as U+FFFD (3 bytes) and are never meaningful text.
    .replace(/[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/g, '\uFFFD')
    // All control characters (C0, DEL and C1, incl. U+0085 NEL) and the Unicode line/paragraph separators: JavaScript's
    // \s does not match U+0085, but Python's str.splitlines() and other line-based tools on the host treat it as a line
    // break, so a comment containing one could otherwise become a separate rule line.
    .replace(/[\p{Cc}\p{Zl}\p{Zp}"'`\\$]/gu, ' ')
    .replace(/\s+/g, ' ')
    .trim();
  return truncateUtf8(cleaned, maxBytes).trim();
}

function validateSshPort(port: number | null | undefined, what = 'SSH port'): number {
  if (port === undefined || port === null) return 22;
  const p = Number(port);
  if (!Number.isInteger(p) || p < 1 || p > 65535) throw new CompileError(`Invalid ${what}: "${port}"`);
  return p;
}

function resolveInterfaceNames(host: Host, scope: InterfaceScope): string[] {
  let names: string[];
  if (scope.type === 'ALL_INTERFACES') return [];
  if (scope.type === 'INTERFACE_NAME') {
    names = scope.names;
    // A name the host does not have gives a rule that never matches: a DENY scoped to it would silently block nothing.
    // Hosts without recorded interfaces cannot be checked and keep the names as given.
    const known = new Set(host.interfaces.map((i) => i.name));
    if (known.size > 0 && names.length > 0 && !names.some((n) => known.has(n))) {
      throw new CompileError(
        `Interface scope matches no interface on host ${sanitizeText(host.hostname, 80)}: none of the listed interface names ` +
          `(${sanitizeText(names.join(', '), 200)}) is among the host's recorded interfaces ` +
          `(${sanitizeText(Array.from(known).join(', '), 200)}). Refusing to compile, because the rule would never match.`
      );
    }
  } else {
    // Sorted: the inventory rows come in no fixed order, and the order of the names is part of the output (and its
    // hash). Without this the same host and policy could compile to two hashes and look "out of date".
    // Only here: the order of an INTERFACE_NAME scope is stored with the approved version and is kept as written.
    names = host.interfaces
      .filter((i) => i.enabled && scope.roles.includes(i.role))
      .map((i) => i.name)
      .sort();
  }
  const resolved = Array.from(new Set(names.map(validateInterfaceName)));
  // An empty list means "all interfaces" to the callers, so a scope that matches nothing must never reach them:
  // it would silently turn an interface-restricted rule into an unrestricted one.
  if (resolved.length === 0) {
    const what = scope.type === 'INTERFACE_ROLE' ? `interface role(s) ${scope.roles.join(', ') || '(none)'}` : 'the listed interface names';
    throw new CompileError(
      `Interface scope matches no interface on host ${sanitizeText(host.hostname, 80)}: ${what} resolved to nothing ` +
        '(a role needs an enabled interface with that role on the host). Refusing to compile, because the rule would apply to all interfaces.'
    );
  }
  return resolved;
}

// ---------------------------------------------------------------------------
// Shared pre-processing
// ---------------------------------------------------------------------------

type PreparedSets = Record<string, { v4: string[]; v6: string[] }>;

/** Numeric order of normalized addresses (family, address, prefix length): set contents never depend on input order. */
function compareAddr(a: Addr, b: Addr): number {
  if (a.family !== b.family) return a.family - b.family;
  const [ia, pa] = a.text.split('/');
  const [ib, pb] = b.text.split('/');
  const max = a.family === 4 ? 32 : 128;
  const na = a.family === 4 ? BigInt(ipv4ToInt(ia)) : ipv6ToBigInt(ia);
  const nb = b.family === 4 ? BigInt(ipv4ToInt(ib)) : ipv6ToBigInt(ib);
  if (na !== nb) return na < nb ? -1 : 1;
  return (pa === undefined ? max : Number(pa)) - (pb === undefined ? max : Number(pb));
}

function sortedAddrs(addrs: Addr[]): Addr[] {
  return [...addrs].sort(compareAddr);
}

/**
 * Rules in evaluation order: orderIndex, then the rule id (when both rules carry one), then input position.
 * Two rules sharing an orderIndex (ALLOW and DENY on the same traffic) therefore always compile the same way.
 */
function sortRules(rules: PolicyRule[]): PolicyRule[] {
  return rules
    .map((r, i) => ({ r, i }))
    .sort((a, b) => {
      if (a.r.orderIndex !== b.r.orderIndex) return a.r.orderIndex - b.r.orderIndex;
      const ia = a.r.id == null ? null : String(a.r.id);
      const ib = b.r.id == null ? null : String(b.r.id);
      if (ia !== null && ib !== null && ia !== ib) return ia < ib ? -1 : 1;
      return a.i - b.i;
    })
    .map((x) => x.r);
}

function prepareSets(sets: Record<string, string[]>): PreparedSets {
  // No prototype: a lookup of a set that was not passed must give undefined, also for names like "constructor".
  const out: PreparedSets = Object.create(null);
  for (const [name, elements] of Object.entries(sets ?? {})) {
    validateSetName(name);
    const addrs = sortedAddrs(dedupeAddrs((elements ?? []).map((e) => parseAddr(e, `element of set ${name}`))));
    out[name] = {
      v4: addrs.filter((a) => a.family === 4).map((a) => a.text),
      v6: addrs.filter((a) => a.family === 6).map((a) => a.text)
    };
  }
  return out;
}

type MgmtBaseline = { port: number; v4: string[]; v6: string[]; fallbackV4: boolean; fallbackV6: boolean };

export function managementSshPort(host: Pick<CompileInput['host'], 'sshPort' | 'sshListenPort'>): number {
  // The rule runs on the host: it must match the port sshd listens on there, not the forwarded port Segmentra dials.
  const connectPort = validateSshPort(host.sshPort);
  return host.sshListenPort == null
    ? connectPort : validateSshPort(host.sshListenPort, 'SSH listen port');
}

function prepareMgmt(input: CompileInput): MgmtBaseline {
  const port = managementSshPort(input.host);
  const addrs = dedupeAddrs((input.baseline?.mgmtSshCidrs ?? []).map((c) => parseAddr(c, 'management SSH CIDR')));
  const v4 = addrs.filter((a) => a.family === 4).map((a) => a.text);
  const v6 = addrs.filter((a) => a.family === 6).map((a) => a.text);
  let mgmtFamily: number = 0;
  if (input.host.mgmtIp) {
    const ip = String(input.host.mgmtIp).replace(/\/\d+$/, '').trim();
    mgmtFamily = isIP(ip);
  }
  // Never lock the host out: if no management CIDRs are configured, allow the
  // SSH port from anywhere. Also do so for the management IP's address family
  // if no management CIDR of that family exists.
  const none = addrs.length === 0;
  return {
    port,
    v4,
    v6,
    fallbackV4: none || (mgmtFamily === 4 && v4.length === 0),
    fallbackV6: none || (mgmtFamily === 6 && v6.length === 0)
  };
}

type RuleTarget = {
  family: Family | null; // null = family-agnostic (source "any")
  /** nft address match without direction keyword, e.g. "@set" or "10.0.0.0/8" or "{ a, b }" */
  nftAddr: string | null;
  /** iptables address list for this target (empty array = no address match) */
  iptAddrs: string[];
};

/**
 * Resolve a rule's remote side into per-family targets. Empty sets produce no
 * target (a rule matching an empty set matches nothing, so it is skipped).
 */
function resolveTargets(r: PolicyRule, sets: PreparedSets): RuleTarget[] {
  return resolveAddressSpec(r.remote, r.sourceValue, sets, 'source address');
}

/** Destination side of a FORWARD rule (same semantics as resolveTargets). */
function resolveDestTargets(r: PolicyRule, sets: PreparedSets): RuleTarget[] {
  if (!r.destination) throw new CompileError(`Rule #${r.orderIndex}: FORWARD rules require a destination`);
  return resolveAddressSpec(r.destination, String(r.destinationValue ?? ''), sets, 'destination address');
}

function resolveAddressSpec(
  spec: { kind: 'CIDR' } | { kind: 'SET'; setName: string },
  cidrValue: string,
  sets: PreparedSets,
  what: string
): RuleTarget[] {
  if (spec.kind === 'SET') {
    const name = validateSetName(spec.setName);
    const s = sets[name] ?? { v4: [], v6: [] };
    const targets: RuleTarget[] = [];
    if (s.v4.length > 0) targets.push({ family: 4, nftAddr: `@${name}`, iptAddrs: s.v4 });
    if (s.v6.length > 0) targets.push({ family: 6, nftAddr: `@${name}_v6`, iptAddrs: s.v6 });
    return targets;
  }
  const parsed = parseAddrList(cidrValue, what);
  if (parsed === null) return [{ family: null, nftAddr: null, iptAddrs: [] }];
  const list = collapseCovered(parsed);
  const targets: RuleTarget[] = [];
  for (const fam of [4, 6] as Family[]) {
    const items = list.filter((a) => a.family === fam).map((a) => a.text);
    if (items.length === 0) continue;
    targets.push({
      family: fam,
      nftAddr: items.length === 1 ? items[0] : `{ ${items.join(', ')} }`,
      iptAddrs: items
    });
  }
  return targets;
}

function ruleScope(r: PolicyRule, input: CompileInput): InterfaceScope {
  return r.usePolicyInterfaceScope ? input.policyInterfaceScope : r.interfaceScope ?? input.policyInterfaceScope;
}

function rulePorts(r: PolicyRule): Array<[number, number]> | null {
  const raw = r.ports == null ? '' : String(r.ports).trim();
  if (raw === '') return null;
  if (r.protocol !== 'tcp' && r.protocol !== 'udp') {
    throw new CompileError(
      `Rule #${r.orderIndex}: ports "${raw}" require protocol tcp or udp (got "${r.protocol}"); ` +
        'refusing to silently widen the rule to all ports'
    );
  }
  return parsePorts(raw);
}

function validateRuleEnums(r: PolicyRule): void {
  if (!['IN', 'OUT', 'BOTH', 'FORWARD'].includes(r.direction)) throw new CompileError(`Rule #${r.orderIndex}: invalid direction "${r.direction}"`);
  if (r.direction === 'FORWARD') {
    if (!r.destination || (r.destination.kind !== 'CIDR' && r.destination.kind !== 'SET')) {
      throw new CompileError(`Rule #${r.orderIndex}: FORWARD rules require a destination`);
    }
    if (r.destination.kind === 'CIDR' && String(r.destinationValue ?? '').trim() === '') {
      throw new CompileError(`Rule #${r.orderIndex}: FORWARD rule has an empty destination address`);
    }
  } else if (r.destination) {
    throw new CompileError(`Rule #${r.orderIndex}: only FORWARD rules may have a destination (direction "${r.direction}")`);
  }
  if (!['ALLOW', 'DENY'].includes(r.action)) throw new CompileError(`Rule #${r.orderIndex}: invalid action "${r.action}"`);
  if (!['tcp', 'udp', 'icmp', 'any'].includes(r.protocol)) throw new CompileError(`Rule #${r.orderIndex}: invalid protocol "${r.protocol}"`);
}

// ---------------------------------------------------------------------------
// Forwarding (FORWARD rules + protected destinations)
// ---------------------------------------------------------------------------

/** nft set names holding the protected destinations (declared only when non-empty). */
export const NFT_PROTECTED_SET_V4 = 'protected_v4';
export const NFT_PROTECTED_SET_V6 = 'protected_v6';

type ProtectedDests = { v4: string[]; v6: string[] };

function prepareProtected(input: CompileInput, sets: PreparedSets): ProtectedDests {
  for (const reserved of ['protected', NFT_PROTECTED_SET_V4, NFT_PROTECTED_SET_V6]) {
    if (Object.prototype.hasOwnProperty.call(sets, reserved)) {
      throw new CompileError(`Set name "${reserved}" is reserved for protected destinations`);
    }
  }
  const raw = input.protectedDestinations ?? [];
  if (!Array.isArray(raw)) throw new CompileError('protectedDestinations must be an array of addresses');
  const addrs = sortedAddrs(dedupeAddrs(raw.map((a) => parseAddr(a, 'protected destination address'))));
  return {
    v4: addrs.filter((a) => a.family === 4).map((a) => a.text),
    v6: addrs.filter((a) => a.family === 6).map((a) => a.text)
  };
}

/** Forwarding is filtered when the host has FORWARD rules, protected destinations or published-port rules. */
function forwardingEnabled(input: CompileInput, prot: ProtectedDests): boolean {
  return (
    input.rules.some((r) => r.direction === 'FORWARD') ||
    prot.v4.length > 0 ||
    prot.v6.length > 0 ||
    input.dockerPublishedPorts === true
  );
}

// --- Docker Swarm / published ports ------------------------------------------------------------

type SwarmAllow = { label: string; proto: 'tcp' | 'udp' | 'esp'; port?: number };

/** Ports a Swarm node needs from its peers: 2377/tcp (managers), 7946/tcp+udp, 4789/udp, ESP if encrypted. */
export function swarmAllows(sw: SwarmProfile): SwarmAllow[] {
  const allows: SwarmAllow[] = [
    { label: 'swarm_gossip_tcp', proto: 'tcp', port: 7946 },
    { label: 'swarm_gossip_udp', proto: 'udp', port: 7946 },
    { label: 'swarm_vxlan', proto: 'udp', port: 4789 }
  ];
  if (sw.role === 'manager') allows.unshift({ label: 'swarm_manager', proto: 'tcp', port: 2377 });
  if (sw.encryptedOverlay) allows.push({ label: 'swarm_overlay_esp', proto: 'esp' });
  return allows;
}

/**
 * Ports a Swarm node opens TO its peers. Every node (also a worker) connects to the managers on 2377/tcp, and the peer
 * list does not say which peers are managers, so 2377 is allowed towards all peers on every node. Labels differ from the
 * inbound ones (swarm_out_*).
 */
export function swarmOutAllows(sw: SwarmProfile): SwarmAllow[] {
  const allows: SwarmAllow[] = [
    { label: 'swarm_out_manager', proto: 'tcp', port: 2377 },
    { label: 'swarm_out_gossip_tcp', proto: 'tcp', port: 7946 },
    { label: 'swarm_out_gossip_udp', proto: 'udp', port: 7946 },
    { label: 'swarm_out_vxlan', proto: 'udp', port: 4789 }
  ];
  if (sw.encryptedOverlay) allows.push({ label: 'swarm_out_overlay_esp', proto: 'esp' });
  return allows;
}

/** ICMPv6 MLD types (query, report, done, MLDv2 report), numeric: every nft / ip6tables version knows them by number. */
const IPV6_MLD_TYPES = [130, 131, 132, 143];
/** Destinations of the host's own DHCPv6 client requests (All_DHCP_Relay_Agents_and_Servers, link-local servers). */
const DHCPV6_SERVER_DESTS = ['ff02::1:2', 'fe80::/10'];

/** Peer addresses of one family (validated, deduplicated). */
function swarmPeers(sw: SwarmProfile | null | undefined, fam: Family): string[] {
  if (!sw) return [];
  if (sw.role !== 'manager' && sw.role !== 'worker') throw new CompileError(`Invalid Swarm role "${String(sw.role)}"`);
  return sortedAddrs(collapseCovered(sw.peerCidrs.map((p) => parseAddr(p, 'Swarm peer address'))))
    .filter((a) => a.family === fam)
    .map((a) => a.text);
}

/** Interfaces of Docker's own bridges: traffic from containers/overlay gateways is not "external". */
const DOCKER_INTERNAL_IFACES = { ipt: ['docker0', 'docker_gwbridge', 'br-+'], nft: ['docker0', 'docker_gwbridge', 'br-*'] };
/**
 * Docker-published traffic is DNAT'd to a container and forwarded OUT of one of Docker's bridges
 * (docker0 / user-defined br-*; the Swarm routing mesh forwards into the ingress sandbox via
 * docker_gwbridge). The published-port rules and their catch-all default only apply to DNAT'd packets
 * leaving through those bridges, so DNAT traffic of other tools (libvirt/LXC port forwards, gateways
 * with their own DNAT, Kubernetes) is not caught and reaches the user's FORWARD rules unchanged.
 */
const DOCKER_EGRESS_IFACES = DOCKER_INTERNAL_IFACES;
/** nft chain holding the published-port rules; jumped to from the forward chain for Docker egress only. */
const NFT_PUBLISHED_CHAIN = 'published_ports';

/** conntrack original-destination-port arguments (iptables): one per range, or a single empty string. */
function iptCtPortArgs(ports: Array<[number, number]> | null): string[] {
  if (!ports) return [''];
  return ports.map(([lo, hi]) => `--ctorigdstport ${lo === hi ? lo : `${lo}:${hi}`}`);
}

type ForwardMatch = { family: Family | null; src: RuleTarget; dst: RuleTarget };

/**
 * Source x destination pairs of a FORWARD rule with compatible address families.
 * Empty sets on either side produce no pairs (the rule can never match).
 */
function forwardMatches(r: PolicyRule, sets: PreparedSets): ForwardMatch[] {
  const src = resolveTargets(r, sets);
  const dst = resolveDestTargets(r, sets);
  const out: ForwardMatch[] = [];
  for (const s of src) {
    for (const d of dst) {
      if (s.family !== null && d.family !== null && s.family !== d.family) continue;
      out.push({ family: s.family ?? d.family, src: s, dst: d });
    }
  }
  return out;
}

function nftProtoExpr(r: PolicyRule, ports: Array<[number, number]> | null, family: Family | null): string {
  if (ports) {
    const elems = ports.map(([lo, hi]) => (lo === hi ? String(lo) : `${lo}-${hi}`)).join(', ');
    return `${r.protocol} dport { ${elems} }`;
  }
  if (r.protocol === 'tcp' || r.protocol === 'udp') return `meta l4proto ${r.protocol}`;
  if (r.protocol === 'icmp') {
    if (family === 6) return 'meta l4proto ipv6-icmp';
    if (family === 4) return 'meta l4proto icmp';
    return 'meta l4proto { icmp, ipv6-icmp }';
  }
  return '';
}

/**
 * Inbound rules applied to Docker-published (DNAT) traffic: matched on the ORIGINAL destination port,
 * because the destination has already been rewritten to the container when the packet is forwarded.
 */
function nftPublishedPortRules(input: CompileInput, sets: PreparedSets): string[] {
  const out: string[] = [];
  const rulesSorted = sortRules(input.rules);
  for (const r of rulesSorted) {
    if (r.direction !== 'IN' && r.direction !== 'BOTH') continue;
    if (r.protocol === 'icmp') continue;
    const ports = rulePorts(r);
    const commentText = sanitizeText(r.comment, RULE_COMMENT_MAX_BYTES);
    const comment = `comment "${sanitizeText(`published rule${r.orderIndex}${commentText ? ` ${commentText}` : ''}`, NFT_COMMENT_MAX_BYTES)}"`;
    const ifs = resolveInterfaceNames(input.host, ruleScope(r, input));
    const ifExpr = ifs.length === 0 ? '' : `iifname { ${ifs.map((n) => `"${n}"`).join(', ')} }`;
    for (const t of resolveTargets(r, sets)) {
      const addrExpr = t.nftAddr === null ? '' : `${t.family === 6 ? 'ip6' : 'ip'} saddr ${t.nftAddr}`;
      // One rule per port / range: nft 1.0.6 (Debian 12) lists an anonymous set on `ct original proto-dst` as
      // "{ 0x50 [invalid type], ... }", which nft -f cannot load again, so backups, the lockout revert, session
      // restores and the boot file would all fail. A single element lists as a plain value and reloads.
      const protoExprs: string[] = [''];
      if (r.protocol === 'tcp' || r.protocol === 'udp') {
        protoExprs[0] = `meta l4proto ${r.protocol}`;
        if (ports) {
          protoExprs.splice(0, 1, ...ports.map(([lo, hi]) => `meta l4proto ${r.protocol} ct original proto-dst { ${lo === hi ? String(lo) : `${lo}-${hi}`} }`));
        }
      }
      for (const protoExpr of protoExprs) {
        const ruleLog = nftRuleLogStmt(r, commentText);
        if (ruleLog) out.push(['ct status dnat', ifExpr, addrExpr, protoExpr, ruleLog, comment].filter(Boolean).join(' '));
        out.push(['ct status dnat', ifExpr, addrExpr, protoExpr, r.action === 'ALLOW' ? 'accept' : 'drop', comment].filter(Boolean).join(' '));
      }
    }
  }
  const external = DOCKER_INTERNAL_IFACES.nft.map((n) => `iifname != "${n}"`).join(' ');
  const publishedAccept = (input.defaultInputAction ?? 'DROP') === 'ACCEPT';
  if (!publishedAccept) out.push(nftDenyLog('published', `ct status dnat ${external}`));
  out.push(`ct status dnat ${external} ${publishedAccept ? 'accept' : 'drop'} comment "published_default"`);
  return out;
}

/** Forward-chain dispatch into the published-port chain: only DNAT'd packets leaving via a Docker bridge. */
function nftPublishedDispatch(): string[] {
  return DOCKER_EGRESS_IFACES.nft.map((n) => `oifname "${n}" ct status dnat jump ${NFT_PUBLISHED_CHAIN} comment "published_dispatch"`);
}

/** Lines of the nft forward chain (without the chain header). */
function nftForwardRules(input: CompileInput, sets: PreparedSets, prot: ProtectedDests, logOnly: boolean): string[] {
  const lines: string[] = [];
  // Replies of allowed connections (and related ICMP) always pass.
  lines.push('ct state established,related accept');
  if (input.dockerPublishedPorts && !logOnly) lines.push(...nftPublishedDispatch());
  const rulesSorted = sortRules(input.rules).filter((r) => r.direction === 'FORWARD');
  for (const r of rulesSorted) {
    const ports = rulePorts(r);
    const commentText = sanitizeText(r.comment, RULE_COMMENT_MAX_BYTES);
    const comment = commentText ? `comment "${commentText}"` : '';
    for (const m of forwardMatches(r, sets)) {
      const fam = m.family === 6 ? 'ip6' : 'ip';
      const srcExpr = m.src.nftAddr === null ? '' : `${fam} saddr ${m.src.nftAddr}`;
      const dstExpr = m.dst.nftAddr === null ? '' : `${fam} daddr ${m.dst.nftAddr}`;
      const match = [srcExpr, dstExpr, nftProtoExpr(r, ports, m.family)].filter(Boolean).join(' ');
      if (logOnly) {
        lines.push(...nftLogOnlyRules(match, `FW-AUDIT: ${r.action} ${commentText || 'forward rule'}`, comment));
        continue;
      }
      const ruleLog = nftRuleLogStmt(r, commentText);
      if (ruleLog) lines.push([match, ruleLog, comment].filter(Boolean).join(' '));
      lines.push([match, r.action === 'ALLOW' ? 'accept' : 'drop', comment].filter(Boolean).join(' '));
    }
  }
  // Default deny for traffic to protected devices; everything else forwarded is untouched.
  for (const [fam, setName, n] of [['ip', NFT_PROTECTED_SET_V4, prot.v4.length], ['ip6', NFT_PROTECTED_SET_V6, prot.v6.length]] as const) {
    if (n === 0) continue;
    const match = `${fam} daddr @${setName}`;
    if (logOnly) {
      lines.push(...nftLogOnlyRules(match, 'FW-AUDIT: DENY: protected-default', 'comment "protected_default_deny"'));
    } else {
      lines.push(nftDenyLog('protected', match));
      lines.push(`${match} drop comment "protected_default_deny"`);
    }
  }
  return lines;
}

// ---------------------------------------------------------------------------
// nftables
// ---------------------------------------------------------------------------

function compileNft(input: CompileInput, logOnly: boolean): string {
  const sets = prepareSets(input.sets);
  const mgmt = prepareMgmt(input);
  const T = NFT_TABLE_NAME;
  const inputRules: string[] = [];
  const outputRules: string[] = [];
  /** Baseline allow: enforced = one accept rule; log-only = log the first packet of new connections, then accept. */
  const baselineAccept = (match: string, label: string, comment: string) => {
    if (logOnly) inputRules.push(...nftLogOnlyRules(match, `FW-AUDIT: ALLOW: ${label}`, comment));
    else inputRules.push(`${match} accept ${comment}`);
  };

  // --- Baseline ---
  // Loopback and replies of allowed connections are never logged, also not in log-only mode: they are not new flows,
  // and logging every packet of an established connection floods the kernel log during a session.
  inputRules.push('iif "lo" accept');
  inputRules.push('ct state established,related accept');
  // IPv6 neighbor discovery must never be dropped or IPv6 connectivity breaks.
  inputRules.push(
    `icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-solicit, nd-router-advert } accept comment "ipv6_nd"`
  );
  // MLD (query 130, report 131, done 132, MLDv2 report 143): switches with MLD snooping stop forwarding the
  // solicited-node multicast groups (and so neighbor solicitations) to a host that does not take part in MLD.
  inputRules.push(`icmpv6 type { ${IPV6_MLD_TYPES.join(', ')} } accept comment "ipv6_mld"`);
  // DHCPv6 replies (server link-local:547 -> client link-local:546) answer a multicast Solicit, so conntrack sees them
  // as NEW: without this a host addressed by stateful DHCPv6 loses its IPv6 lease (every distro firewall allows it).
  inputRules.push(`ip6 saddr fe80::/10 udp sport 547 udp dport 546 accept comment "dhcpv6_client"`);
  // Output path is stateful (enforced and log-only): loopback and replies of allowed connections pass before any OUT
  // rule, so an OUT/BOTH DENY never drops the replies of allowed inbound connections, management SSH or 127.0.0.1.
  // In log-only mode it also keeps replies from being logged as outbound flows to ephemeral ports.
  outputRules.push('oif "lo" accept');
  outputRules.push('ct state established,related accept');
  // The host's own IPv6 control traffic: conntrack never sees ND / MLD / router solicitations as replies, so an
  // OUT DENY covering them would silently break IPv6 once the neighbor caches age out. Never logged.
  outputRules.push(
    `icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-solicit, nd-router-advert } accept comment "ipv6_nd"`
  );
  outputRules.push(`icmpv6 type { ${IPV6_MLD_TYPES.join(', ')} } accept comment "ipv6_mld"`);
  // DHCPv6 client requests (client:546 -> All_DHCP_Relay_Agents_and_Servers ff02::1:2 or a link-local server:547).
  outputRules.push(`ip6 daddr { ${DHCPV6_SERVER_DESTS.join(', ')} } udp sport 546 udp dport 547 accept comment "dhcpv6_client"`);
  for (const cidr of mgmt.v4) baselineAccept(`ip saddr ${cidr} tcp dport ${mgmt.port}`, 'mgmt_ssh', 'comment "mgmt_ssh"');
  for (const cidr of mgmt.v6) baselineAccept(`ip6 saddr ${cidr} tcp dport ${mgmt.port}`, 'mgmt_ssh', 'comment "mgmt_ssh"');
  if (mgmt.fallbackV4 && mgmt.fallbackV6) {
    baselineAccept(`tcp dport ${mgmt.port}`, 'mgmt_ssh_fallback', 'comment "mgmt_ssh_fallback"');
  } else if (mgmt.fallbackV4) {
    baselineAccept(`meta nfproto ipv4 tcp dport ${mgmt.port}`, 'mgmt_ssh_fallback', 'comment "mgmt_ssh_fallback"');
  } else if (mgmt.fallbackV6) {
    baselineAccept(`meta nfproto ipv6 tcp dport ${mgmt.port}`, 'mgmt_ssh_fallback', 'comment "mgmt_ssh_fallback"');
  }

  // --- Docker Swarm cluster ports from and to the other nodes (always, ahead of policy rules) ---
  if (input.swarm) {
    for (const fam of [4, 6] as Family[]) {
      const peers = swarmPeers(input.swarm, fam);
      if (peers.length === 0) continue;
      const peerSet = peers.length === 1 ? peers[0] : `{ ${peers.join(', ')} }`;
      const addr = `${fam === 6 ? 'ip6' : 'ip'} saddr ${peerSet}`;
      for (const a of swarmAllows(input.swarm)) {
        const proto = a.proto === 'esp' ? 'meta l4proto esp' : `${a.proto} dport ${a.port}`;
        baselineAccept(`${addr} ${proto}`, a.label, `comment "${a.label}"`);
      }
      // The same cluster ports TO the peers, so an OUT/BOTH DENY cannot cut the node off its swarm.
      const daddr = `${fam === 6 ? 'ip6' : 'ip'} daddr ${peerSet}`;
      for (const a of swarmOutAllows(input.swarm)) {
        const proto = a.proto === 'esp' ? 'meta l4proto esp' : `${a.proto} dport ${a.port}`;
        const match = `${daddr} ${proto}`;
        if (logOnly) outputRules.push(...nftLogOnlyRules(match, `FW-AUDIT: ALLOW: ${a.label}`, `comment "${a.label}"`));
        else outputRules.push(`${match} accept comment "${a.label}"`);
      }
    }
  }

  // --- Policy rules, in user-defined order_index order (no reordering) ---
  const rulesSorted = sortRules(input.rules);
  for (const r of rulesSorted) {
    validateRuleEnums(r);
    if (r.direction === 'FORWARD') continue; // forward chain, see nftForwardRules
    const scope = ruleScope(r, input);
    const ifs = resolveInterfaceNames(input.host, scope);
    const ports = rulePorts(r);
    const action = r.action === 'ALLOW' ? 'accept' : 'drop';
    const commentText = sanitizeText(r.comment, RULE_COMMENT_MAX_BYTES);
    const comment = commentText ? `comment "${commentText}"` : '';
    const targets = resolveTargets(r, sets);
    if (targets.length === 0) {
      // Rule references an empty (or unknown) address set: it can never match,
      // so it is omitted rather than referencing an undeclared set.
      continue;
    }

    for (const t of targets) {
      const protoExpr = nftProtoExpr(r, ports, t.family);

      const emit = (chain: 'input' | 'output') => {
        const ifExpr = ifs.length === 0 ? '' : `${chain === 'input' ? 'iifname' : 'oifname'} { ${ifs.map((n) => `"${n}"`).join(', ')} }`;
        const dir = chain === 'input' ? 'saddr' : 'daddr';
        const addrExpr = t.nftAddr === null ? '' : `${t.family === 6 ? 'ip6' : 'ip'} ${dir} ${t.nftAddr}`;
        const target = chain === 'input' ? inputRules : outputRules;
        const match = [ifExpr, addrExpr, protoExpr].filter(Boolean).join(' ');
        if (logOnly) {
          target.push(...nftLogOnlyRules(match, `FW-AUDIT: ${r.action} ${commentText || 'rule'}`, comment));
          return;
        }
        const ruleLog = nftRuleLogStmt(r, commentText);
        if (ruleLog) target.push([match, ruleLog, comment].filter(Boolean).join(' '));
        target.push([match, action, comment].filter(Boolean).join(' '));
      };
      if (r.direction === 'IN' || r.direction === 'BOTH') emit('input');
      if (r.direction === 'OUT' || r.direction === 'BOTH') emit('output');
    }
  }

  // In log-only mode, log the first packet of every remaining new connection (rate limited; the chain policy accepts).
  if (logOnly) {
    inputRules.push(`ct state new ${LOG_ONLY_RATE_NFT} log prefix "FW-AUDIT: ALLOW: catch-all: " accept`);
    outputRules.push(`ct state new ${LOG_ONLY_RATE_NFT} log prefix "FW-AUDIT: ALLOW: catch-all: " accept`);
  } else if ((input.defaultInputAction ?? 'DROP') === 'DROP') {
    // Falls through to the chain's drop policy.
    inputRules.push(nftDenyLog('default'));
  }

  const prot = prepareProtected(input, sets);
  const forwardRules = forwardingEnabled(input, prot) ? nftForwardRules(input, sets, prot, logOnly) : null;
  const publishedRules = forwardRules && input.dockerPublishedPorts && !logOnly ? nftPublishedPortRules(input, sets) : null;

  const lines: string[] = [];
  lines.push('#!/usr/sbin/nft -f');
  lines.push(`# Managed by Segmentra. Only table inet ${T} is replaced; other tables`);
  lines.push('# (Docker, Kubernetes, fail2ban, ...) are left untouched.');
  lines.push('# The add+delete+define sequence is applied atomically by nft -f.');
  lines.push(`add table inet ${T}`);
  lines.push(`delete table inet ${T}`);
  lines.push(`table inet ${T} {`);
  // Address sets. Empty sets are not declared; rules referencing them are skipped.
  for (const [name, s] of Object.entries(sets)) {
    if (s.v4.length > 0) {
      lines.push(`  set ${name} {`, '    type ipv4_addr', '    flags interval', '    auto-merge', `    elements = { ${s.v4.join(', ')} }`, '  }');
    }
    if (s.v6.length > 0) {
      lines.push(`  set ${name}_v6 {`, '    type ipv6_addr', '    flags interval', '    auto-merge', `    elements = { ${s.v6.join(', ')} }`, '  }');
    }
  }
  if (forwardRules) {
    if (prot.v4.length > 0) {
      lines.push(`  set ${NFT_PROTECTED_SET_V4} {`, '    type ipv4_addr', '    flags interval', '    auto-merge', `    elements = { ${prot.v4.join(', ')} }`, '  }');
    }
    if (prot.v6.length > 0) {
      lines.push(`  set ${NFT_PROTECTED_SET_V6} {`, '    type ipv6_addr', '    flags interval', '    auto-merge', `    elements = { ${prot.v6.join(', ')} }`, '  }');
    }
  }
  const inputPolicy = logOnly || (input.defaultInputAction ?? 'DROP') === 'ACCEPT' ? 'accept' : 'drop';
  lines.push('  chain input {', `    type filter hook input priority 0; policy ${inputPolicy};`);
  for (const r of inputRules) lines.push(`    ${r}`);
  lines.push('  }');
  lines.push('  chain output {', '    type filter hook output priority 0; policy accept;');
  for (const r of outputRules) lines.push(`    ${r}`);
  lines.push('  }');
  if (publishedRules) {
    // Regular chain (no hook), declared before the forward chain that jumps to it. Verdicts here are
    // final; packets from Docker's own bridges fall through and return to the forward chain.
    lines.push(`  chain ${NFT_PUBLISHED_CHAIN} {`);
    for (const r of publishedRules) lines.push(`    ${r}`);
    lines.push('  }');
  }
  if (forwardRules) {
    // Policy accept: only traffic to protected devices is default-denied; other routed
    // traffic (Docker, Kubernetes, plain routing) passes as before.
    lines.push('  chain forward {', '    type filter hook forward priority 0; policy accept;');
    for (const r of forwardRules) lines.push(`    ${r}`);
    lines.push('  }');
  }
  // Marker of a log-only (learning / policy test) table: an empty regular chain, a name no policy text can produce.
  // The host scripts use it to never persist a log-only table for reboots (see SEGMENTRA_NFT_SH nft_render).
  if (logOnly) lines.push(`  chain ${NFT_LOG_ONLY_MARKER_CHAIN} {`, '  }');
  lines.push('}');
  return lines.join('\n') + '\n';
}

// ---------------------------------------------------------------------------
// iptables / ip6tables
// ---------------------------------------------------------------------------

/**
 * Per-rule logging (rule.logMode) on enforced rulesets. The log statement goes into a separate rule
 * in front of the verdict rule, so a rate limit only limits the logging and never changes the verdict.
 * Kernel log prefix: "SEGMENTRA: <ALLOW|DENY> <comment>: " (FW-AUDIT is reserved for learning sessions).
 */
const RULE_LOG_RATE_NFT = 'limit rate 5/second burst 10 packets';
const RULE_LOG_RATE_IPT = '-m limit --limit 5/sec --limit-burst 10';
/**
 * Log-only (Firewall Learning / policy test) rulesets log only the FIRST packet of NEW connections, with a per-rule
 * rate limit, never loopback or established traffic: one line per connection instead of one per packet, and a flood
 * of new connections cannot flood the kernel log. Each logging rule is followed by a plain accept of the same match,
 * so a packet over the limit is still attributed to its rule (it never falls through to a later rule's log).
 */
const LOG_ONLY_RATE_NFT = 'limit rate 100/second burst 500 packets';
const LOG_ONLY_RATE_IPT = '-m limit --limit 100/sec --limit-burst 500';
/** Empty chain declared only in log-only nft tables (compiler-controlled marker, see compileNft). */
export const NFT_LOG_ONLY_MARKER_CHAIN = 'log_only_mode';
/** Comment of the no-op first rule of SEGMENTRA-IN in log-only iptables fragments (compiler-controlled marker). */
export const IPT_LOG_ONLY_MARKER = 'segmentra:log_only_mode';

/** Log-only rule pair: log new connections (rate limited) and accept, then accept the rest of the same match. */
function nftLogOnlyRules(match: string, prefixBody: string, comment: string): string[] {
  const prefix = sanitizeText(prefixBody, NFT_LOG_PREFIX_BODY_MAX_BYTES);
  return [
    [match, 'ct state new', LOG_ONLY_RATE_NFT, `log prefix "${prefix}: "`, 'accept', comment].filter(Boolean).join(' '),
    [match, 'accept', comment].filter(Boolean).join(' ')
  ];
}
/**
 * Default-deny logging on enforced rulesets: always rate limited (a host can receive a lot of unwanted
 * traffic) and in front of the drop, so the limit never changes the verdict. Labels stay short: the
 * iptables prefix is limited to 29 bytes.
 */
function nftDenyLog(label: string, match = ''): string {
  return [match, RULE_LOG_RATE_NFT, `log prefix "SEGMENTRA: DENY ${label}: "`, `comment "${label}_deny_log"`].filter(Boolean).join(' ');
}
function iptDenyLog(label: string, match: string): string {
  return `${match} ${iptComment(`${label}_deny_log`)} ${RULE_LOG_RATE_IPT} -j LOG --log-prefix "SEGMENTRA: DENY ${label}: "`;
}
function nftRuleLogStmt(r: PolicyRule, commentText: string): string | null {
  if (!r.logMode || r.logMode === 'NONE') return null;
  const prefix = sanitizeText(`SEGMENTRA: ${r.action} ${commentText || 'rule'}`, NFT_LOG_PREFIX_BODY_MAX_BYTES);
  return `${r.logMode === 'LOG_RATE_LIMITED' ? `${RULE_LOG_RATE_NFT} ` : ''}log prefix "${prefix}: "`;
}
function iptRuleLogTarget(r: PolicyRule, commentText: string): string | null {
  if (!r.logMode || r.logMode === 'NONE') return null;
  const body = sanitizeText(`SEGMENTRA: ${r.action} ${commentText || 'rule'}`, IPT_LOG_PREFIX_BODY_MAX_BYTES);
  return `${r.logMode === 'LOG_RATE_LIMITED' ? `${RULE_LOG_RATE_IPT} ` : ''}-j LOG --log-prefix "${body}: "`;
}

/** iptables --log-prefix is limited to 29 bytes. */
function iptLogPrefix(label: string): string {
  const body = sanitizeText(`FW-AUDIT: ${label}`, IPT_LOG_PREFIX_BODY_MAX_BYTES);
  return `"${body}: "`;
}

/** Log-only LOG target: new connections only, rate limited (see LOG_ONLY_RATE_NFT). */
function iptLogOnlyTail(label: string): string {
  return `-m conntrack --ctstate NEW ${LOG_ONLY_RATE_IPT} -j LOG --log-prefix ${iptLogPrefix(label)}`;
}

/** Split port ranges into multiport-compatible chunks (max 15 slots, a range uses 2). */
function iptPortArgs(ports: Array<[number, number]> | null): string[] {
  if (!ports) return [''];
  if (ports.length === 1) {
    const [lo, hi] = ports[0];
    return [`--dport ${lo === hi ? lo : `${lo}:${hi}`}`];
  }
  const chunks: string[] = [];
  let cur: string[] = [];
  let slots = 0;
  for (const [lo, hi] of ports) {
    const cost = lo === hi ? 1 : 2;
    if (slots + cost > 15) {
      chunks.push(cur.join(','));
      cur = [];
      slots = 0;
    }
    cur.push(lo === hi ? String(lo) : `${lo}:${hi}`);
    slots += cost;
  }
  if (cur.length) chunks.push(cur.join(','));
  return chunks.map((c) => `-m multiport --dports ${c}`);
}

/** User chains Segmentra owns in the iptables/ip6tables filter table. */
export const IPT_INPUT_CHAIN = 'SEGMENTRA-IN';
export const IPT_OUTPUT_CHAIN = 'SEGMENTRA-OUT';
/** Forward chain, declared only when the host filters forwarded traffic (FORWARD rules / protected destinations). */
export const IPT_FORWARD_CHAIN = 'SEGMENTRA-FWD';
/** Prefix of the `-m comment` marker carried by every rule Segmentra emits. */
export const IPT_COMMENT_PREFIX = 'segmentra';
/** Header line identifying the chain-scoped iptables fragment format. */
export const IPT_FORMAT_MARKER = '# segmentra-format: iptables-chains-v2';

/** `-m comment --comment "segmentra:<label>"` (label sanitized, comment max 255 bytes). */
function iptComment(label: string): string {
  const body = sanitizeText(`${IPT_COMMENT_PREFIX}:${label}`, IPT_COMMENT_MAX_BYTES);
  return `-m comment --comment "${body}"`;
}

/**
 * iptables/ip6tables output is an `iptables-restore --noflush` fragment that
 * declares ONLY Segmentra's own chains (SEGMENTRA-IN / SEGMENTRA-OUT, plus
 * SEGMENTRA-FWD when the host filters forwarded traffic). With
 * --noflush, declaring a user chain creates it or flushes just that chain;
 * every other chain (DOCKER*, KUBE-*, f2b-*, ...) and the built-in chain
 * policies are left untouched. The executor inserts the INPUT/OUTPUT(/FORWARD) jumps
 * (idempotently) in the same restore transaction.
 */
function compileIptablesFamily(input: CompileInput, logOnly: boolean, fam: Family): string {
  const sets = prepareSets(input.sets);
  const mgmt = prepareMgmt(input);
  const IN = IPT_INPUT_CHAIN;
  const OUT = IPT_OUTPUT_CHAIN;
  const lines: string[] = [];
  const push = (s: string) => lines.push(s.replace(/\s+/g, ' ').trim());
  const icmpProto = fam === 6 ? 'ipv6-icmp' : 'icmp';
  const defaultAccept = (input.defaultInputAction ?? 'DROP') === 'ACCEPT';
  const FWD = IPT_FORWARD_CHAIN;
  const prot = prepareProtected(input, sets);
  const withForward = forwardingEnabled(input, prot);
  // UFW has its own logging setting and validates what goes into its rule files.
  const logDenies = input.host.firewallBackend !== 'ufw';

  lines.push(IPT_FORMAT_MARKER);
  lines.push(`# Managed by Segmentra (${fam === 6 ? 'ip6tables' : 'iptables'}). Apply with ${fam === 6 ? 'ip6tables' : 'iptables'}-restore --noflush.`);
  if (withForward) {
    lines.push(`# Only chains ${IN}, ${OUT} and ${FWD} are replaced; other chains and built-in policies are untouched.`);
  } else {
    lines.push(`# Only chains ${IN} and ${OUT} are replaced; other chains and built-in policies are untouched.`);
  }
  lines.push('*filter');
  lines.push(`:${IN} - [0:0]`);
  lines.push(`:${OUT} - [0:0]`);
  if (withForward) lines.push(`:${FWD} - [0:0]`);

  // "Allow" in our chains is RETURN, not ACCEPT: the packet goes back to the built-in chain so
  // rules of other tools after our jump (fail2ban bans, Docker, admins' own rules) still apply.
  // This matches nftables semantics, where an accept in table segmentra doesn't override a drop
  // in another table. Only our final DROP is terminal.
  // Native UFW rules are authoritative before UFW's default-deny chains. RETURN
  // would leave every Segmentra allow dependent on a second UFW user rule.
  const ALLOW = input.host.firewallBackend === 'ufw' ? 'ACCEPT' : 'RETURN';

  // Baseline traffic is always allowed (in log-only mode the first packet of a new connection is logged first).
  const baselineAccept = (match: string, label: string, log = true) => {
    if (logOnly && log) push(`-A ${IN} ${match} ${iptComment(label)} ${iptLogOnlyTail(`ALLOW: ${label}`)}`);
    push(`-A ${IN} ${match} ${iptComment(label)} -j ${ALLOW}`);
  };

  // Compiler-controlled marker of a log-only fragment (no target: counts only). The host scripts never persist it.
  if (logOnly) push(`-A ${IN} -m comment --comment "${IPT_LOG_ONLY_MARKER}"`);
  // Loopback and replies of allowed connections are never logged (see compileNft).
  baselineAccept('-i lo', 'loopback', false);
  baselineAccept('-m conntrack --ctstate ESTABLISHED,RELATED', 'established', false);
  if (fam === 6 && input.host.firewallBackend === 'ufw') {
    for (const type of [1, 2, 3, 4]) {
      baselineAccept(`-p ipv6-icmp --icmpv6-type ${type}`, 'ipv6-control');
    }
  }
  // Stateful output path in enforced and log-only mode (see compileNft): loopback and replies first.
  push(`-A ${OUT} -o lo ${iptComment('loopback')} -j ${ALLOW}`);
  push(`-A ${OUT} -m conntrack --ctstate ESTABLISHED,RELATED ${iptComment('established')} -j ${ALLOW}`);
  if (fam === 6) {
    // IPv6 neighbor discovery must never be dropped or IPv6 connectivity breaks.
    for (const t of ['neighbour-solicitation', 'neighbour-advertisement', 'router-solicitation', 'router-advertisement']) {
      push(`-A ${IN} -p ipv6-icmp -m icmp6 --icmpv6-type ${t} ${iptComment('ipv6_nd')} -j ${ALLOW}`);
    }
    // MLD (see compileNft).
    for (const t of IPV6_MLD_TYPES) {
      push(`-A ${IN} -p ipv6-icmp -m icmp6 --icmpv6-type ${t} ${iptComment('ipv6_mld')} -j ${ALLOW}`);
    }
    // DHCPv6 replies to the client (see compileNft).
    push(`-A ${IN} -s fe80::/10 -p udp -m udp --sport 547 --dport 546 ${iptComment('dhcpv6_client')} -j ${ALLOW}`);
    // The host's own ND / MLD / DHCPv6 client traffic ahead of any OUT rule (see compileNft). Never logged.
    for (const t of ['neighbour-solicitation', 'neighbour-advertisement', 'router-solicitation', 'router-advertisement']) {
      push(`-A ${OUT} -p ipv6-icmp -m icmp6 --icmpv6-type ${t} ${iptComment('ipv6_nd')} -j ${ALLOW}`);
    }
    for (const t of IPV6_MLD_TYPES) {
      push(`-A ${OUT} -p ipv6-icmp -m icmp6 --icmpv6-type ${t} ${iptComment('ipv6_mld')} -j ${ALLOW}`);
    }
    for (const d of DHCPV6_SERVER_DESTS) {
      push(`-A ${OUT} -d ${d} -p udp -m udp --sport 546 --dport 547 ${iptComment('dhcpv6_client')} -j ${ALLOW}`);
    }
  }
  for (const cidr of fam === 4 ? mgmt.v4 : mgmt.v6) {
    baselineAccept(`-p tcp -s ${cidr} --dport ${mgmt.port}`, 'mgmt_ssh');
  }
  if (fam === 4 ? mgmt.fallbackV4 : mgmt.fallbackV6) {
    baselineAccept(`-p tcp --dport ${mgmt.port}`, 'mgmt_ssh_fallback');
  }

  // Docker Swarm cluster ports from and to the other nodes (always, ahead of policy rules).
  if (input.swarm) {
    for (const peer of swarmPeers(input.swarm, fam)) {
      for (const a of swarmAllows(input.swarm)) {
        baselineAccept(a.proto === 'esp' ? `-p esp -s ${peer}` : `-p ${a.proto} -s ${peer} --dport ${a.port}`, a.label);
      }
      for (const a of swarmOutAllows(input.swarm)) {
        const match = a.proto === 'esp' ? `-p esp -d ${peer}` : `-p ${a.proto} -d ${peer} --dport ${a.port}`;
        if (logOnly) push(`-A ${OUT} ${match} ${iptComment(a.label)} ${iptLogOnlyTail(`ALLOW: ${a.label}`)}`);
        push(`-A ${OUT} ${match} ${iptComment(a.label)} -j ${ALLOW}`);
      }
    }
  }

  const rulesSorted = sortRules(input.rules);
  for (const r of rulesSorted) {
    validateRuleEnums(r);
    if (r.direction === 'FORWARD') continue; // SEGMENTRA-FWD, emitted below
    const scope = ruleScope(r, input);
    const ifNames = resolveInterfaceNames(input.host, scope);
    const ports = rulePorts(r);
    const action = r.action === 'ALLOW' ? ALLOW : 'DROP';
    const proto = r.protocol === 'any' ? '' : `-p ${r.protocol === 'icmp' ? icmpProto : r.protocol}`;
    const portArgs = iptPortArgs(ports);
    const commentText = sanitizeText(r.comment, RULE_COMMENT_MAX_BYTES);
    const comment = iptComment(`rule${r.orderIndex}${commentText ? ` ${commentText}` : ''}`);
    const targets = resolveTargets(r, sets).filter((t) => t.family === null || t.family === fam);
    // Empty sets / sources of the other family produce no rules here.
    const ifaceList = ifNames.length === 0 ? [''] : ifNames;

    const emit = (chain: 'IN' | 'OUT') => {
      const chainName = chain === 'IN' ? IN : OUT;
      for (const t of targets) {
        const addrs = t.iptAddrs.length === 0 ? [''] : t.iptAddrs;
        for (const iface of ifaceList) {
          const ifaceFlag = iface ? (chain === 'IN' ? `-i ${iface}` : `-o ${iface}`) : '';
          for (const addr of addrs) {
            const remote = addr ? (chain === 'IN' ? `-s ${addr}` : `-d ${addr}`) : '';
            for (const p of portArgs) {
              const match = `-A ${chainName} ${ifaceFlag} ${proto} ${remote} ${p} ${comment}`;
              if (logOnly) {
                // Log-only never changes the verdict: log (new connections, rate limited), then hand the
                // packet back to the rest of the built-in chain.
                push(`${match} ${iptLogOnlyTail(`${r.action} ${commentText || 'rule'}`)}`);
                push(`${match} -j RETURN`);
              } else {
                const ruleLog = iptRuleLogTarget(r, commentText);
                if (ruleLog) push(`${match} ${ruleLog}`);
                push(`${match} -j ${action}`);
              }
            }
          }
        }
      }
    };
    if (r.direction === 'IN' || r.direction === 'BOTH') emit('IN');
    if (r.direction === 'OUT' || r.direction === 'BOTH') emit('OUT');
  }

  if (logOnly) {
    push(`-A ${IN} ${iptComment('catch_all')} ${iptLogOnlyTail('ALLOW: catch-all')}`);
    push(`-A ${IN} ${iptComment('default')} -j RETURN`);
    push(`-A ${OUT} ${iptComment('catch_all')} ${iptLogOnlyTail('ALLOW: catch-all')}`);
  } else {
    if (logDenies && !defaultAccept) push(iptDenyLog('default', `-A ${IN}`));
    push(`-A ${IN} ${iptComment('default')} -j ${defaultAccept ? 'RETURN' : 'DROP'}`);
  }
  // Output default is accept: hand back to the rest of OUTPUT.
  push(`-A ${OUT} ${iptComment('default')} -j RETURN`);

  if (withForward) {
    // Forwarded traffic: allow = RETURN (the rest of FORWARD, e.g. DOCKER-USER, still applies),
    // deny = DROP; traffic to protected devices no rule allowed is dropped; anything else
    // forwarded is handed back to FORWARD unchanged.
    push(`-A ${FWD} -m conntrack --ctstate ESTABLISHED,RELATED ${iptComment('established')} -j ${ALLOW}`);
    if (input.dockerPublishedPorts && !logOnly) {
      // Docker-published ports and the Swarm routing mesh: DNAT'd packets are forwarded, never INPUT.
      // Same rules as INPUT, matched on the original destination port; unmatched DNAT traffic from
      // outside Docker's own bridges follows the default verdict. Every rule is restricted to packets
      // leaving through a Docker bridge (-o, one per rule), so other DNAT'd forwarded traffic is not
      // caught here and reaches the FORWARD rules below.
      for (const r of rulesSorted) {
        if (r.direction !== 'IN' && r.direction !== 'BOTH') continue;
        if (r.protocol === 'icmp') continue;
        const ports = rulePorts(r);
        const pubProto = r.protocol === 'any' ? '' : `-p ${r.protocol}`;
        const commentText = sanitizeText(r.comment, RULE_COMMENT_MAX_BYTES);
        const pubComment = iptComment(`published rule${r.orderIndex}${commentText ? ` ${commentText}` : ''}`);
        const ifNames = resolveInterfaceNames(input.host, ruleScope(r, input));
        for (const t of resolveTargets(r, sets).filter((x) => x.family === null || x.family === fam)) {
          for (const iface of ifNames.length === 0 ? [''] : ifNames) {
            for (const addr of t.iptAddrs.length === 0 ? [''] : t.iptAddrs) {
              for (const p of iptCtPortArgs(ports)) {
                for (const out of DOCKER_EGRESS_IFACES.ipt) {
                  const match = `-A ${FWD} ${iface ? `-i ${iface}` : ''} -o ${out} ${pubProto} ${addr ? `-s ${addr}` : ''} -m conntrack --ctstate DNAT ${p} ${pubComment}`;
                  const ruleLog = iptRuleLogTarget(r, commentText);
                  if (ruleLog) push(`${match} ${ruleLog}`);
                  push(`${match} -j ${r.action === 'ALLOW' ? ALLOW : 'DROP'}`);
                }
              }
            }
          }
        }
      }
      // iptables accepts one -i/-o per rule, so each Docker bridge pair gets its own exemption: traffic that
      // containers/overlay gateways send to published ports is not an external client.
      for (const out of DOCKER_EGRESS_IFACES.ipt) {
        for (const iface of DOCKER_INTERNAL_IFACES.ipt) {
          push(`-A ${FWD} -i ${iface} -o ${out} -m conntrack --ctstate DNAT ${iptComment('published_docker_internal')} -j RETURN`);
        }
      }
      for (const out of DOCKER_EGRESS_IFACES.ipt) {
        if (logDenies && !defaultAccept) push(iptDenyLog('published', `-A ${FWD} -o ${out} -m conntrack --ctstate DNAT`));
        push(`-A ${FWD} -o ${out} -m conntrack --ctstate DNAT ${iptComment('published_default')} -j ${defaultAccept ? 'RETURN' : 'DROP'}`);
      }
    }
    const fwdRules = rulesSorted.filter((r) => r.direction === 'FORWARD');
    for (const r of fwdRules) {
      const ports = rulePorts(r);
      const proto = r.protocol === 'any' ? '' : `-p ${r.protocol === 'icmp' ? icmpProto : r.protocol}`;
      const commentText = sanitizeText(r.comment, RULE_COMMENT_MAX_BYTES);
      const comment = iptComment(`fwd${r.orderIndex}${commentText ? ` ${commentText}` : ''}`);
      for (const m of forwardMatches(r, sets)) {
        if (m.family !== null && m.family !== fam) continue;
        const srcs = m.src.iptAddrs.length === 0 ? [''] : m.src.iptAddrs;
        const dsts = m.dst.iptAddrs.length === 0 ? [''] : m.dst.iptAddrs;
        for (const sa of srcs) {
          for (const da of dsts) {
            for (const p of iptPortArgs(ports)) {
              const match = `-A ${FWD} ${proto} ${sa ? `-s ${sa}` : ''} ${da ? `-d ${da}` : ''} ${p} ${comment}`;
              if (logOnly) {
                push(`${match} ${iptLogOnlyTail(`${r.action} ${commentText || 'fwd rule'}`)}`);
                push(`${match} -j RETURN`);
              } else {
                const ruleLog = iptRuleLogTarget(r, commentText);
                if (ruleLog) push(`${match} ${ruleLog}`);
                push(`${match} -j ${r.action === 'ALLOW' ? ALLOW : 'DROP'}`);
              }
            }
          }
        }
      }
    }
    for (const addr of fam === 4 ? prot.v4 : prot.v6) {
      const match = `-A ${FWD} -d ${addr} ${iptComment('protected_default_deny')}`;
      if (logOnly) {
        push(`${match} ${iptLogOnlyTail('DENY: protected')}`);
        push(`${match} -j RETURN`);
      } else {
        if (logDenies) push(iptDenyLog('protected', `-A ${FWD} -d ${addr}`));
        push(`${match} -j DROP`);
      }
    }
    push(`-A ${FWD} ${iptComment('default')} -j RETURN`);
  }
  lines.push('COMMIT');
  return lines.join('\n') + '\n';
}

// ---------------------------------------------------------------------------
// Entry point
// ---------------------------------------------------------------------------

function xml(value: string): string {
  return value.replace(/&/g, '&amp;').replace(/"/g, '&quot;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
}

function compileFirewalld(input: CompileInput): string {
  if (input.logOnlyMode) throw new CompileError('firewalld learning mode is not supported; enforced policies are never replaced by a persisted learning policy');
  const sets = prepareSets(input.sets);
  const mgmt = prepareMgmt(input);
  const prot = prepareProtected(input, sets);
  const rules: Record<string, string[]> = { 'segmentra-in': [], 'segmentra-out': [], 'segmentra-fwd': [] };
  let priority = -32000;
  const emit = (name: string, family: Family, source: string | null, destination: string | null,
    protocol: string, ports: Array<[number, number]> | null, action: 'ALLOW' | 'DENY', log = 'NONE', label = '') => {
    for (const port of ports ?? [null]) {
      if (priority >= 30000) throw new CompileError('firewalld policy expansion exceeds rich-rule priority capacity');
      const element = port ? `<port port="${port[0] === port[1] ? port[0] : `${port[0]}-${port[1]}`}" protocol="${protocol}"/>`
        : protocol === 'any' ? '' : `<protocol value="${protocol === 'icmp' && family === 6 ? 'ipv6-icmp' : protocol}"/>`;
      rules[name].push(`<rule family="ipv${family}" priority="${priority++}">${source ? `<source address="${xml(source)}"/>` : ''}${destination ? `<destination address="${xml(destination)}"/>` : ''}${element}${log === 'NONE' ? '' : `<log prefix="${xml(`${sanitizeText(`SEGMENTRA: ${action} ${label}`.trim(), NFT_LOG_PREFIX_BODY_MAX_BYTES)}: `)}">${log === 'LOG_RATE_LIMITED' ? '<limit value="5/s"/>' : ''}</log>`}<${action === 'ALLOW' ? 'accept' : 'drop'}/></rule>`);
    }
  };
  for (const family of [4, 6] as Family[]) {
    for (const address of family === 4 ? mgmt.v4 : mgmt.v6) emit('segmentra-in', family, address, null, 'tcp', [[mgmt.port, mgmt.port]], 'ALLOW');
    if (family === 4 ? mgmt.fallbackV4 : mgmt.fallbackV6) emit('segmentra-in', family, null, null, 'tcp', [[mgmt.port, mgmt.port]], 'ALLOW');
  }
  // DHCPv6 replies from a link-local server (the policy's DROP target is evaluated before the zone's dhcpv6-client
  // service). A rich rule takes one port element, so the server source port is not matched (as in that service).
  emit('segmentra-in', 6, 'fe80::/10', null, 'udp', [[546, 546]], 'ALLOW');
  // MLD (130/131/132/143), accepted on input by every other backend: without it the policy's DROP target discards the
  // querier's queries and the host's group memberships (including the solicited-node groups neighbour discovery needs)
  // time out on MLD-snooping switches. firewalld's allow-host-ipv6 policy covers ND only, and the MLD icmp-type names
  // are missing in older releases (see below), so MLD is matched by what it always has: a link-local source (RFC 3810
  // section 5) and a multicast destination (queries: ff02::1 or the group, reports: the group / ff02::16, done:
  // ff02::2). This also admits other link-local ICMPv6 sent to multicast groups (e.g. an on-link ping of ff02::1).
  emit('segmentra-in', 6, 'fe80::/10', 'ff00::/8', 'ipv6-icmp', null, 'ALLOW');
  // The host's own IPv6 control traffic, ahead of every OUT rule (see compileNft). firewalld's built-in
  // allow-host-ipv6 policy only covers ANY -> HOST, nothing covers the output path. ND by icmp-type (the names
  // allow-host-ipv6 itself uses); MLDv2 reports by their destination ff02::16 and MLD done / router solicitations by
  // ff02::2 (MLD icmp-type names are missing in older firewalld releases, and an unknown name fails --check-config);
  // DHCPv6 client requests to the servers' multicast group / link-local servers.
  for (const name of ['neighbour-solicitation', 'neighbour-advertisement', 'router-solicitation', 'router-advertisement']) {
    rules['segmentra-out'].push(`<rule family="ipv6" priority="${priority++}"><icmp-type name="${name}"/><accept/></rule>`);
  }
  for (const dest of ['ff02::16', 'ff02::2']) emit('segmentra-out', 6, null, dest, 'ipv6-icmp', null, 'ALLOW');
  for (const dest of DHCPV6_SERVER_DESTS) emit('segmentra-out', 6, null, dest, 'udp', [[547, 547]], 'ALLOW');
  for (const r of sortRules(input.rules)) {
    validateRuleEnums(r);
    const ports = rulePorts(r);
    if (r.direction !== 'FORWARD' && ruleScope(r, input).type !== 'ALL_INTERFACES') {
      throw new CompileError(`Rule #${r.orderIndex}: firewalld policies require ALL_INTERFACES; interface-scoped rules cannot be translated safely`);
    }
    if (r.direction === 'FORWARD') {
      for (const match of forwardMatches(r, sets)) {
        for (const fam of match.family ? [match.family] : [4, 6] as Family[]) {
          for (const source of match.src.iptAddrs.length ? match.src.iptAddrs : [null]) {
            for (const dest of match.dst.iptAddrs.length ? match.dst.iptAddrs : [null]) emit('segmentra-fwd', fam, source, dest, r.protocol, ports, r.action, r.logMode, sanitizeText(r.comment, RULE_COMMENT_MAX_BYTES));
          }
        }
      }
    } else {
      for (const target of resolveTargets(r, sets)) {
        for (const fam of target.family ? [target.family] : [4, 6] as Family[]) {
          for (const address of target.iptAddrs.length ? target.iptAddrs : [null]) {
            if (r.direction === 'IN' || r.direction === 'BOTH') emit('segmentra-in', fam, address, null, r.protocol, ports, r.action, r.logMode, sanitizeText(r.comment, RULE_COMMENT_MAX_BYTES));
            if (r.direction === 'OUT' || r.direction === 'BOTH') emit('segmentra-out', fam, null, address, r.protocol, ports, r.action, r.logMode, sanitizeText(r.comment, RULE_COMMENT_MAX_BYTES));
          }
        }
      }
    }
  }
  for (const fam of [4, 6] as Family[]) {
    for (const dest of fam === 4 ? prot.v4 : prot.v6) emit('segmentra-fwd', fam, null, dest, 'any', null, 'DENY');
  }
  const policies: Record<string, string> = {};
  for (const [name, ingress, egress, target] of [
    ['segmentra-in', 'ANY', 'HOST', (input.defaultInputAction ?? 'DROP') === 'DROP' ? 'DROP' : 'CONTINUE'],
    ['segmentra-out', 'HOST', 'ANY', 'CONTINUE'],
    ['segmentra-fwd', 'ANY', 'ANY', 'CONTINUE']
  ]) {
    if (name === 'segmentra-fwd' && !forwardingEnabled(input, prot)) continue;
    policies[name] = `<?xml version="1.0" encoding="utf-8"?>\n<policy target="${target}" priority="-500"><short>Segmentra managed policy</short><ingress-zone name="${ingress}"/><egress-zone name="${egress}"/>${rules[name].join('')}</policy>\n`;
  }
  return JSON.stringify({ format: 1, backend: 'firewalld', policies }) + '\n';
}

/**
 * Compile a host policy. Throws CompileError on invalid input (bad ports,
 * addresses, interface/set names, or ports combined with protocol "any"/"icmp").
 */
export function compileHostPolicy(input: CompileInput): CompileOutput {
  const backend = input.host.firewallBackend;
  const logOnly = input.logOnlyMode ?? false;

  // Docker support is implemented for the iptables and nftables backends. The native managers would silently
  // ignore it (firewalld) or apply only half of it (UFW has no DOCKER-USER integration), which leaves the
  // cluster ports or published ports unprotected without any warning, so refuse instead.
  if (backend === 'firewalld' && (input.swarm || input.dockerPublishedPorts)) {
    throw new CompileError('Docker Swarm / published-port support needs the iptables or nftables backend; firewalld is not supported for it');
  }
  if (backend === 'ufw' && input.dockerPublishedPorts) {
    throw new CompileError('Docker published-port enforcement needs the iptables or nftables backend; UFW is not supported for it');
  }

  if (backend === 'firewalld') {
    const text = compileFirewalld(input);
    return { backend, text, sha256: sha256(text) };
  }
  if (backend === 'ufw') {
    if (logOnly) throw new CompileError('UFW learning mode is not supported; enforced policies are never replaced by a persisted learning policy');
    const text = JSON.stringify({ format: 1, backend, ipv4: compileIptablesFamily(input, false, 4), ipv6: compileIptablesFamily(input, false, 6) }) + '\n';
    return { backend, text, sha256: sha256(text) };
  }

  if (backend === 'nftables') {
    const text = compileNft(input, logOnly);
    return { backend, text, sha256: sha256(text) };
  }
  if (backend !== 'iptables') throw new CompileError(`Unsupported firewall backend: "${backend}"`);
  const text = compileIptablesFamily(input, logOnly, 4);
  const ip6tablesRules = compileIptablesFamily(input, logOnly, 6);
  // The hash identifies the whole artifact: both families are deployed together.
  return { backend, text, sha256: sha256(`${text}\n#ip6\n${ip6tablesRules}`), ip6tablesRules };
}

/**
 * Lines above which a compiled ruleset is worth a warning. iptables and UFW have no address sets, so a rule between
 * two large groups becomes one line per source/destination pair (300 x 300 addresses: about 90,000 lines), which is
 * slow to load. A warning only: a hard limit would also stop redeploys of a host that is already above it.
 */
export const RULESET_LINE_WARNING = 20000;

const countLines = (text: string | undefined | null): number => (text ? text.split('\n').filter((l) => l.length > 0).length : 0);

/** Rule lines of a compiled ruleset (both families for iptables and UFW). */
export function rulesetLineCount(out: CompileOutput): number {
  if (out.backend === 'ufw') {
    try {
      const doc = JSON.parse(out.text) as { ipv4?: string; ipv6?: string };
      return countLines(doc.ipv4) + countLines(doc.ipv6);
    } catch {
      return countLines(out.text);
    }
  }
  return countLines(out.text) + countLines(out.ip6tablesRules);
}

/** A sentence for the user when the ruleset is very large, otherwise null. Never refuses anything. */
export function rulesetSizeWarning(out: CompileOutput, hostname?: string): string | null {
  const lines = rulesetLineCount(out);
  if (lines <= RULESET_LINE_WARNING) return null;
  const host = hostname ? ` for host ${sanitizeText(hostname, 80)}` : '';
  const why = out.backend === 'iptables' || out.backend === 'ufw'
    ? ` ${out.backend === 'ufw' ? 'UFW' : 'iptables'} has no address sets, so a rule between two large groups becomes one line per pair of addresses. Narrow the sources or destinations, or use the nftables backend on this host.`
    : '';
  return `The ruleset${host} has ${lines} lines and will be slow to apply.${why}`;
}

/**
 * Parse a CIDR-type rule address (source or destination) exactly like the compiler does: `null` for "any"/"*"
 * (no address match), otherwise the normalized addresses/prefixes of a single value or comma-separated list.
 * Throws CompileError for anything the compiler would refuse. Used by the policy-test analyzer so its prediction
 * and the enforced rules agree.
 */
export function parseRuleAddresses(value: string): string[] | null {
  const addrs = parseAddrList(value, 'address');
  return addrs ? addrs.map((a) => a.text) : null;
}

/** Exposed for callers that need to validate a single address the same way the compiler does. */
export function normalizeCidr(value: string): string {
  return sanitizeCidr(value);
}
