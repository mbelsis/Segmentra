import crypto from 'node:crypto';
import type { SshHostInfo, FirewallBackend } from './types.js';
import { DETECT_FIREWALL_BACKEND, isManagedBackend, managerCommand } from './manager-scripts.js';
import { runSshCommand, runSshSudo, sudoSh, type SshConnectionOptions } from './ssh-options.js';

export interface ReadRulesResult {
  hostname: string;
  success: boolean;
  rulesText: string;
  rulesHash: string;
  backend: FirewallBackend;
  error?: string;
  /**
   * False when Segmentra's table (nft) or SEGMENTRA-IN chain / INPUT+OUTPUT jumps
   * (iptables, IPv4; plus the FORWARD jump when SEGMENTRA-FWD exists) are missing from the live ruleset. Set only on success.
   */
  segmentraPresent?: boolean;
  /**
   * iptables backend: 1-based position of the `-A INPUT -j SEGMENTRA-IN` jump among the IPv4 INPUT rules (1 = first);
   * null when the jump is missing or the backend is not iptables. Not part of rulesHash.
   */
  jumpPosition?: number | null;
  /**
   * iptables backend: ACCEPT rules (conditional or not) of INPUT / FORWARD that come before the Segmentra jump, so the
   * traffic they match is accepted before Segmentra's rules ever see it ("iptables: <rule>" / "ip6tables: <rule>").
   * Accepts of loopback or of established/related traffic only are not listed (Segmentra accepts those itself).
   * Empty for the other backends (an accept in another nft table cannot override Segmentra's drop). Not part of rulesHash.
   */
  bypassRules?: string[];
}

/**
 * ACCEPT rules ahead of the Segmentra jumps in INPUT and FORWARD of an iptables live read (see liveRulesReadScript), and
 * the IPv4 INPUT jump position. FORWARD counts as entered at the DOCKER-USER jump when DOCKER-USER starts with the
 * SEGMENTRA-FWD jump (Docker re-inserts its own FORWARD rules above Segmentra's direct jump).
 */
export function iptablesBypassInfo(text: string): { jumpPosition: number | null; bypassRules: string[] } {
  const [v4text, v6text] = text.split(IP6TABLES_SECTION_MARKER);
  const bypassRules: string[] = [];
  let jumpPosition: number | null = null;
  for (const [tool, sec] of [['iptables', v4text], ['ip6tables', v6text]] as const) {
    if (sec === undefined) continue;
    const filter: string[] = [];
    let inFilter = false;
    for (const raw of sec.split(/\r?\n/)) {
      const l = raw.trim().replace(/\s+/g, ' ');
      if (l.startsWith('*')) { inFilter = l === '*filter'; continue; }
      if (inFilter && l.startsWith('-A ')) filter.push(l);
    }
    const duFirst = filter.find((l) => l.startsWith('-A DOCKER-USER '));
    const duEntersFwd = duFirst === '-A DOCKER-USER -j SEGMENTRA-FWD';
    for (const [chain, target] of [['INPUT', 'SEGMENTRA-IN'], ['FORWARD', 'SEGMENTRA-FWD']] as const) {
      const rules = filter.filter((l) => l.startsWith(`-A ${chain} `));
      const entry = rules.findIndex((l) => l === `-A ${chain} -j ${target}` || (chain === 'FORWARD' && duEntersFwd && l === '-A FORWARD -j DOCKER-USER'));
      if (chain === 'INPUT' && tool === 'iptables' && rules.some((l) => l === `-A INPUT -j ${target}`)) {
        jumpPosition = rules.indexOf(`-A INPUT -j ${target}`) + 1;
      }
      if (entry < 0) continue; // no jump: Segmentra does not filter this chain (reported through segmentraPresent)
      for (const l of rules.slice(0, entry)) {
        if (!/ -j ACCEPT$/.test(l)) continue;
        if (/^-A \S+ -i lo -j ACCEPT$/.test(l)) continue;
        const st = / (?:--ctstate|--state) (\S+)/.exec(l);
        if (st && !/ ! --(?:ct)?state /.test(l) && st[1].split(',').every((s) => s === 'ESTABLISHED' || s === 'RELATED')) continue;
        bypassRules.push(`${tool}: ${l}`);
      }
    }
  }
  return { jumpPosition, bypassRules };
}

/**
 * Read current firewall rules from a host via SSH and compute the drift hash.
 * Supports key and password auth. rulesText is the full ruleset (for display);
 * rulesHash covers only Segmentra's own table/chains (see hashLiveRuleset).
 */
export async function readHostFirewallRules(host: SshHostInfo, opts: SshConnectionOptions = {}): Promise<ReadRulesResult> {
  const authMethod = host.authMethod ?? (host.privateKeyPath ? 'key' : host.password ? 'password' : 'key');
  if (authMethod === 'key' && !host.privateKeyPath) {
    throw new Error('read_rules_requires_private_key');
  }
  if (authMethod === 'password' && !host.password) {
    throw new Error('read_rules_requires_password');
  }

  const run = (cmd: string) => runSshCommand(host, cmd, opts);

  // Detect backend if auto
  let backend: FirewallBackend = host.backend && host.backend !== 'auto' ? host.backend : 'nftables';
  if (!host.backend || host.backend === 'auto') {
    const detectResult = await runSshSudo(host, DETECT_FIREWALL_BACKEND, opts);
    if (detectResult.exitCode !== 0) {
      return {
        hostname: host.hostname,
        success: false,
        rulesText: '',
        rulesHash: '',
        backend,
        error: detectResult.stderr || 'Failed to detect firewall backend'
      };
    }
    const detected = detectResult.stdout.trim();
    if (!['nftables', 'iptables', 'firewalld', 'ufw'].includes(detected)) {
      return { hostname: host.hostname, success: false, rulesText: '', rulesHash: '', backend, error: 'No supported firewall backend detected' };
    }
    backend = detected as FirewallBackend;
  }

  const result = await runSshSudo(host, liveRulesReadScript(backend), opts);

  if (result.exitCode !== 0 || result.outputTruncated) {
    return {
      hostname: host.hostname,
      success: false,
      rulesText: '',
      rulesHash: '',
      backend,
      error: result.outputTruncated
        ? 'The live ruleset is larger than the output limit (SEGMENTRA_SSH_MAX_OUTPUT_BYTES); it cannot be hashed'
        : (result.stderr || result.stdout || 'Failed to read firewall rules').trim()
    };
  }

  const bypass = backend === 'iptables' ? iptablesBypassInfo(result.stdout) : { jumpPosition: null, bypassRules: [] };
  return {
    hostname: host.hostname,
    success: true,
    rulesText: result.stdout, // Full ruleset, kept for display
    rulesHash: hashLiveRuleset(backend, result.stdout),
    backend,
    segmentraPresent: extractSegmentraState(backend, result.stdout).present,
    jumpPosition: bypass.jumpPosition,
    bypassRules: bypass.bypassRules
  };
}

/** Prefix of drift hashes that cover only Segmentra's own state. */
export const LIVE_HASH_VERSION_PREFIX = 'v2:';

/** Separator between the iptables-save and ip6tables-save sections of a live read. */
export const IP6TABLES_SECTION_MARKER = '# ---- segmentra: ip6tables-save ----';

/**
 * Root shell script printing the full live ruleset: `nft list ruleset`, or `iptables-save`
 * followed by `ip6tables-save` (when available) after IP6TABLES_SECTION_MARKER. Exit status
 * is that of nft / iptables-save. Run it with runSshSudo (honours the host's sudo mode).
 */
export function liveRulesReadScript(backend: FirewallBackend): string {
  if (isManagedBackend(backend)) return managerCommand(backend, 'read');
  if (backend === 'nftables') return 'nft list ruleset 2>&1';
  return (
    `iptables-save 2>&1 || exit $?; ` +
    `if command -v ip6tables-save >/dev/null 2>&1; then echo '${IP6TABLES_SECTION_MARKER}'; ip6tables-save 2>/dev/null || true; fi`
  );
}

/** liveRulesReadScript wrapped in passwordless sudo (`sudo -n sh -c ...`). */
export function liveRulesReadCommand(backend: FirewallBackend): string {
  return sudoSh(liveRulesReadScript(backend));
}

function extractNftTable(text: string): string | null {
  const lines = text.split(/\r?\n/);
  const start = lines.findIndex((l) => /^table inet segmentra \{\s*$/.test(l));
  if (start === -1) return null;
  const out: string[] = [];
  for (let i = start; i < lines.length; i++) {
    out.push(lines[i]);
    if (i > start && /^\}\s*$/.test(lines[i])) break;
  }
  return out.join('\n');
}

function iptablesSegmentraLines(section: string): {
  lines: string[];
  chain: boolean;
  jumpIn: boolean;
  jumpOut: boolean;
  chainFwd: boolean;
  jumpFwd: boolean;
  /** DOCKER-USER -> SEGMENTRA-FWD jump (published-port enforcement on Docker hosts). */
  jumpDu: boolean;
  /** The rules cover Docker-published ports (segmentra:published_default), so the DOCKER-USER jump is required. */
  wantsDu: boolean;
  /** A built-in chain has an unconditional ACCEPT/DROP/REJECT ahead of our jump, so the jump is never reached. */
  shadowed: string[];
} {
  const all = section.split(/\r?\n/).map((l) => l.trim());
  // Only the filter table section
  const lines: string[] = [];
  let inFilter = false;
  let chain = false;
  let jumpIn = false;
  let jumpOut = false;
  let chainFwd = false;
  let jumpFwd = false;
  let jumpDu = false;
  let wantsDu = false;
  const shadowed: string[] = [];
  // Built-in chains in which an unconditional terminal verdict was seen before our jump (the jump is exact, see below).
  const terminal = new Set<string>();
  for (const l of all) {
    if (l.startsWith('*')) { inFilter = l === '*filter'; continue; }
    if (!inFilter) continue;
    const verdict = /^-A (INPUT|OUTPUT|FORWARD) -j (ACCEPT|DROP|REJECT)(?: --reject-with \S+)?$/.exec(l);
    if (verdict) terminal.add(verdict[1]);
    if (/^:SEGMENTRA-IN\s/.test(l)) chain = true;
    if (/^:SEGMENTRA-FWD\s/.test(l)) chainFwd = true;
    if (/^-A (SEGMENTRA-IN|SEGMENTRA-OUT|SEGMENTRA-FWD) /.test(l)) lines.push(l.replace(/\s+/g, ' '));
    // The jumps must be exactly what Segmentra installs (`-A INPUT -j SEGMENTRA-IN`). A jump with any match
    // condition (source, interface, protocol, ...) only filters part of the traffic, so it does not count.
    const jump = /^-A (INPUT|OUTPUT|FORWARD|DOCKER-USER) -j (SEGMENTRA-IN|SEGMENTRA-OUT|SEGMENTRA-FWD)$/.exec(l);
    if (jump) {
      const [, from, to] = jump;
      if (from === 'INPUT' && to === 'SEGMENTRA-IN') jumpIn = true;
      if (from === 'OUTPUT' && to === 'SEGMENTRA-OUT') jumpOut = true;
      if (from === 'FORWARD' && to === 'SEGMENTRA-FWD') jumpFwd = true;
      if (from === 'DOCKER-USER' && to === 'SEGMENTRA-FWD') jumpDu = true;
      if (terminal.has(from) && !shadowed.includes(from)) shadowed.push(from);
    }
    if (/^-A SEGMENTRA-FWD .*segmentra:published_default/.test(l)) wantsDu = true;
  }
  return { lines, chain, jumpIn, jumpOut, chainFwd, jumpFwd, jumpDu, wantsDu, shadowed };
}

/**
 * Extract Segmentra's own state from a live read (see liveRulesReadCommand):
 * nftables → the `table inet segmentra` block (counters/handles stripped);
 * iptables → the SEGMENTRA-IN/OUT(/FWD) rules plus whether the INPUT/OUTPUT
 * (/FORWARD) jumps exist, for IPv4 and (when present) IPv6. The forward state is
 * only part of the hash when SEGMENTRA-FWD or its jump exists, so hosts that do not
 * filter forwarded traffic keep the same hash as before forwarding support. Rules of other tools (Docker,
 * Kubernetes, fail2ban, ...) are ignored. `present` is false when the table /
 * chain / jumps are missing.
 */
export function extractSegmentraState(backend: FirewallBackend, text: string): { present: boolean; normalized: string } {
  if (isManagedBackend(backend)) {
    const state = JSON.parse(text) as { backend: string; present: boolean };
    if (state.backend !== backend) throw new Error('Native manager state backend mismatch');
    return { present: state.present, normalized: JSON.stringify(state) };
  }
  if (backend === 'nftables') {
    const table = extractNftTable(text);
    if (table === null) return { present: false, normalized: 'nft:table-missing' };
    const normalized = table
      .replace(/^\s*#.*$/gm, '')
      .replace(/\s*# handle \d+/g, '')
      .replace(/counter packets \d+ bytes \d+/g, 'counter')
      .replace(/\s+/g, ' ')
      .trim();
    return { present: true, normalized };
  }
  const [v4text, v6text] = text.split(IP6TABLES_SECTION_MARKER);
  const parts: string[] = [];
  let present = false;
  for (const [fam, sec] of [['v4', v4text], ['v6', v6text]] as const) {
    if (sec === undefined) continue;
    const st = iptablesSegmentraLines(sec);
    // A SEGMENTRA-FWD chain without its FORWARD jump does not filter anything: not "present".
    // When the rules cover Docker-published ports the DOCKER-USER jump is required too: without it Docker's
    // own jumps (re-inserted at the top of FORWARD) can accept published ports before SEGMENTRA-FWD runs.
    if (fam === 'v4') present = st.chain && st.jumpIn && st.jumpOut && (!st.chainFwd || st.jumpFwd) && (!st.wantsDu || st.jumpDu) && st.shadowed.length === 0;
    const fwd =
      (st.chainFwd || st.jumpFwd ? ` chain_fwd=${st.chainFwd ? 1 : 0} jump_fwd=${st.jumpFwd ? 1 : 0}` : '') +
      (st.jumpDu ? ' jump_du=1' : '') +
      (st.shadowed.length ? ` shadowed=${st.shadowed.join(',')}` : '');
    parts.push(`[${fam}] chain=${st.chain ? 1 : 0} jump_in=${st.jumpIn ? 1 : 0} jump_out=${st.jumpOut ? 1 : 0}${fwd}`, ...st.lines);
  }
  return { present, normalized: parts.join('\n') };
}

/**
 * Normalize a live ruleset for drift hashing: only Segmentra's own state is
 * kept (see extractSegmentraState), so changes by other tools are not drift.
 */
export function normalizeRulesText(text: string, backend: FirewallBackend): string {
  return extractSegmentraState(backend, text).normalized;
}

/**
 * Drift hash of a live read (`nft list ruleset` / liveRulesReadCommand output),
 * identical to readHostFirewallRules().rulesHash. Prefixed with "v2:" so hashes
 * of the older full-ruleset scheme are distinguishable.
 */
export function hashLiveRuleset(backend: FirewallBackend, text: string): string {
  return LIVE_HASH_VERSION_PREFIX + crypto.createHash('sha256').update(normalizeRulesText(text, backend), 'utf8').digest('hex');
}
