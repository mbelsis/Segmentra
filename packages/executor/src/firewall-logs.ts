import { DMESG_STAMP_AWK, KERNEL_LINE, KERNEL_ONLY_LOG_FILE, MIXED_LOG_FILES, type AuditLogSource } from './audit-ssh.js';
import { runSshSudo, shq, type SshConnectionOptions } from './ssh-options.js';
import type { SshHostInfo } from './types.js';

export interface HostFirewallLogs {
  hostname: string;
  success: boolean;
  /** Raw kernel log lines, oldest first. */
  lines: string[];
  source: AuditLogSource | 'audit-file';
  /** The lines come from a general syslog file local users can write to (source mixed-log-file): they may be forged. */
  unverified?: boolean;
  error?: string;
}

/** Longest line kept (a kernel netfilter line is far shorter); the API parser uses the same limit. */
export const FIREWALL_LOG_MAX_LINE_LENGTH = 4096;

const LINE_RE = 'FW-AUDIT|SEGMENTRA:';
/** Baseline reply and loopback packets of log-only sessions: thousands of lines that are not flows. */
const NOISE_RE = 'FW-AUDIT: ALLOW: (establish|loopback)';

/**
 * Read the newest firewall log lines of a host, read-only. Lines of enforced rules with logging on
 * ("SEGMENTRA: ...") and of log-only sessions ("FW-AUDIT: ..."). Log-only sessions divert their lines
 * to their own file through rsyslog, so without journald that file is read as well.
 */
export async function readHostFirewallLogs(host: SshHostInfo, limit: number, opts: SshConnectionOptions = {}): Promise<HostFirewallLogs> {
  const max = Math.max(1, Math.min(Math.trunc(limit) || 200, 1000));
  // journald and kern.log hold kernel messages only. /var/log/messages and /var/log/syslog also hold what local
  // processes log, so any local user can write a line that looks like a firewall line there (`logger -t kernel ...`):
  // they are read only when the host has no kernel-only source at all (seg_kernel_src: journald with kernel lines,
  // kern.log, usable dmesg), and reported as their own source (mixed-log-file, `unverified`).
  const script = [
    'seg_filter() { grep -E ' + shq(LINE_RE) + ' | grep -E ' + KERNEL_LINE + ' | grep -Ev ' + shq(NOISE_RE) + ' | tail -n ' + max + '; }',
    `seg_dmesg_new() { ${DMESG_STAMP_AWK}; }`,
    'seg_out=$(mktemp) || exit 1',
    'seg_src=none',
    'seg_kernel_src=0',
    'if command -v journalctl >/dev/null 2>&1; then',
    '  if [ -n "$(journalctl -k -q --no-pager -n 1 2>/dev/null)" ]; then seg_kernel_src=1; fi',
    '  journalctl -k -q --no-pager -o short-iso -n 50000 2>/dev/null | seg_filter > "$seg_out"',
    '  if [ -s "$seg_out" ]; then seg_src=journald; fi',
    'fi',
    'if [ "$seg_src" = none ]; then',
    `  if [ -f ${KERNEL_ONLY_LOG_FILE} ]; then`,
    '    seg_src=kernel-log-file',
    '    seg_kernel_src=1',
    `    tail -n 200000 ${KERNEL_ONLY_LOG_FILE} | seg_filter > "$seg_out"`,
    '  fi',
    '  seg_a=$(ls -t /var/log/segmentra-test-*.log /var/log/segmentra-audit-*.log 2>/dev/null | head -n 1)',
    '  if [ -n "$seg_a" ] && grep -Eq ' + KERNEL_LINE + ' "$seg_a"; then',
    '    [ "$seg_src" = none ] && seg_src=audit-file',
    '    seg_filter < "$seg_a" >> "$seg_out"',
    '  fi',
    'fi',
    'if [ ! -s "$seg_out" ] && [ "$seg_src" = none ] && dmesg >/dev/null 2>&1 && awk \'BEGIN{strftime("%s",0)}\' >/dev/null 2>&1; then',
    '  seg_src=dmesg',
    '  seg_kernel_src=1',
    '  dmesg | seg_filter | seg_dmesg_new 0 > "$seg_out"',
    'fi',
    'if [ ! -s "$seg_out" ] && [ "$seg_kernel_src" = 0 ]; then',
    `  for seg_f in ${MIXED_LOG_FILES.join(' ')}; do`,
    '    [ -f "$seg_f" ] || continue',
    '    seg_src=mixed-log-file',
    '    tail -n 200000 "$seg_f" | seg_filter > "$seg_out"',
    '    if [ -s "$seg_out" ]; then break; fi',
    '  done',
    'fi',
    'echo "segmentra-log-source: $seg_src"',
    'cat "$seg_out"',
    'rm -f "$seg_out"'
  ].join('\n');

  // The host decides how much it prints: only what the requested lines can need is collected (the rest is discarded
  // while it arrives), and parseFirewallLogOutput applies the line limits again.
  const result = await runSshSudo(host, script, { ...opts, maxOutputBytes: firewallLogOutputCap(max) });
  if (result.exitCode !== 0) {
    return { hostname: host.hostname, success: false, lines: [], source: 'none', error: (result.stderr || result.stdout || 'Failed to read firewall logs').trim() };
  }
  const { lines, source } = parseFirewallLogOutput(result.stdout, max);
  return { hostname: host.hostname, success: true, lines, source, ...(source === 'mixed-log-file' ? { unverified: true } : {}) };
}

/** Bytes of the read script's output that are collected for `max` lines (2 x max lines of the longest kept length, plus the marker). */
export function firewallLogOutputCap(max: number): number {
  return Math.max(1, Math.trunc(max)) * 2 * (FIREWALL_LOG_MAX_LINE_LENGTH + 1) + 4096;
}

const LOG_SOURCES: ReadonlyArray<HostFirewallLogs['source']> = ['rsyslog', 'journald', 'kernel-log-file', 'mixed-log-file', 'dmesg', 'audit-file', 'none'];

/**
 * Split the output of the read script into its source marker and log lines. The host decides what it prints (`tail -n`
 * runs there), so the limits are applied again here: at most 2 x `max` lines (one source plus a session file), each
 * cut to FIREWALL_LOG_MAX_LINE_LENGTH characters, and the rest of the output is not even split into lines.
 */
export function parseFirewallLogOutput(stdout: string, max: number): { lines: string[]; source: HostFirewallLogs['source'] } {
  const cap = Math.max(1, Math.trunc(max)) * 2;
  const lines: string[] = [];
  let source: HostFirewallLogs['source'] = 'none';
  let sawMarker = false;
  for (let start = 0; start < stdout.length && lines.length < cap; ) {
    const nl = stdout.indexOf('\n', start);
    const end = nl < 0 ? stdout.length : nl;
    const line = stdout.slice(start, Math.min(end, start + FIREWALL_LOG_MAX_LINE_LENGTH));
    start = end + 1;
    if (line.trim().length === 0) continue;
    if (!sawMarker) {
      // Everything before the marker (there is nothing on a well-behaved host) is not log output.
      if (line.startsWith('segmentra-log-source: ')) {
        sawMarker = true;
        const named = line.split(' ')[1]?.trim() as HostFirewallLogs['source'];
        source = LOG_SOURCES.includes(named) ? named : 'none';
      }
      continue;
    }
    lines.push(line);
  }
  return { lines, source };
}
