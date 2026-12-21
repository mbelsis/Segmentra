import crypto from 'node:crypto';
import type { FirewallBackend } from './types.js';
import { isManagedBackend } from './manager-scripts.js';
import fs from 'node:fs';
import { promisify } from 'node:util';
import {
  isSafeAbsolutePath,
  runSshSudo,
  scpUpload,
  sshDownloadCapped,
  shq,
  type ExecResult,
  type SshConnectionOptions
} from './ssh-options.js';
import { IPV6_KERNEL_OFF_MSG, KERNEL_HAS_IPV6_SH, SEGMENTRA_IPTABLES_SH, segmentraIptablesCommand } from './iptables-scripts.js';
import { SEGMENTRA_BACKUP_DIR, installHostScriptsSnippet, persistSnippet, scopedBackupSnippet, scopedRestoreSnippet } from './firewall-backup.js';
import { parsePersistenceOutput, type PersistenceResult } from './persist-scripts.js';

const writeFile = promisify(fs.writeFile);

export interface AuditSshHost {
  hostname: string;
  ip: string;
  port: number;
  username: string;
  authMethod?: 'key' | 'password';
  privateKeyPath?: string;
  password?: string;
  /** Passphrase of the private key (key auth); undefined for unencrypted keys. */
  keyPassphrase?: string;
  /** sudo password; undefined = passwordless sudo (sudo -n). */
  sudoPassword?: string;
  backend: FirewallBackend;
}

export interface AuditSessionResult {
  hostname: string;
  success: boolean;
  exitCode: number;
  stdout: string;
  stderr: string;
  backupPath?: string;
  logFilePath?: string;
  /** Reboot persistence after the restore (the boot configuration follows the restored state). */
  persistence?: PersistenceResult;
  /** Where this host's FW-AUDIT lines can be read from; 'none' means they cannot be collected at all. */
  logSource?: AuditLogSource;
  /** retrieveAuditLogs: the host's log was larger than maxBytes; only its first maxBytes (whole lines) were downloaded. */
  truncated?: boolean;
  /** retrieveAuditLogs: size of the session log on the host (bytes), when it could be read. */
  remoteLogBytes?: number;
}

/** Default download cap of retrieveAuditLogs (bytes). */
export const AUDIT_LOG_MAX_BYTES = 50 * 1024 * 1024;

/**
 * Where a host's firewall log lines are read from. `mixed-log-file` is the last resort (/var/log/messages,
 * /var/log/syslog): those files also hold what local processes log, so an unprivileged local user can write lines that
 * look like kernel firewall lines into them (`logger -t kernel 'FW-AUDIT: ...'`). Results from it are unverified.
 */
export type AuditLogSource = 'rsyslog' | 'journald' | 'kernel-log-file' | 'mixed-log-file' | 'dmesg' | 'none';
/** Shown with results read from a `mixed-log-file` source. */
export const UNVERIFIED_LOG_SOURCE_MESSAGE =
  'the firewall lines were read from a general syslog file (/var/log/messages or /var/log/syslog) because the host has no kernel-only log source (rsyslog drop-in, journald, kern.log, dmesg); local users can write to that file, so the result may include lines that were not logged by the kernel and is unverified';
const LOG_SOURCE_MARKER = 'segmentra-log-source:';

function parseLogSource(stdout: string): AuditLogSource | undefined {
  const m = new RegExp(`^${LOG_SOURCE_MARKER} (\\S+)$`, 'm').exec(stdout);
  return m ? (m[1] as AuditLogSource) : undefined;
}

/** Shown when a host offers Segmentra no way to read kernel firewall log lines. */
export function noLogSourceMessage(hostname: string): string {
  return `${hostname} has no kernel log Segmentra can read (no rsyslog, journald, kernel log file or permitted dmesg), so traffic cannot be captured here even though the firewall sees it. Install rsyslog on the host, or test on a full VM: containers normally cannot read the kernel log.`;
}

const BACKUP_DIR = SEGMENTRA_BACKUP_DIR;
const RSYSLOG_CONF = '/etc/rsyslog.d/99-segmentra-audit.conf';
const AUDIT_POLICY_PATH = '/etc/segmentra-audit.policy';
/** iptables backend: the session's ip6tables log-only fragment. */
const AUDIT_POLICY_PATH6 = '/etc/segmentra-audit.policy6';
/** iptables backend: the session's IPv6 backup sits next to the IPv4 one. */
export const auditBackupPath6 = (backupPath: string) => `${backupPath}.ip6`;
/** Where the rsyslog self-test line goes (never into the audit log itself, see auditRsyslogDropIn). */
const selftestPath = (logFilePath: string) => `${logFilePath}.selftest`;

/**
 * rsyslog drop-in of a session: only KERNEL messages (facility kern) containing FW-AUDIT go to the session log, so a
 * local process cannot write flows into it with logger (rsyslog's socket input does not keep facility kern for
 * messages of local processes; checked with rsyslog 8.2302). The self-test line is matched separately and written to
 * its own file.
 */
export function auditRsyslogDropIn(logFilePath: string): string[] {
  return [
    `if $syslogfacility-text == 'kern' and $msg contains 'FW-AUDIT' then {`,
    `  action(type="omfile" file="${logFilePath}" fileCreateMode="0600")`,
    '  stop',
    '}',
    `if $programname == 'segmentra' and $msg contains 'segmentra-selftest-' then {`,
    `  action(type="omfile" file="${selftestPath(logFilePath)}" fileCreateMode="0600")`,
    '  stop',
    '}'
  ];
}
/**
 * Shell function that makes rsyslog read its configuration again. Service managers first; without
 * one (containers, chroots, minimal images) the daemon is restarted directly: rsyslog 8 only reopens
 * its output files on SIGHUP and keeps running with the old configuration.
 */
const RSYSLOG_RELOAD_FN = [
  'seg_reload_rsyslog() {',
  '  if command -v systemctl >/dev/null 2>&1 && systemctl restart rsyslog >/dev/null 2>&1; then return 0; fi',
  '  if command -v service >/dev/null 2>&1 && service rsyslog restart >/dev/null 2>&1; then return 0; fi',
  '  if command -v rc-service >/dev/null 2>&1 && rc-service rsyslog restart >/dev/null 2>&1; then return 0; fi',
  '  if pgrep -x rsyslogd >/dev/null 2>&1; then',
  '    pkill -x rsyslogd 2>/dev/null || true',
  '    seg_i=0; while pgrep -x rsyslogd >/dev/null 2>&1 && [ "$seg_i" -lt 10 ]; do sleep 1; seg_i=$((seg_i+1)); done',
  '  fi',
  '  if ! pgrep -x rsyslogd >/dev/null 2>&1; then rm -f /run/rsyslogd.pid /var/run/rsyslogd.pid; fi',
  '  if rsyslogd >/dev/null 2>&1; then return 0; fi',
  '  echo "warning: could not restart rsyslog" >&2',
  '  return 1',
  '}'
].join('\n');
const RSYSLOG_RESTART = `${RSYSLOG_RELOAD_FN}\nseg_reload_rsyslog || true`;

/**
 * State file for the fallback log collection (next to the audit log file): where the kernel log
 * files ended when the session started, a journald cursor, and whether the rsyslog drop-in works.
 */
const offsetsPath = (logFilePath: string) => `${logFilePath}.offsets`;
/** Holds kernel messages only (facility kern; rsyslog does not keep that facility for messages of local processes). */
export const KERNEL_ONLY_LOG_FILE = '/var/log/kern.log';
/** General syslog files: kernel lines next to anything local processes log. Last resort, reported as `mixed-log-file`. */
export const MIXED_LOG_FILES = ['/var/log/messages', '/var/log/syslog'];
const KERNEL_LOG_FILES = [KERNEL_ONLY_LOG_FILE, ...MIXED_LOG_FILES];

/**
 * A real kernel firewall line. Stricter than "contains SRC=": sudo logs the scripts Segmentra runs,
 * so their text (with the FW-AUDIT marker and these patterns) ends up in the same log files.
 */
export const KERNEL_LINE = "'SRC=[0-9a-fA-F.:]+ DST='";

/** dmesg can read the kernel ring buffer and awk can turn its uptime stamps into wall-clock time. */
const DMESG_USABLE = `dmesg >/dev/null 2>&1 && awk 'BEGIN{strftime("%s",0)}' >/dev/null 2>&1`;

/**
 * Read stdin as `dmesg` output and print the lines newer than uptime $1 with an ISO timestamp
 * instead of the "[uptime]" prefix (log-parser.ts needs a real time).
 */
export const DMESG_STAMP_AWK = String.raw`awk -v s="$1" -v n="$(cut -d' ' -f1 /proc/uptime)" -v e="$(date +%s)" '{ t=$0; sub(/^\[ */,"",t); sub(/\].*/,"",t); if (t+0 > s+0) { l=$0; sub(/^\[[^]]*\] */,"",l); print strftime("%Y-%m-%dT%H:%M:%S%z", e-n+t) " " l } }'`;

/** Prints the marker line naming the best source; the argument is the rsyslog drop-in state. */
const REPORT_LOG_SOURCE_FN = [
  'seg_report_source() {',
  '  seg_src=none',
  '  if [ "$1" = active ]; then seg_src=rsyslog',
  '  elif command -v journalctl >/dev/null 2>&1 && [ -n "$(journalctl -k -q --no-pager -n 1 2>/dev/null)" ]; then seg_src=journald',
  `  elif [ -f ${KERNEL_ONLY_LOG_FILE} ]; then seg_src=kernel-log-file`,
  `  elif ${DMESG_USABLE}; then seg_src=dmesg`,
  `  elif [ -n "$(ls ${MIXED_LOG_FILES.join(' ')} 2>/dev/null)" ]; then seg_src=mixed-log-file`,
  '  fi',
  // Lines of this session were taken from a general syslog file at some point: the whole log is unverified.
  '  if [ "${2:-}" = unverified ] && [ "$seg_src" != none ]; then seg_src=mixed-log-file; fi',
  `  echo "${LOG_SOURCE_MARKER} $seg_src"`,
  '}'
].join('\n');

function recordKernelLogOffsetsSnippet(logFilePath: string, rsyslogState: string): string {
  const off = shq(offsetsPath(logFilePath));
  return [
    `umask 077; : > ${off}`,
    `echo "since $(date +%s)" >> ${off}`,
    `echo "rsyslog ${rsyslogState}" >> ${off}`,
    `echo "uptime $(cut -d' ' -f1 /proc/uptime 2>/dev/null)" >> ${off}`,
    'if command -v journalctl >/dev/null 2>&1; then',
    `  seg_cur=$(journalctl -k -q --no-pager -n 0 --show-cursor 2>/dev/null | sed -n 's/^-- cursor: //p'); [ -n "$seg_cur" ] && echo "cursor $seg_cur" >> ${off}`,
    'fi',
    `for seg_f in ${KERNEL_LOG_FILES.join(' ')}; do if [ -f "$seg_f" ]; then echo "file $seg_f $(wc -c < "$seg_f")" >> ${off}; fi; done`,
    'true'
  ].join('\n');
}

/**
 * Hosts without rsyslog, where the drop-in could not be activated, or where rsyslog works but no
 * kernel line ever reached the file (the self-test goes through the syslog socket, so it passes
 * without imklog): append this session's FW-AUDIT lines from journald (kernel stream, by cursor),
 * kern.log (from the recorded offset), dmesg (from the recorded uptime) or, only on hosts that have
 * none of these sources, the general syslog files (from the recorded offsets; marked `unverified` in the state
 * file, see AuditLogSource) to the audit log file, then move the markers so a later collection does
 * not read the same lines again.
 */
function collectKernelLogFallbackSnippet(logFilePath: string): string {
  const log = shq(logFilePath);
  const off = shq(offsetsPath(logFilePath));
  return [
    REPORT_LOG_SOURCE_FN,
    `seg_dmesg_new() { ${DMESG_STAMP_AWK}; }`,
    `if [ -f ${off} ] && { ! grep -q '^rsyslog active' ${off} || ! grep -Eq ${KERNEL_LINE} ${log}; }; then`,
    `  seg_since=$(sed -n 's/^since //p' ${off}); seg_cur=$(sed -n 's/^cursor //p' ${off}); seg_up=$(sed -n 's/^uptime //p' ${off})`,
    '  seg_tmp=$(mktemp) || exit 1',
    '  seg_new=$(mktemp) || exit 1',
    `  grep -v '^since \\|^cursor \\|^file \\|^uptime ' ${off} > "$seg_new"`,
    '  echo "since $(date +%s)" >> "$seg_new"',
    `  echo "uptime $(cut -d' ' -f1 /proc/uptime 2>/dev/null)" >> "$seg_new"`,
    '  if command -v journalctl >/dev/null 2>&1; then',
    '    if [ -n "$seg_cur" ]; then journalctl -k -q --no-pager -o short-iso --show-cursor --after-cursor="$seg_cur" > "$seg_tmp" 2>/dev/null || true;',
    '    else journalctl -k -q --no-pager -o short-iso --show-cursor --since="@${seg_since:-0}" > "$seg_tmp" 2>/dev/null || true; fi',
    '    seg_next=$(sed -n \'s/^-- cursor: //p\' "$seg_tmp" | tail -n 1); [ -n "$seg_next" ] && echo "cursor $seg_next" >> "$seg_new"',
    '  fi',
    '  if ! grep -q FW-AUDIT "$seg_tmp" 2>/dev/null; then',
    '    : > "$seg_tmp"',
    // seg_from_files kern|mixed: new lines of kern.log, or of the general syslog files (the same kernel line is
    // usually in more than one of those: the first file with lines is used).
    '    seg_from_files() {',
    `      sed -n 's/^file //p' ${off} | while read -r seg_f seg_off; do`,
    `        if [ "$seg_f" = ${KERNEL_ONLY_LOG_FILE} ]; then seg_kind=kern; else seg_kind=mixed; fi`,
    '        [ "$seg_kind" = "$1" ] || continue',
    '        [ -f "$seg_f" ] || continue',
    '        seg_size=$(wc -c < "$seg_f")',
    '        if [ "$seg_size" -ge "${seg_off:-0}" ]; then tail -c +$((${seg_off:-0}+1)) "$seg_f"; else cat "$seg_f"; fi | grep -F FW-AUDIT >> "$seg_tmp" || true',
    '        if grep -Eq \'SRC=[0-9a-fA-F.:]+ DST=\' "$seg_tmp" 2>/dev/null; then break; fi',
    '      done',
    '    }',
    '    seg_from_files kern',
    `    if ! grep -Eq ${KERNEL_LINE} "$seg_tmp" 2>/dev/null && [ -n "$seg_up" ] && ${DMESG_USABLE}; then`,
    '      dmesg 2>/dev/null | grep -F FW-AUDIT | seg_dmesg_new "$seg_up" >> "$seg_tmp" || true',
    '    fi',
    // Last resort, only on hosts without any kernel-only source (journald with kernel lines, kern.log, dmesg): files any
    // local user can write lines into. What comes from them is marked unverified for good.
    '    seg_kernel_src=0',
    '    if command -v journalctl >/dev/null 2>&1 && [ -n "$(journalctl -k -q --no-pager -n 1 2>/dev/null)" ]; then seg_kernel_src=1; fi',
    `    if [ -f ${KERNEL_ONLY_LOG_FILE} ] || ${DMESG_USABLE}; then seg_kernel_src=1; fi`,
    `    if [ "$seg_kernel_src" = 0 ] && ! grep -Eq ${KERNEL_LINE} "$seg_tmp" 2>/dev/null; then`,
    '      : > "$seg_tmp"',
    '      seg_from_files mixed',
    `      if grep -Eq ${KERNEL_LINE} "$seg_tmp" 2>/dev/null && ! grep -q '^unverified' "$seg_new"; then echo "unverified mixed-log-file" >> "$seg_new"; fi`,
    '    fi',
    '  fi',
    `  for seg_f in ${KERNEL_LOG_FILES.join(' ')}; do if [ -f "$seg_f" ]; then echo "file $seg_f $(wc -c < "$seg_f")" >> "$seg_new"; fi; done`,
    '  seg_n=$(grep -F FW-AUDIT "$seg_tmp" | grep -Ec \'SRC=[0-9a-fA-F.:]+ DST=\' || true)',
    '  if [ "$seg_n" -gt 0 ]; then',
    `    grep -F FW-AUDIT "$seg_tmp" | grep -E ${KERNEL_LINE} >> ${log}`,
    `    echo "collected $seg_n FW-AUDIT lines from the kernel log (rsyslog drop-in inactive)"`,
    // rsyslog did not deliver them: keep using the fallback, or the next collection would stop at these lines.
    `    sed -i 's/^rsyslog active$/rsyslog nokernel/' "$seg_new"`,
    '  fi',
    `  cat "$seg_new" > ${off}`,
    '  rm -f "$seg_tmp" "$seg_new"',
    'fi',
    `seg_state=$(sed -n 's/^rsyslog //p' ${off} 2>/dev/null)`,
    `seg_unv=; if grep -q '^unverified' ${off} 2>/dev/null; then seg_unv=unverified; fi`,
    `if grep -Eq ${KERNEL_LINE} ${log} 2>/dev/null; then seg_report_source active "$seg_unv"; else seg_report_source "$seg_state" "$seg_unv"; fi`,
    'true'
  ].join('\n');
}

function collector(host: AuditSshHost) {
  let stdout = '';
  let stderr = '';
  return {
    add(r: ExecResult) { stdout += r.stdout; stderr += r.stderr; },
    out: (s: string) => { stdout += s; },
    err: (s: string) => { stderr += s; },
    result(success: boolean, exitCode: number, extra: Partial<AuditSessionResult> = {}): AuditSessionResult {
      return { hostname: host.hostname, success, exitCode: success ? 0 : exitCode || 1, stdout, stderr, ...extra };
    }
  };
}

/**
 * Start an audit session: back up Segmentra's own state (as root; aborts if the
 * backup can't be written) and configure rsyslog to capture FW-AUDIT kernel log lines.
 *
 * The backup is scoped (see firewall-backup.ts): nftables = table inet segmentra only,
 * iptables = SEGMENTRA-IN/OUT(/FWD) + INPUT/OUTPUT(/FORWARD) jumps (full iptables-save kept as
 * `<backupPath>.full`). The log-only policy only replaces that state, so restoring it
 * never touches rules of Docker, Kubernetes, fail2ban, ...
 */
export async function startAuditSession(
  host: AuditSshHost,
  logFilePath: string,
  opts: SshConnectionOptions = {}
): Promise<AuditSessionResult> {
  if (isManagedBackend(host.backend)) {
    return { hostname: host.hostname, success: false, exitCode: 1, stdout: '', stderr: 'Learning sessions are not supported for native firewalld/UFW backends; the enforced permanent policy was not changed.' };
  }
  const timestamp = new Date().toISOString().replace(/[:.]/g, '-').slice(0, -5);
  // Random suffix: two sessions started within the same second must never share a backup file.
  const backupPath = `${BACKUP_DIR}/${host.backend === 'nftables' ? 'nft' : 'iptables'}.audit-backup.${timestamp}-${crypto.randomBytes(4).toString('hex')}`;
  const c = collector(host);
  const sudo = (script: string, o: { args?: string[] } = {}) => runSshSudo(host, script, { ...opts, args: o.args });

  try {
    if (!isSafeAbsolutePath(logFilePath)) {
      c.err(`Invalid log file path: ${logFilePath}\n`);
      return c.result(false, 1);
    }

    // Step 1+2: Ensure backup directory exists and back up existing rules as root.
    // iptables: both families (IPv6 next to it, auditBackupPath6, when ip6tables-save exists); the log-only policy
    // replaces IPv6 as well when deployLogOnlyPolicy gets the ip6tables fragment.
    const backupScript = [
      'set -e',
      'umask 077',
      `mkdir -p ${shq(BACKUP_DIR)}`,
      `chmod 700 ${shq(BACKUP_DIR)}`,
      ...(host.backend === 'nftables'
        ? [`if [ -f /etc/nftables.conf ]; then cp /etc/nftables.conf ${shq(`${backupPath}.conf`)} || true; fi`]
        : []),
      // The host scripts are installed once and called from there (both families + persistence inline would come
      // close to the 128 KiB limit of a single command argument).
      installHostScriptsSnippet(),
      scopedBackupSnippet(host.backend, backupPath, host.backend === 'iptables' ? auditBackupPath6(backupPath) : undefined, 'installed'),
      `test -s ${shq(backupPath)}`,
      // Persist the current (enforced) policy before the log-only one replaces it, so a reboot
      // during the session comes back with the enforced policy. The log-only policy itself is
      // never persisted (the host scripts refuse to persist it).
      persistSnippet(host.backend, 'persist', 'installed')
    ].join('\n');
    const backupResult = await sudo(backupScript);
    c.add(backupResult);
    if (backupResult.exitCode !== 0) {
      c.err('\nError: failed to back up current firewall rules; audit not started (no changes made)\n');
      return c.result(false, backupResult.exitCode);
    }

    // Step 3: Configure rsyslog to capture firewall log lines
    const logResult = await configureLogging(host, logFilePath, opts);
    c.add(logResult);
    if (logResult.exitCode !== 0) {
      c.err('\nError: failed to configure audit logging\n');
      return c.result(false, logResult.exitCode, { backupPath });
    }

    return c.result(true, 0, { backupPath, logFilePath, logSource: parseLogSource(logResult.stdout) });
  } catch (error: any) {
    c.err(`\nException: ${error.message}\n`);
    return c.result(false, 1);
  }
}

/**
 * Configure rsyslog to write kernel log lines containing FW-AUDIT (emitted by
 * nftables `log prefix` or iptables `-j LOG`) to logFilePath.
 */
async function configureLogging(host: AuditSshHost, logFilePath: string, opts: SshConnectionOptions): Promise<ExecResult> {
  // Kernel lines only (see auditRsyslogDropIn); "stop" keeps them out of later rules.
  const selftest = selftestPath(logFilePath);
  const script = [
    'set -e',
    'umask 077',
    `mkdir -p "$(dirname ${shq(logFilePath)})"`,
    // The session log holds traffic metadata of the host: root (or rsyslog's user) only.
    `touch ${shq(logFilePath)} ${shq(selftest)}`,
    `chmod 600 ${shq(logFilePath)} ${shq(selftest)}`,
    // rsyslog drops privileges to "syslog" on Debian/Ubuntu; let it write the files
    `if id syslog >/dev/null 2>&1; then chown syslog ${shq(logFilePath)} ${shq(selftest)} || true; fi`,
    'if ! command -v rsyslogd >/dev/null 2>&1; then',
    '  echo "warning: rsyslogd not found; FW-AUDIT lines will be collected from journald, the kernel log file or dmesg instead" >&2',
    recordKernelLogOffsetsSnippet(logFilePath, 'missing'),
    REPORT_LOG_SOURCE_FN,
    '  seg_report_source missing',
    '  exit 0',
    'fi',
    `mkdir -p "$(dirname ${shq(RSYSLOG_CONF)})"`,
    `printf '%s\\n' ${auditRsyslogDropIn(logFilePath).map((l) => shq(l)).join(' ')} > ${shq(RSYSLOG_CONF)}`,
    `chmod 644 ${shq(RSYSLOG_CONF)}`,
    RSYSLOG_RESTART,
    // Self-test through the syslog socket: a line logged with `logger` lands in the self-test file only when rsyslog
    // has read the new configuration (both rules of the drop-in are loaded together).
    'seg_mark="segmentra-selftest-$$-$(date +%s)"',
    'seg_state=inactive',
    'if command -v logger >/dev/null 2>&1; then',
    '  logger -t segmentra "FW-AUDIT selftest $seg_mark" 2>/dev/null || true',
    `  seg_i=0; while [ "$seg_i" -lt 6 ] && ! grep -q "$seg_mark" ${shq(selftest)} 2>/dev/null; do sleep 0.5; seg_i=$((seg_i+1)); done`,
    `  if grep -q "$seg_mark" ${shq(selftest)} 2>/dev/null; then seg_state=active; fi`,
    'fi',
    'if [ "$seg_state" = active ]; then',
    `  echo "rsyslog is writing FW-AUDIT lines to ${logFilePath}"`,
    'else',
    `  echo "warning: rsyslog did not pick up ${RSYSLOG_CONF}; FW-AUDIT lines will be collected from journald or the kernel log file instead" >&2`,
    'fi',
    recordKernelLogOffsetsSnippet(logFilePath, '$seg_state'),
    REPORT_LOG_SOURCE_FN,
    'seg_report_source "$seg_state"'
  ].join('\n');
  return runSshSudo(host, script, opts);
}

/**
 * Deploy log-only firewall policy. For nftables the policy only replaces
 * table inet segmentra; for iptables only the SEGMENTRA-IN/OUT(/FWD) chains (+ the
 * INPUT/OUTPUT(/FORWARD) jumps) are touched. Other tools' rules are left alone.
 */
export async function deployLogOnlyPolicy(
  host: AuditSshHost,
  policyText: string,
  policyFilePath: string,
  /**
   * ip6PolicyText (iptables backend): the ip6tables log-only fragment (CompileOutput.ip6tablesRules). With it IPv6 is
   * logged too (restored from auditBackupPath6 when the session ends); without it IPv6 keeps the enforced policy.
   */
  opts: SshConnectionOptions & { ip6PolicyText?: string } = {}
): Promise<AuditSessionResult> {
  const nonce = crypto.randomBytes(6).toString('hex');
  const remoteUpload = `.segmentra-audit-${nonce}.policy`; // in SSH user's home
  const remoteUpload6 = `.segmentra-audit-${nonce}.policy6`;
  const c = collector(host);
  const sudo = (script: string, o: { args?: string[] } = {}) => runSshSudo(host, script, { ...opts, args: o.args });
  const withV6 = host.backend === 'iptables' && typeof opts.ip6PolicyText === 'string' && opts.ip6PolicyText.trim() !== '';
  const policyFile6 = `${policyFilePath}6`;

  try {
    // Step 1: Write policy to local temp file
    await writeFile(policyFilePath, policyText, { encoding: 'utf8', mode: 0o600 });
    await promisify(fs.chmod)(policyFilePath, 0o600);
    if (withV6) {
      await writeFile(policyFile6, opts.ip6PolicyText!, { encoding: 'utf8', mode: 0o600 });
      await promisify(fs.chmod)(policyFile6, 0o600);
    }

    // Step 2: Copy policy file to remote host
    const scpResult = await scpUpload(host, policyFilePath, remoteUpload, opts);
    c.add(scpResult);
    if (scpResult.exitCode !== 0) return c.result(false, scpResult.exitCode);
    if (withV6) {
      const scp6 = await scpUpload(host, policyFile6, remoteUpload6, opts);
      c.add(scp6);
      if (scp6.exitCode !== 0) return c.result(false, scp6.exitCode);
    }

    // Step 3: Install to a root-owned location and apply (redirects run as root)
    // iptables: chain-scoped --noflush fragment + jumps (other tools' rules untouched);
    // the scoped backup of SEGMENTRA-IN/OUT(/FWD) is restored when the audit ends.
    const applyCmd =
      host.backend === 'nftables'
        ? `nft -f ${shq(AUDIT_POLICY_PATH)}`
        : withV6
        ? [
            `seg_is=$(mktemp) && printf '%s' ${shq(SEGMENTRA_IPTABLES_SH)} > "$seg_is"`,
            `/bin/sh "$seg_is" apply-audit iptables ${shq(AUDIT_POLICY_PATH)}`,
            // Only when the IPv6 state was backed up at the start (ip6tables-save present), so it can be restored.
            `if ! ${KERNEL_HAS_IPV6_SH}; then echo ${shq(`warning: ${IPV6_KERNEL_OFF_MSG}`)} >&2; elif command -v ip6tables-restore >/dev/null 2>&1 && command -v ip6tables-save >/dev/null 2>&1; then /bin/sh "$seg_is" apply-audit ip6tables ${shq(AUDIT_POLICY_PATH6)}; else echo "warning: ip6tables-restore not found; IPv6 traffic is not captured" >&2; fi`,
            'rm -f "$seg_is"'
          ].join('\n')
        : segmentraIptablesCommand(['apply-audit', 'iptables', AUDIT_POLICY_PATH]);
    const script = [
      'set -e',
      `install -m 600 -o root "$1/${remoteUpload}" ${shq(AUDIT_POLICY_PATH)}`,
      `rm -f "$1/${remoteUpload}"`,
      ...(withV6 ? [`install -m 600 -o root "$1/${remoteUpload6}" ${shq(AUDIT_POLICY_PATH6)}`, `rm -f "$1/${remoteUpload6}"`] : []),
      applyCmd
    ].join('\n');
    const applyResult = await sudo(script, { args: ['segmentra', '"$HOME"'] });
    c.add(applyResult);
    if (applyResult.exitCode !== 0) {
      c.err('\nFirewall apply failed\n');
      return c.result(false, applyResult.exitCode);
    }

    return c.result(true, 0);
  } catch (error: any) {
    c.err(`\nException: ${error.message}\n`);
    return c.result(false, 1);
  } finally {
    if (withV6) { try { fs.unlinkSync(policyFile6); } catch { /* caller-owned path; best effort */ } }
  }
}

/** Root script removing a session's host artefacts (without touching the firewall); see cleanupAuditSessionArtifacts. */
function sessionCleanupScript(logFilePath?: string): string {
  const files = [AUDIT_POLICY_PATH, AUDIT_POLICY_PATH6, RSYSLOG_CONF];
  if (logFilePath) files.push(logFilePath, offsetsPath(logFilePath), selftestPath(logFilePath));
  return [
    `seg_had_conf=0; if [ -f ${shq(RSYSLOG_CONF)} ]; then seg_had_conf=1; fi`,
    `rm -f ${files.map((f) => shq(f)).join(' ')}`,
    // rsyslog keeps writing to the old session file until it reads its configuration again.
    `if [ "$seg_had_conf" = 1 ]; then ${RSYSLOG_RELOAD_FN.split('\n').join('\n')}`,
    'seg_reload_rsyslog || true; fi'
  ].join('\n');
}

/**
 * Remove a session's artefacts from the host WITHOUT restoring any rules: the rsyslog drop-in (rsyslog is reloaded),
 * /etc/segmentra-audit.policy(6) and, with `logFilePath`, the session log with its .offsets / .selftest files. For
 * sessions whose restore is skipped because a deployment already replaced the session rules (the deployed rules stay).
 */
export async function cleanupAuditSessionArtifacts(
  target: AuditSshHost,
  opts: SshConnectionOptions & { logFilePath?: string } = {}
): Promise<AuditSessionResult> {
  const c = collector(target);
  try {
    if (opts.logFilePath !== undefined && !isSafeAbsolutePath(opts.logFilePath)) {
      c.err(`Invalid log file path: ${opts.logFilePath}\n`);
      return c.result(false, 1);
    }
    const r = await runSshSudo(target, sessionCleanupScript(opts.logFilePath), opts);
    c.add(r);
    if (r.exitCode !== 0) c.err('\nError: removing the session files failed\n');
    return c.result(r.exitCode === 0, r.exitCode);
  } catch (error: any) {
    c.err(`\nException: ${error.message}\n`);
    return c.result(false, 1);
  }
}

/**
 * Restore Segmentra's pre-session state from the backup taken by startAuditSession.
 *
 * Scoped (see firewall-backup.ts): nftables restores only table inet segmentra in one
 * atomic `nft -f` transaction (never `flush ruleset`); iptables restores only
 * SEGMENTRA-IN/OUT(/FWD) and the INPUT/OUTPUT(/FORWARD) jumps (legacy full-table hosts: the filter
 * table). Backups taken by older versions (complete `nft list ruleset` / iptables-save
 * dumps) are accepted: only Segmentra's part of them is restored.
 * Returns success:false (exit 3) if the backup is missing, or if the restore fails
 * (the host then still runs the log-only policy).
 */
export async function restoreAuditSession(
  host: AuditSshHost,
  backupPath: string,
  opts: SshConnectionOptions = {}
): Promise<AuditSessionResult> {
  const c = collector(host);
  const sudo = (script: string, o: { args?: string[] } = {}) => runSshSudo(host, script, { ...opts, args: o.args });

  try {
    if (!backupPath || !isSafeAbsolutePath(backupPath)) {
      c.err(`Error: invalid or missing backup path "${backupPath ?? ''}"; firewall NOT restored\n`);
      return c.result(false, 1);
    }

    const restoreScript = [
      'umask 077',
      // iptables: the IPv6 backup is restored too when it exists (sessions started by older versions have none).
      // (Re)install the current host scripts first: they also repair backups older versions wrote (see SEGMENTRA_NFT_SH).
      `mkdir -p ${shq(BACKUP_DIR)} && chmod 700 ${shq(BACKUP_DIR)} && {`,
      // A failed install must not stop the restore: the copy already on the host is used.
      installHostScriptsSnippet({ onFailure: 'continue' }),
      '}',
      scopedRestoreSnippet(host.backend, backupPath, host.backend === 'iptables' ? auditBackupPath6(backupPath) : undefined, 'installed'),
      'seg_restore_rc=$?',
      // Boot configuration follows the restored state (only after a successful restore).
      'if [ "$seg_restore_rc" = 0 ]; then',
      persistSnippet(host.backend, 'persist', 'installed'),
      'fi',
      'exit $seg_restore_rc'
    ].join('\n');
    const restoreResult = await sudo(restoreScript);
    c.add(restoreResult);
    if (restoreResult.exitCode !== 0) {
      c.err(
        restoreResult.exitCode === 3
          ? '\nError: audit backup not found on host; firewall NOT restored (log-only policy still active)\n'
          : '\nError: restoring firewall rules failed; log-only policy may still be active\n'
      );
      return c.result(false, restoreResult.exitCode);
    }
    c.out(`Restored firewall rules from ${backupPath}\n`);
    const persistence = parsePersistenceOutput(restoreResult.stdout);

    // Clean up audit policy files and rsyslog config (the session log stays until retrieveAuditLogs collected it)
    const cleanupResult = await sudo(sessionCleanupScript());
    c.add(cleanupResult);
    if (cleanupResult.exitCode !== 0) {
      c.err('\nWarning: cleanup of audit policy/rsyslog config failed\n');
    }

    return c.result(true, 0, persistence.status !== 'unknown' ? { persistence } : {});
  } catch (error: any) {
    c.err(`\nException: ${error.message}\n`);
    return c.result(false, 1);
  }
}

const DOWNLOAD_MARKER = 'segmentra-audit-download:';

/**
 * Retrieve the session log from the host into `localLogPath`.
 *
 * The log (mode 0600, root / rsyslog only) is copied as root into a private temp file in the SSH user's home and
 * downloaded from there; at most `maxBytes` (default AUDIT_LOG_MAX_BYTES, whole lines) are copied, `truncated` tells
 * when the log was larger. `remove`: delete the log with its .offsets / .selftest files from the host after a
 * successful download; 'auto' (default) does so only when the session is over (neither the session policy file nor
 * the rsyslog drop-in exists any more, i.e. after restoreAuditSession or cleanupAuditSessionArtifacts), so a peek
 * during a running session keeps them.
 */
export async function retrieveAuditLogs(
  host: AuditSshHost,
  remoteLogPath: string,
  localLogPath: string,
  opts: SshConnectionOptions & { maxBytes?: number; remove?: boolean | 'auto' } = {}
): Promise<AuditSessionResult> {
  const c = collector(host);
  try {
    if (!isSafeAbsolutePath(remoteLogPath)) {
      c.err(`Invalid log file path: ${remoteLogPath}\n`);
      return c.result(false, 1);
    }
    const maxBytes = Math.max(1, Math.floor(opts.maxBytes ?? AUDIT_LOG_MAX_BYTES));
    const log = shq(remoteLogPath);
    // Hosts without a working rsyslog drop-in: pull this session's lines from journald / the kernel log first, then
    // copy (at most maxBytes, whole lines) into a fresh 0600 file owned by the SSH user ($2) in its home ($1).
    const prepare = [
      collectKernelLogFallbackSnippet(remoteLogPath),
      `seg_dl=$(mktemp "$1/.segmentra-audit-dl-XXXXXXXX") || exit 1`,
      `if [ -f ${log} ]; then seg_size=$(wc -c < ${log}); else seg_size=0; fi`,
      'seg_trunc=0',
      `if [ "$seg_size" -gt ${maxBytes} ]; then head -c ${maxBytes} ${log} | sed '$d' > "$seg_dl"; seg_trunc=1`,
      `elif [ -f ${log} ]; then cat ${log} > "$seg_dl"; fi`,
      'chown "$2" "$seg_dl" && chmod 600 "$seg_dl" || exit 1',
      `echo "${DOWNLOAD_MARKER} $(basename "$seg_dl") $seg_size $seg_trunc"`
    ].join('\n');
    const prep = await runSshSudo(host, prepare, { ...opts, args: ['segmentra', '"$HOME"', '"$(id -u)"'] });
    c.add(prep);
    const m = new RegExp(`^${DOWNLOAD_MARKER} (\\.segmentra-audit-dl-[A-Za-z0-9]+) (\\d+) ([01])$`, 'm').exec(prep.stdout);
    if (prep.exitCode !== 0 || !m) {
      c.err('\nError: could not prepare the session log for download\n');
      return c.result(false, prep.exitCode || 1, { logSource: parseLogSource(prep.stdout) });
    }
    const [, dlName, size, trunc] = m;
    // Relative to the SSH user's home (the remote shell starts there). The cap on the host is only a courtesy: the
    // host could put any file there, so the download itself stops after maxBytes and never writes more to local disk.
    const scpResult = await sshDownloadCapped(host, dlName, localLogPath, maxBytes, opts);
    c.add(scpResult);
    const ok = scpResult.exitCode === 0 && fs.existsSync(localLogPath);
    if (!ok) {
      // No partial file is left behind.
      try { fs.rmSync(localLogPath, { force: true }); } catch { /* best effort */ }
    }
    const truncated = trunc === '1' || Boolean(scpResult.capped);
    if (scpResult.capped) c.err(`\nWarning: the host sent more than the ${maxBytes} bytes it announced; the download was stopped there\n`);
    if (ok) {
      const bytes = fs.statSync(localLogPath).size;
      c.out(`\nRetrieved ${bytes} bytes from ${remoteLogPath}${truncated ? ` (log is ${size} bytes; only the first ${maxBytes} bytes were downloaded)` : ''}\n`);
    }
    const remove = opts.remove ?? 'auto';
    const done = [
      `rm -f "$1/${dlName}"`,
      ...(ok && remove !== false
        ? [
            `if ${remove === 'auto' ? `[ ! -e ${shq(AUDIT_POLICY_PATH)} ] && [ ! -e ${shq(RSYSLOG_CONF)} ]` : 'true'}; then`,
            `  rm -f ${log} ${shq(offsetsPath(remoteLogPath))} ${shq(selftestPath(remoteLogPath))} && echo "removed ${remoteLogPath} from the host"`,
            'fi'
          ]
        : []),
      'true'
    ].join('\n');
    const fin = await runSshSudo(host, done, { ...opts, args: ['segmentra', '"$HOME"'] });
    c.add(fin);
    return c.result(ok, scpResult.exitCode || 1, { logSource: parseLogSource(prep.stdout), truncated, remoteLogBytes: Number(size) });
  } catch (error: any) {
    c.err(`\nException: ${error.message}\n`);
    return c.result(false, 1);
  }
}
