/**
 * Scoped firewall backups / restores (shell snippets run as root on the host).
 *
 * Backups contain only Segmentra's own state — `table inet segmentra` (nftables) or the
 * SEGMENTRA-IN/OUT(/FWD) chains + INPUT/OUTPUT(/FORWARD) jumps (iptables/ip6tables) — and restores
 * touch only that state, so rules of Docker, Kubernetes, fail2ban, ... are never
 * replayed or removed. The host-side logic lives in SEGMENTRA_NFT_SH and
 * SEGMENTRA_IPTABLES_SH; this module only builds the command lines.
 */
import { shq } from './ssh-options.js';
import { SEGMENTRA_NFT_SH, segmentraNftCommand } from './nft-scripts.js';
import { KERNEL_HAS_IPV6_SH, SEGMENTRA_IPTABLES_SH, segmentraIptablesCommand } from './iptables-scripts.js';
import type { FirewallBackend } from './types.js';
import { HOST_MANAGER_SCRIPT, SEGMENTRA_MANAGER_PY, isManagedBackend, managerCommand } from './manager-scripts.js';

export const SEGMENTRA_BACKUP_DIR = '/var/backups/segmentra';
/** Root-owned copies of the host scripts, installed by installHostScriptsSnippet() (used by the unattended auto-revert). */
export const HOST_NFT_SCRIPT = `${SEGMENTRA_BACKUP_DIR}/segmentra-nft.sh`;
export const HOST_IPTABLES_SCRIPT = `${SEGMENTRA_BACKUP_DIR}/segmentra-iptables.sh`;

/**
 * Shell snippet (root, umask 077, backup dir exists) that installs SEGMENTRA_NFT_SH and
 * SEGMENTRA_IPTABLES_SH as HOST_NFT_SCRIPT / HOST_IPTABLES_SCRIPT (atomic replace), so a
 * scheduled revert is a self-contained command on the host.
 *
 * Each line ends in `|| exit 1`: the callers run it under `set -e`, which does not act on a failing command that is
 * not the last of an `&&` list, so a full or read-only backup directory would otherwise go on with an older copy of
 * the scripts. `onFailure: 'continue'` leaves that out, for the session restore: putting the firewall back with the
 * copy already on the host is better than not restoring.
 */
export function installHostScriptsSnippet(opts: { onFailure?: 'exit' | 'continue' } = {}): string {
  const stop = opts.onFailure === 'continue' ? '' : ' || exit 1';
  return [
    [SEGMENTRA_NFT_SH, HOST_NFT_SCRIPT],
    [SEGMENTRA_IPTABLES_SH, HOST_IPTABLES_SCRIPT],
    [SEGMENTRA_MANAGER_PY, HOST_MANAGER_SCRIPT]
  ]
    .map(
      ([content, dest]) =>
        `printf '%s' ${shq(content)} > ${shq(`${dest}.tmp`)} && chmod 700 ${shq(`${dest}.tmp`)} && mv -f ${shq(`${dest}.tmp`)} ${shq(dest)}${stop}`
    )
    .join('\n');
}

type ScriptSource = 'inline' | 'installed';

function nftCmd(args: string[], src: ScriptSource): string {
  return src === 'installed' ? `/bin/sh ${shq(HOST_NFT_SCRIPT)} ${args.map((a) => shq(a)).join(' ')}` : segmentraNftCommand(args);
}

function iptCmd(args: string[], src: ScriptSource): string {
  return src === 'installed'
    ? `/bin/sh ${shq(HOST_IPTABLES_SCRIPT)} ${args.map((a) => shq(a)).join(' ')}`
    : segmentraIptablesCommand(args);
}

/**
 * Shell snippet (root) writing a scoped backup. nftables: `file` (+ `file.full`, reference
 * only). iptables: `file` (+ `file.full`), and when `file6` is given and ip6tables-save
 * exists, `file6` (+ `file6.full`). The nftables / IPv4-only forms just return a non-zero
 * status on failure; the dual-family form EXITS the calling script with the failing status,
 * so use it only at the top level of a root script.
 */
export function scopedBackupSnippet(
  backend: FirewallBackend,
  file: string,
  file6?: string,
  src: ScriptSource = 'inline',
  /**
   * Every backup is checked when written (`nft -c` / `iptables-restore --test`) and the snippet fails when it could not be
   * restored. keepUnloadable: write it anyway, with a warning (removal, where the backup is only kept for reference).
   */
  o: { keepUnloadable?: boolean } = {}
): string {
  if (isManagedBackend(backend)) return managerCommand(backend, 'backup', file, src === 'installed');
  const extra = o.keepUnloadable ? ['keep-unloadable'] : [];
  if (backend === 'nftables') return nftCmd(['backup', file, ...extra], src);
  const v4 = iptCmd(['backup', 'iptables', file, ...extra], src);
  if (!file6) return v4;
  return [
    `${v4} || exit $?`,
    // Not on a kernel without IPv6 (KERNEL_HAS_IPV6_SH): ip6tables-save fails there and would fail the whole backup.
    `if ${KERNEL_HAS_IPV6_SH} && command -v ip6tables-save >/dev/null 2>&1; then ${iptCmd(['backup', 'ip6tables', file6, ...extra], src)} || exit $?; fi`
  ].join('\n');
}

/** Backups kept per kind in SEGMENTRA_BACKUP_DIR (each deployment, session and removal adds a set of files). */
export const BACKUP_RETENTION = 10;

/**
 * Shell snippet (root) pruning SEGMENTRA_BACKUP_DIR: files are grouped by kind (the name before the timestamp, e.g.
 * nft.ruleset / iptables / nftables.conf / revert-fired / nft.audit-backup) and timestamp (with its random suffix,
 * covering .full / .rc / .sh / .json / .ip6 companions); the newest `keep` groups of every kind are kept. The backup
 * of the running deployment or session is always the newest of its kind. Never fails the calling script. The same
 * text is used by infra/ansible-runner/playbooks/apply-firewall.yml.
 */
export function backupRetentionSnippet(keep = BACKUP_RETENTION): string {
  const k = Math.max(1, Math.floor(keep));
  return [
    `if cd ${shq(SEGMENTRA_BACKUP_DIR)} 2>/dev/null; then`,
    "  ls -1 | sed -n 's/^\\(.*\\)\\.\\([0-9]\\{4\\}-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]-[0-9][0-9]-[0-9][0-9]-[0-9a-f]*\\).*$/\\1 \\2/p' | sort -u | sort -k1,1 -k2,2r |",
    `    awk -v k=${k} '{ if ($1 != p) { p = $1; n = 0 } n++; if (n > k) print $1 "." $2 }' |`,
    '    while read -r seg_g; do rm -f -- "$seg_g" "$seg_g".*; done',
    '  cd / || :',
    'fi',
    'true'
  ].join('\n');
}

/**
 * Shell snippet (root) restoring a scoped backup (also accepts pre-v2 full-ruleset /
 * full iptables-save backups, see the host scripts). For iptables the IPv6 backup is
 * restored too when `file6` exists and ip6tables-restore is available; both families are
 * attempted even if one fails. The snippet's exit status is non-zero if any restore failed
 * (3 = backup missing); it does not call `exit`, so it can be composed.
 */
export function scopedRestoreSnippet(
  backend: FirewallBackend,
  file: string,
  file6?: string,
  src: ScriptSource = 'inline'
): string {
  if (isManagedBackend(backend)) return managerCommand(backend, 'restore', file, src === 'installed');
  if (backend === 'nftables') return nftCmd(['restore', file], src);
  const v4 = iptCmd(['restore', 'iptables', file], src);
  if (!file6) return v4;
  return [
    `seg_rc=0; seg_rc6=0`,
    `${v4} || seg_rc=$?`,
    `if [ -s ${shq(file6)} ] && ${KERNEL_HAS_IPV6_SH} && command -v ip6tables-restore >/dev/null 2>&1; then ${iptCmd(['restore', 'ip6tables', file6], src)} || seg_rc6=$?; fi`,
    `if [ "$seg_rc" = 0 ]; then seg_rc=$seg_rc6; fi`,
    `(exit $seg_rc)`
  ].join('\n');
}

/**
 * Shell snippet (root) syncing reboot persistence with the distribution's own service to the
 * LIVE Segmentra state (see persist-scripts.ts): `persist` writes/merges it (or removes it when
 * no Segmentra state is live), `unpersist` removes it, `check` only reports. iptables runs for
 * IPv4 and, when ip6tables-save exists, IPv6. Never fails the calling script: its output
 * (SEGMENTRA_PERSIST* lines, parsePersistenceOutput) reports the outcome.
 */
export function persistSnippet(
  backend: FirewallBackend,
  mode: 'persist' | 'unpersist' | 'check',
  src: ScriptSource = 'inline'
): string {
  if (isManagedBackend(backend)) return managerCommand(backend, mode === 'unpersist' ? 'remove' : mode, undefined, src === 'installed');
  if (backend === 'nftables') return `${nftCmd([mode], src)} || :`;
  const v6 = `if ${KERNEL_HAS_IPV6_SH} && command -v ip6tables-save >/dev/null 2>&1; then`;
  if (src === 'installed') {
    return [`${iptCmd([mode, 'iptables'], src)} || :`, `${v6} ${iptCmd([mode, 'ip6tables'], src)} || :; fi`].join('\n');
  }
  // Inline: the script is embedded ONCE (a temp file used for both families) so the command
  // line stays far below the 128 KiB single-argument limit of ssh/sudo on Linux.
  return [
    `seg_ps=$(mktemp 2>/dev/null) && printf '%s' ${shq(SEGMENTRA_IPTABLES_SH)} > "$seg_ps" && {`,
    `  /bin/sh "$seg_ps" ${mode} iptables || :`,
    `  ${v6} /bin/sh "$seg_ps" ${mode} ip6tables || :; fi`,
    '  rm -f "$seg_ps"',
    '}'
  ].join('\n');
}
