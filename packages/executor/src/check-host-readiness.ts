import type { SshHostInfo, FirewallBackend } from './types.js';
import { DETECT_FIREWALL_BACKEND, isManagedBackend } from './manager-scripts.js';
import { runSshCommand, runSshSudo, usesSudoPassword, type SshConnectionOptions, type SudoErrorKind } from './ssh-options.js';
import { checkHostPersistence, persistenceAvailable } from './persistence.js';
import type { PersistenceMethod } from './persist-scripts.js';
import { HOST_HAS_IPV6_SH, IP6TABLES_RESTORE_MISSING_MSG, IPV6_KERNEL_OFF_MSG, KERNEL_HAS_IPV6_SH } from './iptables-scripts.js';

/** Reboot persistence capability of a host (distribution's own service; see persist-scripts.ts). */
export interface HostPersistenceCapability {
  /** debian (Debian/Ubuntu), rhel (RHEL/Rocky/Alma/CentOS/Fedora) or unsupported; null if not checked. */
  distro: 'debian' | 'rhel' | 'unsupported' | null;
  /** Method deployments will use (nftables.service, netfilter-persistent, iptables-services), null if none. */
  method: PersistenceMethod | null;
  /** True when deployed rules can be made to survive a reboot on this host. */
  available: boolean;
  /** Current state: persisted / not_persisted / removed / unknown. */
  status: string;
  warnings: string[];
  notes: string[];
}

export interface HostReadinessResult {
  hostname: string;
  ready: boolean;
  backend: FirewallBackend | 'unknown';
  nftVersion?: string;
  iptablesVersion?: string;
  sudoAccess: boolean;
  /** How sudo was tested: 'nopasswd' (sudo -n) or 'password' (sudo -k -S with the configured password). */
  sudoMode: 'nopasswd' | 'password';
  /** Why the sudo test failed, when sudoAccess is false and sudo itself refused. */
  sudoError?: SudoErrorKind;
  kernelSupport: boolean;
  errors: string[];
  warnings: string[];
  /** Reboot persistence capability (checked only when sudo works). */
  persistence?: HostPersistenceCapability;
}

/**
 * Check if a host is ready for firewall deployments.
 * Verifies:
 * - SSH connectivity (key or password auth)
 * - Presence and versions of nft/iptables
 * - sudo access with the configured method: passwordless (`sudo -n`) or with the
 *   configured sudo password (`sudo -k -S`, password on stdin); Segmentra runs `sh` as root
 * - Kernel/module support for nftables (if applicable)
 */
export async function checkHostReadiness(host: SshHostInfo, opts: SshConnectionOptions = {}): Promise<HostReadinessResult> {
  const authMethod = host.authMethod ?? (host.privateKeyPath ? 'key' : host.password ? 'password' : 'key');
  if (authMethod === 'key' && !host.privateKeyPath) {
    throw new Error('check_host_readiness_requires_private_key');
  }
  if (authMethod === 'password' && !host.password) {
    throw new Error('check_host_readiness_requires_password');
  }

  const run = (cmd: string) => runSshCommand(host, cmd, opts);

  const result: HostReadinessResult = {
    hostname: host.hostname,
    ready: true,
    backend: 'unknown',
    sudoAccess: false,
    sudoMode: usesSudoPassword(host) ? 'password' : 'nopasswd',
    kernelSupport: false,
    errors: [],
    warnings: []
  };

  // Connectivity check first so SSH failures aren't misreported as missing tools
  const ping = await run('echo segmentra-ok');
  if (ping.exitCode !== 0 || !ping.stdout.includes('segmentra-ok')) {
    result.ready = false;
    const detail = (ping.stderr || ping.stdout).trim() || `exit code ${ping.exitCode}`;
    const hint =
      host.keyPassphrase && /Permission denied/i.test(detail)
        ? ' (the key was rejected or its passphrase is wrong; check the credential\'s key passphrase)'
        : '';
    result.errors.push(`SSH connection failed: ${detail}${hint}`);
    return result;
  }

  const nftCheck = await run('command -v nft 2>/dev/null');
  const hasNft = nftCheck.exitCode === 0 && nftCheck.stdout.trim() !== '';

  const iptablesCheck = await run('command -v iptables 2>/dev/null');
  const hasIptables = iptablesCheck.exitCode === 0 && iptablesCheck.stdout.trim() !== '';

  const detected = await runSshSudo(host, DETECT_FIREWALL_BACKEND, opts);
  if (detected.exitCode !== 0) {
    result.ready = false;
    result.sudoError = detected.sudoError;
    result.errors.push((detected.stderr || detected.stdout).trim() || 'Firewall manager detection failed');
    return result;
  }
  const selected = host.backend && host.backend !== 'auto' ? host.backend : detected.stdout.trim();
  if (isManagedBackend(selected)) {
    result.backend = selected;
    result.sudoAccess = true;
    const p = await checkHostPersistence(host, selected, opts);
    const available = !p.error && persistenceAvailable(p);
    result.persistence = { distro: p.distro, method: p.method, available, status: p.status, warnings: p.warnings, notes: p.notes };
    result.ready = available;
    result.kernelSupport = available;
    if (!available) result.errors.push(p.error || 'Native firewall manager prerequisites or reboot persistence are unavailable');
    result.warnings.push(...p.warnings);
    return result;
  }

  if (!hasNft && !hasIptables) {
    result.ready = false;
    result.errors.push('Neither nftables nor iptables is available');
    return result;
  }

  // Honour the host's configured backend when its tool exists; otherwise prefer nftables.
  const useIptables = host.backend === 'iptables' ? hasIptables : !hasNft;
  if (host.backend === 'iptables' && !hasIptables) {
    result.ready = false;
    result.errors.push('Host is configured for iptables, but iptables is not installed');
  } else if (host.backend === 'nftables' && !hasNft) {
    result.ready = false;
    result.errors.push('Host is configured for nftables, but nft is not installed');
  }
  if (!useIptables) {
    result.backend = 'nftables';
    const nftVersion = await run('nft --version 2>&1');
    if (nftVersion.exitCode === 0) result.nftVersion = nftVersion.stdout.trim();
  } else {
    result.backend = 'iptables';
    const iptablesVersion = await run('iptables --version 2>&1');
    if (iptablesVersion.exitCode === 0) result.iptablesVersion = iptablesVersion.stdout.trim();
  }

  // Check sudo with the configured method. Deployments run every root step as `sudo sh -c`,
  // so test exactly that (and that the shell really runs as root), plus read the ruleset.
  const readCmd = useIptables ? 'iptables-save >/dev/null' : 'nft list ruleset >/dev/null';
  const sudoTest = await runSshSudo(host, `id -u; ${readCmd}`, opts);
  const uid = sudoTest.stdout.trim().split('\n')[0]?.trim();
  if (sudoTest.exitCode === 0 && uid === '0') {
    result.sudoAccess = true;
  } else {
    result.ready = false;
    if (sudoTest.sudoError) {
      result.sudoError = sudoTest.sudoError;
      result.errors.push((sudoTest.stderr.trim().split('\n').pop() ?? '').replace(/^Error:\s*/, ''));
    } else if (uid === '0') {
      const detail = (sudoTest.stderr || sudoTest.stdout).trim().split('\n').pop() ?? '';
      result.sudoAccess = true;
      result.errors.push(`Reading the firewall ruleset as root failed${detail ? `: ${detail}` : ''}`);
    } else {
      const detail = (sudoTest.stderr || sudoTest.stdout).trim().split('\n').pop() || `exit code ${sudoTest.exitCode}`;
      result.errors.push(
        `${usesSudoPassword(host) ? 'sudo with the configured password' : 'Passwordless sudo'} failed: ${detail}`
      );
    }
  }

  if (hasNft) {
    const kernelCheck = await run('lsmod 2>/dev/null | grep -q nf_tables && echo yes || echo no');
    if (kernelCheck.stdout.trim() === 'yes') {
      result.kernelSupport = true;
    } else {
      result.warnings.push('nf_tables kernel module not loaded (may still work)');
    }
  }

  // Whenever the iptables backend would be used (also when nft is installed next to it and the host is set to iptables).
  if (useIptables) {
    const restoreCheck = await run('command -v iptables-restore 2>/dev/null');
    if (restoreCheck.exitCode !== 0) {
      result.ready = false;
      result.errors.push('iptables-restore is not available');
    }
    // A kernel without IPv6 (ipv6.disable=1) is handled like a host without IPv6, whether or not ip6tables is installed:
    // its tables cannot be loaded there, so deployments leave ip6tables alone (KERNEL_HAS_IPV6_SH).
    const kernel6 = await run(`if ${KERNEL_HAS_IPV6_SH}; then echo yes; else echo no; fi`);
    const kernelV6Off = kernel6.exitCode === 0 && kernel6.stdout.trim() === 'no';
    const restore6Check = await run('PATH="$PATH:/usr/sbin:/sbin"; command -v ip6tables-restore 2>/dev/null');
    if (kernelV6Off) {
      result.warnings.push(`${IPV6_KERNEL_OFF_MSG} (only the IPv4 rules are deployed)`);
    } else if (restore6Check.exitCode !== 0) {
      // Deployments fail on such a host when it has IPv6 (IPv6 would stay unfiltered); see iptablesApplyScript.
      const v6 = await run(`if ${HOST_HAS_IPV6_SH}; then echo yes; else echo no; fi`);
      if (v6.exitCode === 0 && v6.stdout.trim() === 'no') {
        result.warnings.push('ip6tables-restore is not available; IPv6 rules will not be applied (the host has no IPv6 address)');
      } else {
        result.ready = false;
        result.errors.push(`${IP6TABLES_RESTORE_MISSING_MSG} (install ip6tables / iptables with IPv6 support, or disable IPv6 on the host)`);
      }
    }
  }

  // Lockout protection uses systemd-run or nohup to schedule an automatic revert
  const schedCheck = await run('command -v systemd-run >/dev/null 2>&1 || command -v nohup >/dev/null 2>&1');
  if (schedCheck.exitCode !== 0) {
    result.warnings.push('Neither systemd-run nor nohup found; automatic revert (lockout protection) may not work');
  }

  // The SSH Direct executor opens a new connection per step (about a dozen per deployment). `ufw limit` on the SSH
  // port drops connections above 6 in 30 seconds, which fails a deployment midway or makes a correct policy look like a
  // lockout. Warning only.
  if (result.sudoAccess) {
    const ufwLimit = await runSshSudo(host, `ufw status 2>/dev/null | grep -Ei '^(([0-9]+)(/tcp)?|OpenSSH|ssh)[[:space:]].*LIMIT' | head -n 5`, opts);
    const sshPorts = new Set([String(host.port ?? 22), '22']);
    const limited = ufwLimit.exitCode === 0 && ufwLimit.stdout.split('\n').some((line) => {
      const first = line.trim().split(/\s+/)[0] ?? '';
      return /^(OpenSSH|ssh)$/i.test(first) || sshPorts.has(first.replace(/\/tcp$/i, ''));
    });
    if (limited) {
      result.warnings.push('UFW rate-limits SSH on this host (ufw limit); the SSH Direct executor opens about a dozen connections per deployment, so allow Segmentra\'s address above the limit rule or deployments can fail');
    }
  }

  // The Ansible executor runs Python modules on the host (SSH Direct needs no Python).
  const pyCheck = await run(
    'command -v python3 >/dev/null 2>&1 || command -v python >/dev/null 2>&1 || [ -x /usr/libexec/platform-python ]'
  );
  if (pyCheck.exitCode !== 0) {
    result.warnings.push('Python is not installed; deployments with the Ansible executor will fail on this host (the SSH Direct executor does not need Python)');
  }

  // Reboot persistence with the distribution's own service (read-only check, nothing is changed).
  if (result.sudoAccess) {
    const p = await checkHostPersistence(host, useIptables ? 'iptables' : 'nftables', opts);
    const available = persistenceAvailable(p);
    result.persistence = {
      distro: p.distro,
      method: available ? p.method ?? (useIptables ? null : 'nftables.service') : null,
      available,
      status: p.status,
      warnings: p.error ? [...p.warnings, `check_failed: ${p.error}`] : p.warnings,
      notes: p.notes
    };
    if (!available) {
      const why = p.warnings.filter((w) => !w.startsWith('service_disabled')).map((w) => w.replace(/^[a-z_]+: /, ''));
      result.warnings.push(
        `Rules will not survive a reboot on this host${why.length ? `: ${why.join('; ')}` : p.error ? ` (persistence check failed: ${p.error})` : ''}`
      );
    }
  }

  return result;
}

/** Thrown by resolveAutoBackend when the backend of an `auto` host cannot be determined. */
export class BackendDetectionError extends Error {
  readonly code = 'backend_detection_failed';
  constructor(message: string, readonly readiness?: HostReadinessResult) {
    super(message);
    this.name = 'BackendDetectionError';
  }
}

/**
 * Concrete firewall backend of a host, resolving `auto` (or no backend) the way deployments do: through
 * checkHostReadiness (an active firewalld / UFW first, then nft, then iptables-restore; the host must be ready).
 * A configured backend is returned as is, without connecting. Throws BackendDetectionError (code
 * 'backend_detection_failed') with the readiness errors when it cannot be determined. Persisting the detected
 * backend on the host row is the caller's job.
 */
export async function resolveAutoBackend(target: SshHostInfo, opts: SshConnectionOptions = {}): Promise<FirewallBackend> {
  if (target.backend && target.backend !== 'auto') return target.backend;
  const readiness = await checkHostReadiness({ ...target, backend: 'auto' }, opts);
  if (!readiness.ready || readiness.backend === 'unknown') {
    throw new BackendDetectionError(
      `Could not determine the firewall backend of ${target.hostname}: ${readiness.errors.join('; ') || 'no supported firewall backend detected'}`,
      readiness
    );
  }
  return readiness.backend;
}
