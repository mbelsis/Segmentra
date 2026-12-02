import { spawn } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { resolveKnownHosts, writePrivateFileSync } from './ssh-options.js';

export const DEFAULT_ANSIBLE_TIMEOUT_MS = 30 * 60 * 1000;

/** A passphrase-protected private key to load into the run's ssh-agent. */
export interface AnsibleAgentKey {
  /** Path of the (still encrypted) key file inside the runner container. */
  keyPath: string;
  /** Passphrase (handed to the runner only through the environment, never argv or disk). */
  passphrase: string;
}

const SAFE_RUNNER_PATH = /^\/[A-Za-z0-9_./-]+$/;

/**
 * Shell wrapper (run inside the runner, under `ssh-agent`) that loads the passphrase-protected
 * keys into the agent and then runs "$@" (ansible-playbook ...). Each passphrase comes from an
 * environment variable SEGMENTRA_KP_<n> (forwarded with `docker exec -e NAME`, value taken from
 * the docker client's environment) and is piped to ssh-add with the shell builtin printf, so it
 * never appears in argv or on disk. The agent (and the decrypted keys) exits with the playbook.
 */
export function ansibleAgentWrapper(keys: Array<{ keyPath: string }>): string {
  const lines = ['set -u'];
  keys.forEach((k, i) => {
    if (!SAFE_RUNNER_PATH.test(k.keyPath) || k.keyPath.split('/').includes('..')) throw new Error(`Unsafe runner key path: ${k.keyPath}`);
    lines.push(
      `printf '%s\\n' "$SEGMENTRA_KP_${i}" | ssh-add -q '${k.keyPath}' >/dev/null 2>&1 || { echo "segmentra: could not load SSH key ${k.keyPath} into ssh-agent (wrong key passphrase?)" >&2; exit 1; }`,
      `unset SEGMENTRA_KP_${i}`
    );
  });
  lines.push('"$@"');
  return lines.join('\n');
}

/** File name of the run's known_hosts copy inside the bundle directory. */
export const ANSIBLE_KNOWN_HOSTS_FILE = 'known_hosts';

/**
 * ANSIBLE_SSH_ARGS of a run that uses the API's pinned host keys: the runner image's defaults
 * (infra/ansible-runner/Dockerfile) with UserKnownHostsFile pointing at the bundle's copy. accept-new: a host the API
 * has never contacted is accepted on first use and written back to the API's known_hosts after the run (see
 * runAnsiblePlaybook), a CHANGED key fails the connection.
 */
export function ansibleSshArgs(runnerKnownHostsPath: string): string {
  if (!SAFE_RUNNER_PATH.test(runnerKnownHostsPath) || runnerKnownHostsPath.split('/').includes('..')) {
    throw new Error(`Unsafe runner known_hosts path: ${runnerKnownHostsPath}`);
  }
  return [
    '-C -o ControlMaster=auto -o ControlPersist=60s -o ServerAliveInterval=15 -o ServerAliveCountMax=4',
    `-o StrictHostKeyChecking=accept-new -o UserKnownHostsFile=${runnerKnownHostsPath}`
  ].join(' ');
}

function knownHostLines(text: string): string[] {
  return text.split('\n').map((l) => l.trim()).filter((l) => l !== '' && !l.startsWith('#'));
}

/**
 * Copy the API's known_hosts (SEGMENTRA_KNOWN_HOSTS, else ~/.ssh/known_hosts - the file the SSH executor uses) into
 * `<bundleDir>/known_hosts` (0600) so the playbook verifies hosts against the same pinned keys. Returns the copy's
 * path and the lines it started with (for writeBackKnownHosts).
 */
export function prepareAnsibleKnownHosts(bundleDir: string, apiKnownHostsPath?: string): { file: string; source: string; initial: Set<string> } {
  const source = resolveKnownHosts(apiKnownHostsPath).path;
  let content = '';
  try { content = fs.readFileSync(source, 'utf8'); } catch { /* no keys pinned yet */ }
  const file = path.join(bundleDir, ANSIBLE_KNOWN_HOSTS_FILE);
  writePrivateFileSync(file, content && !content.endsWith('\n') ? `${content}\n` : content);
  return { file, source, initial: new Set(knownHostLines(content)) };
}

/**
 * After the run: append the host keys the runner accepted for the first time (lines of the bundle copy that were not
 * in it before) to the API's known_hosts, so a host first contacted through Ansible is pinned for the SSH executor
 * too, then remove the copy. Lines already in the API's file (also ones the SSH executor added meanwhile) are not
 * duplicated. Returns the number of lines added.
 */
export function writeBackKnownHosts(prep: { file: string; source: string; initial: Set<string> }): number {
  let added = 0;
  try {
    let after = '';
    try { after = fs.readFileSync(prep.file, 'utf8'); } catch { return 0; }
    let current = '';
    try { current = fs.readFileSync(prep.source, 'utf8'); } catch { /* created below */ }
    const have = new Set(knownHostLines(current));
    const fresh = [...new Set(knownHostLines(after))].filter((l) => !prep.initial.has(l) && !have.has(l));
    if (fresh.length > 0) {
      const exists = fs.existsSync(prep.source);
      if (!exists) fs.mkdirSync(path.dirname(prep.source), { recursive: true, mode: 0o700 });
      const prefix = current && !current.endsWith('\n') ? '\n' : '';
      fs.appendFileSync(prep.source, `${prefix}${fresh.join('\n')}\n`, { encoding: 'utf8', mode: 0o600 });
      if (!exists) fs.chmodSync(prep.source, 0o600);
      added = fresh.length;
    }
  } finally {
    try { fs.rmSync(prep.file, { force: true }); } catch { /* best effort */ }
  }
  return added;
}

export interface AnsibleHostOutcome {
  ok: boolean;
  /** Last "fatal: [host]: ... msg" (or unreachable) text for the host, if any. */
  error?: string;
}

/**
 * Per-host outcome of an ansible-playbook run, from its stdout. The play runs with
 * any_errors_fatal=false, so one failing host must not mark the others failed: a host is ok
 * when its PLAY RECAP line shows failed=0 and unreachable=0. Hosts without a recap line are
 * absent from the map (the caller then falls back to the overall exit code).
 */
export function parseAnsibleRecap(stdout: string): Map<string, AnsibleHostOutcome> {
  const out = new Map<string, AnsibleHostOutcome>();
  const recapIdx = stdout.lastIndexOf('PLAY RECAP');
  if (recapIdx < 0) return out;
  const errors = new Map<string, string>();
  const errRe = /^(?:fatal|failed): \[([^\]]+)\]: (UNREACHABLE! |FAILED! )?=> (.*)$/gm;
  let m: RegExpExecArray | null;
  while ((m = errRe.exec(stdout.slice(0, recapIdx))) !== null) {
    let msg = m[3];
    try { const j = JSON.parse(msg); msg = String(j.msg ?? j.stderr ?? msg); } catch { /* keep raw */ }
    errors.set(m[1], `${m[2] ? m[2].trim().replace(/!$/, '') + ': ' : ''}${msg}`.trim());
  }
  const lineRe = /^(\S+)\s+:\s+ok=\d+\s+changed=\d+\s+unreachable=(\d+)\s+failed=(\d+)/gm;
  const recap = stdout.slice(recapIdx);
  while ((m = lineRe.exec(recap)) !== null) {
    const ok = Number(m[2]) === 0 && Number(m[3]) === 0;
    out.set(m[1], ok ? { ok } : { ok, error: errors.get(m[1]) });
  }
  return out;
}

/** API-side bundle directory of a runner inventory path /bundles/<deployment>/inventory.ini (undefined otherwise). */
export function defaultLocalBundleDir(inventoryPath: string): string | undefined {
  const m = /^\/bundles\/([A-Za-z0-9_-]+)\/[^/]+$/.exec(inventoryPath);
  if (!m) return undefined;
  return path.join(process.env.BUNDLES_DIR || './data/bundles', m[1]);
}

export async function runAnsiblePlaybook(params: {
  runnerContainer: string;
  inventoryPath: string; // path inside runner container
  playbookPath: string; // path inside runner container
  extraEnv?: Record<string, string>;
  /**
   * Passphrase-protected keys: the playbook then runs under `ssh-agent` inside the runner
   * with these keys loaded (see ansibleAgentWrapper). Keys without a passphrase need nothing.
   */
  agentKeys?: AnsibleAgentKey[];
  stdoutPath?: string; // host filesystem path
  stderrPath?: string; // host filesystem path
  /** Overall timeout in ms (default 30 minutes). The playbook is killed when exceeded. */
  timeoutMs?: number;
  /**
   * API-side path of the run's bundle directory (the directory the runner sees as dirname(inventoryPath)). The API's
   * known_hosts is copied there and the playbook verifies host keys against it (see prepareAnsibleKnownHosts); keys
   * accepted on first use are written back after the run. Default: $BUNDLES_DIR (else ./data/bundles) + the
   * deployment directory name of inventoryPath, when that directory exists. Without a bundle directory the runner
   * keeps using its own known_hosts (/runner/ssh/known_hosts).
   */
  bundleDir?: string;
  /** API known_hosts to pin against (default: SEGMENTRA_KNOWN_HOSTS, else ~/.ssh/known_hosts, as the SSH executor). */
  knownHostsPath?: string;
}): Promise<{ exitCode: number; command: string; timedOut?: boolean; error?: string; knownHostsAdded?: number; knownHostsWarning?: string }> {
  const timeoutMs = params.timeoutMs && params.timeoutMs > 0 ? params.timeoutMs : DEFAULT_ANSIBLE_TIMEOUT_MS;
  const timeoutSec = Math.ceil(timeoutMs / 1000);
  const ansibleArgs = ['ansible-playbook', '-i', params.inventoryPath, params.playbookPath];
  const agentKeys = params.agentKeys ?? [];
  const secretEnv: Record<string, string> = {};
  const envFlags: string[] = [];
  // Host keys: the same pinned keys as the SSH executor (one known_hosts for both executors).
  let khPrep: ReturnType<typeof prepareAnsibleKnownHosts> | undefined;
  let knownHostsWarning: string | undefined;
  const runnerBundleDir = path.posix.dirname(params.inventoryPath);
  const localBundleDir = params.bundleDir ?? defaultLocalBundleDir(params.inventoryPath);
  if (localBundleDir && fs.existsSync(localBundleDir)) {
    try {
      khPrep = prepareAnsibleKnownHosts(localBundleDir, params.knownHostsPath);
      secretEnv.ANSIBLE_SSH_ARGS = ansibleSshArgs(path.posix.join(runnerBundleDir, ANSIBLE_KNOWN_HOSTS_FILE));
      envFlags.push('-e', 'ANSIBLE_SSH_ARGS'); // value from the docker client's environment
    } catch (e: any) {
      khPrep = undefined;
      knownHostsWarning = `could not hand the pinned host keys to the Ansible runner (${e?.message ?? e}); the runner's own known_hosts was used`;
    }
  } else {
    knownHostsWarning = 'bundle directory not found; the Ansible runner used its own known_hosts';
  }
  let runArgs = ansibleArgs;
  if (agentKeys.length > 0) {
    agentKeys.forEach((k, i) => {
      secretEnv[`SEGMENTRA_KP_${i}`] = k.passphrase;
      envFlags.push('-e', `SEGMENTRA_KP_${i}`); // name only: docker reads the value from its own env
    });
    // Keys expire from the agent shortly after the run's timeout even if something is left behind.
    runArgs = ['ssh-agent', '-t', String(timeoutSec + 120), 'sh', '-c', ansibleAgentWrapper(agentKeys), 'segmentra-ansible', ...ansibleArgs];
  }
  // `timeout` runs inside the container so the playbook itself is killed, not just the docker client.
  const args = ['exec', ...envFlags, params.runnerContainer, 'timeout', '--kill-after=30', String(timeoutSec), ...runArgs];

  const command = `docker ${['exec', params.runnerContainer, ...ansibleArgs]
    .map((a) => (a.includes(' ') ? JSON.stringify(a) : a))
    .join(' ')}`;

  return await new Promise((resolve) => {
    let settled = false;
    let timedOut = false;
    let killTimer: NodeJS.Timeout | undefined;
    const finish = (r: { exitCode: number; command: string; timedOut?: boolean; error?: string }) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (killTimer) clearTimeout(killTimer);
      let knownHostsAdded: number | undefined;
      if (khPrep) {
        try { knownHostsAdded = writeBackKnownHosts(khPrep); } catch (e: any) {
          knownHostsWarning = `could not write newly accepted host keys back to ${khPrep.source}: ${e?.message ?? e}`;
        }
      }
      resolve({ ...r, ...(knownHostsAdded !== undefined ? { knownHostsAdded } : {}), ...(knownHostsWarning ? { knownHostsWarning } : {}) });
    };

    const child = spawn('docker', args, {
      env: { ...process.env, ...(params.extraEnv ?? {}), ...secretEnv },
      stdio: ['ignore', 'pipe', 'pipe']
    });

    // Local backstop in case the in-container timeout doesn't fire (docker hang etc.)
    const timer = setTimeout(() => {
      timedOut = true;
      child.kill('SIGTERM');
      killTimer = setTimeout(() => child.kill('SIGKILL'), 10_000);
    }, timeoutMs + 60_000);

    const onStreamError = () => { /* ignore log stream errors; exit code still reported */ };
    if (params.stdoutPath) {
      const ws = fs.createWriteStream(params.stdoutPath);
      ws.on('error', onStreamError);
      child.stdout.pipe(ws);
    } else {
      child.stdout.resume();
    }
    if (params.stderrPath) {
      const ws = fs.createWriteStream(params.stderrPath);
      ws.on('error', onStreamError);
      child.stderr.pipe(ws);
    } else {
      child.stderr.resume();
    }

    child.on('error', (err) => finish({ exitCode: 1, command, error: err.message }));
    child.on('close', (code) => {
      // coreutils timeout exits 124 when the time limit is hit
      const inContainerTimeout = code === 124;
      if (timedOut || inContainerTimeout) {
        finish({ exitCode: code && code !== 0 ? code : 124, command, timedOut: true, error: `ansible-playbook timed out after ${timeoutMs}ms` });
      } else {
        finish({ exitCode: code ?? 1, command });
      }
    });
  });
}
