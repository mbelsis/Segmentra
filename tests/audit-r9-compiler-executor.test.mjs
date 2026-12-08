// Regression tests for the round-9 review findings in the compiler, the executor's host scripts and the Ansible
// playbooks:
//   1. the management SSH baseline names the port sshd listens on (host.sshListenPort), not the forwarded port
//      Segmentra dials, in every backend
//   2. firewalld accepts inbound MLD in segmentra-in (link-local source, multicast destination; no icmp-type names)
//   3. firewalld without the established accept on its output path (0.9.0 - 0.9.4): an OUT/BOTH DENY policy is refused
//      before anything changes, and readiness warns
//   4. iptables hosts whose kernel has no IPv6 (ipv6.disable=1) but ip6tables installed: ip6tables is left alone,
//      IPv4 is applied, a warning says so (SSH executor, playbook, readiness)
//   5. the nohup revert status only reports pending/running while the PID still runs the marker's revert script
//   6. Ansible native-manager backups are pruned with the SSH executor's retention
// Build first (npm run build -w @segmentra/compiler && npm run build -w @segmentra/executor), then:
//   node --test tests/audit-r9-compiler-executor.test.mjs
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { spawn, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { CompileError, compileHostPolicy } from '../packages/compiler/dist/index.js';
import {
  HOST_HAS_IPV6_SH,
  HOST_IPTABLES_SCRIPT,
  IPV6_KERNEL_OFF_MSG,
  KERNEL_HAS_IPV6_SH,
  SEGMENTRA_IPTABLES_SH,
  SEGMENTRA_MANAGER_PY,
  SEGMENTRA_NFT_SH,
  backupRetentionSnippet,
  iptablesApplyScript,
  persistSnippet,
  revertCancelScript,
  revertStatusScript,
  scopedBackupSnippet,
  scopedRestoreSnippet
} from '../packages/executor/dist/index.js';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const read = (p) => fs.readFileSync(path.join(root, p), 'utf8');
const posix = process.platform !== 'win32';
const hasPython = spawnSync('python3', ['-c', 'pass']).status === 0;
const tmp = () => fs.mkdtempSync(path.join(os.tmpdir(), 'seg-r9-'));
const pb = read('infra/ansible-runner/playbooks/apply-firewall.yml');

function input(backend, host = {}, rules = []) {
  return {
    host: { id: 'h', hostname: 'h1', mgmtIp: '192.0.2.10', sshPort: 22, firewallBackend: backend, interfaces: [], ...host },
    policyInterfaceScope: { type: 'ALL_INTERFACES' },
    baseline: { mgmtSshCidrs: ['192.0.2.0/24', '2001:db8::/64'] },
    sets: {},
    rules
  };
}
const rule = (direction, action, extra = {}) => ({ orderIndex: 1, direction, action, protocol: 'tcp', ports: '443',
  sourceType: 'CIDR', sourceValue: '198.51.100.0/24', remote: { kind: 'CIDR' }, usePolicyInterfaceScope: true,
  logMode: 'NONE', comment: 'r', ...extra });
/** Every text a backend's output consists of (both families). */
function bodies(backend, out) {
  if (backend === 'ufw') { const j = JSON.parse(out.text); return [j.ipv4, j.ipv6]; }
  if (backend === 'firewalld') return Object.values(JSON.parse(out.text).policies);
  return [out.text, out.ip6tablesRules ?? ''];
}

// ------------------------------------------------------------------------------ 1. sshListenPort
test('1: the management baseline uses sshListenPort when set, sshPort otherwise (all backends)', () => {
  const mgmtPorts = (backend, host) => {
    const text = bodies(backend, compileHostPolicy(input(backend, host))).join('\n');
    const re = backend === 'nftables' ? /saddr \S+ tcp dport (\d+)/g
      : backend === 'firewalld' ? /<source address="(?:192\.0\.2\.0\/24|2001:db8::\/64)"\/><port port="(\d+)" protocol="tcp"\/>/g
      : /-p tcp -s \S+ --dport (\d+)/g;
    return [...new Set([...text.matchAll(re)].map((m) => m[1]))];
  };
  for (const backend of ['nftables', 'iptables', 'ufw', 'firewalld']) {
    // Segmentra dials gateway:2222 (port forward), sshd on the host listens on 22.
    assert.deepEqual(mgmtPorts(backend, { sshPort: 2222, sshListenPort: 22 }), ['22'], backend);
    // Unset / null: unchanged behaviour.
    assert.deepEqual(mgmtPorts(backend, { sshPort: 2222 }), ['2222'], backend);
    assert.deepEqual(mgmtPorts(backend, { sshPort: 2222, sshListenPort: null }), ['2222'], backend);
    assert.deepEqual(mgmtPorts(backend, { sshPort: null, sshListenPort: null }), ['22'], backend);
    assert.deepEqual(mgmtPorts(backend, { sshPort: null, sshListenPort: 2200 }), ['2200'], backend);
    for (const bad of [0, 65536, 22.5, '22; drop']) {
      assert.throws(() => compileHostPolicy(input(backend, { sshListenPort: bad })), (e) => e instanceof CompileError && /Invalid SSH listen port/.test(e.message), `${backend} ${bad}`);
    }
  }
  // The fallback rule (no management CIDR) follows the same port.
  const fb = input('iptables', { sshPort: 2222, sshListenPort: 22 });
  fb.baseline = { mgmtSshCidrs: [] };
  const t = compileHostPolicy(fb).text;
  assert.match(t, /-p tcp --dport 22 .*mgmt_ssh_fallback/);
  assert.doesNotMatch(t, /--dport 2222/);
});

// ------------------------------------------------------------------------------ 2. firewalld MLD
test('2: firewalld accepts inbound MLD ahead of the policy rules, without icmp-type names', () => {
  const out = JSON.parse(compileHostPolicy(input('firewalld', {}, [rule('IN', 'DENY', { protocol: 'icmp', ports: null, sourceValue: '2001:db8:1::/64' })])).text);
  const inn = out.policies['segmentra-in'];
  const mld = '<source address="fe80::/10"/><destination address="ff00::/8"/><protocol value="ipv6-icmp"/><accept/></rule>';
  assert.ok(inn.includes(mld), inn);
  // Evaluated before the user's rules (lower priority number), and the DROP target still stands behind it.
  const rulesIn = inn.split('<rule ').slice(1);
  const prio = (needle) => Number(/priority="(-?\d+)"/.exec(rulesIn.find((r) => r.includes(needle)))[1]);
  assert.ok(prio(mld) < prio('<protocol value="ipv6-icmp"/><drop/>'));
  assert.match(inn, /<policy target="DROP"/);
  // Older firewalld has no MLD icmp-type names; an unknown name fails --check-config.
  assert.doesNotMatch(inn, /icmp-type/);
  // The other backends accept the MLD types by number, as before.
  assert.match(compileHostPolicy(input('nftables')).text, /icmpv6 type \{[^}]*mld-listener-query|icmpv6 type \{[^}]*130/);
});

// ------------------------------------------------------------------------------ 3. firewalld output path
const pyPrelude = `${SEGMENTRA_MANAGER_PY.split('def main():')[0]}\nimport json as _j, sys as _s\n`;
/** Run helper code with a fake `nft` first in PATH: it prints `chain` for "list chain inet firewalld filter_OUTPUT" (exit 1 when null). */
function pyWithNft(chain, body, ...args) {
  const dir = tmp();
  fs.writeFileSync(path.join(dir, 'nft'), chain === null ? '#!/bin/sh\nexit 1\n' : `#!/bin/sh\ncat <<'EOF'\n${chain}\nEOF\n`, { mode: 0o755 });
  return spawnSync('python3', ['-c', pyPrelude + body, dir, ...args], { encoding: 'utf8', env: { ...process.env, PATH: `${dir}:${process.env.PATH}` } });
}
const OUT_093 = 'table inet firewalld {\n\tchain filter_OUTPUT {\n\t\ttype filter hook output priority filter + 10; policy accept;\n\t\toifname "lo" accept\n\t\tjump filter_OUTPUT_POLICIES_pre\n\t\tjump filter_OUTPUT_POLICIES_post\n\t}\n}';
const OUT_095 = OUT_093.replace('\t\toifname "lo" accept', '\t\tct state { established, related } accept\n\t\toifname "lo" accept');
const OUT_NEW = OUT_093.replace('\t\toifname "lo" accept', '\t\tct state established,related accept\n\t\toifname "lo" accept');

test('3: firewalld without the established accept on output refuses OUT/BOTH DENY before changing anything', { skip: hasPython && posix ? false : 'python3 not available' }, () => {
  const est = (chain) => pyWithNft(chain, 'print(output_accepts_established())').stdout.trim();
  assert.equal(est(OUT_093), 'False');
  assert.equal(est(OUT_095), 'True');
  assert.equal(est(OUT_NEW), 'True');
  assert.equal(est(null), 'None'); // unreadable chain: unknown, never a refusal
  // A drop of new connections only is not the accept we need.
  assert.equal(est(OUT_093.replace('oifname "lo" accept', 'ct state established counter drop')), 'False');

  const compiled = (rules) => compileHostPolicy(input('firewalld', {}, rules)).text;
  const drop = (text) => pyWithNft(OUT_093, 'print(has_output_drop(_j.loads(_s.argv[2])["policies"]))', text).stdout.trim();
  assert.equal(drop(compiled([rule('OUT', 'DENY')])), 'True');
  assert.equal(drop(compiled([rule('BOTH', 'DENY')])), 'True');
  assert.equal(drop(compiled([rule('IN', 'DENY')])), 'False');
  assert.equal(drop(compiled([rule('OUT', 'ALLOW')])), 'False');
  assert.equal(drop(compiled([])), 'False');

  // apply_policy: refused before a policy file is written or firewalld is reloaded.
  const apply = (chain, text) => pyWithNft(chain, `
POLICY_DIR = Path(_s.argv[1]) / 'policies'
calls = []
def fw(*a, **k):
    calls.append(a)
    return ''
try:
    apply_policy('firewalld', _j.loads(_s.argv[2]))
    print('applied')
except Exception as e:
    print('refused: ' + str(e))
print(_j.dumps([calls, sorted(p.name for p in POLICY_DIR.glob('*'))] if POLICY_DIR.exists() else [calls, []]))`, text);
  let r = apply(OUT_093, compiled([rule('OUT', 'DENY')]));
  let [verdict, state] = r.stdout.trim().split('\n');
  assert.match(verdict, /^refused: Policy refused, nothing was changed: this firewalld release \(older than 0\.9\.5\) does not accept the replies of established connections on the output path/, r.stdout + r.stderr);
  assert.match(verdict, /Upgrade firewalld to 0\.9\.5 or later, or remove the OUT\/BOTH DENY rules/);
  assert.deepEqual(JSON.parse(state), [[], []]);
  // With the accept in place (or without an outgoing DENY) the same policy goes on to the files and --check-config.
  for (const [chain, rules] of [[OUT_095, [rule('OUT', 'DENY')]], [OUT_093, [rule('IN', 'DENY'), rule('OUT', 'ALLOW', { orderIndex: 2 })]]]) {
    r = apply(chain, compiled(rules));
    [verdict, state] = r.stdout.trim().split('\n');
    const [calls, files] = JSON.parse(state);
    assert.deepEqual(files, ['segmentra-in.xml', 'segmentra-out.xml'], r.stdout + r.stderr);
    assert.deepEqual(calls.slice(0, 2), [['--check-config'], ['--reload']]);
  }
  // Readiness (mode check) reports it as a warning with its own code; apply/persist output does not repeat it.
  assert.match(SEGMENTRA_MANAGER_PY, /if mode == 'check' and backend == 'firewalld' and output_accepts_established\(\) is False:\n\s+print\('SEGMENTRA_PERSIST_WARN firewalld_output_no_established OUT\/BOTH DENY rules cannot be deployed to this host: '/);
});

// ------------------------------------------------------------------------------ 4. kernel without IPv6
test('4: a kernel without IPv6 is treated like a host without IPv6, also when ip6tables is installed', { skip: !posix }, () => {
  assert.equal(KERNEL_HAS_IPV6_SH, '[ -e /proc/net/if_inet6 ]');
  // Run the real apply script against a stub host script, a fake ip6tables-restore and a chosen /proc file.
  const run = ({ kernel, restore }) => {
    const dir = tmp();
    const bin = path.join(dir, 'bin');
    fs.mkdirSync(bin);
    const log = path.join(dir, 'calls');
    const stub = path.join(dir, 'segmentra-iptables.sh');
    fs.writeFileSync(stub, `echo "$@" >> ${log}\n`);
    for (const f of ['policy', 'policy6']) fs.writeFileSync(path.join(dir, f), '');
    if (restore) fs.writeFileSync(path.join(bin, 'ip6tables-restore'), '#!/bin/sh\nexit 0\n', { mode: 0o755 });
    const proc = path.join(dir, 'if_inet6');
    if (kernel !== null) fs.writeFileSync(proc, kernel);
    const script = iptablesApplyScript()
      .replaceAll(HOST_IPTABLES_SCRIPT, stub)
      .replaceAll('/etc/segmentra.policy6', path.join(dir, 'policy6'))
      .replaceAll('-e /proc/net/if_inet6', `-e ${proc}`)
      .replaceAll("}' /proc/net/if_inet6", `}' ${proc}`)
      .replace('PATH="$PATH:/usr/sbin:/sbin"; export PATH', '');
    assert.ok(script.includes(stub) && script.includes(proc));
    // Only /bin and the fake bin: a real ip6tables-restore of the test machine must not be found.
    const r = spawnSync('/bin/sh', ['-c', script], { encoding: 'utf8', env: { PATH: `${bin}:/usr/bin:/bin` } });
    const calls = fs.existsSync(log) ? fs.readFileSync(log, 'utf8').trim().split('\n').map((l) => l.split(' ').slice(0, 2).join(' ')) : [];
    return { status: r.status, stderr: r.stderr, calls };
  };
  const ETH = 'fe800000000000000000000000000001 02 40 20 80     eth0\n';
  // ipv6.disable=1: no /proc/net/if_inet6. IPv4 applied, ip6tables never called, with or without the binary.
  for (const restore of [true, false]) {
    const r = run({ kernel: null, restore });
    assert.equal(r.status, 0, r.stderr);
    assert.deepEqual(r.calls, ['apply iptables']);
    assert.ok(r.stderr.includes(`warning: ${IPV6_KERNEL_OFF_MSG}`), r.stderr);
  }
  // Unchanged: IPv6 present.
  let r = run({ kernel: ETH, restore: true });
  assert.deepEqual([r.status, r.calls], [0, ['apply iptables', 'apply ip6tables']]);
  r = run({ kernel: ETH, restore: false });
  assert.equal(r.status, 6);
  assert.match(r.stderr, /ip6tables-restore not found: IPv6 would stay unfiltered/);
  // Unchanged: IPv6 stack present but no address (sysctl disable_ipv6=1 keeps the file): ip6tables works and is used.
  r = run({ kernel: '', restore: true });
  assert.deepEqual([r.status, r.calls], [0, ['apply iptables', 'apply ip6tables']]);
  r = run({ kernel: '', restore: false });
  assert.equal(r.status, 0);
  assert.match(r.stderr, /the host has no IPv6 address, IPv6 rules not applied/);

  // Every other root path that calls ip6tables checks the kernel first (ip6tables-save fails there and the backup
  // would fail the whole deployment).
  const guard = `${KERNEL_HAS_IPV6_SH} && command -v ip6tables-save >/dev/null 2>&1`;
  assert.ok(scopedBackupSnippet('iptables', '/b/iptables.x', '/b/ip6tables.x', 'installed').includes(`if ${guard}; then`));
  for (const src of ['installed', 'inline']) assert.ok(persistSnippet('iptables', 'persist', src).includes(`if ${guard}; then`), src);
  assert.ok(scopedRestoreSnippet('iptables', '/b/iptables.x', '/b/ip6tables.x', 'installed').includes(`[ -s '/b/ip6tables.x' ] && ${KERNEL_HAS_IPV6_SH} && command -v ip6tables-restore`));
  assert.ok(read('packages/executor/src/remove-policy.ts').includes('`  if ${KERNEL_HAS_IPV6_SH} && command -v ip6tables-save >/dev/null 2>&1 && command -v ip6tables-restore >/dev/null 2>&1; then`'));
  assert.ok(read('packages/executor/src/audit-ssh.ts').includes('`if ! ${KERNEL_HAS_IPV6_SH}; then echo ${shq(`warning: ${IPV6_KERNEL_OFF_MSG}`)} >&2; elif command -v ip6tables-restore'));

  // SSH executor step 2a and readiness name the state.
  const ssh = read('packages/executor/src/run-ssh.ts');
  assert.ok(ssh.includes('if ! ${KERNEL_HAS_IPV6_SH}; then echo kernel-off; elif command -v ip6tables-restore >/dev/null 2>&1; then echo present; elif ${HOST_HAS_IPV6_SH}; then echo missing; else echo no-ipv6; fi'));
  assert.ok(ssh.includes("if (v6State === 'kernel-off') stdout += `Warning: ${IPV6_KERNEL_OFF_MSG}\\n`;"));
  const ready = read('packages/executor/src/check-host-readiness.ts');
  assert.match(ready, /if \(kernelV6Off\) \{\n\s+result\.warnings\.push\(`\$\{IPV6_KERNEL_OFF_MSG\} \(only the IPv4 rules are deployed\)`\);\n\s+\} else if \(restore6Check\.exitCode !== 0\) \{/);

  // The playbook: same conditions in the prepare play, the apply play and the unattended revert.
  const plays = pb.split(/^- name: /m);
  assert.ok(plays[1].includes('shell: "PATH=\\"$PATH:/usr/sbin:/sbin\\"; [ -e /proc/net/if_inet6 ] && command -v ip6tables-save >/dev/null 2>&1 && command -v ip6tables-restore >/dev/null 2>&1 && echo yes || echo no"'));
  for (const [play, first] of [[plays[1], 'present'], [plays[2], 'yes']]) {
    assert.ok(play.includes(`if ! [ -e /proc/net/if_inet6 ]; then echo kernel-off\n`), first);
    assert.match(play, new RegExp(`if ! \\[ -e /proc/net/if_inet6 \\]; then echo kernel-off\\n\\s+elif command -v ip6tables-restore >/dev/null 2>&1; then echo ${first}\\n\\s+elif ${HOST_HAS_IPV6_SH.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}; then echo missing\\n\\s+else echo no-ipv6; fi`));
  }
  assert.match(plays[2], /- name: Warn when the kernel has no IPv6\n\s+when: ip6_will_apply and ip6_detect\.stdout == 'kernel-off'\n\s+debug:\n\s+msg: "warning: (.*)"/);
  assert.equal(/Warn when the kernel has no IPv6\n.*\n.*\n\s+msg: "warning: (.*)"/.exec(plays[2])[1], IPV6_KERNEL_OFF_MSG);
  assert.ok(plays[1].includes("] && [ -e /proc/net/if_inet6 ] && command -v ip6tables-restore >/dev/null 2>&1; then"));
  assert.ok(plays[1].includes("if [ -e /proc/net/if_inet6 ] && command -v ip6tables-save >/dev/null 2>&1; then /bin/sh"));
  // The host scripts themselves did not change shape: the Ansible copies are still byte-identical.
  assert.equal(read('infra/ansible-runner/playbooks/files/segmentra-iptables.sh'), SEGMENTRA_IPTABLES_SH);
  assert.equal(read('infra/ansible-runner/playbooks/files/segmentra-nft.sh'), SEGMENTRA_NFT_SH);
});

// ------------------------------------------------------------------------------ 5. nohup revert status
test('5: nohup revert status ignores a PID that no longer runs the revert script', { skip: !posix }, async () => {
  const sh = (s) => spawnSync('/bin/sh', ['-c', s], { encoding: 'utf8' });
  const dir = tmp();
  const marker = path.join(dir, 'revert-fired.x');
  // An unrelated long-lived process that got the watchdog's old PID.
  const other = spawn('sleep', ['30'], { stdio: 'ignore' });
  try {
    const st = () => sh(revertStatusScript(`pid:${other.pid}`, marker)).stdout.trim();
    assert.equal(st(), 'gone'); // was "pending" for as long as the other process lived
    fs.writeFileSync(marker, '');
    assert.equal(st(), 'done'); // was "running"
    fs.writeFileSync(`${marker}.rc`, '1\n');
    assert.equal(st(), 'failed');
    // The cancel agrees (it already had the check): fired, not "still pending".
    assert.equal(sh(revertCancelScript(`pid:${other.pid}`, marker)).status, 9);
    assert.equal(other.exitCode, null);
    assert.equal(other.signalCode, null);
  } finally {
    other.kill('SIGKILL');
  }
  // The real watchdog is still seen as pending, and as running once the marker exists.
  const m2 = path.join(dir, 'revert-fired.y');
  const pid = sh(`nohup sh -c 'sleep 30; /bin/sh ${m2}.sh' >/dev/null 2>&1 </dev/null & echo $!`).stdout.trim();
  try {
    assert.equal(sh(revertStatusScript(`pid:${pid}`, m2)).stdout.trim(), 'pending');
    fs.writeFileSync(m2, '');
    assert.equal(sh(revertStatusScript(`pid:${pid}`, m2)).stdout.trim(), 'running');
  } finally {
    sh(`kill ${pid} 2>/dev/null; pkill -P ${pid} 2>/dev/null; true`);
  }
});

// ------------------------------------------------------------------------------ 6. native-manager backup retention
test('6: Ansible native-manager backups use the retention name format and are pruned', { skip: !posix }, () => {
  const prep = read('infra/ansible-runner/playbooks/apply-manager-prepare.yml');
  const mgr = read('infra/ansible-runner/playbooks/apply-manager.yml');
  // Same identifier form as segmentra_ts of the raw backends.
  const ts = /segmentra_ts: "(.*)"/.exec(pb)[1];
  assert.equal(/manager_run: "(.*)"/.exec(prep)[1], ts);
  assert.match(prep, /manager_backup: "\{\{ segmentra_backup_dir \}\}\/\{\{ segmentra_backend \}\}\.\{\{ manager_run \}\}\.json"/);
  assert.match(prep, /manager_unit: "segmentra-manager-revert-\{\{ manager_run \| regex_replace\('\[\^0-9A-Za-z\]', ''\) \}\}"/);

  const task = /- name: Prune old native-manager backups\n([\s\S]*?)\n- name: Finish this host after native-manager deployment\n  meta: end_host\n?$/.exec(mgr);
  assert.ok(task, 'the prune task is the last task before end_host');
  assert.match(task[1], /\n  failed_when: false\n/);
  const shell = /  shell: \|\n([\s\S]*?)\n  failed_when:/.exec(task[1])[1].split('\n').map((l) => l.replace(/^ {4}/, '')).join('\n');
  // First part: the SSH executor's retention, verbatim (as in apply-firewall.yml).
  assert.ok(shell.startsWith(`${backupRetentionSnippet()}\n`));
  assert.ok(pb.includes(backupRetentionSnippet().split('\n').map((l) => `            ${l}`).join('\n')));

  const dir = tmp();
  const iso = (i) => `2026-01-${String(i).padStart(2, '0')}T10-00-00-0000abcd`;
  const legacy = (i) => `17000000${String(i).padStart(2, '0')}-${i * 7 + 1}`;
  for (let i = 1; i <= 13; i++) {
    for (const f of [`firewalld.${iso(i)}.json`, `manager-revert.${iso(i)}.rc`, `firewalld.${legacy(i)}.json`, `manager-revert.${legacy(i)}`,
      `manager-revert.${legacy(i)}.rc`]) fs.writeFileSync(path.join(dir, f), '');
  }
  for (const f of ['ufw.2026-01-01T10-00-00-0000abcd.json', 'ufw.1700000001-5.json', 'segmentra-manager.py', 'manager.lock', 'segmentra-iptables.sh',
    'notes.12345-6.txt.bak']) fs.writeFileSync(path.join(dir, f), '');
  const r = spawnSync('/bin/sh', ['-c', shell.replaceAll("'/var/backups/segmentra'", `'${dir}'`)], { encoding: 'utf8' });
  assert.equal(r.status, 0, r.stderr);
  const left = fs.readdirSync(dir).sort();
  const expected = [
    ...[4, 5, 6, 7, 8, 9, 10, 11, 12, 13].flatMap((i) => [`firewalld.${iso(i)}.json`, `manager-revert.${iso(i)}.rc`, `firewalld.${legacy(i)}.json`,
      `manager-revert.${legacy(i)}`, `manager-revert.${legacy(i)}.rc`]),
    'ufw.2026-01-01T10-00-00-0000abcd.json', 'ufw.1700000001-5.json', 'segmentra-manager.py', 'manager.lock', 'segmentra-iptables.sh', 'notes.12345-6.txt.bak'
  ].sort();
  assert.deepEqual(left, expected);
});
