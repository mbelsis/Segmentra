// Regression tests for the round-6 audit findings in the executor and the Ansible playbook
// (report-D: D-01, D-04, D-06, D-07, D-08, D-10, D-11; report-G: G-01 executor part, G-03, G-06, G-12, G-14).
// Build first (npm run build -w @segmentra/executor), then:
//   node --test tests/audit-r6-executor.test.mjs
// The SSH paths (deployments, lockout revert, sessions, log retrieval, backup refusal) were exercised against a
// privileged Debian 12 target (nft 1.0.6, iptables 1.8.9) and the Ansible runner; these tests need no host.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import {
  AUDIT_LOG_MAX_BYTES,
  BACKUP_RETENTION,
  SEGMENTRA_IPTABLES_SH,
  SEGMENTRA_NFT_SH,
  auditBackupPath6,
  auditRsyslogDropIn,
  backupRetentionSnippet,
  cleanupAuditSessionArtifacts,
  iptablesBypassInfo,
  hashLiveRuleset,
  nohupWatchdog,
  resolveAutoBackend,
  retrieveAuditLogs,
  scopedBackupSnippet,
  spawnWithTimeout,
  IP6TABLES_SECTION_MARKER
} from '../packages/executor/dist/index.js';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const read = (p) => fs.readFileSync(path.join(root, p), 'utf8');
const tmp = () => fs.mkdtempSync(path.join(os.tmpdir(), 'seg-r6-'));
const pb = read('infra/ansible-runner/playbooks/apply-firewall.yml');

/** Body of a shell function `name() { ... }` of a host script (up to the closing brace at column 0). */
function shFunction(script, name) {
  const start = script.indexOf(`\n${name}() {`);
  assert.ok(start >= 0, `${name} missing`);
  const end = script.indexOf('\n}\n', start);
  return script.slice(start + 1, end + 3);
}

// --- D-01 ---
test('D-01: fix_listing turns nft 1.0.6 "0x50 [invalid type]" values back into decimals (comments untouched)', () => {
  const dir = tmp();
  const listing = [
    'table inet segmentra {',
    '\tchain published_ports {',
    '\t\tct status dnat meta l4proto tcp ct original proto-dst { 0x50 [invalid type], 0x1bb [invalid type] } accept comment "published rule1 0x50 [invalid type]"',
    '\t\tct status dnat meta l4proto tcp ct original proto-dst { 0x3e8 [invalid type]-0x7d0 [invalid type] } accept',
    '\t\tct status dnat meta l4proto tcp ct original proto-dst 8080 accept',
    '\t}',
    '}'
  ].join('\n') + '\n';
  fs.writeFileSync(path.join(dir, 'in'), listing);
  fs.writeFileSync(path.join(dir, 'fix.sh'), `${shFunction(SEGMENTRA_NFT_SH, 'fix_listing')}\nfix_listing "$1"\n`);
  const r = spawnSync('sh', [path.join(dir, 'fix.sh'), path.join(dir, 'in')], { encoding: 'utf8' });
  assert.equal(r.status, 0, r.stderr);
  const out = r.stdout.split('\n');
  assert.equal(out[2], '\t\tct status dnat meta l4proto tcp ct original proto-dst { 80, 443 } accept comment "published rule1 0x50 [invalid type]"');
  assert.equal(out[3], '\t\tct status dnat meta l4proto tcp ct original proto-dst { 1000-2000 } accept');
  assert.equal(out[4], '\t\tct status dnat meta l4proto tcp ct original proto-dst 8080 accept');
});

test('D-01: backups and boot files are validated before they are relied on', () => {
  // nft: backup repaired + `nft -c` checked, refused before any change; restore repairs pre-fix backups; boot file checked
  const backup = shFunction(SEGMENTRA_NFT_SH, 'backup_table');
  assert.match(backup, /fix_listing "\$tmpd\/block0" > "\$tmpd\/block"/);
  assert.match(backup, /if ! nft_loadable "\$tmpd\/block"; then/);
  assert.match(backup, /no backup written, nothing was changed" >&2; exit 4/);
  assert.match(shFunction(SEGMENTRA_NFT_SH, 'nft_loadable'), /nft -c -f "\$tmpd\/chk\.nft"/);
  assert.match(shFunction(SEGMENTRA_NFT_SH, 'restore_table'), /fix_listing "\$tmpd\/block" > "\$tmpd\/block\.fixed"/);
  assert.match(shFunction(SEGMENTRA_NFT_SH, 'nft_render'), /nft_loadable "\$tmpd\/pblock" \|\| return 4/);
  assert.match(SEGMENTRA_NFT_SH, /pwarn boot_file_invalid /);
  // iptables: --test of the scoped fragment (or the legacy filter table), refused before any change; boot file --test
  const ib = shFunction(SEGMENTRA_IPTABLES_SH, 'backup_state');
  assert.match(ib, /\$restore --test --noflush > "\$tmpd\/chkerr"/);
  assert.match(ib, /\$restore --test -T filter < "\$tmpd\/full"/);
  assert.match(ib, /no backup written, nothing was changed" >&2; exit 4/);
  assert.match(shFunction(SEGMENTRA_IPTABLES_SH, 'ipt_persist'), /if ! \$restore --test < "\$tmpd\/pnew"/);
  // removal keeps its (never restored) backup even when it is not loadable
  assert.match(scopedBackupSnippet('nftables', '/x', undefined, 'installed', { keepUnloadable: true }), /'backup' '\/x' 'keep-unloadable'$/);
  assert.doesNotMatch(scopedBackupSnippet('nftables', '/x', undefined, 'installed'), /keep-unloadable/);
  assert.match(read('packages/executor/src/remove-policy.ts'), /\{ keepUnloadable: true \}/);
});

test('D-01: rolledBack is reported only when the previous state is known to be back', () => {
  const src = read('packages/executor/src/run-ssh.ts');
  assert.doesNotMatch(src, /rolledBack: state !== 'failed'/);
  assert.equal((src.match(/rolledBack: state === 'done'/g) ?? []).length, 3);
  assert.match(src, /rolledBack: rb\.exitCode === 0 \|\| revertState === 'done'/);
});

test('Ansible: host script copies are byte-identical with the executor constants', () => {
  assert.equal(read('infra/ansible-runner/playbooks/files/segmentra-nft.sh'), SEGMENTRA_NFT_SH);
  assert.equal(read('infra/ansible-runner/playbooks/files/segmentra-iptables.sh'), SEGMENTRA_IPTABLES_SH);
});

// --- D-04 / G-01 / G-06 / G-12 ---
test('D-04/G-06: session log is 0600, the rsyslog drop-in takes kernel lines only, the self-test has its own file', () => {
  const lines = auditRsyslogDropIn('/var/log/segmentra-audit-h-1.log');
  assert.equal(lines[0], "if $syslogfacility-text == 'kern' and $msg contains 'FW-AUDIT' then {");
  assert.match(lines[1], /file="\/var\/log\/segmentra-audit-h-1\.log" fileCreateMode="0600"/);
  assert.match(lines.join('\n'), /\$programname == 'segmentra' and \$msg contains 'segmentra-selftest-'[\s\S]*file="\/var\/log\/segmentra-audit-h-1\.log\.selftest"/);
  const src = read('packages/executor/src/audit-ssh.ts');
  assert.doesNotMatch(src, /chmod 644 \$\{shq\(logFilePath\)\}/);
  assert.match(src, /chmod 600 \$\{shq\(logFilePath\)\} \$\{shq\(selftest\)\}/);
});

test('G-01: retrieveAuditLogs caps the download, reports truncated and never reads the log into memory', () => {
  assert.equal(AUDIT_LOG_MAX_BYTES, 50 * 1024 * 1024);
  const src = read('packages/executor/src/audit-ssh.ts');
  const fn = src.slice(src.indexOf('export async function retrieveAuditLogs'));
  assert.match(fn, /head -c \$\{maxBytes\} \$\{log\} \| sed '\$d'/);
  assert.match(fn, /truncated, remoteLogBytes/);
  assert.match(fn, /fs\.statSync\(localLogPath\)\.size/);
  assert.doesNotMatch(fn, /readFile/);
  // removed only after a successful download, and with 'auto' only once the session is over
  assert.match(fn, /\[ ! -e \$\{shq\(AUDIT_POLICY_PATH\)\} \] && \[ ! -e \$\{shq\(RSYSLOG_CONF\)\} \]/);
  assert.equal(typeof retrieveAuditLogs, 'function');
  assert.equal(typeof cleanupAuditSessionArtifacts, 'function');
});

test('G-01: spawnWithTimeout bounds stdout/stderr and decodes multi-byte characters across chunks', async () => {
  const script = "process.stdout.write('é'.repeat(600000)); process.stderr.write('x'.repeat(10))";
  const r = await spawnWithTimeout(process.execPath, ['-e', script], { maxOutputBytes: 100_001, timeoutMs: 20_000 });
  assert.equal(r.exitCode, 0);
  assert.equal(r.outputTruncated, true);
  assert.ok(Buffer.byteLength(r.stdout) <= 100_001 + 2, 'limit (a character cut at the limit decodes as one U+FFFD)');
  assert.ok(r.stdout.startsWith('éé') && !r.stdout.slice(0, -1).includes('�'), 'no broken character except possibly the cut one');
  assert.match(r.stderr, /output truncated: more than 100001 bytes on stdout/);
  const small = await spawnWithTimeout(process.execPath, ['-e', "process.stdout.write('ok')"], { timeoutMs: 20_000 });
  assert.equal(small.stdout, 'ok');
  assert.equal(small.outputTruncated, undefined);
});

// --- D-06 ---
test('D-06: legacy cleanup only on real legacy hosts, identified by the FW-AUDIT LOG prefix only', () => {
  const lc = shFunction(SEGMENTRA_IPTABLES_SH, 'legacy_cleanup');
  assert.match(lc, /^legacy_cleanup\(\) \{\n[^\n]*\n[^\n]*\n  \[ "\$had_jump" = 0 \] \|\| return 0/);
  assert.match(lc, /ours = \(r ~ \/-j LOG --log-prefix "FW-AUDIT: \(ALLOW\|DENY\)\[ :\]\/\)/);
  assert.doesNotMatch(SEGMENTRA_IPTABLES_SH, /--comment "\?\(segmentra\|mgmt_ssh\)/);
});

// --- D-07 / G-03 ---
test('D-07/G-03: ACCEPTs ahead of the Segmentra jump are reported; the drift hash is unchanged', () => {
  const save = (input, fwd = []) => ['*filter', ':INPUT ACCEPT [0:0]', ':FORWARD ACCEPT [0:0]', ':OUTPUT ACCEPT [0:0]', ':SEGMENTRA-IN - [0:0]', ':SEGMENTRA-OUT - [0:0]',
    ...input, ...fwd, '-A OUTPUT -j SEGMENTRA-OUT', '-A SEGMENTRA-IN -p tcp -m tcp --dport 22 -j RETURN', '-A SEGMENTRA-IN -j DROP', 'COMMIT', ''].join('\n');
  const clean = save(['-A INPUT -j SEGMENTRA-IN']);
  const bypass = save([
    '-A INPUT -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT',
    '-A INPUT -i lo -j ACCEPT',
    '-A INPUT -s 0.0.0.0/1 -j ACCEPT',
    '-A INPUT -p tcp -m tcp --dport 9999 -j ACCEPT',
    '-A INPUT -p tcp -m multiport --dports 22 -j f2b-sshd',
    '-A INPUT -j SEGMENTRA-IN',
    '-A INPUT -p tcp --dport 80 -j ACCEPT'
  ]);
  assert.deepEqual(iptablesBypassInfo(clean), { jumpPosition: 1, bypassRules: [] });
  const b = iptablesBypassInfo(bypass);
  assert.equal(b.jumpPosition, 6);
  assert.deepEqual(b.bypassRules, ['iptables: -A INPUT -s 0.0.0.0/1 -j ACCEPT', 'iptables: -A INPUT -p tcp -m tcp --dport 9999 -j ACCEPT']);
  assert.equal(hashLiveRuleset('iptables', clean), hashLiveRuleset('iptables', bypass), 'hash semantics unchanged');
  // IPv6 section, and FORWARD entered through DOCKER-USER when it starts with the SEGMENTRA-FWD jump
  const docker = ['*filter', ':FORWARD DROP [0:0]', ':DOCKER-USER - [0:0]', ':SEGMENTRA-FWD - [0:0]',
    '-A FORWARD -j DOCKER-USER', '-A FORWARD -o docker0 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT', '-A FORWARD -i docker0 ! -o docker0 -j ACCEPT',
    '-A FORWARD -j SEGMENTRA-FWD', '-A DOCKER-USER -j SEGMENTRA-FWD', '-A DOCKER-USER -j RETURN', 'COMMIT'].join('\n');
  assert.deepEqual(iptablesBypassInfo(`${clean}${IP6TABLES_SECTION_MARKER}\n${docker}`).bypassRules, []);
  const noDu = docker.replace('-A DOCKER-USER -j SEGMENTRA-FWD\n', '');
  assert.deepEqual(iptablesBypassInfo(`${clean}${IP6TABLES_SECTION_MARKER}\n${noDu}`).bypassRules, ['ip6tables: -A FORWARD -i docker0 ! -o docker0 -j ACCEPT']);
  assert.match(read('packages/executor/src/read-rules.ts'), /jumpPosition: bypass\.jumpPosition,\n\s+bypassRules: bypass\.bypassRules/);
});

// --- D-08 ---
test('D-08: persistence recognises log-only rulesets by the compiler marker, not by rule text', () => {
  assert.match(shFunction(SEGMENTRA_NFT_SH, 'nft_render'), /chain log_only_mode \[\{\]\|log prefix "FW-AUDIT: ALLOW: catch-all: " accept\[\[:space:\]\]\*\$/);
  assert.doesNotMatch(SEGMENTRA_NFT_SH, /grep -q 'FW-AUDIT: ALLOW: catch-all'/);
  assert.match(shFunction(SEGMENTRA_IPTABLES_SH, 'ipt_render'), /grep -Eqx -- '-A SEGMENTRA-IN -m comment --comment "\?segmentra:log_only_mode"\?\|/);
  assert.doesNotMatch(SEGMENTRA_IPTABLES_SH, /grep -q 'FW-AUDIT: ALLOW: catch-all'/);
});

// --- D-10 ---
test('D-10: retention keeps the newest backups of every kind with their companion files', () => {
  assert.equal(BACKUP_RETENTION, 10);
  const dir = tmp();
  const ts = (i) => `2026-01-0${1 + (i % 9)}T10-00-${String(i).padStart(2, '0')}-${(0xabc000 + i).toString(16)}`;
  for (let i = 0; i < 14; i++) {
    for (const f of [`nft.ruleset.${ts(i)}`, `nft.ruleset.${ts(i)}.full`, `revert-fired.${ts(i)}`, `revert-fired.${ts(i)}.rc`, `firewalld.${ts(i)}.json`]) fs.writeFileSync(path.join(dir, f), '');
  }
  for (const f of ['segmentra-nft.sh', 'segmentra-iptables.sh', 'nft.audit-backup.2026-01-01T00-00-00-aa', 'nft.audit-backup.2026-01-01T00-00-00-aa.conf']) fs.writeFileSync(path.join(dir, f), '');
  const script = backupRetentionSnippet().replace("'/var/backups/segmentra'", `'${dir}'`);
  const r = spawnSync('sh', ['-c', script], { encoding: 'utf8' });
  assert.equal(r.status, 0, r.stderr);
  const left = fs.readdirSync(dir);
  const kinds = (p, sfx = '') => left.filter((f) => f.startsWith(p) && f.endsWith(sfx)).length;
  assert.equal(kinds('nft.ruleset.', '.full'), 10);
  assert.equal(left.filter((f) => /^nft\.ruleset\.[^.]+$/.test(f)).length, 10);
  assert.equal(kinds('revert-fired.', '.rc'), 10);
  assert.equal(kinds('firewalld.', '.json'), 10);
  const newest = [...Array(14).keys()].map(ts).sort().slice(-10);
  for (const t of newest) assert.ok(left.includes(`nft.ruleset.${t}`) && left.includes(`nft.ruleset.${t}.full`), t);
  for (const f of ['segmentra-nft.sh', 'segmentra-iptables.sh', 'nft.audit-backup.2026-01-01T00-00-00-aa', 'nft.audit-backup.2026-01-01T00-00-00-aa.conf']) assert.ok(left.includes(f), f);
  // the playbook prunes with the same text
  assert.ok(pb.includes(backupRetentionSnippet().split('\n').map((l) => `            ${l}`).join('\n')));
  assert.match(read('packages/executor/src/run-ssh.ts'), /backupRetentionSnippet\(\), '\(exit \$seg_prc\)'/);
});

test('D-10: Ansible removes the revert script (fired or cancelled) and the nohup watchdog leaves no sleep behind', async (t) => {
  assert.match(pb, /echo "\$rc" > \{\{ \(seg_revert_marker ~ '\.rc'\) \| quote \}\}; rm -f \{\{ \(seg_revert_marker ~ '\.sh'\) \| quote \}\}; exit \$rc/);
  assert.equal((pb.match(/rm -f \{\{ \(seg_revert_marker ~ '\.sh'\) \| quote \}\}\n\s+exit 0/g) ?? []).length, 2, 'both cancel variants');
  // same watchdog text as run-ssh.ts (rendered by Jinja from the playbook expression)
  assert.match(nohupWatchdog(30, '/f.sh'), /^trap 'kill \$seg_s 2>\/dev\/null; exit 143' TERM; sleep 30 & seg_s=\$!; wait \$seg_s; trap - TERM; \/bin\/sh '\/f\.sh'$/);
  assert.ok(pb.includes(`("trap 'kill $seg_s 2>/dev/null; exit 143' TERM; sleep " ~ seg_revert_delay ~ " & seg_s=$!; wait $seg_s; trap - TERM; /bin/sh " ~`));
  if (process.platform === 'win32') return t.skip('POSIX sh needed');
  const dir = tmp();
  const fired = path.join(dir, 'fired');
  fs.writeFileSync(path.join(dir, 'fire.sh'), `touch '${fired}'\n`);
  const delay = 47 + Math.floor(Math.random() * 40);
  const { spawn } = await import('node:child_process');
  const child = spawn('sh', ['-c', nohupWatchdog(delay, path.join(dir, 'fire.sh'))], { stdio: 'ignore' });
  await new Promise((r) => setTimeout(r, 700));
  const pg = () => spawnSync('pgrep', ['-f', `^sleep ${delay}$`], { encoding: 'utf8' }).stdout.trim();
  assert.notEqual(pg(), '', 'sleep running');
  process.kill(child.pid, 'SIGTERM');
  await new Promise((r) => child.on('exit', r));
  await new Promise((r) => setTimeout(r, 300));
  assert.equal(pg(), '', 'no orphaned sleep');
  assert.ok(!fs.existsSync(fired), 'the revert did not run');
});

// --- D-11 / G-14 ---
test('D-11: iptables learning backs up / restores IPv6 too; readiness checks iptables-restore whenever iptables is used', () => {
  assert.equal(auditBackupPath6('/var/backups/segmentra/iptables.audit-backup.x'), '/var/backups/segmentra/iptables.audit-backup.x.ip6');
  const src = read('packages/executor/src/audit-ssh.ts');
  assert.match(src, /scopedBackupSnippet\(host\.backend, backupPath, host\.backend === 'iptables' \? auditBackupPath6\(backupPath\) : undefined, 'installed'\)/);
  assert.match(src, /scopedRestoreSnippet\(host\.backend, backupPath, host\.backend === 'iptables' \? auditBackupPath6\(backupPath\) : undefined, 'installed'\)/);
  assert.match(src, /apply-audit ip6tables \$\{shq\(AUDIT_POLICY_PATH6\)\}/);
  assert.match(read('packages/executor/src/check-host-readiness.ts'), /if \(useIptables\) \{\n\s+const restoreCheck = await run\('command -v iptables-restore/);
});

test('G-14: resolveAutoBackend returns a configured backend without connecting', async () => {
  const target = { hostname: 'h', ip: '192.0.2.1', port: 22, username: 'u', privateKeyPath: '/nonexistent' };
  assert.equal(await resolveAutoBackend({ ...target, backend: 'iptables' }), 'iptables');
  assert.equal(await resolveAutoBackend({ ...target, backend: 'ufw' }), 'ufw');
});
