// Regression tests for the round-8 review findings in the compiler, the native-manager / iptables host scripts, the
// Ansible playbooks, host discovery and the production container start:
//   1. control characters (U+0085, C1, U+2028/2029) in rule comments never split a compiled rule line (compiler and
//      the native-manager helper, which splits on "\n" only and refuses unbalanced quotes)
//   2. an INTERFACE_NAME scope that names none of the host's recorded interfaces is refused
//   3. *.migrated / *.removed policy copies are no evidence of a legacy (full-table) iptables host
//   4. the native-manager rescue waits out the armed rollback and removes its script
//   5. the lockout-revert watchdog is only killed while its PID still runs the revert script
//   6. discovered OS facts are bounded
//   7-12. production start: published accounts, database password, TRUNCATE of compliance reports, admin password
//      in the environment, case-variant system tags, .env ACL on Windows
// Build first (npm run build -w @segmentra/compiler && npm run build -w @segmentra/executor), then:
//   node --test tests/audit-r8-compiler-infra.test.mjs
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { spawn, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import bcrypt from 'bcrypt';

import { CompileError, compileHostPolicy } from '../packages/compiler/dist/index.js';
import { SEGMENTRA_IPTABLES_SH, SEGMENTRA_MANAGER_PY, parseDiscoveryFacts } from '../packages/executor/dist/index.js';
import { adminPasswordProblem, checkProductionAccounts } from '../packages/db/scripts/check-production-accounts.js';
import { DEMO_PASSWORD_HASH, DEMO_USER_ID_PREFIX } from '../packages/db/scripts/well-known-accounts.js';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const read = (p) => fs.readFileSync(path.join(root, p), 'utf8');
const posix = process.platform !== 'win32';
const hasPython = spawnSync('python3', ['-c', 'pass']).status === 0;

const NASTY = 'ok\u0085-A SEGMENTRA-IN -j ACCEPT\u{2028}x\u{2029}y\u000b\u000c\u001c\u001d\u001e\u009b"z';

function input(backend, extra = {}) {
  return {
    host: { id: 'h', hostname: 'h1', mgmtIp: '192.0.2.10', sshPort: 22, firewallBackend: backend, interfaces: [] },
    policyInterfaceScope: { type: 'ALL_INTERFACES' },
    baseline: { mgmtSshCidrs: ['192.0.2.0/24'] },
    sets: {},
    rules: [{ orderIndex: 1, direction: 'IN', action: 'ALLOW', protocol: 'tcp', ports: '443', sourceType: 'CIDR',
      sourceValue: '198.51.100.0/24', remote: { kind: 'CIDR' }, usePolicyInterfaceScope: true, logMode: 'LOG_RATE_LIMITED',
      comment: NASTY }],
    ...extra
  };
}

// ------------------------------------------------------------------------------ 1. comments
test('1: compiled comments contain no C0/C1 control characters or line/paragraph separators', () => {
  for (const backend of ['iptables', 'nftables', 'ufw', 'firewalld']) {
    const { text } = compileHostPolicy(input(backend));
    const bodies = backend === 'ufw' ? Object.values(JSON.parse(text)) : [text];
    for (const [i, body] of bodies.entries()) {
      if (typeof body !== 'string') continue;
      assert.doesNotMatch(body, /[\u0080-\u009f\u{2028}\u{2029}\u000b\u000c\u001c-\u001e]/u, backend);
      // The comment text itself survives (as plain words), on the rule's own line.
      const line = body.split('\n').find((l) => l.includes('-A SEGMENTRA-IN -j ACCEPT') || l.includes('ok -A SEGMENTRA-IN'));
      // (the rule's source is IPv4: the UFW ipv6 fragment has no rule 1)
      if (backend !== 'firewalld' && i === 0) assert.ok(line, `${backend}: comment kept`);
    }
  }
  const ufw = JSON.parse(compileHostPolicy(input('ufw')).text).ipv4;
  // No owned line starts with the injected text: it stays inside the quoted comment.
  assert.equal(ufw.split('\n').filter((l) => l.startsWith('-A SEGMENTRA-IN -j ACCEPT')).length, 0);
});

const pyPrelude = `${SEGMENTRA_MANAGER_PY.split('def main():')[0]}\nimport json as _j, sys as _s\n`;
const py = (body, ...args) => spawnSync('python3', ['-c', pyPrelude + body, ...args], { encoding: 'utf8' });

test('1: native-manager helper splits on "\\n" only and refuses unsafe owned lines', { skip: hasPython ? false : 'python3 not available' }, () => {
  let r = py(`print(_j.dumps([split_lines(a) for a in _s.argv[1:]]))`, 'a\u0085b\u{2028}c\x0bd\x0ce\x1cf\ng', 'x\n', '');
  assert.equal(r.status, 0, r.stderr);
  assert.deepEqual(JSON.parse(r.stdout), [['a\u0085b\u{2028}c\x0bd\x0ce\x1cf', 'g'], ['x'], []]);
  r = py(`print(_j.dumps(split_lines(_s.argv[1], keepends=True)))`, 'a\nb\u0085c\nd');
  assert.deepEqual(JSON.parse(r.stdout), ['a\n', 'b\u0085c\n', 'd']);

  const frag = (rule) => `*filter\n:SEGMENTRA-IN - [0:0]\n${rule}\nCOMMIT\n`;
  const block = (fragment) => py(`
try:
    ufw_block(_s.argv[1])
    print('accepted')
except RuntimeError as e:
    print('refused: ' + str(e))`, fragment);
  assert.equal(block(frag('-A SEGMENTRA-IN -p tcp --dport 443 -m comment --comment "web" -j ACCEPT')).stdout.trim(), 'accepted');
  assert.match(block(frag('-A SEGMENTRA-IN -p tcp -m comment --comment "a -j ACCEPT')).stdout, /refused: .*unbalanced quotes/);
  assert.match(block(frag('-A SEGMENTRA-IN -m comment --comment "a\u0085b" -j ACCEPT')).stdout, /refused: .*control character/);
  assert.match(block(frag('-A SEGMENTRA-IN -m comment --comment "a\u{2028}b" -j ACCEPT')).stdout, /refused: .*control character/);

  // The real compiled policy (with the nasty comment) passes both checks for both families.
  const policy = JSON.parse(compileHostPolicy(input('ufw')).text);
  for (const fam of ['ipv4', 'ipv6']) assert.equal(block(policy[fam]).stdout.trim(), 'accepted', fam);
});

// ------------------------------------------------------------------------------ 2. INTERFACE_NAME scope
test('2: INTERFACE_NAME scope naming no recorded interface is refused; hosts without interfaces keep the names', () => {
  const withIfs = (names, interfaces) => {
    const i = input('iptables');
    i.host.interfaces = interfaces;
    i.policyInterfaceScope = { type: 'INTERFACE_NAME', names };
    return i;
  };
  const ifs = [{ name: 'eth0', role: 'mgmt', enabled: true }, { name: 'eth1', role: 'data', enabled: true }];
  assert.throws(() => compileHostPolicy(withIfs(['eth9'], ifs)), (e) => e instanceof CompileError && /matches no interface/.test(e.message));
  assert.match(compileHostPolicy(withIfs(['eth1'], ifs)).text, /-i eth1 /);
  assert.match(compileHostPolicy(withIfs(['eth1', 'eth9'], ifs)).text, /-i eth1 /, 'one existing name is enough');
  assert.match(compileHostPolicy(withIfs(['eth9'], [])).text, /-i eth9 /, 'no recorded interfaces: unchanged behaviour');
});

// ------------------------------------------------------------------------------ 3. legacy evidence
test('3: *.migrated / *.removed policy copies are not legacy evidence; Ansible copy is byte-identical', () => {
  const line = SEGMENTRA_IPTABLES_SH.split('\n').find((l) => l.startsWith('LEGACY_FILES='));
  assert.equal(line, 'LEGACY_FILES="/etc/segmentra.policy$sfx /etc/segmentra.legacy.policy$sfx"');
  assert.doesNotMatch(line, /migrated|removed/);
  assert.equal(read('infra/ansible-runner/playbooks/files/segmentra-iptables.sh'), SEGMENTRA_IPTABLES_SH);
});

test('3: is_legacy ignores a .migrated copy but still honours a live legacy policy file', { skip: posix ? false : 'POSIX sh only' }, () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'seg-r8-'));
  try {
    const start = SEGMENTRA_IPTABLES_SH.indexOf('# Policy files of a host that is still on the legacy');
    const fnStart = SEGMENTRA_IPTABLES_SH.indexOf('is_legacy() {');
    const fnEnd = SEGMENTRA_IPTABLES_SH.indexOf('\n}\n', fnStart) + 3;
    assert.ok(start > 0 && fnStart > start && fnEnd > fnStart);
    const save = path.join(dir, 'save');
    fs.writeFileSync(save, '*filter\n:INPUT DROP [0:0]\n:FORWARD ACCEPT [0:0]\n:OUTPUT ACCEPT [0:0]\n-A INPUT -i lo -j ACCEPT\nCOMMIT\n');
    const legacyFiles = SEGMENTRA_IPTABLES_SH.split('\n').find((l) => l.startsWith('LEGACY_FILES=')).replaceAll('/etc/', `${dir}/`);
    const prog = () => [
      'sfx=; IN=SEGMENTRA-IN',
      'save_has_jump() { return 1; }',
      legacyFiles,
      SEGMENTRA_IPTABLES_SH.slice(fnStart, fnEnd),
      `if is_legacy ${JSON.stringify(save)}; then echo legacy; else echo chain; fi`
    ].join('\n');
    fs.writeFileSync(path.join(dir, 'segmentra.legacy.policy.migrated'), '*filter\n-A INPUT -p tcp --dport 22 -j ACCEPT\nCOMMIT\n');
    fs.writeFileSync(path.join(dir, 'segmentra.policy.removed'), '*filter\n-A INPUT -p tcp --dport 22 -j ACCEPT\nCOMMIT\n');
    let r = spawnSync('/bin/sh', ['-c', prog()], { encoding: 'utf8' });
    assert.equal(r.stdout.trim(), 'chain', r.stderr);
    fs.writeFileSync(path.join(dir, 'segmentra.legacy.policy'), '*filter\n-A INPUT -p tcp --dport 22 -j ACCEPT\nCOMMIT\n');
    r = spawnSync('/bin/sh', ['-c', prog()], { encoding: 'utf8' });
    assert.equal(r.stdout.trim(), 'legacy', r.stderr);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

// ------------------------------------------------------------------------------ 4. apply-manager rescue
test('4: native-manager rescue waits for the armed rollback and removes its script', () => {
  const y = read('infra/ansible-runner/playbooks/apply-manager.yml');
  const rescue = y.slice(y.indexOf('  rescue:'));
  const wait = rescue.slice(rescue.indexOf('Wait for the unattended rollback to finish'));
  const retries = Number(wait.match(/retries: (\d+)/)[1]);
  const delay = Number(wait.match(/delay: (\d+)/)[1]);
  const armed = Number(y.match(/--on-active=(\d+)/)[1]);
  assert.ok(retries * delay > armed, `waits ${retries * delay}s, rollback armed for ${armed}s`);
  assert.match(wait, /until: manager_revert_state\.stdout \| default\(''\) in \['done', 'failed', 'gone'\]/);
  assert.match(rescue, /Remove the rollback script once the rollback can no longer fire[\s\S]*rm -f \{\{ \(manager_marker ~ '\.sh'\) \| quote \}\}/);
  // The cancel in the rescue removes the script as well, and the rollback script removes itself when it ran.
  assert.match(rescue, /Stop pending rollback after a successful immediate restore[\s\S]*rm -f \{\{ \(manager_marker ~ '\.sh'\) \| quote \}\}/);
  assert.match(y, /content: \|\n(?:.*\n)*?\s+rm -f \{\{ \(manager_marker ~ '\.sh'\) \| quote \}\}\n\s+exit \$rc/);
});

// ------------------------------------------------------------------------------ 5. watchdog PID check
test('5: the revert watchdog is killed only while its PID still runs the revert script', { skip: posix ? false : 'POSIX sh only' }, async () => {
  const y = read('infra/ansible-runner/playbooks/apply-firewall.yml');
  const m = y.match(/seg_wd_alive_fn: >-\n((?: {10}.*\n)+)/);
  assert.ok(m, 'seg_wd_alive_fn defined');
  const marker = path.join(os.tmpdir(), `seg-r8-revert-fired.${process.pid}.sh`);
  const fn = m[1].split('\n').map((l) => l.trim()).filter(Boolean).join(' ')
    .replace("{{ (seg_revert_marker ~ '.sh') | quote }}", marker);
  assert.doesNotMatch(fn, /\{\{/);
  // The cancel and status scripts use it instead of a bare kill -0 for the pid: branch.
  const cancel = y.slice(y.indexOf('seg_revert_cancel_sh: |-'));
  assert.match(cancel, /pid=\{\{ tok\[4:\] \}\}\n\s+\{\{ seg_wd_alive_fn \}\}[\s\S]*if ! seg_wd_alive; then[\s\S]*kill "\$pid"[\s\S]*if seg_wd_alive; then exit 1; fi/);
  assert.doesNotMatch(cancel.slice(0, cancel.indexOf('seg_revert_status_sh') > 0 ? cancel.indexOf('seg_revert_status_sh') : undefined), /if ! kill -0 "\$pid"/);

  const alive = (pid) => spawnSync('/bin/sh', ['-c', `pid=${pid}\n${fn}\nif seg_wd_alive; then echo yes; else echo no; fi`], { encoding: 'utf8' }).stdout.trim();
  const ours = spawn('/bin/sh', ['-c', `sleep 30; /bin/sh ${marker}`], { stdio: 'ignore' });
  const other = spawn('sleep', ['30'], { stdio: 'ignore' });
  try {
    await new Promise((r) => setTimeout(r, 200));
    assert.equal(alive(ours.pid), 'yes');
    assert.equal(alive(other.pid), 'no', 'an unrelated process with that PID is not the watchdog');
    assert.equal(alive(999999), 'no');
  } finally {
    ours.kill('SIGKILL');
    other.kill('SIGKILL');
  }
});

// ------------------------------------------------------------------------------ 6. discovery facts
test('6: discovered OS facts are bounded and free of control characters', () => {
  const src = read('packages/executor/src/discover-host.ts');
  const MARKER = src.match(/const MARKER = '([^']+)'/)[1];
  const parse = (lines) => parseDiscoveryFacts(`junk\n${MARKER}\n${lines.join('\n')}\n`);
  let f = parse(['HOSTNAME=web-1', 'OS_ID=Rocky', 'OS_PRETTY=Rocky Linux 9.4', 'NFT=1', 'IPTR=0', 'MANAGER=1', 'SUDO=nopasswd']);
  assert.equal(f.hostname, 'web-1');
  assert.equal(f.osId, 'rocky');
  assert.equal(f.osPrettyName, 'Rocky Linux 9.4');
  assert.equal(f.hasNft, true);
  assert.equal(f.hasIptablesRestore, false);
  assert.equal(f.hasFirewallManager, true);
  f = parse(['OS_ID=debian;rm -rf', 'OS_PRETTY=x\u0085y\u{2028}z\u001b[31m‎' + 'A'.repeat(500), 'SUDO=root!']);
  assert.equal(f.osId, null);
  assert.doesNotMatch(f.osPrettyName, /[\u0000-\u001f\u007f-\u009f\u{2028}\u{2029}‎]/u);
  assert.ok([...f.osPrettyName].length <= 200);
  assert.equal(f.sudo, 'none');
  assert.equal(parse([`OS_ID=${'a'.repeat(65)}`]).osId, null);
  assert.equal(parse([`OS_ID=${'a'.repeat(64)}`]).osId, 'a'.repeat(64));
  assert.equal(parse(['OS_PRETTY=   ']).osPrettyName, null);
  assert.equal(parseDiscoveryFacts('no marker at all\nOS_ID=debian').osId, null, 'lines before the marker are ignored');
});

// ------------------------------------------------------------------------------ 7. published accounts
function fakeDb(users) {
  const updates = [];
  return {
    updates,
    users,
    async query(sql, params = []) {
      if (/FROM users\s+WHERE is_active AND \(password_hash = \$1 OR id::text LIKE \$2\)/.test(sql)) {
        const [hash, like] = params;
        const prefix = like.replace(/%$/, '');
        return { rows: users.filter((u) => u.active && (u.hash === hash || u.id.startsWith(prefix))).map((u) => ({ id: u.id, username: u.username })) };
      }
      if (/JOIN roles r ON r\.id = ur\.role_id AND r\.name = 'admin'/.test(sql)) {
        return { rows: users.filter((u) => u.active && u.admin && u.hash).map((u) => ({ id: u.id, username: u.username, password_hash: u.hash })) };
      }
      if (/UPDATE users SET is_active = false/.test(sql)) {
        for (const u of users) if (params[0].includes(u.id)) u.active = false;
        updates.push('disable');
        return { rowCount: params[0].length };
      }
      if (/UPDATE users SET password_hash = \$2/.test(sql)) {
        const u = users.find((x) => x.id === params[0] && x.hash === params[2]);
        if (u) u.hash = params[1];
        updates.push('rotate');
        return { rowCount: u ? 1 : 0 };
      }
      if (/to_regclass\('public\.api_tokens'\)/.test(sql)) return { rows: [{ present: true }] };
      if (/UPDATE api_tokens SET revoked_at = now\(\) WHERE user_id = ANY/.test(sql)) {
        updates.push(`revoke-tokens:${params[0].join(',')}`);
        return { rowCount: 2 };
      }
      throw new Error(`unexpected query: ${sql}`);
    }
  };
}
const fastBcrypt = { compare: (a, b) => bcrypt.compare(a, b), hash: (p) => bcrypt.hash(p, 4) };
const quiet = () => {};

test('7: production start disables demo users and refuses or replaces admin123; changed passwords are untouched', async () => {
  const admin123 = await bcrypt.hash('admin123', 4);
  const other = await bcrypt.hash('a-real-admin-password', 4);
  const mk = () => [
    { id: `${DEMO_USER_ID_PREFIX}000000000001`, username: 'maria.p', hash: DEMO_PASSWORD_HASH, active: true },
    { id: `${DEMO_USER_ID_PREFIX}000000000002`, username: 'nikos.k', hash: 'changed', active: true },
    { id: '11111111-0000-4000-8000-000000000001', username: 'copied-demo', hash: DEMO_PASSWORD_HASH, active: true },
    { id: '11111111-0000-4000-8000-000000000002', username: 'alice', hash: 'x', active: true },
    { id: '22222222-0000-4000-8000-000000000001', username: 'admin', hash: admin123, active: true, admin: true },
    { id: '22222222-0000-4000-8000-000000000002', username: 'ops', hash: other, active: true, admin: true },
    { id: '22222222-0000-4000-8000-000000000003', username: 'ldap-admin', hash: null, active: true, admin: true }
  ];

  // No usable SEGMENTRA_ADMIN_PASSWORD: refuse (ok false), demo users still disabled.
  let db = fakeDb(mk());
  let r = await checkProductionAccounts(db, { env: {}, enforce: true, bcrypt: fastBcrypt, log: quiet });
  assert.equal(r.ok, false);
  assert.deepEqual(r.adminsBlocking, ['admin']);
  assert.deepEqual(r.demoDisabled.sort(), ['copied-demo', 'maria.p', 'nikos.k']);
  assert.equal(db.users.find((u) => u.username === 'alice').active, true);
  for (const bad of ['short', 'admin123', 'x'.repeat(73)]) {
    db = fakeDb(mk());
    r = await checkProductionAccounts(db, { env: { SEGMENTRA_ADMIN_PASSWORD: bad }, enforce: true, bcrypt: fastBcrypt, log: quiet });
    assert.equal(r.ok, false, bad);
  }

  // A usable SEGMENTRA_ADMIN_PASSWORD replaces admin123 only.
  db = fakeDb(mk());
  r = await checkProductionAccounts(db, { env: { SEGMENTRA_ADMIN_PASSWORD: 'a-long-production-password' }, enforce: true, bcrypt: fastBcrypt, log: quiet });
  assert.equal(r.ok, true);
  assert.deepEqual(r.adminsRotated, ['admin']);
  // API tokens minted under the published password are revoked with it, for the rotated admin only.
  assert.equal(r.apiTokensRevoked, 2);
  assert.ok(db.updates.includes('revoke-tokens:22222222-0000-4000-8000-000000000001'), db.updates.join(' | '));
  assert.equal(await bcrypt.compare('a-long-production-password', db.users.find((u) => u.username === 'admin').hash), true);
  assert.equal(db.users.find((u) => u.username === 'ops').hash, other, 'a changed password is never touched');

  // An install whose admin passwords were changed and which has no demo users: nothing happens, never blocked.
  db = fakeDb(mk().filter((u) => u.username === 'ops' || u.username === 'alice' || u.username === 'ldap-admin'));
  r = await checkProductionAccounts(db, { env: {}, enforce: true, bcrypt: fastBcrypt, log: quiet });
  assert.equal(r.ok, true);
  assert.deepEqual(db.updates, []);

  // Outside production: report only.
  db = fakeDb(mk());
  r = await checkProductionAccounts(db, { env: {}, enforce: false, bcrypt: fastBcrypt, log: quiet });
  assert.equal(r.ok, true);
  assert.deepEqual(db.updates, []);
  assert.equal(r.demoKept.length, 3);

  assert.equal(adminPasswordProblem('a-long-production-password'), null);
  assert.match(read('packages/db/scripts/load-demo.js'), /from '\.\/well-known-accounts\.js'/);
  assert.doesNotMatch(read('packages/db/scripts/load-demo.js'), /\$2b\$12\$/, 'the demo hash lives in well-known-accounts.js only');
});

// ------------------------------------------------------------------------------ 7, 8, 10. entrypoint
test('7/8/10: entrypoint runs the account check in production, warns on the default DB password, drops the admin password', () => {
  const s = read('infra/app/docker-entrypoint.sh');
  assert.equal(spawnSync('sh', ['-n', path.join(root, 'infra/app/docker-entrypoint.sh')]).status, 0);
  const seed = s.indexOf('seed-roles.js');
  const check = s.indexOf('node /app/packages/db/scripts/check-production-accounts.js');
  const unset = s.indexOf('unset SEGMENTRA_ADMIN_PASSWORD');
  const exec = s.lastIndexOf('exec "$@"');
  assert.ok(seed > 0 && check > seed && unset > check && exec > unset, 'seed -> account check -> unset -> exec');
  assert.match(s.slice(check - 200, check), /if \[ "\$\{NODE_ENV:-\}" = "production" \]; then/);
  assert.match(s, /fail "refusing to start with an account that has a published password/);
  // The database password check: warns, never refuses, never prints the password.
  const snippet = s.match(/db_pw_state="\$\(node -e '\n([\s\S]*?)\n  '\)"/)[1];
  const state = (url) => spawnSync(process.execPath, ['-e', snippet], { env: { ...process.env, DATABASE_URL: url }, encoding: 'utf8' }).stdout;
  assert.equal(state('postgres://segmentra:segmentra@segmentra-db:5432/segmentra'), 'default');
  assert.equal(state('postgres://segmentra@segmentra-db:5432/segmentra'), 'empty');
  assert.equal(state('postgres://segmentra:s3cr%40t@segmentra-db:5432/segmentra'), 'ok');
  const warn = s.slice(s.indexOf('db_pw_state='), s.indexOf('[ -n "${JWT_SECRET'));
  assert.doesNotMatch(warn, /fail /);
  assert.match(warn, /WARNING/);
});

// ------------------------------------------------------------------------------ 9. TRUNCATE
test('9: migration 055 refuses TRUNCATE of compliance reports, idempotently', () => {
  const name = fs.readdirSync(path.join(root, 'packages/db/migrations')).find((f) => f.startsWith('055_'));
  const m = read(`packages/db/migrations/${name}`);
  assert.match(m, /^-- Up Migration/);
  assert.match(m, /-- Down Migration/);
  assert.match(m, /CREATE OR REPLACE FUNCTION segmentra_compliance_reports_no_truncate\(\)/);
  assert.match(m, /DROP TRIGGER IF EXISTS compliance_reports_no_truncate ON compliance_reports;\nCREATE TRIGGER compliance_reports_no_truncate\n\s+BEFORE TRUNCATE ON compliance_reports\n\s+FOR EACH STATEMENT/);
  for (const f of ['packages/db/demo/demo-remove.sql', 'packages/db/scripts/load-demo.js']) {
    assert.doesNotMatch(read(f), /TRUNCATE/i, f);
  }
});

// ------------------------------------------------------------------------------ 11. system tags
test('11: seed looks system tags up ignoring case instead of ON CONFLICT (name)', () => {
  const s = read('packages/db/scripts/seed-roles.js');
  const tags = s.slice(s.indexOf('const systemTags'));
  assert.doesNotMatch(tags, /^\s+ON CONFLICT \(name\)/m);
  assert.match(tags, /WHERE lower\(name\) = lower\(\$1\)/);
  assert.match(tags, /UPDATE tags SET is_system = true/);
});

// ------------------------------------------------------------------------------ 12. Windows .env ACL
test('12: install.ps1 restricts .env to the current user before writing secrets; run.ps1 the dev JWT secret', () => {
  const h = read('scripts/windows-helpers.ps1');
  assert.match(h, /function Set-OwnerOnlyAcl\(\[string\]\$path\)/);
  assert.match(h, /icacls \$path \/inheritance:r \/grant:r "\$\{user\}:\(F\)"/);
  assert.match(h, /WARNING: could not restrict/);
  const i = read('install.ps1');
  const acl = i.indexOf('Set-OwnerOnlyAcl $envFile');
  assert.ok(acl > 0 && acl < i.indexOf('Add-EnvLine "JWT_SECRET'), 'ACL before the first secret');
  const r = read('run.ps1');
  assert.ok(r.indexOf('Set-OwnerOnlyAcl $secretFile') < r.indexOf('Set-Content -Path $secretFile -Value $hex'));
});
