// Audit of 28 December 2026: the fixes that need no database or firewall host. The ones that live in SQL are tested by
// tests/audit-2026-12-28/run.mjs, the ones on a real firewall by tests/run-native-firewall-integration.mjs.
// Run after `npm run build`: node --test --test-reporter=tap tests/audit-2026-12-28.test.mjs
import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import https from 'node:https';
import net from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

process.env.DATABASE_URL ||= 'postgres://segmentra:unused@127.0.0.1:1/unused';
process.env.JWT_SECRET ||= 'audit-2026-12-28-test-secret-0123456789';
process.env.SEGMENTRA_KEK_B64 ||= Buffer.alloc(32, 7).toString('base64');

const load = (p) => import(new URL(`../apps/api/dist/${p}`, import.meta.url).href);
const { pool } = await load('db/pool.js');
const { env } = await load('lib/env.js');
const { authRouter } = await load('routes/auth.js');
const { hashPassword } = await load('services/password.js');
const email = await load('services/email.js');
const threat = await load('services/threat-intel-abuseipdb.js');
const { parseFirewallLogs } = await load('services/log-parser.js');
const { k8sRequest } = await load('services/k8s-client.js');
const executor = await import('../packages/executor/dist/index.js');

const web = (p) => fs.readFileSync(new URL(`../apps/web/src/${p}`, import.meta.url), 'utf8');
const temp = (t) => { const d = fs.mkdtempSync(join(tmpdir(), 'segmentra-1228-')); t.after(() => fs.rmSync(d, { recursive: true, force: true })); return d; };
const listen = (server) => new Promise((r) => server.listen(0, '127.0.0.1', () => r(server.address().port)));
const within = (promise, ms) => { let timer; return Promise.race([promise, new Promise((_, no) => { timer = setTimeout(() => no(new Error(`not settled after ${ms} ms`)), ms); })]).finally(() => clearTimeout(timer)); };

test.after(async () => { await pool.end().catch(() => {}); });

// ---------- A2 ----------

test('A2: the SMTP password is never sent to a server without STARTTLS, whatever the URL says', async (t) => {
  let credentials = 0, mails = 0;
  const server = net.createServer((s) => {
    s.on('error', () => {});
    s.write('220 test ESMTP\r\n');
    s.on('data', (b) => {
      const line = b.toString();
      if (/^AUTH/.test(line)) credentials++;
      if (/^MAIL/.test(line)) mails++;
      s.write(/^EHLO/.test(line) ? '250-test\r\n250 AUTH PLAIN LOGIN\r\n' : '250 ok\r\n');
    });
  });
  const port = await listen(server);
  t.after(() => server.close());
  const before = { url: env.SEGMENTRA_SMTP_URL, from: env.SEGMENTRA_SMTP_FROM, plain: env.SEGMENTRA_SMTP_ALLOW_PLAINTEXT };
  t.after(() => Object.assign(env, { SEGMENTRA_SMTP_URL: before.url, SEGMENTRA_SMTP_FROM: before.from, SEGMENTRA_SMTP_ALLOW_PLAINTEXT: before.plain }));
  env.SEGMENTRA_SMTP_FROM = 'segmentra@example.test';
  env.SEGMENTRA_SMTP_ALLOW_PLAINTEXT = undefined;
  for (const query of ['', '?requireTLS=false', '?ignoreTLS=true', '?opportunisticTLS=true&REQUIRETLS=false']) {
    env.SEGMENTRA_SMTP_URL = `smtp://user:test-only@127.0.0.1:${port}${query}`;
    await assert.rejects(email.sendEmailNotification({ to: ['ops@example.test'] }, { eventType: 'TEST', subject: 's', body: {} }), undefined, query);
  }
  assert.equal(credentials, 0, 'no AUTH command reached the server');
  assert.equal(mails, 0);
});

test('A2: other SMTP URL options are kept', () => {
  const url = new URL(email.withoutTlsOverrides('smtps://u:p@mail.example.test:465/?name=fw.example.test&ignoreTLS=true&tls.servername=mx'));
  assert.deepEqual([...url.searchParams.keys()], ['name', 'tls.servername']);
  assert.equal(url.username, 'u');
});

// ---------- B2 ----------

test('B2: a password change does not overwrite an admin reset or deactivation that landed meanwhile', async (t) => {
  const user = { id: '11111111-1111-4111-8111-111111111111', username: 'alice', token_version: 3, password_hash: await hashPassword('old-password-1') };
  let changed = false, update, audited = 0;
  t.mock.method(pool, 'query', async (sql, args) => {
    if (sql.includes('FROM users WHERE id=$1')) return { rows: [{ ...user }] };
    if (sql.includes('UPDATE users SET password_hash')) { update = { sql, args }; return { rows: changed ? [] : [{ token_version: 4 }], rowCount: changed ? 0 : 1 }; }
    if (sql.includes('INSERT INTO audit_events')) audited++;
    return { rows: [], rowCount: 0 };
  });
  const route = authRouter.stack.find((l) => l.route?.path === '/change-password').route.stack.at(-1).handle;
  const run = async () => {
    const res = { statusCode: 200, status(c) { this.statusCode = c; return this; }, json(b) { this.body = b; return this; } };
    await route({ auth: { username: 'alice', roles: [], userId: user.id }, body: { currentPassword: 'old-password-1', newPassword: 'new-password-2' } }, res);
    return res;
  };
  assert.equal((await run()).statusCode, 200);
  assert.match(update.sql, /WHERE id=\$2 AND password_hash=\$3 AND token_version=\$4 AND is_active = true/);
  assert.deepEqual(update.args.slice(1), [user.id, user.password_hash, 3]);
  changed = true;
  audited = 0;
  const res = await run();
  assert.equal(res.statusCode, 409);
  assert.equal(res.body.error, 'account_changed');
  assert.equal(res.body.token, undefined);
  assert.equal(audited, 0);
});

// ---------- B4 ----------

test('B4: an AbuseIPDB key that cannot be a header is refused and never repeated in an error', () => {
  const key = 'secret-part-one\nsecret-part-two';
  assert.throws(() => threat.abuseIpdbHeaders(key), (e) => !/secret-part/.test(e.message));
  assert.match(threat.threatIntelConfigError({ apiKey: key }), /apiKey/);
  assert.doesNotMatch(threat.threatIntelConfigError({ apiKey: key }), /secret-part/);
  assert.equal(threat.abuseIpdbHeaders('  abc123\n').Key, 'abc123', 'a pasted line break around the key is ignored');
  assert.equal(threat.threatIntelConfigError({ apiKey: 'abc123' }), null);
});

// ---------- B15 ----------

test('B15: a Kubernetes API connection that drops mid-response fails the request', async (t) => {
  const dir = temp(t), file = (n) => join(dir, n);
  execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', file('k'), '-out', file('c'), '-days', '1', '-subj', '/CN=test'], { stdio: 'ignore' });
  const server = https.createServer({ key: fs.readFileSync(file('k')), cert: fs.readFileSync(file('c')) }, (req, res) => {
    if (req.url === '/ok') return res.end('{"kind":"Status"}');
    res.writeHead(200, { 'content-type': 'application/json', 'content-length': 1000 });
    res.write('{"kind":');
    setTimeout(() => res.socket.destroy(), 50);
  });
  const port = await listen(server);
  t.after(() => { server.closeAllConnections(); server.close(); });
  const conn = { server: new URL(`https://127.0.0.1:${port}`), token: 'x', insecureSkipTlsVerify: true };
  assert.equal((await k8sRequest(conn, 'GET', '/ok')).json.kind, 'Status');
  await assert.rejects(within(k8sRequest(conn, 'GET', '/dropped'), 5000), (e) => e.code === 'connection_failed');
});

// ---------- B16 ----------

test('B16: a rule comment that looks like a baseline label is not treated as baseline traffic', () => {
  const line = (prefix) => `Dec 28 10:00:00 h kernel: ${prefix}IN=eth0 OUT= SRC=10.0.0.5 DST=10.0.0.9 LEN=60 PROTO=TCP SPT=4000 DPT=5432 SYN`;
  const parse = (prefix) => parseFirewallLogs(line(prefix))[0];
  const flags = (e) => [e.established === true, e.loopback === true];
  assert.deepEqual(flags(parse('FW-AUDIT: ALLOW: established: ')), [true, false], 'the baseline label');
  assert.deepEqual(flags(parse('FW-AUDIT: ALLOW: loopback: ')), [false, true]);
  assert.deepEqual(flags(parse('SEGMENTRA: ALLOW established partners: ')), [false, false], 'a rule named "established partners"');
  assert.deepEqual(flags(parse('SEGMENTRA: ALLOW loopback: ')), [false, false]);
});

// ---------- B22 ----------

test('B22: every SSH and SCP call opens its own connection', () => {
  const host = { hostname: 'h', ip: '10.0.0.1', port: 22, username: 'u', authMethod: 'key', privateKeyPath: '/k' };
  for (const args of [executor.buildSshArgs(host, '/tmp/kh'), executor.buildScpArgs(host, '/tmp/kh')]) {
    assert.ok(args.includes('ControlMaster=no') && args.includes('ControlPath=none'), args.join(' '));
  }
});

// ---------- B1 ----------

test('B1: UFW chains the new policy does not use are deleted, the used ones are kept', (t) => {
  const source = executor.SEGMENTRA_MANAGER_PY;
  const fn = /def drop_unused_ufw_chains\(\):\n(?:[ ]{4}.*\n)+/.exec(source)[0];
  const dir = temp(t);
  fs.writeFileSync(join(dir, 'v4'), ':SEGMENTRA-IN - [0:0]\n:SEGMENTRA-OUT - [0:0]\n');
  fs.writeFileSync(join(dir, 'v6'), '');
  const script = `import re, sys, json\nfrom pathlib import Path\nUFW_FILES = (Path(sys.argv[1] + '/v4'), Path(sys.argv[1] + '/v6'))\ncalls = []\ndef block(t): return t\ndef run(*a, optional=False): calls.append(list(a))\n${fn}\ndrop_unused_ufw_chains()\nprint(json.dumps(calls))`;
  const calls = JSON.parse(execFileSync('python3', ['-I', '-c', script, dir], { encoding: 'utf8' })).map((c) => c.join(' '));
  assert.deepEqual(calls, [
    'iptables -F SEGMENTRA-FWD', 'iptables -X SEGMENTRA-FWD',
    ...['IN', 'OUT', 'FWD'].flatMap((c) => [`ip6tables -F SEGMENTRA-${c}`, `ip6tables -X SEGMENTRA-${c}`]),
  ]);
  assert.equal(source.match(/run\('ufw', 'reload'\)\n\s+drop_unused_ufw_chains\(\)/g).length, 2, 'after a restore and after an apply');
});

// ---------- A1 ----------

test('A1: the check after a removal reports Segmentra rules of every backend', (t) => {
  const run = (tools) => {
    const dir = temp(t);
    for (const [name, body] of Object.entries(tools)) fs.writeFileSync(join(dir, name), `#!/bin/sh\n${body}\n`, { mode: 0o755 });
    // Only the stand-ins and the basic tools: the script appends the sbin directories, which have no nft/iptables here.
    return spawnSync('/bin/sh', ['-c', executor.backendConflictCheckScript('none')], { encoding: 'utf8', env: { PATH: `${dir}:/usr/bin:/bin` } });
  };
  const clean = { nft: 'exit 1', 'iptables-save': 'echo "-A INPUT -j DOCKER"', 'ip6tables-save': 'exit 0', 'firewall-cmd': 'exit 1' };
  let r = run(clean);
  assert.equal(r.status, 0, r.stderr);
  assert.match(r.stdout, /segmentra-backend-conflict: none/);
  assert.equal(executor.backendConflictFound(r.stdout), null);
  for (const [tools, found] of [
    [{ nft: 'exit 0' }, /nftables/],
    [{ 'iptables-save': 'echo "-A INPUT -j SEGMENTRA-IN"' }, /iptables/],
    [{ 'ip6tables-save': 'echo "-A INPUT -j SEGMENTRA-IN"' }, /ip6tables/],
    [{ 'iptables-save': 'echo "-A ufw-before-input -j SEGMENTRA-IN"' }, /ufw/],
    [{ 'firewall-cmd': 'exit 0' }, /firewalld/],
  ]) {
    r = run({ ...clean, ...tools });
    assert.equal(r.status, executor.BACKEND_CONFLICT_EXIT);
    assert.match(executor.backendConflictFound(r.stdout), found);
  }
});

// ---------- B23 ----------

test('B23: a restore that could not restore IPv6 is not reported as successful', (t) => {
  const script = fileURLToPath(new URL('../scripts/restore-previous-policy.sh', import.meta.url));
  const run = (v6) => {
    const dir = temp(t);
    // ssh stand-in: the remote command is the last argument; only the IPv6 question gets a varying answer.
    fs.writeFileSync(join(dir, 'ssh'), `#!/bin/bash
cmd="\${@: -1}"
case "$cmd" in
  *if_inet6*) ${v6} ;;
  *"ls -1t"*) echo iptables.2026-12-28T10-00-00-abcd ;;
  *"restore' 'ip6tables"*) cat >/dev/null; echo v6-restored ;;
  *"sh -s"*) cat >/dev/null ;;
esac`, { mode: 0o755 });
    fs.writeFileSync(join(dir, 'hosts'), '10.0.0.1\n');
    return spawnSync('bash', [script, '--hosts', join(dir, 'hosts'), '--user', 'u', '--latest'], { encoding: 'utf8', env: { ...process.env, PATH: `${dir}:${process.env.PATH}`, SEGMENTRA_KNOWN_HOSTS: join(dir, 'kh') } });
  };
  let r = run('echo yes');
  assert.equal(r.status, 0, r.stdout + r.stderr);
  assert.match(r.stdout, /v6-restored[\s\S]*Restored successfully/);
  r = run('echo no');
  assert.equal(r.status, 0, r.stdout + r.stderr);
  assert.doesNotMatch(r.stdout, /v6-restored/);
  for (const [answer, message] of [['echo missing-tool', /ip6tables-restore is not installed/], ['exit 255', /could not check for the IPv6 backup/]]) {
    r = run(answer);
    assert.notEqual(r.status, 0, answer);
    assert.match(r.stdout, message);
    assert.doesNotMatch(r.stdout, /Restored successfully/);
  }
});

// ---------- Web UI (source checks: the project has no browser test runner) ----------

test('A5: only a version whose rules are on screen can be approved from the review dialog', () => {
  const s = web('pages/ApprovalsPage.tsx');
  assert.match(s, /if \(seq !== rulesSeq\.current\) return;\s+setRulesLoadedFor\(v\.id\);/, 'a late answer for another version is dropped');
  assert.match(s, /onClick=\{\(\) => handleApprove\(rulesFor\)\} disabled=\{[^}]*rulesLoadedFor !== rulesFor\.id\}/);
  assert.match(s, /rulesError \? \([\s\S]*?cannot be approved here[\s\S]*?\) : rules\.length === 0/, 'a failed load is not "no rules"');
});

test('B5: LDAP and management VLAN settings cannot be saved before they were loaded', () => {
  const s = web('pages/AdminPage.tsx');
  assert.match(s, /onClick=\{saveManagementVlanSetting\}\s+className="btn-primary"\s+disabled=\{loading \|\| mgmtVlanError !== null\}/);
  assert.match(s, /onClick=\{saveLdapSettings\}\s+className="btn-primary"\s+disabled=\{loading \|\| ldapError !== null /);
  assert.doesNotMatch(s, /ldapSettings\(\)\.catch|managementVlanSetting\(\)\.catch/, 'a failed load is not "not configured"');
});

test('B6: project template actions use the template on screen', () => {
  const s = web('pages/ProjectBlueprintsPage.tsx');
  assert.match(s, /const shown = data\?\.blueprint\.id \?\? null;/);
  for (const action of ['update', 'generate', 'remove', 'setAutoUpdate', 'runAutoUpdate']) {
    const args = [...s.matchAll(new RegExp(`projectBlueprints\\.${action}\\((\\w+)`, 'g'))].map((m) => m[1]);
    assert.ok(args.length > 0 && args.every((a) => a === 'shown'), `${action}(${args})`);
  }
});

test('B7: discovered devices are imported to the gateway that was scanned', () => {
  const s = web('components/IotDiscoveryTab.tsx');
  assert.match(s, /const scanned: string = result\.scannedGatewayId;/);
  assert.match(s, /discoverImport\(\{ gatewayId: scanned, devices \}\)/);
});

test('B8: approving sends the reason that was on screen', () => {
  assert.match(web('lib/api.ts'), /expectedApprovalReason: shownReason/);
  for (const page of ['DeploymentsPage', 'DeploymentDetailPage']) assert.match(web(`pages/${page}.tsx`), /[aA]pproveDeployment\(\w+\.id, \w+\.approval_reason \?\? null\)/);
});

test('B24: only a 401 signs the user out of the roles; an unreachable API is asked again', () => {
  const s = web('lib/auth-provider.tsx');
  assert.match(s, /if \(isApiError\(e\) && e\.status === 401\) \{\s+setState\(\{ username: '', roles: \[\], loading: false \}\);\s+return;/);
  assert.match(s, /retry = setTimeout\(load, AUTH_RETRY_MS\)/);
  assert.match(s, /return \(\) => \{ cancelled = true; clearTimeout\(retry\); \};/);
});

// ================================================================== low severity findings of the same audit ==========

test('L-ldap: StartTLS checks the certificate against the host in the LDAP URL, also when it is an address', async () => {
  const { startTlsOptions } = await load('services/ldap.js');
  assert.deepEqual(startTlsOptions('ldap://10.0.0.5:389', { ca: 'x' }), { ca: 'x', host: '10.0.0.5' });
  assert.equal(startTlsOptions('ldap://[2001:db8::5]', {}).host, '2001:db8::5');
  assert.equal(startTlsOptions('ldap://dc1.example.test', {}).host, 'dc1.example.test');
});

test('L-threat-intel: only a DENY for all traffic of an address counts as "already blocked"', () => {
  const deny = { action: 'DENY', direction: 'IN', source_type: 'CIDR', source_value: '203.0.113.9/32', protocol: 'any', ports: null, use_policy_interface_scope: true };
  assert.equal(threat.blocksSourceCompletely(deny), true);
  assert.equal(threat.blocksSourceCompletely({ ...deny, direction: 'BOTH' }), true);
  for (const change of [{ action: 'ALLOW' }, { direction: 'OUT' }, { direction: 'FORWARD' }, { protocol: 'tcp' }, { ports: '22' }, { source_type: 'TAG' },
    { use_policy_interface_scope: false, interface_scope_type: 'INTERFACE_NAME' }]) {
    assert.equal(threat.blocksSourceCompletely({ ...deny, ...change }), false, JSON.stringify(change));
  }
});

test('L-errors: a malformed URL or a NUL character is a 400, not a 500', async (t) => {
  const { mapError } = await load('lib/map-error.js');
  const express = (await import('express')).default;
  const app = express();
  app.get('/hosts/:id', (_q, res) => res.json({}));
  app.use((e, _q, res, _n) => { const m = mapError(e); res.status(m?.status ?? 500).json(m?.body ?? {}); });
  const server = app.listen(0, '127.0.0.1');
  await new Promise((r) => server.once('listening', r));
  t.after(() => server.close());
  const r = await fetch(`http://127.0.0.1:${server.address().port}/hosts/%zz`);
  assert.equal(r.status, 400);
  assert.equal((await r.json()).error, 'invalid_url');
  for (const code of ['22021', '22P05', '22P02']) assert.equal(mapError(Object.assign(new Error('x'), { code })).status, 400, code);
  assert.equal(mapError(new Error('x')), null);
});

test('L-recommendations: a deployed rule limited to one interface does not cover traffic on another', async () => {
  const { coveredByDeployedRule, ruleInterfaceNames } = await load('services/recommendation-engine.js');
  const nics = [{ name: 'eth0', role: 'mgmt' }, { name: 'eth1', role: 'data' }];
  const own = (type, v) => ({ use_policy_interface_scope: false, interface_scope_type: type, interface_scope_roles: v, interface_scope_names: v, version_scope_type: 'ALL_INTERFACES' });
  assert.equal(ruleInterfaceNames({ use_policy_interface_scope: true, version_scope_type: 'ALL_INTERFACES' }, nics), null);
  assert.deepEqual(ruleInterfaceNames({ use_policy_interface_scope: true, version_scope_type: 'INTERFACE_ROLE', version_scope_roles: ['data'] }, nics), ['eth1']);
  assert.deepEqual(ruleInterfaceNames(own('INTERFACE_NAME', ['eth0']), nics), ['eth0']);
  assert.equal(ruleInterfaceNames(own('ALL_INTERFACES', []), nics), null);
  const rule = { action: 'ALLOW', direction: 'IN', protocol: 'tcp', ports: '80', source_type: 'CIDR', source_value: '10.0.0.0/24' };
  const seen = (interfaces) => ({ direction: 'IN', protocol: 'tcp', port: 80, sourceType: 'CIDR', sourceValue: '10.0.0.0/24', interfaces });
  assert.equal(coveredByDeployedRule([rule], seen(['eth0'])), true);
  assert.equal(coveredByDeployedRule([{ ...rule, interfaces: ['eth1'] }], seen(['eth1'])), true);
  assert.equal(coveredByDeployedRule([{ ...rule, interfaces: ['eth1'] }], seen(['eth0', 'eth1'])), false);
});

test('L-known-hosts: a known_hosts path with a space stays one path for ssh', () => {
  const host = { hostname: 'h', ip: '10.0.0.1', port: 22, username: 'u', authMethod: 'key', privateKeyPath: '/k' };
  const args = executor.buildSshArgs(host, '/tmp/my dir/kh');
  const option = args.find((a) => a.startsWith('UserKnownHostsFile='));
  const r = spawnSync('ssh', ['-G', '-F', '/dev/null', '-o', option, 'h'], { encoding: 'utf8' });
  assert.match(r.stdout, /^userknownhostsfile "?\/tmp\/my dir\/kh"?$/m, r.stdout + r.stderr);
  assert.ok(executor.buildSshArgs(host, '/tmp/kh').includes('UserKnownHostsFile=/tmp/kh'));
});

test('L-ufw: marker words in a rule comment do not make the Segmentra block unreadable', () => {
  const script = `${executor.SEGMENTRA_MANAGER_PY.split("if __name__ ==")[0]}
base = '*filter\\n:ufw-before-input - [0:0]\\n-A ufw-before-input -j ACCEPT\\nCOMMIT\\n'
mine = BEGIN + '\\n-A ufw-before-input -m comment --comment "' + END + '" -j DROP\\n' + END + '\\n'
text = replace_block(base, mine)
assert block(text) == mine, block(text)
assert replace_block(text, mine) == text
assert BEGIN not in replace_block(text, '')
assert block(base) == ''
for bad in (BEGIN + '\\n', END + '\\n' + BEGIN + '\\n', mine + mine):
    try:
        block(bad)
    except RuntimeError:
        continue
    raise AssertionError(bad)
`;
  const r = spawnSync('python3', ['-'], { input: script, encoding: 'utf8' });
  assert.equal(r.status, 0, r.stderr);
});

test('L-bounded: an Ansible apply that hangs is stopped on the host; others keep their exit code and output', (t) => {
  const helper = fileURLToPath(new URL('../infra/ansible-runner/playbooks/files/segmentra-bounded.sh', import.meta.url));
  const run = (secs, ...cmd) => spawnSync('sh', [helper, String(secs), ...cmd], { encoding: 'utf8', timeout: 20000 });
  let r = run(10, 'sh', '-c', 'echo out; echo err >&2; exit 3');
  assert.deepEqual([r.status, r.stdout, r.stderr], [3, 'out\n', 'err\n']);
  if (spawnSync('sh', ['-c', 'command -v setsid || command -v timeout']).status !== 0) return t.diagnostic('no setsid or timeout here: the limit itself is tested on Linux');
  const started = Date.now();
  r = run(1, 'sh', '-c', 'sleep 15');
  assert.equal(r.status, 124, r.stderr);
  assert.ok(Date.now() - started < 10000);
  assert.match(r.stderr, /did not finish within 1 s/);
});

test('L-timestamp: a backup is found by the start of its name, and an ambiguous one is refused', (t) => {
  const script = fileURLToPath(new URL('../scripts/restore-previous-policy.sh', import.meta.url));
  const names = ['nft.ruleset.2026-03-18T11-46-05-9f3a', 'nft.ruleset.2026-03-18T11-46-59-aaaa', 'ufw.2026-03-19T08-00-00-bbbb.json', 'other.2026-03-20T08-00-00-cccc'];
  const run = (timestamp) => {
    const dir = temp(t);
    // The remote command runs here; sudo and ls are stand-ins that list the names.
    fs.writeFileSync(join(dir, 'ssh'), '#!/bin/bash\nexec bash -c "${@: -1}"\n', { mode: 0o755 });
    fs.writeFileSync(join(dir, 'sudo'), `#!/bin/bash\n[ "$2" = ls ] && printf '%s\\n' ${names.join(' ')}\nexit 0\n`, { mode: 0o755 });
    fs.writeFileSync(join(dir, 'hosts'), '10.0.0.1\n');
    return spawnSync('bash', [script, '--hosts', join(dir, 'hosts'), '--user', 'u', '--timestamp', timestamp, '--dry-run'], { encoding: 'utf8', env: { ...process.env, PATH: `${dir}:${process.env.PATH}`, SEGMENTRA_KNOWN_HOSTS: join(dir, 'k h') } }).stdout;
  };
  assert.match(run('2026-03-18T11-46-05-9f3a'), /nft\.ruleset\.2026-03-18T11-46-05-9f3a/);
  assert.match(run('2026-03-18T11-46-59'), /nft\.ruleset\.2026-03-18T11-46-59-aaaa/);
  assert.match(run('2026-03-19'), /ufw\.2026-03-19T08-00-00-bbbb\.json/);
  assert.match(run('2026-03-18T11-46'), /Several backups start with[\s\S]*9f3a[\s\S]*aaaa/);
  assert.match(run('2026-03-20'), /Backup not found/);
});

test('L-xtables-lock: iptables is called with -w only when it knows the option', (t) => {
  const probe = (stub) => {
    const dir = temp(t);
    fs.writeFileSync(join(dir, 'iptables'), `#!/bin/sh\n${stub}`, { mode: 0o755 });
    fs.writeFileSync(join(dir, 'iptables-restore'), '#!/bin/sh\ncat >/dev/null\nexit 0\n', { mode: 0o755 });
    const s = executor.SEGMENTRA_IPTABLES_SH;
    const part = `ipt=iptables; restore=iptables-restore\n${s.slice(s.indexOf('xt=$ipt\n'), s.indexOf('had_jump=0'))}echo "$xt|$rst"`;
    return spawnSync('/bin/sh', ['-c', part], { encoding: 'utf8', env: { ...process.env, PATH: `${dir}:${process.env.PATH}` } }).stdout.trim();
  };
  const policy = 'echo "-P INPUT ACCEPT"';
  assert.equal(probe(policy), 'iptables -w 10|iptables-restore -w 10');
  assert.equal(probe(`[ "$2" = 10 ] && exit 2\n${policy}`), 'iptables -w|iptables-restore -w 10');
  assert.equal(probe(`[ "$1" = -w ] && exit 2\n${policy}`), 'iptables|iptables-restore');
  assert.equal(probe('exit 4'), 'iptables -w 10|iptables-restore -w 10', 'lock busy: the option is known');
  assert.equal(probe('exit 0'), 'iptables|iptables-restore', 'a wrapper that accepts anything proves nothing');
});

test('L-web: sessions, lists and copying', () => {
  assert.match(web('lib/auth-provider.tsx'), /if \(lastToken\.current && !sameTokenUser\(previous, lastToken\.current\)\) setState/);
  assert.match(web('lib/api.ts'), /if \(getToken\(\) !== token\) return;\s+clearToken\(\);/, 'a late 401 of an old token does not sign out the new session');
  assert.match(web('components/RequireAuth.tsx'), /getToken\(\) !== token\) return;/);
  assert.match(web('pages/InventoryPage.tsx'), /loaded\.length === 0 && currentPage > lastPage/);
  assert.match(web('pages/InventoryPage.tsx'), /disabled=\{byRule\}/);
  assert.match(web('pages/DeploymentsPage.tsx'), /<option value="EXPIRED">/);
  assert.match(web('components/HostPolicyVisualization.tsx'), /No rules match the selected direction and filters/);
  assert.match(web('pages/PolicyVersionPage.tsx'), /if \(keepScope\) return;/);
  for (const f of ['components/ApiTokensDialog.tsx', 'pages/KubernetesPage.tsx', 'pages/PolicySetDetailPage.tsx']) {
    assert.doesNotMatch(web(f), /navigator\.clipboard/, `${f}: copyText works over plain HTTP too`);
  }
});

test('the Node.js versions the installers accept are the ones Vite runs on', async () => {
  const { readFileSync } = await import('node:fs');
  const { execFileSync } = await import('node:child_process');
  const read = (p) => readFileSync(new URL(`../${p}`, import.meta.url), 'utf8');
  assert.equal(JSON.parse(read('package.json')).engines.node, JSON.parse(read('node_modules/vite/package.json')).engines.node);
  const fn = read('install.sh').match(/^node_version_ok\(\) \{[\s\S]*?^\}/m)[0];
  const ok = (v) => execFileSync('bash', ['-c', `${fn}\nnode_version_ok "$1" && echo yes || echo no`, '_', v], { encoding: 'utf8' }).trim();
  for (const v of ['v20.19.0', '20.19.2+dfsg-1', 'v22.12.0', 'v24.1.0']) assert.equal(ok(v), 'yes', v);
  for (const v of ['v18.20.0', 'v20.18.1', 'v21.7.0', 'v22.11.0', '', '(none)']) assert.equal(ok(v), 'no', v);
});
