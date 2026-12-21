// Audit round 8: sessions, logs, drift and the access check. Peek at Logs cannot freeze the API (linear parser, capped
// lines), indirect iptables bypasses are drift, the access check compares addresses as addresses, the session-log
// download is capped locally, sessions restore with the backend they started with, a skipped restore collects the log
// before deleting it, viewers get no captured traffic, policy-test start checks the host, the host lock cannot be
// exhausted by waiters, mixed-facility syslog files are a last resort reported as unverified.
// No database, host or Docker: modules are loaded with an unreachable DATABASE_URL and the pool is stubbed.
// Run after `npm run build -w apps/api`: node --test --test-reporter=tap tests/audit-r8-sessions.test.mjs
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

process.env.DATABASE_URL ||= 'postgres://segmentra:unused@127.0.0.1:1/unused';
process.env.JWT_SECRET ||= 'audit-r8-sessions-test-secret-0123456789abcdef';
process.env.SEGMENTRA_KEK_B64 ||= Buffer.alloc(32, 7).toString('base64');

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const read = (p) => fs.readFileSync(path.join(root, p), 'utf8');
const DIST = process.env.SEGMENTRA_API_DIST
  ? new URL(`file://${process.env.SEGMENTRA_API_DIST.replace(/\/?$/, '/')}`)
  : new URL('../apps/api/dist/', import.meta.url);
const load = (p) => import(new URL(p, DIST).href);

const executor = await import('../packages/executor/dist/index.js');
const { pool } = await load('db/pool.js');
const parser = await load('services/log-parser.js');
const scheduler = await load('services/audit-scheduler.js');
const hostLock = await load('services/host-lock.js');
const forward = await load('services/forward-rules.js');
const access = await load('lib/session-data-access.js');
const ptSession = await load('lib/policy-test-session.js');
const policyTesting = await load('routes/policy-testing.js');
const troubleshoot = await load('routes/troubleshoot.js');
const compliance = await load('routes/compliance.js');

test.after(async () => {
  await hostLock.endHostLockPool().catch(() => {});
  await pool.end().catch(() => {});
});

function stubPool(handler = () => undefined) {
  const calls = [];
  const orig = { query: pool.query, connect: pool.connect };
  const q = async (sql, params = []) => {
    const text = typeof sql === 'string' ? sql : sql.text;
    calls.push({ sql: text, params });
    const r = (await handler(text, params)) ?? {};
    return { rows: r.rows ?? [], rowCount: r.rowCount ?? (r.rows ?? []).length };
  };
  pool.query = q;
  pool.connect = async () => ({ query: q, release() {} });
  calls.restore = () => { pool.query = orig.query; pool.connect = orig.connect; };
  return calls;
}
const mockRes = () => ({ statusCode: 200, status(c) { this.statusCode = c; return this; }, json(b) { this.body = b; return this; } });
function routeHandler(router, method, p) {
  const layer = router.stack.find((l) => l.route?.path === p && l.route.methods[method]);
  assert.ok(layer, `route ${method.toUpperCase()} ${p} exists`);
  return layer.route.stack[layer.route.stack.length - 1].handle;
}
const timed = (fn) => { const t = process.hrtime.bigint(); const r = fn(); return { r, ms: Number(process.hrtime.bigint() - t) / 1e6 }; };

const ID = {
  host: '22222222-2222-4222-8222-222222222222',
  host2: '22222222-2222-4222-8222-333333333333',
  version: '33333333-3333-4333-8333-333333333333',
  vlan: '44444444-4444-4444-8444-444444444444',
  session: '55555555-5555-4555-8555-555555555555',
  user: '11111111-1111-4111-8111-111111111111'
};

// ---- 1: Peek at Logs cannot freeze the API ------------------------------------------------------------------------

const REAL_LINES = [
  '2026-11-16T09:30:01.123456+01:00 web1 kernel: [ 1234.5] FW-AUDIT: ALLOW: catch-all: IN=eth0 OUT= MAC=00:11 SRC=10.0.0.5 DST=10.0.0.9 LEN=60 PROTO=TCP SPT=40000 DPT=443 SYN',
  'Nov 16 09:30:01 web1 kernel: SEGMENTRA: DENY default: IN=eth0 OUT= SRC=192.0.2.1 DST=10.0.0.9 LEN=40 PROTO=UDP SPT=53 DPT=5353',
  '2026-11-16T09:30:02+0000 web1 kernel: FW-AUDIT: DENY block legacy: svc: IN= OUT=eth1 SRC=2001:db8::1 DST=2001:db8::2 LEN=80 PROTO=TCP SPT=1 DPT=22',
  '2026-11-16T09:30:03 kernel: FW-AUDIT: ALLOW: establishe IN=eth0 OUT=eth1 SRC=10.1.0.1 DST=10.2.0.1 PROTO=ICMP TYPE=3 CODE=3 [SRC=10.2.0.1 DST=10.1.0.1 PROTO=UDP SPT=53 DPT=40000 ]',
  '2026-11-16T09:30:04 web1 kernel: FW-AUDIT: ACCEPT: x: y: IN=lo OUT= SRC=127.0.0.1 DST=127.0.0.1 PROTO=TCP SPT=1 DPT=2',
  '2026-11-16T09:30:05 web1 kernel: FW-AUDIT: DROP:: IN=eth0 OUT= SRC=10.0.0.1 DST=10.0.0.2 PROTO=2',
  '2026-11-16T09:30:06 web1 kernel: SEGMENTRA: ALLOW rule IN=x OUT= IN=eth9 OUT= SRC=10.0.0.1 DST=10.0.0.3 PROTO=TCP SPT=5 DPT=6',
  '2026-11-16T09:30:07 web1 kernel: FW-AUDIT: ALLOW: a[b: IN=eth0 OUT= SRC=10.0.0.1 DST=10.0.0.3 PROTO=TCP SPT=5 DPT=6 [unclosed'
];

// The patterns the parser used before (linear replacements must give the same answers).
const OLD_PREFIX = /^(?:FW-AUDIT|SEGMENTRA):\s*(ALLOW|ACCEPT|DENY|DROP)\b:?\s*(.*?):\s*(?=IN=|$)/;
function oldLastPair(text) {
  const g = /\bIN=(\S*)\s+OUT=(\S*)/g;
  let m; let last = null;
  while ((m = g.exec(text)) !== null) last = m;
  return last ? { index: last.index, inIf: last[1], outIf: last[2] } : null;
}

test('1: the linear helpers answer exactly like the old regexes (real and odd lines)', () => {
  const samples = [...REAL_LINES.map((l) => l.slice(l.search(/FW-AUDIT|SEGMENTRA:/))),
    'FW-AUDIT: ALLOW', 'FW-AUDIT: ALLOW:', 'FW-AUDIT: ALLOW: ', 'FW-AUDIT: DENY:x', 'FW-AUDIT: DENYX: a: IN=', 'SEGMENTRA: DROP a:b: c:  IN=x',
    'FW-AUDIT: ALLOW: lab\rel: IN=eth0 OUT=', 'FW-AUDIT: ALLOW:\r label: IN=eth0 OUT=', 'FW-AUDIT: ALLOW a b: IN=e OUT=', 'FW-AUDIT:ALLOW:: IN= OUT=',
    'xIN=a OUT=b IN=c\tOUT=d', 'IN=a  OUT= IN= OUT=z', 'IN=aIN=b OUT=c', '_IN=a OUT=b', 'IN= OUTX=1 IN=q OUT=r', 'IN= OUT=1'];
  // Random strings over the alphabet the patterns care about.
  const alphabet = ['F', 'W', '-', 'A', 'U', 'D', 'I', 'T', ':', ' ', 'IN=', 'OUT=', 'ALLOW', 'DENY', '\t', 'x', '[', ']', '\r'];
  let seed = 42;
  const rnd = (n) => { seed = (seed * 1103515245 + 12345) & 0x7fffffff; return seed % n; };
  for (let i = 0; i < 3000; i++) {
    let s = rnd(2) ? 'FW-AUDIT: ' : 'SEGMENTRA: ';
    s += ['ALLOW', 'DENY', 'DROP', 'ACCEPT', 'ALLOWX'][rnd(5)];
    for (let k = rnd(14); k > 0; k--) s += alphabet[rnd(alphabet.length)];
    samples.push(s);
  }
  for (const s of samples) {
    const old = OLD_PREFIX.exec(s);
    const now = parser.parseLogPrefix(s);
    assert.deepEqual(now && { action: now.action, label: now.label.trim() }, old && { action: old[1], label: old[2].trim() }, JSON.stringify(s));
    assert.deepEqual(parser.lastInterfacePair(s), oldLastPair(s), JSON.stringify(s));
    assert.equal(parser.stripBracketed(s), s.replace(/\[[^\]]*\]/g, ' '), JSON.stringify(s));
  }
  // Real lines still parse into the same entries (spot checks; tests/log-rule-names.test.mjs and r5/r6 cover more).
  const e = parser.parseFirewallLogs(REAL_LINES.join('\n'));
  assert.equal(e.length, 8);
  assert.deepEqual([e[0].direction, e[0].ruleLabel, e[0].destinationPort], ['IN', 'catch-all', 443]);
  assert.deepEqual([e[2].action, e[2].ruleLabel, e[2].direction, e[2].sourceIp], ['DENY', 'block legacy: svc', 'OUT', '2001:db8::1']);
  assert.deepEqual([e[3].direction, e[3].protocol, e[3].sourcePort], ['FORWARD', 'icmp', undefined]);
  assert.equal(e[6].inInterface, 'eth9', 'the last IN=/OUT= pair wins');
});

test('1: a crafted 200 KB line and thousands of crafted 4096-char lines parse in well under a second', () => {
  const prefix = '2026-11-16T09:30:01 h kernel: FW-AUDIT: ALLOW ';
  const crafted = [
    prefix + ':'.repeat(200_000),
    prefix + 'x: ' + 'IN=a'.repeat(50_000),
    prefix + 'x: IN=a OUT= ' + '['.repeat(200_000),
    prefix + 'x: IN=a OUT= SRC=' + 'a:'.repeat(100_000),
    prefix + ' '.repeat(200_000) + 'x'
  ];
  for (const line of crafted) {
    const { ms } = timed(() => parser.parseFirewallLogs(line));
    assert.ok(ms < 1000, `200 KB line took ${ms} ms`);
  }
  for (const make of [(i) => (prefix + ':'.repeat(5000)).slice(0, 4096 + (i % 3)), (i) => (prefix + 'x: ' + 'IN=a '.repeat(1000)).slice(0, 4096 - (i % 5)),
    () => (prefix + 'x: IN=a OUT= ' + '['.repeat(5000)).slice(0, 4096)]) {
    const text = Array.from({ length: 2000 }, (_, i) => make(i)).join('\n');
    const { ms } = timed(() => parser.parseFirewallLogs(text));
    assert.ok(ms < 1000, `2000 crafted 4096-char lines took ${ms} ms`);
  }
  // The session-log aggregator uses the same parser.
  const { ms } = timed(() => parser.aggregateFirewallLogText(crafted.join('\n')));
  assert.ok(ms < 1000, `aggregate took ${ms} ms`);
  assert.equal(parser.MAX_LOG_LINE_LENGTH, 4096);
});

test('1: readHostFirewallLogs caps what it collects and keeps (line count, line length)', () => {
  const longLine = 'x'.repeat(100_000);
  const out = ['noise before the marker', 'segmentra-log-source: journald', ...Array.from({ length: 5000 }, (_, i) => `${i} ${longLine}`)].join('\n');
  const { lines, source } = executor.parseFirewallLogOutput(out, 200);
  assert.equal(source, 'journald');
  assert.equal(lines.length, 400, 'at most 2 x max lines');
  assert.ok(lines.every((l) => l.length <= executor.FIREWALL_LOG_MAX_LINE_LENGTH));
  assert.equal(executor.parseFirewallLogOutput('segmentra-log-source: evil\nline', 5).source, 'none');
  assert.equal(executor.parseFirewallLogOutput('segmentra-log-source: mixed-log-file\nline', 5).source, 'mixed-log-file');
  assert.ok(executor.firewallLogOutputCap(1000) < 9 * 1024 * 1024, 'output collected for 1000 lines stays a few MB');
  const src = read('packages/executor/src/firewall-logs.ts');
  assert.match(src, /maxOutputBytes: firewallLogOutputCap\(max\)/);
});

// ---- 2: indirect bypasses ahead of the Segmentra jump --------------------------------------------------------------

const save = (rules, { input = 'ACCEPT', chains = [] } = {}) => ['*filter', `:INPUT ${input} [0:0]`, ':FORWARD DROP [0:0]', ':OUTPUT ACCEPT [0:0]',
  ':SEGMENTRA-IN - [0:0]', ':SEGMENTRA-OUT - [0:0]', ...chains.map((c) => `:${c} - [0:0]`), ...rules,
  '-A SEGMENTRA-IN -p tcp -m tcp --dport 22 -j RETURN', '-A SEGMENTRA-IN -j DROP', 'COMMIT', ''].join('\n');
const JUMPS = ['-A INPUT -j SEGMENTRA-IN', '-A OUTPUT -j SEGMENTRA-OUT'];

test('2: user-chain jumps, RETURN into an ACCEPT policy, gotos and OUTPUT accepts are bypasses', () => {
  const b = (rules, opts) => executor.iptablesBypassInfo(save(rules, opts)).bypassRules;
  assert.deepEqual(b([...JUMPS]), []);
  assert.deepEqual(b(['-A INPUT -j BYPASS', ...JUMPS, '-A BYPASS -s 10.0.0.0/8 -j ACCEPT'], { chains: ['BYPASS'] }), ['iptables: -A INPUT -j BYPASS']);
  // Nested: BYPASS -> DEEPER -> ACCEPT
  assert.deepEqual(b(['-A INPUT -p tcp -j BYPASS', ...JUMPS, '-A BYPASS -j DEEPER', '-A DEEPER -j ACCEPT'], { chains: ['BYPASS', 'DEEPER'] }), ['iptables: -A INPUT -p tcp -j BYPASS']);
  assert.deepEqual(b(['-A INPUT -s 192.0.2.0/24 -j RETURN', ...JUMPS]), ['iptables: -A INPUT -s 192.0.2.0/24 -j RETURN']);
  assert.deepEqual(b(['-A INPUT -s 192.0.2.0/24 -j RETURN', ...JUMPS], { input: 'DROP' }), [], 'RETURN into a DROP policy drops');
  assert.deepEqual(b(['-A INPUT -g BYPASS', ...JUMPS], { chains: ['BYPASS'] }), ['iptables: -A INPUT -g BYPASS'], 'goto an empty chain: the ACCEPT policy decides');
  assert.deepEqual(b(['-A INPUT -g BLOCK', ...JUMPS, '-A BLOCK -j DROP'], { chains: ['BLOCK'] }), [], 'goto a chain that always drops');
  assert.deepEqual(b(['-A INPUT -j SEGMENTRA-IN', '-A OUTPUT -d 203.0.113.9/32 -j ACCEPT', '-A OUTPUT -j SEGMENTRA-OUT']), ['iptables: -A OUTPUT -d 203.0.113.9/32 -j ACCEPT']);
  assert.deepEqual(b(['-A INPUT -p tcp -j NFQUEUE --queue-num 1', ...JUMPS]), ['iptables: -A INPUT -p tcp -j NFQUEUE --queue-num 1']);
  // Not bypasses: non-accepting targets, quoted text that looks like a target, Segmentra-equivalent accepts, fail2ban.
  assert.deepEqual(b([
    '-A INPUT -p tcp -j LOG --log-prefix "x -j ACCEPT "',
    '-A INPUT -m comment --comment "-j ACCEPT" -j DROP',
    '-A INPUT -s 198.51.100.1/32 -j REJECT --reject-with icmp-port-unreachable',
    '-A INPUT -j NFLOG --nflog-group 5',
    '-A INPUT -s 10.9.9.9/32',
    '-A INPUT -p tcp -m multiport --dports 22 -j f2b-sshd',
    '-A OUTPUT -o lo -j ACCEPT',
    '-A OUTPUT -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT',
    ...JUMPS,
    '-A f2b-sshd -s 203.0.113.5/32 -j REJECT --reject-with icmp-port-unreachable', '-A f2b-sshd -j RETURN'
  ], { chains: ['f2b-sshd'] }), []);
  assert.deepEqual(b(['-A INPUT -m conntrack ! --ctstate RELATED,ESTABLISHED -j ACCEPT', ...JUMPS]), ['iptables: -A INPUT -m conntrack ! --ctstate RELATED,ESTABLISHED -j ACCEPT']);
});

test('2: a stock Docker host (Docker re-inserted its FORWARD jumps above Segmentra) is not a bypass', () => {
  const docker = ['*filter', ':INPUT ACCEPT [0:0]', ':FORWARD DROP [0:0]', ':OUTPUT ACCEPT [0:0]', ':DOCKER - [0:0]', ':DOCKER-USER - [0:0]',
    ':DOCKER-FORWARD - [0:0]', ':DOCKER-CT - [0:0]', ':DOCKER-BRIDGE - [0:0]', ':DOCKER-ISOLATION-STAGE-1 - [0:0]', ':DOCKER-ISOLATION-STAGE-2 - [0:0]',
    ':SEGMENTRA-IN - [0:0]', ':SEGMENTRA-OUT - [0:0]', ':SEGMENTRA-FWD - [0:0]',
    '-A INPUT -j SEGMENTRA-IN', '-A FORWARD -j DOCKER-USER', '-A FORWARD -j DOCKER-FORWARD', '-A FORWARD -j SEGMENTRA-FWD', '-A OUTPUT -j SEGMENTRA-OUT',
    '-A DOCKER -d 172.17.0.2/32 ! -i docker0 -o docker0 -p tcp -m tcp --dport 80 -j ACCEPT',
    '-A DOCKER-BRIDGE -o docker0 -j DOCKER', '-A DOCKER-CT -o docker0 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT',
    '-A DOCKER-FORWARD -j DOCKER-CT', '-A DOCKER-FORWARD -j DOCKER-ISOLATION-STAGE-1', '-A DOCKER-FORWARD -j DOCKER-BRIDGE', '-A DOCKER-FORWARD -i docker0 -j ACCEPT',
    '-A DOCKER-ISOLATION-STAGE-1 -i docker0 ! -o docker0 -j DOCKER-ISOLATION-STAGE-2', '-A DOCKER-ISOLATION-STAGE-2 -o docker0 -j DROP',
    '-A DOCKER-USER -j SEGMENTRA-FWD', '-A DOCKER-USER -j RETURN', 'COMMIT', ''].join('\n');
  assert.deepEqual(executor.iptablesBypassInfo(docker).bypassRules, []);
  // Without the DOCKER-USER entry Docker's own jumps are still not reported, but a user rule in DOCKER-USER is.
  const noDu = docker.replace('-A DOCKER-USER -j SEGMENTRA-FWD\n', '-A DOCKER-USER -s 10.0.0.0/8 -j ACCEPT\n');
  assert.deepEqual(executor.iptablesBypassInfo(noDu).bypassRules, ['iptables: -A FORWARD -j DOCKER-USER']);
});

test('2: drift report wording covers every kind of bypass', () => {
  const r = compliance.applyBypassCheck({ status: 'compliant' }, { bypassRules: ['iptables: -A INPUT -j BYPASS'], jumpPosition: 2 });
  assert.equal(r.status, 'drifted');
  assert.equal(r.reason, 'bypass_possible');
  assert.match(r.message, /1 rule ahead of the Segmentra jump that can accept traffic \(the jump is rule 2\)/);
});

// ---- 3: access check compares addresses as addresses --------------------------------------------------------------

test('3: Swarm baseline of the access check mirrors the compiler', () => {
  const worker = { role: 'worker', peerCidrs: ['10.0.0.7', '10.0.0.8'], encryptedOverlay: false };
  assert.equal(troubleshoot.swarmBaselineMatch(worker, 'in', '10.0.0.7', 'udp', 4789), 'swarm_vxlan');
  assert.equal(troubleshoot.swarmBaselineMatch(worker, 'in', '10.0.0.7', 'tcp', 2377), null, 'workers do not accept 2377');
  assert.equal(troubleshoot.swarmBaselineMatch({ ...worker, role: 'manager' }, 'in', '10.0.0.8', 'tcp', 2377), 'swarm_manager');
  assert.equal(troubleshoot.swarmBaselineMatch(worker, 'out', '10.0.0.8', 'tcp', 2377), 'swarm_out_manager');
  assert.equal(troubleshoot.swarmBaselineMatch(worker, 'in', '10.0.0.9', 'tcp', 7946), null, 'not a peer');
  assert.equal(troubleshoot.swarmBaselineMatch(null, 'in', '10.0.0.7', 'tcp', 7946), null);
});

test('3: gatewaysProtecting matches addresses inside asset networks and other IPv6 spellings, skips legacy junk', async () => {
  const calls = stubPool((sql) => (/FROM iot_assets ia/.test(sql) ? { rows: [
    { id: 'g1', hostname: 'gw1', mgmt_ip: '10.0.0.1', asset_id: 'a1', asset_name: 'plc-net', ip_address: '192.168.10.0/24' },
    { id: 'g2', hostname: 'gw2', mgmt_ip: '10.0.0.2', asset_id: 'a2', asset_name: 'v6-dev', ip_address: '2001:DB8:0:0::10' },
    { id: 'g3', hostname: 'gw3', mgmt_ip: '10.0.0.3', asset_id: 'a3', asset_name: 'legacy', ip_address: 'not-an-ip' },
    { id: 'g4', hostname: 'gw4', mgmt_ip: '10.0.0.4', asset_id: 'a4', asset_name: 'host-bits', ip_address: '192.168.20.5/24' }
  ] } : undefined));
  try {
    assert.deepEqual((await forward.gatewaysProtecting('192.168.10.77')).map((g) => g.asset_id), ['a1']);
    assert.deepEqual((await forward.gatewaysProtecting('2001:db8::10')).map((g) => g.asset_id), ['a2']);
    assert.deepEqual((await forward.gatewaysProtecting('192.168.20.5')).map((g) => g.asset_id), ['a4']);
    assert.deepEqual((await forward.gatewaysProtecting('192.168.20.6')).map((g) => g.asset_id), [], 'a legacy host-bits value is that one device');
    assert.ok(!('ip_address' in (await forward.gatewaysProtecting('192.168.10.1'))[0]));
    assert.ok(!calls.some((c) => /split_part/.test(c.sql)));
  } finally {
    calls.restore();
  }
});

function simDb({ destHost, mgmtSubnet = '10.0.0.0/24', swarm = null, peers = [] }) {
  return (sql, params) => {
    if (/FROM hosts WHERE mgmt_ip IS NOT NULL AND host\(mgmt_ip\) = host\(\$1::inet\)/.test(sql)) return { rows: params[0] === destHost.lookup ? [destHost.row] : [] };
    if (/firewall_audit_sessions WHERE host_id/.test(sql)) return { rows: [] };
    if (/dh\.status = 'SUCCEEDED'/.test(sql) && /LIMIT 1/.test(sql)) return { rows: [{ policy_version_id: ID.version, deployment_id: 'd1', version_number: 1, version_status: 'DEPLOYED', policy_set_name: 'ps' }] };
    if (/FROM policy_rules WHERE policy_version_id/.test(sql)) return { rows: [] };
    if (/FROM system_settings WHERE key='management_vlan_id'/.test(sql)) return { rows: [{ value: ID.vlan }] };
    if (/SELECT name, subnet FROM vlans/.test(sql)) return { rows: [{ name: 'mgmt', subnet: mgmtSubnet }] };
    if (/SELECT swarm_cluster, swarm_role/.test(sql)) return { rows: [{ swarm_cluster: swarm?.cluster ?? null, swarm_role: swarm?.role ?? null, swarm_encrypted_overlay: false, docker_published_ports: false }] };
    if (/WHERE swarm_cluster = \$1 AND id <> \$2/.test(sql)) return { rows: peers.map((addr) => ({ addr })) };
    if (/FROM iot_assets ia/.test(sql)) return { rows: [] };
  };
}
async function simulate(body) {
  const res = mockRes();
  await routeHandler(troubleshoot.troubleshootRouter, 'post', '/simulate-communication')({ body, auth: { roles: ['operator'] } }, res);
  return res;
}

test('3: access check finds hosts by address, applies the per-family SSH fallback and the Swarm baseline', async () => {
  // IPv6 host, management VLAN IPv4 only: the compiler accepts SSH from any IPv6 source (fallbackV6).
  let calls = stubPool(simDb({ destHost: { lookup: '2001:DB8:0:0::5', row: { id: ID.host, hostname: 'web6', mgmt_ip: '2001:db8::5', ssh_port: 22 } } }));
  try {
    const r = await simulate({ sourceIp: '2001:db8::99', destIp: '2001:DB8:0:0::5', protocol: 'tcp', destPort: 22 });
    assert.equal(r.statusCode, 200, JSON.stringify(r.body));
    assert.equal(r.body.destHost.hostname, 'web6');
    assert.equal(r.body.destination.decidedBy, 'baseline');
    assert.equal(r.body.verdict, 'allowed');
    const r2 = await simulate({ sourceIp: '2001:db8::99', destIp: '2001:DB8:0:0::5', protocol: 'tcp', destPort: 80 });
    assert.equal(r2.body.verdict, 'blocked', 'default DROP still applies to other ports');
  } finally {
    calls.restore();
  }
  // Swarm worker: VXLAN from a peer is accepted ahead of the policy's default drop.
  calls = stubPool(simDb({ destHost: { lookup: '10.0.0.20', row: { id: ID.host, hostname: 'worker1', mgmt_ip: '10.0.0.20', ssh_port: 22 } }, swarm: { cluster: 'c1', role: 'worker' }, peers: ['10.0.0.21'] }));
  try {
    const ok = await simulate({ sourceIp: '10.0.0.21', destIp: '10.0.0.20', protocol: 'udp', destPort: 4789 });
    assert.equal(ok.body.destination.decidedBy, 'baseline', JSON.stringify(ok.body));
    assert.equal(ok.body.verdict, 'allowed');
    const no = await simulate({ sourceIp: '10.0.0.99', destIp: '10.0.0.20', protocol: 'udp', destPort: 4789 });
    assert.equal(no.body.verdict, 'blocked', 'not a peer');
  } finally {
    calls.restore();
  }
});

// ---- 4: the session-log download cap is enforced locally ----------------------------------------------------------

test('4: downloads stop at the cap on this side and leave no partial file on failure', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'seg-r8-'));
  try {
    const big = path.join(dir, 'big');
    let r = await executor.spawnWithTimeout(process.execPath, ['-e', "const b=Buffer.alloc(65536,120);let n=0;const w=()=>{while(n<200){n++;if(!process.stdout.write(b))return process.stdout.once('drain',w);}};w();"],
      { stdoutFile: { path: big, maxBytes: 100_000 }, timeoutMs: 20_000 });
    assert.equal(r.exitCode, 0);
    assert.equal(r.capped, true);
    assert.equal(fs.statSync(big).size, 100_000);
    assert.equal(r.stdout, '');
    const small = path.join(dir, 'small');
    r = await executor.spawnWithTimeout(process.execPath, ['-e', "process.stdout.write('hello')"], { stdoutFile: { path: small, maxBytes: 100 }, timeoutMs: 20_000 });
    assert.equal(r.capped, undefined);
    assert.equal(fs.readFileSync(small, 'utf8'), 'hello');
    assert.equal((fs.statSync(small).mode & 0o777).toString(8), '600');
    r = await executor.spawnWithTimeout(process.execPath, ['-e', '1'], { stdoutFile: { path: path.join(dir, 'missing', 'x'), maxBytes: 1 }, timeoutMs: 20_000 });
    assert.equal(r.exitCode, 1);

    // sshDownloadCapped through a fake ssh on PATH: a failed transfer leaves no file, a capped one keeps maxBytes.
    const bin = path.join(dir, 'bin');
    fs.mkdirSync(bin);
    fs.writeFileSync(path.join(bin, 'ssh'), '#!/bin/sh\nhead -c 300000 /dev/zero | tr "\\0" x\nexit "${FAKE_SSH_EXIT:-0}"\n', { mode: 0o755 });
    const oldPath = process.env.PATH;
    process.env.PATH = `${bin}:${oldPath}`;
    const host = { hostname: 'h', ip: '127.0.0.1', port: 22, username: 'u', privateKeyPath: path.join(dir, 'key') };
    const known = path.join(dir, 'known_hosts');
    try {
      const out = path.join(dir, 'dl');
      r = await executor.sshDownloadCapped(host, '.segmentra-audit-dl-x', out, 1000, { knownHostsPath: known, timeoutMs: 20_000 });
      assert.equal(r.exitCode, 0, r.stderr);
      assert.equal(r.capped, true);
      assert.equal(fs.statSync(out).size, 1000);
      process.env.FAKE_SSH_EXIT = '3';
      const out2 = path.join(dir, 'dl2');
      r = await executor.sshDownloadCapped(host, '.segmentra-audit-dl-x', out2, 10_000_000, { knownHostsPath: known, timeoutMs: 20_000 });
      assert.equal(r.exitCode, 3);
      assert.equal(fs.existsSync(out2), false, 'partial file removed');
    } finally {
      process.env.PATH = oldPath;
      delete process.env.FAKE_SSH_EXIT;
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
  const src = read('packages/executor/src/audit-ssh.ts');
  const fn = src.slice(src.indexOf('export async function retrieveAuditLogs'));
  assert.match(fn, /sshDownloadCapped\(host, dlName, localLogPath, maxBytes, opts\)/);
  assert.doesNotMatch(fn, /scpDownload\(/);
  assert.match(fn, /if \(!ok\) \{[\s\S]*?fs\.rmSync\(localLogPath/);
});

// ---- 5: sessions restore with the backend they started with -------------------------------------------------------

test('5: the session backend replaces the host backend for restores; both starts record it', () => {
  assert.deepEqual(scheduler.withSessionBackend({ firewall_backend: 'nftables', session_backend: 'iptables' }).firewall_backend, 'iptables');
  assert.equal(scheduler.withSessionBackend({ firewall_backend: 'nftables', session_backend: null }).firewall_backend, 'nftables', 'sessions from before 057');
  const cred = { authMethod: 'key', privateKeyPath: '/k', username: 'u', sudo: { mode: 'NOPASSWD' }, cleanup() {} };
  assert.equal(scheduler.buildAuditHost(scheduler.withSessionBackend({ hostname: 'h', mgmt_ip: '10.0.0.1', firewall_backend: 'nftables', session_backend: 'iptables' }), cred).backend, 'iptables');
  assert.match(read('packages/db/migrations/057_session_backend.sql'), /ALTER TABLE firewall_audit_sessions ADD COLUMN IF NOT EXISTS session_backend text;[\s\S]*ALTER TABLE policy_test_sessions ADD COLUMN IF NOT EXISTS session_backend text;/);
  assert.match(read('apps/api/src/services/audit-scheduler.ts'), /const host = buildAuditHost\(withSessionBackend\(session\), cred\);/);
  assert.match(read('apps/api/src/lib/policy-test-session.ts'), /const auditHost = buildAuditHost\(withSessionBackend\(session\), cred\);/);
  assert.match(read('apps/api/src/routes/troubleshoot.ts'), /UPDATE firewall_audit_sessions SET session_backend = \$2 WHERE id = \$1/);
  assert.match(read('apps/api/src/routes/policy-testing.ts'), /UPDATE policy_test_sessions SET session_backend = \$2 WHERE id = \$1/);
});

// ---- 6: a skipped restore collects the log before deleting it; a peek never deletes it -------------------------------

test('6: log collection comes before the cleanup of a skipped restore; peeks keep the host copy', () => {
  for (const f of ['apps/api/src/services/audit-scheduler.ts', 'apps/api/src/lib/policy-test-session.ts']) {
    const src = read(f);
    const collect = src.indexOf('await collectSessionLog(');
    const cleanup = src.indexOf('await cleanupSessionArtifacts(');
    assert.ok(collect > 0 && cleanup > collect, `${f}: collect before cleanup`);
  }
  assert.match(read('apps/api/src/routes/policy-testing.ts'), /collectSessionLog\(auditHost, session\.log_file_path, `policy-test-peek-\$\{session\.id\}`, \{ remove: false \}\)/);
  assert.match(read('apps/api/src/services/audit-scheduler.ts'), /remove: opts\.remove \?\? 'auto'/);
});

// ---- 7: viewers see no captured traffic ----------------------------------------------------------------------------

const sessionRow = (logKey) => ({
  id: ID.session, status: 'COMPLETED', backup_path: '/var/lib/segmentra/backups/x', log_file_path: '/var/log/segmentra-test-h.log',
  hostname: 'h', analysis_results: { summary: { matched: 1, totalFlows: 1 }, matchedFlows: [{ flow: { sourceIp: '10.0.0.1' } }] },
  log_meta: { entryCount: 1, flowCount: 1, logWarning: 'w', sampleLines: ['raw kernel line'] },
  log_entries: [{ sourceIp: '10.0.0.1' }], log_flows: [{ sourceIp: '10.0.0.1', count: 3 }], logKey
});

test('7: session details and logs are redacted for viewers, complete for operators', async () => {
  const cases = [
    [policyTesting.policyTestingRouter, '/sessions/:id', 'raw_log_data', 'session'],
    [troubleshoot.troubleshootRouter, '/audit/sessions/:id', 'log_data', 'session'],
    [policyTesting.policyTestingRouter, '/sessions/:id/logs', null, 'logData'],
    [troubleshoot.troubleshootRouter, '/audit/sessions/:id/logs', null, 'logData']
  ];
  for (const [router, p, logKey, top] of cases) {
    const calls = stubPool(() => ({ rows: [sessionRow()] }));
    try {
      const viewer = mockRes();
      await routeHandler(router, 'get', p)({ params: { id: ID.session }, query: {}, auth: { roles: ['viewer'] } }, viewer);
      assert.equal(viewer.statusCode, 200, p);
      const body = viewer.body[top];
      const log = logKey ? body[logKey] : body;
      assert.deepEqual([log.entries, log.flows, log.sampleLines], [[], [], []], p);
      assert.equal(log.entryCount, 1, `${p}: counts stay`);
      if (logKey) {
        assert.equal(body.backup_path, undefined);
        assert.equal(body.log_file_path, undefined);
        assert.equal(body.restricted, true);
        if ('analysis_results' in body) assert.deepEqual(Object.keys(body.analysis_results).sort(), ['restricted', 'rulesChangedSinceTest', 'summary']);
      } else {
        assert.equal(viewer.body.restricted, true);
      }
      const op = mockRes();
      await routeHandler(router, 'get', p)({ params: { id: ID.session }, query: {}, auth: { roles: ['operator'] } }, op);
      const full = logKey ? op.body[top][logKey] : op.body[top];
      assert.equal(full.flows.length, 1, `${p}: operators see flows`);
      if (logKey) assert.equal(op.body[top].backup_path, '/var/lib/segmentra/backups/x');
    } finally {
      calls.restore();
    }
  }
  assert.equal(access.canSeeSessionTraffic({ roles: ['approver'] }), true);
  assert.equal(access.canSeeSessionTraffic({ roles: ['viewer'] }), false);
  assert.equal(access.canSeeSessionTraffic(undefined), false);
});

test('7: session lists drop the host paths for viewers', async () => {
  for (const [router, p] of [[policyTesting.policyTestingRouter, '/sessions'], [troubleshoot.troubleshootRouter, '/audit/sessions']]) {
    const calls = stubPool((sql) => (/count\(\*\)/.test(sql) ? { rows: [{ n: 1 }] } : { rows: [{ id: 'a', backup_path: '/b', log_file_path: '/l', status: 'RUNNING' }] }));
    try {
      const res = mockRes();
      await routeHandler(router, 'get', p)({ query: {}, auth: { roles: ['viewer'] } }, res);
      assert.deepEqual(res.body.sessions, [{ id: 'a', status: 'RUNNING' }], p);
      const op = mockRes();
      await routeHandler(router, 'get', p)({ query: {}, auth: { roles: ['operator'] } }, op);
      assert.equal(op.body.sessions[0].backup_path, '/b');
    } finally {
      calls.restore();
    }
  }
});

// ---- 8: policy-test start checks the host --------------------------------------------------------------------------

test('8: policy-test start needs an enabled host with a management address; buildAuditHost never targets "null"', async () => {
  for (const [host, status, error] of [[{ enabled: false, mgmt_ip: '10.0.0.5' }, 409, 'host_disabled'], [{ enabled: true, mgmt_ip: null }, 400, 'host_without_mgmt_ip']]) {
    const calls = stubPool((sql) => (/FROM hosts h LEFT JOIN vlans/.test(sql) ? { rows: [{ id: ID.host, hostname: 'h', ...host }] } : undefined));
    try {
      const res = mockRes();
      await routeHandler(policyTesting.policyTestingRouter, 'post', '/start')({ body: { policyVersionId: ID.version, hostId: ID.host, durationMinutes: 5 }, auth: { userId: ID.user, roles: ['operator'] } }, res);
      assert.equal(res.statusCode, status);
      assert.equal(res.body.error, error);
      assert.ok(!calls.some((c) => /INSERT INTO policy_test_sessions/.test(c.sql)), 'nothing recorded');
    } finally {
      calls.restore();
    }
  }
  const cred = { authMethod: 'key', privateKeyPath: '/k', username: 'u', sudo: { mode: 'NOPASSWD' }, cleanup() {} };
  assert.throws(() => ptSession.buildAuditHost({ hostname: 'h', mgmt_ip: null }, cred), /has no management IP/);
  assert.equal(ptSession.buildAuditHost({ hostname: 'h', mgmt_ip: '10.0.0.5/32' }, cred).ip, '10.0.0.5');
});

// ---- 9: lock waiters are bounded; the try path has its own pool -----------------------------------------------------

test('9: at most HOST_LOCK_MAX_WAITERS operations wait for one host; further ones fail at once', async () => {
  const max = hostLock.HOST_LOCK_MAX_WAITERS;
  // The database is unreachable, so each waiter is pending on its connection attempt (refused soon after).
  const pending = Array.from({ length: max }, () => hostLock.acquireHostLock(ID.host2).catch((e) => e));
  assert.equal(hostLock.hostLockWaiters(ID.host2), max);
  await assert.rejects(hostLock.acquireHostLock(ID.host2), (e) => e instanceof hostLock.HostLockBusyError && e instanceof hostLock.HostLockTimeoutError && /already waiting/.test(e.message));
  await assert.rejects(hostLock.acquireHostLocks([ID.host, ID.host2]), hostLock.HostLockBusyError);
  assert.equal(hostLock.hostLockWaiters(ID.host), 0, 'a refused multi-host request counts nowhere');
  await Promise.all(pending);
  assert.equal(hostLock.hostLockWaiters(ID.host2), 0, 'waiters are released after failing');
  const src = read('apps/api/src/services/host-lock.ts');
  assert.match(src, /client = await tryLockPool\.connect\(\);\n    \}\n  \} catch \(e\) \{\n    if \(isLockTimeout\(e\)\) return null;/);
  assert.match(src, /connectionTimeoutMillis: TRY_CONNECT_TIMEOUT_MS/);
});

// ---- 10: mixed-facility syslog files are a last resort and unverified ----------------------------------------------

test('10: general syslog files are read only without any kernel-only source and reported as unverified', () => {
  const fl = read('packages/executor/src/firewall-logs.ts');
  assert.match(fl, /if \[ ! -s "\$seg_out" \] && \[ "\$seg_kernel_src" = 0 \]; then/);
  assert.match(fl, /journalctl -k -q --no-pager -n 1 2>\/dev\/null\)" \]; then seg_kernel_src=1/);
  assert.match(fl, /unverified: true/);
  const au = read('packages/executor/src/audit-ssh.ts');
  assert.match(au, /if \[ "\$seg_kernel_src" = 0 \] && ! grep -Eq \$\{KERNEL_LINE\} "\$seg_tmp"/);
  assert.match(au, /echo "unverified mixed-log-file" >> "\$seg_new"/);
  assert.deepEqual(executor.MIXED_LOG_FILES, ['/var/log/messages', '/var/log/syslog']);
  assert.equal(executor.KERNEL_ONLY_LOG_FILE, '/var/log/kern.log');
  assert.match(executor.UNVERIFIED_LOG_SOURCE_MESSAGE, /unverified/);
  assert.match(read('apps/api/src/routes/compliance.ts'), /unverified: !!read\.unverified/);
  assert.match(read('apps/api/src/services/audit-scheduler.ts'), /retrieved\.logSource === 'mixed-log-file'/);
});

// ---- 11: when a deployment's rules reached the host ----------------------------------------------------------------

test('11: deploymentSucceededSince uses applied_at when recorded', async () => {
  const calls = stubPool(() => ({ rows: [{ '?column?': 1 }] }));
  try {
    assert.equal(await hostLock.deploymentSucceededSince(ID.host, new Date()), true);
    assert.match(calls[0].sql, /COALESCE\(dh\.applied_at, dh\.finished_at, d\.finished_at, d\.created_at\) > \$2/);
  } finally {
    calls.restore();
  }
});
