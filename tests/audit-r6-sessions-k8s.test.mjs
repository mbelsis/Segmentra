// Audit round 6 (fixer G): learning / policy-test sessions, troubleshoot, compliance host status, Kubernetes.
// Run after a build: node --test tests/audit-r6-sessions-k8s.test.mjs
// No database or cluster is needed: modules are loaded with an unreachable DATABASE_URL and the pool is stubbed.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';

process.env.DATABASE_URL ||= 'postgres://segmentra:unused@127.0.0.1:1/unused';
process.env.JWT_SECRET ||= 'audit-r6-sessions-test-secret-0123456789abcdef';
process.env.SEGMENTRA_KEK_B64 ||= Buffer.alloc(32, 7).toString('base64');

const DIST = process.env.SEGMENTRA_API_DIST
  ? new URL(`file://${process.env.SEGMENTRA_API_DIST.replace(/\/?$/, '/')}`)
  : new URL('../apps/api/dist/', import.meta.url);
const load = (p) => import(new URL(p, DIST).href);

const { pool } = await load('db/pool.js');
const parser = await load('services/log-parser.js');
const scheduler = await load('services/audit-scheduler.js');
const analyzer = await load('services/policy-test-analyzer.js');
const compliance = await load('routes/compliance.js');
const policyTesting = await load('routes/policy-testing.js');
const k8s = await load('routes/kubernetes.js');
const { endHostLockPool } = await load('services/host-lock.js');

test.after(async () => {
  await endHostLockPool().catch(() => {});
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

const KLINE = (i, extra = '') =>
  `2026-11-16T09:30:${String(i % 60).padStart(2, '0')}.000000+00:00 host kernel: [ 1234.5] FW-AUDIT: ALLOW: catch-all: IN=eth0 OUT= SRC=10.0.${Math.floor(i / 256) % 256}.${i % 256} DST=172.17.0.2 LEN=60 PROTO=TCP SPT=${1024 + (i % 60000)} DPT=443 SYN${extra}`;

// ---- G-06: only kernel netfilter lines ---------------------------------------------------------------------------

test('G-06: lines a user or service writes with the marker are not parsed; kernel formats are', () => {
  const forged = [
    'Nov 16 09:30:00 host app: FW-AUDIT: ALLOW: catch-all: IN=eth0 OUT= SRC=203.0.113.66 DST=172.17.0.9 PROTO=TCP SPT=40000 DPT=5432',
    'Nov 16 09:30:00 host nobody[123]: FW-AUDIT: ALLOW: catch-all: IN=eth0 OUT= SRC=203.0.113.66 DST=172.17.0.9 PROTO=TCP SPT=1 DPT=22',
    // non-kernel field layout (old fallback)
    'Nov 16 09:30:00 host kernel: FW-AUDIT hello src=198.51.100.7 dport 3306 meta l4proto tcp',
    // kernel tag but no SRC=/DST=
    'Nov 16 09:30:00 host kernel: FW-AUDIT: ALLOW: catch-all: IN=eth0 OUT= PROTO=TCP',
  ];
  assert.deepEqual(parser.parseFirewallLogs(forged.join('\n')), []);
  const ok = [
    'Nov  1 10:00:00 h kernel: [123.4] FW-AUDIT: ALLOW: catch-all: IN=eth0 OUT= SRC=10.0.0.1 DST=10.0.0.2 PROTO=TCP SPT=5 DPT=22',
    '2026-11-01T10:00:00+0100 host kernel: FW-AUDIT: ALLOW: catch-all: IN=eth0 OUT= SRC=10.0.0.1 DST=10.0.0.2 PROTO=UDP SPT=5 DPT=53',
    // dmesg converted by the executor (timestamp only, no tag)
    '2026-11-01T10:00:00+0100 FW-AUDIT: DENY x: IN= OUT=eth0 SRC=10.0.0.2 DST=10.0.0.9 PROTO=TCP SPT=5 DPT=443',
    'Nov  1 10:00:00 h kernel: SEGMENTRA: DENY default: IN=eth0 OUT= SRC=10.0.0.7 DST=10.0.0.2 PROTO=TCP SPT=5 DPT=23',
  ];
  const e = parser.parseFirewallLogs(ok.join('\n'));
  assert.equal(e.length, 4);
  assert.deepEqual(e.map((x) => x.logPrefix), ['FW-AUDIT', 'FW-AUDIT', 'FW-AUDIT', 'SEGMENTRA']);
  assert.equal(e[2].direction, 'OUT');
  assert.ok(e.every((x) => !('rawLine' in x)), 'entries carry no raw line');
  assert.equal(parser.isKernelLogPreamble('Nov  1 10:00:00 h kernel: [ 12.5] '), true);
  assert.equal(parser.isKernelLogPreamble('Nov  1 10:00:00 h sudo: '), false);
});

// ---- G-01: bounded aggregation ----------------------------------------------------------------------------------

test('G-01: streaming aggregation of a session log file is bounded (bytes, flows, samples, long lines)', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'g6-log-'));
  try {
    const f = path.join(dir, 'session.log');
    const out = fs.createWriteStream(f);
    for (let i = 0; i < 60000; i++) out.write(`${KLINE(i)}\n`);
    out.write(`${'x'.repeat(200_000)} FW-AUDIT ${'y'.repeat(50_000)}\n`); // over-long garbage line
    out.write(`${KLINE(1)}\n`);
    await new Promise((r) => out.end(r));
    const size = fs.statSync(f).size;

    const limits = { ...parser.SESSION_LOG_LIMITS, maxBytes: size, maxFlows: 1000, maxSampleEntries: 20, maxSampleLines: 5 };
    const r = await parser.aggregateFirewallLogFile(f, limits);
    assert.equal(r.entryCount, 60001);
    assert.equal(r.truncated, false);
    assert.equal(r.flows.length, 1000);
    assert.equal(r.flowCount, 1000);
    assert.equal(r.flowsTruncated, true);
    assert.equal(r.droppedFlowEntries, 60001 - r.flows.reduce((n, fl) => n + fl.count, 0));
    assert.equal(r.entries.length, 20);
    assert.equal(r.sampleLines.length, 5);
    assert.ok(r.sampleLines.every((l) => l.length <= 1000));
    assert.equal(r.bytesRead, size);

    const capped = await parser.aggregateFirewallLogFile(f, { ...limits, maxBytes: 1_000_000 });
    assert.equal(capped.truncated, true);
    assert.ok(capped.bytesRead <= 1_000_000);
    assert.ok(capped.entryCount > 1000 && capped.entryCount < 60001);

    // Same result as the in-memory path for a small input.
    const text = Array.from({ length: 50 }, (_, i) => KLINE(i % 7)).join('\n');
    fs.writeFileSync(f, text);
    const a = await parser.aggregateFirewallLogFile(f, limits);
    const b = parser.aggregateFirewallLogText(text, limits);
    assert.deepEqual(a.flows, b.flows);
    assert.equal(a.entryCount, 50);
    // Stored size stays small whatever the log size: the serialised result of the big run is far below the input.
    assert.ok(JSON.stringify(r).length < size / 10);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('G-01: groupCommunicationFlows still groups entries the old way', () => {
  const e = parser.parseFirewallLogs([KLINE(1), KLINE(1), KLINE(2)].join('\n'));
  const flows = parser.groupCommunicationFlows(e);
  assert.equal(flows.length, 2);
  assert.equal(flows[0].count, 2);
});

test('G-01: list summary SQL never selects the entries/flows arrays; page params are clamped', () => {
  const sql = parser.sessionLogSummarySql('fas.log_data');
  assert.ok(!/->\s*'entries'\s*\)?\s*AS/.test(sql));
  assert.match(sql, /jsonb_array_length\(fas\.log_data->'entries'\)/); // counted, not returned
  assert.ok(!parser.SESSION_LOG_SUMMARY_KEYS.includes('entries'));
  assert.ok(!parser.SESSION_LOG_SUMMARY_KEYS.includes('flows'));
  assert.ok(!parser.SESSION_LOG_SUMMARY_KEYS.includes('sampleLines'));
  assert.deepEqual(parser.sessionLogPage({ entryLimit: '99999', flowLimit: '-3', entryOffset: 'x' }), { entryOffset: 0, entryLimit: 1000, flowOffset: 0, flowLimit: 0 });
  assert.deepEqual(policyTesting.listPage({ limit: '5000', offset: '-1' }), { limit: 50, offset: 0 });
  assert.deepEqual(policyTesting.listPage({ limit: '10', offset: '20' }), { limit: 10, offset: 20 });
  // Old rows' raw lines are stripped from a page.
  const page = parser.pagedSessionLog({ log_meta: { entryCount: 1 }, log_entries: [{ sourceIp: '1.2.3.4', rawLine: 'secret' }], log_flows: [] }, 'log', parser.sessionLogPage({}));
  assert.deepEqual(page.entries, [{ sourceIp: '1.2.3.4' }]);
});

test('G-01: GET /policy-test/sessions selects no log arrays, is limited, and pages', async () => {
  const calls = stubPool((sql) => (/count\(\*\)/.test(sql) ? { rows: [{ n: 3 }] } : { rows: [{ id: 'a' }, { id: 'b' }] }));
  try {
    const res = mockRes();
    await routeHandler(policyTesting.policyTestingRouter, 'get', '/sessions')({ query: { limit: '1' }, auth: { roles: ['viewer'] } }, res);
    assert.equal(res.statusCode, 200);
    assert.deepEqual(res.body.sessions, [{ id: 'a' }]);
    assert.equal(res.body.hasMore, true);
    assert.equal(res.body.total, 3);
    const list = calls.find((c) => /FROM policy_test_sessions pts\s+JOIN hosts/.test(c.sql) && /LIMIT/.test(c.sql));
    assert.ok(!/pts\.\*/.test(list.sql), 'no pts.*');
    assert.deepEqual(list.params.slice(-2), [2, 0]);
  } finally {
    calls.restore();
  }
});

test('G-01 / audit-r4 compatibility: finalAuditLogData keeps the larger stored log and its counters', () => {
  const stored = { entries: [1], entryCount: 500, flows: ['a'], flowCount: 1, truncated: true, restore: { attempts: 2 } };
  const kept = scheduler.finalAuditLogData(stored, { entries: [1, 2], entryCount: 2, flows: ['a', 'b'] }, { logWarning: 'w' });
  assert.equal(kept.entryCount, 500);
  assert.deepEqual(kept.flows, ['a']);
  assert.equal(kept.truncated, true);
  assert.equal(kept.logWarning, 'w');
  assert.equal(kept.restore, undefined, 'bookkeeping of the old row is not carried over by the log keys');
  const replaced = scheduler.finalAuditLogData(stored, { entries: [], entryCount: 900, flows: [] });
  assert.equal(replaced.entryCount, 900);
});

// ---- G-02: shared backoff / notification thresholds ---------------------------------------------------------------

test('G-02: restore backoff 2,4,8..60 min and notification at the 3rd and every 10th failure (both kinds)', () => {
  assert.deepEqual([1, 2, 3, 4, 5, 6, 7, 20].map(scheduler.restoreBackoffMinutes), [2, 4, 8, 16, 32, 60, 60, 60]);
  assert.deepEqual([1, 2, 3, 4, 10, 11, 20].map(scheduler.shouldNotifyRestoreFailure), [false, false, true, false, true, false, true]);
});

// ---- G-03: bypass rules make the host drifted ---------------------------------------------------------------------

test('G-03: ACCEPT rules ahead of the jump turn compliant into drifted (reason bypass_possible)', () => {
  const r = compliance.applyBypassCheck({ status: 'compliant' }, { bypassRules: ['iptables: -A INPUT -p tcp -j ACCEPT'], jumpPosition: 2 });
  assert.equal(r.status, 'drifted');
  assert.equal(r.reason, 'bypass_possible');
  assert.deepEqual(r.bypassRules, ['iptables: -A INPUT -p tcp -j ACCEPT']);
  assert.match(r.message, /rule 2/);
  assert.equal(compliance.applyBypassCheck({ status: 'compliant' }, { bypassRules: [] }).status, 'compliant');
  assert.equal(compliance.applyBypassCheck({ status: 'unknown', message: 'x' }, { bypassRules: ['a'] }).status, 'unknown');
  const both = compliance.applyBypassCheck({ status: 'drifted', message: 'hash differs' }, { bypassRules: ['a'] });
  assert.match(both.message, /also: hash differs/);
});

// ---- G-13: analysis ------------------------------------------------------------------------------------------------

test('G-13: tested rules hash is order-independent and changes with the rules', () => {
  const v = { interface_scope_type: 'ALL_INTERFACES' };
  const r1 = { id: 'b', order_index: 2, direction: 'IN', action: 'ALLOW', protocol: 'tcp', ports: '22', source_type: 'CIDR', source_value: 'any' };
  const r2 = { id: 'a', order_index: 1, direction: 'IN', action: 'DENY', protocol: 'tcp', ports: '23', source_type: 'CIDR', source_value: 'any' };
  assert.equal(analyzer.testedRulesHash(v, [r1, r2]), analyzer.testedRulesHash(v, [r2, r1]));
  assert.notEqual(analyzer.testedRulesHash(v, [r1, r2]), analyzer.testedRulesHash(v, [r1, { ...r2, ports: '24' }]));
  assert.notEqual(analyzer.testedRulesHash(v, [r1]), analyzer.testedRulesHash({ interface_scope_type: 'INTERFACE_ROLE', interface_scope_roles: ['data'] }, [r1]));
});

test('G-13: a FAILED test is not analyzable; no flows means coverage null; changed rules are flagged', async () => {
  let row = { id: 's', host_id: 'h', policy_version_id: 'v', status: 'FAILED', raw_log_data: {} };
  const calls = stubPool((sql) => {
    if (/FROM policy_test_sessions/.test(sql)) return { rows: [row] };
    if (/UPDATE policy_test_sessions/.test(sql)) return { rows: [], rowCount: 1 };
    if (/FROM policy_versions/.test(sql)) return { rows: [{ interface_scope_type: 'ALL_INTERFACES' }] };
    return { rows: [] };
  });
  try {
    await assert.rejects(analyzer.analyzePolicyTest('s'), (e) => e.code === 'not_analyzable');
    row = { ...row, status: 'COLLECTING', rules_hash: 'stale' };
    const r = await analyzer.analyzePolicyTest('s');
    assert.equal(r.summary.coveragePercent, null);
    assert.equal(r.rulesChangedSinceTest, true);
    const upd = calls.find((c) => /UPDATE policy_test_sessions/.test(c.sql));
    assert.match(upd.sql, /status IN \('COLLECTING', 'COMPLETED'\)/);
  } finally {
    calls.restore();
  }
});

// ---- G-11 / G-10: Kubernetes routes --------------------------------------------------------------------------------

test('G-11: workload ids are validated; map-tag answers 404 for unknown workload/tag and audits a mapping', async () => {
  const W = '11111111-1111-4111-8111-111111111111';
  const T = '22222222-2222-4222-8222-222222222222';
  let tagExists = false;
  const calls = stubPool((sql) => {
    if (/FROM k8s_workloads WHERE id/.test(sql)) return { rows: [{ id: W, cluster_id: 'c', namespace: 'apps', kind: 'Deployment', name: 'api' }] };
    if (/FROM tags WHERE id/.test(sql)) return { rows: tagExists ? [{ id: T, name: 'web' }] : [] };
    if (/INSERT INTO k8s_workload_tags/.test(sql)) return { rows: [{ workload_id: W }] };
    return { rows: [] };
  });
  try {
    const h = routeHandler(k8s.kubernetesRouter, 'post', '/workloads/:workloadId/map-tag');
    let res = mockRes();
    await h({ params: { workloadId: 'nope' }, body: { tagId: T }, auth: { username: 'op' } }, res);
    assert.equal(res.statusCode, 400);
    res = mockRes();
    await h({ params: { workloadId: W }, body: { tagId: T }, auth: { username: 'op' } }, res);
    assert.equal(res.statusCode, 404);
    assert.equal(res.body.error, 'tag_not_found');
    tagExists = true;
    res = mockRes();
    await h({ params: { workloadId: W }, body: { tagId: T }, auth: { username: 'op' } }, res);
    assert.equal(res.statusCode, 200);
    const ev = calls.find((c) => /INSERT INTO audit_events/.test(c.sql));
    assert.equal(ev.params[1], 'K8S_WORKLOAD_TAG_MAP');
    assert.equal(ev.params[5].tagName, 'web'); // auditRequest: [actor, action, type, id, ip, metadata]
  } finally {
    calls.restore();
  }
});

test('G-10: cluster list exposes the effective TLS mode', async () => {
  const calls = stubPool(() => ({ rows: [] }));
  try {
    const res = mockRes();
    await routeHandler(k8s.kubernetesRouter, 'get', '/clusters')({ query: {} }, res);
    assert.match(calls[0].sql, /kubeconfig_tls_skip_verify/);
    assert.match(calls[0].sql, /effective_tls_skip_verify/);
  } finally {
    calls.restore();
  }
});
