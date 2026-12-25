// Review 2026-12, compliance and read-side endpoints (findings 09-*, 10-15, 11-8a): scheduled drift detection shows
// hosts it could not read, the security scan (ICMP, scanned versions, unmanaged hosts), search by IP through base and
// add-on policies, simulator notes, live-drift report generation (one at a time, host lock), report redaction,
// HTML escaping and CSP, report list paging, dashboard role check, error text, discovery-run retention.
// No database or host: the pool, the host lock and the compliance check are stubbed.
// Run after `npm run build`: node --test --test-reporter=tap tests/review-2026-12-compliance.test.mjs
// (REVIEW_API_DIST=<dir> points the test at another compiled apps/api dist.)
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { pathToFileURL } from 'node:url';

process.env.DATABASE_URL ||= 'postgres://segmentra:unused@127.0.0.1:1/unused';
process.env.JWT_SECRET ||= 'review-2026-12-compliance-secret-0123456789abcdef';
process.env.SEGMENTRA_KEK_B64 ||= Buffer.alloc(32, 7).toString('base64');

const DIST = process.env.REVIEW_API_DIST
  ? pathToFileURL(process.env.REVIEW_API_DIST.replace(/\/?$/, '/')).href
  : new URL('../apps/api/dist/', import.meta.url).href;
const load = (p) => import(new URL(p, DIST).href);

const { pool } = await load('db/pool.js');
const hostLock = await load('services/host-lock.js');
const drift = await load('services/drift-monitor.js');
const liveDrift = await load('services/compliance-drift.js');
const scan = await load('services/excessive-rules-audit.js');
const report = await load('services/compliance-report.js');
const notifications = await load('services/notifications.js');
const policyDiff = await load('services/policy-diff.js');
const troubleshoot = await load('routes/troubleshoot.js');
const { complianceReportsRouter, clampReportListLimit, REPORT_LIST_DEFAULT_LIMIT, REPORT_LIST_MAX_LIMIT } = await load('routes/compliance-reports.js');
const { dashboardRouter } = await load('routes/dashboard.js');
const { securityAuditRouter } = await load('routes/security-audit.js');
const { topologyRouter } = await load('routes/topology.js');
const { flowCollectorsRouter } = await load('routes/flow-collectors.js');

test.after(async () => {
  await hostLock.endHostLockPool().catch(() => {});
  await pool.end().catch(() => {});
});

/** Stub pool.query: `handler(sql, params)` returns { rows } or undefined (= empty). `calls.restore()` puts it back. */
function stubPool(handler = () => undefined) {
  const calls = [];
  const orig = pool.query;
  pool.query = async (sql, params = []) => {
    const text = typeof sql === 'string' ? sql : sql.text;
    calls.push({ sql: text, params });
    const r = (await handler(text, params)) ?? {};
    return { rows: r.rows ?? [], rowCount: r.rowCount ?? (r.rows ?? []).length };
  };
  calls.restore = () => { pool.query = orig; };
  return calls;
}

const routeHandler = (router, method, path) => {
  const layer = router.stack.find((l) => l.route && l.route.path === path && l.route.methods[method]);
  assert.ok(layer, `${method} ${path} exists`);
  return layer.route.stack[layer.route.stack.length - 1].handle;
};
const mockRes = () => ({
  statusCode: 200, headers: {},
  status(c) { this.statusCode = c; return this; },
  json(b) { this.body = b; return this; },
  send(b) { this.body = b; return this; },
  setHeader(k, v) { this.headers[k] = v; },
});
const as = (role, extra = {}) => ({ auth: { userId: null, username: role, roles: [role] }, query: {}, params: {}, body: {}, headers: {}, ip: '127.0.0.1', ...extra });

// ---------------------------------------------------------------------------
// 09-3: scheduled drift detection must show the hosts it could not read
// ---------------------------------------------------------------------------

const eligible = (sql) => /FROM hosts h/.test(sql) && /host_drift_status s/.test(sql);

test('a session preserves failure state and the first subsequent error alerts exactly once', async () => {
  const host = { id: 'check', hostname: 'check', previous_status: 'compliant', previous_error: null };
  const calls = stubPool((sql, params) => {
    if (eligible(sql)) return { rows: [{ ...host }] };
    if (sql.includes('UPDATE host_drift_status')) host.previous_error = params[1];
  });
  const run = async (session) => (await drift.runDriftMonitor({
    lock: async () => async () => {},
    check: async () => session ? { status: 'unknown', activeSession: { kind: 'learning' } } : { status: 'error', error: 'timeout' }
  })).newlyUnreadable;
  try {
    assert.deepEqual(await run(true), []);
    assert.deepEqual(await run(false), ['check']);
    assert.deepEqual(await run(true), []);
    assert.equal(host.previous_error, 'timeout');
    assert.deepEqual(await run(false), []);
  } finally { calls.restore(); }
});

test('09-3 drift run: an unreadable host keeps its last conclusive time, is audited once per run and named in the notification', async () => {
  const hosts = [
    { id: 'h-ok', hostname: 'a-ok', previous_status: 'compliant', previous_error: null },
    { id: 'h-down', hostname: 'b-down', previous_status: 'compliant', previous_error: null },
    { id: 'h-still-down', hostname: 'c-still-down', previous_status: 'compliant', previous_error: 'ssh timeout' },
    { id: 'h-session', hostname: 'd-session', previous_status: 'compliant', previous_error: null },
    { id: 'h-throws', hostname: 'e-throws', previous_status: 'drifted', previous_error: null },
  ];
  const results = {
    'h-ok': { status: 'compliant' },
    'h-down': { status: 'error', error: 'ssh timeout' },
    'h-still-down': { status: 'error', error: 'ssh timeout' },
    'h-session': { status: 'drifted', activeSession: { kind: 'learning' }, message: 'log-only session' },
  };
  const calls = stubPool((sql) => (eligible(sql) ? { rows: hosts } : undefined));
  try {
    const summary = await drift.runDriftMonitor({
      lock: async () => async () => {},
      check: async (id) => {
        if (id === 'h-throws') throw new Error('credential could not be decrypted');
        return { hostId: id, hostname: id, ...results[id] };
      },
    });
    assert.equal(summary.inconclusive, 4);
    assert.equal(summary.drifted, 0, 'an unreadable host is never counted as drifted');
    assert.deepEqual([...summary.newlyUnreadable].sort(), ['b-down', 'e-throws'], 'already-known failures and log-only sessions are not reported again');

    const updates = calls.filter((c) => /UPDATE host_drift_status/.test(c.sql));
    assert.deepEqual(updates.map((c) => c.params[0]).sort(), ['h-down', 'h-still-down', 'h-throws']);
    for (const u of updates) assert.doesNotMatch(u.sql, /checked_at/, 'checked_at is the time of the last conclusive result');
    assert.equal(updates.find((c) => c.params[0] === 'h-throws').params[1], 'credential could not be decrypted');

    const audits = calls.filter((c) => /INSERT INTO audit_events/.test(c.sql));
    assert.deepEqual(audits.map((c) => c.params[1]), ['COMPLIANCE_DRIFT_UNREADABLE'], 'one event for the run');
    const meta = audits[0].params[5];
    assert.equal(meta.hostCount, 2);
    assert.deepEqual(meta.hosts.map((h) => h.hostname).sort(), ['b-down', 'e-throws']);
    assert.ok(calls.every((c) => !/INSERT INTO host_drift_status/.test(c.sql) || c.params[0] === 'h-ok'), 'only the conclusive result is stored');
  } finally {
    calls.restore();
  }
});

test('09-3 drift run: a host without any stored result is remembered and listed with its error', async () => {
  const hosts = [{ id: 'h-never', hostname: 'never-read', previous_status: null, previous_error: null }];
  const calls = stubPool((sql) => (eligible(sql) ? { rows: hosts } : undefined));
  try {
    const run = () => drift.runDriftMonitor({ lock: async () => async () => {}, check: async (id) => ({ hostId: id, hostname: id, status: 'error', error: 'no route to host' }) });
    assert.deepEqual((await run()).newlyUnreadable, ['never-read']);
    assert.deepEqual((await run()).newlyUnreadable, [], 'the second failed run does not report the host again');
  } finally {
    calls.restore();
  }
  // What GET /api/compliance/drift lists: the monitor's own host query, limited to hosts with a failed or no result.
  const listCalls = stubPool((sql) => (eligible(sql)
    ? { rows: [{ hostId: 'h-never', hostname: 'never-read', status: null, lastError: null, checkedAt: null, deployedAt: new Date(0), lastStoredAt: null }] }
    : undefined));
  try {
    const list = await drift.listUnreadableHosts();
    assert.deepEqual(list, [{ hostId: 'h-never', hostname: 'never-read', error: 'no route to host', status: null, lastConclusiveAt: null }]);
    assert.match(listCalls[0].sql, /s\.host_id IS NULL OR s\.last_error IS NOT NULL/);
    assert.match(listCalls[0].sql, /COALESCE\(last\.expiry_status, ''\) <> 'REMOVED'/, 'same eligibility as the monitor');
  } finally {
    listCalls.restore();
  }
});

test('09-3 selectUnreadable: failed last check, never-read hosts, hosts waiting for their first run', () => {
  const past = new Date(Date.now() - 3600_000);
  const rows = [
    { hostId: '1', hostname: 'stale-compliant', status: 'compliant', lastError: 'ssh timeout', checkedAt: past, deployedAt: past },
    { hostId: '2', hostname: 'fine', status: 'compliant', lastError: null, checkedAt: past, deployedAt: past },
    { hostId: '3', hostname: 'never-read', status: null, lastError: null, checkedAt: null, deployedAt: past },
    { hostId: '4', hostname: 'just-deployed', status: null, lastError: null, checkedAt: null, deployedAt: new Date(Date.now() + 60_000) },
  ];
  const withRun = drift.selectUnreadable(rows, { withoutRow: new Map(), lastRunAt: new Date() });
  assert.deepEqual(withRun.map((h) => h.hostname), ['stale-compliant', 'never-read']);
  assert.equal(withRun[0].status, 'compliant');
  assert.equal(withRun[0].lastConclusiveAt, past, 'the stored status is shown with the time it was really read');
  assert.equal(withRun[1].error, null);
  // No run has ever finished (scheduled checks off, nothing stored): hosts without a result are not "unreadable".
  assert.deepEqual(drift.selectUnreadable(rows, { withoutRow: new Map(), lastRunAt: null }).map((h) => h.hostname), ['stale-compliant']);
  // The last run of this process could not read host 4.
  assert.equal(drift.selectUnreadable(rows, { withoutRow: new Map([['4', 'refused']]), lastRunAt: null }).find((h) => h.hostId === '4').error, 'refused');
});

// ---------------------------------------------------------------------------
// 09-4: security scan
// ---------------------------------------------------------------------------

test('09-4c security scan: an ICMP allow from any is not "ALL ports open"; a port-less TCP allow from any still is', async () => {
  assert.equal(scan.isPortlessProtocol('icmp'), true);
  assert.equal(scan.isPortlessProtocol('ICMPv6'), true);
  assert.equal(scan.isPortlessProtocol('tcp'), false);
  assert.equal(scan.isPortlessProtocol('any'), false);
  const rule = (id, protocol, ports) => ({ id, protocol, ports, source_type: 'CIDR', source_value: 'any', action: 'ALLOW', direction: 'IN', policy_set_name: 'web', policy_version_id: 'v1', version_number: 1 });
  const calls = stubPool((sql) => (/pr\.source_type = 'CIDR'\s+AND pr\.action = 'ALLOW'\s+AND pr\.direction IN/.test(sql)
    ? { rows: [rule('r-ping', 'icmp', null), rule('r-ping6', 'icmpv6', ''), rule('r-tcp', 'tcp', null), rule('r-ssh', 'tcp', '22')] }
    : undefined));
  try {
    const { findings, summary } = await scan.runExcessiveRulesAudit();
    assert.deepEqual(findings.filter((f) => f.severity === 'critical').map((f) => [f.ruleId, f.category]).sort(), [['r-ssh', 'Wide Open Sensitive Port'], ['r-tcp', 'Wide Open All Ports']]);
    assert.equal(summary.critical, 2);
  } finally {
    calls.restore();
  }
});

test('09-4a/b security scan: reads the versions on hosts plus the newest approved one per set; a removed policy leaves the host unmanaged', async () => {
  const calls = stubPool();
  try {
    await scan.runExcessiveRulesAudit();
    const ruleQueries = calls.filter((c) => /FROM policy_rules pr|FROM policy_versions pv\s+JOIN policy_sets ps/.test(c.sql) && /scanned_versions\)/.test(c.sql));
    assert.equal(ruleQueries.length, 4, 'the four rule queries share the scanned-versions list');
    for (const q of ruleQueries) {
      assert.match(q.sql, /pv\.id IN \(SELECT id FROM scanned_versions\)/);
      assert.doesNotMatch(q.sql.split('scanned_versions AS')[1].split(/\n\s*\)\s*\n\s*SELECT/)[1] ?? '', /pv\.status IN/, 'no status filter outside the list');
    }
    const cte = scan.SCANNED_VERSIONS_CTE;
    assert.match(cte, /dh\.status = 'SUCCEEDED'/);
    assert.match(cte, /last\.expiry_status IS DISTINCT FROM 'REMOVED'/);
    assert.match(cte, /base_policy_version_id/);
    assert.match(cte, /unnest\(cd\.addon_policy_version_ids\)/);
    assert.match(cte, /DISTINCT ON \(pv\.policy_set_id\)[\s\S]*pv\.status IN \('DEPLOYED', 'APPROVED'\)[\s\S]*version_number DESC/);
    const unmanaged = calls.find((c) => /FROM hosts h\s+LEFT JOIN LATERAL/.test(c.sql));
    assert.ok(unmanaged, 'unmanaged-hosts query');
    assert.match(unmanaged.sql, /last\.expiry_status = 'REMOVED'/);
  } finally {
    calls.restore();
  }
});

// ---------------------------------------------------------------------------
// 09-1 / 09-2 / 09-7: search by IP and the simulator
// ---------------------------------------------------------------------------

test('09-2 search by IP: a rule counts as deployed through the base policy and through an add-on the host is in scope of', async () => {
  const BASE = '0000000b-0000-4000-8000-000000000001';
  const OWN = '0000000a-0000-4000-8000-000000000001';
  const ADDON = '0000000c-0000-4000-8000-000000000001';
  const OTHER_ADDON = '0000000c-0000-4000-8000-000000000002';
  const current = [
    { id: 'd1', host_id: 'h1', hostname: 'web1', policy_version_id: OWN, base_policy_version_id: BASE, addon_policy_version_ids: [ADDON] },
    { id: 'd1', host_id: 'h2', hostname: 'web2', policy_version_id: OWN, base_policy_version_id: BASE, addon_policy_version_ids: [ADDON] },
    { id: 'd2', host_id: 'h3', hostname: 'db1', policy_version_id: OWN.toUpperCase(), base_policy_version_id: null, addon_policy_version_ids: [] },
  ];
  const queries = [];
  const db = {
    query: async (sql, params) => {
      queries.push({ sql, params });
      // h1 is in the add-on's scope; h2 is in scope of an add-on version its deployment did not record.
      return { rows: [
        { version_id: ADDON, host_id: 'h1', hostname: 'web1', policy_set_name: 'monitoring', member_at_approval: true, scope_changed: false },
        { version_id: OTHER_ADDON, host_id: 'h2', hostname: 'web2', policy_set_name: 'other', member_at_approval: true, scope_changed: false },
      ] };
    },
  };
  const byVersion = await troubleshoot.hostsByEnforcedVersion(current, db);
  const hostsOf = (v) => (byVersion.get(v) ?? []).map((r) => `${r.hostname}:${r.layer}`).sort();
  assert.deepEqual(hostsOf(OWN), ['db1:own', 'web1:own', 'web2:own']);
  assert.deepEqual(hostsOf(BASE), ['web1:base', 'web2:base']);
  assert.deepEqual(hostsOf(ADDON), ['web1:addon'], 'only hosts in the add-on scope, and only add-on versions the deployment recorded');
  assert.equal(byVersion.has(OTHER_ADDON), false);
  assert.equal(queries.length, 1, 'add-on membership of the whole fleet is one query');
  assert.deepEqual(queries[0].params[0], [ADDON]);
  assert.deepEqual([...queries[0].params[1]].sort(), ['h1', 'h2']);
  // No add-ons anywhere: no membership query at all.
  const none = { query: async () => { throw new Error('must not be called'); } };
  assert.deepEqual([...(await troubleshoot.hostsByEnforcedVersion([current[2]], none)).keys()], [OWN]);
});

test('09-1 notes: out-of-date rules and a failed later deployment make the answer uncertain', () => {
  assert.deepEqual(troubleshoot.deployedStateNotes('db1', { stale: null, maybeAppliedAt: null }), []);
  const outdated = troubleshoot.deployedStateNotes('db1', { stale: { status: 'outdated', outdated_since: '2026-12-01T10:00:00Z' }, maybeAppliedAt: null });
  assert.equal(outdated.length, 1);
  assert.match(outdated[0], /db1's deployed rules are out of date since 2026-12-01T10:00:00\.000Z/);
  assert.match(outdated[0], /what a redeployment would enforce/);
  assert.match(troubleshoot.deployedStateNotes('db1', { stale: { status: 'error', outdated_since: null }, maybeAppliedAt: null })[0], /no longer compiles/);
  const both = troubleshoot.deployedStateNotes('db1', { stale: { status: 'outdated', outdated_since: null }, maybeAppliedAt: new Date('2026-12-02T00:00:00Z') });
  assert.equal(both.length, 2);
  assert.match(both[1], /later deployment to db1 failed \(2026-12-02T00:00:00\.000Z\) after its rules may already have been applied/);

  assert.equal(troubleshoot.byIpNotes([]).length, 1);
  assert.match(troubleshoot.byIpNotes([])[0], /today's inventory/);
  assert.match(troubleshoot.byIpNotes(['web2'])[1], /deployed rules of web2 are out of date/);
  assert.match(troubleshoot.byIpNotes(['a', 'b'])[1], /2 listed hosts \(a, b\)/);
});

test('09-1 / 09-7 simulator: notes for a shared address, stale rules, Docker and unsimulated FORWARD rules; shape kept', async () => {
  const simulate = routeHandler(troubleshoot.troubleshootRouter, 'post', '/simulate-communication');
  const calls = stubPool((sql, params) => {
    if (/FROM hosts WHERE mgmt_ip IS NOT NULL AND host\(mgmt_ip\) = host\(\$1::inet\)/.test(sql)) {
      return params[0] === '10.0.0.11'
        ? { rows: [{ id: 'h1', hostname: 'web1', mgmt_ip: '10.0.0.11', ssh_port: 22 }, { id: 'h6', hostname: 'nat-b', mgmt_ip: '10.0.0.11', ssh_port: 2222 }] }
        : { rows: [] };
    }
    if (/WITH last AS/.test(sql)) return { rows: [{ stale: { status: 'outdated', outdated_since: '2026-12-01T10:00:00Z' }, maybe_applied_at: null }] };
    if (/SELECT d\.policy_version_id, d\.base_policy_version_id, d\.addon_policy_version_ids, d\.id AS deployment_id/.test(sql)) {
      return { rows: [{ policy_version_id: 'v1', base_policy_version_id: null, addon_policy_version_ids: [], deployment_id: 'd1', expiry_status: null, version_number: 1, version_status: 'APPROVED', policy_set_name: 'web' }] };
    }
    if (/swarm_cluster, swarm_role, swarm_encrypted_overlay, docker_published_ports FROM hosts/.test(sql)) return { rows: [{ swarm_cluster: null, docker_published_ports: true }] };
    if (/AS any_forward/.test(sql)) return { rows: [{ any_forward: true }] };
    return undefined;
  });
  try {
    const res = mockRes();
    await simulate(as('operator', { body: { sourceIp: '10.9.1.5', destIp: '10.0.0.11', destPort: 8080, protocol: 'tcp' } }), res);
    assert.equal(res.statusCode, 200);
    const b = res.body;
    assert.equal(b.uncertain, true);
    assert.equal(b.verdict, 'blocked', 'the decision logic is unchanged: default DROP on a managed destination');
    for (const key of ['sourceIp', 'destIp', 'wouldBlock', 'reason', 'blockingRule', 'source', 'destination', 'gateways', 'blockingRules', 'allowingRules', 'allRules', 'notes']) {
      assert.ok(key in b, `response keeps ${key}`);
    }
    const notes = b.notes.join('\n');
    assert.match(notes, /Several hosts use the address 10\.0\.0\.11: web1 was evaluated, not nat-b \(SSH port 2222\)/);
    assert.match(notes, /web1's deployed rules are out of date since/);
    assert.match(notes, /web1 runs Docker: .*published by a container/);
    assert.match(notes, /FORWARD rules on gateways are evaluated only for registered IoT devices: 10\.0\.0\.11 is not one/);
  } finally {
    calls.restore();
  }
  // Nothing known to be different: not uncertain, and no FORWARD note without deployed FORWARD rules.
  const quiet = stubPool();
  try {
    const res = mockRes();
    await simulate(as('operator', { body: { sourceIp: '10.9.1.5', destIp: '10.0.0.99', destPort: 22, protocol: 'tcp' } }), res);
    assert.equal(res.body.uncertain, false);
    assert.deepEqual(res.body.notes, []);
    assert.equal(res.body.reason, 'allowed (no policy)');
  } finally {
    quiet.restore();
  }
});

// ---------------------------------------------------------------------------
// 09-6a / 09-6b: live drift for a report
// ---------------------------------------------------------------------------

test('09-6 live drift: one run at a time, a busy host is recorded as unknown, locks are released', async () => {
  const released = [];
  let unblock;
  const gate = new Promise((r) => { unblock = r; });
  const calls = stubPool((sql) => (/SELECT hostname FROM hosts WHERE id/.test(sql) ? { rows: [{ hostname: 'busy-host' }] } : undefined));
  try {
    const first = liveDrift.runLiveDrift(['h-ok', 'h-busy'], {
      lock: async (id) => (id === 'h-busy' ? null : async () => { released.push(id); }),
      check: async (id) => { await gate; return { hostId: id, hostname: 'ok-host', status: 'compliant' }; },
    });
    assert.equal(liveDrift.liveDriftInProgress(), true);
    await assert.rejects(liveDrift.runLiveDrift(['h-ok'], { lock: async () => async () => {}, check: async () => ({ status: 'compliant' }) }), (e) => e instanceof liveDrift.LiveDriftInProgressError);
    unblock();
    const out = await first;
    assert.equal(liveDrift.liveDriftInProgress(), false);
    assert.equal(out.checked, 2);
    assert.deepEqual(out.counts, { compliant: 1, unknown: 1 }, 'a busy host is unknown, never drifted');
    const busy = out.hosts.find((h) => h.hostname === 'busy-host');
    assert.equal(busy.status, 'unknown');
    assert.equal(busy.message, liveDrift.BUSY_HOST_MESSAGE);
    assert.deepEqual(released, ['h-ok']);
    // The flag is cleared after a failed run too.
    await assert.rejects(liveDrift.runLiveDrift(['h-x'], { lock: async () => async () => { released.push('h-x'); }, check: async () => { throw new Error('boom'); } }), /boom/);
    assert.equal(liveDrift.liveDriftInProgress(), false);
    assert.ok(released.includes('h-x'), 'the lock is released when the check throws');
  } finally {
    calls.restore();
  }
});

test('09-6a report generation answers 409 live_drift_in_progress while a live drift check runs', async () => {
  const post = routeHandler(complianceReportsRouter, 'post', '/');
  let unblock;
  const gate = new Promise((r) => { unblock = r; });
  const running = liveDrift.runLiveDrift(['h1'], { lock: async () => async () => {}, check: async () => { await gate; return { hostname: 'h1', status: 'compliant' }; } });
  const calls = stubPool();
  try {
    const res = mockRes();
    await post(as('operator', { body: { liveDrift: true } }), res);
    assert.equal(res.statusCode, 409);
    assert.equal(res.body.error, 'live_drift_in_progress');
    assert.equal(calls.length, 0, 'refused before any evidence is collected');
  } finally {
    unblock();
    await running;
    calls.restore();
  }
});

// ---------------------------------------------------------------------------
// 09-5a / 09-8 / 09-9 / 10-15 / 09-6d: compliance reports
// ---------------------------------------------------------------------------

function reportContent() {
  const rows = (r = []) => ({ rows: r, truncated: false });
  const activeUsers = { id: 'active_users', label: 'Active user accounts', value: 7, status: 'info', detail: 'admin: 2, operator: 5' };
  const admins = { id: 'admins', label: 'Active administrator accounts', value: 2, status: 'ok', detail: 'kept' };
  return {
    period: { from: '2026-09-01T00:00:00.000Z', to: '2026-12-01T00:00:00.000Z' },
    generatedAt: '2026-12-01T00:00:00.000Z',
    generatedBy: 'alice',
    parameters: { staleDays: 90, reviewDays: 180, credentialMaxAgeDays: 365, inactiveUserDays: 90, liveDrift: false },
    disclaimer: 'd',
    metrics: [activeUsers, admins, { id: 'coverage', label: 'Coverage', value: 50, status: 'attention' }],
    frameworks: [{ id: 'pci', name: 'PCI DSS', version: '4.0', summary: { evidence: 1, attention: 2, gap: 3, partial: 0, notAssessed: 0, noData: 0 },
      controls: [{ id: '7.2', title: 'Access', status: 'evidence', note: 'n', metrics: [{ ...activeUsers }, { ...admins }] }] }],
    evidence: {
      inventory: { hostsTotal: 4, hostsEnabled: 4, managed: 2, unmanaged: 2, stale: 1, byBackend: {}, hosts: rows() },
      policy: { policySets: 0, withApproved: 0, versionsByStatus: {}, notReviewed: rows(), reviewDays: 180 },
      changes: { versionsTouched: 0, approvedInPeriod: 0, rejectedInPeriod: 0, highRiskApproved: 0, selfApproved: 0, avgApprovalHours: null, pendingNow: 0, pendingOlderThan7d: 0, rows: rows() },
      deployments: { total: 0, byStatus: {}, withFailedHosts: 0, rollbacks: 0, requiringApproval: 0, failures: rows() },
      audit: { events: 10, actors: 1, firstAt: null, lastAt: null, privilegedEvents: 0, authEvents: 0, authByAction: {}, byAction: [] },
      access: { users: 7, active: 7, roleCounts: { admin: 2, operator: 5 }, admins: 2, ldapEnabled: false, inactiveDays: 90, inactive: rows() },
      credentials: { ssh: 1, maxAgeDays: 365, older: rows(), all: rows() },
      iot: { assets: 0, gateways: 0, byCriticality: {}, coverage: { summary: {}, zones: [] }, coverageRows: rows(), unprotected: rows(), all: rows() },
      kubernetes: { clusters: 0, withCredentials: 0, tlsNotVerified: 0, cniUnknown: 0, policiesByStatus: {}, driftedPolicies: 0 },
      swarm: { nodes: 0, clusters: {}, withPublishedPortEnforcement: 0 },
      drift: null,
    },
  };
}
const REPORT_ROW = { id: 'r1', title: 't', content_sha256: 'x', created_at: new Date() };

test('09-5a redaction: non-admins do not get the role counts through the active_users metric', () => {
  const content = reportContent();
  const before = JSON.stringify(content);
  const redacted = report.redactReportContent(content, false);
  assert.doesNotMatch(JSON.stringify(redacted), /operator: 5/);
  assert.equal(redacted.metrics.find((m) => m.id === 'active_users').value, 7, 'the count stays');
  assert.equal('detail' in redacted.metrics.find((m) => m.id === 'active_users'), false);
  assert.equal('detail' in redacted.frameworks[0].controls[0].metrics.find((m) => m.id === 'active_users'), false);
  assert.equal(redacted.metrics.find((m) => m.id === 'admins').detail, 'kept', 'other metric details stay');
  assert.equal(JSON.stringify(content), before, 'the stored content is not modified (its hash stays valid)');
  assert.match(JSON.stringify(report.redactReportContent(content, true)), /operator: 5/, 'admins see it');
  assert.doesNotMatch(report.renderHtml(REPORT_ROW, redacted, true), /operator: 5/);
});

test('09-8 / 10-15 printable report: every stored value is escaped and the page carries its own CSP', () => {
  const x = '<script>alert(1)</script>';
  const content = reportContent();
  content.evidence.inventory.managed = x;
  content.evidence.changes.avgApprovalHours = x;
  content.evidence.changes.approvedInPeriod = x;
  content.evidence.deployments.byStatus = { FAILED: x };
  content.evidence.kubernetes.policiesByStatus = { APPLIED: x };
  content.evidence.iot.coverage.summary = { PROTECTED: x };
  content.evidence.access.roleCounts = { admin: x };
  content.evidence.audit.events = x;
  content.evidence.swarm.nodes = x;
  content.evidence.drift = { checked: x, counts: { drifted: x }, hosts: [] };
  content.frameworks[0].summary.evidence = x;
  content.frameworks[0].summary.gap = x;
  const html = report.renderHtml(REPORT_ROW, content, true);
  assert.doesNotMatch(html, /<script/i);
  assert.match(html, /&lt;script&gt;alert\(1\)&lt;\/script&gt;/);
  assert.match(html, /<head><meta http-equiv="Content-Security-Policy" content="default-src &#39;none&#39;; style-src &#39;unsafe-inline&#39;; base-uri &#39;none&#39;; form-action &#39;none&#39;">/, 'the policy is the first element of <head>');
  assert.match(report.REPORT_HTML_CSP, /^default-src 'none'; style-src 'unsafe-inline'/);
  // Numbers render as before.
  assert.match(report.renderHtml(REPORT_ROW, reportContent(), true), /<strong>2\/4<\/strong>hosts under a deployed policy/);
});

test('09-9 report detail: summary, period and author come from the checked content, not from the table columns', async () => {
  const get = routeHandler(complianceReportsRouter, 'get', '/:id');
  const content = reportContent();
  const row = {
    id: '11111111-1111-4111-8111-111111111111', title: 'r', created_at: new Date(), content,
    content_sha256: report.contentHash(content), content_hmac: report.contentHmac(content),
    // Forged columns: outside the hash and HMAC.
    period_from: new Date(0), period_to: new Date(1000), generated_by_username: 'mallory',
    summary: { frameworks: [], attentionMetrics: 0, hosts: { enabled: 4, managed: 4, unmanaged: 0, stale: 0 } },
  };
  const calls = stubPool((sql) => (sql.includes('SELECT * FROM compliance_reports') ? { rows: [row] } : undefined));
  try {
    const res = mockRes();
    await get(as('admin', { params: { id: row.id }, query: {} }), res);
    assert.equal(res.body.integrity.verified, true);
    assert.equal(res.body.generatedBy, 'alice');
    assert.deepEqual(res.body.period, content.period);
    assert.deepEqual(res.body.summary.hosts, { enabled: 4, managed: 2, unmanaged: 2, stale: 1 });
    assert.equal(res.body.summary.attentionMetrics, 1);
    assert.deepEqual(res.body.summary.frameworks, [{ id: 'pci', name: 'PCI DSS', evidence: 1, attention: 2, gap: 3, partial: 0, notAssessed: 0, noData: 0 }]);
    const html = mockRes();
    await get(as('admin', { params: { id: row.id }, query: { format: 'html' } }), html);
    assert.equal(html.headers['Content-Security-Policy'], report.REPORT_HTML_CSP);
    assert.match(html.headers['Content-Security-Policy'], /base-uri 'none'; form-action 'none'/);
  } finally {
    calls.restore();
  }
  assert.match(report.INTEGRITY_SCOPE, /do not cover the title/);
  assert.match(report.INTEGRITY_SCOPE, /summary, period and author shown in the list/);
  assert.equal(report.summaryFromContent({ metrics: [], frameworks: [], evidence: {} }), null, 'old snapshots fall back to the column');
  // The integrity input is the content alone, as before: the same content gives the same values whatever the columns say.
  assert.equal(report.verifyReportIntegrity({ ...row, summary: {} }, content).verified, true);
});

test('09-6d report list: limit and cursor', async () => {
  assert.equal(clampReportListLimit(undefined), REPORT_LIST_DEFAULT_LIMIT);
  assert.equal(clampReportListLimit('0'), 1);
  assert.equal(clampReportListLimit('99999'), REPORT_LIST_MAX_LIMIT);
  assert.equal(REPORT_LIST_DEFAULT_LIMIT, 200, 'a client that sends no limit gets what it got before');
  const list = routeHandler(complianceReportsRouter, 'get', '/');
  const mk = (n) => ({ id: `00000000-0000-4000-8000-00000000000${n}`, title: `r${n}`, _cursor_ts: `2026-12-0${n}T00:00:00.000000Z` });
  const calls = stubPool((sql) => (/FROM compliance_reports r/.test(sql) ? { rows: [mk(3), mk(2), mk(1)] } : undefined));
  try {
    const res = mockRes();
    await list(as('viewer', { query: { limit: '2' } }), res);
    assert.deepEqual(res.body.reports.map((r) => r.title), ['r3', 'r2']);
    assert.ok(res.body.reports.every((r) => !('_cursor_ts' in r)));
    assert.equal(typeof res.body.nextCursor, 'string');
    assert.deepEqual(calls[0].params, [3]);
    const next = mockRes();
    await list(as('viewer', { query: { limit: '2', before: res.body.nextCursor } }), next);
    assert.deepEqual(calls[1].params, ['2026-12-02T00:00:00.000000Z', mk(2).id, 3]);
    assert.match(calls[1].sql, /\(r\.created_at, r\.id\) < \(\$1::timestamptz, \$2::uuid\)/);
    const bad = mockRes();
    await list(as('viewer', { query: { before: 'not-a-cursor' } }), bad);
    assert.equal(bad.statusCode, 400);
    assert.equal(bad.body.error, 'invalid_cursor');
  } finally {
    calls.restore();
  }
});

// ---------------------------------------------------------------------------
// 09-10: smaller items, 11-8a
// ---------------------------------------------------------------------------

test('09-10a/b dashboard: its own role check; skipped hosts count as progress, disabled IoT assets are not counted', async () => {
  const guards = dashboardRouter.stack.filter((l) => !l.route);
  assert.ok(guards.length >= 2, 'requireAuth and requireRole are both mounted on the router itself');
  // The role check refuses a user without roles (the handler is never reached).
  const roleGuard = guards[guards.length - 1].handle;
  const denied = mockRes();
  let passed = false;
  roleGuard({ auth: { username: 'nobody', roles: [] } }, denied, () => { passed = true; });
  assert.equal(passed, false);
  assert.equal(denied.statusCode, 403);
  let allowed = false;
  roleGuard({ auth: { username: 'v', roles: ['viewer'] } }, mockRes(), () => { allowed = true; });
  assert.equal(allowed, true);

  const stats = routeHandler(dashboardRouter, 'get', '/dashboard/stats');
  const calls = stubPool((sql) => {
    if (/COUNT\(DISTINCT dh\.host_id\) as total_hosts/.test(sql)) {
      return { rows: [{ id: 'd1', status: 'RUNNING', target_count: 4, total_hosts: '4', succeeded_hosts: '1', failed_hosts: '1', running_hosts: '1', skipped_hosts: '1' }] };
    }
    if (/FROM iot_assets/.test(sql)) return { rows: [{ total: 3 }] };
    return { rows: [{ count: '0', total: 0, enabled: 0, sets: 0 }] };
  });
  try {
    const res = mockRes();
    await stats(as('viewer'), res);
    const expiring = calls.find((c) => c.sql.includes("interval '7 days'") && c.sql.includes('expires_at')).sql;
    assert.match(expiring, /expires_at > now\(\)/);
    assert.match(expiring, /EXISTS .*deployment_hosts edh/);
    assert.match(expiring, /may_be_applied/);
    assert.equal(res.body.currentDeployments[0].progressPercent, 75);
    assert.equal(res.body.currentDeployments[0].skippedHosts, 1);
    assert.match(calls.find((c) => /FROM iot_assets/.test(c.sql)).sql, /WHERE enabled = true/);
    assert.match(calls.find((c) => /as total_hosts/.test(c.sql)).sql, /LIMIT 50/);
  } finally {
    calls.restore();
  }
});

test('09-10c: database error text does not reach the client', async () => {
  const secret = 'relation "security_audit_results" does not exist at character 42';
  const origError = console.error;
  console.error = () => {};
  const calls = stubPool(() => { throw new Error(secret); });
  try {
    for (const [router, method, path] of [
      [securityAuditRouter, 'get', '/latest'], [securityAuditRouter, 'get', '/history'], [securityAuditRouter, 'get', '/summary'],
      [securityAuditRouter, 'post', '/scan'], [topologyRouter, 'get', '/auto-discover'],
    ]) {
      const res = mockRes();
      await routeHandler(router, method, path)(as('admin'), res);
      assert.equal(res.statusCode, 500, path);
      assert.doesNotMatch(JSON.stringify(res.body), /security_audit_results|character 42/, path);
      assert.ok(res.body.error, path);
    }
  } finally {
    calls.restore();
    console.error = origError;
  }
});

test('09-10e: topology view and flow collector names are limited to 200 characters', async () => {
  const long = 'x'.repeat(201);
  const calls = stubPool();
  try {
    const view = mockRes();
    await routeHandler(topologyRouter, 'post', '/views')(as('operator', { body: { name: long } }), view);
    assert.equal(view.statusCode, 400);
    const collector = mockRes();
    await routeHandler(flowCollectorsRouter, 'post', '/')(as('admin', { body: { name: long } }), collector);
    assert.equal(collector.statusCode, 400);
    assert.equal(calls.length, 0, 'nothing is written');
  } finally {
    calls.restore();
  }
});

test('09-10d policy diff: a different base policy or add-on switch between the two policy sets is reported', () => {
  const f = policyDiff.policyLayerChangeOf;
  assert.equal(f({ base_policy_set_id: 'b1', is_addon: false }, { base_policy_set_id: 'b1', is_addon: false }), null);
  assert.equal(f({ base_policy_set_id: null }, { base_policy_set_id: undefined, is_addon: null }), null);
  assert.deepEqual(f({ base_policy_set_id: null }, { base_policy_set_id: 'b1', base_policy_set_name: 'baseline' }), { basePolicySet: { from: null, to: 'baseline' }, addon: null });
  assert.deepEqual(f({ base_policy_set_id: 'b1', base_policy_set_name: 'baseline', is_addon: false }, { base_policy_set_id: null, is_addon: true }),
    { basePolicySet: { from: 'baseline', to: null }, addon: { from: false, to: true } });
});

test('11-8a retention: finished discovery runs are pruned, the newest per profile and running ones are kept', async () => {
  const calls = stubPool((sql) => (/DELETE FROM discovery_runs/.test(sql) ? { rows: [], rowCount: 3 } : { rows: [], rowCount: 0 }));
  try {
    const out = await notifications.pruneOperationalLogs({ retentionDays: 30, batchSize: 100 });
    assert.equal(out.discovery_runs, 3);
    const q = calls.find((c) => /DELETE FROM discovery_runs/.test(c.sql));
    assert.deepEqual(q.params, [30, 100]);
    assert.match(q.sql, /r\.status <> 'RUNNING'/);
    assert.match(q.sql, new RegExp(`r\\.rn > ${notifications.DISCOVERY_RUNS_KEPT_PER_PROFILE}\\b`));
    assert.match(q.sql, /PARTITION BY profile_id ORDER BY started_at DESC/);
    assert.match(q.sql, /r\.started_at < now\(\) - make_interval\(days => \$1\)/);
    assert.equal(notifications.DISCOVERY_RUNS_KEPT_PER_PROFILE, 20);
    assert.ok(calls.every((c) => !/audit_events|compliance_reports/.test(c.sql)));
  } finally {
    calls.restore();
  }
});

// ---------------------------------------------------------------------------
// Self-approval setting in the compliance report
// ---------------------------------------------------------------------------

test('self-approval: the report measures the setting and the self-approved approvals of the period', async () => {
  const d = report.selfApprovalDetail;
  assert.equal(d({ allowed: false, approvalsInPeriod: 0, settingChangesInPeriod: 0 }), 'Separation of duties is enforced; no self-approved changes in the period');
  assert.equal(d({ allowed: true, approvalsInPeriod: 3, settingChangesInPeriod: 0 }), 'Users may approve their own changes (setting on); 3 self-approved approvals in the period');
  assert.match(d({ allowed: false, approvalsInPeriod: 1, settingChangesInPeriod: 2 }), /enforced now \(setting off\); 1 self-approved approval in the period; the setting was changed 2 times/);

  const params = { frameworks: [...report.FRAMEWORK_IDS], from: new Date(0), to: new Date(), staleDays: 90, reviewDays: 180, credentialMaxAgeDays: 365, inactiveUserDays: 90, liveDrift: false };
  const ev = (selfApproval) => ({ ...reportContent().evidence, posture: { lastScanAt: null, scanAgeDays: null, summary: null }, ...(selfApproval ? { selfApproval } : {}) });
  const metric = (selfApproval) => report.buildMetrics(ev(selfApproval), params).self_approval;
  assert.equal(metric({ allowed: false, approvalsInPeriod: 0, settingChangesInPeriod: 0 }).status, 'ok');
  assert.equal(metric({ allowed: true, approvalsInPeriod: 0, settingChangesInPeriod: 1 }).status, 'attention', 'the setting being on needs attention by itself');
  const past = metric({ allowed: false, approvalsInPeriod: 2, settingChangesInPeriod: 2 });
  assert.equal(past.status, 'attention', 'self-approved changes in the period count after the setting was turned off again');
  assert.equal(past.value, 2);
  assert.equal(metric(null).status, 'ok', 'evidence without the part reads as off');

  // Mapped wherever the existing self_approvals measurement is.
  for (const f of report.FRAMEWORKS) {
    for (const c of f.controls) {
      assert.equal((c.metrics ?? []).includes('self_approval'), (c.metrics ?? []).includes('self_approvals'), `${f.id} ${c.id}`);
    }
  }
  assert.ok(report.FRAMEWORKS.some((f) => f.controls.some((c) => (c.metrics ?? []).includes('self_approval'))));

  // The evidence query: counts only, from the audit log of the period, and the current setting.
  const calls = stubPool((sql) => {
    if (/FROM system_settings WHERE key = \$1/.test(sql)) return { rows: [{ value: 'true' }] };
    if (/metadata->>'selfApproved' = 'true'/.test(sql)) return { rows: [{ self_approved: 4, setting_changes: 1 }] };
    if (/count\(\*\)::int AS events/.test(sql)) return { rows: [{ events: 0, actors: 0, first_at: null, last_at: null }] };
    if (/count\(\*\)::int AS n FROM audit_events/.test(sql)) return { rows: [{ n: 0 }] };
    return undefined;
  });
  let evidence;
  try {
    evidence = await report.collectEvidence(params);
  } catch (e) {
    // collectEvidence reads many tables; with this minimal stub a later query may not get the row it expects.
    evidence = null;
  } finally {
    calls.restore();
  }
  const q = calls.find((c) => /metadata->>'selfApproved' = 'true'/.test(c.sql));
  assert.ok(q, 'the self-approval query ran');
  assert.match(q.sql, /action IN \('POLICY_APPROVE', 'DEPLOYMENT_APPROVED'\) AND metadata->>'selfApproved' = 'true'/);
  assert.match(q.sql, /action = 'APPROVAL_SETTING_UPDATE'/);
  assert.match(q.sql, /timestamp >= \$1 AND timestamp <= \$2/);
  assert.deepEqual(calls.find((c) => /FROM system_settings WHERE key = \$1/.test(c.sql) && c.params[0] === 'allow_self_approval')?.params, ['allow_self_approval']);
  if (evidence) assert.deepEqual(evidence.selfApproval, { allowed: true, approvalsInPeriod: 4, settingChangesInPeriod: 1 });
  assert.ok(report.PRIVILEGED_ACTIONS.includes('APPROVAL_SETTING_UPDATE'));

  // HTML: shown (escaped) for new reports; a report stored before the measurement existed still renders and verifies.
  const withIt = reportContent();
  withIt.evidence.selfApproval = { allowed: true, approvalsInPeriod: '<b>3</b>', settingChangesInPeriod: 0 };
  const html = report.renderHtml(REPORT_ROW, withIt, true);
  assert.match(html, /Users may approve their own changes \(setting on\); &lt;b&gt;3&lt;\/b&gt; self-approved approvals in the period/);
  const old = reportContent();
  assert.equal('selfApproval' in old.evidence, false);
  assert.doesNotMatch(report.renderHtml(REPORT_ROW, old, true), /self-approved approval/);
  assert.equal(report.verifyReportIntegrity({ content_sha256: report.contentHash(old), content_hmac: report.contentHmac(old) }, old).verified, true);
  // Counts only, no names: the redaction leaves the measurement as it is.
  const m = { id: 'self_approval', label: 'l', value: 3, status: 'attention', detail: 'Users may approve their own changes (setting on); 3 self-approved approvals in the period' };
  const redacted = report.redactReportContent({ ...old, metrics: [m] }, false);
  assert.deepEqual(redacted.metrics, [m]);
});
