// Scheduled drift detection (services/drift-monitor.ts): interval parsing, what counts as a transition, one audit event
// and one notification for newly drifted hosts, busy hosts skipped, inconclusive checks keep the stored status.
// No database or host: the pool, the host lock and the compliance check are stubbed.
// Run after `npm run build -w apps/api`: node --test --test-reporter=tap tests/drift-monitor.test.mjs
import assert from 'node:assert/strict';
import { test } from 'node:test';

process.env.DATABASE_URL ||= 'postgres://segmentra:unused@127.0.0.1:1/unused';
process.env.JWT_SECRET ||= 'drift-monitor-test-secret-0123456789abcdef';
process.env.SEGMENTRA_KEK_B64 ||= Buffer.alloc(32, 7).toString('base64');

const DIST = new URL('../apps/api/dist/', import.meta.url);
const load = (p) => import(new URL(p, DIST).href);
const { pool } = await load('db/pool.js');
const hostLock = await load('services/host-lock.js');
const drift = await load('services/drift-monitor.js');

test.after(async () => {
  await hostLock.endHostLockPool().catch(() => {});
  await pool.end().catch(() => {});
});

function stubPool(handler) {
  const calls = [];
  const orig = pool.query;
  pool.query = async (sql, params = []) => {
    const text = typeof sql === 'string' ? sql : sql.text;
    calls.push({ sql: text, params });
    const r = (await handler(text, params)) ?? {};
    return { rows: r.rows ?? [], rowCount: (r.rows ?? []).length };
  };
  calls.restore = () => { pool.query = orig; };
  return calls;
}

test('interval: off by default, clamped to 5 minutes .. 7 days', () => {
  assert.equal(drift.driftCheckIntervalMinutes(undefined), 0);
  assert.equal(drift.driftCheckIntervalMinutes(''), 0);
  assert.equal(drift.driftCheckIntervalMinutes('0'), 0);
  assert.equal(drift.driftCheckIntervalMinutes('abc'), 0);
  assert.equal(drift.driftCheckIntervalMinutes('1'), 5);
  assert.equal(drift.driftCheckIntervalMinutes('60'), 60);
  assert.equal(drift.driftCheckIntervalMinutes('999999'), 7 * 24 * 60);
});

test('transition: detected once, resolved once, sessions and errors conclude nothing', () => {
  const t = drift.driftTransition;
  assert.deepEqual(t(null, { status: 'drifted' }), { kind: 'detected', store: 'drifted' });
  assert.deepEqual(t('compliant', { status: 'drifted' }), { kind: 'detected', store: 'drifted' });
  assert.deepEqual(t('drifted', { status: 'drifted' }), { kind: 'none', store: 'drifted' });
  assert.deepEqual(t('drifted', { status: 'compliant' }), { kind: 'resolved', store: 'compliant' });
  assert.deepEqual(t(null, { status: 'compliant' }), { kind: 'none', store: 'compliant' });
  assert.deepEqual(t('drifted', { status: 'error' }), { kind: 'none', store: null });
  assert.deepEqual(t('compliant', { status: 'unknown' }), { kind: 'none', store: null });
  assert.deepEqual(t('compliant', { status: 'drifted', activeSession: { kind: 'learning' } }), { kind: 'none', store: null });
});

test('run: audit events for transitions only, busy hosts skipped, errors keep the stored status', async () => {
  const hosts = [
    { id: 'h-new', hostname: 'a-new', previous_status: 'compliant' },
    { id: 'h-still', hostname: 'b-still', previous_status: 'drifted' },
    { id: 'h-fixed', hostname: 'c-fixed', previous_status: 'drifted' },
    { id: 'h-busy', hostname: 'd-busy', previous_status: 'compliant' },
    { id: 'h-down', hostname: 'e-down', previous_status: 'drifted' },
  ];
  const results = {
    'h-new': { status: 'drifted', message: 'live rules differ' },
    'h-still': { status: 'drifted', message: 'live rules differ' },
    'h-fixed': { status: 'compliant' },
    'h-down': { status: 'error', error: 'ssh timeout' },
  };
  const calls = stubPool((sql) => (/FROM hosts h/.test(sql) && /host_drift_status s/.test(sql) ? { rows: hosts } : undefined));
  const checked = [];
  try {
    const summary = await drift.runDriftMonitor({
      lock: async (id) => (id === 'h-busy' ? null : async () => {}),
      check: async (id) => { checked.push(id); return { hostId: id, hostname: id, ...results[id] }; },
    });
    assert.deepEqual(summary.newlyDrifted, ['a-new']);
    assert.deepEqual(summary.resolved, ['c-fixed']);
    assert.equal(summary.skippedBusy, 1);
    assert.equal(summary.checked, 4);
    assert.equal(summary.drifted, 2);
    assert.equal(summary.compliant, 1);
    assert.equal(summary.inconclusive, 1);
    assert.ok(!checked.includes('h-busy'), 'a host whose lock is held is not read');

    const audits = calls.filter((c) => /INSERT INTO audit_events/.test(c.sql)).map((c) => [c.params[1], c.params[3]]);
    // h-down could be read before (no stored error) and not in this run: one COMPLIANCE_DRIFT_UNREADABLE event for the run.
    assert.deepEqual(audits.sort(), [['COMPLIANCE_DRIFT_DETECTED', 'h-new'], ['COMPLIANCE_DRIFT_RESOLVED', 'h-fixed'], ['COMPLIANCE_DRIFT_UNREADABLE', '00000000-0000-0000-0000-000000000000']]);
    assert.deepEqual(summary.newlyUnreadable, ['e-down']);
    const upserts = calls.filter((c) => /INSERT INTO host_drift_status/.test(c.sql)).map((c) => c.params[0]).sort();
    assert.deepEqual(upserts, ['h-fixed', 'h-new', 'h-still']);
    const down = calls.find((c) => /UPDATE host_drift_status SET last_error/.test(c.sql));
    assert.deepEqual(down.params, ['h-down', 'ssh timeout'], 'an unreachable host keeps its stored status and records the error');
    assert.ok(!/checked_at/.test(down.sql), 'a failed check must not make the stored status look freshly read');
  } finally {
    calls.restore();
  }
});

// ---- Out-of-date policies (services/policy-staleness.ts) ----
const stale = await load('services/policy-staleness.js');

test('staleness interval: default 10, 0 turns it off, capped at a day', () => {
  assert.equal(stale.stalenessIntervalMinutes(undefined), 10);
  assert.equal(stale.stalenessIntervalMinutes(''), 10);
  assert.equal(stale.stalenessIntervalMinutes('0'), 0);
  assert.equal(stale.stalenessIntervalMinutes('-3'), 10);
  assert.equal(stale.stalenessIntervalMinutes('30'), 30);
  assert.equal(stale.stalenessIntervalMinutes('99999'), 1440);
});

test('staleness verdict: same hash is current, another hash outdated, a compile error is an error', () => {
  assert.equal(stale.judgeStaleness('abc', { sha256: 'abc' }).status, 'current');
  const out = stale.judgeStaleness('abc', { sha256: 'def' });
  assert.equal(out.status, 'outdated');
  assert.equal(out.expectedHash, 'def');
  assert.match(out.message, /redeployment would change the rules/);
  const err = stale.judgeStaleness('abc', { error: 'interface scope matches no interface' });
  assert.equal(err.status, 'error');
  assert.match(err.message, /no longer compiles/);
});

test('staleness run: one audit event and notification per host that BECOMES outdated, rows of vanished hosts dropped', async () => {
  const mk = (hostId, status, deploymentId = 'dep-1') => ({
    hostId, hostname: hostId, deploymentId, policyVersionId: 'v1', policySetId: 'ps1', policySetName: 'web', versionNumber: 3,
    status, appliedHash: 'a', expectedHash: status === 'current' ? 'a' : 'b', message: status === 'current' ? null : stale.OUTDATED_MESSAGE,
  });
  const results = [mk('h-new', 'outdated'), mk('h-known', 'outdated'), mk('h-ok', 'current'), mk('h-redeployed', 'outdated', 'dep-2')];
  const stored = [
    { host_id: 'h-known', deployment_id: 'dep-1', status: 'outdated' },
    { host_id: 'h-ok', deployment_id: 'dep-1', status: 'outdated' },
    { host_id: 'h-redeployed', deployment_id: 'dep-1', status: 'outdated' },
    { host_id: 'h-gone', deployment_id: 'dep-1', status: 'outdated' },
  ];
  const calls = stubPool((sql) => (/SELECT host_id, deployment_id, status FROM host_policy_staleness/.test(sql) ? { rows: stored } : undefined));
  try {
    const summary = await stale.runStalenessCheck({ compute: async () => results });
    assert.deepEqual(summary.newlyOutdated.sort(), ['h-new', 'h-redeployed'], 'already-known outdated hosts are not reported again; a new deployment that is outdated is');
    assert.equal(summary.outdated, 3);
    assert.equal(summary.current, 1);
    const audits = calls.filter((c) => /INSERT INTO audit_events/.test(c.sql)).map((c) => c.params[3]).sort();
    assert.deepEqual(audits, ['h-new', 'h-redeployed']);
    const del = calls.find((c) => /DELETE FROM host_policy_staleness/.test(c.sql));
    assert.ok(!del.params[0].includes('h-gone'), 'a host that no longer runs a policy loses its row');
    assert.equal(calls.filter((c) => /INSERT INTO host_policy_staleness/.test(c.sql)).length, 4);
  } finally {
    calls.restore();
  }
});

test('staleness compute input mirrors the deployment bundle (same set queries, same rule order)', async () => {
  const fs = await import('node:fs');
  const src = fs.readFileSync(new URL('../apps/api/src/services/policy-staleness.ts', import.meta.url), 'utf8');
  const bundle = fs.readFileSync(new URL('../apps/api/src/routes/deployments.ts', import.meta.url), 'utf8');
  for (const fragment of [
    'layeredRuleRows(pool, ', // both read the rules through the layering helper (base rules first, rule order)
    'WHERE ht.tag_id=$1 AND h.mgmt_ip IS NOT NULL AND h.enabled=true',
    'SELECT mgmt_ip FROM hosts WHERE vlan_id=$1 AND mgmt_ip IS NOT NULL AND enabled=true ORDER BY mgmt_ip',
    'const setName = sourceSetName(rule);', // one set name for both (services/host-projects.ts)
    "if (rule.source_type === 'CIDR' || isSameProjectRule(rule)) continue;",
    'withAddons(pool, ', // per-host add-on rules and "same project only" sets, added after the shared ones in both (services/policy-addons.ts)
    'baseline: { mgmtSshCidrs }',
  ]) {
    assert.ok(src.includes(fragment), `staleness has: ${fragment}`);
    assert.ok(bundle.includes(fragment), `bundle has: ${fragment}`);
  }
});
