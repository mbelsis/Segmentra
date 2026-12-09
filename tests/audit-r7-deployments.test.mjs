// Audit round 7 (deployments, expiry, scope approval): pure helpers and handlers with a stubbed pool.
// Run after `npm run build`: node --test tests/audit-r7-deployments.test.mjs
// (R7_API_DIST=<dir> points the test at another compiled apps/api dist.)
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import { pathToFileURL } from 'node:url';

const BUNDLES = fs.mkdtempSync(path.join(os.tmpdir(), 'r7-bundles-'));
process.env.DATABASE_URL ||= 'postgres://segmentra:unused@127.0.0.1:1/unused';
process.env.JWT_SECRET ||= 'audit-r7-deployments-test-secret-0123456789';
process.env.BUNDLES_DIR = BUNDLES;

const DIST = process.env.R7_API_DIST
  ? pathToFileURL(process.env.R7_API_DIST.replace(/\/?$/, '/')).href
  : new URL('../apps/api/dist/', import.meta.url).href;
const load = (p) => import(new URL(p, DIST).href);

const { pool } = await load('db/pool.js');
const deployments = await load('routes/deployments.js');
const expiry = await load('services/deployment-expiry.js');
const { versionContentHash } = await load('lib/policy-editors.js');

const norm = (sql) => String(sql).replace(/\s+/g, ' ');

/** Replace pool.query for the duration of fn; `handler(sql, params)` returns rows (or undefined for []). */
async function withPool(handler, fn) {
  const orig = pool.query;
  const calls = [];
  pool.query = async (sql, params) => {
    calls.push({ sql: norm(sql), params });
    const rows = await handler(norm(sql), params);
    return { rows: rows ?? [], rowCount: (rows ?? []).length };
  };
  try {
    return await fn(calls);
  } finally {
    pool.query = orig;
  }
}

// --- Fix 1: expiry claims any status with a host that may run the rules; start and expiry never both win ---
test('expiry claim covers QUEUED/FAILED/PAUSED/SCHEDULED, excludes RUNNING, counts may_be_applied hosts', () => {
  const sql = norm(expiry.EXPIRABLE_SQL('d'));
  assert.match(sql, /d\.status NOT IN \('RUNNING', 'EXPIRED'\)/);
  assert.doesNotMatch(sql, /status IN \('SUCCEEDED', 'PARTIAL'\)/, 'no longer limited to SUCCEEDED/PARTIAL');
  assert.match(sql, /may_be_applied = true/);
  assert.match(sql, /NOT EXISTS \(SELECT 1 FROM deployment_hosts erh WHERE erh\.deployment_id = d\.id AND erh\.status = 'RUNNING'\)/);
  // The warning covers the same deployments, plus running ones.
  const warn = norm(expiry.EXPIRING_SOON_SQL('d'));
  assert.match(warn, /d\.status <> 'EXPIRED'/);
  assert.match(warn, /d\.status = 'RUNNING'/);
  assert.match(warn, /may_be_applied = true/);
});

test('mayRunRules: SUCCEEDED, or any non-RUNNING row flagged may_be_applied', () => {
  assert.equal(expiry.mayRunRules({ status: 'SUCCEEDED' }), true);
  assert.equal(expiry.mayRunRules({ status: 'FAILED', may_be_applied: false }), false);
  assert.equal(expiry.mayRunRules({ status: 'FAILED', may_be_applied: true }), true);
  assert.equal(expiry.mayRunRules({ status: 'PENDING', may_be_applied: true }), true, 'reset by retry-failed, rules of the earlier attempt may remain');
  assert.equal(expiry.mayRunRules({ status: 'SKIPPED', may_be_applied: true }), true);
  assert.equal(expiry.mayRunRules({ status: 'RUNNING', may_be_applied: true }), false);
  assert.equal(expiry.mayRunRules({ status: 'SKIPPED' }), false);
});

test('processExpiredDeployment claim uses the widened set; nothing claimed -> false', async () => {
  await withPool(() => [], async (calls) => {
    assert.equal(await expiry.processExpiredDeployment('11111111-1111-4111-8111-111111111111'), false);
    assert.equal(calls.length, 1);
    assert.match(calls[0].sql, /UPDATE deployments SET expired=true/);
    assert.match(calls[0].sql, /expired=false/);
    assert.match(calls[0].sql, /status NOT IN \('RUNNING', 'EXPIRED'\)/);
    assert.match(calls[0].sql, /expires_at <= now\(\)/);
  });
});

test('start claim refuses expired deployments and claimed expiries', async () => {
  await withPool(() => [], async (calls) => {
    assert.equal(await deployments.claimDeploymentForStart('11111111-1111-4111-8111-111111111111', ['QUEUED']), null);
    assert.match(calls[0].sql, /expired = false AND expiry_started_at IS NULL/);
    assert.match(calls[0].sql, /expires_at IS NULL OR expires_at > now\(\)/);
  });
});

test('expiry recovery holds the tick guard: a tick during recovery does nothing', async () => {
  let release;
  const gate = new Promise((r) => { release = r; });
  await withPool(async (sql) => {
    if (/expiry_outcome IS NULL AND expiry_started_at IS NOT NULL ORDER BY expiry_started_at ASC$/.test(sql.trim())) await gate;
    return [];
  }, async (calls) => {
    const recovery = expiry.recoverInterruptedExpiries();
    await new Promise((r) => setImmediate(r));
    const before = calls.length;
    assert.equal(await expiry.processExpiredDeployments(), 0);
    assert.equal(calls.length, before, 'the tick must not query while recovery runs');
    release();
    assert.equal(await recovery, 0);
  });
});

// --- Fix 2: canary / progressive gate ---
const { rolloutHaltReason } = deployments;
test('CANARY: a canary host that failed in bundle generation halts the rollout', () => {
  // canary size 2; host at position 1 failed to compile before the loop
  const failures = [{ position: 1, hostname: 'b' }];
  assert.match(rolloutHaltReason({ mode: 'CANARY', canarySize: 2, batchSize: 5, failures, nextPosition: 0 }), /canary host b failed \(canary size 2\)/);
  assert.match(rolloutHaltReason({ mode: 'CANARY', canarySize: 2, batchSize: 5, failures, nextPosition: 5 }), /canary host b/);
});
test('CANARY: a later canary failure still halts although earlier hosts failed pre-loop', () => {
  // The old counter included pre-loop failures and went past canarySize: a canary failing in the loop did not halt.
  const failures = [{ position: 3, hostname: 'd' }]; // non-canary pre-loop failure: no halt
  assert.equal(rolloutHaltReason({ mode: 'CANARY', canarySize: 1, batchSize: 5, failures, nextPosition: 1 }), null);
  failures.push({ position: 0, hostname: 'a' }); // canary failed in the loop
  assert.match(rolloutHaltReason({ mode: 'CANARY', canarySize: 1, batchSize: 5, failures, nextPosition: 1 }), /canary host a failed/);
});
test('CANARY: positions count hosts finished by an earlier paused run', () => {
  // 2 hosts finished earlier: this run's first host is at position 2, outside a canary of 2.
  assert.equal(rolloutHaltReason({ mode: 'CANARY', canarySize: 2, batchSize: 5, failures: [{ position: 2, hostname: 'c' }], nextPosition: 3 }), null);
});
test('PROGRESSIVE: a pre-loop failure fails its batch; the next batch is halted, the same batch is not', () => {
  const failures = [{ position: 2, hostname: 'c' }];
  assert.equal(rolloutHaltReason({ mode: 'PROGRESSIVE', canarySize: 1, batchSize: 3, failures, nextPosition: 0 }), null);
  assert.equal(rolloutHaltReason({ mode: 'PROGRESSIVE', canarySize: 1, batchSize: 3, failures, nextPosition: 1 }), null);
  assert.match(rolloutHaltReason({ mode: 'PROGRESSIVE', canarySize: 1, batchSize: 3, failures, nextPosition: 3 }), /batch 1 \(batch size 3\) failed \(c\)/);
});
test('FULL never halts', () => {
  assert.equal(rolloutHaltReason({ mode: 'FULL', canarySize: 1, batchSize: 1, failures: [{ position: 0, hostname: 'a' }], nextPosition: 1 }), null);
});

// --- Fix 3: scope as approved ---
const VER = '22222222-2222-4222-8222-222222222222';
test('hostsOutsideScope: joined after approval vs not in scope; SQL compares membership times with approved_at', async () => {
  await withPool((sql) => {
    if (/FROM policy_versions pv JOIN policy_sets ps/.test(sql)) {
      return [{ id: 'ps1', name: 'Web', scope_type: 'TAG', scope_tag_id: 't1', scope_vlan_id: null, scope_changed_after_approval: false }];
    }
    if (/FROM hosts h CROSS JOIN policy_versions pv/.test(sql)) {
      return [
        { id: 'a', hostname: 'a', member: true, member_at_approval: true },
        { id: 'b', hostname: 'b', member: true, member_at_approval: false },
        { id: 'c', hostname: 'c', member: false, member_at_approval: false },
      ];
    }
    throw new Error(`unexpected ${sql}`);
  }, async (calls) => {
    const r = await deployments.hostsOutsideScope(VER, ['a', 'b', 'c']);
    assert.deepEqual(r.outside, [
      { id: 'b', hostname: 'b', reason: 'joined_after_approval' },
      { id: 'c', hostname: 'c', reason: 'not_in_scope' },
    ]);
    assert.equal(r.scopeChangedAfterApproval, false);
    assert.match(calls[0].sql, /ps\.scope_changed_at > pv\.approved_at/);
    assert.match(calls[0].sql, /pv\.approved_at IS NULL/);
    const q = calls[1].sql;
    assert.match(q, /ht\.assigned_at/);
    assert.match(q, /h\.vlan_assigned_at/);
    assert.match(q, /psh\.assigned_at/);
    assert.match(q, /m\.member_since <= pv\.approved_at/);
    const text = deployments.outOfScopeReason(r);
    assert.match(text, /1 target host\(s\) outside the TAG scope of policy set "Web": c/);
    assert.match(text, /1 target host\(s\) joined the TAG scope of policy set "Web" after this version was approved: b/);
  });
});

test('hostsOutsideScope: a scope changed after approval puts every target outside', async () => {
  await withPool((sql) => {
    if (/FROM policy_versions pv JOIN policy_sets ps/.test(sql)) {
      return [{ id: 'ps1', name: 'Web', scope_type: 'VLAN', scope_tag_id: null, scope_vlan_id: 'v1', scope_changed_after_approval: true }];
    }
    return [{ id: 'a', hostname: 'a', member: true, member_at_approval: true }];
  }, async () => {
    const r = await deployments.hostsOutsideScope(VER, ['a']);
    assert.deepEqual(r.outside, [{ id: 'a', hostname: 'a', reason: 'scope_changed_after_approval' }]);
    assert.match(deployments.outOfScopeReason(r), /scope of policy set "Web" changed after this version was approved/);
  });
});

test('migration 051 adds the membership times, triggers and may_be_applied idempotently', () => {
  const sql = fs.readFileSync(new URL('../packages/db/migrations/051_scope_membership_times.sql', import.meta.url), 'utf8');
  assert.doesNotMatch(sql, /--\s*Down Migration/i);
  for (const re of [
    /ALTER TABLE host_tags ADD COLUMN IF NOT EXISTS assigned_at/,
    /UPDATE host_tags SET assigned_at = '-infinity' WHERE assigned_at IS NULL/,
    /ALTER TABLE policy_set_hosts ADD COLUMN IF NOT EXISTS assigned_at/,
    /UPDATE policy_set_hosts SET assigned_at = '-infinity'/,
    /hosts ADD COLUMN IF NOT EXISTS vlan_assigned_at timestamptz NOT NULL DEFAULT '-infinity'/,
    /NEW\.vlan_id IS DISTINCT FROM OLD\.vlan_id/,
    /policy_sets ADD COLUMN IF NOT EXISTS scope_changed_at/,
    /NEW\.scope_type IS DISTINCT FROM OLD\.scope_type/,
    /DROP TRIGGER IF EXISTS trg_hosts_vlan_assigned_at/,
    /DROP TRIGGER IF EXISTS trg_policy_sets_scope_changed_at/,
    /deployment_hosts ADD COLUMN IF NOT EXISTS may_be_applied boolean NOT NULL DEFAULT false/,
  ]) assert.match(sql, re);
});

// --- Fix 4: approved_rules_hash compared ---
const fakeVersionDb = (stored) => ({
  query: async (sql) => {
    if (/approved_rules_hash FROM policy_versions/.test(sql)) return { rows: [{ approved_rules_hash: stored }] };
    if (/ps\.base_policy_set_id, ps\.is_addon FROM policy_versions pv JOIN policy_sets ps/.test(sql)) return { rows: [{ base_policy_set_id: null, is_addon: false }] }; // no base layer, not an add-on
    if (/interface_scope_type, interface_scope_roles, interface_scope_names FROM policy_versions/.test(sql)) {
      return { rows: [{ interface_scope_type: 'ALL_INTERFACES', interface_scope_roles: null, interface_scope_names: null }] };
    }
    if (/FROM policy_rules/.test(sql)) {
      return { rows: [{ order_index: 1, direction: 'IN', action: 'ALLOW', protocol: 'tcp', ports: '22', source_type: 'CIDR', source_value: '10.0.0.0/8' }] };
    }
    throw new Error(`unexpected ${sql}`);
  }
});
test('versionChangedSinceApproval: NULL hash not checked, same hash ok, different hash refused', async () => {
  const current = await versionContentHash(fakeVersionDb(null), VER);
  assert.match(current, /^[0-9a-f]{64}$/);
  assert.equal(await deployments.versionChangedSinceApproval(VER, fakeVersionDb(null)), false);
  assert.equal(await deployments.versionChangedSinceApproval(VER, fakeVersionDb(current)), false);
  assert.equal(await deployments.versionChangedSinceApproval(VER, fakeVersionDb('0'.repeat(64))), true);
  const e = new deployments.VersionChangedSinceApprovalError();
  assert.equal(e.code, 'version_changed_since_approval');
  assert.match(e.message, /no longer matches what was approved/);
});

// --- Fix 5(b): REVERT per host, grouped by previous deployment ---
test('groupByPrevious: one revert per previous deployment, hosts kept per group', () => {
  const g = expiry.groupByPrevious([
    { host_id: 'h1', deployment_id: 'P1', policy_version_id: 'v2', version_number: 2, version_status: 'DEPLOYED', expires_at: null, expiry_action: null },
    { host_id: 'h2', deployment_id: 'P2', policy_version_id: 'v2', version_number: 2, version_status: 'DEPLOYED', expires_at: null, expiry_action: null },
    { host_id: 'h3', deployment_id: 'P1', policy_version_id: 'v2', version_number: 2, version_status: 'DEPLOYED', expires_at: null, expiry_action: null },
  ]);
  assert.equal(g.length, 2);
  assert.deepEqual(g.map((x) => [x.prev.deployment_id, x.hostIds]), [['P1', ['h1', 'h3']], ['P2', ['h2']]]);
});

test('previous version is chosen per host and never an expired deployment', () => {
  const sql = norm(expiry.PREVIOUS_PER_HOST_SQL);
  assert.match(sql, /SELECT DISTINCT ON \(dhp\.host_id\)/);
  assert.match(sql, /ORDER BY dhp\.host_id,/);
  assert.match(sql, /d\.expires_at IS NULL OR \(d\.expired = false AND d\.expires_at > now\(\) \+ interval '1 minute'\)/);
  assert.match(sql, /COALESCE\(dhp\.expiry_status, ''\) <> 'REMOVED'/);
});

test('summarizeRevert', () => {
  const s = expiry.summarizeRevert;
  const g = (id, started, extra = {}) => ({ deploymentId: id, versionId: 'v', versionNumber: 2, hostCount: 2, started, ...extra });
  let r = s({ total: 5, groups: [g('R1', true), g('R2', true, { expiresAt: '2030-01-01T00:00:00Z', expiryAction: 'REVERT' })], noPrevious: 1, refusedNotDeployable: 0, refusedChanged: 0 });
  assert.equal(r.result, 'REVERT_STARTED');
  assert.match(r.message, /via deployment R1/);
  assert.match(r.message, /via deployment R2 \(expires 2030-01-01T00:00:00\.000Z with action REVERT/);
  assert.match(r.message, /1 host\(s\) had no previous version/);
  r = s({ total: 2, groups: [g('R1', false)], noPrevious: 0, refusedNotDeployable: 0, refusedChanged: 0 });
  assert.equal(r.result, 'REVERT_NOT_STARTED');
  assert.equal(s({ total: 2, groups: [], noPrevious: 0, refusedNotDeployable: 0, refusedChanged: 2 }).result, 'REVERT_VERSION_CHANGED');
  assert.equal(s({ total: 2, groups: [], noPrevious: 0, refusedNotDeployable: 1, refusedChanged: 1 }).result, 'REVERT_NOT_DEPLOYABLE');
  assert.equal(s({ total: 2, groups: [], noPrevious: 2, refusedNotDeployable: 0, refusedChanged: 0 }).result, 'NO_PREVIOUS_VERSION');
  assert.equal(s({ total: 0, groups: [], noPrevious: 0, refusedNotDeployable: 0, refusedChanged: 0 }).result, 'NO_HOSTS');
});

// --- Fix 8: archive refused while a pending REVERT needs the version ---
test('pendingRevertsToVersion: an unexpired REVERT whose per-host previous version is this one', async () => {
  const D = '33333333-3333-4333-8333-333333333333';
  const run = (prevVersion) => withPool((sql) => {
    if (/WHERE d\.expiry_action = 'REVERT'/.test(sql)) return [{ id: D, expires_at: '2030-01-01T00:00:00Z' }];
    if (/SELECT dh\.host_id FROM deployment_hosts dh/.test(sql)) return [{ host_id: 'h1' }];
    if (/SELECT DISTINCT ON \(dhp\.host_id\)/.test(sql)) return [{ host_id: 'h1', policy_version_id: prevVersion }];
    throw new Error(`unexpected ${sql}`);
  }, () => expiry.pendingRevertsToVersion(VER));
  assert.deepEqual((await run(VER)).map((d) => d.id), [D]);
  assert.deepEqual(await run('44444444-4444-4444-8444-444444444444'), []);
});

// --- Fix 7 (+1b): a schedule whose creator lost the operator role fails, audited and notified ---
test('scheduled deployment of a creator without operator/admin role is failed (creator_not_authorized)', async () => {
  const DEP = '55555555-5555-4555-8555-555555555555';
  await withPool((sql, params) => {
    if (/FROM deployments d LEFT JOIN users u ON u\.id = d\.created_by/.test(sql)) {
      return [{ id: DEP, scheduled_at: new Date(), created_by: 'u1', username: 'bob', is_active: true, can_deploy: false }];
    }
    if (/^UPDATE deployments SET status = CASE/.test(sql.trim())) {
      return [{ id: DEP, status: 'FAILED', created_at: new Date(), started_at: null, mode: 'FULL' }];
    }
    return [];
  }, async (calls) => {
    await deployments.processScheduledDeployments();
    const select = calls.find((c) => /LEFT JOIN users u ON u\.id = d\.created_by/.test(c.sql));
    assert.match(select.sql, /user_roles ur JOIN roles r/);
    assert.match(select.sql, /r\.name IN \('operator', 'admin'\)/);
    assert.match(select.sql, /d\.expired = false/);
    const fail = calls.find((c) => /^UPDATE deployments SET status = CASE/.test(c.sql.trim()));
    assert.ok(fail, 'failDeployment ran');
    assert.match(fail.sql, /THEN 'PARTIAL' ELSE 'FAILED' END/, 'hosts that already succeeded make it PARTIAL');
    assert.match(fail.params[1], /no longer has the operator or admin role/);
    const audit = calls.find((c) => /INSERT INTO audit_events/.test(c.sql));
    assert.ok(audit, 'audited');
    const raw = audit.params[5];
    const meta = typeof raw === 'string' ? JSON.parse(raw) : raw;
    assert.equal(meta.reason, 'creator_not_authorized');
    const sched = calls.find((c) => /SELECT id FROM deployments WHERE status IN \('SCHEDULED', 'QUEUED'\)/.test(c.sql));
    assert.match(sched.sql, /expired = false/);
  });
});

test.after(async () => {
  fs.rmSync(BUNDLES, { recursive: true, force: true });
  await pool.end().catch(() => {});
  const { endHostLockPool } = await load('services/host-lock.js');
  await endHostLockPool().catch(() => {});
});
