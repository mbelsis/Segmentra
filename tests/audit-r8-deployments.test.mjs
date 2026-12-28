// Audit round 8 (deployments, expiry, scope approval, readiness, SSH executor): pure helpers, exported SQL and handlers
// with a stubbed pool. No API, database or Docker needed.
// Run after `npm run build`: node --test tests/audit-r8-deployments.test.mjs
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

const BUNDLES = fs.mkdtempSync(path.join(os.tmpdir(), 'r8-bundles-'));
process.env.DATABASE_URL ||= 'postgres://segmentra:unused@127.0.0.1:1/unused';
process.env.JWT_SECRET ||= 'audit-r8-deployments-test-secret-0123456789';
process.env.BUNDLES_DIR = BUNDLES;

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const read = (p) => fs.readFileSync(path.join(root, p), 'utf8');
const DIST = new URL('../apps/api/dist/', import.meta.url).href;
const load = (p) => import(new URL(p, DIST).href);

const { pool } = await load('db/pool.js');
const deployments = await load('routes/deployments.js');
const expiry = await load('services/deployment-expiry.js');
const applied = await load('services/deployment-applied.js');
const readiness = await load('services/deployment-readiness.js');
const { revertCancelScript, watchdogPidCheck, REVERT_CANCEL_GONE_EXIT } = await import('../packages/executor/dist/index.js');

const norm = (sql) => String(sql).replace(/\s+/g, ' ');
const posix = process.platform !== 'win32';

/** Replace pool.query (and connect) for the duration of fn; `handler(sql, params)` returns rows (or undefined for []). */
async function withPool(handler, fn) {
  const orig = pool.query;
  const origConnect = pool.connect;
  const calls = [];
  const q = async (sql, params) => {
    calls.push({ sql: norm(sql), params });
    const rows = await handler(norm(sql), params);
    return { rows: rows ?? [], rowCount: (rows ?? []).length };
  };
  pool.query = q;
  pool.connect = async () => ({ query: q, release() {} });
  try {
    return await fn(calls);
  } finally {
    pool.query = orig;
    pool.connect = origConnect;
  }
}

function mockRes() {
  return {
    statusCode: 200,
    status(code) { this.statusCode = code; return this; },
    json(payload) { this.body = payload; return this; }
  };
}

function routeHandler(router, method, p) {
  const layer = router.stack.find((l) => l.route?.path === p && l.route.methods[method]);
  assert.ok(layer, `route ${method.toUpperCase()} ${p} exists`);
  const stack = layer.route.stack;
  return stack[stack.length - 1].handle;
}

// --- Finding 1: applied_at, never finished_at, decides what reached a host ---
test('migration 054 adds applied_at (backfilled) and approved_out_of_scope_host_ids, idempotently', () => {
  const names = fs.readdirSync(path.join(root, 'packages/db/migrations')).filter((f) => f.startsWith('054_'));
  assert.equal(names.length, 1, 'exactly one migration 054');
  assert.match(names[0], /^054_[a-z0-9_]+\.sql$/);
  const sql = norm(read(`packages/db/migrations/${names[0]}`));
  assert.match(sql, /ALTER TABLE deployment_hosts ADD COLUMN IF NOT EXISTS applied_at timestamptz/);
  assert.match(sql, /ALTER TABLE deployments ADD COLUMN IF NOT EXISTS approved_out_of_scope_host_ids uuid\[\]/);
  // Backfill: only rows not done yet, only rows whose rules may be on the host.
  assert.match(sql, /dh\.applied_at IS NULL/);
  assert.match(sql, /dh\.status = 'SUCCEEDED' OR dh\.may_be_applied = true/);
  // A reset (PENDING) or SKIPPED row's finished_at is never used as its apply time.
  assert.match(sql, /CASE WHEN dh\.status = 'SUCCEEDED' THEN dh\.finished_at END, dh\.started_at, CASE WHEN dh\.status = 'FAILED' THEN dh\.finished_at END, d\.started_at, d\.created_at/);
  assert.doesNotMatch(sql, /Down Migration/, 'no down section without an up marker');
});

test('appliedAt prefers applied_at; superseding needs a recorded success, applied later', () => {
  assert.equal(applied.appliedAt('x', 'y'), 'COALESCE(x.applied_at, x.finished_at, y.finished_at, y.created_at)');
  const sql = norm(applied.SUPERSEDING_SQL);
  assert.match(sql, /dh2\.status = 'SUCCEEDED' AND COALESCE\(dh2\.applied_at, .*\) > COALESCE\(dh\.applied_at, /);
  assert.doesNotMatch(sql, /'RUNNING'/, 'a deployment still running on the host supersedes nothing (finding 3)');
  assert.doesNotMatch(sql, /'PENDING'/, 'a queued/paused deployment supersedes nothing (finding 3)');
  assert.match(sql, /ORDER BY COALESCE\(dh2\.applied_at,/);
  // The revert deployment itself is not a reason to skip its own hosts.
  assert.match(norm(applied.SUPERSEDED_REVERT_HOSTS_SQL), /dh2\.deployment_id <> dh\.deployment_id AND dh2\.deployment_id <> r\.id/);
  assert.match(norm(applied.SUPERSEDED_REVERT_HOSTS_SQL), /JOIN deployment_hosts dh ON dh\.deployment_id = r\.revert_of_deployment_id/);
});

test('expiry uses the shared applied_at helpers (no finished_at-based copy left)', () => {
  const src = read('apps/api/src/services/deployment-expiry.ts');
  assert.match(src, /import \{ appliedAt, SUPERSEDING_SQL \} from '\.\/deployment-applied\.js'/);
  assert.doesNotMatch(src, /const appliedAt = /);
  assert.doesNotMatch(src, /const SUPERSEDING_SQL = /);
  const prev = norm(expiry.PREVIOUS_PER_HOST_SQL);
  assert.match(prev, /COALESCE\(dhp\.applied_at, .*\) < COALESCE\(dhe\.applied_at, /);
});

test('every host write that sets SUCCEEDED or may_be_applied also sets applied_at; retry/cancel/skip never touch it', () => {
  const src = read('apps/api/src/routes/deployments.ts');
  // All SQL template literals of the file.
  const stmts = [...src.matchAll(/`((?:[^`\\]|\\.|\$\{[^}]*\})*)`/gs)].map((m) => m[1]).filter((s) => /UPDATE deployment_hosts/.test(s));
  const setsMayBeApplied = stmts.filter((s) => /may_be_applied\s*=/.test(s));
  assert.ok(setsMayBeApplied.length >= 7, `found ${setsMayBeApplied.length} may_be_applied writes`);
  for (const s of setsMayBeApplied) assert.match(s, /applied_at\s*=/, `sets may_be_applied without applied_at:\n${s}`);
  const setsSucceeded = stmts.filter((s) => /SET status='SUCCEEDED'/.test(s) || /SET status=\$2/.test(s));
  assert.ok(setsSucceeded.length >= 2);
  for (const s of setsSucceeded) assert.match(s, /applied_at\s*=/, `sets SUCCEEDED without applied_at:\n${s}`);
  // Unknown outcome: the start of the attempt (the host lock was taken before it).
  assert.equal(applied.UNKNOWN_OUTCOME_APPLIED_AT_SQL, 'COALESCE(started_at, now())');
  // Statements that reset or skip hosts leave applied_at alone.
  for (const s of stmts.filter((x) => /status='PENDING', started_at=NULL|status='SKIPPED'/.test(x))) {
    assert.doesNotMatch(s, /applied_at/, `reset/skip must not touch applied_at:\n${s}`);
  }
  const exp = read('apps/api/src/services/deployment-expiry.ts');
  assert.doesNotMatch(exp, /applied_at\s*=/, 'the expiry job never writes applied_at');
});

// --- Finding 2: failed hosts that may carry the new rules ---
test('sshFailureMayBeApplied: apply sent and no confirmed rollback', () => {
  const f = deployments.sshFailureMayBeApplied;
  assert.equal(f({ success: true, applyAttempted: true }), false);
  assert.equal(f({ success: false }), false, 'failed before the apply: nothing changed');
  assert.equal(f({ success: false, applyAttempted: false, rolledBack: false }), false);
  assert.equal(f({ success: false, applyAttempted: true, rolledBack: true }), false, 'rollback confirmed');
  assert.equal(f({ success: false, applyAttempted: true, rolledBack: false }), true, 'revert lost / rollback failed');
  assert.equal(f({ success: false, applyAttempted: true }), true, 'exception after the apply');
});

test('run-ssh reports applyAttempted from the apply step on, in every failure after it', () => {
  const src = read('packages/executor/src/run-ssh.ts');
  const flag = src.indexOf('applyAttempted = true;');
  const apply = src.indexOf('const applyResult = await sudo(');
  assert.ok(flag > 0 && flag < apply, 'set right before the apply command');
  assert.ok(src.indexOf('Error: failed to install policy file') < flag, 'earlier failures stay applyAttempted=false');
  assert.match(src, /stderr: stderr \+ `\\n\$\{msg\}\\n`,\n\s*applyAttempted,\n\s*\.\.\.extra/, 'fail() carries the flag (also the exception path)');
  assert.match(src, /liveRulesHash, persistence, applyAttempted \}/);
});

test('ansibleFailureMayBeApplied: a timed-out run for hosts without a known outcome (or recap ok); otherwise what the playbook reported', () => {
  const f = deployments.ansibleFailureMayBeApplied;
  assert.equal(f({ timedOut: false }), false);
  assert.equal(f({ timedOut: false, outcome: { ok: false } }), false);
  // Review 2026-12 (02-1): no longer "never without a timeout". A host that failed after its revert was armed and whose
  // previous state is not known to be back may carry the rules (details: tests/review-2026-12-deployments.test.mjs).
  assert.equal(f({ timedOut: false, outcome: { ok: false, armed: true } }), true);
  assert.equal(f({ timedOut: false, outcome: { ok: false, armed: true, failureOutcome: 'unknown' } }), true);
  assert.equal(f({ timedOut: false, outcome: { ok: false, armed: true, failureOutcome: 'restored' } }), false);
  assert.equal(f({ timedOut: true }), true, 'killed before its recap line');
  assert.equal(f({ timedOut: true, outcome: { ok: true } }), true, 'applied, but the run is counted as failed');
  assert.equal(f({ timedOut: true, outcome: { ok: false } }), false, 'recap shows the failure (playbook rolled back)');
});

// --- Finding 3: expiry acts on hosts a later deployment has not replaced yet ---
test('REMOVE re-checks under the host lock; a pre-lock skip is only for a recorded success', () => {
  const src = read('apps/api/src/services/deployment-expiry.ts');
  const remove = src.slice(src.indexOf('async function handleRemove'), src.indexOf('export const PREVIOUS_PER_HOST_SQL'));
  assert.ok(remove.indexOf('acquireHostLock(h.host_id)') < remove.indexOf('findSupersedingDeployment(dep, h.host_id)'));
  assert.match(norm(expiry.PREVIOUS_PER_HOST_SQL), /dhp\.status = 'SUCCEEDED'/);
});

test('revert deployment: superseded hosts are SKIPPED under the host lock and recorded as SKIPPED on the expired one', async () => {
  const src = read('apps/api/src/routes/deployments.ts');
  // SSH: after acquireHostLock, before the host is claimed RUNNING.
  const ssh = src.slice(src.indexOf('releaseHostLock = await acquireHostLock(h.id);'));
  assert.ok(ssh.indexOf('supersededRevertHosts(deploymentId, [String(h.id)])') < ssh.indexOf(`SET status='RUNNING', started_at=now()`));
  // Ansible: after acquireHostLocks, before the inventory is written.
  const ans = src.slice(src.indexOf('releaseHostLocks = await acquireHostLocks(bundleHostIds);'));
  assert.ok(ans.indexOf('supersededRevertHosts(deploymentId, bundleHostIds)') < ans.indexOf('writeInventory(bundleHostIds)'));
  assert.equal(applied.revertSupersededMessage('D2'), 'Not reverted: the expired rules were replaced by later deployment D2');
  assert.ok(applied.revertSupersededMessage('D2').startsWith(applied.REVERT_SUPERSEDED_PREFIX));
  // supersededRevertHosts: map of host -> superseding deployment; nothing to ask for no hosts.
  await withPool((sql) => {
    assert.match(sql, /FROM deployments r JOIN deployment_hosts dh ON dh\.deployment_id = r\.revert_of_deployment_id/);
    return [{ host_id: 'h1', superseded_by: 'D2' }, { host_id: 'h2', superseded_by: null }];
  }, async (calls) => {
    assert.equal((await applied.supersededRevertHosts('R', [])).size, 0);
    assert.equal(calls.length, 0);
    const m = await applied.supersededRevertHosts('R', ['h1', 'h2']);
    assert.deepEqual([...m], [['h1', 'D2']]);
  });
  // recordRevertOutcome: SKIPPED with the prefix -> expiry_status SKIPPED, not FAILED.
  assert.match(norm(src), /WHEN rev\.status = 'SKIPPED' AND rev\.message LIKE \$2::text \|\| '%' THEN 'SKIPPED'/);
});

// --- Finding 5: REVERT looks at every policy set ---
test('previous version per host is not limited to the same policy set', () => {
  const sql = norm(expiry.PREVIOUS_PER_HOST_SQL);
  assert.doesNotMatch(sql, /policy_set_id = pve\.policy_set_id/);
  assert.doesNotMatch(sql, /pve\./);
  assert.match(sql, /ps\.name AS policy_set_name/);
  assert.match(read('apps/api/src/services/deployment-expiry.ts'), /of whatever policy set/);
});

test('pendingRevertsToVersion considers REVERT deployments of every policy set', async () => {
  await withPool((sql) => {
    if (/WHERE d\.expiry_action = 'REVERT'/.test(sql)) {
      assert.doesNotMatch(sql, /policy_set_id/);
      return [];
    }
    throw new Error(`unexpected ${sql}`);
  }, async () => {
    assert.deepEqual(await expiry.pendingRevertsToVersion('22222222-2222-4222-8222-222222222222'), []);
  });
});

test('summarizeRevert names another policy set', () => {
  const r = expiry.summarizeRevert({
    total: 1, groups: [{ deploymentId: 'R1', versionId: 'v', versionNumber: 4, policySetName: 'Base', hostCount: 1, started: true }],
    noPrevious: 0, refusedNotDeployable: 0, refusedChanged: 0
  });
  assert.match(r.message, /Redeploying "Base" v4 to 1 host\(s\) via deployment R1/);
});

// --- Finding 4: what an approval covered ---
test('outOfScopeNotCoveredByApproval: NULL covers all (older approvals), otherwise only the hosts approved', () => {
  const f = deployments.outOfScopeNotCoveredByApproval;
  assert.deepEqual(f(['a', 'b'], null), []);
  assert.deepEqual(f(['a', 'b'], undefined), []);
  assert.deepEqual(f(['a', 'b'], []), ['a', 'b'], 'approved for another reason (high risk): covers no host');
  assert.deepEqual(f(['a', 'b'], ['a']), ['b']);
  assert.deepEqual(f(['a'], ['a', 'c']), []);
});

const DEP = '66666666-6666-4666-8666-666666666666';
const APPROVER = '77777777-7777-4777-8777-777777777777';
function scopeHandler(dep, extra = () => undefined) {
  return (sql, params) => {
    const r = extra(sql, params);
    if (r !== undefined) return r;
    if (/^SELECT pv\.status FROM deployments d JOIN policy_versions pv/.test(sql)) return [{ status: 'APPROVED' }];
    if (/^SELECT d\.policy_version_id FROM deployments d WHERE d\.id=\$1 AND d\.status = ANY/.test(sql)) return [{ policy_version_id: 'v1' }];
    if (/SELECT approved_rules_hash FROM policy_versions/.test(sql)) return [];
    if (/^SELECT policy_version_id, requires_approval, approved_by, approved_out_of_scope_host_ids, revert_of_deployment_id, addon_policy_version_ids FROM deployments/.test(sql)) return [dep];
    if (/^SELECT host_id FROM deployment_hosts WHERE deployment_id=\$1 AND status='PENDING'/.test(sql)) return [{ host_id: 'a' }, { host_id: 'b' }];
    if (/FROM policy_versions pv JOIN policy_sets ps/.test(sql)) {
      return [{ id: 'ps1', name: 'Web', scope_type: 'TAG', scope_tag_id: 't1', scope_vlan_id: null, scope_changed_after_approval: false }];
    }
    if (/FROM hosts h CROSS JOIN policy_versions pv/.test(sql)) {
      return [
        { id: 'a', hostname: 'a', member: false, member_at_approval: false },
        { id: 'b', hostname: 'b', member: false, member_at_approval: false },
      ];
    }
    if (/^UPDATE deployments SET requires_approval=true/.test(sql)) return [{ requires_approval: true }];
    return [];
  };
}

test('start: an approval that covered only some out-of-scope hosts is withdrawn and a new one required', async () => {
  const start = routeHandler(deployments.deploymentsRouter, 'post', '/deployments/:deploymentId/start');
  const dep = { policy_version_id: 'v1', requires_approval: true, approved_by: APPROVER, approved_out_of_scope_host_ids: ['a'], revert_of_deployment_id: null };
  await withPool(scopeHandler(dep), async (calls) => {
    const res = mockRes();
    await start({ params: { deploymentId: DEP }, body: {}, auth: { userId: 'u1', username: 'op' }, ip: '127.0.0.1' }, res);
    assert.equal(res.statusCode, 409);
    assert.equal(res.body.error, 'deployment_requires_approval');
    assert.match(res.body.message, /: b/);
    assert.match(res.body.message, /earlier approval did not cover/);
    const upd = calls.find((c) => /^UPDATE deployments SET requires_approval=true/.test(c.sql));
    assert.ok(upd, 'approval withdrawn');
    assert.match(upd.sql, /approved_by=NULL, approved_at=NULL, approved_out_of_scope_host_ids=NULL/);
    assert.match(upd.sql, /approved_by IS NOT DISTINCT FROM \$3::uuid/);
    assert.equal(upd.params[2], APPROVER);
    const audit = calls.find((c) => /INSERT INTO audit_events/.test(c.sql));
    assert.equal(audit.params[1], 'DEPLOYMENT_APPROVAL_REQUIRED');
    const meta = typeof audit.params[5] === 'string' ? JSON.parse(audit.params[5]) : audit.params[5];
    assert.equal(meta.approvalWithdrawn, true);
    assert.ok(!calls.some((c) => /SET status='RUNNING'/.test(c.sql)), 'not claimed');
  });
});

test('start: an approval that covered every out-of-scope host still holds; legacy approvals (NULL) are not re-checked', async () => {
  for (const covered of [['a', 'b'], null]) {
    const dep = { policy_version_id: 'v1', requires_approval: true, approved_by: APPROVER, approved_out_of_scope_host_ids: covered, revert_of_deployment_id: null };
    const start = routeHandler(deployments.deploymentsRouter, 'post', '/deployments/:deploymentId/start');
    // Stop right after the scope check: the management VLAN lookup throws a non-VLAN error.
    await withPool(scopeHandler(dep, (sql) => { if (/system_settings/.test(sql)) throw new Error('stop-here'); }), async (calls) => {
      await assert.rejects(start({ params: { deploymentId: DEP }, body: {}, auth: { userId: 'u1', username: 'op' }, ip: '127.0.0.1' }, mockRes()), /stop-here/);
      assert.ok(!calls.some((c) => /^UPDATE deployments SET requires_approval=true/.test(c.sql)), `approval kept (${JSON.stringify(covered)})`);
    });
  }
});

test('approve records the hosts outside the scope at approval time', async () => {
  const approve = routeHandler(deployments.deploymentsRouter, 'post', '/deployments/:deploymentId/approve');
  await withPool((sql) => {
    if (/^SELECT status, created_by, requires_approval, approved_by, policy_version_id, addon_policy_version_ids,\s+approval_reason, out_of_scope_host_ids FROM deployments/.test(sql)) {
      return [{ status: 'QUEUED', created_by: 'creator', requires_approval: true, approved_by: null, policy_version_id: 'v1', approval_reason: 'x', out_of_scope_host_ids: ['b'] }];
    }
    if (/^SELECT host_id FROM deployment_hosts WHERE deployment_id=\$1$/.test(sql.trim())) return [{ host_id: 'a' }, { host_id: 'b' }];
    if (/FROM policy_versions pv JOIN policy_sets ps/.test(sql)) {
      return [{ id: 'ps1', name: 'Web', scope_type: 'TAG', scope_tag_id: 't1', scope_vlan_id: null, scope_changed_after_approval: false }];
    }
    if (/FROM hosts h CROSS JOIN policy_versions pv/.test(sql)) {
      return [{ id: 'a', hostname: 'a', member: true, member_at_approval: true }, { id: 'b', hostname: 'b', member: false, member_at_approval: false }];
    }
    if (/^UPDATE deployments SET approved_by=\$2/.test(sql)) return [{ id: DEP, approval_reason: 'x' }];
    return [];
  }, async (calls) => {
    const res = mockRes();
    await approve({ params: { deploymentId: DEP }, auth: { userId: APPROVER, username: 'appr' }, ip: '127.0.0.1' }, res);
    assert.equal(res.statusCode, 200);
    const upd = calls.find((c) => /^UPDATE deployments SET approved_by=\$2/.test(c.sql));
    assert.match(upd.sql, /approved_out_of_scope_host_ids=\$3::uuid\[\]/);
    assert.deepEqual(upd.params[2], ['b']);
  });
});

test('resume: re-checks scope; a PAUSED deployment that needs an approval goes back to QUEUED', async () => {
  const resume = routeHandler(deployments.deploymentsRouter, 'post', '/deployments/:deploymentId/resume');
  const dep = { policy_version_id: 'v1', requires_approval: false, approved_by: null, approved_out_of_scope_host_ids: null, revert_of_deployment_id: null };
  await withPool(scopeHandler(dep, (sql) => (/^SELECT status FROM deployments WHERE id=\$1$/.test(sql.trim()) ? [{ status: 'PAUSED' }] : undefined)), async (calls) => {
    const res = mockRes();
    await resume({ params: { deploymentId: DEP }, body: {}, auth: { userId: 'u1', username: 'op' }, ip: '127.0.0.1' }, res);
    assert.equal(res.statusCode, 409);
    assert.equal(res.body.error, 'deployment_requires_approval');
    const upd = calls.find((c) => /^UPDATE deployments SET requires_approval=true/.test(c.sql));
    assert.match(upd.sql, /status = CASE WHEN status = 'PAUSED' THEN 'QUEUED' ELSE status END/);
    assert.match(upd.sql, /status IN \('QUEUED', 'SCHEDULED', 'PAUSED'\)/);
    assert.ok(!calls.some((c) => /SET status='RUNNING'/.test(c.sql)), 'not claimed');
  });
});

test('automatic expiry reverts stay exempt from the scope re-check', () => {
  const src = read('apps/api/src/routes/deployments.ts');
  assert.match(src, /if \(!dep \|\| dep\.revert_of_deployment_id\) return null;/);
});

// --- Finding 6: readiness cannot be skipped by toggling `enabled` ---
test('readiness returns the hosts it checked', async () => {
  await withPool((sql) => {
    assert.match(sql, /NOT EXISTS \(SELECT 1 FROM deployment_hosts done WHERE done\.host_id = h\.id AND done\.status = 'SUCCEEDED'\)/);
    return [{ id: 'h1', hostname: 'one', mgmt_ip: null, ssh_port: 22, firewall_backend: 'iptables' }];
  }, async () => {
    const r = await readiness.checkFirstDeploymentReadiness(DEP);
    assert.deepEqual(r.checkedHostIds, ['h1']);
    assert.equal(r.blocked.length, 1, 'no management IP: blocked without SSH');
  });
});

test('the run fails first-policy hosts the readiness check did not cover, before reading the hosts to deploy', async () => {
  const sql = norm(deployments.FAIL_UNCHECKED_FIRST_POLICY_HOSTS_SQL);
  assert.match(sql, /UPDATE deployment_hosts dh SET status='FAILED'/);
  assert.match(sql, /dh\.status='PENDING'/);
  assert.match(sql, /NOT \(dh\.host_id = ANY\(\$2::uuid\[\]\)\)/);
  assert.match(sql, /done\.host_id = dh\.host_id AND done\.status = 'SUCCEEDED'/);
  assert.doesNotMatch(sql, /enabled/, 'independent of the enabled flag');
  assert.match(deployments.READINESS_NOT_CHECKED_MESSAGE, /readiness was not checked for this host/);
  const src = read('apps/api/src/routes/deployments.ts');
  const gen = src.slice(src.indexOf('async function generateBundle('));
  const skipDisabled = gen.indexOf(`message='Host is disabled'`);
  const failUnchecked = gen.indexOf('FAIL_UNCHECKED_FIRST_POLICY_HOSTS_SQL');
  const readHosts = gen.indexOf(`WHERE dh.deployment_id=$1 AND h.enabled=true AND dh.status='PENDING'`);
  assert.ok(skipDisabled < failUnchecked && failUnchecked < readHosts);
  // Start, the scheduler and resume pass the checked set; resume runs the check.
  assert.match(src, /runDeploymentInBackground\(deploymentId, req\.ip, undefined, \{ readinessCheckedHostIds: readiness\.checkedHostIds \}\)/);
  assert.match(src, /executeDeploymentStart\(row\.id, undefined, \{ readinessCheckedHostIds: readiness\.checkedHostIds \}\)/);
  assert.match(src, /runDeploymentInBackground\(deploymentId, req\.ip, '\[Deployment Resume Error\]', \{ readinessCheckedHostIds \}\)/);
  const resume = src.slice(src.indexOf(`'/deployments/:deploymentId/resume'`));
  assert.ok(resume.indexOf('checkFirstDeploymentReadiness(deploymentId)') < resume.indexOf(`claimDeploymentForStart(deploymentId, ['PAUSED'])`));
});

test('generateBundle with no readiness set fails a first-policy host (stubbed pool)', async () => {
  // Through executeDeploymentStart: stop right after the readiness UPDATE by failing the next query.
  let sawFail = null;
  await withPool((sql, params) => {
    if (/^SELECT pv\.status, d\.policy_version_id FROM deployments d/.test(sql)) return [{ status: 'APPROVED', policy_version_id: 'v1' }];
    if (/SELECT value FROM system_settings WHERE key='deployment_executor'/.test(sql)) return [{ value: 'ssh' }];
    if (/SELECT value FROM system_settings/.test(sql)) return [];
    if (/^SELECT \* FROM deployments WHERE id=\$1/.test(sql)) return [{ id: DEP, policy_version_id: 'v1' }];
    if (/UPDATE deployment_hosts dh SET status='FAILED'/.test(sql)) { sawFail = params; throw new Error('stop-here'); }
    return [];
  }, async () => {
    await assert.rejects(deployments.executeDeploymentStart(DEP), /stop-here/);
  });
  assert.ok(sawFail, 'readiness filter ran');
  assert.deepEqual(sawFail[1], []);
});

// --- Finding 7: the nohup revert cancel only kills its own watchdog ---
test('watchdog cancel script checks the pid\'s command line for the marker before killing', () => {
  const s = revertCancelScript('pid:4242', '/var/lib/segmentra/backups/revert-fired.x');
  assert.ok(s.includes(watchdogPidCheck('/var/lib/segmentra/backups/revert-fired.x')));
  assert.match(s, /\/proc\/\$pid\/cmdline/);
  assert.match(s, /ps -o args= -p "\$pid"/);
  assert.match(s, /grep -qF -- '\/var\/lib\/segmentra\/backups\/revert-fired\.x'/);
  assert.ok(s.indexOf('if ! seg_ours; then') < s.indexOf('kill "$pid"'));
  assert.doesNotMatch(s, /if ! kill -0 "\$pid"/);
});

test('watchdog cancel: kills a watchdog naming the marker; never kills an unrelated process reusing the pid', { skip: !posix }, () => {
  const sh = (s) => spawnSync('/bin/sh', ['-c', s], { encoding: 'utf8' });
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'seg-r8-'));
  const marker = path.join(dir, 'marker');
  // Same shape as the real watchdog: its command line runs <marker>.sh.
  const ours = sh(`nohup sh -c 'sleep 30; /bin/sh ${marker}.sh' >/dev/null 2>&1 </dev/null & echo $!`).stdout.trim();
  assert.equal(sh(revertCancelScript(`pid:${ours}`, marker)).status, 0);
  assert.notEqual(spawnSync('kill', ['-0', ours]).status, 0, 'our watchdog was stopped');
  assert.equal(sh(revertCancelScript(`pid:${ours}`, marker)).status, 0, 'idempotent');

  const marker2 = path.join(dir, 'marker2');
  const other = sh('nohup sh -c "sleep 30" >/dev/null 2>&1 </dev/null & echo $!').stdout.trim();
  try {
    assert.equal(sh(revertCancelScript(`pid:${other}`, marker2)).status, REVERT_CANCEL_GONE_EXIT, 'pid reused: the watchdog is gone (lost)');
    assert.equal(spawnSync('kill', ['-0', other]).status, 0, 'the unrelated process was not killed');
    assert.ok(!fs.existsSync(`${marker2}.cancelled`), 'nothing was cancelled');
  } finally {
    spawnSync('kill', [other]);
  }
});
