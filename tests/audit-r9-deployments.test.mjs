// Audit round 9 (deployments, expiry REVERT/REMOVE, create-time safety check, expiry during a run): pure helpers,
// exported SQL and handlers with a stubbed pool. No API, database or Docker needed.
// Run after `npm run build`: node --test tests/audit-r9-deployments.test.mjs
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

const BUNDLES = fs.mkdtempSync(path.join(os.tmpdir(), 'r9-bundles-'));
process.env.DATABASE_URL ||= 'postgres://segmentra:unused@127.0.0.1:1/unused';
process.env.JWT_SECRET ||= 'audit-r9-deployments-test-secret-0123456789';
process.env.BUNDLES_DIR = BUNDLES;

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const read = (p) => fs.readFileSync(path.join(root, p), 'utf8');
const DIST = new URL('../apps/api/dist/', import.meta.url).href;
const load = (p) => import(new URL(p, DIST).href);

const { pool } = await load('db/pool.js');
const deployments = await load('routes/deployments.js');
const expiry = await load('services/deployment-expiry.js');

const norm = (sql) => String(sql).replace(/\s+/g, ' ');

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
    // Fire-and-forget work of the code under test (notifications) still sees the stub, never a real connection.
    await new Promise((r) => setTimeout(r, 50));
    pool.query = orig;
    pool.connect = origConnect;
  }
}

const DEP = { id: 'E', policy_set_name: 'Web', version_number: 3 };
const host = (id, extra = {}) => ({
  host_id: id, status: 'SUCCEEDED', may_be_applied: false, expiry_status: null, expiry_message: null,
  hostname: `host-${id}`, mgmt_ip: '10.0.0.1', ssh_port: 22, firewall_backend: 'nftables', superseded_by: null, ...extra,
});
const isPrev = (sql) => /SELECT DISTINCT ON \(dhp\.host_id\)/.test(sql);
const isSetExpiry = (sql) => /UPDATE deployment_hosts SET expiry_status=\$3, expiry_message=\$4/.test(sql);

// --- Findings 1 and 2: what a host ran before the expiring deployment ---
test('previous deployment per host: the same version counts, and nothing behind an expiry REMOVE', () => {
  const sql = norm(expiry.PREVIOUS_PER_HOST_SQL);
  assert.doesNotMatch(sql, /d\.policy_version_id <> de\.policy_version_id/, 'a same-version deployment is not skipped over (finding 1)');
  // The same version on the same base layer (policy layering).
  assert.match(sql, /\(d\.policy_version_id = de\.policy_version_id AND d\.base_policy_version_id IS NOT DISTINCT FROM de\.base_policy_version_id AND d\.addon_policy_version_ids = de\.addon_policy_version_ids\) AS same_version/);
  // Finding 2: a row is no "previous" once any expiry REMOVE on the host ran at or after its rules were applied.
  assert.match(sql, /AND NOT \( EXISTS \(SELECT 1 FROM deployment_hosts rm WHERE rm\.host_id = dhp\.host_id AND rm\.expiry_status = 'REMOVED' AND rm\.expiry_processed_at >= COALESCE\(dhp\.applied_at, /);
  // Unchanged: latest applied before the expiring one, never an expired deployment.
  assert.match(sql, /COALESCE\(dhp\.applied_at, .*\) < COALESCE\(dhe\.applied_at, /);
  assert.match(sql, /ORDER BY dhp\.host_id, COALESCE\(dhp\.applied_at, .*\) DESC/);
  assert.match(sql, /d\.expires_at IS NULL OR \(d\.expired = false AND d\.expires_at > now\(\) \+ interval '1 minute'\)/);
});

test('alreadyOnPrevious: same version through a deployment that does not expire', () => {
  assert.equal(expiry.alreadyOnPrevious({ same_version: true, expires_at: null }), true);
  assert.equal(expiry.alreadyOnPrevious({ same_version: true, expires_at: '2030-01-01T00:00:00Z' }), false, 'temporary: put back with its own expiry');
  assert.equal(expiry.alreadyOnPrevious({ same_version: false, expires_at: null }), false);
  assert.equal(expiry.alreadyOnPrevious({ expires_at: null }), false);
});

test('REVERT leaves a host that already ran this version alone (no revert deployment, expiry SKIPPED)', async () => {
  const state = new Map();
  await withPool((sql, params) => {
    if (/WHERE d\.revert_of_deployment_id = \$1/.test(sql)) return [];
    if (isPrev(sql)) {
      assert.deepEqual(params, ['E', ['h1', 'h2']]);
      // h1: v3 again, through permanent deployment A. h2: nothing before (e.g. its last state was an expiry REMOVE).
      return [{ host_id: 'h1', deployment_id: 'A', policy_version_id: 'v3', version_number: 3, version_status: 'DEPLOYED', expires_at: null, expiry_action: null, policy_set_name: 'Web', same_version: true }];
    }
    if (isSetExpiry(sql)) { state.set(params[1], { expiry_status: params[2], expiry_message: params[3] }); return []; }
    if (/SELECT host_id, expiry_status, expiry_message FROM deployment_hosts/.test(sql)) return [...state].map(([host_id, v]) => ({ host_id, ...v }));
    if (/INSERT INTO deployments/.test(sql)) throw new Error('no revert deployment may be created');
    return [];
  }, async () => {
    const r = await expiry.handleRevert(DEP, [host('h1'), host('h2')]);
    assert.equal(state.get('h1').expiry_status, 'SKIPPED');
    assert.match(state.get('h1').expiry_message, /^No revert needed: already on the version it ran before \(v3, applied by deployment A, which does not expire\)/);
    assert.equal(state.get('h2').expiry_status, 'SKIPPED');
    assert.ok(state.get('h2').expiry_message.startsWith(expiry.REVERT_NO_PREVIOUS_MESSAGE));
    assert.equal(r.outcome.result, 'NO_PREVIOUS_VERSION');
    assert.match(r.outcome.message, /1 other host\(s\) already ran this version before/);
    assert.equal(r.outcome.revertDeploymentId, undefined);
  });
});

test('summarizeRevert: nothing to revert, and hosts left alone are named next to a started revert', () => {
  const s = expiry.summarizeRevert;
  let r = s({ total: 2, groups: [], noPrevious: 0, refusedNotDeployable: 0, refusedChanged: 0, alreadyOnPrevious: 2 });
  assert.equal(r.result, 'NOTHING_TO_REVERT');
  assert.match(r.message, /2 host\(s\) already ran this version/);
  r = s({ total: 3, groups: [{ deploymentId: 'R1', versionId: 'v', versionNumber: 2, hostCount: 2, started: true }], noPrevious: 0, refusedNotDeployable: 0, refusedChanged: 0, alreadyOnPrevious: 1 });
  assert.equal(r.result, 'REVERT_STARTED');
  assert.match(r.message, /1 host\(s\) already ran this version before the expired deployment and were left as they are/);
});

test('pendingRevertsToVersion: a host that keeps what it runs needs no version; a temporary same-version previous does', async () => {
  const run = (row) => withPool((sql, params) => {
    if (/WHERE d\.expiry_action = 'REVERT'/.test(sql)) {
      assert.doesNotMatch(sql, /\$1/, 'no parameter left in the query');
      assert.equal(params, undefined);
      return [{ id: 'D', expires_at: '2030-01-01T00:00:00Z' }];
    }
    if (/SELECT dh\.host_id FROM deployment_hosts dh/.test(sql)) return [{ host_id: 'h1' }];
    if (isPrev(sql)) return [{ host_id: 'h1', policy_version_id: 'V', ...row }];
    throw new Error(`unexpected ${sql}`);
  }, () => expiry.pendingRevertsToVersion('V'));
  assert.deepEqual(await run({ same_version: true, expires_at: null }), []);
  assert.deepEqual((await run({ same_version: true, expires_at: '2031-01-01T00:00:00Z' })).map((d) => d.id), ['D']);
  assert.deepEqual((await run({ same_version: false, expires_at: null })).map((d) => d.id), ['D']);
});

// --- Finding 4: REMOVE and hosts whose outcome is unknown ---
test('outcomeUnknown: may_be_applied without a recorded success', () => {
  assert.equal(expiry.outcomeUnknown({ status: 'FAILED', may_be_applied: true }), true);
  assert.equal(expiry.outcomeUnknown({ status: 'PENDING', may_be_applied: true }), true);
  assert.equal(expiry.outcomeUnknown({ status: 'SUCCEEDED', may_be_applied: true }), false);
  assert.equal(expiry.outcomeUnknown({ status: 'FAILED', may_be_applied: false }), false);
  assert.equal(expiry.outcomeUnknown({ status: 'RUNNING', may_be_applied: true }), false);
});

test('REMOVE does not touch an outcome-unknown host that has an earlier, still valid deployment', async () => {
  const state = new Map();
  const audits = [];
  await withPool((sql, params) => {
    if (isPrev(sql)) {
      assert.deepEqual(params, ['E', ['h1']], 'asked only for outcome-unknown hosts');
      return [{ host_id: 'h1', deployment_id: 'A', policy_version_id: 'v2', version_number: 2, version_status: 'DEPLOYED', expires_at: null, expiry_action: null, policy_set_name: 'Base', same_version: false }];
    }
    if (isSetExpiry(sql)) { state.set(params[1], { expiry_status: params[2], expiry_message: params[3] }); return []; }
    if (/INSERT INTO audit_log|INSERT INTO audit_events/i.test(sql)) audits.push(params);
    return [];
  }, async (calls) => {
    // h1: timed out (FAILED, may_be_applied) on top of permanent deployment A. h2: never applied.
    const r = await expiry.handleRemove(DEP, [host('h1', { status: 'FAILED', may_be_applied: true }), host('h2', { status: 'FAILED' })]);
    assert.equal(state.get('h1').expiry_status, 'SKIPPED');
    assert.ok(state.get('h1').expiry_message.startsWith(expiry.REMOVE_UNKNOWN_OUTCOME_PREFIX));
    assert.match(state.get('h1').expiry_message, /"Base" v2 \(deployment A, still valid\)/);
    assert.match(state.get('h1').expiry_message, /Verify the host .* redeploy/);
    assert.equal(r.outcome.result, 'REMOVE_NOT_VERIFIED');
    assert.deepEqual(r.outcome.hostCounts, { total: 2, removed: 0, failed: 0, skipped: 1, unverified: 1 });
    assert.deepEqual(r.details, { hostsNotRemovedOutcomeUnknown: ['host-h1'] }, 'named in the notification');
    assert.ok(calls.some((c) => c.params?.some?.((p) => p === 'POLICY_EXPIRY_REMOVE_SKIPPED')), 'audited');
  });
  // Resumed after an interruption: counted again from the recorded message, nothing is asked or written.
  await withPool((sql) => { if (isPrev(sql) || isSetExpiry(sql)) throw new Error('nothing to do on resume'); return []; }, async () => {
    const r = await expiry.handleRemove(DEP, [host('h1', { status: 'FAILED', may_be_applied: true, expiry_status: 'SKIPPED', expiry_message: state.get('h1').expiry_message })]);
    assert.equal(r.outcome.result, 'REMOVE_NOT_VERIFIED');
    assert.equal(r.outcome.hostCounts.unverified, 1);
  });
});

test('REMOVE source: hosts with a recorded success, and unknown hosts without a valid previous deployment, are still removed', () => {
  const src = read('apps/api/src/services/deployment-expiry.ts');
  const remove = src.slice(src.indexOf('export async function handleRemove'), src.indexOf('const REMOVED_AFTER_SQL'));
  assert.match(remove, /hosts\.filter\(\(h\) => !h\.expiry_status && outcomeUnknown\(h\) && !h\.superseded_by\)/);
  assert.ok(remove.indexOf('const keep = keepFor.get(h.host_id);') < remove.indexOf('acquireHostLock(h.host_id)'), 'decided before anything is run on the host');
  assert.ok(remove.indexOf('acquireHostLock(h.host_id)') < remove.indexOf('removeSegmentraPolicy('));
});

test('summarizeRemove', () => {
  const s = expiry.summarizeRemove;
  assert.equal(s({ removed: 2, failed: 0, skipped: 1, unverified: 0 }).result, 'REMOVED');
  assert.equal(s({ removed: 0, failed: 0, skipped: 3, unverified: 0 }).result, 'NOTHING_TO_REMOVE');
  assert.equal(s({ removed: 0, failed: 2, skipped: 0, unverified: 0 }).result, 'REMOVE_FAILED');
  assert.equal(s({ removed: 1, failed: 1, skipped: 0, unverified: 0 }).result, 'REMOVE_PARTIAL');
  const partial = s({ removed: 2, failed: 0, skipped: 0, unverified: 1 });
  assert.equal(partial.result, 'REMOVE_PARTIAL', 'never plain REMOVED while a host was left alone');
  assert.match(partial.message, /Removed Segmentra rules from 2\/2 host\(s\)\. 1 host\(s\) were NOT touched/);
  assert.equal(s({ removed: 0, failed: 0, skipped: 0, unverified: 1 }).result, 'REMOVE_NOT_VERIFIED');
});

// --- Finding 5: revert results reach the expired deployment ---
test('recordRevertOutcome: a retried revert replaces the failure recorded by the earlier attempt and refreshes the outcome', async () => {
  const src = norm(read('apps/api/src/routes/deployments.ts'));
  assert.match(src, /AND \(orig\.expiry_status = 'REVERT_QUEUED' OR \(orig\.expiry_status = 'FAILED' AND orig\.expiry_message LIKE \$3::text \|\| '%'\)\)/);
  assert.match(src, /ELSE \$3::text \|\| COALESCE\(rev\.message, rev\.status\) END/);
  assert.equal(deployments.REVERT_FAILED_PREFIX, 'Automatic revert failed: ');
  const refresh = norm(deployments.REFRESH_REVERT_OUTCOME_SQL);
  assert.match(refresh, /SET expiry_outcome = e\.expiry_outcome \|\| jsonb_build_object\( 'revertHostCounts'/);
  assert.match(refresh, /WHERE e\.id = \$1 AND e\.expiry_outcome IS NOT NULL AND e\.expiry_action = 'REVERT'/, 'an unfinished claim (no outcome yet) stays resumable');
});

test('closeUnstartableRevert: a QUEUED revert deployment is failed and its hosts on the expired deployment leave REVERT_QUEUED', async () => {
  let status = 'QUEUED';
  await withPool((sql, params) => {
    if (/SELECT 1 FROM deployments WHERE id=\$1 AND status='QUEUED' AND revert_of_deployment_id IS NOT NULL/.test(sql)) return status === 'QUEUED' ? [{}] : [];
    if (/UPDATE deployments SET status = CASE WHEN EXISTS/.test(sql)) {
      assert.deepEqual(params[2], ['QUEUED']);
      status = 'FAILED';
      return [{ id: 'R', status: 'FAILED', created_at: new Date(), started_at: null, mode: 'FULL' }];
    }
    if (/UPDATE deployment_hosts orig/.test(sql)) {
      assert.deepEqual(params, ['R', 'Not reverted:', 'Automatic revert failed: ']);
      return [{ deployment_id: 'E' }];
    }
    if (/^SELECT status FROM deployments WHERE id=\$1/.test(sql.trim())) return [{ status }];
    return [];
  }, async (calls) => {
    assert.equal(await deployments.closeUnstartableRevert('R', expiry.REVERT_UNSTARTABLE_MESSAGE), true);
    const hostFail = calls.find((c) => /UPDATE deployment_hosts SET status='FAILED', finished_at=now\(\), message=\$2/.test(c.sql));
    assert.match(hostFail.params[1], /^Not started: the revert deployment can no longer be started/);
    assert.ok(calls.some((c) => /UPDATE deployments e SET expiry_outcome/.test(c.sql) && c.params[0] === 'E'), 'stored outcome refreshed');
    // Not a QUEUED revert deployment (started meanwhile, or an ordinary deployment): nothing is changed.
    const before = calls.length;
    assert.equal(await deployments.closeUnstartableRevert('R', 'x'), false);
    assert.equal(calls.length, before + 1);
  });
});

test('summarizeRevert: an unstartable revert is never "start it manually"', () => {
  const s = expiry.summarizeRevert;
  const g = (id, extra) => ({ deploymentId: id, versionId: 'v', versionNumber: 2, hostCount: 1, started: false, ...extra });
  let r = s({ total: 1, groups: [g('R1', { unstartable: true })], noPrevious: 0, refusedNotDeployable: 0, refusedChanged: 0 });
  assert.equal(r.result, 'REVERT_NOT_STARTED');
  assert.doesNotMatch(r.message, /start them manually/);
  assert.match(r.message, /R1 could not be started and were closed .* deploy or remove a policy manually/);
  r = s({ total: 1, groups: [g('R1', {})], noPrevious: 0, refusedNotDeployable: 0, refusedChanged: 0 });
  assert.match(r.message, /start them manually/);
  r = s({ total: 2, groups: [g('R1', { unstartable: true }), { ...g('R2', {}), started: true }], noPrevious: 0, refusedNotDeployable: 0, refusedChanged: 0 });
  assert.equal(r.result, 'REVERT_STARTED');
  assert.match(r.message, /R1 could not be started and were closed/);
  const src = read('apps/api/src/services/deployment-expiry.ts');
  assert.match(src, /const closed = await closeUnstartableRevert\(id, REVERT_UNSTARTABLE_MESSAGE\);/);
  assert.match(src, /r\.status === 'FAILED' && !r\.started_at \? \{ started: false, unstartable: true \}/, 'resume recognises a revert closed earlier');
});

// --- Finding 6: create-time safety check ---
test('safetySampleHostIds: the same targets always give the same sample', () => {
  const ids = ['e', 'b', 'g', 'a', 'f', 'c', 'd'];
  assert.deepEqual(deployments.safetySampleHostIds(ids), ['a', 'b', 'c', 'd', 'e']);
  assert.deepEqual(deployments.safetySampleHostIds([...ids].reverse()), ['a', 'b', 'c', 'd', 'e']);
  assert.deepEqual(deployments.safetySampleHostIds(['b', 'a', 'b']), ['a', 'b']);
  assert.equal(deployments.SAFETY_CHECK_SAMPLE_SIZE, 5);
  const src = read('apps/api/src/routes/deployments.ts');
  assert.doesNotMatch(src, /targetIds\.slice\(0, 5\)/);
  assert.doesNotMatch(src, /Deployment would block SSH access from management VLAN/);
});

test('safetyCheckFailureMessage says what failed', () => {
  const m = deployments.safetyCheckFailureMessage;
  let t = m({ errors: ['Host web1: policy does not compile: no interface matches role dmz'], errorKinds: ['compile_error'] }, { checked: 5, targets: 40 });
  assert.match(t, /the policy does not compile for 1 of the hosts checked \(5 of the 40 target hosts were checked\)\. Host web1: policy does not compile/);
  assert.doesNotMatch(t, /block SSH/);
  t = m({ errors: ['Management VLAN has no subnet'], errorKinds: ['management_vlan_invalid'] }, { checked: 2, targets: 2 });
  assert.match(t, /the management VLAN setting cannot be used.*Management VLAN has no subnet/);
  t = m({ errors: ['Policy version not found'], errorKinds: ['policy_version_not_found'] }, { checked: 2, targets: 2 });
  assert.match(t, /the safety check failed \(all 2 target host\(s\) were checked\)\. Policy version not found/);
  t = m({ errors: ['a', 'b', 'c', 'd', 'e'], errorKinds: ['compile_error'] }, { checked: 5, targets: 5 });
  assert.match(t, /a; b; c; and 2 more$/);
});

test('checkDeploymentSafety reports the kind of each error', async () => {
  const { checkDeploymentSafety } = await load('services/safety-check.js');
  await withPool(() => [], async () => {
    const r = await checkDeploymentSafety({ policyVersionId: '22222222-2222-4222-8222-222222222222', hostIds: [] });
    assert.deepEqual(r.errors, ['Policy version not found']);
    assert.deepEqual(r.errorKinds, ['policy_version_not_found']);
  });
  const src = read('apps/api/src/services/safety-check.ts');
  assert.match(src, /policy does not compile: \$\{e\?\.message \?\? String\(e\)\}`\);\s+addKind\('compile_error'\)/);
  assert.match(src, /addKind\('management_vlan_invalid'\)/);
});

// --- Finding 7: a run stops handing out the policy once the deployment has expired ---
test('a running deployment past its expires_at starts no further host', async () => {
  assert.equal(deployments.PAST_EXPIRY_SQL, '(expires_at IS NOT NULL AND expires_at <= now())');
  assert.ok(!deployments.EXPIRED_DURING_RUN_MESSAGE.startsWith('Rollout halted:'), 'retry-failed must not re-queue these hosts');
  const src = read('apps/api/src/routes/deployments.ts');
  const n = norm(src);
  // Remaining PENDING hosts are SKIPPED, only while the deployment is RUNNING and past its expiry.
  assert.match(n, /UPDATE deployment_hosts SET status='SKIPPED', finished_at=now\(\), message=\$2 WHERE deployment_id=\$1 AND status='PENDING' AND EXISTS \(SELECT 1 FROM deployments WHERE id=\$1 AND status='RUNNING' AND \$\{PAST_EXPIRY_SQL\}\)/);
  assert.doesNotMatch(n.slice(n.indexOf('async function skipHostsPastExpiry'), n.indexOf('async function updateProgress')), /applied_at|may_be_applied/, 'a skip never touches applied_at');
  // SSH: checked between hosts, before the host lock, and again in the host claim after the lock wait.
  const loop = src.slice(src.indexOf('// Stop between hosts if the deployment was paused/stopped/cancelled'));
  assert.ok(loop.indexOf('await skipHostsPastExpiry(deploymentId)') < loop.indexOf('releaseHostLock = await acquireHostLock(h.id);'));
  assert.match(norm(loop), /SET status='RUNNING', started_at=now\(\), finished_at=NULL, message=NULL, applied_backend = CASE [^`]* END WHERE deployment_id=\$1 AND host_id=\$2 AND status='PENDING' AND EXISTS \(SELECT 1 FROM deployments WHERE id=\$1 AND status='RUNNING' AND NOT \$\{PAST_EXPIRY_SQL\}\)/);
  // Ansible: after the lock wait, before any secret is written.
  const ans = src.slice(src.indexOf('releaseHostLocks = await acquireHostLocks(bundleHostIds);'));
  assert.ok(ans.indexOf('await skipHostsPastExpiry(deploymentId)') < ans.indexOf('writeInventory(bundleHostIds)'));
  assert.match(ans, /bundleHostIds\.length > 0 \? await writeInventory\(bundleHostIds\)/);
});

// Expiry REMOVE can be reserved for admins (SEGMENTRA_EXPIRY_REMOVE_ADMIN_ONLY); off by default.
test('expiry REMOVE admin-only switch: off by default, checked before anything else in create', async () => {
  const fsMod = await import('node:fs');
  const dep = await import(new URL('../apps/api/dist/routes/deployments.js', import.meta.url).href);
  assert.equal(dep.expiryRemoveAdminOnly({}), false);
  assert.equal(dep.expiryRemoveAdminOnly({ SEGMENTRA_EXPIRY_REMOVE_ADMIN_ONLY: 'false' }), false);
  assert.equal(dep.expiryRemoveAdminOnly({ SEGMENTRA_EXPIRY_REMOVE_ADMIN_ONLY: ' TRUE ' }), true);
  const src = fsMod.readFileSync(new URL('../apps/api/src/routes/deployments.ts', import.meta.url), 'utf8');
  const guard = src.indexOf("error: 'expiry_remove_requires_admin'");
  assert.ok(guard > 0 && guard < src.indexOf('// Validate that the policy version is APPROVED'), 'refused before the version is even read');
  // The create logic is a function (createDeploymentRecord) the route calls with the caller's roles.
  assert.match(src, /b\.expiresAt && b\.expiryAction === 'REMOVE' && expiryRemoveAdminOnly\(\) && !actor\.roles\.includes\('admin'\)/);
  assert.match(src, /createDeploymentRecord\(b, \{ username: req\.auth!\.username, roles: req\.auth!\.roles, ip: req\.ip \}\)/);
});
