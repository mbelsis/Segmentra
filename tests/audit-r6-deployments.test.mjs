// Audit round 6, area C (deployments, expiry, process lifecycle): pure helpers and handlers with a stubbed pool.
// Run after `npm run build`: node --test tests/audit-r6-deployments.test.mjs
// (R6_API_DIST=<dir> points the test at another compiled apps/api dist.)
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import { pathToFileURL } from 'node:url';

const BUNDLES = fs.mkdtempSync(path.join(os.tmpdir(), 'r6-bundles-'));
// The sweep looks at os.tmpdir(): use a private one, never the machine's shared temp dir.
const TMP = fs.mkdtempSync(path.join(os.tmpdir(), 'r6-tmp-'));
process.env.TMPDIR = TMP;
process.env.DATABASE_URL ||= 'postgres://segmentra:unused@127.0.0.1:1/unused';
process.env.JWT_SECRET ||= 'audit-r6-deployments-test-secret-0123456789';
process.env.BUNDLES_DIR = BUNDLES;

const DIST = process.env.R6_API_DIST
  ? pathToFileURL(process.env.R6_API_DIST.replace(/\/?$/, '/')).href
  : new URL('../apps/api/dist/', import.meta.url).href;
const load = (p) => import(new URL(p, DIST).href);

const { pool, DB_POOL_MAX, DB_CONNECTION_TIMEOUT_MS } = await load('db/pool.js');
const { getManagementVlanCidrs, isManagementVlanError } = await load('services/management-vlan.js');
const { isOwnedElsewhere, isPrimaryInstance } = await load('services/instance-lock.js');
const deployments = await load('routes/deployments.js');
const { healthRouter } = await load('routes/health.js');
const express = (await import('express')).default;

const VLAN = '77777777-7777-4777-8777-777777777777';
const fakeDb = (setting, vlan) => ({
  query: async (sql) => {
    if (/system_settings/.test(sql)) return { rows: setting === undefined ? [] : [{ value: setting }] };
    if (/FROM vlans/.test(sql)) return { rows: vlan ? [vlan] : [] };
    throw new Error(`unexpected ${sql}`);
  }
});

// --- management VLAN helper (H-2 / E-03 consumer side) ---
test('management VLAN not configured: [] (documented any-source fallback)', async () => {
  assert.deepEqual(await getManagementVlanCidrs(fakeDb(undefined)), []);
  assert.deepEqual(await getManagementVlanCidrs(fakeDb('')), []);
});
test('management VLAN configured: its subnet', async () => {
  assert.deepEqual(await getManagementVlanCidrs(fakeDb(VLAN, { name: 'mgmt', subnet: '10.90.0.0/24' })), ['10.90.0.0/24']);
});
test('dangling management VLAN setting throws management_vlan_invalid (never widens SSH)', async () => {
  for (const [setting, vlan] of [
    [VLAN, null],                                  // VLAN deleted
    [VLAN, { name: 'mgmt', subnet: null }],         // subnet cleared
    [VLAN, { name: 'mgmt', subnet: 'not-a-cidr' }],
    [VLAN, { name: 'mgmt', subnet: '0.0.0.0/0' }],  // any source
    ['not-a-uuid', null]
  ]) {
    await assert.rejects(getManagementVlanCidrs(fakeDb(setting, vlan)), (e) => {
      assert.equal(e.code, 'management_vlan_invalid');
      assert.ok(isManagementVlanError(e));
      assert.ok(e.message.length > 20);
      return true;
    }, JSON.stringify({ setting, vlan }));
  }
});

// --- E-01 / H-1: bounded pool ---
test('shared pool has an explicit max, a connection timeout and an error listener', () => {
  assert.equal(DB_POOL_MAX, 20);
  assert.equal(DB_CONNECTION_TIMEOUT_MS, 30000);
  assert.equal(pool.options.max, 20);
  assert.equal(pool.options.connectionTimeoutMillis, 30000);
  assert.ok(pool.listenerCount('error') >= 1, 'pool.on(error) must be set, or a dropped idle connection crashes the API');
});

test('/api/health reports 503 when the database does not answer', async () => {
  const orig = pool.query;
  const app = express();
  app.use('/api/health', healthRouter);
  const srv = app.listen(0, '127.0.0.1');
  await new Promise((r) => srv.once('listening', r));
  const url = `http://127.0.0.1:${srv.address().port}/api/health`;
  try {
    pool.query = async () => { throw new Error('connection refused'); };
    let r = await fetch(url);
    assert.equal(r.status, 503);
    assert.equal((await r.json()).ok, false);
    pool.query = async () => ({ rows: [{ '?column?': 1 }] });
    r = await fetch(url);
    assert.equal(r.status, 200);
    assert.equal((await r.json()).ok, true);
  } finally {
    pool.query = orig;
    srv.close();
  }
});

// --- C-9: schedule / expiry validation ---
const { validateDeploymentTimes, parseZonedDate, scheduleMaxLatenessMs } = deployments;
const NOW = new Date('2030-06-01T12:00:00Z');
test('scheduledAt / expiresAt need a timezone offset', () => {
  assert.equal(parseZonedDate('2030-01-01T12:00'), null);
  assert.equal(parseZonedDate('2030-01-01 12:00:00'), null);
  assert.ok(parseZonedDate('2030-01-01T12:00:00Z'));
  assert.ok(parseZonedDate('2030-01-01T12:00:00.123+02:00'));
  assert.ok(parseZonedDate('2030-01-01T12:00-0500'));
  const r = validateDeploymentTimes({ scheduledAt: '2030-07-01T12:00' }, NOW);
  assert.equal(r.ok, false);
  assert.equal(r.error, 'invalid_scheduled_at');
  assert.equal(validateDeploymentTimes({ expiresAt: '2030-07-01T12:00' }, NOW).error, 'invalid_expires_at');
});
test('past scheduledAt is refused (small clock skew tolerated)', () => {
  assert.equal(validateDeploymentTimes({ scheduledAt: '2030-06-01T11:00:00Z' }, NOW).error, 'scheduled_at_in_past');
  assert.equal(validateDeploymentTimes({ scheduledAt: '2030-06-01T11:59:30Z' }, NOW).ok, true);
  assert.equal(validateDeploymentTimes({ scheduledAt: '2030-06-02T00:00:00Z' }, NOW).ok, true);
});
test('expiresAt must be after max(now, scheduledAt)', () => {
  assert.equal(validateDeploymentTimes({ expiresAt: '2030-06-01T11:00:00Z' }, NOW).error, 'expires_at_too_early');
  assert.equal(validateDeploymentTimes({ scheduledAt: '2030-06-03T00:00:00Z', expiresAt: '2030-06-02T00:00:00Z' }, NOW).error, 'expires_at_too_early');
  assert.equal(validateDeploymentTimes({ scheduledAt: '2030-06-03T00:00:00Z', expiresAt: '2030-06-03T00:00:00Z' }, NOW).error, 'expires_at_too_early');
  const ok = validateDeploymentTimes({ scheduledAt: '2030-06-03T00:00:00Z', expiresAt: '2030-06-04T00:00:00Z' }, NOW);
  assert.equal(ok.ok, true);
  assert.equal(ok.scheduledAt.toISOString(), '2030-06-03T00:00:00.000Z');
});
test('maximum schedule lateness: default 60 min, env override, 0 = unlimited', () => {
  assert.equal(scheduleMaxLatenessMs({}), 60 * 60 * 1000);
  assert.equal(scheduleMaxLatenessMs({ SEGMENTRA_SCHEDULE_MAX_LATENESS_MINUTES: '15' }), 15 * 60 * 1000);
  assert.equal(scheduleMaxLatenessMs({ SEGMENTRA_SCHEDULE_MAX_LATENESS_MINUTES: '0' }), 0);
  assert.equal(scheduleMaxLatenessMs({ SEGMENTRA_SCHEDULE_MAX_LATENESS_MINUTES: 'x' }), 60 * 60 * 1000);
});

// --- C-14: bundle hash covers the rule files ---
test('bundle hash changes with any rule file, not only the manifest, and ignores file order', () => {
  const { computeBundleHash } = deployments;
  const m = JSON.stringify({ deployment_id: 'x' });
  const a = computeBundleHash(m, [{ name: 'host_rules/a.nft', content: 'A' }, { name: 'host_rules/b.nft', content: 'B' }]);
  const b = computeBundleHash(m, [{ name: 'host_rules/b.nft', content: 'B' }, { name: 'host_rules/a.nft', content: 'A' }]);
  const c = computeBundleHash(m, [{ name: 'host_rules/a.nft', content: 'A' }, { name: 'host_rules/b.nft', content: 'B2' }]);
  assert.equal(a, b);
  assert.notEqual(a, c);
  assert.match(a, /^[0-9a-f]{64}$/);
});

// --- C-5 / H-6: without the instance-lock connection nothing is treated as orphaned ---
test('not primary and unknown ownership: stale-host job is a no-op, runs count as owned elsewhere', async () => {
  assert.equal(isPrimaryInstance(), false);
  assert.equal(await isOwnedElsewhere('deployment', '88888888-8888-4888-8888-888888888888'), true);
  assert.equal(await deployments.checkAndTimeoutStaleHosts(), 0);
});

// --- C-6 / E-06: secret sweep ---
test('secret sweep removes .secrets, host_vars and ssh_key_* of the given deployments, keeps rule files', async () => {
  const id = '99999999-9999-4999-8999-999999999999';
  const dir = path.join(BUNDLES, id);
  fs.mkdirSync(path.join(dir, '.secrets'), { recursive: true });
  fs.mkdirSync(path.join(dir, 'host_vars'), { recursive: true });
  fs.mkdirSync(path.join(dir, 'host_rules'), { recursive: true });
  fs.writeFileSync(path.join(dir, '.secrets', 'ssh_key_c_1_2'), 'KEY');
  fs.writeFileSync(path.join(dir, 'host_vars', 'h.yml'), 'ansible_password: x');
  fs.writeFileSync(path.join(dir, 'ssh_key_c_1_2'), 'KEY');
  fs.writeFileSync(path.join(dir, 'host_rules', 'h.nft'), 'table inet segmentra {}');
  const r = await deployments.sweepStaleSecrets({ onlyDeployments: [id] });
  assert.ok(r.removed >= 3);
  assert.equal(fs.existsSync(path.join(dir, '.secrets')), false);
  assert.equal(fs.existsSync(path.join(dir, 'host_vars')), false);
  assert.equal(fs.existsSync(path.join(dir, 'ssh_key_c_1_2')), false);
  assert.equal(fs.existsSync(path.join(dir, 'host_rules', 'h.nft')), true);
});
test('secret sweep: bundle dirs whose ownership cannot be proven are left alone', async () => {
  const id = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
  fs.mkdirSync(path.join(BUNDLES, id, '.secrets'), { recursive: true });
  await deployments.sweepStaleSecrets();
  assert.equal(fs.existsSync(path.join(BUNDLES, id, '.secrets')), true);
});
test('secret sweep removes temp key dirs of dead processes and of an earlier process with the same pid', async () => {
  const mk = (name, file) => {
    assert.equal(os.tmpdir(), TMP);
    const d = fs.mkdtempSync(path.join(os.tmpdir(), name));
    fs.writeFileSync(path.join(d, file), 'KEY');
    return d;
  };
  const dead = mk('segmentra-key-', 'ssh_key_c_999999_' + Date.now());              // pid not alive
  const reused = mk('segmentra-key-', `ssh_key_c_${process.pid}_1000`);             // our pid, before we started
  const live = mk('segmentra-key-', `ssh_key_c_${process.pid}_${Date.now() + 1000}`); // ours, in use
  await deployments.sweepStaleSecrets();
  assert.equal(fs.existsSync(dead), false);
  assert.equal(fs.existsSync(reused), false);
  assert.equal(fs.existsSync(live), true);
  await deployments.sweepStaleSecrets({ onlyDeployments: [], ownTempFiles: true }); // shutdown: our own keys go too
  assert.equal(fs.existsSync(live), false);
});

test('interrupted-host message says the outcome is unknown', () => {
  assert.match(deployments.INTERRUPTED_HOST_MESSAGE, /^Interrupted by API restart: outcome unknown/);
});

test.after(async () => {
  fs.rmSync(BUNDLES, { recursive: true, force: true });
  fs.rmSync(TMP, { recursive: true, force: true });
  await pool.end().catch(() => {});
  const { endHostLockPool } = await load('services/host-lock.js');
  await endHostLockPool().catch(() => {});
});
