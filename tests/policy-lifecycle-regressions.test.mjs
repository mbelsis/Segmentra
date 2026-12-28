import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readdirSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { managementSshPort } from '@segmentra/compiler';
import { parsePersistenceOutput } from '../packages/executor/dist/persist-scripts.js';

process.env.JWT_SECRET ||= 'policy-lifecycle-regression-test-only-1234';
process.env.DATABASE_URL ||= 'postgres://unused@127.0.0.1:1/unused';
const { pool } = await import('../apps/api/dist/db/pool.js');
const { sameAppliedAddons, deploymentAddons, loadAddonContext, addonVersionsOfHost } = await import('../apps/api/dist/services/policy-addons.js');
const { planAutoUpdate, automaticRefreshProblem } = await import('../apps/api/dist/services/blueprint-auto-update.js');
const { bootRemoval, handleRemove, pendingRevertsToVersion } = await import('../apps/api/dist/services/deployment-expiry.js');
const { swarmBaselineMatch } = await import('../apps/api/dist/services/swarm.js');
const pac = await import('../apps/api/dist/services/policy-as-code.js');

test('auto-update leaves temporary and removed hosts alone, including after a lock wait', async (t) => {
  const hosts = ['new', 'outdated'].map((rollout) => ({ rollout, hostname: rollout, expiryProtected: true }));
  const plan = planAutoUpdate([{ hosts, policySet: {}, deployable: {} }], 10);
  assert.equal(plan.total, 0);
  assert.deepEqual(plan.expiryProtected, ['new', 'outdated']);
  const last = { same_base: true, compatible_version: true, same_template: true, applied_addon_version_ids: [] };
  t.mock.method(pool, 'query', async () => ({ rows: [last] }));
  assert.equal(await automaticRefreshProblem('job', 'host', []), null);
  assert.match(await automaticRefreshProblem('job', 'host', ['new-addon']), /Automatic update stopped/);
  last.expires_at = new Date();
  assert.match(await automaticRefreshProblem('job', 'host', []), /Automatic update stopped/);
  last.expires_at = null;
  last.expiry_status = 'REMOVED';
  assert.match(await automaticRefreshProblem('job', 'host', []), /Automatic update stopped/);
});

test('REVERT protects main, base and add-ons and releases them when no revert remains', async (t) => {
  let pending = true;
  t.mock.method(pool, 'query', async (sql) => {
    if (sql.includes('expiry_action =')) return { rows: pending ? [{ id: 'temporary' }] : [] };
    if (sql.includes('DISTINCT ON')) return { rows: [{ policy_version_id: 'main', base_policy_version_id: 'base', addon_policy_version_ids: ['a', 'b'] }] };
    return { rows: [{ host_id: 'host' }] };
  });
  for (const id of ['main', 'base', 'a', 'b']) assert.equal((await pendingRevertsToVersion(id)).length, 1);
  assert.deepEqual(await pendingRevertsToVersion('other'), []);
  pending = false;
  assert.deepEqual(await pendingRevertsToVersion('base'), []);
});

test('only explicit boot removal counts, including on expiry resume', async () => {
  const line = (status, family, state) => 'SEGMENTRA_PERSIST status=' + status + ' method=none distro=debian family=' + family + ' state=' + state;
  const ok = line('removed', 'iptables', 'none');
  const error = line('not_persisted', 'ip6tables', 'error');
  for (const report of ['', error, ok + '\n' + error, line('not_persisted', 'nft', 'unsupported'), line('not_persisted', 'iptables', 'invalid')]) {
    const boot = bootRemoval(parsePersistenceOutput(report));
    assert.equal(boot.status, 'unknown');
    const r = await handleRemove({}, [{ hostname: 'h', expiry_status: 'REMOVED', persistence_status: boot.status }]);
    assert.equal(r.outcome.result, 'REMOVE_PARTIAL');
    assert.equal(r.outcome.hostCounts.bootUnverified, 1);
  }
  assert.equal(bootRemoval(parsePersistenceOutput(ok)).status, 'removed');
});

test('membership gains, losses and order changes require review even within one deployment', async () => {
  const recorded = ['a', 'b'];
  assert.equal(sameAppliedAddons(['a'], recorded, []), false);
  assert.equal(sameAppliedAddons([], recorded, ['b']), false);
  assert.equal(sameAppliedAddons(['a'], recorded, ['a']), true);
  assert.equal(sameAppliedAddons([], recorded, []), true);
  assert.equal(sameAppliedAddons(null, recorded, []), false);
  assert.equal(sameAppliedAddons(recorded, recorded, ['b', 'a']), false);
  const db = { query: async (sql) => {
    if (sql.includes('pv.id AS version_id')) return { rows: recorded.map((id) => ({ version_id: id, name: id, policy_set_id: id })) };
    assert.match(sql, /FROM policy_versions WHERE|FROM policy_rules WHERE/);
    return { rows: [] };
  } };
  const ctx = await loadAddonContext(db, 'main', ['h'], deploymentAddons({ applied_addon_version_ids: ['b', 'a'] }));
  assert.deepEqual(addonVersionsOfHost(ctx, 'h').map((v) => v.versionId), ['b', 'a']);
});

function cli(t, names, args) {
  const dir = mkdtempSync(join(tmpdir(), 'segmentra-export-test-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const sets = names.map((name, i) => ({ name, id: String(i) }));
  const script = 'globalThis.fetch = async (url) => url.endsWith("/policy-sets") ? Response.json({policySets:' +
    JSON.stringify(sets) + '}) : new Response("export", {status: url.includes("/0/export") ? 404 : 200});';
  const r = spawnSync(process.execPath, ['--import', 'data:text/javascript,' + encodeURIComponent(script),
    'scripts/segmentra-policy.mjs', 'export', ...args, '-d', dir],
  { encoding: 'utf8', env: { ...process.env, SEGMENTRA_TOKEN: 'fixture' } });
  return { ...r, files: readdirSync(dir) };
}

test('bulk export rejects sanitized, Unicode and case collisions before writing', (t) => {
  for (const names of [['Web/API', 'Web API'], ['α', 'β'], ['Web', 'web']]) {
    const r = cli(t, names, ['--all']);
    assert.equal(r.status, 1);
    assert.match(r.stderr, /collision/);
    assert.deepEqual(r.files, []);
  }
});

test('export returns failure for a missing version and continues the rest of the batch', (t) => {
  for (const args of [['missing'], ['--all']]) {
    const r = cli(t, ['missing', 'good'], args);
    assert.equal(r.status, 1);
    assert.match(r.stderr, /404/);
    assert.deepEqual(r.files, args[0] === '--all' ? ['good.yaml'] : []);
  }
});

test('YAML and JSON preserve valid summaries up to the API limit', () => {
  for (const length of [500, 501, 2000, 2001]) for (const format of ['yaml', 'json']) {
    const doc = { apiVersion: pac.POLICY_API_VERSION, kind: 'PolicySet', metadata: { name: 'web' },
      spec: { scope: { type: 'HOST_LIST' }, rules: [], changeSummary: 'x'.repeat(length) } };
    const value = pac.parseDocumentText(pac.serializeDocument(doc, format)).value;
    assert.equal(value.spec.changeSummary, doc.spec.changeSummary);
    assert.equal(pac.policyDocumentSchema.safeParse(value).success, length <= 2000);
  }
});

test('dry runs distinguish same-project, logging and interface changes', () => {
  const r = { action: 'ALLOW', protocol: 'tcp', source_type: 'TAG', source_value: 'x' };
  const diff = pac.diffRules([r], [{ ...r, source_same_project: true, log_mode: 'ALL', use_policy_interface_scope: false,
    interface_scope_type: 'INTERFACE_NAME', interface_scope_names: ['eth0'] }], { tagName: new Map() });
  assert.match(diff.added[0], /same project only.*eth0.*log ALL/);
  assert.notEqual(diff.added[0], diff.removed[0]);
});

test('management port and Swarm exceptions follow compiler baselines for peers only', () => {
  assert.equal(managementSshPort({ sshPort: 2222, sshListenPort: 22 }), 22);
  assert.equal(managementSshPort({ sshPort: 2222 }), 2222);
  const swarm = { role: 'worker', peerCidrs: ['192.0.2.1/32'], encryptedOverlay: true };
  for (const way of ['in', 'out']) {
    assert.ok(swarmBaselineMatch(swarm, way, '192.0.2.1', 'tcp', 7946));
    assert.ok(swarmBaselineMatch(swarm, way, '192.0.2.1', 'esp', null));
    assert.equal(swarmBaselineMatch(swarm, way, '192.0.2.2', 'tcp', 7946), null);
  }
  assert.equal(swarmBaselineMatch(swarm, 'in', '192.0.2.1', 'tcp', 2377), null);
  assert.ok(swarmBaselineMatch(swarm, 'out', '192.0.2.1', 'tcp', 2377));
});

test('reanalysis after gaining an add-on changes the verdict and saves the warning', async (t) => {
  const { analyzePolicyTest, testedRulesHash } = await import('../apps/api/dist/services/policy-test-analyzer.js');
  const version = { interface_scope_type: 'ALL_INTERFACES' };
  const flow = { sourceIp: '192.0.2.1', destinationIp: '192.0.2.2', protocol: 'tcp', direction: 'IN', destinationPort: 9100 };
  const session = { host_id: 'h', policy_version_id: 'main', rules_hash: testedRulesHash(version, []), raw_log_data: { flows: [flow] } };
  let member = false;
  let saved;
  t.mock.method(pool, 'query', async (sql, params) => {
    if (sql.includes('FROM policy_test_sessions')) return { rows: [session] };
    if (sql.includes('SELECT DISTINCT ON (ps.id)')) return { rows: [{ version_id: 'addon', policy_set_id: 'set', name: 'metrics' }] };
    if (sql.includes('AS member_at_approval')) return { rows: member ? [{ host_id: 'h', version_id: 'addon' }] : [] };
    if (sql.includes('FROM policy_versions WHERE id')) return { rows: [{ id: 'addon', ...version }] };
    if (sql.includes('FROM policy_rules WHERE policy_version_id = ANY')) return { rows: [{
      id: 'r', policy_version_id: 'addon', order_index: 1, action: 'ALLOW', protocol: 'tcp', direction: 'IN',
      source_type: 'CIDR', source_value: '192.0.2.1/32', ports: '9100', use_policy_interface_scope: true
    }] };
    if (sql.includes('UPDATE policy_test_sessions')) saved = JSON.parse(params[1]);
    return { rows: [] };
  });
  assert.equal((await analyzePolicyTest('s')).unexpectedAllows.length, 1);
  assert.equal(saved.rulesChangedSinceTest, false);
  member = true;
  assert.equal((await analyzePolicyTest('s')).matchedFlows.length, 1);
  assert.equal(saved.rulesChangedSinceTest, true);
});
