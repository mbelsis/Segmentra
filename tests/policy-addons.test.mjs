// Add-on policies (services/policy-addons.ts): a policy set marked is_addon is never deployed by itself; its rules are
// added, after the host's own policy, to every host in its scope. No database: every function takes a stubbed `db`.
// Run after `npm run build`: node --test --test-reporter=tap tests/policy-addons.test.mjs
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { test } from 'node:test';

process.env.DATABASE_URL ||= 'postgres://segmentra:unused@127.0.0.1:1/unused';
process.env.JWT_SECRET ||= 'policy-addons-test-secret-0123456789abcdef';
process.env.SEGMENTRA_KEK_B64 ||= Buffer.alloc(32, 7).toString('base64');

const DIST = new URL('../apps/api/dist/', import.meta.url);
const load = (p) => import(new URL(p, DIST).href);
const { pool } = await load('db/pool.js');
const addons = await load('services/policy-addons.js');
const layers = await load('services/policy-layers.js');
const editors = await load('lib/policy-editors.js');
const deployments = await load('routes/deployments.js');
const { compileHostPolicy } = await import(new URL('../packages/compiler/dist/index.js', import.meta.url).href);
const src = (p) => fs.readFileSync(new URL(`../apps/api/src/${p}`, import.meta.url), 'utf8');

test.after(async () => { await pool.end().catch(() => {}); });

const db = (handler) => {
  const calls = [];
  return { calls, query: async (sql, params = []) => { calls.push({ sql, params }); return { rows: (await handler(sql, params)) ?? [] }; } };
};
const rule = (o) => ({
  id: o.id, policy_version_id: o.v, order_index: o.i, direction: o.direction ?? 'IN', action: o.action ?? 'ALLOW', protocol: 'tcp',
  ports: o.ports ?? '9100', source_type: o.sourceType ?? 'CIDR', source_value: o.src ?? '10.99.0.5/32', log_mode: 'NONE', comment: o.comment ?? null,
  use_policy_interface_scope: o.usePolicy ?? true, interface_scope_type: o.scopeType ?? null, interface_scope_roles: null,
  interface_scope_names: o.names ?? null, destination_type: null, destination_value: null, source_same_project: o.sameProject ?? false,
});

// Two add-on sets: "Monitoring" (version m2) covers h1 and h2, "Backup" (version b1) covers h1 only.
const VERSIONS = [
  { version_id: 'm2', version_number: 2, policy_set_id: 'set-mon', name: 'Monitoring' },
  { version_id: 'b1', version_number: 1, policy_set_id: 'set-bak', name: 'backup' },
];
const MEMBERS = [
  { version_id: 'b1', host_id: 'h1', hostname: 'h1', policy_set_name: 'backup', member_at_approval: true, scope_changed: false },
  { version_id: 'm2', host_id: 'h1', hostname: 'h1', policy_set_name: 'Monitoring', member_at_approval: true, scope_changed: false },
  { version_id: 'm2', host_id: 'h2', hostname: 'h2', policy_set_name: 'Monitoring', member_at_approval: false, scope_changed: false },
];
const ADDON_RULES = [
  rule({ id: 'b-1', v: 'b1', i: 10, ports: '873', comment: 'backup' }),
  rule({ id: 'm-1', v: 'm2', i: 10, ports: '9100', comment: 'node exporter' }),
  rule({ id: 'm-2', v: 'm2', i: 20, ports: '9200', sourceType: 'TAG', src: 'tag-mon', usePolicy: false, scopeType: 'INTERFACE_NAME', names: ['eth9'] }),
];
const world = (over = {}) => db((sql, p) => {
  if (/SELECT ps\.is_addon FROM policy_versions pv JOIN policy_sets ps/.test(sql)) return [{ is_addon: over.mainIsAddon === true }];
  if (/SELECT DISTINCT ON \(ps\.id\)/.test(sql)) return VERSIONS;
  if (/FROM policy_versions pv JOIN policy_sets ps ON ps\.id = pv\.policy_set_id\s+WHERE pv\.id = ANY/.test(sql)) return VERSIONS.filter((v) => p[0].includes(v.version_id));
  if (/CROSS JOIN hosts h/.test(sql)) return MEMBERS.filter((m) => p[0].includes(m.version_id) && p[1].includes(m.host_id));
  if (/SELECT id, interface_scope_type/.test(sql)) return p[0].map((id) => ({ id, interface_scope_type: 'INTERFACE_ROLE', interface_scope_roles: ['mgmt'], interface_scope_names: null }));
  if (/FROM policy_rules WHERE policy_version_id = ANY/.test(sql)) return ADDON_RULES.filter((r) => p[0].includes(r.policy_version_id));
  if (/FROM hosts h\s+JOIN host_tags ht/.test(sql)) return [{ mgmt_ip: '10.1.0.7' }, { mgmt_ip: '10.1.0.8' }];
  return [];
});

test('normalizeAddonIds: sorted, de-duplicated, lower case; empty for nothing', () => {
  assert.deepEqual(addons.normalizeAddonIds(['B', 'a', 'b', null, undefined]), ['a', 'b']);
  assert.deepEqual(addons.normalizeAddonIds(null), []);
  assert.deepEqual(addons.normalizeAddonIds(undefined), []);
});

test('a host gets the rules of the add-ons whose scope it is in, after its own rules, add-on sets in name order', async () => {
  const d = world();
  const ctx = await addons.loadAddonContext(d, 'main', ['h1', 'h2', 'h3'], 'current');
  assert.deepEqual(addons.addonVersionsOfHost(ctx, 'h1').map((v) => v.policySetName), ['backup', 'Monitoring'], 'name order, case-insensitive');
  assert.deepEqual(addons.addonVersionsOfHost(ctx, 'h2').map((v) => v.policySetName), ['Monitoring']);
  assert.deepEqual(addons.addonVersionsOfHost(ctx, 'h3'), []);

  const h1 = addons.addonRowsForHost(ctx, 'h1');
  assert.deepEqual(h1.map((r) => [r.id, r.order_index]), [['b-1', 1_000_000], ['m-1', 1_000_001], ['m-2', 1_000_002]]);
  assert.ok(h1.every((r) => r.layer === 'addon' && r.use_policy_interface_scope === false));
  assert.equal(h1[1].addon_policy_set_name, 'Monitoring');
  assert.equal(h1[1].addon_version_number, 2);
  assert.equal(h1[1].addon_order_index, 10);
  // A rule that used "the policy's scope" carries the ADD-ON version's scope; an explicit rule scope is kept.
  assert.equal(h1[0].interface_scope_type, 'INTERFACE_ROLE');
  assert.deepEqual(h1[0].interface_scope_roles, ['mgmt']);
  assert.equal(h1[2].interface_scope_type, 'INTERFACE_NAME');
  assert.deepEqual(h1[2].interface_scope_names, ['eth9']);
  // Numbering is per host: h2 has only Monitoring.
  assert.deepEqual(addons.addonRowsForHost(ctx, 'h2').map((r) => [r.id, r.order_index]), [['m-1', 1_000_000], ['m-2', 1_000_001]]);
});

test('withAddons: unchanged input for a host without add-ons; own sets, add-on sets, then project sets otherwise', async () => {
  const d = world();
  const ctx = await addons.loadAddonContext(d, 'main', ['h1', 'h3'], 'current');
  const own = [rule({ id: 'o1', v: 'main', i: 0, ports: '443' })];
  const shared = { src_tag_x: ['10.0.0.1'] };

  const none = await addons.withAddons(d, ctx, 'h3', own, shared);
  assert.equal(none.rows, own, 'the very same rows: nothing changes for a host no add-on applies to');
  assert.deepEqual(none.sets, shared);
  assert.deepEqual(none.addonRows, []);

  const with1 = await addons.withAddons(d, ctx, 'h1', own, shared);
  assert.deepEqual(with1.rows.map((r) => r.id), ['o1', 'b-1', 'm-1', 'm-2']);
  assert.deepEqual(Object.keys(with1.sets), ['src_tag_x', 'src_tag_tagmon'], 'the add-on rule\'s TAG source is resolved and appended');
  assert.deepEqual(with1.sets.src_tag_tagmon, ['10.1.0.7', '10.1.0.8']);
  // Resolved once per context, however many hosts use it.
  await addons.withAddons(d, ctx, 'h1', own, shared);
  assert.equal(d.calls.filter((c) => /JOIN host_tags ht/.test(c.sql)).length, 1);
});

test('nothing is added to an add-on version itself, and a recorded empty list adds nothing', async () => {
  const self = await addons.loadAddonContext(world({ mainIsAddon: true }), 'm2', ['h1'], 'current');
  assert.deepEqual(addons.addonRowsForHost(self, 'h1'), []);
  assert.deepEqual(await addons.addonVersionIdsForDeployment(world({ mainIsAddon: true }), 'm2', ['h1']), []);
  const d = world();
  const recordedNone = await addons.loadAddonContext(d, 'main', ['h1'], []);
  assert.deepEqual(addons.addonRowsForHost(recordedNone, 'h1'), []);
  assert.equal(d.calls.length, 0, 'no query at all for a deployment without add-ons');
});

test('a deployment records the add-on versions with a target in scope, and compiles exactly those', async () => {
  assert.deepEqual(await addons.addonVersionIdsForDeployment(world(), 'main', ['h1', 'h3']), ['b1', 'm2']);
  assert.deepEqual(await addons.addonVersionIdsForDeployment(world(), 'main', ['h2']), ['m2']);
  assert.deepEqual(await addons.addonVersionIdsForDeployment(world(), 'main', ['h3']), []);
  // A deployment that recorded only Monitoring does not pick up Backup later.
  const ctx = await addons.loadAddonContext(world(), 'main', ['h1'], ['m2']);
  assert.deepEqual(addons.addonRowsForHost(ctx, 'h1').map((r) => r.id), ['m-1', 'm-2']);
});

test('the compiler evaluates add-on rules after the policy\'s own rules: an add-on cannot override them', () => {
  const mk = (r) => ({
    id: r.id, orderIndex: r.order_index, direction: 'IN', action: r.action, protocol: 'tcp', ports: r.ports, sourceType: 'CIDR',
    sourceValue: '0.0.0.0/0', logMode: 'NONE', comment: r.comment, usePolicyInterfaceScope: true, remote: { kind: 'CIDR' },
  });
  const rules = [
    mk({ id: 'a1', order_index: addons.ADDON_ORDER_BASE, action: 'ALLOW', ports: '23', comment: 'addon allow telnet' }),
    mk({ id: 'o1', order_index: 40, action: 'DENY', ports: '23', comment: 'own deny telnet' }),
    mk({ id: 'b1', order_index: -1, action: 'ALLOW', ports: '22', comment: 'base allow ssh' }),
  ];
  for (const backend of ['nftables', 'iptables']) {
    const text = compileHostPolicy({
      host: { id: 'h1', hostname: 'h1', mgmtIp: '10.0.0.1', firewallBackend: backend, sshPort: 22, interfaces: [{ name: 'eth0', role: 'mgmt', enabled: true }] },
      policyInterfaceScope: { type: 'ALL_INTERFACES' }, rules, sets: {}, baseline: { mgmtSshCidrs: [] },
    }).text;
    const [base, own, addon] = ['base allow ssh', 'own deny telnet', 'addon allow telnet'].map((c) => text.indexOf(c));
    assert.ok(base > 0 && own > base && addon > own, `${backend}: base, own, add-on`);
  }
});

test('scope: a host that joined an add-on after its approval, or whose add-on scope changed, needs the deployment approval', async () => {
  const d = world();
  const issues = await addons.addonScopeIssues(d, ['m2', 'b1'], ['h1', 'h2']);
  assert.deepEqual(issues, [{ id: 'h2', hostname: 'h2', reason: 'addon_joined_after_approval', addonName: 'Monitoring' }]);
  assert.deepEqual(await addons.addonScopeIssues(d, [], ['h1']), []);
  assert.deepEqual(await addons.addonScopeIssues(d, null, ['h1']), []);
  const changed = db((sql) => (/CROSS JOIN hosts h/.test(sql) ? [{ ...MEMBERS[1], scope_changed: true }] : []));
  assert.equal((await addons.addonScopeIssues(changed, ['m2'], ['h1']))[0].reason, 'addon_scope_changed_after_approval');

  const text = deployments.outOfScopeReason({
    scopeType: 'TAG', policySetName: 'Web',
    outside: [
      { id: 'a', hostname: 'a', reason: 'joined_after_approval' },
      { id: 'h2', hostname: 'h2', reason: 'addon_joined_after_approval', addonName: 'Monitoring' },
    ],
  });
  assert.match(text, /1 target host\(s\) joined the TAG scope of policy set "Web" after this version was approved: a/);
  assert.match(text, /1 target host\(s\) get the rules of add-on policy "Monitoring" but were not in its scope when it was approved: h2/);
  assert.doesNotMatch(text, /outside the TAG scope/, 'an add-on host is not reported as outside the policy set');
  // Only add-on hosts: no line about the policy set's own scope.
  const onlyAddon = deployments.outOfScopeReason({ scopeType: 'TAG', policySetName: 'Web', outside: [{ id: 'h2', hostname: 'h2', reason: 'addon_joined_after_approval', addonName: 'Monitoring' }] });
  assert.doesNotMatch(onlyAddon, /policy set "Web"/);
});

test('a recorded add-on version that was archived, changed, or is no longer an add-on stops the run', async () => {
  let row = { id: 'm2', status: 'APPROVED', version_number: 2, name: 'Monitoring', is_addon: true };
  const d = db(() => [row]);
  assert.equal(await addons.addonVersionProblem(d, [], async () => true), null);
  assert.equal(await addons.addonVersionProblem(d, null, async () => true), null);
  assert.equal(await addons.addonVersionProblem(d, ['m2'], async () => false), null);
  assert.match(await addons.addonVersionProblem(d, ['m2'], async () => true), /no longer matches what was approved/);
  row = { ...row, status: 'ARCHIVED' };
  assert.match(await addons.addonVersionProblem(d, ['m2'], async () => false), /Monitoring" v2 is ARCHIVED/);
  row = { ...row, status: 'APPROVED', is_addon: false };
  assert.match(await addons.addonVersionProblem(d, ['m2'], async () => false), /no longer an add-on policy/);
  assert.match(await addons.addonVersionProblem(db(() => []), ['m2'], async () => false), /no longer exists/);
});

test('what may be an add-on: no base, not a base, not generated by a project template, never deployed by itself', async () => {
  const state = (over) => db(() => [{ blueprint_id: null, dependents: 0, blueprint_bases: 0, deployments: 0, ...over }]);
  await addons.assertAddonAllowed(state({}), 'ps1', null);
  await addons.assertAddonAllowed(state({}), null, null);
  const refuses = (p, code, status) => assert.rejects(p, (e) => e instanceof addons.AddonPolicyError && e.code === code && e.status === status);
  await refuses(addons.assertAddonAllowed(state({}), 'ps1', 'base-set'), 'addon_policy_invalid', 400);
  await refuses(addons.assertAddonAllowed(state({}), null, 'base-set'), 'addon_policy_invalid', 400);
  await refuses(addons.assertAddonAllowed(state({ blueprint_id: 'bp' }), 'ps1', null), 'addon_policy_invalid', 400);
  await refuses(addons.assertAddonAllowed(state({ dependents: 1 }), 'ps1', null), 'addon_policy_invalid', 400);
  await refuses(addons.assertAddonAllowed(state({ blueprint_bases: 1 }), 'ps1', null), 'addon_policy_invalid', 400);
  await refuses(addons.assertAddonAllowed(state({ deployments: 2 }), 'ps1', null), 'addon_policy_has_deployments', 409);
  // And an add-on is never a base.
  const baseIsAddon = db((sql) => (/SELECT id, name, base_policy_set_id, is_addon FROM policy_sets/.test(sql) ? [{ id: 'A', name: 'Mon', base_policy_set_id: null, is_addon: true }] : []));
  await assert.rejects(layers.assertBaseAllowed(baseIsAddon, null, 'A'), /is an add-on policy/);
});

test('the add-on switch is part of the approval hash, and other hashes are unchanged', async () => {
  const rules = [rule({ id: 'o1', v: 'own', i: 0, ports: '443' })];
  const mk = (isAddon) => db((sql) => {
    if (/base_policy_set_id, ps\.is_addon FROM policy_versions pv JOIN policy_sets/.test(sql)) return [{ base_policy_set_id: null, is_addon: isAddon }];
    if (/FROM policy_versions WHERE id/.test(sql)) return [{ interface_scope_type: 'ALL_INTERFACES', interface_scope_roles: null, interface_scope_names: null }];
    if (/FROM policy_rules/.test(sql)) return rules;
    return [];
  });
  const plain = await editors.versionContentHash(mk(false), 'own');
  const addon = await editors.versionContentHash(mk(true), 'own');
  assert.notEqual(plain, addon, 'turning the switch on or off invalidates the approval');
  const { createHash } = await import('node:crypto');
  const legacy = createHash('sha256').update(JSON.stringify({
    interfaceScope: ['ALL_INTERFACES', null, null],
    rules: rules.map((r) => [r.order_index, 'IN', r.action, r.protocol, r.ports, r.source_type, r.source_value, null, null, 'NONE', null, true, null, null, null]),
  })).digest('hex');
  assert.equal(plain, legacy, 'a policy set that is not an add-on hashes exactly as before');
});

test('wiring: create refuses and records, the run checks, every compile site adds the add-ons, REVERT restores them', () => {
  const dep = src('routes/deployments.ts');
  assert.match(dep, /if \(await versionIsAddon\(pool, b\.policyVersionId\)\) \{\s+return reply\(409, \{\s+error: 'addon_policy_not_deployable'/);
  assert.match(dep, /const addonPolicyVersionIds = await addonVersionIdsForDeployment\(pool, b\.policyVersionId, targetIds\);/);
  assert.match(dep, /hostsOutsideScope\(b\.policyVersionId, targetIds, addonPolicyVersionIds\)/);
  assert.match(dep, /approval_reason, base_policy_version_id, addon_policy_version_ids\)/);
  assert.match(dep, /addonVersionProblem\(pool, addonRow\.rows\[0\]\?\.addon_policy_version_ids \?\? \[\]/);
  assert.match(dep, /loadAddonContext\(pool, String\(dep\.policy_version_id\), hostRows\.rows\.map\(\(h: any\) => String\(h\.id\)\), normalizeAddonIds\(dep\.addon_policy_version_ids\)\)/);
  // Start, resume and approve judge the scope with the deployment's own add-ons.
  assert.equal((dep.match(/dep\.addon_policy_version_ids \?\? \[\]\)/g) ?? []).length, 2);
  const exp = src('services/deployment-expiry.ts');
  assert.match(exp, /SELECT p\.addon_policy_version_ids FROM deployments p WHERE p\.id = \$9/);
  for (const f of ['services/policy-staleness.ts', 'services/safety-check.ts', 'routes/policies/render.ts']) {
    assert.match(src(f), /await withAddons\(pool, /, `${f} compiles with the add-ons`);
  }
  for (const f of ['routes/policy-testing.ts', 'services/policy-test-analyzer.ts', 'routes/troubleshoot.ts']) {
    assert.match(src(f), /addonRowsForHost\(/, `${f} includes the add-on rules`);
  }
  // Previews of a past deployment use what it recorded; everything else what a deployment created now would use.
  assert.match(src('routes/policies/render.ts'), /addonIds: normalizeAddonIds\(d\.rows\[0\]\.addon_policy_version_ids\)/);
  assert.match(src('services/policy-staleness.ts'), /loadAddonContext\(pool, versionKey, hostsOfVersion\.get\(versionKey\) \?\? \[\], 'current'\)/);
  const migration = fs.readFileSync(new URL('../packages/db/migrations/069_addon_policies.sql', import.meta.url), 'utf8');
  assert.match(migration, /policy_sets ADD COLUMN IF NOT EXISTS is_addon boolean NOT NULL DEFAULT false/);
  assert.match(migration, /deployments ADD COLUMN IF NOT EXISTS addon_policy_version_ids uuid\[\] NOT NULL DEFAULT '\{\}'/);
});
