// Policy layering (services/policy-layers.ts): base rules first with their own interface scope, the base set as part
// of the approval hash, one level only, the base version a deployment uses, and the compiler taking layered rules.
// No database: every function takes a stubbed `db`.
// Run after `npm run build`: node --test --test-reporter=tap tests/policy-layers.test.mjs
import assert from 'node:assert/strict';
import { test } from 'node:test';

process.env.DATABASE_URL ||= 'postgres://segmentra:unused@127.0.0.1:1/unused';
process.env.JWT_SECRET ||= 'policy-layers-test-secret-0123456789abcdef';
process.env.SEGMENTRA_KEK_B64 ||= Buffer.alloc(32, 7).toString('base64');

const DIST = new URL('../apps/api/dist/', import.meta.url);
const load = (p) => import(new URL(p, DIST).href);
const { pool } = await load('db/pool.js');
const layers = await load('services/policy-layers.js');
const editors = await load('lib/policy-editors.js');
const { compileHostPolicy } = await import(new URL('../packages/compiler/dist/index.js', import.meta.url).href);

test.after(async () => { await pool.end().catch(() => {}); });

const db = (handler) => ({ query: async (sql, params = []) => ({ rows: (await handler(sql, params)) ?? [] }) });
const rule = (over) => ({
  id: over.id, policy_version_id: over.v, order_index: over.i, direction: 'IN', action: over.action ?? 'ALLOW', protocol: 'tcp',
  ports: over.ports ?? '22', source_type: 'CIDR', source_value: over.src ?? '10.0.0.0/8', log_mode: 'NONE', comment: over.comment ?? null,
  use_policy_interface_scope: over.usePolicy ?? true, interface_scope_type: over.scopeType ?? null,
  interface_scope_roles: over.roles ?? null, interface_scope_names: over.names ?? null, destination_type: null, destination_value: null,
});
const RULES = {
  own: [rule({ id: 'o1', v: 'own', i: 0, ports: '443' }), rule({ id: 'o2', v: 'own', i: 5, ports: '8443' })],
  base: [
    rule({ id: 'b1', v: 'base', i: 3, ports: '22', comment: 'ssh' }),
    rule({ id: 'b2', v: 'base', i: 7, ports: '9100', usePolicy: false, scopeType: 'INTERFACE_NAME', names: ['eth9'] }),
  ],
};
const layeredDb = db((sql, p) => {
  if (/FROM policy_rules/.test(sql)) return RULES[p[0]] ?? [];
  if (/FROM policy_versions pv JOIN policy_sets ps/.test(sql)) {
    return p[0] === 'base' ? [{ interface_scope_type: 'INTERFACE_ROLE', interface_scope_roles: ['mgmt'], interface_scope_names: null, version_number: 4, name: 'Baseline' }] : [];
  }
  return [];
});

test('without a base version the rows are exactly the version\'s own rules', async () => {
  const rows = await layers.layeredRuleRows(layeredDb, 'own', null);
  assert.deepEqual(rows.map((r) => [r.id, r.order_index, r.layer]), [['o1', 0, 'own'], ['o2', 5, 'own']]);
});

test('base rules come first, keep their order and their own interface scope; own rule numbers are unchanged', async () => {
  const rows = await layers.layeredRuleRows(layeredDb, 'own', 'base');
  assert.deepEqual(rows.map((r) => [r.id, r.order_index, r.layer]), [['b1', -2, 'base'], ['b2', -1, 'base'], ['o1', 0, 'own'], ['o2', 5, 'own']]);
  const [b1, b2] = rows;
  // b1 used "the policy's scope": that is the BASE version's scope, written out explicitly.
  assert.equal(b1.use_policy_interface_scope, false);
  assert.equal(b1.interface_scope_type, 'INTERFACE_ROLE');
  assert.deepEqual(b1.interface_scope_roles, ['mgmt']);
  // b2 had its own scope: kept.
  assert.equal(b2.interface_scope_type, 'INTERFACE_NAME');
  assert.deepEqual(b2.interface_scope_names, ['eth9']);
  assert.equal(b1.base_policy_set_name, 'Baseline');
  assert.equal(b1.base_version_number, 4);
  assert.equal(b1.base_order_index, 3);
});

test('the compiler puts base rules ahead of the set\'s rules, so a base DENY wins', async () => {
  const mk = (r) => ({
    id: r.id, orderIndex: r.order_index, direction: 'IN', action: r.action, protocol: 'tcp', ports: r.ports, sourceType: 'CIDR',
    sourceValue: r.source_value, logMode: 'NONE', comment: r.comment, usePolicyInterfaceScope: true, remote: { kind: 'CIDR' },
  });
  const rules = [
    mk({ id: 'o1', order_index: 0, action: 'ALLOW', ports: '23', source_value: '0.0.0.0/0', comment: 'own allow telnet' }),
    mk({ id: 'b1', order_index: -1, action: 'DENY', ports: '23', source_value: '0.0.0.0/0', comment: 'base deny telnet' }),
  ];
  for (const backend of ['nftables', 'iptables']) {
    const out = compileHostPolicy({
      host: { id: 'h1', hostname: 'h1', mgmtIp: '10.0.0.1', firewallBackend: backend, sshPort: 22, interfaces: [{ name: 'eth0', role: 'mgmt', enabled: true }] },
      policyInterfaceScope: { type: 'ALL_INTERFACES' }, rules, sets: {}, baseline: { mgmtSshCidrs: [] },
    });
    const text = out.text;
    const deny = text.indexOf('base deny telnet');
    const allow = text.indexOf('own allow telnet');
    assert.ok(deny > 0 && allow > 0, `${backend}: both rules compiled`);
    assert.ok(deny < allow, `${backend}: the base rule is evaluated first`);
  }
});

test('the approval hash covers the base set, and is unchanged for a set without one', async () => {
  const mkDb = (baseSetId) => db((sql) => {
    if (/base_policy_set_id, ps\.is_addon FROM policy_versions pv JOIN policy_sets/.test(sql)) return [{ base_policy_set_id: baseSetId, is_addon: false }];
    if (/FROM policy_versions WHERE id/.test(sql)) return [{ interface_scope_type: 'ALL_INTERFACES', interface_scope_roles: null, interface_scope_names: null }];
    if (/FROM policy_rules/.test(sql)) return RULES.own;
    return [];
  });
  const none = await editors.versionContentHash(mkDb(null), 'own');
  const a = await editors.versionContentHash(mkDb('aaaaaaaa-0000-4000-8000-000000000001'), 'own');
  const b = await editors.versionContentHash(mkDb('aaaaaaaa-0000-4000-8000-000000000002'), 'own');
  assert.notEqual(none, a);
  assert.notEqual(a, b);
  // Unchanged formula for sets without a base (existing approvals stay valid).
  const { createHash } = await import('node:crypto');
  const legacy = createHash('sha256').update(JSON.stringify({
    interfaceScope: ['ALL_INTERFACES', null, null],
    rules: RULES.own.map((r) => [r.order_index, 'IN', r.action, r.protocol, r.ports, r.source_type, r.source_value, null, null, 'NONE', null, true, null, null, null]),
  })).digest('hex');
  assert.equal(none, legacy);
});

test('one level only: no self, no base that has a base, no base for a set others build on', async () => {
  const sets = { A: { id: 'A', name: 'A', base_policy_set_id: null }, B: { id: 'B', name: 'B', base_policy_set_id: 'A' } };
  const d = db((sql, p) => {
    if (/SELECT id, name, base_policy_set_id, is_addon FROM policy_sets/.test(sql)) return sets[p[0]] ? [sets[p[0]]] : [];
    if (/WHERE base_policy_set_id = \$1/.test(sql)) return Object.values(sets).filter((s) => s.base_policy_set_id === p[0]);
    return [];
  });
  await assert.rejects(layers.assertBaseAllowed(d, 'A', 'A'), (e) => e.code === 'base_policy_set_invalid' && e.status === 400);
  await assert.rejects(layers.assertBaseAllowed(d, 'C', 'B'), (e) => e.code === 'base_policy_set_invalid');
  await assert.rejects(layers.assertBaseAllowed(d, 'A', 'C'), (e) => e.code === 'base_policy_set_not_found');
  sets.C = { id: 'C', name: 'C', base_policy_set_id: null };
  await assert.rejects(layers.assertBaseAllowed(d, 'A', 'C'), (e) => e.code === 'base_policy_set_invalid', 'A is the base of B');
  await layers.assertBaseAllowed(d, 'C', 'A');
  await layers.assertBaseAllowed(d, null, 'A');
});

test('a deployment uses the base set\'s newest approved version; none approved is refused', async () => {
  let approved = [{ id: 'bv7', version_number: 7 }];
  const d = db((sql, p) => {
    if (/JOIN policy_sets b ON b.id = ps.base_policy_set_id/.test(sql)) return p[0] === 'layered' ? [{ id: 'B', name: 'Baseline' }] : [];
    if (/FROM policy_versions\s+WHERE policy_set_id = \$1 AND status = ANY/.test(sql)) {
      assert.deepEqual(p[1], ['APPROVED', 'DEPLOYED']);
      assert.match(sql, /ORDER BY version_number DESC LIMIT 1/);
      return approved;
    }
    return [];
  });
  assert.equal(await layers.currentBaseVersionId(d, 'standalone'), null);
  assert.equal(await layers.currentBaseVersionId(d, 'layered'), 'bv7');
  approved = [];
  await assert.rejects(layers.currentBaseVersionId(d, 'layered'), (e) => e.code === 'base_policy_not_approved' && e.status === 409);
  assert.equal(await layers.currentBaseVersionIdOrNull(d, 'layered'), null);
});

test('a recorded base version that was archived or changed stops the run', async () => {
  let status = 'APPROVED';
  const d = db(() => [{ status, version_number: 3, name: 'Baseline' }]);
  assert.equal(await layers.baseVersionProblem(d, null, async () => true), null);
  assert.equal(await layers.baseVersionProblem(d, 'bv', async () => false), null);
  assert.match(await layers.baseVersionProblem(d, 'bv', async () => true), /no longer matches what was approved/);
  status = 'ARCHIVED';
  assert.match(await layers.baseVersionProblem(d, 'bv', async () => false), /Baseline" v3 is ARCHIVED/);
  assert.match(await layers.baseVersionProblem(db(() => []), 'bv', async () => false), /no longer exists/);
});

test('wiring: creation records the base version, the run checks it, REVERT restores the previous layer', async () => {
  const fs = await import('node:fs');
  const read = (p) => fs.readFileSync(new URL(p, import.meta.url), 'utf8');
  const dep = read('../apps/api/src/routes/deployments.ts');
  assert.match(dep, /basePolicyVersionId = await currentBaseVersionId\(pool, b\.policyVersionId\)/);
  assert.match(dep, /approval_reason, base_policy_version_id, addon_policy_version_ids, out_of_scope_host_ids\)/);
  assert.match(dep, /layeredRuleRows\(pool, String\(dep\.policy_version_id\), dep\.base_policy_version_id \?\? null\)/);
  assert.match(dep, /baseVersionProblem\(pool, baseRow\.rows\[0\]\?\.base_policy_version_id \?\? null/);
  const exp = read('../apps/api/src/services/deployment-expiry.ts');
  assert.match(exp, /SELECT p\.base_policy_version_id FROM deployments p WHERE p\.id = \$9/);
  assert.match(exp, /d\.base_policy_version_id IS NOT DISTINCT FROM de\.base_policy_version_id\s+AND d\.addon_policy_version_ids = de\.addon_policy_version_ids\) AS same_version/);
  for (const f of ['services/policy-staleness.ts', 'services/safety-check.ts', 'routes/policies/render.ts', 'routes/policy-testing.ts', 'services/policy-test-analyzer.ts', 'routes/troubleshoot.ts']) {
    assert.match(read(`../apps/api/src/${f}`), /layeredRuleRows\(/, `${f} compiles layered rules`);
  }
});

test('the deployment insert has one placeholder per column (found by the Docker run)', async () => {
  const fs = await import('node:fs');
  const dep = fs.readFileSync(new URL('../apps/api/src/routes/deployments.ts', import.meta.url), 'utf8');
  const m = dep.match(/INSERT INTO deployments \(([^)]*base_policy_version_id, addon_policy_version_ids, out_of_scope_host_ids)\)\s+VALUES \(([^)]*)\)/);
  assert.ok(m);
  assert.equal(m[2].split(',').length, m[1].split(',').length);
});
