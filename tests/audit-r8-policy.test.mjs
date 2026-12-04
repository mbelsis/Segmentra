// Audit round 8, policy area: separation of duties for derived versions (clone, recommendation, threat intel,
// topology), high-risk gaps (FORWARD to broad VLAN / TAG destinations, custom SSH ports, wide port lists), backup
// duplicate SSH targets, the impact-diff table size, template editors race, policy-as-code matching retired versions,
// clearing a template's target tag, recommendations observed on one host, lower-case rule reference ids.
// Pure helpers plus route handlers run against a stubbed pg pool (no PostgreSQL needed).
// Run after `npm run build`: node --test tests/audit-r8-policy.test.mjs
// (R8_API_DIST=<dir> points the test at another compiled apps/api dist.)
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { pathToFileURL } from 'node:url';

process.env.DATABASE_URL ||= 'postgres://segmentra:unused@127.0.0.1:1/unused';
process.env.JWT_SECRET ||= 'audit-r8-policy-test-secret-0123456789abcdef';
process.env.SEGMENTRA_KEK_B64 ||= Buffer.alloc(32, 8).toString('base64');

const DIST = process.env.R8_API_DIST
  ? pathToFileURL(process.env.R8_API_DIST.replace(/\/?$/, '/')).href
  : new URL('../apps/api/dist/', import.meta.url).href;
const load = (p) => import(new URL(p, DIST).href);

const { pool } = await load('db/pool.js');
const { signJwt } = await load('services/jwt.js');
const { inheritVersionEditors, isReviewedVersion } = await load('lib/policy-editors.js');
const { createDraftVersion, insertRule, lockPolicySetAndGetBase } = await load('services/policy-version-clone.js');
const risk = await load('services/high-risk.js');
const { stableOrderKeys, LCS_TABLE_LIMIT } = await load('services/policy-diff.js');
const backup = await load('services/backup.js');
const { topologyFlowAuthors } = await load('services/topology-to-policy.js');
const { chooseRecommendationTarget, applyRecommendation, RecommendationError } = await load('services/recommendation-engine.js');
const { applyPolicy, MATCHABLE_VERSION_STATUSES } = await load('services/policy-as-code.js');
const { instantiateTemplate } = await load('services/template-engine.js');
const { templatesRouter } = await load('routes/policies/templates.js');
const express = (await import('express')).default;

const OP_ID = '11111111-1111-4111-8111-111111111111';
const AUTHOR = '11111111-1111-4111-8111-333333333333';
const SUBMITTER = '11111111-1111-4111-8111-444444444444';
const EDITOR = '11111111-1111-4111-8111-555555555555';
const SRC_VERSION = '77777777-7777-4777-8777-777777777777';
const NEW_VERSION = '77777777-7777-4777-8777-888888888888';
const SET_ID = '88888888-8888-4888-8888-888888888888';
const HOST_ID = '22222222-2222-4222-8222-222222222222';
const VLAN_ID = '3333bbbb-3333-4333-8333-33333333cdef';
const TAG_ID = '4444aaaa-4444-4444-8444-44444444abcd';
const TEMPLATE_ID = '99999999-9999-4999-8999-999999999999';
const RULE_ID = '55555555-5555-4555-8555-555555555555';
const tokens = { op: signJwt({ sub: 'op', roles: ['operator'], uid: OP_ID, tv: 0 }) };

/** A recording query stub: handler(sql, params) -> { rows } | undefined. */
function stubDb(handler) {
  const calls = [];
  const db = {
    calls,
    query: async (sql, params = []) => {
      const text = typeof sql === 'string' ? sql : sql.text;
      calls.push({ sql: text, params });
      if (/FROM users u/.test(text) && /user_roles/.test(text)) {
        return { rows: [{ id: params[0], username: 'op', is_active: true, token_version: 0, roles: ['operator'] }], rowCount: 1 };
      }
      const r = (await handler(text, params)) ?? {};
      return { rows: r.rows ?? [], rowCount: r.rowCount ?? (r.rows ?? []).length };
    }
  };
  return db;
}

/** Route all pool traffic (pool.query and pool.connect clients) through one stub. */
function stubPool(handler) {
  const db = stubDb(handler);
  pool.query = (sql, params) => db.query(sql, params);
  pool.connect = async () => ({ query: (sql, params) => db.query(sql, params), release() {} });
  return db.calls;
}

async function call(mount, router, method, path, body, who = 'op') {
  const app = express();
  app.use(express.json());
  app.use(mount, router);
  // eslint-disable-next-line no-unused-vars
  app.use((err, _req, res, _next) => res.status(500).json({ error: String(err?.message ?? err) }));
  const server = await new Promise((resolve) => { const s = app.listen(0, '127.0.0.1', () => resolve(s)); });
  try {
    const res = await fetch(`http://127.0.0.1:${server.address().port}${mount}${path}`, {
      method,
      headers: { authorization: `Bearer ${tokens[who]}`, 'content-type': 'application/json' },
      body: body === undefined ? undefined : JSON.stringify(body)
    });
    return { status: res.status, body: await res.json().catch(() => null) };
  } finally {
    await new Promise((r) => server.close(r));
  }
}

const editorInserts = (calls) => calls.filter((c) => /INSERT INTO policy_version_editors/.test(c.sql)).map((c) => c.params[1]);

// --- 1: separation of duties for derived versions -----------------------------------------------------------------

const sourceDb = (status, approvedBy = null) => stubDb((sql) => {
  if (/FROM policy_versions WHERE id = \$1 FOR SHARE/.test(sql)) return { rows: [{ id: SRC_VERSION, status, created_by: AUTHOR, submitted_by: SUBMITTER, approved_by: approvedBy }] };
  if (/FROM policy_version_editors WHERE policy_version_id/.test(sql)) return { rows: [{ user_id: EDITOR }, { user_id: AUTHOR }] };
});

test('1: a never-approved source passes its creator, submitter and editors on; a reviewed one nobody', async () => {
  for (const status of ['DRAFT', 'PENDING_APPROVAL', 'REJECTED']) {
    const db = sourceDb(status);
    const ids = await inheritVersionEditors(db, SRC_VERSION, NEW_VERSION);
    assert.deepEqual(ids.sort(), [AUTHOR, EDITOR, SUBMITTER].sort(), status);
    assert.deepEqual(editorInserts(db.calls).sort(), [AUTHOR, EDITOR, SUBMITTER].sort());
    assert.ok(db.calls[0].sql.includes('FOR SHARE'), 'the source row is locked while it is read');
  }
  for (const [status, approvedBy] of [['APPROVED', AUTHOR], ['DEPLOYED', AUTHOR], ['ARCHIVED', SUBMITTER]]) {
    const db = sourceDb(status, approvedBy);
    assert.deepEqual(await inheritVersionEditors(db, SRC_VERSION, NEW_VERSION), [], status);
    assert.deepEqual(editorInserts(db.calls), []);
  }
  // archived while still pending (never approved): its authors are still inherited
  assert.equal(isReviewedVersion({ status: 'ARCHIVED', approved_by: null }), false);
  assert.deepEqual((await inheritVersionEditors(sourceDb('ARCHIVED'), SRC_VERSION, NEW_VERSION)).length, 3);
});

test('1: createDraftVersion inherits the base authors only when it carries the base rules', async () => {
  const mk = () => stubDb((sql) => {
    if (/INSERT INTO policy_versions/.test(sql)) return { rows: [{ id: NEW_VERSION }] };
    if (/FROM policy_versions WHERE id = \$1 FOR SHARE/.test(sql)) return { rows: [{ id: SRC_VERSION, status: 'DRAFT', created_by: AUTHOR, submitted_by: null, approved_by: null }] };
  });
  const base = { id: SRC_VERSION, version_number: 3, status: 'DRAFT', interface_scope_type: 'ALL_INTERFACES', interface_scope_roles: null, interface_scope_names: null };
  let db = mk();
  await createDraftVersion(db, { policySetId: SET_ID, versionNumber: 4, base, changeSummary: 's', createdBy: OP_ID, carriesBaseRules: true });
  assert.deepEqual(editorInserts(db.calls), [AUTHOR]);
  db = mk();
  await createDraftVersion(db, { policySetId: SET_ID, versionNumber: 4, base, changeSummary: 's', createdBy: OP_ID });
  assert.deepEqual(editorInserts(db.calls), []);
});

test('1: lockPolicySetAndGetBase locks the base row and re-reads it', async () => {
  const db = stubDb((sql) => {
    if (/FROM policy_sets ps WHERE ps.id = \$1 FOR UPDATE/.test(sql)) return { rows: [{ v: 3 }] };
    if (/ORDER BY \(status IN/.test(sql)) return { rows: [{ id: SRC_VERSION, status: 'DRAFT' }] };
    if (/WHERE id = \$1 FOR SHARE/.test(sql)) return { rows: [{ id: SRC_VERSION, version_number: 3, status: 'PENDING_APPROVAL', approved_by: null }] };
  });
  const r = await lockPolicySetAndGetBase(db, SET_ID);
  assert.equal(r.nextVersionNumber, 4);
  assert.equal(r.base.status, 'PENDING_APPROVAL', 'the locked (current) row is used');
});

test('1: topology flow authors are the create actors of the flows, every deleter, and the view creator for old flows', async () => {
  const FLOW_A = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
  const FLOW_B = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb';
  const db = stubDb((sql) => {
    if (/TOPOLOGY_FLOW_CREATE/.test(sql)) {
      return { rows: [
        { id: AUTHOR, action: 'TOPOLOGY_FLOW_CREATE', flow_id: FLOW_A },
        { id: EDITOR, action: 'TOPOLOGY_FLOW_DELETE', flow_id: 'cccccccc-cccc-4ccc-8ccc-cccccccccccc' }
      ] };
    }
  });
  const ids = await topologyFlowAuthors(db, VLAN_ID, [FLOW_A, FLOW_B], SUBMITTER);
  assert.deepEqual(ids.sort(), [AUTHOR, EDITOR, SUBMITTER].sort(), 'FLOW_B has no create event: the view creator');
  const all = await topologyFlowAuthors(stubDb(() => ({ rows: [{ id: AUTHOR, action: 'TOPOLOGY_FLOW_CREATE', flow_id: FLOW_A }] })), VLAN_ID, [FLOW_A], SUBMITTER);
  assert.deepEqual(all, [AUTHOR]);
});

// --- 2: high risk -----------------------------------------------------------------------------------------------

test('2c: wide port lists are measured by coverage, not by the literal 1-65535', () => {
  assert.equal(risk.isWidePortRange('1-65535'), true);
  assert.equal(risk.isWidePortRange('0-65535'), true);
  assert.equal(risk.isWidePortRange('1-21,23-65535'), true);
  assert.equal(risk.isWidePortRange('1024-65535'), true);
  assert.equal(risk.isWidePortRange('8000-18000'), true, '10001 ports: above WIDE_PORT_COUNT');
  assert.equal(risk.coveredPortCount('8000-18000'), 10001);
  assert.equal(risk.isWidePortRange('8000-17999'), false, 'exactly 10000 ports is not wide');
  assert.equal(risk.coveredPortCount('80,80,79-81'), 3, 'overlaps count once');
  assert.equal(risk.isWidePortRange('22,80,443'), false);
  assert.equal(risk.isWidePortRange(null), false);
  assert.equal(risk.isWidePortRange(''), false);
});

test('2b: custom SSH ports count as sensitive', () => {
  assert.equal(risk.explicitPortsIncludeSensitive('2222'), false);
  assert.equal(risk.explicitPortsIncludeSensitive('2222', [2222]), true);
  assert.equal(risk.explicitPortsIncludeSensitive('2200-2300', [2222]), true);
  assert.equal(risk.explicitPortsIncludeSensitive('22'), true);
});

function riskDb(rule, extra = {}) {
  return stubDb((sql) => {
    if (/FROM policy_versions/.test(sql)) return { rows: [{ interface_scope_type: 'INTERFACE_ROLE' }] };
    if (/FROM policy_rules/.test(sql)) return { rows: [{ action: 'ALLOW', protocol: 'tcp', ports: '443', source_type: 'CIDR', source_value: '10.1.2.0/24', direction: 'IN', destination_type: null, destination_value: null, ...rule }] };
    if (/SELECT DISTINCT ssh_port FROM hosts WHERE enabled/.test(sql)) return { rows: (extra.sshPorts ?? []).map((p) => ({ ssh_port: p })) };
    if (/SELECT subnet FROM vlans WHERE id = \$1::uuid/.test(sql)) return { rows: [{ subnet: extra.vlanSubnet ?? '10.0.0.0/8' }] };
    if (/JOIN host_tags ht/.test(sql)) return { rows: (extra.tagAddresses ?? []).map((ip) => ({ ip })) };
    if (/management_vlan_id/.test(sql)) return { rows: [] };
  });
}
const risky = (rule, extra, params = {}) => risk.isPolicyVersionHighRisk({ policyVersionId: 'v', db: riskDb(rule, extra), ...params });

test('2a: FORWARD from a broad network to a broad VLAN / TAG destination is high-risk', async () => {
  const fwd = { direction: 'FORWARD', source_value: '10.0.0.0/16', ports: '443' };
  assert.equal(await risky({ ...fwd, destination_type: 'VLAN', destination_value: VLAN_ID }, { vlanSubnet: '172.16.0.0/12' }), true);
  assert.equal(await risky({ ...fwd, destination_type: 'VLAN', destination_value: VLAN_ID }, { vlanSubnet: '172.16.5.0/24' }), false);
  assert.equal(await risky({ ...fwd, destination_type: 'TAG', destination_value: TAG_ID }, { tagAddresses: ['192.168.1.5'] }), false);
  assert.equal(await risky({ ...fwd, destination_type: 'CIDR', destination_value: '172.16.0.0/12' }), true, 'CIDR as before');
  // pre-resolved destinations are used as given (no query)
  const map = new Map([[risk.forwardDestinationKey('VLAN', VLAN_ID.toUpperCase()), ['172.16.0.0/12']]]);
  assert.equal(await risky({ ...fwd, destination_type: 'VLAN', destination_value: VLAN_ID }, { vlanSubnet: '172.16.5.0/24' }, { forwardDestinations: map }), true);
});

test('2b: a custom SSH port open beyond the management VLAN is high-risk', async () => {
  const rule = { source_type: 'TAG', source_value: TAG_ID, protocol: 'tcp', ports: '2222' };
  assert.equal(await risky(rule, { sshPorts: [] }), false);
  assert.equal(await risky(rule, { sshPorts: [2222] }), true, 'version-level: ssh ports of enabled hosts');
  assert.equal(await risky(rule, { sshPorts: [] }, { extraSensitivePorts: [2222] }), true, 'targets passed by the caller');
  assert.equal(await risky({ source_type: 'CIDR', source_value: '0.0.0.0/0', protocol: 'tcp', ports: '2222' }, { sshPorts: [2222] }), true);
  assert.equal(await risky({ source_type: 'CIDR', source_value: '0.0.0.0/0', protocol: 'tcp', ports: '1-21,23-65535' }), true, 'wide list from anywhere');
});

// --- 3: backup duplicate SSH targets ----------------------------------------------------------------------------

const doc = (data) => ({ apiVersion: 'segmentra.io/v1', kind: 'Backup', data: { settings: {}, vlans: [], tags: [], hosts: [], tagRules: [], iotAssets: [], policyTemplates: [], policySets: [], ...data } });
const dupProblems = (hosts) => backup.parseBackupDocument(doc({ hosts })).problems.filter((p) => /same management IP/.test(p.message));

test('3: backup hosts are duplicates only with the same address AND SSH port', () => {
  assert.equal(dupProblems([{ hostname: 'a', mgmtIp: '10.0.0.5', sshPort: 2201 }, { hostname: 'b', mgmtIp: '10.0.0.5', sshPort: 2202 }]).length, 0);
  assert.equal(dupProblems([{ hostname: 'a', mgmtIp: '10.0.0.5', sshPort: 2201 }, { hostname: 'b', mgmtIp: '10.0.0.5', sshPort: 2201 }]).length, 1);
  assert.equal(dupProblems([{ hostname: 'a', mgmtIp: '10.0.0.5' }, { hostname: 'b', mgmtIp: '10.0.0.5', sshPort: 22 }]).length, 1, 'no port = 22');
  assert.equal(dupProblems([{ hostname: 'a', mgmtIp: '10.0.0.5' }, { hostname: 'b', mgmtIp: '10.0.0.5', sshPort: 2222 }]).length, 0);
});

// --- 4: impact-diff table size ----------------------------------------------------------------------------------

function shuffled(n, seed) {
  const a = Array.from({ length: n }, (_, i) => `k${i}`);
  let s = seed;
  for (let i = n - 1; i > 0; i--) { s = (s * 1103515245 + 12345) % 2147483648; const j = s % (i + 1); [a[i], a[j]] = [a[j], a[i]]; }
  return a;
}

test('4: LCS below the limit, linear-space LIS above it, same number of kept keys', () => {
  const a = Array.from({ length: 300 }, (_, i) => `k${i}`);
  for (const seed of [1, 7, 42]) {
    const b = shuffled(300, seed);
    const lcs = stableOrderKeys(a, b);
    assert.equal(lcs.method, 'lcs');
    const lis = stableOrderKeys(a, b, 100);
    assert.equal(lis.method, 'lis');
    assert.equal(lis.kept.size, lcs.kept.size, `seed ${seed}`);
    // the kept keys are in the same relative order in both lists
    const kept = [...lis.kept];
    const order = (list) => list.filter((k) => lis.kept.has(k)).join();
    assert.equal(order(a), order(b), 'LIS result is a common subsequence');
    assert.ok(kept.length > 0);
  }
  assert.equal(LCS_TABLE_LIMIT, 4_000_000);
  const big = Array.from({ length: 2500 }, (_, i) => `k${i}`);
  const t = Date.now();
  const r = stableOrderKeys(big, [...big].reverse().slice(0, 2500));
  assert.equal(r.method, 'lis', '2500 x 2500 is above the limit');
  assert.equal(r.kept.size, 1);
  assert.ok(Date.now() - t < 2000);
});

// --- 5 / 7: template writes ---------------------------------------------------------------------------------------

test('7: PUT template can clear targetTagId; an omitted key leaves it alone', async () => {
  let calls = stubPool((sql) => {
    if (/UPDATE policy_templates/.test(sql)) return { rows: [{ id: TEMPLATE_ID, name: 't' }] };
  });
  let r = await call('/api/templates', templatesRouter, 'PUT', `/${TEMPLATE_ID}`, { targetTagId: null });
  assert.equal(r.status, 200, JSON.stringify(r.body));
  let upd = calls.find((c) => /UPDATE policy_templates/.test(c.sql));
  assert.match(upd.sql, /target_tag_id = CASE WHEN \$11::boolean THEN \$5::uuid ELSE target_tag_id END/);
  assert.equal(upd.params[10], true);
  assert.equal(upd.params[4], null);
  calls = stubPool((sql) => {
    if (/UPDATE policy_templates/.test(sql)) return { rows: [{ id: TEMPLATE_ID, name: 't' }] };
  });
  r = await call('/api/templates', templatesRouter, 'PUT', `/${TEMPLATE_ID}`, { name: 'renamed' });
  upd = calls.find((c) => /UPDATE policy_templates/.test(c.sql));
  assert.equal(upd.params[10], false);
});

test('5: a template rule write is one transaction: template touched, rule written, audit, commit', async () => {
  const calls = stubPool((sql) => {
    if (/UPDATE policy_templates SET updated_at/.test(sql)) return { rows: [{ id: TEMPLATE_ID }] };
    if (/INSERT INTO policy_template_rules/.test(sql)) return { rows: [{ id: RULE_ID, policy_template_id: TEMPLATE_ID, order_index: 10 }] };
  });
  const r = await call('/api/templates', templatesRouter, 'POST', `/${TEMPLATE_ID}/rules`, {
    orderIndex: 10, direction: 'IN', action: 'ALLOW', protocol: 'tcp', ports: '443', sourceType: 'TAG', sourceValue: TAG_ID.toUpperCase()
  });
  assert.equal(r.status, 201, JSON.stringify(r.body));
  const seq = calls.map((c) => c.sql.trim().split(/\s+/).slice(0, 3).join(' '));
  const i = (re) => calls.findIndex((c) => re.test(c.sql));
  assert.ok(i(/^BEGIN/) < i(/UPDATE policy_templates SET updated_at/), seq.join(' | '));
  assert.ok(i(/UPDATE policy_templates SET updated_at/) < i(/INSERT INTO policy_template_rules/));
  assert.ok(i(/INSERT INTO policy_template_rules/) < i(/INSERT INTO audit_events/));
  assert.ok(i(/INSERT INTO audit_events/) < i(/^COMMIT/));
  const ins = calls[i(/INSERT INTO policy_template_rules/)];
  assert.equal(ins.params[7], TAG_ID, 'reference ids are stored lower case');
});

test('5: a refused template rule update rolls back (no updated_by, no audit)', async () => {
  const calls = stubPool((sql) => {
    if (/SELECT policy_template_id FROM policy_template_rules/.test(sql)) return { rows: [{ policy_template_id: TEMPLATE_ID }] };
    if (/UPDATE policy_templates SET updated_at/.test(sql)) return { rows: [{ id: TEMPLATE_ID }] };
    if (/FROM policy_template_rules WHERE id = \$1 FOR UPDATE/.test(sql)) return { rows: [{ id: RULE_ID, protocol: 'icmp', ports: null, source_type: 'CIDR', source_value: '10.0.0.0/8', direction: 'IN' }] };
  });
  const r = await call('/api/templates', templatesRouter, 'PUT', `/rules/${RULE_ID}`, { ports: '443' });
  assert.equal(r.status, 400, JSON.stringify(r.body));
  assert.ok(calls.some((c) => /^ROLLBACK/.test(c.sql)));
  assert.ok(!calls.some((c) => /^COMMIT/.test(c.sql)));
  assert.ok(!calls.some((c) => /INSERT INTO audit_events/.test(c.sql)));
});

test('5: instantiateTemplate reads the template (locked), its rules and editors inside its transaction', async () => {
  const calls = stubPool((sql) => {
    if (/FROM policy_templates WHERE id = \$1 FOR SHARE/.test(sql)) return { rows: [{ id: TEMPLATE_ID, name: 't', target_tag_id: null, interface_scope_type: 'ALL_INTERFACES' }] };
  });
  let refused = null;
  await assert.rejects(
    instantiateTemplate(TEMPLATE_ID, OP_ID, { hostIds: [HOST_ID], validateRules: () => { refused = true; throw new Error('refused'); } }),
    /refused/
  );
  assert.equal(refused, true);
  const i = (re) => calls.findIndex((c) => re.test(c.sql));
  assert.ok(i(/^BEGIN/) >= 0 && i(/^BEGIN/) < i(/FROM policy_templates WHERE id = \$1 FOR SHARE/));
  assert.ok(i(/FROM policy_templates WHERE id = \$1 FOR SHARE/) < i(/FROM policy_template_rules WHERE policy_template_id/));
  assert.ok(calls.some((c) => /^ROLLBACK/.test(c.sql)));
});

// --- 6: policy as code does not match a retired version --------------------------------------------------------

function importDb(baseStatus) {
  return stubDb((sql) => {
    if (/FROM policy_sets WHERE lower\(name\)/.test(sql)) return { rows: [{ id: SET_ID, name: 'web', scope_type: 'TAG', scope_tag_id: TAG_ID, scope_vlan_id: null, description: null }] };
    if (/FROM policy_sets ps WHERE ps.id = \$1 FOR UPDATE/.test(sql)) return { rows: [{ v: 3 }] };
    if (/ORDER BY \(status IN/.test(sql) || /WHERE id = \$1 FOR SHARE/.test(sql)) {
      return { rows: [{ id: SRC_VERSION, version_number: 2, status: baseStatus, approved_by: null, interface_scope_type: 'ALL_INTERFACES', interface_scope_roles: null, interface_scope_names: null }] };
    }
    if (/FROM policy_rules WHERE policy_version_id/.test(sql)) {
      return { rows: [{ order_index: 10, direction: 'IN', action: 'ALLOW', protocol: 'tcp', ports: '443', source_type: 'CIDR', source_value: '10.0.0.0/8', destination_type: null, destination_value: null, log_mode: 'NONE', comment: null, use_policy_interface_scope: true }] };
    }
    if (/INSERT INTO policy_versions/.test(sql)) return { rows: [{ id: NEW_VERSION }] };
  });
}
const policy = {
  name: 'web', description: null, scope: { type: 'TAG', tagId: TAG_ID, vlanId: null, hostIds: [] },
  interfaceScope: { type: 'ALL_INTERFACES', roles: null, names: null }, changeSummary: null,
  rules: [{ orderIndex: 10, direction: 'IN', action: 'ALLOW', protocol: 'tcp', ports: '443', source_type: 'CIDR', source_value: '10.0.0.0/8', destination_type: null, destination_value: null, log_mode: 'NONE', comment: null, use_policy_interface_scope: true, interface_scope_type: null, interface_scope_roles: null, interface_scope_names: null }]
};

test('6: a document equal to an ARCHIVED or REJECTED base is a new version, not "unchanged"', async () => {
  assert.deepEqual(MATCHABLE_VERSION_STATUSES, ['DRAFT', 'PENDING_APPROVAL', 'APPROVED', 'DEPLOYED']);
  for (const s of ['APPROVED', 'DEPLOYED']) {
    const r = await applyPolicy(importDb(s), policy, { userId: OP_ID, updateScope: false, source: 'test' });
    assert.equal(r.action, 'unchanged', s);
  }
  for (const s of ['ARCHIVED', 'REJECTED']) {
    const db = importDb(s);
    const r = await applyPolicy(db, policy, { userId: OP_ID, updateScope: false, source: 'test' });
    assert.equal(r.action, 'new_version', s);
    assert.ok(db.calls.some((c) => /status IN \('DRAFT', 'PENDING_APPROVAL'\)/.test(c.sql)), 'pending versions are matched too');
  }
});

// --- 8: recommendations observed on one host ---------------------------------------------------------------------

test('8: a recommendation goes to a dedicated set, a new one, or needs an explicit policy set', () => {
  assert.deepEqual(chooseRecommendationTarget([]), { create: true });
  assert.deepEqual(chooseRecommendationTarget([
    { id: 'a', name: 'shared', scopeType: 'TAG', hostCount: 40 },
    { id: 'b', name: 'mine', scopeType: 'HOST_LIST', hostCount: 1 }
  ]), { use: 'b' });
  const r = chooseRecommendationTarget([{ id: 'a', name: 'shared', scopeType: 'TAG', hostCount: 40 }]);
  assert.equal(r.required.length, 1);
  assert.ok('required' in chooseRecommendationTarget([{ id: 'c', name: 'two', scopeType: 'HOST_LIST', hostCount: 2 }]));
});

test('8: applying without policySetId when only shared sets cover the host is a 409 naming them', async () => {
  stubPool((sql) => {
    if (/FROM policy_recommendations WHERE id = \$1 FOR UPDATE/.test(sql)) {
      return { rows: [{ id: 'r', status: 'ACCEPTED', host_id: HOST_ID, recommended_rules: [{ direction: 'IN', action: 'ALLOW', protocol: 'tcp', ports: '8443', sourceType: 'CIDR', sourceValue: '10.9.0.0/24', confidence: 0.9 }] }] };
    }
    if (/SELECT hostname, host\(mgmt_ip\)/.test(sql)) return { rows: [{ hostname: 'web1', mgmt_ip: '10.0.0.5' }] };
    if (/covers_host/.test(sql)) return { rows: [{ id: SET_ID, name: 'prod-web', scope_type: 'TAG', host_count: 12, covers_host: true }] };
  });
  await assert.rejects(applyRecommendation('r', OP_ID), (e) => {
    assert.ok(e instanceof RecommendationError);
    assert.equal(e.code, 'policy_set_required');
    assert.equal(e.status, 409);
    assert.match(e.message, /web1 \(10\.0\.0\.5\)/);
    assert.match(e.message, /prod-web/);
    assert.equal(e.details.candidates[0].hostCount, 12);
    return true;
  });
});

// --- lower-case reference ids on every write path ---------------------------------------------------------------

test('reference ids are stored lower case by insertRule (clone, recommendations, threat intel, policy as code)', async () => {
  const db = stubDb(() => ({}));
  await insertRule(db, NEW_VERSION, 10, { direction: 'FORWARD', action: 'ALLOW', protocol: 'tcp', ports: '443', source_type: 'TAG', source_value: TAG_ID.toUpperCase(), destination_type: 'VLAN', destination_value: VLAN_ID.toUpperCase() });
  await insertRule(db, NEW_VERSION, 20, { direction: 'IN', action: 'ALLOW', protocol: 'tcp', ports: '443', source_type: 'CIDR', source_value: '2001:DB8::/32' });
  const [a, b] = db.calls.filter((c) => /INSERT INTO policy_rules/.test(c.sql));
  assert.ok(a.params.includes(TAG_ID) && a.params.includes(VLAN_ID));
  assert.ok(!a.params.includes(TAG_ID.toUpperCase()));
  assert.ok(b.params.includes('2001:DB8::/32'), 'CIDR values are kept as typed');
});
