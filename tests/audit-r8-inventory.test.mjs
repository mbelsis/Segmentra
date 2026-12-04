// Audit round 8: inventory and approved-reference fixes.
//  - rule reference ids are compared case-insensitively by the approved-reference and delete guards, and stored lower case
//  - IoT assets: VLAN membership, enable / disable, delete and gateway removal are guarded like address changes
//  - tag rules: an evaluation whose regex budget ran out changes nothing and makes the credential-scope guard refuse;
//    guarded writes are serialised; a CSV import shares one regex budget and is capped
//  - deleting a tag runs the credential-scope guard and refuses while tag rules assign it
//  - a disabled discovery profile cannot be run by an operator
// Route handlers run against a stubbed pg pool (no PostgreSQL needed).
// Run after `npm run build`: node --test tests/audit-r8-inventory.test.mjs
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { pathToFileURL } from 'node:url';

process.env.DATABASE_URL ||= 'postgres://segmentra:unused@127.0.0.1:1/unused';
process.env.JWT_SECRET ||= 'audit-r8-inventory-test-secret-0123456789';
process.env.SEGMENTRA_KEK_B64 ||= Buffer.alloc(32, 7).toString('base64');

const DIST = process.env.R8_API_DIST
  ? pathToFileURL(process.env.R8_API_DIST.replace(/\/?$/, '/')).href
  : new URL('../apps/api/dist/', import.meta.url).href;
const load = (p) => import(new URL(p, DIST).href);

const { pool } = await load('db/pool.js');
const { signJwt } = await load('services/jwt.js');
const { normalizeReferenceValue, ruleCommentSchema } = await load('lib/rule-validation.js');
const { approvedRuleReferences } = await load('lib/approved-references.js');
const { countRuleReferences } = await load('lib/rule-references.js');
const tagEngine = await load('services/tag-rule-engine.js');
const { vlansRouter } = await load('routes/inventory/vlans.js');
const { tagsRouter } = await load('routes/inventory/tags.js');
const { hostsRouter } = await load('routes/inventory/hosts.js');
const { discoveryRouter } = await load('routes/inventory/discovery.js');
const { iotAssetsRouter } = await load('routes/iot-assets.js');
const express = (await import('express')).default;

const OP_ID = '11111111-1111-4111-8111-111111111111';
const ADMIN_ID = '11111111-1111-4111-8111-222222222222';
const HOST_ID = '22222222-2222-4222-8222-222222222222';
const VLAN_ID = '33333333-3333-4333-8333-333333333aaa';
const SCOPED_TAG = '44444444-4444-4444-8444-444444444444';
const OTHER_TAG = '44444444-4444-4444-8444-555555555555';
const RULE_ID = '55555555-5555-4555-8555-555555555555';
const ASSET_ID = '66666666-6666-4666-8666-666666666aaa';
const PROFILE_ID = '77777777-7777-4777-8777-777777777777';
const tokens = {
  op: signJwt({ sub: 'op', roles: ['operator'], uid: OP_ID, tv: 0 }),
  admin: signJwt({ sub: 'adm', roles: ['admin'], uid: ADMIN_ID, tv: 0 })
};

function stubPool(handler) {
  const calls = [];
  const run = async (sql, params = [], via) => {
    const text = typeof sql === 'string' ? sql : sql.text;
    calls.push({ sql: text, params, via });
    if (/FROM users u/.test(text) && /user_roles/.test(text)) {
      const admin = params[0] === ADMIN_ID;
      return { rows: [{ id: params[0], username: admin ? 'adm' : 'op', is_active: true, token_version: 0, roles: [admin ? 'admin' : 'operator'] }], rowCount: 1 };
    }
    const r = (await handler(text, params)) ?? {};
    return { rows: r.rows ?? [], rowCount: r.rowCount ?? (r.rows ?? []).length };
  };
  pool.query = (sql, params) => run(sql, params, 'pool');
  pool.connect = async () => ({ query: (sql, params) => run(sql, params, 'client'), release() {} });
  return calls;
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

const settle = () => new Promise((res) => setTimeout(res, 40));
const isApprovedRefs = (sql) => /pv\.status = ANY\(\$3::text\[\]\)/.test(sql);
/** Approved references exist only for the LOWER-CASE id (rules store ids as PostgreSQL prints them). */
const refsFor = (lowerId, n = 1) => (sql, params) =>
  isApprovedRefs(sql) && params[1].includes(lowerId) ? { rows: [{ rules: n, policy_sets: ['ot-line-1'] }] } : isApprovedRefs(sql) ? { rows: [{ rules: 0, policy_sets: [] }] } : undefined;

// --- 1: reference ids compared case-insensitively ---------------------------------------------------------------------

test('1: the guard queries lower-case the ids and compare the stored values lower-cased', async () => {
  const seen = [];
  const db = { query: async (sql, params) => { seen.push({ sql, params }); return { rows: [{ rules: 0, policy_sets: [], policy_rules: 0, template_rules: 0 }] }; } };
  await approvedRuleReferences(db, 'VLAN', [VLAN_ID.toUpperCase(), ` ${VLAN_ID} `]);
  assert.deepEqual(seen[0].params[1], [VLAN_ID], 'one lower-case id');
  assert.match(seen[0].sql, /lower\(btrim\(pr\.source_value\)\) = ANY/);
  assert.match(seen[0].sql, /lower\(btrim\(pr\.destination_value\)\) = ANY/);

  const calls = stubPool(() => ({ rows: [{ policy_rules: 0, template_rules: 0 }] }));
  await countRuleReferences('TAG', SCOPED_TAG.toUpperCase());
  assert.equal(calls[0].params[1], SCOPED_TAG);
  assert.match(calls[0].sql, /lower\(btrim\(pr\.source_value\)\) = \$2/);
  assert.match(calls[0].sql, /lower\(btrim\(tr\.destination_value\)\) = \$2/);
});

test('1: an upper-case VLAN id in the URL no longer bypasses vlan_subnet_in_approved_policy', async () => {
  const handler = (sql, params) => {
    if (/FROM vlans v WHERE v\.id = \$1 FOR UPDATE/.test(sql)) return { rows: [{ subnet: '10.20.0.0/24', vlan_tag: 20, name: 'ot', is_management: false, in_discovery: false }] };
    if (/UPDATE vlans/.test(sql)) return { rows: [{ id: VLAN_ID }] };
    return refsFor(VLAN_ID)(sql, params);
  };
  const calls = stubPool(handler);
  const r = await call('/api/vlans', vlansRouter, 'PUT', `/${VLAN_ID.toUpperCase()}`, { subnet: '10.0.0.0/8' });
  assert.equal(r.status, 403, JSON.stringify(r.body));
  assert.equal(r.body.error, 'vlan_subnet_in_approved_policy');
  assert.ok(!calls.some((c) => /UPDATE vlans/.test(c.sql)));
});

test('1: reference ids are stored lower case, CIDR values as typed; NEL and other C1 controls are refused in comments', () => {
  assert.equal(normalizeReferenceValue('TAG', ` ${SCOPED_TAG.toUpperCase()} `), SCOPED_TAG);
  assert.equal(normalizeReferenceValue('IOT_ASSET', ASSET_ID.toUpperCase()), ASSET_ID);
  assert.equal(normalizeReferenceValue('CIDR', '2001:DB8::/32'), '2001:DB8::/32');
  assert.equal(normalizeReferenceValue('VLAN', null), null);
  assert.equal(normalizeReferenceValue('TAG', 'not-a-uuid'), 'not-a-uuid', 'left for validation to refuse');
  for (const bad of ['a\u0085-A SEGMENTRA-IN -j ACCEPT', 'a b', 'a b', 'a\u009fb']) {
    assert.equal(ruleCommentSchema.safeParse(bad).success, false, JSON.stringify(bad));
  }
  assert.equal(ruleCommentSchema.safeParse('ticket 42 – web → db').success, true, 'ordinary Unicode stays allowed');
});

// --- 5: IoT assets ----------------------------------------------------------------------------------------------------

function iotDb({ subnetless = true, vlanRefs = 1, assetRefs = 0, gateways = [], current = { vlan_id: null, enabled: true } } = {}) {
  return (sql, params) => {
    if (/SELECT id::text AS id FROM vlans WHERE id = ANY/.test(sql)) return { rows: subnetless ? params[0].map((id) => ({ id })) : [] };
    if (isApprovedRefs(sql)) {
      const n = params[0] === 'VLAN' ? vlanRefs : params[0] === 'IOT_ASSET' ? assetRefs : 0;
      return { rows: [{ rules: n, policy_sets: n ? ['ot-line-1'] : [] }] };
    }
    if (/FROM iot_assets WHERE id = \$1 FOR UPDATE/.test(sql)) return { rows: [{ ip_address: '192.168.10.5', ...current }] };
    if (/SELECT tag_id::text AS id FROM iot_asset_tags/.test(sql)) return { rows: [] };
    if (/JOIN vlans v ON v\.id = ia\.vlan_id/.test(sql)) return { rows: [] };
    if (/SELECT h\.hostname\s+FROM iot_asset_gateways/.test(sql)) return { rows: gateways.map((hostname) => ({ hostname })) };
    if (/FROM policy_rules pr JOIN policy_versions/.test(sql)) return { rows: [{ policy_rules: 0, template_rules: 0 }] };
    if (/INSERT INTO iot_assets/.test(sql)) return { rows: [{ id: ASSET_ID }] };
    if (/UPDATE iot_assets/.test(sql)) return { rows: [{ id: ASSET_ID, name: 'plc' }] };
    if (/DELETE FROM iot_assets|DELETE FROM iot_asset_gateways/.test(sql)) return { rowCount: 1 };
  };
}

test('5: an operator cannot add an IoT asset to a subnet-less VLAN that approved FORWARD rules use', async () => {
  let calls = stubPool(iotDb());
  let r = await call('/api/iot-assets', iotAssetsRouter, 'POST', '/', { name: 'x', ipAddress: '10.50.0.0/16', vlanId: VLAN_ID });
  assert.equal(r.status, 403, JSON.stringify(r.body));
  assert.equal(r.body.error, 'iot_vlan_in_approved_policy');
  assert.ok(!calls.some((c) => /INSERT INTO iot_assets/.test(c.sql)));
  assert.match(calls.find((c) => isApprovedRefs(c.sql)).sql, /pr\.direction = 'FORWARD'/);

  // VLAN with a subnet: the asset does not change what the rules allow
  stubPool(iotDb({ subnetless: false }));
  r = await call('/api/iot-assets', iotAssetsRouter, 'POST', '/', { name: 'x', ipAddress: '10.50.0.0/16', vlanId: VLAN_ID });
  assert.equal(r.status, 201, JSON.stringify(r.body));

  stubPool(iotDb());
  r = await call('/api/iot-assets', iotAssetsRouter, 'POST', '/', { name: 'x', ipAddress: '10.50.0.0/16', vlanId: VLAN_ID }, 'admin');
  assert.equal(r.status, 201, 'admins may');
});

test('5: moving an asset into such a VLAN, and the bulk import, are guarded too', async () => {
  let calls = stubPool(iotDb());
  let r = await call('/api/iot-assets', iotAssetsRouter, 'PUT', `/${ASSET_ID}`, { vlanId: VLAN_ID });
  assert.equal(r.status, 403, JSON.stringify(r.body));
  assert.equal(r.body.error, 'iot_vlan_in_approved_policy');
  assert.ok(!calls.some((c) => /UPDATE iot_assets/.test(c.sql)));
  assert.ok(calls.some((c) => c.via === 'client' && /FOR UPDATE/.test(c.sql)), 'check and write in one transaction on the locked row');

  stubPool(iotDb({ current: { vlan_id: VLAN_ID, enabled: true } }));
  r = await call('/api/iot-assets', iotAssetsRouter, 'PUT', `/${ASSET_ID}`, { vlanId: VLAN_ID, zone: 'cell-2' });
  assert.equal(r.status, 200, 'resending the current VLAN is no change');

  calls = stubPool(iotDb());
  r = await call('/api/iot-assets', iotAssetsRouter, 'POST', '/bulk-import', { assets: [{ name: 'a', ipAddress: '10.9.0.1', vlanId: VLAN_ID }, { name: 'b', ipAddress: '10.9.0.2' }] });
  assert.equal(r.status, 200);
  assert.equal(r.body.imported, 1);
  assert.equal(r.body.failures[0].name, 'a');
  assert.match(r.body.failures[0].error, /no subnet/);
});

test('5: enabling / disabling an asset used by approved rules, and dropping enforced protection, are admin-only', async () => {
  stubPool(iotDb({ vlanRefs: 0, assetRefs: 1, current: { vlan_id: null, enabled: false } }));
  let r = await call('/api/iot-assets', iotAssetsRouter, 'PUT', `/${ASSET_ID}`, { enabled: true });
  assert.equal(r.status, 403, JSON.stringify(r.body));
  assert.equal(r.body.error, 'iot_address_in_approved_policy');

  stubPool(iotDb({ vlanRefs: 0, gateways: ['gw1'] }));
  r = await call('/api/iot-assets', iotAssetsRouter, 'PUT', `/${ASSET_ID}`, { enabled: false });
  assert.equal(r.status, 403);
  assert.equal(r.body.error, 'iot_protection_in_effect');
  assert.deepEqual(r.body.gateways, ['gw1']);

  stubPool(iotDb({ vlanRefs: 0, gateways: ['gw1'] }));
  r = await call('/api/iot-assets', iotAssetsRouter, 'DELETE', `/${ASSET_ID}/gateways/${HOST_ID}`);
  assert.equal(r.status, 403);
  stubPool(iotDb({ vlanRefs: 0, gateways: ['gw1'] }));
  r = await call('/api/iot-assets', iotAssetsRouter, 'DELETE', `/${ASSET_ID}`);
  assert.equal(r.status, 403);

  stubPool(iotDb({ vlanRefs: 0, gateways: [] }));
  r = await call('/api/iot-assets', iotAssetsRouter, 'DELETE', `/${ASSET_ID}/gateways/${HOST_ID}`);
  assert.equal(r.status, 200, 'a gateway that enforces nothing yet can be removed');
  stubPool(iotDb({ vlanRefs: 0, gateways: ['gw1'] }));
  r = await call('/api/iot-assets', iotAssetsRouter, 'DELETE', `/${ASSET_ID}/gateways/${HOST_ID}`, undefined, 'admin');
  assert.equal(r.status, 200, 'admins may');
});

// --- 3: tag rule regex budget fails closed -----------------------------------------------------------------------------

test('3: a matcher records an incomplete evaluation only for time / load reasons', () => {
  const m = new tagEngine.RegexMatcher(0);
  m.prime('^db-', ['db-1']);
  assert.equal(m.incomplete, true, 'budget used up');
  assert.equal(m.test('^db-', 'db-1'), false, 'unevaluated pattern matches nothing...');

  const ok = new tagEngine.RegexMatcher();
  ok.prime('(', ['x']);
  assert.equal(ok.incomplete, false, 'an invalid pattern matches nothing on every run: not incomplete');
  ok.prime('(a+)+$', ['aaaa']);
  assert.equal(ok.incomplete, false, 'nor does one refused by the static check');
});

const regexRule = { id: RULE_ID, tag_id: SCOPED_TAG, name: 'db-ssh', enabled: true, criteria: { logic: 'AND', conditions: [{ field: 'hostname', operator: 'matches', value: '^db-' }] } };
function regexRuleDb() {
  return (sql) => {
    if (/FROM tag_rules ORDER BY priority/.test(sql)) return { rows: [regexRule] };
    if (/SELECT id, name FROM tags ORDER BY id/.test(sql)) return { rows: [{ id: SCOPED_TAG, name: 'ssh-db' }, { id: OTHER_TAG, name: 'web' }] };
    if (/AS tag_ids/.test(sql)) return { rows: [{ id: HOST_ID, hostname: 'db-evil', mgmt_ip: '10.0.0.5', vlan_id: null, vlan_tag: null, os_family: null, environment: null, firewall_backend: 'auto', tag_ids: [], tag_names: [], tags: [] }] };
    if (/SELECT DISTINCT scope_id::text AS id FROM ssh_credentials/.test(sql)) return { rows: [{ id: SCOPED_TAG }] };
  };
}

test('3: the credential-scope guard takes its lock first and refuses when the evaluation is incomplete', async () => {
  const calls = stubPool(regexRuleDb());
  const client = await pool.connect();
  const check = await tagEngine.ruleTagScopeGuard(client, { hostIds: [HOST_ID] }, { matcher: new tagEngine.RegexMatcher(0) });
  assert.match(calls[0].sql, /pg_advisory_xact_lock\(hashtext\('segmentra_tag_rule_scope_guard'\)\)/, 'lock before the first evaluation');
  const blocked = await check();
  assert.equal(blocked?.error, 'tag_rule_evaluation_incomplete', 'fails closed instead of "nothing changes"');

  // With budget, the same state is a real (pre-existing) pending change: not the caller's doing, not blocked.
  stubPool(regexRuleDb());
  const c2 = await pool.connect();
  const check2 = await tagEngine.ruleTagScopeGuard(c2, { hostIds: [HOST_ID] });
  assert.equal(await check2(), null);
});

test('3: a reconciliation whose evaluation is incomplete changes nothing', async () => {
  const realPrime = tagEngine.RegexMatcher.prototype.prime;
  // Simulate the budget running out inside the reconciliation's own matcher.
  tagEngine.RegexMatcher.prototype.prime = function (pattern) { this.incomplete = true; this.poisoned?.add?.(pattern); };
  try {
    const calls = stubPool((sql, params) => {
      if (/FROM tag_rules ORDER BY priority/.test(sql)) return { rows: [regexRule] };
      if (/SELECT id, name FROM tags ORDER BY id/.test(sql)) return { rows: [{ id: SCOPED_TAG, name: 'ssh-db' }] };
      if (/AS tag_ids/.test(sql)) return { rows: [{ id: HOST_ID, hostname: 'db-1', mgmt_ip: '10.0.0.5', vlan_id: null, vlan_tag: null, os_family: null, environment: null, firewall_backend: 'auto', tag_ids: [SCOPED_TAG], tag_names: ['ssh-db'], tags: [{ id: SCOPED_TAG, name: 'ssh-db', source: 'rule', ruleId: RULE_ID }] }] };
      if (/SELECT id, enabled FROM tag_rules WHERE id/.test(sql)) return { rows: [{ id: params[0], enabled: true }] };
      return undefined;
    });
    const result = await tagEngine.evaluateAllRules();
    assert.equal(result.incomplete, true);
    assert.ok(!calls.some((c) => /DELETE FROM host_tags|INSERT INTO host_tags|INSERT INTO tag_rule_results/.test(c.sql)), 'rule-assigned tags kept');
    assert.ok(calls.some((c) => c.sql === 'ROLLBACK'));
  } finally {
    tagEngine.RegexMatcher.prototype.prime = realPrime;
  }
});

test('3: CSV imports are capped', async () => {
  stubPool(() => undefined);
  const csv = ['hostname', ...Array.from({ length: 5001 }, (_, i) => `h${i}`)].join('\n');
  const r = await call('/api', hostsRouter, 'POST', '/bulk/import', { csvData: csv });
  assert.equal(r.status, 400);
  assert.equal(r.body.error, 'csv_too_long');
});

// --- 8: deleting a tag --------------------------------------------------------------------------------------------------

function tagDeleteDb({ assigningRules = [], carriers = [] } = {}) {
  return (sql, params) => {
    if (/SELECT is_system, name FROM tags WHERE id=\$1/.test(sql)) return { rows: [{ is_system: false, name: 'web' }] };
    if (/FROM policy_rules pr JOIN policy_versions/.test(sql)) return { rows: [{ policy_rules: 0, template_rules: 0 }] };
    if (/FROM ssh_credentials WHERE scope_type = 'TAG'/.test(sql)) return { rows: [] };
    if (/SELECT name FROM tag_rules WHERE tag_id = \$1/.test(sql)) return { rows: assigningRules.map((name) => ({ name })) };
    if (/SELECT host_id FROM host_tags WHERE tag_id = \$1/.test(sql)) return { rows: carriers.map((host_id) => ({ host_id })) };
    if (/DELETE FROM tags WHERE id=\$1/.test(sql)) return { rowCount: 1 };
    return regexRuleDb()(sql, params);
  };
}

test('8: deleting a tag that tag rules assign is refused; an operator delete runs the credential-scope guard', async () => {
  let calls = stubPool(tagDeleteDb({ assigningRules: ['web-by-name'] }));
  let r = await call('/api/tags', tagsRouter, 'DELETE', `/${OTHER_TAG}`);
  assert.equal(r.status, 409);
  assert.equal(r.body.error, 'tag_in_use_by_tag_rule');
  assert.ok(!calls.some((c) => /DELETE FROM tags/.test(c.sql)));

  calls = stubPool(tagDeleteDb({ carriers: [HOST_ID] }));
  r = await call('/api/tags', tagsRouter, 'DELETE', `/${OTHER_TAG.toUpperCase()}`);
  assert.equal(r.status, 200, JSON.stringify(r.body));
  const order = calls.filter((c) => c.via === 'client').map((c) => c.sql);
  assert.ok(order.findIndex((s) => /pg_advisory_xact_lock/.test(s)) < order.findIndex((s) => /DELETE FROM tags/.test(s)));
  assert.ok(order.some((s) => /FROM tag_rules ORDER BY priority/.test(s)), 'guard evaluated');
  assert.equal(calls.find((c) => /DELETE FROM tags/.test(c.sql)).params[0], OTHER_TAG, 'id used lower case');
  assert.ok(order.includes('COMMIT'));
  await settle();
});

// --- discovery ----------------------------------------------------------------------------------------------------------

test('a disabled discovery profile cannot be run by an operator', async () => {
  const calls = stubPool((sql) => {
    if (/SELECT id, name, enabled FROM discovery_profiles WHERE id = \$1/.test(sql)) return { rows: [{ id: PROFILE_ID, name: 'dmz', enabled: false }] };
  });
  const r = await call('/api/discovery', discoveryRouter, 'POST', `/profiles/${PROFILE_ID}/run`);
  assert.equal(r.status, 409, JSON.stringify(r.body));
  assert.equal(r.body.error, 'discovery_profile_disabled');
  assert.ok(!calls.some((c) => /discovery_runs/.test(c.sql)));
});
