// Review 2026-12, policy authoring and approval: what the approver is shown and bound to (base set, add-on switch,
// scope), who may approve after a policy set or project template change, the high-risk check over base and add-on
// versions and over split port ranges, add-on rule numbering, add-on renames, template rule and line validation.
// Pure helpers and route handlers against a stubbed pg pool; no database or running API.
// Run after `npm run build`: node --test --test-reporter=tap tests/review-2026-12-policy.test.mjs
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { test } from 'node:test';
import { pathToFileURL } from 'node:url';

process.env.DATABASE_URL ||= 'postgres://segmentra:unused@127.0.0.1:1/unused';
process.env.JWT_SECRET ||= 'review-2026-12-policy-test-secret-0123456789';
process.env.SEGMENTRA_KEK_B64 ||= Buffer.alloc(32, 7).toString('base64');

// REVIEW_API_DIST=<dir> points the test at another compiled apps/api dist.
const DIST = process.env.REVIEW_API_DIST ? pathToFileURL(process.env.REVIEW_API_DIST.replace(/\/?$/, '/')) : new URL('../apps/api/dist/', import.meta.url);
const load = (p) => import(new URL(p, DIST).href);
const { pool } = await load('db/pool.js');
const { signJwt } = await load('services/jwt.js');
const editors = await load('lib/policy-editors.js');
const risk = await load('services/high-risk.js');
const addons = await load('services/policy-addons.js');
const bp = await load('services/project-blueprints.js');
const { policiesRouter } = await load('routes/policies/index.js');
const { compileHostPolicy } = await import(new URL('../packages/compiler/dist/index.js', import.meta.url).href);
const express = (await import('express')).default;
const src = (p) => fs.readFileSync(new URL(`../apps/api/src/${p}`, import.meta.url), 'utf8');

test.after(async () => { await pool.end().catch(() => {}); });

const USER_ID = '11111111-1111-4111-8111-111111111111';
const OTHER_ID = '22222222-2222-4222-8222-222222222222';
const VERSION_ID = '33333333-3333-4333-8333-333333333333';
const SET_ID = '44444444-4444-4444-8444-444444444444';
const BASE_SET_ID = '55555555-5555-4555-8555-555555555555';
const TAG_A = '66666666-6666-4666-8666-66666666aaaa';
const TAG_B = '66666666-6666-4666-8666-66666666bbbb';
const TEMPLATE_ID = '99999999-9999-4999-8999-999999999999';

let currentRoles = ['operator'];
const token = () => signJwt({ sub: 'u', roles: currentRoles, uid: USER_ID, tv: 0 });

/** A recording query stub: handler(sql, params) -> { rows } | undefined (= no rows). */
function stubDb(handler = () => undefined) {
  const calls = [];
  return {
    calls,
    query: async (sql, params = []) => {
      const text = typeof sql === 'string' ? sql : sql.text;
      if (/FROM users u\s+LEFT JOIN user_roles/.test(text)) {
        return { rows: [{ id: USER_ID, username: 'u', is_active: true, token_version: 0, roles: currentRoles }], rowCount: 1 };
      }
      calls.push({ sql: text, params });
      const r = (await handler(text, params)) ?? {};
      return { rows: r.rows ?? [], rowCount: r.rowCount ?? (r.rows ?? []).length };
    }
  };
}
function stubPool(handler) {
  const db = stubDb(handler);
  pool.query = db.query;
  pool.connect = async () => ({ query: db.query, release() {} });
  return db.calls;
}

async function call(method, path, body) {
  const app = express();
  app.use(express.json());
  app.use('/api', policiesRouter);
  // eslint-disable-next-line no-unused-vars
  app.use((err, _req, res, _next) => res.status(500).json({ error: String(err?.message ?? err), code: err?.code }));
  const server = await new Promise((resolve) => { const s = app.listen(0, '127.0.0.1', () => resolve(s)); });
  try {
    const res = await fetch(`http://127.0.0.1:${server.address().port}/api${path}`, {
      method,
      headers: { authorization: `Bearer ${token()}`, 'content-type': 'application/json' },
      body: body === undefined ? undefined : JSON.stringify(body)
    });
    return { status: res.status, body: await res.json().catch(() => null) };
  } finally {
    await new Promise((r) => server.close(r));
  }
}

// --- 04-1: the base set and add-on switch are shown, and whoever changes them cannot approve ----------------------

test('04-1: recordPolicySetChangeEditor makes the user an editor of the set\'s open versions only', async () => {
  const db = stubDb((sql) => (/INSERT INTO policy_version_editors/.test(sql) ? { rows: [{ policy_version_id: VERSION_ID }] } : undefined));
  assert.deepEqual(await editors.recordPolicySetChangeEditor(db, SET_ID, USER_ID), [VERSION_ID]);
  assert.deepEqual(db.calls[0].params, [SET_ID, USER_ID, ['DRAFT', 'REJECTED', 'PENDING_APPROVAL']]);
  assert.match(db.calls[0].sql, /pv\.policy_set_id = \$1 AND pv\.status = ANY\(\$3::text\[\]\)/);
  assert.match(db.calls[0].sql, /ON CONFLICT DO NOTHING/);
  const none = stubDb();
  assert.deepEqual(await editors.recordPolicySetChangeEditor(none, SET_ID, null), []);
  assert.equal(none.calls.length, 0, 'no user (system): nothing recorded');
});

/** PUT /policy-sets/:id against a stored set; returns the recorded calls. */
function policySetWorld(current, { approved = false } = {}) {
  return stubPool((sql, params) => {
    if (/SELECT \* FROM policy_sets WHERE id=\$1 FOR UPDATE/.test(sql)) return { rows: [current] };
    if (/SELECT id, name, base_policy_set_id, is_addon FROM policy_sets WHERE id = \$1/.test(sql)) return { rows: [{ id: params[0], name: 'Baseline', base_policy_set_id: null, is_addon: false }] };
    if (/SELECT is_addon FROM policy_sets WHERE id = \$1/.test(sql)) return { rows: [{ is_addon: current.is_addon === true }] };
    if (/FROM policy_versions WHERE policy_set_id = \$1 AND status IN \('APPROVED', 'DEPLOYED'\)/.test(sql)) return { rows: approved ? [{ '?column?': 1 }] : [] };
    if (/UPDATE policy_sets/.test(sql)) {
      return { rows: [{ ...current, name: params[1] ?? current.name, scope_type: params[3], scope_tag_id: params[4], scope_vlan_id: params[5], base_policy_set_id: params[6], is_addon: params[7] }] };
    }
    if (/INSERT INTO policy_version_editors/.test(sql)) return { rows: [{ policy_version_id: VERSION_ID }] };
    if (/SELECT id FROM tags WHERE id/.test(sql) || /FROM tags/.test(sql)) return { rows: [{ id: params[0] }] };
  });
}
const SET = { id: SET_ID, name: 'Web', description: null, scope_type: 'TAG', scope_tag_id: TAG_A, scope_vlan_id: null, base_policy_set_id: null, is_addon: false };
const editorInsert = (calls) => calls.find((c) => /INSERT INTO policy_version_editors/.test(c.sql));
const auditMeta = (calls) => calls.find((c) => /INSERT INTO audit_events/.test(c.sql))?.params[5];

test('04-1: PUT /policy-sets/:id records the actor as editor when the base, the add-on switch or the scope changes', async () => {
  currentRoles = ['operator'];
  let calls = policySetWorld(SET);
  let r = await call('PUT', `/policy-sets/${SET_ID}`, { basePolicySetId: BASE_SET_ID });
  assert.equal(r.status, 200, JSON.stringify(r.body));
  assert.deepEqual(editorInsert(calls)?.params.slice(0, 2), [SET_ID, USER_ID], 'base change');
  assert.deepEqual(auditMeta(calls).recordedAsEditorOfVersions, [VERSION_ID]);
  // ... inside the transaction, before the commit
  assert.ok(calls.findIndex((c) => /INSERT INTO policy_version_editors/.test(c.sql)) < calls.findIndex((c) => /^COMMIT/.test(c.sql)));

  calls = policySetWorld(SET);
  r = await call('PUT', `/policy-sets/${SET_ID}`, { isAddon: true });
  assert.equal(r.status, 200, JSON.stringify(r.body));
  assert.ok(editorInsert(calls), 'add-on switch');

  calls = policySetWorld(SET);
  r = await call('PUT', `/policy-sets/${SET_ID}`, { scopeType: 'TAG', scopeTagId: TAG_B });
  assert.equal(r.status, 200, JSON.stringify(r.body));
  assert.ok(editorInsert(calls), 'scope change');

  // A rename, a description, or the same values sent again change nothing an approval covers.
  for (const body of [{ name: 'Web 2' }, { description: 'x' }, { scopeType: 'TAG', scopeTagId: TAG_A, basePolicySetId: null, isAddon: false }]) {
    calls = policySetWorld(SET);
    r = await call('PUT', `/policy-sets/${SET_ID}`, body);
    assert.equal(r.status, 200, JSON.stringify(r.body));
    assert.equal(editorInsert(calls), undefined, JSON.stringify(body));
  }
});

test('04-1: the approval queue and the version GET return the base set, its usable version and the add-on switch', async () => {
  currentRoles = ['approver'];
  const row = {
    id: VERSION_ID, status: 'PENDING_APPROVAL', policy_set_id: SET_ID, policy_set_is_addon: false, base_policy_set_id: BASE_SET_ID,
    base_policy_set_name: 'Baseline', base_version_id: 'bv', base_version_number: 4, base_rule_count: 7, interface_scope_type: 'ALL_INTERFACES'
  };
  for (const path of ['/policy-versions/pending-approval', `/policy-versions/${VERSION_ID}`]) {
    const calls = stubPool((sql) => {
      if (/FROM policy_versions pv\s+JOIN policy_sets ps ON ps\.id = pv\.policy_set_id\s+LEFT JOIN LATERAL/.test(sql)) return { rows: [{ ...row }] };
      if (/SELECT interface_scope_type, interface_scope_roles, interface_scope_names FROM policy_versions/.test(sql)) return { rows: [{ interface_scope_type: 'ALL_INTERFACES' }] };
      if (/SELECT ps\.base_policy_set_id, ps\.is_addon/.test(sql)) return { rows: [{ base_policy_set_id: BASE_SET_ID, is_addon: false }] };
      if (/SELECT ps\.scope_type, ps\.scope_tag_id/.test(sql)) return { rows: [{ scope_type: 'TAG', scope_tag_id: TAG_A, scope_vlan_id: null, host_ids: [] }] };
    });
    const r = await call('GET', path);
    assert.equal(r.status, 200, JSON.stringify(r.body));
    const v = r.body.version ?? r.body.versions[0];
    assert.equal(v.base_policy_set_name, 'Baseline');
    assert.equal(v.base_version_number, 4);
    assert.equal(v.base_rule_count, 7);
    assert.match(v.review_token, /^[0-9a-f]{64}$/);
    const q = calls.find((c) => /LEFT JOIN LATERAL/.test(c.sql)).sql;
    for (const col of ['ps.is_addon AS policy_set_is_addon', 'ps.base_policy_set_id', 'AS base_policy_set_name', 'bv.id AS base_version_id', 'AS base_rule_count']) assert.ok(q.includes(col), `${path}: ${col}`);
    assert.match(q, /x\.policy_set_id = ps\.base_policy_set_id AND x\.status IN \('APPROVED', 'DEPLOYED'\)\s+ORDER BY x\.version_number DESC LIMIT 1/, 'the base version a deployment would use');
  }
});

// --- 04-4b: approval bound to what was shown ----------------------------------------------------------------------

/** A database for versionReviewToken / versionContentHash: one version of a set with this scope, base and switch. */
const tokenDb = (o = {}) => stubDb((sql) => {
  if (/SELECT interface_scope_type, interface_scope_roles, interface_scope_names FROM policy_versions/.test(sql)) return { rows: [{ interface_scope_type: 'ALL_INTERFACES' }] };
  if (/SELECT ps\.base_policy_set_id, ps\.is_addon/.test(sql)) return { rows: [{ base_policy_set_id: o.base ?? null, is_addon: o.addon === true }] };
  if (/FROM policy_rules WHERE policy_version_id = \$1/.test(sql)) return { rows: o.rules ?? [{ order_index: 1, direction: 'IN', action: 'ALLOW', protocol: 'tcp', ports: '443', source_type: 'CIDR', source_value: '10.0.0.0/24' }] };
  if (/SELECT ps\.scope_type, ps\.scope_tag_id/.test(sql)) {
    return { rows: [{ scope_type: o.scopeType ?? 'TAG', scope_tag_id: o.tag === undefined ? TAG_A : o.tag, scope_vlan_id: o.vlan ?? null, host_ids: o.hosts ?? [] }] };
  }
});

test('04-4b: the review token changes with the rules, the base, the add-on switch and the scope, and with nothing else', async () => {
  const t = (o) => editors.versionReviewToken(tokenDb(o), VERSION_ID);
  const base = await t();
  assert.match(base, /^[0-9a-f]{64}$/);
  assert.equal(await t(), base, 'stable');
  assert.equal(await t({ tag: TAG_A.toUpperCase() }), base, 'id case does not matter');
  assert.notEqual(await t({ tag: TAG_B }), base, 'another tag');
  assert.notEqual(await t({ scopeType: 'VLAN', tag: null, vlan: TAG_B }), base, 'another scope type');
  assert.notEqual(await t({ base: BASE_SET_ID }), base, 'a base set');
  assert.notEqual(await t({ addon: true }), base, 'the add-on switch');
  assert.notEqual(await t({ rules: [] }), base, 'the rules');
  const list = await t({ scopeType: 'HOST_LIST', tag: null, hosts: ['h2', 'h1'] });
  assert.equal(await t({ scopeType: 'HOST_LIST', tag: null, hosts: ['h1', 'h2'] }), list, 'host order does not matter');
  assert.notEqual(await t({ scopeType: 'HOST_LIST', tag: null, hosts: ['h1', 'h2', 'h3'] }), list, 'a host added to the list');
  // It is not the stored approval hash.
  assert.notEqual(base, await editors.versionContentHash(tokenDb(), VERSION_ID));
  assert.equal(await editors.versionReviewToken(stubDb(), VERSION_ID), null, 'unknown version');
});

test('04-4b: approve with a stale expectedReviewToken is 409 version_changed; a matching one, or none, approves', async () => {
  currentRoles = ['approver'];
  const submittedAt = new Date('2026-12-21T10:00:00.000Z');
  let scopeTag = TAG_A;
  let updated = 0;
  const world = () => {
    const t = tokenDb();
    return stubPool(async (sql, params) => {
      if (/FROM policy_versions pv WHERE id=\$1 FOR UPDATE/.test(sql)) {
        return { rows: [{ id: VERSION_ID, status: 'PENDING_APPROVAL', created_by: OTHER_ID, submitted_by: OTHER_ID, is_editor: false, submitted_at: submittedAt }] };
      }
      if (/SELECT ps\.scope_type, ps\.scope_tag_id/.test(sql)) return { rows: [{ scope_type: 'TAG', scope_tag_id: scopeTag, scope_vlan_id: null, host_ids: [] }] };
      if (/UPDATE policy_versions pv\s+SET status='APPROVED'/.test(sql)) {
        updated++;
        return { rows: [{ id: VERSION_ID, status: 'APPROVED', approved_rules_hash: params[2], submitted_at: submittedAt, policy_set_id: SET_ID, version_number: 1 }] };
      }
      return t.query(sql, params);
    });
  };
  const shown = await editors.versionReviewToken(tokenDb(), VERSION_ID);

  // The operator moves the set to another tag after the approver opened the queue.
  scopeTag = TAG_B;
  let calls = world();
  let r = await call('POST', `/policy-versions/${VERSION_ID}/approve`, { expectedSubmittedAt: submittedAt.toISOString(), expectedReviewToken: shown });
  assert.equal(r.status, 409, JSON.stringify(r.body));
  assert.equal(r.body.error, 'version_changed');
  assert.equal(updated, 0);
  // The policy set is locked before the version (the order every writer uses), so it cannot change under the check.
  const setLock = calls.findIndex((c) => /FOR SHARE OF ps/.test(c.sql));
  const versionLock = calls.findIndex((c) => /FROM policy_versions pv WHERE id=\$1 FOR UPDATE/.test(c.sql));
  assert.ok(setLock >= 0 && setLock < versionLock);

  scopeTag = TAG_A;
  world();
  r = await call('POST', `/policy-versions/${VERSION_ID}/approve`, { expectedReviewToken: shown });
  assert.equal(r.status, 200, JSON.stringify(r.body));
  assert.equal(updated, 1);
  assert.notEqual(r.body.version.approved_rules_hash, shown, 'the token is never stored as the approval hash');

  // Optional: API clients that send nothing, or only expectedSubmittedAt, are unaffected.
  scopeTag = TAG_B;
  world();
  r = await call('POST', `/policy-versions/${VERSION_ID}/approve`, {});
  assert.equal(r.status, 200, JSON.stringify(r.body));
  r = await call('POST', `/policy-versions/${VERSION_ID}/approve`, { expectedReviewToken: 'not-a-token' });
  assert.equal(r.status, 400);
});

// --- 04-2: high-risk over the base and add-on versions of a deployment ---------------------------------------------

const SAFE = { action: 'ALLOW', protocol: 'tcp', ports: '443', source_type: 'CIDR', source_value: '10.1.2.0/24', direction: 'IN', destination_type: null, destination_value: null };
const OPEN_SSH = { ...SAFE, ports: '22', source_value: '0.0.0.0/0' };
/** Versions by id -> their rules; every version has a role scope so the target count alone decides nothing. */
const layerDb = (rulesByVersion) => stubDb((sql, params) => {
  if (/SELECT interface_scope_type\s+FROM policy_versions/.test(sql)) return { rows: [{ interface_scope_type: 'INTERFACE_ROLE' }] };
  if (/FROM policy_rules\s+WHERE policy_version_id = \$1/.test(sql)) return { rows: rulesByVersion[params[0]] ?? [] };
  if (/SELECT ps\.name, pv\.version_number/.test(sql)) return { rows: [{ name: `set-${params[0]}`, version_number: 3 }] };
});

test('04-2: a deployment is high-risk when its own, its base or one of its add-on versions is', async () => {
  const judge = (rules, extra = {}) => risk.isDeploymentHighRisk({
    policyVersionId: 'main', basePolicyVersionId: 'base', addonPolicyVersionIds: ['addon1', 'addon2'], targetCount: 2, extraSensitivePorts: [], db: layerDb(rules), ...extra
  });
  assert.deepEqual(await judge({ main: [SAFE], base: [SAFE], addon1: [SAFE], addon2: [SAFE] }), { highRisk: false, main: false, reasons: [] });

  const viaAddon = await judge({ main: [SAFE], base: [SAFE], addon1: [SAFE], addon2: [OPEN_SSH] });
  assert.equal(viaAddon.highRisk, true);
  assert.equal(viaAddon.main, false, 'the deployed version itself is not flagged');
  assert.deepEqual(viaAddon.reasons, ['High-risk rules or target count in add-on policy "set-addon2" v3']);

  const viaBase = await judge({ main: [SAFE], base: [OPEN_SSH] });
  assert.deepEqual(viaBase, { highRisk: true, main: false, reasons: ['High-risk rules or target count in base policy "set-base" v3'] });

  const own = await judge({ main: [OPEN_SSH], base: [OPEN_SSH] });
  assert.equal(own.main, true);
  assert.deepEqual(own.reasons, ['High-risk policy version or target count', 'High-risk rules or target count in base policy "set-base" v3']);

  // The targets' own SSH port counts for every layer.
  const custom = { ...SAFE, ports: '2222', source_value: '0.0.0.0/0' };
  assert.equal((await judge({ main: [SAFE], addon1: [custom] })).highRisk, false);
  assert.equal((await judge({ main: [SAFE], addon1: [custom] }, { extraSensitivePorts: [2222] })).highRisk, true);

  // No layers recorded: exactly the single-version answer.
  assert.deepEqual(await risk.isDeploymentHighRisk({ policyVersionId: 'main', db: layerDb({ main: [OPEN_SSH] }) }), { highRisk: true, main: true, reasons: ['High-risk policy version or target count'] });
});

test('04-2: createDeploymentRecord judges all layers and flags only the deployed version', () => {
  const d = src('routes/deployments.ts');
  const call = d.slice(d.indexOf('await isDeploymentHighRisk({'), d.indexOf('await isDeploymentHighRisk({') + 400);
  for (const arg of ['policyVersionId: b.policyVersionId', 'basePolicyVersionId', 'addonPolicyVersionIds', 'targetCount: targetIds.length', 'extraSensitivePorts: await hostSshPorts(targetIds)']) assert.ok(call.includes(arg), arg);
  assert.match(d, /if \(risk\.main\) \{\s+await pool\.query\(\s+`UPDATE policy_versions SET is_high_risk=true WHERE id=\$1`,\s+\[b\.policyVersionId\]/);
  assert.match(d, /approvalReasons\.push\(\.\.\.risk\.reasons\);/);
});

// --- 04-7: a wide port range split over several rules ------------------------------------------------------------

test('04-7: rules from one very broad source that together open a wide port range are high-risk', async () => {
  const any = (ports, o = {}) => ({ ...SAFE, source_value: '0.0.0.0/0', ports, ...o });
  const split = risk.splitWidePortRules;
  // 23-65535 without the sensitive ports and without any single rule above 10000 ports
  const pieces = ['23-1432', '1434-3305', '3307-3388', '3390-5431', '5433-15000', '15001-25000', '25001-35000', '35001-45000', '45001-55000', '55001-65000'];
  assert.ok(pieces.every((p) => !risk.isWidePortRange(p) && !risk.explicitPortsIncludeSensitive(p)), 'no piece is high-risk by itself');
  assert.equal(split(pieces.map((p) => any(p))), true);
  assert.equal(await risk.isPolicyVersionHighRisk({ policyVersionId: 'v', extraSensitivePorts: [], db: layerDb({ v: pieces.map((p) => any(p)) }) }), true);
  // the same source written differently is the same source
  assert.equal(split([any('1000-7000'), any('7001-13000', { source_value: '0.0.0.0/000' })]), true);
  assert.equal(split([any('1000-7000', { source_value: 'any' }), any('7001-13000', { source_value: '*' })]), true);
  assert.equal(split([any('1000-7000', { direction: 'BOTH' }), any('7001-13000', { direction: 'OUT' })]), true, 'BOTH counts for OUT');

  // Not high-risk today and still not:
  assert.equal(split([any('80'), any('443'), any('8000-9000')]), false, 'a few ports');
  assert.equal(split([any('1000-7000'), any('1000-7000')]), false, 'overlaps count once');
  assert.equal(split([any('1000-7000'), any('7001-13000', { protocol: 'udp' })]), false, 'different protocols');
  assert.equal(split([any('1000-7000'), any('7001-13000', { direction: 'OUT' })]), false, 'different directions');
  assert.equal(split([any('1000-7000'), any('7001-13000', { action: 'DENY' })]), false, 'DENY opens nothing');
  assert.equal(split([any('1000-7000'), any('7001-13000', { source_value: '10.0.0.0/8' })]), false, 'different sources');
  assert.equal(split([any('1000-7000', { source_value: '10.1.0.0/16' }), any('7001-13000', { source_value: '10.1.0.0/16' })]), false, 'not a very broad source');
  assert.equal(split([any('1000-7000', { source_type: 'TAG', source_value: TAG_A }), any('7001-13000', { source_type: 'TAG', source_value: TAG_A })]), false, 'TAG sources');
  assert.equal(split([any('1-65535')]), false, 'one rule is the per-rule check\'s business');
  assert.equal(await risk.isPolicyVersionHighRisk({ policyVersionId: 'v', extraSensitivePorts: [], db: layerDb({ v: [any('80'), any('443'), any('8000-9000')] }) }), false);
});

// --- 04-6 / 06-3: add-on rules after own rules, whatever their order numbers ---------------------------------------

const addonRule = (id, v, i, ports) => ({
  id, policy_version_id: v, order_index: i, direction: 'IN', action: 'ALLOW', protocol: 'tcp', ports, source_type: 'CIDR', source_value: '0.0.0.0/0',
  log_mode: 'NONE', comment: `addon ${id}`, use_policy_interface_scope: true, interface_scope_type: null, destination_type: null, destination_value: null
});
const addonWorld = () => stubDb((sql, p) => {
  if (/SELECT ps\.is_addon FROM policy_versions pv JOIN policy_sets ps/.test(sql)) return { rows: [{ is_addon: false }] };
  if (/SELECT DISTINCT ON \(ps\.id\)/.test(sql)) return { rows: [{ version_id: 'm1', version_number: 1, policy_set_id: 'set-mon', name: 'Monitoring' }] };
  if (/CROSS JOIN hosts h/.test(sql)) return { rows: p[1].filter((h) => h !== 'h3').map((h) => ({ version_id: 'm1', host_id: h, hostname: h, policy_set_name: 'Monitoring', member_at_approval: true, scope_changed: false })) };
  if (/SELECT id, interface_scope_type/.test(sql)) return { rows: [{ id: 'm1', interface_scope_type: 'ALL_INTERFACES' }] };
  if (/FROM policy_rules WHERE policy_version_id = ANY/.test(sql)) return { rows: [addonRule('a1', 'm1', 10, '23'), addonRule('a2', 'm1', 20, '9100')] };
});

test('04-6: add-on rows are numbered after the highest own order index, and from 1,000,000 as before otherwise', async () => {
  const d = addonWorld();
  const ctx = await addons.loadAddonContext(d, 'main', ['h1', 'h3'], 'current');
  const idx = (own) => addons.addonRowsForHost(ctx, 'h1', own).map((r) => r.order_index);
  assert.deepEqual(idx(undefined), [1_000_000, 1_000_001], 'no own rows given');
  assert.deepEqual(idx([]), [1_000_000, 1_000_001]);
  assert.deepEqual(idx([{ order_index: -2 }, { order_index: 10 }, { order_index: 999_999 }]), [1_000_000, 1_000_001], 'the usual policy: unchanged numbering, unchanged hash');
  assert.deepEqual(idx([{ order_index: 1_000_000 }]), [1_000_001, 1_000_002]);
  assert.deepEqual(idx([{ order_index: 10 }, { order_index: 9_000_000 }]), [9_000_001, 9_000_002]);
  assert.deepEqual(addons.addonRowsForHost(ctx, 'h3', [{ order_index: 9_000_000 }]), [], 'no add-on applies');

  const own = [{ id: 'o1', order_index: 9_000_000, source_type: 'CIDR', direction: 'IN' }];
  const layered = await addons.withAddons(d, ctx, 'h1', own, {});
  assert.deepEqual(layered.rows.map((r) => [r.id, r.order_index]), [['o1', 9_000_000], ['a1', 9_000_001], ['a2', 9_000_002]]);
});

test('04-6: every caller passes the rows it compiles with', () => {
  assert.match(src('services/policy-addons.ts'), /const addonRows = addonRowsForHost\(ctx, hostId, rows\);/);
  assert.match(src('routes/policy-testing.ts'), /addonRowsForHost\(await loadAddonContext\([^;]+\), String\(host\.id\), layeredRules\)/);
  assert.match(src('services/policy-test-analyzer.ts'), /addonRowsForHost\(await loadAddonContext\([^;]+\), String\(session\.host_id\), rules\)/);
  const t = src('routes/troubleshoot.ts');
  assert.match(t, /addonRowsForHost\(ctx, hostId, rulesByVersion\.get\(String\(dep\.policy_version_id\)\) \?\? \[\]\)/);
  assert.match(t, /addonRowsForHost\(await loadAddonContext\([^;]+\), hostId, layered\)/);
  for (const f of ['services/policy-addons.ts', 'routes/policy-testing.ts', 'services/policy-test-analyzer.ts', 'routes/troubleshoot.ts']) {
    assert.doesNotMatch(src(f), /addonRowsForHost\([^;\n]*hostId\)\)?;|addonRowsForHost\(ctx, hostId\)/, `${f}: a call without the own rows`);
  }
});

test('04-6: an own DENY numbered above 1,000,000 still comes before the add-on ALLOW in the compiled ruleset', async () => {
  const ctx = await addons.loadAddonContext(addonWorld(), 'main', ['h1'], 'current');
  const own = [{ id: 'o1', order_index: 1_000_005, action: 'DENY', ports: '23', comment: 'own deny telnet' }];
  const rows = [...own, ...addons.addonRowsForHost(ctx, 'h1', own)];
  const rules = rows.map((r) => ({
    id: r.id, orderIndex: r.order_index, direction: 'IN', action: r.action, protocol: 'tcp', ports: r.ports, sourceType: 'CIDR',
    sourceValue: '0.0.0.0/0', logMode: 'NONE', comment: r.comment, usePolicyInterfaceScope: true, remote: { kind: 'CIDR' },
  }));
  for (const backend of ['nftables', 'iptables']) {
    const text = compileHostPolicy({
      host: { id: 'h1', hostname: 'h1', mgmtIp: '10.0.0.1', firewallBackend: backend, sshPort: 22, interfaces: [{ name: 'eth0', role: 'mgmt', enabled: true }] },
      policyInterfaceScope: { type: 'ALL_INTERFACES' }, rules, sets: {}, baseline: { mgmtSshCidrs: [] },
    }).text;
    const ownAt = text.indexOf('own deny telnet');
    const addonAt = text.indexOf('addon a1');
    assert.ok(ownAt > 0 && addonAt > ownAt, `${backend}: own rule first`);
  }
});

// --- 06-2: renaming an add-on policy that is in use ------------------------------------------------------------------

test('06-2: only an admin renames an add-on policy set that has an approved version', async () => {
  const ADDON = { ...SET, name: 'Monitoring', is_addon: true };
  const updated = (calls) => calls.some((c) => /UPDATE policy_sets/.test(c.sql));

  currentRoles = ['operator'];
  let calls = policySetWorld(ADDON, { approved: true });
  let r = await call('PUT', `/policy-sets/${SET_ID}`, { name: 'A-Monitoring' });
  assert.equal(r.status, 403, JSON.stringify(r.body));
  assert.equal(r.body.error, 'addon_rename_requires_admin');
  assert.match(r.body.message, /names decide the order/);
  assert.equal(updated(calls), false);
  assert.ok(calls.some((c) => /^ROLLBACK/.test(c.sql)));
  // a change of letter case is a rename too
  calls = policySetWorld(ADDON, { approved: true });
  r = await call('PUT', `/policy-sets/${SET_ID}`, { name: 'monitoring' });
  assert.equal(r.status, 403);

  // Unaffected: the same name sent again, other fields, an add-on without an approved version, an ordinary set, an admin.
  for (const [current, approved, body, roles] of [
    [ADDON, true, { name: 'Monitoring', description: 'd' }, ['operator']],
    [ADDON, true, { description: 'd' }, ['operator']],
    [ADDON, false, { name: 'A-Monitoring' }, ['operator']],
    [SET, true, { name: 'Web 2' }, ['operator']],
    [ADDON, true, { name: 'A-Monitoring' }, ['admin']],
  ]) {
    currentRoles = roles;
    calls = policySetWorld(current, { approved });
    r = await call('PUT', `/policy-sets/${SET_ID}`, body);
    assert.equal(r.status, 200, `${JSON.stringify(body)} as ${roles}: ${JSON.stringify(r.body)}`);
    assert.equal(updated(calls), true);
  }
  currentRoles = ['operator'];
  // The order itself is untouched: by name, case-insensitively, then by set id.
  assert.deepEqual(
    addons.sortVersions([{ policySetName: 'b', policySetId: '1' }, { policySetName: 'A', policySetId: '2' }, { policySetName: 'a', policySetId: '1' }]).map((v) => v.policySetName + v.policySetId),
    ['a1', 'A2', 'b1']
  );
});

// --- 04-3: project template authors -------------------------------------------------------------------------------

test('04-3: template authors are counted from the generated set\'s last approved version, by line or baseline changes', async () => {
  const db = stubDb(() => ({ rows: [{ id: OTHER_ID }, { id: OTHER_ID }, { id: USER_ID }] }));
  assert.deepEqual(await bp.blueprintAuthorsSinceApproval(db, TEMPLATE_ID, SET_ID), [OTHER_ID, USER_ID]);
  const { sql, params } = db.calls[0];
  assert.deepEqual(params, [TEMPLATE_ID, SET_ID]);
  // the cut: when the newest approved version of that set was generated (what it contains was reviewed with it)
  assert.match(sql, /SELECT pv\.created_at FROM policy_versions pv\s+WHERE pv\.policy_set_id = \$2 AND pv\.status IN \('APPROVED', 'DEPLOYED'\)\s+ORDER BY pv\.version_number DESC LIMIT 1/);
  assert.match(sql, /cut\.at IS NULL OR a\.timestamp > cut\.at/);
  assert.match(sql, /a\.entity_type = 'project_blueprint' AND a\.entity_id = \$1::uuid/);
  assert.match(sql, /a\.action = 'PROJECT_BLUEPRINT_CREATE'/);
  assert.match(sql, /a\.metadata->>'linesChanged' = 'true' OR a\.metadata->>'baselineChanged' = 'true'/);
  assert.match(sql, /bp\.created_by IS NOT NULL AND \(cut\.at IS NULL OR bp\.created_at > cut\.at\)/);

  // Generate records them on the set's open versions; the update route says what changed.
  const svc = src('services/project-blueprints.ts');
  const gen = svc.slice(svc.indexOf('export async function generateFromBlueprint'), svc.indexOf('export type RolloutState'));
  assert.match(gen, /blueprintAuthorsSinceApproval\(client, blueprint\.id, applied\.policySetId\)/);
  assert.match(gen, /for \(const v of open\.rows\) for \(const author of authors\) await recordPolicyVersionEditor\(client, v\.id, author\)/);
  assert.match(gen, /await recordPolicySetChangeEditor\(client, applied\.policySetId, opts\.userId\)/, 'a baseline change applied by Generate');
  assert.doesNotMatch(gen, /INSERT INTO policy_versions[^;]*APPROVED|status\s*=\s*'APPROVED'/, 'never approves');
  const route = src('routes/project-blueprints.ts');
  assert.match(route, /const linesChanged = !!lines && linesHash\(lines\) !== linesHash\(/);
  assert.match(route, /const baselineChanged = b\.basePolicySetId !== undefined && \(b\.basePolicySetId \?\? null\) !== \(existing\.base_policy_set_id \?\? null\)/);
  assert.match(route, /lines: lines\?\.length, linesChanged, baselineChanged \}/);
});

// --- 04-8: template line comments ---------------------------------------------------------------------------------

test('04-8: a line comment a rule could not carry is refused when the list is saved, with its line number', () => {
  const line = (comment) => ({ fromType: 'NAME', fromValue: 'worker-1', toType: 'NAME', toValue: 'pgsql01', protocol: 'tcp', ports: '5432', comment });
  assert.deepEqual(bp.lineProblems([line(null), line('plain text, with (brackets) and a dot.')].map((l, i) => ({ ...l, ports: String(5432 + i) }))), []);
  for (const bad of ['say "hi"', 'back\\slash', 'tick`', 'cost $5', 'two\nlines']) {
    const problems = bp.lineProblems([line(null), { ...line(bad), ports: '80' }]);
    assert.equal(problems.length, 1, bad);
    assert.equal(problems[0].line, 2);
    assert.match(problems[0].message, /comment/i);
  }
});

// --- 04-9: template rules need their essentials -------------------------------------------------------------------

test('04-9: POST /policy-templates/:id/rules refuses a body without action, protocol, sourceType or sourceValue', async () => {
  currentRoles = ['operator'];
  const full = { action: 'ALLOW', protocol: 'tcp', ports: '443', sourceType: 'CIDR', sourceValue: '10.0.0.0/24' };
  const world = () => stubPool((sql) => {
    if (/UPDATE policy_templates SET updated_at/.test(sql)) return { rows: [{ id: TEMPLATE_ID }] };
    if (/INSERT INTO policy_template_rules/.test(sql)) return { rows: [{ id: 'r', policy_template_id: TEMPLATE_ID, order_index: 0 }] };
  });
  let calls = world();
  let r = await call('POST', `/policy-templates/${TEMPLATE_ID}/rules`, {});
  assert.equal(r.status, 400, JSON.stringify(r.body));
  assert.equal(calls.some((c) => /INSERT INTO policy_template_rules/.test(c.sql)), false, 'no "ALLOW tcp from 0.0.0.0/0" by default');
  for (const missing of ['action', 'protocol', 'sourceType', 'sourceValue']) {
    calls = world();
    const body = { ...full };
    delete body[missing];
    r = await call('POST', `/policy-templates/${TEMPLATE_ID}/rules`, body);
    assert.equal(r.status, 400, missing);
    assert.ok(r.body.details.some((d) => d.path?.[0] === missing), `${missing} is named`);
    assert.equal(calls.some((c) => /INSERT INTO policy_template_rules/.test(c.sql)), false);
  }
  // The other fields keep their defaults: what the page sends is accepted as before.
  calls = world();
  r = await call('POST', `/policy-templates/${TEMPLATE_ID}/rules`, full);
  assert.equal(r.status, 201, JSON.stringify(r.body));
  const ins = calls.find((c) => /INSERT INTO policy_template_rules/.test(c.sql));
  assert.ok(ins.params.includes('IN') && ins.params.includes('NONE'), 'direction and log mode defaults');
});

// --- SELF-APPROVAL: separation of duties as an admin setting (off by default) ---------------------------------------

const approvalSetting = await load('services/approval-setting.js');
const { adminRouter } = await load('routes/admin.js');
const { deploymentsRouter } = await load('routes/deployments.js');
const DEPLOYMENT_ID = '77777777-7777-4777-8777-777777777777';

/** Like call(), for a router mounted at `mount`. */
async function callOn(mount, router, method, path, body) {
  const app = express();
  app.use(express.json());
  app.use(mount, router);
  // eslint-disable-next-line no-unused-vars
  app.use((err, _req, res, _next) => res.status(500).json({ error: String(err?.message ?? err), code: err?.code }));
  const server = await new Promise((resolve) => { const s = app.listen(0, '127.0.0.1', () => resolve(s)); });
  try {
    const res = await fetch(`http://127.0.0.1:${server.address().port}${mount}${path}`, {
      method,
      headers: { authorization: `Bearer ${token()}`, 'content-type': 'application/json' },
      body: body === undefined ? undefined : JSON.stringify(body)
    });
    return { status: res.status, body: await res.json().catch(() => null) };
  } finally {
    await new Promise((r) => server.close(r));
  }
}
const settingRow = (on) => (on === undefined ? { rows: [] } : { rows: [{ value: on ? 'true' : 'false' }] });
const isSettingRead = (sql, params) => /SELECT value FROM system_settings WHERE key = \$1/.test(sql) && params[0] === 'allow_self_approval';

test('SELF-APPROVAL: the setting is off unless it is stored as true', async () => {
  for (const [stored, expected] of [[undefined, false], [false, false], [true, true]]) {
    const db = stubDb((sql, params) => (isSettingRead(sql, params) ? settingRow(stored) : undefined));
    assert.equal(await approvalSetting.selfApprovalAllowed(db), expected);
    assert.deepEqual(db.calls[0].params, ['allow_self_approval']);
  }
  assert.equal(await approvalSetting.selfApprovalAllowed(stubDb(() => ({ rows: [{ value: 'TRUE ' }] }))), false, 'only the exact value turns it on');
});

test('SELF-APPROVAL: only an admin changes the setting, and the change is audited', async () => {
  const world = (old) => stubPool((sql, params) => {
    if (/INSERT INTO system_settings/.test(sql)) return { rows: [{ value: params[1], old_value: old }] };
    if (isSettingRead(sql, params)) return settingRow(old === 'true');
  });
  for (const roles of [['operator'], ['approver'], ['operator', 'approver'], ['viewer']]) {
    currentRoles = roles;
    const calls = world(null);
    assert.equal((await callOn('/api/admin', adminRouter, 'PUT', '/approval-setting', { allowSelfApproval: true })).status, 403, roles.join());
    assert.equal((await callOn('/api/admin', adminRouter, 'GET', '/approval-setting')).status, 403, roles.join());
    assert.equal(calls.some((c) => /INSERT INTO system_settings/.test(c.sql)), false);
  }
  currentRoles = ['admin'];
  let calls = world(null);
  let r = await callOn('/api/admin', adminRouter, 'PUT', '/approval-setting', { allowSelfApproval: true });
  assert.equal(r.status, 200, JSON.stringify(r.body));
  assert.deepEqual(r.body, { allowSelfApproval: true });
  assert.deepEqual(calls.find((c) => /INSERT INTO system_settings/.test(c.sql)).params, ['allow_self_approval', 'true']);
  const audit = calls.find((c) => /INSERT INTO audit_events/.test(c.sql));
  assert.equal(audit.params[0], USER_ID);
  assert.equal(audit.params[1], 'APPROVAL_SETTING_UPDATE');
  assert.ok(audit.params[4], 'the request address is recorded');
  assert.deepEqual(audit.params[5], { key: 'allow_self_approval', allowSelfApproval: true, previous: false });

  calls = world('true');
  r = await callOn('/api/admin', adminRouter, 'PUT', '/approval-setting', { allowSelfApproval: false });
  assert.deepEqual(r.body, { allowSelfApproval: false });
  assert.deepEqual(calls.find((c) => /INSERT INTO audit_events/.test(c.sql)).params[5], { key: 'allow_self_approval', allowSelfApproval: false, previous: true });
  assert.deepEqual((await callOn('/api/admin', adminRouter, 'GET', '/approval-setting')).body, { allowSelfApproval: true });

  for (const bad of [{}, { allowSelfApproval: 'true' }, { allowSelfApproval: true, extra: 1 }]) {
    calls = world(null);
    assert.equal((await callOn('/api/admin', adminRouter, 'PUT', '/approval-setting', bad)).status, 400, JSON.stringify(bad));
    assert.equal(calls.some((c) => /INSERT INTO system_settings/.test(c.sql)), false);
  }
  // Every role can read the mode (not change it).
  currentRoles = ['viewer'];
  world('true');
  assert.deepEqual((await call('GET', '/policy-versions/approval-setting')).body, { allowSelfApproval: true });
  currentRoles = ['operator'];
});

/** Approve of a version the caller created (or edited); `on` = the stored setting. */
function ownVersionWorld(on, version = {}) {
  const t = tokenDb();
  const state = { approved: 0 };
  const calls = stubPool(async (sql, params) => {
    if (isSettingRead(sql, params)) return settingRow(on);
    if (/FROM policy_versions pv WHERE id=\$1 FOR UPDATE/.test(sql)) {
      return { rows: [{ id: VERSION_ID, status: 'PENDING_APPROVAL', created_by: USER_ID, submitted_by: USER_ID, is_editor: true, submitted_at: new Date('2026-12-21T10:00:00Z'), ...version }] };
    }
    if (/UPDATE policy_versions pv\s+SET status='APPROVED'/.test(sql)) {
      state.approved++;
      return { rows: [{ id: VERSION_ID, status: 'APPROVED', approved_rules_hash: params[2], policy_set_id: SET_ID, version_number: 1 }] };
    }
    return t.query(sql, params);
  });
  return { calls, state };
}
const approveAudit = (calls) => calls.find((c) => /'POLICY_APPROVE'/.test(c.sql))?.params[2];

test('SELF-APPROVAL off (default): the creator, the submitter and an editor are refused as before', async () => {
  currentRoles = ['approver'];
  for (const on of [undefined, false]) {
    for (const v of [{}, { created_by: OTHER_ID, submitted_by: OTHER_ID, is_editor: true }, { created_by: OTHER_ID, is_editor: false }, { submitted_by: OTHER_ID, is_editor: false }]) {
      const w = ownVersionWorld(on, v);
      const r = await call('POST', `/policy-versions/${VERSION_ID}/approve`, {});
      assert.equal(r.status, 403, JSON.stringify(v));
      assert.equal(r.body.error, 'cannot_approve_own_changes');
      assert.equal(w.state.approved, 0);
    }
  }
});

test('SELF-APPROVAL on: the author with the approver role approves their own version, marked in the audit event', async () => {
  currentRoles = ['operator', 'approver'];
  let w = ownVersionWorld(true);
  let r = await call('POST', `/policy-versions/${VERSION_ID}/approve`, {});
  assert.equal(r.status, 200, JSON.stringify(r.body));
  assert.equal(w.state.approved, 1);
  assert.equal(approveAudit(w.calls).selfApproved, true);
  assert.match(w.calls.find((c) => /SET status='APPROVED'/.test(c.sql)).params[2], /^[0-9a-f]{64}$/, 'the content hash is stored as always');
  // The setting is read inside the approval's transaction, after the version row is locked.
  const idx = (re) => w.calls.findIndex((c) => re.test(c.sql));
  assert.ok(idx(/FROM policy_versions pv WHERE id=\$1 FOR UPDATE/) < idx(/FROM system_settings WHERE key = \$1/) && idx(/FROM system_settings WHERE key = \$1/) < idx(/^COMMIT/));

  // Someone else's version: an ordinary approval, not marked, and the setting is not even needed.
  w = ownVersionWorld(true, { created_by: OTHER_ID, submitted_by: OTHER_ID, is_editor: false });
  r = await call('POST', `/policy-versions/${VERSION_ID}/approve`, {});
  assert.equal(r.status, 200);
  assert.equal('selfApproved' in approveAudit(w.calls), false);

  // The other checks stay: a stale review token or submission time still refuses.
  w = ownVersionWorld(true);
  r = await call('POST', `/policy-versions/${VERSION_ID}/approve`, { expectedReviewToken: 'a'.repeat(64) });
  assert.equal(r.status, 409);
  r = await call('POST', `/policy-versions/${VERSION_ID}/approve`, { expectedSubmittedAt: '2026-12-01T00:00:00Z' });
  assert.equal(r.status, 409);
  w = ownVersionWorld(true, { status: 'DRAFT' });
  assert.equal((await call('POST', `/policy-versions/${VERSION_ID}/approve`, {})).status, 404, 'only a waiting version');

  // Roles are not merged: without the approver or admin role the author still cannot approve.
  for (const roles of [['operator'], ['viewer']]) {
    currentRoles = roles;
    w = ownVersionWorld(true);
    assert.equal((await call('POST', `/policy-versions/${VERSION_ID}/approve`, {})).status, 403, roles.join());
    assert.equal(w.state.approved, 0);
  }
  currentRoles = ['operator'];
});

test('SELF-APPROVAL: the approval queue says whose change it is and which mode applies', async () => {
  currentRoles = ['approver'];
  const calls = stubPool((sql, params) => {
    if (isSettingRead(sql, params)) return settingRow(true);
    if (/LEFT JOIN LATERAL/.test(sql)) return { rows: [{ id: VERSION_ID, own_change: true }] };
  });
  const r = await call('GET', '/policy-versions/pending-approval');
  assert.equal(r.body.allowSelfApproval, true);
  assert.equal(r.body.versions[0].own_change, true);
  const q = calls.find((c) => /LEFT JOIN LATERAL/.test(c.sql));
  assert.deepEqual(q.params, [USER_ID]);
  assert.match(q.sql, /pv\.created_by = \$1 OR pv\.submitted_by = \$1\s+OR EXISTS \(SELECT 1 FROM policy_version_editors e WHERE e\.policy_version_id = pv\.id AND e\.user_id = \$1\)\) AS own_change/);
  currentRoles = ['operator'];
});

/** POST /deployments/:id/approve for a deployment created by `createdBy`. */
function deploymentWorld(on, createdBy) {
  const state = { approved: 0 };
  const calls = stubPool((sql, params) => {
    if (isSettingRead(sql, params)) return settingRow(on);
    if (/SELECT status, created_by, requires_approval, approved_by, policy_version_id, addon_policy_version_ids FROM deployments WHERE id=\$1/.test(sql)) {
      return { rows: [{ status: 'QUEUED', created_by: createdBy, requires_approval: true, approved_by: null, policy_version_id: VERSION_ID, addon_policy_version_ids: [] }] };
    }
    if (/UPDATE deployments SET approved_by=\$2/.test(sql)) {
      state.approved++;
      return { rows: [{ id: DEPLOYMENT_ID, approved_by: params[1], approval_reason: 'High-risk policy version or target count' }] };
    }
  });
  return { calls, state };
}
const deploymentAudit = (calls) => calls.find((c) => /INSERT INTO audit_events/.test(c.sql) && c.params[1] === 'DEPLOYMENT_APPROVED')?.params[5];

test('SELF-APPROVAL: the creator approves their own deployment only when the setting is on, and it is marked', async () => {
  const approve = () => callOn('/api', deploymentsRouter, 'POST', `/deployments/${DEPLOYMENT_ID}/approve`, {});
  currentRoles = ['approver'];
  for (const on of [undefined, false]) {
    const w = deploymentWorld(on, USER_ID);
    const r = await approve();
    assert.equal(r.status, 403, JSON.stringify(r.body));
    assert.equal(r.body.error, 'cannot_approve_own_deployment');
    assert.equal(w.state.approved, 0);
  }
  let w = deploymentWorld(true, USER_ID);
  let r = await approve();
  assert.equal(r.status, 200, JSON.stringify(r.body));
  assert.equal(w.state.approved, 1);
  assert.equal(deploymentAudit(w.calls).selfApproved, true);

  // Another person's deployment: approved in both modes, never marked.
  for (const on of [false, true]) {
    w = deploymentWorld(on, OTHER_ID);
    r = await approve();
    assert.equal(r.status, 200, JSON.stringify(r.body));
    assert.equal('selfApproved' in deploymentAudit(w.calls), false);
  }
  // Still an approver's or admin's action.
  currentRoles = ['operator'];
  w = deploymentWorld(true, USER_ID);
  assert.equal((await approve()).status, 403);
  assert.equal(w.state.approved, 0);
});

test('SELF-APPROVAL: editors are recorded whatever the setting, so turning it off restores the separation', () => {
  for (const f of ['lib/policy-editors.ts', 'services/project-blueprints.ts', 'routes/policies/policy-sets.ts', 'services/template-engine.ts', 'services/policy-as-code.ts']) {
    assert.doesNotMatch(src(f), /selfApprovalAllowed|allow_self_approval/, `${f} must not look at the setting`);
  }
});
