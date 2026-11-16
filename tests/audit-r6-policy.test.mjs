// Audit round 6, policy lifecycle (fixer B): rule order, duplicate order indexes, high-risk CIDR normalisation,
// approval bound to the reviewed submission, submit checks, NUL / range validation, impact-diff input, names.
// Pure helpers plus route handlers run against a stubbed pg pool (no database or running API needed).
// Run after `npm run build`: node --test tests/audit-r6-policy.test.mjs
// (R6_API_DIST=<dir> points the test at another compiled apps/api dist.)
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { pathToFileURL } from 'node:url';

process.env.DATABASE_URL ||= 'postgres://segmentra:unused@127.0.0.1:1/unused';
process.env.JWT_SECRET ||= 'audit-r6-policy-test-secret-0123456789abcdef';

const DIST = process.env.R6_API_DIST
  ? pathToFileURL(process.env.R6_API_DIST.replace(/\/?$/, '/')).href
  : new URL('../apps/api/dist/', import.meta.url).href;
const load = (p) => import(new URL(p, DIST).href);

const { pool } = await load('db/pool.js');
const { signJwt } = await load('services/jwt.js');
const { isIpOrCidr, isCidrList, normalizePorts, portsSchema } = await load('lib/rule-validation.js');
const { uniqueOrderIndexes, containsNul, RULE_ORDER_SQL } = await load('lib/policy-editors.js');
const { isVeryBroadSource, cidrKey, isPolicyVersionHighRisk } = await load('services/high-risk.js');
const { topologyRuleComment } = await load('services/topology-to-policy.js');
const { policiesRouter } = await load('routes/policies/index.js');
const express = (await import('express')).default;

const USER_ID = '11111111-1111-4111-8111-111111111111';
const OTHER_ID = '22222222-2222-4222-8222-222222222222';
const VERSION_ID = '33333333-3333-4333-8333-333333333333';
const RULE_ID = '44444444-4444-4444-8444-444444444444';
const TAG_ID = '55555555-5555-4555-8555-555555555555';

let currentRoles = ['operator'];
const token = () => signJwt({ sub: 'u', roles: currentRoles, uid: USER_ID, tv: 0 });

/** Stub pool.query: `handler(sql, params)` returns { rows, rowCount } or undefined (= empty). Records calls. */
function stubPool(handler = () => undefined) {
  const calls = [];
  const q = async (sql, params = []) => {
    const text = typeof sql === 'string' ? sql : sql.text;
    if (/FROM users u\s+LEFT JOIN user_roles/.test(text)) {
      return { rows: [{ id: USER_ID, username: 'u', is_active: true, token_version: 0, roles: currentRoles }], rowCount: 1 };
    }
    calls.push({ sql: text, params });
    const r = (await handler(text, params)) ?? {};
    return { rows: r.rows ?? [], rowCount: r.rowCount ?? (r.rows ?? []).length };
  };
  pool.query = q;
  pool.connect = async () => ({ query: q, release() {} });
  return calls;
}

async function call(method, path, body, { rawBody } = {}) {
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
      body: rawBody ?? (body === undefined ? undefined : JSON.stringify(body))
    });
    return { status: res.status, body: await res.json().catch(() => null) };
  } finally {
    await new Promise((r) => server.close(r));
  }
}

// --- validation helpers ------------------------------------------------------------------------------------

test('B-04: non-canonical prefixes are refused, canonical ones accepted', () => {
  assert.equal(isIpOrCidr('0.0.0.0/0'), true);
  assert.equal(isIpOrCidr('10.0.0.0/8'), true);
  assert.equal(isIpOrCidr('0.0.0.0/000'), false);
  assert.equal(isIpOrCidr('10.0.0.0/08'), false);
  assert.equal(isIpOrCidr('::/0'), true);
  assert.equal(isIpOrCidr('2001:db8::/032'), false);
  assert.equal(isCidrList('10.0.0.0/8,0.0.0.0/00'), false);
});

test('B-17: ports are stored in canonical form', () => {
  assert.equal(normalizePorts('00080'), '80');
  assert.equal(normalizePorts('00080, 0443,8000-09000'), '80,443,8000-9000');
  assert.equal(normalizePorts(null), null);
  assert.equal(portsSchema.parse('0022'), '22');
});

test('B-04: very broad sources are classified on normalised CIDRs, list coverage included', () => {
  assert.equal(isVeryBroadSource('0.0.0.0/0'), true);
  assert.equal(isVeryBroadSource('0.0.0.0/000'), true); // stored before validation refused it
  assert.equal(isVeryBroadSource('0.0.0.0/1,128.0.0.0/1'), true);
  assert.equal(isVeryBroadSource('0.0.0.0/9,0.128.0.0/9'), true); // two halves of a /8
  assert.equal(isVeryBroadSource('10.0.0.0/16'), false);
  assert.equal(isVeryBroadSource('10.1.2.3'), false);
  assert.equal(isVeryBroadSource('any'), true);
  assert.equal(isVeryBroadSource('::/0'), true);
  assert.equal(isVeryBroadSource('2001:db8::/32'), false);
  assert.equal(cidrKey('10.0.0.5/24'), cidrKey('10.0.0.0/24'));
  assert.equal(cidrKey('10.0.0.0/024'), cidrKey('10.0.0.0/24'));
});

test('B-04: ALLOW any from 0.0.0.0/000 is high-risk', async () => {
  const db = {
    query: async (sql) => {
      if (/FROM policy_versions/.test(sql)) return { rows: [{ interface_scope_type: 'ALL_INTERFACES' }] };
      if (/FROM policy_rules/.test(sql)) return { rows: [{ action: 'ALLOW', protocol: 'any', ports: null, source_type: 'CIDR', source_value: '0.0.0.0/000', direction: 'IN' }] };
      return { rows: [] };
    }
  };
  assert.equal(await isPolicyVersionHighRisk({ policyVersionId: VERSION_ID, db }), true);
  const db2 = { query: async (sql) => (/FROM policy_versions/.test(sql) ? { rows: [{ interface_scope_type: 'ALL_INTERFACES' }] } : /FROM policy_rules/.test(sql) ? { rows: [{ action: 'ALLOW', protocol: 'any', ports: null, source_type: 'CIDR', source_value: '0.0.0.0/9,0.128.0.0/9', direction: 'IN' }] } : { rows: [] }) };
  assert.equal(await isPolicyVersionHighRisk({ policyVersionId: VERSION_ID, db: db2 }), true);
});

test('B-01: tie-free order indexes for copied rules, minimal changes', () => {
  assert.deepEqual(uniqueOrderIndexes([10, 20, 20, 30]), [10, 20, 21, 30]);
  assert.deepEqual(uniqueOrderIndexes([0, 0, 0, 1]), [0, 1, 2, 3]);
  assert.deepEqual(uniqueOrderIndexes([5]), [5]);
  assert.equal(RULE_ORDER_SQL, 'order_index ASC, id ASC');
});

test('B-08: generated topology comments are valid rule comments', () => {
  const c = topologyRuleComment(`IN: "x" \`y\` $(id) \\ back\nnew ${'z'.repeat(400)}`);
  assert.ok(c.length <= 255);
  assert.match(c, /^[^"\\\r\n`$]*$/);
});

test('B-17: NUL detection walks nested bodies', () => {
  assert.equal(containsNul({ a: ['x', { b: 'y\u0000' }] }), true);
  assert.equal(containsNul({ a: 'fine' }), false);
});

test('migration 046 renumbers ties, adds the deferrable constraint, the counter trigger and the guarded name index', () => {
  const sql = readFileSync(new URL('../packages/db/migrations/046_policy_lifecycle_integrity.sql', import.meta.url), 'utf8');
  assert.match(sql, /UNIQUE \(policy_version_id, order_index\) DEFERRABLE INITIALLY IMMEDIATE/);
  assert.match(sql, /ORDER BY order_index, id/);
  assert.match(sql, /last_version_number/);
  assert.match(sql, /CREATE TRIGGER trg_policy_versions_last_number/);
  assert.match(sql, /approved_rules_hash/);
  assert.match(sql, /RAISE WARNING/);
  assert.doesNotMatch(sql, /-- Down Migration/);
});

// --- routes ------------------------------------------------------------------------------------------------

const ruleBody = (extra = {}) => ({ orderIndex: 5, action: 'ALLOW', protocol: 'tcp', ports: '443', sourceType: 'CIDR', sourceValue: '10.0.0.0/8', ...extra });

test('B-01: a rule POST with an order index already used in the version is refused (409)', async () => {
  currentRoles = ['operator'];
  const calls = stubPool((sql) => {
    if (/FROM policy_versions WHERE id=\$1 FOR UPDATE/.test(sql)) return { rows: [{ id: VERSION_ID, status: 'DRAFT' }] };
    if (/SELECT 1 FROM policy_rules WHERE policy_version_id = \$1 AND order_index = \$2/.test(sql)) return { rows: [{ '?column?': 1 }] };
  });
  const r = await call('POST', `/policy-versions/${VERSION_ID}/rules`, ruleBody());
  assert.equal(r.status, 409);
  assert.equal(r.body.error, 'duplicate_order_index');
  assert.ok(!calls.some((c) => /INSERT INTO policy_rules/.test(c.sql)));
  assert.equal(calls.at(-1).sql, 'ROLLBACK');
});

test('B-01: the rule list is ordered by order_index, then id', async () => {
  currentRoles = ['viewer'];
  const calls = stubPool();
  const r = await call('GET', `/policy-versions/${VERSION_ID}/rules`);
  assert.equal(r.status, 200);
  assert.match(calls.at(-1).sql, /ORDER BY order_index ASC, id ASC/);
});

test('B-17: out-of-range orderIndex and NUL characters are 400, not database errors', async () => {
  currentRoles = ['operator'];
  stubPool();
  let r = await call('POST', `/policy-versions/${VERSION_ID}/rules`, ruleBody({ orderIndex: 2 ** 31 }));
  assert.equal(r.status, 400);
  r = await call('POST', `/policy-versions/${VERSION_ID}/rules`, ruleBody({ comment: 'a\u0000b' }));
  assert.equal(r.status, 400);
  r = await call('POST', '/policy-sets', { name: 'x\u0000', scopeType: 'TAG', scopeTagId: TAG_ID });
  assert.equal(r.status, 400);
  currentRoles = ['approver'];
  r = await call('POST', `/policy-versions/${VERSION_ID}/reject`, { reason: 'no\u0000' });
  assert.equal(r.status, 400);
});

test('B-10: a TAG source that does not exist is refused', async () => {
  currentRoles = ['operator'];
  stubPool((sql) => {
    if (/SELECT 1 FROM tags WHERE id/.test(sql)) return { rows: [] };
  });
  const r = await call('POST', `/policy-versions/${VERSION_ID}/rules`, ruleBody({ sourceType: 'TAG', sourceValue: TAG_ID }));
  assert.equal(r.status, 400);
  assert.match(r.body.message, /does not exist/);
});

test('B-09: rule PUT re-reads the rule FOR UPDATE after locking the version and validates that row', async () => {
  currentRoles = ['operator'];
  const calls = stubPool((sql) => {
    if (/SELECT policy_version_id FROM policy_rules WHERE id=\$1/.test(sql)) return { rows: [{ policy_version_id: VERSION_ID }] };
    if (/FROM policy_versions WHERE id=\$1 FOR UPDATE/.test(sql)) return { rows: [{ id: VERSION_ID, status: 'DRAFT' }] };
    // the committed state of the rule (a concurrent request set protocol any)
    if (/SELECT \* FROM policy_rules WHERE id=\$1 AND policy_version_id=\$2 FOR UPDATE/.test(sql)) {
      return { rows: [{ id: RULE_ID, policy_version_id: VERSION_ID, order_index: 1, protocol: 'any', ports: null, source_type: 'CIDR', source_value: '10.0.0.0/8', direction: 'IN' }] };
    }
  });
  const r = await call('PUT', `/policy-rules/${RULE_ID}`, { ports: '22' });
  assert.equal(r.status, 400);
  assert.match(r.body.message, /Ports cannot be specified/);
  const lockIdx = calls.findIndex((c) => /FROM policy_versions WHERE id=\$1 FOR UPDATE/.test(c.sql));
  const reread = calls.findIndex((c) => /FROM policy_rules WHERE id=\$1 AND policy_version_id=\$2 FOR UPDATE/.test(c.sql));
  assert.ok(lockIdx >= 0 && reread > lockIdx);
});

test('B-05: approve with a stale expectedSubmittedAt is 409 version_changed; a matching one stores the content hash', async () => {
  currentRoles = ['approver'];
  const submittedAt = new Date('2026-11-16T10:00:00.123Z');
  let updateParams = null;
  const calls = stubPool((sql, params) => {
    if (/FROM policy_versions pv WHERE id=\$1 FOR UPDATE/.test(sql)) {
      return { rows: [{ id: VERSION_ID, status: 'PENDING_APPROVAL', created_by: OTHER_ID, submitted_by: OTHER_ID, is_editor: false, submitted_at: submittedAt, interface_scope_type: 'ALL_INTERFACES' }] };
    }
    if (/SELECT interface_scope_type, interface_scope_roles, interface_scope_names FROM policy_versions/.test(sql)) return { rows: [{ interface_scope_type: 'ALL_INTERFACES' }] };
    if (/UPDATE policy_versions pv\s+SET status='APPROVED'/.test(sql)) {
      updateParams = params;
      return { rows: [{ id: VERSION_ID, status: 'APPROVED', approved_rules_hash: params[2], submitted_at: submittedAt, policy_set_id: 'ps', version_number: 1 }] };
    }
  });
  let r = await call('POST', `/policy-versions/${VERSION_ID}/approve`, { expectedSubmittedAt: '2026-11-16T09:00:00.000Z' });
  assert.equal(r.status, 409);
  assert.equal(r.body.error, 'version_changed');
  assert.equal(updateParams, null);
  r = await call('POST', `/policy-versions/${VERSION_ID}/approve`, { expectedSubmittedAt: submittedAt.toISOString() });
  assert.equal(r.status, 200);
  assert.match(updateParams[2], /^[0-9a-f]{64}$/);
  assert.ok(calls.some((c) => /POLICY_APPROVE/.test(c.sql)));
  r = await call('POST', `/policy-versions/${VERSION_ID}/approve`, { expectedSubmittedAt: 'yesterday' });
  assert.equal(r.status, 400);
});

test('B-10: submitting an empty version needs allowEmpty; unresolved references and empty scopes block submit', async () => {
  currentRoles = ['operator'];
  let rules = [];
  let versionRow = { id: VERSION_ID, status: 'DRAFT', interface_scope_type: 'ALL_INTERFACES' };
  const calls = stubPool((sql) => {
    if (/SELECT \* FROM policy_versions WHERE id=\$1 FOR UPDATE/.test(sql)) return { rows: [versionRow] };
    if (/SELECT \* FROM policy_rules WHERE policy_version_id = \$1 ORDER BY/.test(sql)) return { rows: rules };
    if (/SELECT 1 FROM tags WHERE id/.test(sql)) return { rows: [] };
    if (/UPDATE policy_versions\s+SET status='PENDING_APPROVAL'/.test(sql)) return { rows: [{ ...versionRow, status: 'PENDING_APPROVAL', submitted_at: new Date() }] };
  });
  let r = await call('POST', `/policy-versions/${VERSION_ID}/submit-approval`, {});
  assert.equal(r.status, 400);
  assert.equal(r.body.error, 'empty_version');
  r = await call('POST', `/policy-versions/${VERSION_ID}/submit-approval`, { allowEmpty: true });
  assert.equal(r.status, 200);
  const upd = calls.find((c) => /SET status='PENDING_APPROVAL'/.test(c.sql));
  assert.match(upd.sql, /rejected_by=NULL, rejected_at=NULL/); // B-12: no stale rejection fields

  rules = [{ order_index: 1, protocol: 'any', ports: '22', source_type: 'TAG', source_value: TAG_ID, direction: 'IN', use_policy_interface_scope: true }];
  r = await call('POST', `/policy-versions/${VERSION_ID}/submit-approval`, {});
  assert.equal(r.status, 400);
  assert.equal(r.body.error, 'version_not_submittable');
  assert.ok(r.body.details.some((d) => /Ports cannot be specified/.test(d)));
  assert.ok(r.body.details.some((d) => /source TAG .* does not exist/.test(d)));

  rules = [];
  versionRow = { ...versionRow, interface_scope_type: 'INTERFACE_NAME', interface_scope_names: [] };
  r = await call('POST', `/policy-versions/${VERSION_ID}/submit-approval`, { allowEmpty: true });
  assert.equal(r.status, 400);
  assert.match(r.body.message, /matches no interface/);
});

test('B-17: impact-diff validates ids and bounds hostIds; approvers may render', async () => {
  currentRoles = ['viewer'];
  stubPool();
  let r = await call('POST', `/policy-versions/${VERSION_ID}/impact-diff`, { currentVersionId: 'nope', hostIds: [RULE_ID] });
  assert.equal(r.status, 400);
  r = await call('POST', `/policy-versions/${VERSION_ID}/impact-diff`, { currentVersionId: VERSION_ID, hostIds: Array(51).fill(RULE_ID) });
  assert.equal(r.status, 400);
  r = await call('POST', `/policy-versions/not-a-uuid/impact-diff`, { currentVersionId: VERSION_ID, hostIds: [RULE_ID] });
  assert.equal(r.status, 400);
  currentRoles = ['approver'];
  r = await call('GET', `/policy-versions/${VERSION_ID}/render/host/${RULE_ID}`);
  assert.equal(r.status, 404); // allowed (no such rows in the stub), not 403
});

test('B-13: creating a policy set whose name exists case-insensitively is 409', async () => {
  currentRoles = ['operator'];
  stubPool((sql) => {
    if (/FROM policy_sets WHERE lower\(name\) = lower\(\$1\)/.test(sql)) return { rows: [{ id: OTHER_ID }] };
  });
  const r = await call('POST', '/policy-sets', { name: 'Web', scopeType: 'TAG', scopeTagId: TAG_ID });
  assert.equal(r.status, 409);
  assert.equal(r.body.error, 'policy_set_name_taken');
});

test('B-02: POLICY_SET_UPDATE carries old and new scope and a correct scopeChanged', async () => {
  currentRoles = ['operator'];
  const TAG2 = '66666666-6666-4666-8666-666666666666';
  const PS = '77777777-7777-4777-8777-777777777777';
  const calls = stubPool((sql, params) => {
    if (/SELECT \* FROM policy_sets WHERE id=\$1 FOR UPDATE/.test(sql)) return { rows: [{ id: PS, name: 'n', scope_type: 'TAG', scope_tag_id: TAG_ID, scope_vlan_id: null }] };
    if (/FROM tags WHERE id/.test(sql)) return { rows: [{ '?column?': 1 }] };
    if (/UPDATE policy_sets/.test(sql)) return { rows: [{ id: PS, name: 'n', scope_type: params[3], scope_tag_id: params[4], scope_vlan_id: params[5] }] };
  });
  const r = await call('PUT', `/policy-sets/${PS}`, { scopeTagId: TAG2 });
  assert.equal(r.status, 200);
  const audit = calls.find((c) => /INSERT INTO audit_events/.test(c.sql) && c.params[1] === 'POLICY_SET_UPDATE');
  const meta = audit.params[5];
  assert.equal(meta.scopeChanged, true);
  assert.equal(meta.oldScope.tagId, TAG_ID);
  assert.equal(meta.newScope.tagId, TAG2);
});
