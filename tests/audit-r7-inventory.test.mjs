// Audit round 7: inventory fixes. Approved rules cannot be widened through inventory edits (VLAN subnets, IoT
// addresses / tags), remove-backend-rules is admin-only, tag rules cannot move hosts into or out of a credential scope
// on behalf of a non-admin, port-less high-risk rules, IPv6 zone ids, template / backup editors, disabled discovered
// hosts, unique management IPs, the regex budget of tag-rule evaluations.
// Pure helpers plus route handlers run against a stubbed pg pool (no PostgreSQL needed).
// Run after `npm run build`: node --test tests/audit-r7-inventory.test.mjs
// (R7_API_DIST=<dir> points the test at another compiled apps/api dist.)
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { pathToFileURL } from 'node:url';

process.env.DATABASE_URL ||= 'postgres://segmentra:unused@127.0.0.1:1/unused';
process.env.JWT_SECRET ||= 'audit-r7-inventory-test-secret-0123456789';
process.env.SEGMENTRA_KEK_B64 ||= Buffer.alloc(32, 7).toString('base64');

const DIST = process.env.R7_API_DIST
  ? pathToFileURL(process.env.R7_API_DIST.replace(/\/?$/, '/')).href
  : new URL('../apps/api/dist/', import.meta.url).href;
const load = (p) => import(new URL(p, DIST).href);

const { pool } = await load('db/pool.js');
const { signJwt } = await load('services/jwt.js');
const ipUtils = await load('services/ip-utils.js');
const { isIpOrCidr, isCidrList } = await load('lib/rule-validation.js');
const { isPolicyVersionHighRisk, parseCidrForRisk } = await load('services/high-risk.js');
const tagEngine = await load('services/tag-rule-engine.js');
const backup = await load('services/backup.js');
const { templateEditors, TEMPLATE_EDIT_ACTIONS } = await load('services/template-engine.js');
const { DISCOVERED_HOST_DISABLED_NOTE } = await load('services/discovery.js');
const { hostsRouter } = await load('routes/inventory/hosts.js');
const { vlansRouter, VLAN_SUBNET_TOO_WIDE } = await load('routes/inventory/vlans.js');
const { iotAssetsRouter, iotIpAddress } = await load('routes/iot-assets.js');
const { discoveredDeviceAddress } = await load('routes/iot-extras.js');
const express = (await import('express')).default;

const OP_ID = '11111111-1111-4111-8111-111111111111';
const ADMIN_ID = '11111111-1111-4111-8111-222222222222';
const HOST_ID = '22222222-2222-4222-8222-222222222222';
const VLAN_ID = '33333333-3333-4333-8333-333333333333';
const SCOPED_TAG = '44444444-4444-4444-8444-444444444444';
const OTHER_TAG = '44444444-4444-4444-8444-555555555555';
const RULE_ID = '55555555-5555-4555-8555-555555555555';
const ASSET_ID = '66666666-6666-4666-8666-666666666666';
const tokens = {
  op: signJwt({ sub: 'op', roles: ['operator'], uid: OP_ID, tv: 0 }),
  admin: signJwt({ sub: 'adm', roles: ['admin'], uid: ADMIN_ID, tv: 0 })
};

/** Stub the pool (same shape as audit-r6-inventory): handler(sql, params) -> { rows, rowCount } | undefined. */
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

const settle = () => new Promise((res) => setTimeout(res, 40)); // background tag re-evaluation hits the stub
const isApprovedRefs = (sql) => /pv\.status = ANY\(\$3::text\[\]\)/.test(sql);
const doc = (data) => ({ apiVersion: 'segmentra.io/v1', kind: 'Backup', data: { settings: {}, vlans: [], tags: [], hosts: [], tagRules: [], iotAssets: [], policyTemplates: [], policySets: [], ...data } });

// --- 1a: VLAN subnets -------------------------------------------------------------------------------------------------

const vlanDb = ({ refs = 0, subnet = '10.20.0.0/24' } = {}) => (sql, params) => {
  if (/FROM vlans v WHERE v\.id = \$1 FOR UPDATE/.test(sql)) return { rows: [{ subnet, vlan_tag: 20, name: 'servers', is_management: false, in_discovery: false }] };
  if (isApprovedRefs(sql)) return { rows: [{ rules: params[0] === 'VLAN' ? refs : 0, policy_sets: refs ? ['prod-web'] : [] }] };
  if (/UPDATE vlans/.test(sql)) return { rows: [{ id: VLAN_ID, subnet: params[4], vlan_tag: 20, name: 'servers' }] };
  if (/INSERT INTO vlans/.test(sql)) return { rows: [{ id: VLAN_ID }] };
};

test('1a: the subnet of a VLAN used by approved / pending rules is admin-only to change', async () => {
  let calls = stubPool(vlanDb({ refs: 2 }));
  let r = await call('/api/vlans', vlansRouter, 'PUT', `/${VLAN_ID}`, { subnet: '10.0.0.0/8' });
  assert.equal(r.status, 403, JSON.stringify(r.body));
  assert.equal(r.body.error, 'vlan_subnet_in_approved_policy');
  assert.match(r.body.message, /"prod-web"/);
  assert.ok(!calls.some((c) => /UPDATE vlans/.test(c.sql)));
  const refs = calls.find((c) => isApprovedRefs(c.sql));
  assert.deepEqual(refs.params[2], ['APPROVED', 'DEPLOYED', 'PENDING_APPROVAL']);

  stubPool(vlanDb({ refs: 2 }));
  r = await call('/api/vlans', vlansRouter, 'PUT', `/${VLAN_ID}`, { subnet: '' });
  assert.equal(r.status, 403, 'clearing it is a change too');

  stubPool(vlanDb({ refs: 2 }));
  r = await call('/api/vlans', vlansRouter, 'PUT', `/${VLAN_ID}`, { subnet: '10.20.0.0/24', name: 'renamed' });
  assert.equal(r.status, 200, 'resending the unchanged subnet is fine');

  stubPool(vlanDb({ refs: 0 }));
  r = await call('/api/vlans', vlansRouter, 'PUT', `/${VLAN_ID}`, { subnet: '10.21.0.0/24' });
  assert.equal(r.status, 200, 'unreferenced VLANs stay operator-editable');

  stubPool(vlanDb({ refs: 2 }));
  r = await call('/api/vlans', vlansRouter, 'PUT', `/${VLAN_ID}`, { subnet: '10.21.0.0/24' }, 'admin');
  assert.equal(r.status, 200, 'admins may');
});

test('1a: a VLAN subnet covering every address is refused for everyone (create, update, backup)', async () => {
  for (const who of ['op', 'admin']) {
    let calls = stubPool(vlanDb());
    let r = await call('/api/vlans', vlansRouter, 'POST', '/', { vlanTag: 30, name: 'all', subnet: '0.0.0.0/0' }, who);
    assert.equal(r.status, 400);
    assert.deepEqual(r.body, { ...VLAN_SUBNET_TOO_WIDE });
    assert.ok(!calls.some((c) => /INSERT INTO vlans/.test(c.sql)));
    calls = stubPool(vlanDb());
    r = await call('/api/vlans', vlansRouter, 'PUT', `/${VLAN_ID}`, { subnet: '::/0' }, who);
    assert.equal(r.status, 400, who);
    assert.equal(r.body.error, 'vlan_subnet_too_wide');
    assert.ok(!calls.some((c) => /UPDATE vlans/.test(c.sql)));
  }
  const b = backup.parseBackupDocument(doc({ vlans: [{ vlanTag: 30, name: 'all', subnet: '0.0.0.0/0' }] }));
  assert.equal(b.document, undefined);
  assert.ok(b.problems.some((p) => p.path === 'data.vlans.0.subnet'), JSON.stringify(b.problems));
});

// --- 1b: IoT asset addresses and tags ---------------------------------------------------------------------------------

test('1b: IoT asset addresses broader than /16 (IPv4) or /48 (IPv6) are refused everywhere', () => {
  for (const bad of ['0.0.0.0/1', '128.0.0.0/1', '10.0.0.0/8', '10.0.0.0/15', '2001:db8::/32', '::/0', 'fe80::1%eth0']) {
    assert.equal(iotIpAddress.safeParse(bad).success, false, bad);
  }
  for (const [ok, stored] of [['10.1.0.0/16', '10.1.0.0/16'], ['192.168.10.5/8', '192.168.10.5'], ['2001:db8:1::/48', '2001:db8:1::/48'], ['10.0.0.7', '10.0.0.7']]) {
    assert.equal(iotIpAddress.parse(ok), stored, ok);
  }
  assert.ok(ipUtils.isIotAddressTooBroad('0.0.0.0/1'));
  assert.ok(!ipUtils.isIotAddressTooBroad('10.1.0.0/16'));
  const b = backup.parseBackupDocument(doc({ iotAssets: [{ name: 'half', ipAddress: '0.0.0.0/1' }, { name: 'other-half', ipAddress: '128.0.0.0/1' }] }));
  assert.equal(b.document, undefined);
  for (const p of ['data.iotAssets.0.ipAddress', 'data.iotAssets.1.ipAddress']) assert.ok(b.problems.some((x) => x.path === p), p);
  // discovery review import: one address, no prefix, no zone id
  assert.equal(discoveredDeviceAddress('192.168.10.5'), '192.168.10.5');
  for (const bad of ['192.168.10.0/24', 'fe80::1%eth0', '0.0.0.0', 'x']) assert.equal(discoveredDeviceAddress(bad), null, bad);
});

const iotDb = ({ assetRefs = 0, tagRefs = 0, tags = [] } = {}) => (sql, params) => {
  // (round 8: the update reads the row locked, with its VLAN and enabled flag)
  if (/SELECT ip_address(, vlan_id::text AS vlan_id, enabled)? FROM iot_assets WHERE id = \$1/.test(sql)) return { rows: [{ ip_address: '192.168.10.5', vlan_id: null, enabled: true }] };
  if (/SELECT tag_id::text AS id FROM iot_asset_tags/.test(sql)) return { rows: tags.map((id) => ({ id })) };
  if (isApprovedRefs(sql)) {
    const n = params[0] === 'IOT_ASSET' ? assetRefs : params[0] === 'TAG' ? tagRefs : 0;
    return { rows: [{ rules: n, policy_sets: n ? ['ot-line-1'] : [] }] };
  }
  if (/UPDATE iot_assets/.test(sql)) return { rows: [{ id: ASSET_ID, name: 'plc', ip_address: params[8] }] };
  if (/INSERT INTO iot_asset_tags|DELETE FROM iot_asset_tags/.test(sql)) return { rowCount: 1 };
};

test('1b: changing the address of an IoT asset used by approved rules is admin-only', async () => {
  let calls = stubPool(iotDb({ assetRefs: 1 }));
  let r = await call('/api/iot-assets', iotAssetsRouter, 'PUT', `/${ASSET_ID}`, { ipAddress: '10.0.0.0/16' });
  assert.equal(r.status, 403, JSON.stringify(r.body));
  assert.equal(r.body.error, 'iot_address_in_approved_policy');
  assert.ok(!calls.some((c) => /UPDATE iot_assets/.test(c.sql)));

  // through a tag of the asset that FORWARD rules use
  calls = stubPool(iotDb({ tagRefs: 1, tags: [OTHER_TAG] }));
  r = await call('/api/iot-assets', iotAssetsRouter, 'PUT', `/${ASSET_ID}`, { ipAddress: '192.168.10.6' });
  assert.equal(r.status, 403);
  assert.match(calls.find((c) => isApprovedRefs(c.sql) && c.params[0] === 'TAG').sql, /pr\.direction = 'FORWARD'/);

  stubPool(iotDb({ assetRefs: 1 }));
  r = await call('/api/iot-assets', iotAssetsRouter, 'PUT', `/${ASSET_ID}`, { ipAddress: '192.168.10.5/32', zone: 'line-2' });
  assert.equal(r.status, 200, 'the same address in another spelling is no change');
  stubPool(iotDb({ assetRefs: 1 }));
  r = await call('/api/iot-assets', iotAssetsRouter, 'PUT', `/${ASSET_ID}`, { zone: 'line-2' });
  assert.equal(r.status, 200, 'other fields stay operator-editable');
  stubPool(iotDb({ assetRefs: 1 }));
  r = await call('/api/iot-assets', iotAssetsRouter, 'PUT', `/${ASSET_ID}`, { ipAddress: '10.0.0.0/16' }, 'admin');
  assert.equal(r.status, 200, 'admins may');
});

test('1b: adding / removing a tag that approved FORWARD rules use on an IoT asset is admin-only', async () => {
  let calls = stubPool(iotDb({ tagRefs: 3 }));
  let r = await call('/api/iot-assets', iotAssetsRouter, 'POST', `/${ASSET_ID}/tags`, { tagId: OTHER_TAG });
  assert.equal(r.status, 403);
  assert.equal(r.body.error, 'iot_tag_in_approved_policy');
  assert.ok(!calls.some((c) => /INSERT INTO iot_asset_tags/.test(c.sql)));
  calls = stubPool(iotDb({ tagRefs: 3 }));
  r = await call('/api/iot-assets', iotAssetsRouter, 'DELETE', `/${ASSET_ID}/tags/${OTHER_TAG}`);
  assert.equal(r.status, 403);
  assert.ok(!calls.some((c) => /DELETE FROM iot_asset_tags/.test(c.sql)));
  stubPool(iotDb({ tagRefs: 0 }));
  r = await call('/api/iot-assets', iotAssetsRouter, 'POST', `/${ASSET_ID}/tags`, { tagId: OTHER_TAG });
  assert.equal(r.status, 200, 'unused tags stay operator-editable');
  stubPool(iotDb({ tagRefs: 3 }));
  r = await call('/api/iot-assets', iotAssetsRouter, 'POST', `/${ASSET_ID}/tags`, { tagId: OTHER_TAG }, 'admin');
  assert.equal(r.status, 200, 'admins may');
});

// --- 2: remove-backend-rules -----------------------------------------------------------------------------------------

test('2: removing a previous backend\'s rules is admin-only', async () => {
  const calls = stubPool(() => {});
  const r = await call('/api', hostsRouter, 'POST', `/${HOST_ID}/firewall/remove-backend-rules`, { backend: 'nftables' });
  assert.equal(r.status, 403);
  assert.equal(r.body.error, 'forbidden');
  assert.ok(!calls.some((c) => /FROM hosts/.test(c.sql)), 'refused before reading the host');
  stubPool(() => {});
  const a = await call('/api', hostsRouter, 'POST', `/${HOST_ID}/firewall/remove-backend-rules`, { backend: 'nftables' }, 'admin');
  assert.equal(a.status, 404, 'admins get through (unknown host here)');
});

// --- 3: tag rules vs. credential scopes ------------------------------------------------------------------------------

const prodRule = { id: RULE_ID, tag_id: SCOPED_TAG, name: 'prod-ssh', enabled: true, criteria: { logic: 'AND', conditions: [{ field: 'environment', operator: 'equals', value: 'prod' }] } };

/** A host whose environment / enabled flag change when the route writes them; a tag rule assigns the scoped tag to prod hosts. */
function ruleDb({ enabledBefore = true, envBefore = null, envAfter = 'prod', storedTags = [] } = {}) {
  const state = { enabled: enabledBefore, env: envBefore };
  return (sql, params) => {
    if (/FROM tag_rules ORDER BY priority/.test(sql)) return { rows: [prodRule] };
    if (/SELECT id, name FROM tags ORDER BY id/.test(sql)) return { rows: [{ id: SCOPED_TAG, name: 'ssh-prod' }, { id: OTHER_TAG, name: 'web' }] };
    if (/AS tag_ids/.test(sql)) {
      assert.match(sql, /h\.enabled = true/, 'tag rules only evaluate enabled hosts');
      if (!state.enabled) return { rows: [] };
      return { rows: [{ id: HOST_ID, hostname: 'web1', mgmt_ip: '10.0.0.5', vlan_id: null, vlan_tag: null, os_family: null, environment: state.env, firewall_backend: 'auto', tag_ids: storedTags.map((t) => t.id), tag_names: storedTags.map((t) => t.name), tags: storedTags }] };
    }
    if (/SELECT DISTINCT scope_id::text AS id FROM ssh_credentials/.test(sql)) return { rows: params[1].includes(SCOPED_TAG) ? [{ id: SCOPED_TAG }] : [] };
    if (/FROM hosts WHERE id = \$1 FOR UPDATE/.test(sql) && /swarm_cluster/.test(sql)) return { rows: [{ id: HOST_ID, hostname: 'web1', vlan_id: null, enabled: state.enabled, environment: state.env, firewall_backend: 'auto' }] };
    if (/UPDATE hosts SET enabled/.test(sql)) { state.enabled = params[0]; return { rows: [{ id: HOST_ID }] }; }
    if (/UPDATE hosts/.test(sql)) { state.env = envAfter; if (params[8] === true) state.enabled = true; return { rows: [{ id: HOST_ID, hostname: 'web1', environment: state.env }] }; }
    if (/FROM hosts h\s+LEFT JOIN vlans/.test(sql)) return { rows: [{ id: HOST_ID, hostname: 'web1' }] };
  };
}

test('3: an operator edit that makes a tag rule assign a credential-scoped tag is refused', async () => {
  let calls = stubPool(ruleDb());
  let r = await call('/api', hostsRouter, 'PUT', `/${HOST_ID}`, { environment: 'prod' });
  assert.equal(r.status, 403, JSON.stringify(r.body));
  assert.equal(r.body.error, 'credential_scope_change_requires_admin');
  assert.match(r.body.message, /tag rule "prod-ssh" assign tag "ssh-prod" to host "web1", which an SSH credential is scoped to/);
  assert.ok(!calls.some((c) => c.sql === 'COMMIT'));
  assert.equal(calls.filter((c) => c.sql === 'ROLLBACK').length, 1);

  calls = stubPool(ruleDb());
  r = await call('/api', hostsRouter, 'PUT', `/${HOST_ID}`, { environment: 'prod' }, 'admin');
  assert.equal(r.status, 200, 'admin writes keep working');
  assert.ok(!calls.some((c) => c.via === 'client' && /FROM tag_rules/.test(c.sql)), 'no dry run for admins');
  await settle();

  // A change that was already pending before the write (stale state, not the operator's doing) does not block.
  stubPool(ruleDb({ envBefore: 'prod', envAfter: 'prod' }));
  r = await call('/api', hostsRouter, 'PUT', `/${HOST_ID}`, { osFamily: 'debian' });
  assert.equal(r.status, 200, JSON.stringify(r.body));
  await settle();

  // Removal: the host carries the scoped tag by rule and the edit makes the rule stop matching.
  stubPool(ruleDb({ envBefore: 'prod', envAfter: 'staging', storedTags: [{ id: SCOPED_TAG, name: 'ssh-prod', source: 'rule', ruleId: RULE_ID }] }));
  r = await call('/api', hostsRouter, 'PUT', `/${HOST_ID}`, { environment: 'staging' });
  assert.equal(r.status, 403);
  assert.match(r.body.message, /remove tag "ssh-prod" from host "web1"/);
});

test('3: enabling hosts (bulk) is guarded too; disabled hosts are not evaluated', async () => {
  let calls = stubPool(ruleDb({ enabledBefore: false, envBefore: 'prod', envAfter: 'prod' }));
  let r = await call('/api', hostsRouter, 'POST', '/bulk/set-enabled', { hostIds: [HOST_ID], enabled: true });
  assert.equal(r.status, 403, JSON.stringify(r.body));
  assert.equal(r.body.error, 'credential_scope_change_requires_admin');
  assert.ok(!calls.some((c) => c.sql === 'COMMIT'));
  calls = stubPool(ruleDb({ enabledBefore: false, envBefore: 'prod', envAfter: 'prod' }));
  r = await call('/api', hostsRouter, 'POST', '/bulk/set-enabled', { hostIds: [HOST_ID], enabled: true }, 'admin');
  assert.equal(r.status, 200);
  await settle();
  calls = stubPool(ruleDb({ enabledBefore: true, envBefore: 'prod', envAfter: 'prod' }));
  r = await call('/api', hostsRouter, 'POST', '/bulk/set-enabled', { hostIds: [HOST_ID], enabled: false });
  assert.equal(r.status, 200, 'disabling freezes the tags: nothing new is pending');
  await settle();
});

test('3: pending rule-tag changes (pure part) and the "new since" diff', () => {
  const host = { id: 'h1', hostname: 'web1', mgmt_ip: '10.0.0.5', vlan_id: null, vlan_tag: null, os_family: null, environment: 'prod', firewall_backend: null, tag_ids: [], tag_names: [], tags: [] };
  const names = new Map([['T', 'ssh-prod']]);
  const rules = [{ id: 'r1', tag_id: 'T', name: 'prod-ssh', enabled: true, criteria: prodRule.criteria }];
  const m = tagEngine.computeRuleMatches(rules, [host], names, new tagEngine.RegexMatcher()).matchedByRule;
  const pending = tagEngine.computePendingRuleTagChanges(rules, [host], names, m);
  assert.deepEqual(pending.map((c) => [c.hostId, c.tagId, c.change, c.ruleName]), [['h1', 'T', 'assign', 'prod-ssh']]);
  // a manual copy of the tag satisfies the rule: nothing to assign
  const manual = { ...host, tags: [{ id: 'T', name: 'ssh-prod', source: 'manual', ruleId: null }] };
  assert.deepEqual(tagEngine.computePendingRuleTagChanges(rules, [manual], names, m), []);
  assert.deepEqual(tagEngine.newRuleTagChanges(pending, pending), []);
  assert.equal(tagEngine.newRuleTagChanges([], pending).length, 1);
  assert.equal(tagEngine.ruleDrivenScopeChangeBody(pending[0]).error, 'credential_scope_change_requires_admin');
});

// --- 4: high risk ----------------------------------------------------------------------------------------------------

function riskDb(rule, { mgmt = true } = {}) {
  return {
    query: async (sql) => {
      if (/FROM policy_versions/.test(sql)) return { rows: [{ interface_scope_type: 'INTERFACE_ROLE' }] };
      if (/FROM policy_rules/.test(sql)) return { rows: [{ action: 'ALLOW', protocol: 'tcp', ports: null, source_type: 'CIDR', source_value: '10.1.2.0/24', direction: 'IN', destination_type: null, destination_value: null, ...rule }] };
      if (/management_vlan_id/.test(sql)) return { rows: mgmt ? [{ value: VLAN_ID }] : [] };
      if (/FROM vlans/.test(sql)) return { rows: [{ subnet: '10.250.0.0/24' }] };
      return { rows: [] };
    }
  };
}
const risky = (rule, o) => isPolicyVersionHighRisk({ policyVersionId: 'v', db: riskDb(rule, o) });

test('4: rules without ports open the sensitive ports and are high-risk', async () => {
  const TAG = { source_type: 'TAG', source_value: OTHER_TAG };
  assert.equal(await risky({ ...TAG, protocol: 'tcp', ports: null }), true, 'tcp without ports from a TAG');
  assert.equal(await risky({ ...TAG, protocol: 'tcp', ports: '' }), true, 'empty ports');
  assert.equal(await risky({ ...TAG, protocol: 'any', ports: null }), true, 'any from a TAG');
  assert.equal(await risky({ source_type: 'VLAN', source_value: VLAN_ID, protocol: 'tcp', ports: '1-65535' }), true, 'wide range from a VLAN');
  assert.equal(await risky({ protocol: 'any' }), true, 'any from a non-management CIDR');
  assert.equal(await risky({ protocol: 'tcp', ports: null }), true, 'tcp without ports from a non-management CIDR');
  assert.equal(await risky({ direction: 'FORWARD', source_value: '10.0.0.0/16', protocol: 'tcp', ports: '443', destination_type: 'CIDR', destination_value: 'any' }), true, 'FORWARD /16 to any');
  assert.equal(await risky({ direction: 'FORWARD', source_value: '10.0.0.0/16', protocol: 'udp', ports: '53', destination_type: 'CIDR', destination_value: '172.16.0.0/12' }), true, 'FORWARD /16 to a /12');

  // still fine
  assert.equal(await risky({ ...TAG, protocol: 'tcp', ports: '443' }), false, 'tcp/443 from a TAG');
  assert.equal(await risky({ ...TAG, protocol: 'udp', ports: null }), false, 'udp opens no (tcp) sensitive port');
  assert.equal(await risky({ protocol: 'tcp', ports: null, source_value: '10.250.0.0/24' }), false, 'all tcp from the management VLAN');
  assert.equal(await risky({ protocol: 'any', ports: null, direction: 'OUT' }), false, 'outbound any (no management access to this host)');
  assert.equal(await risky({ direction: 'FORWARD', source_value: '10.0.1.0/24', protocol: 'tcp', ports: '443', destination_type: 'CIDR', destination_value: '10.0.2.0/24' }), false, 'FORWARD between two /24s');
  assert.equal(await risky({ action: 'DENY', ...TAG, protocol: 'any' }), false, 'DENY never opens anything');
});

// --- 5: IPv6 zone ids ------------------------------------------------------------------------------------------------

test('5: IPv6 zone ids are refused by every IP/CIDR validator and never throw', () => {
  for (const v of ['fe80::1%eth0', 'fe80::1%eth0/64', 'fe80::%eth0/64', 'fe80::%25eth0']) {
    assert.equal(isIpOrCidr(v), false, v);
    assert.equal(isCidrList(v), false, v);
    assert.equal(ipUtils.parseCidr(v), null, v);
    assert.equal(ipUtils.isValidCidr(v), false, v);
    assert.equal(ipUtils.isValidIp(v), false, v);
    assert.equal(ipUtils.isUsableHostAddress(v), false, v);
    assert.equal(parseCidrForRisk(v), null, v);
  }
  assert.equal(ipUtils.cidrContains('fe80::%eth0/64', 'fe80::1'), false);
  assert.ok(ipUtils.isValidCidr('fe80::/64') && isIpOrCidr('fe80::1'), 'plain IPv6 still valid');
  assert.match(tagEngine.validateCriteria({ logic: 'AND', conditions: [{ field: 'mgmt_ip', operator: 'in_cidr', value: 'fe80::%eth0/64' }] })[0], /not a valid CIDR/);
  // a stored bad value matches nothing instead of failing the whole reconciliation
  const origWarn = console.warn; console.warn = () => {};
  try {
    const host = { id: 'h', hostname: 'h', mgmt_ip: 'fe80::1', vlan_id: null, vlan_tag: null, os_family: null, environment: null, firewall_backend: null, tag_ids: [], tag_names: [] };
    assert.equal(tagEngine.evaluateCriteria({ logic: 'AND', conditions: [{ field: 'mgmt_ip', operator: 'in_cidr', value: 'fe80::%eth0/64' }] }, host), false);
    assert.equal(tagEngine.evaluateCriteria({ logic: 'OR', conditions: [{ field: 'mgmt_ip', operator: 'in_cidr', value: 'fe80::%eth0/64' }, { field: 'hostname', operator: 'equals', value: 'h' }] }, host), true);
  } finally { console.warn = origWarn; }
});

test('5: backup import validates tag-rule criteria like the tag-rules route', () => {
  const b = backup.parseBackupDocument(doc({
    tags: [{ name: 't' }],
    tagRules: [{ name: 'r', tag: 't', criteria: { logic: 'AND', conditions: [
      { field: 'mgmt_ip', operator: 'in_cidr', value: 'fe80::%eth0/64' },
      { field: 'password', operator: 'eval', value: 'x' }
    ] } }]
  }));
  assert.equal(b.document, undefined);
  const paths = b.problems.map((p) => p.path);
  for (const p of ['data.tagRules.0.criteria', 'data.tagRules.0.criteria.conditions.1.field', 'data.tagRules.0.criteria.conditions.1.operator']) assert.ok(paths.includes(p), `${p} in ${JSON.stringify(paths)}`);
  const ok = backup.parseBackupDocument(doc({ tags: [{ name: 't' }], tagRules: [{ name: 'r', tag: 't', criteria: { logic: 'AND', conditions: [{ field: 'mgmt_ip', operator: 'in_cidr', value: '10.0.0.0/8' }] } }] }));
  assert.ok(ok.document, JSON.stringify(ok.problems));
});

// --- 6: separation of duties -----------------------------------------------------------------------------------------

test('6: every user who ever edited a template counts as an editor of versions made from it', async () => {
  const A = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa', B = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb', C = 'cccccccc-cccc-4ccc-8ccc-cccccccccccc';
  let seen;
  const db = { query: async (sql, params) => { seen = { sql, params }; return { rows: [{ id: B }, { id: A }] }; } };
  const editors = await templateEditors(db, 'tpl-id', { created_by: A, updated_by: C });
  assert.deepEqual(editors.sort(), [A, B, C].sort());
  assert.match(seen.sql, /entity_type = 'policy_template'/);
  assert.deepEqual(seen.params[1], TEMPLATE_EDIT_ACTIONS);
  for (const a of ['TEMPLATE_CREATE', 'TEMPLATE_UPDATE', 'TEMPLATE_RULE_CREATE', 'TEMPLATE_RULE_UPDATE', 'TEMPLATE_RULE_DELETE']) assert.ok(TEMPLATE_EDIT_ACTIONS.includes(a), a);
  assert.ok(!TEMPLATE_EDIT_ACTIONS.includes('TEMPLATE_INSTANTIATE'));
});

test('6: backup import records the importer as editor of PENDING_APPROVAL versions too', () => {
  const src = readFileSync(new URL('services/backup.js', DIST), 'utf8');
  assert.match(src, /imp\.status === 'PENDING_APPROVAL'\)\s*\{\s*await recordPolicyVersionEditor/);
});

// --- 7: discovery ----------------------------------------------------------------------------------------------------

test('7: discovered hosts are added disabled, with a note, and are not tag-evaluated', async () => {
  const src = readFileSync(new URL('services/discovery.js', DIST), 'utf8');
  // enabled is the literal false; $6 is the profile's project choice (migration 067)
  assert.match(src, /VALUES \(\$1, \$2, \$3, \$4, \$5, false, \$6\) RETURNING id/);
  assert.doesNotMatch(src, /evaluateHostAgainstRules/);
  assert.match(DISCOVERED_HOST_DISABLED_NOTE, /added disabled/);
  // Disabled hosts are not part of any evaluation (dry run included).
  const sqls = [];
  const db = { query: async (sql) => { sqls.push(sql); return { rows: [] }; } };
  assert.deepEqual(await tagEngine.pendingRuleTagChanges(db, { hostIds: [HOST_ID] }), []);
  assert.ok(sqls.some((s) => /AS tag_ids/.test(s) && /h\.enabled = true AND h\.id = ANY/.test(s)), sqls.join('\n'));
});

// --- 8: unique management IPs ----------------------------------------------------------------------------------------

const takenDb = (extra) => (sql, params) => {
  if (/host\(mgmt_ip\) = host\(\$1::inet\)/.test(sql)) return { rows: [{ hostname: 'old-web' }] };
  if (/FROM hosts WHERE id = \$1 FOR UPDATE/.test(sql) && /swarm_cluster/.test(sql)) return { rows: [{ id: HOST_ID, hostname: 'web1', vlan_id: null }] };
  if (/INSERT INTO hosts/.test(sql)) return { rows: [{ id: HOST_ID }] };
  if (/UPDATE hosts/.test(sql)) return { rows: [{ id: HOST_ID, hostname: 'web1' }] };
  return extra?.(sql, params);
};

/** Stub: "old-web" holds 10.0.0.5 on SSH port 22 only (the duplicate check is per address AND port). */
const takenOn22 = (sql, params) => {
  if (/host\(mgmt_ip\) = host\(\$1::inet\)/.test(sql)) return { rows: params[1] === 22 ? [{ hostname: 'old-web' }] : [] };
  if (/FROM hosts WHERE id = \$1 FOR UPDATE/.test(sql) && /swarm_cluster/.test(sql)) {
    return { rows: [{ id: HOST_ID, hostname: 'web1', vlan_id: null, mgmt_ip: '10.0.0.5', ssh_port: 2201 }] };
  }
  if (/FROM hosts WHERE lower\(hostname\)/.test(sql)) return { rows: [] };
  if (/WHERE h\.id = \$1/.test(sql)) return { rows: [{ id: HOST_ID, hostname: 'web2', mgmt_ip: '10.0.0.5', ssh_port: 2202 }] };
  if (/INSERT INTO hosts/.test(sql)) return { rows: [{ id: HOST_ID, hostname: 'web2' }] };
  if (/UPDATE hosts/.test(sql)) return { rows: [{ id: HOST_ID, hostname: 'web1' }] };
  return undefined;
};

test('8b: the same management IP with another SSH port is allowed (port forwards); moving onto a taken port is refused', async () => {
  let calls = stubPool(takenOn22);
  let r = await call('/api', hostsRouter, 'POST', '/', { hostname: 'web2', mgmtIp: '10.0.0.5', sshPort: 2202 }, 'admin');
  assert.notEqual(r.status, 409, JSON.stringify(r.body));
  assert.ok(calls.some((c) => /INSERT INTO hosts/.test(c.sql)), 'the host is created');

  calls = stubPool(takenOn22);
  r = await call('/api', hostsRouter, 'POST', '/', { hostname: 'web2', mgmtIp: '10.0.0.5' }, 'admin');
  assert.equal(r.status, 409, 'no sshPort means 22, which old-web uses');
  assert.equal(r.body.error, 'mgmt_ip_taken');

  // web1 is 10.0.0.5:2201; changing only its port to 22 lands on old-web's SSH target.
  calls = stubPool(takenOn22);
  r = await call('/api', hostsRouter, 'PUT', `/${HOST_ID}`, { sshPort: 22 }, 'admin');
  assert.equal(r.status, 409, JSON.stringify(r.body));
  const q = calls.find((c) => /host\(mgmt_ip\) = host\(\$1::inet\)/.test(c.sql));
  assert.deepEqual(q.params, ['10.0.0.5', 22, HOST_ID], 'the current address with the new port');
  assert.ok(!calls.some((c) => /UPDATE hosts/.test(c.sql)));

  calls = stubPool(takenOn22);
  r = await call('/api', hostsRouter, 'PUT', `/${HOST_ID}`, { sshPort: 2203 }, 'admin');
  assert.notEqual(r.status, 409, JSON.stringify(r.body));

  calls = stubPool(takenOn22);
  r = await call('/api', hostsRouter, 'POST', '/bulk/import', { csvData: 'hostname,mgmt_ip,ssh_port\nweb2,10.0.0.5,2202\nweb3,10.0.0.5,22' }, 'admin');
  assert.equal(r.status, 200);
  assert.equal(r.body.results[0].success, true, JSON.stringify(r.body.results[0]));
  assert.equal(r.body.results[1].success, false);
  assert.match(r.body.results[1].error, /already uses this management IP and SSH port/);
});

test('8: a management IP already used by another host is refused (create, update, CSV, backup)', async () => {
  let calls = stubPool(takenDb());
  let r = await call('/api', hostsRouter, 'POST', '/', { hostname: 'web2', mgmtIp: '10.0.0.5' }, 'admin');
  assert.equal(r.status, 409, JSON.stringify(r.body));
  assert.equal(r.body.error, 'mgmt_ip_taken');
  assert.match(r.body.message, /"old-web"/);
  assert.ok(!calls.some((c) => /INSERT INTO hosts/.test(c.sql)));

  calls = stubPool(takenDb());
  r = await call('/api', hostsRouter, 'PUT', `/${HOST_ID}`, { mgmtIp: '10.0.0.5' }, 'admin');
  assert.equal(r.status, 409);
  assert.equal(r.body.error, 'mgmt_ip_taken');
  const q = calls.find((c) => /host\(mgmt_ip\) = host\(\$1::inet\)/.test(c.sql));
  assert.deepEqual(q.params, ['10.0.0.5', 22, HOST_ID], 'same address and SSH port; the host itself does not count');
  assert.ok(!calls.some((c) => /UPDATE hosts/.test(c.sql)));

  calls = stubPool(takenDb());
  r = await call('/api', hostsRouter, 'POST', '/bulk/import', { csvData: 'hostname,mgmt_ip\nweb2,10.0.0.5' }, 'admin');
  assert.equal(r.status, 200);
  assert.equal(r.body.results[0].success, false);
  assert.match(r.body.results[0].error, /already uses this management IP/);
  assert.ok(!calls.some((c) => /INSERT INTO hosts/.test(c.sql)));

  const b = backup.parseBackupDocument(doc({ hosts: [{ hostname: 'a', mgmtIp: '10.0.0.5' }, { hostname: 'b', mgmtIp: '10.0.0.5' }, { hostname: 'c', mgmtIp: '2001:db8::1' }, { hostname: 'd', mgmtIp: '2001:DB8:0::1' }] }));
  assert.equal(b.document, undefined);
  assert.equal(b.problems.filter((p) => /same management IP/.test(p.message)).length, 2, JSON.stringify(b.problems));
  await settle();
});

// --- 9: regex budget -------------------------------------------------------------------------------------------------

test('9: the regex work of one evaluation is capped (time and pattern count)', () => {
  const spent = new tagEngine.RegexMatcher(0);
  assert.equal(spent.test('^web', 'web-1'), false, 'no budget left: matches nothing');
  assert.equal(spent.test('^db', 'db-1'), false);
  assert.equal(spent.problems.length, 1, 'reported once');
  assert.match(spent.problems[0], /time budget/);

  const few = new tagEngine.RegexMatcher(500, 1);
  assert.equal(few.test('^web', 'web-1'), true);
  assert.equal(few.test('^db', 'db-1'), false, 'pattern over the cap matches nothing');
  assert.match(few.problems[0], /distinct regex patterns/);

  const many = Array.from({ length: tagEngine.MAX_REGEX_CONDITIONS_PER_RULE + 1 }, (_, i) => ({ field: 'hostname', operator: 'matches', value: `^h${i}$` }));
  assert.ok(tagEngine.validateCriteria({ logic: 'OR', conditions: many }).some((p) => /at most 10 "matches"/.test(p)));
  assert.equal(tagEngine.REGEX_EVALUATION_BUDGET_MS, 500);
});
