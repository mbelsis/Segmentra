// Audit round 9: recommendations, learning flows, inventory imports, IoT protection, tag-rule regexes, backup import,
// troubleshoot reads and credential visibility.
//  - a flow to port 0 (or without a port) never becomes a rule without ports; de-duplication looks at the host's
//    current ruleset only, ignores DENY rules and understands port ranges; confidence counts all flows of a rule;
//    a truncated session is reported as a warning; peer addresses are resolved in batches
//  - flows are not keyed by the ephemeral source port of tcp/udp
//  - viewers get recommendations without the captured traffic; the list is paged
//  - an operator cannot change or clear the address of an IoT asset whose protection is in effect
//  - CSV import: unknown tag names do not wipe manual tags; the SSH target is not changed during a session; the
//    audit event records old and new SSH targets
//  - a regex that is slow per hostname (b+c?b+c?d) is refused at save time; ordinary patterns are not
//  - a backup version that lost a rule, is empty or fails the submit checks is imported as DRAFT
//  - GET /troubleshoot/hosts/:id/policies and /policies/by-ip are bounded
//  - discovery profiles hide SSH credential details from non-admins
//  - a failed SSH credential insert removes the secrets it stored
// Route handlers run against a stubbed pg pool (no PostgreSQL needed).
// Run after `npm run build`: node --test tests/audit-r9-inventory.test.mjs
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { pathToFileURL } from 'node:url';

process.env.DATABASE_URL ||= 'postgres://segmentra:unused@127.0.0.1:1/unused';
process.env.JWT_SECRET ||= 'audit-r9-inventory-test-secret-0123456789';
process.env.SEGMENTRA_KEK_B64 ||= Buffer.alloc(32, 7).toString('base64');

const DIST = process.env.R9_API_DIST
  ? pathToFileURL(process.env.R9_API_DIST.replace(/\/?$/, '/')).href
  : new URL('../apps/api/dist/', import.meta.url).href;
const load = (p) => import(new URL(p, DIST).href);

// As in the API (index.ts): a rejected async route handler goes to the error middleware.
await load('lib/async-errors.js');
const { pool } = await load('db/pool.js');
const { signJwt } = await load('services/jwt.js');
const engine = await load('services/recommendation-engine.js');
const logParser = await load('services/log-parser.js');
const tagEngine = await load('services/tag-rule-engine.js');
const backup = await load('services/backup.js');
const { recommendationsRouter, redactRecommendation } = await load('routes/recommendations.js');
const { hostsRouter } = await load('routes/inventory/hosts.js');
const { discoveryRouter, profileForRole } = await load('routes/inventory/discovery.js');
const { iotAssetsRouter } = await load('routes/iot-assets.js');
const { troubleshootRouter, HOST_POLICIES_DEFAULT_LIMIT, BY_IP_MAX_SCANNED_RULES } = await load('routes/troubleshoot.js');
const { sshCredentialsRouter } = await load('routes/ssh-credentials.js');
const express = (await import('express')).default;

const USERS = {
  viewer: { id: '11111111-1111-4111-8111-000000000001', name: 'view', role: 'viewer' },
  op: { id: '11111111-1111-4111-8111-000000000002', name: 'op', role: 'operator' },
  admin: { id: '11111111-1111-4111-8111-000000000003', name: 'adm', role: 'admin' }
};
const tokens = Object.fromEntries(
  Object.entries(USERS).map(([k, u]) => [k, signJwt({ sub: u.name, roles: [u.role], uid: u.id, tv: 0 })])
);
const HOST_ID = '22222222-2222-4222-8222-222222222222';
const SESSION_ID = '33333333-3333-4333-8333-333333333333';
const ASSET_ID = '66666666-6666-4666-8666-666666666aaa';
const TAG_ID = '44444444-4444-4444-8444-444444444444';

const origQuery = pool.query;
const origConnect = pool.connect;
function stubPool(handler) {
  const calls = [];
  const run = async (sql, params = [], via) => {
    const text = typeof sql === 'string' ? sql : sql.text;
    calls.push({ sql: text, params, via });
    if (/FROM users u/.test(text) && /user_roles/.test(text)) {
      const u = Object.values(USERS).find((x) => x.id === params[0]);
      return { rows: u ? [{ id: u.id, username: u.name, is_active: true, token_version: 0, roles: [u.role] }] : [], rowCount: u ? 1 : 0 };
    }
    const r = (await handler(text, params)) ?? {};
    return { rows: r.rows ?? [], rowCount: r.rowCount ?? (r.rows ?? []).length };
  };
  pool.query = (sql, params) => run(sql, params, 'pool');
  pool.connect = async () => ({ query: (sql, params) => run(sql, params, 'client'), release() {} });
  return calls;
}
test.after(() => { pool.query = origQuery; pool.connect = origConnect; });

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

// --- 1 / 8: recommendation rules ---------------------------------------------------------------------------------------

test('1: only ports 1-65535 can be named in a rule; port lists and ranges are understood', () => {
  for (const bad of [0, -1, 65536, 1.5, null, undefined, '80', NaN]) assert.equal(engine.isRulePort(bad), false, String(bad));
  assert.equal(engine.isRulePort(1), true);
  assert.equal(engine.isRulePort(65535), true);

  assert.equal(engine.rulePortsCover(null, 443), true, 'no ports = every port');
  assert.equal(engine.rulePortsCover('80,443', 443), true);
  assert.equal(engine.rulePortsCover('80,443', 8443), false);
  assert.equal(engine.rulePortsCover('8000-9000', 8443), true, 'ranges');
  assert.equal(engine.rulePortsCover('22, 8000-9000', 9001), false);
  assert.equal(engine.rulePortsCover('80', null), false);
});

test('8: only an ALLOW rule of the current ruleset covers observed traffic', () => {
  const observed = { direction: 'IN', protocol: 'tcp', port: 8443, sourceType: 'CIDR', sourceValue: '10.1.2.3/32' };
  const rule = (o) => ({ action: 'ALLOW', direction: 'IN', protocol: 'tcp', ports: '8443', source_type: 'CIDR', source_value: '10.1.2.3/32', ...o });
  assert.equal(engine.coveredByDeployedRule([rule({})], observed), true);
  assert.equal(engine.coveredByDeployedRule([rule({ action: 'DENY' })], observed), false, 'a DENY rule does not allow the flow');
  assert.equal(engine.coveredByDeployedRule([rule({ ports: '8000-9000' })], observed), true, 'port range');
  assert.equal(engine.coveredByDeployedRule([rule({ ports: '80,443' })], observed), false);
  assert.equal(engine.coveredByDeployedRule([rule({ direction: 'OUT' })], observed), false);
  assert.equal(engine.coveredByDeployedRule([rule({ direction: 'BOTH', protocol: 'any', ports: null })], observed), true);
  assert.equal(engine.coveredByDeployedRule([rule({ source_value: '10.1.2.4/32' })], observed), false);
  assert.equal(engine.coveredByDeployedRule([], observed), false);
});

test('2: confidence counts every flow of the rule, not the first one', () => {
  assert.equal(engine.calculateConfidence(1, false, false), 50);
  assert.equal(engine.calculateConfidence(3, false, false), 55);
  assert.equal(engine.calculateConfidence(10, false, false), 60);
  assert.equal(engine.calculateConfidence(100, true, true), 100);
});

function recommendationDb({ flows, logData = {}, deployed = [] }) {
  return (sql, params) => {
    if (/FROM firewall_audit_sessions WHERE id = \$1/.test(sql)) {
      return { rows: [{ id: SESSION_ID, host_id: HOST_ID, log_data: { flows, ...logData } }] };
    }
    if (/FROM policy_rules pr/.test(sql) && /deployment_hosts dh/.test(sql)) return { rows: deployed };
    if (/FROM vlans WHERE subnet IS NOT NULL/.test(sql)) return { rows: [] };
    if (/FROM unnest\(\$1::text\[\]\) AS i\(ip\)/.test(sql)) return { rows: [] };
    if (/SELECT id FROM hosts WHERE id = \$1 FOR UPDATE/.test(sql)) return { rows: [{ id: HOST_ID }] };
    if (/SELECT recommended_rules FROM policy_recommendations/.test(sql)) return { rows: [] };
    if (/INSERT INTO policy_recommendations/.test(sql)) return { rows: [{ id: 'rec-1' }] };
    return { rows: [], rowCount: params ? 0 : 0 };
  };
}
const flow = (o) => ({ direction: 'IN', sourceIp: '10.1.2.3', destinationIp: '10.0.0.5', protocol: 'tcp', destinationPort: 443, count: 1, firstSeen: 'x', lastSeen: 'x', established: false, ...o });

test('1 / 2: a flow to port 0 never becomes an any-port rule; truncation is a warning; addresses are resolved in batches', async () => {
  const flows = [
    flow({ destinationPort: 0, sourceIp: '198.51.100.7' }),
    flow({ destinationPort: undefined, protocol: 'udp', sourceIp: '198.51.100.8' }),
    ...Array.from({ length: 300 }, (_, i) => flow({ sourceIp: `10.1.${Math.floor(i / 250)}.${(i % 250) + 1}`, count: 2 })),
    flow({ sourceIp: '10.1.0.1', count: 20 }),
    flow({ protocol: 'icmp', destinationPort: undefined, sourceIp: '10.9.9.9' })
  ];
  const calls = stubPool(recommendationDb({ flows, logData: { flowsTruncated: true, droppedFlowEntries: 1234 } }));
  const result = await engine.generateRecommendations(SESSION_ID, HOST_ID, USERS.op.id);

  const insert = calls.find((c) => /INSERT INTO policy_recommendations/.test(c.sql));
  const rules = JSON.parse(insert.params[2]);
  assert.equal(result.ruleCount, rules.length);
  for (const r of rules) {
    if (r.protocol === 'tcp' || r.protocol === 'udp') assert.match(String(r.ports), /^\d+$/, `tcp/udp rule without ports: ${JSON.stringify(r)}`);
    assert.notEqual(r.sourceValue, '198.51.100.7/32');
    assert.notEqual(r.sourceValue, '198.51.100.8/32');
  }
  assert.ok(rules.some((r) => r.protocol === 'icmp' && r.ports === null), 'icmp still has no ports');
  assert.equal(rules.filter((r) => r.protocol === 'tcp').length, 300);

  // 10.1.0.1 was seen in two flows (2 + 20 packets): the confidence uses the total (>= 10 -> +10 on top of the known port).
  const busy = rules.find((r) => r.sourceValue === '10.1.0.1/32' && r.protocol === 'tcp');
  assert.equal(busy.flowCount, 22);
  assert.equal(busy.confidence, 80);
  assert.equal(rules.find((r) => r.sourceValue === '10.1.0.2/32').confidence, 70);

  assert.ok(result.warnings.some((w) => /first flows seen/.test(w) && /1234/.test(w)), JSON.stringify(result.warnings));
  assert.ok(result.warnings.some((w) => /port 0/.test(w)), JSON.stringify(result.warnings));
  const audit = calls.find((c) => /RECOMMENDATION_GENERATE/.test(c.sql));
  assert.equal(JSON.parse(audit.params[2]).flowsTruncated, true);

  // 300+ peers: a handful of queries, not three or four per flow.
  assert.ok(calls.length < 15, `${calls.length} queries`);
  assert.ok(!calls.some((c) => /WHERE h\.mgmt_ip = \$1::inet/.test(c.sql)), 'no per-address host lookup');
});

test('1: a session with only port-0 flows gives no recommendation, with the reason', async () => {
  const calls = stubPool(recommendationDb({ flows: [flow({ destinationPort: 0 })] }));
  const result = await engine.generateRecommendations(SESSION_ID, HOST_ID, null);
  assert.equal(result.recommendationId, null);
  assert.equal(result.ruleCount, 0);
  assert.ok(result.warnings.some((w) => /port 0/.test(w)));
  assert.ok(!calls.some((c) => /INSERT INTO policy_recommendations/.test(c.sql)));
});

test('8: de-duplication reads the current deployment only and ignores DENY rules', async () => {
  const deployed = [
    { action: 'DENY', direction: 'IN', protocol: 'tcp', ports: '443', source_type: 'CIDR', source_value: '10.1.2.3/32' },
    { action: 'ALLOW', direction: 'IN', protocol: 'tcp', ports: '8000-9000', source_type: 'CIDR', source_value: '10.1.2.4/32' }
  ];
  const calls = stubPool(recommendationDb({
    flows: [flow({ sourceIp: '10.1.2.3' }), flow({ sourceIp: '10.1.2.4', destinationPort: 8443 })],
    deployed
  }));
  await engine.generateRecommendations(SESSION_ID, HOST_ID, null);
  const rules = JSON.parse(calls.find((c) => /INSERT INTO policy_recommendations/.test(c.sql)).params[2]);
  assert.deepEqual(rules.map((r) => `${r.sourceValue}:${r.ports}`), ['10.1.2.3/32:443'], 'the DENY did not hide the flow; the range covered the other');

  const dedup = calls.find((c) => /FROM policy_rules pr/.test(c.sql) && /deployment_hosts dh/.test(c.sql)).sql;
  assert.match(dedup, /LIMIT 1/, 'one deployment: the current one');
  assert.match(dedup, /COALESCE\(dh\.applied_at, dh\.finished_at/);
  assert.match(dedup, /expiry_status = 'REMOVED' THEN NULL/);
});

// --- 2: flow key --------------------------------------------------------------------------------------------------------

test('2: new connections from changing source ports are one flow; other protocols keep their key', () => {
  const entry = (o) => ({ timestamp: '2026-01-01T00:00:00Z', direction: 'IN', sourceIp: '10.1.2.3', destinationIp: '10.0.0.5', protocol: 'tcp', sourcePort: 40000, destinationPort: 443, action: 'ALLOW', logPrefix: 'FW-AUDIT', ...o });
  const acc = new logParser.FlowAccumulator(new Date('2026-01-02T00:00:00Z'), 10);
  for (let i = 0; i < 500; i++) acc.add(entry({ sourcePort: 30000 + i }));
  for (let i = 0; i < 5; i++) acc.add(entry({ destinationPort: 22, sourcePort: 50001 }));
  acc.add(entry({ destinationPort: 0, sourcePort: 50002 }));
  acc.add(entry({ protocol: 'udp', destinationPort: 53, sourcePort: 1 }));
  acc.add(entry({ protocol: 'udp', destinationPort: 53, sourcePort: 2 }));
  assert.equal(acc.size, 4, 'https, ssh, port 0, dns');
  assert.equal(acc.droppedEntries, 0, 'the cap of 10 flows was not reached by 500 connections');
  const flows = acc.flows();
  const https = flows.find((f) => f.destinationPort === 443);
  assert.equal(https.count, 500);
  assert.equal(https.sourcePort, undefined, 'no single source port');
  assert.equal(flows.find((f) => f.destinationPort === 22).sourcePort, 50001, 'kept while every packet used the same one');
  assert.equal(flows.find((f) => f.destinationPort === 0).count, 1, 'port 0 is its own flow, not merged with "no port"');

  assert.equal(logParser.flowKeySourcePort({ protocol: 'tcp', sourcePort: 5 }), '~');
  assert.equal(logParser.flowKeySourcePort({ protocol: 'UDP', sourcePort: 5 }), '~');
  assert.equal(logParser.flowKeySourcePort({ protocol: 'sctp', sourcePort: 5 }), '5');
  assert.equal(logParser.flowKeySourcePort({ protocol: 'icmp' }), '*');
});

// --- 7: recommendations and viewers ---------------------------------------------------------------------------------------

test('7: viewers get recommendations without the captured traffic; the list is paged', async () => {
  const row = { id: 'rec-1', status: 'PENDING', host_id: HOST_ID, hostname: 'web-1', confidence_score: 70, recommended_rules: [{ sourceValue: '10.1.2.3/32', ports: '443', flowCount: 9 }, { sourceValue: '10.1.2.4/32', ports: '22', flowCount: 1 }] };
  const db = (sql) => (/FROM policy_recommendations pr/.test(sql) ? { rows: [row, { ...row, id: 'rec-2' }, { ...row, id: 'rec-3' }] } : undefined);

  let calls = stubPool(db);
  let r = await call('/api/recommendations', recommendationsRouter, 'GET', '/?limit=2', undefined, 'viewer');
  assert.equal(r.status, 200);
  assert.equal(r.body.recommendations.length, 2);
  assert.equal(r.body.hasMore, true);
  assert.equal(r.body.limit, 2);
  for (const rec of r.body.recommendations) {
    assert.deepEqual(rec.recommended_rules, []);
    assert.equal(rec.rule_count, 2);
    assert.equal(rec.restricted, true);
  }
  assert.ok(!JSON.stringify(r.body).includes('10.1.2.3'));
  const list = calls.find((c) => /FROM policy_recommendations pr/.test(c.sql));
  assert.match(list.sql, /LIMIT \$1 OFFSET \$2/);
  assert.deepEqual(list.params, [3, 0]);

  stubPool(db);
  r = await call('/api/recommendations', recommendationsRouter, 'GET', '/rec-1', undefined, 'viewer');
  assert.deepEqual(r.body.recommendation.recommended_rules, []);
  assert.equal(r.body.recommendation.restricted, true);

  calls = stubPool(db);
  r = await call('/api/recommendations', recommendationsRouter, 'GET', '/?limit=999999&offset=40', undefined, 'op');
  assert.equal(r.body.recommendations[0].recommended_rules.length, 2, 'operators see the rules');
  assert.equal(r.body.recommendations[0].restricted, undefined);
  assert.deepEqual(calls.find((c) => /FROM policy_recommendations pr/.test(c.sql)).params, [1001, 40], 'limit is capped');

  assert.equal(redactRecommendation({ recommended_rules: JSON.stringify([{ a: 1 }]) }).rule_count, 1, 'rules stored as text');
});

// --- 3: IoT address and protection ----------------------------------------------------------------------------------------

function iotDb({ gateways = [] } = {}) {
  return (sql) => {
    if (/pv\.status = ANY\(\$3::text\[\]\)/.test(sql)) return { rows: [{ rules: 0, policy_sets: [] }] };
    if (/FROM iot_assets WHERE id = \$1 FOR UPDATE/.test(sql)) return { rows: [{ ip_address: '192.168.10.5', vlan_id: null, enabled: true }] };
    if (/SELECT tag_id::text AS id FROM iot_asset_tags/.test(sql)) return { rows: [] };
    if (/JOIN vlans v ON v\.id = ia\.vlan_id/.test(sql)) return { rows: [] };
    if (/SELECT h\.hostname\s+FROM iot_asset_gateways/.test(sql)) return { rows: gateways.map((hostname) => ({ hostname })) };
    if (/UPDATE iot_assets/.test(sql)) return { rows: [{ id: ASSET_ID, name: 'plc' }] };
  };
}

test('3: an operator cannot clear or change the address of an asset whose protection is in effect', async () => {
  for (const ipAddress of ['', '192.168.10.99']) {
    const calls = stubPool(iotDb({ gateways: ['gw1'] }));
    const r = await call('/api/iot-assets', iotAssetsRouter, 'PUT', `/${ASSET_ID}`, { ipAddress });
    assert.equal(r.status, 403, JSON.stringify(r.body));
    assert.equal(r.body.error, 'iot_protection_in_effect');
    assert.deepEqual(r.body.gateways, ['gw1']);
    assert.match(r.body.message, /address/);
    assert.ok(!calls.some((c) => /UPDATE iot_assets/.test(c.sql)), 'nothing written');
  }

  // Not enforced anywhere: the operator may change it. Resending the same address is no change. Admins always may.
  stubPool(iotDb());
  assert.equal((await call('/api/iot-assets', iotAssetsRouter, 'PUT', `/${ASSET_ID}`, { ipAddress: '192.168.10.99' })).status, 200);
  let calls = stubPool(iotDb({ gateways: ['gw1'] }));
  assert.equal((await call('/api/iot-assets', iotAssetsRouter, 'PUT', `/${ASSET_ID}`, { ipAddress: '192.168.10.5', zone: 'cell-1' })).status, 200);
  assert.ok(!calls.some((c) => /FROM iot_asset_gateways/.test(c.sql)), 'no change, no check');
  stubPool(iotDb({ gateways: ['gw1'] }));
  assert.equal((await call('/api/iot-assets', iotAssetsRouter, 'PUT', `/${ASSET_ID}`, { ipAddress: '' }, 'admin')).status, 200);
});

// --- 4 / 9: CSV import ------------------------------------------------------------------------------------------------------

function csvDb({ session = null, existing = { id: HOST_ID, hostname: 'web-1', vlan_id: null, mgmt_ip: '10.0.0.5', ssh_port: 22, firewall_backend: 'nftables' } } = {}) {
  return (sql, params) => {
    if (/SELECT id, name, vlan_tag FROM vlans/.test(sql)) return { rows: [] };
    if (/SELECT id, name FROM tags/.test(sql)) return { rows: [{ id: TAG_ID, name: 'prod-web' }] };
    if (/FROM ssh_credentials WHERE scope_type IN/.test(sql)) return { rows: [] };
    if (/FROM hosts WHERE lower\(hostname\) = lower\(\$1\) FOR UPDATE/.test(sql)) return { rows: existing && params[0] === existing.hostname ? [existing] : [] };
    if (/mgmt_ip IS DISTINCT FROM \$2::inet\) AS differs/.test(sql)) return { rows: [{ differs: params[1] !== existing?.mgmt_ip }] };
    if (/FROM firewall_audit_sessions WHERE host_id = \$1/.test(sql)) return { rows: session ? [session] : [] };
    if (/INSERT INTO hosts/.test(sql)) return { rows: [{ id: HOST_ID }] };
  };
}

test('4: a tags cell with an unknown name leaves the host\'s tags alone', async () => {
  let calls = stubPool(csvDb());
  let r = await call('/api', hostsRouter, 'POST', '/bulk/import', { csvData: 'hostname,tags\nweb-1,prod-wbe' }, 'admin');
  assert.equal(r.status, 200, JSON.stringify(r.body));
  assert.equal(r.body.results[0].success, true);
  assert.match(r.body.results[0].warnings[0], /Unknown tag\(s\): prod-wbe/);
  assert.match(r.body.results[0].warnings[0], /not changed/);
  assert.ok(!calls.some((c) => /DELETE FROM host_tags/.test(c.sql)), 'manual tags not deleted');
  assert.ok(!calls.some((c) => /INSERT INTO host_tags/.test(c.sql)));

  // One known and one unknown name: still no replace (the list is not what the user meant).
  calls = stubPool(csvDb());
  r = await call('/api', hostsRouter, 'POST', '/bulk/import', { csvData: 'hostname,tags\nweb-1,prod-web;typo' }, 'admin');
  assert.ok(!calls.some((c) => /DELETE FROM host_tags|INSERT INTO host_tags/.test(c.sql)));
  assert.equal(r.body.results[0].warnings.length, 1);

  // All names known: the manual tags are replaced as before.
  calls = stubPool(csvDb());
  r = await call('/api', hostsRouter, 'POST', '/bulk/import', { csvData: 'hostname,tags\nweb-1,prod-web' }, 'admin');
  assert.equal(r.body.results[0].warnings, undefined);
  assert.deepEqual(calls.find((c) => /DELETE FROM host_tags/.test(c.sql)).params, [HOST_ID, [TAG_ID]]);
  assert.ok(calls.some((c) => /INSERT INTO host_tags/.test(c.sql)));
});

test('9: the import does not change the SSH target during a session, and audits old and new targets', async () => {
  let calls = stubPool(csvDb({ session: { kind: 'learning', id: SESSION_ID, status: 'RUNNING' } }));
  let r = await call('/api', hostsRouter, 'POST', '/bulk/import', { csvData: 'hostname,mgmt_ip\nweb-1,10.0.0.99' }, 'admin');
  assert.equal(r.status, 200, JSON.stringify(r.body));
  assert.equal(r.body.failed, 1);
  assert.match(r.body.results[0].error, /firewall learning session \(RUNNING\) is active/);
  assert.ok(!calls.some((c) => /INSERT INTO hosts/.test(c.sql)), 'host row not written');

  // The same target (or columns that are not the target) are no change: no session check, the row is imported.
  calls = stubPool(csvDb({ session: { kind: 'learning', id: SESSION_ID, status: 'RUNNING' } }));
  r = await call('/api', hostsRouter, 'POST', '/bulk/import', { csvData: 'hostname,mgmt_ip,ssh_port,enabled\nweb-1,10.0.0.5,22,true' }, 'admin');
  assert.equal(r.body.imported, 1, JSON.stringify(r.body));
  assert.ok(!calls.some((c) => /FROM firewall_audit_sessions/.test(c.sql)));

  // No session: the change is made and the audit event says what it was.
  calls = stubPool(csvDb());
  r = await call('/api', hostsRouter, 'POST', '/bulk/import', { csvData: 'hostname,mgmt_ip,ssh_port\nweb-1,10.0.0.99,2222\nnew-1,10.0.0.7,22' }, 'admin');
  assert.equal(r.body.imported, 2, JSON.stringify(r.body));
  const audit = calls.find((c) => c.params?.some?.((p) => p === 'HOST_BULK_IMPORT'));
  assert.ok(audit, 'audit event written');
  const meta = audit.params.map((p) => { try { return typeof p === 'string' ? JSON.parse(p) : p; } catch { return null; } }).find((p) => p && typeof p === 'object' && p.hostnames);
  assert.deepEqual(meta.sshTargetChanges, [{ hostname: 'web-1', hostId: HOST_ID, mgmtIp: { old: '10.0.0.5', new: '10.0.0.99' }, sshPort: { old: 22, new: 2222 } }]);
  assert.equal(meta.sshTargetChangeCount, 1, 'a new host is not a change');
});

// --- 5: tag-rule regexes ------------------------------------------------------------------------------------------------------

test('5: a regex that is slow for one hostname is refused when it is saved; ordinary patterns are not', () => {
  for (const slow of ['b+c?b+c?d', 'x+y?x+y?z']) {
    assert.equal(tagEngine.regexDangerReason(slow), null, 'not caught by the static check');
    assert.match(String(tagEngine.validateRegexPattern(slow)), /too slow/, slow);
  }
  assert.ok(tagEngine.patternProbeChars('b+c?b+c?d').some((c) => c.toLowerCase() === 'b'));
  assert.deepEqual(tagEngine.patternProbeChars('prod'), []);
  for (const fine of ['^web-\\d+$', '^(web|db)-[a-z0-9]+\\.prod$', '\\w+-?\\w+', 'prod', '^10\\.0\\.', '[a-z]+-[0-9]+', '^db\\d*-?b+$', '.*\\.example\\.com$', '^[a-z]{2,4}\\d{1,3}$']) {
    assert.equal(tagEngine.validateRegexPattern(fine), null, fine);
  }
  assert.deepEqual(tagEngine.validateCriteria({ operator: 'AND', conditions: [{ field: 'hostname', operator: 'matches', value: 'b+c?b+c?d' }] }).length, 1);
});

// --- 6: backup import -----------------------------------------------------------------------------------------------------------

const doc = (data) => ({ apiVersion: 'segmentra.io/v1', kind: 'Backup', data: { settings: {}, vlans: [], tags: [], hosts: [], tagRules: [], iotAssets: [], policyTemplates: [], policySets: [], ...data } });
const scope = { type: 'ALL_INTERFACES', roles: null, names: null };
const bRule = (o) => ({ orderIndex: 0, direction: 'IN', action: 'ALLOW', protocol: 'tcp', ports: '22', source: { type: 'CIDR', value: '10.0.0.0/8' }, destination: null, logMode: 'NONE', comment: null, usePolicyInterfaceScope: true, interfaceScope: null, ...o });
const bSet = (name, status, rules) => ({ name, scope: { type: 'HOST_LIST', hosts: [] }, versions: [{ versionNumber: 1, status, interfaceScope: scope, rules }] });

async function importSet(policySet, { storedRules } = {}) {
  let n = 0;
  const calls = stubPool((sql, params) => {
    if (/INSERT INTO policy_sets/.test(sql)) return { rows: [{ id: 'set-1' }] };
    if (/INSERT INTO policy_versions/.test(sql)) return { rows: [{ id: `ver-${++n}` }] };
    if (/SELECT interface_scope_type/.test(sql)) return { rows: [{ interface_scope_type: 'ALL_INTERFACES' }] };
    if (/SELECT \* FROM policy_rules WHERE policy_version_id = \$1/.test(sql)) return { rows: storedRules ?? [] };
    return undefined;
  });
  const parsed = backup.parseBackupDocument(doc({ policySets: [policySet] }));
  assert.ok(parsed.document, JSON.stringify(parsed.problems));
  const result = await backup.importBackup(parsed.document, { dryRun: true, actorUserId: USERS.admin.id, actorUsername: 'adm' });
  const insert = calls.find((c) => /INSERT INTO policy_versions/.test(c.sql));
  const demoted = calls.find((c) => /UPDATE policy_versions SET status = 'DRAFT', submitted_by = NULL, submitted_at = NULL/.test(c.sql));
  return { result, insert, demoted, calls };
}
const stored = (o = {}) => ({ order_index: 0, direction: 'IN', action: 'ALLOW', protocol: 'tcp', ports: '22', source_type: 'CIDR', source_value: '10.0.0.0/8', destination_type: null, destination_value: null, comment: null, use_policy_interface_scope: true, ...o });

test('6: an approved version that lost a rule to an unresolvable selector is imported as DRAFT', async () => {
  const { result, insert, demoted } = await importSet(
    bSet('ps', 'APPROVED', [bRule({ action: 'DENY', source: { type: 'TAG', value: 'renamed-tag' } }), bRule({ orderIndex: 1, protocol: 'any', ports: null })]),
    { storedRules: [stored({ order_index: 1, protocol: 'any', ports: null })] }
  );
  assert.equal(insert.params[2], 'PENDING_APPROVAL', 'created as before, then checked');
  assert.ok(demoted, 'moved to DRAFT');
  assert.ok(result.warnings.some((w) => /imported as DRAFT instead of PENDING_APPROVAL/.test(w) && /1 of its 2 rule\(s\) could not be imported/.test(w)), JSON.stringify(result.warnings));
});

test('6: an empty version, or one the submit checks refuse, is imported as DRAFT; a complete one still waits for approval', async () => {
  let r = await importSet(bSet('ps', 'DEPLOYED', []));
  assert.ok(r.demoted);
  assert.ok(r.result.warnings.some((w) => /it has no rules/.test(w)), JSON.stringify(r.result.warnings));

  // A rule row the submit checks refuse (ports on icmp), as versionSubmitProblems reads it back.
  r = await importSet(bSet('ps', 'PENDING_APPROVAL', [bRule({})]), { storedRules: [stored({ protocol: 'icmp', ports: '22' })] });
  assert.ok(r.demoted);
  assert.ok(r.result.warnings.some((w) => /cannot be submitted as it is/.test(w)), JSON.stringify(r.result.warnings));

  r = await importSet(bSet('ps', 'APPROVED', [bRule({})]), { storedRules: [stored()] });
  assert.equal(r.demoted, undefined, JSON.stringify(r.result.warnings));
  assert.equal(r.insert.params[2], 'PENDING_APPROVAL');
  assert.ok(!r.result.warnings.some((w) => /imported as DRAFT/.test(w)));

  // DRAFT / REJECTED versions are not checked: they keep their status.
  r = await importSet(bSet('ps', 'DRAFT', []));
  assert.equal(r.demoted, undefined);
  assert.equal(r.insert.params[2], 'DRAFT');
});

// --- 10: troubleshoot reads -------------------------------------------------------------------------------------------------------

test('10: host policies returns a bounded history, always with the current deployment, in a fixed number of queries', async () => {
  const dep = (i) => ({ id: `dep-${i}`, status: 'SUCCEEDED', mode: 'APPLY', created_at: new Date(2026, 0, 1, 0, i).toISOString(), policy_version_id: `00000000-0000-4000-8000-${String(i % 7).padStart(12, '0')}`, version_number: i, version_status: 'DEPLOYED', policy_set_name: 'ps', host_deployment_status: 'SUCCEEDED', expiry_status: null });
  const all = Array.from({ length: 400 }, (_, i) => dep(400 - i));
  const db = (current) => (sql, params) => {
    if (/SELECT \* FROM hosts WHERE id=\$1/.test(sql)) return { rows: [{ id: HOST_ID, hostname: 'web-1', mgmt_ip: '10.0.0.5' }] };
    if (/FROM firewall_audit_sessions WHERE host_id = \$1/.test(sql)) return { rows: [] };
    if (/SELECT d\.id, dh\.expiry_status/.test(sql)) return { rows: [{ id: current, expiry_status: null }] };
    if (/SELECT DISTINCT d\.\*/.test(sql) && /AND d\.id = \$2/.test(sql)) return { rows: all.filter((d) => d.id === params[1]) };
    if (/SELECT DISTINCT d\.\*/.test(sql)) return { rows: all.slice(0, params[1]) };
    if (/FROM policy_rules WHERE policy_version_id = ANY/.test(sql)) return { rows: params[0].map((v) => ({ id: `r-${v}`, policy_version_id: v, order_index: 0, action: 'ALLOW', protocol: 'tcp', ports: '22', source_type: 'CIDR', source_value: '10.0.0.0/8', direction: 'IN' })) };
  };

  let calls = stubPool(db('dep-400'));
  let r = await call('/api/troubleshoot', troubleshootRouter, 'GET', `/hosts/${HOST_ID}/policies`, undefined, 'viewer');
  assert.equal(r.status, 200, JSON.stringify(r.body));
  assert.equal(r.body.policies.length, HOST_POLICIES_DEFAULT_LIMIT);
  assert.equal(r.body.historyTruncated, true);
  assert.equal(r.body.historyLimit, HOST_POLICIES_DEFAULT_LIMIT);
  assert.equal(r.body.policies.filter((p) => p.current).length, 1);
  assert.equal(r.body.policies[0].deployment.id, 'dep-400');
  assert.equal(r.body.policies[0].rules.length, 1);
  assert.equal(calls.filter((c) => /FROM policy_rules/.test(c.sql)).length, 1, 'one rules query for all versions');
  assert.ok(!calls.some((c) => /FROM policy_rules WHERE policy_version_id = \$1/.test(c.sql)));

  // The current deployment is older than the page: it is added.
  stubPool(db('dep-3'));
  r = await call('/api/troubleshoot', troubleshootRouter, 'GET', `/hosts/${HOST_ID}/policies?limit=10`, undefined, 'viewer');
  assert.equal(r.body.policies.length, 11);
  assert.equal(r.body.policies[0].deployment.id, 'dep-3');
  assert.equal(r.body.policies[0].current, true);

  stubPool(db('dep-400'));
  r = await call('/api/troubleshoot', troubleshootRouter, 'GET', `/hosts/${HOST_ID}/policies?limit=100000`, undefined, 'viewer');
  assert.equal(r.body.historyLimit, 200, 'limit is capped');
});

test('10: search by IP matches HOST / TAG / VLAN rules in SQL and reads a bounded number of rules', async () => {
  const rule = (o) => ({ id: 'r1', order_index: 0, action: 'ALLOW', protocol: 'tcp', ports: '22', direction: 'IN', version_id: 'v1', version_number: 1, version_status: 'APPROVED', policy_set_name: 'ps', ...o });
  const calls = stubPool((sql) => {
    if (/SELECT DISTINCT ON \(dh\.host_id\)/.test(sql)) return { rows: [] };
    if (/host\(h\.mgmt_ip\) = host\(\$1::inet\)/.test(sql)) return { rows: [{ id: HOST_ID, enabled: true, vlan_id: null, tag_ids: [TAG_ID] }] };
    if (/FROM policy_rules pr/.test(sql)) {
      return { rows: [
        rule({ id: 'cidr-hit', source_type: 'CIDR', source_value: '10.0.0.0/8' }),
        rule({ id: 'cidr-miss', source_type: 'CIDR', source_value: '192.168.0.0/16' }),
        rule({ id: 'tag-hit', source_type: 'TAG', source_value: TAG_ID })
      ] };
    }
  });
  const r = await call('/api/troubleshoot', troubleshootRouter, 'GET', '/policies/by-ip?ip=10.0.0.5', undefined, 'viewer');
  assert.equal(r.status, 200, JSON.stringify(r.body));
  assert.deepEqual(r.body.results.map((x) => x.rule.id), ['cidr-hit', 'tag-hit']);
  assert.equal(r.body.truncated, undefined);
  const q = calls.find((c) => /FROM policy_rules pr/.test(c.sql));
  assert.match(q.sql, /pr\.source_type = 'TAG' AND lower\(btrim\(pr\.source_value\)\) = ANY\(\$3::text\[\]\)/);
  assert.match(q.sql, /LIMIT \$5/);
  assert.deepEqual(q.params.slice(1), [[HOST_ID], [TAG_ID], [], BY_IP_MAX_SCANNED_RULES + 1]);
});

// --- 11: discovery profiles ---------------------------------------------------------------------------------------------------------

test('11: discovery profiles show SSH credential details to admins only', async () => {
  const profile = { id: 'p1', name: 'dc1', targets: [{ id: 't1', sshCredentialId: 'c1', sshCredentialName: 'fleet', sshCredentialUsername: 'svc-segmentra', sshCredentialAuthMethod: 'PASSWORD', sshCredentialSudoMode: 'LOGIN_PASSWORD', sshPort: 22, cidrs: ['10.0.0.0/24'], vlanIds: [] }] };
  const db = (sql) => (/FROM discovery_profiles p/.test(sql) ? { rows: [profile] } : undefined);

  for (const who of ['viewer', 'op']) {
    stubPool(db);
    const r = await call('/api/discovery', discoveryRouter, 'GET', '/profiles', undefined, who);
    assert.equal(r.status, 200, JSON.stringify(r.body));
    const t = r.body.profiles[0].targets[0];
    assert.equal(t.sshCredentialName, 'fleet');
    assert.equal(t.sshCredentialId, 'c1');
    for (const k of ['sshCredentialUsername', 'sshCredentialAuthMethod', 'sshCredentialSudoMode']) assert.ok(!(k in t), `${who} sees ${k}`);
    assert.ok(!JSON.stringify(r.body).includes('svc-segmentra'));
  }
  stubPool(db);
  const one = await call('/api/discovery', discoveryRouter, 'GET', '/profiles/77777777-7777-4777-8777-777777777777', undefined, 'viewer');
  assert.ok(!JSON.stringify(one.body).includes('svc-segmentra'));

  stubPool(db);
  const adm = await call('/api/discovery', discoveryRouter, 'GET', '/profiles', undefined, 'admin');
  assert.equal(adm.body.profiles[0].targets[0].sshCredentialUsername, 'svc-segmentra');

  assert.equal(profileForRole(profile, ['admin']), profile);
  assert.deepEqual(profileForRole({ id: 'x', targets: null }, ['viewer']), { id: 'x', targets: null });
});

// --- smaller: SSH credential secrets ---------------------------------------------------------------------------------------------------

test('a failed SSH credential insert removes the secrets it stored', async () => {
  let n = 0;
  const calls = stubPool((sql) => {
    if (/INSERT INTO secret_store/.test(sql)) return { rows: [{ id: `00000000-0000-4000-8000-00000000000${++n}` }] };
    if (/INSERT INTO ssh_credentials/.test(sql)) throw Object.assign(new Error('duplicate key value violates unique constraint'), { code: '23505' });
  });
  const r = await call('/api/ssh-credentials', sshCredentialsRouter, 'POST', '/', {
    name: 'fleet', username: 'svc', authMethod: 'PASSWORD', password: 'login-pw', sudoMode: 'SUDO_PASSWORD', sudoPassword: 'sudo-pw'
  }, 'admin');
  assert.equal(r.status, 500, JSON.stringify(r.body));
  assert.equal(calls.filter((c) => /INSERT INTO secret_store/.test(c.sql)).length, 2);
  const cleanup = calls.find((c) => /DELETE FROM secret_store WHERE id = ANY/.test(c.sql));
  assert.ok(cleanup, 'secrets removed again');
  assert.deepEqual(cleanup.params[0], ['00000000-0000-4000-8000-000000000001', '00000000-0000-4000-8000-000000000002']);
  assert.ok(!calls.some((c) => /SSH_CREDENTIAL_CREATE/.test(JSON.stringify(c.params))), 'no audit event for a credential that was not created');
});
