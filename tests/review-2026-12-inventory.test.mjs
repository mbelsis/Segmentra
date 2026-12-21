// Review 2026-12, inventory and compiler fixes. Pure helpers plus route handlers run against a stubbed pg pool (no
// PostgreSQL needed). Run after `npm run build`: node --test tests/review-2026-12-inventory.test.mjs
// (REVIEW_API_DIST / REVIEW_COMPILER_DIST / REVIEW_EXECUTOR_DIST point the test at other compiled dist directories.)
//
//  - 04-5 / 05-1: an operator cannot rename a host into another project
//  - 05-2: interface role / name / enabled changes are admin-only when approved policies use that interface scope
//  - 05-4: the two Docker switches of a host are admin-only
//  - 05-5: a new IoT gateway assignment needs the iot-gateway tag
//  - 05-6: more than 10 regex conditions are refused before any regex runs
//  - 05-7b: the IoT neighbour read / probe does not take the background jobs' lock reserve
//  - 05-8: backup carries sshListenPort, warns about add-on / base, refuses a management VLAN without a subnet
//  - 05-9: a partial Swarm update keeps the stored values
//  - 05-10: a port-less ALLOW counts as cleartext in the IoT coverage
//  - 06-1: the hash does not depend on the order of the host's interface rows (role scope)
//  - 06-4: the firewalld / UFW helper runs on Python 3.6
//  - 06-5: very large rulesets produce a warning
//  - 06-6: set names such as "constructor" do not break the compiler
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { pathToFileURL } from 'node:url';

process.env.DATABASE_URL ||= 'postgres://segmentra:unused@127.0.0.1:1/unused';
process.env.JWT_SECRET ||= 'review-2026-12-inventory-test-secret-0123456789';
process.env.SEGMENTRA_KEK_B64 ||= Buffer.alloc(32, 7).toString('base64');

const distUrl = (envName, fallback) => (process.env[envName]
  ? pathToFileURL(process.env[envName].replace(/\/?$/, '/')).href
  : new URL(fallback, import.meta.url).href);
const DIST = distUrl('REVIEW_API_DIST', '../apps/api/dist/');
const load = (p) => import(new URL(p, DIST).href);
const { compileHostPolicy, rulesetLineCount, rulesetSizeWarning, RULESET_LINE_WARNING } = await import(new URL('index.js', distUrl('REVIEW_COMPILER_DIST', '../packages/compiler/dist/')).href);
const { SEGMENTRA_MANAGER_PY } = await import(new URL('manager-scripts.js', distUrl('REVIEW_EXECUTOR_DIST', '../packages/executor/dist/')).href);

const { pool } = await load('db/pool.js');
const { signJwt } = await load('services/jwt.js');
const { hostsRouter, PROJECT_CHANGE_FORBIDDEN, DOCKER_SETTINGS_FORBIDDEN } = await load('routes/inventory/hosts.js');
const { interfacesRouter } = await load('routes/inventory/interfaces.js');
const { iotAssetsRouter } = await load('routes/iot-assets.js');
const { validateCriteria } = await load('services/tag-rule-engine.js');
const { ruleCoversAllServices, ALL_SERVICES_LABEL } = await load('services/iot-coverage.js');
const backup = await load('services/backup.js');
const express = (await import('express')).default;

const OP_ID = '11111111-1111-4111-8111-111111111111';
const ADMIN_ID = '11111111-1111-4111-8111-222222222222';
const HOST_ID = '22222222-2222-4222-8222-222222222222';
const IFACE_ID = '33333333-3333-4333-8333-333333333333';
const ASSET_ID = '66666666-6666-4666-8666-666666666666';
const tokens = {
  op: signJwt({ sub: 'op', roles: ['operator'], uid: OP_ID, tv: 0 }),
  admin: signJwt({ sub: 'adm', roles: ['admin'], uid: ADMIN_ID, tv: 0 })
};

const origQuery = pool.query;
const origConnect = pool.connect;
test.after(() => { pool.query = origQuery; pool.connect = origConnect; });

/** Stub the pool: `handler(sql, params)` returns { rows, rowCount } or undefined (= empty). Records the calls. */
function stubPool(handler) {
  const calls = [];
  const run = async (sql, params = []) => {
    const text = typeof sql === 'string' ? sql : sql.text;
    calls.push({ sql: text, params });
    if (/FROM users u/.test(text) && /user_roles/.test(text)) {
      const admin = params[0] === ADMIN_ID;
      return { rows: [{ id: params[0], username: admin ? 'adm' : 'op', is_active: true, token_version: 0, roles: [admin ? 'admin' : 'operator'] }], rowCount: 1 };
    }
    const r = (await handler(text, params)) ?? {};
    return { rows: r.rows ?? [], rowCount: r.rowCount ?? (r.rows ?? []).length };
  };
  pool.query = (sql, params) => run(sql, params);
  pool.connect = async () => ({ query: (sql, params) => run(sql, params), release() {} });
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
const settle = () => new Promise((res) => setTimeout(res, 30)); // background tag re-evaluation hits the stub

// --- hosts ----------------------------------------------------------------------------------------------------------

const storedHost = { id: HOST_ID, hostname: 'web-1.custa.p1', vlan_id: null, swarm_cluster: null, swarm_role: null, swarm_addr: null, firewall_backend: 'auto', docker_published_ports: false, swarm_encrypted_overlay: false };
function hostDb(over = {}) {
  return (sql, params) => {
    if (/project_changes/.test(sql)) return { rows: [{ project_changes: over.projectChanges ?? false }] };
    if (/FROM hosts WHERE id = \$1 FOR UPDATE/.test(sql) && /swarm_cluster/.test(sql)) return { rows: [{ ...storedHost, ...(over.current ?? {}) }] };
    if (/INSERT INTO hosts/.test(sql)) return { rows: [{ id: HOST_ID, hostname: params[0] }] };
    if (/UPDATE hosts\s+SET hostname/.test(sql)) return { rows: [{ ...storedHost, ...(over.current ?? {}) }] };
    if (/FROM hosts h\s+LEFT JOIN vlans/.test(sql)) return { rows: [{ id: HOST_ID, hostname: 'web-1.custa.p1' }] };
    return undefined;
  };
}
const hostUpdate = (calls) => calls.find((c) => /UPDATE hosts\s+SET hostname/.test(c.sql));

test('04-5 / 05-1: an operator cannot rename a host into another project; a rename inside the project is fine', async () => {
  let calls = stubPool(hostDb({ projectChanges: true }));
  let r = await call('/api', hostsRouter, 'PUT', `/${HOST_ID}`, { hostname: 'web-1.custb.p2' });
  assert.equal(r.status, 403, JSON.stringify(r.body));
  assert.deepEqual(r.body, { ...PROJECT_CHANGE_FORBIDDEN });
  assert.equal(r.body.error, 'project_change_requires_admin');
  assert.ok(!hostUpdate(calls), 'nothing was written');
  const check = calls.find((c) => /project_changes/.test(c.sql));
  assert.match(check.sql, /segmentra_host_project\(\$2::text, project_override\) IS DISTINCT FROM segmentra_host_project\(hostname, project_override\)/, 'compared by the SQL function, with the stored override');
  assert.deepEqual(check.params, [HOST_ID, 'web-1.custb.p2']);

  calls = stubPool(hostDb({ projectChanges: false }));
  r = await call('/api', hostsRouter, 'PUT', `/${HOST_ID}`, { hostname: 'web-2.custa.p1' });
  assert.equal(r.status, 200, JSON.stringify(r.body));
  assert.equal(hostUpdate(calls).params[1], 'web-2.custa.p1');

  // An admin is not checked, and an update without a hostname does not run the comparison.
  calls = stubPool(hostDb({ projectChanges: true }));
  r = await call('/api', hostsRouter, 'PUT', `/${HOST_ID}`, { hostname: 'web-1.custb.p2' }, 'admin');
  assert.equal(r.status, 200, JSON.stringify(r.body));
  assert.ok(!calls.some((c) => /project_changes/.test(c.sql)));
  calls = stubPool(hostDb({ projectChanges: true }));
  r = await call('/api', hostsRouter, 'PUT', `/${HOST_ID}`, { environment: 'prod' });
  assert.equal(r.status, 200, JSON.stringify(r.body));
  assert.ok(!calls.some((c) => /project_changes/.test(c.sql)));
  await settle();
});

test('05-4: rules on Docker-published ports and the encrypted overlay are admin-only; unchanged values pass', async () => {
  for (const body of [{ dockerPublishedPorts: false }, { swarmEncryptedOverlay: false }]) {
    const calls = stubPool(hostDb({ current: { docker_published_ports: true, swarm_encrypted_overlay: true } }));
    const r = await call('/api', hostsRouter, 'PUT', `/${HOST_ID}`, body);
    assert.equal(r.status, 403, JSON.stringify(body));
    assert.deepEqual(r.body, { ...DOCKER_SETTINGS_FORBIDDEN });
    assert.ok(!hostUpdate(calls));
  }
  let calls = stubPool(hostDb());
  let r = await call('/api', hostsRouter, 'PUT', `/${HOST_ID}`, { dockerPublishedPorts: true });
  assert.equal(r.status, 403, 'turning it on is a change as well');
  // The UI sends the whole form: unchanged values are accepted.
  calls = stubPool(hostDb({ current: { docker_published_ports: true } }));
  r = await call('/api', hostsRouter, 'PUT', `/${HOST_ID}`, { dockerPublishedPorts: true, swarmEncryptedOverlay: false, environment: 'x' });
  assert.equal(r.status, 200, JSON.stringify(r.body));
  calls = stubPool(hostDb({ current: { docker_published_ports: true } }));
  r = await call('/api', hostsRouter, 'PUT', `/${HOST_ID}`, { dockerPublishedPorts: false }, 'admin');
  assert.equal(r.status, 200, JSON.stringify(r.body));
  assert.equal(hostUpdate(calls).params[17], false);

  // Create: the defaults may be sent, anything else needs an admin.
  stubPool(hostDb());
  r = await call('/api', hostsRouter, 'POST', '/', { hostname: 'new-1', dockerPublishedPorts: true });
  assert.equal(r.status, 403);
  assert.deepEqual(r.body, { ...DOCKER_SETTINGS_FORBIDDEN });
  r = await call('/api', hostsRouter, 'POST', '/', { hostname: 'new-1', swarmEncryptedOverlay: true });
  assert.equal(r.status, 403);
  r = await call('/api', hostsRouter, 'POST', '/', { hostname: 'new-1', dockerPublishedPorts: false, swarmEncryptedOverlay: false });
  assert.equal(r.status, 201, JSON.stringify(r.body));
  r = await call('/api', hostsRouter, 'POST', '/', { hostname: 'new-1', dockerPublishedPorts: true }, 'admin');
  assert.equal(r.status, 201, JSON.stringify(r.body));
  await settle();
});

test('05-9: a Swarm update without the cluster name keeps the stored cluster, role and address', async () => {
  const current = { swarm_cluster: 'prod', swarm_role: 'worker', swarm_addr: '10.0.0.5' };
  const swarmParams = (calls) => hostUpdate(calls).params.slice(12, 16);

  let calls = stubPool(hostDb({ current }));
  let r = await call('/api', hostsRouter, 'PUT', `/${HOST_ID}`, { swarmRole: 'manager' }, 'admin');
  assert.equal(r.status, 200, JSON.stringify(r.body));
  assert.deepEqual(swarmParams(calls), [true, 'prod', 'manager', '10.0.0.5']);

  calls = stubPool(hostDb({ current }));
  r = await call('/api', hostsRouter, 'PUT', `/${HOST_ID}`, { swarmAddr: '10.0.0.9' }, 'admin');
  assert.deepEqual(swarmParams(calls), [true, 'prod', 'worker', '10.0.0.9']);

  // Sending the cluster name still sets the whole group, and an empty name still leaves the swarm.
  calls = stubPool(hostDb({ current }));
  r = await call('/api', hostsRouter, 'PUT', `/${HOST_ID}`, { swarmCluster: 'other' }, 'admin');
  assert.deepEqual(swarmParams(calls), [true, 'other', 'worker', null]);
  calls = stubPool(hostDb({ current }));
  r = await call('/api', hostsRouter, 'PUT', `/${HOST_ID}`, { swarmCluster: '' }, 'admin');
  assert.deepEqual(swarmParams(calls), [true, null, null, null]);

  // A host that is in no swarm stays in none.
  calls = stubPool(hostDb());
  r = await call('/api', hostsRouter, 'PUT', `/${HOST_ID}`, { swarmRole: 'manager' }, 'admin');
  assert.deepEqual(swarmParams(calls), [true, null, null, null]);

  // Operators: the merged result is what is compared, so the unchanged role alone passes and a new role does not.
  calls = stubPool(hostDb({ current }));
  r = await call('/api', hostsRouter, 'PUT', `/${HOST_ID}`, { swarmRole: 'worker' });
  assert.equal(r.status, 200, JSON.stringify(r.body));
  calls = stubPool(hostDb({ current }));
  r = await call('/api', hostsRouter, 'PUT', `/${HOST_ID}`, { swarmRole: 'manager' });
  assert.equal(r.status, 403);
  await settle();
});

// --- interfaces (05-2) ----------------------------------------------------------------------------------------------

function ifaceDb(over = {}) {
  return (sql, params) => {
    if (/WITH in_scope AS/.test(sql)) return { rows: [{ policy_sets: over.policySets ?? [] }] };
    if (/FROM host_interfaces WHERE id = \$1 FOR UPDATE/.test(sql)) return { rows: [{ id: IFACE_ID, host_id: HOST_ID, name: 'eth0', role: 'public', ip_address: null, cidr: null, vlan_id: null, is_primary: false, enabled: true }] };
    if (/SELECT host_id, name, role FROM host_interfaces/.test(sql)) return { rows: [{ host_id: HOST_ID, name: 'eth0', role: 'public' }] };
    if (/UPDATE host_interfaces\s+SET name/.test(sql)) return { rows: [{ id: IFACE_ID, host_id: HOST_ID, name: 'eth0' }] };
    if (/INSERT INTO host_interfaces/.test(sql)) return { rows: [{ id: IFACE_ID, host_id: params[0], name: params[1] }] };
    if (/DELETE FROM host_interfaces/.test(sql)) return { rows: [{ id: IFACE_ID, host_id: HOST_ID, name: 'eth0', role: 'public' }] };
    return undefined;
  };
}
const guardCall = (calls) => calls.find((c) => /WITH in_scope AS/.test(c.sql));

test('05-2: interface role, name and enabled changes need an admin when an approved policy uses that interface scope', async () => {
  // Role change: old and new role are checked, and the write is refused.
  let calls = stubPool(ifaceDb({ policySets: ['dmz-web'] }));
  let r = await call('/api', interfacesRouter, 'PUT', `/interfaces/${IFACE_ID}`, { role: 'internal' });
  assert.equal(r.status, 403, JSON.stringify(r.body));
  assert.equal(r.body.error, 'interface_in_approved_policy');
  assert.deepEqual(r.body.policySets, ['dmz-web']);
  assert.match(r.body.message, /admin/);
  assert.ok(!calls.some((c) => /UPDATE host_interfaces\s+SET name/.test(c.sql)), 'nothing was written');
  let g = guardCall(calls);
  assert.deepEqual(g.params, [HOST_ID, ['APPROVED', 'DEPLOYED', 'PENDING_APPROVAL'], ['public', 'internal'], ['eth0']]);
  // The guard looks at the version's scope, at per-rule scopes, at the sets the host is in, their base and deployments.
  for (const part of [/pv\.interface_scope_type = 'INTERFACE_ROLE' AND pv\.interface_scope_roles && \$3::text\[\]/, /pv\.interface_scope_type = 'INTERFACE_NAME' AND pv\.interface_scope_names && \$4::text\[\]/,
    /pr\.use_policy_interface_scope = false/, /base_policy_set_id/, /scope_type = 'TAG'/, /scope_type = 'VLAN'/, /scope_type = 'HOST_LIST'/, /deployment_hosts/]) {
    assert.match(g.sql, part);
  }

  // Rename and disable are checked too.
  calls = stubPool(ifaceDb({ policySets: ['dmz-web'] }));
  r = await call('/api', interfacesRouter, 'PUT', `/interfaces/${IFACE_ID}`, { name: 'eth1' });
  assert.equal(r.status, 403);
  assert.deepEqual(guardCall(calls).params.slice(2), [['public'], ['eth0', 'eth1']]);
  calls = stubPool(ifaceDb({ policySets: ['dmz-web'] }));
  r = await call('/api', interfacesRouter, 'PUT', `/interfaces/${IFACE_ID}`, { enabled: false });
  assert.equal(r.status, 403);

  // Address, VLAN, primary flag and unchanged values are not checked at all.
  for (const body of [{ ipAddress: '10.0.0.7', cidr: 24 }, { vlanId: null }, { isPrimary: true }, { role: 'public', name: 'eth0', enabled: true }]) {
    calls = stubPool(ifaceDb({ policySets: ['dmz-web'] }));
    r = await call('/api', interfacesRouter, 'PUT', `/interfaces/${IFACE_ID}`, body);
    assert.equal(r.status, 200, JSON.stringify([body, r.body]));
    assert.ok(!guardCall(calls), JSON.stringify(body));
  }

  // No approved policy uses the scope (every install on "all interfaces"): operators work as before.
  calls = stubPool(ifaceDb());
  r = await call('/api', interfacesRouter, 'PUT', `/interfaces/${IFACE_ID}`, { role: 'internal' });
  assert.equal(r.status, 200, JSON.stringify(r.body));
  // Admins are never checked.
  calls = stubPool(ifaceDb({ policySets: ['dmz-web'] }));
  r = await call('/api', interfacesRouter, 'PUT', `/interfaces/${IFACE_ID}`, { role: 'internal' }, 'admin');
  assert.equal(r.status, 200, JSON.stringify(r.body));
  assert.ok(!guardCall(calls));
});

test('05-2: creating and deleting an interface follow the same rule', async () => {
  let calls = stubPool(ifaceDb({ policySets: ['dmz-web'] }));
  let r = await call('/api', interfacesRouter, 'POST', `/hosts/${HOST_ID}/interfaces`, { name: 'eth2', role: 'internal' });
  assert.equal(r.status, 403, JSON.stringify(r.body));
  assert.equal(r.body.error, 'interface_in_approved_policy');
  assert.deepEqual(guardCall(calls).params.slice(2), [['internal'], ['eth2']]);
  assert.ok(!calls.some((c) => /INSERT INTO host_interfaces/.test(c.sql)));

  calls = stubPool(ifaceDb({ policySets: ['dmz-web'] }));
  r = await call('/api', interfacesRouter, 'DELETE', `/interfaces/${IFACE_ID}`);
  assert.equal(r.status, 403);
  assert.deepEqual(guardCall(calls).params.slice(2), [['public'], ['eth0']]);
  assert.ok(!calls.some((c) => /DELETE FROM host_interfaces/.test(c.sql)));

  calls = stubPool(ifaceDb());
  r = await call('/api', interfacesRouter, 'POST', `/hosts/${HOST_ID}/interfaces`, { name: 'eth2', role: 'internal' });
  assert.equal(r.status, 201, JSON.stringify(r.body));
  r = await call('/api', interfacesRouter, 'DELETE', `/interfaces/${IFACE_ID}`);
  assert.equal(r.status, 200, JSON.stringify(r.body));

  calls = stubPool(ifaceDb({ policySets: ['dmz-web'] }));
  r = await call('/api', interfacesRouter, 'POST', `/hosts/${HOST_ID}/interfaces`, { name: 'eth2', role: 'internal' }, 'admin');
  assert.equal(r.status, 201);
  r = await call('/api', interfacesRouter, 'DELETE', `/interfaces/${IFACE_ID}`, undefined, 'admin');
  assert.equal(r.status, 200);
  assert.ok(!guardCall(calls));
});

// --- IoT ------------------------------------------------------------------------------------------------------------

test('05-5: a new gateway assignment needs the iot-gateway tag; an existing assignment is not checked again', async () => {
  const db = (untagged) => (sql) => {
    if (/SELECT id::text AS id, hostname, enabled FROM hosts/.test(sql)) return { rows: [{ id: HOST_ID, hostname: 'docker-1', enabled: true }] };
    if (/t\.name = 'iot-gateway'/.test(sql)) return { rows: untagged ? [{ hostname: 'docker-1' }] : [] };
    if (/INSERT INTO iot_asset_gateways/.test(sql)) return { rowCount: 1 };
    if (/INSERT INTO iot_assets/.test(sql)) return { rows: [{ id: ASSET_ID }] };
    return undefined;
  };
  let calls = stubPool(db(true));
  let r = await call('/api/iot-assets', iotAssetsRouter, 'POST', `/${ASSET_ID}/gateways`, { gatewayIds: [HOST_ID] });
  assert.equal(r.status, 400, JSON.stringify(r.body));
  assert.equal(r.body.error, 'invalid_gateway');
  assert.match(r.body.message, /docker-1 do not carry the iot-gateway tag/);
  assert.ok(!calls.some((c) => /INSERT INTO iot_asset_gateways/.test(c.sql)));
  const tagCheck = calls.find((c) => /t\.name = 'iot-gateway'/.test(c.sql));
  assert.match(tagCheck.sql, /NOT EXISTS \(SELECT 1 FROM iot_asset_gateways g WHERE g\.host_id = h\.id AND g\.asset_id::text = \$2\)/, 'hosts already assigned to this asset are left alone');
  assert.deepEqual(tagCheck.params, [[HOST_ID], ASSET_ID]);

  calls = stubPool(db(true));
  r = await call('/api/iot-assets', iotAssetsRouter, 'POST', '/', { name: 'plc-9', ipAddress: '192.0.2.9', gatewayIds: [HOST_ID] });
  assert.equal(r.status, 400, JSON.stringify(r.body));
  assert.ok(!calls.some((c) => /INSERT INTO iot_assets/.test(c.sql)));

  calls = stubPool(db(false));
  r = await call('/api/iot-assets', iotAssetsRouter, 'POST', `/${ASSET_ID}/gateways`, { gatewayIds: [HOST_ID] });
  assert.equal(r.status, 200, JSON.stringify(r.body));
});

test('05-10: a rule without ports or with a very wide range covers every service, cleartext included', () => {
  assert.equal(ALL_SERVICES_LABEL, 'all services');
  for (const [protocol, ports] of [['tcp', null], ['tcp', ''], ['udp', undefined], ['any', null], ['tcp', '1-65535'], ['tcp', '1000-3001'], ['udp', '1-1024,2000-3000']]) {
    assert.equal(ruleCoversAllServices(protocol, ports), true, `${protocol} ${ports}`);
  }
  for (const [protocol, ports] of [['tcp', '502'], ['tcp', '1-1024'], ['tcp', '1000-2999'], ['icmp', null], ['icmpv6', null], ['tcp', 'not-a-port']]) {
    assert.equal(ruleCoversAllServices(protocol, ports), false, `${protocol} ${ports}`);
  }
  const src = readFileSync(new URL('services/iot-coverage.js', DIST), 'utf8');
  assert.match(src, /cleartext: r\.action === 'ALLOW' && \(allPorts \|\| services\.some/, 'only an ALLOW counts');
});

test('05-7b: the IoT neighbour read takes its host lock on the main lock pool, not on the background jobs\' reserve', () => {
  const route = readFileSync(new URL('routes/iot-extras.js', DIST), 'utf8');
  assert.match(route, /tryAcquireHostLock\(gw\.id, \{ mainPool: true \}\)/);
  const lock = readFileSync(new URL('services/host-lock.js', DIST), 'utf8');
  assert.match(lock, /if \(opts\.mainPool\) \{[\s\S]*?lockPool\.idleCount === 0[\s\S]*?return null;[\s\S]*?client = await lockPool\.connect\(\);[\s\S]*?else \{\s*client = await tryLockPool\.connect\(\);/, 'never queues on the main pool; the default stays the reserve pool');
});

// --- tag rules (05-6) -----------------------------------------------------------------------------------------------

test('05-6: more than 10 regex conditions are refused before any regex is tried', () => {
  const slow = Array.from({ length: 50 }, () => ({ field: 'hostname', operator: 'matches', value: 'b+c?b+c?d' }));
  const started = Date.now();
  const problems = validateCriteria({ logic: 'OR', conditions: slow });
  const took = Date.now() - started;
  assert.equal(problems.length, 1, JSON.stringify(problems));
  assert.match(problems[0], /at most 10 "matches" \(regex\) conditions per rule \(this one has 50\)/);
  assert.ok(took < 500, `returned without running the patterns (${took} ms)`);
  // Up to the limit every condition is still checked.
  const some = validateCriteria({ logic: 'AND', conditions: [{ field: 'hostname', operator: 'matches', value: '^web-\\d+$' }, { field: 'mgmt_ip', operator: 'in_cidr', value: 'nope' }] });
  assert.deepEqual(some, ['condition 2: "nope" is not a valid CIDR']);
});

// --- backup (05-8) --------------------------------------------------------------------------------------------------

const doc = (data) => ({ apiVersion: 'segmentra.io/v1', kind: 'Backup', data: { settings: {}, vlans: [], tags: [], hosts: [], tagRules: [], iotAssets: [], policyTemplates: [], policySets: [], ...data } });

test('05-8a: a backup carries the SSH listen port; documents without it still import', async () => {
  const parsed = backup.parseBackupDocument(doc({ hosts: [
    { hostname: 'nat-1', mgmtIp: '10.0.0.5', sshPort: 2222, sshListenPort: 22 },
    { hostname: 'plain-1', mgmtIp: '10.0.0.6' }
  ] }));
  assert.ok(parsed.document, JSON.stringify(parsed.problems));
  assert.equal(parsed.document.data.hosts[0].sshListenPort, 22);
  assert.equal(parsed.document.data.hosts[1].sshListenPort, undefined);
  assert.ok(!backup.parseBackupDocument(doc({ hosts: [{ hostname: 'bad', sshListenPort: 70000 }] })).document, 'validated like the SSH port');

  const calls = stubPool((sql) => {
    if (/INSERT INTO hosts/.test(sql)) return { rows: [{ id: HOST_ID }] };
    return undefined;
  });
  await backup.importBackup(parsed.document, { dryRun: true, actorUserId: ADMIN_ID, actorUsername: 'adm' });
  const inserts = calls.filter((c) => /INSERT INTO hosts/.test(c.sql));
  assert.equal(inserts.length, 2);
  assert.match(inserts[0].sql, /project_override, ssh_listen_port\)/);
  assert.deepEqual([inserts[0].params[0], inserts[0].params[2], inserts[0].params[14]], ['nat-1', 2222, 22]);
  assert.deepEqual([inserts[1].params[0], inserts[1].params[14]], ['plain-1', null]);

  // Export: written only when set, so documents of installs without port forwards do not change.
  const src = readFileSync(new URL('services/backup.js', DIST), 'utf8');
  assert.match(src, /h\.ssh_listen_port !== null && h\.ssh_listen_port !== undefined \? \{ sshListenPort: Number\(h\.ssh_listen_port\) \} : \{\}/);
  assert.match(src, /s\.is_addon \? \{ isAddon: true \} : \{\}/);
  assert.match(src, /s\.base_policy_set_id \? \{ basePolicySet:/);
});

test('05-8a: importing an add-on set or a set with a base warns, per set, that the link is not restored', async () => {
  const set = (name, extra = {}) => ({ name, scope: { type: 'HOST_LIST', hosts: [] }, versions: [], ...extra });
  const parsed = backup.parseBackupDocument(doc({ policySets: [set('monitoring', { isAddon: true }), set('web', { basePolicySet: 'baseline' }), set('baseline')] }));
  assert.ok(parsed.document, JSON.stringify(parsed.problems));
  let n = 0;
  const calls = stubPool((sql) => {
    if (/INSERT INTO policy_sets/.test(sql)) return { rows: [{ id: `set-${++n}` }] };
    return undefined;
  });
  const result = await backup.importBackup(parsed.document, { dryRun: true, actorUserId: ADMIN_ID, actorUsername: 'adm' });
  const w = result.warnings;
  assert.ok(w.some((x) => /policy set "monitoring": it was an add-on policy in the backup and is imported as an ordinary policy set/.test(x)), JSON.stringify(w));
  assert.ok(w.some((x) => /policy set "web": it built on policy set "baseline" in the backup; this link is not restored/.test(x)), JSON.stringify(w));
  assert.ok(!w.some((x) => /^policy set "baseline"/.test(x)), 'no warning for an ordinary set');
  // Still not restored: the insert writes neither column.
  for (const c of calls.filter((x) => /INSERT INTO policy_sets/.test(x.sql))) assert.doesNotMatch(c.sql, /is_addon|base_policy_set_id/);
});

test('05-8b: a management VLAN without a subnet is not applied by the import', async () => {
  const parsed = backup.parseBackupDocument(doc({ settings: { managementVlanTag: 10 }, vlans: [{ vlanTag: 10, name: 'mgmt' }] }));
  assert.ok(parsed.document, JSON.stringify(parsed.problems));
  const run = async (subnet) => {
    const calls = stubPool((sql) => {
      if (/INSERT INTO vlans/.test(sql)) return { rows: [{ id: 'vlan-10' }] };
      if (/SELECT subnet FROM vlans WHERE id = \$1/.test(sql)) return { rows: [{ subnet }] };
      return undefined;
    });
    const result = await backup.importBackup(parsed.document, { dryRun: true, actorUserId: ADMIN_ID, actorUsername: 'adm' });
    return { result, set: calls.some((c) => /INSERT INTO system_settings/.test(c.sql) && /management_vlan_id/.test(c.sql)) };
  };
  let r = await run(null);
  assert.ok(r.result.warnings.some((w) => /management VLAN 10 has no subnet; setting not applied/.test(w)), JSON.stringify(r.result.warnings));
  assert.equal(r.set, false);
  r = await run('10.0.0.0/24');
  assert.equal(r.set, true, JSON.stringify(r.result.warnings));
});

// --- compiler -------------------------------------------------------------------------------------------------------

const rule = (o = {}) => ({ orderIndex: 10, direction: 'IN', action: 'ALLOW', protocol: 'tcp', ports: '80', sourceType: 'CIDR', sourceValue: '10.0.0.0/24', logMode: 'NONE', comment: null, usePolicyInterfaceScope: true, remote: { kind: 'CIDR' }, ...o });
const input = (backend, interfaces, extra = {}) => ({
  host: { id: 'h1', hostname: 'n1', mgmtIp: '10.0.0.5', sshPort: 22, firewallBackend: backend, interfaces },
  policyInterfaceScope: { type: 'INTERFACE_ROLE', roles: ['internal'] },
  baseline: { mgmtSshCidrs: ['10.0.0.0/24'] },
  rules: [rule()],
  ...extra
});
const eth = (name, role = 'internal', enabled = true) => ({ name, role, enabled });

test('06-1: a role scope compiles to the same ruleset whatever order the interface rows come in', () => {
  for (const backend of ['nftables', 'iptables', 'ufw']) {
    const a = compileHostPolicy(input(backend, [eth('eth0'), eth('eth1'), eth('wan0', 'public'), eth('eth9', 'internal', false)]));
    const b = compileHostPolicy(input(backend, [eth('eth9', 'internal', false), eth('wan0', 'public'), eth('eth1'), eth('eth0')]));
    assert.equal(a.sha256, b.sha256, backend);
    assert.equal(a.text, b.text, backend);
    assert.ok(a.text.includes('eth0') && a.text.includes('eth1') && !a.text.includes('wan0') && !a.text.includes('eth9'), backend);
  }
  // A duplicated row does not repeat the name.
  const nft = compileHostPolicy(input('nftables', [eth('eth1'), eth('eth0'), eth('eth1')])).text;
  assert.match(nft, /iifname \{ "eth0", "eth1" \}/);
  // A rule's own role scope is sorted the same way.
  const own = (ifs) => compileHostPolicy(input('iptables', ifs, { policyInterfaceScope: { type: 'ALL_INTERFACES' }, rules: [rule({ usePolicyInterfaceScope: false, interfaceScope: { type: 'INTERFACE_ROLE', roles: ['internal'] } })] })).sha256;
  assert.equal(own([eth('eth0'), eth('eth1')]), own([eth('eth1'), eth('eth0')]));
});

test('06-1: an interface-name scope keeps the order written in the approved version', () => {
  const names = (list) => compileHostPolicy(input('nftables', [eth('eth0'), eth('eth1')], { policyInterfaceScope: { type: 'INTERFACE_NAME', names: list } })).text;
  assert.match(names(['eth1', 'eth0']), /iifname \{ "eth1", "eth0" \}/);
  assert.match(names(['eth0', 'eth1']), /iifname \{ "eth0", "eth1" \}/);
});

test('06-6: a set named like an Object.prototype member is looked up as a set, never as that member', () => {
  for (const name of ['constructor', 'toString', 'hasOwnProperty', 'valueOf']) {
    for (const backend of ['nftables', 'iptables']) {
      const base = { policyInterfaceScope: { type: 'ALL_INTERFACES' }, rules: [rule({ sourceType: 'TAG', sourceValue: 'x', ports: '8443', remote: { kind: 'SET', setName: name } })] };
      // Not passed: an unknown set is empty, so the rule is left out (it must not throw a TypeError).
      const missing = compileHostPolicy(input(backend, [], base));
      assert.ok(!missing.text.includes('8443'), `${backend} ${name}`);
      // Passed: it works like any other set.
      const given = compileHostPolicy(input(backend, [], { ...base, sets: { [name]: ['10.9.0.1'] } }));
      assert.ok(given.text.includes('8443'), `${backend} ${name}`);
    }
  }
});

test('06-5: a very large iptables / UFW ruleset gets a warning, an ordinary one and nftables do not', () => {
  const ips = (p, n) => Array.from({ length: n }, (_, i) => `${p}.${Math.floor(i / 250)}.${(i % 250) + 1}`);
  const big = (backend) => compileHostPolicy({
    host: { id: 'h', hostname: 'gw-1', mgmtIp: '10.0.0.5', firewallBackend: backend, interfaces: [] },
    policyInterfaceScope: { type: 'ALL_INTERFACES' }, baseline: { mgmtSshCidrs: ['10.0.0.0/24'] },
    sets: { src_tag_a: ips('10.1', 300), dst_tag_b: ips('10.2', 300) },
    rules: [rule({ orderIndex: 1, direction: 'FORWARD', sourceType: 'TAG', sourceValue: 'a', remote: { kind: 'SET', setName: 'src_tag_a' }, destination: { kind: 'SET', setName: 'dst_tag_b' }, destinationType: 'TAG', destinationValue: 'b' })]
  });
  assert.equal(RULESET_LINE_WARNING, 20000);
  for (const backend of ['iptables', 'ufw']) {
    const out = big(backend);
    assert.ok(rulesetLineCount(out) > 80000, `${backend}: ${rulesetLineCount(out)} lines`);
    const w = rulesetSizeWarning(out, 'gw-1');
    assert.match(w, /The ruleset for host gw-1 has \d+ lines and will be slow to apply\./);
    assert.match(w, /no address sets/);
    assert.match(w, /nftables backend/);
  }
  assert.equal(rulesetSizeWarning(big('nftables'), 'gw-1'), null, 'nftables keeps the addresses in sets');
  assert.equal(rulesetSizeWarning(compileHostPolicy(input('iptables', [eth('eth0')])), 'n1'), null);
});

// --- executor (06-4) ------------------------------------------------------------------------------------------------

test('06-4: the firewalld / UFW helper uses nothing newer than Python 3.6', () => {
  const py = SEGMENTRA_MANAGER_PY;
  assert.doesNotMatch(py, /\btext=True\b/, 'subprocess text= needs 3.7');
  assert.match(py, /subprocess\.run\(args, universal_newlines=True, /);
  assert.doesNotMatch(py, /missing_ok/, 'Path.unlink(missing_ok=) needs 3.8');
  assert.equal(py.match(/unlink_if_exists\(path\)/g).length, 3, 'the helper and its two callers');
  assert.match(py, /def unlink_if_exists\(path\):\n(?:    #[^\n]*\n)*    try:\n        path\.unlink\(\)\n    except FileNotFoundError:\n        pass\n/);
  for (const [what, re] of [['walrus', /:=/], ['capture_output', /capture_output/], ['shlex.join', /shlex\.join/], ['removeprefix', /\.remove(prefix|suffix)\(/],
    ['cached_property', /cached_property/], ['dataclasses', /dataclass/], ['f-string =', /f['"][^'"\n]*\{[^}\n]*=\}/], ['future annotations', /from __future__/], ['ET.indent', /ET\.indent/]]) {
    assert.doesNotMatch(py, re, what);
  }
  // An older Python is refused with a clear message before anything else runs.
  assert.match(py, /if sys\.version_info < \(3, 6\):\n\s+raise RuntimeError\('Python 3\.6 or later is required on the host/);
  assert.ok(py.indexOf('if sys.version_info < (3, 6):') < py.indexOf("Path('/var/backups/segmentra').mkdir("), 'checked before the lock directory is touched');
});
