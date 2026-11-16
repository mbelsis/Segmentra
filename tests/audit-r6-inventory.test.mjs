// Audit round 6: inventory / credentials / IoT fixes (E-01 ... E-13). Pure helpers plus route handlers run against a
// stubbed pg pool (no PostgreSQL needed). Run after `npm run build`: node --test tests/audit-r6-inventory.test.mjs
// (R6_API_DIST=<dir> points the test at another compiled apps/api dist.)
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { pathToFileURL } from 'node:url';

process.env.DATABASE_URL ||= 'postgres://segmentra:unused@127.0.0.1:1/unused';
process.env.JWT_SECRET ||= 'audit-r6-inventory-test-secret-0123456789';
process.env.SEGMENTRA_KEK_B64 ||= Buffer.alloc(32, 7).toString('base64');

const DIST = process.env.R6_API_DIST
  ? pathToFileURL(process.env.R6_API_DIST.replace(/\/?$/, '/')).href
  : new URL('../apps/api/dist/', import.meta.url).href;
const load = (p) => import(new URL(p, DIST).href);

const { pool } = await load('db/pool.js');
const { signJwt } = await load('services/jwt.js');
const { isUsableHostAddress, isAllAddressesCidr } = await load('services/ip-utils.js');
const { vlanSubnetDrift, DiscoveryTargetsChangedError } = await load('services/discovery.js');
const { encryptBlob, decryptBlob, SecretDecryptError, verifyKekAtStartup } = await load('services/crypto.js');
const { hostsRouter, SWARM_FORBIDDEN, normalizeCsvHeader, CSV_COLUMNS } = await load('routes/inventory/hosts.js');
const { vlansRouter, MANAGEMENT_VLAN_ADMIN_ONLY, DISCOVERY_VLAN_SUBNET_ADMIN_ONLY } = await load('routes/inventory/vlans.js');
const { tagsRouter } = await load('routes/inventory/tags.js');
const { tagRulesRouter } = await load('routes/inventory/tag-rules.js');
const { interfaceAddressProblem } = await load('routes/inventory/interfaces.js');
const { sshCredentialsRouter, SSH_USERNAME_REGEX } = await load('routes/ssh-credentials.js');
const { iotAssetsRouter } = await load('routes/iot-assets.js');
const { CREDENTIAL_SCOPE_CHANGE_FORBIDDEN } = await load('services/ssh-credentials.js');
const express = (await import('express')).default;

const OP_ID = '11111111-1111-4111-8111-111111111111';
const ADMIN_ID = '11111111-1111-4111-8111-222222222222';
const HOST_ID = '22222222-2222-4222-8222-222222222222';
const VLAN_ID = '33333333-3333-4333-8333-333333333333';
const TAG_ID = '44444444-4444-4444-8444-444444444444';
const CRED_ID = '55555555-5555-4555-8555-555555555555';
const tokens = {
  op: signJwt({ sub: 'op', roles: ['operator'], uid: OP_ID, tv: 0 }),
  admin: signJwt({ sub: 'adm', roles: ['admin'], uid: ADMIN_ID, tv: 0 })
};

/**
 * Stub the pool: `handler(sql, params)` returns { rows, rowCount } or undefined (= empty). Records calls. While a
 * client from pool.connect() is checked out, pool.query / pool.connect from the same request fail the test (E-01:
 * holding a pooled client while waiting for a second one deadlocks the API under concurrency).
 */
function stubPool(handler) {
  const calls = [];
  let checkedOut = 0;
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
  pool.query = async (sql, params) => {
    if (checkedOut > 0) calls.poolWhileHeld = (calls.poolWhileHeld ?? 0) + 1;
    return run(sql, params, 'pool');
  };
  pool.connect = async () => {
    if (checkedOut > 0) calls.poolWhileHeld = (calls.poolWhileHeld ?? 0) + 1;
    checkedOut++;
    let released = false;
    return { query: (sql, params) => run(sql, params, 'client'), release() { if (!released) { released = true; checkedOut--; } } };
  };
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

// --- helpers -----------------------------------------------------------------------------------------------------

test('E-11: management / swarm addresses must be usable host addresses', () => {
  for (const ok of ['10.0.0.5', '192.168.1.1', '2001:db8::1', 'fe80::1']) assert.ok(isUsableHostAddress(ok), ok);
  for (const bad of ['0.0.0.0', '::', '::ffff:10.9.0.77', '::ffff:0a09:004d', '10.0.0.0/24', 'not-an-ip', '']) assert.ok(!isUsableHostAddress(bad), bad);
  for (const all of ['0.0.0.0/0', '::/0', '10.0.0.0/0']) assert.ok(isAllAddressesCidr(all), all);
  for (const notAll of ['0.0.0.0/1', '10.0.0.0/8', '::/1', '10.0.0.5']) assert.ok(!isAllAddressesCidr(notAll), notAll);
});

test('E-02: VLAN subnet drift against the snapshot an admin approved', () => {
  const V1 = 'v1', V2 = 'v2';
  assert.deepEqual(vlanSubnetDrift([V1], { v1: '10.0.0.0/24' }, { v1: '10.0.0.0/24' }), []);
  assert.match(vlanSubnetDrift([V1], { v1: '10.0.0.0/24' }, { v1: '127.0.0.1/32' })[0], /10\.0\.0\.0\/24 when the profile was saved, now 127\.0\.0\.1\/32/);
  assert.match(vlanSubnetDrift([V1], { v1: '10.0.0.0/24' }, {})[0], /now deleted/);
  assert.match(vlanSubnetDrift([V2], { v1: '10.0.0.0/24' }, { v2: '10.1.0.0/24' })[0], /deleted when the profile was saved/);
  assert.deepEqual(vlanSubnetDrift([V1], { v1: null }, { v1: null }), []);
  assert.equal(vlanSubnetDrift([V1], null, { v1: '10.0.0.0/24' }).length, 1, 'no snapshot = refuse');
  assert.deepEqual(vlanSubnetDrift([], null, {}), [], 'CIDR-only target sets need no snapshot');
  assert.match(new DiscoveryTargetsChangedError(['x']).message, /refused until an admin reviews and re-saves/);
});

test('E-13: a blob encrypted with another key fails with a clear SecretDecryptError', async () => {
  const blob = encryptBlob(Buffer.from('s3cret'));
  assert.equal(decryptBlob(blob).toString(), 's3cret');
  const tampered = Buffer.from(blob);
  tampered[tampered.length - 1] ^= 0xff;
  assert.throws(() => decryptBlob(tampered), (e) => e instanceof SecretDecryptError && e.code === 'secret_decrypt_failed' && /SEGMENTRA_KEK_B64/.test(e.message));
  assert.equal(await verifyKekAtStartup({ query: async () => ({ rows: [] }) }), 'no_secrets');
  assert.equal(await verifyKekAtStartup({ query: async () => ({ rows: [{ id: 'x', encrypted_blob: blob }] }) }), 'ok');
  const origError = console.error; console.error = () => {};
  try {
    assert.equal(await verifyKekAtStartup({ query: async () => ({ rows: [{ id: 'x', encrypted_blob: tampered }] }) }), 'failed');
    assert.equal(await verifyKekAtStartup({ query: async () => { throw new Error('db down'); } }), 'failed', 'never throws');
  } finally { console.error = origError; }
});

test('E-11: SSH usernames follow the executor rule; interface cidr fits the address', () => {
  for (const ok of ['root', 'segmentra', 'svc.deploy', 'a_b-c', '_x']) assert.ok(SSH_USERNAME_REGEX.test(ok), ok);
  for (const bad of ['root; id', '-oProxyCommand', '', 'a b', 'x'.repeat(65), 'user$(id)']) assert.ok(!SSH_USERNAME_REGEX.test(bad), bad);
  assert.equal(interfaceAddressProblem(null, null), null);
  assert.equal(interfaceAddressProblem('10.0.0.1', 24), null);
  assert.match(interfaceAddressProblem(null, 24), /requires an IP/);
  assert.match(interfaceAddressProblem('10.0.0.1', 99), /0 and 32/);
  assert.equal(interfaceAddressProblem('2001:db8::1', 64), null);
});

test('E-07: CSV headers match the documented columns exactly', () => {
  assert.equal(normalizeCsvHeader(' Mgmt-IP '), 'mgmt_ip');
  assert.equal(normalizeCsvHeader('Firewall Backend'), 'firewall_backend');
  for (const h of ['description', 'ip', 'hostname_alias', 'ssh']) assert.ok(!CSV_COLUMNS.has(normalizeCsvHeader(h)), h);
});

// --- E-03 / E-02: VLAN guards -------------------------------------------------------------------------------------

const vlanInfo = (over) => (sql) => {
  if (/FROM vlans v WHERE v\.id = \$1 FOR UPDATE/.test(sql)) return { rows: [{ subnet: '10.250.0.0/24', vlan_tag: 250, name: 'mgmt', is_management: false, in_discovery: false, ...over }] };
  if (/UPDATE vlans/.test(sql)) return { rows: [{ id: VLAN_ID, subnet: '10.250.0.0/24', vlan_tag: 250, name: 'mgmt' }] };
};

test('E-03: the management VLAN is admin-only to edit, keeps a bounded subnet and cannot be deleted', async () => {
  let calls = stubPool(vlanInfo({ is_management: true }));
  let r = await call('/api/vlans', vlansRouter, 'PUT', `/${VLAN_ID}`, { subnet: '0.0.0.0/0' });
  assert.equal(r.status, 403);
  assert.deepEqual(r.body, { ...MANAGEMENT_VLAN_ADMIN_ONLY });
  assert.ok(!calls.some((c) => /UPDATE vlans/.test(c.sql)));
  r = await call('/api/vlans', vlansRouter, 'PUT', `/${VLAN_ID}`, { name: 'renamed' });
  assert.equal(r.status, 403, 'any edit of the management VLAN is admin-only');

  for (const wide of ['0.0.0.0/0', '::/0']) {
    calls = stubPool(vlanInfo({ is_management: true }));
    r = await call('/api/vlans', vlansRouter, 'PUT', `/${VLAN_ID}`, { subnet: wide }, 'admin');
    assert.equal(r.status, 400, wide);
    assert.equal(r.body.error, 'management_vlan_subnet_too_wide');
  }
  calls = stubPool(vlanInfo({ is_management: true }));
  r = await call('/api/vlans', vlansRouter, 'PUT', `/${VLAN_ID}`, { subnet: '' }, 'admin');
  assert.equal(r.body.error, 'management_vlan_subnet_required');

  calls = stubPool(vlanInfo({ is_management: true }));
  r = await call('/api/vlans', vlansRouter, 'PUT', `/${VLAN_ID}`, { subnet: '10.251.0.0/24' }, 'admin');
  assert.equal(r.status, 200);
  const ev = calls.find((c) => /MANAGEMENT_VLAN_SUBNET_CHANGE/.test(c.sql));
  assert.ok(ev, 'dedicated audit event');
  assert.equal(ev.via, 'client', 'written in the same transaction');
  assert.deepEqual(JSON.parse(ev.params.at(-1)), { vlanTag: 250, name: 'mgmt', previousSubnet: '10.250.0.0/24', subnet: '10.250.0.0/24' });
  assert.equal(calls.poolWhileHeld ?? 0, 0);

  for (const who of ['op', 'admin']) {
    calls = stubPool((sql) => {
      if (/AS policy_sets/.test(sql)) return { rows: [{ hosts: 0, interfaces: 0, policy_sets: 0, is_management: true, discovery_profiles: [], ssh_credentials: [] }] };
      if (/FROM policy_rules pr/.test(sql)) return { rows: [{ policy_rules: 0, template_rules: 0 }] };
    });
    r = await call('/api/vlans', vlansRouter, 'DELETE', `/${VLAN_ID}`, undefined, who);
    assert.equal(r.status, 409, who);
    assert.equal(r.body.error, 'management_vlan_in_use');
    assert.ok(!calls.some((c) => /DELETE FROM vlans/.test(c.sql)));
  }
});

test('E-02 / E-11: subnet of a VLAN scanned by discovery is admin-only; referenced VLANs cannot be deleted', async () => {
  let calls = stubPool(vlanInfo({ in_discovery: true }));
  let r = await call('/api/vlans', vlansRouter, 'PUT', `/${VLAN_ID}`, { subnet: '127.0.0.1/32' });
  assert.equal(r.status, 403);
  assert.deepEqual(r.body, { ...DISCOVERY_VLAN_SUBNET_ADMIN_ONLY });
  // unchanged subnet (whole form resent) and other fields stay operator-editable
  calls = stubPool(vlanInfo({ in_discovery: true }));
  r = await call('/api/vlans', vlansRouter, 'PUT', `/${VLAN_ID}`, { subnet: '10.250.0.0/24', name: 'x' });
  assert.equal(r.status, 200);
  calls = stubPool(vlanInfo({ in_discovery: true }));
  r = await call('/api/vlans', vlansRouter, 'PUT', `/${VLAN_ID}`, { subnet: '127.0.0.1/32' }, 'admin');
  assert.equal(r.status, 200);
  assert.deepEqual(JSON.parse(calls.find((c) => /'VLAN_UPDATE'|VLAN_UPDATE/.test(JSON.stringify(c.params))).params.at(-1)).previousSubnet, '10.250.0.0/24');

  for (const [usage, error] of [[{ discovery_profiles: ['nightly'] }, 'vlan_in_use_by_discovery'], [{ ssh_credentials: ['vlan-cred'] }, 'vlan_in_use_by_ssh_credential']]) {
    calls = stubPool((sql) => {
      if (/AS policy_sets/.test(sql)) return { rows: [{ hosts: 0, interfaces: 0, policy_sets: 0, is_management: false, discovery_profiles: [], ssh_credentials: [], ...usage }] };
      if (/FROM policy_rules pr/.test(sql)) return { rows: [{ policy_rules: 0, template_rules: 0 }] };
    });
    r = await call('/api/vlans', vlansRouter, 'DELETE', `/${VLAN_ID}`, undefined, 'admin');
    assert.equal(r.status, 409);
    assert.equal(r.body.error, error);
  }
});

// --- E-04 / E-05: hosts ---------------------------------------------------------------------------------------------

function hostDb(over = {}) {
  return (sql, params) => {
    if (/SELECT DISTINCT scope_id::text AS id FROM ssh_credentials/.test(sql)) {
      const scoped = (over.scoped ?? []).filter((id) => params[1].includes(id));
      return { rows: scoped.map((id) => ({ id })) };
    }
    if (/FROM hosts WHERE id = \$1 FOR UPDATE/.test(sql) && /swarm_cluster/.test(sql)) return { rows: [over.current ?? { id: HOST_ID, hostname: 'web1', vlan_id: null, swarm_cluster: null, swarm_role: null, swarm_addr: null, firewall_backend: 'auto', docker_published_ports: false }] };
    if (/SELECT tag_id, source FROM host_tags/.test(sql)) return { rows: over.tags ?? [] };
    if (/INSERT INTO hosts/.test(sql)) return { rows: [{ id: HOST_ID, hostname: params[0] }] };
    if (/UPDATE hosts/.test(sql)) return { rows: [{ id: HOST_ID, hostname: 'web1', firewall_backend: over.newBackend ?? 'auto', docker_published_ports: false, vlan_id: null }] };
    if (/FROM hosts h\s+LEFT JOIN vlans/.test(sql)) return { rows: [{ id: HOST_ID, hostname: 'web1' }] };
  };
}

test('E-01: host create/update never use the pool while holding a pooled client', async () => {
  let calls = stubPool(hostDb());
  let r = await call('/api', hostsRouter, 'POST', '/', { hostname: 'web1', tagIds: [TAG_ID] }, 'admin');
  assert.equal(r.status, 201, JSON.stringify(r.body));
  assert.equal(calls.poolWhileHeld ?? 0, 0);
  assert.equal(calls.find((c) => /HOST_CREATE|INSERT INTO audit_events/.test(c.sql)).via, 'client');
  calls = stubPool(hostDb());
  r = await call('/api', hostsRouter, 'PUT', `/${HOST_ID}`, { environment: 'prod', tagIds: [TAG_ID] }, 'admin');
  assert.equal(r.status, 200, JSON.stringify(r.body));
  assert.equal(calls.poolWhileHeld ?? 0, 0);
  await new Promise((res) => setTimeout(res, 30)); // background tag re-evaluation hits the stub
});

test('E-04: Swarm settings are admin-only; resending them unchanged is fine', async () => {
  stubPool(hostDb());
  let r = await call('/api', hostsRouter, 'POST', '/', { hostname: 'fake-node', swarmCluster: 'prod', swarmAddr: '203.0.113.66' });
  assert.equal(r.status, 403);
  assert.deepEqual(r.body, { ...SWARM_FORBIDDEN });
  r = await call('/api', hostsRouter, 'POST', '/', { hostname: 'plain', swarmCluster: '' });
  assert.equal(r.status, 201, 'an empty cluster is no Swarm membership');

  let calls = stubPool(hostDb());
  r = await call('/api', hostsRouter, 'PUT', `/${HOST_ID}`, { swarmCluster: 'prod', swarmRole: 'manager', swarmAddr: '203.0.113.66' });
  assert.equal(r.status, 403);
  assert.ok(!calls.some((c) => /UPDATE hosts/.test(c.sql)));
  const current = { id: HOST_ID, hostname: 'web1', vlan_id: null, swarm_cluster: 'prod', swarm_role: 'worker', swarm_addr: '10.0.0.5' };
  stubPool(hostDb({ current }));
  r = await call('/api', hostsRouter, 'PUT', `/${HOST_ID}`, { swarmCluster: 'prod', swarmRole: 'worker', swarmAddr: '10.0.0.5', environment: 'x' });
  assert.equal(r.status, 200);
  stubPool(hostDb({ current }));
  r = await call('/api', hostsRouter, 'PUT', `/${HOST_ID}`, { swarmCluster: null });
  assert.equal(r.status, 403, 'leaving the swarm is a change as well');
  stubPool(hostDb({ current }));
  r = await call('/api', hostsRouter, 'PUT', `/${HOST_ID}`, { swarmCluster: 'other' }, 'admin');
  assert.equal(r.status, 200);
  await new Promise((res) => setTimeout(res, 30));
});

test('E-04: host updates record old and new values of compiler-relevant columns', async () => {
  const calls = stubPool(hostDb({ newBackend: 'nftables' }));
  const r = await call('/api', hostsRouter, 'PUT', `/${HOST_ID}`, { firewallBackend: 'nftables' });
  assert.equal(r.status, 200);
  const ev = calls.find((c) => /INSERT INTO audit_events/.test(c.sql) && c.params[1] === 'HOST_UPDATE');
  const meta = JSON.parse(ev.params.at(-1));
  assert.deepEqual([meta.previous.firewall_backend, meta.current.firewall_backend], ['auto', 'nftables']);
  await new Promise((res) => setTimeout(res, 30));
});

test('E-05: tags / VLANs an SSH credential is scoped to are admin-only on hosts and tag rules', async () => {
  let calls = stubPool(hostDb({ scoped: [TAG_ID] }));
  let r = await call('/api', hostsRouter, 'POST', '/', { hostname: 'h2', tagIds: [TAG_ID] });
  assert.equal(r.status, 403);
  assert.deepEqual(r.body, { ...CREDENTIAL_SCOPE_CHANGE_FORBIDDEN });

  calls = stubPool(hostDb({ scoped: [TAG_ID] }));
  r = await call('/api', hostsRouter, 'PUT', `/${HOST_ID}`, { tagIds: [TAG_ID] });
  assert.equal(r.status, 403, 'adding');
  calls = stubPool(hostDb({ scoped: [TAG_ID], tags: [{ tag_id: TAG_ID, source: 'manual' }] }));
  r = await call('/api', hostsRouter, 'PUT', `/${HOST_ID}`, { tagIds: [] });
  assert.equal(r.status, 403, 'removing');
  calls = stubPool(hostDb({ scoped: [TAG_ID], tags: [{ tag_id: TAG_ID, source: 'manual' }] }));
  r = await call('/api', hostsRouter, 'PUT', `/${HOST_ID}`, { tagIds: [TAG_ID], environment: 'x' });
  assert.equal(r.status, 200, 'unchanged scoped tag is fine');
  calls = stubPool(hostDb({ scoped: [VLAN_ID] }));
  r = await call('/api', hostsRouter, 'PUT', `/${HOST_ID}`, { vlanId: VLAN_ID });
  assert.equal(r.status, 403, 'VLAN');
  calls = stubPool(hostDb({ scoped: [TAG_ID] }));
  r = await call('/api', hostsRouter, 'POST', '/bulk/assign-tag', { hostIds: [HOST_ID], tagId: TAG_ID });
  assert.equal(r.status, 403, 'bulk tag');
  assert.ok(!calls.some((c) => /INSERT INTO host_tags/.test(c.sql)));
  calls = stubPool((sql, params) => {
    if (/SELECT id, vlan_id FROM hosts/.test(sql)) return { rows: [{ id: HOST_ID, vlan_id: null }] };
    return hostDb({ scoped: [VLAN_ID] })(sql, params);
  });
  r = await call('/api', hostsRouter, 'POST', '/bulk/assign-vlan', { hostIds: [HOST_ID], vlanId: VLAN_ID });
  assert.equal(r.status, 403, 'bulk VLAN');
  calls = stubPool(hostDb({ scoped: [TAG_ID] }));
  r = await call('/api', hostsRouter, 'POST', '/bulk/assign-tag', { hostIds: [HOST_ID], tagId: TAG_ID }, 'admin');
  assert.equal(r.status, 200, 'admins may');
  assert.match(calls.find((c) => /INSERT INTO host_tags/.test(c.sql)).sql, /DO UPDATE SET source = 'manual'/, 'E-12: a manual add takes over a rule tag');

  calls = stubPool((sql, params) => {
    if (/SELECT 1 FROM tags WHERE id/.test(sql)) return { rows: [{}] };
    return hostDb({ scoped: [TAG_ID] })(sql, params);
  });
  r = await call('/api/tag-rules', tagRulesRouter, 'POST', '/', { name: 'r', tagId: TAG_ID, criteria: { logic: 'AND', conditions: [{ field: 'hostname', operator: 'contains', value: 'db' }] } });
  assert.equal(r.status, 403, 'tag rule');
  assert.ok(!calls.some((c) => /INSERT INTO tag_rules/.test(c.sql)));
  await new Promise((res) => setTimeout(res, 30));
});

test('E-07: CSV import updates only the given values and ignores unknown columns', async () => {
  const inserts = [];
  stubPool((sql, params) => {
    if (/INSERT INTO hosts/.test(sql)) { inserts.push(params); return { rows: [{ id: HOST_ID }] }; }
  });
  const r = await call('/api', hostsRouter, 'POST', '/bulk/import', { csvData: 'hostname,description,tags\nweb1,primary db,' }, 'admin');
  assert.equal(r.status, 200, JSON.stringify(r.body));
  assert.equal(r.body.imported, 1, JSON.stringify(r.body));
  assert.deepEqual(r.body.ignoredColumns, ['description']);
  // [hostname, ip, port, backend, vlan, enabled, setIp, setPort, setBackend, setVlan, setEnabled]
  assert.deepEqual(inserts[0].slice(6), [false, false, false, false, false]);
  const dup = await call('/api', hostsRouter, 'POST', '/bulk/import', { csvData: 'hostname,tags,tags\nweb1,a,b' }, 'admin');
  assert.equal(dup.status, 400);
  await new Promise((res) => setTimeout(res, 30));
});

// --- E-11: tags, credentials, IoT -------------------------------------------------------------------------------------

test('E-11: tag names are trimmed, non-blank and unique ignoring case; scoped tags cannot be deleted', async () => {
  let calls = stubPool(() => {});
  let r = await call('/api/tags', tagsRouter, 'POST', '/', { name: '   ' });
  assert.equal(r.status, 400);
  calls = stubPool((sql) => { if (/lower\(name\) = lower\(\$1\)/.test(sql)) return { rows: [{}] }; });
  r = await call('/api/tags', tagsRouter, 'POST', '/', { name: 'WEB' });
  assert.equal(r.status, 409);
  assert.equal(r.body.error, 'tag_exists');
  calls = stubPool((sql) => {
    if (/SELECT is_system, name FROM tags/.test(sql)) return { rows: [{ is_system: false, name: 'db' }] };
    if (/FROM policy_rules pr/.test(sql)) return { rows: [{ policy_rules: 0, template_rules: 0 }] };
    if (/FROM ssh_credentials WHERE scope_type = 'TAG'/.test(sql)) return { rows: [{ name: 'db-cred' }] };
  });
  r = await call('/api/tags', tagsRouter, 'DELETE', `/${TAG_ID}`, undefined, 'admin');
  assert.equal(r.status, 409);
  assert.equal(r.body.error, 'tag_in_use_by_ssh_credential');
  assert.ok(!calls.some((c) => /DELETE FROM tags/.test(c.sql)));
});

test('E-11: credential usernames are validated, names unique, deleting one in effective use needs force', async () => {
  let calls = stubPool(() => {});
  let r = await call('/api/ssh-credentials', sshCredentialsRouter, 'POST', '/', { name: 'x', username: 'root; id', authMethod: 'PASSWORD', password: 'pw' }, 'admin');
  assert.equal(r.status, 400);
  calls = stubPool((sql) => { if (/FROM ssh_credentials WHERE lower\(name\)/.test(sql)) return { rows: [{}] }; });
  r = await call('/api/ssh-credentials', sshCredentialsRouter, 'POST', '/', { name: 'Prod', username: 'root', authMethod: 'PASSWORD', password: 'pw' }, 'admin');
  assert.equal(r.status, 409);
  assert.equal(r.body.error, 'credential_name_exists');

  const db = (sql) => {
    if (/SELECT \* FROM ssh_credentials WHERE id=\$1/.test(sql)) return { rows: [{ id: CRED_ID, name: 'tag-cred', username: 'root', scope_type: 'TAG', scope_id: TAG_ID }] };
    if (/ec\.cred_id = \$1/.test(sql)) return { rows: [{ id: HOST_ID, hostname: 'web1' }] };
  };
  calls = stubPool(db);
  r = await call('/api/ssh-credentials', sshCredentialsRouter, 'DELETE', `/${CRED_ID}`, undefined, 'admin');
  assert.equal(r.status, 409);
  assert.equal(r.body.error, 'credential_in_effective_use');
  assert.deepEqual(r.body.hosts, ['web1']);
  assert.ok(!calls.some((c) => /DELETE FROM ssh_credentials/.test(c.sql)));
  calls = stubPool(db);
  r = await call('/api/ssh-credentials', sshCredentialsRouter, 'DELETE', `/${CRED_ID}?force=true`, undefined, 'admin');
  assert.equal(r.status, 200);
  const ev = calls.find((c) => /INSERT INTO audit_events/.test(c.sql));
  assert.deepEqual(JSON.parse(ev.params.at(-1)).affectedHosts, [{ id: HOST_ID, hostname: 'web1' }]);
});

test('E-09 / E-11: IoT gateways must be enabled hosts, assignments are audited, /0 addresses refused', async () => {
  const ASSET = '66666666-6666-4666-8666-666666666666';
  let calls = stubPool((sql) => {
    if (/SELECT id::text AS id, hostname, enabled FROM hosts/.test(sql)) return { rows: [{ id: HOST_ID, hostname: 'gw1', enabled: false }] };
  });
  let r = await call('/api/iot-assets', iotAssetsRouter, 'POST', `/${ASSET}/gateways`, { gatewayIds: [HOST_ID] });
  assert.equal(r.status, 400);
  assert.match(r.body.message, /disabled/);
  calls = stubPool((sql) => {
    if (/SELECT id::text AS id, hostname, enabled FROM hosts/.test(sql)) return { rows: [{ id: HOST_ID, hostname: 'gw1', enabled: true }] };
    if (/INSERT INTO iot_asset_gateways/.test(sql)) return { rowCount: 1 };
    if (/DELETE FROM iot_asset_gateways/.test(sql)) return { rowCount: 1 };
  });
  r = await call('/api/iot-assets', iotAssetsRouter, 'POST', `/${ASSET}/gateways`, { gatewayIds: [HOST_ID] });
  assert.equal(r.status, 200);
  assert.ok(calls.some((c) => /INSERT INTO audit_events/.test(c.sql) && c.params[1] === 'IOT_GATEWAY_ASSIGN'));
  r = await call('/api/iot-assets', iotAssetsRouter, 'DELETE', `/${ASSET}/gateways/${HOST_ID}`);
  assert.ok(calls.some((c) => /INSERT INTO audit_events/.test(c.sql) && c.params[1] === 'IOT_GATEWAY_REMOVE'));
  r = await call('/api/iot-assets', iotAssetsRouter, 'POST', '/', { name: 'all', ipAddress: '0.0.0.0/0' });
  assert.equal(r.status, 400);
});
