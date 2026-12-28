// Review 2026-12 (integrations, notification channels, Kubernetes): atomic config updates with their audit event
// (08-M1), NUL / control characters refused up front, same-project DENY kept for NetworkPolicy generation (08-M2b),
// another policy set over an applied NetworkPolicy is admin only (08-M2a), per-collector SIEM cooldown (08-M3),
// Kubernetes audit events with the source IP (08-L1), session-only writes (08-L2), lists of secrets masked and kept
// (08-L3a), short header values hidden (08-L3b), more secret key names (08-L3c), terse connection-test errors
// (08-L4b), an edited masked URL refused (08-L6).
// Runs against the built API (apps/api/dist) with the database pool stubbed; no PostgreSQL needed. Outbound traffic
// goes only to 127.0.0.1.
// Run after `npm run build`: node --test --test-reporter=tap tests/review-2026-12-integrations.test.mjs
import assert from 'node:assert/strict';
import fs from 'node:fs';
import net from 'node:net';
import { test } from 'node:test';

process.env.NODE_ENV = 'test';
process.env.DATABASE_URL = 'postgres://localhost/segmentra_test';
process.env.JWT_SECRET = 'test-only-secret-with-at-least-32-characters';
process.env.SEGMENTRA_KEK_B64 = Buffer.alloc(32, 1).toString('base64');
process.env.CORS_ORIGIN = '';
delete process.env.SEGMENTRA_ALLOW_PRIVATE_WEBHOOKS;
delete process.env.SEGMENTRA_K8S_PROTECTED_NAMESPACES;

const dist = (p) => new URL(`../apps/api/dist/${p}`, import.meta.url).href;
const src = (p) => fs.readFileSync(new URL(`../apps/api/src/${p}`, import.meta.url), 'utf8');
const { pool } = await import(dist('db/pool.js'));
const auth = await import(dist('middleware/auth.js'));
const { rejectNulBodies } = await import(dist('lib/policy-editors.js'));
const k8s = await import(dist('routes/kubernetes.js'));
const configSecrets = await import(dist('services/config-secrets.js'));
const secretMask = await import(dist('services/secret-mask.js'));
const siem = await import(dist('services/siem-forwarder.js'));
const listener = await import(dist('services/siem-audit-listener.js'));
const { integrationsRouter } = await import(dist('routes/integrations.js'));
const { notificationsRouter } = await import(dist('routes/notifications.js'));
const { endHostLockPool } = await import(dist('services/host-lock.js'));

test.after(async () => {
  await endHostLockPool().catch(() => {});
  await pool.end().catch(() => {});
});

const UID = '11111111-2222-4333-8444-555555555555';
const ID = '66666666-2222-4333-8444-555555555555';
const CLUSTER_ID = '44444444-2222-4333-8444-555555555555';
const NP_ID = '55555555-2222-4333-8444-555555555555';
const PV_ID = '77777777-2222-4333-8444-555555555555';

function mockRes() {
  return {
    statusCode: 200,
    status(code) { this.statusCode = code; return this; },
    json(payload) { this.body = payload; return this; },
  };
}

function routeLayer(router, method, path) {
  const layer = router.stack.find((l) => l.route?.path === path && l.route.methods[method]);
  assert.ok(layer, `route ${method.toUpperCase()} ${path} exists`);
  return layer;
}
const routeHandler = (router, method, path) => routeLayer(router, method, path).route.stack.at(-1).handle;

/** Stub pool.query and pool.connect with one handler; records every statement (BEGIN / COMMIT / ROLLBACK too). */
function stubPool(t, handler) {
  const calls = [];
  const q = async (sql, args = []) => {
    const text = typeof sql === 'string' ? sql : sql.text;
    calls.push({ sql: text, args });
    const r = (await handler(text, args)) ?? {};
    return { rows: r.rows ?? [], rowCount: r.rowCount ?? (r.rows ?? []).length };
  };
  let released = 0;
  t.mock.method(pool, 'query', q);
  t.mock.method(pool, 'connect', async () => ({ query: q, release() { released++; } }));
  calls.released = () => released;
  return calls;
}
const sqls = (calls) => calls.map((c) => c.sql.trim().split(/\s+/).slice(0, 3).join(' '));
const auditRows = (calls, action) => calls.filter((c) => c.sql.includes('INSERT INTO audit_events') && c.args[1] === action);
const as = (role, extra = {}) => ({ auth: { username: role, roles: [role], userId: UID }, ip: '192.0.2.44', ...extra });

/** A tiny secret_store plus one integration and one channel row, enough for create / update round trips. */
function stubStore(t) {
  const secrets = new Map();
  const state = { integration: null, channel: null };
  const calls = stubPool(t, (sql, args) => {
    if (sql.includes('INSERT INTO secret_store')) {
      const id = `sec-${secrets.size + 1}`;
      secrets.set(id, args.find((a) => Buffer.isBuffer(a)));
      return { rows: [{ id }] };
    }
    if (sql.includes('UPDATE secret_store')) { secrets.set(args[0], args[1]); return { rowCount: 1 }; }
    if (sql.includes('SELECT encrypted_blob FROM secret_store')) return { rows: [{ encrypted_blob: secrets.get(args[0]) }] };
    if (sql.includes('INSERT INTO integrations')) {
      state.integration = { id: ID, type: args[0], provider: args[1], name: args[2], enabled: args[4], config: JSON.parse(args[5]), config_secret_id: args[6] };
      return { rows: [state.integration] };
    }
    if (/^SELECT type, name, provider, enabled, config, config_secret_id FROM integrations/.test(sql)) return { rows: state.integration ? [state.integration] : [] };
    if (sql.includes('UPDATE integrations')) {
      if (args[6]) state.integration = { ...state.integration, config: JSON.parse(args[6]) };
      return { rows: [state.integration] };
    }
    if (sql.includes('INSERT INTO notification_channels')) {
      state.channel = { id: ID, name: args[0], type: args[1], config: JSON.parse(args[2]), config_secret_id: args[3], enabled: args[4] };
      return { rows: [state.channel] };
    }
    if (/^SELECT name, type, enabled, config, config_secret_id FROM notification_channels/.test(sql)) return { rows: state.channel ? [state.channel] : [] };
    if (sql.includes('UPDATE notification_channels')) {
      if (state.failChannelUpdate) throw new Error('simulated database error');
      if (args[3]) state.channel = { ...state.channel, config: JSON.parse(args[3]) };
      return { rows: [state.channel] };
    }
    return undefined;
  });
  state.calls = calls;
  state.full = (row) => configSecrets.loadFullConfig({ config_secret_id: row.config_secret_id });
  return state;
}

// ---------- 08-L3a / L3b / L3c: masking ----------

test('08-L3a: a list of secrets under a sensitive key is masked, and the masked list sent back keeps the stored secrets', () => {
  const stored = { apiKeys: ['key-aaaaaaaa1111', 'key-bbbbbbbb2222', 'short'], tokens: [{ token: 'tok-cccccccc3333' }], tags: ['plain', 'values'] };
  const masked = secretMask.maskConfigSecrets(stored);
  assert.deepEqual(masked.apiKeys, ['••••1111', '••••2222', '••••']);
  assert.equal(masked.tokens[0].token, '••••3333');
  assert.deepEqual(masked.tags, ['plain', 'values'], 'lists under ordinary keys are untouched');
  assert.doesNotMatch(JSON.stringify(masked), /aaaaaaaa|bbbbbbbb|cccccccc|short/);
  assert.deepEqual(secretMask.maskConfigSecrets(masked), masked, 'idempotent');

  // round trip: nothing is stored as a literal mask
  assert.deepEqual(secretMask.mergeConfigSecrets(stored, masked), stored);
  // one element replaced, one removed: the kept element is the stored secret it is the mask of
  assert.deepEqual(secretMask.mergeConfigSecrets(stored, { apiKeys: ['••••2222', 'key-new-99999999'] }).apiKeys, ['key-bbbbbbbb2222', 'key-new-99999999']);
  // a masked element with no stored counterpart is dropped, never stored
  assert.deepEqual(secretMask.mergeConfigSecrets({ apiKeys: ['key-aaaaaaaa1111'] }, { apiKeys: ['••••1111', '••••zzzz'] }).apiKeys, ['key-aaaaaaaa1111']);
  assert.deepEqual(secretMask.mergeConfigSecrets({}, { apiKeys: ['••••zzzz'] }).apiKeys, []);
  // the stored value was a single string, the update sends a list with a mask in it
  assert.deepEqual(secretMask.mergeConfigSecrets({ apiKeys: 'old-single-secret' }, { apiKeys: ['••••cret', 'fresh-secret-1234'] }).apiKeys, ['fresh-secret-1234']);
});

test('08-L3a: integration round trip through the API keeps a list of secrets (save, read masked, send back)', async (t) => {
  const db = stubStore(t);
  const keys = ['key-aaaaaaaa1111', 'key-bbbbbbbb2222'];
  let res = mockRes();
  await routeHandler(integrationsRouter, 'post', '/')(as('admin', { body: { type: 'soar', provider: 'x', name: 'soar-1', enabled: false, config: { baseUrl: 'https://soar.example', apiKeys: keys } } }), res);
  assert.equal(res.statusCode, 201, JSON.stringify(res.body));
  const shown = res.body.integration.config;
  assert.deepEqual(shown.apiKeys, ['••••1111', '••••2222'], 'the response is masked');
  assert.deepEqual(db.integration.config.apiKeys, ['••••1111', '••••2222'], 'so is the display copy in the config column');
  assert.deepEqual((await db.full(db.integration)).apiKeys, keys);

  res = mockRes();
  await routeHandler(integrationsRouter, 'put', '/:id')(as('admin', { params: { id: ID }, body: { config: { ...shown, note: 'edited' } } }), res);
  assert.equal(res.statusCode, 200, JSON.stringify(res.body));
  const full = await db.full(db.integration);
  assert.deepEqual(full.apiKeys, keys, 'the stored secrets are unchanged');
  assert.equal(full.note, 'edited');
  assert.doesNotMatch(JSON.stringify(full), /••••/);
});

test('08-L3a: a list of secrets that was not typed again does not follow a new destination', () => {
  const existing = { baseUrl: 'https://soar.example/api', apiKeys: ['key-aaaaaaaa1111', 'key-bbbbbbbb2222'] };
  const kept = (incoming) => configSecrets.secretsKeptForNewDestination('integration', existing, incoming, configSecrets.mergeIntegrationConfig(existing, incoming)).keptSecrets;
  assert.deepEqual(kept({ baseUrl: 'https://evil.example/api', apiKeys: ['••••1111', '••••2222'] }), ['apiKeys[0]', 'apiKeys[1]']);
  assert.deepEqual(kept({ baseUrl: 'https://evil.example/api' }), ['apiKeys[0]', 'apiKeys[1]'], 'omitted keeps, so it counts too');
  assert.deepEqual(kept({ baseUrl: 'https://new.example/api', apiKeys: ['key-aaaaaaaa1111', 'key-new-99999999'] }), [], 're-entered in clear');
  assert.deepEqual(kept({ baseUrl: 'https://soar.example/api', apiKeys: ['••••1111', '••••2222'] }), [], 'same destination');
});

test('08-L3b: custom header values of 8 characters or fewer are hidden entirely; the mask sent back keeps the value', () => {
  const stored = { url: 'https://hooks.example.com/a', customHeaders: { 'X-Short': 'abc', 'X-Eight': '12345678', 'X-Long': 'abcdefgh-123456', 'X-Empty': '' } };
  const shown = configSecrets.maskChannelConfig(stored);
  assert.deepEqual(shown.customHeaders, { 'X-Short': '••••', 'X-Eight': '••••', 'X-Long': '••••3456', 'X-Empty': '' });
  assert.deepEqual(configSecrets.maskChannelConfig(shown).customHeaders, shown.customHeaders, 'idempotent');
  assert.deepEqual(configSecrets.mergeChannelConfig(stored, shown).customHeaders, stored.customHeaders);
});

test('08-L3c: passphrase, pwd, psk and bearer are secret key names; a bare "key" is not', () => {
  for (const k of ['passphrase', 'keyPassphrase', 'pwd', 'adminPwd', 'psk', 'wifi_psk', 'bearer', 'bearerValue']) assert.equal(secretMask.isSensitiveKey(k), true, k);
  for (const k of ['key', 'keyword', 'monkey', 'host', 'port', 'facility', 'protocol', 'note', 'url']) assert.equal(secretMask.isSensitiveKey(k), false, k);
  assert.deepEqual(secretMask.maskConfigSecrets({ psk: 'long-preshared-key-1234', keyword: 'visible' }), { psk: '••••1234', keyword: 'visible' });
});

// ---------- 08-L6: an edited masked URL ----------

test('08-L6: an edited masked URL is refused (400 masked_url_edited); the unchanged mask or a full URL is accepted', async (t) => {
  const db = stubStore(t);
  const url = 'https://hooks.example.com/hooks/secret-path-123456?token=abc';
  let res = mockRes();
  await routeHandler(notificationsRouter, 'post', '/channels')(as('admin', { body: { name: 'hook', type: 'webhook', config: { url } } }), res);
  assert.equal(res.statusCode, 201, JSON.stringify(res.body));
  assert.equal(res.body.channel.config.url, 'https://hooks.example.com/••••');
  const put = routeHandler(notificationsRouter, 'put', '/channels/:id');
  const update = async (config) => { const r = mockRes(); await put(as('admin', { params: { id: ID }, body: { config } }), r); return r; };

  res = await update({ url: 'https://newhost.example.com/••••' });
  assert.equal(res.statusCode, 400);
  assert.equal(res.body.error, 'masked_url_edited');
  assert.deepEqual(res.body.fields, ['url']);
  assert.equal((await db.full(db.channel)).url, url, 'nothing was stored');
  assert.equal(db.calls.filter((c) => c.sql.includes('UPDATE notification_channels')).length, 0);

  res = await update({ url: 'https://hooks.example.com/••••' });
  assert.equal(res.statusCode, 200, JSON.stringify(res.body));
  assert.equal((await db.full(db.channel)).url, url, 'the unchanged mask keeps the stored URL');

  res = await update({ url: 'https://hooks.example.com/hooks/other-path-654321' });
  assert.equal(res.statusCode, 200, JSON.stringify(res.body));
  assert.equal((await db.full(db.channel)).url, 'https://hooks.example.com/hooks/other-path-654321');

  // integrations: every URL key
  assert.deepEqual(configSecrets.editedMaskedUrls('integration', { baseUrl: 'https://a.example/x/y' }, { baseUrl: 'https://b.example/••••', endpoint: 'https://c.example/••••', host: 'siem.example' }), ['baseUrl', 'endpoint']);
  assert.deepEqual(configSecrets.editedMaskedUrls('integration', { baseUrl: 'https://a.example/x/y' }, { baseUrl: 'https://a.example/••••' }), []);
  const iput = routeHandler(integrationsRouter, 'put', '/:id');
  db.integration = { id: ID, type: 'soar', name: 's', provider: 'x', enabled: false, config: { baseUrl: 'https://a.example/x/y' }, config_secret_id: null };
  res = mockRes();
  await iput(as('admin', { params: { id: ID }, body: { config: { baseUrl: 'https://b.example/••••' } } }), res);
  assert.equal(res.statusCode, 400);
  assert.equal(res.body.error, 'masked_url_edited');
});

// ---------- 08-M1: NUL / control characters, and one transaction ----------

test('08-M1: bodies with a NUL are refused by all three routers; names with control characters are invalid', async (t) => {
  for (const [name, router] of [['integrations', integrationsRouter], ['notifications', notificationsRouter], ['kubernetes', k8s.kubernetesRouter]]) {
    const idx = router.stack.findIndex((l) => l.handle === rejectNulBodies);
    assert.ok(idx >= 0, `${name}: rejectNulBodies is mounted`);
    assert.ok(router.stack.slice(0, idx).every((l) => !l.route), `${name}: before every route`);
  }
  const res = mockRes();
  let passed = false;
  rejectNulBodies({ body: { config: { url: 'https://h.example/x', note: 'a\u0000b' } } }, res, () => { passed = true; });
  assert.equal(res.statusCode, 400);
  assert.equal(passed, false);

  const calls = stubPool(t, () => undefined);
  const cases = [
    [integrationsRouter, '/', { type: 'soar', provider: 'x', name: 'bad\nname', config: {} }],
    [integrationsRouter, '/', { type: 'soar', provider: 'x\u001b[31m', name: 'ok', config: {} }],
    [notificationsRouter, '/channels', { name: 'bad\rname', type: 'webhook', config: {} }],
    [k8s.kubernetesRouter, '/clusters', { name: 'bad\u007fname', apiServerUrl: 'https://k8s.example:6443' }],
  ];
  for (const [router, path, body] of cases) {
    const r = mockRes();
    await routeHandler(router, 'post', path)(as('admin', { body }), r);
    assert.equal(r.statusCode, 400, JSON.stringify(body));
    assert.equal(r.body.error, 'invalid_body');
  }
  assert.equal(calls.length, 0, 'nothing reached the database');
});

test('08-M1: channel update stores the secret, the row and the audit event in one transaction, with the request IP', async (t) => {
  const db = stubStore(t);
  let res = mockRes();
  await routeHandler(notificationsRouter, 'post', '/channels')(as('admin', { body: { name: 'hook', type: 'webhook', config: { url: 'https://hooks.example.com/a', authHeader: 'Bearer OLD-SECRET-123456' } } }), res);
  assert.equal(res.statusCode, 201, JSON.stringify(res.body));
  let order = sqls(db.calls);
  const span = (from) => order.slice(order.indexOf('BEGIN', from), order.indexOf('COMMIT', from) + 1);
  assert.deepEqual(span(0), ['BEGIN', 'INSERT INTO secret_store', 'INSERT INTO notification_channels', 'INSERT INTO audit_events', 'COMMIT']);
  assert.equal(auditRows(db.calls, 'NOTIFICATION_CHANNEL_CREATE')[0].args[4], '192.0.2.44');

  const put = routeHandler(notificationsRouter, 'put', '/channels/:id');
  const start = db.calls.length;
  res = mockRes();
  await put(as('admin', { params: { id: ID }, body: { config: { url: 'https://hooks.example.com/a', authHeader: 'Bearer NEW-SECRET-654321' } } }), res);
  assert.equal(res.statusCode, 200, JSON.stringify(res.body));
  order = sqls(db.calls.slice(start));
  assert.deepEqual(order.slice(order.indexOf('BEGIN')), ['BEGIN', 'UPDATE secret_store SET', 'UPDATE notification_channels SET', 'INSERT INTO audit_events', 'COMMIT']);
  const ev = auditRows(db.calls, 'NOTIFICATION_CHANNEL_UPDATE');
  assert.equal(ev.length, 1);
  assert.equal(ev[0].args[0], UID);
  assert.equal(ev[0].args[4], '192.0.2.44', 'the audit event carries the request IP');
  assert.equal(ev[0].args[5].configChanged, true);
  assert.equal(db.calls.released(), 2, 'both connections were released');
});

test('08-M1: a failing row update rolls the secret write back and writes no audit event (channel, integration, cluster)', async (t) => {
  const db = stubStore(t);
  db.channel = { id: ID, name: 'hook', type: 'webhook', enabled: true, config: { url: 'https://hooks.example.com/a' }, config_secret_id: null };
  db.failChannelUpdate = true;
  await assert.rejects(
    routeHandler(notificationsRouter, 'put', '/channels/:id')(as('admin', { params: { id: ID }, body: { config: { url: 'https://attacker.example/x', authHeader: 'anything-at-all' } } }), mockRes()),
    /simulated database error/
  );
  let order = sqls(db.calls);
  assert.ok(order.indexOf('BEGIN') < order.indexOf('INSERT INTO secret_store'), 'the secret is written inside the transaction');
  assert.equal(order.at(-1), 'ROLLBACK');
  assert.ok(!order.includes('COMMIT'));
  assert.equal(db.calls.filter((c) => c.sql.includes('INSERT INTO audit_events')).length, 0);
  assert.equal(db.calls.released(), 1, 'the connection is released after the rollback');
});

test('08-M1: integration update and delete are transactional; a vanished row rolls back and answers 404', async (t) => {
  let row = { id: ID, type: 'soar', name: 's', provider: 'x', enabled: false, config: { baseUrl: 'https://a.example' }, config_secret_id: 'sec-1' };
  let fail = false;
  const calls = stubPool(t, (sql) => {
    if (sql.includes('SELECT encrypted_blob')) throw new Error('not needed');
    if (/^SELECT type, name/.test(sql)) return { rows: row ? [{ ...row, config_secret_id: null }] : [] };
    if (sql.includes('UPDATE integrations')) { if (fail) throw new Error('jsonb says no'); return { rows: [] }; }
    if (sql.includes('INSERT INTO secret_store')) return { rows: [{ id: 'sec-2' }] };
    if (sql.startsWith('DELETE FROM integrations')) return { rows: row ? [row] : [] };
    return undefined;
  });
  const put = routeHandler(integrationsRouter, 'put', '/:id');
  let res = mockRes();
  await put(as('admin', { params: { id: ID }, body: { config: { baseUrl: 'https://a.example', note: 'n' } } }), res);
  assert.equal(res.statusCode, 404, 'the row was deleted meanwhile');
  assert.equal(sqls(calls).at(-1), 'ROLLBACK', 'the new secret is not left behind');
  fail = true;
  await assert.rejects(put(as('admin', { params: { id: ID }, body: { config: { baseUrl: 'https://a.example', note: 'n' } } }), mockRes()), /jsonb says no/);
  assert.equal(sqls(calls).at(-1), 'ROLLBACK');
  assert.equal(calls.filter((c) => c.sql.includes('INSERT INTO audit_events')).length, 0);

  const start = calls.length;
  res = mockRes();
  await routeHandler(integrationsRouter, 'delete', '/:id')(as('admin', { params: { id: ID } }), res);
  assert.equal(res.statusCode, 200, JSON.stringify(res.body));
  const order = sqls(calls.slice(start));
  assert.deepEqual(order.slice(order.indexOf('BEGIN')), ['BEGIN', 'DELETE FROM integrations', 'DELETE FROM secret_store', 'INSERT INTO audit_events', 'COMMIT']);
  assert.equal(calls.released(), 3);
});

test('08-M1 / 08-L1: cluster update replaces credentials, row and audit event in one transaction; a failure rolls back', async (t) => {
  const cluster = { id: CLUSTER_ID, name: 'c', auth_type: 'token', api_server_url: 'https://k8s.corp.example:6443', credentials_secret_id: 'sec-1', ca_cert_secret_id: null, tls_skip_verify: false, kubeconfig_tls_skip_verify: false };
  let fail = false;
  const calls = stubPool(t, (sql) => {
    if (sql.includes('SELECT * FROM k8s_clusters WHERE id = $1')) return { rows: [cluster] };
    if (sql.includes('UPDATE secret_store')) return { rowCount: 1 };
    if (sql.includes('UPDATE k8s_clusters')) { if (fail) throw new Error('simulated database error'); return { rowCount: 1 }; }
    return undefined;
  });
  const put = routeHandler(k8s.kubernetesRouter, 'put', '/clusters/:id');
  const res = mockRes();
  await put(as('admin', { params: { id: CLUSTER_ID }, body: { apiServerUrl: 'https://k8s2.corp.example:6443', credentials: 'new-token' } }), res);
  assert.equal(res.statusCode, 200, JSON.stringify(res.body));
  const order = sqls(calls);
  const tx = order.slice(order.indexOf('BEGIN'), order.indexOf('COMMIT') + 1);
  assert.deepEqual(tx, ['BEGIN', 'UPDATE secret_store SET', 'UPDATE k8s_clusters SET', 'SELECT api_server_url, tls_skip_verify,', 'INSERT INTO audit_events', 'COMMIT']);
  const ev = auditRows(calls, 'K8S_CLUSTER_UPDATE');
  assert.equal(ev.length, 1);
  assert.equal(ev[0].args[0], UID, 'actor from the request');
  assert.equal(ev[0].args[4], '192.0.2.44', 'source IP from the request');
  assert.equal(ev[0].args[5].credentialsChanged, true);

  fail = true;
  const before = calls.length;
  await assert.rejects(put(as('admin', { params: { id: CLUSTER_ID }, body: { apiServerUrl: 'https://k8s3.corp.example:6443', credentials: 'other-token' } }), mockRes()), /simulated database error/);
  const failed = sqls(calls.slice(before));
  assert.ok(failed.includes('UPDATE secret_store SET') && failed.at(-1) === 'ROLLBACK' && !failed.includes('COMMIT'));
  assert.equal(auditRows(calls, 'K8S_CLUSTER_UPDATE').length, 1, 'no audit event for the rolled-back change');
  assert.equal(calls.released(), 2);
});

test('08-L1: Kubernetes audit events are written through auditRequest (actor and source IP of the request)', async (t) => {
  const W = '11111111-1111-4111-8111-111111111111';
  const T = '22222222-2222-4222-8222-222222222222';
  const calls = stubPool(t, (sql) => {
    if (/FROM k8s_workloads WHERE id/.test(sql)) return { rows: [{ id: W, cluster_id: CLUSTER_ID, namespace: 'apps', kind: 'Deployment', name: 'api' }] };
    if (/FROM tags WHERE id/.test(sql)) return { rows: [{ id: T, name: 'web' }] };
    if (/INSERT INTO k8s_workload_tags/.test(sql)) return { rows: [{ workload_id: W }] };
    return undefined;
  });
  const res = mockRes();
  await routeHandler(k8s.kubernetesRouter, 'post', '/workloads/:workloadId/map-tag')(as('operator', { params: { workloadId: W }, body: { tagId: T }, ip: '::ffff:198.51.100.9' }), res);
  assert.equal(res.statusCode, 200);
  const ev = auditRows(calls, 'K8S_WORKLOAD_TAG_MAP')[0];
  assert.match(ev.sql, /ip_address/);
  assert.equal(ev.args[0], UID);
  assert.equal(ev.args[4], '198.51.100.9');
  assert.equal(ev.args[5].tagName, 'web');
  assert.doesNotMatch(src('routes/kubernetes.ts'), /INSERT INTO audit_events/, 'no direct audit insert is left in the Kubernetes routes');
});

// ---------- 08-L2: writes need a session ----------

test('08-L2: writes to integrations, channels, rules and cluster records refuse API tokens; reads and Kubernetes apply do not', () => {
  const guarded = (router, method, path) => routeLayer(router, method, path).route.stack.some((l) => l.handle === auth.requireSession);
  const writes = [
    [integrationsRouter, 'post', '/'], [integrationsRouter, 'put', '/:id'], [integrationsRouter, 'delete', '/:id'],
    [notificationsRouter, 'post', '/channels'], [notificationsRouter, 'put', '/channels/:id'], [notificationsRouter, 'delete', '/channels/:id'],
    [notificationsRouter, 'post', '/channels/:id/rules'], [notificationsRouter, 'delete', '/rules/:ruleId'],
    [k8s.kubernetesRouter, 'post', '/clusters'], [k8s.kubernetesRouter, 'put', '/clusters/:id'], [k8s.kubernetesRouter, 'delete', '/clusters/:id'],
  ];
  for (const [router, method, path] of writes) assert.equal(guarded(router, method, path), true, `${method.toUpperCase()} ${path} needs a session`);
  const open = [
    [integrationsRouter, 'get', '/'], [integrationsRouter, 'get', '/:id'], [notificationsRouter, 'get', '/channels'], [notificationsRouter, 'get', '/log'],
    [k8s.kubernetesRouter, 'get', '/clusters'], [k8s.kubernetesRouter, 'get', '/clusters/:id/network-policies'],
    [k8s.kubernetesRouter, 'post', '/clusters/:id/deploy-policy'], [k8s.kubernetesRouter, 'post', '/clusters/:id/network-policies/:npId/apply'],
    [k8s.kubernetesRouter, 'post', '/clusters/:id/network-policies/:npId/check'], [k8s.kubernetesRouter, 'post', '/clusters/:id/network-policies/:npId/remove'],
  ];
  for (const [router, method, path] of open) assert.equal(guarded(router, method, path), false, `${method.toUpperCase()} ${path} stays open to tokens`);

  // what the guard answers
  const res = mockRes();
  let passed = false;
  auth.requireSession({ auth: { username: 'ci', roles: ['admin'], userId: UID, apiTokenId: 't1' } }, res, () => { passed = true; });
  assert.equal(res.statusCode, 403);
  assert.equal(res.body.error, 'session_required');
  assert.equal(passed, false);
  auth.requireSession({ auth: { username: 'a', roles: ['admin'], userId: UID } }, mockRes(), () => { passed = true; });
  assert.equal(passed, true);
  // the token deny-list is unchanged: adding these paths there would close the reads too
  assert.doesNotMatch(src('middleware/auth.ts').match(/API_TOKEN_DENIED_PATH\s*=.*$/m)?.[0] ?? '', /integrations|notifications|k8s/);
});

// ---------- 08-M2a: another policy set over an applied NetworkPolicy ----------

test('08-M2a: a manifest from a different policy set over an applied NetworkPolicy is admin only', async (t) => {
  let applied = [{ name: 'payments-strict' }];
  const np = { id: NP_ID, cluster_id: CLUSTER_ID, namespace: 'payments', policy_name: 'segmentra-ingress', policy_version_id: PV_ID, status: 'GENERATED', manifest: { spec: { podSelector: {}, ingress: [{ from: [{ ipBlock: { cidr: '0.0.0.0/0' } }] }] } } };
  const calls = stubPool(t, (sql) => {
    if (sql.includes('SELECT * FROM k8s_clusters WHERE id = $1')) return { rows: [{ id: CLUSTER_ID, enabled: true, auth_type: 'token', credentials_secret_id: null }] };
    if (sql.includes('SELECT * FROM k8s_network_policies WHERE id = $1 AND cluster_id = $2')) return { rows: [np] };
    if (sql.includes('IS DISTINCT FROM')) return { rows: applied };
    return undefined;
  });
  // refused before the cluster is contacted (and before the lock), whoever generated the manifest
  const res = mockRes();
  await routeHandler(k8s.kubernetesRouter, 'post', '/clusters/:id/network-policies/:npId/apply')(as('operator', { params: { id: CLUSTER_ID, npId: NP_ID }, body: {} }), res);
  assert.equal(res.statusCode, 403);
  assert.equal(res.body.error, 'different_policy_set_requires_admin');
  assert.match(res.body.message, /payments-strict/);
  const q = calls.find((c) => c.sql.includes('IS DISTINCT FROM'));
  assert.match(q.sql, /n\.status = 'APPLIED' AND n\.id <> \$4/, 'compared with the APPLIED record of the same cluster, namespace and name');
  assert.match(q.sql, /pv\.policy_set_id IS DISTINCT FROM \(SELECT me\.policy_set_id FROM policy_versions me WHERE me\.id = \$6\)/);
  assert.deepEqual(q.args, [CLUSTER_ID, 'payments', 'segmentra-ingress', NP_ID, null, PV_ID]);
  assert.equal(calls.filter((c) => c.sql.includes('UPDATE k8s_network_policies')).length, 0);

  // dry runs are judged the same way
  const dry = mockRes();
  await routeHandler(k8s.kubernetesRouter, 'post', '/clusters/:id/network-policies/:npId/apply')(as('operator', { params: { id: CLUSTER_ID, npId: NP_ID }, body: { dryRun: true } }), dry);
  assert.equal(dry.body.error, 'different_policy_set_requires_admin');

  // the helper: admins are never asked; the same set (no differing row) passes; the live object's version is checked too
  const before = calls.length;
  assert.equal(await k8s.differentPolicySetRefusal(as('admin'), CLUSTER_ID, np), null);
  assert.equal(calls.length, before, 'no query for an admin');
  applied = [];
  assert.equal(await k8s.differentPolicySetRefusal(as('operator'), CLUSTER_ID, np), null, 'a newer version of the same policy set stays an operator action');
  applied = [{ name: 'other' }];
  const live = '88888888-2222-4333-8444-555555555555';
  assert.equal((await k8s.differentPolicySetRefusal(as('operator'), CLUSTER_ID, np, live)).error, 'different_policy_set_requires_admin');
  assert.equal(calls.at(-1).args[4], live);
  await k8s.differentPolicySetRefusal(as('operator'), CLUSTER_ID, np, 'not-a-uuid');
  assert.equal(calls.at(-1).args[4], null, 'an annotation that is not a uuid is ignored, not sent to the database');
  // both checks are in the apply handler: before the lock, under it, and against the live object
  const text = src('routes/kubernetes.ts');
  assert.equal((text.match(/await differentPolicySetRefusal\(/g) ?? []).length, 3);
});

// ---------- 08-M2b: a same-project DENY ----------

test('08-M2b: a same-project DENY is applied to the whole tag instead of being skipped; a same-project ALLOW is still skipped', async (t) => {
  const TAG = '99999999-2222-4333-8444-555555555555';
  const rule = (o) => ({ id: `r${o.order_index}`, order_index: o.order_index, direction: 'IN', protocol: 'tcp', ports: '22', source_type: 'CIDR', source_value: '0.0.0.0/0', source_same_project: false, comment: null, ...o });
  let rules = [];
  const calls = stubPool(t, (sql) => {
    if (sql.includes('SELECT id, cni FROM k8s_clusters')) return { rows: [{ id: CLUSTER_ID, cni: 'calico' }] };
    if (/SELECT status\b.* FROM policy_versions/.test(sql)) return { rows: [{ status: 'APPROVED' }] };
    if (sql.includes('FROM policy_rules WHERE policy_version_id')) return { rows: rules };
    if (sql.includes('INSERT INTO k8s_network_policies')) return { rows: [{ id: NP_ID }] };
    // TAG resolution: the tag's hosts
    if (/host_tags|FROM hosts/.test(sql)) return { rows: [{ ip: '10.9.0.5', mgmt_ip: '10.9.0.5', address: '10.9.0.5', ip_address: '10.9.0.5' }] };
    return undefined;
  });
  const gen = routeHandler(k8s.kubernetesRouter, 'post', '/clusters/:id/deploy-policy');
  const call = async () => { const res = mockRes(); await gen(as('operator', { params: { id: CLUSTER_ID }, body: { policyVersionId: PV_ID, namespace: 'apps', policyName: 'p' } }), res); return res; };

  rules = [
    rule({ order_index: 1, action: 'DENY', source_type: 'TAG', source_value: TAG, source_same_project: true }),
    rule({ order_index: 2, action: 'ALLOW', source_type: 'CIDR', source_value: '10.0.0.0/8' }),
  ];
  let res = await call();
  const warnings = res.body.warnings ?? [];
  const denyWarning = warnings.find((w) => w.startsWith('rule #1') && /same project/.test(w));
  assert.ok(denyWarning, JSON.stringify(res.body));
  assert.match(denyWarning, /applied to every host with the tag/);
  assert.doesNotMatch(warnings.join('\n'), /NOT taken into account/);
  assert.ok(warnings.some((w) => w.startsWith('rule #1') && /excluded from later ALLOW rules/.test(w)), 'the DENY reached the DENY branch');
  assert.ok(calls.some((c) => c.args?.includes?.(TAG)), 'the tag was resolved');
  assert.equal(res.statusCode, 201, JSON.stringify(res.body));
  const narrowed = JSON.parse(calls.filter((c) => c.sql.includes('INSERT INTO k8s_network_policies')).at(-1).args[4]);
  assert.deepEqual(narrowed.spec.ingress[0].from, [{ ipBlock: { cidr: '10.0.0.0/8', except: ['10.9.0.5/32'] } }], 'the later ALLOW is narrowed by the DENY');

  rules = [
    rule({ order_index: 1, action: 'ALLOW', source_type: 'TAG', source_value: TAG, source_same_project: true }),
    rule({ order_index: 2, action: 'ALLOW', source_type: 'CIDR', source_value: '10.0.0.0/8' }),
  ];
  res = await call();
  assert.equal(res.statusCode, 201, JSON.stringify(res.body));
  assert.ok(res.body.warnings.some((w) => w.startsWith('rule #1') && /same project.*; skipped$/.test(w)));
  const manifest = JSON.parse(calls.filter((c) => c.sql.includes('INSERT INTO k8s_network_policies')).at(-1).args[4]);
  assert.deepEqual(manifest.spec.ingress, [{ ports: [{ protocol: 'TCP', port: 22 }], from: [{ ipBlock: { cidr: '10.0.0.0/8' } }] }], 'the ALLOW was not widened to the tag');
});

// ---------- 08-M3: per-collector cooldown ----------

test('08-M3: a failing collector is skipped while another takes the events, and tried again when nobody does', async (t) => {
  const received = [];
  const socks = new Set();
  const server = net.createServer((sock) => { socks.add(sock); sock.on('close', () => socks.delete(sock)); sock.on('data', (d) => received.push(d.toString('utf8'))); });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const goodPort = server.address().port;
  const closed = net.createServer();
  await new Promise((r) => closed.listen(0, '127.0.0.1', r));
  const deadPort = closed.address().port;
  await new Promise((r) => closed.close(r));
  process.env.SEGMENTRA_ALLOW_PRIVATE_WEBHOOKS = 'true';
  listener.resetSiemListenerStateForTests();
  siem.invalidateSiemIntegrationCache();
  t.after(() => { delete process.env.SEGMENTRA_ALLOW_PRIVATE_WEBHOOKS; server.close(); siem.invalidateSiemIntegrationCache(); });

  let configs = [{ host: '127.0.0.1', port: goodPort, protocol: 'tcp' }, { host: '127.0.0.1', port: deadPort, protocol: 'tcp' }];
  stubPool(t, (sql) => (/FROM integrations WHERE type = 'siem'/.test(sql) ? { rows: configs.map((config, i) => ({ id: `i${i}`, config, config_secret_id: null })) } : undefined));
  const errors = t.mock.method(console, 'error', () => {});
  const failures = () => errors.mock.calls.filter((c) => String(c.arguments[0]).includes('Failed to send syslog')).length;
  const event = (n) => ({ action: `EVT_${n}`, entityType: 'e', entityId: 'i' });

  assert.deepEqual(await siem.forwardAuditToSiem(event(1)), { sent: 1, targets: 2 });
  assert.equal(failures(), 1, 'the dead collector was tried once');
  for (let n = 2; n <= 4; n++) assert.deepEqual(await siem.forwardAuditToSiem(event(n)), { sent: 1, targets: 2 }, 'a skipped collector still counts as a target');
  assert.equal(failures(), 1, 'and then left alone: no connect attempt (or timeout) per event');
  for (let i = 0; i < 100 && received.join('').split('EVT_').length < 9; i++) await new Promise((r) => setTimeout(r, 10));
  for (let n = 1; n <= 4; n++) assert.match(received.join(''), new RegExp(`action="EVT_${n}"`));

  // an integration change forgets the cooldown
  siem.invalidateSiemIntegrationCache();
  await siem.forwardAuditToSiem(event(5));
  assert.equal(failures(), 2);

  // nobody takes the event: every collector is tried, cooling down or not, so "no collector accepted it" is real
  for (const sock of socks) sock.destroy();
  await new Promise((r) => server.close(r));
  siem.invalidateSiemIntegrationCache();
  await siem.forwardAuditToSiem(event(6)); // both fail, both cooling down now
  const base = failures();
  assert.deepEqual(await siem.forwardAuditToSiem(event(7)), { sent: 0, targets: 2 });
  assert.equal(failures(), base + 2, 'both were tried again');

  // a single collector is never skipped (the listener and the sweep decide when to retry, as before)
  configs = [{ host: '127.0.0.1', port: deadPort, protocol: 'tcp' }];
  siem.invalidateSiemIntegrationCache();
  const one = failures();
  assert.deepEqual(await siem.forwardAuditToSiem(event(8)), { sent: 0, targets: 1 });
  assert.deepEqual(await siem.forwardAuditToSiem(event(9)), { sent: 0, targets: 1 });
  assert.equal(failures(), one + 2);
});

test('08-M3: the listener still marks an event forwarded when one collector took it, and releases the claim when none did', async (t) => {
  const server = net.createServer((sock) => sock.resume());
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const goodPort = server.address().port;
  const closed = net.createServer();
  await new Promise((r) => closed.listen(0, '127.0.0.1', r));
  const deadPort = closed.address().port;
  await new Promise((r) => closed.close(r));
  process.env.SEGMENTRA_ALLOW_PRIVATE_WEBHOOKS = 'true';
  listener.resetSiemListenerStateForTests();
  siem.invalidateSiemIntegrationCache();
  t.mock.method(console, 'error', () => {});
  t.after(() => { delete process.env.SEGMENTRA_ALLOW_PRIVATE_WEBHOOKS; server.close(); siem.invalidateSiemIntegrationCache(); listener.resetSiemListenerStateForTests(); });
  let configs = [{ host: '127.0.0.1', port: deadPort, protocol: 'tcp' }, { host: '127.0.0.1', port: goodPort, protocol: 'tcp' }];
  const calls = stubPool(t, (sql, args) => {
    if (/FROM integrations WHERE type = 'siem'/.test(sql)) return { rows: configs.map((config, i) => ({ id: `i${i}`, config, config_secret_id: null })) };
    if (/WITH claimed AS/.test(sql)) return { rows: [{ id: args[0], timestamp: new Date(), ip_address: null, action: 'X', entity_type: 'e', entity_id: 'i', metadata: {}, actor_username: 'a' }] };
    return undefined;
  });
  const id = (n) => `aaaaaaaa-2222-4333-8444-00000000000${n}`;
  for (const n of [1, 2]) assert.equal(await listener.forwardAuditEventById(id(n)), true);
  assert.equal(calls.filter((c) => /SET siem_forwarded_at = now\(\), siem_claimed_at = NULL/.test(c.sql)).length, 2);

  configs = [{ host: '127.0.0.1', port: deadPort, protocol: 'tcp' }];
  siem.invalidateSiemIntegrationCache();
  const before = calls.length;
  assert.equal(await listener.forwardAuditEventById(id(3)), false);
  const after = calls.slice(before).map((c) => c.sql).join('\n');
  assert.doesNotMatch(after, /siem_forwarded_at = now\(\)/);
  assert.match(after, /SET siem_claimed_at = NULL WHERE id = \$1 AND siem_forwarded_at IS NULL/);
});

// ---------- 08-L4b: connection test errors ----------

test('08-L4b: the connection test reports only the status code for answers other than 401/403/404', () => {
  const text = src('services/k8s-client.ts');
  assert.match(text, /function statusError\(res: \{ status: number; json: any \}, what: string, terse = false\)/);
  assert.match(text, /const echo = !terse \|\| \[401, 403, 404\]\.includes\(res\.status\);/);
  assert.match(text, /statusError\(res, 'GET \/version', true\)/);
  assert.match(text, /statusError\(res, `list NetworkPolicies in \$\{namespace\}`, true\)\.message/);
  // apply / read / delete keep the API server's message (a rejected manifest must say why)
  assert.match(text, /statusError\(res, `apply NetworkPolicy \$\{ns\}\/\$\{name\}`\);/);
});
