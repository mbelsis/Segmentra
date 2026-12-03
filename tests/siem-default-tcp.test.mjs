// SIEM transport default: new SIEM integrations without a "protocol" are stored as TCP (delivery is confirmed and
// failed events are resent by the catch-up sweep); existing integrations without one keep UDP, so an upgrade never
// moves them to a port their collector may not listen on. Create/update responses carry a warning for UDP.
// Runs against the built API (apps/api/dist) with the database pool stubbed; no PostgreSQL needed.
// Run after `npm run build`: node --test tests/siem-default-tcp.test.mjs
import assert from 'node:assert/strict';
import { test } from 'node:test';

process.env.NODE_ENV = 'test';
process.env.DATABASE_URL = 'postgres://localhost/segmentra_test';
process.env.JWT_SECRET = 'test-only-secret-with-at-least-32-characters';
process.env.SEGMENTRA_KEK_B64 = Buffer.alloc(32, 3).toString('base64');
delete process.env.SEGMENTRA_ALLOW_PRIVATE_WEBHOOKS;

const dist = (p) => new URL(`../apps/api/dist/${p}`, import.meta.url).href;
const { pool } = await import(dist('db/pool.js'));
const { integrationsRouter } = await import(dist('routes/integrations.js'));
const siem = await import(dist('services/siem-forwarder.js'));

const UID = '11111111-2222-4333-8444-555555555555';
const INTEGRATION_ID = '22222222-2222-4333-8444-555555555555';

function mockRes() {
  return {
    statusCode: 200,
    status(code) { this.statusCode = code; return this; },
    json(payload) { this.body = payload; return this; },
  };
}
function routeHandler(router, method, path) {
  const layer = router.stack.find((l) => l.route?.path === path && l.route.methods[method]);
  assert.ok(layer, `route ${method.toUpperCase()} ${path} exists`);
  return layer.route.stack[layer.route.stack.length - 1].handle;
}

/**
 * Stub pool with a tiny secret_store and integrations table. `existing` is the stored config of INTEGRATION_ID
 * (kept in plain JSON in `config`, no secret: how rows looked before configs were encrypted).
 */
function stubDb(t, existing = null) {
  const secrets = new Map();
  const state = { inserted: null, existing };
  const q = async (sql, args = []) => {
    const text = typeof sql === 'string' ? sql : sql.text;
    if (text.includes('INSERT INTO secret_store')) {
      const id = `sec-${secrets.size + 1}`;
      secrets.set(id, args.find((a) => Buffer.isBuffer(a)));
      return { rows: [{ id }], rowCount: 1 };
    }
    if (text.includes('UPDATE secret_store')) { secrets.set(args[0], args[1]); return { rows: [], rowCount: 1 }; }
    if (text.includes('SELECT encrypted_blob FROM secret_store')) return { rows: [{ encrypted_blob: secrets.get(args[0]) }], rowCount: 1 };
    if (text.includes('INSERT INTO integrations')) {
      state.inserted = { id: INTEGRATION_ID, type: args[0], provider: args[1], name: args[2], enabled: args[4], config: JSON.parse(args[5]), config_secret_id: args[6] };
      return { rows: [state.inserted], rowCount: 1 };
    }
    if (/SELECT type, name, provider, enabled, config, config_secret_id FROM integrations/.test(text)) {
      return state.existing ? { rows: [{ type: 'siem', name: 'old', provider: 'syslog', enabled: true, config: state.existing, config_secret_id: null }], rowCount: 1 } : { rows: [] };
    }
    if (text.startsWith('UPDATE integrations') || text.includes('UPDATE integrations')) {
      return { rows: [{ id: INTEGRATION_ID, type: 'siem', name: 'old', provider: 'syslog', enabled: true, config: args[6] ? JSON.parse(args[6]) : state.existing, config_secret_id: args[8] ?? null }], rowCount: 1 };
    }
    if (text.includes('FROM users')) return { rows: [{ id: UID }], rowCount: 1 };
    return { rows: [], rowCount: 0 };
  };
  t.mock.method(pool, 'query', q);
  t.mock.method(pool, 'connect', async () => ({ query: q, release() {} }));
  state.secretConfig = async (id) => {
    const { loadFullConfig } = await import(dist('services/config-secrets.js'));
    return loadFullConfig({ config_secret_id: id });
  };
  return state;
}
const admin = { auth: { username: 'admin', roles: ['admin'], userId: UID }, ip: '192.0.2.1', get: () => undefined, headers: {} };
const create = routeHandler(integrationsRouter, 'post', '/');
const update = routeHandler(integrationsRouter, 'put', '/:id');
const siemBody = (config) => ({ type: 'siem', provider: 'syslog', name: 'siem-1', enabled: true, config });

test('siemProtocol: only an explicit "tcp" is TCP; a missing protocol is UDP (pre-existing integrations)', () => {
  assert.equal(siem.siemProtocol({ host: 'h', port: 514 }), 'udp');
  assert.equal(siem.siemProtocol({ host: 'h', port: 514, protocol: 'udp' }), 'udp');
  assert.equal(siem.siemProtocol({ host: 'h', port: 514, protocol: 'tcp' }), 'tcp');
  assert.equal(siem.siemProtocol('{"protocol":"tcp"}'), 'tcp');
  assert.equal(siem.siemProtocol(null), 'udp');
});

test('create: a SIEM integration without a protocol is stored as TCP, with no warning', async (t) => {
  const db = stubDb(t);
  const res = mockRes();
  await create({ ...admin, body: siemBody({ host: '10.0.0.5', port: 514 }) }, res);
  assert.equal(res.statusCode, 201, JSON.stringify(res.body));
  assert.equal(res.body.warning, undefined);
  assert.equal(db.inserted.config.protocol, 'tcp', 'the display copy shows tcp');
  const full = await db.secretConfig(db.inserted.config_secret_id);
  assert.equal(full.protocol, 'tcp', 'the encrypted config the forwarder reads says tcp');
});

test('create: an explicit UDP SIEM integration is kept as UDP and the response warns', async (t) => {
  const db = stubDb(t);
  const res = mockRes();
  await create({ ...admin, body: siemBody({ host: '10.0.0.5', port: 514, protocol: 'udp' }) }, res);
  assert.equal(res.statusCode, 201);
  assert.equal(db.inserted.config.protocol, 'udp');
  assert.equal(res.body.warning, siem.SIEM_UDP_WARNING);
});

test('create: other integration types are not given a protocol', async (t) => {
  const db = stubDb(t);
  const res = mockRes();
  await create({ ...admin, body: { type: 'soar', provider: 'x', name: 'soar-1', enabled: false, config: {} } }, res);
  assert.equal(res.statusCode, 201);
  assert.equal(db.inserted.config.protocol, undefined);
  assert.equal(res.body.warning, undefined);
});

test('update: an existing integration without a protocol stays UDP (not moved to TCP) and the response warns', async (t) => {
  stubDb(t, { host: '10.0.0.5', port: 514 });
  const res = mockRes();
  await update({ ...admin, params: { id: INTEGRATION_ID }, body: { config: { facility: 13 } } }, res);
  assert.equal(res.statusCode, 200, JSON.stringify(res.body));
  assert.equal(res.body.integration.config.protocol, undefined, 'the stored config still has no protocol (UDP)');
  assert.equal(res.body.warning, siem.SIEM_UDP_WARNING);

  const renamed = mockRes();
  await update({ ...admin, params: { id: INTEGRATION_ID }, body: { name: 'renamed' } }, renamed);
  assert.equal(renamed.body.warning, siem.SIEM_UDP_WARNING, 'also without a config change');
});

test('update: switching an existing integration to TCP clears the warning', async (t) => {
  stubDb(t, { host: '10.0.0.5', port: 514 });
  const res = mockRes();
  await update({ ...admin, params: { id: INTEGRATION_ID }, body: { config: { protocol: 'tcp' } } }, res);
  assert.equal(res.statusCode, 200, JSON.stringify(res.body));
  assert.equal(res.body.integration.config.protocol, 'tcp');
  assert.equal(res.body.warning, undefined);
});
