// Audit round 8 (authentication and integrations): Kubernetes credentials never follow an auth-type flip or a new
// CA, remove/check admin gates, webhook destinations compared by scheme/host/port/path, SIEM farewell and the
// persisted forwarding-gap marker, URL masking and recursive secret merge, compliance report redaction and the fixed
// legacy-report set, NAT64 destinations, audited channel/integration tests, IPv6 /64 limiter keys and the password
// check cap, typed usernames in failed-login events, the local last-admin guard and case-insensitive self checks.
// Runs against the built API (apps/api/dist) with the database pool stubbed; no PostgreSQL needed. Outbound traffic
// goes only to 127.0.0.1.
// Run after `npm run build`: node --test tests/audit-r8-auth-integrations.test.mjs
import assert from 'node:assert/strict';
import net from 'node:net';
import { spawnSync } from 'node:child_process';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

process.env.NODE_ENV = 'test';
process.env.DATABASE_URL = 'postgres://localhost/segmentra_test';
process.env.JWT_SECRET = 'test-only-secret-with-at-least-32-characters';
process.env.SEGMENTRA_KEK_B64 = Buffer.alloc(32, 1).toString('base64');
process.env.CORS_ORIGIN = '';
process.env.SEGMENTRA_BOOTSTRAP_TOKEN = 'r8-bootstrap-token-0123';
delete process.env.SEGMENTRA_ALLOW_PRIVATE_WEBHOOKS;
delete process.env.SEGMENTRA_K8S_PROTECTED_NAMESPACES;

const dist = (p) => new URL(`../apps/api/dist/${p}`, import.meta.url).href;
const { pool } = await import(dist('db/pool.js'));
const auth = await import(dist('routes/auth.js'));
const { adminRouter, lastAdminRefusal } = await import(dist('routes/admin.js'));
const { rateLimitKey } = await import(dist('lib/client-key.js'));
const k8s = await import(dist('routes/kubernetes.js'));
const k8sClient = await import(dist('services/k8s-client.js'));
const safeHttp = await import(dist('lib/safe-http.js'));
const configSecrets = await import(dist('services/config-secrets.js'));
const secretMask = await import(dist('services/secret-mask.js'));
const siem = await import(dist('services/siem-forwarder.js'));
const listener = await import(dist('services/siem-audit-listener.js'));
const { integrationsRouter } = await import(dist('routes/integrations.js'));
const { notificationsRouter } = await import(dist('routes/notifications.js'));
const report = await import(dist('services/compliance-report.js'));
const { complianceReportsRouter } = await import(dist('routes/compliance-reports.js'));

const UID = '11111111-2222-4333-8444-555555555555';
const OTHER = '22222222-2222-4333-8444-555555555555';
const CLUSTER_ID = '44444444-2222-4333-8444-555555555555';
const NP_ID = '55555555-2222-4333-8444-555555555555';
const INT_ID = '66666666-2222-4333-8444-555555555555';
const REPORT_ID = '77777777-2222-4333-8444-555555555555';

function mockRes() {
  return {
    statusCode: 200,
    headers: {},
    setHeader(k, v) { this.headers[k.toLowerCase()] = v; },
    status(code) { this.statusCode = code; return this; },
    json(payload) { this.body = payload; return this; },
    send(payload) { this.body = payload; return this; },
  };
}

function routeHandler(router, method, path) {
  const layer = router.stack.find((l) => l.route?.path === path && l.route.methods[method]);
  assert.ok(layer, `route ${method.toUpperCase()} ${path} exists`);
  const stack = layer.route.stack;
  return stack[stack.length - 1].handle;
}

function stubPool(t, handler) {
  const calls = [];
  const q = async (sql, args = []) => {
    const text = typeof sql === 'string' ? sql : sql.text;
    calls.push({ sql: text, args });
    const r = (await handler(text, args)) ?? {};
    return { rows: r.rows ?? [], rowCount: r.rowCount ?? (r.rows ?? []).length };
  };
  t.mock.method(pool, 'query', q);
  t.mock.method(pool, 'connect', async () => ({ query: q, release() {} }));
  return calls;
}
const auditRows = (calls, action) => calls.filter((c) => c.sql.includes('INSERT INTO audit_events') && (!action || c.args.includes(action)));
const meta = (call) => { const m = call.args.at(-1); return typeof m === 'string' ? JSON.parse(m) : m; };
const as = (role, extra = {}) => ({ auth: { username: role, roles: [role], userId: UID }, ip: '192.0.2.1', ...extra });

// ---------- 1 + 5: Kubernetes credentials, auth type and CA ----------

test('kubernetes PUT: flipping the auth type, an unparseable kubeconfig, or a new/removed CA need the credentials again', async (t) => {
  const put = routeHandler(k8s.kubernetesRouter, 'put', '/clusters/:id');
  let cluster;
  const calls = stubPool(t, (sql) => {
    if (sql.includes('SELECT * FROM k8s_clusters WHERE id = $1')) return { rows: [cluster] };
    if (sql.includes('UPDATE secret_store')) return { rowCount: 1 };
    if (sql.includes('INSERT INTO secret_store')) return { rows: [{ id: 'sec-new' }] };
    return undefined;
  });
  const call = async (body) => { const res = mockRes(); await put(as('admin', { params: { id: CLUSTER_ID }, body }), res); return res; };
  const updates = () => calls.filter((c) => c.sql.includes('UPDATE k8s_clusters')).length;

  for (const authType of ['token', 'service_account', 'eks', 'gke', 'aks']) {
    cluster = { id: CLUSTER_ID, name: 'c', auth_type: authType, api_server_url: 'https://k8s.corp.example:6443', credentials_secret_id: 'sec-1', ca_cert_secret_id: null, tls_skip_verify: false, kubeconfig_tls_skip_verify: false };
    // the reported attack: authType kubeconfig plus a new URL (the stored token does not parse as a kubeconfig)
    let res = await call({ authType: 'kubeconfig', apiServerUrl: 'https://evil.example' });
    assert.equal(res.statusCode, 400, authType);
    assert.equal(res.body.error, 'credentials_required_for_new_destination');
    // any other auth type without the credentials
    res = await call({ authType: authType === 'token' ? 'service_account' : 'token' });
    assert.equal(res.body.error, 'credentials_required_for_new_destination', `${authType}: flip`);
    // a CA certificate added / replaced
    res = await call({ caCert: '-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----' });
    assert.equal(res.body.error, 'credentials_required_for_new_destination', `${authType}: new CA`);
    // the same auth type written again is no change
    res = await call({ authType, description: 'x' });
    assert.equal(res.statusCode, 200, `${authType}: ${JSON.stringify(res.body)}`);
  }
  // removing a stored CA
  cluster = { ...cluster, auth_type: 'token', ca_cert_secret_id: 'sec-ca' };
  assert.equal((await call({ caCert: null })).body.error, 'credentials_required_for_new_destination');
  // a kubeconfig cluster whose stored secret does not parse: the URL is compared with the stored one
  cluster = { ...cluster, auth_type: 'kubeconfig', ca_cert_secret_id: null };
  assert.equal((await call({ apiServerUrl: 'https://evil.example' })).body.error, 'credentials_required_for_new_destination');
  assert.equal((await call({ authType: 'kubeconfig', description: 'y' })).body.error, 'credentials_required_for_new_destination', 'stored secret is not a kubeconfig');
  // with the credentials in the same request: accepted
  cluster = { ...cluster, auth_type: 'token' };
  const before = updates();
  const res = await call({ authType: 'service_account', credentials: 'new-token', caCert: '-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----' });
  assert.equal(res.statusCode, 200, JSON.stringify(res.body));
  assert.equal(updates(), before + 1);
  // no credentials stored: nothing to protect
  cluster = { ...cluster, credentials_secret_id: null };
  assert.equal((await call({ authType: 'kubeconfig', apiServerUrl: 'https://elsewhere.example' })).statusCode, 200);
});

// ---------- 2: remove / check gates ----------

test('kubernetes remove and check: protected namespaces, deny-all removal and disabled clusters', async (t) => {
  const remove = routeHandler(k8s.kubernetesRouter, 'post', '/clusters/:id/network-policies/:npId/remove');
  const check = routeHandler(k8s.kubernetesRouter, 'post', '/clusters/:id/network-policies/:npId/check');
  let cluster = { id: CLUSTER_ID, enabled: true, auth_type: 'token', credentials_secret_id: null };
  let np;
  stubPool(t, (sql) => {
    if (sql.includes('SELECT * FROM k8s_clusters WHERE id = $1')) return { rows: [cluster] };
    if (sql.includes('SELECT * FROM k8s_network_policies WHERE id = $1 AND cluster_id = $2')) return { rows: [np] };
    return undefined;
  });
  const call = async (h, role) => { const res = mockRes(); await h(as(role, { params: { id: CLUSTER_ID, npId: NP_ID }, body: {} }), res); return res; };

  np = { id: NP_ID, namespace: 'kube-system', policy_name: 'p', status: 'APPLIED', manifest: { spec: { ingress: [{ from: [] }] } } };
  for (const h of [remove, check]) {
    const res = await call(h, 'operator');
    assert.equal(res.statusCode, 403);
    assert.equal(res.body.error, 'protected_namespace_requires_admin');
  }
  // an admin passes the namespace gate (and then fails on the missing credentials, not on a gate)
  assert.notEqual((await call(check, 'admin')).statusCode, 403);

  np = { id: NP_ID, namespace: 'apps', policy_name: 'p', status: 'APPLIED', manifest: JSON.stringify({ spec: { podSelector: {}, ingress: [] } }) };
  let res = await call(remove, 'operator');
  assert.equal(res.statusCode, 403);
  assert.equal(res.body.error, 'deny_all_requires_admin');

  cluster = { ...cluster, enabled: false };
  for (const h of [remove, check]) {
    res = await call(h, 'admin');
    assert.equal(res.statusCode, 409);
    assert.equal(res.body.error, 'cluster_disabled');
  }
  assert.equal(k8s.isDenyAllSpec({ ingress: [] }), true);
  assert.equal(k8s.isDenyAllSpec({}), true);
  assert.equal(k8s.isDenyAllSpec({ ingress: [{}] }), false);
});

// ---------- 3 + 7: webhook destinations and nested secrets ----------

test('config secrets: scheme, effective port and path changes are new destinations; the query and default ports are not', () => {
  const existing = { url: 'https://hooks.example.com/hooks/a?x=1', authHeader: 'Bearer TOPSECRET-123456' };
  const kept = (incoming) => configSecrets.secretsKeptForNewDestination('notification_channel', existing, incoming, configSecrets.mergeChannelConfig(existing, incoming));
  for (const url of ['http://hooks.example.com/hooks/a', 'https://hooks.example.com:8443/hooks/a', 'https://hooks.example.com/hooks/b']) {
    const r = kept({ url });
    assert.equal(r.changed, true, url);
    assert.deepEqual(r.keptSecrets, ['authHeader'], url);
  }
  for (const url of ['https://HOOKS.example.com:443/hooks/a', 'https://hooks.example.com/hooks/a/', 'https://hooks.example.com/hooks/a?x=2']) {
    assert.deepEqual(kept({ url }).keptSecrets, [], url);
  }
  // display form: never a path or a query
  assert.equal(configSecrets.configDestination('notification_channel', existing), 'url=https://hooks.example.com:443');
  // SIEM: bare host with its own port field
  const s1 = { host: 'siem-a.example', port: 514, token: 'secret-token-1' };
  const siemKept = (incoming) => configSecrets.secretsKeptForNewDestination('integration', s1, incoming, configSecrets.mergeIntegrationConfig(s1, incoming)).keptSecrets;
  assert.deepEqual(siemKept({ host: 'siem-a.example', port: 514 }), []);
  assert.deepEqual(siemKept({ host: 'SIEM-A.example.', port: 514 }), []);
  assert.deepEqual(siemKept({ host: 'siem-a.example', port: 6514 }), ['token']);
  assert.deepEqual(siemKept({ host: 'siem-b.example', port: 514 }), ['token']);
  // nested secrets are seen too
  const n = { url: 'https://a.example/x', auth: { clientSecret: 'nested-secret-123456', user: 'u' } };
  const moved = { url: 'https://b.example/x', auth: { clientSecret: '••••3456', user: 'u' } };
  const merged = configSecrets.mergeIntegrationConfig(n, moved);
  assert.equal(merged.auth.clientSecret, 'nested-secret-123456', 'a masked nested secret keeps the stored value');
  assert.deepEqual(configSecrets.secretsKeptForNewDestination('integration', n, moved, merged).keptSecrets, ['auth.clientSecret']);
});

test('secret merge is recursive like masking; a masked value for a new nested key is not stored', () => {
  const stored = { a: { apiKey: 'k-1234567890', keep: 1 }, list: [{ password: 'p-1234567890' }], top: 'x' };
  const masked = secretMask.maskConfigSecrets(stored);
  assert.equal(masked.a.apiKey, '••••7890');
  const back = secretMask.mergeConfigSecrets(stored, masked);
  assert.deepEqual(back, stored);
  const cleared = secretMask.mergeConfigSecrets(stored, { a: { apiKey: '' }, list: [{}] });
  assert.equal(cleared.a.apiKey, '');
  assert.equal(cleared.list[0].password, 'p-1234567890', 'omitted keeps');
  assert.deepEqual(secretMask.mergeConfigSecrets({}, { a: { token: '••••abcd' } }), { a: {} });
});

// ---------- 6: URL masking ----------

test('URL masking keeps scheme, host and port only; the masked URL sent back keeps the stored one', () => {
  const url = 'https://hook.example.com/hooks/abcdefghijklmnopqrstuvwxyz?auth=hunter2hunter2';
  assert.equal(secretMask.maskUrlSecrets(url), 'https://hook.example.com/••••');
  assert.equal(secretMask.maskUrlSecrets('http://user:pw@h.example:8080/a'), 'http://h.example:8080/••••');
  assert.equal(secretMask.maskUrlSecrets('https://h.example'), 'https://h.example');
  assert.equal(secretMask.maskUrlSecrets(secretMask.maskUrlSecrets(url)), 'https://hook.example.com/••••', 'idempotent');
  assert.equal(secretMask.maskUrlSecrets('not a url'), '••••');
  const display = configSecrets.maskChannelConfig({ url, authHeader: 'Bearer abcdefgh1234' });
  assert.equal(display.url, 'https://hook.example.com/••••');
  assert.doesNotMatch(JSON.stringify(display), /hunter2|abcdefghij/);
  const merged = configSecrets.mergeChannelConfig({ url, authHeader: 'Bearer abcdefgh1234' }, display);
  assert.equal(merged.url, url);
  assert.equal(merged.authHeader, 'Bearer abcdefgh1234');
  // integrations: URL keys are masked too, the bare SIEM host is not
  const i = configSecrets.maskIntegrationConfig({ webhookUrl: url, host: 'siem.example' });
  assert.equal(i.webhookUrl, 'https://hook.example.com/••••');
  assert.equal(i.host, 'siem.example');
  assert.equal(configSecrets.mergeIntegrationConfig({ webhookUrl: url }, i).webhookUrl, url);
});

// ---------- 4: SIEM farewell and the forwarding gap marker ----------

test('SIEM: deleting or disabling an enabled SIEM integration first sends a farewell event to it', async (t) => {
  const received = [];
  const server = net.createServer((sock) => sock.on('data', (d) => received.push(d.toString('utf8'))));
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const port = server.address().port;
  process.env.SEGMENTRA_ALLOW_PRIVATE_WEBHOOKS = 'true';
  t.after(() => { delete process.env.SEGMENTRA_ALLOW_PRIVATE_WEBHOOKS; server.close(); siem.invalidateSiemIntegrationCache(); });
  const row = { type: 'siem', name: 'corp-siem', provider: 'syslog', enabled: true, config: { host: '127.0.0.1', port, protocol: 'tcp' }, config_secret_id: null };
  const calls = stubPool(t, (sql) => {
    if (sql.includes('FROM integrations WHERE id = $1') && sql.startsWith('SELECT')) return { rows: [row] };
    if (sql.startsWith('DELETE FROM integrations')) return { rows: [row] };
    if (sql.includes('UPDATE integrations')) return { rows: [{ ...row, enabled: false }] };
    return undefined;
  });
  const del = routeHandler(integrationsRouter, 'delete', '/:id');
  let res = mockRes();
  await del(as('admin', { params: { id: INT_ID } }), res);
  assert.equal(res.statusCode, 200);
  for (let i = 0; i < 50 && received.length === 0; i++) await new Promise((r) => setTimeout(r, 10));
  assert.match(received.join(''), /action="INTEGRATION_DELETE"/);
  assert.match(received.join(''), /siemForwarding="stopping"/);
  const delAudit = auditRows(calls, 'INTEGRATION_DELETE');
  assert.equal(delAudit.length, 1);
  assert.equal(meta(delAudit[0]).previousSiemNotified, true);
  // the farewell was sent before the row was deleted
  const firstDelete = calls.findIndex((c) => c.sql.startsWith('DELETE FROM integrations'));
  assert.ok(firstDelete > 0);

  received.length = 0;
  const put = routeHandler(integrationsRouter, 'put', '/:id');
  res = mockRes();
  await put(as('admin', { params: { id: INT_ID }, body: { enabled: false } }), res);
  assert.equal(res.statusCode, 200, JSON.stringify(res.body));
  for (let i = 0; i < 50 && received.length === 0; i++) await new Promise((r) => setTimeout(r, 10));
  assert.match(received.join(''), /change="disabled"/);
  assert.equal(meta(auditRows(calls, 'INTEGRATION_UPDATE')[0]).previousSiemNotified, true);

  // an unreachable collector: bounded and recorded, the change still happens
  const r = await siem.sendSiemFarewell({ host: '127.0.0.1', port: 1, protocol: 'tcp' }, { action: 'X', entityType: 'e', entityId: 'i' }, 500);
  assert.equal(r.sent, false);
  assert.ok(r.error);
});

test('SIEM: the gap check counts from the persisted marker and also runs while no SIEM is enabled', async (t) => {
  listener.resetSiemListenerStateForTests();
  siem.invalidateSiemIntegrationCache();
  t.after(() => siem.invalidateSiemIntegrationCache());
  const calls = stubPool(t, (sql) => {
    if (/FROM integrations WHERE type = 'siem' AND enabled = true$/m.test(sql) && sql.includes('config_secret_id')) return { rows: [] };
    if (sql.includes('count(*)::int AS n')) return { rows: [{ n: 2, oldest: new Date('2026-01-01T00:00:00Z'), newest: new Date('2026-01-01T00:05:00Z') }] };
    return undefined;
  });
  const sent = await listener.sweepPendingAuditEvents();
  assert.equal(sent, 0);
  const q = calls.find((c) => c.sql.includes('count(*)::int AS n'));
  assert.ok(q, 'the gap check ran without an enabled SIEM');
  assert.match(q.sql, /FROM system_settings WHERE key = \$4/);
  assert.equal(q.args[3], siem.SIEM_FORWARDING_SINCE_KEY);
  assert.match(q.sql, /\(SELECT t FROM since\) IS NOT NULL/, 'no marker: the scan is skipped');
  const gap = calls.filter((c) => c.sql.includes('INSERT INTO audit_events') && c.args[0] === listener.SIEM_GAP_ACTION);
  assert.equal(gap.length, 1);
  assert.equal(calls.filter((c) => /SELECT id FROM audit_events/.test(c.sql)).length, 0, 'nothing is claimed or sent');
});

test('SIEM: enabling an integration records the forwarding marker (never cleared)', async (t) => {
  const calls = stubPool(t, (sql) => {
    if (sql.includes('INSERT INTO secret_store')) return { rows: [{ id: 'sec-1' }] };
    if (sql.includes('INSERT INTO integrations')) return { rows: [{ id: INT_ID, type: 'siem', name: 's', enabled: true, config: {} }] };
    return undefined;
  });
  const post = routeHandler(integrationsRouter, 'post', '/');
  const res = mockRes();
  await post(as('admin', { body: { type: 'siem', provider: 'syslog', name: 's', enabled: true, config: { host: 'siem.example', port: 514 } } }), res);
  assert.equal(res.statusCode, 201, JSON.stringify(res.body));
  const mark = calls.find((c) => c.sql.includes('INSERT INTO system_settings'));
  assert.ok(mark);
  assert.equal(mark.args[0], 'siem_forwarding_since');
  assert.match(mark.sql, /ON CONFLICT \(key\) DO NOTHING/);
});

// ---------- 8 + 9: compliance reports ----------

function reportContent() {
  const rows = (r = []) => ({ rows: r, truncated: false });
  const cred = { name: 'root-key', auth: 'key', scope: 'GLOBAL', secretAt: '2020-01-01', ageDays: 2000 };
  return {
    period: { from: new Date(0).toISOString(), to: new Date().toISOString() },
    generatedAt: new Date().toISOString(),
    generatedBy: 'admin',
    parameters: { staleDays: 90, reviewDays: 180, credentialMaxAgeDays: 365, inactiveUserDays: 90, liveDrift: false },
    disclaimer: 'd',
    metrics: [{ id: 'inactive_users', label: 'Inactive', value: 1, status: 'attention' }],
    frameworks: [],
    evidence: {
      inventory: { hostsTotal: 0, hostsEnabled: 0, managed: 0, unmanaged: 0, stale: 0, byBackend: {}, hosts: rows() },
      policy: { policySets: 0, withApproved: 0, versionsByStatus: {}, notReviewed: rows(), reviewDays: 180 },
      changes: { versionsTouched: 0, approvedInPeriod: 0, rejectedInPeriod: 0, highRiskApproved: 0, selfApproved: 0, avgApprovalHours: null, pendingNow: 0, pendingOlderThan7d: 0, rows: rows() },
      deployments: { total: 0, byStatus: {}, withFailedHosts: 0, rollbacks: 0, requiringApproval: 0, failures: rows() },
      audit: { events: 10, actors: 1, firstAt: null, lastAt: null, privilegedEvents: 0, authEvents: 0, authByAction: {}, byAction: [] },
      access: { users: 3, active: 3, roleCounts: { admin: 2 }, admins: 2, ldapEnabled: false, inactiveDays: 90, inactive: rows([{ username: 'old-admin', roles: ['admin'], lastLoginAt: null, ageDays: 400, neverLoggedIn: true }]) },
      credentials: { ssh: 1, maxAgeDays: 365, older: rows([cred]), all: rows([cred]) },
      iot: { assets: 0, gateways: 0, byCriticality: {}, coverage: { summary: {}, zones: [] }, coverageRows: rows(), unprotected: rows(), all: rows() },
      kubernetes: { clusters: 0, withCredentials: 0, tlsNotVerified: 0, cniUnknown: 0, policiesByStatus: {}, driftedPolicies: 0 },
      swarm: { nodes: 0, clusters: {}, withPublishedPortEnforcement: 0 },
      drift: null,
    },
  };
}

test('compliance report: account and credential details are for admins only; integrity is checked on the stored snapshot', async (t) => {
  const get = routeHandler(complianceReportsRouter, 'get', '/:id');
  const content = reportContent();
  const row = { id: REPORT_ID, title: 'r', created_at: new Date(), period_from: new Date(0), period_to: new Date(), content, content_sha256: report.contentHash(content), content_hmac: report.contentHmac(content) };
  stubPool(t, (sql) => (sql.includes('SELECT * FROM compliance_reports') ? { rows: [row] } : undefined));
  const fetch = async (role, query) => { const res = mockRes(); await get(as(role, { params: { id: REPORT_ID }, query }), res); return res; };

  for (const role of ['viewer', 'operator', 'approver']) {
    const res = await fetch(role, { format: 'json' });
    assert.equal(res.body.integrity.verified, true, role);
    assert.doesNotMatch(JSON.stringify(res.body.content), /old-admin|root-key/, role);
    assert.deepEqual(res.body.content.metrics, content.metrics, 'metrics stay');
    assert.equal(res.body.content.evidence.access.redacted, true);
    assert.ok(!res.body.datasets.includes('credentials') && !res.body.datasets.includes('users_inactive'));
    for (const dataset of ['credentials', 'users_inactive']) {
      const csv = await fetch(role, { format: 'csv', dataset });
      assert.equal(csv.statusCode, 403, `${role} ${dataset}`);
    }
    const html = await fetch(role, { format: 'html' });
    assert.doesNotMatch(html.body, /old-admin|root-key/);
    assert.match(html.body, /administrators only/);
  }
  assert.match((await fetch('admin', { format: 'html' })).body, /old-admin/);
  const res = await fetch('admin', { format: 'json' });
  assert.match(JSON.stringify(res.body.content), /old-admin/);
  assert.ok(res.body.datasets.includes('credentials'));
  const csv = await fetch('admin', { format: 'csv', dataset: 'credentials' });
  assert.equal(csv.statusCode, 200);
  assert.match(csv.body, /root-key/);
  // the stored content was not modified by the redaction
  assert.equal(report.contentHash(content), row.content_sha256);
});

test('compliance report: a report without HMAC is legacy only when migration 056 recorded it', async (t) => {
  const get = routeHandler(complianceReportsRouter, 'get', '/:id');
  const content = { metrics: [], frameworks: [], evidence: {} };
  const row = { id: REPORT_ID, title: 'r', created_at: new Date(0), period_from: new Date(0), period_to: new Date(), content, content_sha256: report.contentHash(content), content_hmac: null };
  let genuine = false;
  const calls = stubPool(t, (sql) => {
    if (sql.includes('SELECT * FROM compliance_reports')) return { rows: [row] };
    if (sql.includes('FROM compliance_reports_legacy')) return { rows: [{ genuine }] };
    return undefined;
  });
  const fetch = async (query) => { const res = mockRes(); await get(as('viewer', { params: { id: REPORT_ID }, query }), res); return res; };
  let res = await fetch({ format: 'json' });
  assert.equal(res.body.integrity.verified, false, 'an HMAC-less report not in the legacy set (e.g. back-dated insert) fails');
  assert.equal(res.body.integrity.legacy, false);
  assert.equal((await fetch({ format: 'csv', dataset: 'metrics' })).statusCode, 409);
  genuine = true;
  res = await fetch({ format: 'json' });
  assert.equal(res.body.integrity.verified, true);
  assert.equal(res.body.integrity.legacy, true);
  const q = calls.find((c) => c.sql.includes('FROM compliance_reports_legacy'));
  assert.deepEqual(q.args, [REPORT_ID]);
  assert.ok(!calls.some((c) => c.sql.includes('created_at <=')), 'creation time no longer decides');
});

// ---------- 10: NAT64 ----------

test('Kubernetes and webhook destinations: IPv4 embedded in IPv6 (NAT64, 6to4, mapped) and 64:ff9b:1::/48 are checked', () => {
  for (const a of ['64:ff9b::a9fe:a9fe', '64:ff9b::169.254.169.254', '::ffff:169.254.169.254', '2002:a9fe:a9fe::1', '64:ff9b:1::1', '64:ff9b:1:ffff::a9fe:a9fe', 'fe80::1%eth0']) {
    assert.equal(k8sClient.isForbiddenAddress(a), true, a);
  }
  for (const a of ['::1', '127.0.0.1', '10.0.0.1', '64:ff9b::a00:1', '2001:db8::1']) {
    assert.equal(k8sClient.isForbiddenAddress(a), false, a);
  }
  assert.equal(safeHttp.isBlockedAddress('64:ff9b:1::a9fe:a9fe'), true);
  assert.equal(safeHttp.isBlockedAddress('64:ff9b:1:2::1'), true);
  assert.throws(() => k8sClient.validateClusterUrl('https://[64:ff9b::a9fe:a9fe]:6443'), /not allowed/);
});

// ---------- 11: tests are audited ----------

test('notification channel and integration tests write an audit event with the outcome', async (t) => {
  const channel = { id: INT_ID, name: 'hook', type: 'webhook', config: { url: 'http://127.0.0.1:1/hooks/secret-path-123?token=abc' }, config_secret_id: null };
  const integration = { id: INT_ID, name: 'soar-1', type: 'soar', provider: 'x', config: { url: 'https://soar.example/api/secret' }, config_secret_id: null };
  const calls = stubPool(t, (sql) => {
    if (sql.includes('SELECT * FROM notification_channels')) return { rows: [channel] };
    if (sql.includes('SELECT * FROM integrations')) return { rows: [integration] };
    if (sql.includes('INSERT INTO notification_log')) return { rows: [{ id: 'log-1' }] };
    return undefined;
  });
  let res = mockRes();
  await routeHandler(notificationsRouter, 'post', '/channels/:id/test')(as('admin', { params: { id: INT_ID } }), res);
  assert.equal(res.statusCode, 502);
  const ch = auditRows(calls, 'NOTIFICATION_CHANNEL_TEST');
  assert.equal(ch.length, 1);
  const chMeta = meta(ch[0]);
  assert.equal(chMeta.ok, false);
  assert.equal(chMeta.destination, 'url=http://127.0.0.1:1');
  assert.doesNotMatch(JSON.stringify(chMeta), /secret-path|token=abc/);

  res = mockRes();
  await routeHandler(integrationsRouter, 'post', '/:id/test')(as('admin', { params: { id: INT_ID } }), res);
  assert.equal(res.statusCode, 200);
  const it = auditRows(calls, 'INTEGRATION_TEST');
  assert.equal(it.length, 1);
  const itMeta = meta(it[0]);
  assert.equal(itMeta.ok, true);
  assert.equal(itMeta.destination, 'url=https://soar.example:443');
});

// ---------- 12: limiter keys, password-check cap, bootstrap token ----------

test('limiter keys: IPv6 per /64, IPv4-mapped as IPv4, zone ids ignored', () => {
  assert.equal(rateLimitKey('2001:db8:1:2:aaaa::1'), '2001:db8:1:2::/64');
  assert.equal(rateLimitKey('2001:DB8:1:2:ffff:ffff:ffff:ffff'), '2001:db8:1:2::/64');
  assert.equal(rateLimitKey('::ffff:203.0.113.5'), '203.0.113.5');
  assert.equal(rateLimitKey('203.0.113.5'), '203.0.113.5');
  assert.equal(rateLimitKey('fe80::1%eth0'), 'fe80:0:0:0::/64');
  assert.equal(rateLimitKey(''), 'unknown');
  assert.equal(rateLimitKey('garbage'), 'garbage');
  assert.equal(rateLimitKey(undefined), 'unknown');
});

test('login: addresses of one IPv6 /64 share the per-address limit; audit events keep the real address', async (t) => {
  auth.resetLoginThrottleForTests();
  t.after(() => auth.resetLoginThrottleForTests());
  const calls = stubPool(t, () => undefined);
  const login = routeHandler(auth.authRouter, 'post', '/login');
  const statuses = [];
  for (let i = 0; i < auth.IP_MAX_ATTEMPTS + 1; i++) {
    const res = mockRes();
    await login({ body: { username: `user${i}`, password: 'x' }, ip: `2001:db8:7:7::${(i + 1).toString(16)}`, socket: {} }, res);
    statuses.push(res.statusCode);
  }
  assert.deepEqual(statuses.slice(0, auth.IP_MAX_ATTEMPTS), Array(auth.IP_MAX_ATTEMPTS).fill(401));
  assert.equal(statuses.at(-1), 429, 'the 11th address of the same /64 is limited');
  const failed = auditRows(calls, 'LOGIN_FAILED');
  assert.equal(failed[0].args[4], '2001:db8:7:7::1', 'the audit event has the full address');
  // another /64 is not affected
  const res = mockRes();
  await login({ body: { username: 'u', password: 'x' }, ip: '2001:db8:7:8::1', socket: {} }, res);
  assert.equal(res.statusCode, 401);
});

test('login: concurrent password checks are capped; excess logins get 503 at once, uncounted', async () => {
  auth.resetLoginThrottleForTests();
  const releases = [];
  for (let i = 0; i < auth.PASSWORD_CHECK_CONCURRENCY; i++) releases.push(await auth.acquirePasswordCheckSlot());
  const waiting = [];
  for (let i = 0; i < auth.PASSWORD_CHECK_QUEUE_MAX; i++) waiting.push(auth.acquirePasswordCheckSlot());
  assert.ok(waiting.every((p) => p instanceof Promise));
  assert.equal(auth.acquirePasswordCheckSlot(), null, 'queue full');
  const login = routeHandler(auth.authRouter, 'post', '/login');
  const res = mockRes();
  await login({ body: { username: 'admin', password: 'x' }, ip: '198.51.100.77', socket: {} }, res);
  assert.equal(res.statusCode, 503);
  assert.equal(res.body.error, 'server_busy');
  assert.equal(auth.ipRetryAfterMs('198.51.100.77'), 0);
  // a released slot goes to the next waiter; releasing twice is harmless
  releases[0]();
  releases[0]();
  const next = await waiting[0];
  assert.equal(typeof next, 'function');
  auth.resetLoginThrottleForTests();
});

test('env: SEGMENTRA_BOOTSTRAP_TOKEN must be at least 16 characters when set', () => {
  const envModule = fileURLToPath(new URL('../apps/api/dist/lib/env.js', import.meta.url));
  const run = (extra) => spawnSync(process.execPath, ['--input-type=module', '-e', `await import(${JSON.stringify(envModule)})`], {
    env: { PATH: process.env.PATH, DATABASE_URL: 'postgres://x/y', JWT_SECRET: 'test-only-secret-with-at-least-32-characters', ...extra },
    encoding: 'utf8',
  });
  assert.equal(run({}).status, 0, 'unset: bootstrap disabled');
  assert.notEqual(run({ SEGMENTRA_BOOTSTRAP_TOKEN: 'short-token' }).status, 0);
  assert.equal(run({ SEGMENTRA_BOOTSTRAP_TOKEN: 'a-long-enough-token' }).status, 0);
});

test('bootstrap: the attempt limit is per /64 for IPv6 clients', async (t) => {
  stubPool(t, () => undefined);
  const boot = routeHandler(adminRouter, 'post', '/bootstrap');
  const statuses = [];
  for (let i = 1; i <= 4; i++) {
    const res = mockRes();
    await boot({ body: { token: 'wrong-token-xxxxxxxx', username: 'x', password: 'long-enough-password' }, ip: `2001:db8:99:1::${i}`, socket: {} }, res);
    statuses.push(res.statusCode);
  }
  assert.deepEqual(statuses, [403, 403, 403, 429]);
});

// ---------- 13: typed usernames in failed-login events ----------

test('failed logins: the typed name is recorded only for an account or a username-like text', async (t) => {
  auth.resetLoginThrottleForTests();
  t.after(() => auth.resetLoginThrottleForTests());
  assert.equal(auth.auditLoginName('alice.smith@corp'), 'alice.smith@corp');
  const fp = auth.auditLoginName('Tr0ub4dor&3 my password');
  assert.match(fp, /^\(invalid username\) #[0-9a-f]{8}$/);
  assert.equal(auth.auditLoginName('Tr0ub4dor&3 my password'), fp, 'stable, so attempts can be correlated');
  assert.notEqual(auth.auditLoginName('other text!'), fp);
  assert.equal(auth.auditLoginName('x'.repeat(65)).startsWith('(invalid username)'), true);
  assert.equal(auth.auditLoginName('weird name!', true), 'weird name!', 'an existing account keeps its name');

  const calls = stubPool(t, () => undefined);
  const login = routeHandler(auth.authRouter, 'post', '/login');
  const res = mockRes();
  await login({ body: { username: 'S3cret pass word!', password: 'x' }, ip: '198.51.100.20', socket: {} }, res);
  assert.equal(res.statusCode, 401);
  const meta = auditRows(calls, 'LOGIN_FAILED')[0].args[5];
  assert.match(meta.username, /^\(invalid username\) #/);
  assert.doesNotMatch(JSON.stringify(meta), /S3cret/);
});

// ---------- 14 + 15: admin guard and self checks ----------

test('last-admin guard: at least one active local admin remains; directory-only installs only refuse "no admin"', () => {
  assert.equal(lastAdminRefusal({ all: 2, local: 1 }, { all: 1, local: 0 }).error, 'last_admin', 'only a directory admin would remain');
  assert.match(lastAdminRefusal({ all: 2, local: 1 }, { all: 1, local: 0 }).message, /local admin/);
  assert.equal(lastAdminRefusal({ all: 2, local: 2 }, { all: 1, local: 1 }), null);
  assert.equal(lastAdminRefusal({ all: 2, local: 0 }, { all: 1, local: 0 }), null, 'no local admin before: not made worse');
  assert.equal(lastAdminRefusal({ all: 1, local: 0 }, { all: 0, local: 0 }).error, 'last_admin');
});

test('PUT /users/:id: removing the last local admin is refused even with a directory admin left', async (t) => {
  let counts = [{ c: 2, local: 1 }, { c: 1, local: 0 }];
  const calls = stubPool(t, (sql) => {
    if (sql.includes('COUNT(DISTINCT u.id)')) return { rows: [counts.shift()] };
    if (sql.includes('UPDATE users SET')) return { rows: [{ id: OTHER, username: 'local-admin', is_active: false }] };
    return undefined;
  });
  const put = routeHandler(adminRouter, 'put', '/users/:id');
  const res = mockRes();
  await put(as('admin', { params: { id: OTHER }, body: { isActive: false } }), res);
  assert.equal(res.statusCode, 409);
  assert.equal(res.body.error, 'last_admin');
  assert.ok(calls.some((c) => c.sql === 'ROLLBACK'));
  assert.match(calls.find((c) => c.sql.includes('COUNT(DISTINCT u.id)')).sql, /password_hash IS NOT NULL/);
});

test('self-protection compares user ids case-insensitively; PUT and GET validate the id', async (t) => {
  stubPool(t, () => undefined);
  const put = routeHandler(adminRouter, 'put', '/users/:id');
  const del = routeHandler(adminRouter, 'delete', '/users/:id');
  const getOne = routeHandler(adminRouter, 'get', '/users/:id');
  const upper = UID.toUpperCase();
  let res = mockRes();
  await put(as('admin', { params: { id: upper }, body: { isActive: false } }), res);
  assert.equal(res.body.error, 'cannot_deactivate_self');
  res = mockRes();
  await put(as('admin', { params: { id: upper }, body: { roles: ['viewer'] } }), res);
  assert.equal(res.body.error, 'cannot_remove_own_admin');
  res = mockRes();
  await del(as('admin', { params: { id: upper } }), res);
  assert.equal(res.body.error, 'cannot_delete_self');
  for (const h of [put, getOne]) {
    res = mockRes();
    await h(as('admin', { params: { id: 'not-a-uuid' }, body: {} }), res);
    assert.equal(res.statusCode, 400);
    assert.equal(res.body.error, 'invalid_id');
  }
});
