// Audit round 7 (authentication and integrations): login lockout DoS (per-(username, IP) backoff plus a sliding
// cross-address window), effective Kubernetes TLS in compliance reports, CSV export refused on failed integrity and
// the legacy-HMAC downgrade, SIEM catch-up window / gap report / stop-on-failure / SD-PARAM collisions, stored
// Kubernetes and LDAP credentials never following a new destination, the Kubernetes apply admin gates, manual ACL
// text, Slack escaping, Azure WireServer blocking and masked flow-collector config.
// Runs against the built API (apps/api/dist) with the database pool stubbed; no PostgreSQL needed. Outbound traffic
// goes only to a closed port on 127.0.0.1.
// Run after `npm run build`: node --test tests/audit-r7-auth-integrations.test.mjs
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import net from 'node:net';
import { spawnSync } from 'node:child_process';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

process.env.NODE_ENV = 'test';
process.env.DATABASE_URL = 'postgres://localhost/segmentra_test';
process.env.JWT_SECRET = 'test-only-secret-with-at-least-32-characters';
process.env.SEGMENTRA_KEK_B64 = Buffer.alloc(32, 1).toString('base64');
process.env.CORS_ORIGIN = '';
// Read once by lib/env.ts at import: the tests check that both are honoured.
process.env.SEGMENTRA_LOGIN_USER_MAX_FAILURES = '20';
process.env.SEGMENTRA_SIEM_CATCHUP_MINUTES = '120';
delete process.env.SEGMENTRA_ALLOW_PRIVATE_WEBHOOKS;
delete process.env.SEGMENTRA_K8S_PROTECTED_NAMESPACES;

const dist = (p) => new URL(`../apps/api/dist/${p}`, import.meta.url).href;
const { pool } = await import(dist('db/pool.js'));
const auth = await import(dist('routes/auth.js'));
const { adminRouter, ldapDestination } = await import(dist('routes/admin.js'));
const ldap = await import(dist('services/ldap.js'));
const report = await import(dist('services/compliance-report.js'));
const { complianceReportsRouter } = await import(dist('routes/compliance-reports.js'));
const siem = await import(dist('services/siem-forwarder.js'));
const listener = await import(dist('services/siem-audit-listener.js'));
const k8s = await import(dist('routes/kubernetes.js'));
const { enforcementPointsRouter } = await import(dist('routes/enforcement-points.js'));
const { flowCollectorsRouter, maskCollectorConfig } = await import(dist('routes/flow-collectors.js'));
const notifications = await import(dist('services/notifications.js'));
const safeHttp = await import(dist('lib/safe-http.js'));
const { hashPassword } = await import(dist('services/password.js'));

const UID = '11111111-2222-4333-8444-555555555555';
const CLUSTER_ID = '44444444-2222-4333-8444-555555555555';
const NP_ID = '55555555-2222-4333-8444-555555555555';
const PV_ID = '66666666-2222-4333-8444-555555555555';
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

/** Stub pool.query and pool.connect with one handler; records every statement. */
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
const auditRows = (calls, action) => calls.filter((c) => c.sql.includes('INSERT INTO audit_events') && (!action || c.args[1] === action));
const as = (role, extra = {}) => ({ auth: { username: role, roles: [role], userId: UID }, ip: '192.0.2.1', ...extra });

// ---------- 1: login lockout DoS ----------

const login = routeHandler(auth.authRouter, 'post', '/login');
const doLogin = async (username, password, ip) => {
  const res = mockRes();
  await login({ body: { username, password }, ip, socket: {} }, res);
  return res;
};

test('login: the cross-address limit is SEGMENTRA_LOGIN_USER_MAX_FAILURES and far above the per-address backoff', () => {
  assert.equal(auth.USER_MAX_FAILURES, 20);
  assert.ok(auth.USER_MAX_FAILURES > auth.USER_FREE_FAILURES);
  const envModule = fileURLToPath(new URL('../apps/api/dist/lib/env.js', import.meta.url));
  const run = (extra) => spawnSync(process.execPath, ['--input-type=module', '-e', `await import(${JSON.stringify(envModule)})`], {
    env: { PATH: process.env.PATH, DATABASE_URL: 'postgres://x/y', JWT_SECRET: 'test-only-secret-with-at-least-32-characters', ...extra },
    encoding: 'utf8',
  });
  assert.equal(run({}).status, 0);
  assert.notEqual(run({ SEGMENTRA_LOGIN_USER_MAX_FAILURES: '3' }).status, 0, 'below the minimum is refused at startup');
});

test('login: a trickle of wrong passwords never locks the account (sliding window, not an extended lock)', () => {
  auth.resetLoginThrottleForTests();
  const t0 = 1_700_000_000_000;
  // One wrong password every 10 minutes from the attacker for ~2 days.
  for (let i = 0; i < 300; i++) {
    const now = t0 + i * 10 * 60 * 1000;
    assert.equal(auth.userGlobalRetryAfterMs('admin', now), 0, `attempt ${i}`);
    auth.reserveLoginAttempt('203.0.113.66', 'admin', now);
    // the real user at another address is never delayed
    assert.equal(auth.userRetryAfterMs('admin', '198.51.100.10', now + 1), 0);
    assert.equal(auth.userGlobalRetryAfterMs('admin', now + 1), 0);
  }
});

test('login: the cross-address limit blocks a distributed burst and ends 15 minutes after it, without re-arming', () => {
  auth.resetLoginThrottleForTests();
  const t0 = 1_700_000_000_000;
  for (let i = 0; i < auth.USER_MAX_FAILURES; i++) auth.reserveLoginAttempt(`10.20.0.${i + 1}`, 'admin', t0 + i);
  const wait = auth.userGlobalRetryAfterMs('admin', t0 + 1000);
  assert.ok(wait > 0 && wait <= auth.USER_WINDOW_MS, String(wait));
  // refused attempts are not counted (the route does not reserve them), so the block ends when the burst leaves the window
  assert.ok(auth.userGlobalRetryAfterMs('admin', t0 + auth.USER_WINDOW_MS - 1) > 0);
  assert.equal(auth.userGlobalRetryAfterMs('admin', t0 + auth.USER_WINDOW_MS + auth.USER_MAX_FAILURES), 0);
});

test('login route: an attacker locked out by the per-address backoff does not lock the real user out; a distributed burst hits the cross-address limit', async (t) => {
  auth.resetLoginThrottleForTests();
  const hash = await hashPassword('right-password-1');
  const calls = stubPool(t, (sql) => {
    if (sql.includes('password_hash IS NOT NULL') && sql.includes('u.username=$1')) return { rows: [{ id: UID, username: 'admin', password_hash: hash, is_active: true, token_version: 0 }] };
    if (sql.includes('FROM user_roles')) return { rows: [{ name: 'admin' }] };
    return undefined;
  });
  const attacker = await Promise.all(Array.from({ length: 8 }, () => doLogin('admin', 'guess', '203.0.113.66')));
  assert.equal(attacker.filter((r) => r.statusCode === 401).length, auth.USER_FREE_FAILURES);
  assert.equal(attacker.filter((r) => r.statusCode === 429).length, 8 - auth.USER_FREE_FAILURES);
  assert.equal(auditRows(calls, 'LOGIN_RATE_LIMITED')[0].args[5].scope, 'username_ip');
  // the real user, elsewhere, logs in with the right password
  assert.equal((await doLogin('admin', 'right-password-1', '198.51.100.10')).statusCode, 200);

  // distributed: one wrong password from each of many addresses
  auth.resetLoginThrottleForTests();
  calls.length = 0;
  const burst = await Promise.all(Array.from({ length: auth.USER_MAX_FAILURES }, (_, i) => doLogin('Admin', 'guess', `10.30.${i >> 8}.${(i & 255) + 1}`)));
  assert.ok(burst.every((r) => r.statusCode === 401));
  const blocked = await doLogin('admin', 'right-password-1', '10.31.0.1');
  assert.equal(blocked.statusCode, 429);
  assert.ok(Number(blocked.headers['retry-after']) >= 1);
  const limited = auditRows(calls, 'LOGIN_RATE_LIMITED');
  assert.equal(limited.length, 1);
  assert.equal(limited[0].args[5].scope, 'username');
});

// ---------- 2: effective Kubernetes TLS in compliance evidence ----------

test('compliance report: a cluster whose kubeconfig disables TLS verification counts as unverified', async (t) => {
  const calls = stubPool(t, (sql) => {
    if (sql.includes('FROM k8s_clusters')) {
      return { rows: [
        { name: 'a', cni: 'calico', has_credentials: true, effective_tls_skip_verify: true, enabled: true },
        { name: 'b', cni: 'calico', has_credentials: true, effective_tls_skip_verify: false, enabled: true },
      ] };
    }
    if (sql.includes('count(*)::int AS events')) return { rows: [{ events: 0, actors: 0, first_at: null, last_at: null }] };
    if (/count\(.*\)::int AS n FROM (audit_events|host_tags)/.test(sql)) return { rows: [{ n: 0 }] };
    return undefined;
  });
  const params = { frameworks: [...report.FRAMEWORK_IDS], from: new Date(Date.now() - 86_400_000), to: new Date(), ...report.DEFAULT_PARAMS, liveDrift: false };
  const ev = await report.collectEvidence(params);
  const q = calls.find((c) => c.sql.includes('FROM k8s_clusters'));
  assert.match(q.sql, /tls_skip_verify.*OR.*kubeconfig_tls_skip_verify/s, 'the effective value, as routes/kubernetes.ts uses it');
  assert.equal(ev.kubernetes.tlsNotVerified, 1);
  const m = report.buildMetrics(ev, params);
  assert.equal(m.k8s_tls.value, 1);
  assert.equal(m.k8s_tls.status, 'attention');
});

// ---------- 3 + 12: CSV export and integrity ----------

test('compliance report CSV: refused when integrity fails, marked verified/legacy otherwise; a missing HMAC after keyed reports is a failure', async (t) => {
  const get = routeHandler(complianceReportsRouter, 'get', '/:id');
  const content = { metrics: [{ id: 'm1', label: 'L', value: 1, status: 'ok' }], evidence: {} };
  let row;
  let olderKeyed = false;
  stubPool(t, (sql) => {
    if (sql.includes('SELECT * FROM compliance_reports')) return { rows: [row] };
    // (audit r8: a report without HMAC is legacy only when migration 056 recorded it in compliance_reports_legacy)
    if (sql.includes('compliance_reports_legacy')) return { rows: [{ genuine: !olderKeyed }] };
    return undefined;
  });
  const fetch = async (format) => {
    const res = mockRes();
    await get(as('viewer', { params: { id: REPORT_ID }, query: { format, dataset: 'metrics' } }), res);
    return res;
  };
  const base = { id: REPORT_ID, title: 'r', created_at: new Date(), period_from: new Date(0), period_to: new Date(), content };

  row = { ...base, content_sha256: report.contentHash(content), content_hmac: report.contentHmac(content) };
  let res = await fetch('csv');
  assert.equal(res.statusCode, 200);
  assert.equal(res.headers['x-segmentra-report-integrity'], 'verified');
  assert.match(res.body, /^id,label,value,status,detail\r\n/, 'the CSV still starts with its header');

  row = { ...base, content_sha256: report.contentHash(content), content_hmac: 'ab'.repeat(32) };
  res = await fetch('csv');
  assert.equal(res.statusCode, 409);
  assert.equal(res.body.error, 'report_integrity_failed');
  assert.match(res.body.message, /MISMATCH/);

  // genuinely old report (no keyed report older than it): legacy
  row = { ...base, content_sha256: report.contentHash(content), content_hmac: null };
  olderKeyed = false;
  res = await fetch('csv');
  assert.equal(res.statusCode, 200);
  assert.equal(res.headers['x-segmentra-report-integrity'], 'legacy');

  // HMAC removed from a report created after keyed integrity existed: failure, not legacy
  olderKeyed = true;
  res = await fetch('csv');
  assert.equal(res.statusCode, 409);
  assert.equal(res.body.error, 'report_integrity_failed');
  res = await fetch('json');
  assert.equal(res.body.integrity.verified, false);
  assert.equal(res.body.integrity.legacy, false);
  assert.match(res.body.integrity.message, /MISMATCH/);
  assert.equal(res.body.integrity.scope, report.INTEGRITY_SCOPE);
});

// ---------- 4: SIEM ----------

test('SIEM: the catch-up window comes from SEGMENTRA_SIEM_CATCHUP_MINUTES (default 24 h)', () => {
  assert.equal(listener.SIEM_CATCHUP_MINUTES, 120);
  const envModule = fileURLToPath(new URL('../apps/api/dist/lib/env.js', import.meta.url));
  const r = spawnSync(process.execPath, ['--input-type=module', '-e', `const { env } = await import(${JSON.stringify(envModule)}); console.log(env.SEGMENTRA_SIEM_CATCHUP_MINUTES)`], {
    env: { PATH: process.env.PATH, DATABASE_URL: 'postgres://x/y', JWT_SECRET: 'test-only-secret-with-at-least-32-characters' },
    encoding: 'utf8',
  });
  assert.equal(r.status, 0, r.stderr);
  assert.equal(r.stdout.trim(), '1440');
});

test('SIEM: metadata keys can not override the fixed SD-PARAMs (prefixed meta_, names unique)', () => {
  const msg = siem.buildSyslogMessage({
    action: 'POLICY_APPROVE', actorUsername: 'alice', entityType: 'policy_version', entityId: 'e1', id: UID,
    metadata: { action: 'USER_DELETE', actor: 'mallory', eventId: 'forged', meta_action: 'y', 'a-b': 1, a_b: 2 },
  }, {});
  const sd = msg.slice(msg.indexOf('[audit@segmentra'), msg.indexOf(']', msg.indexOf('[audit@segmentra')) + 1);
  const names = [...sd.matchAll(/ ([A-Za-z0-9_]+)="/g)].map((m) => m[1]);
  assert.equal(new Set(names).size, names.length, `unique names: ${names.join(',')}`);
  assert.match(sd, / action="POLICY_APPROVE"/);
  assert.match(sd, / actor="alice"/);
  assert.match(sd, new RegExp(` eventId="${UID}"`));
  assert.match(sd, / meta_action="USER_DELETE"/);
  assert.match(sd, / meta_actor="mallory"/);
  assert.match(sd, / meta_eventId="forged"/);
  assert.match(sd, / meta_meta_action="y"/);
  assert.match(sd, / a_b="1"/);
  assert.match(sd, / meta_a_b="2"/);
});

test('SIEM: the sweep stops at the first event no collector accepted', async (t) => {
  const closed = net.createServer();
  await new Promise((r) => closed.listen(0, '127.0.0.1', r));
  const port = closed.address().port;
  await new Promise((r) => closed.close(r));
  process.env.SEGMENTRA_ALLOW_PRIVATE_WEBHOOKS = 'true';
  t.after(() => { delete process.env.SEGMENTRA_ALLOW_PRIVATE_WEBHOOKS; siem.invalidateSiemIntegrationCache(); });
  listener.resetSiemListenerStateForTests();
  siem.invalidateSiemIntegrationCache();
  const ids = Array.from({ length: 5 }, (_, i) => `aaaaaaaa-2222-4333-8444-00000000000${i}`);
  const calls = stubPool(t, (sql, args) => {
    if (/FROM integrations WHERE type = 'siem'/.test(sql)) return { rows: [{ id: 'i1', config: { host: '127.0.0.1', port, protocol: 'tcp' }, config_secret_id: null }] };
    if (/SELECT id FROM audit_events/.test(sql)) return { rows: ids.map((id) => ({ id })) };
    if (/WITH claimed AS/.test(sql)) return { rows: [{ id: args[0], timestamp: new Date(), ip_address: null, action: 'X', entity_type: 'e', entity_id: 'i', metadata: {}, actor_username: 'a' }] };
    return undefined;
  });
  const sent = await listener.sweepPendingAuditEvents();
  assert.equal(sent, 0);
  assert.equal(calls.filter((c) => /WITH claimed AS/.test(c.sql)).length, 1, 'only the first event was tried');
  const sel = calls.find((c) => /SELECT id FROM audit_events/.test(c.sql));
  assert.equal(sel.args[0], 120, 'the sweep uses the configured window');
});

test('SIEM: unforwarded events older than the window are reported once per gap (SIEM_FORWARDING_GAP)', async (t) => {
  listener.resetSiemListenerStateForTests();
  let gap = { n: 3, oldest: new Date('2026-01-01T00:00:00Z'), newest: new Date('2026-01-01T01:00:00Z') };
  let lastReported = null;
  const calls = stubPool(t, (sql) => {
    if (sql.includes("metadata->>'newest'")) return { rows: lastReported ? [{ newest: lastReported }] : [] };
    if (sql.includes('count(*)::int AS n') && sql.includes('FROM audit_events')) return { rows: [gap] };
    return undefined;
  });
  const gapRows = () => calls.filter((c) => c.sql.includes('INSERT INTO audit_events') && c.args[0] === listener.SIEM_GAP_ACTION);

  await listener.checkForwardingGap();
  assert.equal(gapRows().length, 1);
  const meta = JSON.parse(gapRows()[0].args[2]);
  assert.deepEqual(meta, { count: 3, oldest: '2026-01-01T00:00:00.000Z', newest: '2026-01-01T01:00:00.000Z', catchupMinutes: 120 });
  const countQuery = calls.find((c) => c.sql.includes('count(*)::int AS n'));
  assert.equal(countQuery.args[0], 120);
  assert.match(countQuery.sql, /timestamp <= now\(\) - make_interval\(mins => \$1\)/);
  assert.match(countQuery.sql, /FROM integrations WHERE type = 'siem' AND enabled = true/, 'only events from while a SIEM was enabled');

  // the same outage keeps aging events out: no second audit event
  gap = { n: 2, oldest: new Date('2026-01-01T01:00:01Z'), newest: new Date('2026-01-01T01:05:00Z') };
  await listener.checkForwardingGap();
  assert.equal(gapRows().length, 1);
  const lowerBound = calls.filter((c) => c.sql.includes('count(*)::int AS n')).at(-1).args[1];
  assert.equal(lowerBound, '2026-01-01T01:00:00.000Z', 'counts only events newer than what was reported');

  // closed, then a new outage: one new event
  gap = { n: 0, oldest: null, newest: null };
  await listener.checkForwardingGap();
  gap = { n: 4, oldest: new Date('2026-01-02T00:00:00Z'), newest: new Date('2026-01-02T00:10:00Z') };
  await listener.checkForwardingGap();
  assert.equal(gapRows().length, 2);

  // after a restart the last reported gap is read from the audit trail
  listener.resetSiemListenerStateForTests();
  lastReported = '2026-01-02T00:10:00.000Z';
  await listener.checkForwardingGap();
  assert.equal(calls.filter((c) => c.sql.includes('count(*)::int AS n')).at(-1).args[1], '2026-01-02T00:10:00.000Z');
});

// ---------- 5: Kubernetes credentials and a new destination ----------

test('kubernetes: changing the API server URL or turning TLS verification off needs the credentials again', async (t) => {
  const put = routeHandler(k8s.kubernetesRouter, 'put', '/clusters/:id');
  let cluster;
  stubPool(t, (sql) => {
    if (sql.includes('SELECT * FROM k8s_clusters WHERE id = $1')) return { rows: [cluster] };
    if (sql.includes('UPDATE secret_store')) return { rowCount: 1 };
    return undefined;
  });
  const call = async (body) => { const res = mockRes(); await put(as('admin', { params: { id: CLUSTER_ID }, body }), res); return res; };
  for (const authType of ['token', 'service_account', 'eks', 'gke', 'aks']) {
    cluster = { id: CLUSTER_ID, name: 'c', auth_type: authType, api_server_url: 'https://k8s.corp.example:6443', credentials_secret_id: 'sec-1', ca_cert_secret_id: null, tls_skip_verify: false, kubeconfig_tls_skip_verify: false };
    let res = await call({ apiServerUrl: 'https://attacker.example:6443' });
    assert.equal(res.statusCode, 400, authType);
    assert.equal(res.body.error, 'credentials_required_for_new_destination');
    res = await call({ tlsSkipVerify: true });
    assert.equal(res.statusCode, 400, `${authType} tls`);
    assert.equal(res.body.error, 'credentials_required_for_new_destination');
    // the same URL written differently is not a new destination
    res = await call({ apiServerUrl: 'https://K8S.corp.example:6443/', description: 'x' });
    assert.equal(res.statusCode, 200, `${authType}: ${JSON.stringify(res.body)}`);
  }
  // with the credentials in the same request the change is accepted
  cluster = { id: CLUSTER_ID, name: 'c', auth_type: 'token', api_server_url: 'https://k8s.corp.example:6443', credentials_secret_id: 'sec-1', ca_cert_secret_id: null, tls_skip_verify: false };
  const res = await call({ apiServerUrl: 'https://k8s2.corp.example:6443', credentials: 'new-token' });
  assert.equal(res.statusCode, 200, JSON.stringify(res.body));
  // kubeconfig clusters: TLS verification off needs the kubeconfig again too
  cluster = { ...cluster, auth_type: 'kubeconfig' };
  assert.equal((await call({ tlsSkipVerify: true })).body.error, 'credentials_required_for_new_destination');
  assert.equal(k8s.normalizeClusterUrl('https://A.example/'), k8s.normalizeClusterUrl('https://a.example:443'));
});

// ---------- 6: LDAP bind password and a new destination; client timeouts ----------

test('LDAP settings: a new directory host/port/scheme or a TLS downgrade needs the bind password again', async (t) => {
  const put = routeHandler(adminRouter, 'put', '/ldap-settings');
  let prev;
  const calls = stubPool(t, (sql) => {
    if (sql.includes('INSERT INTO ldap_settings')) return { rows: [{ id: UID, enabled: true, url: 'x', has_bind_password: true, has_ca_cert: false }] };
    if (sql.includes('has_bind_password') && sql.includes('FROM ldap_settings')) return { rows: [prev] };
    if (sql.includes('SELECT bind_password_secret_id FROM ldap_settings')) return { rows: [{ bind_password_secret_id: 'sec-bind' }] };
    if (sql.includes('INSERT INTO secret_store')) return { rows: [{ id: 'sec-new' }] };
    return undefined;
  });
  const call = async (body) => { const res = mockRes(); await put(as('admin', { body: { enabled: true, baseDn: 'dc=corp', ...body } }), res); return res; };

  prev = { enabled: true, url: 'ldaps://dc1.corp.example', use_ldaps: true, start_tls: false, has_bind_password: true, has_ca_cert: false };
  let res = await call({ url: 'ldaps://attacker.example' });
  assert.equal(res.statusCode, 400);
  assert.equal(res.body.error, 'bind_password_required_for_new_destination');
  res = await call({ url: 'ldaps://dc1.corp.example:3269' });
  assert.equal(res.body.error, 'bind_password_required_for_new_destination', 'another port');
  res = await call({ url: 'ldap://dc1.corp.example:636', useLdaps: false });
  assert.equal(res.body.error, 'bind_password_required_for_new_destination', 'another scheme');
  assert.equal(calls.filter((c) => c.sql.includes('INSERT INTO ldap_settings')).length, 0);

  res = await call({ url: 'LDAPS://DC1.corp.example:636' });
  assert.equal(res.statusCode, 200, 'same destination');
  res = await call({ url: 'ldaps://attacker.example', bindPassword: 'Re-Entered-1' });
  assert.equal(res.statusCode, 200, 'password re-entered');
  res = await call({ url: 'ldaps://attacker.example', bindPassword: null });
  assert.equal(res.statusCode, 200, 'password cleared');

  // StartTLS on -> off on the same URL
  prev = { enabled: true, url: 'ldap://dc1.corp.example', use_ldaps: false, start_tls: true, has_bind_password: true, has_ca_cert: false };
  res = await call({ url: 'ldap://dc1.corp.example', useLdaps: false, startTls: false });
  assert.equal(res.body.error, 'bind_password_required_for_new_destination');
  res = await call({ url: 'ldap://dc1.corp.example', useLdaps: false, startTls: true });
  assert.equal(res.statusCode, 200);

  // no stored bind password: nothing to protect
  prev = { ...prev, has_bind_password: false };
  assert.equal((await call({ url: 'ldaps://elsewhere.example' })).statusCode, 200);

  assert.equal(ldapDestination('ldaps://DC1.corp.example/'), 'ldaps://dc1.corp.example:636');
  assert.equal(ldapDestination('ldap://dc1.corp.example'), 'ldap://dc1.corp.example:389');
  assert.equal(ldap.LDAP_CONNECT_TIMEOUT_MS, 10_000);
  assert.equal(ldap.LDAP_OPERATION_TIMEOUT_MS, 15_000);
});

// ---------- 7: Kubernetes admin gates ----------

test('kubernetes: system namespaces and deny-all need an admin; ordinary operator generation still works', async (t) => {
  const deploy = routeHandler(k8s.kubernetesRouter, 'post', '/clusters/:id/deploy-policy');
  stubPool(t, () => undefined); // no cluster row: a request that passes the gates ends in 404
  const call = async (role, body) => { const res = mockRes(); await deploy(as(role, { params: { id: CLUSTER_ID }, body: { policyVersionId: PV_ID, policyName: 'segmentra-web', ...body } }), res); return res; };
  for (const ns of ['kube-system', 'kube-public', 'kube-node-lease']) {
    const res = await call('operator', { namespace: ns });
    assert.equal(res.statusCode, 403, ns);
    assert.equal(res.body.error, 'protected_namespace_requires_admin');
    assert.equal((await call('admin', { namespace: ns })).statusCode, 404, `admin may use ${ns}`);
  }
  let res = await call('operator', { namespace: 'apps', allowDenyAll: true });
  assert.equal(res.statusCode, 403);
  assert.equal(res.body.error, 'deny_all_requires_admin');
  assert.equal((await call('admin', { namespace: 'apps', allowDenyAll: true })).statusCode, 404);
  assert.equal((await call('operator', { namespace: 'apps' })).statusCode, 404, 'normal operator generation passes the gates');
  assert.ok(k8s.protectedNamespaces('tenant-a, Payments').has('payments'));
});

test('kubernetes apply: operators cannot apply into system namespaces or apply a deny-all manifest', async (t) => {
  const apply = routeHandler(k8s.kubernetesRouter, 'post', '/clusters/:id/network-policies/:npId/apply');
  let np;
  stubPool(t, (sql) => {
    if (sql.includes('SELECT * FROM k8s_clusters WHERE id = $1')) return { rows: [{ id: CLUSTER_ID, enabled: true }] };
    if (sql.includes('SELECT * FROM k8s_network_policies WHERE id = $1 AND cluster_id = $2')) return { rows: [np] };
    return undefined;
  });
  const call = async () => { const res = mockRes(); await apply(as('operator', { params: { id: CLUSTER_ID, npId: NP_ID }, body: {} }), res); return res; };
  np = { id: NP_ID, namespace: 'kube-system', policy_name: 'p', manifest: { spec: { ingress: [{ from: [] }] } } };
  let res = await call();
  assert.equal(res.statusCode, 403);
  assert.equal(res.body.error, 'protected_namespace_requires_admin');
  np = { id: NP_ID, namespace: 'apps', policy_name: 'p', manifest: JSON.stringify({ spec: { ingress: [] } }) };
  res = await call();
  assert.equal(res.statusCode, 403);
  assert.equal(res.body.error, 'deny_all_requires_admin');
});

test('kubernetes apply: overwriting a NetworkPolicy Segmentra does not manage is admin only', () => {
  const foreign = { metadata: { labels: { app: 'x' } } };
  const managed = { metadata: { labels: { 'app.kubernetes.io/managed-by': 'segmentra' } } };
  const op = as('operator');
  const admin = as('admin');
  assert.equal(k8s.overwriteRefusal(foreign, false, admin, 'ns', 'p').status, 409);
  const r = k8s.overwriteRefusal(foreign, true, op, 'ns', 'p');
  assert.equal(r.status, 403);
  assert.equal(r.body.error, 'overwrite_requires_admin');
  assert.equal(k8s.overwriteRefusal(foreign, true, admin, 'ns', 'p'), null);
  assert.equal(k8s.overwriteRefusal(managed, false, op, 'ns', 'p'), null, 'Segmentra-managed policies: operators keep applying');
  assert.equal(k8s.overwriteRefusal(null, true, op, 'ns', 'p'), null);
});

// ---------- 8: manual ACL text ----------

test('enforcement points: free-text ACLs are admin only and recorded as source manual with their SHA-256', async (t) => {
  const deployAcl = routeHandler(enforcementPointsRouter, 'post', '/:id/deploy-acl');
  const calls = stubPool(t, (sql) => {
    if (sql.includes('FROM enforcement_points WHERE id')) return { rows: [{ id: CLUSTER_ID }] };
    if (sql.includes('FROM policy_versions')) return { rows: [{ status: 'APPROVED' }] };
    if (sql.includes('INSERT INTO enforcement_acls')) return { rows: [{ id: NP_ID }] };
    return undefined;
  });
  const body = { policyVersionId: PV_ID, aclName: 'acl1', aclConfig: 'permit ip any any' };
  let res = mockRes();
  await deployAcl(as('operator', { params: { id: CLUSTER_ID }, body }), res);
  assert.equal(res.statusCode, 403);
  assert.equal(res.body.error, 'manual_acl_requires_admin');
  res = mockRes();
  await deployAcl(as('admin', { params: { id: CLUSTER_ID }, body }), res);
  assert.equal(res.statusCode, 201);
  const sha = crypto.createHash('sha256').update(body.aclConfig).digest('hex');
  assert.equal(res.body.source, 'manual');
  assert.equal(res.body.configSha256, sha);
  const ev = auditRows(calls).at(-1);
  const meta = JSON.parse(ev.args[2]);
  assert.equal(meta.source, 'manual');
  assert.equal(meta.configSha256, sha);
});

// ---------- 9: Slack escaping ----------

test('notifications: Slack title and body escape &, < and > (no mentions or disguised links)', () => {
  const p = notifications.buildSlackPayload({
    eventType: 'POLICY_APPROVED',
    subject: 'Policy <!channel> v1 approved',
    body: { policySet: '<https://evil.example|click here>', error: 'a & b', '<!here>': 1, nested: { x: '<@U123>' } },
  }, 0);
  const a = p.attachments[0];
  assert.equal(a.title, 'Policy &lt;!channel&gt; v1 approved');
  assert.doesNotMatch(a.text, /[<>]/);
  assert.match(a.text, /&lt;https:\/\/evil\.example\|click here&gt;/);
  assert.match(a.text, /a &amp; b/);
  assert.match(a.text, /\*&lt;!here&gt;\*: 1/);
  assert.equal(notifications.escapeSlackText('<&>'), '&lt;&amp;&gt;');
});

// ---------- 10: Azure WireServer ----------

test('safe-http: Azure WireServer 168.63.129.16 is blocked unless private destinations are allowed', () => {
  assert.equal(safeHttp.isBlockedAddress('168.63.129.16'), true);
  assert.equal(safeHttp.isBlockedAddress('::ffff:168.63.129.16'), true);
  assert.equal(safeHttp.isBlockedAddress('168.63.129.17'), false, 'only the /32');
  assert.match(siem.siemDestinationError('168.63.129.16'), /not allowed/);
  process.env.SEGMENTRA_ALLOW_PRIVATE_WEBHOOKS = 'true';
  try {
    assert.equal(siem.siemDestinationError('168.63.129.16'), null);
  } finally {
    delete process.env.SEGMENTRA_ALLOW_PRIVATE_WEBHOOKS;
  }
});

// ---------- 11: flow collector config ----------

test('flow collectors: config values are masked for non-admins', async (t) => {
  const list = routeHandler(flowCollectorsRouter, 'get', '/');
  stubPool(t, () => ({ rows: [{ id: 'c1', name: 'nf', config: { apiKey: 'secret-1', nested: { url: 'http://10.0.0.1' }, list: ['a'] } }] }));
  let res = mockRes();
  await list(as('viewer'), res);
  assert.deepEqual(res.body.collectors[0].config, { apiKey: '********', nested: { url: '********' }, list: ['********'] });
  res = mockRes();
  await list(as('admin'), res);
  assert.equal(res.body.collectors[0].config.apiKey, 'secret-1');
  assert.deepEqual(maskCollectorConfig(null), null);
});
