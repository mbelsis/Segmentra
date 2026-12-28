// Audit round 6 (authentication / admin): login throttling counted before bcrypt and per (username, IP) (round 7), collapsed
// LOGIN_FAILED audit rows, auth/admin audit events with source IP, user delete refused for users with history,
// bootstrap recovery while no active local admin exists, one password policy and bcrypt cost, safe usernames,
// short directory sessions and the TRUST_PROXY=true warning.
// Runs against the built API (apps/api/dist) with the database pool stubbed; no PostgreSQL needed.
// Run after `npm run build`: node --test tests/audit-r6-auth.test.mjs
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { readFileSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

process.env.NODE_ENV = 'test';
process.env.DATABASE_URL = 'postgres://localhost/segmentra_test';
process.env.JWT_SECRET = 'test-only-secret-with-at-least-32-characters';
process.env.SEGMENTRA_KEK_B64 = Buffer.alloc(32, 1).toString('base64');
process.env.SEGMENTRA_BOOTSTRAP_TOKEN = 'r6-bootstrap-token';
process.env.CORS_ORIGIN = '';

const dist = (p) => new URL(`../apps/api/dist/${p}`, import.meta.url).href;
const { pool } = await import(dist('db/pool.js'));
const auth = await import(dist('routes/auth.js'));
const { authRouter, resetLoginThrottleForTests, auditCollapsedLoginEvent, flushCollapsedLoginAudit, IP_MAX_ATTEMPTS, USER_FREE_FAILURES, PW_CHANGE_MAX_FAILURES } = auth;
const { adminRouter, usernameSchema } = await import(dist('routes/admin.js'));
const { hashPassword, passwordSchema, SALT_ROUNDS, PASSWORD_MAX_BYTES } = await import(dist('services/password.js'));
const { signJwt } = await import(dist('services/jwt.js'));

const UID = '11111111-2222-4333-8444-555555555555';
const ADMIN_ID = '22222222-2222-4333-8444-555555555555';
const VICTIM_ID = '33333333-2222-4333-8444-555555555555';

function mockRes() {
  return {
    statusCode: 200,
    headers: {},
    setHeader(k, v) { this.headers[k.toLowerCase()] = v; },
    status(code) { this.statusCode = code; return this; },
    json(payload) { this.body = payload; return this; }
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

const login = routeHandler(authRouter, 'post', '/login');
const doLogin = async (username, password, ip) => {
  const res = mockRes();
  await login({ body: { username, password }, ip, socket: {} }, res);
  return res;
};

// ---------- password policy, bcrypt cost ----------

test('one password policy: 12 characters in production, 8 otherwise, at most 72 bytes; one bcrypt cost shared with the seed', async () => {
  assert.equal(passwordSchema('production').safeParse('a'.repeat(11)).success, false);
  assert.equal(passwordSchema('production').safeParse('a'.repeat(12)).success, true);
  assert.equal(passwordSchema('development').safeParse('a'.repeat(8)).success, true);
  assert.equal(passwordSchema('development').safeParse('a'.repeat(7)).success, false);
  assert.equal(PASSWORD_MAX_BYTES, 72);
  assert.equal(passwordSchema('development').safeParse('é'.repeat(37)).success, false, '74 UTF-8 bytes');
  assert.equal(SALT_ROUNDS, 12);
  assert.match(await hashPassword('whatever-password'), /^\$2[ab]\$12\$/);
  const seed = readFileSync(fileURLToPath(new URL('../packages/db/scripts/seed-roles.js', import.meta.url)), 'utf8');
  assert.match(seed, /const BCRYPT_COST = 12;/);
  assert.match(seed, /bcrypt\.hash\(adminPassword, BCRYPT_COST\)/);
  assert.match(seed, /const DEFAULT_ADMIN_PASSWORD = 'admin123';/, 'dev default admin password still seeded');
});

test('usernames of new accounts are trimmed and limited to ASCII letters, digits and ._-@', () => {
  assert.equal(usernameSchema.parse('  alice  '), 'alice');
  assert.equal(usernameSchema.parse('admin\t'), 'admin', 'trimmed, so it collides with "admin" (409) instead of looking alike');
  assert.equal(usernameSchema.parse('j.doe_1-x@corp'), 'j.doe_1-x@corp');
  for (const bad of ['аdmin', 'ad min', 'ad\tmin', '', '   ', 'a'.repeat(101), 'x;y']) {
    assert.equal(usernameSchema.safeParse(bad).success, false, JSON.stringify(bad));
  }
});

// ---------- A-01: login throttling ----------

test('a parallel burst of wrong logins from one IP runs at most IP_MAX_ATTEMPTS password checks', async (t) => {
  resetLoginThrottleForTests();
  const hash = await hashPassword('right-password-1');
  stubPool(t, (sql) => {
    if (sql.includes('password_hash IS NOT NULL') && sql.includes('u.username=$1')) return { rows: [{ id: UID, username: 'x', password_hash: hash, is_active: true, token_version: 0 }] };
    return undefined;
  });
  // distinct usernames so only the IP limit applies
  const results = await Promise.all(Array.from({ length: 30 }, (_, i) => doLogin(`user${i}`, 'wrong-password', '10.9.0.1')));
  const counts = {};
  for (const r of results) counts[r.statusCode] = (counts[r.statusCode] ?? 0) + 1;
  assert.equal(counts[401], IP_MAX_ATTEMPTS, JSON.stringify(counts));
  assert.equal(counts[429], 30 - IP_MAX_ATTEMPTS);
});

// Round 7: the strict per-username backoff is keyed by (username, client IP) so that wrong passwords from an
// attacker's address cannot lock the real user out (the old cross-address backoff was a lockout DoS). The
// cross-address limit is a separate, much higher sliding-window limit, tested in audit-r7-auth-integrations.
test('per-(username, IP) backoff: a burst against one account from one IP runs at most USER_FREE_FAILURES checks; other addresses are not delayed', async (t) => {
  resetLoginThrottleForTests();
  const hash = await hashPassword('right-password-1');
  stubPool(t, (sql) => {
    if (sql.includes('password_hash IS NOT NULL') && sql.includes('u.username=$1')) return { rows: [{ id: VICTIM_ID, username: 'victim', password_hash: hash, is_active: true, token_version: 0 }] };
    if (sql.includes('FROM user_roles')) return { rows: [{ name: 'viewer' }] };
    return undefined;
  });
  const results = await Promise.all(Array.from({ length: 8 }, (_, i) => doLogin(i % 2 ? 'victim' : 'VICTIM ', 'wrong-password', '10.8.0.1')));
  const non429 = results.filter((r) => r.statusCode !== 429).length;
  assert.equal(non429, USER_FREE_FAILURES);
  const limited = results.find((r) => r.statusCode === 429);
  assert.ok(Number(limited.headers['retry-after']) >= 1);
  // even the right password waits while the username is backed off from this address (counted before bcrypt)
  assert.equal((await doLogin('victim', 'right-password-1', '10.8.0.1')).statusCode, 429);
  // ... but the real user at another address is not locked out
  assert.equal((await doLogin('victim', 'right-password-1', '10.8.1.1')).statusCode, 200);
});

test("a successful login for one user does not reset the IP's failures against other users", async (t) => {
  resetLoginThrottleForTests();
  const own = await hashPassword('insider-password');
  const victim = await hashPassword('victim-password');
  stubPool(t, (sql, args) => {
    if (sql.includes('password_hash IS NOT NULL') && sql.includes('u.username=$1')) {
      if (args[0] === 'insider') return { rows: [{ id: UID, username: 'insider', password_hash: own, is_active: true, token_version: 0 }] };
      if (args[0].startsWith('victim')) return { rows: [{ id: VICTIM_ID, username: args[0], password_hash: victim, is_active: true, token_version: 0 }] };
    }
    if (sql.includes('FROM user_roles')) return { rows: [{ name: 'operator' }] };
    return undefined;
  });
  const ip = '10.7.0.1';
  for (let i = 0; i < IP_MAX_ATTEMPTS - 1; i++) assert.equal((await doLogin(`victim${i}`, 'guess', ip)).statusCode, 401);
  assert.equal((await doLogin('insider', 'insider-password', ip)).statusCode, 200);
  assert.equal((await doLogin('victim-x', 'guess', ip)).statusCode, 401, 'the 10th failure is still allowed');
  assert.equal((await doLogin('victim-y', 'guess', ip)).statusCode, 429, 'the success did not clear the earlier failures');
});

// ---------- A-02: audit ----------

test('LOGIN_SUCCESS is audited with actor and source IP; LOGIN_FAILED carries no password', async (t) => {
  resetLoginThrottleForTests();
  const hash = await hashPassword('right-password-1');
  const calls = stubPool(t, (sql) => {
    if (sql.includes('password_hash IS NOT NULL') && sql.includes('u.username=$1')) return { rows: [{ id: UID, username: 'alice', password_hash: hash, is_active: true, token_version: 0 }] };
    if (sql.includes('FROM user_roles')) return { rows: [{ name: 'viewer' }] };
    return undefined;
  });
  assert.equal((await doLogin('alice', 'right-password-1', '::ffff:192.0.2.10')).statusCode, 200);
  const [ok] = auditRows(calls, 'LOGIN_SUCCESS');
  assert.ok(ok, 'LOGIN_SUCCESS row');
  assert.equal(ok.args[0], UID);
  assert.equal(ok.args[4], '192.0.2.10');
  assert.equal(ok.args[5].method, 'local');

  assert.equal((await doLogin('alice', 'Secret-Guess-123', '192.0.2.11')).statusCode, 401);
  const [failed] = auditRows(calls, 'LOGIN_FAILED');
  assert.ok(failed);
  assert.equal(failed.args[0], null);
  assert.equal(failed.args[4], '192.0.2.11');
  assert.equal(failed.args[5].username, 'alice');
  assert.equal(failed.args[5].reason, 'invalid_credentials');
  assert.ok(!JSON.stringify(calls.map((c) => c.args)).includes('Secret-Guess-123'), 'password never stored');
});

test('LOGIN_FAILED is collapsed: one row per username + IP per minute, with a count', async (t) => {
  resetLoginThrottleForTests();
  const calls = stubPool(t, () => undefined);
  const t0 = Date.now();
  for (let i = 0; i < 20; i++) await auditCollapsedLoginEvent('LOGIN_FAILED', { ip: '198.51.100.7' }, 'bob', { reason: 'invalid_credentials' }, undefined, t0 + i * 1000);
  assert.equal(auditRows(calls, 'LOGIN_FAILED').length, 1);
  await flushCollapsedLoginAudit(t0 + 30_000);
  assert.equal(auditRows(calls, 'LOGIN_FAILED').length, 1, 'window still open');
  await flushCollapsedLoginAudit(t0 + 61_000);
  const rows = auditRows(calls, 'LOGIN_FAILED');
  assert.equal(rows.length, 2);
  assert.equal(rows[0].args[5].count, 1);
  assert.equal(rows[1].args[5].count, 19);
  assert.equal(rows[1].args[4], '198.51.100.7');
  // the next window is counted from the summary row
  await auditCollapsedLoginEvent('LOGIN_FAILED', { ip: '198.51.100.7' }, 'bob', { reason: 'invalid_credentials' }, undefined, t0 + 70_000);
  assert.equal(auditRows(calls, 'LOGIN_FAILED').length, 2);
  // another username or IP is its own key
  await auditCollapsedLoginEvent('LOGIN_FAILED', { ip: '198.51.100.8' }, 'bob', { reason: 'invalid_credentials' }, undefined, t0 + 70_000);
  assert.equal(auditRows(calls, 'LOGIN_FAILED').length, 3);
});

test('rate-limited logins are audited as LOGIN_RATE_LIMITED (collapsed)', async (t) => {
  resetLoginThrottleForTests();
  const calls = stubPool(t, () => undefined);
  for (let i = 0; i < IP_MAX_ATTEMPTS + 5; i++) await doLogin(`n${i}`, 'pw', '203.0.113.5');
  const limited = auditRows(calls, 'LOGIN_RATE_LIMITED');
  assert.equal(limited.length, 1);
  assert.equal(limited[0].args[5].scope, 'ip');

  // a username backed off from one address: one LOGIN_RATE_LIMITED row with scope username_ip
  resetLoginThrottleForTests();
  calls.length = 0;
  for (let i = 0; i < USER_FREE_FAILURES + 3; i++) await doLogin('target', 'pw', '203.0.114.1');
  const perPair = auditRows(calls, 'LOGIN_RATE_LIMITED');
  assert.equal(perPair.length, 1);
  assert.equal(perPair[0].args[5].scope, 'username_ip');
  assert.equal(auditRows(calls, 'LOGIN_FAILED').length, 1, 'failures from one address are collapsed into one row');
  // (the cross-address per-username limit and its collapsed row are tested in audit-r7-auth-integrations)
});

test('logout and change-password are audited; change-password refuses the same password and throttles wrong current passwords', async (t) => {
  resetLoginThrottleForTests();
  const hash = await hashPassword('old-password-1');
  const calls = stubPool(t, (sql) => {
    if (sql.includes('password_hash, token_version FROM users WHERE id=$1')) return { rows: [{ id: UID, username: 'alice', password_hash: hash, token_version: 2 }] };
    if (sql.includes('RETURNING token_version')) return { rows: [{ token_version: 3 }] };
    if (sql.includes('token_version = token_version + 1')) return { rowCount: 1 };
    return undefined;
  });
  const logout = routeHandler(authRouter, 'post', '/logout');
  const token = signJwt({ sub: 'alice', roles: ['operator'], uid: UID, tv: 2 });
  await logout({ header: () => `Bearer ${token}`, ip: '192.0.2.20' }, mockRes());
  const [lo] = auditRows(calls, 'LOGOUT');
  assert.ok(lo);
  assert.equal(lo.args[0], UID);
  assert.equal(lo.args[4], '192.0.2.20');

  const change = routeHandler(authRouter, 'post', '/change-password');
  const req = (body) => ({ auth: { username: 'alice', roles: ['operator'], userId: UID }, body, ip: '192.0.2.21' });
  let res = mockRes();
  await change(req({ currentPassword: 'old-password-1', newPassword: 'short' }), res);
  assert.equal(res.statusCode, 400);
  assert.match(res.body.message, /at least 8/);
  res = mockRes();
  await change(req({ currentPassword: 'old-password-1', newPassword: 'old-password-1' }), res);
  assert.equal(res.statusCode, 400);
  assert.equal(res.body.error, 'password_unchanged');
  res = mockRes();
  await change(req({ currentPassword: 'old-password-1', newPassword: 'new-password-2' }), res);
  assert.equal(res.statusCode, 200);
  const [pc] = auditRows(calls, 'PASSWORD_CHANGE');
  assert.ok(pc);
  assert.equal(pc.args[4], '192.0.2.21');
  assert.ok(!JSON.stringify(pc.args).includes('new-password-2'));

  const codes = [];
  for (let i = 0; i < PW_CHANGE_MAX_FAILURES + 2; i++) {
    res = mockRes();
    await change(req({ currentPassword: `wrong-${i}`, newPassword: 'new-password-3' }), res);
    codes.push(res.statusCode);
  }
  assert.deepEqual(codes, [...Array(PW_CHANGE_MAX_FAILURES).fill(401), 429, 429]);
});

// ---------- A-03: user delete ----------

test('deleting a user with history returns 409 user_in_use and deletes nothing; USER_DELETE names the deleted user', async (t) => {
  const del = routeHandler(adminRouter, 'delete', '/users/:id');
  let used = true;
  const calls = stubPool(t, (sql) => {
    if (sql.includes('FOR UPDATE') && sql.includes('FROM users')) return { rows: [{ id: VICTIM_ID, username: 'life1', is_local: true }] };
    if (sql.includes('pg_constraint')) return { rows: [
      { ref: 'audit_events.actor_user_id', sql: 'SELECT EXISTS (SELECT 1 FROM audit_events WHERE actor_user_id = $1) AS used' },
      { ref: 'policy_versions.approved_by', sql: 'SELECT EXISTS (SELECT 1 FROM policy_versions WHERE approved_by = $1) AS used' }
    ] };
    if (sql.startsWith('SELECT EXISTS')) return { rows: [{ used: used && sql.includes('audit_events') }] };
    if (sql.startsWith('DELETE FROM users')) return { rowCount: 1 };
    if (sql.includes('COUNT(DISTINCT u.id)')) return { rows: [{ c: 1 }] };
    return undefined;
  });
  const req = { auth: { username: 'admin', roles: ['admin'], userId: ADMIN_ID }, params: { id: VICTIM_ID }, ip: '192.0.2.30' };
  let res = mockRes();
  await del(req, res);
  assert.equal(res.statusCode, 409);
  assert.equal(res.body.error, 'user_in_use');
  assert.deepEqual(res.body.referencedBy, ['audit_events.actor_user_id']);
  assert.ok(!calls.some((c) => c.sql.startsWith('DELETE FROM users')));

  used = false;
  calls.length = 0;
  res = mockRes();
  await del(req, res);
  assert.equal(res.statusCode, 200);
  const [ev] = auditRows(calls, 'USER_DELETE');
  assert.equal(ev.args[5].username, 'life1');
  assert.equal(ev.args[4], '192.0.2.30');
  // the reference check runs inside the transaction, after the row lock and before the DELETE
  const idx = (re) => calls.findIndex((c) => re.test(c.sql));
  assert.ok(idx(/^BEGIN/) < idx(/FOR UPDATE/) && idx(/FOR UPDATE/) < idx(/pg_constraint/) && idx(/pg_constraint/) < idx(/^DELETE FROM users/));

  res = mockRes();
  await del({ ...req, params: { id: 'not-a-uuid' } }, res);
  assert.equal(res.statusCode, 400);
});

// ---------- A-06: bootstrap ----------

test('bootstrap works while no ACTIVE LOCAL admin exists (other users present) and is audited; 409 otherwise', async (t) => {
  const boot = routeHandler(adminRouter, 'post', '/bootstrap');
  let activeLocalAdmins = 0;
  const calls = stubPool(t, (sql, args) => {
    if (sql.includes('COUNT(*)') && sql.includes("r.name = 'admin'")) return { rows: [{ c: activeLocalAdmins }] };
    if (sql.includes('COUNT(*)')) return { rows: [{ c: 4 }] };
    if (sql.includes('INSERT INTO users')) return { rows: [{ id: UID, username: args[0], token_version: 0 }] };
    if (sql.includes('SELECT id FROM roles')) return { rows: [{ id: 'role-id' }] };
    return undefined;
  });
  let n = 0;
  const run = async (body) => { const res = mockRes(); await boot({ body, ip: `192.0.2.${40 + n++}` }, res); return res; };
  const body = { token: 'r6-bootstrap-token', username: ' recovery-admin ', password: 'recovery-password-1' };
  let res = await run(body);
  assert.equal(res.statusCode, 200, JSON.stringify(res.body));
  assert.equal(res.body.user.username, 'recovery-admin');
  const [ev] = auditRows(calls, 'BOOTSTRAP_ADMIN_CREATED');
  assert.ok(ev);
  assert.equal(ev.args[5].existingUsers, 4);
  assert.ok(ev.args[4]);

  activeLocalAdmins = 1;
  res = await run(body);
  assert.equal(res.statusCode, 409);
  assert.equal(res.body.error, 'already_initialized');

  activeLocalAdmins = 0;
  res = await run({ ...body, username: 'rеcovery' });
  assert.equal(res.statusCode, 400, 'look-alike username refused');
});

// ---------- A-02: admin settings ----------

test('identity and system settings changes are audited with old/new values and no secrets', async (t) => {
  const admin = { auth: { username: 'admin', roles: ['admin'], userId: ADMIN_ID }, ip: '192.0.2.50' };
  const calls = stubPool(t, (sql) => {
    if (sql.includes("key='deployment_executor'") && sql.includes('INSERT')) return { rows: [{ value: 'ssh', old_value: 'ansible' }] };
    if (sql.includes('SELECT id FROM roles WHERE name=$1')) return { rows: [{ id: 'role-admin' }] };
    if (sql.includes('INSERT INTO ad_group_role_map')) return { rows: [{ id: VICTIM_ID, ad_group_dn: 'CN=Everyone', role_id: 'role-admin' }] };
    if (sql.includes('DELETE FROM ad_group_role_map')) return { rows: [{ id: VICTIM_ID, ad_group_dn: 'CN=Everyone', role_name: 'admin' }] };
    if (sql.includes('FROM ldap_settings ORDER BY created_at DESC LIMIT 1') && sql.includes('has_bind_password')) return { rows: [{ enabled: false, url: 'ldaps://old', has_bind_password: true, has_ca_cert: false }] };
    if (sql.includes('INSERT INTO ldap_settings')) return { rows: [{ id: UID, enabled: true, url: 'ldaps://new', has_bind_password: true, has_ca_cert: false }] };
    if (sql.includes('INSERT INTO secret_store')) return { rows: [{ id: 'secret-id' }] };
    return undefined;
  });
  await routeHandler(adminRouter, 'put', '/executor-setting')({ ...admin, body: { executor: 'ssh' } }, mockRes());
  const [ex] = auditRows(calls, 'EXECUTOR_SETTING_UPDATE');
  assert.deepEqual([ex.args[5].old, ex.args[5].new], ['ansible', 'ssh']);
  assert.equal(ex.args[4], '192.0.2.50');

  await routeHandler(adminRouter, 'post', '/ad-group-role-map')({ ...admin, body: { adGroupDn: 'CN=Everyone', roleName: 'admin' } }, mockRes());
  await routeHandler(adminRouter, 'delete', '/ad-group-role-map/:id')({ ...admin, params: { id: VICTIM_ID } }, mockRes());
  assert.equal(auditRows(calls, 'AD_GROUP_ROLE_MAP_ADD')[0].args[5].roleName, 'admin');
  assert.equal(auditRows(calls, 'AD_GROUP_ROLE_MAP_DELETE')[0].args[5].adGroupDn, 'CN=Everyone');

  const res = mockRes();
  await routeHandler(adminRouter, 'put', '/ldap-settings')({ ...admin, body: { enabled: true, url: 'ldaps://new', baseDn: 'dc=x', bindPassword: 'Bind-Secret-999' } }, res);
  const [ld] = auditRows(calls, 'LDAP_SETTINGS_UPDATE');
  assert.ok(ld, JSON.stringify(res.body));
  assert.equal(ld.args[5].old.url, 'ldaps://old');
  assert.equal(ld.args[5].new.url, 'ldaps://new');
  assert.equal(ld.args[5].bindPassword, 'replaced');
  assert.ok(!JSON.stringify(auditRows(calls).map((c) => c.args)).includes('Bind-Secret-999'));
  assert.equal(res.body.ldapSettings.has_bind_password, undefined, 'response shape unchanged');
});

test('admin create/reset use the shared password policy', async (t) => {
  stubPool(t, () => undefined);
  const admin = { auth: { username: 'admin', roles: ['admin'], userId: ADMIN_ID }, ip: '192.0.2.60' };
  let res = mockRes();
  await routeHandler(adminRouter, 'post', '/users')({ ...admin, body: { username: 'new1', displayName: 'N', password: 'short', roles: ['viewer'] } }, res);
  assert.equal(res.statusCode, 400);
  assert.match(res.body.message, /at least 8/);
  res = mockRes();
  await routeHandler(adminRouter, 'post', '/users/:id/reset-password')({ ...admin, params: { id: VICTIM_ID }, body: { newPassword: 'x'.repeat(73) } }, res);
  assert.equal(res.statusCode, 400);
  assert.match(res.body.message, /72 bytes/);
});

// ---------- A-05, A-09 ----------

test('directory sessions are short-lived (default 1 h), local sessions keep 12 h', async () => {
  const decode = (tok) => JSON.parse(Buffer.from(tok.split('.')[1], 'base64url').toString());
  const local = decode(signJwt({ sub: 'a', roles: [], uid: UID, tv: 0 }));
  const dir = decode(signJwt({ sub: 'a', roles: [], uid: UID, tv: 0 }, { directory: true }));
  assert.equal(local.exp - local.iat, 12 * 3600);
  assert.equal(dir.exp - dir.iat, 3600);
});

test('TRUST_PROXY=true logs a startup warning; a hop count does not', () => {
  const envModule = fileURLToPath(new URL('../apps/api/dist/lib/env.js', import.meta.url));
  const run = (value) => spawnSync(process.execPath, ['--input-type=module', '-e', `await import(${JSON.stringify(envModule)})`], {
    env: { PATH: process.env.PATH, DATABASE_URL: 'postgres://x/y', JWT_SECRET: 'test-only-secret-with-at-least-32-characters', TRUST_PROXY: value },
    encoding: 'utf8'
  });
  const warned = run('true');
  assert.equal(warned.status, 0, warned.stderr);
  assert.match(warned.stderr, /TRUST_PROXY=true/);
  const quiet = run('1');
  assert.equal(quiet.status, 0, quiet.stderr);
  assert.doesNotMatch(quiet.stderr, /TRUST_PROXY/);
});
