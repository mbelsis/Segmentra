// Personal API tokens: only the hash is stored, requireAuth accepts a valid token with the user's live roles, a
// read-only token is a viewer that cannot write, administration paths and token management are closed to tokens,
// unknown / revoked / expired tokens and deactivated users are refused.
// No database: the pool is stubbed. Run after `npm run build -w apps/api`: node --test --test-reporter=tap tests/api-tokens.test.mjs
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { test } from 'node:test';

process.env.DATABASE_URL ||= 'postgres://segmentra:unused@127.0.0.1:1/unused';
process.env.JWT_SECRET ||= 'api-tokens-test-secret-0123456789abcdef';
process.env.SEGMENTRA_KEK_B64 ||= Buffer.alloc(32, 7).toString('base64');

const DIST = new URL('../apps/api/dist/', import.meta.url);
const load = (p) => import(new URL(p, DIST).href);
const { pool } = await load('db/pool.js');
const tokens = await load('services/api-tokens.js');
const auth = await load('middleware/auth.js');

test.after(async () => { await pool.end().catch(() => {}); });

function stubPool(handler) {
  const calls = [];
  const orig = pool.query;
  pool.query = async (sql, params = []) => {
    calls.push({ sql, params });
    const r = (await handler(sql, params)) ?? {};
    return { rows: r.rows ?? [], rowCount: (r.rows ?? []).length };
  };
  calls.restore = () => { pool.query = orig; };
  return calls;
}

function run(mw, { token, method = 'GET', url = '/api/hosts', authState } = {}) {
  return new Promise((resolve) => {
    const req = { method, originalUrl: url, auth: authState, header: (n) => (n.toLowerCase() === 'authorization' && token ? `Bearer ${token}` : undefined) };
    const res = { statusCode: 200, status(c) { this.statusCode = c; return this; }, json(b) { resolve({ status: this.statusCode, body: b, req }); return this; } };
    mw(req, res, () => resolve({ status: 200, next: true, req }));
  });
}

const userRow = (over = {}) => ({ token_id: 't1', scope: 'full', last_used_at: new Date(), id: 'u1', username: 'ci', is_active: true, token_version: 3, roles: ['operator'], ...over });

test('a token is random, prefixed, and stored only as its SHA-256', () => {
  const a = tokens.generateApiToken();
  const b = tokens.generateApiToken();
  assert.ok(a.token.startsWith('sgm_') && a.token.length >= 40);
  assert.notEqual(a.token, b.token);
  assert.equal(a.hash, tokens.hashApiToken(a.token));
  assert.match(a.hash, /^[0-9a-f]{64}$/);
  assert.ok(a.token.startsWith(a.prefix) && a.prefix.length === 10, 'the prefix shown in lists is a short part of the token');
  assert.ok(tokens.isApiToken(a.token));
  assert.ok(!tokens.isApiToken('eyJhbGciOiJIUzI1NiJ9.e30.x'));
});

test('a valid token authenticates as its user, looked up by hash, with the live roles', async () => {
  const { token, hash } = tokens.generateApiToken();
  const calls = stubPool((sql, params) => (/FROM api_tokens t/.test(sql) && params[0] === hash ? { rows: [userRow()] } : undefined));
  try {
    const r = await run(auth.requireAuth, { token, method: 'POST', url: '/api/deployments' });
    assert.ok(r.next);
    assert.deepEqual(r.req.auth.roles, ['operator']);
    assert.equal(r.req.auth.apiTokenId, 't1');
    assert.ok(!calls.some((c) => c.params.includes(token)), 'the plaintext token never reaches the database');
    assert.match(calls[0].sql, /revoked_at IS NULL AND t\.expires_at > now\(\)/);
  } finally { calls.restore(); }
});

test('unknown, revoked or expired tokens are invalid; a deactivated user is refused', async () => {
  let calls = stubPool(() => ({ rows: [] }));
  try {
    const r = await run(auth.requireAuth, { token: 'sgm_' + 'x'.repeat(43) });
    assert.equal(r.status, 401);
    assert.equal(r.body.error, 'invalid_token');
  } finally { calls.restore(); }
  calls = stubPool(() => ({ rows: [userRow({ is_active: false })] }));
  try {
    const r = await run(auth.requireAuth, { token: tokens.generateApiToken().token });
    assert.equal(r.status, 401);
    assert.equal(r.body.error, 'user_disabled');
  } finally { calls.restore(); }
});

test('a read-only token is a viewer and cannot send write requests', async () => {
  const calls = stubPool(() => ({ rows: [userRow({ scope: 'read_only', roles: ['admin', 'operator'] })] }));
  try {
    const get = await run(auth.requireAuth, { token: tokens.generateApiToken().token });
    assert.ok(get.next);
    assert.deepEqual(get.req.auth.roles, ['viewer']);
    const post = await run(auth.requireAuth, { token: tokens.generateApiToken().token, method: 'POST', url: '/api/deployments' });
    assert.equal(post.status, 403);
    assert.equal(post.body.error, 'read_only_token');
  } finally { calls.restore(); }
});

test('administration, SSH credentials, password and token management are closed to API tokens', async () => {
  const calls = stubPool(() => ({ rows: [userRow({ roles: ['admin'] })] }));
  try {
    for (const url of ['/api/admin/users', '/api/admin', '/api/ssh-credentials', '/api/ssh-credentials/abc', '/api/auth/tokens', '/api/auth/change-password', '/API/Admin/users?x=1']) {
      const r = await run(auth.requireAuth, { token: tokens.generateApiToken().token, url });
      assert.equal(r.status, 403, url);
      assert.equal(r.body.error, 'session_required', url);
    }
    assert.equal(calls.length, 0, 'refused before any lookup');
    const ok = await run(auth.requireAuth, { token: tokens.generateApiToken().token, url: '/api/administrators' });
    assert.ok(ok.next, 'only the listed paths are closed');
  } finally { calls.restore(); }
});

test('an absolute-form request line does not get past the closed paths', async () => {
  const calls = stubPool(() => ({ rows: [userRow({ roles: ['admin'] })] }));
  try {
    // Node keeps the scheme and host in req.url for `GET http://x/api/admin/users HTTP/1.1`; Express still routes by path.
    for (const [originalUrl, baseUrl, path] of [
      ['http://x/api/admin/users', '/api', '/admin/users'],
      ['HTTPS://evil.example:8080/api/ssh-credentials?x=1', '/api', '/ssh-credentials'],
      ['http://x/api/auth/tokens', '', '/api/auth/tokens']
    ]) {
      const r = await new Promise((resolve) => {
        const req = { method: 'GET', originalUrl, baseUrl, path, header: (n) => (n.toLowerCase() === 'authorization' ? `Bearer ${tokens.generateApiToken().token}` : undefined) };
        const res = { statusCode: 200, status(c) { this.statusCode = c; return this; }, json(b) { resolve({ status: this.statusCode, body: b }); return this; } };
        auth.requireAuth(req, res, () => resolve({ status: 200, next: true }));
      });
      assert.equal(r.status, 403, originalUrl);
      assert.equal(r.body.error, 'session_required', originalUrl);
    }
    assert.equal(calls.length, 0, 'refused before any lookup');
    assert.deepEqual(auth.requestPaths({ originalUrl: 'http://x/api/hosts?a=1', baseUrl: '/api', path: '/hosts' }), ['/api/hosts?a=1', '/api/hosts']);
  } finally { calls.restore(); }
});

test('requireSession refuses a request authenticated with an API token', async () => {
  const withToken = await run(auth.requireSession, { authState: { username: 'ci', roles: ['admin'], userId: 'u1', apiTokenId: 't1' } });
  assert.equal(withToken.status, 403);
  assert.equal(withToken.body.error, 'session_required');
  const session = await run(auth.requireSession, { authState: { username: 'a', roles: ['admin'], userId: 'u1' } });
  assert.ok(session.next);
  assert.equal((await run(auth.requireSession, {})).status, 401);
});

test('token routes need a session, are limited per user and to local users, and audit create and revoke', () => {
  const src = fs.readFileSync(new URL('../apps/api/src/routes/api-tokens.ts', import.meta.url), 'utf8');
  assert.match(src, /apiTokensRouter\.use\(requireAuth, requireSession\)/);
  assert.match(src, /ldap_user_cannot_create_token/);
  assert.match(src, /too_many_tokens/);
  assert.match(src, /API_TOKEN_CREATED/);
  assert.match(src, /API_TOKEN_REVOKED/);
  assert.ok(!/RETURNING[^`]*token_hash/.test(src), 'the hash is never returned');
  const index = fs.readFileSync(new URL('../apps/api/src/index.ts', import.meta.url), 'utf8');
  assert.ok(index.indexOf("app.use('/api/auth/tokens'") < index.indexOf("app.use('/api/auth', authRouter)"), 'mounted before the auth router');
  const authRoutes = fs.readFileSync(new URL('../apps/api/src/routes/auth.ts', import.meta.url), 'utf8');
  assert.match(authRoutes, /'\/change-password', requireAuth, requireSession/);
});

// ---- Prometheus metrics (routes/metrics.ts) ----
const metrics = await load('routes/metrics.js');

test('metrics: off without a token of at least 16 characters; text format with escaped labels', () => {
  assert.equal(metrics.metricsToken(undefined), null);
  assert.equal(metrics.metricsToken('short'), null);
  assert.equal(metrics.metricsToken('0123456789abcdef'), '0123456789abcdef');
  const text = metrics.renderMetrics([
    { name: 'segmentra_hosts', help: 'Hosts.', type: 'gauge', samples: [{ labels: { enabled: 'true' }, value: 4 }, { labels: { enabled: 'a"b\\c\nd' }, value: NaN }] },
    { name: 'segmentra_up', help: 'Up.', type: 'gauge', samples: [{ value: 1 }] },
  ]);
  assert.match(text, /# TYPE segmentra_hosts gauge\nsegmentra_hosts\{enabled="true"\} 4\n/);
  assert.ok(text.includes('segmentra_hosts{enabled="a\\"b\\\\c\\nd"} 0'));
  assert.ok(text.endsWith('segmentra_up 1\n'));
});

test('metrics route: 404 when not configured, 401 with a wrong token, counts with the right one', async () => {
  const handler = metrics.metricsRouter.stack.find((l) => l.route?.path === '/').route.stack[0].handle;
  const call = (authorization) => new Promise((resolve) => {
    const res = {
      statusCode: 200, status(c) { this.statusCode = c; return this; }, type() { return this; },
      json(b) { resolve({ status: this.statusCode, body: b }); }, send(b) { resolve({ status: this.statusCode, body: b }); },
    };
    handler({ header: () => authorization }, res);
  });
  const saved = process.env.SEGMENTRA_METRICS_TOKEN;
  const calls = stubPool((sql) => (/FROM hosts GROUP BY enabled/.test(sql) ? { rows: [{ k: true, n: 7 }] } : { rows: [] }));
  try {
    delete process.env.SEGMENTRA_METRICS_TOKEN;
    assert.equal((await call('Bearer anything-at-all-123')).status, 404);
    process.env.SEGMENTRA_METRICS_TOKEN = 'metrics-token-0123456789';
    assert.equal((await call('Bearer wrong-token-0123456789')).status, 401);
    assert.equal((await call(undefined)).status, 401);
    assert.equal(calls.length, 0, 'nothing is queried before the token matches');
    const ok = await call('Bearer metrics-token-0123456789');
    assert.equal(ok.status, 200);
    assert.match(ok.body, /segmentra_hosts\{enabled="true"\} 7/);
    assert.match(ok.body, /segmentra_up 1/);
  } finally {
    calls.restore();
    if (saved === undefined) delete process.env.SEGMENTRA_METRICS_TOKEN; else process.env.SEGMENTRA_METRICS_TOKEN = saved;
  }
});
