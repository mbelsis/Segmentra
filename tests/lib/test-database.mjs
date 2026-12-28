// SQL access for the integration tests: the database is named by its URL, never looked up among the running containers.
// (The tests used to run psql in the first container whose name matched /segmentra.*db/, which could be a production
// install next to the development stack.)
//
// URL: SEGMENTRA_TEST_DATABASE_URL, else DATABASE_URL, else the development database (packages/db/scripts/dev-env.js).
import { spawnSync } from 'node:child_process';
import { dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

import { devDatabaseUrl, loadDotEnv } from '../../packages/db/scripts/dev-env.js';

export function testDatabaseUrl(env = process.env) {
  const url = env.SEGMENTRA_TEST_DATABASE_URL || env.DATABASE_URL || devDatabaseUrl(env, loadDotEnv());
  const { hostname } = new URL(url);
  if (!['127.0.0.1', 'localhost', '[::1]'].includes(hostname)) {
    throw new Error(`the integration tests write to the database and only accept one on this machine, not ${hostname}`);
  }
  return url;
}

// Runs in a child process so that callers stay synchronous. Prints like `psql -tA`: one line per row, columns joined by
// "|", NULL empty. The URL and the SQL go through the environment and stdin, not the command line.
const CHILD = `
import pg from 'pg';
let sql = ''; for await (const c of process.stdin) sql += c;
const client = new pg.Client({ connectionString: process.env.SEGMENTRA_TEST_SQL_URL, connectionTimeoutMillis: 5000 });
try {
  await client.connect();
  const res = await client.query({ text: sql, rowMode: 'array', types: { getTypeParser: () => (v) => v } });
  for (const r of Array.isArray(res) ? res : [res]) for (const row of r.rows ?? []) console.log(row.map((v) => v ?? '').join('|'));
} catch (e) { console.error('ERROR: ' + (e.message || e.code)); process.exitCode = 1; }
await client.end().catch(() => {});
`;

/** Run SQL on the test database: { status, stdout, stderr }, as spawnSync of psql would give. */
export function runSql(sql, url = testDatabaseUrl()) {
  const r = spawnSync(process.execPath, ['--input-type=module', '-e', CHILD], {
    cwd: dirname(fileURLToPath(import.meta.url)), input: sql, encoding: 'utf8', timeout: 60_000,
    env: { ...process.env, SEGMENTRA_TEST_SQL_URL: url },
  });
  return { status: r.status ?? 1, stdout: r.stdout ?? '', stderr: r.stderr ?? '' };
}

/** Run SQL and return its output; throws when it fails. */
export function psql(sql, url) {
  const r = runSql(sql, url);
  if (r.status !== 0) throw new Error(r.stderr);
  return r.stdout.trim();
}

/**
 * Why SQL must not be run for the API under test, or null: the URL has to lead to the database that API uses. User ids
 * are random per install, so the id of the signed-in user is only found in its own database.
 */
export async function databaseMismatch(apiBase, token) {
  const res = await fetch(`${apiBase}/auth/me`, { headers: { authorization: `Bearer ${token}` } });
  const id = (await res.json()).user?.id;
  if (!/^[0-9a-f-]{36}$/i.test(id ?? '')) return `could not read the signed-in user from ${apiBase}`;
  const r = runSql(`SELECT count(*) FROM users WHERE id = '${id}'`);
  if (r.status !== 0) return `the test database cannot be read: ${r.stderr.trim()}`;
  return r.stdout.trim() === '1' ? null
    : `the test database is not the one ${apiBase} uses; set SEGMENTRA_TEST_DATABASE_URL to the API's own database`;
}
