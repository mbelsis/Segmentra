// Production start check for accounts with a published password. Run by the API container entrypoint after the seed
// (infra/app/docker-entrypoint.sh) when NODE_ENV=production; can also be run by hand:
//
//   DATABASE_URL=... NODE_ENV=production node packages/db/scripts/check-production-accounts.js
//
// A database that was used for development or evaluation and is then moved to production (docs/installation.md,
// "Moving from development to production") can still hold
//   1. the demo users of `npm run db:demo` (fixed ids, published password), and
//   2. a local admin whose password is still the development default "admin123".
// This script
//   1. disables every active demo user (fixed demo id, or the published demo password hash) and ends its sessions;
//   2. for every active local admin whose password is still "admin123": sets the password to SEGMENTRA_ADMIN_PASSWORD
//      when that is a usable production password (at least 12 characters, at most 72 bytes, not the default), and
//      otherwise exits with status 1, so the API does not start with a published admin password.
// Nothing else is touched: an installation whose admin password was changed is never affected. Outside production the
// script only reports (exit 0), unless `--enforce` is given.
import { pathToFileURL } from 'node:url';

import { DEMO_PASSWORD_HASH, DEMO_USER_ID_PREFIX, DEV_ADMIN_PASSWORD } from './well-known-accounts.js';

// Same values as apps/api/src/services/password.ts and seed-roles.js.
const BCRYPT_COST = 12;
const PASSWORD_MAX_BYTES = 72;
const PRODUCTION_MIN_LENGTH = 12;

function banner(log, lines) {
  const bar = '='.repeat(72);
  log(['', bar, ...lines.map((l) => `  ${l}`), bar, ''].join('\n'));
}

/** Why SEGMENTRA_ADMIN_PASSWORD cannot replace the default password, or null when it can. */
export function adminPasswordProblem(password) {
  if (!password) return 'SEGMENTRA_ADMIN_PASSWORD is not set';
  if (password === DEV_ADMIN_PASSWORD) return 'SEGMENTRA_ADMIN_PASSWORD is the default password itself';
  if (password.length < PRODUCTION_MIN_LENGTH) return `SEGMENTRA_ADMIN_PASSWORD is shorter than ${PRODUCTION_MIN_LENGTH} characters`;
  if (Buffer.byteLength(password, 'utf8') > PASSWORD_MAX_BYTES) return `SEGMENTRA_ADMIN_PASSWORD is longer than ${PASSWORD_MAX_BYTES} bytes`;
  return null;
}

/**
 * Run the check on an open pg client. `enforce` = change accounts and refuse (production); otherwise only report.
 * Returns { ok, demoDisabled, demoKept, adminsRotated, adminsBlocking } (usernames); ok === false means "do not start".
 */
export async function checkProductionAccounts(client, { env = process.env, enforce = true, bcrypt, log = console.warn } = {}) {
  const result = { ok: true, demoDisabled: [], demoKept: [], adminsRotated: [], adminsBlocking: [] };

  // --- 1. demo users ------------------------------------------------------------------------------------------
  const demo = await client.query(
    `SELECT id, username FROM users
      WHERE is_active AND (password_hash = $1 OR id::text LIKE $2)
      ORDER BY username`,
    [DEMO_PASSWORD_HASH, `${DEMO_USER_ID_PREFIX}%`]
  );
  if (demo.rows.length > 0) {
    const names = demo.rows.map((r) => r.username);
    if (enforce) {
      // token_version: requireAuth rejects every session token issued before (migration 040).
      await client.query('UPDATE users SET is_active = false, token_version = token_version + 1 WHERE id = ANY($1::uuid[])', [
        demo.rows.map((r) => r.id)
      ]);
      result.demoDisabled = names;
      banner(log, [
        `SECURITY: disabled ${names.length} demo user(s) with a published password: ${names.join(', ')}.`,
        'They come from the demo dataset ("npm run db:demo"), which is for evaluation only.',
        'Remove the dataset with "npm run db:demo -- --remove", or create real users instead.'
      ]);
    } else {
      result.demoKept = names;
      banner(log, [
        `WARNING: ${names.length} active demo user(s) with a published password: ${names.join(', ')}.`,
        'A production start disables them. Remove the dataset with "npm run db:demo -- --remove".'
      ]);
    }
  }

  // --- 2. local admins still on the development default password ------------------------------------------------
  const admins = await client.query(
    `SELECT u.id, u.username, u.password_hash
       FROM users u
       JOIN user_roles ur ON ur.user_id = u.id
       JOIN roles r ON r.id = ur.role_id AND r.name = 'admin'
      WHERE u.is_active AND u.password_hash IS NOT NULL
      ORDER BY u.username`
  );
  const onDefault = [];
  for (const a of admins.rows) {
    // A malformed hash makes bcrypt throw: such an account cannot log in with the default password either.
    if (await bcrypt.compare(DEV_ADMIN_PASSWORD, a.password_hash).catch(() => false)) onDefault.push(a);
  }
  if (onDefault.length === 0) return result;

  const names = onDefault.map((a) => a.username);
  if (!enforce) {
    result.adminsBlocking = names;
    banner(log, [
      `WARNING: admin user(s) ${names.join(', ')} still use the default password "${DEV_ADMIN_PASSWORD}".`,
      'Acceptable for local development only. A production start replaces it with',
      'SEGMENTRA_ADMIN_PASSWORD, or refuses to start when that is not set.'
    ]);
    return result;
  }
  const problem = adminPasswordProblem(env.SEGMENTRA_ADMIN_PASSWORD || '');
  if (problem) {
    result.ok = false;
    result.adminsBlocking = names;
    banner(log, [
      `FATAL: admin user(s) ${names.join(', ')} still use the default password "${DEV_ADMIN_PASSWORD}"`,
      `(a development database moved to production), and ${problem}.`,
      'Refusing to start with a published admin password. To recover, either',
      `  - set SEGMENTRA_ADMIN_PASSWORD (at least ${PRODUCTION_MIN_LENGTH} characters) in .env and start again:`,
      '    the password of these users is then replaced with it; or',
      '  - start the development setup against this database, change the password',
      '    (Admin -> Users, or "Change password"), then start production again.',
      'Other accounts and installations whose admin password was changed are not affected.'
    ]);
    return result;
  }
  const hash = await bcrypt.hash(env.SEGMENTRA_ADMIN_PASSWORD, BCRYPT_COST);
  for (const a of onDefault) {
    // Only while the hash is still the one that was compared (the API may be running on another instance).
    await client.query('UPDATE users SET password_hash = $2, token_version = token_version + 1 WHERE id = $1 AND password_hash = $3', [
      a.id,
      hash,
      a.password_hash
    ]);
  }
  // API tokens minted while the password was the published default would outlive the rotation (they are not bound to
  // token_version). The table exists from migration 060 on.
  const hasTokens = await client.query("SELECT to_regclass('public.api_tokens') IS NOT NULL AS present");
  if (hasTokens.rows[0] && hasTokens.rows[0].present) {
    const revoked = await client.query(
      'UPDATE api_tokens SET revoked_at = now() WHERE user_id = ANY($1::uuid[]) AND revoked_at IS NULL',
      [onDefault.map((a) => a.id)]
    );
    result.apiTokensRevoked = revoked.rowCount || 0;
  }
  result.adminsRotated = names;
  banner(log, [
    `SECURITY: admin user(s) ${names.join(', ')} still used the default password "${DEV_ADMIN_PASSWORD}".`,
    'The password was replaced with SEGMENTRA_ADMIN_PASSWORD (from .env); existing sessions were ended' +
      (result.apiTokensRevoked ? ` and ${result.apiTokensRevoked} API token(s) of these users revoked.` : '.'),
    'Log in with it and change it under your own account.'
  ]);
  return result;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const databaseUrl = process.env.DATABASE_URL;
  if (!databaseUrl) {
    console.error('DATABASE_URL is required');
    process.exit(1);
  }
  const { default: pg } = await import('pg');
  const { default: bcrypt } = await import('bcrypt');
  const enforce = process.env.NODE_ENV === 'production' || process.argv.includes('--enforce');
  const client = new pg.Client({ connectionString: databaseUrl });
  await client.connect();
  let ok = false;
  try {
    // One transaction, serialized with the seed of other API instances starting at the same time.
    await client.query('BEGIN');
    await client.query(`SELECT pg_advisory_xact_lock(hashtext('segmentra:seed-initial-admin'))`);
    const result = await checkProductionAccounts(client, { enforce, bcrypt });
    await client.query('COMMIT');
    ok = result.ok;
    if (ok && result.demoDisabled.length + result.demoKept.length + result.adminsRotated.length + result.adminsBlocking.length === 0) {
      console.log('Account check: no demo users and no admin with the default password.');
    }
  } catch (error) {
    await client.query('ROLLBACK').catch(() => {});
    console.error(`Account check failed: ${error?.message ?? error}`);
  } finally {
    await client.end();
  }
  process.exit(ok ? 0 : 1);
}
