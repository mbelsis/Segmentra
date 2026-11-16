// Runs node-pg-migrate against ./migrations (plain .sql files only).
//
// Before running, removes duplicate rows from the "pgmigrations" table. Older
// releases shipped both NNN_x.js and NNN_x.sql for the same migration, so
// node-pg-migrate recorded (and ran) those migrations twice. With only the
// .sql files left, the duplicated history rows would trip node-pg-migrate's
// order check ("Not run migration X is preceding already run migration Y").
// Keeping the first row of each name makes the history match the files again.
import { spawn } from 'node:child_process';
import { createRequire } from 'node:module';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import pg from 'pg';

const require = createRequire(import.meta.url);
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const migrationsDir = path.resolve(__dirname, '..', 'migrations');

async function dedupeMigrationHistory() {
  const client = new pg.Client({ connectionString: process.env.DATABASE_URL || undefined });
  try {
    await client.connect();
  } catch (err) {
    // Let node-pg-migrate report connection problems with its own messages.
    console.warn(`[migrate] Could not connect to clean migration history: ${err.message}`);
    return;
  }
  try {
    const exists = await client.query(`SELECT to_regclass('public.pgmigrations') AS t`);
    if (!exists.rows[0]?.t) return;
    const res = await client.query(
      `DELETE FROM public.pgmigrations a
        USING public.pgmigrations b
        WHERE a.name = b.name AND a.id > b.id`
    );
    if (res.rowCount > 0) {
      console.log(`[migrate] Removed ${res.rowCount} duplicate pgmigrations row(s) left by the old .js wrappers.`);
    }
  } finally {
    await client.end();
  }
}

// Unique indexes that a migration creates only when the existing data has no duplicates (it then
// skips them with a NOTICE that node-pg-migrate does not show, and never retries). Checked read-only
// after every successful `up`: a missing index is reported loudly with the duplicates to resolve.
const CONDITIONAL_UNIQUE_INDEXES = [
  {
    index: 'users_username_lower_key',
    migration: '042',
    what: 'usernames that differ only in case',
    duplicates: `SELECT lower(username) AS key, string_agg(username, ', ' ORDER BY username) AS rows
                   FROM users GROUP BY lower(username) HAVING count(*) > 1 ORDER BY 1`,
    create: 'CREATE UNIQUE INDEX users_username_lower_key ON users (lower(username));'
  },
  {
    index: 'notification_rules_channel_event_filter_key',
    migration: '042',
    what: 'duplicate notification rules (same channel, event type and filter)',
    duplicates: `SELECT c.name || ' / ' || r.event_type AS key, count(*)::text || ' rules' AS rows
                   FROM notification_rules r LEFT JOIN notification_channels c ON c.id = r.channel_id
                  GROUP BY c.name, r.channel_id, r.event_type, md5(coalesce(r.filter::text, ''))
                 HAVING count(*) > 1 ORDER BY 1`,
    create: "CREATE UNIQUE INDEX notification_rules_channel_event_filter_key ON notification_rules (channel_id, event_type, md5(coalesce(filter::text, '')));"
  }
];

async function warnAboutSkippedIndexes() {
  const client = new pg.Client({ connectionString: process.env.DATABASE_URL || undefined });
  try {
    await client.connect();
  } catch (err) {
    console.warn(`[migrate] Could not connect to check the conditional unique indexes: ${err.message}`);
    return;
  }
  try {
    for (const check of CONDITIONAL_UNIQUE_INDEXES) {
      const present = await client.query(`SELECT 1 FROM pg_indexes WHERE schemaname = 'public' AND indexname = $1`, [check.index]);
      if (present.rowCount > 0) continue;
      let lines = [];
      try {
        const dups = await client.query(check.duplicates);
        lines = dups.rows.map((r) => `    - ${r.key}: ${r.rows}`);
      } catch (err) {
        lines = [`    (could not list them: ${err.message})`];
      }
      const bar = '='.repeat(100);
      console.error([
        bar,
        `[migrate] WARNING: unique index ${check.index} (migration ${check.migration}) is MISSING.`,
        `  The migration skipped it because the database contains ${check.what}:`,
        ...(lines.length > 0 ? lines : ['    (none found now: the index can be created)']),
        '  Resolve the duplicates (rename or delete), then create the index by hand:',
        `    ${check.create}`,
        bar
      ].join('\n'));
    }
  } catch (err) {
    console.warn(`[migrate] Could not check the conditional unique indexes: ${err.message}`);
  } finally {
    await client.end().catch(() => {});
  }
}

await dedupeMigrationHistory();

const direction = process.argv[2] === 'down' ? 'down' : 'up';
const extraArgs = process.argv.slice(direction === process.argv[2] ? 3 : 2);
const bin = require.resolve('node-pg-migrate/bin/node-pg-migrate');
const child = spawn(process.execPath, [bin, direction, '-m', migrationsDir, ...extraArgs], {
  stdio: 'inherit',
  env: process.env
});
child.on('exit', async (code, signal) => {
  if (signal) process.kill(process.pid, signal);
  if (code === 0 && direction === 'up') await warnAboutSkippedIndexes();
  process.exit(code ?? 1);
});
