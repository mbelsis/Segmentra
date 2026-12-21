// Regression tests for the December 2026 review, installation and operations:
//   1. docker-compose.yml passes every optional variable of the docs table on to the API (only when set),
//   2. nginx: 25 MB only for the two uploads, long-lived caching only for hashed assets,
//   3. the installer publishes the UI on loopback on a first install unless --listen-all,
//   4. migrate.js reports every conditional unique index, not only those of migration 042,
//   5. backup script: caller-relative files, DB_USER / DB_NAME from .env, pinned host keys,
//   6. SEGMENTRA_RESET_DB refuses a folder that holds a production install.
//
//   node --test tests/review-2026-12-infra.test.mjs
//
// Static checks always run; the compose rendering is skipped without Docker (SEGMENTRA_R5_SKIP_DOCKER=1 skips it too).
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const read = (p) => fs.readFileSync(path.join(ROOT, p), 'utf8');
const run = (cmd, args, opts = {}) => spawnSync(cmd, args, { cwd: ROOT, encoding: 'utf8', timeout: 120_000, ...opts });
const hasCompose =
  process.env.SEGMENTRA_R5_SKIP_DOCKER !== '1' && run('docker', ['compose', 'version'], { timeout: 20_000 }).status === 0;

// Fixed by the image or the compose files on purpose; never taken from .env.
const NOT_FROM_ENV = ['NODE_ENV', 'PORT', 'HOST', 'BUNDLES_DIR', 'ANSIBLE_RUNNER_CONTAINER', 'SEGMENTRA_KNOWN_HOSTS', 'SEGMENTRA_ASKPASS_DIR'];

/** Variable names of the reference table in docs/installation.md (first name of each row). */
function documentedVariables() {
  const names = [];
  for (const line of read('docs/installation.md').split('\n')) {
    const m = /^\| `([A-Z][A-Z0-9_]+)`/.exec(line);
    if (m) names.push(m[1]);
  }
  return names;
}

// ------------------------------------------------------------------------------ 1. compose environment
test('compose: every documented optional variable is named in the API environment, without a value', () => {
  const yml = read('docker-compose.yml');
  const app = yml.slice(yml.indexOf('  segmentra-app:'), yml.indexOf('  segmentra-web:'));
  const documented = documentedVariables();
  assert.ok(documented.includes('SEGMENTRA_SMTP_URL') && documented.includes('SEGMENTRA_METRICS_TOKEN'), 'docs table parsed');
  for (const name of documented) {
    if (NOT_FROM_ENV.includes(name)) continue;
    assert.match(app, new RegExp(`^      ${name}:`, 'm'), `${name} is in docs/installation.md but docker-compose.yml does not pass it to segmentra-app`);
  }
  // "${VAR:-}" would hand the API an empty string, which number-typed settings reject or read as 0
  for (const name of ['SEGMENTRA_SMTP_URL', 'SEGMENTRA_DB_POOL_MAX', 'SEGMENTRA_DRIFT_CHECK_INTERVAL_MINUTES', 'SEGMENTRA_SKIP_MIGRATIONS']) {
    assert.match(app, new RegExp(`^      ${name}:\\s*$`, 'm'), `${name} must be passed through without a value`);
  }
  for (const name of ['HOST', 'PORT']) assert.doesNotMatch(app, new RegExp(`^      ${name}:`, 'm'));
  assert.doesNotMatch(app, /env_file/);
  // the Ansible runner's PID 1 is "sleep": it needs an init to reap the detached SSH masters
  const runner = yml.slice(yml.indexOf('  segmentra-ansible-runner:'), yml.indexOf('  segmentra-app:'));
  assert.match(runner, /^    init: true$/m);
});

test('compose config: a set variable reaches the API, an unset one stays unset', { skip: hasCompose ? false : 'docker compose not available' }, () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'segrev-env-'));
  try {
    const envFile = path.join(dir, 'test.env');
    fs.writeFileSync(envFile, [
      'JWT_SECRET=x', 'SEGMENTRA_SMTP_URL=smtp://u:p@mail.example:587', 'SEGMENTRA_EXPIRY_REMOVE_ADMIN_ONLY=true',
      'SEGMENTRA_METRICS_TOKEN=0123456789abcdef0', 'SEGMENTRA_DB_POOL_MAX=30', 'HOST=192.0.2.1', 'PORT=9', 'BUNDLES_DIR=/elsewhere', ''
    ].join('\n'));
    // only what docker itself needs: SEGMENTRA_* of the developer's shell must not leak into the rendering
    const env = Object.fromEntries(Object.entries(process.env).filter(([k]) =>
      !/^(SEGMENTRA_|COMPOSE_FILE$|HOST$|PORT$|BUNDLES_DIR$|JWT_SECRET$|CORS_ORIGIN$|TRUST_PROXY$|DATABASE_URL$)/.test(k)));
    for (const files of [['-f', 'docker-compose.yml'], ['-f', 'docker-compose.yml', '-f', 'docker-compose.hardened.yml']]) {
      const r = run('docker', ['compose', '--env-file', envFile, ...files, 'config', '--format', 'json'], { env });
      assert.equal(r.status, 0, r.stderr);
      const e = JSON.parse(r.stdout).services['segmentra-app'].environment;
      assert.equal(e.SEGMENTRA_SMTP_URL, 'smtp://u:p@mail.example:587');
      assert.equal(e.SEGMENTRA_EXPIRY_REMOVE_ADMIN_ONLY, 'true');
      assert.equal(e.SEGMENTRA_METRICS_TOKEN, '0123456789abcdef0');
      assert.equal(e.SEGMENTRA_DB_POOL_MAX, '30');
      // unset: rendered as null (the container gets no such variable), never as an empty string
      for (const name of ['SEGMENTRA_SMTP_FROM', 'SEGMENTRA_DRIFT_CHECK_INTERVAL_MINUTES', 'SEGMENTRA_SKIP_MIGRATIONS', 'SEGMENTRA_HOST_LOCK_MAX_WAITERS']) {
        assert.ok(name in e, `${name} missing from the rendered environment`);
        assert.equal(e[name], null, `${name} must stay unset, got ${JSON.stringify(e[name])}`);
      }
      assert.equal(e.BUNDLES_DIR, '/bundles');
      assert.equal(e.NODE_ENV, 'production');
      assert.ok(!('HOST' in e) && !('PORT' in e));
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

// ------------------------------------------------------------------------------ 2. nginx
test('nginx: 25 MB only on the two upload paths, immutable caching only for /assets/', () => {
  const conf = read('infra/web/nginx.conf');
  const blocks = conf.split(/\n {4}location /).slice(1).map((b) => b.slice(0, b.indexOf('\n    }')));
  const block = (head) => blocks.find((b) => b.startsWith(head));
  const api = block('^~ /api/ {');
  assert.match(api, /client_max_body_size 2m;/);
  for (const head of ['= /api/backup/import {', '= /api/iot-assets/oui {']) {
    const b = block(head);
    assert.ok(b, `exact-match block ${head}`);
    assert.match(b, /client_max_body_size 25m;/);
    // nginx inherits neither proxy_set_header nor add_header into a block that sets its own
    for (const line of ['proxy_pass $segmentra_api;', 'proxy_set_header Host $host;', 'proxy_set_header X-Real-IP $remote_addr;',
      'proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;', 'proxy_set_header X-Forwarded-Proto $scheme;',
      'proxy_read_timeout 600s;', 'add_header X-Frame-Options "DENY" always;', 'add_header X-Content-Type-Options "nosniff" always;',
      'add_header Referrer-Policy "no-referrer" always;']) {
      assert.ok(b.includes(line), `${head} lacks: ${line}`);
      assert.ok(api.includes(line), `/api/ lacks: ${line}`);
    }
  }
  // a regex block for these paths would never be chosen: "^~ /api/" stops regex matching
  assert.doesNotMatch(conf, /location ~\*? [^\n]*api/);
  assert.equal(conf.match(/client_max_body_size 25m;/g).length, 2);
  const assets = block('^~ /assets/ {');
  assert.match(assets, /expires 1y;/);
  assert.match(assets, /immutable/);
  const other = blocks.find((b) => b.startsWith('~* '));
  assert.doesNotMatch(other, /immutable|expires 1y/);
  assert.match(other, /expires 1h;/);
  // the API's own limits the nginx numbers rest on
  assert.match(read('apps/api/src/index.ts'), /express\.json\(\{ limit: '1mb' \}\)/);
  assert.match(read('apps/api/src/routes/iot-extras.ts'), /limit: '20mb'/);
});

// ------------------------------------------------------------------------------ 3. installer
test('installers: WEB_BIND=127.0.0.1 only on a first install, --listen-all, never overwritten', () => {
  const sh = read('install.sh');
  assert.match(sh, /--listen-all\) LISTEN_ALL=1 ;;/);
  assert.match(sh, /if \[ -z "\$WEB_BIND_CURRENT" \] && \[ "\$DB_EXISTS" = "0" \]; then/);
  assert.match(sh, /echo "WEB_BIND=127\.0\.0\.1" >> \.env/);
  assert.match(sh, /echo "WEB_BIND=0\.0\.0\.0" >> \.env/);
  assert.equal(sh.match(/WEB_BIND=[0-9.]+" >> \.env/g).length, 2, 'WEB_BIND is written in one place only');
  assert.match(sh, /WARNING: the UI is served over plain HTTP on every network interface/);
  assert.match(sh, /if the first install never finished, it is SEGMENTRA_ADMIN_PASSWORD in \.env/);
  const ps = read('install.ps1');
  assert.match(ps, /listen-all\$'\) \{ \$ListenAll = \$true \}/);
  assert.match(ps, /if \(-not \$webBindCurrent -and -not \$dbExists\) \{/);
  assert.match(ps, /Add-EnvLine "WEB_BIND=127\.0\.0\.1"/);
  assert.match(ps, /WARNING: the UI is served over plain HTTP on every network interface/);
  assert.match(ps, /if the first install never finished, it is SEGMENTRA_ADMIN_PASSWORD in \.env/);
  // existing installs have no WEB_BIND line: the compose default must stay "all interfaces"
  assert.match(read('docker-compose.yml'), /"\$\{WEB_BIND:-0\.0\.0\.0\}:\$\{WEB_PORT:-80\}:80"/);
});

// ------------------------------------------------------------------------------ 4. conditional unique indexes
test('migrate.js checks the conditional unique indexes of 042, 046, 047 and 053', () => {
  const src = read('packages/db/scripts/migrate.js');
  const migrations = fs.readdirSync(path.join(ROOT, 'packages/db/migrations')).map((f) => read(`packages/db/migrations/${f}`)).join('\n');
  for (const index of ['users_username_lower_key', 'notification_rules_channel_event_filter_key', 'uq_policy_sets_name_ci',
    'uq_ssh_credentials_name_ci', 'uq_hosts_hostname_ci', 'uq_tags_name_ci', 'uq_host_interfaces_host_name',
    'uq_host_interfaces_one_primary', 'uq_hosts_mgmt_ip_port']) {
    assert.ok(src.includes(`index: '${index}'`), `${index} is not checked`);
    if (!index.startsWith('uq_')) continue; // 042 builds its statements differently; they predate this test
    // the statement printed for the operator is the one the migration would have run
    const create = new RegExp(`create: ['"](CREATE UNIQUE INDEX ${index} ON [^\\n]+;)['"]`).exec(src)?.[1];
    assert.ok(create, `${index}: create statement`);
    const normalise = (s) => s.replace(/\s+/g, ' ').replace(/IF NOT EXISTS /g, '');
    assert.ok(normalise(migrations).includes(normalise(create.replace(/''/g, "'").replace(/\\'/g, "'"))), `${index}: "${create}" differs from the migration`);
  }
  // 053 replaces 052's address-only index
  assert.ok(!src.includes("index: 'uq_hosts_mgmt_ip'"));
  for (const doc of ['docs/installation.md', 'docs/upgrade-notes.md']) assert.doesNotMatch(read(doc), /run the migrations again to create|and run the migrations again\./);
});

// ------------------------------------------------------------------------------ 5. backup script
test('backup script: caller-relative FILE, DB_USER / DB_NAME from .env, host keys saved without failing the dump', () => {
  const s = read('scripts/segmentra-backup.sh');
  assert.ok(s.indexOf('CALLER_DIR="$PWD"') > 0 && s.indexOf('CALLER_DIR="$PWD"') < s.indexOf('cd "$ROOT_DIR"'), 'caller directory recorded before the cd');
  assert.match(s, /DB_USER="\$\(env_value DB_USER segmentra\)"/);
  assert.match(s, /DB_NAME="\$\(env_value DB_NAME segmentra\)"/);
  assert.match(s, /FILE="\$\(absolute_file "\$\{2:-\}" existing\)"/);
  assert.match(s, /if docker compose cp segmentra-app:\/home\/node\/\.ssh\/known_hosts "\$KH_TMP" >\/dev\/null 2>&1/);
  assert.match(s, /the pinned SSH host keys were not saved/);
  assert.match(read('docs/backup-restore.md'), /known_hosts/);
});

// ------------------------------------------------------------------------------ 6. RESET_DB guard
test('SEGMENTRA_RESET_DB refuses a folder with a production install', () => {
  const sh = read('start.sh');
  const guard = sh.indexOf('SEGMENTRA_RESET_DB=1 refused');
  assert.ok(guard > 0 && guard < sh.indexOf('docker compose down -v'), 'guard before down -v');
  assert.match(sh, /grep -q '\^SEGMENTRA_KEK_B64=\.' \.env/);
  assert.match(sh, /docker compose ps -aq segmentra-app/);
  const bat = read('start.bat');
  const batGuard = bat.indexOf('SEGMENTRA_RESET_DB=1 refused');
  assert.ok(batGuard > 0 && batGuard < bat.indexOf('docker compose down -v'), 'start.bat: guard before down -v');
});
