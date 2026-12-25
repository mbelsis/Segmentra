// Review 2026-12, background jobs and executor: project-template auto-update never rolls out rule changes or replaces
// another policy (03-1, 03-2), expiry REMOVE leaves disabled hosts alone (03-3), lock pools and job registration
// (03-4, 03-5, 03-6), scp without the SFTP subsystem (07-5), the host-script install under `set -e` (07-6) and the
// nftables boot service with a restrictive distro configuration (07-7). Stubbed pool, built modules, local sh only.
// Run after `npm run build`: node --test --test-reporter=tap tests/review-2026-12-jobs.test.mjs
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

process.env.DATABASE_URL ||= 'postgres://segmentra:unused@127.0.0.1:1/unused';
process.env.JWT_SECRET ||= 'review-2026-12-jobs-test-secret-0123456789';
process.env.SEGMENTRA_KEK_B64 ||= Buffer.alloc(32, 7).toString('base64');

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const read = (p) => fs.readFileSync(path.join(root, p), 'utf8');
const norm = (sql) => String(sql).replace(/\s+/g, ' ');

const { pool } = await import('../apps/api/dist/db/pool.js');
const bp = await import('../apps/api/dist/services/project-blueprints.js');
const au = await import('../apps/api/dist/services/blueprint-auto-update.js');
const expiry = await import('../apps/api/dist/services/deployment-expiry.js');
const executor = await import('../packages/executor/dist/index.js');

test.after(async () => { await pool.end().catch(() => {}); });

// --- 03-1 / 03-2: what automatic updates leave to a person ---------------------------------------------------------
const SET = 'set-1', V2 = 'version-2';
const covered = { enabled: true, tagged: true, policySetId: SET, deployableVersionId: V2 };
const on = (policyVersionId, extra = {}) => ({ policySetId: SET, policyVersionId, policySetName: 'T: worker-1', versionNumber: 2, ...extra });

test('03-1 rollout: an out-of-date host deployed with another baseline or add-on version is flagged, the state stays', () => {
  const plain = bp.rolloutStateOf({ ...covered, current: on(V2), staleness: { status: 'outdated' } });
  assert.equal(plain.state, 'outdated');
  assert.equal(plain.rulesChanged, false);
  assert.match(plain.reason, /joined, left or changed address/);
  assert.match(plain.reason, /management VLAN/, 'the reason no longer claims only address lists change');

  const changed = bp.rolloutStateOf({ ...covered, current: on(V2, { layersChanged: true }), staleness: { status: 'outdated' } });
  assert.equal(changed.state, 'outdated', 'still offered by the card a person clicks');
  assert.equal(changed.rulesChanged, true);
  assert.match(changed.reason, /baseline or an add-on policy changed/);
  assert.ok(bp.ROLLOUT_NEEDS_DEPLOYMENT.includes(changed.state));

  // Not out of date: other layer versions that compile to the same rules for this host are nothing to deploy.
  const same = bp.rolloutStateOf({ ...covered, current: on(V2, { layersChanged: true }), staleness: { status: 'current' } });
  assert.deepEqual([same.state, same.rulesChanged], ['current', false]);
  // A newer own version is its own state and was never deployed automatically.
  const newer = bp.rolloutStateOf({ ...covered, current: on('version-1', { layersChanged: true }), staleness: { status: 'outdated' } });
  assert.deepEqual([newer.state, newer.rulesChanged], ['newer_version', false]);
});

test('03-2 rollout: a host that runs a policy set from outside the project template is flagged', () => {
  const other = (extra) => ({ policySetId: 'incident-set', policyVersionId: 'x', policySetName: 'Incident 42', versionNumber: 1, ...extra });
  const foreign = bp.rolloutStateOf({ ...covered, current: other({ fromThisTemplate: false }), staleness: null });
  assert.equal(foreign.state, 'new', 'the manual card still offers it');
  assert.equal(foreign.runsOtherPolicy, true);
  assert.match(foreign.reason, /it runs "Incident 42"/);
  assert.match(foreign.reason, /Automatic updates do not replace another policy/);
  // unknown origin counts as foreign
  assert.equal(bp.rolloutStateOf({ ...covered, current: other({}), staleness: null }).runsOtherPolicy, true);
  // another generated set of the same template (a renamed server name), or no policy at all: plain new
  const sameTemplate = bp.rolloutStateOf({ ...covered, current: other({ fromThisTemplate: true }), staleness: null });
  assert.deepEqual([sameTemplate.state, sameTemplate.runsOtherPolicy], ['new', false]);
  const none = bp.rolloutStateOf({ ...covered, current: null, staleness: null });
  assert.deepEqual([none.state, none.runsOtherPolicy, none.rulesChanged], ['new', false, false]);
  // untagged hosts are not new at all
  assert.equal(bp.rolloutStateOf({ ...covered, tagged: false, current: other({}), staleness: null }).state, 'not_tagged');
});

test('03-1 / 03-2 auto-update plan: rule changes and foreign policies are never deployed, and do not count to the limit', () => {
  const host = (hostname, rollout, extra = {}) => ({ id: `id-${hostname}`, hostname, rollout, openDeployment: null, lastAttemptFailed: false, rulesChanged: false, runsOtherPolicy: false, ...extra });
  const names = [{
    name: 'worker-1', policySet: { name: 'T: worker-1' }, deployable: { id: 'v-w', number: 2 },
    hosts: [
      host('inventory.p1', 'outdated'),
      host('baseline.p1', 'outdated', { rulesChanged: true }),
      host('addon.p1', 'outdated', { rulesChanged: true, openDeployment: { id: 'd' } }),
      host('fresh.p1', 'new'),
      host('incident.p1', 'new', { runsOtherPolicy: true }),
      host('other-template.p1', 'new', { runsOtherPolicy: true, lastAttemptFailed: true }),
      host('behind.p1', 'newer_version')
    ]
  }];
  const plan = au.planAutoUpdate(names, 2);
  assert.deepEqual(plan.jobs.map((j) => [j.kind, j.hostnames]), [['update', ['inventory.p1']], ['new', ['fresh.p1']]]);
  assert.equal(plan.total, 2);
  assert.equal(plan.overLimit, false, 'hosts left to a person are not counted');
  assert.deepEqual(plan.rulesChanged, ['baseline.p1', 'addon.p1']);
  assert.deepEqual(plan.otherPolicy, ['incident.p1', 'other-template.p1']);
  assert.deepEqual(plan.notRetried, []);
});

test('03-2 two project templates covering one server: neither redeploys over the other', () => {
  // After template B deployed its set, template A sees the host as new but running a foreign set, and the reverse.
  const seenBy = (ownSet, runs) => bp.rolloutStateOf({
    ...covered, policySetId: ownSet,
    current: { policySetId: runs, policyVersionId: 'v', policySetName: runs, versionNumber: 1, fromThisTemplate: false }, staleness: null
  });
  for (const [own, runs] of [['A: worker-1', 'B: worker-1'], ['B: worker-1', 'A: worker-1']]) {
    const r = seenBy(own, runs);
    const plan = au.planAutoUpdate([{ name: 'worker-1', policySet: { name: own }, deployable: { id: 'v', number: 1 },
      hosts: [{ id: 'h', hostname: 'worker-1.p1', rollout: r.state, runsOtherPolicy: r.runsOtherPolicy, rulesChanged: r.rulesChanged, openDeployment: null, lastAttemptFailed: false }] }], 20);
    assert.equal(plan.total, 0);
    assert.deepEqual(plan.otherPolicy, ['worker-1.p1']);
  }
});

/** A stub database for blueprintOverview: one template, one server name, hosts as given. */
function overviewDb({ current, addonsToday = [], membership = [], baseSetId = null, newestBase = null }) {
  const sqls = [];
  const db = {
    sqls,
    query: async (sqlRaw, params) => {
      const sql = norm(sqlRaw);
      sqls.push(sql);
      const rows = (() => {
        if (/FROM project_blueprints\b/.test(sql)) return [{ id: 'bp-1', name: 'T', all_projects: true, base_policy_set_id: baseSetId, auto_update: true, auto_update_max_hosts: 20, generated_hash: null }];
        if (/FROM project_blueprint_lines/.test(sql)) return [{ from_type: 'NAME', from_value: 'worker-1', to_type: 'NAME', to_value: 'worker-1', protocol: 'tcp', ports: '22', comment: null, fromType: 'NAME', fromValue: 'worker-1', toType: 'NAME', toValue: 'worker-1' }];
        if (/FROM project_blueprint_projects/.test(sql)) return [];
        if (/FROM hosts h LEFT JOIN host_tags/.test(sql)) return ['h1', 'h2', 'h3'].map((id) => ({ id, hostname: `worker-1.${id}.p1`, mgmt_ip: '10.0.0.1', enabled: true, project: 'p1', tags: ['bp-worker-1'] }));
        if (/FROM policy_sets ps WHERE ps\.blueprint_id = \$1/.test(sql)) return [{ id: SET, name: 'T: worker-1', blueprint_role: 'worker-1', base_policy_set_id: baseSetId, versions: [{ id: V2, number: 2, status: 'APPROVED', rules: 1 }] }];
        if (/SELECT DISTINCT ON \(dh\.host_id\) dh\.host_id, dh\.deployment_id/.test(sql)) {
          assert.match(sql, /ps\.blueprint_id, d\.base_policy_version_id, d\.addon_policy_version_ids/);
          return current;
        }
        if (/FROM host_policy_staleness WHERE host_id = ANY/.test(sql)) return current.map((c) => ({ host_id: c.host_id, deployment_id: c.deployment_id, status: 'outdated', message: null }));
        if (/max\(checked_at\)/.test(sql)) return [{ t: null }];
        if (/WHERE ps\.is_addon/.test(sql)) return addonsToday.map((id) => ({ version_id: id, version_number: 1, policy_set_id: `set-of-${id}`, name: `addon ${id}` }));
        if (/CROSS JOIN hosts h/.test(sql)) {
          return membership.filter(([v, h]) => params[0].includes(v) && params[1].includes(h))
            .map(([v, h]) => ({ version_id: v, host_id: h, hostname: h, policy_set_name: 'addon', member_at_approval: true, scope_changed: false }));
        }
        if (/FROM policy_versions WHERE policy_set_id = \$1 AND status = ANY/.test(sql)) {
          assert.equal(params[0], baseSetId);
          return newestBase ? [{ id: newestBase, version_number: 3 }] : [];
        }
        return [];
      })();
      return { rows, rowCount: rows.length };
    }
  };
  return db;
}
const cur = (hostId, extra = {}) => ({
  host_id: hostId, deployment_id: `d-${hostId}`, expiry_status: null, policy_version_id: V2, version_number: 2,
  policy_set_id: SET, policy_set_name: 'T: worker-1', blueprint_id: 'bp-1', base_policy_version_id: null, addon_policy_version_ids: [], ...extra
});
const flags = async (db) => {
  const o = await bp.blueprintOverview(db, 'bp-1');
  return Object.fromEntries(o.serverNames[0].hosts.map((h) => [h.id, [h.rollout, h.rulesChanged, h.runsOtherPolicy]]));
};

test('03-1 overview: the deployment\'s recorded baseline version is compared with the one a deployment would use today', async () => {
  const db = overviewDb({
    baseSetId: 'base-set', newestBase: 'base-v2',
    current: [cur('h1', { base_policy_version_id: 'base-v1' }), cur('h2', { base_policy_version_id: 'base-v2' })]
  });
  assert.deepEqual(await flags(db), {
    h1: ['outdated', true, false],   // deployed with baseline v1; v2 is approved: a person's click
    h2: ['outdated', false, false],  // same baseline: out of date for another reason, automatic updates may act
    h3: ['new', false, false]
  });
  assert.equal(db.sqls.some((s) => /INSERT|UPDATE|DELETE/.test(s)), false, 'read-only');
});

test('03-1 overview: add-on versions are compared per host, over the add-ons whose scope contains the host', async () => {
  const db = overviewDb({
    addonsToday: ['a2', 'b1'],
    // h1 and h2 are in add-on A's scope (v1 was recorded, v2 is current); h3 is only in B's scope
    membership: [['a1', 'h1'], ['a2', 'h1'], ['a1', 'h2'], ['a2', 'h2'], ['b1', 'h3']],
    current: [
      cur('h1', { addon_policy_version_ids: ['a1'] }),        // a newer add-on version
      cur('h2', { addon_policy_version_ids: ['a2', 'b1'], applied_addon_version_ids: ['a2'] }),  // current; b1 was recorded for another host of the deployment
      cur('h3', { addon_policy_version_ids: [] })             // an add-on applies now that was not part of its deployment
    ]
  });
  assert.deepEqual(await flags(db), { h1: ['outdated', true, false], h2: ['outdated', false, false], h3: ['outdated', true, false] });
});

test('03-1 overview: an archived or switched-off add-on version the host still has is a rule change too; no add-ons, no flag', async () => {
  const gone = overviewDb({ addonsToday: [], membership: [['a1', 'h1']], current: [cur('h1', { addon_policy_version_ids: ['a1'] })] });
  assert.deepEqual((await flags(gone)).h1, ['outdated', true, false]);
  const none = overviewDb({ current: [cur('h1'), cur('h2')] });
  assert.deepEqual(await flags(none), { h1: ['outdated', false, false], h2: ['outdated', false, false], h3: ['new', false, false] });
});

test('03-2 overview: the current policy set\'s project template decides runsOtherPolicy', async () => {
  const db = overviewDb({
    current: [
      cur('h1', { policy_set_id: 'incident', policy_set_name: 'Incident 42', blueprint_id: null }),
      cur('h2', { policy_set_id: 'other-bp-set', policy_set_name: 'B: worker-1', blueprint_id: 'bp-2' }),
      cur('h3', { policy_set_id: 'old-own-set', policy_set_name: 'T: worker-*', blueprint_id: 'bp-1' })
    ]
  });
  assert.deepEqual(await flags(db), { h1: ['new', false, true], h2: ['new', false, true], h3: ['new', false, false] });
});

test('03-1 / 03-2: header, page and guide say what automatic updates do and never do', () => {
  const header = read('apps/api/src/services/blueprint-auto-update.ts').split('import ')[0];
  for (const re of [/management VLAN/, /Segmentra\s+\*?\s*upgrade/, /auto_update_max_hosts/, /never rolls out rule changes/, /baseline \(base\) version or a new add-on version/, /outside this project template/]) {
    assert.match(header, re);
  }
  const page = read('apps/web/src/pages/ProjectBlueprintsPage.tsx');
  assert.match(page, /a new baseline version and a new add-on version are left to you/);
  assert.doesNotMatch(page, /only for <strong>new servers<\/strong> and <strong>out-of-date address lists<\/strong>/);
  const guide = read('docs/guide.md');
  assert.match(guide, /\*\*Rule changes are never deployed automatically\.\*\*/);
  assert.match(guide, /policy set outside this project template/);
});

// --- 03-3: expiry REMOVE and disabled hosts --------------------------------------------------------------------------
test('03-3 REMOVE does not connect to a disabled host: FAILED, audited, named in the notification details', async () => {
  const orig = pool.query;
  const calls = [];
  const state = new Map();
  pool.query = async (sqlRaw, params) => {
    const sql = norm(sqlRaw);
    calls.push({ sql, params });
    if (/UPDATE deployment_hosts SET expiry_status=\$3/.test(sql)) state.set(params[1], { status: params[2], message: params[3] });
    return { rows: [], rowCount: 0 };
  };
  try {
    const dep = { id: 'E', policy_set_name: 'Temp', version_number: 3 };
    const r = await expiry.handleRemove(dep, [{
      host_id: 'h1', hostname: 'host-h1', status: 'SUCCEEDED', may_be_applied: false, expiry_status: null, expiry_message: null,
      mgmt_ip: '192.0.2.10', ssh_port: 22, firewall_backend: 'nftables', enabled: false, superseded_by: null
    }]);
    assert.equal(expiry.REMOVE_HOST_DISABLED_MESSAGE, 'host is disabled; temporary rules were not removed');
    assert.deepEqual(state.get('h1'), { status: 'FAILED', message: expiry.REMOVE_HOST_DISABLED_MESSAGE });
    assert.equal(r.outcome.result, 'REMOVE_FAILED');
    assert.deepEqual(r.outcome.hostCounts, { total: 1, removed: 0, failed: 1, skipped: 0, unverified: 0 });
    assert.deepEqual(r.details, { failures: [`host-h1: ${expiry.REMOVE_HOST_DISABLED_MESSAGE}`] });
    assert.ok(calls.some((c) => JSON.stringify(c.params ?? []).includes('host_disabled')), 'audit event says why');
    assert.equal(calls.some((c) => /ssh_credentials|secret_store/.test(c.sql)), false, 'no credential was read');
  } finally {
    pool.query = orig;
  }
});

test('03-3 source: enabled is loaded with the hosts and checked before the lock and again under it', () => {
  const src = read('apps/api/src/services/deployment-expiry.ts');
  assert.match(src.slice(src.indexOf('async function loadHosts'), src.indexOf('async function notifyExpiry')), /h\.firewall_backend, h\.enabled,/);
  const remove = src.slice(src.indexOf('export async function handleRemove'), src.indexOf('const REMOVED_AFTER_SQL'));
  const before = remove.indexOf('if (h.enabled === false) { await failDisabled(h); continue; }');
  const lock = remove.indexOf('acquireHostLock(h.host_id)');
  const under = remove.indexOf('if (enabledNow === false) { await failDisabled(h); continue; }');
  const connect = remove.indexOf('getSshCredentialForHost(h.host_id)');
  assert.ok(before > 0 && before < lock && lock < under && under < connect);
  // a superseded or never-applied host is still SKIPPED first: nothing is left on it to report
  assert.ok(remove.indexOf('if (h.superseded_by)') < before);
});

// --- 03-4 / 03-5 / 03-6 ------------------------------------------------------------------------------------------------
test('03-4 both host-lock pools use TCP keepalive', () => {
  const src = read('apps/api/src/services/host-lock.ts');
  const pools = src.slice(src.indexOf('const lockPool = new pg.Pool('), src.indexOf("for (const p of [lockPool, tryLockPool])"));
  assert.equal((pools.match(/keepAlive: true/g) ?? []).length, 2);
});

test('03-5 / 03-6 job registration: learning sessions run at start; late imports register nothing after the lock is lost', () => {
  const src = read('apps/api/src/index.ts');
  const start = src.slice(src.indexOf('function startPrimaryTasks()'), src.indexOf('function stopPrimaryTasks()'));
  assert.match(start, /every\(60 \* 1000, 'Audit Scheduler', async \(\) => \{[\s\S]{0,160}?await processExpiredAuditSessions\(\);\s*\}, true\);/);
  for (const [label, module] of [['Project Template Auto-Update', 'blueprint-auto-update'], ['Policy Staleness', 'policy-staleness'], ['Drift Monitor', 'drift-monitor']]) {
    const from = start.indexOf(`void import('./services/${module}.js')`);
    assert.ok(from > 0, module);
    const block = start.slice(from, start.indexOf('Error starting:', from) + 20);
    assert.match(block, /if \(minutes <= 0 \|\| jobTimers\.length === 0\) return;/, `${label}: guard`);
    assert.ok(block.includes(`console.error('[${label}] Error starting:'`), `${label}: catch`);
  }
});

// --- 07-5: scp without the SFTP subsystem ------------------------------------------------------------------------------
test('07-5 scp falls back to the original protocol only for the missing-SFTP failure', () => {
  const needs = executor.scpNeedsLegacyProtocol;
  assert.equal(needs({ exitCode: 1, stderr: 'subsystem request failed on channel 0\nscp: Connection closed\n' }), true);
  assert.equal(needs({ exitCode: 255, stderr: 'scp: Connection closed\r\n' }), true);
  assert.equal(needs({ exitCode: 0, stderr: 'subsystem request failed on channel 0' }), false, 'a success is never retried');
  for (const stderr of [
    'user@192.0.2.1: Permission denied (publickey,password).', 'ssh: connect to host 192.0.2.1 port 22: Connection refused',
    'Connection closed by 192.0.2.1 port 22', 'scp: dest open "/root/x": Permission denied', 'Host key verification failed.', ''
  ]) assert.equal(needs({ exitCode: 1, stderr }), false, stderr);

  const src = read('packages/executor/src/ssh-options.ts');
  const run = src.slice(src.indexOf('function runScp('), src.indexOf('/** Upload a local file to the remote host. */'));
  assert.match(run, /attempt\(args\)\s*\.then\(\(r\) => \(scpNeedsLegacyProtocol\(r\) \? attempt\(\['-O', \.\.\.args\]\) : r\)\)/);
  assert.doesNotMatch(src.slice(src.indexOf('export function buildScpArgs'), src.indexOf('const SAFE_REMOTE_PATH_RE')), /'-O'/, 'the first attempt is unchanged');
});

test('07-5 an scp that fails for another reason runs once', { skip: process.platform === 'win32' }, async () => {
  // A stand-in `scp` on PATH that records its arguments and fails as told.
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'seg-scp-'));
  const log = path.join(dir, 'calls.log');
  fs.writeFileSync(path.join(dir, 'scp'), `#!/bin/sh\necho "$*" >> ${JSON.stringify(log)}\ncase "$1" in -O) exit 0 ;; esac\necho "$SEG_FAKE_SCP_ERR" >&2\nexit 1\n`, { mode: 0o755 });
  const local = path.join(dir, 'policy'); fs.writeFileSync(local, 'x');
  const key = path.join(dir, 'key'); fs.writeFileSync(key, 'not a key', { mode: 0o600 });
  const host = { hostname: 'h', ip: '192.0.2.1', port: 22, username: 'u', privateKeyPath: key };
  const oldPath = process.env.PATH;
  process.env.PATH = `${dir}${path.delimiter}${oldPath}`;
  try {
    process.env.SEG_FAKE_SCP_ERR = 'subsystem request failed on channel 0';
    const a = await executor.scpUpload(host, local, '.segmentra-test.policy', { knownHostsPath: path.join(dir, 'known_hosts') });
    assert.equal(a.exitCode, 0, a.stderr);
    let calls = fs.readFileSync(log, 'utf8').trim().split('\n');
    assert.equal(calls.length, 2);
    assert.ok(!calls[0].startsWith('-O ') && calls[1].startsWith('-O '));
    assert.equal(calls[1].slice(3), calls[0], 'same arguments, plus -O');

    fs.rmSync(log);
    process.env.SEG_FAKE_SCP_ERR = 'u@192.0.2.1: Permission denied (publickey).';
    const b = await executor.scpUpload(host, local, '.segmentra-test.policy', { knownHostsPath: path.join(dir, 'known_hosts') });
    assert.equal(b.exitCode, 1);
    calls = fs.readFileSync(log, 'utf8').trim().split('\n');
    assert.equal(calls.length, 1);
  } finally {
    process.env.PATH = oldPath;
    delete process.env.SEG_FAKE_SCP_ERR;
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

// --- 07-6: the install snippet under `set -e` ---------------------------------------------------------------------------
const shells = ['sh', 'bash', 'dash'].filter((s) => spawnSync(s, ['-c', 'exit 0']).status === 0);

test('07-6 a failed host-script install stops the script; the session restore goes on with the copy on the host', { skip: shells.length === 0 }, () => {
  const strict = executor.installHostScriptsSnippet();
  const lenient = executor.installHostScriptsSnippet({ onFailure: 'continue' });
  // one install line per host script (the scripts themselves span many lines inside the quotes)
  const INSTALL_END = /(mv -f '[^'\n]+\.tmp' '[^'\n]+') \|\| exit 1$/gm;
  assert.equal((strict.match(INSTALL_END) ?? []).length, 3);
  assert.equal((lenient.match(INSTALL_END) ?? []).length, 0);
  assert.equal(strict.replace(INSTALL_END, '$1'), lenient, 'nothing else differs');

  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'seg-install-'));
  try {
    const at = (snippet, target) => snippet.split(executor.SEGMENTRA_BACKUP_DIR).join(target);
    const good = path.join(dir, 'ok'); fs.mkdirSync(good);
    const missing = path.join(dir, 'missing');  // the redirect fails, like a full or read-only backup directory
    for (const sh of shells) {
      const run = (body) => {
        const file = path.join(dir, 'script.sh');
        fs.writeFileSync(file, body);
        assert.equal(spawnSync(sh, ['-n', file]).status, 0, `${sh} -n`);
        return spawnSync(sh, [file], { encoding: 'utf8' });
      };
      const ok = run(`set -e\n${at(strict, good)}\necho continued\n`);
      assert.equal(ok.status, 0, ok.stderr);
      assert.match(ok.stdout, /continued/);
      // (the directory name inside the script text was swapped along with the destination)
      assert.equal(fs.readFileSync(path.join(good, 'segmentra-nft.sh'), 'utf8'), at(executor.SEGMENTRA_NFT_SH, good));

      const failed = run(`set -e\n${at(strict, missing)}\necho continued\n`);
      assert.equal(failed.status, 1, `${sh}: stops`);
      assert.doesNotMatch(failed.stdout, /continued/);

      const restore = run(`{\n${at(lenient, missing)}\n}\necho restore-runs\n`);
      assert.match(restore.stdout, /restore-runs/, `${sh}: the restore is not stopped`);
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
  const audit = read('packages/executor/src/audit-ssh.ts');
  assert.equal((audit.match(/installHostScriptsSnippet\(\{ onFailure: 'continue' \}\)/g) ?? []).length, 1, 'only the restore');
  for (const f of ['run-ssh.ts', 'remove-policy.ts']) assert.doesNotMatch(read(`packages/executor/src/${f}`), /onFailure: 'continue'/);
});

// --- 07-7: nftables.service and a restrictive distro configuration -----------------------------------------------------
test('07-7 nft persistence: both copies identical; the service is not enabled over a policy-drop nftables.conf', { skip: shells.length === 0 }, () => {
  const script = executor.SEGMENTRA_NFT_SH;
  assert.equal(read('infra/ansible-runner/playbooks/files/segmentra-nft.sh'), script);
  assert.equal(read('infra/ansible-runner/playbooks/files/segmentra-iptables.sh'), executor.SEGMENTRA_IPTABLES_SH);
  // the guard sits before the branch that enables the unit, and only applies while the unit is not enabled
  const guard = script.indexOf('elif ! unit_enabled nftables.service && nft_conf_blocks_all "$NCONF"; then');
  const enable = script.indexOf('elif [ "$pm" = persist ] && ! enable_unit nftables.service; then');
  assert.ok(guard > 0 && guard < enable);
  assert.match(script.slice(guard, enable), /pwarn saved_rules_block_all /);
  assert.ok(read('packages/executor/src/persistence.ts').includes("'saved_rules_block_all'"), 'a known warning code');

  const fn = script.slice(script.indexOf('nft_conf_blocks_all() {'), script.indexOf('nft_unpersist() {'));
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'seg-nftconf-'));
  try {
    const cases = {
      // Debian / Ubuntu stock file: base chains without a policy (accept)
      'debian.conf': ['#!/usr/sbin/nft -f\nflush ruleset\ntable inet filter {\n\tchain input {\n\t\ttype filter hook input priority filter;\n\t}\n\tchain forward {\n\t\ttype filter hook forward priority filter;\n\t}\n}\n', 1],
      'rhel.conf': ['# include "/etc/nftables/main.nft"\n', 1],
      'drop-same-line.conf': ['table inet filter {\n  chain input {\n    type filter hook input priority 0; policy drop;\n    tcp dport 22 accept\n  }\n}\n', 0],
      'drop-next-line.conf': ['table inet f {\n  chain forward {\n    type filter hook forward priority 0;\n    policy drop;\n  }\n}\n', 0],
      'drop-tabs.conf': ['table ip f {\n\tchain in { type filter hook\tinput priority 0; policy\tdrop; }\n}\n', 0],
      'commented.conf': ['# type filter hook input priority 0; policy drop;\ntable inet f {\n  chain input { type filter hook input priority 0; policy accept; }\n}\n', 1],
      'output-only.conf': ['table inet f {\n  chain out { type filter hook output priority 0; policy drop; }\n  chain input { type filter hook input priority 0; }\n}\n', 1]
    };
    for (const [name, [text]] of Object.entries(cases)) fs.writeFileSync(path.join(dir, name), text);
    for (const sh of shells) {
      for (const [name, [, expected]] of Object.entries({ ...cases, 'absent.conf': ['', 1] })) {
        const r = spawnSync(sh, ['-c', `${fn}\nnft_conf_blocks_all "$1"`, 'sh', path.join(dir, name)], { encoding: 'utf8' });
        assert.equal(r.status, expected, `${sh} ${name}: ${r.stderr}`);
        assert.equal(r.stderr, '', `${sh} ${name}: quiet`);
      }
      const file = path.join(dir, 'segmentra-nft.sh');
      fs.writeFileSync(file, script);
      assert.equal(spawnSync(sh, ['-n', file]).status, 0, `${sh} -n`);
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

// --- docs ----------------------------------------------------------------------------------------------------------------
test('docs: rate limits and scp (07-4, 07-5), the nftables guard (07-7), discovery credentials (07-obs-a), disabled hosts (03-3)', () => {
  const guide = read('docs/guide.md');
  assert.match(guide, /\*\*No SSH connection rate limit for Segmentra's address\.\*\*/);
  assert.match(guide, /`scp -O`/);
  assert.match(guide, /host is disabled; temporary rules were not removed/);
  assert.match(read('docs/coexistence-and-persistence.md'), /An unused, restrictive `nftables\.conf`/);
  assert.match(read('docs/playbook-ansible.md'), /`saved_rules_block_all`/);
  assert.match(read('docs/security.md'), /Use a key credential for discovery/);
});
