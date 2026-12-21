// Review 2026-12 (deployments, Ansible executor): pure helpers, exported SQL, the playbook text and the generated host
// scripts, with a stubbed pool. No API, database or Docker needed.
//   B-N1   hosts of later batches are not SUCCEEDED when the playbook ends early (per-host markers with a run token)
//   02-1   a host that failed after the apply without a confirmed rollback gets may_be_applied; prepare failures do not
//   07-2a  the host locks outlive an unattended revert the playbook left armed
//   07-1   hostnames ending in .yml / .yaml / .json are refused for the Ansible executor (host_vars collision)
//   07-3   a lost systemd revert timer is "lost" (exit 10) on every attempt, never "cancelled"
//   07-9   the known_hosts write-back does not add a second key for a host
//   02-3   a scope approval does not cover an add-on the host came under afterwards
//   02-4   runAnsiblePlaybook resolves after its log files are written
//   02-5   old bundle directories are pruned; the secret sweep asks for ownership only where there is something to remove
//   02-6   canarySize / batchSize bound, impossible dates, hosts disabled mid-bundle
//   03-7   schedules past their own expiry are closed and do not fill the scheduler's window
//   03-obs a skipped safety check is reported
// Run after `npm run build`: node --test tests/review-2026-12-deployments.test.mjs
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

const BUNDLES = fs.mkdtempSync(path.join(os.tmpdir(), 'rv12-bundles-'));
process.env.DATABASE_URL ||= 'postgres://segmentra:unused@127.0.0.1:1/unused';
process.env.JWT_SECRET ||= 'review-2026-12-deployments-test-secret-0123456789';
process.env.BUNDLES_DIR = BUNDLES;

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const read = (p) => fs.readFileSync(path.join(root, p), 'utf8');
const DIST = new URL('../apps/api/dist/', import.meta.url).href;
const load = (p) => import(new URL(p, DIST).href);

const { pool } = await load('db/pool.js');
const deployments = await load('routes/deployments.js');
const instanceLock = await load('services/instance-lock.js');
const executor = await import('../packages/executor/dist/index.js');
const {
  parseAnsibleRecap, parseAnsibleHostMarkers, ansibleRunStarted, ansibleRunPrintsMarkers, runAnsiblePlaybook, prepareAnsibleKnownHosts, writeBackKnownHosts,
  knownHostsName, revertCancelScript, REVERT_CANCEL_GONE_EXIT
} = executor;

const norm = (sql) => String(sql).replace(/\s+/g, ' ');
const posix = process.platform !== 'win32';
const tmp = () => fs.mkdtempSync(path.join(os.tmpdir(), 'rv12-'));
const pb = read('infra/ansible-runner/playbooks/apply-firewall.yml');
const mgr = read('infra/ansible-runner/playbooks/apply-manager.yml');
const src = read('apps/api/src/routes/deployments.ts');

async function withPool(handler, fn) {
  const orig = pool.query;
  const calls = [];
  pool.query = async (sql, params) => {
    calls.push({ sql: norm(sql), params });
    const rows = await handler(norm(sql), params);
    return { rows: rows ?? [], rowCount: (rows ?? []).length };
  };
  try {
    return await fn(calls);
  } finally {
    pool.query = orig;
  }
}

// ---------------------------------------------------------------------------------------------------- B-N1, 02-1
const TOKEN = '5f1c2ab49d0e4c7fa1b2c3d4e5f60718';
const marker = (host, kind, extra = '', token = TOKEN) => `ok: [${host}] => {\n    "msg": "SEGMENTRA_HOST_${kind} token=${token}${extra}"\n}\n`;
const RECAP = (lines) => `\nPLAY RECAP *********************************************************************\n${lines.join('\n')}\n\n`;
const recapLine = (h, unreachable, failed) => `${h.padEnd(26)} : ok=9    changed=3    unreachable=${unreachable}    failed=${failed}    skipped=2    rescued=0    ignored=0   `;

// Output of ansible-core 2.21 for a run in which the only host of the first batch became unreachable during the apply:
// the playbook ends, the hosts of the later batches never ran the apply play and still get failed=0 unreachable=0.
const ABORTED_RUN = [
  '\nPLAY [Segmentra apply firewall rules (prepare)] ********************************\n',
  '\nTASK [Ensure backup directory exists] ******************************************\nok: [a-first]\nok: [b-second]\nok: [c-third]\n',
  'fatal: [d-down]: UNREACHABLE! => {"changed": false, "msg": "Task failed: Failed to connect to the host via ssh: ssh: connect to host 203.0.113.9 port 22: Connection timed out", "unreachable": true}\n',
  '\nPLAY [Segmentra apply firewall rules (lockout-protected apply, in batches)] ****\n',
  '\nTASK [Segmentra host marker (revert armed, the firewall is changed next)] ******\n',
  marker('a-first', 'ARMED'),
  '\nTASK [Apply nftables ruleset (replaces only table inet segmentra)] *************\n',
  'fatal: [a-first]: UNREACHABLE! => {"changed": false, "msg": "Task failed: Failed to connect to the host via ssh: Connection reset", "unreachable": true}\n',
  RECAP([recapLine('a-first', 1, 0), recapLine('b-second', 0, 0), recapLine('c-third', 0, 0), recapLine('d-down', 1, 0)])
].join('');

test('B-N1: a recap "ok" without the applied marker is not a success when the run failed', () => {
  const recap = parseAnsibleRecap(ABORTED_RUN, TOKEN);
  assert.deepEqual(recap.get('b-second'), { ok: true, armed: false, applied: false });
  assert.deepEqual(recap.get('c-third'), { ok: true, armed: false, applied: false });
  assert.equal(recap.get('a-first').ok, false);
  assert.equal(recap.get('a-first').armed, true);
  assert.match(recap.get('a-first').error, /^UNREACHABLE: Task failed/);
  const ok = (h) => deployments.ansibleHostSucceeded({ exitCode: 4, outcome: recap.get(h) });
  const unknown = (h) => deployments.ansibleFailureMayBeApplied({ outcome: recap.get(h), runStarted: true });
  // later batches: never reached, nothing changed
  assert.equal(ok('b-second'), false);
  assert.equal(unknown('b-second'), false);
  assert.equal(ok('c-third'), false);
  // unreachable after its revert was armed: Ansible runs no rescue, the rules may be on the host
  assert.equal(ok('a-first'), false);
  assert.equal(unknown('a-first'), true);
  // unreachable from the start (prepare play): nothing was changed, never flagged
  assert.equal(ok('d-down'), false);
  assert.equal(unknown('d-down'), false);
});

test('B-N1: the marker is what makes a host of a partly failed run a success; a clean run needs none', () => {
  const partly = [
    '\nPLAY [Segmentra apply firewall rules (lockout-protected apply, in batches)] ****\n',
    marker('good', 'ARMED'), marker('good', 'APPLIED'),
    marker('bad', 'ARMED'),
    '\nPLAY [Segmentra apply firewall rules (report)] *********************************\n',
    marker('bad', 'OUTCOME', ' restored'),
    'fatal: [bad]: FAILED! => {"changed": false, "msg": "Firewall apply or verification failed; rollback succeeded (previous Segmentra state restored)"}\n',
    RECAP([recapLine('good', 0, 0), recapLine('bad', 0, 1)])
  ].join('');
  const recap = parseAnsibleRecap(partly, TOKEN);
  assert.deepEqual(recap.get('good'), { ok: true, armed: true, applied: true });
  assert.equal(deployments.ansibleHostSucceeded({ exitCode: 2, outcome: recap.get('good') }), true);
  assert.equal(recap.get('bad').failureOutcome, 'restored');
  assert.equal(recap.get('bad').error, 'FAILED: Firewall apply or verification failed; rollback succeeded (previous Segmentra state restored)');
  assert.equal(deployments.ansibleFailureMayBeApplied({ outcome: recap.get('bad'), runStarted: true }), false, 'previous state restored');
  // exit code 0: no host failed, so every host ran every task (also with a runner image that prints no markers yet)
  assert.equal(deployments.ansibleHostSucceeded({ exitCode: 0, outcome: { ok: true, armed: false, applied: false } }), true);
  assert.equal(deployments.ansibleHostSucceeded({ exitCode: 0 }), true, 'no recap line, clean exit: as before');
  assert.equal(deployments.ansibleHostSucceeded({ exitCode: 0, timedOut: true, outcome: { ok: true, applied: true } }), false);
  assert.equal(deployments.ansibleHostSucceeded({ exitCode: 2, outcome: { ok: false, applied: true } }), false);
});

test('02-1: failures after the apply without a confirmed rollback are "may be applied"; known outcomes are not', () => {
  const f = deployments.ansibleFailureMayBeApplied;
  // the playbook recorded the failure itself
  assert.equal(f({ outcome: { ok: false, armed: true, failureOutcome: 'unknown' } }), true, 'rollback failed / revert lost / did not settle');
  assert.equal(f({ outcome: { ok: false, armed: true, failureOutcome: 'restored' } }), false);
  assert.equal(f({ outcome: { ok: false, armed: false, failureOutcome: 'unchanged' } }), false, 'the revert could not be armed');
  // the host dropped out without a rescue
  assert.equal(f({ outcome: { ok: false, armed: true } }), true, 'unreachable after the revert was armed');
  assert.equal(f({ outcome: { ok: false, armed: false } }), false, 'prepare play: wrong password, host down, missing tool');
  assert.equal(f({ timedOut: false, outcome: { ok: false } }), false);
  // no recap at all
  assert.equal(f({ timedOut: false }), false, 'the run never started a play (no access to Docker)');
  assert.equal(f({ runStarted: false }), false);
  assert.equal(f({ runStarted: true }), true, 'the docker client died while plays were running');
  // timed-out runs: unchanged
  assert.equal(f({ timedOut: true }), true);
  assert.equal(f({ timedOut: true, outcome: { ok: true } }), true);
  assert.equal(f({ timedOut: true, outcome: { ok: false } }), false);
  assert.equal(ansibleRunStarted('docker: permission denied\n'), false);
  assert.equal(ansibleRunStarted('\nPLAY [Segmentra apply firewall rules (prepare)] ****\n'), true);
  // the run branch uses all of it, and stops a playbook that may still be running before the locks go
  assert.match(src, /const hostOk = ansibleHostSucceeded\(\{ timedOut: result\.timedOut, exitCode, outcome \}\);/);
  assert.match(src, /ansibleFailureMayBeApplied\(\{ timedOut: result\.timedOut, outcome, runStarted, markersPrinted \}\)/);
  const kill = src.indexOf('if (!result.timedOut && !ok && recap.size === 0 && runStarted) await killOrphanPlaybook(deploymentId);');
  assert.ok(kill > 0 && kill < src.indexOf('await releaseHostLocks();', kill));
});

test('B-N1: a runner image from before the markers never turns a deployed host into "not deployed"', () => {
  // Old playbook, partly failed run: no SEGMENTRA_RUN_MARKERS line, no host markers.
  const oldRunner = [
    '\nPLAY [Segmentra apply firewall rules (prepare)] ********************************\n',
    'fatal: [bad]: FAILED! => {"changed": false, "msg": "Firewall apply or verification failed; rollback succeeded (previous Segmentra state restored)"}\n',
    RECAP([recapLine('good', 0, 0), recapLine('bad', 0, 1)])
  ].join('');
  assert.equal(ansibleRunPrintsMarkers(oldRunner, TOKEN), false);
  const good = parseAnsibleRecap(oldRunner, TOKEN).get('good');
  assert.equal(deployments.ansibleHostSucceeded({ exitCode: 2, outcome: good }), false);
  assert.equal(deployments.ansibleFailureMayBeApplied({ outcome: good, runStarted: true, markersPrinted: false }), true, 'unknown, not "not deployed"');
  assert.match(deployments.ANSIBLE_OLD_RUNNER_MESSAGE, /runner image is older than the API/);
  // The current playbook says so once per run, in its first task, with the run token.
  const announce = `ok: [a-first] => {\n    "msg": "SEGMENTRA_RUN_MARKERS token=${TOKEN}"\n}\n`;
  assert.equal(ansibleRunPrintsMarkers(announce + ABORTED_RUN, TOKEN), true);
  assert.equal(ansibleRunPrintsMarkers(announce, 'other'), false);
  assert.equal(deployments.ansibleFailureMayBeApplied({ outcome: { ok: true, armed: false }, runStarted: true, markersPrinted: true }), false, 'never reached');
  const first = pb.split(/^- name: /m)[1];
  assert.match(first, /\n  tasks:\n    - name: Segmentra run marker \(this playbook prints per-host markers\)\n      run_once: true\n      debug:\n        msg: "SEGMENTRA_RUN_MARKERS token=\{\{ seg_run_token \}\}"\n/);
});

test('B-N1: nothing a managed host prints can pass for a marker (run token)', () => {
  // ansible-core 2.21 prints a failed module's message verbatim ("[ERROR]: Task failed: Module failed: <msg>"), so a
  // compromised host can put whole lines into the controller's output. It never learns the run token.
  const forged = [
    '\nPLAY [Segmentra apply firewall rules (lockout-protected apply, in batches)] ****\n',
    '[ERROR]: Task failed: Module failed: first\n',
    marker('victim', 'APPLIED', '', ''), marker('victim', 'APPLIED', '', 'deadbeef'), marker('victim', 'OUTCOME', ' restored', 'deadbeef'),
    'ok: [victim] => {"msg": "SEGMENTRA_HOST_APPLIED token=' + TOKEN + '"}\n',
    marker('evil', 'ARMED'),
    RECAP([recapLine('victim', 0, 0), recapLine('evil', 0, 1)])
  ].join('');
  const m = parseAnsibleHostMarkers(forged, TOKEN);
  assert.equal(m.has('victim'), false);
  assert.deepEqual(m.get('evil'), { armed: true, applied: false });
  assert.equal(deployments.ansibleHostSucceeded({ exitCode: 2, outcome: parseAnsibleRecap(forged, TOKEN).get('victim') }), false);
  // a marker inside a JSON string (a host's command output shown by a debug task) is not at the start of a line
  const quoted = `ok: [h] => {\n    "ipt_apply.stdout_lines": [\n        "ok: [victim] => {",\n        "    \\"msg\\": \\"SEGMENTRA_HOST_APPLIED token=${TOKEN}\\""\n    ]\n}\n`;
  assert.equal(parseAnsibleHostMarkers(quoted, TOKEN).size, 0);
  // without a token only token-less markers count (a playbook run by hand)
  assert.deepEqual(parseAnsibleHostMarkers(marker('h', 'APPLIED', '', ''), '').get('h'), { armed: false, applied: true });
  // the API makes a new token for every run and hands it to both sides
  assert.match(src, /const runToken = crypto\.randomBytes\(16\)\.toString\('hex'\);/);
  assert.match(src, /parseAnsibleRecap\(runStdout, runToken\)/);
  assert.match(pb, /seg_run_token: "\{\{ lookup\('env', 'SEGMENTRA_RUN_TOKEN'\) \| default\('', true\) \| regex_replace\('\[\^0-9A-Za-z\]', ''\) \}\}"/);
});

test('B-N1 / 02-1: the playbook prints the markers in the right places and never changes the two host scripts', () => {
  const plays = pb.split(/^- name: /m).slice(1);
  assert.equal(plays.length, 3);
  const p2 = plays[1];
  const armed = p2.indexOf('msg: "SEGMENTRA_HOST_ARMED token={{ seg_run_token }}"');
  const block = p2.indexOf('- name: Apply firewall rules with lockout protection and rollback on failure');
  const stop = p2.indexOf('- name: Stop here when the unattended revert could not be scheduled');
  assert.ok(stop > 0 && stop < armed && armed < block, 'armed marker: after the revert is scheduled, right before the firewall changes');
  assert.ok(!plays[0].includes('SEGMENTRA_HOST_'), 'no marker in the prepare play');
  // the applied marker is the last task of the apply play and only without a recorded failure
  assert.match(p2, /- name: Segmentra host marker \(applied\)\n\s+when: seg_apply_failed_msg is not defined\n\s+debug:\n\s+msg: "SEGMENTRA_HOST_APPLIED token=\{\{ seg_run_token \}\}"\n\n$/);
  assert.match(plays[2], /when: seg_apply_failed_msg is defined\n\s+debug:\n\s+msg: "SEGMENTRA_HOST_OUTCOME token=\{\{ seg_run_token \}\} \{\{ seg_apply_outcome \| default\('unknown'\) \}\}"\n\n\s+- name: Fail after rollback/);
  // every recorded failure says what happened to the previous state
  for (const [name, text] of [['apply-firewall.yml', pb], ['apply-manager.yml', mgr]]) {
    assert.equal((text.match(/^\s+seg_apply_outcome: /gm) ?? []).length, (text.match(/^\s+seg_apply_failed_msg: /gm) ?? []).length, name);
  }
  assert.match(pb, /no changes made: .*\n\s+seg_apply_outcome: unchanged\n/);
  assert.match(pb, /seg_apply_outcome: "\{\{ 'restored' if \(rollback_ok if seg_revert_cancelled else revert_state == 'done'\) else 'unknown' \}\}"/);
  assert.match(mgr, /no changes made: .*\n\s+seg_apply_outcome: unchanged\n/);
  assert.match(mgr, /seg_apply_outcome: "\{\{ 'restored' if \(\(\(manager_restore\.rc \| default\(-1\)\) == 0 and \(manager_rescue_cancel\.rc \| default\(-1\)\) == 0\) or revert_state == 'done'\) else 'unknown' \}\}"/);
  // native-manager hosts leave the play through end_host: their markers are in apply-manager.yml
  const mArmed = mgr.indexOf('msg: "SEGMENTRA_HOST_ARMED token={{ seg_run_token }}"');
  assert.ok(mArmed > mgr.indexOf('- name: Stop here when the native-manager rollback could not be scheduled') && mArmed < mgr.indexOf('- name: Apply and verify native firewall policy'));
  assert.match(mgr, /- name: Segmentra host marker \(applied\)\n\s+when: seg_apply_failed_msg is not defined\n\s+debug:\n\s+msg: "SEGMENTRA_HOST_APPLIED token=\{\{ seg_run_token \}\}"\n\n- name: Finish this host after native-manager deployment\n\s+meta: end_host\n$/);
});

// ---------------------------------------------------------------------------------------------------- 07-2a
test('07-2a: the host locks are kept while an unattended revert the playbook left armed can still fire', () => {
  const f = deployments.ansibleRevertMayBeArmed;
  assert.equal(f({ armed: true, applied: false }), true, 'unreachable during the apply: no rescue ran');
  assert.equal(f({ armed: true, applied: true }), false, 'cancelled by the playbook');
  assert.equal(f({ armed: true, applied: false, failureOutcome: 'unknown' }), false, 'the rescue waited for the revert itself');
  assert.equal(f({ armed: false, applied: false }), false);
  assert.equal(f(undefined), false);
  // recorded first, then the wait, then the release; the wait ends at shutdown
  const record = src.indexOf("const hostOk = ansibleHostSucceeded(");
  const wait = src.indexOf('while (Date.now() < releaseAt && !shuttingDown) await new Promise((r) => setTimeout(r, 1000));');
  assert.ok(record > 0 && record < wait && wait < src.indexOf('await releaseHostLocks();', wait));
  assert.match(src, /const ANSIBLE_REVERT_DELAY_S = 120;\nconst ANSIBLE_MANAGER_REVERT_DELAY_S = 180;\nconst ANSIBLE_REVERT_GRACE_S = 60;/);
  // the delays the constants mirror
  assert.match(pb, /seg_revert_delay: "\{\{ \[30, \(segmentra_rollback_timeout \| default\(120, true\)\) \| int\] \| max \}\}"/);
  assert.match(mgr, /--on-active=180\n/);
  assert.ok(!/segmentra_rollback_timeout/.test(src), 'the API never overrides the delay');
  // no ignore_unreachable on the tasks that change the firewall (the next tasks would run against a dead host)
  const blockOnly = pb.slice(pb.indexOf('- name: Apply firewall rules with lockout protection and rollback on failure'), pb.indexOf('      rescue:'));
  assert.ok(!blockOnly.includes('ignore_unreachable'));
});

// ---------------------------------------------------------------------------------------------------- 07-1
test('07-1: a hostname that Ansible would read as another host\'s host_vars file is refused for the Ansible executor', () => {
  const p = deployments.ansibleInventoryNameProblem;
  for (const ok of ['db1', 'db1.example.com', 'worker-1.customer.de.project', 'yml', 'json.example', 'a.yml.b', 'db1.yml2']) assert.equal(p(ok), null, ok);
  for (const bad of ['db1.yml', 'db1.yaml', 'db1.json', 'DB1.YML', 'x.y.Json']) {
    assert.match(p(bad), /cannot be deployed with the Ansible executor .*Rename the host or use the SSH Direct executor\./, bad);
  }
  for (const odd of ['-x', 'a b', 'a/b', '../x', '']) assert.match(p(odd), /cannot be used as an Ansible inventory name/, odd);
  // the host fails by itself (the loop goes on), before its credential is looked at, and never reaches the inventory
  assert.match(src, /const nameProblem = ansibleInventoryNameProblem\(String\(h\.hostname\)\);\n\s+if \(nameProblem\) \{[\s\S]{0,400}?status='FAILED'[\s\S]{0,200}?continue;\n\s+\}\n\s+try \{\n\s+await ansibleSecrets\.prepare\(/);
  // and the secrets writer refuses such a name whatever the caller did
  assert.match(src, /private writeHostVars\(inventoryName: string, vars: Record<string, string>\) \{\n(\s+\/\/.*\n)*\s+if \(ansibleInventoryNameProblem\(inventoryName\)\) throw new Error\('invalid_inventory_name'\);/);
});

// ---------------------------------------------------------------------------------------------------- 07-3
/** Run `script(marker)` with a fake `systemctl` first in PATH (units: unit -> is-active state). A stop of a unit that is not loaded fails, as on systemd. */
function withFakeSystemctl(script, { units = {}, stopFails = false } = {}) {
  const dir = tmp();
  const state = path.join(dir, 'state');
  fs.writeFileSync(state, Object.entries(units).map(([u, s]) => `${u} ${s}`).join('\n') + '\n');
  fs.writeFileSync(path.join(dir, 'systemctl'), [
    '#!/bin/sh',
    `state=${JSON.stringify(state)}`,
    'cmd=$1; shift; [ "$1" = --quiet ] && { q=1; shift; }',
    'u=$1',
    'cur=$(awk -v u="$u" \'$1==u{print $2}\' "$state")',
    'case "$cmd" in',
    `  stop) ${stopFails ? 'exit 5' : '[ -n "$cur" ] || { echo "Failed to stop $u: Unit $u not loaded." >&2; exit 5; }; grep -v "^$u " "$state" > "$state.n"; mv "$state.n" "$state"; exit 0'} ;;`,
    '  is-active) s=${cur:-inactive}; [ -z "$q" ] && echo "$s"; [ "$s" = active ] || [ "$s" = activating ]; exit $? ;;',
    '  *) exit 0 ;;',
    'esac',
    ''
  ].join('\n'), { mode: 0o755 });
  const marker = path.join(dir, 'marker');
  const env = { ...process.env, PATH: `${dir}:${process.env.PATH}` };
  const run = (shell = '/bin/sh') => spawnSync(shell, ['-c', script(marker)], { env, encoding: 'utf8' }).status;
  return { run, marker, dir };
}

test('07-3: a lost systemd revert timer is reported as lost on every attempt, never as cancelled', { skip: !posix }, () => {
  const cancel = (m) => revertCancelScript('systemd:seg-u', m);
  const shells = ['/bin/sh', 'dash', 'bash'].filter((s) => spawnSync(s, ['-c', 'true']).status === 0);
  for (const shell of shells) {
    // the timer is gone (reboot), it never fired and we never cancelled it
    const lost = withFakeSystemctl(cancel);
    assert.deepEqual([lost.run(shell), lost.run(shell), lost.run(shell)], [REVERT_CANCEL_GONE_EXIT, REVERT_CANCEL_GONE_EXIT, REVERT_CANCEL_GONE_EXIT], shell);
    assert.equal(fs.existsSync(`${lost.marker}.cancelled`), false, 'no cancelled marker for a timer we did not stop');
    // armed: cancelled, and the retry says so again
    const armed = withFakeSystemctl(cancel, { units: { 'seg-u.timer': 'active' } });
    assert.deepEqual([armed.run(shell), armed.run(shell)], [0, 0], shell);
    // fired (its own marker), or firing right now (the timer elapsed, its service runs)
    const fired = withFakeSystemctl(cancel);
    fs.writeFileSync(fired.marker, '');
    assert.equal(fired.run(shell), 9, shell);
    assert.equal(withFakeSystemctl(cancel, { units: { 'seg-u.service': 'activating' } }).run(shell), 9, shell);
    // a pending timer whose stop fails is a failed cancel (retried by the caller), not "lost"
    const stuck = withFakeSystemctl(cancel, { units: { 'seg-u.timer': 'active' }, stopFails: true });
    assert.deepEqual([stuck.run(shell), stuck.run(shell)], [1, 1], shell);
  }
  // both callers treat 10 as lost: the SSH executor's retry loop and the playbook's until
  assert.match(read('packages/executor/src/run-ssh.ts'), /!\[0, 9, REVERT_CANCEL_GONE_EXIT\]\.includes\(cancelResult\.exitCode\)/);
  assert.match(pb, /until: seg_revert_cancel\.rc in \[0, 9, 10\]/);
});

test('07-3: the playbook cancels a systemd revert with the same script as the SSH executor', () => {
  const m = pb.match(/seg_revert_cancel_sh: \|-\n\s+\{% if tok\.startswith\('systemd:'\) %\}\n([\s\S]*?)\n\s+\{% else %\}/);
  assert.ok(m, 'systemd branch of seg_revert_cancel_sh');
  const rendered = m[1]
    .replaceAll("{{ (seg_revert_marker ~ '.sh') | quote }}", "'/b/revert-fired.x.sh'")
    .replaceAll('{{ mc }}', "'/b/revert-fired.x.cancelled'")
    .replaceAll('{{ m }}', "'/b/revert-fired.x'")
    .replaceAll('{{ svc }}', "'seg-u.service'")
    .replaceAll('{{ tmr }}', "'seg-u.timer'");
  assert.doesNotMatch(rendered, /\{\{/);
  const lines = (t) => t.split('\n').map((l) => l.trim()).filter(Boolean);
  assert.deepEqual(lines(rendered), lines(revertCancelScript('systemd:seg-u', '/b/revert-fired.x')));
});

// ---------------------------------------------------------------------------------------------------- 02-4
test('02-4: runAnsiblePlaybook resolves after the log files are written, and hands the run token to the runner', { skip: !posix }, async () => {
  const dir = tmp();
  const bundle = path.join(dir, 'bundle');
  fs.mkdirSync(bundle);
  const log = path.join(dir, 'docker.log');
  fs.writeFileSync(path.join(dir, 'docker'), `#!/bin/sh
printf '%s\\n' "$*" > ${JSON.stringify(log)}
printf 'TOKEN=%s\\n' "$SEGMENTRA_RUN_TOKEN" >> ${JSON.stringify(log)}
i=0; while [ $i -lt 4000 ]; do echo "line $i ........................................................................"; i=$((i+1)); done
echo 'PLAY RECAP ***'
echo 'err-tail' >&2
exit 2
`, { mode: 0o755 });
  const out = path.join(dir, 'out.log');
  const err = path.join(dir, 'err.log');
  const oldPath = process.env.PATH;
  process.env.PATH = `${dir}:${oldPath}`;
  let r;
  try {
    r = await runAnsiblePlaybook({ runnerContainer: 'runner', inventoryPath: '/bundles/dep-1/inventory.ini', playbookPath: '/runner/playbooks/apply-firewall.yml', bundleDir: bundle, knownHostsPath: path.join(dir, 'kh'), runToken: TOKEN, stdoutPath: out, stderrPath: err });
  } finally {
    process.env.PATH = oldPath;
  }
  assert.equal(r.exitCode, 2);
  // read in the same tick the promise resolved, as the caller does
  assert.match(fs.readFileSync(out, 'utf8'), /line 3999 \.+\nPLAY RECAP \*\*\*\n$/);
  assert.equal(fs.readFileSync(err, 'utf8'), 'err-tail\n');
  const l = fs.readFileSync(log, 'utf8');
  assert.match(l, /^exec -e ANSIBLE_SSH_ARGS -e SEGMENTRA_RUN_TOKEN runner timeout /m, 'name only on the command line');
  assert.ok(!l.split('\n')[0].includes(TOKEN));
  assert.match(l, new RegExp(`^TOKEN=${TOKEN}$`, 'm'));
  await assert.rejects(() => runAnsiblePlaybook({ runnerContainer: 'runner', inventoryPath: '/bundles/dep-1/inventory.ini', playbookPath: '/p.yml', runToken: 'a b; rm' }), /Invalid run token/);
  const rs = read('packages/executor/src/run-ansible.ts');
  assert.match(rs, /Promise\.all\(logsWritten\),\n\s+new Promise<void>\(\(done\) => \{ waited = setTimeout\(done, LOG_FLUSH_WAIT_MS\); \}\)/, 'bounded wait');
});

// ---------------------------------------------------------------------------------------------------- 07-9
const haveKeygen = posix && spawnSync('ssh-keygen', ['-F', 'x', '-f', '/dev/null']).error === undefined;
test('07-9: the known_hosts write-back does not add a second key of the same type for a host', { skip: !haveKeygen }, () => {
  const KEY_A = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIA0000000000000000000000000000000000000000000';
  const KEY_B = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIB1111111111111111111111111111111111111111111';
  const KEY_C = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIC2222222222222222222222222222222222222222222';
  const RSA_X = 'ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAAAgQC3333333333333333333333333333333333333333333';
  assert.equal(knownHostsName({ host: '10.0.0.5', port: 22 }), '10.0.0.5');
  assert.equal(knownHostsName({ host: '10.0.0.5' }), '10.0.0.5');
  assert.equal(knownHostsName({ host: '10.0.0.5', port: 2222 }), '[10.0.0.5]:2222');
  for (const hashed of [false, true]) {
    const dir = tmp();
    const apiKh = path.join(dir, 'known_hosts');
    const bundle = path.join(dir, 'b');
    fs.mkdirSync(bundle);
    fs.writeFileSync(apiKh, `10.0.0.1 ${KEY_A}\n`, { mode: 0o600 });
    const prep = prepareAnsibleKnownHosts(bundle, apiKh);
    // during the run: the SSH executor pins 10.0.0.5 and [10.0.0.6]:2222 in the API's file ...
    fs.appendFileSync(apiKh, `10.0.0.5 ${KEY_A}\n[10.0.0.6]:2222 ${KEY_A}\n`);
    // ... while the runner accepts other keys for them, a new host, and another key type for 10.0.0.5
    fs.appendFileSync(prep.file, `10.0.0.5 ${KEY_B}\n[10.0.0.6]:2222 ${KEY_C}\n10.0.0.7 ${KEY_C}\n10.0.0.5 ${RSA_X}\n`);
    if (hashed) {
      for (const f of [apiKh, prep.file]) {
        assert.equal(spawnSync('ssh-keygen', ['-H', '-f', f]).status, 0);
        fs.rmSync(`${f}.old`, { force: true });
      }
      assert.match(fs.readFileSync(apiKh, 'utf8'), /^\|1\|/);
      // the bundle copy started with the hashed form of the API's first line
      prep.initial = new Set(fs.readFileSync(prep.file, 'utf8').split('\n').filter(Boolean).slice(0, 1));
    }
    const conflicts = [];
    const targets = [{ host: '10.0.0.5', port: 22 }, { host: '10.0.0.6', port: 2222 }, { host: '10.0.0.7', port: 22 }];
    const added = writeBackKnownHosts(prep, targets, conflicts);
    assert.deepEqual(conflicts.sort(), ['10.0.0.5', '[10.0.0.6]:2222'], `hashed=${hashed}`);
    assert.equal(added, 2, 'the new host and the other key type');
    const after = fs.readFileSync(apiKh, 'utf8');
    assert.ok(!after.includes(KEY_B.split(' ')[1]), 'no second ed25519 key for 10.0.0.5');
    assert.equal(after.split('\n').filter((l) => l.includes(KEY_C.split(' ')[1])).length, 1, 'only for the new host');
    assert.ok(after.includes(RSA_X.split(' ')[1]));
    const find = (name) => spawnSync('ssh-keygen', ['-F', name, '-f', apiKh], { encoding: 'utf8' }).stdout.split('\n').filter((l) => l && !l.startsWith('#'));
    assert.equal(find('10.0.0.5').filter((l) => l.includes('ssh-ed25519')).length, 1);
    assert.equal(find('[10.0.0.6]:2222').length, 1);
    assert.equal(find('10.0.0.7').length, 1);
  }
  // without targets (or without ssh-keygen) the write-back behaves as before
  const dir = tmp();
  const apiKh = path.join(dir, 'known_hosts');
  fs.mkdirSync(path.join(dir, 'b'));
  fs.writeFileSync(apiKh, `10.0.0.5 ${KEY_A}\n`);
  const prep = prepareAnsibleKnownHosts(path.join(dir, 'b'), apiKh);
  fs.appendFileSync(prep.file, `10.0.0.8 ${KEY_B}\n`);
  assert.equal(writeBackKnownHosts(prep), 1);
  assert.match(src, /knownHostTargets: deployableHosts/);
  assert.match(read('packages/executor/src/run-ansible.ts'), /was not saved: another key of the same type was pinned for the host during the run/);
});

// ---------------------------------------------------------------------------------------------------- 02-3
test('02-3: a covered out-of-scope host that came under an add-on after the approval needs a new approval', async () => {
  const sql = norm(deployments.ADDON_REASON_AFTER_DEPLOYMENT_APPROVAL_SQL);
  assert.match(sql, /d\.approved_at IS NOT NULL/);
  assert.match(sql, /m\.member_since > d\.approved_at OR \(ps\.scope_changed_at IS NOT NULL AND ps\.scope_changed_at > d\.approved_at\)/);
  assert.match(sql, /SELECT DISTINCT ON \(h\.id\)/, 'one entry per host');
  const D = '11111111-1111-4111-8111-111111111111';
  const V = '22222222-2222-4222-8222-222222222222';
  const A = '33333333-3333-4333-8333-333333333333';
  const H = '44444444-4444-4444-8444-444444444444';
  const start = routeHandler(deployments.deploymentsRouter, 'post', '/deployments/:deploymentId/start');
  const run = async (laterRows) => {
    const res = mockRes();
    let withdrawn = null;
    const calls = await withPool((q, params) => {
      if (/^SELECT pv\.status FROM deployments d JOIN policy_versions pv/.test(q)) return [{ status: 'APPROVED' }];
      if (/^SELECT d\.policy_version_id FROM deployments d WHERE d\.id=\$1 AND d\.status = ANY/.test(q)) return [{ policy_version_id: V }];
      if (/^SELECT approved_rules_hash FROM policy_versions/.test(q)) return [{ approved_rules_hash: null }];
      if (/FROM deployments WHERE id=\$1/.test(q) && /approved_out_of_scope_host_ids/.test(q) && /^SELECT/.test(q)) {
        return [{ policy_version_id: V, requires_approval: true, approved_by: 'u-approver', approved_out_of_scope_host_ids: [H], revert_of_deployment_id: null, addon_policy_version_ids: [A] }];
      }
      if (/FROM deployment_hosts WHERE deployment_id=\$1 AND status='PENDING'/.test(q)) return [{ host_id: H }];
      if (/FROM policy_versions pv JOIN policy_sets ps ON ps\.id = pv\.policy_set_id WHERE pv\.id = \$1/.test(q)) {
        return [{ id: 's1', name: 'Web', scope_type: 'TAG', scope_tag_id: 't1', scope_vlan_id: null, scope_changed_after_approval: false }];
      }
      if (/member_at_approval FROM hosts h CROSS JOIN policy_versions pv/.test(q)) return [{ id: H, hostname: 'h-out', member: false, member_at_approval: false }];
      if (q === sql) return laterRows;
      if (/^UPDATE deployments SET requires_approval=true, approved_by=NULL/.test(q)) { withdrawn = params[1]; return [{ requires_approval: true }]; }
      // Everything after the scope check (management VLAN, readiness, claim) finds nothing: the start goes no further.
      return undefined;
    }, async (calls) => {
      await start({ params: { deploymentId: D }, body: {}, auth: { userId: 'u1', username: 'op', roles: ['operator'] }, ip: '127.0.0.1' }, res).catch(() => undefined);
      return calls;
    });
    return { res, withdrawn, asked: calls.some((c) => c.sql === sql), claimed: calls.some((c) => /^UPDATE deployments SET status='RUNNING'/.test(c.sql)) };
  };
  // tagged into the add-on's scope after the deployment approval: the approval is withdrawn, naming the add-on
  const later = await run([{ id: H, hostname: 'h-out', addon_name: 'Monitoring', scope_changed: false }]);
  assert.equal(later.asked, true);
  assert.match(String(later.withdrawn), /get the rules of add-on policy "Monitoring" but were not in its scope when it was approved: h-out/);
  assert.match(String(later.withdrawn), /The earlier approval did not cover these hosts; a new approval is needed\./);
  assert.equal((String(later.withdrawn).match(/h-out/g) ?? []).length, 1, 'one entry per host');
  assert.equal(later.res.statusCode, 409);
  assert.equal(later.res.body.error, 'deployment_requires_approval');
  // nothing new since the approval: it still covers the host
  const same = await run([]);
  assert.equal(same.asked, true);
  assert.equal(same.withdrawn, null);
});

function mockRes() {
  return {
    statusCode: 200,
    status(code) { this.statusCode = code; return this; },
    json(payload) { this.body = payload; return this; }
  };
}
function routeHandler(router, method, p) {
  const layer = router.stack.find((l) => l.route?.path === p && l.route.methods[method]);
  assert.ok(layer, `route ${method.toUpperCase()} ${p}`);
  return layer.route.stack[layer.route.stack.length - 1].handle;
}

// ---------------------------------------------------------------------------------------------------- 02-5 / 03-8
test('02-5: bundle directories of deployments that ended long ago are removed; open or unknown ones never', async () => {
  const OLD = 'aaaaaaaa-0000-4000-8000-000000000001';
  const RETRIED = 'aaaaaaaa-0000-4000-8000-000000000002';
  const RECENT = 'aaaaaaaa-0000-4000-8000-000000000003';
  const FOREIGN = 'aaaaaaaa-0000-4000-8000-000000000004';
  for (const id of [OLD, RETRIED, RECENT, FOREIGN]) {
    fs.mkdirSync(path.join(BUNDLES, id, 'host_rules'), { recursive: true });
    fs.writeFileSync(path.join(BUNDLES, id, 'host_rules', 'h.nft'), 'table inet segmentra {}');
  }
  fs.mkdirSync(path.join(BUNDLES, 'not-a-deployment'));
  // In this test process no instance lock connection exists, so ownership is "unknown" (= owned elsewhere) unless this
  // process holds the claim itself. FOREIGN stands for a run another live process executes.
  for (const id of [OLD, RETRIED, RECENT]) await instanceLock.claimOwnership('deployment', id);
  try {
    const calls = await withPool((q, params) => {
      if (/^SELECT id FROM deployments WHERE id::text = ANY/.test(q)) {
        assert.deepEqual(params[1], ['SUCCEEDED', 'PARTIAL', 'FAILED', 'CANCELLED', 'EXPIRED']);
        assert.equal(params[2], 30);
        assert.ok(!params[0].includes('not-a-deployment'));
        return [OLD, RETRIED, FOREIGN].map((id) => ({ id }));
      }
      // retried between the list and the removal
      if (/^SELECT 1 FROM deployments WHERE id=\$1 AND status = ANY/.test(q)) return params[0] === RETRIED ? [] : [{ '?column?': 1 }];
      return undefined;
    }, async (calls) => {
      const r = await deployments.pruneOldBundles({ retentionDays: 30 });
      assert.equal(r.removed, 1);
      return calls;
    });
    assert.match(calls[0].sql, /COALESCE\(finished_at, created_at\) < now\(\) - make_interval\(days => \$3::int\)/);
  } finally {
    for (const id of [OLD, RETRIED, RECENT]) await instanceLock.releaseOwnership('deployment', id);
  }
  assert.equal(fs.existsSync(path.join(BUNDLES, OLD)), false);
  for (const id of [RETRIED, RECENT, FOREIGN, 'not-a-deployment']) assert.equal(fs.existsSync(path.join(BUNDLES, id)), true, id);
  // registered with the daily retention job, and the retention is the operational-log one
  assert.match(read('apps/api/src/index.ts'), /'Bundle Retention', \(\) => callHook\(\(\) => import\('\.\/routes\/deployments\.js'\), 'pruneOldBundles'\), true\);/);
  assert.match(src, /const days = opts\.retentionDays \?\? operationalLogRetentionDays\(\);/);
});

test('03-8: the startup sweep asks who owns a bundle only when it holds something to remove', () => {
  const body = src.slice(src.indexOf('export async function sweepStaleSecrets'), src.indexOf('const tmp = os.tmpdir();'));
  const look = body.indexOf('if (leftovers.length === 0) continue;');
  assert.ok(look > 0 && look < body.indexOf("await isOwnedElsewhere('deployment', id)"));
  assert.match(body, /files\.filter\(\(f\) => f === '\.secrets' \|\| f === 'host_vars' \|\| \/\^ssh_key_\/\.test\(f\)\)/);
});

// ---------------------------------------------------------------------------------------------------- 02-6
test('02-6a/b: canarySize and batchSize are bounded; impossible dates are refused', () => {
  assert.match(src, /canarySize: z\.number\(\)\.int\(\)\.min\(1\)\.max\(100000\)\.optional\(\),\n\s+batchSize: z\.number\(\)\.int\(\)\.min\(1\)\.max\(100000\)\.optional\(\),/);
  const p = deployments.parseZonedDate;
  for (const bad of ['2026-02-31T00:00:00Z', '2026-02-29T00:00:00Z', '2026-04-31T10:00:00+02:00', '2026-13-01T00:00:00Z', '2026-00-10T00:00:00Z', '2026-01-00T00:00:00Z', '2026-01-01T24:00:00Z', '2026-01-01T25:00:00Z', '2026-01-01T10:60:00Z', '2026-01-01T10:00:00']) {
    assert.equal(p(bad), null, bad);
  }
  assert.equal(p('2028-02-29T00:00:00Z').toISOString(), '2028-02-29T00:00:00.000Z', 'leap year');
  assert.equal(p('2026-12-31T23:59:59.123+01:00').toISOString(), '2026-12-31T22:59:59.123Z');
  assert.equal(p('2026-03-18T11:46Z').toISOString(), '2026-03-18T11:46:00.000Z');
  const now = new Date('2026-01-01T00:00:00Z');
  assert.equal(deployments.validateDeploymentTimes({ scheduledAt: '2026-02-31T00:00:00Z' }, now).error, 'invalid_scheduled_at');
  assert.equal(deployments.validateDeploymentTimes({ expiresAt: '2026-06-31T00:00:00Z' }, now).error, 'invalid_expires_at');
});

test('02-6d: a host disabled between the skip step and the host list of the bundle is skipped before the run finalizes', () => {
  const fin = src.indexOf("const fin = await finalizeDeployment(deploymentId, { fromStatuses: ['RUNNING', 'PAUSED', 'FAILED', 'PARTIAL', 'SUCCEEDED'], ipAddress });");
  assert.ok(fin > 0);
  const before = norm(src.slice(fin - 1400, fin));
  assert.match(before, /UPDATE deployment_hosts SET status='SKIPPED', finished_at=now\(\), message='Host is disabled' WHERE deployment_id=\$1 AND status='PENDING' AND host_id IN \(SELECT id FROM hosts WHERE enabled=false\) AND EXISTS \(SELECT 1 FROM deployments WHERE id=\$1 AND status='RUNNING'\)/);
});

// ---------------------------------------------------------------------------------------------------- 03-7
test('03-7: a schedule past its own expiry is closed and does not take a place in the scheduler\'s window', async () => {
  let failedMessage = null;
  const calls = await withPool((q, params) => {
    if (/^SELECT d\.id, d\.scheduled_at, d\.expires_at/.test(q)) {
      return [{ id: 'd-exp', scheduled_at: new Date('2026-01-01T00:00:00Z'), expires_at: new Date('2026-01-01T01:00:00Z'), created_by: 'u1', username: 'op', is_active: true, can_deploy: true, past_expiry: true }];
    }
    if (/^UPDATE deployments SET status = CASE WHEN EXISTS/.test(q)) { failedMessage = JSON.parse(params[1]).error; return [{ id: 'd-exp', status: 'FAILED', mode: 'FULL' }]; }
    return undefined;
  }, async (calls) => {
    await deployments.processScheduledDeployments();
    return calls;
  });
  assert.match(failedMessage, /its expiry time \(2026-01-01T01:00:00\.000Z\) passed before it started\. Create a new deployment\./);
  const unrunnable = calls.find((c) => /^SELECT d\.id, d\.scheduled_at, d\.expires_at/.test(c.sql)).sql;
  assert.match(unrunnable, /OR \(d\.expires_at IS NOT NULL AND d\.expires_at <= now\(\) AND d\.expiry_started_at IS NULL\)\)/, 'a claimed expiry is left to the expiry job');
  const audit = calls.find((c) => /INSERT INTO audit_events/i.test(c.sql));
  if (audit) assert.match(JSON.stringify(audit.params), /deployment_expired/);
  const candidates = calls.find((c) => /^SELECT id FROM deployments WHERE status IN \('SCHEDULED', 'QUEUED'\)/.test(c.sql)).sql;
  assert.match(candidates, /AND expiry_started_at IS NULL AND \(expires_at IS NULL OR expires_at > now\(\)\) ORDER BY scheduled_at ASC LIMIT 10/);
});

// ---------------------------------------------------------------------------------------------------- 03-obs
test('03-obs: a safety check that did not finish is reported in the response and the audit event', () => {
  assert.match(src, /console\.warn\(`\[Safety Check\] Skipped: \$\{e\.message\}`\);\n\s+safetyCheckSkipped = true;/);
  assert.match(src, /requiresApproval,\n\s+\.\.\.\(safetyCheckSkipped \? \{ safetyCheckSkipped: true \} : \{\}\),/);
  assert.match(src, /return reply\(201, \{ deployment, safetyCheck, \.\.\.\(safetyCheckSkipped \? \{ safetyCheckSkipped: true \} : \{\}\) \}\);/);
});
