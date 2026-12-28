// Project blueprints (services/project-blueprints.ts, migration 064): the pure parts. No database, no API.
// Run after `npm run build`: node --test --test-reporter=tap tests/project-blueprints.test.mjs
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';

process.env.DATABASE_URL ||= 'postgres://segmentra:unused@127.0.0.1:1/unused';
process.env.JWT_SECRET ||= 'project-blueprints-test-secret-0123456789';
process.env.SEGMENTRA_KEK_B64 ||= Buffer.alloc(32, 7).toString('base64');

const bp = await import('../apps/api/dist/services/project-blueprints.js');
const pac = await import('../apps/api/dist/services/policy-as-code.js');

const L = (fromValue, toValue, o = {}) => ({ fromType: 'NAME', fromValue, toType: 'NAME', toValue, protocol: 'tcp', ports: '5432', comment: null, ...o });

test('a server name is the hostname up to the first dot, lower case', () => {
  assert.equal(bp.serverNameOf('Worker-1.Customer.Country.Project1'), 'worker-1');
  assert.equal(bp.serverNameOf('backup01'), 'backup01');
  assert.equal(bp.serverNameOf(' pgsql01.a.b '), 'pgsql01');
});

test('names match exactly, or by prefix with a trailing *; the auto-tagging pattern agrees with nameCovers', () => {
  assert.equal(bp.nameCovers('worker-1', 'worker-1'), true);
  assert.equal(bp.nameCovers('worker-1', 'worker-10'), false, 'an exact name never matches a longer one');
  assert.equal(bp.nameCovers('worker-*', 'worker-10'), true);
  assert.equal(bp.nameCovers('worker-*', 'workstation'), false);
  for (const [name, hostname, expected] of [
    ['worker-1', 'worker-1.c.d.p', true], ['worker-1', 'worker-1', true], ['worker-1', 'worker-10.c.d.p', false],
    ['worker-1', 'xworker-1.c.d.p', false], ['worker-1', 'a.worker-1.d.p', false],
    ['worker-*', 'worker-22.c.d.p', true], ['worker-*', 'worker-.c', true], ['worker-*', 'pg.worker-1.c', false]
  ]) {
    const re = new RegExp(bp.hostnamePatternFor(name), 'i');
    assert.equal(re.test(hostname), expected, `${name} vs ${hostname}`);
    assert.equal(bp.nameCovers(name, bp.serverNameOf(hostname)), expected, `nameCovers ${name} vs ${hostname}`);
  }
  assert.equal(bp.tagNameFor('worker-*'), 'bp-worker-*');
});

test('normalizeLines lower-cases names, strips spaces from ports, turns blanks into null', () => {
  const [l] = bp.normalizeLines([{ fromType: 'NAME', fromValue: ' Worker-1 ', toType: 'CIDR', toValue: ' 10.0.0.5 ', protocol: 'tcp', ports: ' 80, 443 ', comment: '  ' }]);
  assert.deepEqual(l, { fromType: 'NAME', fromValue: 'worker-1', toType: 'CIDR', toValue: '10.0.0.5', protocol: 'tcp', ports: '80,443', comment: null });
});

test('lineProblems: bad names, addresses, ports, repeats, two outside ends, overlapping names', () => {
  const problems = (lines) => bp.lineProblems(lines).map((p) => p.message).join(' || ');
  assert.equal(problems([L('worker-1', 'pgsql01'), L('10.9.0.5', 'pgsql01', { fromType: 'CIDR', ports: '9100' }), L('pgsql01', '10.9.0.0/24', { toType: 'CIDR', protocol: 'udp', ports: '514' }), L('a', 'b', { protocol: 'icmp', ports: null })]), '');
  assert.match(problems([L('worker 1', 'pgsql01')]), /not a server name/);
  assert.match(problems([L('worker-1.customer', 'pgsql01')]), /not a server name/, 'a dotted name is a hostname, not a server name');
  assert.match(problems([L('*', 'pgsql01')]), /not a server name/, 'a bare * would mean every server');
  assert.match(problems([L('10.0.0.999', 'pgsql01', { fromType: 'CIDR' })]), /not an IP address or network/);
  assert.match(problems([L('fe80::1%eth0', 'pgsql01', { fromType: 'CIDR' })]), /not an IP address or network/);
  assert.match(problems([L('10.0.0.1', '10.0.0.2', { fromType: 'CIDR', toType: 'CIDR' })]), /At least one side must be a server/);
  assert.match(problems([L('a', 'b', { ports: '80-' })]), /not a port list/);
  assert.match(problems([L('a', 'b', { protocol: 'icmp', ports: '80' })]), /Ports are not used/);
  assert.match(problems([L('a', 'b'), L('a', 'b')]), /repeated/);
  assert.match(problems([L('worker-*', 'pgsql01'), L('worker-1', 'pgsql01', { ports: '22' })]), /"worker-\*" also covers "worker-1"/);
  assert.match(problems([L('work*', 'pgsql01'), L('worker-*', 'pgsql01', { ports: '22' })]), /"work\*" also covers "worker-\*"/);
  assert.equal(bp.lineProblems([L('worker-*', 'pgsql01'), L('worker-1', 'pgsql01', { ports: '22' })])[0].line, null, 'an overlap belongs to the list, not to a line');
  assert.equal(bp.lineProblems([L('ok', 'fine'), L('bad name', 'fine')])[0].line, 2);
});

test('policyDocumentFor: inbound on the destination with same-project tag sources, outside addresses as CIDR, outbound to outside', () => {
  const lines = [
    L('worker-1', 'pgsql01'),
    L('10.9.0.5', 'pgsql01', { fromType: 'CIDR', ports: '9100', comment: 'monitoring' }),
    L('pgsql01', '10.9.0.7', { toType: 'CIDR', protocol: 'udp', ports: '514' }),
    L('worker-1', 'worker-2', { ports: '8080' }),
    L('pgsql01', 'worker-2', { protocol: 'icmp', ports: null })
  ];
  assert.deepEqual(bp.namesOf(lines), ['worker-1', 'pgsql01', 'worker-2']);

  const pg = bp.policyDocumentFor('Std', 'Std: pgsql01', 'pgsql01', lines);
  assert.equal(pg.metadata.name, 'Std: pgsql01');
  assert.deepEqual(pg.spec.scope, { type: 'TAG', tag: 'bp-pgsql01' });
  assert.deepEqual(pg.spec.rules, [
    { order: 10, action: 'ALLOW', protocol: 'tcp', ports: '5432', log: 'NONE', direction: 'IN', source: { type: 'TAG', name: 'bp-worker-1' }, sameProject: true, comment: 'worker-1 to pgsql01' },
    { order: 20, action: 'ALLOW', protocol: 'tcp', ports: '9100', log: 'NONE', direction: 'IN', source: { type: 'CIDR', value: '10.9.0.5' }, comment: 'monitoring' },
    { order: 30, action: 'ALLOW', protocol: 'udp', ports: '514', log: 'NONE', direction: 'OUT', source: { type: 'CIDR', value: '10.9.0.7' }, comment: 'pgsql01 to 10.9.0.7' }
  ]);
  // every rule that names a project server is limited to the destination's own project: never a bare tag
  for (const name of ['worker-1', 'pgsql01', 'worker-2']) {
    for (const r of bp.policyDocumentFor('Std', `Std: ${name}`, name, lines).spec.rules) {
      if (r.source.type === 'TAG') assert.equal(r.sameProject, true, `${name}: ${JSON.stringify(r)}`);
      assert.equal(r.action, 'ALLOW');
    }
  }
  // a server that nothing may reach still gets a policy set, with no rules: default deny inbound
  assert.deepEqual(bp.policyDocumentFor('Std', 'Std: worker-1', 'worker-1', lines).spec.rules, []);
  const w2 = bp.policyDocumentFor('Std', 'Std: worker-2', 'worker-2', lines).spec.rules;
  assert.deepEqual(w2.map((r) => [r.protocol, r.ports ?? null, r.source.name]), [['tcp', '8080', 'bp-worker-1'], ['icmp', null, 'bp-pgsql01']]);
  // the generated document is a valid policy-as-code document
  for (const doc of [pg, bp.policyDocumentFor('Std', 'Std: worker-2', 'worker-2', lines)]) {
    assert.equal(pac.policyDocumentSchema.safeParse(doc).success, true);
  }
});

test('linesHash changes with the content and not with nothing', () => {
  const a = [L('a', 'b'), L('c', 'd')];
  assert.equal(bp.linesHash(a), bp.linesHash(JSON.parse(JSON.stringify(a))));
  assert.notEqual(bp.linesHash(a), bp.linesHash([L('a', 'b'), L('c', 'd', { ports: '5433' })]));
  assert.notEqual(bp.linesHash(a), bp.linesHash([...a].reverse()), 'order decides rule order');
});

test('generate reuses the policy import and never approves or deploys; routes are role-guarded', () => {
  const svc = fs.readFileSync(new URL('../apps/api/dist/services/project-blueprints.js', import.meta.url), 'utf8');
  assert.match(svc, /applyPolicy\(client, policy, \{ userId: opts\.userId, updateScope: false/);
  // (the overview reads deployments.approved_by to show "waits for approval"; it writes none of these)
  assert.ok(!/approved_at|approved_by\s*=|approved_rules_hash\s*=|INSERT INTO deployments|UPDATE (policy_versions|deployments)/.test(svc), 'no approval and no deployment in the service');
  assert.match(svc, /ruleTagScopeGuard\(client\)/, 'non-admins go through the credential-scope guard');
  assert.match(svc, /credentialScopedIds\('TAG'/);
  const routes = fs.readFileSync(new URL('../apps/api/dist/routes/project-blueprints.js', import.meta.url), 'utf8');
  assert.match(routes, /const WRITE = requireRole\('operator', 'admin'\)/);
  for (const m of ["post('/', WRITE", "put('/:id', WRITE", "delete('/:id', WRITE", "post('/:id/generate', WRITE", "get('/', READ", "get('/:id', READ"]) {
    assert.ok(routes.includes(`projectBlueprintsRouter.${m}`), m);
  }
  assert.match(routes, /updateSchema\(blueprintSchema\)/, 'PUT uses updateSchema, not .partial()');
});

test('migration 064: tables, cascade, managed policy sets', () => {
  const sql = fs.readFileSync(new URL('../packages/db/migrations/064_project_blueprints.sql', import.meta.url), 'utf8');
  assert.match(sql, /CREATE TABLE IF NOT EXISTS project_blueprints/);
  assert.match(sql, /CREATE TABLE IF NOT EXISTS project_blueprint_lines/);
  assert.match(sql, /CHECK \(from_type = 'NAME' OR to_type = 'NAME'\)/);
  assert.match(sql, /ALTER TABLE policy_sets ADD COLUMN IF NOT EXISTS blueprint_id uuid REFERENCES project_blueprints\(id\) ON DELETE SET NULL/);
  assert.match(sql, /created_by uuid REFERENCES users\(id\) ON DELETE SET NULL/, 'a blueprint never blocks deleting a user');
  assert.ok(!/-- Down Migration/.test(sql));
});

test('baseline: part of the generation fingerprint only when set, validated, written by generate, kept from deletion', async () => {
  const lines = [L('a', 'b')];
  assert.equal(bp.generationHash(lines, null), bp.linesHash(lines), 'blueprints without a baseline keep their fingerprint');
  assert.notEqual(bp.generationHash(lines, 'base-1'), bp.linesHash(lines));
  assert.notEqual(bp.generationHash(lines, 'base-1'), bp.generationHash(lines, 'base-2'));

  const db = (row) => ({ query: async () => ({ rows: row ? [row] : [] }) });
  assert.match(await bp.blueprintBaseProblem(db(null), 'bp-1', 'x'), /does not exist/);
  assert.match(await bp.blueprintBaseProblem(db({ name: 'Mid', base_policy_set_id: 'other', blueprint_id: null }), 'bp-1', 'x'), /only one level of layering/);
  assert.match(await bp.blueprintBaseProblem(db({ name: 'Std: a', base_policy_set_id: null, blueprint_id: 'bp-1' }), 'bp-1', 'x'), /generated by this project template/);
  assert.equal(await bp.blueprintBaseProblem(db({ name: 'Baseline', base_policy_set_id: null, blueprint_id: 'bp-2' }), 'bp-1', 'x'), null);

  const svc = fs.readFileSync(new URL('../apps/api/dist/services/project-blueprints.js', import.meta.url), 'utf8');
  assert.match(svc, /assertBaseAllowed\(client, applied\.policySetId, wantedBase\)/, 'the ordinary layering rules decide');
  assert.match(svc, /UPDATE policy_sets SET base_policy_set_id = \$2 WHERE id = \$1/);
  // an approval given before the baseline changed no longer counts: a draft copy is made, never an approved version
  assert.match(svc, /createDraftVersion\(client, \{[^}]*carriesBaseRules: true/s);
  assert.match(svc, /generationHash\(lines, blueprint\.base_policy_set_id\)/);
  const sets = fs.readFileSync(new URL('../apps/api/dist/routes/policies/policy-sets.js', import.meta.url), 'utf8');
  assert.match(sets, /FROM project_blueprints WHERE base_policy_set_id = \$1/, 'a baseline in use by a blueprint cannot be deleted');
  const sql = fs.readFileSync(new URL('../packages/db/migrations/066_blueprint_baseline.sql', import.meta.url), 'utf8');
  assert.match(sql, /ALTER TABLE project_blueprints ADD COLUMN IF NOT EXISTS base_policy_set_id uuid REFERENCES policy_sets\(id\)/);
});

test('policy set list: the project filter is one parameterised query over the scope of each set', () => {
  const sets = fs.readFileSync(new URL('../apps/api/dist/routes/policies/policy-sets.js', import.meta.url), 'utf8');
  assert.match(sets, /String\(req\.query\.project \?\? ''\)\.trim\(\)\.toLowerCase\(\)/);
  assert.match(sets, /segmentra_host_project\(h\.hostname, h\.project_override\) = \$1/, 'the project name is a bound parameter');
  for (const scope of ["ps.scope_type = 'TAG'", "ps.scope_type = 'VLAN'", "ps.scope_type = 'HOST_LIST'"]) assert.ok(sets.includes(scope), scope);
  assert.match(sets, /project \? \[project\] : \[\]/);
});

test.after(async () => { const { pool } = await import('../apps/api/dist/db/pool.js'); await pool.end().catch(() => {}); });

// --- keeping the servers up to date ----------------------------------------------------------------------------------
test('rollout: a covered server is new, behind, out of date or current against the approved version', () => {
  const { rolloutStateOf, ROLLOUT_NEEDS_DEPLOYMENT } = bp;
  const SET = 'set-1', V2 = 'version-2';
  const base = { enabled: true, tagged: true, policySetId: SET, deployableVersionId: V2 };
  const on = (policyVersionId, policySetId = SET) => ({ policySetId, policyVersionId, policySetName: 'Other', versionNumber: 1 });
  const state = (over) => rolloutStateOf({ ...base, current: null, staleness: null, ...over }).state;

  assert.equal(state({ policySetId: null }), 'no_approved_version');
  assert.equal(state({ deployableVersionId: null }), 'no_approved_version');
  assert.equal(state({ enabled: false }), 'disabled');
  // never deployed, or running another policy set: new; without its tag it is not in the policy's scope yet
  assert.equal(state({}), 'new');
  assert.equal(state({ current: on('x', 'another-set') }), 'new');
  assert.equal(state({ tagged: false }), 'not_tagged');
  assert.equal(state({ current: on('version-1') }), 'newer_version');
  // an older version wins over what the check said about it
  assert.equal(state({ current: on('version-1'), staleness: { status: 'outdated' } }), 'newer_version');
  assert.equal(state({ current: on(V2), staleness: { status: 'outdated' } }), 'outdated');
  assert.equal(state({ current: on(V2), staleness: { status: 'error', message: 'no interface' } }), 'error');
  assert.equal(state({ current: on(V2), staleness: { status: 'current' } }), 'current');
  assert.equal(state({ current: on(V2) }), 'current');
  // a server that already runs the version stays covered even when its tag is momentarily missing
  assert.equal(state({ current: on(V2), tagged: false }), 'current');

  assert.deepEqual([...ROLLOUT_NEEDS_DEPLOYMENT].sort(), ['new', 'newer_version', 'outdated']);
  assert.match(rolloutStateOf({ ...base, current: on(V2), staleness: { status: 'outdated' } }).reason, /joined, left or changed address/);
});

test('rollout: the overview reads the current deployment like the out-of-date check and never deploys', () => {
  const src = fs.readFileSync(new URL('../apps/api/dist/services/project-blueprints.js', import.meta.url), 'utf8');
  assert.match(src, /dh\.status = 'SUCCEEDED'\s+ORDER BY dh\.host_id, COALESCE\(dh\.applied_at, dh\.finished_at, d\.finished_at, d\.created_at\) DESC/);
  assert.match(src, /expiry_status !== 'REMOVED'/);
  assert.match(src, /stale\.deployment_id === cur\.deployment_id/);
  assert.doesNotMatch(src, /INSERT INTO deployments/);
});

// --- automatic updates (migration 068, services/blueprint-auto-update.ts) -------------------------------------------
test('auto-update: only new servers and out-of-date address lists, never a newer version, an open or a failed one', async () => {
  const au = await import('../apps/api/dist/services/blueprint-auto-update.js');
  const host = (hostname, rollout, extra = {}) => ({ id: `id-${hostname}`, hostname, rollout, openDeployment: null, lastAttemptFailed: false, ...extra });
  const names = [
    { name: 'worker-1', policySet: { name: 'T: worker-1' }, deployable: { id: 'v-w', number: 2 }, hosts: [
      host('w1.p1', 'current'), host('w1.p2', 'new'), host('w1.p3', 'newer_version'), host('w1.p4', 'outdated'),
      host('w1.p5', 'outdated', { openDeployment: { id: 'd' } }), host('w1.p6', 'new', { lastAttemptFailed: true }),
      host('w1.p7', 'not_tagged'), host('w1.p8', 'disabled'), host('w1.p9', 'error')
    ] },
    { name: 'pgsql01', policySet: { name: 'T: pgsql01' }, deployable: { id: 'v-p', number: 1 }, hosts: [host('pg.p2', 'outdated'), host('pg.p4', 'outdated')] },
    { name: 'no-version', policySet: { name: 'T: x' }, deployable: null, hosts: [host('x.p1', 'new')] }
  ];
  const plan = au.planAutoUpdate(names, 20);
  assert.deepEqual(plan.jobs.map((j) => [j.policySetName, j.kind, j.hostnames]), [
    ['T: worker-1', 'update', ['w1.p4']],
    ['T: worker-1', 'new', ['w1.p2']],        // new servers apart: they need a scope approval
    ['T: pgsql01', 'update', ['pg.p2', 'pg.p4']]
  ]);
  assert.equal(plan.total, 4);
  assert.equal(plan.overLimit, false);
  assert.deepEqual(plan.notRetried, ['w1.p6']);
  // the limit counts every server of the run; over it nothing is deployed
  assert.equal(au.planAutoUpdate(names, 3).overLimit, true);
  assert.equal(au.planAutoUpdate(names, 4).overLimit, false);
});

test('auto-update: interval setting', async () => {
  const { autoUpdateIntervalMinutes } = await import('../apps/api/dist/services/blueprint-auto-update.js');
  assert.equal(autoUpdateIntervalMinutes(undefined), 5);
  assert.equal(autoUpdateIntervalMinutes(''), 5);
  assert.equal(autoUpdateIntervalMinutes('0'), 0);
  assert.equal(autoUpdateIntervalMinutes('15'), 15);
  assert.equal(autoUpdateIntervalMinutes('abc'), 5);
  assert.equal(autoUpdateIntervalMinutes('-3'), 5);
  assert.equal(autoUpdateIntervalMinutes('99999'), 1440);
});

test('auto-update: off by default, admin only, on behalf of an active admin, through the ordinary create with its approvals', () => {
  const mig = fs.readFileSync(new URL('../packages/db/migrations/068_blueprint_auto_update.sql', import.meta.url), 'utf8');
  assert.match(mig, /auto_update boolean NOT NULL DEFAULT false/);
  assert.match(mig, /auto_update_max_hosts BETWEEN 1 AND 500/);
  const routes = fs.readFileSync(new URL('../apps/api/dist/routes/project-blueprints.js', import.meta.url), 'utf8');
  assert.match(routes, /put\('\/:id\/auto-update', requireRole\('admin'\)/);
  assert.match(routes, /post\('\/:id\/auto-update\/run', requireRole\('admin'\)/);
  const svc = fs.readFileSync(new URL('../apps/api/dist/services/blueprint-auto-update.js', import.meta.url), 'utf8');
  assert.match(svc, /row\.is_active !== true \|\| !roles\.includes\('admin'\)/);
  assert.match(svc, /createDeploymentRecord\(/);
  assert.match(svc, /startWhenNoApproval: true/);
  assert.ok(!/INSERT INTO deployments|approved_by|executeDeploymentStart|runDeploymentInBackground/.test(svc), 'no deployment written or started directly, no approval');
  const dep = fs.readFileSync(new URL('../apps/api/dist/routes/deployments.js', import.meta.url), 'utf8');
  // an automatic run is scheduled only when it needs no approval
  assert.match(dep, /opts\.startWhenNoApproval && !requiresApproval && !scheduledAt/);
});
