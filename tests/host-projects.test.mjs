// Projects ("same project only" on TAG sources; services/host-projects.ts, migration 063): the per-host
// address sets, their names, the approval hash, validation, and the compiler taking a different set per host.
// No database: every function takes a stubbed `db`. Run after `npm run build`:
//   node --test --test-reporter=tap tests/host-projects.test.mjs
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import { test } from 'node:test';

process.env.DATABASE_URL ||= 'postgres://segmentra:unused@127.0.0.1:1/unused';
process.env.JWT_SECRET ||= 'host-projects-test-secret-0123456789abcdef';
process.env.SEGMENTRA_KEK_B64 ||= Buffer.alloc(32, 7).toString('base64');

const DIST = new URL('../apps/api/dist/', import.meta.url);
const load = (p) => import(new URL(p, DIST).href);
const { pool } = await load('db/pool.js');
const projects = await load('services/host-projects.js');
const editors = await load('lib/policy-editors.js');
const validation = await load('lib/rule-validation.js');
const analyzer = await load('services/policy-test-analyzer.js');
const pac = await load('services/policy-as-code.js');
const { compileHostPolicy } = await import(new URL('../packages/compiler/dist/index.js', import.meta.url).href);

test.after(async () => { await pool.end().catch(() => {}); });

const db = (handler) => ({ query: async (sql, params = []) => ({ rows: (await handler(sql, params)) ?? [] }) });
const TAG = 'aaaaaaaa-0000-4000-8000-0000000000a1';
const src = (name) => fs.readFileSync(new URL(`../apps/api/src/${name}`, import.meta.url), 'utf8');

test('only a TAG source with the flag is a same-project rule, and it gets its own set name', () => {
  assert.equal(projects.isSameProjectRule({ source_type: 'TAG', source_value: TAG, source_same_project: true }), true);
  assert.equal(projects.isSameProjectRule({ source_type: 'TAG', source_value: TAG, source_same_project: false }), false);
  assert.equal(projects.isSameProjectRule({ source_type: 'TAG', source_value: TAG }), false);
  assert.equal(projects.isSameProjectRule({ source_type: 'VLAN', source_value: TAG, source_same_project: true }), false);
  const plain = projects.sourceSetName({ source_type: 'TAG', source_value: TAG, source_same_project: false });
  const grp = projects.sourceSetName({ source_type: 'TAG', source_value: TAG, source_same_project: true });
  // The fleet-wide name is the one generateBundle always used (hashes of existing deployments do not change).
  assert.equal(plain, `src_tag_${TAG.replace(/-/g, '')}`);
  assert.equal(grp, `${plain}_grp`);
});

test('the per-host sets ask for the tag AND the host\'s own project, once per tag', async () => {
  const calls = [];
  const fake = db((sql, p) => {
    calls.push([sql, p]);
    return [{ mgmt_ip: '10.1.0.11' }, { mgmt_ip: '10.1.0.12' }];
  });
  const rules = [
    { source_type: 'TAG', source_value: TAG, source_same_project: true },
    { source_type: 'TAG', source_value: TAG, source_same_project: true }, // same tag again: one query
    { source_type: 'TAG', source_value: TAG, source_same_project: false }, // fleet-wide: not ours
    { source_type: 'CIDR', source_value: '10.0.0.0/8' },
  ];
  const sets = await projects.sameProjectSets(fake, rules, 'host-1');
  assert.deepEqual(sets, { [`src_tag_${TAG.replace(/-/g, '')}_grp`]: ['10.1.0.11', '10.1.0.12'] });
  assert.equal(calls.length, 1);
  const [sql, params] = calls[0];
  assert.deepEqual(params, [TAG, 'host-1']);
  assert.match(sql, /ht\.tag_id = \$1/);
  assert.match(sql, /h\.enabled = true/);
  // Project equality through the one SQL function, on both sides; a NULL project equals nothing (no addresses).
  assert.match(sql, /segmentra_host_project\(h\.hostname, h\.project_override\) = \(SELECT segmentra_host_project\(t\.hostname, t\.project_override\) FROM hosts t WHERE t\.id = \$2\)/);
  assert.match(sql, /ORDER BY h\.mgmt_ip/);
  assert.deepEqual(await projects.sameProjectSets(fake, [{ source_type: 'CIDR', source_value: 'any' }], 'host-1'), {});
});

test('one approved rule compiles to a different source set on each project\'s host', () => {
  const setName = projects.sourceSetName({ source_type: 'TAG', source_value: TAG, source_same_project: true });
  const rules = [{
    id: 'r1', orderIndex: 10, direction: 'IN', action: 'ALLOW', protocol: 'tcp', ports: '5432', sourceType: 'TAG', sourceValue: TAG,
    logMode: 'NONE', comment: 'workers to postgres', usePolicyInterfaceScope: true, remote: { kind: 'SET', setName },
  }];
  const compileFor = (backend, hostname, ip, members) => compileHostPolicy({
    host: { id: hostname, hostname, mgmtIp: ip, firewallBackend: backend, sshPort: 22, interfaces: [{ name: 'eth0', role: 'data', enabled: true }] },
    policyInterfaceScope: { type: 'ALL_INTERFACES' }, rules, sets: { [setName]: members }, baseline: { mgmtSshCidrs: [] },
  });
  for (const backend of ['nftables', 'iptables']) {
    const p1 = compileFor(backend, 'pgsql01.customer.country.project1', '10.1.0.20', ['10.1.0.11', '10.1.0.12']);
    const p2 = compileFor(backend, 'pgsql01.customer.country.project2', '10.2.0.20', ['10.2.0.11']);
    assert.ok(p1.text.includes('10.1.0.11') && p1.text.includes('10.1.0.12'), `${backend}: own project's workers`);
    assert.ok(!p1.text.includes('10.2.0.11'), `${backend}: no worker of the other project`);
    assert.ok(p2.text.includes('10.2.0.11') && !p2.text.includes('10.1.0.11'), `${backend}: the other project sees only its own`);
    assert.notEqual(p1.sha256, p2.sha256);
    // A host without a project: empty set, so the rule allows nothing (it must never widen to every tagged host).
    const none = compileFor(backend, 'orphan', '10.9.0.1', []);
    assert.ok(!none.text.includes('10.1.0.11') && !none.text.includes('10.2.0.11'), `${backend}: no project, no addresses`);
    assert.ok(!/5432/.test(none.text), `${backend}: the rule is not emitted for an empty set`);
  }
});

test('the flag is part of what is approved; hashes of versions without it are unchanged', async () => {
  const row = (same) => ({
    order_index: 10, direction: 'IN', action: 'ALLOW', protocol: 'tcp', ports: '5432', source_type: 'TAG', source_value: TAG,
    destination_type: null, destination_value: null, log_mode: 'NONE', comment: null, use_policy_interface_scope: true,
    interface_scope_type: null, interface_scope_roles: null, interface_scope_names: null, source_same_project: same,
  });
  const mkDb = (same) => db((sql) => {
    if (/base_policy_set_id FROM policy_versions pv JOIN policy_sets/.test(sql)) return [{ base_policy_set_id: null }];
    if (/FROM policy_versions WHERE id/.test(sql)) return [{ interface_scope_type: 'ALL_INTERFACES', interface_scope_roles: null, interface_scope_names: null }];
    if (/FROM policy_rules/.test(sql)) { assert.match(sql, /source_same_project/); return [row(same)]; }
    return [];
  });
  const off = await editors.versionContentHash(mkDb(false), 'v');
  const on = await editors.versionContentHash(mkDb(true), 'v');
  assert.notEqual(off, on);
  const legacy = createHash('sha256').update(JSON.stringify({
    interfaceScope: ['ALL_INTERFACES', null, null],
    rules: [[10, 'IN', 'ALLOW', 'tcp', '5432', 'TAG', TAG, null, null, 'NONE', null, true, null, null, null]],
  })).digest('hex');
  assert.equal(off, legacy);
  // The policy-test "what was tested" hash follows the same rule.
  const v = { interface_scope_type: 'ALL_INTERFACES' };
  assert.notEqual(analyzer.testedRulesHash(v, [{ id: 'a', ...row(false) }]), analyzer.testedRulesHash(v, [{ id: 'a', ...row(true) }]));
  const { source_same_project: _drop, ...before063 } = row(false);
  assert.equal(analyzer.testedRulesHash(v, [{ id: 'a', ...row(false) }]), analyzer.testedRulesHash(v, [{ id: 'a', ...before063 }]));
});

test('validation: the option needs a TAG source', () => {
  const base = { protocol: 'tcp', ports: '5432', direction: 'IN' };
  assert.deepEqual(validation.validateRuleSemantics({ ...base, sourceType: 'TAG', sourceValue: TAG, sourceSameProject: true }), []);
  for (const [type, value] of [['CIDR', '10.0.0.0/8'], ['VLAN', TAG], ['HOST', TAG]]) {
    const problems = validation.validateRuleSemantics({ ...base, sourceType: type, sourceValue: value, sourceSameProject: true });
    assert.equal(problems.length, 1, type);
    assert.match(problems[0], /Same project only/);
  }
  assert.deepEqual(validation.validateRuleSemantics({ ...base, sourceType: 'CIDR', sourceValue: '10.0.0.0/8', sourceSameProject: false }), []);
});

test('policy as code: a document that only differs in sameProject is a different rule', () => {
  const r = { direction: 'IN', action: 'ALLOW', protocol: 'tcp', ports: '5432', source_type: 'TAG', source_value: TAG, log_mode: 'NONE', use_policy_interface_scope: true };
  assert.notEqual(pac.ruleKey({ ...r, source_same_project: true }), pac.ruleKey({ ...r, source_same_project: false }));
  assert.equal(pac.ruleKey({ ...r, source_same_project: false }), pac.ruleKey(r));
});

test('the pattern must be a regular expression with a capture group', async () => {
  const ok = db(() => [{ substring: 'customer.country.project' }]);
  assert.equal(await projects.hostProjectPatternProblem(ok, projects.DEFAULT_HOST_PROJECT_PATTERN), null);
  assert.equal(await projects.hostProjectPatternProblem(ok, '^[^-]+-(.+)$'), null);
  assert.match(await projects.hostProjectPatternProblem(ok, '^[^.]+\\..+$'), /capture group/);
  assert.match(await projects.hostProjectPatternProblem(ok, '^(?:a|b)\\..+$'), /capture group/); // non-capturing only
  assert.match(await projects.hostProjectPatternProblem(ok, '^\\(literal\\)$'), /capture group/); // escaped parentheses
  assert.match(await projects.hostProjectPatternProblem(ok, 'x'.repeat(201)), /1 to 200/);
  const bad = { query: async () => { throw new Error('invalid regular expression: parentheses () not balanced'); } };
  assert.match(await projects.hostProjectPatternProblem(bad, '^(a$'), /Not a valid regular expression/);
});

test('wiring: every compile site resolves same-project sources per host, after the shared sets', () => {
  // Deployment bundle, preview and out-of-date check must build identical input (identical hashes).
  const bundle = src('routes/deployments.ts');
  const staleness = src('services/policy-staleness.ts');
  const render = src('routes/policies/render.ts');
  // All three go through withAddons (services/policy-addons.ts), which appends the project sets after the shared ones.
  const addons = src('services/policy-addons.ts');
  assert.ok(addons.includes('sets: { ...sharedSets, ...(await sameProjectSets(db, rows, hostId)) }'), 'no add-on: shared sets, then project sets');
  assert.ok(addons.includes('sets: { ...sharedSets, ...addonSets, ...(await sameProjectSets(db, all, hostId)) }'), 'add-ons: shared, add-on, then project sets');
  assert.ok(bundle.includes('const hostLayer = await withAddons(pool, addonCtx, String(h.id), rRes.rows as any[], sets);') && bundle.includes('sets: hostLayer.sets,'));
  assert.ok(staleness.includes('withAddons(pool, addonContexts.get(versionKey)!, String(r.host_id), input.ruleRows, input.sets)') && staleness.includes('sets: hostLayer.sets,'));
  const dst = render.indexOf('await addDestinationSets(rRes.rows, sets);');
  const grp = render.indexOf('const hostLayer = await withAddons(pool, addonCtx, hostId, rRes.rows, sets);');
  assert.ok(dst > 0 && grp > dst && render.includes('sets: hostLayer.sets,'), 'render adds the project sets after the destination sets, like the bundle');
  for (const [name, text] of [['bundle', bundle], ['staleness', staleness]]) {
    assert.ok(text.includes("if (rule.source_type === 'CIDR' || isSameProjectRule(rule)) continue;"), `${name}: not in the shared sets`);
  }
  // Log-only tests, the safety check, the analyzer and the simulation use the same resolver.
  assert.ok(src('routes/policy-testing.ts').includes('await sameProjectSets(pool, layeredRules, host.id)'));
  assert.ok(src('services/safety-check.ts').includes('await withAddons(pool, addonCtx, String(host.id), rulesRes.rows as any[], sets)'));
  assert.ok(src('services/policy-test-analyzer.ts').includes('sameProjectTagAddresses(pool, String(rule.source_value ?? \'\'), hostId)'));
  assert.ok(src('routes/troubleshoot.ts').includes('sameProjectTagAddresses(pool, String(rule.source_value), onHostId)'));
  // Kubernetes has no project: the rule is skipped, never widened to the whole tag.
  assert.match(src('routes/kubernetes.ts'), /source_same_project === true && rule\.source_type === 'TAG'\) \{\s+warnings\.push/);
  // Every path that copies rules carries the flag.
  for (const f of ['services/policy-version-clone.ts', 'services/template-engine.ts', 'routes/policies/policy-versions.ts', 'services/backup.ts', 'routes/policies/policy-rules.ts', 'routes/policies/templates.ts']) {
    assert.ok(/source_same_project\)\s+VALUES \(\$1,\s?\$2,.*\$17\)/s.test(src(f)), `${f}: inserts source_same_project with 17 placeholders`);
  }
});

test('projects overview: one live query with the project function, registered above /:id, and a project filter on the list', () => {
  const src = fs.readFileSync(new URL('../apps/api/dist/routes/inventory/hosts.js', import.meta.url), 'utf8');
  const overview = src.indexOf("hostsRouter.get('/projects/overview'");
  assert.ok(overview > 0, 'overview route exists');
  assert.ok(overview < src.indexOf("hostsRouter.get('/:id'"), "above '/:id', or the id route would swallow it");
  const body = src.slice(overview, src.indexOf('hostsRouter.get(', overview + 10));
  assert.match(body, /segmentra_host_project\(h\.hostname, h\.project_override\) AS project/, 'same function as the compile sites');
  assert.match(body, /requireRole\('viewer', 'operator', 'approver', 'admin'\)/);
  assert.ok(!/project_override:/.test(body.replace(/setByHand: r\.project_override != null/, '')), 'no raw override leaked beyond setByHand');
  // each host carries the policy it runs now, decided like Active Rules (latest success, not removed on expiry)
  assert.match(body, /DISTINCT ON \(dh\.host_id\)/);
  assert.match(body, /cur\.expiry_status IS DISTINCT FROM 'REMOVED'/);
  assert.match(body, /currentPolicy:/);
  // list filter: exact project (lower-cased input) or hosts without one
  assert.match(src, /segmentra_host_project\(h\.hostname, h\.project_override\) IS NULL/);
  assert.match(src, /segmentra_host_project\(h\.hostname, h\.project_override\) = \$\$\{params\.length\}/);
  assert.match(src, /String\(req\.query\.project \?\? ''\)\.trim\(\)\.toLowerCase\(\)/);
});

test('migration 063: column, TAG-only check, one project function used by the resolver', () => {
  const sql = fs.readFileSync(new URL('../packages/db/migrations/063_host_groups.sql', import.meta.url), 'utf8');
  // 063 created the feature under its first name ("group"); 065 renames everything to "project"
  assert.match(sql, /ALTER TABLE policy_rules ADD COLUMN IF NOT EXISTS source_same_group boolean NOT NULL DEFAULT false/);
  assert.match(sql, /CHECK \(source_same_group = false OR source_type = 'TAG'\)/);
  const rename = fs.readFileSync(new URL('../packages/db/migrations/065_rename_group_to_project.sql', import.meta.url), 'utf8');
  assert.match(rename, /ALTER TABLE policy_rules RENAME COLUMN source_same_group TO source_same_project/);
  assert.match(rename, /ALTER TABLE hosts RENAME COLUMN group_override TO project_override/);
  assert.match(rename, /ALTER TABLE project_blueprint_groups RENAME TO project_blueprint_projects/);
  assert.match(rename, /CREATE OR REPLACE FUNCTION segmentra_host_project\(p_hostname text, p_override text\)/);
  assert.match(rename, /DROP FUNCTION IF EXISTS segmentra_host_group\(text, text\)/);
  assert.match(rename, /SET key = 'host_project_pattern'/, 'a pattern the admin chose is kept');
  assert.ok(rename.includes("'^[^.]+\\.(.+)$'"));
  assert.ok(!/-- Down Migration/.test(rename));
  assert.equal(projects.DEFAULT_HOST_PROJECT_PATTERN, '^[^.]+\\.(.+)$');
  assert.equal(projects.hostProjectSql('h'), 'segmentra_host_project(h.hostname, h.project_override)');
});

test('renamed keys: old backup and policy files keep their meaning, and the approval hash did not move', async () => {
  const backup = await load('services/backup.js');
  const old = { data: { settings: { hostGroupPattern: '^x-(.+)$' }, hosts: [{ hostname: 'a.b', groupOverride: 'p1' }], policySets: [{ versions: [{ rules: [{ sourceSameGroup: true }, { sourceSameGroup: true, sourceSameProject: false }] }] }] } };
  const t = backup.translateLegacyBackupKeys(old);
  assert.equal(t.data.settings.hostProjectPattern, '^x-(.+)$');
  assert.equal(t.data.hosts[0].projectOverride, 'p1');
  assert.deepEqual(t.data.policySets[0].versions[0].rules, [{ sourceSameProject: true }, { sourceSameProject: false }], 'the new name wins when both are present');
  assert.ok(!JSON.stringify(t).includes('Group'));
  const pac = fs.readFileSync(new URL('services/policy-as-code.js', DIST), 'utf8');
  assert.match(pac, /\(r\.sameProject \?\? r\.sameProjectGroup\) === true/, 'policy files written with sameProjectGroup are still limited to the project');
  // Renaming must not invalidate approvals or make deployed hosts look changed: hash token and set-name suffix stay.
  assert.match(fs.readFileSync(new URL('lib/policy-editors.js', DIST), 'utf8'), /source_same_project === true \? \['same_group'\]/);
  assert.ok(projects.sourceSetName({ source_type: 'TAG', source_value: TAG, source_same_project: true }).endsWith('_grp'));
});

test('"not part of a project": a value no project name can have, honoured by the one SQL function, carried by discovery', () => {
  assert.equal(projects.NO_PROJECT, '-');
  const ok = (v) => projects.projectOverrideSchema.safeParse(v);
  assert.equal(ok('-').data, '-');
  assert.equal(ok(' Shared-Services ').data, 'shared-services');
  for (const bad of ['--', '-a', '', ' ', 'a b', '.x', '_x']) assert.equal(ok(bad).success, false, JSON.stringify(bad));

  const sql = fs.readFileSync(new URL('../packages/db/migrations/067_no_project.sql', import.meta.url), 'utf8');
  assert.match(sql, /CREATE OR REPLACE FUNCTION segmentra_host_project\(p_hostname text, p_override text\)/);
  assert.match(sql, /CASE WHEN btrim\(COALESCE\(p_override, ''\)\) = '-' THEN NULL ELSE COALESCE\(/, 'no project wins over the hostname');
  assert.match(sql, /ALTER TABLE discovery_profiles ADD COLUMN IF NOT EXISTS host_project text/);
  // the admin preview applies a candidate pattern itself, so it needs the same case
  assert.match(fs.readFileSync(new URL('services/host-projects.js', DIST), 'utf8'), /CASE WHEN h\.project_override = '-' THEN NULL ELSE COALESCE/);

  const routes = fs.readFileSync(new URL('routes/inventory/discovery.js', DIST), 'utf8');
  assert.match(routes, /hostProject: projectOverrideSchema\.nullable\(\)\.default\(null\)/);
  assert.match(routes, /discoveryRouter\.post\('\/profiles', requireRole\('admin'\)/, 'choosing the project of imported hosts is an admin matter, like on a host');
  const svc = fs.readFileSync(new URL('services/discovery.js', DIST), 'utf8');
  assert.match(svc, /INSERT INTO hosts \(hostname, mgmt_ip, ssh_port, os_family, firewall_backend, enabled, project_override\)\s+VALUES \(\$1, \$2, \$3, \$4, \$5, false, \$6\)/);
  assert.match(svc, /hostProject: profile\.host_project \?\? null/);
});
