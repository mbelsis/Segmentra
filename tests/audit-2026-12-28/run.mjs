// Regression test of the 28 December 2026 audit fixes that depend on real SQL: routes and services of the built API
// against a disposable PostgreSQL container (random loopback port, removed at the end). No host is contacted: the
// deployment runs stop at the missing SSH credential.
// Run after `npm run build`: node tests/audit-2026-12-28/run.mjs   (npm run test:integration:audit-2026-12-28)
import { spawnSync } from 'node:child_process';
import { mkdtempSync, rmSync } from 'node:fs';
import net from 'node:net';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const root = resolve(fileURLToPath(import.meta.url), '../../..');
const name = `segmentra-audit-1228-${process.pid}`;
const docker = (...a) => spawnSync('docker', a, { encoding: 'utf8' });
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const results = [];
const check = (label, pass, detail = '') => { results.push(!!pass); console.log(`  ${pass ? 'PASS' : 'FAIL'}  ${label}${!pass && detail !== '' ? `  (${typeof detail === 'string' ? detail : JSON.stringify(detail)})` : ''}`); };
const bundles = mkdtempSync(join(tmpdir(), 'segmentra-audit-1228-'));

const started = docker('run', '-d', '--rm', '--name', name, '-e', 'POSTGRES_USER=segmentra', '-e', 'POSTGRES_PASSWORD=audit-test', '-e', 'POSTGRES_DB=segmentra', '-p', '127.0.0.1::5432', 'postgres:16.16');
let pool, server;
try {
  if (started.status !== 0) throw new Error(`could not start PostgreSQL: ${started.stderr}`);
  const port = docker('port', name, '5432/tcp').stdout.trim().split(':').at(-1);
  Object.assign(process.env, {
    DATABASE_URL: `postgres://segmentra:audit-test@127.0.0.1:${port}/segmentra`, JWT_SECRET: 'audit-2026-12-28-test-secret-0123456789',
    SEGMENTRA_KEK_B64: Buffer.alloc(32, 7).toString('base64'), BUNDLES_DIR: bundles, NODE_ENV: 'development',
    SEGMENTRA_ALLOW_PRIVATE_WEBHOOKS: 'true', // the SIEM collector of this test listens on loopback
  });
  // Over TCP: the image answers on its socket while it is still initialising.
  for (let i = 0; i < 60 && docker('exec', name, 'pg_isready', '-h', '127.0.0.1', '-U', 'segmentra').status !== 0; i++) await sleep(500);
  for (const script of ['migrate.js', 'seed-roles.js']) {
    const r = spawnSync(process.execPath, [join(root, 'packages/db/scripts', script), ...(script === 'migrate.js' ? ['up'] : [])], { cwd: join(root, 'packages/db'), encoding: 'utf8', env: process.env });
    if (r.status !== 0) throw new Error(`${script}: ${r.stdout}${r.stderr}`);
  }

  const load = (p) => import(pathToFileURL(join(root, 'apps/api/dist', p)).href);
  await load('lib/async-errors.js');
  const express = (await import('express')).default;
  ({ pool } = await load('db/pool.js'));
  const { signJwt } = await load('services/jwt.js');
  const deployments = await load('routes/deployments.js');
  const app = express();
  app.use(express.json());
  for (const [at, file, router] of [['/api', 'inventory/index', 'inventoryRouter'], ['/api', 'policies/index', 'policiesRouter'], ['/api/project-blueprints', 'project-blueprints', 'projectBlueprintsRouter'], ['/api/admin', 'admin', 'adminRouter'], ['/api/iot-assets', 'iot-assets', 'iotAssetsRouter']]) app.use(at, (await load(`routes/${file}.js`))[router]);
  app.use('/api', deployments.deploymentsRouter);
  app.use((err, _q, res, _n) => res.status(500).json({ error: err.message, code: err.code }));
  server = await new Promise((r) => { const s = app.listen(0, '127.0.0.1', () => r(s)); });
  const base = `http://127.0.0.1:${server.address().port}/api`;
  const q = async (sql, params) => (await pool.query(sql, params)).rows;
  async function user(username, ...roles) {
    const [u] = await q('INSERT INTO users (username, password_hash) VALUES ($1, $2) RETURNING id', [username, 'x']);
    for (const r of roles) await q('INSERT INTO user_roles SELECT $1, id FROM roles WHERE name = $2', [u.id, r]);
    const token = signJwt({ sub: username, roles: [], uid: u.id, tv: 0 });
    const call = async (method, path, body) => {
      const res = await fetch(base + path, { method, headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json' }, body: body === undefined ? undefined : JSON.stringify(body) });
      return { status: res.status, body: await res.json().catch(() => null) };
    };
    return Object.assign(call, { id: u.id });
  }
  const ok = (r) => { if (r.status >= 300) throw new Error(`${r.status} ${JSON.stringify(r.body)}`); return r.body; };
  const alice = await user('alice', 'operator', 'approver'), op = await user('op', 'operator'), appr = await user('appr', 'approver'), admin = await user('adm', 'admin');
  const host = async (hostname, ip, extra = {}) => (await q('INSERT INTO hosts (hostname, mgmt_ip, firewall_backend, ssh_port, ssh_listen_port) VALUES ($1, $2, $3, $4, $5) RETURNING id', [hostname, ip, 'nftables', extra.port ?? 22, extra.listen ?? null]))[0].id;
  const tag = async (n) => (await q('INSERT INTO tags (name) VALUES ($1) RETURNING id', [n]))[0].id;
  const rule = (ports, extra = {}) => ({ orderIndex: 10, direction: 'IN', action: 'ALLOW', protocol: 'tcp', ports, sourceType: 'CIDR', sourceValue: '10.1.1.0/24', logMode: 'NONE', ...extra });
  async function policy(n, set, ports = '8081') {
    const ps = ok(await op('POST', '/policy-sets', { name: n, scopeType: 'TAG', ...set })).policySet;
    const v = ok(await op('POST', `/policy-sets/${ps.id}/versions`, { interfaceScopeType: 'ALL_INTERFACES' })).version;
    ok(await op('POST', `/policy-versions/${v.id}/rules`, rule(ports)));
    ok(await op('POST', `/policy-versions/${v.id}/submit-approval`, {}));
    ok(await appr('POST', `/policy-versions/${v.id}/approve`, {}));
    return { setId: ps.id, versionId: v.id };
  }

  console.log('Project template: who may approve generated versions (A4)');
  {
    const line = (ports) => ({ fromType: 'NAME', fromValue: 'worker-1', toType: 'NAME', toValue: 'pgsql01', protocol: 'tcp', ports });
    for (const manual of [false, true]) {
      const id = ok(await op('POST', '/project-blueprints', { name: `T-${manual}`, allProjects: true, lines: [line('5432')] })).blueprint.id;
      const setId = ok(await op('POST', `/project-blueprints/${id}/generate`)).policies.find((p) => p.serverName === 'pgsql01').policySetId;
      const newest = async () => (await q('SELECT id FROM policy_versions WHERE policy_set_id = $1 ORDER BY version_number DESC LIMIT 1', [setId]))[0].id;
      const approveNewest = async () => { const v = await newest(); ok(await op('POST', `/policy-versions/${v}/submit-approval`, {})); ok(await appr('POST', `/policy-versions/${v}/approve`, {})); };
      await approveNewest();
      const beforeEdit = (await load('services/project-blueprints.js')).blueprintAuthorsSinceApproval;
      check('after an approval of the generated version nobody is blocked', (await beforeEdit(pool, id, setId)).length === 0, await beforeEdit(pool, id, setId));
      ok(await alice('PUT', `/project-blueprints/${id}`, { lines: [line('5432'), line('22')] }));
      if (manual) { ok(await op('POST', `/policy-versions/${await newest()}/clone`, {})); await approveNewest(); }
      ok(await op('POST', `/project-blueprints/${id}/generate`));
      const v = await newest();
      ok(await op('POST', `/policy-versions/${v}/submit-approval`, {}));
      const r = await alice('POST', `/policy-versions/${v}/approve`, {});
      check(`the author of a new line cannot approve it${manual ? ', also after an unrelated version was approved in between' : ''}`, r.status === 403 && r.body.error === 'cannot_approve_own_changes', r);
    }
  }

  console.log('Tag rules (B11)');
  const web = await tag('web'), h1 = await host('web1', '10.77.0.9'), h2 = await host('app1', '10.77.0.10');
  {
    const criteria = (value) => ({ logic: 'AND', conditions: [{ field: 'hostname', operator: 'contains', value }] });
    const r = ok(await op('POST', '/tag-rules', { name: 'web', tagId: web, criteria: criteria('1') })).tagRule;
    const at = async () => Object.fromEntries((await q('SELECT host_id, assigned_at FROM host_tags WHERE tag_id = $1', [web])).map((x) => [x.host_id, +x.assigned_at]));
    const first = await at();
    check('the rule tags both hosts', first[h1] && first[h2], first);
    ok(await op('PUT', `/tag-rules/${r.id}`, { name: 'renamed', criteria: criteria('1') }));
    check('saving without a change of the criteria keeps the membership times', JSON.stringify(await at()) === JSON.stringify(first));
    ok(await op('PUT', `/tag-rules/${r.id}`, { criteria: criteria('web') }));
    const last = await at();
    check('changed criteria: a host that still matches keeps its time, the other loses the tag', last[h1] === first[h1] && !last[h2], last);
    await q('UPDATE hosts SET enabled = false WHERE id = $1', [h1]);
    ok(await op('PUT', `/tag-rules/${r.id}`, { criteria: criteria('nothing') }));
    check('a disabled host does not keep a tag the new criteria may not give it', !(await at())[h1]);
    await q('UPDATE hosts SET enabled = true');
    ok(await op('DELETE', `/tag-rules/${r.id}`));
    await q('INSERT INTO host_tags (host_id, tag_id) VALUES ($1, $2)', [h1, web]);
  }

  console.log('Policy layering under concurrent edits (B12)');
  {
    let bad = 0;
    for (let i = 0; i < 25; i++) {
      const [x, y] = await Promise.all(['x', 'y'].map(async (n) => ok(await op('POST', '/policy-sets', { name: `${n}${i}`, scopeType: 'TAG', scopeTagId: web })).policySet.id));
      const [a, b] = await Promise.all([op('PUT', `/policy-sets/${x}`, { basePolicySetId: y }), op('PUT', `/policy-sets/${y}`, { isAddon: true })]);
      if (a.status === 200 && b.status === 200) bad++;
      if (a.status >= 500 || b.status >= 500) bad += 100;
    }
    check('a base policy never becomes an add-on, and no request deadlocks', bad === 0, bad);
  }

  console.log('High risk and templates (B13, B14)');
  {
    await host('nat1', '10.77.0.20', { port: 22001, listen: 2200 });
    const ports = await (await load('services/high-risk.js')).enabledHostSshPorts();
    check('the port sshd listens on behind a port forward counts as an SSH port', [22, 2200, 22001].every((p) => ports.map(Number).includes(p)), ports);
    const t = ok(await op('POST', '/policy-templates', { name: 'eth1 only', interfaceScopeType: 'INTERFACE_NAME', interfaceScopeNames: ['eth1'] })).template;
    ok(await op('POST', `/policy-templates/${t.id}/rules`, rule('9000', { orderIndex: 0 })));
    const ps = ok(await op('POST', '/policy-sets', { name: 'from template', scopeType: 'TAG', scopeTagId: web })).policySet;
    const v = ok(await op('POST', `/policy-sets/${ps.id}/versions`, { interfaceScopeType: 'ALL_INTERFACES' })).version;
    ok(await op('POST', `/policy-versions/${v.id}/rules/from-templates`, { templateIds: [t.id] }));
    const [r] = await q('SELECT use_policy_interface_scope AS follows, interface_scope_type AS type, interface_scope_names AS names FROM policy_rules WHERE policy_version_id = $1', [v.id]);
    check('a rule from an eth1 template stays on eth1 in a version for all interfaces', r.follows === false && r.type === 'INTERFACE_NAME' && r.names.join() === 'eth1', r);
    ok(await op('POST', `/policy-versions/${v.id}/rules/from-templates`, { templateIds: [t.id] }).catch((e) => e));
    check('adding the template again adds nothing', (await q('SELECT 1 FROM policy_rules WHERE policy_version_id = $1', [v.id])).length === 1);
  }

  console.log('Deployment approvals and scope (B8, B9, B10, A1)');
  await q(`UPDATE system_settings SET value = 'ssh' WHERE key = 'deployment_executor'`);
  await q(`INSERT INTO system_settings (key, value) VALUES ('deployment_executor', 'ssh') ON CONFLICT (key) DO NOTHING`);
  const db = await tag('db'), addonTag = await tag('monitored');
  const h3 = await host('db1', '10.77.0.31'), h4 = await host('db2', '10.77.0.32');
  await q('INSERT INTO host_tags (host_id, tag_id) VALUES ($1, $3), ($2, $3)', [h3, h4, db]);
  const main = await policy('db policy', { scopeTagId: db }), addon = await policy('monitoring', { scopeTagId: addonTag, isAddon: true }, '9100');
  // An earlier success on every host: no readiness check over SSH.
  const past = async (versionId, hosts, extra = {}) => {
    const [d] = await q(`INSERT INTO deployments (policy_version_id, mode, target_query, status, finished_at, expires_at) VALUES ($1, 'FULL', '{}', 'SUCCEEDED', now(), $2) RETURNING id`, [versionId, extra.expiresAt ?? null]);
    for (const h of hosts) await q(`INSERT INTO deployment_hosts (deployment_id, host_id, status, started_at, finished_at, applied_at, applied_addon_version_ids) VALUES ($1, $2, 'SUCCEEDED', now(), now(), now(), '{}')`, [d.id, h]);
    return d.id;
  };
  await past(main.versionId, [h1, h2, h3, h4]);
  const create = async (hosts) => ok(await op('POST', '/deployments', { policyVersionId: main.versionId, mode: 'FULL', targetQuery: { hosts, tags: [], vlans: [] } })).deployment;
  {
    const d = await create([h3, h1]);
    check('a host outside the scope needs an approval that names it', d.requires_approval && /web1/.test(d.approval_reason) && d.out_of_scope_host_ids.join() === h1, d);
    await q('DELETE FROM host_tags WHERE host_id = $1 AND tag_id = $2', [h3, db]);
    const r = await appr('POST', `/deployments/${d.id}/approve`, { expectedApprovalReason: d.approval_reason });
    check('approving is refused when another host left the scope meanwhile, and the reason is updated', r.status === 409 && r.body.error === 'approval_scope_changed' && /db1/.test(r.body.approvalReason), r);
    check('... nothing was approved', (await q('SELECT approved_by FROM deployments WHERE id = $1', [d.id]))[0].approved_by === null);
    const stale = await appr('POST', `/deployments/${d.id}/approve`, { expectedApprovalReason: d.approval_reason });
    check('an approver who still sees the old reason is refused too', stale.status === 409 && stale.body.error === 'approval_scope_changed', stale);
    const again = await appr('POST', `/deployments/${d.id}/approve`, { expectedApprovalReason: r.body.approvalReason });
    check('approving with the updated reason works and covers both hosts', again.status === 200 && (await q('SELECT approved_out_of_scope_host_ids AS ids FROM deployments WHERE id = $1', [d.id]))[0].ids.sort().join() === [h1, h3].sort().join(), again);
    // Created before the migration: no list, the reason text is compared.
    await q('UPDATE deployments SET approved_by = NULL, approved_at = NULL, out_of_scope_host_ids = NULL WHERE id = $1', [d.id]);
    check('a deployment from before the migration can still be approved', (await appr('POST', `/deployments/${d.id}/approve`, {})).status === 200);
    await q(`UPDATE deployments SET status = 'CANCELLED' WHERE id = $1`, [d.id]);
    await q('INSERT INTO host_tags (host_id, tag_id, assigned_at) VALUES ($1, $2, now() - interval \'1 day\')', [h3, db]);
  }
  {
    // db1 has been under the add-on since before its approval, so the deployment records it.
    await q('INSERT INTO host_tags (host_id, tag_id, assigned_at) VALUES ($1, $2, now() - interval \'1 day\')', [h3, addonTag]);
    const d = await create([h3, h4]);
    check('hosts in scope need no approval', d.requires_approval === false, d.approval_reason);
    check('the deployment records the add-on policy', d.addon_policy_version_ids.join() === addon.versionId);
    // Between the check at Start and the compile, db2 comes under the add-on.
    if (!(await deployments.claimDeploymentForStart(d.id, ['QUEUED']))) throw new Error('claim failed');
    await q('INSERT INTO host_tags (host_id, tag_id) VALUES ($1, $2)', [h4, addonTag]);
    await deployments.executeDeploymentStart(d.id);
    const rows = Object.fromEntries((await q('SELECT host_id, status, message, started_at, applied_backend FROM deployment_hosts WHERE deployment_id = $1', [d.id])).map((r) => [r.host_id, r]));
    check('a host tagged into an add-on after the check is not deployed', rows[h4].status === 'FAILED' && /needs an approval/.test(rows[h4].message) && !rows[h4].started_at, rows[h4]);
    check('... the other host of the run goes ahead', !!rows[h3].started_at && !/needs an approval/.test(rows[h3].message ?? ''), rows[h3]);
    check('the backend the rules were compiled for is recorded when the host starts', rows[h3].applied_backend === 'nftables', rows[h3]);
    await q('DELETE FROM host_tags WHERE tag_id = $1', [addonTag]);
  }
  {
    // Automatic update: db1 runs a temporary policy, db2 does not. (The template columns are set by hand.)
    await q(`UPDATE policy_sets SET blueprint_id = (SELECT id FROM project_blueprints LIMIT 1) WHERE id = $1`, [main.setId]);
    await past(main.versionId, [h3], { expiresAt: new Date(Date.now() + 3600e3) });
    const d = await create([h3, h4]);
    await q('UPDATE deployments SET automatic_update = true WHERE id = $1', [d.id]);
    // The recorded add-ons of the earlier runs are what the new run records.
    if (!(await deployments.claimDeploymentForStart(d.id, ['QUEUED']))) throw new Error('claim failed');
    await deployments.executeDeploymentStart(d.id);
    const rows = Object.fromEntries((await q('SELECT host_id, status, message, started_at FROM deployment_hosts WHERE deployment_id = $1', [d.id])).map((r) => [r.host_id, r]));
    check('automatic update: a host with a temporary policy is left out', rows[h3].status === 'FAILED' && /Automatic update stopped/.test(rows[h3].message) && !rows[h3].started_at, rows[h3]);
    check('... and does not stop the other hosts', !!rows[h4].started_at, rows[h4]);
    check('... every execution run is closed', (await q('SELECT 1 FROM execution_runs WHERE finished_at IS NULL')).length === 0);
    check('... and the deployment has ended', !['RUNNING', 'QUEUED'].includes((await q('SELECT status FROM deployments WHERE id = $1', [d.id]))[0].status));
  }

  // ================================================================ low severity findings of the same audit ========
  const version = async (setId, number, status = 'APPROVED', extra = {}) => (await q(
    `INSERT INTO policy_versions (policy_set_id, version_number, status, interface_scope_type, interface_scope_names) VALUES ($1, $2, $3, $4, $5) RETURNING id`,
    [setId, number, status, extra.scope ?? 'ALL_INTERFACES', extra.names ?? null]))[0].id;
  const addRule = (versionId, ports, extra = {}) => q(
    `INSERT INTO policy_rules (policy_version_id, order_index, direction, action, protocol, ports, source_type, source_value, log_mode, use_policy_interface_scope, interface_scope_type, interface_scope_names)
     VALUES ($1, $2, $3, 'ALLOW', $4, $5, $6, $7, 'NONE', $8, $9, $10)`,
    [versionId, extra.order ?? 1, extra.direction ?? 'IN', extra.protocol ?? 'tcp', ports, extra.type ?? 'CIDR', extra.source ?? '10.0.0.0/24', !extra.names, extra.names ? 'INTERFACE_NAME' : null, extra.names ?? null]);
  const deployment = async (versionId, status, hosts, extra = {}) => {
    const [d] = await q(`INSERT INTO deployments (policy_version_id, mode, target_query, status, created_at, finished_at, expires_at, expiry_action) VALUES ($1, 'CANARY', '{}', $2, now() - $3::interval, NULL, $4, $5) RETURNING id`, [versionId, status, extra.age ?? '0 days', extra.expiresAt ?? null, extra.expiryAction ?? 'NOTIFY_ONLY']);
    for (const [id, st, applied] of hosts) await q(`INSERT INTO deployment_hosts (deployment_id, host_id, status, applied_at, finished_at) VALUES ($1, $2, $3, now() - $4::interval, now() - $4::interval)`, [d.id, id, st, applied ?? '0 days']);
    return d.id;
  };
  const low = ok(await op('POST', '/policy-sets', { name: 'low findings', scopeType: 'TAG', scopeTagId: web })).policySet.id;

  console.log('Rollout positions after a pause (L1)');
  {
    const ids = [await host('r1', '10.78.0.1'), await host('r2', '10.78.0.2'), await host('r3', '10.78.0.3')];
    const d = await deployment(await version(low, 1), 'PAUSED', [[ids[0], 'SUCCEEDED'], [ids[1], 'PENDING'], [ids[2], 'FAILED', '1 day']]);
    const { positionOf, failures } = await deployments.rolloutPositions(d, [ids[1]], []);
    check('hosts keep their place in hostname order, whenever they finished', ids.map((i) => positionOf.get(i)).join() === '0,1,2', [...positionOf]);
    check('a host that failed earlier counts at its own place, not as the canary', failures.length === 1 && failures[0].position === 2, failures);
    await q('DELETE FROM deployments WHERE id = $1', [d]);
  }

  console.log('Deployments that can never start (L5)');
  {
    const v = await version(low, 2), past1 = new Date(Date.now() - 60e3);
    const waiting = await deployment(v, 'QUEUED', [[h1, 'PENDING']], { expiresAt: past1 });
    const applied = await deployment(v, 'PAUSED', [[h1, 'SUCCEEDED'], [h2, 'PENDING']], { expiresAt: past1 });
    const later = await deployment(v, 'QUEUED', [[h1, 'PENDING']], { expiresAt: new Date(Date.now() + 3600e3) });
    await deployments.failExpiredUnstarted();
    const st = Object.fromEntries((await q('SELECT id, status FROM deployments WHERE id = ANY($1::uuid[])', [[waiting, applied, later]])).map((r) => [r.id, r.status]));
    check('a queued deployment past its expiry is closed', st[waiting] === 'FAILED', st);
    check('... one with rules on a host is left to the expiry job, one still valid stays', st[applied] === 'PAUSED' && st[later] === 'QUEUED', st);
    await q('DELETE FROM deployments WHERE id = ANY($1::uuid[])', [[waiting, applied, later]]);
  }

  console.log('A cancelled expiry revert (L3)');
  {
    const v = await version(low, 30), expired = await deployment(v, 'EXPIRED', [[h1, 'SUCCEEDED']], { expiryAction: 'REVERT' });
    await q(`UPDATE deployments SET expired = true, expiry_started_at = now(), expiry_outcome = '{"result":"REVERT_QUEUED"}' WHERE id = $1`, [expired]);
    await q(`UPDATE deployment_hosts SET expiry_status = 'REVERT_QUEUED' WHERE deployment_id = $1`, [expired]);
    const revert = await deployment(v, 'CANCELLED', [[h1, 'RUNNING']]);
    await q('UPDATE deployments SET revert_of_deployment_id = $2 WHERE id = $1', [revert, expired]);
    const lock = await load('services/instance-lock.js'); // the recovery asks it whether another process runs a deployment
    await lock.startInstanceLock();
    await deployments.recoverInterruptedDeployments();
    await lock.stopInstanceLock();
    const [r] = await q('SELECT expiry_status, expiry_message FROM deployment_hosts WHERE deployment_id = $1', [expired]);
    check('a host still being deployed when the process stopped gets its revert outcome', r.expiry_status === 'FAILED', r);
    await q('DELETE FROM deployments WHERE id = $1', [revert]); await q('DELETE FROM deployments WHERE id = $1', [expired]);
  }

  console.log('Expiry with a busy host (L6)');
  {
    const expiry = await load('services/deployment-expiry.js');
    const { acquireHostLock } = await load('services/host-lock.js');
    const v = await version(low, 3), due = new Date(Date.now() - 60e3);
    const b1 = await host('busy1', '10.78.0.11'), b2 = await host('free1', '10.78.0.12');
    const blocked = await deployment(v, 'SUCCEEDED', [[b1, 'SUCCEEDED'], [b2, 'SUCCEEDED']], { expiresAt: due, expiryAction: 'REMOVE' });
    const other = await deployment(v, 'SUCCEEDED', [[h1, 'SUCCEEDED']], { expiresAt: due });
    const release = await acquireHostLock(b1);
    const tick = expiry.processExpiredDeployments();
    const until = async (f) => { for (let i = 0; i < 60; i++) { if (await f()) return true; await sleep(250); } return false; };
    check('another expired deployment is finished while a host of the first is busy', await until(async () => (await q('SELECT expiry_outcome FROM deployments WHERE id = $1', [other]))[0].expiry_outcome !== null));
    check('... and so is the free host of the same deployment', await until(async () => (await q('SELECT expiry_status FROM deployment_hosts WHERE deployment_id = $1 AND host_id = $2', [blocked, b2]))[0].expiry_status !== null));
    check('... the busy host is still waited for', (await q('SELECT expiry_status FROM deployment_hosts WHERE deployment_id = $1 AND host_id = $2', [blocked, b1]))[0].expiry_status === null);
    check('a second run meanwhile takes nothing twice', (await expiry.processExpiredDeployments()) === 0);
    await release();
    await tick;
    check('... and is processed once it is free', (await q('SELECT expiry_outcome FROM deployments WHERE id = $1', [blocked]))[0].expiry_outcome !== null);
  }

  console.log('Drift and staleness status (L2, L4)');
  {
    const v = await version(low, 4), x = await host('drift1', '10.78.0.21');
    await deployment(v, 'SUCCEEDED', [[x, 'SUCCEEDED']]);
    await q(`INSERT INTO host_drift_status (host_id, status) VALUES ($1, 'drifted')`, [x]);
    const { listDriftStatus } = await load('services/drift-monitor.js');
    const listed = async () => (await listDriftStatus()).some((r) => r.hostId === x);
    check('a drifted host is listed', await listed());
    await q('UPDATE hosts SET enabled = false WHERE id = $1', [x]);
    check('... no longer once it is disabled', !(await listed()));
    const { runStalenessCheck } = await load('services/policy-staleness.js');
    const good = await deployment(v, 'SUCCEEDED', [[h2, 'SUCCEEDED']]);
    const row = (hostId, deploymentId) => ({ hostId, deploymentId, hostname: 'h', policySetName: 'p', versionNumber: 1, status: 'current', appliedHash: 'a', expectedHash: 'a', message: null });
    await runStalenessCheck({ compute: async () => [row('00000000-0000-4000-8000-000000000001', good), row(h2, good)] });
    check('a host deleted during the check does not cost the others their result', (await q('SELECT 1 FROM host_policy_staleness WHERE host_id = $1', [h2])).length === 1);
  }

  console.log('Policy versions (L11, L12, L13, L17)');
  {
    const a = await version(low, 5), b = await version(low, 6, 'APPROVED', { scope: 'INTERFACE_NAME', names: ['eth1'] });
    await addRule(a, '80'); await addRule(b, '80', { names: ['eth0'] });
    const diff = ok(await op('GET', `/policy-versions/${b}/diff?fromVersionId=${a}`));
    check('the version diff shows a changed interface scope', diff.to.interface_scope_names.join() === 'eth1' && diff.rulesFrom[0].interface_scope_names === null && diff.rulesTo[0].interface_scope_names.join() === 'eth0', diff);
    const { isDeploymentHighRisk } = await load('services/high-risk.js');
    const wide = async (n, ports) => { const v = await version(low, n); await addRule(v, ports, { source: '0.0.0.0/0' }); return v; };
    const params = (policyVersionId, basePolicyVersionId) => ({ policyVersionId, basePolicyVersionId, targetCount: 1 });
    const m = await wide(7, '40000-46000'), base2 = await wide(8, '50000-56000');
    const alone = await isDeploymentHighRisk(params(m, null)), both = await isDeploymentHighRisk(params(m, base2));
    check('ports split over a policy and its base count together', !alone.highRisk && both.highRisk && /together open/.test(both.reasons.join()), { alone, both });
    const draft = ok(await op('POST', `/policy-sets/${low}/versions`, { interfaceScopeType: 'ALL_INTERFACES' })).version.id;
    await q(`CREATE FUNCTION no_audit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.action IN ('POLICY_VERSION_DELETE', 'POLICY_VERSION_ARCHIVE', 'POLICY_SUBMIT_APPROVAL', 'POLICY_SUBMIT') THEN RAISE EXCEPTION 'audit is down'; END IF; RETURN NEW; END $$`);
    await q('CREATE TRIGGER no_audit BEFORE INSERT ON audit_events FOR EACH ROW EXECUTE FUNCTION no_audit()');
    const sub = await op('POST', `/policy-versions/${draft}/submit-approval`, { allowEmpty: true });
    const del = await op('DELETE', `/policy-versions/${draft}`), arch = await op('POST', `/policy-versions/${a}/archive`, {});
    await q('DROP TRIGGER no_audit ON audit_events');
    const st = Object.fromEntries((await q('SELECT id, status FROM policy_versions WHERE id = ANY($1::uuid[])', [[draft, a]])).map((r) => [r.id, r.status]));
    check('without its audit event nothing is submitted, deleted or archived', [sub, del, arch].every((r) => r.status === 500) && st[draft] === 'DRAFT' && st[a] === 'APPROVED', { st, codes: [sub.status, del.status, arch.status] });
    check('archive and delete work and are audited', (await op('POST', `/policy-versions/${a}/archive`, {})).status === 200 && (await op('DELETE', `/policy-versions/${draft}`)).status === 200
      && (await q(`SELECT 1 FROM audit_events WHERE entity_id = ANY($1::text[]::uuid[]) AND action IN ('POLICY_VERSION_ARCHIVE', 'POLICY_VERSION_DELETE')`, [[a, draft]])).length === 2);
    // h2 ran version 9 last, although the deployment of version 10 was created later.
    const v9 = await version(low, 9), v10 = await version(low, 10), z = await host('active1', '10.78.0.31');
    await deployment(v9, 'SUCCEEDED', [[z, 'SUCCEEDED', '1 hour']], { age: '3 days' });
    await deployment(v10, 'SUCCEEDED', [[z, 'SUCCEEDED', '1 day']], { age: '2 days' });
    const vs = ok(await op('GET', `/policy-sets/${low}/versions`)).versions;
    const n = (id) => vs.find((x) => x.id === id).active_host_count;
    check('the active host count follows what reached the host last', n(v9) === 1 && n(v10) === 0, [n(v9), n(v10)]);
  }

  console.log('Excessive rules (L19)');
  {
    const v = await version(low, 11, 'DEPLOYED');
    await addRule(v, null, { direction: 'OUT', protocol: 'any', source: '0.0.0.0/0' });
    const old = await host('old1', '10.78.0.41'), gone = await host('old2', '10.78.0.42');
    await deployment(v, 'SUCCEEDED', [[old, 'SUCCEEDED', '1 day']], { age: '200 days' });
    const d = await deployment(v, 'SUCCEEDED', [[gone, 'SUCCEEDED', '200 days']], { age: '200 days' });
    await q(`UPDATE deployment_hosts SET expiry_status = 'REMOVED' WHERE deployment_id = $1`, [d]);
    const text = JSON.stringify((await (await load('services/excessive-rules-audit.js')).runExcessiveRulesAudit()).findings.filter((f) => /low findings|old1|old2/.test(JSON.stringify(f))).filter((f) => /any|days/i.test(JSON.stringify(f))));
    check('no old-policy finding for rules applied yesterday or removed again', !/old1|old2/.test(text), text);
  }

  console.log('Project template baselines, discovery, Kubernetes (L14, L15, L21)');
  {
    const bp = ok(await op('GET', '/project-blueprints'));
    const id = (bp.blueprints ?? bp.projectBlueprints ?? bp)[0].id;
    const body = JSON.stringify(ok(await op('GET', `/project-blueprints/${id}`)));
    check('an add-on policy is not offered as a baseline', body.includes('low findings') && !body.includes('"monitoring"'));
    const [vl] = await q(`INSERT INTO vlans (name, vlan_tag, subnet) VALUES ('scan', 77, '192.168.77.0/30') RETURNING id`);
    const { resolveTargets } = await load('services/discovery.js');
    const t = [{ name: 't', cidrs: [], addresses: [], ipRanges: [], networks: [], vlanIds: [vl.id], sshCredentialId: null, sshPort: 22 }];
    const count = async (subnets) => (await resolveTargets(t, { strictVlans: false, subnets })).uniqueAddressCount;
    const before = await count({ [vl.id]: '192.168.77.0/30' });
    await q(`UPDATE vlans SET subnet = '192.168.78.0/28' WHERE id = $1`, [vl.id]);
    check('a run scans the approved subnet, not one edited after the check', before > 0 && (await count({ [vl.id]: '192.168.77.0/30' })) === before && (await count(undefined)) !== before, before);
  }

  console.log('IoT device update (L22)');
  {
    const [vl] = await q(`INSERT INTO vlans (name, vlan_tag) VALUES ('cams', 88) RETURNING id`);
    const g1 = await host('igw1', '10.78.0.51'), g2 = await host('igw2', '10.78.0.52');
    const gwTag = (await q(`SELECT id FROM tags WHERE name = 'iot-gateway'`))[0]?.id;
    if (gwTag) await q('INSERT INTO host_tags (host_id, tag_id) VALUES ($1, $3), ($2, $3)', [g1, g2, gwTag]);
    const a = ok(await op('POST', '/iot-assets', { name: 'cam-9', assetType: 'camera', ipAddress: '192.168.88.9', vlanId: vl.id, gatewayIds: [g1] })).asset;
    ok(await op('PUT', `/iot-assets/${a.id}`, { description: 'x' }));
    const now = async () => { const [r] = await q(`SELECT vlan_id, (SELECT array_agg(host_id::text) FROM iot_asset_gateways WHERE asset_id = a.id) AS gws FROM iot_assets a WHERE id = $1`, [a.id]); return r; };
    let r = await now();
    check('an update keeps the VLAN and gateways it does not mention', r.vlan_id === vl.id && r.gws.join() === g1, r);
    ok(await op('PUT', `/iot-assets/${a.id}`, { vlanId: null, gatewayIds: [g2] }));
    r = await now();
    check('vlanId null clears the VLAN, gatewayIds replaces the gateways', r.vlan_id === null && r.gws.join() === g2, r);
  }

  console.log('Removing the demo data (L23)');
  {
    const sql = await import('node:fs').then((fs) => ['demo-data.sql', 'demo-remove.sql'].map((f) => fs.readFileSync(join(root, 'packages/db/demo', f), 'utf8')));
    await pool.query(sql[0]);
    const names = (await q(`SELECT id, name FROM tags WHERE is_system = false ORDER BY name`)).filter((t) => t.id.startsWith('cccccccc-0000-4000-8000-') && t.name !== 'web');
    const keep = names[0];
    await addRule(await version(low, 12, 'DRAFT'), '80', { type: 'TAG', source: keep.id });
    await pool.query(sql[1]);
    const left = (await q('SELECT id FROM tags WHERE id = ANY($1::uuid[])', [names.map((t) => t.id)])).map((t) => t.id);
    check('a demo tag that a rule of yours uses stays, the others go', names.length > 1 && left.join() === keep.id, { names: names.length, left });
  }

  console.log('Deactivated accounts (B3)');
  {
    await q(`INSERT INTO api_tokens (user_id, name, token_hash, token_prefix, scope, expires_at) VALUES ($1, 't', 'hash-1', 'sgm_x', 'full', now() + interval '1 day')`, [op.id]).catch(async (e) => { throw new Error(`api_tokens fixture: ${e.message}`); });
    ok(await admin('PUT', `/admin/users/${op.id}`, { isActive: false }));
    ok(await admin('PUT', `/admin/users/${op.id}`, { isActive: true }));
    check('API tokens stay revoked when the account is reactivated', (await q('SELECT revoked_at FROM api_tokens WHERE user_id = $1', [op.id]))[0].revoked_at !== null);
    const [e] = await q(`SELECT metadata FROM audit_events WHERE action = 'USER_UPDATE' AND entity_id = $1 ORDER BY timestamp LIMIT 1`, [op.id]);
    check('... and the audit event says so', e?.metadata.apiTokensRevoked === 1, e);
  }

  console.log('IoT coverage (B17, B18)');
  {
    const [vlan] = await q(`INSERT INTO vlans (name, vlan_tag, subnet) VALUES ('ot', 40, '192.168.40.0/24') RETURNING id`);
    const gw = await host('gw1', '10.77.0.50');
    const [v] = await q(`INSERT INTO policy_versions (policy_set_id, version_number, status, interface_scope_type) VALUES ($1, 90, 'DEPLOYED', 'ALL_INTERFACES') RETURNING id`, [main.setId]);
    await q(`INSERT INTO policy_rules (policy_version_id, order_index, direction, action, protocol, ports, source_type, source_value, destination_type, destination_value, log_mode) VALUES ($1, 1, 'FORWARD', 'ALLOW', 'tcp', '502', 'CIDR', '10.1.0.0/24', 'VLAN', $2, 'NONE')`, [v.id, vlan.id]);
    const asset = async (n, ip) => { const [a] = await q(`INSERT INTO iot_assets (name, asset_type, ip_address, criticality, updated_at) VALUES ($1, 'plc', $2, 'high', now() - interval '3 hours') RETURNING id`, [n, ip]); await q(`INSERT INTO iot_asset_gateways (asset_id, host_id, assigned_at) VALUES ($1, $2, now() - interval '30 minutes')`, [a.id, gw]); };
    await asset('plc-in', '192.168.40.7');
    await asset('plc-out', '192.168.41.7');
    const [d] = await q(`INSERT INTO deployments (policy_version_id, mode, target_query, status) VALUES ($1, 'FULL', '{}', 'SUCCEEDED') RETURNING id`, [v.id]);
    await q(`INSERT INTO deployment_hosts (deployment_id, host_id, status, started_at, finished_at, compiled_at) VALUES ($1, $2, 'SUCCEEDED', now() - interval '50 minutes', now(), now() - interval '1 hour')`, [d.id, gw]);
    const { computeIotCoverage } = await load('services/iot-coverage.js');
    const by = async () => Object.fromEntries((await computeIotCoverage()).assets.map((a) => [a.name, a]));
    let c = await by();
    check('a device with an address in the VLAN subnet is matched without a VLAN membership', c['plc-in'].rules.length === 1 && c['plc-out'].rules.length === 0, c);
    check('assigned after the rules were compiled: pending, although the gateway finished later', c['plc-in'].state === 'PENDING_DEPLOY', c['plc-in'].state);
    await q('UPDATE deployment_hosts SET compiled_at = now() - interval \'10 minutes\' WHERE deployment_id = $1', [d.id]);
    c = await by();
    check('compiled after the assignment: protected', c['plc-in'].state === 'PROTECTED', c['plc-in'].state);
  }

  console.log('Compliance report (B19, B20)');
  {
    // 600 managed hosts sort before the only unmanaged one.
    await q(`INSERT INTO hosts (hostname, mgmt_ip) SELECT 'a-' || lpad(i::text, 4, '0'), ('10.90.' || i / 250 || '.' || i % 250 + 1)::inet FROM generate_series(1, 600) i`);
    const [d] = await q(`INSERT INTO deployments (policy_version_id, mode, target_query, status, finished_at) VALUES ($1, 'FULL', '{}', 'SUCCEEDED', now()) RETURNING id`, [main.versionId]);
    await q(`INSERT INTO deployment_hosts (deployment_id, host_id, status, finished_at, applied_at) SELECT $1, id, 'SUCCEEDED', now(), now() FROM hosts WHERE hostname LIKE 'a-%'`, [d.id]);
    await host('zz-unmanaged', '10.99.0.1');
    const [cl] = await q(`INSERT INTO k8s_clusters (name, api_server_url) VALUES ('c1', 'https://k8s.test') RETURNING id`);
    await q(`INSERT INTO k8s_network_policies (cluster_id, namespace, policy_name, manifest, status, live_state) VALUES ($1, 'ns', 'gone', '{}', 'APPLIED', 'MISSING'), ($1, 'ns', 'removed', '{}', 'REMOVED', 'MISSING')`, [cl.id]);
    const report = await load('services/compliance-report.js');
    const p = { frameworks: [...report.FRAMEWORK_IDS], from: new Date(Date.now() - 864e5), to: new Date(), staleDays: 90, reviewDays: 180, credentialMaxAgeDays: 365, inactiveUserDays: 90, liveDrift: false };
    const ev = await report.collectEvidence(p);
    check('an unmanaged host after the first 500 is listed', ev.inventory.unmanagedHosts.rows.some((h) => h.hostname === 'zz-unmanaged'), ev.inventory.unmanagedHosts);
    check('a policy that is missing in the cluster counts as drift, a removed one does not', ev.kubernetes.driftedPolicies === 1, ev.kubernetes);
    check('... and the metric needs attention', report.buildMetrics(ev, p).k8s_drift.status === 'attention');
  }

  console.log('SIEM forwarding gap (B21)');
  {
    await q(`INSERT INTO system_settings (key, value) VALUES ('siem_forwarding_since', (now() - interval '40 days')::text) ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value`);
    await q(`INSERT INTO audit_events (action, entity_type, entity_id, metadata, timestamp) VALUES ('X', 'x', gen_random_uuid(), '{}', date_trunc('second', now() - interval '10 days') + interval '0.123456 seconds')`);
    const { checkForwardingGap } = await load('services/siem-audit-listener.js');
    for (let i = 0; i < 3; i++) await checkForwardingGap();
    const n = (await q(`SELECT count(*)::int AS n FROM audit_events WHERE action = 'SIEM_FORWARDING_GAP'`))[0].n;
    check('one gap is reported once', n === 1, n);
  }

  console.log('SIEM forwarding after the primary role was lost and won again (A3)');
  {
    const received = [];
    const collector = net.createServer((s) => { s.on('error', () => {}); s.on('data', (d) => received.push(d.toString())); });
    const siemPort = await new Promise((r) => collector.listen(0, '127.0.0.1', () => r(collector.address().port)));
    await q(`INSERT INTO integrations (name, type, provider, config, enabled) VALUES ('siem', 'siem', 'syslog', $1, true)`, [JSON.stringify({ host: '127.0.0.1', port: siemPort, protocol: 'tcp' })]);
    const siem = await load('services/siem-audit-listener.js');
    siem.startSiemAuditListener();
    await sleep(500);
    void siem.stopSiemAuditListener(); // started again before the stop has finished
    siem.startSiemAuditListener();
    await sleep(1500);
    await q(`INSERT INTO audit_events (action, entity_type, entity_id, metadata) VALUES ('AFTER_RESTART', 'x', gen_random_uuid(), '{}')`);
    for (let i = 0; i < 40 && !received.some((d) => /AFTER_RESTART/.test(d)); i++) await sleep(250);
    check('an event after the restart is forwarded', received.some((d) => /AFTER_RESTART/.test(d)), received.length);
    await siem.stopSiemAuditListener();
    await q(`INSERT INTO audit_events (action, entity_type, entity_id, metadata) VALUES ('WHILE_STOPPED', 'x', gen_random_uuid(), '{}')`);
    await sleep(1000);
    check('nothing is forwarded while stopped', !received.some((d) => /WHILE_STOPPED/.test(d)));
    collector.close();
  }
} catch (e) {
  check('the test ran to the end', false, e.stack ?? String(e));
} finally {
  server?.close();
  await pool?.end().catch(() => {});
  docker('rm', '-f', '-v', name);
  rmSync(bundles, { recursive: true, force: true });
}
console.log(`\n[audit-2026-12-28] ${results.filter(Boolean).length}/${results.length} checks passed`);
process.exit(results.every(Boolean) ? 0 : 1);
