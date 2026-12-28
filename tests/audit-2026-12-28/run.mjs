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
  for (const [at, file, router] of [['/api', 'inventory/index', 'inventoryRouter'], ['/api', 'policies/index', 'policiesRouter'], ['/api/project-blueprints', 'project-blueprints', 'projectBlueprintsRouter'], ['/api/admin', 'admin', 'adminRouter']]) app.use(at, (await load(`routes/${file}.js`))[router]);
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
