// Regression tests for deep audit round 6, area F (audit trail, SIEM, notifications, compliance reports, dashboard,
// backup). Runs against the built API (apps/api/dist, or SEGMENTRA_API_DIST) with the database pool mocked; no
// PostgreSQL needed. Outbound traffic goes only to listeners this test opens on 127.0.0.1.
import assert from 'node:assert/strict';
import dgram from 'node:dgram';
import http from 'node:http';
import net from 'node:net';
import { test } from 'node:test';

process.env.NODE_ENV = 'test';
process.env.DATABASE_URL = 'postgres://localhost/segmentra_test';
process.env.JWT_SECRET = 'test-only-secret-with-at-least-32-characters';
process.env.SEGMENTRA_KEK_B64 = Buffer.alloc(32, 1).toString('base64');
process.env.CORS_ORIGIN = '';

const distBase = process.env.SEGMENTRA_API_DIST
  ? new URL(`file://${process.env.SEGMENTRA_API_DIST.replace(/\/?$/, '/')}`)
  : new URL('../apps/api/dist/', import.meta.url);
const dist = (p) => new URL(p, distBase).href;
const { pool } = await import(dist('db/pool.js'));
const siem = await import(dist('services/siem-forwarder.js'));
const listener = await import(dist('services/siem-audit-listener.js'));
const safeHttp = await import(dist('lib/safe-http.js'));
const configSecrets = await import(dist('services/config-secrets.js'));
const report = await import(dist('services/compliance-report.js'));
const backup = await import(dist('services/backup.js'));
const notifications = await import(dist('services/notifications.js'));
const dashboard = await import(dist('routes/dashboard.js'));
const threatIntel = await import(dist('services/threat-intel-abuseipdb.js'));
const audit = await import(dist('services/audit.js'));

async function withPool(handler, fn) {
  const orig = pool.query;
  const seen = [];
  pool.query = async (sql, params) => { seen.push({ sql: String(sql), params: params ?? [] }); return (await handler(String(sql), params ?? [])) ?? { rows: [], rowCount: 0 }; };
  try { return await fn(seen); } finally { pool.query = orig; }
}
const withPrivateDestinations = async (fn) => {
  const prev = process.env.SEGMENTRA_ALLOW_PRIVATE_WEBHOOKS;
  process.env.SEGMENTRA_ALLOW_PRIVATE_WEBHOOKS = 'true';
  try { return await fn(); } finally { if (prev === undefined) delete process.env.SEGMENTRA_ALLOW_PRIVATE_WEBHOOKS; else process.env.SEGMENTRA_ALLOW_PRIVATE_WEBHOOKS = prev; }
};

// ---------- F-03 / F-04 / F-12a: syslog message ----------

test('syslog: TIMESTAMP is the event time, eventId and sourceIp are included, the historical prefix is kept', () => {
  const msg = siem.buildSyslogMessage({
    id: '11111111-2222-4333-8444-555555555555', timestamp: new Date('2026-01-02T03:04:05.678Z'), ipAddress: '192.0.2.9',
    action: 'LOGIN_FAILED', actorUsername: 'alice', entityType: 'user', entityId: 'e1', metadata: { username: 'alice' },
  }, {});
  assert.ok(msg.startsWith('<110>1 2026-01-02T03:04:05.678Z segmentra segmentra-audit - - [audit@segmentra action="LOGIN_FAILED" actor="alice" entityType="user" entityId="e1" eventId="11111111-2222-4333-8444-555555555555" sourceIp="192.0.2.9"'), msg);
  // The regex used by tests/run-docker-ssh-integration.mjs and scripts/demolab/base.py still matches.
  assert.match(msg, /^<110>1 \S+ segmentra segmentra-audit - - \[audit@segmentra action="([^"]*)" actor="[^"]*" entityType="[^"]*" entityId="([^"]*)"/);
});

test('syslog: control characters in any value can not forge a second message', () => {
  const evil = 'web\n<86>1 2026-11-16T00:00:00Z segmentra segmentra-audit - - [audit@segmentra action="USER_ROLE_CHANGE"] forged\r\x00\x1b[31m\x7f';
  const msg = siem.buildSyslogMessage({ action: 'TAG_CREATE', actorUsername: `bob\nx`, entityType: 'tag', entityId: evil, metadata: { name: evil, nested: { v: evil } } }, {});
  for (const ch of msg) assert.ok(ch.charCodeAt(0) >= 0x20 && ch.charCodeAt(0) !== 0x7f, `no control character in ${JSON.stringify(msg)}`);
  assert.match(msg, /web#012<86>1/);
  assert.equal(siem.neutralizeControlChars('a\tb\x7f'), 'a#011b#177');
});

test('syslog: truncated metadata and long values carry a marker', () => {
  const metadata = Object.fromEntries(Array.from({ length: 13 }, (_, i) => [`k${String(i).padStart(2, '0')}`, i === 0 ? 'x'.repeat(500) : 'v']));
  const msg = siem.buildSyslogMessage({ action: 'POLICY_APPROVE', entityType: 'policy_version', entityId: 'e', metadata }, {});
  assert.match(msg, /k00="x+\.\.\.\(truncated\)"/);
  assert.match(msg, /truncated="3 more metadata keys: k10,k11,k12"/);
});

// ---------- F-12g: SIEM destination check ----------

test('SIEM: loopback / metadata destinations are refused like webhooks (unless private destinations are allowed)', async () => {
  assert.match(siem.siemDestinationError('127.0.0.1'), /not allowed/);
  assert.match(siem.siemDestinationError('169.254.169.254'), /not allowed/);
  assert.match(siem.siemDestinationError('localhost'), /not allowed/);
  assert.match(siem.siemDestinationError('::ffff:127.0.0.1'), /not allowed/);
  assert.equal(siem.siemDestinationError('10.1.2.3'), null);
  assert.equal(siem.siemDestinationError('siem.example.internal'), null);
  await assert.rejects(siem.sendEventToSiem({ host: '127.0.0.1', port: 9, protocol: 'udp' }, { action: 'A', entityType: 'x', entityId: 'y' }), /not allowed/);
  await withPrivateDestinations(async () => assert.equal(siem.siemDestinationError('127.0.0.1'), null));
});

// ---------- F-12h: embedded IPv4 ----------

test('safe-http: IPv4 embedded in IPv6 (compatible, mapped, translated, NAT64, 6to4) is checked as IPv4', () => {
  for (const a of ['::7f00:1', '::127.0.0.1', '::ffff:127.0.0.1', '::ffff:7f00:1', '::ffff:0:127.0.0.1', '::ffff:0:7f00:1', '64:ff9b::127.0.0.1', '64:ff9b::a9fe:a9fe', '2002:7f00:1::', '2002:a9fe:a9fe::1']) {
    assert.equal(safeHttp.isBlockedAddress(a), true, a);
  }
  for (const a of ['2002:0a00:0001::1', '64:ff9b::10.0.0.1', '2001:db8::1', '::ffff:10.0.0.1', '10.0.0.1']) {
    assert.equal(safeHttp.isBlockedAddress(a), false, a);
  }
  assert.equal(safeHttp.embeddedIpv4('2002:c000:0204::1'), '192.0.2.4');
  assert.equal(safeHttp.embeddedIpv4('2001:db8::1'), null);
});

// ---------- F-02: two-phase SIEM delivery ----------

test('SIEM: siem_forwarded_at is set only after a successful send; a failed send releases the claim', async () => {
  const udp = dgram.createSocket('udp4');
  const received = [];
  udp.on('message', (m) => received.push(m.toString('utf8')));
  await new Promise((r) => udp.bind(0, '127.0.0.1', r));
  const udpPort = udp.address().port;
  // A TCP port nobody listens on: the send fails.
  const closed = net.createServer();
  await new Promise((r) => closed.listen(0, '127.0.0.1', r));
  const closedPort = closed.address().port;
  await new Promise((r) => closed.close(r));
  try {
    await withPrivateDestinations(async () => {
      for (const [config, expectSent] of [[{ host: '127.0.0.1', port: udpPort, protocol: 'udp' }, true], [{ host: '127.0.0.1', port: closedPort, protocol: 'tcp' }, false]]) {
        siem.invalidateSiemIntegrationCache();
        const ts = new Date('2026-03-04T05:06:07.000Z');
        await withPool((sql) => {
          if (/FROM integrations WHERE type = 'siem'/.test(sql)) return { rows: [{ id: 'i1', config, config_secret_id: null }] };
          if (/WITH claimed AS/.test(sql)) return { rows: [{ id: '11111111-2222-4333-8444-555555555555', timestamp: ts, ip_address: '198.51.100.7', action: 'LOGIN_SUCCESS', entity_type: 'user', entity_id: 'u1', metadata: {}, actor_username: 'alice' }] };
          return { rows: [], rowCount: 1 };
        }, async (seen) => {
          const sent = await listener.forwardAuditEventById('11111111-2222-4333-8444-555555555555');
          assert.equal(sent, expectSent);
          const claim = seen.find((q) => /WITH claimed AS/.test(q.sql));
          assert.match(claim.sql, /SET siem_claimed_at = now\(\)/);
          assert.doesNotMatch(claim.sql, /siem_forwarded_at = now\(\)/, 'claiming does not mark the event forwarded');
          assert.match(claim.sql, /siem_claimed_at < now\(\) - make_interval\(secs => \$2\)/, 'a stale claim can be taken over');
          const after = seen.slice(seen.indexOf(claim) + 1).map((q) => q.sql).join('\n');
          if (expectSent) assert.match(after, /SET siem_forwarded_at = now\(\), siem_claimed_at = NULL/);
          else {
            assert.doesNotMatch(after, /siem_forwarded_at = now\(\)/);
            assert.match(after, /SET siem_claimed_at = NULL/);
          }
        });
      }
    });
    for (let i = 0; i < 50 && received.length === 0; i++) await new Promise((r) => setTimeout(r, 10));
    assert.equal(received.length, 1);
    assert.match(received[0], /^<110>1 2026-03-04T05:06:07.000Z .* eventId="11111111-2222-4333-8444-555555555555" sourceIp="198.51.100.7"/);
  } finally {
    udp.close();
    siem.invalidateSiemIntegrationCache();
  }
});

test('SIEM: the sweep also picks up stale claims; stopSiemAuditListener resolves', async () => {
  siem.invalidateSiemIntegrationCache();
  await withPool((sql) => {
    if (/FROM integrations WHERE type = 'siem'/.test(sql)) return { rows: [{ id: 'i1', config: { host: '10.255.255.1', port: 514 }, config_secret_id: null }] };
    return { rows: [] };
  }, async (seen) => {
    await listener.sweepPendingAuditEvents();
    const q = seen.find((x) => /SELECT id FROM audit_events/.test(x.sql));
    assert.match(q.sql, /siem_claimed_at IS NULL OR siem_claimed_at < now\(\)/);
    assert.equal(q.params[2], listener.SIEM_CLAIM_LEASE_SECONDS);
  });
  await listener.stopSiemAuditListener(100);
  siem.invalidateSiemIntegrationCache();
});

// ---------- F-01 helper ----------

test('audit: auditIpFromRequest normalises mapped IPv4 and never returns garbage; auditRequest records actor and IP', async () => {
  assert.equal(audit.auditIpFromRequest({ ip: '::ffff:203.0.113.5' }), '203.0.113.5');
  assert.equal(audit.auditIpFromRequest({ ip: 'fe80::1%eth0' }), 'fe80::1');
  assert.equal(audit.auditIpFromRequest({ ip: 'not-an-ip' }), null);
  assert.equal(audit.auditIpFromRequest({}), null);
  await withPool(() => ({ rows: [] }), async (seen) => {
    await audit.auditRequest({ ip: '::ffff:203.0.113.5', auth: { userId: 'u-1' } }, { action: 'X', entityType: 'y', entityId: 'z', metadata: { a: 1 } });
    assert.deepEqual(seen[0].params, ['u-1', 'X', 'y', 'z', '203.0.113.5', { a: 1 }]);
  });
});

// ---------- F-10: secrets never follow a new destination ----------

test('config secrets: a new destination host needs the secrets re-entered', () => {
  const existing = { url: 'https://hooks.example.com/a', authHeader: 'Bearer TOPSECRET-123456', customHeaders: { 'X-Token': 'abcdef123456' } };
  const moved = { url: 'http://attacker.example/x', authHeader: '••••3456', customHeaders: { 'X-Token': '••••3456' } };
  const merged = configSecrets.mergeChannelConfig(existing, moved);
  const r = configSecrets.secretsKeptForNewDestination('notification_channel', existing, moved, merged);
  assert.equal(r.changed, true);
  assert.deepEqual(r.keptSecrets.sort(), ['authHeader', 'customHeaders.X-Token']);
  // (audit r8) Same host, new path: a new destination too, the secrets must be re-entered. New host with the secret
  // re-entered or cleared: fine.
  const samehost = { url: 'https://hooks.example.com/b' };
  assert.deepEqual(configSecrets.secretsKeptForNewDestination('notification_channel', existing, samehost, configSecrets.mergeChannelConfig(existing, samehost)).keptSecrets, ['authHeader'], 'an omitted customHeaders object is dropped, not kept');
  const reentered = { url: 'http://new.example/x', authHeader: 'Bearer NEW' };
  assert.deepEqual(configSecrets.secretsKeptForNewDestination('notification_channel', existing, reentered, configSecrets.mergeChannelConfig(existing, reentered)).keptSecrets, []);
  const cleared = { url: 'http://new.example/x', authHeader: '' };
  assert.deepEqual(configSecrets.secretsKeptForNewDestination('notification_channel', existing, cleared, configSecrets.mergeChannelConfig(existing, cleared)).keptSecrets, []);
  // Integrations: the SIEM host counts as destination; an AbuseIPDB key with no destination change is kept.
  const ti = { apiKey: 'k-123456789' };
  assert.deepEqual(configSecrets.secretsKeptForNewDestination('integration', ti, { maxResults: 5 }, configSecrets.mergeIntegrationConfig(ti, { maxResults: 5 })).keptSecrets, []);
  const s1 = { host: 'siem-a.example', port: 514, token: 'secret-token-1' };
  assert.deepEqual(configSecrets.secretsKeptForNewDestination('integration', s1, { host: 'siem-b.example', port: 514 }, configSecrets.mergeIntegrationConfig(s1, { host: 'siem-b.example', port: 514 })).keptSecrets, ['token']);
});

// ---------- F-06 / F-07 / F-09: compliance report ----------

function evidence(o = {}) {
  const rows = (r = []) => ({ rows: r, truncated: false });
  return {
    inventory: { hostsTotal: 0, hostsEnabled: 0, managed: 0, unmanaged: 0, stale: 0, byBackend: {}, hosts: rows() },
    policy: { policySets: 0, withApproved: 0, versionsByStatus: {}, notReviewed: rows(), notReviewedCount: 0, reviewDays: 180 },
    changes: { versionsTouched: 0, approvedInPeriod: 0, rejectedInPeriod: 0, highRiskApproved: 0, selfApproved: 0, avgApprovalHours: null, pendingNow: 0, pendingOlderThan7d: 0, rows: rows() },
    deployments: { total: 0, byStatus: {}, withFailedHosts: 0, rollbacks: 0, requiringApproval: 0, failures: rows() },
    posture: { lastScanAt: new Date().toISOString(), scanAgeDays: 1, summary: { critical: 0, high: 0, medium: 0 } },
    audit: { events: 10, actors: 1, firstAt: null, lastAt: null, privilegedEvents: 0, authEvents: 0, authByAction: {}, byAction: [] },
    access: { users: 1, active: 1, roleCounts: { admin: 1 }, admins: 1, ldapEnabled: false, inactiveDays: 90, inactive: rows(), inactiveCount: 0 },
    credentials: { ssh: 0, maxAgeDays: 365, older: rows(), olderCount: 0, all: rows() },
    iot: { assets: 0, gateways: 0, byCriticality: {}, coverage: { summary: { PROTECTED: 0, PENDING_DEPLOY: 0, GATEWAY_NOT_DEPLOYED: 0, NO_IP: 0, NO_GATEWAY: 0 }, zones: [] }, coverageRows: rows(), unprotected: rows(), unprotectedCount: 0, all: rows() },
    kubernetes: { clusters: 0, withCredentials: 0, tlsNotVerified: 0, cniUnknown: 0, policiesByStatus: {}, driftedPolicies: 0 },
    swarm: { nodes: 0, clusters: {}, withPublishedPortEnforcement: 0 },
    drift: null,
    ...o,
  };
}
const params = { frameworks: [...report.FRAMEWORK_IDS], from: new Date(0), to: new Date(), staleDays: 90, reviewDays: 180, credentialMaxAgeDays: 365, inactiveUserDays: 90, liveDrift: false };
const control = (metrics, fw, id) => report.evaluateFramework(report.FRAMEWORKS.find((f) => f.id === fw), metrics).controls.find((c) => c.id === id);

test('compliance report: no hosts and no drift check are never "evidence"', () => {
  const m = report.buildMetrics(evidence(), params);
  assert.equal(m.coverage.status, 'no_data');
  assert.equal(m.coverage.value, null);
  assert.equal(m.stale_hosts.status, 'no_data');
  assert.equal(m.drift.status, 'not_assessed');
  assert.equal(m.iot_coverage.value, null);
  for (const [fw, id] of [['pci-dss-4', '1.2.1'], ['pci-dss-4', '1.3.1'], ['iso-27001-2022', 'A.8.20'], ['iso-27001-2022', 'A.8.22'], ['iso-27001-2022', 'A.8.9'], ['hipaa', '164.312(c)(1)']]) {
    const c = control(m, fw, id);
    assert.ok(['no_data', 'not_assessed'].includes(c.status), `${fw} ${id}: ${c.status}`);
    assert.match(c.gap, /Not assessed/);
  }
  assert.doesNotMatch(report.FRAMEWORKS.find((f) => f.id === 'pci-dss-4').controls.find((c) => c.id === '1.3.1').note, /default-deny/i);
});

test('compliance report: managed hosts + clean drift check give evidence; drift not run keeps 1.3.1 not assessed', () => {
  const ev = evidence({ inventory: { hostsTotal: 2, hostsEnabled: 2, managed: 2, unmanaged: 0, stale: 0, byBackend: {}, hosts: { rows: [], truncated: false } }, policy: { policySets: 1, withApproved: 1, versionsByStatus: {}, notReviewed: { rows: [], truncated: false }, notReviewedCount: 0, reviewDays: 180 } });
  assert.equal(control(report.buildMetrics(ev, params), 'pci-dss-4', '1.3.1').status, 'not_assessed');
  assert.equal(control(report.buildMetrics(ev, params), 'pci-dss-4', '1.2.1').status, 'evidence');
  const withDrift = { ...ev, drift: { checked: 2, counts: { compliant: 2 }, hosts: [] } };
  assert.equal(control(report.buildMetrics(withDrift, params), 'pci-dss-4', '1.3.1').status, 'evidence');
  const zeroChecked = { ...ev, drift: { checked: 0, counts: {}, hosts: [] } };
  assert.equal(report.buildMetrics(zeroChecked, params).drift.status, 'no_data');
});

test('compliance report: audit-logging controls need authentication events, otherwise partial with the gap', () => {
  const noAuth = report.buildMetrics(evidence(), params);
  for (const [fw, id] of [['pci-dss-4', '10.2.1'], ['iso-27001-2022', 'A.8.15'], ['hipaa', '164.312(b)'], ['hipaa', '164.308(a)(1)(ii)(D)']]) {
    const c = control(noAuth, fw, id);
    assert.equal(c.status, 'partial', `${fw} ${id}`);
    assert.match(c.gap, /No authentication events/);
  }
  const withAuth = report.buildMetrics(evidence({ audit: { events: 10, actors: 1, privilegedEvents: 1, authEvents: 3, authByAction: { LOGIN_SUCCESS: 2, LOGIN_FAILED: 1 }, byAction: [] } }), params);
  assert.equal(withAuth.auth_events.status, 'ok');
  assert.equal(control(withAuth, 'pci-dss-4', '10.2.1').status, 'evidence');
  assert.ok(report.AUTH_EVENT_ACTIONS.includes('LOGIN_FAILED') && report.AUTH_EVENT_ACTIONS.includes('MANAGEMENT_VLAN_UPDATE'));
  const summary = report.evaluateFramework(report.FRAMEWORKS[0], noAuth).summary;
  assert.equal(typeof summary.partial, 'number');
  assert.equal(typeof summary.notAssessed, 'number');
});

test('compliance report: keyed HMAC detects a re-hashed forgery; old reports verify as legacy', () => {
  const content = { a: 1, evidence: { audit: { events: 5 } } };
  const row = { content_sha256: report.contentHash(content), content_hmac: report.contentHmac(content) };
  assert.equal(report.verifyReportIntegrity(row, content).verified, true);
  assert.equal(report.verifyReportIntegrity(row, content).legacy, false);
  const forged = { ...content, evidence: { audit: { events: 99999 } } };
  const rehashed = { content_sha256: report.contentHash(forged), content_hmac: row.content_hmac };
  const r = report.verifyReportIntegrity(rehashed, forged);
  assert.equal(r.sha256Matches, true);
  assert.equal(r.verified, false);
  assert.match(r.message, /MISMATCH/);
  const legacy = report.verifyReportIntegrity({ content_sha256: report.contentHash(content), content_hmac: null }, content);
  assert.equal(legacy.verified, true);
  assert.equal(legacy.legacy, true);
  assert.match(legacy.message, /legacy integrity/);
  assert.equal(report.verifyReportIntegrity({ content_sha256: report.contentHash(content), content_hmac: null }, forged).verified, false);
  const now = new Date().toISOString();
  const html = report.renderHtml({ id: 'r1', title: 't', content_sha256: row.content_sha256, created_at: new Date() }, {
    frameworks: [], metrics: [], period: { from: now, to: now }, generatedAt: now, generatedBy: 'x', disclaimer: 'd',
    parameters: { staleDays: 1, reviewDays: 1, inactiveUserDays: 1, credentialMaxAgeDays: 1 }, evidence: evidence(),
  }, legacy);
  assert.match(html, /legacy integrity/);
  assert.match(html, /do not cover the title/);
});

test('compliance report: privileged-event query uses real action names, the audit CSV states its cap and scope', async () => {
  assert.doesNotMatch(report.PRIVILEGED_ACTION_PREFIX_RE, /SYSTEM_|EXECUTOR\b|MANAGEMENT\)/);
  assert.ok(report.PRIVILEGED_ACTIONS.includes('AD_GROUP_ROLE_MAP_ADD'));
  await withPool((sql) => (/FROM audit_events a/.test(sql) ? { rows: [{ timestamp: new Date(0), actor: 'a', action: 'X', entity_type: 'e', entity_id: 'i', ip: null, metadata: {} }] } : { rows: [] }), async (seen) => {
    const csv = await report.csvDataset({ evidence: {} }, 'audit_events', { period_from: new Date(0), period_to: new Date() });
    assert.match(csv, /NOTE: regenerated from the audit log .*not covered by the report SHA-256\/HMAC; 1 events \(limit 20000\)/);
    assert.equal(seen[0].params[2], report.AUDIT_CSV_MAX_ROWS + 1);
  });
});

// ---------- F-08: dashboard ----------

test('dashboard: success rate counts PARTIAL and CANCELLED as finished, not successful', () => {
  assert.equal(dashboard.computeSuccessRate({ succeeded: 1, failed: 0, partial: 3, cancelled: 1 }), 20);
  assert.equal(dashboard.computeSuccessRate({ succeeded: 0, failed: 0, partial: 0, cancelled: 0 }), 0);
  assert.equal(dashboard.computeSuccessRate({ succeeded: 3, failed: 1, partial: 0, cancelled: 0 }), 75);
});

// ---------- F-05 / F-11: backup ----------

const doc = (data) => ({ apiVersion: 'segmentra.io/v1', kind: 'Backup', data: { settings: {}, vlans: [], tags: [], hosts: [], tagRules: [], iotAssets: [], policyTemplates: [], policySets: [], ...data } });
const scope = { type: 'ALL_INTERFACES', roles: null, names: null };
const rule = (o) => ({ orderIndex: 0, direction: 'IN', action: 'ALLOW', protocol: 'tcp', ports: '22', source: { type: 'CIDR', value: '10.0.0.0/8' }, destination: null, logMode: 'NONE', comment: null, usePolicyInterfaceScope: true, interfaceScope: null, ...o });
const set = (name, rules) => ({ name, scope: { type: 'HOST_LIST', hosts: [] }, versions: [{ versionNumber: 1, status: 'DRAFT', interfaceScope: scope, rules }] });

test('backup: duplicate policy set names (case-insensitive) are refused with a clear problem', () => {
  const r = backup.parseBackupDocument(doc({ policySets: [set('ps1', []), set('PS1', [])] }));
  assert.equal(r.document, undefined);
  assert.ok(r.problems.some((p) => /policy set name "ps1" appears more than once/.test(p.message)), JSON.stringify(r.problems));
});

test('backup: rules, hosts, interfaces, IoT addresses and the executor are validated like the API', () => {
  const r = backup.parseBackupDocument(doc({
    settings: { deploymentExecutor: 'evil-exec' },
    hosts: [{ hostname: 'h1; rm', mgmtIp: '0.0.0.0', firewallBackend: 'pf', interfaces: [{ name: 'eth0; touch /tmp/x #', role: 'lan' }, { name: 'eth1', role: 'lan', isPrimary: true }, { name: 'eth1', role: 'lan', isPrimary: true }] }],
    iotAssets: [{ name: 'a', ipAddress: '0.0.0.0/0' }],
    policySets: [set('ps', [rule({ protocol: 'tcp; touch /tmp/pwn1 #' }), rule({ orderIndex: 1, ports: '22"\n' }), rule({ orderIndex: 2, source: { type: 'CIDR', value: '10.0.0.0/8\n' } }), rule({ orderIndex: 3, protocol: 'icmp', ports: '80' }), rule({ orderIndex: 4, comment: 'a"b' })])],
  }));
  assert.equal(r.document, undefined);
  const paths = r.problems.map((p) => p.path);
  for (const p of ['data.settings.deploymentExecutor', 'data.hosts.0.hostname', 'data.hosts.0.mgmtIp', 'data.hosts.0.firewallBackend', 'data.hosts.0.interfaces.0.name', 'data.hosts.0.interfaces.2.name', 'data.hosts.0.interfaces', 'data.iotAssets.0.ipAddress',
    'data.policySets.0.versions.0.rules.0.protocol', 'data.policySets.0.versions.0.rules.1.ports', 'data.policySets.0.versions.0.rules.2.source.value', 'data.policySets.0.versions.0.rules.3', 'data.policySets.0.versions.0.rules.4.comment']) {
    assert.ok(paths.includes(p), `${p} in ${JSON.stringify(paths)}`);
  }
  const ok = backup.parseBackupDocument(doc({ settings: { deploymentExecutor: 'ssh' }, policySets: [set('ps', [rule({}), rule({ orderIndex: 0, ports: '00080' })])] }));
  assert.ok(ok.document, JSON.stringify(ok.problems));
});

test('backup: ties in orderIndex are renumbered stably', () => {
  const { rules, renumbered } = backup.renumberRuleTies([{ id: 'a', orderIndex: 5 }, { id: 'b', orderIndex: 1 }, { id: 'c', orderIndex: 1 }, { id: 'd', orderIndex: 2 }]);
  assert.deepEqual(rules.map((r) => `${r.id}${r.orderIndex}`), ['b1', 'c2', 'd3', 'a5']);
  assert.equal(renumbered, 2);
});

test('backup import: isHighRisk is recomputed, isSystem ignored, importer recorded as editor, ports normalised', async () => {
  const q = async (sql, p) => {
    sql = String(sql);
    if (/^(BEGIN|ROLLBACK|COMMIT)/.test(sql)) return { rows: [] };
    if (/INSERT INTO tags/.test(sql)) return { rows: [{ id: 'tag-1' }] };
    if (/INSERT INTO policy_sets/.test(sql)) return { rows: [{ id: 'set-1' }] };
    if (/INSERT INTO policy_versions/.test(sql)) return { rows: [{ id: 'ver-1' }] };
    if (/SELECT interface_scope_type/.test(sql)) return { rows: [{ interface_scope_type: 'ALL_INTERFACES' }] };
    if (/SELECT action, protocol, ports, source_type/.test(sql)) return { rows: [{ action: 'ALLOW', protocol: 'any', ports: null, source_type: 'CIDR', source_value: '0.0.0.0/0', direction: 'IN' }] };
    return { rows: [] };
  };
  const seen = [];
  const client = { query: async (sql, p) => { seen.push({ sql: String(sql), params: p ?? [] }); return q(sql, p); }, release() {} };
  const origConnect = pool.connect; const origQuery = pool.query;
  pool.connect = async () => client; pool.query = client.query;
  try {
    const parsed = backup.parseBackupDocument(doc({
      tags: [{ name: 'sys', isSystem: true }],
      policySets: [{ ...set('ps', [rule({ protocol: 'any', ports: null, source: { type: 'CIDR', value: '0.0.0.0/0' } }), rule({ orderIndex: 0, ports: '00080' })]), versions: [{ versionNumber: 1, status: 'DRAFT', isHighRisk: false, interfaceScope: scope, rules: [rule({ protocol: 'any', ports: null, source: { type: 'CIDR', value: '0.0.0.0/0' } }), rule({ orderIndex: 0, ports: '00080' })] }] }],
    }));
    assert.ok(parsed.document, JSON.stringify(parsed.problems));
    const result = await backup.importBackup(parsed.document, { dryRun: true, actorUserId: 'importer-1', actorUsername: 'admin' });
    assert.ok(result.warnings.some((w) => /system tag/.test(w)));
    assert.ok(result.warnings.some((w) => /renumbered/.test(w)));
    assert.ok(seen.some((x) => /INSERT INTO tags .*VALUES \(\$1,\$2,false\)/.test(x.sql)), 'is_system never true');
    assert.ok(seen.some((x) => /UPDATE policy_versions SET is_high_risk/.test(x.sql) && x.params[1] === true), 'high risk recomputed');
    assert.ok(seen.some((x) => /INSERT INTO policy_version_editors/.test(x.sql) && x.params[1] === 'importer-1'), 'importer is an editor');
    const ruleInserts = seen.filter((x) => /INSERT INTO policy_rules/.test(x.sql));
    assert.deepEqual(ruleInserts.map((x) => x.params[1]), [0, 1], 'unique order indexes');
    assert.equal(ruleInserts[1].params[5], '80', 'ports normalised');
  } finally {
    pool.connect = origConnect; pool.query = origQuery;
  }
});

// ---------- F-12c / F-12d: notifications ----------

test('notifications: channels are delivered in parallel, a hanging one does not delay the others; transient failures retried once', async () => {
  const hits = [];
  let hangRes = null;
  const server = http.createServer((req, res) => {
    hits.push({ path: req.url, at: Date.now() });
    if (req.url === '/hang') { hangRes = res; return; }
    if (req.url === '/flaky' && hits.filter((h) => h.path === '/flaky').length === 1) { res.writeHead(503); res.end(); return; }
    res.writeHead(200); res.end('ok');
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const base = `http://127.0.0.1:${server.address().port}`;
  const rules = [
    { channel_id: 'c-hang', channel_name: 'hang', channel_type: 'webhook', channel_config: { url: `${base}/hang` }, channel_config_secret_id: null, filter: null },
    { channel_id: 'c-fast', channel_name: 'fast', channel_type: 'webhook', channel_config: { url: `${base}/fast` }, channel_config_secret_id: null, filter: null },
    { channel_id: 'c-flaky', channel_name: 'flaky', channel_type: 'webhook', channel_config: { url: `${base}/flaky` }, channel_config_secret_id: null, filter: null },
  ];
  const updates = [];
  try {
    await withPrivateDestinations(() => withPool((sql, p) => {
      if (/FROM notification_rules nr/.test(sql)) return { rows: rules };
      if (/INSERT INTO notification_log/.test(sql)) return { rows: [{ id: `log-${p[0]}` }] };
      if (/UPDATE notification_log/.test(sql)) updates.push({ id: p[0], at: Date.now(), sent: /SENT/.test(sql) });
      return { rows: [] };
    }, async () => {
      const started = Date.now();
      const done = notifications.sendNotification({ eventType: 'DEPLOYMENT_FAILED', subject: 's', body: {} });
      for (let i = 0; i < 300 && !updates.some((u) => u.id === 'log-c-flaky'); i++) await new Promise((r) => setTimeout(r, 20));
      const fast = updates.find((u) => u.id === 'log-c-fast');
      assert.ok(fast?.sent && fast.at - started < 2000, 'fast channel delivered without waiting for the hanging one');
      const flaky = updates.find((u) => u.id === 'log-c-flaky');
      assert.ok(flaky?.sent, 'a 503 is retried once and then succeeds');
      hangRes?.writeHead(200); hangRes?.end();
      await done;
    }));
  } finally {
    server.close();
  }
  assert.equal(notifications.isRetryableNotificationError(new Error('Webhook returned 404')), false);
  assert.equal(notifications.isRetryableNotificationError(new Error('Webhook returned 502')), true);
  assert.equal(notifications.isRetryableNotificationError(new Error('invalid_webhook_url: blocked')), false);
  assert.equal(notifications.isRetryableNotificationError(new Error('request timed out after 10000ms')), true);
  assert.ok(notifications.NOTIFICATION_EVENT_TYPES.includes('AUDIT_RESTORE_FAILED'));
});

test('notifications: pruneOperationalLogs deletes old rows in batches, keeps the newest scan, never touches audit_events', async () => {
  assert.equal(notifications.operationalLogRetentionDays(undefined), 180);
  assert.equal(notifications.operationalLogRetentionDays('30'), 30);
  assert.equal(notifications.operationalLogRetentionDays('0'), 180);
  let calls = 0;
  await withPool((sql) => {
    calls++;
    if (/DELETE FROM notification_log/.test(sql)) return { rows: [], rowCount: calls === 1 ? 2 : 1 };
    return { rows: [], rowCount: 0 };
  }, async (seen) => {
    const out = await notifications.pruneOperationalLogs({ retentionDays: 10, batchSize: 2 });
    assert.deepEqual(out, { notification_log: 3, integration_events: 0, security_audit_results: 0, discovery_runs: 0 });
    assert.ok(seen.every((q) => !/audit_events|compliance_reports/.test(q.sql)));
    assert.match(seen.find((q) => /security_audit_results/.test(q.sql)).sql, /id <> \(SELECT id FROM security_audit_results ORDER BY created_at DESC/);
    assert.equal(seen[0].params[0], 10);
  });
});

// ---------- F-12f: threat intel settings ----------

test('threat intel: confidenceMinimum / maxResults / expiryDays are validated', () => {
  assert.equal(threatIntel.threatIntelConfigError({ apiKey: 'k' }), null);
  assert.equal(threatIntel.threatIntelConfigError({ confidenceMinimum: 90, maxResults: 100, expiryDays: 7 }), null);
  assert.match(threatIntel.threatIntelConfigError({ confidenceMinimum: '90&limit=1' }), /confidenceMinimum/);
  assert.match(threatIntel.threatIntelConfigError({ maxResults: 0 }), /maxResults/);
  assert.match(threatIntel.threatIntelConfigError({ maxResults: 1e9 }), /maxResults/);
  assert.match(threatIntel.threatIntelConfigError({ autoBlockPolicySetId: 'x' }), /uuid/);
});
