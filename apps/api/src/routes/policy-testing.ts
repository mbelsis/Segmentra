import { currentBaseVersionIdOrNull, layeredRuleRows } from '../services/policy-layers.js';
import { addonRowsForHost, loadAddonContext } from '../services/policy-addons.js';
import { Router } from 'express';
import { z } from 'zod';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';

import { pool } from '../db/pool.js';
import { requireAuth, requireRole } from '../middleware/auth.js';
import { analyzePolicyTest, testedRulesHash } from '../services/policy-test-analyzer.js';
import { compileHostPolicy, type RuleDirection } from '@segmentra/compiler';
import { addDestinationSets, compilerDestination, getProtectedDestinations } from '../services/forward-rules.js';
import { getDockerCompileInput } from '../services/swarm.js';
import { isSameProjectRule, sameProjectSets, sourceSetName } from '../services/host-projects.js';
import { acquireHostLock, activeFirewallSession } from '../services/host-lock.js';
import { startAuditSession, deployLogOnlyPolicy, noLogSourceMessage, restoreAuditSession, type AuditLogSource } from '@segmentra/executor';
import { pagedSessionLog, sessionLogPage, sessionLogPageSql, sessionLogSummarySql } from '../services/log-parser.js';
import { collectSessionLog, notifySessionStarted, resolveSessionBackend } from '../services/audit-scheduler.js';
import { getManagementVlanCidrs, isManagementVlanError } from '../services/management-vlan.js';
import { getSshCredentialForHost, type MaterializedSshCredential } from '../services/ssh-credentials.js';
import { createAuditEvent } from '../services/audit.js';
import { SESSION_TRAFFIC_RESTRICTED_MESSAGE, canSeeSessionTraffic, redactSessionLog, redactSessionRow, withoutHostPaths } from '../lib/session-data-access.js';
import {
  ACTIVE_TEST_SESSION_STATUSES,
  recoverInterruptedTestSession,
  buildAuditHost,
  markRestoreFailed,
  restoreAndCollectSession
} from '../lib/policy-test-session.js';

export const policyTestingRouter = Router();
policyTestingRouter.use(requireAuth);

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** ?limit=&offset= for session lists (default 50, at most 200). */
export function listPage(q: Record<string, unknown>): { limit: number; offset: number } {
  const limit = z.coerce.number().int().min(1).max(200).catch(50).parse(q.limit ?? 50);
  const offset = z.coerce.number().int().min(0).max(1_000_000).catch(0).parse(q.offset ?? 0);
  return { limit, offset };
}

// List test sessions. Paginated (?limit=&offset=); never returns the collected logs (raw_log_data holds only a summary
// here: counts, errors, warnings). Logs: GET /sessions/:id (paged) or /sessions/:id/logs.
policyTestingRouter.get('/sessions', requireRole('viewer', 'operator', 'approver', 'admin'), async (req, res) => {
  const hostId = req.query.hostId ? String(req.query.hostId) : null;
  const status = req.query.status ? String(req.query.status) : null;
  if (hostId && !UUID_RE.test(hostId)) return res.status(400).json({ error: 'invalid_host_id' });
  const { limit, offset } = listPage(req.query as Record<string, unknown>);

  let where = `WHERE 1=1`;
  const params: any[] = [];
  if (hostId) {
    params.push(hostId);
    where += ` AND pts.host_id = $${params.length}`;
  }
  if (status) {
    params.push(status);
    where += ` AND pts.status = $${params.length}`;
  }
  const query = `SELECT pts.id, pts.policy_version_id, pts.host_id, pts.status, pts.duration_minutes, pts.started_at,
      pts.scheduled_end_at, pts.completed_at, pts.created_by, pts.created_at, pts.backup_path, pts.log_file_path,
      pts.restore_retry_at, pts.rules_hash,
      ${sessionLogSummarySql('pts.raw_log_data')} AS raw_log_data,
      pts.raw_log_data->>'restore_error' AS restore_error,
      (pts.analysis_results->'summary') AS analysis_summary,
      h.hostname, h.mgmt_ip, pv.version_number, ps.name as policy_set_name
   FROM policy_test_sessions pts
   JOIN hosts h ON h.id = pts.host_id
   JOIN policy_versions pv ON pv.id = pts.policy_version_id
   JOIN policy_sets ps ON ps.id = pv.policy_set_id
   ${where}
   ORDER BY pts.created_at DESC, pts.id
   LIMIT $${params.length + 1} OFFSET $${params.length + 2}`;
  const [{ rows }, countRes] = await Promise.all([
    pool.query(query, [...params, limit + 1, offset]),
    pool.query(`SELECT count(*)::int AS n FROM policy_test_sessions pts ${where}`, params),
  ]);
  // Viewers: no host paths (the summary in raw_log_data has no traffic).
  const visible = canSeeSessionTraffic(req.auth) ? rows.slice(0, limit) : rows.slice(0, limit).map((r: any) => withoutHostPaths(r));
  res.json({ sessions: visible, total: countRes.rows[0]?.n ?? 0, limit, offset, hasMore: rows.length > limit });
});

// Get single test session. raw_log_data is paged: ?entryOffset=&entryLimit= (default 100, max 1000) and
// ?flowOffset=&flowLimit= (default 1000, max 5000); entryCount / flowCount give the totals.
policyTestingRouter.get('/sessions/:id', requireRole('viewer', 'operator', 'approver', 'admin'), async (req, res) => {
  if (!UUID_RE.test(req.params.id)) return res.status(400).json({ error: 'invalid_id' });
  const page = sessionLogPage(req.query as Record<string, unknown>);
  const { rows } = await pool.query(
    `SELECT pts.id, pts.policy_version_id, pts.host_id, pts.status, pts.duration_minutes, pts.started_at,
      pts.scheduled_end_at, pts.completed_at, pts.created_by, pts.created_at, pts.backup_path, pts.log_file_path,
      pts.restore_retry_at, pts.rules_hash, pts.analysis_results,
      pts.raw_log_data->>'restore_error' AS restore_error,
      ${sessionLogPageSql('pts.raw_log_data', 'log', 2)},
      h.hostname, h.mgmt_ip, h.firewall_backend,
      pv.version_number, ps.name as policy_set_name
     FROM policy_test_sessions pts
     JOIN hosts h ON h.id = pts.host_id
     JOIN policy_versions pv ON pv.id = pts.policy_version_id
     JOIN policy_sets ps ON ps.id = pv.policy_set_id
     WHERE pts.id = $1`,
    [req.params.id, page.entryOffset, page.entryLimit, page.flowOffset, page.flowLimit]
  );
  if (!rows[0]) return res.status(404).json({ error: 'not_found' });
  const { log_meta: _m, log_entries: _e, log_flows: _f, ...session } = rows[0];
  const full = { ...session, raw_log_data: pagedSessionLog(rows[0], 'log', page) };
  // Viewers: status, counts and the analysis summary only; no captured traffic or host paths.
  res.json({ session: canSeeSessionTraffic(req.auth) ? full : redactSessionRow(full, 'raw_log_data') });
});

// Collected log of a test session, paged like the detail endpoint (same parameters).
policyTestingRouter.get('/sessions/:id/logs', requireRole('viewer', 'operator', 'approver', 'admin'), async (req, res) => {
  if (!UUID_RE.test(req.params.id)) return res.status(400).json({ error: 'invalid_id' });
  const page = sessionLogPage(req.query as Record<string, unknown>);
  const { rows } = await pool.query(
    `SELECT ${sessionLogPageSql('pts.raw_log_data', 'log', 2)} FROM policy_test_sessions pts WHERE pts.id = $1`,
    [req.params.id, page.entryOffset, page.entryLimit, page.flowOffset, page.flowLimit]
  );
  if (!rows[0]) return res.status(404).json({ error: 'not_found' });
  const logData = pagedSessionLog(rows[0], 'log', page);
  res.json(canSeeSessionTraffic(req.auth) ? { logData } : { logData: redactSessionLog(logData), restricted: true, message: SESSION_TRAFFIC_RESTRICTED_MESSAGE });
});

// Start a policy test — compiles policy in log-only mode, SSHes into the host,
// backs up current rules, deploys the log-only policy, and waits for traffic.
policyTestingRouter.post('/start', requireRole('operator', 'approver', 'admin'), async (req, res) => {
  const bodySchema = z.object({
    policyVersionId: z.string().guid(),
    hostId: z.string().guid(),
    durationMinutes: z.number().int().min(1).max(1440).default(30),
  });
  const parsed = bodySchema.safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: 'invalid_body', details: parsed.error.issues });
  const b = parsed.data;

  const userId = req.auth!.userId;
  const roles = req.auth!.roles;

  // Check host exists
  const { rows: hosts } = await pool.query(
    `SELECT h.*, v.vlan_tag, v.subnet as vlan_subnet,
       (SELECT array_agg(json_build_object('name', hi.name, 'role', hi.role, 'enabled', hi.enabled))
        FROM host_interfaces hi WHERE hi.host_id = h.id) as interfaces
     FROM hosts h LEFT JOIN vlans v ON h.vlan_id = v.id WHERE h.id = $1`,
    [b.hostId]
  );
  if (!hosts[0]) return res.status(404).json({ error: 'host_not_found' });
  const host = hosts[0];
  // Same checks as a learning start: an enabled host Segmentra can reach over SSH.
  if (host.enabled !== true) {
    return res.status(409).json({ error: 'host_disabled', message: `${host.hostname} is disabled; enable it before testing a policy on it.` });
  }
  if (!host.mgmt_ip) {
    return res.status(400).json({ error: 'host_without_mgmt_ip', message: `${host.hostname} has no management IP.` });
  }

  // Check policy version exists
  const { rows: versions } = await pool.query(
    `SELECT pv.*, ps.scope_type, ps.scope_tag_id, ps.scope_vlan_id
     FROM policy_versions pv JOIN policy_sets ps ON ps.id = pv.policy_set_id WHERE pv.id = $1`,
    [b.policyVersionId]
  );
  if (!versions[0]) return res.status(404).json({ error: 'policy_version_not_found' });

  // Testing pushes rules to a real host: operators may only test reviewed (APPROVED/DEPLOYED) versions;
  // unreviewed versions (DRAFT, PENDING_APPROVAL, ...) may only be tested by approvers/admins.
  const versionReviewed = ['APPROVED', 'DEPLOYED'].includes(versions[0].status);
  const canTestUnreviewed = roles.includes('approver') || roles.includes('admin');
  if (!versionReviewed && !canTestUnreviewed) {
    return res.status(403).json({
      error: 'version_not_approved',
      message: `Only approvers or admins can test a ${versions[0].status} policy version. Operators can test APPROVED or DEPLOYED versions.`
    });
  }

  // Hold the host's firewall lock for the whole start (backup, log-only deploy, or the restore after a failure),
  // so a deployment cannot land in the middle of it.
  const releaseHostLock = await acquireHostLock(b.hostId);
  try {
  // Create the test session record, refusing if another test is already active on this host.
  const scheduledEnd = new Date(Date.now() + b.durationMinutes * 60 * 1000);
  let session: any;
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    await client.query(`SELECT pg_advisory_xact_lock(hashtext($1::text))`, [b.hostId]);
    const active = await client.query(
      `SELECT id, status FROM policy_test_sessions WHERE host_id = $1 AND status = ANY($2::text[]) LIMIT 1`,
      [b.hostId, ACTIVE_TEST_SESSION_STATUSES]
    );
    if (active.rows[0]) {
      await client.query('ROLLBACK');
      return res.status(409).json({
        error: 'test_already_running',
        message: `Another policy test (${active.rows[0].id}, ${active.rows[0].status}) is already active on ${host.hostname}. Stop it before starting a new one.`,
        sessionId: active.rows[0].id
      });
    }
    // A firewall learning session also owns the host's firewall: the test would back up its log-only rules and put
    // them back when it ends, leaving the host without its policy.
    const learning = await activeFirewallSession(b.hostId, client);
    if (learning) {
      await client.query('ROLLBACK');
      return res.status(409).json({
        error: 'learning_session_active',
        message: `A firewall learning session (${learning.id}, ${learning.status}) is active on ${host.hostname}. Restore it before starting a policy test.`,
        sessionId: learning.id
      });
    }
    const { rows: sessionRows } = await client.query(
      `INSERT INTO policy_test_sessions
        (policy_version_id, host_id, status, duration_minutes, started_at, scheduled_end_at, created_by)
       VALUES ($1, $2, 'DEPLOYING', $3, now(), $4, $5) RETURNING *`,
      [b.policyVersionId, b.hostId, b.durationMinutes, scheduledEnd, userId]
    );
    await client.query('COMMIT');
    session = sessionRows[0];
  } catch (e) {
    await client.query('ROLLBACK').catch(() => {});
    throw e;
  } finally {
    client.release();
  }

  const logFilePath = `/var/log/segmentra-test-${host.hostname}-${Date.now()}.log`;
  let cred: MaterializedSshCredential | null = null;
  let backupPath: string | null = null;
  let logSource: AuditLogSource | null = null;
  let policyFilePath: string | null = null;

  try {
    cred = await getSshCredentialForHost(host.id);
    // A host set to `auto` gets its backend detected (and stored) first; a session must not guess it (G-14).
    await resolveSessionBackend(host, cred);
    const auditHost = buildAuditHost(host, cred);
    const backend = auditHost.backend;
    // The restore must use the backend the backup is taken with, even if the host's backend is changed meanwhile.
    await pool.query(`UPDATE policy_test_sessions SET session_backend = $2 WHERE id = $1`, [session.id, backend]);
    // The management VLAN must be usable before anything is changed on the host (a dangling setting is an error).
    const mgmtCidrs = await getManagementVlanCidrs();

    // Step 1: SSH into host — backup current rules and configure logging
    const startResult = await startAuditSession(auditHost, logFilePath);
    if (!startResult.success) {
      throw new Error(`Failed to backup rules on ${host.hostname}: ${startResult.stderr}`);
    }
    backupPath = startResult.backupPath ?? null;
    logSource = startResult.logSource ?? null;

    // Persist the backup location immediately so a later failure (or a crash) can still restore.
    await pool.query(
      `UPDATE policy_test_sessions SET backup_path = $2, log_file_path = $3 WHERE id = $1`,
      [session.id, backupPath, logFilePath]
    );

    // Step 2: Compile the SPECIFIC policy version in log-only mode
    const { rows: rules } = await pool.query(
      `SELECT * FROM policy_rules WHERE policy_version_id = $1 ORDER BY order_index ASC, id ASC`,
      [b.policyVersionId]
    );
    // What was tested: Analyze compares this with the version's rules at analysis time (G-13).
    await pool.query(`UPDATE policy_test_sessions SET rules_hash = $2 WHERE id = $1`, [session.id, testedRulesHash(versions[0], rules)]);
    // What a deployment would put on the host: the version's rules on top of its base set's newest approved version.
    const layeredRules = await layeredRuleRows(pool, b.policyVersionId, await currentBaseVersionIdOrNull(pool, b.policyVersionId));
    // ...plus the add-on policies this host is in scope of (services/policy-addons.ts).
    layeredRules.push(...addonRowsForHost(await loadAddonContext(pool, b.policyVersionId, [String(host.id)], 'current'), String(host.id), layeredRules));

    // Resolve TAG/VLAN/HOST sources to IP sets (same pattern as render.ts)
    const sets: Record<string, string[]> = {};
    async function resolveRemote(ruleRow: any): Promise<{ kind: 'CIDR' } | { kind: 'SET'; setName: string }> {
      if (ruleRow.source_type === 'CIDR') return { kind: 'CIDR' };
      const setName = sourceSetName(ruleRow);
      if (sets[setName] || isSameProjectRule(ruleRow)) return { kind: 'SET', setName };
      let ips: string[] = [];
      if (ruleRow.source_type === 'HOST') {
        const h = await pool.query(`SELECT mgmt_ip FROM hosts WHERE id=$1`, [ruleRow.source_value]);
        if (h.rows[0]?.mgmt_ip) ips = [String(h.rows[0].mgmt_ip)];
      } else if (ruleRow.source_type === 'TAG') {
        const q = await pool.query(
          `SELECT h.mgmt_ip FROM hosts h JOIN host_tags ht ON ht.host_id=h.id WHERE ht.tag_id=$1 AND h.mgmt_ip IS NOT NULL AND h.enabled=true`,
          [ruleRow.source_value]
        );
        ips = q.rows.map((x: any) => String(x.mgmt_ip));
      } else if (ruleRow.source_type === 'VLAN') {
        const q = await pool.query(
          `SELECT mgmt_ip FROM hosts WHERE vlan_id=$1 AND mgmt_ip IS NOT NULL AND enabled=true`,
          [ruleRow.source_value]
        );
        ips = q.rows.map((x: any) => String(x.mgmt_ip));
      }
      if (ips.length === 0) ips = ['0.0.0.0/32'];
      sets[setName] = ips;
      return { kind: 'SET', setName };
    }

    const v = versions[0];
    const policyInterfaceScope =
      v.interface_scope_type === 'ALL_INTERFACES'
        ? { type: 'ALL_INTERFACES' as const }
        : v.interface_scope_type === 'INTERFACE_NAME'
          ? { type: 'INTERFACE_NAME' as const, names: (v.interface_scope_names ?? []) as string[] }
          : { type: 'INTERFACE_ROLE' as const, roles: (v.interface_scope_roles ?? []) as string[] };

    const compiledRules = await Promise.all(
      layeredRules.map(async (r: any) => {
        const ruleScope =
          r.interface_scope_type === 'ALL_INTERFACES'
            ? { type: 'ALL_INTERFACES' as const }
            : r.interface_scope_type === 'INTERFACE_NAME'
              ? { type: 'INTERFACE_NAME' as const, names: (r.interface_scope_names ?? []) as string[] }
              : r.interface_scope_type === 'INTERFACE_ROLE'
                ? { type: 'INTERFACE_ROLE' as const, roles: (r.interface_scope_roles ?? []) as string[] }
                : undefined;
        const remote = await resolveRemote(r);
        return {
          id: r.id, // compiler tie-break key (same order as ORDER BY order_index, id)
          orderIndex: Number(r.order_index),
          direction: (r.direction ?? 'IN') as RuleDirection,
          action: r.action,
          protocol: r.protocol,
          ports: r.ports,
          sourceType: r.source_type,
          sourceValue: r.source_value,
          logMode: r.log_mode,
          comment: r.comment,
          usePolicyInterfaceScope: Boolean(r.use_policy_interface_scope),
          interfaceScope: ruleScope,
          remote,
          ...compilerDestination(r),
        };
      })
    );
    await addDestinationSets(layeredRules, sets);
    // "Same project only" sources, for this host (an empty one gets the same placeholder as above).
    for (const [name, ips] of Object.entries(await sameProjectSets(pool, layeredRules, host.id))) sets[name] = ips.length ? ips : ['0.0.0.0/32'];
    const protectedDestinations = await getProtectedDestinations(host.id);

    let compiled;
    try {
      compiled = compileHostPolicy({
        host: {
          id: host.id,
          hostname: host.hostname,
          mgmtIp: host.mgmt_ip ? String(host.mgmt_ip) : null,
          sshPort: host.ssh_port ? Number(host.ssh_port) : undefined,
          sshListenPort: host.ssh_listen_port ? Number(host.ssh_listen_port) : undefined,
          firewallBackend: backend,
          interfaces: (host.interfaces || []).map((i: any) => ({ name: i.name, role: i.role, enabled: i.enabled })),
        },
        policyInterfaceScope,
        rules: compiledRules,
        sets,
        baseline: { mgmtSshCidrs: mgmtCidrs },
        logOnlyMode: true,
        protectedDestinations,
        ...(await getDockerCompileInput(host.id)),
      });
    } catch (ce: any) {
      if (ce?.name === 'CompileError') throw new Error(`Policy failed to compile for ${host.hostname}: ${ce.message}`);
      throw ce;
    }

    // Step 3: Deploy the log-only policy to the host via SSH
    policyFilePath = path.join(os.tmpdir(), `policy_test_${session.id}_${Date.now()}.${compiled.backend === 'nftables' ? 'nft' : 'iptables'}`);
    // iptables: the ip6tables fragment is deployed too, so IPv6 is captured (D-11)
    const deployResult = await deployLogOnlyPolicy(auditHost, compiled.text, policyFilePath, { ip6PolicyText: compiled.ip6tablesRules });

    if (!deployResult.success) {
      throw new Error(`Failed to deploy log-only policy on ${host.hostname}: ${deployResult.stderr}`);
    }

    // Success — update session to RUNNING
    await pool.query(`UPDATE policy_test_sessions SET status = 'RUNNING' WHERE id = $1`, [session.id]);

    await pool.query(
      `INSERT INTO audit_events (actor_user_id, action, entity_type, entity_id, metadata)
       VALUES ($1, 'POLICY_TEST_START', 'policy_test_session', $2, $3)`,
      [userId, session.id, JSON.stringify({
        hostId: b.hostId,
        hostname: host.hostname,
        policyVersionId: b.policyVersionId,
        policyVersionStatus: versions[0].status,
        durationMinutes: b.durationMinutes,
        backend: compiled.backend,
        rulesCount: compiledRules.length
      })]
    );

    notifySessionStarted({
      kind: 'policy_test',
      hosts: [host.hostname],
      durationMinutes: b.durationMinutes,
      startedBy: req.auth!.username ?? null,
      sessionIds: [session.id],
      policy: `version ${versions[0].version_number} (${versions[0].status})`
    });

    res.status(201).json({
      session: { ...session, status: 'RUNNING', backup_path: backupPath, log_file_path: logFilePath },
      message: `Log-only policy deployed to ${host.hostname}. Traffic is being captured for ${b.durationMinutes} minutes. Original rules will be restored automatically when the test ends.${logSource === 'none' ? ` Warning: ${noLogSourceMessage(host.hostname)}` : ''}`,
      logSource,
      compiled: { backend: compiled.backend, sha256: compiled.sha256, rulesCount: compiledRules.length }
    });
  } catch (e: any) {
    const message = e?.message ?? String(e);
    let restoreError: string | null = null;

    // If the backup was taken, the host's rules may have been modified: restore using the in-memory path.
    if (backupPath && cred) {
      try {
        const restore = await restoreAuditSession(buildAuditHost(host, cred), backupPath);
        if (!restore.success) restoreError = (restore.stderr || restore.stdout || `exit code ${restore.exitCode}`).trim();
      } catch (re: any) {
        restoreError = re?.message ?? String(re);
      }
    }

    if (restoreError) {
      // Keep the session RUNNING so the expiry job keeps retrying the restore; flag it as a failed start.
      await markRestoreFailed(session.id, `Restore after failed start: ${restoreError}`, { start_failed: true, start_error: message });
      return res.status(500).json({
        error: 'test_start_failed',
        message: `${message}. WARNING: restoring the original rules on ${host.hostname} also failed (${restoreError}); it will be retried automatically.`,
        restoreFailed: true
      });
    }

    await pool.query(
      `UPDATE policy_test_sessions
         SET status = 'FAILED', completed_at = now(),
             raw_log_data = COALESCE(raw_log_data, '{}'::jsonb) || jsonb_build_object('start_error', $2::text)
       WHERE id = $1`,
      [session.id, message.slice(0, 4000)]
    );

    if (isManagementVlanError(e)) {
      return res.status(409).json({ error: 'management_vlan_invalid', message: `${message} Nothing was changed on the host.` });
    }
    if (/^Cannot detect the firewall backend/.test(message)) {
      return res.status(409).json({ error: 'backend_unknown', message: `${message} Nothing was changed on the host.` });
    }
    if (message === 'missing_ssh_credential') {
      return res.status(400).json({ error: 'missing_ssh_credential', message: 'SSH credentials are required. Configure them in Admin → SSH Credentials.' });
    }
    if (message.startsWith('Policy failed to compile')) {
      return res.status(400).json({ error: 'policy_compile_failed', message });
    }
    if (/not supported for native firewalld\/UFW/.test(message)) {
      return res.status(409).json({
        error: 'native_backend_unsupported',
        message: 'Policy tests are not supported on firewalld or UFW hosts yet. Nothing was changed on the host.'
      });
    }
    res.status(500).json({ error: 'test_start_failed', message });
  } finally {
    if (policyFilePath && fs.existsSync(policyFilePath)) { try { fs.unlinkSync(policyFilePath); } catch { /* ignore */ } }
    cred?.cleanup();
  }
  } finally {
    await releaseHostLock();
  }
});

// Stop a running test — SSH into host, restore original rules, retrieve logs
policyTestingRouter.post('/sessions/:id/stop', requireRole('operator', 'approver', 'admin'), async (req, res) => {
  if (!UUID_RE.test(req.params.id)) return res.status(400).json({ error: 'invalid_id' });
  // A test still DEPLOYING: either its start is running right now (it holds the host lock), or the API stopped in the
  // middle of it and the host may be in log-only mode. Recover the latter right away instead of answering 404.
  const pending = await pool.query(`SELECT id, status FROM policy_test_sessions WHERE id = $1 AND status IN ('PENDING', 'DEPLOYING')`, [req.params.id]);
  if (pending.rows[0]) {
    const rec = await recoverInterruptedTestSession(req.params.id, 'stopped while the start was interrupted');
    if (rec.outcome === 'busy') {
      return res.status(409).json({ error: 'test_starting', message: 'The test is still being started on the host. Try again when it is RUNNING.' });
    }
    if (rec.outcome !== 'not_interrupted') {
      await createAuditEvent({
        actorUserId: req.auth!.userId ?? null,
        action: rec.outcome === 'restore_failed' ? 'POLICY_TEST_RESTORE_FAILED' : 'POLICY_TEST_STOP',
        entityType: 'policy_test_session',
        entityId: req.params.id,
        ipAddress: req.ip,
        metadata: { interruptedStart: true, outcome: rec.outcome, ...(rec.outcome === 'restore_failed' ? { error: rec.error } : {}) }
      });
      if (rec.outcome === 'restore_failed') {
        return res.status(502).json({ error: 'restore_failed', message: `${rec.error}. The restore will be retried automatically.` });
      }
      return res.json({
        session: { id: req.params.id, status: 'FAILED' },
        message: rec.outcome === 'restored'
          ? 'This test was interrupted while starting; the original rules were restored from its backup.'
          : 'This test was interrupted before the host was changed; it is marked FAILED.',
        flowCount: 0,
        entryCount: 0
      });
    }
  }
  const { rows: sessions } = await pool.query(
    `SELECT pts.id, pts.host_id, pts.status, h.hostname
     FROM policy_test_sessions pts
     JOIN hosts h ON h.id = pts.host_id
     WHERE pts.id = $1 AND pts.status = 'RUNNING'`,
    [req.params.id]
  );
  if (!sessions[0]) return res.status(404).json({ error: 'not_found_or_not_running' });
  const session = sessions[0];

  const result = await restoreAndCollectSession(session);
  if (!result.ok && result.notActive) {
    // The expiry job (or a concurrent Stop) restored it while this request waited for the host lock.
    return res.status(409).json({
      error: 'not_running',
      message: `This test was already stopped${result.status ? ` (it is ${result.status})` : ''}; the original rules were restored by the other run.`,
      status: result.status ?? null
    });
  }
  await createAuditEvent({
    actorUserId: req.auth!.userId ?? null,
    action: result.ok ? 'POLICY_TEST_STOP' : 'POLICY_TEST_RESTORE_FAILED',
    entityType: 'policy_test_session',
    entityId: session.id,
    ipAddress: req.ip,
    metadata: result.ok
      ? { hostname: session.hostname, entryCount: result.entryCount, flowCount: result.flowCount, restoreSkipped: !!result.restoreSkipped, ...(result.logWarning ? { logWarning: result.logWarning } : {}) }
      : { hostname: session.hostname, error: result.error, attempts: result.attempts }
  });
  if (!result.ok) {
    return res.status(502).json({
      error: 'restore_failed',
      message: `${result.error}. The session remains RUNNING and the restore will be retried automatically${result.nextAttemptAt ? ` (next attempt at ${result.nextAttemptAt}; Stop retries at once)` : ''}.`,
      attempts: result.attempts ?? null,
      nextAttemptAt: result.nextAttemptAt ?? null
    });
  }

  const restoredText = result.restoreSkipped
    ? `Restore skipped on ${session.hostname}: a deployment succeeded on the host after the test started and replaced the test rules, so the original rules were not put back over it.`
    : `Original rules restored on ${session.hostname}.`;
  const warningText = result.logWarning ? ` Warning: ${result.logWarning}.` : '';

  if (result.startFailed) {
    return res.json({
      session: { id: session.id, status: 'FAILED' },
      message: `${restoredText} This test had failed to start, so no traffic was collected.${warningText}`,
      restoreSkipped: !!result.restoreSkipped,
      flowCount: 0,
      entryCount: 0
    });
  }

  res.json({
    session: { id: session.id, status: 'COLLECTING' },
    message: `${restoredText} ${result.entryCount} log entries collected, ${result.flowCount} unique flows identified.${warningText} ${result.entryCount === 0 && result.logSource === 'none' ? noLogSourceMessage(session.hostname) : 'Click "Analyze" to compare against policy rules.'}`,
    restoreSkipped: !!result.restoreSkipped,
    logWarning: result.logWarning ?? null,
    truncated: !!result.truncated,
    flowCount: result.flowCount,
    entryCount: result.entryCount
  });
});

// Collect logs from a running session WITHOUT stopping it
policyTestingRouter.post('/sessions/:id/collect-logs', requireRole('operator', 'approver', 'admin'), async (req, res) => {
  if (!UUID_RE.test(req.params.id)) return res.status(400).json({ error: 'invalid_id' });
  const { rows: sessions } = await pool.query(
    `SELECT pts.id, pts.host_id, pts.log_file_path, h.hostname, h.mgmt_ip, h.ssh_port, h.firewall_backend
     FROM policy_test_sessions pts
     JOIN hosts h ON h.id = pts.host_id
     WHERE pts.id = $1 AND pts.status = 'RUNNING'`,
    [req.params.id]
  );
  if (!sessions[0]) return res.status(404).json({ error: 'not_found_or_not_running' });
  const session = sessions[0];

  let cred: MaterializedSshCredential | null = null;
  try {
    try {
      cred = await getSshCredentialForHost(session.host_id);
    } catch (e: any) {
      if (e?.message === 'missing_ssh_credential') return res.status(400).json({ error: 'missing_ssh_credential' });
      throw e;
    }
    const auditHost = buildAuditHost(session, cred);

    // Retrieve logs without restoring rules (test keeps running); aggregated with bounded memory (G-01). A peek never
    // deletes the host's copy (remove: false): it holds no host lock, so a Stop or the expiry job may restore the session
    // meanwhile, and their own collection still needs the file.
    const collected = session.log_file_path
      ? await collectSessionLog(auditHost, session.log_file_path, `policy-test-peek-${session.id}`, { remove: false })
      : null;
    const log = collected?.log ?? { entries: [], entryCount: 0, flows: [], flowCount: 0, truncated: false, flowsTruncated: false };
    const logSource: AuditLogSource | undefined = collected?.logSource;

    // Update raw_log_data with latest snapshot (preserve any restore bookkeeping keys). Only while still RUNNING: if
    // Stop/expiry restored the session meanwhile, its final log collection must not be replaced by this older peek.
    await pool.query(
      `UPDATE policy_test_sessions
         SET raw_log_data = COALESCE(raw_log_data, '{}'::jsonb) || $2::jsonb
       WHERE id = $1 AND status = 'RUNNING'`,
      [session.id, JSON.stringify({ ...log, ...(collected?.warning ? { logWarning: collected.warning } : {}) })]
    );

    res.json({
      message: `Collected ${log.entryCount} log entries, ${log.flowCount} unique flows from ${session.hostname}. Test is still running.${collected?.warning ? ` Warning: ${collected.warning}.` : ''}${log.entryCount === 0 && logSource === 'none' ? ` ${noLogSourceMessage(session.hostname)}` : ''}`,
      logSource,
      flowCount: log.flowCount,
      entryCount: log.entryCount,
      truncated: !!(log.truncated || log.flowsTruncated),
      logWarning: collected?.warning ?? null,
      // The 200 busiest flows; the rest: GET /sessions/:id/logs
      flows: log.flows.slice(0, 200)
    });
  } catch (e: any) {
    res.status(500).json({ error: 'collect_failed', message: e.message });
  } finally {
    cred?.cleanup();
  }
});

// Analyze: compare collected traffic flows against the policy rules
policyTestingRouter.post('/sessions/:id/analyze', requireRole('operator', 'approver', 'admin'), async (req, res) => {
  if (!UUID_RE.test(req.params.id)) return res.status(400).json({ error: 'invalid_id' });
  // Analysis marks the session COMPLETED. Only a test whose logs were collected can be analyzed (G-13): a session that
  // still owns the host's firewall must be stopped first (or the expiry job would no longer restore it), and a FAILED
  // test has no traffic to analyze (it must not turn into COMPLETED with full coverage).
  const st = await pool.query(`SELECT status FROM policy_test_sessions WHERE id = $1`, [req.params.id]);
  if (!st.rows[0]) return res.status(404).json({ error: 'not_found' });
  if ((ACTIVE_TEST_SESSION_STATUSES as readonly string[]).includes(st.rows[0].status)) {
    return res.status(409).json({ error: 'test_still_running', message: `The test is ${st.rows[0].status}; stop it (which restores the original rules) before analyzing.` });
  }
  if (!['COLLECTING', 'COMPLETED'].includes(st.rows[0].status)) {
    return res.status(409).json({ error: 'not_analyzable', message: `The test is ${st.rows[0].status}; only a stopped test whose logs were collected (COLLECTING or COMPLETED) can be analyzed.` });
  }
  try {
    const result = await analyzePolicyTest(req.params.id);
    const stored = await pool.query(
      `SELECT h.hostname, pts.raw_log_data->>'log_source' AS log_source FROM policy_test_sessions pts JOIN hosts h ON h.id = pts.host_id WHERE pts.id = $1`,
      [req.params.id]
    );
    const noSource = result.summary.totalFlows === 0 && stored.rows[0]?.log_source === 'none';
    const changedNote = result.rulesChangedSinceTest
      ? ' Note: the rules of this policy version changed after the test started; the analysis uses the current rules, not the ones that were tested.'
      : '';
    res.json({
      analysis: result,
      logSource: stored.rows[0]?.log_source ?? null,
      message: (noSource
        ? `Analysis complete, but no traffic was captured, so the policy could not be validated. ${noLogSourceMessage(stored.rows[0].hostname)}`
        : result.summary.totalFlows === 0
        ? 'Analysis complete, but no traffic was captured during the test, so the policy could not be validated. Check that the host logs kernel firewall messages (rsyslog/journald) and that traffic occurred during the test window.'
        : `Analysis complete. Coverage: ${result.summary.coveragePercent}%. ${result.summary.matched} flows matched, ${result.summary.unexpectedAllows} would be blocked by default-deny, ${result.summary.unexpectedBlocks} hit DENY rules.`) + changedNote
    });
  } catch (e: any) {
    if (e?.code === 'not_analyzable') return res.status(409).json({ error: 'not_analyzable', message: e.message });
    res.status(400).json({ error: e.message });
  }
});
