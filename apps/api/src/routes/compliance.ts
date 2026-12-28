import { Router } from 'express';
import { z } from 'zod';
import {
  LIVE_HASH_VERSION_PREFIX, UNVERIFIED_LOG_SOURCE_MESSAGE, checkHostPersistence, readHostFirewallLogs, readHostFirewallRules, type SshHostInfo
} from '@segmentra/executor';
import { activeFirewallSession } from '../services/host-lock.js';
import { parseFirewallLogs, parseLogTimestamp, expandRuleLabel } from '../services/log-parser.js';
import { pool } from '../db/pool.js';
import { auditRequest } from '../services/audit.js';
import { requireAuth, requireRole } from '../middleware/auth.js';
import { getSshCredentialForHost, sshAuthFields, type MaterializedSshCredential } from '../services/ssh-credentials.js';

const complianceRouter = Router();
complianceRouter.use(requireAuth, requireRole('operator', 'admin'));

type ComplianceStatus = 'compliant' | 'drifted' | 'unknown' | 'error';

const NO_LIVE_BASELINE_MESSAGE = 'no live baseline recorded; redeploy to enable drift detection';
const OLD_BASELINE_MESSAGE = 'baseline recorded by an older version; redeploy to enable drift detection';

function sshHostInfo(host: any, cred: MaterializedSshCredential): SshHostInfo {
  return {
    hostname: host.hostname,
    ip: String(host.mgmt_ip).split('/')[0],
    port: Number(host.ssh_port) || 22,
    ...sshAuthFields(cred),
    backend: host.firewall_backend || 'auto'
  };
}

/**
 * Drift is detected by comparing the hash of Segmentra's own LIVE state read from the host
 * (nft: table inet segmentra; iptables: SEGMENTRA-IN/OUT chains + INPUT/OUTPUT jumps) with the
 * live hash recorded right after the last successful deployment (deployment_hosts.applied_live_hash,
 * same read + normalization as readHostFirewallRules().rulesHash). Rules of other tools (Docker,
 * Kubernetes, fail2ban) are not part of the hash. applied_hash is the hash of the compiled artifact
 * and is NOT comparable with a live read. Hashes recorded by older versions covered the whole
 * ruleset and lack the "v2:" prefix; they cannot be compared.
 */
function rulesMissingMessage(backend?: string | null): string {
  if (backend === 'firewalld') return "Segmentra's policies are not active in firewalld on the host: firewalld may be stopped, or the policies were removed";
  if (backend === 'ufw') return "Segmentra's rules are not active in UFW on the host: UFW may be disabled, or the rules were removed";
  if (backend === 'nftables') return "Segmentra's nftables table is missing on the host";
  if (backend === 'iptables') return "Segmentra's iptables chains or their INPUT/OUTPUT jumps are missing on the host";
  return 'Segmentra firewall table/chain or its INPUT/OUTPUT jump is missing on the host';
}

function compareHashes(
  currentHash: string | undefined | null,
  lastDeployment: any,
  segmentraPresent?: boolean,
  backend?: string | null
): { status: ComplianceStatus; message?: string } {
  if (!lastDeployment) return { status: 'unknown', message: 'no successful deployment recorded for this host' };
  // The expiry REMOVE action deliberately stripped Segmentra's rules; a missing table/chain is expected.
  if (lastDeployment.expiry_status === 'REMOVED') {
    return { status: 'unknown', message: 'Segmentra policy was removed by the deployment expiry REMOVE action; host is currently unmanaged' };
  }
  const baseline = lastDeployment.applied_live_hash ? String(lastDeployment.applied_live_hash) : null;
  // Checked first: hosts deployed by older versions (legacy full-table iptables design) have no
  // SEGMENTRA chains at all, which must not be reported as drift.
  if (baseline && !baseline.startsWith(LIVE_HASH_VERSION_PREFIX)) return { status: 'unknown', message: OLD_BASELINE_MESSAGE };
  if (segmentraPresent === false) {
    return { status: 'drifted', message: rulesMissingMessage(backend) };
  }
  if (!baseline) return { status: 'unknown', message: NO_LIVE_BASELINE_MESSAGE };
  if (!currentHash) return { status: 'error', message: 'could not compute live ruleset hash' };
  return currentHash === baseline
    ? { status: 'compliant' }
    : { status: 'drifted', message: 'live Segmentra rules differ from the last deployed ruleset' };
}

/**
 * iptables: rules ahead of Segmentra's jump in INPUT/FORWARD/OUTPUT that can accept traffic (ACCEPT, RETURN into an
 * ACCEPT policy, jumps / gotos to chains that accept, NFQUEUE) bypass the whole Segmentra chain for what they match,
 * although Segmentra's own chains are unchanged (G-03 / D-07). read-rules reports them as `bypassRules`; any of them
 * makes the host `drifted` with reason `bypass_possible` (no new status value). nftables is not affected.
 */
export function applyBypassCheck<T extends { status: ComplianceStatus; message?: string }>(
  cmp: T,
  readResult: { bypassRules?: unknown; jumpPosition?: unknown }
): T & { reason?: string; bypassRules?: string[] } {
  const bypass = Array.isArray(readResult.bypassRules) ? readResult.bypassRules.map(String).filter(Boolean) : [];
  if (bypass.length === 0 || cmp.status === 'unknown' || cmp.status === 'error') return cmp;
  return {
    ...cmp,
    status: 'drifted',
    reason: 'bypass_possible',
    bypassRules: bypass.slice(0, 50),
    message: `${bypass.length} rule${bypass.length === 1 ? '' : 's'} ahead of the Segmentra jump that can accept traffic${typeof readResult.jumpPosition === 'number' ? ` (the jump is rule ${readResult.jumpPosition})` : ''} can let traffic bypass the deployed policy: ${bypass.slice(0, 5).join(' | ')}${cmp.status === 'drifted' && cmp.message ? `; also: ${cmp.message}` : ''}`,
  };
}

function sessionNotice(active: { kind: string; id: string; status: string } | null): string | null {
  if (!active) return null;
  return `a ${active.kind === 'learning' ? 'firewall learning session' : 'policy test'} (${active.status}) is active on this host: it runs log-only rules that enforce nothing, so the live rules differ from the deployment until the session ends`;
}

function lastDeploymentInfo(d: any) {
  return d
    ? {
        hash: d.applied_hash,
        liveHash: d.applied_live_hash ?? null,
        createdAt: d.created_at,
        policyVersion: d.version_number,
        policySetName: d.policy_set_name
      }
    : null;
}

/** Latest successful deployment per host (one query for any number of hosts). */
async function lastDeployments(hostIds: string[]): Promise<Map<string, any>> {
  const { rows } = await pool.query(
    `SELECT DISTINCT ON (dh.host_id)
            dh.host_id, dh.applied_hash, dh.applied_live_hash, dh.expiry_status, d.created_at, pv.version_number,
            ps.name AS policy_set_name
       FROM deployment_hosts dh
       JOIN deployments d ON d.id = dh.deployment_id
       JOIN policy_versions pv ON pv.id = d.policy_version_id
       JOIN policy_sets ps ON ps.id = pv.policy_set_id
      WHERE dh.host_id = ANY($1::uuid[]) AND dh.status = 'SUCCEEDED'
      ORDER BY dh.host_id, COALESCE(dh.applied_at, dh.finished_at, d.finished_at, d.created_at) DESC`,
    [hostIds]
  );
  return new Map(rows.map((r: any) => [r.host_id, r]));
}

async function checkHost(host: any, lastDeployment: any) {
  let cred: MaterializedSshCredential | null = null;
  try {
    if (!host.mgmt_ip) throw new Error('host has no management IP');
    cred = await getSshCredentialForHost(host.id);
    // G-15: a log-only session replaces the deployed rules while it runs; say so instead of a bare "drifted".
    const active = await activeFirewallSession(host.id);
    const activeSession = active ? { kind: active.kind, id: active.id, status: active.status } : null;
    const readResult = await readHostFirewallRules(sshHostInfo(host, cred));
    if (!readResult.success) {
      return {
        hostId: host.id,
        hostname: host.hostname,
        status: 'error' as ComplianceStatus,
        activeSession,
        error: readResult.error,
        currentHash: null,
        expectedHash: lastDeployment?.applied_live_hash ?? null,
        lastDeployment: lastDeploymentInfo(lastDeployment)
      };
    }
    // `bypassRules` / `jumpPosition`: read-rules (iptables only; absent on other backends).
    const cmp = applyBypassCheck(
      compareHashes(readResult.rulesHash, lastDeployment, readResult.segmentraPresent, readResult.backend ?? host.firewall_backend),
      readResult as { bypassRules?: unknown; jumpPosition?: unknown }
    );
    const notice = sessionNotice(activeSession);
    if (notice) cmp.message = cmp.message ? `${cmp.message}; ${notice}` : notice;
    // Reboot persistence: does the distribution's boot configuration hold the same Segmentra
    // state as the running rules? (read-only; does not change the compliance status)
    const p = await checkHostPersistence(sshHostInfo(host, cred), readResult.backend);
    const persistence = {
      status: p.status,
      state: p.state,
      method: p.method,
      warnings: p.warnings,
      error: p.error ?? null
    };
    if (cmp.status === 'compliant' && (p.state === 'differs' || p.state === 'missing')) {
      cmp.message = `running rules match the last deployment, but the boot configuration ${p.state === 'differs' ? 'differs from them' : 'does not contain them'} (they would not come back as deployed after a reboot)`;
    }
    return {
      persistence,
      hostId: host.id,
      hostname: host.hostname,
      status: cmp.status,
      message: cmp.message ?? null,
      ...(cmp.reason ? { reason: cmp.reason, bypassRules: cmp.bypassRules } : {}),
      activeSession,
      currentHash: readResult.rulesHash,
      expectedHash: lastDeployment?.applied_live_hash ?? null,
      backend: readResult.backend,
      error: null,
      lastDeployment: lastDeploymentInfo(lastDeployment)
    };
  } catch (error: any) {
    const msg = error?.message ?? String(error);
    return {
      hostId: host.id,
      hostname: host.hostname,
      status: 'error' as ComplianceStatus,
      error: msg === 'missing_ssh_credential' ? 'No SSH credential configured for this host' : msg,
      currentHash: null,
      expectedHash: lastDeployment?.applied_live_hash ?? null,
      lastDeployment: lastDeploymentInfo(lastDeployment)
    };
  } finally {
    cred?.cleanup();
  }
}

/**
 * Check compliance status for a specific host
 * GET /compliance/hosts/:hostId
 */
complianceRouter.get('/hosts/:hostId', async (req, res) => {
  const hostId = req.params.hostId;

  const hostRes = await pool.query(
    `SELECT h.id, h.hostname, h.mgmt_ip, h.ssh_port, h.firewall_backend
     FROM hosts h
     WHERE h.id=$1 AND h.enabled=true`,
    [hostId]
  );
  if (!hostRes.rows[0]) {
    return res.status(404).json({ error: 'host_not_found' });
  }

  const deployments = await lastDeployments([hostId]);
  const result = await checkHost(hostRes.rows[0], deployments.get(hostId));
  return res.json(result);
});

/**
 * Check compliance for multiple hosts (bulk)
 * POST /compliance/hosts/bulk
 * Body: { hostIds: string[] }
 */
complianceRouter.post('/hosts/bulk', async (req, res) => {
  const parsed = z.object({ hostIds: z.array(z.string().guid()).min(1).max(1000) }).safeParse(req.body);
  if (!parsed.success) {
    return res.status(400).json({ error: 'invalid_body', details: parsed.error.issues });
  }
  const { hostIds } = parsed.data;

  const hostsRes = await pool.query(
    `SELECT h.id, h.hostname, h.mgmt_ip, h.ssh_port, h.firewall_backend
     FROM hosts h
     WHERE h.id = ANY($1::uuid[]) AND h.enabled=true`,
    [hostIds]
  );

  const deployments = await lastDeployments(hostIds);
  const results = [];
  for (const host of hostsRes.rows) {
    results.push(await checkHost(host, deployments.get(host.id)));
  }

  return res.json({ results });
});

/** Live compliance check of one enabled host by id (used by compliance reports); null-safe for missing hosts. */
export async function checkHostCompliance(hostId: string): Promise<any> {
  const hostRes = await pool.query(
    `SELECT h.id, h.hostname, h.mgmt_ip, h.ssh_port, h.firewall_backend FROM hosts h WHERE h.id=$1 AND h.enabled=true`,
    [hostId]
  );
  if (!hostRes.rows[0]) return { hostId, hostname: hostId, status: 'error', error: 'host_not_found' };
  const deployments = await lastDeployments([hostId]);
  return checkHost(hostRes.rows[0], deployments.get(hostId));
}

/**
 * Read the live firewall rules of a host (what is really enforced right now).
 * GET /compliance/hosts/:hostId/live-rules
 * Returns the raw ruleset text read over SSH (nft: table inet segmentra; iptables: Segmentra's
 * chains plus the jumps), its live hash and whether Segmentra's table/chains are present. Read-only.
 */
complianceRouter.get('/hosts/:hostId/live-rules', async (req, res) => {
  const hostId = req.params.hostId;
  const hostRes = await pool.query(
    `SELECT h.id, h.hostname, h.mgmt_ip, h.ssh_port, h.firewall_backend
     FROM hosts h
     WHERE h.id=$1 AND h.enabled=true`,
    [hostId]
  );
  const host = hostRes.rows[0];
  if (!host) return res.status(404).json({ error: 'host_not_found' });
  if (!host.mgmt_ip) return res.status(400).json({ error: 'host_without_mgmt_ip', message: 'host has no management IP' });

  let cred: MaterializedSshCredential | null = null;
  try {
    cred = await getSshCredentialForHost(host.id);
    const read = await readHostFirewallRules(sshHostInfo(host, cred));
    const deployments = await lastDeployments([hostId]);
    const last = deployments.get(hostId);
    return res.json({
      hostId: host.id,
      hostname: host.hostname,
      success: read.success,
      backend: read.backend,
      segmentraPresent: read.segmentraPresent ?? null,
      rulesText: read.success ? read.rulesText : '',
      rulesHash: read.success ? read.rulesHash : null,
      expectedHash: last?.applied_live_hash ?? null,
      error: read.success ? null : (read.error ?? 'read failed'),
      readAt: new Date().toISOString()
    });
  } catch (error: any) {
    const msg = error?.message ?? String(error);
    return res.status(502).json({
      error: 'live_read_failed',
      message: msg === 'missing_ssh_credential' ? 'No SSH credential configured for this host' : msg
    });
  } finally {
    cred?.cleanup();
  }
});

/**
 * GET /compliance/hosts/:hostId/firewall-logs?limit=
 * The newest firewall log lines of a host, read over SSH (read-only), newest first. Only rules with
 * logging on and log-only sessions produce lines. Inventory -> Peek at Logs.
 */
complianceRouter.get('/hosts/:hostId/firewall-logs', async (req, res) => {
  const parsedId = z.string().guid().safeParse(req.params.hostId);
  if (!parsedId.success) return res.status(400).json({ error: 'invalid_host_id' });
  const limit = z.coerce.number().int().min(1).max(1000).catch(200).parse(req.query.limit ?? 200);
  const hostRes = await pool.query(
    `SELECT id, hostname, mgmt_ip, ssh_port, firewall_backend FROM hosts WHERE id=$1 AND enabled=true`,
    [parsedId.data]
  );
  const host = hostRes.rows[0];
  if (!host) return res.status(404).json({ error: 'host_not_found' });
  if (!host.mgmt_ip) return res.status(400).json({ error: 'host_without_mgmt_ip', message: 'host has no management IP' });

  let cred: MaterializedSshCredential | null = null;
  try {
    cred = await getSshCredentialForHost(host.id);
    const read = await readHostFirewallLogs(sshHostInfo(host, cred), limit);
    const active = await activeFirewallSession(host.id);
    // Kernel log prefixes are short, so long rule names arrive cut off: show the full name from the host's policies.
    const { rows: knownRules } = await pool.query(
      `SELECT pr.comment, pr.action, d.id::text AS "deploymentId" FROM policy_rules pr
         JOIN deployments d ON d.policy_version_id = pr.policy_version_id
         JOIN deployment_hosts dh ON dh.deployment_id = d.id
        WHERE dh.host_id = $1 AND dh.status = 'SUCCEEDED' AND pr.comment IS NOT NULL AND pr.comment <> ''
        ORDER BY COALESCE(dh.applied_at, dh.finished_at) DESC NULLS LAST
        LIMIT 500`,
      [host.id]
    );
    // read.lines is bounded (count and length) by the executor, and the parser is linear and cuts lines itself.
    const entries = parseFirewallLogs(read.lines.join('\n'))
      .filter((e) => !e.loopback)
      .map((e) => ({
        at: parseLogTimestamp(e.timestamp),
        timestamp: e.timestamp,
        action: e.action,
        // Log-only sessions never block. firewalld rules deployed by older versions also use the FW-AUDIT prefix, and those do enforce.
        logOnly: e.logPrefix === 'FW-AUDIT' &&!['firewalld', 'ufw'].includes(host.firewall_backend),
        direction: e.direction,
        sourceIp: e.sourceIp,
        destinationIp: e.destinationIp,
        protocol: e.protocol,
        sourcePort: e.sourcePort ?? null,
        destinationPort: e.destinationPort ?? null,
        rule: expandRuleLabel(e.ruleLabel, e.action, knownRules),
        inInterface: e.inInterface ?? null,
        outInterface: e.outInterface ?? null
      }))
      .sort((a, b) => (b.at ?? 0) - (a.at ?? 0))
      .slice(0, limit);
    return res.json({
      hostId: host.id,
      hostname: host.hostname,
      success: read.success,
      source: read.source,
      // Lines from /var/log/messages or /var/log/syslog (no kernel-only source on the host): local users can forge them.
      unverified: !!read.unverified,
      ...(read.unverified ? { warning: `Unverified: ${UNVERIFIED_LOG_SOURCE_MESSAGE}` } : {}),
      activeSession: active?.kind ?? null,
      entries,
      error: read.success ? null : (read.error ?? 'read failed'),
      readAt: new Date().toISOString()
    });
  } catch (error: any) {
    const msg = error?.message ?? String(error);
    return res.status(502).json({
      error: 'log_read_failed',
      message: msg === 'missing_ssh_credential' ? 'No SSH credential configured for this host' : msg
    });
  } finally {
    cred?.cleanup();
  }
});

/**
 * Scheduled drift detection (services/drift-monitor.ts).
 * GET /compliance/drift: the stored result of the last automatic check per host, the hosts it could not read
 * (`unreadable`) and the schedule. A host's `checkedAt` is the time of its last conclusive result.
 * POST /compliance/drift/run: start a run now (in the background); 409 when one is already in progress.
 */
complianceRouter.get('/drift', async (_req, res) => {
  const { listDriftStatus, listUnreadableHosts, driftCheckIntervalMinutes, driftRunInProgress } = await import('../services/drift-monitor.js');
  const hosts = await listDriftStatus();
  // Hosts the check should cover but could not read: their stored status (if any) is not a fresh result.
  const unreadable = await listUnreadableHosts();
  return res.json({
    intervalMinutes: driftCheckIntervalMinutes(),
    running: driftRunInProgress(),
    drifted: hosts.filter((h: any) => h.status === 'drifted').length,
    unreadableCount: unreadable.length,
    unreadable,
    hosts,
  });
});

complianceRouter.post('/drift/run', async (req, res) => {
  const { runDriftMonitor, driftRunInProgress } = await import('../services/drift-monitor.js');
  if (driftRunInProgress()) return res.status(409).json({ error: 'drift_run_in_progress', message: 'a drift check is already running' });
  await auditRequest(req, { action: 'COMPLIANCE_DRIFT_RUN', entityType: 'system', entityId: '00000000-0000-0000-0000-000000000000', metadata: {} });
  void runDriftMonitor({ triggeredBy: req.auth?.userId ?? 'manual' }).catch((e) => {
    // eslint-disable-next-line no-console
    console.error('[Drift Monitor] manual run failed:', e?.message ?? e);
  });
  return res.status(202).json({ started: true });
});

/**
 * Out-of-date policies (services/policy-staleness.ts): hosts whose deployed rules no longer match what their version
 * compiles to with today's inventory. Database and compiler only; no host is contacted.
 * GET /compliance/outdated: the stored result. POST /compliance/outdated/run: recompute now and return it.
 */
complianceRouter.get('/outdated', async (_req, res) => {
  const { listOutdatedHosts, stalenessIntervalMinutes } = await import('../services/policy-staleness.js');
  const hosts = await listOutdatedHosts();
  const last = await pool.query(`SELECT max(checked_at) AS checked_at, count(*)::int AS hosts FROM host_policy_staleness`);
  return res.json({ intervalMinutes: stalenessIntervalMinutes(), checkedAt: last.rows[0]?.checked_at ?? null, hostsChecked: last.rows[0]?.hosts ?? 0, hosts });
});

complianceRouter.post('/outdated/run', async (_req, res) => {
  const { runStalenessCheck, listOutdatedHosts } = await import('../services/policy-staleness.js');
  const summary = await runStalenessCheck();
  return res.json({ summary, hosts: await listOutdatedHosts() });
});

export default complianceRouter;
