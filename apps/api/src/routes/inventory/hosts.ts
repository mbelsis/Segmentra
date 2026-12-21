import { Router } from 'express';
import { z } from 'zod';
import { updateSchema } from '../../lib/zod-update.js';

import { pool } from '../../db/pool.js';
import { requireAuth, requireRole } from '../../middleware/auth.js';
import { isUsableHostAddress } from '../../services/ip-utils.js';
import { removeSegmentraPolicy } from '@segmentra/executor';
import { auditIpFromRequest, createAuditEvent } from '../../services/audit.js';
import { acquireHostLock, acquireHostLocks, activeFirewallSession, HostLockTimeoutError } from '../../services/host-lock.js';
import {
  CREDENTIAL_SCOPE_CHANGE_FORBIDDEN,
  credentialScopedIds,
  effectiveCredentialsForHosts,
  getSshCredentialForHost,
  sshAuthFields,
  type MaterializedSshCredential
} from '../../services/ssh-credentials.js';
import { SecretDecryptError } from '../../services/crypto.js';
import { acquireRuleGuardLock, createSharedRuleMatcher, evaluateHostAgainstRules, ruleTagScopeGuard, TAG_RULE_EVALUATION_INCOMPLETE } from '../../services/tag-rule-engine.js';
import { triggerTemplateAutoApply } from '../../services/template-engine.js';
import { countRuleReferences } from '../../lib/rule-references.js';
import { getHostProjectPattern, NO_PROJECT, projectOverrideSchema } from '../../services/host-projects.js';

/** Re-run tag rules for a host after attributes changed; never fails the request. */
function reevaluateHostTags(hostId: string) {
  void evaluateHostAgainstRules(hostId).catch((e) => {
    // eslint-disable-next-line no-console
    console.error(`[Hosts] Tag rule re-evaluation for host ${hostId} failed:`, e);
  });
}

type Queryable = { query: (sql: string, params?: any[]) => Promise<{ rows: any[]; rowCount?: number | null }> };

/** Audit event written on `db` (a client inside the caller's transaction, or the pool). */
async function auditHost(db: Queryable, req: any, action: string, entityId: string | null, metadata: Record<string, any>) {
  await db.query(
    `INSERT INTO audit_events (actor_user_id, action, entity_type, entity_id, ip_address, metadata)
     VALUES ((SELECT id FROM users WHERE username=$1 LIMIT 1), $2, 'host', COALESCE($3::uuid, uuid_generate_v4()), $4, $5)`,
    [req.auth!.username, action, entityId, auditIpFromRequest(req), JSON.stringify(metadata)]
  );
}

/**
 * Session statuses during which a learning / policy-test session owns the host's firewall or is collecting its logs.
 * Deleting the host then would cascade the session away and nothing would ever restore the host's rules (E-08).
 */
const HOST_DELETE_BLOCKING_SESSION_STATUSES = ['PENDING', 'DEPLOYING', 'RUNNING', 'COLLECTING'];
/** Bounded wait for the host lock on delete (a long-running deployment / session start holds it). */
const HOST_DELETE_LOCK_TIMEOUT_MS = 15_000;

async function hostsWithActiveSessions(hostIds: string[]): Promise<Array<{ hostname: string; kind: string; status: string }>> {
  const { rows } = await pool.query(
    `SELECT h.hostname, s.kind, s.status FROM (
       SELECT host_id, 'learning' AS kind, status FROM firewall_audit_sessions WHERE host_id = ANY($1::uuid[]) AND status = ANY($2::text[])
       UNION ALL
       SELECT host_id, 'policy_test' AS kind, status FROM policy_test_sessions WHERE host_id = ANY($1::uuid[]) AND status = ANY($2::text[])
     ) s JOIN hosts h ON h.id = s.host_id ORDER BY h.hostname`,
    [hostIds, HOST_DELETE_BLOCKING_SESSION_STATUSES]
  );
  return rows;
}

/** HOST-scoped SSH credentials of these hosts (deleting the host would orphan them). */
async function hostScopedCredentials(hostIds: string[]): Promise<string[]> {
  const { rows } = await pool.query(
    `SELECT name FROM ssh_credentials WHERE scope_type = 'HOST' AND scope_id = ANY($1::uuid[]) ORDER BY name`,
    [hostIds]
  );
  return rows.map((r: any) => r.name);
}

/** Run `fn` holding the host locks of `hostIds` (bounded wait); a timeout answers 409 host_busy. */
async function withHostDeleteLocks(res: any, hostIds: string[], fn: () => Promise<void>): Promise<void> {
  let release: (() => Promise<void>) | null = null;
  try {
    release = await acquireHostLocks(hostIds, { timeoutMs: HOST_DELETE_LOCK_TIMEOUT_MS });
  } catch (e) {
    if (e instanceof HostLockTimeoutError) {
      res.status(409).json({ error: 'host_busy', message: 'A deployment or firewall session is currently using this host. Try again when it has finished.' });
      return;
    }
    throw e;
  }
  try {
    await fn();
  } finally {
    await release();
  }
}

/** Case-insensitive hostname clash (hosts.hostname is unique; names differing only in case are refused too). */
async function hostnameTaken(db: Queryable, hostname: string, exceptId: string | null): Promise<boolean> {
  const { rows } = await db.query(
    `SELECT 1 FROM hosts WHERE lower(hostname) = lower($1) AND ($2::uuid IS NULL OR id <> $2::uuid) LIMIT 1`,
    [hostname, exceptId]
  );
  return !!rows[0];
}
/** An existing host whose management IP and/or SSH port a CSV import changed (HOST_BULK_IMPORT audit metadata). */
type CsvTargetChange = {
  hostname: string;
  hostId: string;
  mgmtIp?: { old: string | null; new: string | null };
  sshPort?: { old: number; new: number };
};
/** Rows per CSV import (each row is checked and written in the import's one transaction). */
const MAX_CSV_IMPORT_ROWS = 5000;
const HOSTNAME_EXISTS = { error: 'hostname_exists', message: 'A host with this hostname already exists (hostnames are compared ignoring case).' } as const;

/**
 * Another host with the same SSH target: management address and SSH port (addresses compared as addresses, so
 * 10.0.0.5 and 10.0.0.5/32 or two spellings of one IPv6 address are the same). Two rows for one machine would take
 * separate host locks and overwrite each other's rulesets. The same address with different SSH ports is allowed:
 * machines behind one NAT gateway or bastion reached through port forwards. Returns its hostname, or null.
 */
export async function mgmtIpTakenBy(db: Queryable, mgmtIp: string, sshPort: number, exceptHostId: string | null): Promise<string | null> {
  const { rows } = await db.query(
    `SELECT hostname FROM hosts
      WHERE mgmt_ip IS NOT NULL AND host(mgmt_ip) = host($1::inet) AND ssh_port = $2
        AND ($3::uuid IS NULL OR id <> $3::uuid)
      ORDER BY hostname LIMIT 1`,
    [mgmtIp, sshPort, exceptHostId]
  );
  return rows[0]?.hostname ?? null;
}
export function mgmtIpTakenBody(hostname: string) {
  return {
    error: 'mgmt_ip_taken',
    message: `Host "${hostname}" already uses this management IP and SSH port. Each machine must appear only once in the inventory (two entries would overwrite each other's rules); machines behind one address need different SSH ports.`,
    hostname
  };
}

export const SWARM_FORBIDDEN = {
  error: 'forbidden',
  message: "Only admins can set or change a host's Docker Swarm settings (cluster, role, address): they open the Swarm ports to that address on the other nodes."
} as const;

/** Hosts referenced by deployment history cannot be deleted (deployment_hosts FK has no cascade). */
async function hostsWithDeploymentHistory(hostIds: string[]): Promise<Array<{ id: string; hostname: string }>> {
  const { rows } = await pool.query(
    `SELECT DISTINCT h.id, h.hostname FROM deployment_hosts dh JOIN hosts h ON h.id = dh.host_id
      WHERE dh.host_id = ANY($1::uuid[]) ORDER BY h.hostname`,
    [hostIds]
  );
  return rows;
}

/** Attach `effective_credential` (non-secret summary, or null) to host objects, in one query. */
async function withEffectiveCredentials<T extends { id: string }>(hosts: T[]): Promise<Array<T & { effective_credential: any }>> {
  const map = await effectiveCredentialsForHosts(hosts.map((h) => String(h.id)));
  return hosts.map((h) => ({ ...h, effective_credential: map.get(String(h.id)) ?? null }));
}

/**
 * Validate an explicit SSH credential assignment (hosts.ssh_credential_id). Only admins may
 * change it (credentials are admin-managed); null clears it. Returns an error response or null.
 */
async function credentialAssignmentProblem(req: any, body: any, value: string | null | undefined): Promise<{ status: number; body: any } | null> {
  if (!Object.prototype.hasOwnProperty.call(body ?? {}, 'sshCredentialId')) return null;
  if (!req.auth?.roles?.includes('admin')) {
    return { status: 403, body: { error: 'forbidden', message: 'Only admins can change the SSH credential assigned to a host.' } };
  }
  if (value) {
    const { rows } = await pool.query(`SELECT 1 FROM ssh_credentials WHERE id = $1`, [value]);
    if (!rows[0]) return { status: 400, body: { error: 'ssh_credential_not_found', message: 'The selected SSH credential does not exist.' } };
  }
  return null;
}

/** Published-port enforcement and the encrypted-overlay switch change what an approved policy compiles to. */
export const DOCKER_SETTINGS_FORBIDDEN = {
  error: 'forbidden',
  message: "Only admins can change a host's Docker settings (rules on published ports, encrypted overlay): they change what the firewall enforces on the host."
} as const;

/** A rename that moves the host to another project changes which hosts "same project only" rules resolve to. */
export const PROJECT_CHANGE_FORBIDDEN = {
  error: 'project_change_requires_admin',
  message: 'This new name would move the host to another project. Only an admin can do that. A new name inside the same project is fine.'
} as const;

export const SSH_TARGET_FORBIDDEN = {
  error: 'forbidden',
  message: "Only admins can set or change a host's SSH address/port"
} as const;
const DEFAULT_SSH_PORT = 22;

/**
 * The SSH target of a host (mgmt_ip + ssh_port) decides where the automatically resolved, admin-managed
 * SSH credential (login / sudo password, key) is sent. Host keys are accepted on first use
 * (StrictHostKeyChecking=accept-new), so whoever can point a host at an address they control receives the
 * credential on the next readiness check / deployment. Setting or changing it is therefore admin-only;
 * operators may create hosts without a target (address empty, default port) and edit everything else.
 * The executors only ever connect to mgmt_ip (never to the hostname), so the hostname stays operator-editable.
 */
export function isAdmin(req: any): boolean {
  return Boolean(req.auth?.roles?.includes('admin'));
}

/** Create: a non-admin may not give an address or a non-default port. */
export function createSshTargetForbidden(req: any, b: { mgmtIp?: string | null; sshPort?: number | null }): boolean {
  if (isAdmin(req)) return false;
  if (b.mgmtIp !== undefined && b.mgmtIp !== null && String(b.mgmtIp).trim() !== '') return true;
  if (b.sshPort !== undefined && b.sshPort !== null && b.sshPort !== DEFAULT_SSH_PORT) return true;
  return false;
}

/** Columns of the CSV import (header names after normalizeCsvHeader); documented in the import dialog. */
export const CSV_COLUMNS = new Set(['hostname', 'mgmt_ip', 'ssh_port', 'vlan', 'tags', 'firewall_backend', 'enabled']);
export function normalizeCsvHeader(h: string): string {
  return String(h ?? '').trim().toLowerCase().replace(/[\s-]+/g, '_');
}

export const hostsRouter = Router();

// Apply authentication to all routes
hostsRouter.use(requireAuth);

// GET endpoints are read-only and accessible to viewers
hostsRouter.get('/', requireRole('viewer', 'operator', 'approver', 'admin'), async (req, res) => {
  const hostname = String(req.query.hostname ?? '');
  const tag = String(req.query.tag ?? '');
  const vlan = String(req.query.vlan ?? '');
  const ip = String(req.query.ip ?? '');
  const env = String(req.query.env ?? '');
  const backend = String(req.query.backend ?? '');
  // project: the hosts of one project; noproject=true: the hosts that have none
  const project = String(req.query.project ?? '').trim().toLowerCase();
  const noProject = req.query.noproject === 'true' || req.query.noproject === '1';
  const enabled = req.query.enabled !== undefined ? req.query.enabled === 'true' || req.query.enabled === '1' : undefined;
  const parsedPage = parseInt(String(req.query.page ?? '1'), 10);
  const parsedLimit = parseInt(String(req.query.limit ?? '50'), 10);
  const limit = Math.min(1000, Math.max(1, Number.isFinite(parsedLimit) ? parsedLimit : 50));
  const page = Math.max(1, Number.isFinite(parsedPage) ? parsedPage : 1);
  const offset = (page - 1) * limit;

  const where: string[] = [];
  const params: any[] = [];

  if (hostname) {
    params.push(`%${hostname}%`);
    where.push(`h.hostname ILIKE $${params.length}`);
  }
  if (ip) {
    params.push(`%${ip}%`);
    where.push(`(h.mgmt_ip::text ILIKE $${params.length} OR h.hostname ILIKE $${params.length})`);
  }
  if (env) {
    params.push(env);
    where.push(`h.environment = $${params.length}`);
  }
  if (backend) {
    params.push(backend);
    where.push(`h.firewall_backend = $${params.length}`);
  }
  if (vlan) {
    params.push(vlan);
    where.push(`v.vlan_tag::text = $${params.length}`);
  }
  if (tag) {
    params.push(tag);
    where.push(`t.name = $${params.length}`);
  }
  if (enabled !== undefined) {
    params.push(enabled);
    where.push(`h.enabled = $${params.length}`);
  }
  if (noProject) {
    where.push(`segmentra_host_project(h.hostname, h.project_override) IS NULL`);
  } else if (project) {
    params.push(project);
    where.push(`segmentra_host_project(h.hostname, h.project_override) = $${params.length}`);
  }

  const whereClause = where.length > 0 ? `WHERE ${where.join(' AND ')}` : '';

  // Get total count
  const countSql = `
    SELECT COUNT(DISTINCT h.id) as total
    FROM hosts h
    LEFT JOIN vlans v ON v.id = h.vlan_id
    LEFT JOIN host_tags ht ON ht.host_id = h.id
    LEFT JOIN tags t ON t.id = ht.tag_id
    ${whereClause}
  `;
  const countResult = await pool.query(countSql, params);
  const total = parseInt(countResult.rows[0].total, 10);

  // Get paginated hosts
  const sql = `
    SELECT DISTINCT h.*, v.vlan_tag, v.name as vlan_name, segmentra_host_project(h.hostname, h.project_override) AS project
    FROM hosts h
    LEFT JOIN vlans v ON v.id = h.vlan_id
    LEFT JOIN host_tags ht ON ht.host_id = h.id
    LEFT JOIN tags t ON t.id = ht.tag_id
    ${whereClause}
    ORDER BY h.hostname ASC
    LIMIT $${params.length + 1} OFFSET $${params.length + 2}
  `;

  const { rows } = await pool.query(sql, [...params, limit, offset]);
  
  // Group hosts and collect their tags
  const hostMap = new Map();
  for (const row of rows) {
    if (!hostMap.has(row.id)) {
      hostMap.set(row.id, {
        ...row,
        tags: []
      });
    }
  }
  
  // Get tags for all hosts
  const hostIds = Array.from(hostMap.keys());
  if (hostIds.length > 0) {
    const tagRows = await pool.query(
      `SELECT ht.host_id, t.id, t.name, ht.source, ht.source_rule_id
       FROM host_tags ht
       JOIN tags t ON t.id = ht.tag_id
       WHERE ht.host_id = ANY($1::uuid[])
       ORDER BY t.name`,
      [hostIds]
    );
    for (const tagRow of tagRows.rows) {
      const host = hostMap.get(tagRow.host_id);
      if (host) {
        host.tags.push({ id: tagRow.id, name: tagRow.name, source: tagRow.source, sourceRuleId: tagRow.source_rule_id });
      }
    }
  }
  
  res.json({ 
    hosts: await withEffectiveCredentials(Array.from(hostMap.values())),
    pagination: {
      page,
      limit,
      total,
      totalPages: Math.ceil(total / limit)
    }
  });
});

const createHostSchema = z.object({
  hostname: z.string().min(1).max(255).regex(/^[a-zA-Z0-9._-]+$/, 'Hostname can only contain letters, numbers, dots, hyphens, and underscores'),
  mgmtIp: z
    .string()
    .trim()
    .optional()
    .refine((v) => v === undefined || v === '' || isUsableHostAddress(v), { message: 'mgmtIp must be a valid IPv4 or IPv6 host address (not 0.0.0.0, :: or an IPv4-mapped IPv6 address)' }),
  sshPort: z.number().int().min(1).max(65535).optional(),
  /**
   * Port sshd listens on ON the host, when it differs from sshPort because Segmentra reaches the host through a port
   * forward (gw:2222 -> host:22). The management SSH baseline rule opens this port. null/omitted = same as sshPort.
   * Admin only, like the SSH target itself.
   */
  sshListenPort: z.number().int().min(1).max(65535).nullable().optional(),
  // Project set by hand; null/absent = derived from the hostname (services/host-projects.ts). Admin only.
  // "-" (NO_PROJECT) = not part of a project, whatever the hostname looks like.
  projectOverride: projectOverrideSchema.nullable().optional(),
  environment: z.string().optional(),
  osFamily: z.string().optional(),
  firewallBackend: z.enum(['nftables', 'iptables', 'firewalld', 'ufw', 'auto']).optional(),
  vlanId: z.string().guid().nullable().optional(),
  tagIds: z.array(z.string().guid()).optional().default([]),
  enabled: z.boolean().optional(),
  /** Explicit SSH credential (admin only); null/omitted = automatic (by credential scope). */
  sshCredentialId: z.string().guid().nullable().optional(),
  /** Docker Swarm node: name of the swarm (groups its nodes); null/'' = not a Swarm node. */
  swarmCluster: z.string().trim().max(100).nullable().optional(),
  /** Role in the swarm (defaults to worker when swarmCluster is set). */
  swarmRole: z.enum(['manager', 'worker']).nullable().optional(),
  /** Address the node uses in the swarm (--advertise-addr); defaults to the management IP. */
  swarmAddr: z
    .string()
    .trim()
    .nullable()
    .optional()
    .refine((v) => v === undefined || v === null || v === '' || isUsableHostAddress(v), { message: 'swarmAddr must be a valid IPv4 or IPv6 host address' }),
  /** Overlay networks use IPsec (--opt encrypted): also allow ESP between the nodes. */
  swarmEncryptedOverlay: z.boolean().optional(),
  /** Apply the inbound policy rules also to Docker-published ports (DNAT; Swarm routing mesh). */
  dockerPublishedPorts: z.boolean().optional()
});

/** Normalised Swarm columns from a request: cluster, role (default worker), address. */
function swarmColumns(b: { swarmCluster?: string | null; swarmRole?: 'manager' | 'worker' | null; swarmAddr?: string | null }) {
  const cluster = b.swarmCluster && b.swarmCluster.trim() ? b.swarmCluster.trim() : null;
  return { cluster, role: cluster ? (b.swarmRole ?? 'worker') : null, addr: cluster && b.swarmAddr && b.swarmAddr.trim() ? b.swarmAddr.trim() : null };
}

// Write operations require operator/admin
hostsRouter.post('/', requireRole('operator', 'admin'), async (req, res) => {
  const parsed = createHostSchema.safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: 'invalid_body', details: parsed.error.issues });
  const b = parsed.data;
  const credProblem = await credentialAssignmentProblem(req, req.body, b.sshCredentialId);
  if (credProblem) return res.status(credProblem.status).json(credProblem.body);
  if (createSshTargetForbidden(req, b)) return res.status(403).json(SSH_TARGET_FORBIDDEN);
  if (!isAdmin(req) && b.sshListenPort != null) return res.status(403).json({ error: 'forbidden', message: 'Only an admin can set the SSH listen port of a host' });
  if (!isAdmin(req) && b.projectOverride != null) return res.status(403).json({ error: 'forbidden', message: 'Only an admin can set the project of a host by hand' });

  const swarmCols = swarmColumns(b);
  // Swarm membership opens the Swarm ports to the node's address on every other node: admin-only like mgmtIp.
  if (!isAdmin(req) && swarmCols.cluster !== null) return res.status(403).json(SWARM_FORBIDDEN);
  // Same for the two Docker switches: the defaults (off) may be sent with the whole form.
  if (!isAdmin(req) && (b.dockerPublishedPorts === true || b.swarmEncryptedOverlay === true)) return res.status(403).json(DOCKER_SETTINGS_FORBIDDEN);
  if (!isAdmin(req)) {
    const scopedTags = await credentialScopedIds('TAG', b.tagIds ?? []);
    const scopedVlan = await credentialScopedIds('VLAN', [b.vlanId]);
    if (scopedTags.size > 0 || scopedVlan.size > 0) return res.status(403).json(CREDENTIAL_SCOPE_CHANGE_FORBIDDEN);
  }

  // All queries run on the one client and it is released before anything else touches the pool: a handler that
  // holds a pooled client while waiting for a second one deadlocks the API once enough requests do it at once.
  let hostRow: any;
  let tagRows: any[];
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    if (await hostnameTaken(client, b.hostname, null)) {
      await client.query('ROLLBACK');
      return res.status(409).json(HOSTNAME_EXISTS);
    }
    if (b.mgmtIp) {
      const takenBy = await mgmtIpTakenBy(client, b.mgmtIp, b.sshPort ?? DEFAULT_SSH_PORT, null);
      if (takenBy) {
        await client.query('ROLLBACK');
        return res.status(409).json(mgmtIpTakenBody(takenBy));
      }
    }
    // Non-admins: the new host's attributes / manual tags must not make a tag rule assign a credential-scoped tag.
    const ruleGuard = isAdmin(req) ? null : await ruleTagScopeGuard(client, { hostIds: [] });

    const { rows } = await client.query(
      `INSERT INTO hosts (hostname, mgmt_ip, ssh_port, environment, os_family, firewall_backend, vlan_id, enabled, ssh_credential_id,
                          swarm_cluster, swarm_role, swarm_addr, swarm_encrypted_overlay, docker_published_ports)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)
       RETURNING *`,
      [
        b.hostname,
        b.mgmtIp || null,
        b.sshPort ?? 22,
        b.environment ?? null,
        b.osFamily ?? null,
        b.firewallBackend ?? 'auto',
        b.vlanId ?? null,
        b.enabled ?? true,
        b.sshCredentialId ?? null,
        swarmCols.cluster,
        swarmCols.role,
        swarmCols.addr,
        b.swarmEncryptedOverlay ?? false,
        b.dockerPublishedPorts ?? false
      ]
    );
    const host = rows[0];
    if (b.sshListenPort != null) {
      await client.query(`UPDATE hosts SET ssh_listen_port = $2 WHERE id = $1`, [host.id, b.sshListenPort]);
      host.ssh_listen_port = b.sshListenPort;
    }
    if (b.projectOverride != null) {
      await client.query(`UPDATE hosts SET project_override = $2 WHERE id = $1`, [host.id, b.projectOverride]);
      host.project_override = b.projectOverride;
    }

    // Add tags
    if (b.tagIds && b.tagIds.length > 0) {
      for (const tagId of b.tagIds) {
        await client.query(
          `INSERT INTO host_tags (host_id, tag_id, source) VALUES ($1, $2, 'manual') ON CONFLICT DO NOTHING`,
          [host.id, tagId]
        );
      }
    }

    if (ruleGuard) {
      const blocked = await ruleGuard({ hostIds: [host.id] });
      if (blocked) {
        await client.query('ROLLBACK');
        return res.status(403).json(blocked);
      }
    }

    await auditHost(client, req, 'HOST_CREATE', host.id, {
      hostname: b.hostname,
      ...(b.tagIds?.length ? { tagIds: b.tagIds } : {}),
      ...(swarmCols.cluster ? { swarm: swarmCols } : {}),
      firewallBackend: b.firewallBackend ?? 'auto',
      dockerPublishedPorts: b.dockerPublishedPorts ?? false
    });
    await client.query('COMMIT');

    // Fetch host with tags and VLAN
    hostRow = (await client.query(
      `SELECT h.*, v.vlan_tag, v.name as vlan_name, segmentra_host_project(h.hostname, h.project_override) AS project
       FROM hosts h
       LEFT JOIN vlans v ON v.id = h.vlan_id
       WHERE h.id = $1`,
      [host.id]
    )).rows[0];
    tagRows = (await client.query(
      `SELECT t.id, t.name FROM host_tags ht JOIN tags t ON t.id = ht.tag_id WHERE ht.host_id = $1`,
      [host.id]
    )).rows;
  } catch (e) {
    await client.query('ROLLBACK').catch(() => {});
    throw e;
  } finally {
    client.release();
  }

  triggerTemplateAutoApply(b.tagIds ?? [], req.auth?.userId ?? null);
  reevaluateHostTags(hostRow.id);
  const [hostOut] = await withEffectiveCredentials([{ ...hostRow, tags: tagRows }]);
  res.status(201).json({ host: hostOut });
});

// Projects overview: every project with its hosts, and the hosts without one. Read live with the same SQL
// function the compile sites use, so what is shown here is what a "Same project only" rule resolves to.
// Must stay above '/:id'.
hostsRouter.get('/projects/overview', requireRole('viewer', 'operator', 'approver', 'admin'), async (_req, res) => {
  const { rows } = await pool.query(
    `SELECT h.id, h.hostname, host(h.mgmt_ip) AS mgmt_ip, h.enabled, h.firewall_backend, h.project_override,
            segmentra_host_project(h.hostname, h.project_override) AS project,
            COALESCE(array_agg(t.name ORDER BY t.name) FILTER (WHERE t.id IS NOT NULL), '{}') AS tags
       FROM hosts h
       LEFT JOIN host_tags ht ON ht.host_id = h.id
       LEFT JOIN tags t ON t.id = ht.tag_id
      GROUP BY h.id
      ORDER BY h.hostname`
  );
  // The policy each host runs now: its latest successful deployment, unless expiry removed the rules afterwards
  // (the same rule as Active Rules, GET /troubleshoot/hosts/:id/policies), with that policy set's baseline.
  const current = new Map<string, any>((await pool.query(
    `SELECT * FROM (
       SELECT DISTINCT ON (dh.host_id)
              dh.host_id, dh.expiry_status, ps.id AS policy_set_id, ps.name AS policy_set_name, pv.version_number,
              (SELECT b.name FROM policy_versions bv JOIN policy_sets b ON b.id = bv.policy_set_id WHERE bv.id = d.base_policy_version_id) AS base_name
         FROM deployment_hosts dh
         JOIN deployments d ON d.id = dh.deployment_id
         JOIN policy_versions pv ON pv.id = d.policy_version_id
         JOIN policy_sets ps ON ps.id = pv.policy_set_id
        WHERE dh.status = 'SUCCEEDED'
        ORDER BY dh.host_id, COALESCE(dh.applied_at, dh.finished_at, d.created_at) DESC, d.created_at DESC
     ) cur WHERE cur.expiry_status IS DISTINCT FROM 'REMOVED'`
  )).rows.map((r: any) => [r.host_id, r]));
  const projects = new Map<string, any[]>();
  const noProject: any[] = [];
  for (const r of rows) {
    const host = { id: r.id, hostname: r.hostname, mgmtIp: r.mgmt_ip, enabled: r.enabled, firewallBackend: r.firewall_backend,
      setByHand: r.project_override != null, excluded: r.project_override === NO_PROJECT, tags: r.tags as string[],
      // null: Segmentra has no rules on this host (nothing deployed, or removed on expiry)
      currentPolicy: current.has(r.id)
        ? { policySetId: current.get(r.id).policy_set_id, name: current.get(r.id).policy_set_name, version: current.get(r.id).version_number, baseName: current.get(r.id).base_name ?? null }
        : null };
    if (!r.project) { noProject.push(host); continue; }
    if (!projects.has(r.project)) projects.set(r.project, []);
    projects.get(r.project)!.push(host);
  }
  res.json({
    pattern: await getHostProjectPattern(pool),
    projects: [...projects.entries()].sort((a, b) => a[0].localeCompare(b[0])).map(([name, hosts]) => {
      const tagCounts = new Map<string, number>();
      for (const h of hosts) for (const t of h.tags) tagCounts.set(t, (tagCounts.get(t) ?? 0) + 1);
      return {
        name,
        hostCount: hosts.length,
        enabledCount: hosts.filter((h) => h.enabled).length,
        tags: [...tagCounts.entries()].sort((a, b) => a[0].localeCompare(b[0])).map(([tag, count]) => ({ name: tag, count })),
        hosts
      };
    }),
    noProject
  });
});

// Docker Swarm overview: hosts that carry a Swarm name, grouped by swarm, with the time of their last successful deployment.
// Must stay above '/:id'.
hostsRouter.get('/swarms/overview', requireRole('viewer', 'operator', 'approver', 'admin'), async (_req, res) => {
  const { rows } = await pool.query(
    `SELECT h.id, h.hostname, h.mgmt_ip, h.enabled, h.firewall_backend, h.swarm_cluster, h.swarm_role, h.swarm_addr,
            h.swarm_encrypted_overlay, h.docker_published_ports, h.created_at, h.updated_at,
            (SELECT max(COALESCE(dh.finished_at, d.finished_at, d.created_at))
               FROM deployment_hosts dh JOIN deployments d ON d.id = dh.deployment_id
              WHERE dh.host_id = h.id AND dh.status = 'SUCCEEDED' AND COALESCE(dh.expiry_status, '') <> 'REMOVED') AS last_deployed_at
       FROM hosts h
      WHERE h.swarm_cluster IS NOT NULL AND h.swarm_cluster <> ''
      ORDER BY h.swarm_cluster, h.swarm_role, h.hostname`
  );
  const swarms = new Map<string, any[]>();
  for (const r of rows) {
    if (!swarms.has(r.swarm_cluster)) swarms.set(r.swarm_cluster, []);
    swarms.get(r.swarm_cluster)!.push(r);
  }
  res.json({ swarms: [...swarms.entries()].map(([name, nodes]) => ({ name, nodes })) });
});

hostsRouter.get('/:id', requireRole('viewer', 'operator', 'approver', 'admin'), async (req, res) => {
  const { rows } = await pool.query(
    `SELECT h.*, v.vlan_tag, v.name as vlan_name, segmentra_host_project(h.hostname, h.project_override) AS project
     FROM hosts h
     LEFT JOIN vlans v ON v.id = h.vlan_id
     WHERE h.id=$1`,
    [req.params.id]
  );
  if (!rows[0]) return res.status(404).json({ error: 'not_found' });
  
  const tagRows = await pool.query(
    `SELECT t.id, t.name, ht.source, ht.source_rule_id AS "sourceRuleId"
       FROM host_tags ht JOIN tags t ON t.id = ht.tag_id WHERE ht.host_id = $1 ORDER BY t.name`,
    [req.params.id]
  );
  
  const [hostOut] = await withEffectiveCredentials([{ ...rows[0], tags: tagRows.rows }]);
  res.json({ host: hostOut });
});

const updateHostSchema = updateSchema(createHostSchema).extend({
  // null clears the management IP (admin only, like any change of the SSH target); '' / omitted keep it.
  mgmtIp: z
    .string()
    .trim()
    .nullable()
    .optional()
    .refine((v) => v === undefined || v === null || v === '' || isUsableHostAddress(v), { message: 'mgmtIp must be a valid IPv4 or IPv6 host address (not 0.0.0.0, :: or an IPv4-mapped IPv6 address)' })
});

/** Host columns whose old and new values are recorded in HOST_UPDATE (they change what the compiler emits). */
const AUDITED_HOST_COLUMNS = [
  'hostname', 'mgmt_ip', 'ssh_port', 'ssh_listen_port', 'project_override', 'vlan_id', 'enabled', 'firewall_backend', 'docker_published_ports',
  'swarm_cluster', 'swarm_role', 'swarm_addr', 'swarm_encrypted_overlay', 'ssh_credential_id', 'environment', 'os_family'
] as const;

function hostColumnChanges(before: any, after: any): Record<string, { from: any; to: any }> {
  const out: Record<string, { from: any; to: any }> = {};
  if (!before || !after) return out;
  for (const c of AUDITED_HOST_COLUMNS) {
    const from = before[c] ?? null;
    const to = after[c] ?? null;
    if (String(from) !== String(to)) out[c] = { from, to };
  }
  return out;
}

/**
 * True when the update changes what a firewall session on the host depends on: the firewall backend (the session's
 * backup can only be restored by the backend that took it) or the SSH target (the restore would go to another machine).
 * Such updates run under the host lock and are refused while a learning session or policy test is active.
 */
async function changesSessionTarget(hostId: string, body: any): Promise<boolean> {
  if (!z.string().guid().safeParse(hostId).success) return false;
  const parsed = updateHostSchema.safeParse(body);
  if (!parsed.success) return false; // answered with 400 by the handler
  const b = parsed.data;
  const newIp = typeof b.mgmtIp === 'string' && b.mgmtIp !== '' ? b.mgmtIp : null;
  const { rows } = await pool.query(
    `SELECT firewall_backend, ssh_port, (mgmt_ip IS DISTINCT FROM $2::inet) AS ip_differs, (mgmt_ip IS NULL) AS no_ip
       FROM hosts WHERE id = $1`,
    [hostId, newIp]
  );
  const cur = rows[0];
  if (!cur) return false;
  if (b.firewallBackend !== undefined && b.firewallBackend !== cur.firewall_backend) return true;
  if (b.sshPort !== undefined && b.sshPort !== null && Number(cur.ssh_port ?? DEFAULT_SSH_PORT) !== b.sshPort) return true;
  if (b.mgmtIp === null) return !cur.no_ip;
  return newIp !== null && Boolean(cur.ip_differs);
}

hostsRouter.put('/:id', requireRole('operator', 'admin'), async (req, res) => {
  if (!(await changesSessionTarget(req.params.id, req.body))) return updateHost(req, res);
  await withHostDeleteLocks(res, [req.params.id], async () => {
    const session = await activeFirewallSession(req.params.id);
    if (session) {
      res.status(409).json({
        error: 'host_has_active_session',
        message: `A ${session.kind === 'learning' ? 'firewall learning session' : 'policy test'} (${session.status}) is active on this host. Its rules are restored through the current firewall backend and SSH target: stop it before changing them.`
      });
      return;
    }
    await updateHost(req, res);
  });
});

async function updateHost(req: any, res: any) {
  const parsed = updateHostSchema.safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: 'invalid_body', details: parsed.error.issues });
  const b = parsed.data;
  // vlanId: null explicitly clears the VLAN; omitting it keeps the current value.
  const clearVlan = Object.prototype.hasOwnProperty.call(req.body ?? {}, 'vlanId') && b.vlanId === null;
  // sshCredentialId: present (uuid or null) = set/clear the explicit assignment (admin only).
  const setCredential = Object.prototype.hasOwnProperty.call(req.body ?? {}, 'sshCredentialId');
  const credProblem = await credentialAssignmentProblem(req, req.body, b.sshCredentialId);
  if (credProblem) return res.status(credProblem.status).json(credProblem.body);
  // Swarm profile: sent as a group (swarmCluster/swarmRole/swarmAddr); an empty cluster clears it.
  const sent = (k: string) => Object.prototype.hasOwnProperty.call(req.body ?? {}, k);
  const setSwarm = ['swarmCluster', 'swarmRole', 'swarmAddr'].some(sent);
  let swarmCols = swarmColumns(b);
  const clearMgmtIp = b.mgmtIp === null;
  const newMgmtIp = typeof b.mgmtIp === 'string' && b.mgmtIp !== '' ? b.mgmtIp : null;

  // Every query runs on this one client, which is released before the pool is used again (see POST).
  let hostRow: any;
  let tagRows: any[];
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    // Guard lock before any row lock (lock order: guard lock, then rows; see acquireRuleGuardLock).
    if (!isAdmin(req)) await acquireRuleGuardLock(client);

    // Operators may send the SSH address/port (the UI may send the whole form), but only unchanged.
    if (!isAdmin(req) && (clearMgmtIp || newMgmtIp !== null || b.sshPort !== undefined)) {
      const cur = await client.query(
        `SELECT (mgmt_ip IS NOT DISTINCT FROM $2::inet) AS same_ip, ssh_port FROM hosts WHERE id = $1 FOR UPDATE`,
        [req.params.id, newMgmtIp]
      );
      if (!cur.rows[0]) {
        await client.query('ROLLBACK');
        return res.status(404).json({ error: 'not_found' });
      }
      const ipChanged = (clearMgmtIp || newMgmtIp !== null) && !cur.rows[0].same_ip;
      const portChanged = b.sshPort !== undefined && b.sshPort !== null && Number(cur.rows[0].ssh_port ?? DEFAULT_SSH_PORT) !== b.sshPort;
      if (ipChanged || portChanged) {
        await client.query('ROLLBACK');
        return res.status(403).json(SSH_TARGET_FORBIDDEN);
      }
    }

    // Current row (locked) for the admin-only checks below and the old/new values in the audit event.
    // A missing row is answered by the UPDATE (404).
    const before = (await client.query(
      `SELECT id, hostname, host(mgmt_ip) AS mgmt_ip, ssh_port, ssh_listen_port, project_override, vlan_id, enabled, firewall_backend, docker_published_ports,
              swarm_cluster, swarm_role, swarm_addr, swarm_encrypted_overlay, ssh_credential_id, environment, os_family
         FROM hosts WHERE id = $1 FOR UPDATE`,
      [req.params.id]
    )).rows[0] ?? null;
    const currentTags: Array<{ tag_id: string; source: string }> = before && b.tagIds !== undefined
      ? (await client.query(`SELECT tag_id, source FROM host_tags WHERE host_id = $1`, [req.params.id])).rows
      : [];
    const tagsRemoved = b.tagIds !== undefined
      ? currentTags.filter((t) => t.source !== 'rule' && !b.tagIds!.includes(String(t.tag_id))).map((t) => String(t.tag_id))
      : [];
    const tagsAdded = b.tagIds !== undefined
      ? b.tagIds.filter((id) => !currentTags.some((t) => String(t.tag_id) === id))
      : [];

    // A partial Swarm update (role or address without the cluster name) keeps the stored values of the rest;
    // without this the missing cluster name would clear the whole membership.
    if (before && setSwarm && !sent('swarmCluster')) {
      swarmCols = swarmColumns({
        swarmCluster: before.swarm_cluster ?? null,
        swarmRole: sent('swarmRole') && b.swarmRole ? b.swarmRole : (before.swarm_role ?? null),
        swarmAddr: sent('swarmAddr') ? b.swarmAddr : (before.swarm_addr ?? null)
      });
    }

    if (before && !isAdmin(req)) {
      // Swarm membership is admin-only (like mgmtIp); the unchanged values may be resent with the whole form.
      if (setSwarm) {
        const same = (before.swarm_cluster ?? null) === swarmCols.cluster
          && (before.swarm_role ?? null) === swarmCols.role
          && (before.swarm_addr ?? null) === swarmCols.addr;
        if (!same) {
          await client.query('ROLLBACK');
          return res.status(403).json(SWARM_FORBIDDEN);
        }
      }
      // Rules on Docker-published ports and the encrypted-overlay switch: admin-only, unchanged values may be resent.
      const dockerChanged = (typeof b.dockerPublishedPorts === 'boolean' && b.dockerPublishedPorts !== Boolean(before.docker_published_ports))
        || (typeof b.swarmEncryptedOverlay === 'boolean' && b.swarmEncryptedOverlay !== Boolean(before.swarm_encrypted_overlay));
      if (dockerChanged) {
        await client.query('ROLLBACK');
        return res.status(403).json(DOCKER_SETTINGS_FORBIDDEN);
      }
      // A new hostname may not move the host to another project (the project is derived from the name unless set by
      // hand, and decides which hosts "same project only" rules resolve to): admin-only, like projectOverride below.
      // Compared by the SQL function itself on the locked row; a rename inside the project stays allowed.
      if (b.hostname) {
        const moved = (await client.query(
          `SELECT (segmentra_host_project($2::text, project_override) IS DISTINCT FROM segmentra_host_project(hostname, project_override)) AS project_changes
             FROM hosts WHERE id = $1`,
          [req.params.id, b.hostname]
        )).rows[0]?.project_changes === true;
        if (moved) {
          await client.query('ROLLBACK');
          return res.status(403).json(PROJECT_CHANGE_FORBIDDEN);
        }
      }
      // Tags / VLANs an SSH credential is scoped to decide which credential the host gets: admin-only.
      const newVlan = clearVlan ? null : (b.vlanId ?? before.vlan_id ?? null);
      const vlanChanged = String(newVlan ?? '') !== String(before.vlan_id ?? '');
      const scopedVlans = vlanChanged ? await credentialScopedIds('VLAN', [before.vlan_id, newVlan], client) : new Set<string>();
      const scopedTags = await credentialScopedIds('TAG', [...tagsAdded, ...tagsRemoved], client);
      if (scopedVlans.size > 0 || scopedTags.size > 0) {
        await client.query('ROLLBACK');
        return res.status(403).json(CREDENTIAL_SCOPE_CHANGE_FORBIDDEN);
      }
    }

    if (b.hostname && (await hostnameTaken(client, b.hostname, req.params.id))) {
      await client.query('ROLLBACK');
      return res.status(409).json(HOSTNAME_EXISTS);
    }
    // The SSH target after this update: a new address, a new port, or both (checked when either changes).
    const targetIp = clearMgmtIp ? null : (newMgmtIp ?? before?.mgmt_ip ?? null);
    const targetPort = b.sshPort ?? Number(before?.ssh_port ?? DEFAULT_SSH_PORT);
    if (targetIp !== null && (newMgmtIp !== null || b.sshPort !== undefined)) {
      const takenBy = await mgmtIpTakenBy(client, targetIp, targetPort, req.params.id);
      if (takenBy) {
        await client.query('ROLLBACK');
        return res.status(409).json(mgmtIpTakenBody(takenBy));
      }
    }
    // Non-admins: attributes, manual tags or enabling the host must not make a tag rule assign or remove a tag an
    // SSH credential is scoped to (rule-driven tags pick credentials like manual ones).
    const ruleGuard = isAdmin(req) ? null : await ruleTagScopeGuard(client, { hostIds: [req.params.id] });

    const { rows } = await client.query(
      `UPDATE hosts
       SET hostname = COALESCE($2, hostname),
           mgmt_ip = CASE WHEN $19::boolean THEN NULL ELSE COALESCE($3::inet, mgmt_ip) END,
           ssh_port = COALESCE($4, ssh_port),
           environment = COALESCE($5, environment),
           os_family = COALESCE($6, os_family),
           firewall_backend = COALESCE($7, firewall_backend),
           vlan_id = CASE WHEN $10::boolean THEN NULL ELSE COALESCE($8, vlan_id) END,
           enabled = COALESCE($9, enabled),
           ssh_credential_id = CASE WHEN $11::boolean THEN $12::uuid ELSE ssh_credential_id END,
           swarm_cluster = CASE WHEN $13::boolean THEN $14 ELSE swarm_cluster END,
           swarm_role = CASE WHEN $13::boolean THEN $15 ELSE swarm_role END,
           swarm_addr = CASE WHEN $13::boolean THEN $16 ELSE swarm_addr END,
           swarm_encrypted_overlay = COALESCE($17, swarm_encrypted_overlay),
           docker_published_ports = COALESCE($18, docker_published_ports),
           updated_at = now()
       WHERE id=$1
       RETURNING *, host(mgmt_ip) AS mgmt_ip_text`,
      [
        req.params.id,
        b.hostname ?? null,
        newMgmtIp,
        b.sshPort ?? null,
        b.environment ?? null,
        b.osFamily ?? null,
        b.firewallBackend ?? null,
        b.vlanId ?? null,
        typeof b.enabled === 'boolean' ? b.enabled : null,
        clearVlan,
        setCredential,
        b.sshCredentialId ?? null,
        setSwarm,
        swarmCols.cluster,
        swarmCols.role,
        swarmCols.addr,
        typeof b.swarmEncryptedOverlay === 'boolean' ? b.swarmEncryptedOverlay : null,
        typeof b.dockerPublishedPorts === 'boolean' ? b.dockerPublishedPorts : null,
        clearMgmtIp
      ]
    );
    if (!rows[0]) {
      await client.query('ROLLBACK');
      return res.status(404).json({ error: 'not_found' });
    }
    // sshListenPort: present (number or null) = set/clear. It decides which port the SSH baseline opens, so a change
    // is admin only; operators may send the unchanged value (the UI sends the whole form).
    if (Object.prototype.hasOwnProperty.call(req.body ?? {}, 'sshListenPort')) {
      const wanted = b.sshListenPort ?? null;
      if (wanted !== (before?.ssh_listen_port ?? null)) {
        if (!isAdmin(req)) {
          await client.query('ROLLBACK');
          return res.status(403).json({ error: 'forbidden', message: 'Only an admin can change the SSH listen port of a host' });
        }
        await client.query(`UPDATE hosts SET ssh_listen_port = $2 WHERE id = $1`, [req.params.id, wanted]);
        rows[0].ssh_listen_port = wanted;
      }
    }
    // projectOverride: present (text or null) = set/clear. It decides which hosts "same project only" rules
    // resolve to, so a change is admin only; operators may send the unchanged value.
    if (Object.prototype.hasOwnProperty.call(req.body ?? {}, 'projectOverride')) {
      const wanted = b.projectOverride ?? null;
      if (wanted !== (before?.project_override ?? null)) {
        if (!isAdmin(req)) {
          await client.query('ROLLBACK');
          return res.status(403).json({ error: 'forbidden', message: 'Only an admin can change the project of a host by hand' });
        }
        await client.query(`UPDATE hosts SET project_override = $2 WHERE id = $1`, [req.params.id, wanted]);
        rows[0].project_override = wanted;
      }
    }

    // Update tags if provided. tagIds is the desired set of MANUAL tags: rule-assigned tags
    // (source='rule') are managed by tag rules and are left untouched, including their source.
    if (b.tagIds !== undefined) {
      await client.query(
        `DELETE FROM host_tags WHERE host_id = $1 AND source <> 'rule' AND NOT (tag_id = ANY($2::uuid[]))`,
        [req.params.id, b.tagIds]
      );
      for (const tagId of b.tagIds) {
        await client.query(
          `INSERT INTO host_tags (host_id, tag_id, source) VALUES ($1, $2, 'manual') ON CONFLICT (host_id, tag_id) DO NOTHING`,
          [req.params.id, tagId]
        );
      }
    }

    if (ruleGuard) {
      const blocked = await ruleGuard();
      if (blocked) {
        await client.query('ROLLBACK');
        return res.status(403).json(blocked);
      }
    }

    const columnChanges = hostColumnChanges(before, { ...rows[0], mgmt_ip: rows[0].mgmt_ip_text ?? null });
    await auditHost(client, req, 'HOST_UPDATE', req.params.id, {
      hostname: rows[0].hostname,
      changes: b,
      ...(Object.keys(columnChanges).length ? { previous: Object.fromEntries(Object.entries(columnChanges).map(([k, v]) => [k, v.from])), current: Object.fromEntries(Object.entries(columnChanges).map(([k, v]) => [k, v.to])) } : {}),
      ...(tagsAdded.length || tagsRemoved.length ? { tagsAdded, tagsRemoved } : {})
    });
    await client.query('COMMIT');

    // Fetch updated host with tags and VLAN
    hostRow = (await client.query(
      `SELECT h.*, v.vlan_tag, v.name as vlan_name, segmentra_host_project(h.hostname, h.project_override) AS project
       FROM hosts h
       LEFT JOIN vlans v ON v.id = h.vlan_id
       WHERE h.id = $1`,
      [req.params.id]
    )).rows[0];
    tagRows = (await client.query(
      `SELECT t.id, t.name, ht.source, ht.source_rule_id AS "sourceRuleId"
         FROM host_tags ht JOIN tags t ON t.id = ht.tag_id WHERE ht.host_id = $1 ORDER BY t.name`,
      [req.params.id]
    )).rows;
  } catch (e) {
    await client.query('ROLLBACK').catch(() => {});
    throw e;
  } finally {
    client.release();
  }

  triggerTemplateAutoApply(b.tagIds ?? [], req.auth?.userId ?? null);
  reevaluateHostTags(req.params.id);
  const [hostOut] = await withEffectiveCredentials([{ ...hostRow, tags: tagRows }]);
  res.json({ host: hostOut });
}

hostsRouter.delete('/:id', requireRole('operator', 'admin'), async (req, res) => {
  const referenced = await hostsWithDeploymentHistory([req.params.id]);
  if (referenced.length > 0) {
    return res.status(409).json({
      error: 'host_has_deployment_history',
      message: 'This host has deployment history and cannot be deleted. Disable it instead.'
    });
  }
  // Rules reference hosts by id without a foreign key: deleting a referenced host would turn
  // those rules into rules matching nothing (an ALLOW stops allowing, a DENY stops denying).
  const refs = await countRuleReferences('HOST', req.params.id);
  if (refs.total > 0) {
    return res.status(409).json({
      error: 'host_in_use',
      message: `This host is used as a source or destination by ${refs.policyRules} policy rule(s) and ${refs.templateRules} template rule(s). Change those rules first, or disable the host.`,
      usage: refs
    });
  }
  const creds = await hostScopedCredentials([req.params.id]);
  if (creds.length > 0) {
    return res.status(409).json({
      error: 'host_in_use_by_ssh_credential',
      message: `SSH credential(s) ${creds.map((c) => `"${c}"`).join(', ')} are scoped to this host. Change their scope first.`,
      credentials: creds
    });
  }

  // Under the host lock, so a learning / policy-test session cannot start between the check and the delete.
  await withHostDeleteLocks(res, [req.params.id], async () => {
    const sessions = await hostsWithActiveSessions([req.params.id]);
    if (sessions.length > 0) {
      res.status(409).json({
        error: 'host_has_active_session',
        message: `A ${sessions[0].kind === 'learning' ? 'firewall learning session' : 'policy test'} (${sessions[0].status}) is active on this host. Stop it (its rules are restored) before deleting the host.`
      });
      return;
    }
    let rows: any[];
    try {
      ({ rows } = await pool.query(`DELETE FROM hosts WHERE id=$1 RETURNING hostname`, [req.params.id]));
    } catch (e: any) {
      if (e?.code === '23503') {
        res.status(409).json({ error: 'host_in_use', message: 'This host is still referenced by other records.' });
        return;
      }
      throw e;
    }
    if (!rows[0]) {
      res.status(404).json({ error: 'not_found' });
      return;
    }
    await auditHost(pool, req, 'HOST_DELETE', req.params.id, { hostId: req.params.id, hostname: rows[0].hostname });
    res.json({ ok: true });
  });
});

// Bulk operations
const bulkOperationSchema = z.object({
  hostIds: z.array(z.string().guid()).min(1)
});

/**
 * Re-run all tag rules in the background (enabled / VLAN changes affect which rules match); never fails the request.
 * Requests arriving while a run is in progress are coalesced into one more run.
 */
let allTagsRunning = false;
let allTagsAgain = false;
function reevaluateAllTags(context: string) {
  if (allTagsRunning) {
    allTagsAgain = true;
    return;
  }
  allTagsRunning = true;
  void (async () => {
    try {
      const { evaluateAllRules } = await import('../../services/tag-rule-engine.js');
      do {
        allTagsAgain = false;
        await evaluateAllRules();
      } while (allTagsAgain);
    } catch (e) {
      // eslint-disable-next-line no-console
      console.error(`[Hosts] Tag rule evaluation after ${context} failed:`, e);
    } finally {
      allTagsRunning = false;
    }
  })();
}

hostsRouter.post('/bulk/delete', requireRole('operator', 'admin'), async (req, res) => {
  const parsed = bulkOperationSchema.safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: 'invalid_body' });
  const hostIds = [...new Set(parsed.data.hostIds)];

  const referenced = await hostsWithDeploymentHistory(hostIds);
  if (referenced.length > 0) {
    return res.status(409).json({
      error: 'host_has_deployment_history',
      message: `${referenced.length} host(s) have deployment history and cannot be deleted. Disable them instead.`,
      hosts: referenced
    });
  }
  const inRules: string[] = [];
  for (const id of hostIds) {
    if ((await countRuleReferences('HOST', id)).total > 0) inRules.push(id);
  }
  if (inRules.length > 0) {
    return res.status(409).json({
      error: 'host_in_use',
      message: `${inRules.length} host(s) are used as a source or destination in policy or template rules and cannot be deleted. Change those rules first, or disable the hosts.`,
      hostIds: inRules
    });
  }
  const creds = await hostScopedCredentials(hostIds);
  if (creds.length > 0) {
    return res.status(409).json({
      error: 'host_in_use_by_ssh_credential',
      message: `SSH credential(s) ${creds.map((c) => `"${c}"`).join(', ')} are scoped to one or more of these hosts. Change their scope first.`,
      credentials: creds
    });
  }

  await withHostDeleteLocks(res, hostIds, async () => {
    const sessions = await hostsWithActiveSessions(hostIds);
    if (sessions.length > 0) {
      res.status(409).json({
        error: 'host_has_active_session',
        message: `A firewall learning session or policy test is active on ${[...new Set(sessions.map((s) => s.hostname))].join(', ')}. Stop it (its rules are restored) before deleting the host(s).`,
        hosts: [...new Set(sessions.map((s) => s.hostname))]
      });
      return;
    }
    let rows: any[];
    try {
      ({ rows } = await pool.query(`DELETE FROM hosts WHERE id = ANY($1::uuid[]) RETURNING hostname`, [hostIds]));
    } catch (e: any) {
      if (e?.code === '23503') {
        res.status(409).json({ error: 'host_in_use', message: 'One or more hosts are still referenced by other records.' });
        return;
      }
      throw e;
    }
    await auditHost(pool, req, 'HOST_BULK_DELETE', null, { count: rows.length, hostIds, hostnames: rows.map((r) => r.hostname) });
    res.json({ ok: true, deleted: rows.length });
  });
});

hostsRouter.post('/bulk/assign-vlan', requireRole('operator', 'admin'), async (req, res) => {
  const parsed = bulkOperationSchema.extend({
    vlanId: z.string().guid().nullable()
  }).safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: 'invalid_body' });

  const { rows: current } = await pool.query(
    `SELECT id, vlan_id FROM hosts WHERE id = ANY($1::uuid[])`,
    [parsed.data.hostIds]
  );
  const changing = current.filter((h: any) => String(h.vlan_id ?? '') !== String(parsed.data.vlanId ?? ''));
  if (!isAdmin(req) && changing.length > 0) {
    const scoped = await credentialScopedIds('VLAN', [parsed.data.vlanId, ...changing.map((h: any) => h.vlan_id)]);
    if (scoped.size > 0) return res.status(403).json(CREDENTIAL_SCOPE_CHANGE_FORBIDDEN);
  }

  let rowCount: number | null = 0;
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    // Non-admins: a tag rule on vlan_id / vlan_tag must not move the hosts into or out of a credential-scoped tag.
    const ruleGuard = isAdmin(req) ? null : await ruleTagScopeGuard(client, { hostIds: parsed.data.hostIds });
    ({ rowCount } = await client.query(
      `UPDATE hosts SET vlan_id = $1, updated_at = now() WHERE id = ANY($2::uuid[])`,
      [parsed.data.vlanId, parsed.data.hostIds]
    ));
    const blocked = ruleGuard ? await ruleGuard() : null;
    if (blocked) {
      await client.query('ROLLBACK');
      return res.status(403).json(blocked);
    }
    await auditHost(client, req, 'HOST_BULK_ASSIGN_VLAN', null, {
      count: rowCount,
      vlanId: parsed.data.vlanId,
      hostIds: parsed.data.hostIds,
      previousVlanIds: Object.fromEntries(changing.map((h: any) => [h.id, h.vlan_id ?? null]))
    });
    await client.query('COMMIT');
  } catch (e) {
    await client.query('ROLLBACK').catch(() => {});
    throw e;
  } finally {
    client.release();
  }
  if (rowCount) reevaluateAllTags('bulk VLAN assignment');

  res.json({ ok: true, updated: rowCount });
});

hostsRouter.post('/bulk/assign-tag', requireRole('operator', 'admin'), async (req, res) => {
  const parsed = bulkOperationSchema.extend({
    tagId: z.string().guid()
  }).safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: 'invalid_body' });
  if (!isAdmin(req) && (await credentialScopedIds('TAG', [parsed.data.tagId])).size > 0) {
    return res.status(403).json(CREDENTIAL_SCOPE_CHANGE_FORBIDDEN);
  }

  const client = await pool.connect();
  let added = 0;
  try {
    await client.query('BEGIN');
    // Non-admins: a tag rule on has_tag must not turn this (unscoped) tag into a credential-scoped one.
    const ruleGuard = isAdmin(req) ? null : await ruleTagScopeGuard(client, { hostIds: parsed.data.hostIds });
    const addedHostIds: string[] = [];
    for (const hostId of parsed.data.hostIds) {
      // Adding a tag by hand that a rule had assigned makes it a manual tag (it stays when the rule stops matching).
      const result = await client.query(
        `INSERT INTO host_tags (host_id, tag_id, source) VALUES ($1, $2, 'manual')
         ON CONFLICT (host_id, tag_id) DO UPDATE SET source = 'manual', source_rule_id = NULL WHERE host_tags.source = 'rule'`,
        [hostId, parsed.data.tagId]
      );
      if (result.rowCount) {
        added++;
        addedHostIds.push(hostId);
      }
    }
    const blocked = ruleGuard ? await ruleGuard() : null;
    if (blocked) {
      await client.query('ROLLBACK');
      return res.status(403).json(blocked);
    }
    await auditHost(client, req, 'HOST_BULK_ASSIGN_TAG', null, { count: added, tagId: parsed.data.tagId, hostIds: addedHostIds });
    await client.query('COMMIT');
  } catch (e) {
    await client.query('ROLLBACK').catch(() => {});
    throw e;
  } finally {
    client.release();
  }
  triggerTemplateAutoApply([parsed.data.tagId], req.auth?.userId ?? null);
  res.json({ ok: true, added });
});

hostsRouter.post('/bulk/import', requireRole('operator', 'admin'), async (req, res) => {
  const body = z.object({
    csvData: z.string().min(1)
  }).safeParse(req.body);
  if (!body.success) return res.status(400).json({ error: 'invalid_body' });

  // Parse CSV (simple parser - handles quoted fields)
  function parseCSV(csvText: string): string[][] {
    const lines: string[][] = [];
    const rows = csvText.split(/\r?\n/).filter(line => line.trim());
    
    for (const line of rows) {
      const fields: string[] = [];
      let current = '';
      let inQuotes = false;
      
      for (let i = 0; i < line.length; i++) {
        const char = line[i];
        if (char === '"') {
          if (inQuotes && line[i + 1] === '"') {
            current += '"';
            i++;
          } else {
            inQuotes = !inQuotes;
          }
        } else if (char === ',' && !inQuotes) {
          fields.push(current.trim());
          current = '';
        } else {
          current += char;
        }
      }
      fields.push(current.trim());
      lines.push(fields);
    }
    return lines;
  }

  const rows = parseCSV(body.data.csvData);
  if (rows.length < 2) {
    return res.status(400).json({ error: 'csv_too_short', message: 'CSV must have at least a header row and one data row' });
  }

  // Exact header names (case, surrounding spaces, '-' and ' ' vs '_' do not matter): the documented columns only.
  // Anything else is ignored and reported, so e.g. a "description" column can never be taken for the IP.
  const header = rows[0].map(normalizeCsvHeader);
  const dataRows = rows.slice(1);
  if (dataRows.length > MAX_CSV_IMPORT_ROWS) {
    return res.status(400).json({ error: 'csv_too_long', message: `A CSV import can contain at most ${MAX_CSV_IMPORT_ROWS} hosts (this one has ${dataRows.length}). Split it into several files.` });
  }
  const duplicateColumns = [...new Set(header.filter((h, i) => CSV_COLUMNS.has(h) && header.indexOf(h) !== i))];
  if (duplicateColumns.length) {
    return res.status(400).json({ error: 'duplicate_columns', message: `CSV header contains duplicate column(s): ${duplicateColumns.join(', ')}` });
  }
  const ignoredColumns = rows[0].filter((_, i) => header[i] && !CSV_COLUMNS.has(header[i]));
  const hostnameIdx = header.indexOf('hostname');
  const ipIdx = header.indexOf('mgmt_ip');
  const sshPortIdx = header.indexOf('ssh_port');
  const vlanIdx = header.indexOf('vlan');
  const tagIdx = header.indexOf('tags');
  const backendIdx = header.indexOf('firewall_backend');
  const enabledIdx = header.indexOf('enabled');

  if (hostnameIdx === -1) {
    return res.status(400).json({ error: 'missing_hostname_column', message: 'CSV must have a hostname column' });
  }

  const results: Array<{ row: number; hostname: string; success: boolean; error?: string; warnings?: string[] }> = [];

  const importedTagIds: string[] = [];
  const targetChanges: CsvTargetChange[] = [];
  const adminImport = isAdmin(req);
  const client = await pool.connect();
  let imported = 0;
  let failed = 0;

  try {
    await client.query('BEGIN');
    // Guard lock before any row lock (lock order: guard lock, then rows; see acquireRuleGuardLock).
    if (!adminImport) await acquireRuleGuardLock(client);
    // One regex budget for all rows' credential-scope checks: the regex batches block the event loop while they run,
    // so a per-row budget would let a large import stall the API for minutes.
    const guardMatcher = adminImport ? null : createSharedRuleMatcher();
    let guardIncomplete: string | null = null;

    // Get all VLANs and tags for lookup
    const vlanRes = await client.query(`SELECT id, name, vlan_tag FROM vlans`);
    const tagRes = await client.query(`SELECT id, name FROM tags`);
    const vlanMap = new Map<string, string>(); // name -> id
    const vlanTagMap = new Map<string, string>(); // tag number -> id
    for (const v of vlanRes.rows) {
      vlanMap.set(v.name.toLowerCase(), v.id);
      vlanTagMap.set(String(v.vlan_tag), v.id);
    }
    const tagMap = new Map<string, string>(); // name -> id
    for (const t of tagRes.rows) {
      tagMap.set(t.name.toLowerCase(), t.id);
    }
    // Tags / VLANs an SSH credential is scoped to (assigning or removing them is admin-only).
    const scopeRes = await client.query(`SELECT scope_type, scope_id::text AS id FROM ssh_credentials WHERE scope_type IN ('TAG', 'VLAN') AND scope_id IS NOT NULL`);
    const scopedTags = new Set<string>(scopeRes.rows.filter((r: any) => r.scope_type === 'TAG').map((r: any) => String(r.id)));
    const scopedVlans = new Set<string>(scopeRes.rows.filter((r: any) => r.scope_type === 'VLAN').map((r: any) => String(r.id)));

    for (let i = 0; i < dataRows.length; i++) {
      const rowNumber = i + 2;
      const row = dataRows[i];
      const hostname = row[hostnameIdx]?.trim();
      const fail = (error: string) => results.push({ row: rowNumber, hostname: hostname || `Row ${rowNumber}`, success: false, error });
      if (guardIncomplete) {
        // The tag rules could not be evaluated within the import's budget: no further row can be checked.
        fail(guardIncomplete);
        continue;
      }

      if (!hostname) {
        fail('Missing hostname');
        continue;
      }

      // Validate hostname format (same as single host creation)
      if (!/^[a-zA-Z0-9._-]+$/.test(hostname) || hostname.length > 255) {
        fail('Invalid hostname. Only letters, numbers, dots, hyphens, and underscores allowed (max 255 chars).');
        continue;
      }

      // ---- Validate the whole row before touching the database ----
      // A column that is missing, or an empty cell, keeps the existing host's value (new hosts get the default).
      const cell = (idx: number) => (idx >= 0 ? row[idx]?.trim() ?? '' : '');
      const mgmtIp = cell(ipIdx) || null;
      if (mgmtIp && !isUsableHostAddress(mgmtIp)) {
        fail(`Invalid management IP: ${mgmtIp}`);
        continue;
      }
      const setIp = mgmtIp !== null;

      const sshPortRaw = cell(sshPortIdx);
      const sshPort = sshPortRaw ? Number(sshPortRaw) : DEFAULT_SSH_PORT;
      if ((sshPortRaw && !/^\d+$/.test(sshPortRaw)) || !Number.isInteger(sshPort) || sshPort < 1 || sshPort > 65535) {
        fail(`Invalid SSH port: ${sshPortRaw}`);
        continue;
      }
      const setPort = sshPortRaw !== '';

      let vlanId: string | null = null;
      const vlanValue = cell(vlanIdx);
      if (vlanValue) {
        vlanId = vlanMap.get(vlanValue.toLowerCase()) || vlanTagMap.get(vlanValue) || null;
        if (!vlanId) {
          fail(`VLAN not found: ${vlanValue}`);
          continue;
        }
      }
      const setVlan = vlanId !== null;

      const tagIds: string[] = [];
      const missingTags: string[] = [];
      const tagsValue = cell(tagIdx);
      if (tagsValue) {
        // Tags may be separated by ';' or '|' (or ',' inside a quoted field)
        const tagValues = tagsValue.split(/[,;|]/).map(t => t.trim()).filter(Boolean);
        for (const tagValue of tagValues) {
          const tagId = tagMap.get(tagValue.toLowerCase());
          if (tagId) tagIds.push(tagId);
          else missingTags.push(tagValue);
        }
      }
      // A tags cell REPLACES the host's manual tags. When one of its names is unknown (a typo), the list is not
      // what the user meant: replacing would delete every manual tag the cell did not spell correctly, so the
      // row's tags are left as they are and the row carries a warning.
      const setTags = tagsValue !== '' && missingTags.length === 0;

      const backendRaw = cell(backendIdx).toLowerCase();
      const firewallBackend = backendRaw || 'auto';
      if (!['nftables', 'iptables', 'firewalld', 'ufw', 'auto'].includes(firewallBackend)) {
        fail(`Invalid firewall backend: ${firewallBackend}`);
        continue;
      }
      const setBackend = backendRaw !== '';

      const enabledRaw = cell(enabledIdx).toLowerCase();
      if (enabledRaw && !['true', '1', 'yes', 'false', '0', 'no'].includes(enabledRaw)) {
        fail(`Invalid enabled value: ${enabledRaw} (use true or false)`);
        continue;
      }
      const enabled = !(enabledRaw === 'false' || enabledRaw === '0' || enabledRaw === 'no');
      const setEnabled = enabledRaw !== '';

      // ---- Write the row inside a savepoint so one bad row can't poison the transaction ----
      await client.query('SAVEPOINT import_row');
      try {
        const existingRes = await client.query(
          `SELECT id, hostname, vlan_id, host(mgmt_ip) AS mgmt_ip, ssh_port, firewall_backend FROM hosts WHERE lower(hostname) = lower($1) FOR UPDATE`,
          [hostname]
        );
        const existingHost = existingRes.rows.find((h: any) => h.hostname === hostname) ?? null;
        if (!existingHost && existingRes.rows[0]) {
          await client.query('RELEASE SAVEPOINT import_row');
          fail(`A host named "${existingRes.rows[0].hostname}" already exists (hostnames are compared ignoring case)`);
          continue;
        }
        // The SSH target (management IP / SSH port) is admin-only (see createSshTargetForbidden). For an operator
        // a value given for it must match the existing host's.
        if (!adminImport && (setIp || setPort)) {
          const cur = await client.query(
            `SELECT (mgmt_ip IS NOT DISTINCT FROM $2::inet) AS same_ip, ssh_port FROM hosts WHERE hostname = $1 FOR UPDATE`,
            [hostname, mgmtIp]
          );
          const existing = cur.rows[0];
          const ipChanged = setIp && (existing ? !existing.same_ip : true);
          const portChanged = setPort && sshPort !== Number(existing?.ssh_port ?? DEFAULT_SSH_PORT);
          if (ipChanged || portChanged) {
            await client.query('RELEASE SAVEPOINT import_row');
            fail(SSH_TARGET_FORBIDDEN.message);
            continue;
          }
        }
        // Tags / VLANs that select an SSH credential: an operator may not add or remove them.
        if (!adminImport && (setTags || setVlan)) {
          let touchesScope = false;
          if (setVlan && String(existingHost?.vlan_id ?? '') !== vlanId) {
            touchesScope = scopedVlans.has(String(vlanId)) || (existingHost?.vlan_id ? scopedVlans.has(String(existingHost.vlan_id)) : false);
          }
          if (setTags) {
            const curTags = existingHost
              ? (await client.query(`SELECT tag_id::text AS tag_id, source FROM host_tags WHERE host_id = $1`, [existingHost.id])).rows
              : [];
            const added = tagIds.filter((t) => !curTags.some((c: any) => c.tag_id === t));
            const removed = curTags.filter((c: any) => c.source !== 'rule' && !tagIds.includes(c.tag_id)).map((c: any) => c.tag_id);
            if ([...added, ...removed].some((t) => scopedTags.has(t))) touchesScope = true;
          }
          if (touchesScope) {
            await client.query('RELEASE SAVEPOINT import_row');
            fail(CREDENTIAL_SCOPE_CHANGE_FORBIDDEN.message);
            continue;
          }
        }
        // The row's SSH target after the import (unset columns keep the existing host's value).
        const targetIp = setIp ? mgmtIp : (existingHost?.mgmt_ip ?? null);
        const targetPort = setPort || !existingHost ? sshPort : Number(existingHost.ssh_port ?? DEFAULT_SSH_PORT);
        if ((setIp || setPort) && targetIp) {
          const takenBy = await mgmtIpTakenBy(client, targetIp, targetPort, existingHost?.id ?? null);
          if (takenBy) {
            await client.query('RELEASE SAVEPOINT import_row');
            fail(mgmtIpTakenBody(takenBy).message);
            continue;
          }
        }
        // A learning / policy-test session restores the host through its current firewall backend and SSH target:
        // like PUT /hosts/:id, the import does not change them while a session is active on the host.
        let targetChange: CsvTargetChange | null = null;
        if (existingHost && (setIp || setPort || setBackend)) {
          const ipDiffers = setIp
            ? Boolean((await client.query(`SELECT (mgmt_ip IS DISTINCT FROM $2::inet) AS differs FROM hosts WHERE id = $1`, [existingHost.id, mgmtIp])).rows[0]?.differs)
            : false;
          const oldPort = Number(existingHost.ssh_port ?? DEFAULT_SSH_PORT);
          const portDiffers = setPort && sshPort !== oldPort;
          const backendDiffers = setBackend && firewallBackend !== existingHost.firewall_backend;
          if (ipDiffers || portDiffers || backendDiffers) {
            const session = await activeFirewallSession(existingHost.id, client);
            if (session) {
              await client.query('RELEASE SAVEPOINT import_row');
              fail(`A ${session.kind === 'learning' ? 'firewall learning session' : 'policy test'} (${session.status}) is active on this host. Its rules are restored through the current firewall backend and SSH target: stop it before changing them.`);
              continue;
            }
          }
          if (ipDiffers || portDiffers) {
            targetChange = {
              hostname,
              hostId: existingHost.id,
              ...(ipDiffers ? { mgmtIp: { old: existingHost.mgmt_ip ?? null, new: mgmtIp } } : {}),
              ...(portDiffers ? { sshPort: { old: oldPort, new: sshPort } } : {})
            };
          }
        }
        // Non-admins: the row must not make a tag rule assign / remove a credential-scoped tag.
        const ruleGuard = adminImport ? null : await ruleTagScopeGuard(client, { hostIds: existingHost ? [existingHost.id] : [] }, { matcher: guardMatcher ?? undefined });
        const hostRes = await client.query(
          `INSERT INTO hosts (hostname, mgmt_ip, ssh_port, firewall_backend, vlan_id, enabled)
           VALUES ($1, $2, $3, $4, $5, $6)
           ON CONFLICT (hostname) DO UPDATE SET
             mgmt_ip = CASE WHEN $7::boolean THEN EXCLUDED.mgmt_ip ELSE hosts.mgmt_ip END,
             ssh_port = CASE WHEN $8::boolean THEN EXCLUDED.ssh_port ELSE hosts.ssh_port END,
             firewall_backend = CASE WHEN $9::boolean THEN EXCLUDED.firewall_backend ELSE hosts.firewall_backend END,
             vlan_id = CASE WHEN $10::boolean THEN EXCLUDED.vlan_id ELSE hosts.vlan_id END,
             enabled = CASE WHEN $11::boolean THEN EXCLUDED.enabled ELSE hosts.enabled END,
             updated_at = now()
           RETURNING id`,
          [hostname, mgmtIp, sshPort, firewallBackend, vlanId, enabled, setIp, setPort, setBackend, setVlan, setEnabled]
        );

        const hostId = hostRes.rows[0].id;

        // Replace MANUAL tags only; rule-assigned tags stay managed by tag rules.
        if (setTags) {
          await client.query(
            `DELETE FROM host_tags WHERE host_id = $1 AND source <> 'rule' AND NOT (tag_id = ANY($2::uuid[]))`,
            [hostId, tagIds]
          );
          for (const tagId of tagIds) {
            await client.query(
              `INSERT INTO host_tags (host_id, tag_id, source) VALUES ($1, $2, 'manual') ON CONFLICT DO NOTHING`,
              [hostId, tagId]
            );
          }
        }

        const blocked = ruleGuard ? await ruleGuard({ hostIds: [hostId] }) : null;
        if (blocked) {
          await client.query('ROLLBACK TO SAVEPOINT import_row');
          await client.query('RELEASE SAVEPOINT import_row');
          if (blocked.error === TAG_RULE_EVALUATION_INCOMPLETE.error) guardIncomplete = blocked.message;
          fail(blocked.message);
          continue;
        }

        await client.query('RELEASE SAVEPOINT import_row');
        if (setTags) importedTagIds.push(...tagIds);
        results.push({
          row: rowNumber,
          hostname,
          success: true,
          ...(missingTags.length > 0
            ? { warnings: [`Unknown tag(s): ${missingTags.join(', ')}. The host's tags were not changed; correct the names (or create the tags) and import the row again.`] }
            : {})
        });
        if (targetChange) targetChanges.push(targetChange);
      } catch (e: any) {
        await client.query('ROLLBACK TO SAVEPOINT import_row');
        await client.query('RELEASE SAVEPOINT import_row');
        fail(e?.detail || e?.message || String(e));
      }
    }

    imported = results.filter(r => r.success).length;
    failed = results.filter(r => !r.success).length;
    await auditHost(client, req, 'HOST_BULK_IMPORT', null, {
      imported,
      failed,
      hostnames: results.filter((r) => r.success).map((r) => r.hostname).slice(0, 500),
      // Existing hosts whose SSH target the import changed, with the old and the new value.
      ...(targetChanges.length ? { sshTargetChanges: targetChanges.slice(0, 500), sshTargetChangeCount: targetChanges.length } : {}),
      ...(ignoredColumns.length ? { ignoredColumns } : {})
    });
    await client.query('COMMIT');
  } catch (e) {
    await client.query('ROLLBACK').catch(() => {});
    throw e;
  } finally {
    client.release();
  }

  triggerTemplateAutoApply(importedTagIds, req.auth?.userId ?? null);
  if (imported > 0) reevaluateAllTags('import');

  res.json({
    imported,
    failed,
    results,
    ...(ignoredColumns.length ? { ignoredColumns } : {})
  });
});

hostsRouter.post('/bulk/set-enabled', requireRole('operator', 'admin'), async (req, res) => {
  const parsed = bulkOperationSchema.extend({
    enabled: z.boolean()
  }).safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: 'invalid_body' });

  let rows: any[] = [];
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    // Non-admins: enabling hosts lets tag rules evaluate them (disabled hosts, e.g. from discovery, are skipped); that
    // must not assign a tag an SSH credential is scoped to.
    const ruleGuard = isAdmin(req) ? null : await ruleTagScopeGuard(client, { hostIds: parsed.data.hostIds });
    ({ rows } = await client.query(
      `UPDATE hosts SET enabled = $1, updated_at = now() WHERE id = ANY($2::uuid[]) RETURNING id`,
      [parsed.data.enabled, parsed.data.hostIds]
    ));
    const blocked = ruleGuard ? await ruleGuard() : null;
    if (blocked) {
      await client.query('ROLLBACK');
      return res.status(403).json(blocked);
    }
    await auditHost(client, req, 'HOST_BULK_SET_ENABLED', null, { count: rows.length, enabled: parsed.data.enabled, hostIds: rows.map((r: any) => r.id) });
    await client.query('COMMIT');
  } catch (e) {
    await client.query('ROLLBACK').catch(() => {});
    throw e;
  } finally {
    client.release();
  }
  // Disabled hosts are skipped by full tag-rule runs: re-evaluate so their rule tags do not go stale for 5 minutes.
  if (rows.length) reevaluateAllTags('enable/disable');

  res.json({ ok: true, updated: rows.length });
});


// Remove the Segmentra rules of a firewall backend the host NO LONGER uses (after its firewall backend was changed in
// the inventory). Deployments refuse while such rules are still active, because the old default-deny would stay
// enforced next to the new policy (see packages/executor/src/backend-conflict.ts). Only Segmentra's own objects of that
// backend are removed (a scoped backup is taken first, see removeSegmentraPolicy); the configured backend cannot be
// removed here (use a policy expiry with REMOVE for that).
const removeBackendRulesSchema = z.object({ backend: z.enum(['nftables', 'iptables', 'firewalld', 'ufw']) });
// Admin only: it takes Segmentra's enforcement off the host, and the only guard (the backend differs from the configured
// one) is a value operators can change with PUT /hosts/:id.
hostsRouter.post('/:id/firewall/remove-backend-rules', requireRole('admin'), async (req, res) => {
  const parsed = removeBackendRulesSchema.safeParse(req.body ?? {});
  if (!parsed.success) return res.status(400).json({ error: 'invalid_body', message: parsed.error.message });
  const { backend } = parsed.data;
  const { rows } = await pool.query(`SELECT id, hostname, mgmt_ip, ssh_port, firewall_backend FROM hosts WHERE id = $1`, [req.params.id]);
  const host = rows[0];
  if (!host) return res.status(404).json({ error: 'not_found' });
  if (!host.mgmt_ip) return res.status(400).json({ error: 'no_mgmt_ip', message: 'The host has no management IP' });
  if (host.firewall_backend === backend) {
    return res.status(409).json({
      error: 'current_backend',
      message: `${backend} is the host's configured firewall backend; this action only removes the rules of a backend the host no longer uses.`
    });
  }

  const release = await acquireHostLock(host.id);
  let cred: MaterializedSshCredential | null = null;
  try {
    cred = await getSshCredentialForHost(host.id);
    const r = await removeSegmentraPolicy({
      hostname: host.hostname,
      ip: String(host.mgmt_ip).split('/')[0],
      port: Number(host.ssh_port) || 22,
      ...sshAuthFields(cred),
      backend
    });
    await createAuditEvent({
      actorUserId: req.auth!.userId ?? null,
      action: r.success ? 'HOST_BACKEND_RULES_REMOVED' : 'HOST_BACKEND_RULES_REMOVE_FAILED',
      entityType: 'host',
      entityId: host.id,
      ipAddress: req.ip,
      metadata: { hostname: host.hostname, removedBackend: backend, configuredBackend: host.firewall_backend, exitCode: r.exitCode }
    });
    if (!r.success) {
      const lastErr = String(r.stderr || '').trim().split('\n').filter(Boolean).pop() ?? '';
      return res.status(502).json({ error: 'remove_failed', message: `Removing the ${backend} Segmentra rules failed (exit ${r.exitCode})${lastErr ? `: ${lastErr}` : ''}` });
    }
    res.json({ ok: true, removedBackend: backend, persistence: r.persistence ?? null, message: `Segmentra's ${backend} rules were removed from ${host.hostname}` });
  } catch (e: any) {
    const msg = e?.message ?? String(e);
    if (e instanceof SecretDecryptError) return res.status(500).json({ error: e.code, message: e.message });
    if (msg === 'missing_ssh_credential') return res.status(400).json({ error: 'missing_ssh_credential', message: 'SSH credentials are required. Configure them in Admin → SSH Credentials.' });
    res.status(500).json({ error: 'remove_failed', message: msg });
  } finally {
    cred?.cleanup();
    await release();
  }
});
