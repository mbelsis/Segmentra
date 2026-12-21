import net from 'node:net';

import { Router } from 'express';
import { z } from 'zod';
import { updateSchema } from '../../lib/zod-update.js';

import { pool } from '../../db/pool.js';
import { requireAuth, requireRole } from '../../middleware/auth.js';
import { isValidCidr } from '../../services/ip-utils.js';
import { auditIpFromRequest } from '../../services/audit.js';
import { APPROVED_VERSION_STATUSES, policySetList } from '../../lib/approved-references.js';

export const interfacesRouter = Router();
interfacesRouter.use(requireAuth);

interfacesRouter.get('/hosts/:id/interfaces', requireRole('viewer', 'operator', 'approver', 'admin'), async (req, res) => {
  const { rows } = await pool.query(`SELECT * FROM host_interfaces WHERE host_id=$1 ORDER BY name ASC`, [
    req.params.id
  ]);
  res.json({ interfaces: rows });
});

/**
 * Same pattern as the compiler's IFACE_RE (packages/compiler/src/compile.ts, validateInterfaceName; not
 * exported there): keep in sync. A name the compiler refuses would make every deployment to the host fail.
 */
export const INTERFACE_NAME_REGEX = /^[A-Za-z0-9_.:@-]{1,15}$/;

const interfaceSchema = z.object({
  name: z.string().trim().regex(INTERFACE_NAME_REGEX, { message: 'interface name must be 1-15 characters of A-Z a-z 0-9 _ . : @ -' }),
  role: z.string().min(1),
  ipAddress: z
    .string()
    .trim()
    .refine((v) => v === '' || isValidCidr(v), { message: 'ipAddress must be an IP address' })
    .optional()
    .nullable(),
  cidr: z.number().int().min(0).max(128).optional().nullable(),
  vlanId: z.string().guid().optional().nullable(),
  isPrimary: z.boolean().optional(),
  enabled: z.boolean().optional()
});

/** cidr needs an address and must fit its family (<= 32 for IPv4, <= 128 for IPv6). Returns a message or null. */
export function interfaceAddressProblem(ip: string | null | undefined, cidr: number | null | undefined): string | null {
  if (cidr === null || cidr === undefined) return null;
  const addr = String(ip ?? '').trim().split('/')[0];
  if (!addr) return 'cidr requires an IP address';
  const family = net.isIP(addr);
  if (family === 4 && cidr > 32) return 'cidr must be between 0 and 32 for an IPv4 address';
  if (family === 6 && cidr > 128) return 'cidr must be between 0 and 128 for an IPv6 address';
  return null;
}

type Db = { query: (sql: string, params?: any[]) => Promise<{ rows: any[]; rowCount?: number | null }> };

async function auditInterface(db: Db, req: any, action: string, interfaceId: string, metadata: Record<string, any>) {
  await db.query(
    `INSERT INTO audit_events (actor_user_id, action, entity_type, entity_id, ip_address, metadata)
     VALUES ((SELECT id FROM users WHERE username=$1 LIMIT 1), $2, 'host_interface', $3, $4, $5)`,
    [req.auth!.username, action, interfaceId, auditIpFromRequest(req), JSON.stringify(metadata)]
  );
}

const isAdmin = (req: any): boolean => Boolean(req.auth?.roles?.includes('admin'));

/**
 * Policy sets with an APPROVED / DEPLOYED / PENDING_APPROVAL version whose interface scope (the version's own, or a
 * rule's) names one of `roles` or `names`, and which apply to the host: the host is in the set's scope, in the scope
 * of a set that builds on it (base rules reach those hosts), or was deployed with it. An add-on set counts through its
 * own scope. A role scope is resolved to the host's enabled interfaces with that role at compile time, so changing an
 * interface's role, name or enabled state (or adding / deleting one) re-points rules an approver reviewed to another
 * NIC. Installations that only use "all interfaces" never match here.
 */
export async function approvedInterfaceScopeReferences(db: Db, hostId: string, roles: Array<string | null | undefined>, names: Array<string | null | undefined>): Promise<string[]> {
  const roleList = [...new Set(roles.filter((x): x is string => !!x))];
  const nameList = [...new Set(names.filter((x): x is string => !!x))];
  if (roleList.length === 0 && nameList.length === 0) return [];
  const { rows } = await db.query(
    `WITH in_scope AS (
       SELECT ps.id, ps.base_policy_set_id
         FROM policy_sets ps
        WHERE (ps.scope_type = 'TAG' AND EXISTS (SELECT 1 FROM host_tags ht WHERE ht.host_id = $1::uuid AND ht.tag_id = ps.scope_tag_id))
           OR (ps.scope_type = 'VLAN' AND ps.scope_vlan_id = (SELECT h.vlan_id FROM hosts h WHERE h.id = $1::uuid))
           OR (ps.scope_type = 'HOST_LIST' AND EXISTS (SELECT 1 FROM policy_set_hosts ph WHERE ph.policy_set_id = ps.id AND ph.host_id = $1::uuid))
           OR EXISTS (SELECT 1 FROM deployment_hosts dh
                        JOIN deployments d ON d.id = dh.deployment_id
                        JOIN policy_versions dv ON dv.id = d.policy_version_id
                       WHERE dh.host_id = $1::uuid AND dv.policy_set_id = ps.id)
     ), applying AS (
       SELECT id FROM in_scope
       UNION
       SELECT base_policy_set_id FROM in_scope WHERE base_policy_set_id IS NOT NULL
     )
     SELECT COALESCE(array_agg(DISTINCT ps.name ORDER BY ps.name), '{}') AS policy_sets
       FROM policy_versions pv
       JOIN policy_sets ps ON ps.id = pv.policy_set_id
      WHERE pv.status = ANY($2::text[])
        AND ps.id IN (SELECT id FROM applying)
        AND ((pv.interface_scope_type = 'INTERFACE_ROLE' AND pv.interface_scope_roles && $3::text[])
          OR (pv.interface_scope_type = 'INTERFACE_NAME' AND pv.interface_scope_names && $4::text[])
          OR EXISTS (SELECT 1 FROM policy_rules pr
                      WHERE pr.policy_version_id = pv.id AND pr.use_policy_interface_scope = false
                        AND ((pr.interface_scope_type = 'INTERFACE_ROLE' AND pr.interface_scope_roles && $3::text[])
                          OR (pr.interface_scope_type = 'INTERFACE_NAME' AND pr.interface_scope_names && $4::text[]))))`,
    [hostId, [...APPROVED_VERSION_STATUSES], roleList, nameList]
  );
  return (rows[0]?.policy_sets ?? []).map(String);
}

export function interfaceForbiddenBody(policySets: string[]) {
  return {
    error: 'interface_in_approved_policy',
    message: `Approved or pending policy versions (policy set(s) ${policySetList(policySets)}) apply their rules to this host by interface role or name. Adding or deleting an interface, or changing its role, name or enabled state, would move those rules to another interface. Ask an admin to make this change.`,
    policySets
  };
}

const INTERFACE_NAME_TAKEN = { error: 'interface_exists', message: 'This host already has an interface with this name.' } as const;

interfacesRouter.post('/hosts/:id/interfaces', requireRole('operator', 'admin'), async (req, res) => {
  const parsed = interfaceSchema.safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: 'invalid_body', details: parsed.error.issues });
  const b = parsed.data;
  const addrProblem = interfaceAddressProblem(b.ipAddress, b.cidr);
  if (addrProblem) return res.status(400).json({ error: 'invalid_body', message: addrProblem });
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const { rows: dup } = await client.query(`SELECT 1 FROM host_interfaces WHERE host_id = $1 AND name = $2 LIMIT 1`, [req.params.id, b.name]);
    if (dup[0]) {
      await client.query('ROLLBACK');
      return res.status(409).json(INTERFACE_NAME_TAKEN);
    }
    if (!isAdmin(req)) {
      const sets = await approvedInterfaceScopeReferences(client, req.params.id, [b.role], [b.name]);
      if (sets.length) {
        await client.query('ROLLBACK');
        return res.status(403).json(interfaceForbiddenBody(sets));
      }
    }
    // One primary interface per host: a new primary replaces the previous one.
    if (b.isPrimary) await client.query(`UPDATE host_interfaces SET is_primary = false WHERE host_id = $1 AND is_primary`, [req.params.id]);
    const { rows } = await client.query(
      `INSERT INTO host_interfaces (host_id, name, role, ip_address, cidr, vlan_id, is_primary, enabled)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
       RETURNING *`,
      [
        req.params.id,
        b.name,
        b.role,
        b.ipAddress || null,
        b.cidr ?? null,
        b.vlanId ?? null,
        b.isPrimary ?? false,
        b.enabled ?? true
      ]
    );
    await auditInterface(client, req, 'INTERFACE_CREATE', rows[0].id, { hostId: req.params.id, interface: b });
    await client.query('COMMIT');
    res.status(201).json({ interface: rows[0] });
  } catch (e) {
    await client.query('ROLLBACK').catch(() => {});
    throw e;
  } finally {
    client.release();
  }
});

interfacesRouter.put('/interfaces/:interfaceId', requireRole('operator', 'admin'), async (req, res) => {
  const parsed = updateSchema(interfaceSchema).safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: 'invalid_body', details: parsed.error.issues });
  const b = parsed.data;
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const { rows: curRows } = await client.query(
      `SELECT id, host_id, name, role, host(ip_address) AS ip_address, cidr, vlan_id, is_primary, enabled
         FROM host_interfaces WHERE id = $1 FOR UPDATE`,
      [req.params.interfaceId]
    );
    const cur = curRows[0];
    if (cur) {
      const ip = b.ipAddress !== undefined ? b.ipAddress : cur.ip_address;
      const cidr = b.cidr !== undefined ? b.cidr : cur.cidr;
      const addrProblem = interfaceAddressProblem(ip, cidr);
      if (addrProblem) {
        await client.query('ROLLBACK');
        return res.status(400).json({ error: 'invalid_body', message: addrProblem });
      }
      if (b.name && b.name !== cur.name) {
        const { rows: dup } = await client.query(
          `SELECT 1 FROM host_interfaces WHERE host_id = $1 AND name = $2 AND id <> $3 LIMIT 1`,
          [cur.host_id, b.name, cur.id]
        );
        if (dup[0]) {
          await client.query('ROLLBACK');
          return res.status(409).json(INTERFACE_NAME_TAKEN);
        }
      }
      // Role, name and enabled decide which interfaces a role / name scope resolves to; address, VLAN and the primary
      // flag do not, and stay free.
      const roleChanged = b.role !== undefined && b.role !== cur.role;
      const nameChanged = b.name !== undefined && b.name !== cur.name;
      const enabledChanged = typeof b.enabled === 'boolean' && b.enabled !== (cur.enabled !== false);
      if (!isAdmin(req) && (roleChanged || nameChanged || enabledChanged)) {
        const sets = await approvedInterfaceScopeReferences(client, String(cur.host_id), [cur.role, b.role], [cur.name, b.name]);
        if (sets.length) {
          await client.query('ROLLBACK');
          return res.status(403).json(interfaceForbiddenBody(sets));
        }
      }
      if (b.isPrimary === true && !cur.is_primary) {
        await client.query(`UPDATE host_interfaces SET is_primary = false WHERE host_id = $1 AND is_primary AND id <> $2`, [cur.host_id, cur.id]);
      }
    }
    // undefined = keep; an explicit null clears ip_address / cidr / vlan_id (COALESCE alone could never clear them).
    const { rows } = await client.query(
      `UPDATE host_interfaces
       SET name = COALESCE($2, name),
           role = COALESCE($3, role),
           ip_address = CASE WHEN $9::boolean THEN $4::inet ELSE ip_address END,
           cidr = CASE WHEN $10::boolean THEN $5::int ELSE cidr END,
           vlan_id = CASE WHEN $11::boolean THEN $6::uuid ELSE vlan_id END,
           is_primary = COALESCE($7, is_primary),
           enabled = COALESCE($8, enabled)
       WHERE id=$1
       RETURNING *`,
      [
        req.params.interfaceId,
        b.name ?? null,
        b.role ?? null,
        b.ipAddress || null,
        b.cidr ?? null,
        b.vlanId ?? null,
        typeof b.isPrimary === 'boolean' ? b.isPrimary : null,
        typeof b.enabled === 'boolean' ? b.enabled : null,
        b.ipAddress !== undefined,
        b.cidr !== undefined,
        b.vlanId !== undefined
      ]
    );
    if (!rows[0]) {
      await client.query('ROLLBACK');
      return res.status(404).json({ error: 'not_found' });
    }
    await auditInterface(client, req, 'INTERFACE_UPDATE', req.params.interfaceId, {
      hostId: rows[0].host_id, name: rows[0].name, changes: b, ...(cur ? { previous: cur } : {})
    });
    await client.query('COMMIT');
    res.json({ interface: rows[0] });
  } catch (e) {
    await client.query('ROLLBACK').catch(() => {});
    throw e;
  } finally {
    client.release();
  }
});

interfacesRouter.delete('/interfaces/:interfaceId', requireRole('operator', 'admin'), async (req, res) => {
  if (!isAdmin(req)) {
    const cur = (await pool.query(`SELECT host_id, name, role FROM host_interfaces WHERE id::text = $1`, [req.params.interfaceId])).rows[0];
    if (cur) {
      const sets = await approvedInterfaceScopeReferences(pool, String(cur.host_id), [cur.role], [cur.name]);
      if (sets.length) return res.status(403).json(interfaceForbiddenBody(sets));
    }
  }
  const { rows } = await pool.query(
    `DELETE FROM host_interfaces WHERE id=$1 RETURNING id, host_id, name, role, host(ip_address) AS ip_address, cidr, vlan_id, is_primary`,
    [req.params.interfaceId]
  );
  if (!rows[0]) return res.status(404).json({ error: 'not_found' });
  await auditInterface(pool, req, 'INTERFACE_DELETE', req.params.interfaceId, { hostId: rows[0].host_id, name: rows[0].name, previous: rows[0] });
  res.json({ ok: true });
});
