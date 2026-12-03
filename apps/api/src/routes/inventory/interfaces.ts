import net from 'node:net';

import { Router } from 'express';
import { z } from 'zod';
import { updateSchema } from '../../lib/zod-update.js';

import { pool } from '../../db/pool.js';
import { requireAuth, requireRole } from '../../middleware/auth.js';
import { isValidCidr } from '../../services/ip-utils.js';
import { auditIpFromRequest } from '../../services/audit.js';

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
  const { rows } = await pool.query(
    `DELETE FROM host_interfaces WHERE id=$1 RETURNING id, host_id, name, role, host(ip_address) AS ip_address, cidr, vlan_id, is_primary`,
    [req.params.interfaceId]
  );
  if (!rows[0]) return res.status(404).json({ error: 'not_found' });
  await auditInterface(pool, req, 'INTERFACE_DELETE', req.params.interfaceId, { hostId: rows[0].host_id, name: rows[0].name, previous: rows[0] });
  res.json({ ok: true });
});
