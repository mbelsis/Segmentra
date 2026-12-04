import { Router } from 'express';
import { z } from 'zod';
import { updateSchema } from '../../lib/zod-update.js';

import { pool } from '../../db/pool.js';
import { requireAuth, requireRole } from '../../middleware/auth.js';
import { countRuleReferences } from '../../lib/rule-references.js';
import { approvedRuleReferences, policySetList } from '../../lib/approved-references.js';
import { acquireRuleGuardLock, ruleTagScopeGuard } from '../../services/tag-rule-engine.js';
import { isAllAddressesCidr, isValidCidr } from '../../services/ip-utils.js';
import { auditIpFromRequest } from '../../services/audit.js';

export const vlansRouter = Router();
vlansRouter.use(requireAuth);

// GET endpoints are read-only and accessible to viewers
vlansRouter.get('/', requireRole('viewer', 'operator', 'approver', 'admin'), async (_req, res) => {
  const { rows } = await pool.query(`SELECT * FROM vlans ORDER BY vlan_tag ASC`);
  res.json({ vlans: rows });
});

const vlanSchema = z.object({
  vlanTag: z.number().int().min(1).max(4094),
  name: z.string().min(1),
  description: z.string().optional(),
  subnet: z
    .string()
    .trim()
    .nullable()
    .optional()
    .refine((v) => v === undefined || v === null || v === '' || (v.includes('/') && isValidCidr(v)), { message: 'subnet must be a CIDR like 10.0.10.0/24' })
});

/** A VLAN subnet that is "every address" (0.0.0.0/0, ::/0) is never right: refused for everyone. */
export const VLAN_SUBNET_TOO_WIDE = {
  error: 'vlan_subnet_too_wide',
  message: 'A VLAN subnet cannot be 0.0.0.0/0 or ::/0 (every address): rules using the VLAN would apply to anywhere.'
} as const;

// Write operations require operator/admin
vlansRouter.post('/', requireRole('operator', 'admin'), async (req, res) => {
  const parsed = vlanSchema.safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: 'invalid_body', details: parsed.error.issues });
  if (parsed.data.subnet && isAllAddressesCidr(parsed.data.subnet)) return res.status(400).json(VLAN_SUBNET_TOO_WIDE);
  const { rows } = await pool.query(
    `INSERT INTO vlans (vlan_tag, name, description, subnet) VALUES ($1, $2, $3, $4) RETURNING *`,
    [parsed.data.vlanTag, parsed.data.name, parsed.data.description ?? null, parsed.data.subnet || null]
  );
  await pool.query(
    `INSERT INTO audit_events (actor_user_id, action, entity_type, entity_id, metadata)
     VALUES ((SELECT id FROM users WHERE username=$1 LIMIT 1), $2, $3, $4, $5)`,
    [req.auth!.username, 'VLAN_CREATE', 'vlan', rows[0].id, JSON.stringify({ name: parsed.data.name, vlanTag: parsed.data.vlanTag })]
  );

  res.status(201).json({ vlan: rows[0] });
});

/** Normalised subnet for comparisons ('' / null = none). */
function subnetKey(v: string | null | undefined): string {
  return String(v ?? '').trim();
}

export const MANAGEMENT_VLAN_ADMIN_ONLY = {
  error: 'management_vlan_admin_only',
  message: 'This VLAN is the management VLAN (its subnet is the only source allowed to SSH into every managed host). Only admins can change it.'
} as const;
export const DISCOVERY_VLAN_SUBNET_ADMIN_ONLY = {
  error: 'discovery_vlan_admin_only',
  message: 'A discovery profile scans this VLAN with an SSH credential. Only admins can change its subnet.'
} as const;

vlansRouter.put('/:id', requireRole('operator', 'admin'), async (req, res) => {
  const parsed = updateSchema(vlanSchema).safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: 'invalid_body', details: parsed.error.issues });
  const admin = Boolean(req.auth?.roles?.includes('admin'));
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    // Guard lock before any row lock (lock order: guard lock, then rows; see acquireRuleGuardLock).
    if (!admin) await acquireRuleGuardLock(client);
    // Current state (locked): is it the management VLAN, scanned by discovery?
    const { rows: infoRows } = await client.query(
      `SELECT v.subnet, v.vlan_tag, v.name,
              EXISTS (SELECT 1 FROM system_settings s WHERE s.key = 'management_vlan_id' AND s.value = v.id::text) AS is_management,
              EXISTS (SELECT 1 FROM discovery_targets t WHERE v.id = ANY (t.vlan_ids)) AS in_discovery
         FROM vlans v WHERE v.id = $1 FOR UPDATE OF v`,
      [req.params.id]
    );
    const info = infoRows[0];
    const subnetChanged = !!info && parsed.data.subnet !== undefined && subnetKey(parsed.data.subnet) !== subnetKey(info.subnet);
    if (info?.is_management) {
      if (!admin) {
        await client.query('ROLLBACK');
        return res.status(403).json(MANAGEMENT_VLAN_ADMIN_ONLY);
      }
      if (subnetChanged && !subnetKey(parsed.data.subnet)) {
        await client.query('ROLLBACK');
        return res.status(400).json({ error: 'management_vlan_subnet_required', message: 'The management VLAN needs a subnet (it limits SSH access to every managed host). Choose another management VLAN first to clear it.' });
      }
      if (subnetChanged && isAllAddressesCidr(parsed.data.subnet)) {
        await client.query('ROLLBACK');
        return res.status(400).json({ error: 'management_vlan_subnet_too_wide', message: 'The management VLAN subnet cannot be 0.0.0.0/0 or ::/0: that would allow SSH to every managed host from anywhere.' });
      }
    }
    if (info?.in_discovery && subnetChanged && !admin) {
      await client.query('ROLLBACK');
      return res.status(403).json(DISCOVERY_VLAN_SUBNET_ADMIN_ONLY);
    }
    if (subnetChanged && isAllAddressesCidr(parsed.data.subnet)) {
      await client.query('ROLLBACK');
      return res.status(400).json(VLAN_SUBNET_TOO_WIDE);
    }
    // Rules of approved (or pending) versions resolve a VLAN to its subnet at compile time (FORWARD destinations,
    // subnet-mode sources): changing it would widen what the approver reviewed. Admin-only.
    if (subnetChanged && !admin) {
      const refs = await approvedRuleReferences(client, 'VLAN', [req.params.id]);
      if (refs.rules > 0) {
        await client.query('ROLLBACK');
        return res.status(403).json({
          error: 'vlan_subnet_in_approved_policy',
          message: `This VLAN is used by ${refs.rules} rule(s) of approved or pending policy versions (policy set(s) ${policySetList(refs.policySets)}); those rules apply to its subnet. Only admins can change the subnet of such a VLAN.`,
          policySets: refs.policySets
        });
      }
    }
    // Non-admins: tag rules on vlan_tag must not move the VLAN's hosts into or out of a credential-scoped tag.
    const vlanTagChanged = !!info && parsed.data.vlanTag !== undefined && Number(parsed.data.vlanTag) !== Number(info.vlan_tag);
    let ruleGuard: Awaited<ReturnType<typeof ruleTagScopeGuard>> | null = null;
    if (vlanTagChanged && !admin) {
      const members = (await client.query(`SELECT id FROM hosts WHERE vlan_id = $1`, [req.params.id])).rows.map((r: any) => String(r.id));
      ruleGuard = await ruleTagScopeGuard(client, { hostIds: members });
    }

    const { rows } = await client.query(
      `UPDATE vlans
       SET vlan_tag = COALESCE($2, vlan_tag),
           name = COALESCE($3, name),
           description = COALESCE($4, description),
           subnet = CASE WHEN $6::boolean THEN $5::text ELSE subnet END
       WHERE id=$1
       RETURNING *`,
      [
        req.params.id,
        parsed.data.vlanTag ?? null,
        parsed.data.name ?? null,
        parsed.data.description ?? null,
        parsed.data.subnet || null,
        // undefined = keep the subnet; null or '' clears it (COALESCE alone could never clear it)
        parsed.data.subnet !== undefined
      ]
    );
    if (!rows[0]) {
      await client.query('ROLLBACK');
      return res.status(404).json({ error: 'not_found' });
    }
    const blocked = ruleGuard ? await ruleGuard() : null;
    if (blocked) {
      await client.query('ROLLBACK');
      return res.status(403).json(blocked);
    }

    await client.query(
      `INSERT INTO audit_events (actor_user_id, action, entity_type, entity_id, ip_address, metadata)
       VALUES ((SELECT id FROM users WHERE username=$1 LIMIT 1), $2, $3, $4, $5, $6)`,
      [req.auth!.username, 'VLAN_UPDATE', 'vlan', req.params.id, auditIpFromRequest(req), JSON.stringify({
        vlanId: req.params.id,
        changes: parsed.data,
        ...(subnetChanged ? { previousSubnet: info.subnet ?? null, subnet: rows[0].subnet ?? null } : {})
      })]
    );
    if (info?.is_management && subnetChanged) {
      await client.query(
        `INSERT INTO audit_events (actor_user_id, action, entity_type, entity_id, ip_address, metadata)
         VALUES ((SELECT id FROM users WHERE username=$1 LIMIT 1), 'MANAGEMENT_VLAN_SUBNET_CHANGE', 'vlan', $2, $3, $4)`,
        [req.auth!.username, req.params.id, auditIpFromRequest(req), JSON.stringify({
          vlanTag: rows[0].vlan_tag, name: rows[0].name, previousSubnet: info.subnet ?? null, subnet: rows[0].subnet ?? null
        })]
      );
    }
    await client.query('COMMIT');
    res.json({ vlan: rows[0] });
  } catch (e) {
    await client.query('ROLLBACK').catch(() => {});
    throw e;
  } finally {
    client.release();
  }
});

vlansRouter.delete('/:id', requireRole('operator', 'admin'), async (req, res) => {
  const usage = await pool.query(
    `SELECT
       (SELECT COUNT(*)::int FROM hosts WHERE vlan_id = $1) AS hosts,
       (SELECT COUNT(*)::int FROM host_interfaces WHERE vlan_id = $1) AS interfaces,
       (SELECT COUNT(*)::int FROM policy_sets WHERE scope_vlan_id = $1) AS policy_sets,
       EXISTS (SELECT 1 FROM system_settings WHERE key = 'management_vlan_id' AND value = $1::text) AS is_management,
       (SELECT COALESCE(array_agg(DISTINCT p.name ORDER BY p.name), '{}') FROM discovery_targets t JOIN discovery_profiles p ON p.id = t.profile_id
         WHERE $1::uuid = ANY (t.vlan_ids)) AS discovery_profiles,
       (SELECT COALESCE(array_agg(name ORDER BY name), '{}') FROM ssh_credentials WHERE scope_type = 'VLAN' AND scope_id = $1::uuid) AS ssh_credentials`,
    [req.params.id]
  );
  const u = usage.rows[0];
  if (u?.is_management) {
    return res.status(409).json({
      error: 'management_vlan_in_use',
      message: 'This VLAN is the management VLAN (its subnet limits SSH access to every managed host). Choose another management VLAN in Admin settings first.'
    });
  }
  if (u?.discovery_profiles?.length) {
    return res.status(409).json({
      error: 'vlan_in_use_by_discovery',
      message: `This VLAN is scanned by discovery profile(s) ${u.discovery_profiles.map((n: string) => `"${n}"`).join(', ')}. Remove it from their target sets first.`,
      profiles: u.discovery_profiles
    });
  }
  if (u?.ssh_credentials?.length) {
    return res.status(409).json({
      error: 'vlan_in_use_by_ssh_credential',
      message: `SSH credential(s) ${u.ssh_credentials.map((n: string) => `"${n}"`).join(', ')} are scoped to this VLAN. Change their scope first.`,
      credentials: u.ssh_credentials
    });
  }
  const refs = await countRuleReferences('VLAN', req.params.id);
  if (refs.total > 0) {
    return res.status(409).json({
      error: 'vlan_in_use',
      message: `VLAN is used as a source or destination by ${refs.policyRules} policy rule(s) and ${refs.templateRules} template rule(s). Change those rules first.`,
      usage: { ...u, ...refs }
    });
  }
  if (u && (u.hosts > 0 || u.interfaces > 0 || u.policy_sets > 0)) {
    return res.status(409).json({
      error: 'vlan_in_use',
      message: `VLAN is referenced by ${u.hosts} host(s), ${u.interfaces} interface(s) and ${u.policy_sets} policy set(s). Reassign them first.`,
      usage: u
    });
  }
  let rowCount: number | null;
  try {
    ({ rowCount } = await pool.query(`DELETE FROM vlans WHERE id=$1`, [req.params.id]));
  } catch (e: any) {
    if (e?.code === '23503') {
      return res.status(409).json({ error: 'vlan_in_use', message: 'VLAN is still referenced by other records.' });
    }
    throw e;
  }
  if (!rowCount) return res.status(404).json({ error: 'not_found' });

  await pool.query(
    `INSERT INTO audit_events (actor_user_id, action, entity_type, entity_id, metadata)
     VALUES ((SELECT id FROM users WHERE username=$1 LIMIT 1), $2, $3, $4, $5)`,
    [req.auth!.username, 'VLAN_DELETE', 'vlan', req.params.id, JSON.stringify({ vlanId: req.params.id })]
  );

  res.json({ ok: true });
});



