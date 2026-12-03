import { Router } from 'express';
import { z } from 'zod';
import { updateSchema } from '../lib/zod-update.js';

import { pool } from '../db/pool.js';
import { requireAuth, requireRole } from '../middleware/auth.js';
import { isUsableHostAddress } from '../services/ip-utils.js';

export const enforcementPointsRouter = Router();
enforcementPointsRouter.use(requireAuth);

// List enforcement points
enforcementPointsRouter.get('/', requireRole('viewer', 'operator', 'approver', 'admin'), async (_req, res) => {
  const { rows } = await pool.query(
    `SELECT ep.*,
       (SELECT COUNT(*)::int FROM enforcement_acls ea WHERE ea.enforcement_point_id = ep.id) as acl_count
     FROM enforcement_points ep ORDER BY ep.name ASC`
  );
  res.json({ enforcementPoints: rows });
});

// Get single enforcement point
enforcementPointsRouter.get('/:id', requireRole('viewer', 'operator', 'approver', 'admin'), async (req, res) => {
  const { rows } = await pool.query(`SELECT * FROM enforcement_points WHERE id = $1`, [req.params.id]);
  if (!rows[0]) return res.status(404).json({ error: 'not_found' });

  const { rows: acls } = await pool.query(
    `SELECT ea.*, pv.version_number, ps.name as policy_set_name
     FROM enforcement_acls ea
     LEFT JOIN policy_versions pv ON pv.id = ea.policy_version_id
     LEFT JOIN policy_sets ps ON ps.id = pv.policy_set_id
     WHERE ea.enforcement_point_id = $1 ORDER BY ea.created_at DESC`,
    [req.params.id]
  );

  res.json({ enforcementPoint: rows[0], acls });
});

const enforcementPointSchema = z.object({
  name: z.string().min(1),
  description: z.string().optional(),
  type: z.enum(['switch_acl', 'gateway_firewall']).default('gateway_firewall'),
  vendor: z.string().optional(),
  model: z.string().optional(),
  mgmtIp: z.string().trim().refine((v) => isUsableHostAddress(v), { message: 'mgmtIp must be a valid IPv4 or IPv6 host address' }),
  sshCredentialId: z.string().guid().optional().nullable(),
  enabled: z.boolean().default(true),
});

// Create enforcement point
enforcementPointsRouter.post('/', requireRole('admin'), async (req, res) => {
  const parsed = enforcementPointSchema.safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: 'invalid_body', details: parsed.error.issues });
  const b = parsed.data;

  const userRes = await pool.query(`SELECT id FROM users WHERE username=$1 LIMIT 1`, [req.auth!.username]);
  const userId = userRes.rows[0]?.id ?? null;

  const { rows } = await pool.query(
    `INSERT INTO enforcement_points (name, description, type, vendor, model, mgmt_ip, ssh_credential_id, enabled, created_by)
     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) RETURNING *`,
    [b.name, b.description ?? null, b.type, b.vendor ?? null, b.model ?? null,
     b.mgmtIp, b.sshCredentialId ?? null, b.enabled, userId]
  );

  await pool.query(
    `INSERT INTO audit_events (actor_user_id, action, entity_type, entity_id, metadata)
     VALUES ($1, 'ENFORCEMENT_POINT_CREATE', 'enforcement_point', $2, $3)`,
    [userId, rows[0].id, JSON.stringify({ name: b.name, type: b.type, mgmtIp: b.mgmtIp })]
  );

  res.status(201).json({ enforcementPoint: rows[0] });
});

// Update enforcement point
enforcementPointsRouter.put('/:id', requireRole('admin'), async (req, res) => {
  const parsed = updateSchema(enforcementPointSchema).safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: 'invalid_body', details: parsed.error.issues });
  const b = parsed.data;

  const { rows } = await pool.query(
    `UPDATE enforcement_points
     SET name = COALESCE($2, name),
         description = COALESCE($3, description),
         type = COALESCE($4, type),
         vendor = COALESCE($5, vendor),
         model = COALESCE($6, model),
         mgmt_ip = COALESCE($7, mgmt_ip),
         ssh_credential_id = CASE WHEN $10::boolean THEN $8::uuid ELSE ssh_credential_id END,
         enabled = COALESCE($9, enabled)
     WHERE id = $1 RETURNING *`,
    [req.params.id, b.name ?? null, b.description ?? null, b.type ?? null,
     b.vendor ?? null, b.model ?? null, b.mgmtIp ?? null,
     b.sshCredentialId ?? null, b.enabled ?? null,
     // present (uuid or null) = set / clear the credential; omitted = keep
     Object.prototype.hasOwnProperty.call(req.body ?? {}, 'sshCredentialId')]
  );
  if (!rows[0]) return res.status(404).json({ error: 'not_found' });

  await pool.query(
    `INSERT INTO audit_events (actor_user_id, action, entity_type, entity_id, metadata)
     VALUES ((SELECT id FROM users WHERE username=$1 LIMIT 1), $2, $3, $4, $5)`,
    [req.auth!.username, 'ENFORCEMENT_POINT_UPDATE', 'enforcement_point', req.params.id, JSON.stringify({ name: rows[0].name })]
  );

  res.json({ enforcementPoint: rows[0] });
});

// Delete enforcement point
enforcementPointsRouter.delete('/:id', requireRole('admin'), async (req, res) => {
  const { rowCount } = await pool.query(`DELETE FROM enforcement_points WHERE id = $1`, [req.params.id]);
  if (!rowCount) return res.status(404).json({ error: 'not_found' });

  await pool.query(
    `INSERT INTO audit_events (actor_user_id, action, entity_type, entity_id, metadata)
     VALUES ((SELECT id FROM users WHERE username=$1 LIMIT 1), $2, $3, $4, $5)`,
    [req.auth!.username, 'ENFORCEMENT_POINT_DELETE', 'enforcement_point', req.params.id, JSON.stringify({ pointId: req.params.id })]
  );

  res.json({ ok: true });
});

// Record an ACL for an enforcement point. Segmentra has no ACL generator for network devices, so aclConfig is free
// text written by the caller and NOT derived from the policy version it is filed under: an approved version id does
// not make the text approved. It is therefore admin only (an operator could otherwise file arbitrary device config
// under an approved version), stored with its SHA-256 and reported as source "manual" in the response and the audit
// event. (Should a generator be added, an operator could be allowed when the text equals the generated config.)
enforcementPointsRouter.post('/:id/deploy-acl', requireRole('operator', 'admin'), async (req, res) => {
  if (!req.auth?.roles.includes('admin')) {
    return res.status(403).json({
      error: 'manual_acl_requires_admin',
      message: 'The ACL text is operator-provided and not generated from the policy version; only an admin can record it.',
    });
  }
  const bodySchema = z.object({
    policyVersionId: z.string().guid(),
    aclName: z.string().min(1),
    aclConfig: z.string().min(1),
  });
  const parsed = bodySchema.safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: 'invalid_body', details: parsed.error.issues });
  const b = parsed.data;

  const { rows: ep } = await pool.query(`SELECT * FROM enforcement_points WHERE id = $1`, [req.params.id]);
  if (!ep[0]) return res.status(404).json({ error: 'not_found' });

  const pvRes = await pool.query(`SELECT status FROM policy_versions WHERE id = $1`, [b.policyVersionId]);
  if (!pvRes.rows[0]) return res.status(404).json({ error: 'policy_version_not_found' });
  if (!['APPROVED', 'DEPLOYED'].includes(pvRes.rows[0].status)) {
    return res.status(409).json({
      error: 'policy_version_not_approved',
      message: `Policy version is ${pvRes.rows[0].status}; only APPROVED or DEPLOYED versions can be exported to an enforcement point.`
    });
  }

  const crypto = await import('node:crypto');
  const hash = crypto.createHash('sha256').update(b.aclConfig).digest('hex');

  // Segmentra has no device adapter that pushes ACLs to network gear, so nothing is applied
  // here: the ACL is recorded as PENDING for manual deployment. deployed_hash holds the hash of
  // the generated config; deployed_at stays NULL until someone confirms it was applied.
  const { rows } = await pool.query(
    `INSERT INTO enforcement_acls (enforcement_point_id, policy_version_id, acl_name, acl_config, status, deployed_hash, deployed_at)
     VALUES ($1, $2, $3, $4, 'PENDING', $5, NULL) RETURNING *`,
    [req.params.id, b.policyVersionId, b.aclName, b.aclConfig, hash]
  );

  const userRes = await pool.query(`SELECT id FROM users WHERE username=$1 LIMIT 1`, [req.auth!.username]);
  const userId = userRes.rows[0]?.id ?? null;
  await pool.query(
    `INSERT INTO audit_events (actor_user_id, action, entity_type, entity_id, metadata)
     VALUES ($1, 'ACL_RECORD', 'enforcement_acl', $2, $3)`,
    [userId, rows[0].id, JSON.stringify({
      enforcementPointId: req.params.id, policyVersionId: b.policyVersionId, aclName: b.aclName, status: 'PENDING',
      source: 'manual', configSha256: hash, hash,
    })]
  );

  res.status(201).json({
    acl: rows[0],
    deployed: false,
    source: 'manual',
    configSha256: hash,
    message: 'ACL recorded for manual deployment (status PENDING). The ACL text was provided by the caller, not generated from the policy version. Segmentra does not push configuration to this device; apply it on the device and record completion there.'
  });
});

// List ACLs for enforcement point
enforcementPointsRouter.get('/:id/acls', requireRole('viewer', 'operator', 'approver', 'admin'), async (req, res) => {
  const { rows } = await pool.query(
    `SELECT ea.*, pv.version_number, ps.name as policy_set_name
     FROM enforcement_acls ea
     LEFT JOIN policy_versions pv ON pv.id = ea.policy_version_id
     LEFT JOIN policy_sets ps ON ps.id = pv.policy_set_id
     WHERE ea.enforcement_point_id = $1 ORDER BY ea.created_at DESC`,
    [req.params.id]
  );
  res.json({ acls: rows });
});
