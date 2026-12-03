import { Router } from 'express';
import { z } from 'zod';
import { updateSchema } from '../../lib/zod-update.js';

import { pool } from '../../db/pool.js';
import { requireAuth, requireRole } from '../../middleware/auth.js';
import { PolicySetNameTakenError, assertPolicySetNameAvailable } from '../../lib/policy-editors.js';
import { ScopeError, readPolicySetScope, replaceHostList, resolveScope, type ScopeType } from '../../lib/policy-scope.js';
import { auditRequest } from '../../services/audit.js';

export const policySetsRouter = Router();
policySetsRouter.use(requireAuth);

// GET endpoints are read-only and accessible to viewers
policySetsRouter.get('/', requireRole('viewer', 'operator', 'approver', 'admin'), async (_req, res) => {
  const { rows } = await pool.query(
    `SELECT ps.*,
       (SELECT COUNT(*)::int FROM policy_versions pv WHERE pv.policy_set_id = ps.id) as version_count,
       (SELECT COUNT(*)::int FROM policy_versions pv WHERE pv.policy_set_id = ps.id AND pv.status IN ('APPROVED', 'DEPLOYED')) as approved_count,
       (SELECT COUNT(*)::int FROM policy_versions pv WHERE pv.policy_set_id = ps.id AND pv.status = 'DEPLOYED') as deployed_count,
       (SELECT COUNT(*)::int FROM policy_versions pv WHERE pv.policy_set_id = ps.id AND pv.status = 'PENDING_APPROVAL') as pending_count,
       (SELECT COUNT(*)::int FROM policy_versions pv WHERE pv.policy_set_id = ps.id AND pv.status = 'DRAFT') as draft_count,
       (SELECT COUNT(*)::int FROM policy_versions pv WHERE pv.policy_set_id = ps.id AND pv.status = 'REJECTED') as rejected_count
     FROM policy_sets ps ORDER BY ps.created_at DESC`
  );
  res.json({ policySets: rows });
});

const createPolicySetSchema = z.object({
  name: z.string().trim().min(1).max(200),
  description: z.string().optional(),
  scopeType: z.enum(['TAG', 'VLAN', 'HOST_LIST']),
  scopeTagId: z.string().guid().optional().nullable(),
  scopeVlanId: z.string().guid().optional().nullable(),
  hostIds: z.array(z.string().guid()).optional()
});

// Write operations require operator/admin
policySetsRouter.post('/', requireRole('operator', 'admin'), async (req, res) => {
  const parsed = createPolicySetSchema.safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: 'invalid_body', details: parsed.error.issues });
  const b = parsed.data;

  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    await assertPolicySetNameAvailable(client, b.name);
    const scope = await resolveScope(client, {
      scopeType: b.scopeType,
      scopeTagId: b.scopeTagId ?? null,
      scopeVlanId: b.scopeVlanId ?? null,
      hostIds: b.scopeType === 'HOST_LIST' ? b.hostIds ?? [] : null
    });
    const ps = await client.query(
      `INSERT INTO policy_sets (name, description, scope_type, scope_tag_id, scope_vlan_id, created_by)
       VALUES ($1,$2,$3,$4,$5,(SELECT id FROM users WHERE username=$6 LIMIT 1))
       RETURNING *`,
      [b.name, b.description ?? null, b.scopeType, scope.scopeTagId, scope.scopeVlanId, req.auth!.username]
    );
    const policySet = ps.rows[0];

    if (scope.hostIds) await replaceHostList(client, policySet.id, scope.hostIds);

    await client.query(
      `INSERT INTO audit_events (actor_user_id, action, entity_type, entity_id, metadata)
       VALUES ((SELECT id FROM users WHERE username=$1 LIMIT 1), $2, $3, $4, $5)`,
      [req.auth!.username, 'POLICY_SET_CREATE', 'policy_set', policySet.id, JSON.stringify({ name: b.name, scopeType: b.scopeType })]
    );

    await client.query('COMMIT');
    res.status(201).json({ policySet });
  } catch (e) {
    await client.query('ROLLBACK').catch(() => {});
    if (e instanceof ScopeError) return res.status(400).json({ error: e.code, message: e.message });
    if (e instanceof PolicySetNameTakenError) return res.status(409).json({ error: e.code, message: e.message });
    throw e; // pg errors (unique / FK violations, ...) are mapped to 4xx by the global error handler
  } finally {
    client.release();
  }
});

policySetsRouter.get('/:id', requireRole('viewer', 'operator', 'approver', 'admin'), async (req, res) => {
  const { rows } = await pool.query(`SELECT * FROM policy_sets WHERE id=$1`, [req.params.id]);
  if (!rows[0]) return res.status(404).json({ error: 'not_found' });
  res.json({ policySet: rows[0] });
});

policySetsRouter.put('/:id', requireRole('operator', 'admin'), async (req, res) => {
  const parsed = updateSchema(createPolicySetSchema).safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: 'invalid_body', details: parsed.error.issues });
  const b = parsed.data;

  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const cur = await client.query(`SELECT * FROM policy_sets WHERE id=$1 FOR UPDATE`, [req.params.id]);
    if (!cur.rows[0]) {
      await client.query('ROLLBACK');
      return res.status(404).json({ error: 'not_found' });
    }
    const current = cur.rows[0];
    if (b.name !== undefined && b.name !== current.name) await assertPolicySetNameAvailable(client, b.name, current.id);
    const oldScope = await readPolicySetScope(client, current);
    const scopeType = (b.scopeType ?? current.scope_type) as ScopeType;
    const typeChanged = scopeType !== current.scope_type;
    // A changed scope type starts from a clean scope: values of the old type are never carried over.
    // A rename / description change alone leaves the stored scope as it is.
    const scopeTouched = b.scopeType !== undefined || b.scopeTagId !== undefined || b.scopeVlanId !== undefined || b.hostIds !== undefined;
    const scope = !scopeTouched
      ? { scopeTagId: current.scope_tag_id, scopeVlanId: current.scope_vlan_id, hostIds: null }
      : await resolveScope(client, {
      scopeType,
      scopeTagId: b.scopeTagId !== undefined ? b.scopeTagId : typeChanged ? null : current.scope_tag_id,
      scopeVlanId: b.scopeVlanId !== undefined ? b.scopeVlanId : typeChanged ? null : current.scope_vlan_id,
      hostIds: scopeType === 'HOST_LIST' ? (b.hostIds ?? (typeChanged ? [] : null)) : null
    });

    // Scope changes need a deployment approval afterwards (deployments.ts hostsOutsideScope): a changed type / tag /
    // VLAN stamps policy_sets.scope_changed_at (trigger, migration 051), and hosts added to a HOST_LIST get a fresh
    // policy_set_hosts.assigned_at (replaceHostList keeps the rows of hosts that stay).
    const { rows } = await client.query(
      `UPDATE policy_sets
       SET name = COALESCE($2, name),
           description = COALESCE($3, description),
           scope_type = $4,
           scope_tag_id = $5,
           scope_vlan_id = $6
       WHERE id=$1
       RETURNING *`,
      [req.params.id, b.name ?? null, b.description ?? null, scopeType, scope.scopeTagId, scope.scopeVlanId]
    );

    if (!scopeTouched) {
      // nothing to do for the scope
    } else if (scopeType !== 'HOST_LIST') {
      await client.query(`DELETE FROM policy_set_hosts WHERE policy_set_id=$1`, [req.params.id]);
    } else if (scope.hostIds) {
      await replaceHostList(client, req.params.id, scope.hostIds);
    }

    const newScope = await readPolicySetScope(client, rows[0]);
    const sameHosts = oldScope.hostIds.join(',') === newScope.hostIds.join(',');
    const scopeChanged = oldScope.type !== newScope.type || oldScope.tagId !== newScope.tagId || oldScope.vlanId !== newScope.vlanId || !sameHosts;
    await auditRequest(req, {
      action: 'POLICY_SET_UPDATE', entityType: 'policy_set', entityId: req.params.id,
      metadata: {
        policySetId: req.params.id,
        scopeType,
        scopeChanged,
        ...(scopeChanged ? { oldScope, newScope } : {}),
        ...(rows[0].name !== current.name ? { oldName: current.name, newName: rows[0].name } : {}),
        ...((rows[0].description ?? null) !== (current.description ?? null) ? { descriptionChanged: true } : {})
      }
    }, client);
    await client.query('COMMIT');
    res.json({ policySet: rows[0] });
  } catch (e) {
    await client.query('ROLLBACK').catch(() => {});
    if (e instanceof ScopeError) return res.status(400).json({ error: e.code, message: e.message });
    if (e instanceof PolicySetNameTakenError) return res.status(409).json({ error: e.code, message: e.message });
    throw e;
  } finally {
    client.release();
  }
});

policySetsRouter.delete('/:id', requireRole('operator', 'admin'), async (req, res) => {
  // Only allow deletion if no versions exist. The policy set row is locked first: creating a version locks it too
  // (FOR UPDATE), so a version created concurrently is either seen here or waits and then fails on the missing set.
  const client = await pool.connect();
  let refusal: { status: number; body: Record<string, unknown> } | null = null;
  let name: string | null = null;
  try {
    await client.query('BEGIN');
    const set = await client.query(`SELECT id, name FROM policy_sets WHERE id=$1 FOR UPDATE`, [req.params.id]);
    if (!set.rows[0]) {
      refusal = { status: 404, body: { error: 'not_found' } };
    } else {
      name = set.rows[0].name;
      const { rows: versionCheck } = await client.query(
        `SELECT COUNT(*)::int as count FROM policy_versions WHERE policy_set_id = $1`,
        [req.params.id]
      );
      if (versionCheck[0]?.count > 0) {
        refusal = {
          status: 400,
          body: {
            error: 'has_versions',
            message: `Cannot delete this policy set — it has ${versionCheck[0].count} version(s). Delete all versions first.`
          }
        };
      } else {
        await client.query(`DELETE FROM policy_sets WHERE id=$1`, [req.params.id]);
        await auditRequest(req, {
          action: 'POLICY_SET_DELETE', entityType: 'policy_set', entityId: req.params.id,
          metadata: { policySetId: req.params.id, name }
        }, client);
      }
    }
    await client.query(refusal ? 'ROLLBACK' : 'COMMIT');
  } catch (e) {
    await client.query('ROLLBACK').catch(() => {});
    throw e;
  } finally {
    client.release();
  }
  if (refusal) return res.status(refusal.status).json(refusal.body);
  res.json({ ok: true });
});
