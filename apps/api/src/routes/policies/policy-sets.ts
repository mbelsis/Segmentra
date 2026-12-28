import { Router } from 'express';
import { z } from 'zod';
import { updateSchema } from '../../lib/zod-update.js';

import { pool } from '../../db/pool.js';
import { requireAuth, requireRole } from '../../middleware/auth.js';
import { PolicySetNameTakenError, assertPolicySetNameAvailable, recordPolicySetChangeEditor } from '../../lib/policy-editors.js';
import { ScopeError, readPolicySetScope, replaceHostList, resolveScope, type ScopeType } from '../../lib/policy-scope.js';
import { auditRequest } from '../../services/audit.js';
import { PolicyLayerError, assertBaseAllowed, lockPolicyLayering } from '../../services/policy-layers.js';
import { AddonPolicyError, assertAddonAllowed } from '../../services/policy-addons.js';

export const policySetsRouter = Router();
policySetsRouter.use(requireAuth);

// GET endpoints are read-only and accessible to viewers
// ?project=<name>: only the policy sets whose scope (tag, VLAN or host list) contains a host of that project.
policySetsRouter.get('/', requireRole('viewer', 'operator', 'approver', 'admin'), async (req, res) => {
  const project = String(req.query.project ?? '').trim().toLowerCase();
  const { rows } = await pool.query(
    `${project ? `WITH ph AS MATERIALIZED (SELECT h.id, h.vlan_id FROM hosts h WHERE segmentra_host_project(h.hostname, h.project_override) = $1)` : ''}
     SELECT ps.*,
       (SELECT bp.name FROM project_blueprints bp WHERE bp.id = ps.blueprint_id) as blueprint_name,
       (SELECT b.name FROM policy_sets b WHERE b.id = ps.base_policy_set_id) as base_policy_set_name,
       (SELECT COUNT(*)::int FROM policy_sets d WHERE d.base_policy_set_id = ps.id) as dependent_set_count,
       (SELECT COUNT(*)::int FROM policy_versions pv WHERE pv.policy_set_id = ps.id) as version_count,
       (SELECT COUNT(*)::int FROM policy_versions pv WHERE pv.policy_set_id = ps.id AND pv.status IN ('APPROVED', 'DEPLOYED')) as approved_count,
       (SELECT COUNT(*)::int FROM policy_versions pv WHERE pv.policy_set_id = ps.id AND pv.status = 'DEPLOYED') as deployed_count,
       (SELECT COUNT(*)::int FROM policy_versions pv WHERE pv.policy_set_id = ps.id AND pv.status = 'PENDING_APPROVAL') as pending_count,
       (SELECT COUNT(*)::int FROM policy_versions pv WHERE pv.policy_set_id = ps.id AND pv.status = 'DRAFT') as draft_count,
       (SELECT COUNT(*)::int FROM policy_versions pv WHERE pv.policy_set_id = ps.id AND pv.status = 'REJECTED') as rejected_count
     FROM policy_sets ps
     ${project ? `WHERE (ps.scope_type = 'TAG' AND EXISTS (SELECT 1 FROM ph JOIN host_tags ht ON ht.host_id = ph.id WHERE ht.tag_id = ps.scope_tag_id))
                     OR (ps.scope_type = 'VLAN' AND EXISTS (SELECT 1 FROM ph WHERE ph.vlan_id = ps.scope_vlan_id))
                     OR (ps.scope_type = 'HOST_LIST' AND EXISTS (SELECT 1 FROM ph JOIN policy_set_hosts psh ON psh.host_id = ph.id WHERE psh.policy_set_id = ps.id))` : ''}
     ORDER BY ps.created_at DESC`,
    project ? [project] : []
  );
  res.json({ policySets: rows });
});

const createPolicySetSchema = z.object({
  name: z.string().trim().min(1).max(200),
  description: z.string().optional(),
  scopeType: z.enum(['TAG', 'VLAN', 'HOST_LIST']),
  scopeTagId: z.string().guid().optional().nullable(),
  scopeVlanId: z.string().guid().optional().nullable(),
  hostIds: z.array(z.string().guid()).optional(),
  /** Layering: the policy set whose newest approved version is deployed underneath this set's rules. null = none. */
  basePolicySetId: z.string().guid().optional().nullable(),
  /** Add-on policy (services/policy-addons.ts): never deployed by itself; its rules are added to the other policies of the hosts in its scope. */
  isAddon: z.boolean().optional()
});

// Write operations require operator/admin
policySetsRouter.post('/', requireRole('operator', 'admin'), async (req, res) => {
  const parsed = createPolicySetSchema.safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: 'invalid_body', details: parsed.error.issues });
  const b = parsed.data;

  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    if (b.basePolicySetId || b.isAddon) await lockPolicyLayering(client);
    await assertPolicySetNameAvailable(client, b.name);
    const scope = await resolveScope(client, {
      scopeType: b.scopeType,
      scopeTagId: b.scopeTagId ?? null,
      scopeVlanId: b.scopeVlanId ?? null,
      hostIds: b.scopeType === 'HOST_LIST' ? b.hostIds ?? [] : null
    });
    if (b.basePolicySetId) await assertBaseAllowed(client, null, b.basePolicySetId);
    if (b.isAddon) await assertAddonAllowed(client, null, b.basePolicySetId ?? null);
    const ps = await client.query(
      `INSERT INTO policy_sets (name, description, scope_type, scope_tag_id, scope_vlan_id, created_by, base_policy_set_id, is_addon)
       VALUES ($1,$2,$3,$4,$5,(SELECT id FROM users WHERE username=$6 LIMIT 1),$7,$8)
       RETURNING *`,
      [b.name, b.description ?? null, b.scopeType, scope.scopeTagId, scope.scopeVlanId, req.auth!.username, b.basePolicySetId ?? null, b.isAddon === true]
    );
    const policySet = ps.rows[0];

    if (scope.hostIds) await replaceHostList(client, policySet.id, scope.hostIds);

    await client.query(
      `INSERT INTO audit_events (actor_user_id, action, entity_type, entity_id, metadata)
       VALUES ((SELECT id FROM users WHERE username=$1 LIMIT 1), $2, $3, $4, $5)`,
      [req.auth!.username, 'POLICY_SET_CREATE', 'policy_set', policySet.id, JSON.stringify({ name: b.name, scopeType: b.scopeType, ...(b.basePolicySetId ? { basePolicySetId: b.basePolicySetId } : {}), ...(b.isAddon ? { isAddon: true } : {}) })]
    );

    await client.query('COMMIT');
    res.status(201).json({ policySet });
  } catch (e) {
    await client.query('ROLLBACK').catch(() => {});
    if (e instanceof ScopeError) return res.status(400).json({ error: e.code, message: e.message });
    if (e instanceof PolicyLayerError) return res.status(e.status).json({ error: e.code, message: e.message });
    if (e instanceof AddonPolicyError) return res.status(e.status).json({ error: e.code, message: e.message });
    if (e instanceof PolicySetNameTakenError) return res.status(409).json({ error: e.code, message: e.message });
    throw e; // pg errors (unique / FK violations, ...) are mapped to 4xx by the global error handler
  } finally {
    client.release();
  }
});

policySetsRouter.get('/:id', requireRole('viewer', 'operator', 'approver', 'admin'), async (req, res) => {
  const { rows } = await pool.query(
    `SELECT ps.*, (SELECT b.name FROM policy_sets b WHERE b.id = ps.base_policy_set_id) AS base_policy_set_name
       FROM policy_sets ps WHERE ps.id=$1`,
    [req.params.id]
  );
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
    // Before the row lock (lock order, see lockPolicyLayering).
    if (b.basePolicySetId || b.isAddon) await lockPolicyLayering(client);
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

    // Layering: the base set is part of what a version's approval covers (versionContentHash), so after a change the
    // set's approved versions answer 409 version_changed_since_approval until a version is approved again.
    const baseTouched = b.basePolicySetId !== undefined && (b.basePolicySetId ?? null) !== (current.base_policy_set_id ?? null);
    const newBaseId: string | null = b.basePolicySetId !== undefined ? b.basePolicySetId ?? null : current.base_policy_set_id ?? null;
    if (baseTouched && newBaseId) await assertBaseAllowed(client, current.id, newBaseId);
    // Add-on switch: like the base, it is part of what an approval covers (versionContentHash), so the set's approved
    // versions need a new approval after it changes.
    const newIsAddon: boolean = b.isAddon !== undefined ? b.isAddon : current.is_addon === true;
    const addonTouched = newIsAddon !== (current.is_addon === true);
    if (newIsAddon && (addonTouched || baseTouched)) await assertAddonAllowed(client, current.id, newBaseId);

    // Add-on rules are added to a host in the order of the add-on sets' names (policy-addons.ts sortVersions), and the
    // name is not part of the approval hash. Renaming an add-on that is in use is therefore an admin matter.
    if (b.name !== undefined && b.name !== current.name && (current.is_addon === true || newIsAddon) && !req.auth!.roles.includes('admin')) {
      const approved = await client.query(
        `SELECT 1 FROM policy_versions WHERE policy_set_id = $1 AND status IN ('APPROVED', 'DEPLOYED') LIMIT 1`,
        [current.id]
      );
      if (approved.rows[0]) {
        await client.query('ROLLBACK');
        return res.status(403).json({
          error: 'addon_rename_requires_admin',
          message: 'Only an admin can rename an add-on policy that has an approved version: when several add-on policies apply to a host, their names decide the order of their rules there.'
        });
      }
    }

    // Scope changes need a deployment approval afterwards (deployments.ts hostsOutsideScope): a changed type / tag /
    // VLAN stamps policy_sets.scope_changed_at (trigger, migration 051), and hosts added to a HOST_LIST get a fresh
    // policy_set_hosts.assigned_at (replaceHostList keeps the rows of hosts that stay).
    const { rows } = await client.query(
      `UPDATE policy_sets
       SET name = COALESCE($2, name),
           description = COALESCE($3, description),
           scope_type = $4,
           scope_tag_id = $5,
           scope_vlan_id = $6,
           base_policy_set_id = $7,
           is_addon = $8
       WHERE id=$1
       RETURNING *`,
      [req.params.id, b.name ?? null, b.description ?? null, scopeType, scope.scopeTagId, scope.scopeVlanId, newBaseId, newIsAddon]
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
    // Separation of duties: the base, the add-on switch and the scope are part of what the approver of this set's
    // open versions approves, so whoever changes one of them may not approve those versions.
    const editorOfVersions = baseTouched || addonTouched || scopeChanged
      ? await recordPolicySetChangeEditor(client, req.params.id, req.auth!.userId)
      : [];
    await auditRequest(req, {
      action: 'POLICY_SET_UPDATE', entityType: 'policy_set', entityId: req.params.id,
      metadata: {
        policySetId: req.params.id,
        scopeType,
        scopeChanged,
        ...(scopeChanged ? { oldScope, newScope } : {}),
        ...(baseTouched ? { basePolicySetChanged: true, oldBasePolicySetId: current.base_policy_set_id ?? null, newBasePolicySetId: newBaseId } : {}),
        ...(addonTouched ? { addonChanged: true, isAddon: newIsAddon } : {}),
        ...(editorOfVersions.length ? { recordedAsEditorOfVersions: editorOfVersions } : {}),
        ...(rows[0].name !== current.name ? { oldName: current.name, newName: rows[0].name } : {}),
        ...((rows[0].description ?? null) !== (current.description ?? null) ? { descriptionChanged: true } : {})
      }
    }, client);
    await client.query('COMMIT');
    res.json({ policySet: rows[0] });
  } catch (e) {
    await client.query('ROLLBACK').catch(() => {});
    if (e instanceof ScopeError) return res.status(400).json({ error: e.code, message: e.message });
    if (e instanceof PolicyLayerError) return res.status(e.status).json({ error: e.code, message: e.message });
    if (e instanceof AddonPolicyError) return res.status(e.status).json({ error: e.code, message: e.message });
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
      const dependents = await client.query(`SELECT name FROM policy_sets WHERE base_policy_set_id = $1 ORDER BY name LIMIT 5`, [req.params.id]);
      const blueprints = await client.query(`SELECT name FROM project_blueprints WHERE base_policy_set_id = $1 ORDER BY name LIMIT 5`, [req.params.id]);
      if (blueprints.rows.length > 0) {
        refusal = {
          status: 409,
          body: {
            error: 'policy_set_in_use_as_base',
            message: `Cannot delete this policy set: it is the baseline of the project template(s) ${blueprints.rows.map((r: any) => `"${r.name}"`).join(', ')}. Choose another baseline there first.`
          }
        };
      } else if (dependents.rows.length > 0) {
        refusal = {
          status: 409,
          body: {
            error: 'policy_set_in_use_as_base',
            message: `Cannot delete this policy set: ${dependents.rows.map((r: any) => `"${r.name}"`).join(', ')} build(s) on it. Remove it as their base first.`
          }
        };
      } else if (versionCheck[0]?.count > 0) {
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
