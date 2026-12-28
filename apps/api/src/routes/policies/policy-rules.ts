import { Router } from 'express';
import type { PoolClient } from 'pg';
import { z } from 'zod';

import { pool } from '../../db/pool.js';
import { requireAuth, requireRole } from '../../middleware/auth.js';
import { RULE_ORDER_SQL, lockEditableVersion, recordPolicyVersionEditor } from '../../lib/policy-editors.js';
import { ruleReferenceExists } from '../../lib/rule-references.js';
import { auditRequest } from '../../services/audit.js';
import { destinationEntityExists } from '../../services/forward-rules.js';
import { templateEditors, templateRulesToAppend, withTemplateInterfaceScope } from '../../services/template-engine.js';
import {
  destinationTypeSchema,
  directionSchema,
  interfaceNamesSchema,
  interfaceRolesSchema,
  interfaceScopeTypeSchema,
  orderIndexSchema,
  portsSchema,
  protocolSchema,
  ruleCommentSchema,
  sourceTypeSchema,
  validateRuleSemantics,
  normalizeReferenceValue
} from '../../lib/rule-validation.js';

export const policyRulesRouter = Router();
policyRulesRouter.use(requireAuth);

// GET endpoints are read-only and accessible to viewers
policyRulesRouter.get('/policy-versions/:versionId/rules', requireRole('viewer', 'operator', 'approver', 'admin'), async (req, res) => {
  const { rows } = await pool.query(
    `SELECT * FROM policy_rules WHERE policy_version_id=$1 ORDER BY ${RULE_ORDER_SQL}`,
    [req.params.versionId]
  );
  res.json({ rules: rows });
});

const ruleSchema = z.object({
  orderIndex: orderIndexSchema,
  direction: directionSchema.default('IN'),
  action: z.enum(['ALLOW', 'DENY']),
  protocol: protocolSchema,
  // '' and null both mean "no ports"
  ports: portsSchema.or(z.literal('')).nullable().optional(),
  sourceType: sourceTypeSchema,
  sourceValue: z.string().trim().min(1),
  // TAG sources: only the tagged hosts in the project of the host the rule is deployed on (migration 063)
  sourceSameProject: z.boolean().default(false),
  // FORWARD rules only (required there)
  destinationType: destinationTypeSchema.nullable().optional(),
  destinationValue: z.string().trim().min(1).nullable().optional(),
  logMode: z.enum(['NONE', 'LOG', 'LOG_RATE_LIMITED']).default('NONE'),
  comment: ruleCommentSchema.nullable().optional(),
  usePolicyInterfaceScope: z.boolean().default(true),
  interfaceScopeType: interfaceScopeTypeSchema.optional().nullable(),
  interfaceScopeRoles: interfaceRolesSchema.optional().nullable(),
  interfaceScopeNames: interfaceNamesSchema.optional().nullable()
});

// Partial schema for PUT: no defaults, so omitted fields are really omitted (kept as-is).
const ruleUpdateSchema = z.object({
  orderIndex: orderIndexSchema,
  direction: directionSchema,
  action: z.enum(['ALLOW', 'DENY']),
  protocol: protocolSchema,
  ports: portsSchema.or(z.literal('')).nullable(),
  sourceType: sourceTypeSchema,
  sourceValue: z.string().trim().min(1),
  sourceSameProject: z.boolean(),
  destinationType: destinationTypeSchema.nullable(),
  destinationValue: z.string().trim().min(1).nullable(),
  logMode: z.enum(['NONE', 'LOG', 'LOG_RATE_LIMITED']),
  comment: ruleCommentSchema.nullable(),
  usePolicyInterfaceScope: z.boolean(),
  interfaceScopeType: interfaceScopeTypeSchema.nullable(),
  interfaceScopeRoles: interfaceRolesSchema.nullable(),
  interfaceScopeNames: interfaceNamesSchema.nullable()
}).partial();

// Body key -> column. Nullable columns can be cleared by sending null explicitly.
const UPDATE_COLUMNS: Record<string, { column: string; nullable: boolean }> = {
  orderIndex: { column: 'order_index', nullable: false },
  direction: { column: 'direction', nullable: false },
  action: { column: 'action', nullable: false },
  protocol: { column: 'protocol', nullable: false },
  ports: { column: 'ports', nullable: true },
  sourceType: { column: 'source_type', nullable: false },
  sourceValue: { column: 'source_value', nullable: false },
  sourceSameProject: { column: 'source_same_project', nullable: false },
  destinationType: { column: 'destination_type', nullable: true },
  destinationValue: { column: 'destination_value', nullable: true },
  logMode: { column: 'log_mode', nullable: false },
  comment: { column: 'comment', nullable: true },
  usePolicyInterfaceScope: { column: 'use_policy_interface_scope', nullable: false },
  interfaceScopeType: { column: 'interface_scope_type', nullable: true },
  interfaceScopeRoles: { column: 'interface_scope_roles', nullable: true },
  interfaceScopeNames: { column: 'interface_scope_names', nullable: true }
};

/** Rule columns in API (camelCase) form, for audit old/new values. */
function ruleSnapshot(r: any): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [k, { column }] of Object.entries(UPDATE_COLUMNS)) out[k] = r?.[column] ?? null;
  return out;
}

const duplicateOrderBody = (orderIndex: unknown) => ({
  error: 'duplicate_order_index',
  message: `Another rule of this version already has order index ${orderIndex}. Every rule needs its own order index (the order decides which rule matches first).`
});

/** 409 when another rule of the version already uses orderIndex (checked under the version lock). */
async function assertOrderIndexFree(client: PoolClient, versionId: string, orderIndex: number, exceptRuleId: string | null) {
  const { rows } = await client.query(
    `SELECT 1 FROM policy_rules WHERE policy_version_id = $1 AND order_index = $2 AND ($3::uuid IS NULL OR id <> $3::uuid) LIMIT 1`,
    [versionId, orderIndex, exceptRuleId]
  );
  if (rows[0]) throw new HttpError(409, duplicateOrderBody(orderIndex));
}

const isOrderConstraintViolation = (e: any) => e?.code === '23505' && e?.constraint === 'uq_policy_rules_version_order';

async function withTransaction<T>(fn: (client: PoolClient) => Promise<T>): Promise<T> {
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const result = await fn(client);
    await client.query('COMMIT');
    return result;
  } catch (e) {
    await client.query('ROLLBACK').catch(() => {});
    throw e;
  } finally {
    client.release();
  }
}

class HttpError extends Error {
  constructor(public status: number, public body: any) {
    super(body?.error ?? 'http_error');
  }
}

// Write operations require operator/admin
policyRulesRouter.post('/policy-versions/:versionId/rules', requireRole('operator', 'admin'), async (req, res) => {
  const parsed = ruleSchema.safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: 'invalid_body', details: parsed.error.issues });
  const b = parsed.data;
  b.sourceValue = normalizeReferenceValue(b.sourceType, b.sourceValue);
  b.destinationValue = normalizeReferenceValue(b.destinationType, b.destinationValue);
  const problems = validateRuleSemantics({
    protocol: b.protocol,
    ports: b.ports ?? null,
    sourceType: b.sourceType,
    sourceValue: b.sourceValue,
    sourceSameProject: b.sourceSameProject,
    direction: b.direction,
    destinationType: b.destinationType ?? null,
    destinationValue: b.destinationValue ?? null
  });
  if (!problems.length && !(await ruleReferenceExists(b.sourceType, b.sourceValue))) {
    problems.push(`Source ${b.sourceType} ${b.sourceValue} does not exist`);
  }
  if (!problems.length && b.direction === 'FORWARD' && !(await destinationEntityExists(b.destinationType!, b.destinationValue!))) {
    problems.push(`Destination ${b.destinationType} ${b.destinationValue} does not exist`);
  }
  if (problems.length) return res.status(400).json({ error: 'invalid_rule', message: problems.join('; '), details: problems });
  const isForward = b.direction === 'FORWARD';

  const versionId = req.params.versionId;
  try {
    const rule = await withTransaction(async (client) => {
      const lock = await lockEditableVersion(client, versionId);
      if (!lock.ok) throw new HttpError(lock.status, lock.body);
      await assertOrderIndexFree(client, versionId, b.orderIndex, null);

      const { rows } = await client.query(
        `INSERT INTO policy_rules
          (policy_version_id, order_index, direction, action, protocol, ports, source_type, source_value, log_mode, comment,
           use_policy_interface_scope, interface_scope_type, interface_scope_roles, interface_scope_names,
           destination_type, destination_value, source_same_project)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17)
         RETURNING *`,
        [
          versionId,
          b.orderIndex,
          b.direction,
          b.action,
          b.protocol,
          b.ports || null,
          b.sourceType,
          b.sourceValue,
          b.logMode,
          b.comment ?? null,
          b.usePolicyInterfaceScope,
          b.interfaceScopeType ?? null,
          b.interfaceScopeRoles ?? null,
          b.interfaceScopeNames ?? null,
          isForward ? b.destinationType : null,
          isForward ? b.destinationValue : null,
          b.sourceSameProject
        ]
      );
      await recordPolicyVersionEditor(client, versionId, req.auth!.userId);
      await auditRequest(req, {
        action: 'POLICY_RULE_CREATE', entityType: 'policy_rule', entityId: rows[0].id,
        metadata: { versionId, ...ruleSnapshot(rows[0]) }
      }, client);
      return rows[0];
    });
    res.status(201).json({ rule });
  } catch (e) {
    if (e instanceof HttpError) return res.status(e.status).json(e.body);
    if (isOrderConstraintViolation(e)) return res.status(409).json(duplicateOrderBody(b.orderIndex));
    throw e;
  }
});

const fromTemplatesSchema = z.object({ templateIds: z.array(z.string().guid()).min(1).max(20) }).strict();

/**
 * Appends the rules of one or more templates to an editable (DRAFT) version: copies, placed after the version's last
 * rule. A rule the version already has is left out, and so is one whose tag, VLAN or host no longer exists. Everyone
 * who wrote a template becomes an editor of the version, so none of them can approve it (as with "Generate policy").
 */
policyRulesRouter.post('/policy-versions/:versionId/rules/from-templates', requireRole('operator', 'admin'), async (req, res) => {
  const parsed = fromTemplatesSchema.safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: 'invalid_body', details: parsed.error.issues });
  const templateIds = [...new Set(parsed.data.templateIds.map((id) => id.toLowerCase()))];
  const versionId = req.params.versionId;
  try {
    const result = await withTransaction(async (client) => {
      const lock = await lockEditableVersion(client, versionId);
      if (!lock.ok) throw new HttpError(lock.status, lock.body);

      const templates = (await client.query(`SELECT * FROM policy_templates WHERE id = ANY($1::uuid[])`, [templateIds])).rows;
      const missing = templateIds.filter((id) => !templates.some((t: any) => String(t.id).toLowerCase() === id));
      if (missing.length) throw new HttpError(404, { error: 'template_not_found', message: `Template not found: ${missing.join(', ')}` });
      // in the order the request names them
      templates.sort((a: any, b: any) => templateIds.indexOf(String(a.id).toLowerCase()) - templateIds.indexOf(String(b.id).toLowerCase()));

      const templateRules: any[] = [];
      for (const t of templates) {
        const { rows } = await client.query(`SELECT * FROM policy_template_rules WHERE policy_template_id = $1 ORDER BY order_index, id`, [t.id]);
        for (const r of rows) templateRules.push({ ...withTemplateInterfaceScope(r, t, lock.version), template_name: t.name });
      }
      const existing = (await client.query(`SELECT * FROM policy_rules WHERE policy_version_id = $1`, [versionId])).rows;
      const plan = templateRulesToAppend(existing, templateRules);

      const skippedMissing: string[] = [];
      const created: any[] = [];
      let next = plan.rules.length ? plan.rules[0].orderIndex : 0;
      for (const { rule } of plan.rules) {
        const forward = rule.direction === 'FORWARD';
        const sourceValue = normalizeReferenceValue(rule.source_type, rule.source_value);
        const destinationValue = forward ? normalizeReferenceValue(rule.destination_type, rule.destination_value) : null;
        if (!(await ruleReferenceExists(rule.source_type, sourceValue))) {
          skippedMissing.push(`"${rule.template_name}": the ${String(rule.source_type).toLowerCase()} of a rule no longer exists`);
          continue;
        }
        if (forward && !(await destinationEntityExists(rule.destination_type, destinationValue!))) {
          skippedMissing.push(`"${rule.template_name}": the destination of a rule no longer exists`);
          continue;
        }
        const { rows } = await client.query(
          `INSERT INTO policy_rules
            (policy_version_id, order_index, direction, action, protocol, ports, source_type, source_value, log_mode, comment,
             use_policy_interface_scope, interface_scope_type, interface_scope_roles, interface_scope_names,
             destination_type, destination_value, source_same_project)
           VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17)
           RETURNING *`,
          [
            versionId, next++, rule.direction, rule.action, rule.protocol, rule.ports || null, rule.source_type, sourceValue,
            rule.log_mode, rule.comment ?? null, rule.use_policy_interface_scope, rule.interface_scope_type ?? null,
            rule.interface_scope_roles ?? null, rule.interface_scope_names ?? null,
            forward ? rule.destination_type : null, destinationValue,
            rule.source_type === 'TAG' && rule.source_same_project === true
          ]
        );
        created.push(rows[0]);
      }

      // Separation of duties: the user who added them, and everyone who ever wrote one of the templates.
      await recordPolicyVersionEditor(client, versionId, req.auth!.userId);
      if (created.length) {
        for (const t of templates) {
          for (const editor of await templateEditors(client, t.id, t)) await recordPolicyVersionEditor(client, versionId, editor);
        }
      }
      await auditRequest(req, {
        action: 'POLICY_RULES_FROM_TEMPLATE', entityType: 'policy_version', entityId: versionId,
        metadata: {
          templates: templates.map((t: any) => ({ id: t.id, name: t.name })),
          rulesAdded: created.length, ruleIds: created.map((r) => r.id),
          skippedDuplicates: plan.skippedDuplicates, skippedMissing
        }
      }, client);
      return { rules: created, rulesAdded: created.length, skippedDuplicates: plan.skippedDuplicates, skippedMissing };
    });
    res.status(201).json(result);
  } catch (e) {
    if (e instanceof HttpError) return res.status(e.status).json(e.body);
    if (isOrderConstraintViolation(e)) return res.status(409).json({ error: 'duplicate_order_index', message: 'The rules of this version changed meanwhile. Reload and try again.' });
    throw e;
  }
});

policyRulesRouter.put('/policy-rules/:ruleId', requireRole('operator', 'admin'), async (req, res) => {
  const parsed = ruleUpdateSchema.safeParse(req.body ?? {});
  if (!parsed.success) return res.status(400).json({ error: 'invalid_body', details: parsed.error.issues });
  const b = parsed.data as Record<string, unknown>;

  // Only keys actually present in the body are updated; explicit null clears nullable fields.
  const presentKeys = Object.keys(UPDATE_COLUMNS).filter((k) => Object.prototype.hasOwnProperty.call(b, k) && b[k] !== undefined);
  for (const k of presentKeys) {
    if (b[k] === null && !UPDATE_COLUMNS[k].nullable) {
      return res.status(400).json({ error: 'invalid_body', message: `${k} cannot be null` });
    }
  }

  const ruleId = req.params.ruleId;
  try {
    const rule = await withTransaction(async (client) => {
      const existing = await client.query(`SELECT policy_version_id FROM policy_rules WHERE id=$1`, [ruleId]);
      if (!existing.rows[0]) throw new HttpError(404, { error: 'rule_not_found' });
      const versionId = existing.rows[0].policy_version_id;

      const lock = await lockEditableVersion(client, versionId);
      if (!lock.ok) throw new HttpError(lock.status, lock.body);

      // Re-read the rule under the version lock: a concurrent update of the same rule committed in between must be
      // the base of this validation, otherwise two partial updates can combine into a rule neither request validated.
      const fresh = await client.query(`SELECT * FROM policy_rules WHERE id=$1 AND policy_version_id=$2 FOR UPDATE`, [ruleId, versionId]);
      if (!fresh.rows[0]) throw new HttpError(404, { error: 'rule_not_found' });

      // Validate the effective rule after the update
      const cur = fresh.rows[0];
      const effective = {
        protocol: (presentKeys.includes('protocol') ? b.protocol : cur.protocol) as string,
        ports: (presentKeys.includes('ports') ? b.ports : cur.ports) as string | null,
        sourceType: (presentKeys.includes('sourceType') ? b.sourceType : cur.source_type) as string,
        sourceValue: (presentKeys.includes('sourceValue') ? b.sourceValue : cur.source_value) as string,
        sourceSameProject: (presentKeys.includes('sourceSameProject') ? b.sourceSameProject : cur.source_same_project) as boolean,
        direction: (presentKeys.includes('direction') ? b.direction : cur.direction ?? 'IN') as string,
        destinationType: (presentKeys.includes('destinationType') ? b.destinationType : cur.destination_type) as string | null,
        destinationValue: (presentKeys.includes('destinationValue') ? b.destinationValue : cur.destination_value) as string | null
      };
      const problems = validateRuleSemantics(effective);
      if (
        !problems.length &&
        effective.direction === 'FORWARD' &&
        (presentKeys.includes('destinationType') || presentKeys.includes('destinationValue')) &&
        !(await destinationEntityExists(effective.destinationType!, effective.destinationValue!))
      ) {
        problems.push(`Destination ${effective.destinationType} ${effective.destinationValue} does not exist`);
      }
      if (
        !problems.length &&
        (presentKeys.includes('sourceType') || presentKeys.includes('sourceValue')) &&
        !(await ruleReferenceExists(effective.sourceType, effective.sourceValue, client))
      ) {
        problems.push(`Source ${effective.sourceType} ${effective.sourceValue} does not exist`);
      }
      if (problems.length) throw new HttpError(400, { error: 'invalid_rule', message: problems.join('; '), details: problems });

      if (presentKeys.length === 0) return cur;
      if (presentKeys.includes('orderIndex') && Number(b.orderIndex) !== Number(cur.order_index)) {
        await assertOrderIndexFree(client, versionId, Number(b.orderIndex), ruleId);
      }

      const sets: string[] = [];
      const params: unknown[] = [ruleId];
      for (const k of presentKeys) {
        let value = b[k];
        if (k === 'ports' && value === '') value = null;
        if (k === 'sourceValue') value = normalizeReferenceValue(effective.sourceType, value as string);
        if (k === 'destinationValue') value = normalizeReferenceValue(effective.destinationType, value as string | null);
        params.push(value);
        sets.push(`${UPDATE_COLUMNS[k].column} = $${params.length}`);
      }
      const { rows } = await client.query(
        `UPDATE policy_rules SET ${sets.join(', ')} WHERE id=$1 RETURNING *`,
        params
      );
      if (!rows[0]) throw new HttpError(404, { error: 'not_found' });

      await recordPolicyVersionEditor(client, versionId, req.auth!.userId);
      const before = ruleSnapshot(cur);
      const after = ruleSnapshot(rows[0]);
      const changed = Object.keys(after).filter((k) => JSON.stringify(before[k]) !== JSON.stringify(after[k]));
      await auditRequest(req, {
        action: 'POLICY_RULE_UPDATE', entityType: 'policy_rule', entityId: ruleId,
        metadata: {
          ruleId, versionId, fields: presentKeys,
          old: Object.fromEntries(changed.map((k) => [k, before[k]])),
          new: Object.fromEntries(changed.map((k) => [k, after[k]]))
        }
      }, client);
      return rows[0];
    });
    res.json({ rule });
  } catch (e) {
    if (e instanceof HttpError) return res.status(e.status).json(e.body);
    if (isOrderConstraintViolation(e)) return res.status(409).json(duplicateOrderBody(b.orderIndex));
    throw e;
  }
});

policyRulesRouter.delete('/policy-rules/:ruleId', requireRole('operator', 'admin'), async (req, res) => {
  const ruleId = req.params.ruleId;
  try {
    await withTransaction(async (client) => {
      const existing = await client.query(`SELECT policy_version_id FROM policy_rules WHERE id=$1`, [ruleId]);
      if (!existing.rows[0]) throw new HttpError(404, { error: 'rule_not_found' });
      const versionId = existing.rows[0].policy_version_id;

      const lock = await lockEditableVersion(client, versionId);
      if (!lock.ok) throw new HttpError(lock.status, lock.body);

      const { rows: deleted } = await client.query(`DELETE FROM policy_rules WHERE id=$1 AND policy_version_id=$2 RETURNING *`, [ruleId, versionId]);
      if (!deleted[0]) throw new HttpError(404, { error: 'not_found' });

      await recordPolicyVersionEditor(client, versionId, req.auth!.userId);
      await auditRequest(req, {
        action: 'POLICY_RULE_DELETE', entityType: 'policy_rule', entityId: ruleId,
        metadata: { ruleId, versionId, old: ruleSnapshot(deleted[0]) }
      }, client);
    });
    res.json({ ok: true });
  } catch (e) {
    if (e instanceof HttpError) return res.status(e.status).json(e.body);
    throw e;
  }
});
