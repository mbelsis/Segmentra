import { pool } from '../db/pool.js';
import {
  RULE_ORDER_SQL,
  assertPolicySetNameAvailable,
  availablePolicySetName,
  recordPolicyVersionEditor,
  uniqueOrderIndexes
} from '../lib/policy-editors.js';
import { normalizePorts, normalizeReferenceValue } from '../lib/rule-validation.js';
import { replaceHostList, resolveScope, type ScopeType } from '../lib/policy-scope.js';

/** A request that cannot be instantiated (unknown template, bad scope type). */
export class TemplateInstantiateError extends Error {
  constructor(readonly status: number, readonly code: string, message: string, readonly details?: unknown) {
    super(message);
    this.name = 'TemplateInstantiateError';
  }
}

/** Audit actions that change a template's content (TEMPLATE_INSTANTIATE / TEMPLATE_DELETE do not). */
export const TEMPLATE_EDIT_ACTIONS = ['TEMPLATE_CREATE', 'TEMPLATE_UPDATE', 'TEMPLATE_RULE_CREATE', 'TEMPLATE_RULE_UPDATE', 'TEMPLATE_RULE_DELETE'];

/** What makes two rules the same rule, whatever their position or comment. */
export function ruleContentKey(r: any): string {
  const list = (v: unknown) => (Array.isArray(v) ? [...v].map(String).sort().join(',') : '');
  const forward = r.direction === 'FORWARD';
  return [
    r.direction, r.action, r.protocol, normalizePorts(r.ports) ?? '',
    r.source_type, normalizeReferenceValue(r.source_type, r.source_value),
    forward ? r.destination_type ?? '' : '', forward ? normalizeReferenceValue(r.destination_type, r.destination_value) ?? '' : '',
    r.source_type === 'TAG' && r.source_same_project === true ? 'same_project' : '',
    r.use_policy_interface_scope === false ? `${r.interface_scope_type ?? ''}|${list(r.interface_scope_roles)}|${list(r.interface_scope_names)}` : 'policy_scope',
    r.log_mode ?? ''
  ].join('\u0001');
}

/**
 * A template rule as it must be copied into a version with its own interface scope. "Use the policy's scope" means the
 * TEMPLATE's scope there: when that names interfaces and the version's scope is another one, it is written onto the
 * rule, or a rule meant for one interface would apply to whatever the version covers. A template for all interfaces
 * (every template made in the UI) leaves the rule following the version.
 */
export function withTemplateInterfaceScope(rule: any, template: any, version: any): any {
  if (rule.use_policy_interface_scope === false) return rule;
  const type = template?.interface_scope_type ?? 'ALL_INTERFACES';
  if (type === 'ALL_INTERFACES') return rule;
  const key = (v: any) => JSON.stringify([
    v?.interface_scope_type ?? 'ALL_INTERFACES',
    v?.interface_scope_type === 'INTERFACE_ROLE' ? [...(v.interface_scope_roles ?? [])].map(String).sort() : [],
    v?.interface_scope_type === 'INTERFACE_NAME' ? [...(v.interface_scope_names ?? [])].map(String).sort() : []
  ]);
  if (key(template) === key(version)) return rule;
  return {
    ...rule, use_policy_interface_scope: false, interface_scope_type: type,
    interface_scope_roles: type === 'INTERFACE_ROLE' ? template.interface_scope_roles ?? [] : null,
    interface_scope_names: type === 'INTERFACE_NAME' ? template.interface_scope_names ?? [] : null
  };
}

/**
 * The rules of one or more templates as they would be appended to a version: after its last rule, in template
 * order, leaving out a rule the version (or an earlier template of the same request) already has.
 */
export function templateRulesToAppend(existingRules: any[], templateRules: any[]): { rules: Array<{ rule: any; orderIndex: number }>; skippedDuplicates: number } {
  const seen = new Set(existingRules.map(ruleContentKey));
  let next = existingRules.reduce((max, r) => Math.max(max, Number(r.order_index)), -1) + 1;
  const rules: Array<{ rule: any; orderIndex: number }> = [];
  let skippedDuplicates = 0;
  for (const rule of templateRules) {
    const key = ruleContentKey(rule);
    if (seen.has(key)) { skippedDuplicates++; continue; }
    seen.add(key);
    rules.push({ rule, orderIndex: next++ });
  }
  return { rules, skippedDuplicates };
}

/**
 * Everyone who wrote this template: its creator, its latest editor, and every actor of a template edit in the audit
 * log (entity policy_template, the template id). There is no editor table for templates; the audit log is complete
 * because every template route writes an event and audit events are never pruned.
 */
export async function templateEditors(
  db: { query: (sql: string, params?: any[]) => Promise<{ rows: any[] }> },
  templateId: string,
  template: { created_by?: string | null; updated_by?: string | null }
): Promise<string[]> {
  const { rows } = await db.query(
    `SELECT DISTINCT actor_user_id::text AS id FROM audit_events
      WHERE entity_type = 'policy_template' AND entity_id = $1::uuid AND action = ANY($2::text[]) AND actor_user_id IS NOT NULL`,
    [templateId, TEMPLATE_EDIT_ACTIONS]
  );
  const ids = [template.created_by, template.updated_by, ...rows.map((r: any) => r.id)]
    .filter((x): x is string => !!x)
    .map(String);
  return [...new Set(ids)];
}

export async function instantiateTemplate(
  templateId: string,
  /** The user who instantiates; null = system (auto-apply triggered without a user). */
  userId: string | null,
  options?: {
    name?: string; scopeType?: string; scopeTagId?: string; scopeVlanId?: string; hostIds?: string[];
    /**
     * Auto-apply: create nothing (returns policySet null) when a policy set from this template for scopeTagId already
     * exists. Checked under a transaction-scoped advisory lock keyed on (template, tag), so concurrent auto-apply runs
     * for the same tag cannot both create one.
     */
    onlyIfAbsentForTag?: boolean;
    /** Audit metadata for system-triggered runs (e.g. { trigger: 'template_auto_apply', tagId }). */
    auditContext?: Record<string, unknown>;
    /** Called with the template rules that will be copied (read under the template lock); throw to refuse. */
    validateRules?: (rules: any[]) => void;
  }
): Promise<{ policySet: any; version: any; rulesCreated: number }> {
  const client = await pool.connect();
  try {
    await client.query('BEGIN');

    // The template row is locked (FOR SHARE) for the whole transaction, and every template write (PUT template,
    // rule create / update / delete) updates that row in the same transaction as its rule change and audit event.
    // So the rules copied below and the editors derived from updated_by and the audit log belong together: an edit
    // is either entirely in the new version, with its author recorded, or not in it at all.
    const { rows: templates } = await client.query(`SELECT * FROM policy_templates WHERE id = $1 FOR SHARE`, [templateId]);
    if (!templates[0]) throw new TemplateInstantiateError(404, 'not_found', 'Template not found');
    const template = templates[0];

    const { rows: templateRules } = await client.query(
      `SELECT * FROM policy_template_rules WHERE policy_template_id = $1 ORDER BY ${RULE_ORDER_SQL}`,
      [templateId]
    );
    options?.validateRules?.(templateRules);

    const scopeType = (options?.scopeType ?? (template.target_tag_id ? 'TAG' : 'HOST_LIST')) as ScopeType;
    if (!['TAG', 'VLAN', 'HOST_LIST'].includes(scopeType)) {
      throw new TemplateInstantiateError(400, 'invalid_scope_type', `Unknown scope type ${scopeType}`);
    }

    // The same scope validation as POST /policy-sets: the columns of the other scope types are always null, every
    // referenced tag / VLAN / host must exist, and HOST_LIST needs at least one host.
    const scope = await resolveScope(client, {
      scopeType,
      scopeTagId: scopeType === 'TAG' ? options?.scopeTagId ?? template.target_tag_id ?? null : null,
      scopeVlanId: scopeType === 'VLAN' ? options?.scopeVlanId ?? null : null,
      hostIds: scopeType === 'HOST_LIST' ? options?.hostIds ?? [] : null
    });

    if (options?.onlyIfAbsentForTag && scope.scopeTagId) {
      await client.query(`SELECT pg_advisory_xact_lock(hashtext($1))`, [`segmentra-template-apply:${templateId}:${scope.scopeTagId}`]);
      const existing = await client.query(
        `SELECT id FROM policy_sets WHERE source_template_id = $1 AND scope_tag_id = $2 LIMIT 1`,
        [templateId, scope.scopeTagId]
      );
      if (existing.rows[0]) {
        await client.query('ROLLBACK');
        return { policySet: null, version: null, rulesCreated: 0 };
      }
    }

    // Names are unique (case-insensitive): an explicit name must be free, a generated one gets a suffix.
    let name: string;
    if (options?.name) {
      name = options.name.trim();
      await assertPolicySetNameAvailable(client, name);
    } else {
      name = await availablePolicySetName(client, `${template.name} (from template)`);
    }

    const psRes = await client.query(
      `INSERT INTO policy_sets (name, description, scope_type, scope_tag_id, scope_vlan_id, source_template_id, created_by)
       VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING *`,
      [
        name,
        template.description ?? `Auto-created from template: ${template.name}`,
        scopeType,
        scope.scopeTagId,
        scope.scopeVlanId,
        templateId,
        userId
      ]
    );
    const policySet = psRes.rows[0];

    if (scope.hostIds) await replaceHostList(client, policySet.id, scope.hostIds);

    // Create version
    const vRes = await client.query(
      `INSERT INTO policy_versions
        (policy_set_id, version_number, status, change_summary, created_by, source_template_id,
         interface_scope_type, interface_scope_roles, interface_scope_names)
       VALUES ($1, 1, 'DRAFT', $2, $3, $4, $5, $6, $7) RETURNING *`,
      [
        policySet.id,
        `Created from template: ${template.name}`,
        userId,
        templateId,
        template.interface_scope_type,
        template.interface_scope_roles,
        template.interface_scope_names
      ]
    );
    const version = vRes.rows[0];
    // Separation of duties: whoever instantiated it, and EVERY user who ever wrote the template or its rules, may not
    // approve it (created_by / updated_by only keep the first and the latest author).
    await recordPolicyVersionEditor(client, version.id, userId);
    for (const editor of await templateEditors(client, templateId, template)) {
      await recordPolicyVersionEditor(client, version.id, editor);
    }

    // Clone template rules into policy rules (template rules may share an order index; versions may not)
    const orderIndexes = uniqueOrderIndexes(templateRules.map((r: any) => Number(r.order_index)));
    let rulesCreated = 0;
    for (const [i, rule] of templateRules.entries()) {
      await client.query(
        `INSERT INTO policy_rules
          (policy_version_id, order_index, direction, action, protocol, ports, source_type, source_value,
           log_mode, comment, use_policy_interface_scope, interface_scope_type, interface_scope_roles, interface_scope_names,
           destination_type, destination_value, source_same_project)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17)`,
        [
          version.id,
          orderIndexes[i],
          rule.direction,
          rule.action,
          rule.protocol,
          normalizePorts(rule.ports),
          rule.source_type,
          normalizeReferenceValue(rule.source_type, rule.source_value),
          rule.log_mode,
          rule.comment,
          rule.use_policy_interface_scope,
          rule.interface_scope_type,
          rule.interface_scope_roles,
          rule.interface_scope_names,
          rule.direction === 'FORWARD' ? rule.destination_type : null,
          rule.direction === 'FORWARD' ? normalizeReferenceValue(rule.destination_type, rule.destination_value) : null,
          rule.source_type === 'TAG' && rule.source_same_project === true
        ]
      );
      rulesCreated++;
    }

    // Audit event (actor null = system; the metadata says so and why)
    await client.query(
      `INSERT INTO audit_events (actor_user_id, action, entity_type, entity_id, metadata)
       VALUES ($1, 'TEMPLATE_INSTANTIATE', 'policy_template', $2, $3)`,
      [
        userId,
        templateId,
        JSON.stringify({
          policySetId: policySet.id, versionId: version.id, rulesCreated, name,
          ...(userId ? {} : { actor: 'system' }),
          ...(options?.auditContext ?? {})
        })
      ]
    );

    await client.query('COMMIT');
    return { policySet, version, rulesCreated };
  } catch (e) {
    await client.query('ROLLBACK').catch(() => {});
    throw e;
  } finally {
    client.release();
  }
}

/**
 * Fire-and-forget: create DRAFT policy sets from auto-apply templates for tags that hosts just
 * gained (manual tagging, CSV import, tag rules, discovery). Never fails the caller.
 */
export function triggerTemplateAutoApply(
  tagIds: Iterable<string | null | undefined>,
  /** The user whose change gave the hosts the tags (null/omitted = system: tag rules, discovery). */
  actorUserId: string | null = null
): void {
  const ids = [...new Set([...tagIds].filter((t): t is string => !!t))];
  if (ids.length === 0) return;
  setImmediate(async () => {
    for (const id of ids) {
      try {
        const { templatesApplied } = await autoApplyTemplates(id, actorUserId);
        // eslint-disable-next-line no-console
        if (templatesApplied > 0) console.log(`[Templates] Auto-applied ${templatesApplied} template(s) for tag ${id}`);
      } catch (e: any) {
        // eslint-disable-next-line no-console
        console.error(`[Templates] Auto-apply failed for tag ${id}:`, e?.message ?? e);
      }
    }
  });
}

export async function autoApplyTemplates(tagId: string, actorUserId: string | null = null): Promise<{ templatesApplied: number }> {
  const { rows: templates } = await pool.query(
    `SELECT * FROM policy_templates WHERE auto_apply = true AND target_tag_id = $1`,
    [tagId]
  );

  let templatesApplied = 0;
  for (const template of templates) {
    // Check if there's already a policy set from this template for this tag
    const { rows: existing } = await pool.query(
      `SELECT id FROM policy_sets WHERE source_template_id = $1 AND scope_tag_id = $2`,
      [template.id, tagId]
    );
    if (existing.length > 0) continue;

    // Attributed to the user whose change triggered it, or to the system (created_by NULL), never to whichever
    // account happens to be called "admin". Re-checked under a (template, tag) advisory lock inside the creating
    // transaction: two auto-apply runs for the same tag (e.g. CSV import + tag rule) both pass the unlocked check
    // above, only one may create the policy set.
    const created = await instantiateTemplate(template.id, actorUserId, {
      scopeType: 'TAG',
      scopeTagId: tagId,
      onlyIfAbsentForTag: true,
      auditContext: { trigger: 'template_auto_apply', tagId, autoApply: true }
    });
    if (created.policySet) templatesApplied++;
  }

  return { templatesApplied };
}

export async function previewInstantiation(templateId: string): Promise<{
  template: any;
  rules: any[];
  targetHosts: any[];
}> {
  const { rows: templates } = await pool.query(`SELECT * FROM policy_templates WHERE id = $1`, [templateId]);
  if (!templates[0]) throw new TemplateInstantiateError(404, 'not_found', 'Template not found');
  const template = templates[0];

  const { rows: rules } = await pool.query(
    `SELECT * FROM policy_template_rules WHERE policy_template_id = $1 ORDER BY ${RULE_ORDER_SQL}`,
    [templateId]
  );

  let targetHosts: any[] = [];
  if (template.target_tag_id) {
    const { rows } = await pool.query(
      `SELECT h.id, h.hostname, h.mgmt_ip FROM hosts h
       JOIN host_tags ht ON ht.host_id = h.id
       WHERE ht.tag_id = $1 AND h.enabled = true`,
      [template.target_tag_id]
    );
    targetHosts = rows;
  }

  return { template, rules, targetHosts };
}
