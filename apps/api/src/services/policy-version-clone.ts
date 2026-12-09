import type { PoolClient } from 'pg';

import { RULE_ORDER_SQL, inheritVersionEditors, lockPolicySetNextVersionNumber } from '../lib/policy-editors.js';
import { normalizeReferenceValue } from '../lib/rule-validation.js';

/**
 * Helpers for creating a new policy version that builds on an existing one instead of
 * replacing the whole rule set with a partial snapshot.
 */

export type BaseVersion = {
  id: string;
  version_number: number;
  status: string;
  interface_scope_type: string;
  interface_scope_roles: string[] | null;
  interface_scope_names: string[] | null;
  /** Set for versions read from the database; decides whether the base's authors are inherited (isReviewedVersion). */
  approved_by?: string | null;
};

/**
 * Pick the version to build on: the latest DEPLOYED/APPROVED version (what is or will be
 * enforced), otherwise the latest version of any status. Returns null for an empty set.
 * Must be called inside a transaction; locks the policy set row so concurrent writers
 * cannot allocate the same version number.
 */
export async function lockPolicySetAndGetBase(
  client: PoolClient,
  policySetId: string
): Promise<{ base: BaseVersion | null; nextVersionNumber: number } | null> {
  // Locks the policy set row; numbers of deleted versions are never handed out again (migration 046).
  const nextVersionNumber = await lockPolicySetNextVersionNumber(client, policySetId);
  if (nextVersionNumber === null) return null;

  const { rows: baseRows } = await client.query(
    `SELECT id, version_number, status, approved_by, interface_scope_type, interface_scope_roles, interface_scope_names
       FROM policy_versions
      WHERE policy_set_id = $1
      ORDER BY (status IN ('DEPLOYED', 'APPROVED')) DESC, version_number DESC
      LIMIT 1`,
    [policySetId]
  );

  let base = (baseRows[0] as BaseVersion) ?? null;
  if (base) {
    // Lock the base against rule edits and status changes until the caller's transaction ends (rule writers take
    // FOR UPDATE on the version row), so the rules the caller copies and the authors it inherits belong together.
    const { rows: lockedRows } = await client.query(
      `SELECT id, version_number, status, approved_by, interface_scope_type, interface_scope_roles, interface_scope_names
         FROM policy_versions WHERE id = $1 FOR SHARE`,
      [base.id]
    );
    base = (lockedRows[0] as BaseVersion) ?? null;
  }

  return { base, nextVersionNumber };
}

/** Load every rule (all columns) of a version in rule order (order_index, then id). */
export async function loadVersionRules(client: PoolClient, versionId: string): Promise<any[]> {
  const { rows } = await client.query(
    `SELECT * FROM policy_rules WHERE policy_version_id = $1 ORDER BY ${RULE_ORDER_SQL}`,
    [versionId]
  );
  return rows;
}

/** Insert a rule row (any subset of policy_rules columns, minus id/version) into a version. */
export async function insertRule(
  client: PoolClient,
  versionId: string,
  orderIndex: number,
  rule: {
    direction?: string | null;
    action: string;
    protocol: string;
    ports?: string | null;
    source_type: string;
    source_value: string;
    log_mode?: string | null;
    comment?: string | null;
    use_policy_interface_scope?: boolean | null;
    interface_scope_type?: string | null;
    interface_scope_roles?: string[] | null;
    interface_scope_names?: string[] | null;
    destination_type?: string | null;
    destination_value?: string | null;
    source_same_project?: boolean | null;
  }
): Promise<void> {
  await client.query(
    `INSERT INTO policy_rules
       (policy_version_id, order_index, direction, action, protocol, ports, source_type, source_value,
        log_mode, comment, use_policy_interface_scope, interface_scope_type, interface_scope_roles, interface_scope_names,
        destination_type, destination_value, source_same_project)
     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17)`,
    [
      versionId,
      orderIndex,
      rule.direction ?? 'IN',
      rule.action,
      rule.protocol,
      rule.ports ?? null,
      rule.source_type,
      normalizeReferenceValue(rule.source_type, rule.source_value),
      rule.log_mode ?? 'NONE',
      rule.comment ?? null,
      rule.use_policy_interface_scope ?? true,
      rule.interface_scope_type ?? null,
      rule.interface_scope_roles ?? null,
      rule.interface_scope_names ?? null,
      rule.direction === 'FORWARD' ? rule.destination_type ?? null : null,
      rule.direction === 'FORWARD' ? normalizeReferenceValue(rule.destination_type, rule.destination_value ?? null) : null,
      rule.source_type === 'TAG' && rule.source_same_project === true,
    ]
  );
}

/**
 * Create a DRAFT version that inherits the interface scope of `base` (or ALL_INTERFACES). With `carriesBaseRules`
 * (the caller copies the base's rules into it) the authors of a never-approved base become editors of the new
 * version (inheritVersionEditors). lockPolicySetAndGetBase already holds the base row against rule edits.
 */
export async function createDraftVersion(
  client: PoolClient,
  params: {
    policySetId: string;
    versionNumber: number;
    base: BaseVersion | null;
    changeSummary: string;
    createdBy: string | null;
    carriesBaseRules?: boolean;
  }
): Promise<string> {
  const { rows } = await client.query(
    `INSERT INTO policy_versions
       (policy_set_id, version_number, status, change_summary, created_by,
        interface_scope_type, interface_scope_roles, interface_scope_names)
     VALUES ($1, $2, 'DRAFT', $3, $4, $5, $6, $7) RETURNING id`,
    [
      params.policySetId,
      params.versionNumber,
      params.changeSummary,
      params.createdBy,
      params.base?.interface_scope_type ?? 'ALL_INTERFACES',
      params.base?.interface_scope_roles ?? null,
      params.base?.interface_scope_names ?? null,
    ]
  );
  if (params.carriesBaseRules && params.base?.id) await inheritVersionEditors(client, params.base.id, rows[0].id);
  return rows[0].id;
}
