/**
 * Policy layering. A policy set can build on one base policy set (policy_sets.base_policy_set_id, one level only: a
 * base set has no base of its own). A host still gets ONE Segmentra ruleset per deployment: the rules of the base
 * set's newest approved version first, then the deployed version's own rules. Both versions are approved on their own,
 * so layering adds no approval step.
 *
 * - The base set a version was approved with is part of its approval hash (lib/policy-editors.ts versionContentHash),
 *   so changing a set's base afterwards gives 409 version_changed_since_approval until a version is approved again.
 * - The base VERSION is chosen when the deployment is created (deployments.base_policy_version_id) and stays the same
 *   for its retries and resumes. A newer approved base version makes the hosts "out of date" (policy-staleness.ts),
 *   which is how a baseline change reaches the sets built on it: one normal redeployment each.
 * - Base rules keep their own interface scope and are ordered before the set's rules (negative order indexes), so a
 *   base DENY cannot be overridden by the set.
 */
import { pool } from '../db/pool.js';

type Queryable = { query: (text: string, values?: any[]) => Promise<{ rows: any[] }> };

export const DEPLOYABLE_BASE_STATUSES = ['APPROVED', 'DEPLOYED'];

export class PolicyLayerError extends Error {
  constructor(readonly code: string, message: string, readonly status = 409) {
    super(message);
    this.name = 'PolicyLayerError';
  }
}

/**
 * Serialise every change to which policy set builds on which and to the add-on switch, until the caller's transaction
 * ends. The rules (a base is no add-on and builds on nothing) span two rows, so two edits at the same time would each
 * see the other's old state. Take it before locking a policy_sets or project_blueprints row; taking it again is free.
 */
export async function lockPolicyLayering(db: Queryable): Promise<void> {
  await db.query(`SELECT pg_advisory_xact_lock(hashtext('segmentra-policy-layering'))`);
}

/** Validate a base policy set for `policySetId` (null when the set is being created). Throws PolicyLayerError. */
export async function assertBaseAllowed(db: Queryable, policySetId: string | null, baseSetId: string): Promise<void> {
  if (policySetId && policySetId === baseSetId) {
    throw new PolicyLayerError('base_policy_set_invalid', 'A policy set cannot build on itself.', 400);
  }
  await lockPolicyLayering(db);
  const base = await db.query(`SELECT id, name, base_policy_set_id, is_addon FROM policy_sets WHERE id = $1`, [baseSetId]);
  if (!base.rows[0]) throw new PolicyLayerError('base_policy_set_not_found', 'The base policy set does not exist.', 400);
  if (base.rows[0].is_addon) {
    throw new PolicyLayerError('base_policy_set_invalid', `"${base.rows[0].name}" is an add-on policy; an add-on cannot be used as a base.`, 400);
  }
  if (base.rows[0].base_policy_set_id) {
    throw new PolicyLayerError('base_policy_set_invalid', `"${base.rows[0].name}" builds on another policy set itself; only one level of layering is supported.`, 400);
  }
  if (policySetId) {
    const self = await db.query(`SELECT is_addon FROM policy_sets WHERE id = $1`, [policySetId]);
    if (self.rows[0]?.is_addon) throw new PolicyLayerError('base_policy_set_invalid', 'An add-on policy cannot build on a base policy set.', 400);
    const used = await db.query(`SELECT name FROM policy_sets WHERE base_policy_set_id = $1 ORDER BY name LIMIT 5`, [policySetId]);
    if (used.rows.length) {
      throw new PolicyLayerError(
        'base_policy_set_invalid',
        `This policy set is the base of ${used.rows.map((r) => `"${r.name}"`).join(', ')}; a base set cannot build on another set (one level of layering).`,
        400
      );
    }
  }
}

/** The base set of the policy set a version belongs to, or null. */
export async function baseSetOfVersion(db: Queryable, versionId: string): Promise<{ id: string; name: string } | null> {
  const { rows } = await db.query(
    `SELECT b.id, b.name
       FROM policy_versions pv
       JOIN policy_sets ps ON ps.id = pv.policy_set_id
       JOIN policy_sets b ON b.id = ps.base_policy_set_id
      WHERE pv.id = $1`,
    [versionId]
  );
  return rows[0] ? { id: String(rows[0].id), name: String(rows[0].name) } : null;
}

/** Newest approved (APPROVED or DEPLOYED) version of a policy set, or null. */
export async function newestApprovedVersion(db: Queryable, policySetId: string): Promise<{ id: string; version_number: number } | null> {
  const { rows } = await db.query(
    `SELECT id, version_number FROM policy_versions
      WHERE policy_set_id = $1 AND status = ANY($2::text[])
      ORDER BY version_number DESC LIMIT 1`,
    [policySetId, DEPLOYABLE_BASE_STATUSES]
  );
  return rows[0] ? { id: String(rows[0].id), version_number: Number(rows[0].version_number) } : null;
}

/**
 * The base version a NEW deployment (or a preview) of `versionId` uses today: null when the set has no base.
 * Throws PolicyLayerError base_policy_not_approved when the base set has no approved version.
 */
export async function currentBaseVersionId(db: Queryable, versionId: string): Promise<string | null> {
  const base = await baseSetOfVersion(db, versionId);
  if (!base) return null;
  const v = await newestApprovedVersion(db, base.id);
  if (!v) {
    throw new PolicyLayerError(
      'base_policy_not_approved',
      `This policy set builds on "${base.name}", which has no approved version. Approve a version of "${base.name}" first.`
    );
  }
  return v.id;
}

/** Like currentBaseVersionId, but null (no base rules) instead of throwing; for read-only previews of drafts. */
export async function currentBaseVersionIdOrNull(db: Queryable, versionId: string): Promise<string | null> {
  try {
    return await currentBaseVersionId(db, versionId);
  } catch (e) {
    if (e instanceof PolicyLayerError) return null;
    throw e;
  }
}

/**
 * Why a deployment's recorded base version can no longer be used (null = fine): it was archived, or its rules changed
 * after its approval. `hashChanged` is deployments.ts versionChangedSinceApproval (passed in to avoid an import cycle).
 */
export async function baseVersionProblem(
  db: Queryable,
  baseVersionId: string | null | undefined,
  hashChanged: (versionId: string) => Promise<boolean>
): Promise<string | null> {
  if (!baseVersionId) return null;
  const { rows } = await db.query(
    `SELECT pv.status, pv.version_number, ps.name FROM policy_versions pv JOIN policy_sets ps ON ps.id = pv.policy_set_id WHERE pv.id = $1`,
    [baseVersionId]
  );
  if (!rows[0]) return 'The base policy version of this deployment no longer exists. Create a new deployment.';
  const label = `Base policy "${rows[0].name}" v${rows[0].version_number}`;
  if (!DEPLOYABLE_BASE_STATUSES.includes(rows[0].status)) {
    return `${label} is ${rows[0].status}; only APPROVED or DEPLOYED versions can be deployed. Create a new deployment to use the current base version.`;
  }
  if (await hashChanged(baseVersionId)) return `${label} no longer matches what was approved. Nothing was deployed.`;
  return null;
}

/**
 * The rule rows a host gets for `versionId` layered on `baseVersionId`: the base version's rules first, then the
 * version's own. Rows have the policy_rules columns plus `layer` ('base' | 'own') and, for base rules, the base set
 * name and version number. Base rules:
 *  - get order indexes -N..-1 (their own order kept), so they sort before the set's rules everywhere and the set's own
 *    rule numbers stay what the editor shows;
 *  - carry the BASE version's interface scope explicitly when they used "the policy's scope", because the compiler's
 *    policy scope is that of the deployed version.
 * With no base version the result is exactly the version's own rules.
 */
export async function layeredRuleRows(db: Queryable, versionId: string, baseVersionId: string | null | undefined): Promise<any[]> {
  const own = await db.query(`SELECT * FROM policy_rules WHERE policy_version_id = $1 ORDER BY order_index ASC, id ASC`, [versionId]);
  const ownRows = own.rows.map((r) => ({ ...r, layer: 'own' }));
  if (!baseVersionId) return ownRows;
  const bv = await db.query(
    `SELECT pv.interface_scope_type, pv.interface_scope_roles, pv.interface_scope_names, pv.version_number, ps.name
       FROM policy_versions pv JOIN policy_sets ps ON ps.id = pv.policy_set_id WHERE pv.id = $1`,
    [baseVersionId]
  );
  if (!bv.rows[0]) return ownRows;
  const b = bv.rows[0];
  const base = await db.query(`SELECT * FROM policy_rules WHERE policy_version_id = $1 ORDER BY order_index ASC, id ASC`, [baseVersionId]);
  const n = base.rows.length;
  const baseRows = base.rows.map((r, i) => {
    const usesPolicyScope = r.use_policy_interface_scope !== false || !r.interface_scope_type;
    return {
      ...r,
      order_index: i - n,
      base_order_index: r.order_index,
      use_policy_interface_scope: false,
      interface_scope_type: usesPolicyScope ? b.interface_scope_type : r.interface_scope_type,
      interface_scope_roles: usesPolicyScope ? b.interface_scope_roles : r.interface_scope_roles,
      interface_scope_names: usesPolicyScope ? b.interface_scope_names : r.interface_scope_names,
      layer: 'base',
      base_policy_set_name: b.name,
      base_version_number: Number(b.version_number),
    };
  });
  return [...baseRows, ...ownRows];
}

/** Layered rules of a deployment (its recorded base version). */
export async function deploymentRuleRows(db: Queryable, deploymentId: string): Promise<any[]> {
  const { rows } = await db.query(`SELECT policy_version_id, base_policy_version_id FROM deployments WHERE id = $1`, [deploymentId]);
  if (!rows[0]) return [];
  return layeredRuleRows(db, String(rows[0].policy_version_id), rows[0].base_policy_version_id ?? null);
}

