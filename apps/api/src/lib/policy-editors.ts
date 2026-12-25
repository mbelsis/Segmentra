import { createHash } from 'node:crypto';

export const MAX_CHANGE_SUMMARY = 2000;

type Queryable = { query: (text: string, params?: any[]) => Promise<any> };

/**
 * Record that a user changed the content of a policy version (created/cloned it or edited rules).
 * Used for separation of duties: editors may not approve the version. Requires migration 025.
 */
export async function recordPolicyVersionEditor(db: Queryable, policyVersionId: string, userId: string | null | undefined) {
  if (!userId) return;
  await db.query(
    `INSERT INTO policy_version_editors (policy_version_id, user_id) VALUES ($1, $2) ON CONFLICT DO NOTHING`,
    [policyVersionId, userId]
  );
}

/** Versions whose approval is still ahead: what a change to their policy set alters is what an approver will approve. */
export const OPEN_VERSION_STATUSES = ['DRAFT', 'REJECTED', 'PENDING_APPROVAL'];

/**
 * Separation of duties for changes to the POLICY SET that a version's approval covers: its base set, the add-on
 * switch (both in versionContentHash) and its scope (which hosts the approval is good for). Whoever makes such a
 * change becomes an editor of the set's open versions and may not approve them. Returns the version ids.
 */
export async function recordPolicySetChangeEditor(db: Queryable, policySetId: string, userId: string | null | undefined): Promise<string[]> {
  if (!userId) return [];
  const { rows } = await db.query(
    `INSERT INTO policy_version_editors (policy_version_id, user_id)
     SELECT pv.id, $2::uuid FROM policy_versions pv WHERE pv.policy_set_id = $1 AND pv.status = ANY($3::text[])
     ON CONFLICT DO NOTHING
     RETURNING policy_version_id`,
    [policySetId, userId, OPEN_VERSION_STATUSES]
  );
  return rows.map((r: any) => String(r.policy_version_id));
}

/**
 * Has this version's content been approved by a second person? APPROVED and DEPLOYED, and an ARCHIVED version that
 * was approved before it was archived (archiving a PENDING_APPROVAL version leaves approved_by empty).
 */
export function isReviewedVersion(v: { status?: string | null; approved_by?: string | null } | null | undefined): boolean {
  if (!v) return false;
  return v.status === 'APPROVED' || v.status === 'DEPLOYED' || (v.status === 'ARCHIVED' && !!v.approved_by);
}

/**
 * Separation of duties for a version derived from another one (clone, recommendation, threat-intel auto-block):
 * when the source was never approved, its rules are still its authors' own work, so its creator, submitter and
 * editors become editors of the new version too and may not approve it. A reviewed source adds nobody.
 * Locks the source row (FOR SHARE) until the caller's transaction ends: rule writers take FOR UPDATE on it
 * (lockEditableVersion), so no edit can land between this and the caller copying the rules. Call it BEFORE reading
 * the source's rules. Returns the user ids recorded.
 */
export async function inheritVersionEditors(db: Queryable, sourceVersionId: string | null | undefined, newVersionId: string): Promise<string[]> {
  if (!sourceVersionId) return [];
  const src = await db.query(`SELECT id, status, created_by, submitted_by, approved_by FROM policy_versions WHERE id = $1 FOR SHARE`, [sourceVersionId]);
  const v = src.rows[0];
  if (!v || isReviewedVersion(v)) return [];
  const editors = await db.query(`SELECT user_id FROM policy_version_editors WHERE policy_version_id = $1`, [sourceVersionId]);
  const ids = [...new Set([v.created_by, v.submitted_by, ...editors.rows.map((r: any) => r.user_id)].filter((x) => !!x).map(String))];
  for (const id of ids) await recordPolicyVersionEditor(db, newVersionId, id);
  return ids;
}

export const EDITABLE_VERSION_STATUSES = ['DRAFT', 'REJECTED'];

/** The one rule order used everywhere (UI list, render, bundle, diff, export, clone): order_index, then id. */
export const RULE_ORDER_SQL = 'order_index ASC, id ASC';

/** Largest order_index PostgreSQL's int column can hold. */
export const MAX_ORDER_INDEX = 2147483647;

/**
 * Lock the version row (FOR UPDATE) and verify it is editable, inside the caller's transaction.
 * This closes the race between "is it DRAFT?" and the write (e.g. a concurrent submit/approve).
 */
export async function lockEditableVersion(
  client: Queryable,
  versionId: string
): Promise<{ ok: true; version: any } | { ok: false; status: number; body: any }> {
  const v = await client.query(`SELECT * FROM policy_versions WHERE id=$1 FOR UPDATE`, [versionId]);
  if (!v.rows[0]) return { ok: false, status: 404, body: { error: 'version_not_found' } };
  if (!EDITABLE_VERSION_STATUSES.includes(v.rows[0].status)) {
    return { ok: false, status: 400, body: { error: 'version_not_editable', message: 'Only DRAFT or REJECTED versions can be edited' } };
  }
  return { ok: true, version: v.rows[0] };
}

/**
 * Lock the policy set row and return the next version number: numbers are never reused, even after the latest
 * DRAFT/REJECTED version was deleted (policy_sets.last_version_number, kept by a trigger, migration 046).
 * Returns null if the policy set does not exist. Must run inside the caller's transaction.
 */
export async function lockPolicySetNextVersionNumber(client: Queryable, policySetId: string): Promise<number | null> {
  const ps = await client.query(
    `SELECT GREATEST(ps.last_version_number,
                     COALESCE((SELECT MAX(version_number) FROM policy_versions pv WHERE pv.policy_set_id = ps.id), 0))::int AS v
       FROM policy_sets ps WHERE ps.id = $1 FOR UPDATE`,
    [policySetId]
  );
  if (!ps.rows[0]) return null;
  return Number(ps.rows[0].v ?? 0) + 1;
}

/**
 * Order indexes for rules copied from a source that may contain ties (template rules, rows stored before
 * migration 046): keeps every index that is free and moves a tied one just after its predecessor, in
 * (order_index, input position) order. Input must already be sorted by order_index.
 */
export function uniqueOrderIndexes(indexes: number[]): number[] {
  const out: number[] = [];
  for (const raw of indexes) {
    const n = Number(raw);
    const prev = out.length ? out[out.length - 1] : null;
    out.push(prev !== null && n <= prev ? prev + 1 : n);
  }
  return out;
}

/**
 * SHA-256 over the canonical content of a version (interface scope + rules in deployment order). Stored at approval
 * (policy_versions.approved_rules_hash) so it can later be shown what exactly was approved.
 */
export async function versionContentHash(db: Queryable, versionId: string): Promise<string | null> {
  const v = await db.query(
    `SELECT interface_scope_type, interface_scope_roles, interface_scope_names FROM policy_versions WHERE id = $1`,
    [versionId]
  );
  if (!v.rows[0]) return null;
  // The base policy set the version is layered on (services/policy-layers.ts) is part of what is approved. It is
  // added to the hash only when there is one, so the hashes of versions without a base are unchanged.
  const baseRes = await db.query(
    `SELECT ps.base_policy_set_id, ps.is_addon FROM policy_versions pv JOIN policy_sets ps ON ps.id = pv.policy_set_id WHERE pv.id = $1`,
    [versionId]
  );
  const baseSetId: string | null = baseRes.rows[0]?.base_policy_set_id ? String(baseRes.rows[0].base_policy_set_id) : null;
  const rules = await db.query(
    `SELECT order_index, direction, action, protocol, ports, source_type, source_value, destination_type, destination_value,
            log_mode, comment, use_policy_interface_scope, interface_scope_type, interface_scope_roles, interface_scope_names,
            source_same_project
       FROM policy_rules WHERE policy_version_id = $1 ORDER BY ${RULE_ORDER_SQL}`,
    [versionId]
  );
  const canonical = JSON.stringify({
    interfaceScope: [v.rows[0].interface_scope_type, v.rows[0].interface_scope_roles ?? null, v.rows[0].interface_scope_names ?? null],
    rules: rules.rows.map((r: any) => [
      Number(r.order_index), r.direction ?? 'IN', r.action, r.protocol, r.ports ?? null, r.source_type, r.source_value,
      r.destination_type ?? null, r.destination_value ?? null, r.log_mode ?? 'NONE', r.comment ?? null,
      r.use_policy_interface_scope !== false, r.interface_scope_type ?? null, r.interface_scope_roles ?? null, r.interface_scope_names ?? null,
      // "Same project only" (migration 063) is part of what is approved. Added only when set, so the hashes
      // of versions without such a rule are unchanged.
      ...(r.source_same_project === true ? ['same_group'] : []),
    ]),
    ...(baseSetId ? { basePolicySetId: baseSetId } : {}),
    // Add-on policy (services/policy-addons.ts): approving rules to be ADDED to other policies is not approving them
    // as a policy of their own. Added only when set, so every other hash is unchanged.
    ...(baseRes.rows[0]?.is_addon === true ? { addon: true } : {}),
  });
  return createHash('sha256').update(canonical).digest('hex');
}

/**
 * What an approver was shown, as one value: the version's content hash plus the policy set's scope (type, tag or
 * VLAN, host list). The approval queue and the version GET return it and approve accepts it back
 * (`expectedReviewToken`), so an approve clicked on a page opened before the scope, base or add-on switch changed
 * answers 409 instead of approving the new state. Never stored; approved_rules_hash stays versionContentHash.
 */
export async function versionReviewToken(db: Queryable, versionId: string): Promise<string | null> {
  const contentHash = await versionContentHash(db, versionId);
  if (!contentHash) return null;
  const s = await db.query(
    `SELECT ps.scope_type, ps.scope_tag_id, ps.scope_vlan_id,
            ARRAY(SELECT psh.host_id::text FROM policy_set_hosts psh WHERE psh.policy_set_id = ps.id ORDER BY 1) AS host_ids
       FROM policy_versions pv JOIN policy_sets ps ON ps.id = pv.policy_set_id WHERE pv.id = $1`,
    [versionId]
  );
  const row = s.rows[0];
  if (!row) return null;
  const canonical = JSON.stringify({
    contentHash,
    scope: [
      row.scope_type ?? null,
      row.scope_tag_id ? String(row.scope_tag_id).toLowerCase() : null,
      row.scope_vlan_id ? String(row.scope_vlan_id).toLowerCase() : null,
      // The host list only counts for a HOST_LIST scope (rows of another type are removed on a scope change anyway).
      row.scope_type === 'HOST_LIST' ? [...(row.host_ids ?? [])].map((x: unknown) => String(x).toLowerCase()).sort() : [],
    ],
  });
  return createHash('sha256').update(canonical).digest('hex');
}

/** A policy set name that is already used (case-insensitively). */
export class PolicySetNameTakenError extends Error {
  readonly code = 'policy_set_name_taken';
  readonly status = 409;
  constructor(readonly policySetName: string) {
    super(`A policy set named "${policySetName}" already exists (names are compared case-insensitively). Choose another name.`);
    this.name = 'PolicySetNameTakenError';
  }
}

/**
 * Serialise writers of one policy set name (transaction-scoped advisory lock on the lower-cased name) and refuse a
 * name another policy set already uses, compared case-insensitively. Must run inside the caller's transaction,
 * before the INSERT/UPDATE that stores the name.
 */
export async function assertPolicySetNameAvailable(client: Queryable, name: string, excludeId: string | null = null): Promise<void> {
  await client.query(`SELECT pg_advisory_xact_lock(hashtext($1))`, [`segmentra-policy-set-name:${name.trim().toLowerCase()}`]);
  const { rows } = await client.query(
    `SELECT id FROM policy_sets WHERE lower(name) = lower($1) AND ($2::uuid IS NULL OR id <> $2::uuid) LIMIT 1`,
    [name.trim(), excludeId]
  );
  if (rows[0]) throw new PolicySetNameTakenError(name.trim());
}

/** For generated names (auto-apply, recommendations): `base`, else `base (2)`, `base (3)`, ... whichever is free. */
export async function availablePolicySetName(client: Queryable, base: string): Promise<string> {
  for (let i = 1; i < 1000; i++) {
    const candidate = i === 1 ? base : `${base} (${i})`;
    try {
      await assertPolicySetNameAvailable(client, candidate);
      return candidate;
    } catch (e) {
      if (!(e instanceof PolicySetNameTakenError)) throw e;
    }
  }
  return `${base} (${Date.now()})`;
}

/** True when any string in a JSON-like value contains a NUL character (PostgreSQL text cannot store it). */
export function containsNul(value: unknown, depth = 0): boolean {
  if (depth > 50) return false;
  if (typeof value === 'string') return value.includes('\u0000');
  if (Array.isArray(value)) return value.some((v) => containsNul(v, depth + 1));
  if (value && typeof value === 'object') {
    return Object.entries(value as Record<string, unknown>).some(([k, v]) => k.includes('\u0000') || containsNul(v, depth + 1));
  }
  return false;
}

/** Express middleware: 400 for a request body containing a NUL character (instead of a PostgreSQL 500). */
export function rejectNulBodies(req: { body?: unknown }, res: { status: (n: number) => { json: (b: unknown) => unknown } }, next: () => void) {
  if (containsNul(req.body)) {
    res.status(400).json({ error: 'invalid_body', message: 'Text fields must not contain NUL characters.' });
    return;
  }
  next();
}
