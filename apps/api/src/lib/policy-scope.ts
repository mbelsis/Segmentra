/**
 * Policy set scope validation, shared by the policy set routes and template instantiation.
 */
export type ScopeType = 'TAG' | 'VLAN' | 'HOST_LIST';
export type Queryable = { query: (text: string, values?: any[]) => Promise<{ rows: any[] }> };

export class ScopeError extends Error {
  constructor(readonly code: string, message: string) {
    super(message);
  }
}

/**
 * Validate a policy set scope: TAG needs scopeTagId, VLAN needs scopeVlanId, HOST_LIST needs at least one
 * host; every referenced tag / VLAN / host must exist. Returns the columns to store (the scope columns
 * that do not belong to the scope type are always null).
 */
export async function resolveScope(
  db: Queryable,
  scope: { scopeType: ScopeType; scopeTagId: string | null; scopeVlanId: string | null; hostIds: string[] | null }
): Promise<{ scopeTagId: string | null; scopeVlanId: string | null; hostIds: string[] | null }> {
  if (scope.scopeType === 'TAG') {
    if (!scope.scopeTagId) throw new ScopeError('scope_tag_required', 'A TAG-scoped policy set needs scopeTagId.');
    const t = await db.query(`SELECT 1 FROM tags WHERE id=$1`, [scope.scopeTagId]);
    if (!t.rows[0]) throw new ScopeError('scope_tag_not_found', 'The scope tag does not exist.');
    return { scopeTagId: scope.scopeTagId, scopeVlanId: null, hostIds: null };
  }
  if (scope.scopeType === 'VLAN') {
    if (!scope.scopeVlanId) throw new ScopeError('scope_vlan_required', 'A VLAN-scoped policy set needs scopeVlanId.');
    const v = await db.query(`SELECT 1 FROM vlans WHERE id=$1`, [scope.scopeVlanId]);
    if (!v.rows[0]) throw new ScopeError('scope_vlan_not_found', 'The scope VLAN does not exist.');
    return { scopeTagId: null, scopeVlanId: scope.scopeVlanId, hostIds: null };
  }
  if (scope.hostIds === null) return { scopeTagId: null, scopeVlanId: null, hostIds: null }; // keep the current list
  const hostIds = [...new Set(scope.hostIds)];
  if (hostIds.length === 0) throw new ScopeError('host_ids_required', 'A HOST_LIST policy set needs at least one host in hostIds.');
  const h = await db.query(`SELECT id FROM hosts WHERE id = ANY($1::uuid[])`, [hostIds]);
  const found = new Set(h.rows.map((r) => String(r.id)));
  const missing = hostIds.filter((id) => !found.has(id));
  if (missing.length) throw new ScopeError('hosts_not_found', `Unknown host id(s): ${missing.join(', ')}`);
  return { scopeTagId: null, scopeVlanId: null, hostIds };
}

/**
 * Replace a HOST_LIST: rows of hosts that stay are kept (so their policy_set_hosts.assigned_at, used by the deployment
 * scope check, is kept); never delete-and-reinsert them.
 */
export async function replaceHostList(db: Queryable, policySetId: string, hostIds: string[]): Promise<void> {
  await db.query(`DELETE FROM policy_set_hosts WHERE policy_set_id=$1 AND NOT (host_id = ANY($2::uuid[]))`, [policySetId, hostIds]);
  await db.query(
    `INSERT INTO policy_set_hosts (policy_set_id, host_id) SELECT $1, unnest($2::uuid[]) ON CONFLICT DO NOTHING`,
    [policySetId, hostIds]
  );
}

/** Current scope of a policy set (for audit old/new values). */
export async function readPolicySetScope(db: Queryable, set: { id: string; scope_type: string; scope_tag_id: string | null; scope_vlan_id: string | null }) {
  const hosts = set.scope_type === 'HOST_LIST'
    ? (await db.query(`SELECT host_id FROM policy_set_hosts WHERE policy_set_id = $1 ORDER BY host_id`, [set.id])).rows.map((r) => String(r.host_id))
    : [];
  return { type: set.scope_type, tagId: set.scope_tag_id ?? null, vlanId: set.scope_vlan_id ?? null, hostIds: hosts };
}
