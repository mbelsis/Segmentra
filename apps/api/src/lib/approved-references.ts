/**
 * References from rules of versions that are approved or on their way to it (APPROVED, DEPLOYED, PENDING_APPROVAL).
 * Their rules store tags, VLANs and IoT assets by id, and what those objects RESOLVE to (a VLAN's subnet, an IoT asset's
 * address, the assets carrying a tag) is read at compile time. Changing that resolution widens what an approver
 * reviewed, so the inventory routes make such changes admin-only.
 */
export const APPROVED_VERSION_STATUSES = ['APPROVED', 'DEPLOYED', 'PENDING_APPROVAL'] as const;

type Queryable = { query: (text: string, params?: any[]) => Promise<{ rows: any[] }> };

export type ApprovedReferences = { rules: number; policySets: string[] };

/**
 * Rules of APPROVED / DEPLOYED / PENDING_APPROVAL versions that use one of `ids` (as `type`) as their source or
 * destination. `forwardOnly` limits the count to FORWARD rules.
 */
export async function approvedRuleReferences(
  db: Queryable,
  type: 'TAG' | 'VLAN' | 'HOST' | 'IOT_ASSET',
  ids: Array<string | null | undefined>,
  opts: { forwardOnly?: boolean } = {}
): Promise<ApprovedReferences> {
  // Lower case on both sides: the columns are text, and PostgreSQL accepts a uuid in any case everywhere else, so an
  // id sent in upper case (or a rule stored that way) must not make the references invisible.
  const list = [...new Set(ids.filter((x): x is string => !!x).map((x) => String(x).trim().toLowerCase()))];
  if (list.length === 0) return { rules: 0, policySets: [] };
  const { rows } = await db.query(
    `SELECT COUNT(*)::int AS rules,
            COALESCE(array_agg(DISTINCT ps.name ORDER BY ps.name), '{}') AS policy_sets
       FROM policy_rules pr
       JOIN policy_versions pv ON pv.id = pr.policy_version_id
       JOIN policy_sets ps ON ps.id = pv.policy_set_id
      WHERE pv.status = ANY($3::text[])
        AND ((pr.source_type = $1 AND lower(btrim(pr.source_value)) = ANY($2::text[]))
             OR (pr.destination_type = $1 AND lower(btrim(pr.destination_value)) = ANY($2::text[])))
        ${opts.forwardOnly ? `AND pr.direction = 'FORWARD'` : ''}`,
    [type, list, [...APPROVED_VERSION_STATUSES]]
  );
  return { rules: Number(rows[0]?.rules ?? 0), policySets: (rows[0]?.policy_sets ?? []).map(String) };
}

/** Sum of several reference counts (policy set names de-duplicated). */
export function mergeReferences(...refs: ApprovedReferences[]): ApprovedReferences {
  return { rules: refs.reduce((n, r) => n + r.rules, 0), policySets: [...new Set(refs.flatMap((r) => r.policySets))].sort() };
}

export function policySetList(names: string[]): string {
  const shown = names.slice(0, 5).map((n) => `"${n}"`).join(', ');
  return names.length > 5 ? `${shown} and ${names.length - 5} more` : shown;
}
