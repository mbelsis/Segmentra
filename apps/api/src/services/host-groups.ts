/**
 * Project groups: "same project group only" on a rule's TAG source (migration 063).
 *
 * A host's group is hosts.group_override, else what the pattern in system_settings.host_group_pattern captures from
 * its hostname (default: everything after the first dot), else none. It is always computed by the SQL function
 * segmentra_host_group, never in JavaScript, so every compile site agrees.
 *
 * A rule with source_type TAG and source_same_group = true resolves, on the host it is compiled for, to the enabled
 * hosts carrying the tag whose group equals that host's group. A host without a group gets an empty set: the rule
 * matches nothing there (it must never widen to "every host with the tag").
 */

type Queryable = { query: (text: string, params?: any[]) => Promise<any> };

export const DEFAULT_HOST_GROUP_PATTERN = '^[^.]+\\.(.+)$';
export const HOST_GROUP_PATTERN_KEY = 'host_group_pattern';
export const HOST_GROUP_PATTERN_MAX = 200;

/** SQL expression for the group of the hosts row aliased `alias`. */
export function hostGroupSql(alias: string): string {
  return `segmentra_host_group(${alias}.hostname, ${alias}.group_override)`;
}

type RuleLike = { source_type?: string | null; source_value?: string | null; source_same_group?: boolean | null };

export function isSameGroupRule(r: RuleLike | null | undefined): boolean {
  return !!r && r.source_same_group === true && String(r.source_type ?? '').toUpperCase() === 'TAG';
}

/**
 * Name of the address set a rule's non-CIDR source compiles to. Same-group rules get their own name ("_grp"): their
 * content differs per host, so it must never be mixed up with the fleet-wide set of the same tag.
 */
export function sourceSetName(r: RuleLike): string {
  const base = `src_${String(r.source_type ?? '').toLowerCase()}_${String(r.source_value ?? '').replace(/-/g, '')}`;
  return isSameGroupRule(r) ? `${base}_grp` : base;
}

/** The group of one host (null = none, or the host does not exist). */
export async function hostGroup(db: Queryable, hostId: string): Promise<string | null> {
  const { rows } = await db.query(`SELECT ${hostGroupSql('h')} AS grp FROM hosts h WHERE h.id = $1`, [hostId]);
  return rows[0]?.grp ? String(rows[0].grp) : null;
}

/**
 * Management addresses (as PostgreSQL prints them, like the fleet-wide TAG query of generateBundle) of the enabled
 * hosts with `tagId` in the group of `hostId`, ordered by address. No group = no addresses.
 */
export async function sameGroupTagAddresses(db: Queryable, tagId: string, hostId: string): Promise<string[]> {
  const { rows } = await db.query(
    `SELECT h.mgmt_ip FROM hosts h
       JOIN host_tags ht ON ht.host_id = h.id
      WHERE ht.tag_id = $1 AND h.mgmt_ip IS NOT NULL AND h.enabled = true
        AND ${hostGroupSql('h')} = (SELECT ${hostGroupSql('t')} FROM hosts t WHERE t.id = $2)
      ORDER BY h.mgmt_ip`,
    [tagId, hostId]
  );
  return rows.map((x: any) => String(x.mgmt_ip));
}

/**
 * The per-host address sets of the same-group rules among `ruleRows`, for the host `hostId`. Every compile site
 * passes `{ ...sharedSets, ...(await sameGroupSets(db, rules, hostId)) }` to the compiler, in that order, so the
 * rulesets (and hashes) of the bundle, the preview and the out-of-date check are identical.
 */
export async function sameGroupSets(db: Queryable, ruleRows: RuleLike[], hostId: string): Promise<Record<string, string[]>> {
  const out: Record<string, string[]> = {};
  for (const r of ruleRows) {
    if (!isSameGroupRule(r)) continue;
    const name = sourceSetName(r);
    if (out[name]) continue;
    out[name] = await sameGroupTagAddresses(db, String(r.source_value), hostId);
  }
  return out;
}

export function hasSameGroupRule(ruleRows: RuleLike[]): boolean {
  return ruleRows.some((r) => isSameGroupRule(r));
}

/** The pattern in force. */
export async function getHostGroupPattern(db: Queryable): Promise<string> {
  const { rows } = await db.query(`SELECT value FROM system_settings WHERE key = $1`, [HOST_GROUP_PATTERN_KEY]);
  return rows[0]?.value ? String(rows[0].value) : DEFAULT_HOST_GROUP_PATTERN;
}

/**
 * Why a pattern cannot be used (null = fine). It must be a regular expression PostgreSQL accepts, with at least one
 * capture group (substring() returns the first one; without a group it would return the whole match).
 */
export async function hostGroupPatternProblem(db: Queryable, pattern: string): Promise<string | null> {
  if (pattern.length < 1 || pattern.length > HOST_GROUP_PATTERN_MAX) return `The pattern must have 1 to ${HOST_GROUP_PATTERN_MAX} characters.`;
  if (/[\u0000-\u001f\u007f]/.test(pattern)) return 'The pattern must not contain control characters.';
  if (!/(^|[^\\])\((?!\?)/.test(pattern)) return 'The pattern needs one capture group, e.g. ^[^.]+\\.(.+)$ : the part in parentheses is the group.';
  try {
    await db.query(`SELECT substring('worker-1.customer.country.project' from $1)`, [pattern]);
  } catch (e: any) {
    return `Not a valid regular expression: ${String(e?.message ?? e)}`;
  }
  return null;
}

/** What `pattern` would make of each hostname (admin preview). */
export async function previewHostGroups(db: Queryable, pattern: string, limit = 200): Promise<Array<{ hostname: string; group: string | null; overridden: boolean }>> {
  const { rows } = await db.query(
    `SELECT h.hostname,
            COALESCE(NULLIF(h.group_override, ''), NULLIF(substring(lower(h.hostname) from $1), '')) AS grp,
            (h.group_override IS NOT NULL) AS overridden
       FROM hosts h ORDER BY h.hostname LIMIT $2`,
    [pattern, limit]
  );
  return rows.map((r: any) => ({ hostname: String(r.hostname), group: r.grp ? String(r.grp) : null, overridden: !!r.overridden }));
}
