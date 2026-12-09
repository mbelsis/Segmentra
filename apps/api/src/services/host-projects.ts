/**
 * Projects: "same project only" on a rule's TAG source (migration 063).
 *
 * A host's project is hosts.project_override, else what the pattern in system_settings.host_project_pattern captures from
 * its hostname (default: everything after the first dot), else none. It is always computed by the SQL function
 * segmentra_host_project, never in JavaScript, so every compile site agrees.
 *
 * A rule with source_type TAG and source_same_project = true resolves, on the host it is compiled for, to the enabled
 * hosts carrying the tag whose project equals that host's project. A host without a project gets an empty set: the rule
 * matches nothing there (it must never widen to "every host with the tag").
 */

import { z } from 'zod';

type Queryable = { query: (text: string, params?: any[]) => Promise<any> };

export const DEFAULT_HOST_PROJECT_PATTERN = '^[^.]+\\.(.+)$';
export const HOST_PROJECT_PATTERN_KEY = 'host_project_pattern';
export const HOST_PROJECT_PATTERN_MAX = 200;
/**
 * hosts.project_override value for "not part of a project" (migration 067): the host has no project whatever its
 * hostname looks like. Not a valid project name, so it cannot collide with one.
 */
export const NO_PROJECT = '-';
const PROJECT_NAME_REGEX = /^[a-z0-9][a-z0-9._-]*$/;
/** A project set by hand: a project name, or NO_PROJECT. null (where a caller allows it) = automatic. */
export const projectOverrideSchema = z.string().trim().toLowerCase().min(1).max(253)
  .refine((v) => v === NO_PROJECT || PROJECT_NAME_REGEX.test(v), { message: 'Project: letters, digits, dots, hyphens and underscores, or "-" for not part of a project' });

/** SQL expression for the project of the hosts row aliased `alias`. */
export function hostProjectSql(alias: string): string {
  return `segmentra_host_project(${alias}.hostname, ${alias}.project_override)`;
}

type RuleLike = { source_type?: string | null; source_value?: string | null; source_same_project?: boolean | null };

export function isSameProjectRule(r: RuleLike | null | undefined): boolean {
  return !!r && r.source_same_project === true && String(r.source_type ?? '').toUpperCase() === 'TAG';
}

/**
 * Name of the address set a rule's non-CIDR source compiles to. Same-project rules get their own name ("_grp"): their
 * content differs per host, so it must never be mixed up with the fleet-wide set of the same tag.
 */
export function sourceSetName(r: RuleLike): string {
  const base = `src_${String(r.source_type ?? '').toLowerCase()}_${String(r.source_value ?? '').replace(/-/g, '')}`;
  return isSameProjectRule(r) ? `${base}_grp` : base;
}

/** The project of one host (null = none, or the host does not exist). */
export async function hostProject(db: Queryable, hostId: string): Promise<string | null> {
  const { rows } = await db.query(`SELECT ${hostProjectSql('h')} AS grp FROM hosts h WHERE h.id = $1`, [hostId]);
  return rows[0]?.grp ? String(rows[0].grp) : null;
}

/**
 * Management addresses (as PostgreSQL prints them, like the fleet-wide TAG query of generateBundle) of the enabled
 * hosts with `tagId` in the project of `hostId`, ordered by address. No project = no addresses.
 */
export async function sameProjectTagAddresses(db: Queryable, tagId: string, hostId: string): Promise<string[]> {
  const { rows } = await db.query(
    `SELECT h.mgmt_ip FROM hosts h
       JOIN host_tags ht ON ht.host_id = h.id
      WHERE ht.tag_id = $1 AND h.mgmt_ip IS NOT NULL AND h.enabled = true
        AND ${hostProjectSql('h')} = (SELECT ${hostProjectSql('t')} FROM hosts t WHERE t.id = $2)
      ORDER BY h.mgmt_ip`,
    [tagId, hostId]
  );
  return rows.map((x: any) => String(x.mgmt_ip));
}

/**
 * The per-host address sets of the same-project rules among `ruleRows`, for the host `hostId`. Every compile site
 * passes `{ ...sharedSets, ...(await sameProjectSets(db, rules, hostId)) }` to the compiler, in that order, so the
 * rulesets (and hashes) of the bundle, the preview and the out-of-date check are identical.
 */
export async function sameProjectSets(db: Queryable, ruleRows: RuleLike[], hostId: string): Promise<Record<string, string[]>> {
  const out: Record<string, string[]> = {};
  for (const r of ruleRows) {
    if (!isSameProjectRule(r)) continue;
    const name = sourceSetName(r);
    if (out[name]) continue;
    out[name] = await sameProjectTagAddresses(db, String(r.source_value), hostId);
  }
  return out;
}

export function hasSameProjectRule(ruleRows: RuleLike[]): boolean {
  return ruleRows.some((r) => isSameProjectRule(r));
}

/** The pattern in force. */
export async function getHostProjectPattern(db: Queryable): Promise<string> {
  const { rows } = await db.query(`SELECT value FROM system_settings WHERE key = $1`, [HOST_PROJECT_PATTERN_KEY]);
  return rows[0]?.value ? String(rows[0].value) : DEFAULT_HOST_PROJECT_PATTERN;
}

/**
 * Why a pattern cannot be used (null = fine). It must be a regular expression PostgreSQL accepts, with at least one
 * capture group (substring() returns the first one; without a project it would return the whole match).
 */
export async function hostProjectPatternProblem(db: Queryable, pattern: string): Promise<string | null> {
  if (pattern.length < 1 || pattern.length > HOST_PROJECT_PATTERN_MAX) return `The pattern must have 1 to ${HOST_PROJECT_PATTERN_MAX} characters.`;
  if (/[\u0000-\u001f\u007f]/.test(pattern)) return 'The pattern must not contain control characters.';
  if (!/(^|[^\\])\((?!\?)/.test(pattern)) return 'The pattern needs one capture group, e.g. ^[^.]+\\.(.+)$ : the part in parentheses is the project.';
  try {
    await db.query(`SELECT substring('worker-1.customer.country.project' from $1)`, [pattern]);
  } catch (e: any) {
    return `Not a valid regular expression: ${String(e?.message ?? e)}`;
  }
  return null;
}

/** What `pattern` would make of each hostname (admin preview). */
export async function previewHostProjects(db: Queryable, pattern: string, limit = 200): Promise<Array<{ hostname: string; project: string | null; overridden: boolean }>> {
  const { rows } = await db.query(
    `SELECT h.hostname,
            CASE WHEN h.project_override = '-' THEN NULL ELSE COALESCE(NULLIF(h.project_override, ''), NULLIF(substring(lower(h.hostname) from $1), '')) END AS grp,
            (h.project_override IS NOT NULL) AS overridden
       FROM hosts h ORDER BY h.hostname LIMIT $2`,
    [pattern, limit]
  );
  return rows.map((r: any) => ({ hostname: String(r.hostname), project: r.grp ? String(r.grp) : null, overridden: !!r.overridden }));
}
