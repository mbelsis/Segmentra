import { pool } from '../db/pool.js';

/**
 * Count policy / template rules that use a tag, VLAN, host or IoT asset as their source or (FORWARD)
 * destination (IoT assets are only FORWARD destinations today; the source match is harmless). Rule sources/destinations are stored as plain ids without a foreign key, so
 * deleting a referenced object would silently turn such rules into rules matching nothing
 * (an ALLOW stops allowing, a DENY stops denying). Archived and rejected versions are ignored.
 */
export type RuleReferenceType = 'TAG' | 'VLAN' | 'HOST' | 'IOT_ASSET';

export async function countRuleReferences(type: RuleReferenceType, id: string): Promise<{ policyRules: number; templateRules: number; total: number }> {
  const { rows } = await pool.query(
    `SELECT
       (SELECT COUNT(*)::int FROM policy_rules pr JOIN policy_versions pv ON pv.id = pr.policy_version_id
         WHERE pv.status NOT IN ('ARCHIVED', 'REJECTED')
           AND ((pr.source_type = $1 AND lower(btrim(pr.source_value)) = $2) OR (pr.destination_type = $1 AND lower(btrim(pr.destination_value)) = $2))) AS policy_rules,
       (SELECT COUNT(*)::int FROM policy_template_rules tr
         WHERE (tr.source_type = $1 AND lower(btrim(tr.source_value)) = $2) OR (tr.destination_type = $1 AND lower(btrim(tr.destination_value)) = $2)) AS template_rules`,
    // Lower case on both sides: the columns are text, while every other query casts the id to uuid (any case).
    [type, String(id).trim().toLowerCase()]
  );
  const policyRules = rows[0]?.policy_rules ?? 0;
  const templateRules = rows[0]?.template_rules ?? 0;
  return { policyRules, templateRules, total: policyRules + templateRules };
}

type Queryable = { query: (text: string, params?: any[]) => Promise<{ rows: any[] }> };
const REFERENCE_TABLES: Record<string, string> = { TAG: 'tags', VLAN: 'vlans', HOST: 'hosts', IOT_ASSET: 'iot_assets' };
const UUID_REGEX = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/**
 * True when a rule's TAG / VLAN / HOST (or IOT_ASSET destination) reference points to an existing record.
 * CIDR (and unknown types, which validation refuses elsewhere) count as existing.
 */
export async function ruleReferenceExists(type: string | null | undefined, value: string | null | undefined, db: Queryable = pool): Promise<boolean> {
  const table = REFERENCE_TABLES[String(type)];
  if (!table) return true;
  const v = String(value ?? '').trim();
  if (!UUID_REGEX.test(v)) return false;
  const { rows } = await db.query(`SELECT 1 FROM ${table} WHERE id = $1::uuid`, [v]);
  return rows.length > 0;
}

/**
 * Problems with the references of stored rules (for submit): sources and FORWARD destinations that no longer exist.
 * Rules are labelled by their order index.
 */
export async function unresolvedRuleReferences(
  rules: Array<{ order_index: number; source_type: string; source_value: string; direction?: string | null; destination_type?: string | null; destination_value?: string | null }>,
  db: Queryable = pool
): Promise<string[]> {
  const problems: string[] = [];
  for (const r of rules) {
    if (!(await ruleReferenceExists(r.source_type, r.source_value, db))) {
      problems.push(`Rule #${r.order_index}: source ${r.source_type} ${r.source_value} does not exist`);
    }
    if ((r.direction ?? 'IN') === 'FORWARD' && r.destination_type && !(await ruleReferenceExists(r.destination_type, r.destination_value, db))) {
      problems.push(`Rule #${r.order_index}: destination ${r.destination_type} ${r.destination_value} does not exist`);
    }
  }
  return problems;
}
