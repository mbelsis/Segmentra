/**
 * Separation of duties as a setting (system_settings key `allow_self_approval`, 'true' / 'false', absent = false).
 *
 * Off (default): a policy version must be approved by someone who did not create, edit or submit it, and a
 * deployment that needs an approval by someone other than its creator.
 * On (small teams): the author may approve too, with the approver or admin role exactly as before; roles are not
 * merged. Editors are still recorded in both modes, so turning the setting off restores the separation for versions
 * that are still open, and every such approval says `selfApproved: true` in its audit event.
 *
 * Read with the same client and inside the same transaction as the approval it governs; never cached.
 */
import { pool } from '../db/pool.js';

type Queryable = { query: (text: string, params?: any[]) => Promise<{ rows: any[] }> };

export const ALLOW_SELF_APPROVAL_KEY = 'allow_self_approval';

export async function selfApprovalAllowed(db: Queryable = pool): Promise<boolean> {
  const { rows } = await db.query(`SELECT value FROM system_settings WHERE key = $1`, [ALLOW_SELF_APPROVAL_KEY]);
  return rows[0]?.value === 'true';
}
