import { pool } from '../db/pool.js';
import { isValidCidr } from './ip-utils.js';

type Queryable = { query: (text: string, params?: any[]) => Promise<{ rows: any[] }> };

/** Error thrown when system_settings.management_vlan_id is set but cannot be used. */
export class ManagementVlanError extends Error {
  readonly code = 'management_vlan_invalid';
  constructor(message: string) {
    super(message);
    this.name = 'ManagementVlanError';
  }
}

export function isManagementVlanError(e: unknown): e is ManagementVlanError {
  return !!e && typeof e === 'object' && (e as { code?: unknown }).code === 'management_vlan_invalid';
}

/**
 * CIDRs the baseline SSH rule allows (the management VLAN's subnet).
 *
 * - Setting not configured: `[]`. The compiler then falls back to allowing the SSH port from any source
 *   (documented behaviour; the safety check warns about it).
 * - Setting points to a VLAN that no longer exists, or to a VLAN without a (valid) subnet: throws a
 *   `ManagementVlanError` (`code = 'management_vlan_invalid'`). A dangling setting must never silently widen
 *   the SSH rule to any source.
 */
export async function getManagementVlanCidrs(db: Queryable = pool): Promise<string[]> {
  const settingRes = await db.query(`SELECT value FROM system_settings WHERE key='management_vlan_id'`);
  const raw = settingRes.rows[0]?.value;
  const vlanId = typeof raw === 'string' ? raw.trim() : raw == null ? '' : String(raw).trim();
  if (!vlanId) return [];

  if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(vlanId)) {
    throw new ManagementVlanError(
      `The management VLAN setting holds an invalid id (${vlanId.slice(0, 64)}). An admin must select the management VLAN again (Admin → Settings).`
    );
  }
  const vlanRes = await db.query(`SELECT name, subnet FROM vlans WHERE id=$1`, [vlanId]);
  const vlan = vlanRes.rows[0];
  if (!vlan) {
    throw new ManagementVlanError(
      'The configured management VLAN no longer exists. An admin must select a management VLAN again (or clear the setting) before deploying.'
    );
  }
  const subnet = vlan.subnet == null ? '' : String(vlan.subnet).trim();
  if (!subnet || !isValidCidr(subnet)) {
    throw new ManagementVlanError(
      `The management VLAN "${vlan.name}" has no valid subnet. Set its subnet (or select another management VLAN) before deploying.`
    );
  }
  if (/\/0+$/.test(subnet)) {
    throw new ManagementVlanError(
      `The management VLAN "${vlan.name}" has the subnet ${subnet}, which allows SSH from any address. Set a narrower subnet before deploying.`
    );
  }
  return [subnet];
}
