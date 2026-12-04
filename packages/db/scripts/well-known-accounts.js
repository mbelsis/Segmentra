// Accounts and passwords that are published in this repository. Shared by the demo loader (load-demo.js)
// and the production start check (check-production-accounts.js), so they always mean the same values.

/** Demo users have fixed ids with this prefix (packages/db/demo/demo-data.sql). */
export const DEMO_USER_ID_PREFIX = 'aaaaaaaa-0000-4000-8000-';
/** The published demo password. */
export const DEMO_PASSWORD = 'SegmentraDemo2026!';
// bcrypt (cost 12) of the published demo password SegmentraDemo2026!.
export const DEMO_PASSWORD_HASH = '$2b$12$dmmUuluZCjVUxUV3HAtaU.veHdjBIzyDyTM99MwS0Sg8fbcjtnE8u';
// The placeholder demo-data.sql inserts (bcrypt of a random secret that was discarded).
export const DISABLED_PLACEHOLDER_HASH = '$2b$12$8MskDED.L7BiTpDploxGrufMArm/uC23AKnDO6D/ofRTAC4.vj3KC';
/** Password of the admin a development seed creates (same value as DEFAULT_ADMIN_PASSWORD in seed-roles.js). */
export const DEV_ADMIN_PASSWORD = 'admin123';
