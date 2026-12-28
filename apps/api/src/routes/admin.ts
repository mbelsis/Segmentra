import { Router } from 'express';
import { z } from 'zod';
import { timingSafeEqual } from 'node:crypto';

import { env } from '../lib/env.js';
import { pool } from '../db/pool.js';
import { signJwt } from '../services/jwt.js';
import { requireAuth, requireRole } from '../middleware/auth.js';
import { createSecret } from '../services/secrets.js';
import { hashPassword, verifyPassword, passwordSchema, firstIssueMessage } from '../services/password.js';
import { auditIpFromRequest, createAuditEvent } from '../services/audit.js';
import { ALLOW_SELF_APPROVAL_KEY, selfApprovalAllowed } from '../services/approval-setting.js';
import {
  DEFAULT_HOST_PROJECT_PATTERN, HOST_PROJECT_PATTERN_KEY, HOST_PROJECT_PATTERN_MAX, getHostProjectPattern, hostProjectPatternProblem, previewHostProjects,
} from '../services/host-projects.js';
import { rateLimitKey } from '../lib/client-key.js';

export const adminRouter = Router();

adminRouter.get('/roles', requireAuth, requireRole('admin'), async (_req, res) => {
  const { rows } = await pool.query('SELECT id, name, description FROM roles ORDER BY name ASC');
  res.json({ roles: rows });
});

/** Placeholder entity id for audit events about settings (no row id of their own). */
const SETTINGS_ENTITY = '00000000-0000-0000-0000-000000000000';

/**
 * Usernames of new local accounts (admin create and bootstrap): trimmed, ASCII letters, digits and . _ - @
 * only, so look-alike names (trailing spaces, Cyrillic letters) cannot be created. Existing users are not
 * touched and keep signing in under their stored name.
 */
export const usernameSchema = z
  .string()
  .trim()
  .min(1, 'Username is required.')
  .max(100, 'Username must be at most 100 characters.')
  .regex(/^[A-Za-z0-9._@-]+$/, 'Username may contain only ASCII letters, digits and the characters . _ - @');

const bootstrapSchema = z.object({
  token: z.string().min(1),
  username: usernameSchema.default('bootstrap_admin'),
  password: passwordSchema()
});

// Bootstrap for fresh installs and admin recovery: creates a local admin user when NO active local admin
// exists (fresh database, every local admin deactivated, or only directory admins left during a directory
// outage). Disable by omitting SEGMENTRA_BOOTSTRAP_TOKEN.
// Rate limited: 3 attempts per client per 15 minutes to prevent brute-force of the token (keyed like the login
// limits, lib/client-key.ts: an IPv6 client counts as its /64). The token itself is at least 16 characters (env.ts).
const bootstrapAttempts = new Map<string, { count: number; resetAt: number }>();
setInterval(() => {
  const now = Date.now();
  for (const [ip, entry] of bootstrapAttempts) {
    if (entry.resetAt <= now) bootstrapAttempts.delete(ip);
  }
}, 5 * 60 * 1000).unref();
adminRouter.post('/bootstrap', async (req, res) => {
  if (!env.SEGMENTRA_BOOTSTRAP_TOKEN) return res.status(404).json({ error: 'not_enabled' });

  // Rate limiting
  const ip = rateLimitKey(req.ip || req.socket?.remoteAddress);
  const now = Date.now();
  const entry = bootstrapAttempts.get(ip);
  if (entry && entry.resetAt > now && entry.count >= 3) {
    return res.status(429).json({ error: 'too_many_attempts', message: 'Try again later' });
  }
  if (!entry || entry.resetAt <= now) {
    bootstrapAttempts.set(ip, { count: 1, resetAt: now + 15 * 60 * 1000 });
  } else {
    entry.count++;
  }

  const parsed = bootstrapSchema.safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: 'invalid_body', message: firstIssueMessage(parsed.error) });
  const suppliedToken = Buffer.from(parsed.data.token);
  const expectedToken = Buffer.from(env.SEGMENTRA_BOOTSTRAP_TOKEN);
  if (suppliedToken.length !== expectedToken.length || !timingSafeEqual(suppliedToken, expectedToken)) {
    return res.status(403).json({ error: 'forbidden' });
  }

  const passwordHash = await hashPassword(parsed.data.password);
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    // Serialize bootstrap (and concurrent user changes) across API processes before checking.
    await client.query('LOCK TABLE users IN EXCLUSIVE MODE');
    const activeLocalAdmins = await client.query(
      `SELECT COUNT(*)::int AS c FROM users u
       WHERE u.is_active AND u.password_hash IS NOT NULL
         AND EXISTS (SELECT 1 FROM user_roles ur JOIN roles r ON r.id = ur.role_id WHERE ur.user_id = u.id AND r.name = 'admin')`
    );
    if (activeLocalAdmins.rows[0]?.c > 0) {
      await client.query('ROLLBACK');
      return res.status(409).json({
        error: 'already_initialized',
        message: 'An active local admin exists. Bootstrap is only possible when no active local admin is left.'
      });
    }
    const taken = await client.query('SELECT id FROM users WHERE lower(username) = lower($1)', [parsed.data.username]);
    if (taken.rows[0]) {
      await client.query('ROLLBACK');
      return res.status(409).json({ error: 'username_taken', message: `Username "${parsed.data.username}" is already in use. Choose another username.` });
    }

    const userRes = await client.query(
      `INSERT INTO users (username, display_name, is_active, password_hash)
       VALUES ($1, $2, true, $3)
       RETURNING id, username, token_version`,
      [parsed.data.username, 'Bootstrap Admin', passwordHash]
    );
    const usersBefore = await client.query('SELECT COUNT(*)::int AS c FROM users WHERE id <> $1', [userRes.rows[0].id]);

    const roleRes = await client.query(`SELECT id FROM roles WHERE name='admin' LIMIT 1`);
    if (!roleRes.rows[0]?.id) {
      throw new Error("missing role 'admin' (seed roles first)");
    }

    await client.query(`INSERT INTO user_roles (user_id, role_id) VALUES ($1, $2)`, [
      userRes.rows[0].id,
      roleRes.rows[0].id
    ]);

    await createAuditEvent({
      actorUserId: userRes.rows[0].id,
      action: 'BOOTSTRAP_ADMIN_CREATED',
      entityType: 'user',
      entityId: userRes.rows[0].id,
      ipAddress: auditIpFromRequest(req),
      metadata: { username: userRes.rows[0].username, existingUsers: usersBefore.rows[0]?.c ?? 0 }
    }, client);

    await client.query('COMMIT');

    const { token_version: tv, ...user } = userRes.rows[0];
    const token = signJwt({ sub: user.username, roles: ['admin'], uid: user.id, tv: Number(tv ?? 0) });
    return res.json({ token, user });
  } catch (e: any) {
    await client.query('ROLLBACK').catch(() => {});
    if (e?.code === '23505') {
      return res.status(409).json({ error: 'username_taken', message: `Username "${parsed.data.username}" is already in use. Choose another username.` });
    }
    // eslint-disable-next-line no-console
    console.error(e);
    return res.status(500).json({ error: 'bootstrap_failed' });
  } finally {
    client.release();
  }
});

adminRouter.get('/ldap-settings', requireAuth, requireRole('admin'), async (_req, res) => {
  const { rows } = await pool.query(
    `SELECT id, enabled, url, bind_dn, base_dn, user_filter, group_filter, use_ldaps, start_tls,
            (tls_ca_cert_secret_id IS NOT NULL) AS has_ca_cert, created_at
     FROM ldap_settings
     ORDER BY created_at DESC
     LIMIT 1`
  );
  res.json({ ldapSettings: rows[0] ?? null });
});

const putLdapSchema = z.object({
  enabled: z.boolean(),
  url: z.string().min(1),
  bindDn: z.string().optional(),
  // Omitted (or empty string) = keep the existing bind password; null = clear it.
  bindPassword: z.string().nullable().optional(),
  baseDn: z.string().min(1),
  userFilter: z.string().optional(),
  groupFilter: z.string().optional(),
  useLdaps: z.boolean().default(true),
  // StartTLS upgrade for ldap:// URLs (ignored for ldaps://).
  startTls: z.boolean().default(false),
  // PEM CA bundle used to verify the directory's certificate. Omitted (or empty string) = keep the
  // existing one; null = clear it (system trust store).
  caCert: z
    .string()
    .max(256 * 1024)
    .refine((v) => v === '' || /-----BEGIN CERTIFICATE-----[\s\S]+-----END CERTIFICATE-----/.test(v), 'must be a PEM certificate')
    .nullable()
    .optional()
});

/** scheme://host:port of an LDAP URL (default ports 389 / 636), for deciding whether the destination changed. */
export function ldapDestination(raw: string | null | undefined): string {
  const v = String(raw ?? '').trim();
  try {
    const u = new URL(v);
    const scheme = u.protocol.replace(/:$/, '').toLowerCase();
    const port = u.port || (scheme === 'ldaps' ? '636' : scheme === 'ldap' ? '389' : '');
    return `${scheme}://${u.hostname.toLowerCase().replace(/^\[|\]$/g, '').replace(/\.$/, '')}:${port}`;
  } catch {
    return v.toLowerCase().replace(/\/+$/, '');
  }
}

/** The connection is encrypted: an ldaps:// URL, or StartTLS on an ldap:// URL. */
function ldapTlsOn(url: string | null | undefined, startTls: boolean | null | undefined): boolean {
  return String(url ?? '').trim().toLowerCase().startsWith('ldaps://') || startTls === true;
}

adminRouter.put('/ldap-settings', requireAuth, requireRole('admin'), async (req, res) => {
  const parsed = putLdapSchema.safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: 'invalid_body' });

  const s = parsed.data;
  // Previous settings (non-secret fields only) for the audit event.
  const previous = await pool.query(
    `SELECT enabled, url, bind_dn, base_dn, user_filter, group_filter, use_ldaps, start_tls,
            (bind_password_secret_id IS NOT NULL) AS has_bind_password, (tls_ca_cert_secret_id IS NOT NULL) AS has_ca_cert
     FROM ldap_settings ORDER BY created_at DESC LIMIT 1`
  );
  // The stored bind password never follows a new destination: a changed URL host/port/scheme, a downgrade from
  // LDAPS / StartTLS to an unencrypted connection, or a different CA certificate (replaced, added or removed: it
  // decides which server is accepted as the directory) needs the bind password re-entered in the same request.
  const prev = previous.rows[0];
  if (prev?.has_bind_password && (s.bindPassword === undefined || s.bindPassword === '')) {
    const destinationChanged = ldapDestination(prev.url) !== ldapDestination(s.url);
    const tlsDowngraded = (ldapTlsOn(prev.url, prev.start_tls) && !ldapTlsOn(s.url, s.startTls)) || (prev.use_ldaps === true && !s.useLdaps);
    const caChanged = (s.caCert === null && prev.has_ca_cert === true) || (typeof s.caCert === 'string' && s.caCert !== '');
    if (destinationChanged || tlsDowngraded || caChanged) {
      return res.status(400).json({
        error: 'bind_password_required_for_new_destination',
        message: destinationChanged
          ? `The directory changed (${ldapDestination(prev.url)} -> ${ldapDestination(s.url)}): enter the bind password again (or send null to clear it). The stored bind password is never sent to a new destination.`
          : tlsDowngraded
            ? 'LDAPS / StartTLS was turned off: enter the bind password again (or send null to clear it). The stored bind password is never sent over a connection with weaker protection without being re-entered.'
            : 'The CA certificate was replaced or removed, which changes which server is trusted as the directory: enter the bind password again (or send null to clear it).',
      });
    }
  }
  let bindPasswordSecretId: string | null = null;
  if (s.bindPassword === undefined || s.bindPassword === '') {
    // Keep the existing bind password (settings are versioned: copy it from the latest row)
    const latest = await pool.query(
      `SELECT bind_password_secret_id FROM ldap_settings ORDER BY created_at DESC LIMIT 1`
    );
    bindPasswordSecretId = latest.rows[0]?.bind_password_secret_id ?? null;
  } else if (s.bindPassword) {
    const secret = await createSecret({
      name: `ldap_bind_${new Date().toISOString()}`,
      type: 'LDAP_BIND',
      plaintext: Buffer.from(s.bindPassword, 'utf8')
    });
    bindPasswordSecretId = secret.id;
  }

  let caSecretId: string | null = null;
  if (s.caCert === undefined || s.caCert === '') {
    const latest = await pool.query(
      `SELECT tls_ca_cert_secret_id FROM ldap_settings ORDER BY created_at DESC LIMIT 1`
    );
    caSecretId = latest.rows[0]?.tls_ca_cert_secret_id ?? null;
  } else if (s.caCert) {
    const secret = await createSecret({
      name: `ldap_ca_${new Date().toISOString()}`,
      type: 'TLS_CA_CERT',
      plaintext: Buffer.from(s.caCert, 'utf8')
    });
    caSecretId = secret.id;
  }

  const { rows } = await pool.query(
    `INSERT INTO ldap_settings
      (enabled, url, bind_dn, bind_password_secret_id, base_dn, user_filter, group_filter, use_ldaps,
       start_tls, tls_ca_cert_secret_id)
     VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
     RETURNING id, enabled, url, bind_dn, base_dn, user_filter, group_filter, use_ldaps, start_tls,
               (bind_password_secret_id IS NOT NULL) AS has_bind_password,
               (tls_ca_cert_secret_id IS NOT NULL) AS has_ca_cert, created_at`,
    [
      s.enabled,
      s.url,
      s.bindDn ?? null,
      bindPasswordSecretId,
      s.baseDn,
      s.userFilter ?? null,
      s.groupFilter ?? null,
      s.useLdaps,
      s.startTls,
      caSecretId
    ]
  );
  if (!s.url.toLowerCase().startsWith('ldaps://') && !s.startTls) {
    // eslint-disable-next-line no-console
    console.warn('[LDAP] Settings use ldap:// without StartTLS: user and bind passwords will be sent in cleartext.');
  }
  const { has_bind_password: _hasBindPassword, ...saved } = rows[0];
  const pick = (r: any) => r ? {
    enabled: r.enabled, url: r.url, bindDn: r.bind_dn, baseDn: r.base_dn, userFilter: r.user_filter, groupFilter: r.group_filter,
    useLdaps: r.use_ldaps, startTls: r.start_tls, hasBindPassword: r.has_bind_password, hasCaCert: r.has_ca_cert
  } : null;
  // No secrets: only whether the bind password / CA certificate was replaced or cleared.
  await createAuditEvent({
    actorUserId: req.auth!.userId,
    action: 'LDAP_SETTINGS_UPDATE',
    entityType: 'ldap_settings',
    entityId: rows[0].id,
    ipAddress: auditIpFromRequest(req),
    metadata: {
      old: pick(previous.rows[0]),
      new: pick(rows[0]),
      bindPassword: s.bindPassword === undefined || s.bindPassword === '' ? 'kept' : s.bindPassword === null ? 'cleared' : 'replaced',
      caCert: s.caCert === undefined || s.caCert === '' ? 'kept' : s.caCert === null ? 'cleared' : 'replaced'
    }
  });
  res.json({ ldapSettings: saved });
});

const groupMapSchema = z.object({
  adGroupDn: z.string().min(1),
  roleName: z.enum(['viewer', 'operator', 'approver', 'admin'])
});

adminRouter.post('/ad-group-role-map', requireAuth, requireRole('admin'), async (req, res) => {
  const parsed = groupMapSchema.safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: 'invalid_body' });
  const { adGroupDn, roleName } = parsed.data;

  const roleRes = await pool.query(`SELECT id FROM roles WHERE name=$1`, [roleName]);
  if (!roleRes.rows[0]?.id) return res.status(400).json({ error: 'unknown_role' });

  const { rows } = await pool.query(
    `INSERT INTO ad_group_role_map (ad_group_dn, role_id)
     VALUES ($1, $2)
     RETURNING id, ad_group_dn, role_id`,
    [adGroupDn, roleRes.rows[0].id]
  );
  await createAuditEvent({
    actorUserId: req.auth!.userId,
    action: 'AD_GROUP_ROLE_MAP_ADD',
    entityType: 'ad_group_role_map',
    entityId: rows[0].id,
    ipAddress: auditIpFromRequest(req),
    metadata: { adGroupDn, roleName }
  });
  res.json({ map: rows[0] });
});

adminRouter.get('/ad-group-role-map', requireAuth, requireRole('admin'), async (_req, res) => {
  const { rows } = await pool.query(
    `SELECT m.id, m.ad_group_dn, r.name AS role_name
     FROM ad_group_role_map m JOIN roles r ON r.id = m.role_id
     ORDER BY m.ad_group_dn ASC, r.name ASC`
  );
  res.json({ maps: rows });
});

adminRouter.delete('/ad-group-role-map/:id', requireAuth, requireRole('admin'), async (req, res) => {
  if (!z.string().guid().safeParse(req.params.id).success) return res.status(400).json({ error: 'invalid_id' });
  const { rows } = await pool.query(
    `DELETE FROM ad_group_role_map m WHERE m.id=$1
     RETURNING m.id, m.ad_group_dn, (SELECT r.name FROM roles r WHERE r.id = m.role_id) AS role_name`,
    [req.params.id]
  );
  if (!rows[0]) return res.status(404).json({ error: 'not_found' });
  await createAuditEvent({
    actorUserId: req.auth!.userId,
    action: 'AD_GROUP_ROLE_MAP_DELETE',
    entityType: 'ad_group_role_map',
    entityId: rows[0].id,
    ipAddress: auditIpFromRequest(req),
    metadata: { adGroupDn: rows[0].ad_group_dn, roleName: rows[0].role_name }
  });
  res.json({ ok: true });
});

adminRouter.get('/executor-setting', requireAuth, requireRole('admin'), async (_req, res) => {
  const { rows } = await pool.query(
    `SELECT value FROM system_settings WHERE key='deployment_executor'`
  );
  const executor = rows[0]?.value ?? 'ansible';
  res.json({ executor });
});

const executorSettingSchema = z.object({
  executor: z.enum(['ansible', 'ssh'])
});

adminRouter.put('/executor-setting', requireAuth, requireRole('admin'), async (req, res) => {
  const parsed = executorSettingSchema.safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: 'invalid_body' });

  const { rows } = await pool.query(
    `WITH old AS (SELECT value FROM system_settings WHERE key='deployment_executor')
     INSERT INTO system_settings (key, value, updated_at)
     VALUES ('deployment_executor', $1, now())
     ON CONFLICT (key) DO UPDATE SET value=$1, updated_at=now()
     RETURNING value, (SELECT value FROM old) AS old_value`,
    [parsed.data.executor]
  );
  await createAuditEvent({
    actorUserId: req.auth!.userId,
    action: 'EXECUTOR_SETTING_UPDATE',
    entityType: 'system_setting',
    entityId: SETTINGS_ENTITY,
    ipAddress: auditIpFromRequest(req),
    // An unset setting means the default executor (ansible).
    metadata: { key: 'deployment_executor', old: rows[0].old_value ?? null, new: rows[0].value }
  });
  res.json({ executor: rows[0].value });
});

// Separation of duties for approvals (services/approval-setting.ts). Off by default.
adminRouter.get('/approval-setting', requireAuth, requireRole('admin'), async (_req, res) => {
  res.json({ allowSelfApproval: await selfApprovalAllowed() });
});

const approvalSettingSchema = z.object({ allowSelfApproval: z.boolean() }).strict();

adminRouter.put('/approval-setting', requireAuth, requireRole('admin'), async (req, res) => {
  const parsed = approvalSettingSchema.safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: 'invalid_body', message: 'Send { "allowSelfApproval": true | false }' });

  const { rows } = await pool.query(
    `WITH old AS (SELECT value FROM system_settings WHERE key = $1)
     INSERT INTO system_settings (key, value, updated_at) VALUES ($1, $2, now())
     ON CONFLICT (key) DO UPDATE SET value = $2, updated_at = now()
     RETURNING value, (SELECT value FROM old) AS old_value`,
    [ALLOW_SELF_APPROVAL_KEY, parsed.data.allowSelfApproval ? 'true' : 'false']
  );
  const allowSelfApproval = rows[0].value === 'true';
  await createAuditEvent({
    actorUserId: req.auth!.userId,
    action: 'APPROVAL_SETTING_UPDATE',
    entityType: 'system_setting',
    entityId: SETTINGS_ENTITY,
    ipAddress: auditIpFromRequest(req),
    // An unset setting means off: a second person approves.
    metadata: { key: ALLOW_SELF_APPROVAL_KEY, allowSelfApproval, previous: rows[0].old_value === 'true' }
  });
  res.json({ allowSelfApproval });
});

adminRouter.get('/management-vlan-setting', requireAuth, requireRole('admin'), async (_req, res) => {
  const { rows } = await pool.query(
    `SELECT value FROM system_settings WHERE key='management_vlan_id'`
  );
  const vlanId = rows[0]?.value || null;
  
  if (vlanId) {
    const vlanRes = await pool.query(`SELECT id, vlan_tag, name, subnet FROM vlans WHERE id=$1`, [vlanId]);
    res.json({ managementVlan: vlanRes.rows[0] || null });
  } else {
    res.json({ managementVlan: null });
  }
});

const managementVlanSettingSchema = z.object({
  vlanId: z.string().guid().nullable()
});

adminRouter.put('/management-vlan-setting', requireAuth, requireRole('admin'), async (req, res) => {
  const parsed = managementVlanSettingSchema.safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: 'invalid_body' });

  // Validate VLAN exists if provided
  if (parsed.data.vlanId) {
    const vlanCheck = await pool.query(
      `SELECT id, btrim(coalesce(subnet, '')) AS subnet FROM vlans WHERE id=$1`,
      [parsed.data.vlanId]
    );
    if (!vlanCheck.rows[0]) {
      return res.status(404).json({ error: 'vlan_not_found' });
    }
    // The management VLAN's subnet becomes the source of the baseline SSH allow rule on every host.
    if (!vlanCheck.rows[0].subnet) {
      return res.status(400).json({ error: 'vlan_without_subnet', message: 'The management VLAN needs a subnet: set the VLAN subnet first.' });
    }
    if (/\/0+$/.test(vlanCheck.rows[0].subnet)) {
      return res.status(400).json({ error: 'management_vlan_too_broad', message: 'A VLAN with subnet 0.0.0.0/0 or ::/0 cannot be the management VLAN.' });
    }
  }

  const value = parsed.data.vlanId || '';
  const { rows } = await pool.query(
    `WITH old AS (SELECT value FROM system_settings WHERE key='management_vlan_id')
     INSERT INTO system_settings (key, value, updated_at)
     VALUES ('management_vlan_id', $1, now())
     ON CONFLICT (key) DO UPDATE SET value=$1, updated_at=now()
     RETURNING value, (SELECT value FROM old) AS old_value`,
    [value]
  );
  const vlanSummary = async (id: string | null | undefined) => {
    if (!id) return null;
    if (!z.string().guid().safeParse(id).success) return { id, missing: true };
    const r = await pool.query(`SELECT id, vlan_tag, name, subnet FROM vlans WHERE id=$1`, [id]);
    return r.rows[0] ? { id, vlanTag: r.rows[0].vlan_tag, name: r.rows[0].name, subnet: r.rows[0].subnet } : { id, missing: true };
  };
  await createAuditEvent({
    actorUserId: req.auth!.userId,
    action: 'MANAGEMENT_VLAN_UPDATE',
    entityType: 'system_setting',
    entityId: SETTINGS_ENTITY,
    ipAddress: auditIpFromRequest(req),
    metadata: { key: 'management_vlan_id', old: await vlanSummary(rows[0].old_value), new: await vlanSummary(rows[0].value) }
  });

  if (rows[0].value) {
    const vlanRes = await pool.query(`SELECT id, vlan_tag, name, subnet FROM vlans WHERE id=$1`, [rows[0].value]);
    res.json({ managementVlan: vlanRes.rows[0] || null });
  } else {
    res.json({ managementVlan: null });
  }
});

// === Local User Management ===

type Queryable = { query: (text: string, params?: any[]) => Promise<any> };

/** Serialize changes that could affect the set of active admins (prevents two admins demoting each other concurrently). */
async function lockAdminChanges(client: Queryable) {
  await client.query(`SELECT pg_advisory_xact_lock(hashtext('segmentra:admin-users'))`);
}

/**
 * Active admins: all of them, and the local ones (with a password). A directory (LDAP) admin may no longer be able to
 * sign in (removed from its group, directory down), and bootstrap counts only local admins, so the last-admin guard
 * keeps at least one active LOCAL admin.
 */
async function countActiveAdmins(client: Queryable): Promise<{ all: number; local: number }> {
  const { rows } = await client.query(
    `SELECT COUNT(DISTINCT u.id)::int AS c,
            COUNT(DISTINCT u.id) FILTER (WHERE u.password_hash IS NOT NULL)::int AS local
     FROM users u
     JOIN user_roles ur ON ur.user_id = u.id
     JOIN roles r ON r.id = ur.role_id
     WHERE r.name = 'admin' AND u.is_active = true`
  );
  return { all: rows[0]?.c ?? 0, local: rows[0]?.local ?? 0 };
}

/**
 * The change (already made in the transaction) left no admin, or removed the last active local admin. When there was
 * no local admin before either (only directory admins), only "no admin at all" is refused, so such installations can
 * still be administered.
 */
export function lastAdminRefusal(before: { all: number; local: number }, after: { all: number; local: number }): { error: string; message: string } | null {
  if (after.all === 0 || (after.local === 0 && before.local > 0)) {
    return {
      error: 'last_admin',
      message: 'This change would leave no active local admin (an admin account with a password, which can sign in when the directory cannot). Create or activate another local admin first.'
    };
  }
  return null;
}

/** User ids are compared case-insensitively (PostgreSQL accepts upper-case UUIDs). */
function sameUserId(a: string | null | undefined, b: string | null | undefined): boolean {
  return !!a && !!b && a.toLowerCase() === b.toLowerCase();
}

// List all users with their roles
// ---- Projects ("same project only" on TAG sources; services/host-projects.ts) ----------------------------

adminRouter.get('/host-project-setting', requireAuth, requireRole('admin'), async (_req, res) => {
  const pattern = await getHostProjectPattern(pool);
  res.json({ pattern, defaultPattern: DEFAULT_HOST_PROJECT_PATTERN, preview: await previewHostProjects(pool, pattern) });
});

const hostProjectSettingSchema = z.object({ pattern: z.string().trim().min(1).max(HOST_PROJECT_PATTERN_MAX) });

/** What a pattern would make of the current hostnames; nothing is saved. */
adminRouter.post('/host-project-setting/preview', requireAuth, requireRole('admin'), async (req, res) => {
  const parsed = hostProjectSettingSchema.safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: 'invalid_body', details: parsed.error.issues });
  const problem = await hostProjectPatternProblem(pool, parsed.data.pattern);
  if (problem) return res.status(400).json({ error: 'invalid_pattern', message: problem });
  res.json({ pattern: parsed.data.pattern, preview: await previewHostProjects(pool, parsed.data.pattern) });
});

/**
 * The pattern decides which hosts every "same project only" rule resolves to, on every host: admin only and
 * audited. Nothing changes on a firewall until someone deploys; the out-of-date check lists the affected hosts.
 */
adminRouter.put('/host-project-setting', requireAuth, requireRole('admin'), async (req, res) => {
  const parsed = hostProjectSettingSchema.safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: 'invalid_body', details: parsed.error.issues });
  const problem = await hostProjectPatternProblem(pool, parsed.data.pattern);
  if (problem) return res.status(400).json({ error: 'invalid_pattern', message: problem });
  const { rows } = await pool.query(
    `WITH old AS (SELECT value FROM system_settings WHERE key = $1)
     INSERT INTO system_settings (key, value, updated_at) VALUES ($1, $2, now())
     ON CONFLICT (key) DO UPDATE SET value = $2, updated_at = now()
     RETURNING value, (SELECT value FROM old) AS old_value`,
    [HOST_PROJECT_PATTERN_KEY, parsed.data.pattern]
  );
  await createAuditEvent({
    actorUserId: req.auth!.userId,
    action: 'HOST_PROJECT_PATTERN_UPDATE',
    entityType: 'system_setting',
    entityId: SETTINGS_ENTITY,
    ipAddress: auditIpFromRequest(req),
    metadata: { key: HOST_PROJECT_PATTERN_KEY, old: rows[0].old_value ?? null, new: rows[0].value }
  });
  res.json({ pattern: rows[0].value, defaultPattern: DEFAULT_HOST_PROJECT_PATTERN, preview: await previewHostProjects(pool, rows[0].value) });
});

adminRouter.get('/users', requireAuth, requireRole('admin'), async (_req, res) => {
  const { rows } = await pool.query(
    `SELECT u.id, u.username, u.display_name, u.email, u.is_active, u.created_at, u.last_login_at,
       (SELECT array_agg(r.name ORDER BY r.name) FROM user_roles ur JOIN roles r ON r.id = ur.role_id WHERE ur.user_id = u.id) as roles,
       CASE WHEN u.password_hash IS NOT NULL THEN 'local' ELSE 'ldap' END as auth_type
     FROM users u ORDER BY u.username ASC`
  );
  res.json({ users: rows });
});

// Get single user
adminRouter.get('/users/:id', requireAuth, requireRole('admin'), async (req, res) => {
  if (!z.string().guid().safeParse(req.params.id).success) return res.status(400).json({ error: 'invalid_id' });
  const { rows } = await pool.query(
    `SELECT u.id, u.username, u.display_name, u.email, u.is_active, u.created_at, u.last_login_at,
       (SELECT array_agg(r.name ORDER BY r.name) FROM user_roles ur JOIN roles r ON r.id = ur.role_id WHERE ur.user_id = u.id) as roles,
       CASE WHEN u.password_hash IS NOT NULL THEN 'local' ELSE 'ldap' END as auth_type
     FROM users u WHERE u.id = $1`,
    [req.params.id]
  );
  if (!rows[0]) return res.status(404).json({ error: 'not_found' });
  res.json({ user: rows[0] });
});

const createUserSchema = z.object({
  username: usernameSchema,
  displayName: z.string().min(1).max(200),
  email: z.string().email().optional().nullable(),
  password: passwordSchema(),
  roles: z.array(z.enum(['viewer', 'operator', 'approver', 'admin'])).min(1),
  isActive: z.boolean().default(true),
});

// Create local user
adminRouter.post('/users', requireAuth, requireRole('admin'), async (req, res) => {
  const parsed = createUserSchema.safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: 'invalid_body', message: firstIssueMessage(parsed.error), details: parsed.error.issues });
  const b = parsed.data;

  const client = await pool.connect();
  try {
    await client.query('BEGIN');

    // Check username uniqueness
    // Case-insensitive: directory accounts are stored lower-cased and a unique index on lower(username)
    // (migration 042) forbids names differing only in case.
    const existing = await client.query('SELECT id FROM users WHERE lower(username) = lower($1)', [b.username]);
    if (existing.rows.length > 0) {
      await client.query('ROLLBACK');
      return res.status(409).json({ error: 'username_taken', message: `Username "${b.username}" is already in use.` });
    }

    // Hashing holds no lock and needs no database: the unique index still catches a concurrent duplicate.
    const passwordHash = await hashPassword(b.password);
    const userRes = await client.query(
      `INSERT INTO users (username, display_name, email, password_hash, is_active)
       VALUES ($1, $2, $3, $4, $5) RETURNING id, username, display_name, email, is_active, created_at`,
      [b.username, b.displayName, b.email ?? null, passwordHash, b.isActive]
    );
    const userId = userRes.rows[0].id;

    // Assign roles
    for (const roleName of b.roles) {
      const roleRes = await client.query('SELECT id FROM roles WHERE name = $1', [roleName]);
      if (roleRes.rows[0]) {
        await client.query(
          'INSERT INTO user_roles (user_id, role_id) VALUES ($1, $2) ON CONFLICT DO NOTHING',
          [userId, roleRes.rows[0].id]
        );
      }
    }

    await createAuditEvent({
      actorUserId: req.auth!.userId,
      action: 'USER_CREATE',
      entityType: 'user',
      entityId: userId,
      ipAddress: auditIpFromRequest(req),
      metadata: { username: b.username, roles: b.roles }
    }, client);

    await client.query('COMMIT');
    res.status(201).json({ user: { ...userRes.rows[0], roles: b.roles } });
  } catch (e: any) {
    await client.query('ROLLBACK').catch(() => {});
    if (e?.code === '23505') {
      return res.status(409).json({ error: 'username_taken', message: `Username "${b.username}" is already in use.` });
    }
    throw e;
  } finally {
    client.release();
  }
});

const updateUserSchema = z.object({
  displayName: z.string().min(1).max(200).optional(),
  // omitted = keep; null or '' = clear
  email: z.union([z.string().email(), z.literal('').transform(() => null), z.null()]).optional(),
  isActive: z.boolean().optional(),
  roles: z.array(z.enum(['viewer', 'operator', 'approver', 'admin'])).min(1).optional(),
});

// Update user
adminRouter.put('/users/:id', requireAuth, requireRole('admin'), async (req, res) => {
  const parsed = updateUserSchema.safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: 'invalid_body', details: parsed.error.issues });
  const b = parsed.data;
  if (!z.string().guid().safeParse(req.params.id).success) return res.status(400).json({ error: 'invalid_id' });

  const isSelf = sameUserId(req.auth!.userId, req.params.id);
  if (isSelf && b.isActive === false) {
    return res.status(409).json({ error: 'cannot_deactivate_self', message: 'You cannot deactivate your own account.' });
  }
  if (isSelf && b.roles && !b.roles.includes('admin')) {
    return res.status(409).json({ error: 'cannot_remove_own_admin', message: 'You cannot remove the admin role from your own account.' });
  }

  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    await lockAdminChanges(client);
    const adminsBefore = await countActiveAdmins(client);

    // email: omitted = keep, null = clear
    const { rows } = await client.query(
      `UPDATE users SET
         display_name = COALESCE($2, display_name),
         email = CASE WHEN $5::boolean THEN $3 ELSE email END,
         is_active = COALESCE($4, is_active),
         -- Deactivating revokes the user's sessions for good (re-activation does not revive old tokens).
         token_version = token_version + CASE WHEN $4::boolean IS FALSE AND is_active THEN 1 ELSE 0 END
       WHERE id = $1 RETURNING id, username, display_name, email, is_active`,
      [req.params.id, b.displayName ?? null, b.email ?? null, b.isActive ?? null, b.email !== undefined]
    );
    if (!rows[0]) {
      await client.query('ROLLBACK');
      return res.status(404).json({ error: 'not_found' });
    }

    // API tokens do not carry token_version: revoke them, or reactivating the account would bring them back.
    let apiTokensRevoked = 0;
    if (b.isActive === false) {
      const revoked = await client.query(
        'UPDATE api_tokens SET revoked_at = now() WHERE user_id = $1 AND revoked_at IS NULL AND expires_at > now()',
        [req.params.id]
      );
      apiTokensRevoked = revoked.rowCount ?? 0;
    }

    // Update roles if provided
    if (b.roles) {
      await client.query('DELETE FROM user_roles WHERE user_id = $1', [req.params.id]);
      await client.query(
        `INSERT INTO user_roles (user_id, role_id)
         SELECT $1, id FROM roles WHERE name = ANY($2::text[])
         ON CONFLICT DO NOTHING`,
        [req.params.id, b.roles]
      );
    }

    if (b.isActive === false || b.roles) {
      const refusal = lastAdminRefusal(adminsBefore, await countActiveAdmins(client));
      if (refusal) {
        await client.query('ROLLBACK');
        return res.status(409).json(refusal);
      }
    }

    await createAuditEvent({
      actorUserId: req.auth!.userId,
      action: 'USER_UPDATE',
      entityType: 'user',
      entityId: req.params.id,
      ipAddress: auditIpFromRequest(req),
      metadata: { username: rows[0].username, changes: b, ...(apiTokensRevoked > 0 ? { apiTokensRevoked } : {}) }
    }, client);

    await client.query('COMMIT');
    res.json({ user: rows[0] });
  } catch (e: any) {
    await client.query('ROLLBACK').catch(() => {});
    throw e;
  } finally {
    client.release();
  }
});

// Reset password
adminRouter.post('/users/:id/reset-password', requireAuth, requireRole('admin'), async (req, res) => {
  const bodySchema = z.object({ newPassword: passwordSchema() });
  const parsed = bodySchema.safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: 'invalid_body', message: firstIssueMessage(parsed.error) });
  if (!z.string().guid().safeParse(req.params.id).success) return res.status(400).json({ error: 'invalid_id' });

  const target = await pool.query(
    'SELECT username, password_hash, (password_hash IS NULL AND directory_subject IS NOT NULL) AS is_directory FROM users WHERE id = $1',
    [req.params.id]
  );
  if (!target.rows[0]) return res.status(404).json({ error: 'not_found' });
  // Setting a password on a directory (LDAP) user would turn it into a local account that
  // keeps working even after it is disabled or removed from its groups in the directory.
  if (target.rows[0].is_directory) {
    return res.status(409).json({
      error: 'ldap_user_password',
      message: 'This user signs in through LDAP/Active Directory. Change the password in the directory instead.'
    });
  }

  if (target.rows[0].password_hash && (await verifyPassword(parsed.data.newPassword, target.rows[0].password_hash))) {
    return res.status(400).json({ error: 'password_unchanged', message: 'The new password must differ from the current one.' });
  }

  const passwordHash = await hashPassword(parsed.data.newPassword);
  // Bumping token_version signs the user out everywhere (requireAuth rejects older tokens). Resetting
  // your own password here signs you out too; use "Change password" to keep your session.
  // The user's API tokens are revoked with it: an admin resets a password when the account may be in someone else's
  // hands, and a token minted with the old password would otherwise keep working until it expires.
  const client = await pool.connect();
  let apiTokensRevoked = 0;
  try {
    await client.query('BEGIN');
    const { rowCount } = await client.query(
      'UPDATE users SET password_hash = $2, token_version = token_version + 1 WHERE id = $1',
      [req.params.id, passwordHash]
    );
    if (!rowCount) {
      await client.query('ROLLBACK');
      return res.status(404).json({ error: 'not_found' });
    }
    const revoked = await client.query(
      'UPDATE api_tokens SET revoked_at = now() WHERE user_id = $1 AND revoked_at IS NULL AND expires_at > now()',
      [req.params.id]
    );
    apiTokensRevoked = revoked.rowCount ?? 0;
    await client.query('COMMIT');
  } catch (e) {
    await client.query('ROLLBACK').catch(() => undefined);
    throw e;
  } finally {
    client.release();
  }

  await createAuditEvent({
    actorUserId: req.auth!.userId,
    action: 'USER_PASSWORD_RESET',
    entityType: 'user',
    entityId: req.params.id,
    ipAddress: auditIpFromRequest(req),
    metadata: { username: target.rows[0].username, resetBy: req.auth!.username, apiTokensRevoked }
  });

  res.json({
    ok: true,
    apiTokensRevoked,
    message: apiTokensRevoked > 0
      ? `Password reset successfully. ${apiTokensRevoked} API token${apiTokensRevoked === 1 ? '' : 's'} of this user ${apiTokensRevoked === 1 ? 'was' : 'were'} revoked.`
      : 'Password reset successfully.'
  });
});

/**
 * Tables/columns that reference users(id), read from the catalog so new references are covered too.
 * user_roles is membership, not history, and is removed with the user. Each entry carries a ready
 * EXISTS query (identifiers quoted by PostgreSQL's format()).
 */
async function userReferenceChecks(client: Queryable): Promise<{ ref: string; sql: string }[]> {
  const { rows } = await client.query(
    `SELECT c.conrelid::regclass::text || '.' || a.attname AS ref,
            format('SELECT EXISTS (SELECT 1 FROM %s WHERE %I = $1) AS used', c.conrelid::regclass, a.attname) AS sql
     FROM pg_constraint c
     JOIN pg_attribute a ON a.attrelid = c.conrelid AND a.attnum = c.conkey[1]
     WHERE c.contype = 'f' AND c.confrelid = 'users'::regclass AND array_length(c.conkey, 1) = 1
       AND c.conrelid <> 'user_roles'::regclass
     ORDER BY 1`
  );
  return rows;
}

// Delete user. Only users that left no trace can be deleted: every reference to users(id) is ON DELETE SET
// NULL (or CASCADE for version editors), so deleting a user with history would erase who did, submitted,
// approved or deployed what. Those users get 409 user_in_use: deactivate them instead.
adminRouter.delete('/users/:id', requireAuth, requireRole('admin'), async (req, res) => {
  if (!z.string().guid().safeParse(req.params.id).success) return res.status(400).json({ error: 'invalid_id' });
  // Prevent self-deletion
  if (sameUserId(req.auth!.userId, req.params.id)) {
    return res.status(400).json({ error: 'cannot_delete_self', message: 'You cannot delete your own account.' });
  }

  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    await lockAdminChanges(client);
    const adminsBefore = await countActiveAdmins(client);

    // Lock the row first: a concurrent insert referencing this user waits for us (FK check) and fails after
    // the delete, while everything committed before is seen by the checks below.
    const target = await client.query('SELECT id, username, (password_hash IS NOT NULL) AS is_local FROM users WHERE id = $1 FOR UPDATE', [req.params.id]);
    if (!target.rows[0]) {
      await client.query('ROLLBACK');
      return res.status(404).json({ error: 'not_found' });
    }

    const referencedBy: string[] = [];
    for (const check of await userReferenceChecks(client)) {
      const r = await client.query(check.sql, [req.params.id]);
      if (r.rows[0]?.used) referencedBy.push(check.ref);
    }
    if (referencedBy.length > 0) {
      await client.query('ROLLBACK');
      return res.status(409).json({
        error: 'user_in_use',
        message: 'This user is referenced by audit records, policies or deployments and cannot be deleted without losing that history. Deactivate the user instead.',
        referencedBy
      });
    }

    const { rowCount } = await client.query('DELETE FROM users WHERE id = $1', [req.params.id]);
    if (!rowCount) {
      await client.query('ROLLBACK');
      return res.status(404).json({ error: 'not_found' });
    }

    const refusal = lastAdminRefusal(adminsBefore, await countActiveAdmins(client));
    if (refusal) {
      await client.query('ROLLBACK');
      return res.status(409).json(refusal);
    }

    await createAuditEvent({
      actorUserId: req.auth!.userId,
      action: 'USER_DELETE',
      entityType: 'user',
      entityId: req.params.id,
      ipAddress: auditIpFromRequest(req),
      metadata: { username: target.rows[0].username, authType: target.rows[0].is_local ? 'local' : 'ldap', deletedBy: req.auth!.username }
    }, client);
    await client.query('COMMIT');
    res.json({ ok: true });
  } catch (e: any) {
    await client.query('ROLLBACK').catch(() => {});
    if (e?.code === '23503') {
      return res.status(409).json({
        error: 'user_in_use',
        message: 'This user is referenced by policies, deployments or audit records and cannot be deleted. Deactivate the user instead.'
      });
    }
    throw e;
  } finally {
    client.release();
  }
});
