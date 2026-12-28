import { createHmac } from 'node:crypto';

import { Router, type Request, type Response } from 'express';

import { z } from 'zod';

import { sessionClaims, signJwt } from '../services/jwt.js';
import { requireAuth, requireSession } from '../middleware/auth.js';
import { canonicalLdapUsername, ldapLogin } from '../services/ldap.js';
import { verifyPassword, hashPassword, burnPasswordCheck, needsRehash, passwordSchema, firstIssueMessage } from '../services/password.js';
import { auditIpFromRequest, auditRequest, createAuditEvent } from '../services/audit.js';
import { pool } from '../db/pool.js';
import { env } from '../lib/env.js';
import { rateLimitKey } from '../lib/client-key.js';

export const authRouter = Router();

const loginSchema = z.object({
  username: z.string().min(1).max(512),
  password: z.string().min(1).max(4096)
});

/** Placeholder entity id for audit events without a user row (failed login for an unknown name). */
const NO_ENTITY = '00000000-0000-0000-0000-000000000000';

// ---------------------------------------------------------------------------------------------------------
// Login throttling (in memory, one API instance is the supported topology). Three independent limits, all
// checked and counted BEFORE the password check (a concurrent burst cannot run more checks than the limit):
//
// 1. Per client IP (req.ip, which honours TRUST_PROXY): at most IP_MAX_ATTEMPTS attempts per 15-minute
//    window. A successful login refunds its own attempt only, so a success never clears failures recorded
//    against other usernames from the same address. "Client IP" is the limiter key of lib/client-key.ts in
//    limits 1 and 2: an IPv6 client counts as its /64 (one machine can use any address of its /64, so a
//    limit per full address would never trigger), an IPv4-mapped IPv6 address as the IPv4 address.
// 2. Per (username, client IP) — the strict backoff: after USER_FREE_FAILURES failures every further attempt
//    of that username FROM THAT ADDRESS waits an exponentially growing backoff (30 s, 1 min, ..., at most
//    15 min). It is keyed by address so that an attacker elsewhere cannot lock the real user out: a wrong
//    password from another address never delays the user's own login. A successful login clears it.
// 3. Per username across all addresses (against distributed guessing): at most USER_MAX_FAILURES attempts
//    in a SLIDING 15-minute window (timestamps of individual attempts, not a lock that each attempt
//    extends). Refused (429) attempts are not counted, so a trickle of wrong passwords can never keep the
//    account locked: it takes USER_MAX_FAILURES attempts within 15 minutes, i.e. at least
//    USER_MAX_FAILURES / IP_MAX_ATTEMPTS distinct addresses, to block the username, and the block ends 15
//    minutes after the oldest of them. A successful login refunds its own attempt.
// Usernames are compared case-insensitively whether or not the account exists, so the answer reveals nothing.
// All maps are bounded and pruned.
//
// Password checks (bcrypt, cost 12) of unauthenticated logins are also limited in number: at most
// PASSWORD_CHECK_CONCURRENCY run at once and at most PASSWORD_CHECK_QUEUE_MAX wait; a login beyond that is
// refused at once with 503 server_busy (and not counted against the address or the username), so a flood of
// logins from many addresses cannot occupy the CPU and the thread pool without bound.
// ---------------------------------------------------------------------------------------------------------
export const IP_MAX_ATTEMPTS = 10;
const IP_WINDOW_MS = 15 * 60 * 1000;
export const USER_FREE_FAILURES = 5;
const USER_BACKOFF_BASE_MS = 30 * 1000;
const USER_BACKOFF_MAX_MS = 15 * 60 * 1000;
const USER_ENTRY_TTL_MS = 30 * 60 * 1000;
/** Attempts per username over all addresses in USER_WINDOW_MS (SEGMENTRA_LOGIN_USER_MAX_FAILURES, default 50). */
export const USER_MAX_FAILURES = env.SEGMENTRA_LOGIN_USER_MAX_FAILURES;
export const USER_WINDOW_MS = 15 * 60 * 1000;
const MAX_TRACKED_KEYS = 50_000;

const ipAttempts = new Map<string, { count: number; resetAt: number }>();
/** Key: `${ip}\n${username}`. */
const pairFailures = new Map<string, { failures: number; last: number }>();
/** Key: username; value: attempt timestamps within USER_WINDOW_MS, oldest first, at most USER_MAX_FAILURES. */
const userWindow = new Map<string, number[]>();

export const PASSWORD_CHECK_CONCURRENCY = 8;
export const PASSWORD_CHECK_QUEUE_MAX = 64;
let passwordChecksRunning = 0;
const passwordCheckWaiters: Array<() => void> = [];

/**
 * Take a slot for one login's password check. Returns null at once when PASSWORD_CHECK_QUEUE_MAX logins are
 * already waiting; otherwise resolves (when a slot is free) to the function that gives the slot back
 * (idempotent).
 */
export function acquirePasswordCheckSlot(): Promise<() => void> | null {
  const releaser = () => {
    let released = false;
    return () => {
      if (released) return;
      released = true;
      const next = passwordCheckWaiters.shift();
      if (next) next(); // the slot goes straight to the next waiting login
      else passwordChecksRunning--;
    };
  };
  if (passwordChecksRunning < PASSWORD_CHECK_CONCURRENCY) {
    passwordChecksRunning++;
    return Promise.resolve(releaser());
  }
  if (passwordCheckWaiters.length >= PASSWORD_CHECK_QUEUE_MAX) return null;
  return new Promise((resolve) => passwordCheckWaiters.push(() => resolve(releaser())));
}

function boundMap<K, V>(map: Map<K, V>, max: number) {
  // Map iteration order is insertion order: drop the oldest entries first.
  while (map.size > max) {
    const oldest = map.keys().next();
    if (oldest.done) break;
    map.delete(oldest.value);
  }
}

function loginUserKey(username: string): string {
  return username.trim().toLowerCase().slice(0, 256);
}

function pairKey(ip: string, username: string): string {
  return `${ip}\n${loginUserKey(username)}`;
}

function userBackoffMs(failures: number): number {
  if (failures < USER_FREE_FAILURES) return 0;
  return Math.min(USER_BACKOFF_MAX_MS, USER_BACKOFF_BASE_MS * 2 ** Math.min(failures - USER_FREE_FAILURES, 10));
}

/** Drop timestamps that left the sliding window; returns the remaining list (deleted from the map when empty). */
function liveUserWindow(key: string, now: number): number[] {
  const list = userWindow.get(key);
  if (!list) return [];
  while (list.length && now - list[0] >= USER_WINDOW_MS) list.shift();
  if (!list.length) userWindow.delete(key);
  return list;
}

/** Milliseconds until this IP may try again (0 = allowed now). */
export function ipRetryAfterMs(ip: string, now = Date.now()): number {
  const e = ipAttempts.get(ip);
  if (!e) return 0;
  if (now > e.resetAt) {
    ipAttempts.delete(ip);
    return 0;
  }
  return e.count >= IP_MAX_ATTEMPTS ? e.resetAt - now : 0;
}

/** Milliseconds until this username may be tried again from this address (strict per-address backoff; 0 = allowed now). */
export function userRetryAfterMs(username: string, ip: string, now = Date.now()): number {
  const e = pairFailures.get(pairKey(ip, username));
  if (!e) return 0;
  const wait = e.last + userBackoffMs(e.failures) - now;
  return wait > 0 ? wait : 0;
}

/** Milliseconds until this username may be tried again from anywhere (cross-address sliding window; 0 = allowed now). */
export function userGlobalRetryAfterMs(username: string, now = Date.now()): number {
  const list = liveUserWindow(loginUserKey(username), now);
  if (list.length < USER_MAX_FAILURES) return 0;
  // Allowed again when the oldest attempt that keeps the window full leaves it.
  return Math.max(1, list[list.length - USER_MAX_FAILURES] + USER_WINDOW_MS - now);
}

/** Count one attempt for the IP, the (username, IP) pair and the username before the password is checked. */
export function reserveLoginAttempt(ip: string, username: string, now = Date.now()) {
  const ipEntry = ipAttempts.get(ip);
  if (!ipEntry || now > ipEntry.resetAt) {
    ipAttempts.delete(ip);
    ipAttempts.set(ip, { count: 1, resetAt: now + IP_WINDOW_MS });
    boundMap(ipAttempts, MAX_TRACKED_KEYS);
  } else {
    ipEntry.count++;
  }
  const pk = pairKey(ip, username);
  const pairEntry = pairFailures.get(pk);
  if (!pairEntry || now - pairEntry.last > USER_ENTRY_TTL_MS + userBackoffMs(pairEntry.failures)) {
    pairFailures.delete(pk);
    pairFailures.set(pk, { failures: 1, last: now });
    boundMap(pairFailures, MAX_TRACKED_KEYS);
  } else {
    pairEntry.failures++;
    pairEntry.last = now;
  }
  const uk = loginUserKey(username);
  const list = liveUserWindow(uk, now);
  if (!userWindow.has(uk)) {
    userWindow.set(uk, list);
    boundMap(userWindow, MAX_TRACKED_KEYS);
  }
  list.push(now);
  if (list.length > USER_MAX_FAILURES) list.splice(0, list.length - USER_MAX_FAILURES);
}

/**
 * A successful login: refund this attempt for the IP and the username's cross-address window (other failures
 * stay) and clear the (username, IP) backoff.
 */
export function loginSucceeded(ip: string, username: string, reservedAt?: number) {
  const ipEntry = ipAttempts.get(ip);
  if (ipEntry && ipEntry.count > 0) ipEntry.count--;
  pairFailures.delete(pairKey(ip, username));
  const list = userWindow.get(loginUserKey(username));
  if (list?.length) {
    const i = reservedAt === undefined ? -1 : list.lastIndexOf(reservedAt);
    list.splice(i >= 0 ? i : list.length - 1, 1);
    if (!list.length) userWindow.delete(loginUserKey(username));
  }
}

/** For tests: forget all throttling and collapsed-audit state. */
export function resetLoginThrottleForTests() {
  ipAttempts.clear();
  pairFailures.clear();
  userWindow.clear();
  pwChangeFailures.clear();
  collapsedAudit.clear();
  passwordChecksRunning = 0;
  passwordCheckWaiters.length = 0;
}

// ---------------------------------------------------------------------------------------------------------
// Audit of failed / rate-limited logins, collapsed so brute force cannot flood audit_events: per
// (action, IP, username) the first event is written at once; further ones within COLLAPSE_WINDOW_MS are
// counted in memory and written as ONE row with `count` when the window ends. Rows for the same key are
// therefore at least a minute apart. When too many keys are tracked, new ones share one catch-all key.
// ---------------------------------------------------------------------------------------------------------
export const COLLAPSE_WINDOW_MS = 60 * 1000;
const MAX_COLLAPSE_KEYS = 10_000;
type CollapsedEntry = {
  action: string;
  ip: string | null;
  username: string;
  entityId: string;
  windowStart: number;
  suppressed: number;
  firstSuppressedAt: number | null;
  metadata: Record<string, unknown>;
};
const collapsedAudit = new Map<string, CollapsedEntry>();

function writeAuthEvent(e: { action: string; ip: string | null; entityId: string; metadata: Record<string, unknown> }) {
  return createAuditEvent({ actorUserId: null, action: e.action, entityType: 'user', entityId: e.entityId, ipAddress: e.ip, metadata: e.metadata })
    .catch((err) => {
      // eslint-disable-next-line no-console
      console.error(`[Auth] Could not write audit event ${e.action}:`, err?.message ?? err);
    });
}

function flushCollapsed(entry: CollapsedEntry, now: number, extra = 0) {
  const count = entry.suppressed + extra;
  if (count <= 0) return Promise.resolve();
  const p = writeAuthEvent({
    action: entry.action,
    ip: entry.ip,
    entityId: entry.entityId,
    metadata: {
      ...entry.metadata,
      username: entry.username,
      count,
      collapsed: true,
      firstAt: new Date(entry.firstSuppressedAt ?? now).toISOString(),
      lastAt: new Date(now).toISOString()
    }
  });
  entry.windowStart = now;
  entry.suppressed = 0;
  entry.firstSuppressedAt = null;
  return p;
}

/** Name recorded for an IP-wide block (whatever usernames were tried). */
const ANY_USERNAME = '(any)';
const AUDIT_USERNAME_RE = /^[A-Za-z0-9._@-]{1,64}$/;
let fingerprintKey: Buffer | null = null;

/**
 * The login name as it is written to the audit log (readable by every role). People sometimes type their
 * password into the username field, so the typed text is recorded only when it belongs to an existing account
 * (`known`) or looks like a username (the character set of admin.ts usernameSchema, at most 64 characters).
 * Anything else becomes "(invalid username)" plus a short keyed fingerprint (HMAC with a key derived from
 * JWT_SECRET: the same text gives the same fingerprint, so repeated attempts can be correlated, but the text
 * cannot be recovered or guessed-and-confirmed from the audit log).
 */
export function auditLoginName(username: string, known = false): string {
  const name = username.trim();
  if (known) return name.slice(0, 128);
  if (AUDIT_USERNAME_RE.test(name)) return name;
  fingerprintKey ??= createHmac('sha256', env.JWT_SECRET).update('segmentra login name fingerprint v1').digest();
  const fp = createHmac('sha256', fingerprintKey).update(name.toLowerCase(), 'utf8').digest('hex').slice(0, 8);
  return `(invalid username) #${fp}`;
}

/** Record LOGIN_FAILED / LOGIN_RATE_LIMITED (collapsed per IP + username + minute). Never throws. */
export async function auditCollapsedLoginEvent(
  action: 'LOGIN_FAILED' | 'LOGIN_RATE_LIMITED',
  req: { ip?: string | null },
  username: string,
  metadata: Record<string, unknown>,
  entityId: string = NO_ENTITY,
  now = Date.now()
): Promise<void> {
  const ip = auditIpFromRequest(req);
  // The typed name is kept only for an existing account (entityId) or when it looks like a username.
  let name = username === ANY_USERNAME ? username : auditLoginName(username, entityId !== NO_ENTITY);
  // A username that is backed off is collapsed per username whatever address the attempts come from (a
  // distributed attack on one account gives one row per minute; the row keeps the first address and the
  // metadata the last one).
  const perUsername = action === 'LOGIN_RATE_LIMITED' && metadata.scope === 'username';
  if (perUsername) metadata = { ...metadata, lastIp: ip };
  let key = `${action}|${perUsername ? '' : ip ?? ''}|${name.toLowerCase()}`;
  if (!collapsedAudit.has(key) && collapsedAudit.size >= MAX_COLLAPSE_KEYS) {
    key = `${action}|*|*`;
    name = '(many)';
    entityId = NO_ENTITY;
  }
  const entry = collapsedAudit.get(key);
  if (!entry) {
    collapsedAudit.set(key, { action, ip: key.endsWith('|*|*') ? null : ip, username: name, entityId, windowStart: now, suppressed: 0, firstSuppressedAt: null, metadata });
    await writeAuthEvent({ action, ip: key.endsWith('|*|*') ? null : ip, entityId, metadata: { ...metadata, username: name, count: 1 } });
    return;
  }
  entry.metadata = metadata;
  entry.entityId = entityId;
  if (now - entry.windowStart < COLLAPSE_WINDOW_MS) {
    if (entry.suppressed === 0) entry.firstSuppressedAt = now;
    entry.suppressed++;
    return;
  }
  // The window ended before the timer flushed it: write the suppressed attempts plus this one.
  if (entry.suppressed === 0) entry.firstSuppressedAt = now;
  await flushCollapsed(entry, now, 1);
}

/**
 * Write rows for windows that ended; forget idle keys. Called by the timer below (exported for tests) and, with
 * `{ all: true }` (every suppressed count, open windows included), by the API's shutdown handler.
 */
export async function flushCollapsedLoginAudit(now = Date.now(), opts: { all?: boolean } = {}) {
  const writes: Promise<unknown>[] = [];
  for (const [key, entry] of collapsedAudit) {
    if (!opts.all && now - entry.windowStart < COLLAPSE_WINDOW_MS) continue;
    if (entry.suppressed > 0) writes.push(flushCollapsed(entry, now));
    else collapsedAudit.delete(key);
  }
  await Promise.all(writes);
}

// change-password: wrong current passwords per user (a stolen token must not allow guessing the password).
export const PW_CHANGE_MAX_FAILURES = 5;
const PW_CHANGE_WINDOW_MS = 15 * 60 * 1000;
const pwChangeFailures = new Map<string, { count: number; resetAt: number }>();

// Periodically prune expired entries so the maps can't grow without bound, and flush collapsed audit rows.
setInterval(() => {
  const now = Date.now();
  for (const [ip, entry] of ipAttempts) {
    if (now > entry.resetAt) ipAttempts.delete(ip);
  }
  for (const [key, entry] of pairFailures) {
    if (now - entry.last > USER_ENTRY_TTL_MS + userBackoffMs(entry.failures)) pairFailures.delete(key);
  }
  for (const key of [...userWindow.keys()]) liveUserWindow(key, now);
  for (const [key, entry] of pwChangeFailures) {
    if (now > entry.resetAt) pwChangeFailures.delete(key);
  }
  void flushCollapsedLoginAudit(now);
}, 15 * 1000).unref();

// Generic error message to prevent username/account enumeration
const GENERIC_LOGIN_ERROR = 'Invalid username or password';

function ldapFailureReason(message: string): string {
  if (message === 'ldap_not_configured' || message === 'invalid_credentials' || /invalid ?credentials/i.test(message)) return 'invalid_credentials';
  return 'ldap_error';
}

authRouter.post('/login', async (req, res) => {
  const parsed = loginSchema.safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: 'invalid_body' });

  // Limiter key, not the address itself: IPv6 clients are counted per /64 (the audit events keep the real address).
  const clientIp = rateLimitKey(req.ip || req.socket?.remoteAddress);
  const { username, password } = parsed.data;

  // Throttling is checked and the attempt counted before any password work (see above).
  const ipWait = ipRetryAfterMs(clientIp);
  const pairWait = ipWait ? 0 : userRetryAfterMs(username, clientIp);
  const userWait = ipWait || pairWait ? 0 : userGlobalRetryAfterMs(username);
  if (ipWait || pairWait || userWait) {
    // An IP-wide block is collapsed per IP (whatever usernames are sprayed), a (username, IP) backoff per
    // IP + username, the cross-address username limit per username.
    const scope = ipWait ? 'ip' : pairWait ? 'username_ip' : 'username';
    await auditCollapsedLoginEvent(
      'LOGIN_RATE_LIMITED', req, ipWait ? ANY_USERNAME : username,
      ipWait ? { scope, lastUsername: auditLoginName(username) } : { scope }
    );
    const seconds = Math.max(1, Math.ceil((ipWait || pairWait || userWait) / 1000));
    res.setHeader?.('Retry-After', String(seconds));
    return res.status(429).json({
      error: 'too_many_attempts',
      message: ipWait
        ? 'Too many failed login attempts. Please try again in 15 minutes.'
        : `Too many failed login attempts for this account. Please try again in ${seconds} seconds.`
    });
  }
  // At most PASSWORD_CHECK_CONCURRENCY password checks at once (see above). Refused before the attempt is counted.
  const slot = acquirePasswordCheckSlot();
  if (!slot) {
    res.setHeader?.('Retry-After', '2');
    return res.status(503).json({ error: 'server_busy', message: 'Too many logins are being checked right now. Please try again in a few seconds.' });
  }
  const reservedAt = Date.now();
  reserveLoginAttempt(clientIp, username, reservedAt);
  const releaseSlot = await slot;
  try {
    return await completeLogin(req, res, { username, password, clientIp, reservedAt, releaseSlot });
  } finally {
    releaseSlot();
  }
});

/** The login after throttling: local password check, then the directory. `releaseSlot` ends the password-check slot. */
async function completeLogin(
  req: Request,
  res: Response,
  ctx: { username: string; password: string; clientIp: string; reservedAt: number; releaseSlot: () => void }
) {
  const { username, password, clientIp, reservedAt, releaseSlot } = ctx;

  const fail = async (reason: string, entityId?: string, method: 'local' | 'ldap' = 'local') => {
    await auditCollapsedLoginEvent('LOGIN_FAILED', req, username, { reason, method }, entityId);
    return res.status(401).json({ error: 'invalid_credentials', message: GENERIC_LOGIN_ERROR });
  };
  const succeeded = async (user: { id: string; username: string }, method: 'local' | 'ldap') => {
    loginSucceeded(clientIp, username, reservedAt);
    await createAuditEvent({
      actorUserId: user.id,
      action: 'LOGIN_SUCCESS',
      entityType: 'user',
      entityId: user.id,
      ipAddress: auditIpFromRequest(req),
      metadata: { username: user.username, method }
    }).catch((err) => {
      // eslint-disable-next-line no-console
      console.error('[Auth] Could not write audit event LOGIN_SUCCESS:', err?.message ?? err);
    });
  };

  // First, try local authentication (users with password_hash)
  const localUserRes = await pool.query(
    `SELECT u.id, u.username, u.display_name, u.email, u.password_hash, u.is_active, u.token_version
     FROM users u
     WHERE u.username=$1 AND u.password_hash IS NOT NULL`,
    [username]
  );

  if (localUserRes.rows.length > 0) {
    const user = localUserRes.rows[0];

    // All failure cases return the same generic error to prevent enumeration. The password is checked
    // before is_active so a disabled account answers in the same time as a wrong password.
    const passwordValid = await verifyPassword(password, user.password_hash);
    releaseSlot();
    if (!passwordValid) return fail('invalid_credentials', user.id);
    if (!user.is_active) return fail('account_disabled', user.id);

    // Update last login (and bring a hash made with an older bcrypt cost up to the current one)
    if (needsRehash(user.password_hash)) {
      const rehashed = await hashPassword(password);
      await pool.query(`UPDATE users SET last_login_at=now(), password_hash=$2 WHERE id=$1 AND password_hash=$3`, [user.id, rehashed, user.password_hash]);
    } else {
      await pool.query(`UPDATE users SET last_login_at=now() WHERE id=$1`, [user.id]);
    }

    // Get user roles
    const roleRows = await pool.query(
      `SELECT r.name
       FROM user_roles ur
       JOIN roles r ON r.id = ur.role_id
       WHERE ur.user_id=$1`,
      [user.id]
    );
    const roles = roleRows.rows.map((r) => r.name);
    if (roles.length === 0) {
      // No roles = can't use the app, but don't reveal account exists
      return fail('no_roles', user.id);
    }

    await succeeded(user, 'local');
    const token = signJwt({ sub: user.username, roles, uid: user.id, tv: Number(user.token_version ?? 0) });
    return res.json({ token, user: { id: user.id, username: user.username, display_name: user.display_name, email: user.email }, roles });
  }

  // No local user with that name: spend the same bcrypt work as a real password check, so the response
  // time does not reveal which usernames exist locally (LDAP, when configured, adds its own latency).
  await burnPasswordCheck(password);
  // The directory login that follows is network I/O with its own timeouts: it does not hold a password-check slot.
  releaseSlot();

  // If no local user, try LDAP authentication
  let ldap: Awaited<ReturnType<typeof ldapLogin>>;
  try {
    ldap = await ldapLogin({ username, password });
  } catch (e: any) {
    // All LDAP failures return generic error — no enumeration
    // eslint-disable-next-line no-console
    console.error('[Auth] Login failed:', e.message);
    return fail(ldapFailureReason(String(e?.message ?? '')), undefined, 'ldap');
  }
  // Directory usernames are case-insensitive: the account is stored under the canonical (lower-cased)
  // name and found case-insensitively, so "JDoe" and "jdoe" never become two Segmentra users.
  const canonicalUsername = canonicalLdapUsername(username);
  const directorySubject = String(ldap.directorySubject);

  // Map AD groups -> Segmentra roles. DNs are case-insensitive and may differ in spacing
  // around ',' / '=' (e.g. "CN=Admins, OU=Groups" vs "cn=admins,ou=groups"), so normalize both sides.
  const { rows: roleRows } = await pool.query(
    `SELECT DISTINCT r.name
     FROM ad_group_role_map m
     JOIN roles r ON r.id = m.role_id
     WHERE lower(regexp_replace(trim(m.ad_group_dn), '\\s*([,=])\\s*', '\\1', 'g')) IN (
       SELECT lower(regexp_replace(trim(g), '\\s*([,=])\\s*', '\\1', 'g')) FROM unnest($1::text[]) AS g
     )`,
    [ldap.groups]
  );
  const roles = roleRows.map((r) => r.name);

  const ip = auditIpFromRequest(req);
  const client = await pool.connect();
  let userRow: { id: string; username: string; display_name: string | null; email: string | null; token_version: number } | null = null;
  let outcome: 'ok' | 'no_roles' | 'local_collision' = 'ok';
  let failedUserId: string | undefined;
  try {
    await client.query('BEGIN');
    // Existing account: by case-insensitive username (a local account first, so it is never shadowed; then the exact canonical name, then
    // the most recently used), else by directory subject (same directory user under another login name).
    const existingRes = await client.query(
      `SELECT id, username, password_hash
       FROM users
       WHERE lower(username) = $1
       ORDER BY (password_hash IS NOT NULL) DESC, (username = $1) DESC, last_login_at DESC NULLS LAST, created_at
       LIMIT 1
       FOR UPDATE`,
      [canonicalUsername]
    );
    let existing = existingRes.rows[0] as { id: string; username: string; password_hash: string | null } | undefined;
    if (!existing) {
      const bySubject = await client.query(
        `SELECT id, username, password_hash FROM users
         WHERE directory_subject = $1 AND password_hash IS NULL
         ORDER BY last_login_at DESC NULLS LAST LIMIT 1 FOR UPDATE`,
        [directorySubject]
      );
      existing = bySubject.rows[0];
    }

    const previousRoles: string[] = existing && !existing.password_hash
      ? (await client.query(
          `SELECT r.name FROM user_roles ur JOIN roles r ON r.id = ur.role_id WHERE ur.user_id=$1 ORDER BY r.name`,
          [existing.id]
        )).rows.map((r: { name: string }) => r.name)
      : [];
    const newRoles = [...roles].sort();
    const rolesChanged = previousRoles.join(',') !== newRoles.join(',');

    if (existing?.password_hash) {
      // A local account with the same name (any case): never let a directory login take it over.
      outcome = 'local_collision';
      failedUserId = existing.id;
    } else if (roles.length === 0) {
      // The user no longer maps to any role: revoke what an earlier login granted (roles and live tokens).
      outcome = 'no_roles';
      if (existing) {
        failedUserId = existing.id;
        await client.query(`DELETE FROM user_roles WHERE user_id=$1`, [existing.id]);
        await client.query(`UPDATE users SET token_version = token_version + 1 WHERE id=$1`, [existing.id]);
        if (rolesChanged) {
          await createAuditEvent({
            actorUserId: null, action: 'LDAP_ROLES_SYNCED', entityType: 'user', entityId: existing.id, ipAddress: ip,
            metadata: { username: existing.username, oldRoles: previousRoles, newRoles, sessionsRevoked: true }
          }, client);
        }
      }
    } else {
      let provisioned = false;
      if (existing) {
        // Keep the account's name when it was found by subject under a different login name; otherwise
        // rewrite it to the canonical form. directory_subject is rewritten too (older releases stored a
        // mangled objectGUID string).
        const newName = existing.username.toLowerCase() === canonicalUsername ? canonicalUsername : existing.username;
        const upd = await client.query(
          `UPDATE users SET username=$2, display_name=$3, email=$4, directory_subject=$5, last_login_at=now()
           WHERE id=$1
           RETURNING id, username, display_name, email, token_version`,
          [existing.id, newName, ldap.displayName, ldap.email, directorySubject]
        );
        userRow = upd.rows[0];
      } else {
        const ins = await client.query(
          `INSERT INTO users (username, display_name, email, directory_subject, last_login_at)
           VALUES ($1, $2, $3, $4, now())
           RETURNING id, username, display_name, email, token_version`,
          [canonicalUsername, ldap.displayName, ldap.email, directorySubject]
        );
        userRow = ins.rows[0];
        provisioned = true;
      }

      // Sync user_roles
      await client.query(`DELETE FROM user_roles WHERE user_id=$1`, [userRow!.id]);
      await client.query(
        `INSERT INTO user_roles (user_id, role_id) SELECT $1, id FROM roles WHERE name = ANY($2::text[])`,
        [userRow!.id, roles]
      );
      if (provisioned) {
        await createAuditEvent({
          actorUserId: null, action: 'LDAP_USER_PROVISIONED', entityType: 'user', entityId: userRow!.id, ipAddress: ip,
          metadata: { username: userRow!.username, directorySubject, roles: newRoles }
        }, client);
      } else if (rolesChanged) {
        await createAuditEvent({
          actorUserId: null, action: 'LDAP_ROLES_SYNCED', entityType: 'user', entityId: userRow!.id, ipAddress: ip,
          metadata: { username: userRow!.username, oldRoles: previousRoles, newRoles }
        }, client);
      }
    }
    await client.query('COMMIT');
  } catch (e: any) {
    await client.query('ROLLBACK').catch(() => {});
    if (e?.code === '23505') {
      // eslint-disable-next-line no-console
      console.error('[Auth] LDAP login failed: username collides with an existing account');
      client.release();
      return fail('local_collision', undefined, 'ldap');
    }
    client.release();
    throw e;
  }
  client.release();

  if (outcome !== 'ok' || !userRow) {
    // eslint-disable-next-line no-console
    console.error(`[Auth] LDAP login refused for "${canonicalUsername}": ${outcome === 'no_roles' ? 'no mapped roles' : 'a local account with this name exists'}`);
    return fail(outcome === 'ok' ? 'ldap_error' : outcome, failedUserId, 'ldap');
  }

  // A deactivated directory user must not get a token
  const active = await pool.query(`SELECT is_active FROM users WHERE id=$1`, [userRow.id]);
  if (active.rows[0] && active.rows[0].is_active === false) {
    return fail('account_disabled', userRow.id, 'ldap');
  }

  await succeeded(userRow, 'ldap');
  const { token_version: ldapTv, ...ldapUser } = userRow;
  // Directory sessions are short-lived (SEGMENTRA_LDAP_TOKEN_TTL_MINUTES): roles are only re-synced at login.
  const token = signJwt({ sub: ldapUser.username, roles, uid: ldapUser.id, tv: Number(ldapTv ?? 0) }, { directory: true });
  return res.json({ token, user: ldapUser, roles });
}

/**
 * Logout revokes the session server-side: with a valid token it bumps users.token_version, which
 * invalidates ALL of that user's tokens (every browser/session), not only this one. Without a (valid)
 * token it is a no-op, so a client can always call it before dropping its token.
 */
authRouter.post('/logout', async (req, res) => {
  const m = (req.header('authorization') ?? '').match(/^Bearer\s+(.+)$/i);
  const claims = m ? sessionClaims(m[1]) : null;
  if (claims) {
    const upd = await pool.query(
      `UPDATE users SET token_version = token_version + 1 WHERE id::text = $1 AND username = $2 AND token_version = $3`,
      [claims.uid, claims.sub, claims.tv]
    );
    if (upd.rowCount) {
      await createAuditEvent({
        actorUserId: claims.uid, action: 'LOGOUT', entityType: 'user', entityId: claims.uid, ipAddress: auditIpFromRequest(req),
        metadata: { username: claims.sub, sessionsRevoked: true }
      }).catch((err) => {
        // eslint-disable-next-line no-console
        console.error('[Auth] Could not write audit event LOGOUT:', err?.message ?? err);
      });
    }
  }
  return res.json({ ok: true });
});

authRouter.get('/me', requireAuth, async (req, res) => {
  const { rows } = await pool.query(`SELECT id, username, display_name, email FROM users WHERE id=$1`, [
    req.auth!.userId
  ]);
  return res.json({ user: rows[0] ?? null, roles: req.auth!.roles });
});

const changePasswordSchema = z.object({
  currentPassword: z.string().min(1).max(4096),
  newPassword: passwordSchema()
});

authRouter.post('/change-password', requireAuth, requireSession, async (req, res) => {
  const parsed = changePasswordSchema.safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: 'invalid_body', message: firstIssueMessage(parsed.error) });

  const { currentPassword, newPassword } = parsed.data;

  // Check if user has a local password (password_hash)
  const userRes = await pool.query(
    `SELECT id, username, password_hash, token_version FROM users WHERE id=$1`,
    [req.auth!.userId]
  );

  if (userRes.rows.length === 0) {
    return res.status(404).json({ error: 'user_not_found' });
  }

  const user = userRes.rows[0];

  // If user doesn't have a password_hash, they're LDAP-only and can't change password here
  if (!user.password_hash) {
    return res.status(400).json({ error: 'ldap_user_cannot_change_password' });
  }

  // Throttle wrong current passwords per user (counted before the check, so a burst is limited too).
  const now = Date.now();
  let attempts = pwChangeFailures.get(user.id);
  if (attempts && now > attempts.resetAt) {
    pwChangeFailures.delete(user.id);
    attempts = undefined;
  }
  if (attempts && attempts.count >= PW_CHANGE_MAX_FAILURES) {
    await auditCollapsedLoginEvent('LOGIN_RATE_LIMITED', req, user.username, { scope: 'change_password' }, user.id);
    res.setHeader?.('Retry-After', String(Math.max(1, Math.ceil((attempts.resetAt - now) / 1000))));
    return res.status(429).json({ error: 'too_many_attempts', message: 'Too many wrong current passwords. Please try again in 15 minutes.' });
  }
  if (!attempts) pwChangeFailures.set(user.id, { count: 1, resetAt: now + PW_CHANGE_WINDOW_MS });
  else attempts.count++;

  // Verify current password
  const passwordValid = await verifyPassword(currentPassword, user.password_hash);
  if (!passwordValid) {
    return res.status(401).json({ error: 'invalid_current_password', message: 'The current password is wrong.' });
  }
  pwChangeFailures.delete(user.id);

  if (newPassword === currentPassword || (await verifyPassword(newPassword, user.password_hash))) {
    return res.status(400).json({ error: 'password_unchanged', message: 'The new password must differ from the current one.' });
  }

  // Hash and update new password
  const newPasswordHash = await hashPassword(newPassword);

  // Bumping token_version revokes every existing session of this user (a stolen token stops working);
  // the caller gets a fresh token so this session continues.
  // Only over the password that was checked above: an admin reset or deactivation that landed while the hashes were
  // computed wins, or whoever holds the old password would keep the account.
  const upd = await pool.query(
    `UPDATE users SET password_hash=$1, token_version = token_version + 1
      WHERE id=$2 AND password_hash=$3 AND token_version=$4 AND is_active = true
      RETURNING token_version`,
    [newPasswordHash, user.id, user.password_hash, user.token_version]
  );
  if (!upd.rows[0]) {
    return res.status(409).json({ error: 'account_changed', message: 'Your account was changed while the password was being updated, so it was not changed here. Sign in again.' });
  }
  await auditRequest(req, {
    action: 'PASSWORD_CHANGE', entityType: 'user', entityId: user.id,
    metadata: { username: user.username, sessionsRevoked: true }
  }).catch((err) => {
    // eslint-disable-next-line no-console
    console.error('[Auth] Could not write audit event PASSWORD_CHANGE:', err?.message ?? err);
  });
  const token = signJwt({ sub: user.username, roles: req.auth!.roles, uid: user.id, tv: Number(upd.rows[0].token_version) });

  return res.json({ ok: true, token });
});
