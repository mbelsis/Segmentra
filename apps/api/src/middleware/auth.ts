import type { NextFunction, Request, Response } from 'express';

import { pool } from '../db/pool.js';
import { API_TOKEN_TOUCH_INTERVAL_SECONDS, hashApiToken, isApiToken } from '../services/api-tokens.js';
import { sessionClaims } from '../services/jwt.js';

export type AuthUser = {
  username: string;
  roles: string[];
  userId: string | null;
  /** users.token_version of the session (set by requireAuth). */
  tokenVersion?: number;
  /** Set when the request was authenticated with a personal API token (api_tokens.id) instead of a session. */
  apiTokenId?: string;
  apiTokenScope?: 'full' | 'read_only';
};

declare global {
  // eslint-disable-next-line @typescript-eslint/no-namespace
  namespace Express {
    // eslint-disable-next-line @typescript-eslint/consistent-type-definitions
    interface Request {
      auth?: AuthUser;
    }
  }
}

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/**
 * Validate the bearer token and load the user LIVE from the database: by id (claim `uid`), which must
 * still be active, carry the same username (`sub`) and the same token_version (`tv`). Bumping
 * users.token_version (password change / reset, logout) therefore revokes all of the user's tokens, and
 * a token never survives deleting and re-creating a user with the same name. Roles always come from the
 * database, never from the token. Tokens issued before uid/tv existed are rejected (one forced re-login).
 */
export function requireAuth(req: Request, res: Response, next: NextFunction) {
  // Several routers are mounted on the same prefix and each starts with requireAuth: a request that an earlier one
  // already authenticated is not looked up again (req.auth is only ever set below).
  if (req.auth) return next();
  const h = req.header('authorization') ?? '';
  const m = h.match(/^Bearer\s+(.+)$/i);
  if (!m) return res.status(401).json({ error: 'missing_token' });

  if (isApiToken(m[1])) return apiTokenAuth(m[1], req, res, next);

  const claims = sessionClaims(m[1]);
  if (!claims || !UUID_RE.test(claims.uid)) return res.status(401).json({ error: 'invalid_token' });

  pool.query(
    `SELECT u.id, u.username, u.is_active, u.token_version,
            COALESCE(array_agg(r.name) FILTER (WHERE r.name IS NOT NULL), '{}') AS roles
     FROM users u
     LEFT JOIN user_roles ur ON ur.user_id = u.id
     LEFT JOIN roles r ON r.id = ur.role_id
     WHERE u.id = $1
     GROUP BY u.id`,
    [claims.uid]
  ).then(({ rows }) => {
    const u = rows[0];
    if (!u || u.username !== claims.sub || Number(u.token_version) !== claims.tv) {
      return res.status(401).json({ error: 'invalid_token' });
    }
    if (!u.is_active) return res.status(401).json({ error: 'user_disabled' });
    req.auth = { username: u.username, roles: u.roles, userId: u.id, tokenVersion: Number(u.token_version) };
    return next();
  }).catch(() => {
    return res.status(500).json({ error: 'auth_check_failed' });
  });
}

const READ_METHODS = new Set(['GET', 'HEAD', 'OPTIONS']);

/**
 * Paths no API token may call, whatever its user's roles: user, role, LDAP and system administration, SSH credentials,
 * and the account's own credentials (password, API tokens). These need a person signed in at a browser, so a leaked
 * automation token cannot create accounts, read out which credentials exist or mint further tokens.
 */
export const API_TOKEN_DENIED_PATH = /^\/api\/(admin|ssh-credentials|auth\/tokens|auth\/change-password)(\/|\?|$)/i;

/**
 * Personal API token (services/api-tokens.ts): looked up by its SHA-256, it must not be revoked or expired and its user
 * must be active. Roles are the user's current roles; a 'read_only' token acts as a viewer and may only send read
 * requests. Unknown, revoked and expired tokens all answer `invalid_token`. Administration paths are refused outright
 * (API_TOKEN_DENIED_PATH).
 */
/**
 * The paths a request can be routed by. `originalUrl` alone is not enough: a request line in absolute form
 * (`GET http://host/api/admin/users`) keeps the scheme and host there while Express still routes it by path, so the
 * deny-list is checked against the parsed path (baseUrl + path) and against originalUrl without its scheme and host.
 */
export function requestPaths(req: Pick<Request, 'originalUrl' | 'baseUrl' | 'path'>): string[] {
  const paths: string[] = [];
  const original = String(req.originalUrl ?? '');
  paths.push(original.replace(/^[a-z][a-z0-9+.-]*:\/\/[^/?#]*/i, '') || '/');
  if (typeof req.path === 'string') paths.push(`${req.baseUrl ?? ''}${req.path}`);
  return paths;
}

function apiTokenAuth(token: string, req: Request, res: Response, next: NextFunction) {
  if (requestPaths(req).some((p) => API_TOKEN_DENIED_PATH.test(p))) {
    return res.status(403).json({ error: 'session_required', message: 'this action needs a signed-in session, not an API token' });
  }
  pool.query(
    `SELECT t.id AS token_id, t.scope, t.last_used_at, u.id, u.username, u.is_active, u.token_version,
            COALESCE(array_agg(r.name) FILTER (WHERE r.name IS NOT NULL), '{}') AS roles
       FROM api_tokens t
       JOIN users u ON u.id = t.user_id
       LEFT JOIN user_roles ur ON ur.user_id = u.id
       LEFT JOIN roles r ON r.id = ur.role_id
      WHERE t.token_hash = $1 AND t.revoked_at IS NULL AND t.expires_at > now()
      GROUP BY t.id, u.id`,
    [hashApiToken(token)]
  ).then(({ rows }) => {
    const u = rows[0];
    if (!u) return res.status(401).json({ error: 'invalid_token' });
    if (!u.is_active) return res.status(401).json({ error: 'user_disabled' });
    const readOnly = u.scope === 'read_only';
    if (readOnly && !READ_METHODS.has(req.method)) {
      return res.status(403).json({ error: 'read_only_token', message: 'this API token is read-only' });
    }
    const roles: string[] = readOnly ? (u.roles.length > 0 ? ['viewer'] : []) : u.roles;
    req.auth = { username: u.username, roles, userId: u.id, tokenVersion: Number(u.token_version), apiTokenId: u.token_id, apiTokenScope: readOnly ? 'read_only' : 'full' };
    const last = u.last_used_at ? new Date(u.last_used_at).getTime() : 0;
    if (Date.now() - last > API_TOKEN_TOUCH_INTERVAL_SECONDS * 1000) {
      void pool.query(`UPDATE api_tokens SET last_used_at = now() WHERE id = $1`, [u.token_id]).catch(() => undefined);
    }
    return next();
  }).catch(() => {
    return res.status(500).json({ error: 'auth_check_failed' });
  });
}

/**
 * For actions that need a person at a browser: refuses requests authenticated with an API token (managing API tokens,
 * changing the password), so a leaked token cannot mint further credentials or lock its owner out.
 */
export function requireSession(req: Request, res: Response, next: NextFunction) {
  if (!req.auth) return res.status(401).json({ error: 'missing_token' });
  if (req.auth.apiTokenId) return res.status(403).json({ error: 'session_required', message: 'this action needs a signed-in session, not an API token' });
  return next();
}

export function requireRole(...roles: string[]) {
  return (req: Request, res: Response, next: NextFunction) => {
    if (!req.auth) return res.status(401).json({ error: 'missing_token' });
    const ok = req.auth.roles.some((r) => roles.includes(r));
    if (!ok) {
      // eslint-disable-next-line no-console
      console.warn(`[RBAC] Denied: user=${req.auth.username} roles=[${req.auth.roles}] needed=[${roles}] path=${req.method} ${req.originalUrl}`);
      return res.status(403).json({ error: 'forbidden' });
    }
    return next();
  };
}



