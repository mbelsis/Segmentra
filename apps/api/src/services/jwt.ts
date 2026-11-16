import jwt from 'jsonwebtoken';

import { env } from '../lib/env.js';

export type JwtClaims = {
  /** Username (informational; requireAuth checks it against the user row). */
  sub: string;
  roles: string[];
  /** User id (users.id). Tokens without it are rejected. */
  uid: string;
  /** users.token_version at issue time; bumped on password change/reset and logout to revoke sessions. */
  tv: number;
};

/** Session lifetime of local accounts. */
export const LOCAL_TOKEN_TTL_SECONDS = 12 * 60 * 60;

/**
 * Session lifetime of directory (LDAP) accounts: SEGMENTRA_LDAP_TOKEN_TTL_MINUTES, default 60. Roles and
 * the account state are re-read from the directory only at login, so a user removed or disabled in the
 * directory keeps access until the token expires; a short lifetime bounds that window.
 */
export function ldapTokenTtlSeconds(): number {
  return env.SEGMENTRA_LDAP_TOKEN_TTL_MINUTES * 60;
}

export function signJwt(claims: JwtClaims, opts: { directory?: boolean } = {}): string {
  const expiresIn = opts.directory ? ldapTokenTtlSeconds() : LOCAL_TOKEN_TTL_SECONDS;
  return jwt.sign(claims, env.JWT_SECRET, { algorithm: 'HS256', expiresIn });
}

export function verifyJwt(token: string): JwtClaims {
  return jwt.verify(token, env.JWT_SECRET, { algorithms: ['HS256'] }) as JwtClaims;
}

/** Claims of a verified token that carries the session fields (uid, tv); null otherwise. */
export function sessionClaims(token: string): JwtClaims | null {
  let claims: any;
  try {
    claims = verifyJwt(token);
  } catch {
    return null;
  }
  if (!claims || typeof claims.sub !== 'string' || typeof claims.uid !== 'string' || !Number.isInteger(claims.tv)) return null;
  return claims as JwtClaims;
}
