const TOKEN_KEY = 'segmentra_token';

export function getToken(): string | null {
  return localStorage.getItem(TOKEN_KEY);
}

export function setToken(token: string) {
  localStorage.setItem(TOKEN_KEY, token);
}

export function clearToken() {
  localStorage.removeItem(TOKEN_KEY);
}

/** Claims of a session token (not verified; the API does that). Null when it cannot be read. */
export function tokenClaims(token: string | null): { sub?: unknown; exp?: unknown } | null {
  const part = token?.split('.')[1];
  if (!part) return null;
  try {
    const b64 = part.replace(/-/g, '+').replace(/_/g, '/');
    return JSON.parse(atob(b64.padEnd(b64.length + ((4 - (b64.length % 4)) % 4), '=')));
  } catch {
    return null;
  }
}

/** True when both tokens belong to the same user (for example the fresh token after a password change). */
export function sameTokenUser(a: string | null, b: string | null): boolean {
  const sub = tokenClaims(a)?.sub;
  return sub !== undefined && sub === tokenClaims(b)?.sub;
}
