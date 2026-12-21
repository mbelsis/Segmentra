import { useEffect, useState } from 'react';

import { getToken } from '../lib/auth';

const WARN_BEFORE_MS = 5 * 60 * 1000;

/** Expiry time (ms) from the session token's `exp` claim; null when it cannot be read. */
function tokenExpiry(token: string | null): number | null {
  if (!token) return null;
  try {
    const part = token.split('.')[1];
    if (!part) return null;
    const b64 = part.replace(/-/g, '+').replace(/_/g, '/');
    const claims = JSON.parse(atob(b64.padEnd(b64.length + ((4 - (b64.length % 4)) % 4), '=')));
    return typeof claims?.exp === 'number' ? claims.exp * 1000 : null;
  } catch {
    return null;
  }
}

/**
 * Warns a few minutes before the session ends: the first request after that sends the browser to the login page and
 * anything typed but not saved is lost. The session is not extended here; its lifetime is set on the server.
 */
export function SessionExpiryBanner() {
  const [endsAt, setEndsAt] = useState<number | null>(null);

  useEffect(() => {
    const check = () => {
      const exp = tokenExpiry(getToken());
      const left = exp === null ? null : exp - Date.now();
      setEndsAt(exp !== null && left !== null && left > 0 && left <= WARN_BEFORE_MS ? exp : null);
    };
    check();
    const t = setInterval(check, 20000);
    return () => clearInterval(t);
  }, []);

  if (endsAt === null) return null;
  return (
    <div role="alert" style={{ padding: '8px 14px', marginBottom: 12, background: '#fff3cd', border: '1px solid #e8cf8f', borderRadius: 6, fontSize: '13px', color: '#5c4633' }}>
      Your session ends at {new Date(endsAt).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}. Save your work now: after that you have to sign in again, and anything not saved is lost.
    </div>
  );
}
