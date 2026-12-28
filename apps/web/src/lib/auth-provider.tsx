import { useCallback, useEffect, useRef, useState } from 'react';
import type { ReactNode } from 'react';
import { api, isApiError } from './api';
import { getToken, sameTokenUser } from './auth';
import { AuthContext } from './auth-context';

const AUTH_RETRY_MS = 3000;

export function AuthProvider({ children }: { children: ReactNode }) {
  const [state, setState] = useState<{ username: string; roles: string[]; loading: boolean }>({ username: '', roles: [], loading: true });
  const [refreshCounter, setRefreshCounter] = useState(0);

  // The token the current state was (or is being) loaded for; the poll below compares against it.
  const lastToken = useRef<string | null>(getToken());

  const refresh = useCallback(() => {
    const previous = lastToken.current;
    lastToken.current = getToken();
    // A new token of the same user (password changed, here or in another tab): the page stays as it is while the roles
    // are read again. "Loading" would take role-gated pages down, and with them every form that is not saved yet.
    // Otherwise loading at once, not when the effect runs: a role-gated page rendered in between would show "Access Denied"
    // for the roles of the previous (signed-out) state.
    if (lastToken.current && !sameTokenUser(previous, lastToken.current)) setState(prev => ({ ...prev, loading: true }));
    setRefreshCounter(c => c + 1);
  }, []);

  useEffect(() => {
    const token = getToken();
    if (!token) {
      setState({ username: '', roles: [], loading: false });
      return;
    }
    let cancelled = false;
    let retry: ReturnType<typeof setTimeout> | undefined;
    const load = () => api.me()
      .then(res => {
        if (cancelled) return;
        setState({
          username: res.user?.username || '',
          roles: res.roles || [],
          loading: false,
        });
      })
      .catch((e) => {
        if (cancelled) return;
        if (isApiError(e) && e.status === 401) {
          setState({ username: '', roles: [], loading: false });
          return;
        }
        // The API is down or restarting: that says nothing about the user's roles. Empty roles would show "Access Denied"
        // until the page is reloaded, so keep loading and ask again.
        retry = setTimeout(load, AUTH_RETRY_MS);
      });
    void load();
    return () => { cancelled = true; clearTimeout(retry); };
  }, [refreshCounter]);

  // Also listen for storage changes (in case token is set by another tab or by login)
  useEffect(() => {
    const onStorage = () => refresh();
    window.addEventListener('storage', onStorage);
    return () => window.removeEventListener('storage', onStorage);
  }, [refresh]);

  // Poll for token changes (catches same-tab login since storage event doesn't fire for same tab)
  useEffect(() => {
    const interval = setInterval(() => {
      if (getToken() !== lastToken.current) refresh();
    }, 500);
    return () => clearInterval(interval);
  }, [refresh]);

  return <AuthContext.Provider value={{ ...state, refresh }}>{children}</AuthContext.Provider>;
}
