import { useCallback, useEffect, useRef, useState } from 'react';
import type { ReactNode } from 'react';
import { api } from './api';
import { getToken } from './auth';
import { AuthContext } from './auth-context';

export function AuthProvider({ children }: { children: ReactNode }) {
  const [state, setState] = useState<{ username: string; roles: string[]; loading: boolean }>({ username: '', roles: [], loading: true });
  const [refreshCounter, setRefreshCounter] = useState(0);

  // The token the current state was (or is being) loaded for; the poll below compares against it.
  const lastToken = useRef<string | null>(getToken());

  const refresh = useCallback(() => {
    lastToken.current = getToken();
    // Loading at once, not when the effect runs: a role-gated page rendered in between would show "Access Denied"
    // for the roles of the previous (signed-out) state.
    if (lastToken.current) setState(prev => ({ ...prev, loading: true }));
    setRefreshCounter(c => c + 1);
  }, []);

  useEffect(() => {
    const token = getToken();
    if (!token) {
      setState({ username: '', roles: [], loading: false });
      return;
    }
    setState(prev => ({ ...prev, loading: true }));
    api.me()
      .then(res => {
        setState({
          username: res.user?.username || '',
          roles: res.roles || [],
          loading: false,
        });
      })
      .catch(() => {
        setState({ username: '', roles: [], loading: false });
      });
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
