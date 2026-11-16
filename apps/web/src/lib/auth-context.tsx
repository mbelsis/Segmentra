import { createContext, useContext } from 'react';

// The provider component lives in auth-provider.tsx (a module that exports only components keeps React fast
// refresh working); this module holds the context, the hook and the role helper.

export interface AuthState {
  username: string;
  roles: string[];
  loading: boolean;
  refresh: () => void;
}

export const AuthContext = createContext<AuthState>({ username: '', roles: [], loading: true, refresh: () => {} });

export function useAuth() {
  return useContext(AuthContext);
}

export function hasRole(roles: string[], ...required: string[]): boolean {
  return required.some(r => roles.includes(r));
}
