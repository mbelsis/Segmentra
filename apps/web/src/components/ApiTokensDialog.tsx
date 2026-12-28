import { useCallback, useEffect, useState } from 'react';

import { Modal } from './Modal';
import { copyText } from '../lib/clipboard';
import { api, isApiError } from '../lib/api';

type Props = { onClose: () => void };
type Token = Awaited<ReturnType<typeof api.apiTokens>>['tokens'][number];

const when = (d: string | null) => (d ? new Date(d).toLocaleString() : 'never');

function state(t: Token): string {
  if (t.revokedAt) return 'Revoked';
  if (new Date(t.expiresAt).getTime() <= Date.now()) return 'Expired';
  return 'Active';
}

/**
 * Personal API tokens for scripts and CI (for example `SEGMENTRA_TOKEN` of scripts/segmentra-policy.mjs). A token acts
 * as you (or read-only, as a viewer), cannot reach user administration, SSH credentials or these token settings, and
 * is shown exactly once: right after it is created. Directory (LDAP) accounts cannot create tokens.
 */
export function ApiTokensDialog({ onClose }: Props) {
  const [tokens, setTokens] = useState<Token[]>([]);
  const [name, setName] = useState('');
  const [scope, setScope] = useState<'full' | 'read_only'>('full');
  const [days, setDays] = useState(90);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [created, setCreated] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);
  const [copyFailed, setCopyFailed] = useState(false);

  const load = useCallback(
    () => api.apiTokens().then((r) => setTokens(r.tokens)).catch((e) => setError(e instanceof Error ? e.message : String(e))),
    []
  );
  useEffect(() => { void load(); }, [load]);

  async function create() {
    if (!name.trim()) { setError('Give the token a name, for example what will use it.'); return; }
    setBusy(true);
    setError(null);
    setCopied(false);
    try {
      const r = await api.createApiToken({ name: name.trim(), scope, expiresInDays: days });
      setCreated(r.token);
      setName('');
      await load();
    } catch (e: unknown) {
      if (isApiError(e) && e.code === 'ldap_user_cannot_create_token') setError('Your account is a directory (LDAP) account: API tokens are available to local accounts only.');
      else setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  }

  async function revoke(t: Token) {
    if (!confirm(`Revoke the API token "${t.name}"? Anything that uses it stops working at once. This cannot be undone.`)) return;
    setBusy(true);
    setError(null);
    try {
      await api.revokeApiToken(t.id);
      await load();
    } catch (e: unknown) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Modal title="API tokens" onClose={onClose} width={760} footer={<button className="btn-primary" onClick={onClose}>Close</button>}>
      <p style={{ marginTop: 0 }}>
        Tokens let scripts and CI call the API without your password. Send one as <code>Authorization: Bearer &lt;token&gt;</code>.
        A token has your roles (or read-only access) and cannot manage users, SSH credentials or tokens.
      </p>

      {created && (
        <div className="form-group" role="status">
          <label htmlFor="at-created">Your new token. Copy it now: it is not shown again.</label>
          <input id="at-created" readOnly value={created} onFocus={(e) => e.currentTarget.select()} style={{ fontFamily: 'monospace' }} />
          <div style={{ marginTop: 6 }}>
            <button
              className="btn-small btn-secondary"
              onClick={() => { void copyText(created).then((ok) => { setCopied(ok); setCopyFailed(!ok); }); }}
            >
              {copied ? 'Copied' : 'Copy'}
            </button>
            {copyFailed && <span role="alert" style={{ marginLeft: 8, color: '#a63d2f' }}>The browser did not allow copying. Select the token above and copy it yourself.</span>}
          </div>
        </div>
      )}

      <form onSubmit={(e) => { e.preventDefault(); void create(); }} style={{ display: 'flex', gap: 8, alignItems: 'flex-end', flexWrap: 'wrap' }}>
        <div className="form-group" style={{ flex: '1 1 200px', marginBottom: 0 }}>
          <label htmlFor="at-name">Name</label>
          <input id="at-name" value={name} maxLength={100} onChange={(e) => setName(e.target.value)} placeholder="e.g. policy pipeline" />
        </div>
        <div className="form-group" style={{ marginBottom: 0 }}>
          <label htmlFor="at-scope">Access</label>
          <select id="at-scope" value={scope} onChange={(e) => setScope(e.target.value as 'full' | 'read_only')}>
            <option value="full">My roles</option>
            <option value="read_only">Read-only</option>
          </select>
        </div>
        <div className="form-group" style={{ marginBottom: 0 }}>
          <label htmlFor="at-days">Expires after</label>
          <select id="at-days" value={days} onChange={(e) => setDays(Number(e.target.value))}>
            <option value={7}>7 days</option>
            <option value={30}>30 days</option>
            <option value={90}>90 days</option>
            <option value={365}>1 year</option>
          </select>
        </div>
        <button type="submit" className="btn-primary" disabled={busy}>{busy ? 'Working...' : 'Create token'}</button>
      </form>

      {error && <div className="error-banner" role="alert" style={{ marginTop: 8 }}>{error}</div>}

      <table className="data-table" style={{ marginTop: 16 }}>
        <thead>
          <tr>
            <th>Name</th>
            <th>Token</th>
            <th>Access</th>
            <th>Expires</th>
            <th>Last used</th>
            <th>State</th>
            <th />
          </tr>
        </thead>
        <tbody>
          {tokens.length === 0 && (
            <tr><td colSpan={7}>No tokens yet.</td></tr>
          )}
          {tokens.map((t) => (
            <tr key={t.id}>
              <td>{t.name}</td>
              <td><code>{t.tokenPrefix}…</code></td>
              <td>{t.scope === 'read_only' ? 'Read-only' : 'My roles'}</td>
              <td>{when(t.expiresAt)}</td>
              <td>{when(t.lastUsedAt)}</td>
              <td>{state(t)}</td>
              <td>
                {state(t) === 'Active' && (
                  <button className="btn-small btn-danger" onClick={() => void revoke(t)} disabled={busy}>Revoke</button>
                )}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </Modal>
  );
}
