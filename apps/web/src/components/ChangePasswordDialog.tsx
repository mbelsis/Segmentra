import { useState } from 'react';

import { Modal } from './Modal';
import { api, isApiError } from '../lib/api';
import { setToken } from '../lib/auth';

type Props = { onClose: () => void };

const utf8Bytes = (s: string) => new TextEncoder().encode(s).length;

/**
 * Change your own password (POST /api/auth/change-password). The API enforces the policy (at least 12 characters in
 * production, 8 in development installs; at most 72 bytes; different from the current one), revokes every other
 * session of the user and returns a fresh token, which replaces the stored one so this session continues.
 * Directory (LDAP) users change their password in the directory; the API refuses it for them.
 */
export function ChangePasswordDialog({ onClose }: Props) {
  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [done, setDone] = useState(false);

  function localProblem(): string | null {
    if (!currentPassword) return 'Enter your current password.';
    if (newPassword.length < 8) return 'The new password is too short (at least 12 characters on a production install).';
    if (utf8Bytes(newPassword) > 72) return 'The new password is too long (at most 72 bytes).';
    if (newPassword === currentPassword) return 'The new password must differ from the current one.';
    if (newPassword !== confirmPassword) return 'The two new passwords do not match.';
    return null;
  }

  async function submit() {
    const problem = localProblem();
    if (problem) { setError(problem); return; }
    setBusy(true);
    setError(null);
    try {
      const res = await api.changePassword(currentPassword, newPassword);
      // Every other session of this user was revoked; keep this one with the fresh token.
      if (res?.token) setToken(res.token);
      setDone(true);
      setCurrentPassword('');
      setNewPassword('');
      setConfirmPassword('');
    } catch (e: unknown) {
      if (isApiError(e) && e.code === 'invalid_current_password') setError('The current password is wrong.');
      else if (isApiError(e) && e.code === 'ldap_user_cannot_change_password') setError('Your account is a directory (LDAP) account: change the password in the directory.');
      else setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Modal
      title="Change password"
      onClose={onClose}
      width={460}
      footer={done ? (
        <button className="btn-primary" onClick={onClose}>Close</button>
      ) : (
        <>
          <button className="btn-secondary" onClick={onClose} disabled={busy}>Cancel</button>
          <button className="btn-primary" onClick={submit} disabled={busy}>{busy ? 'Saving...' : 'Change password'}</button>
        </>
      )}
    >
      {done ? (
        <p style={{ margin: 0, color: '#3f5a26' }}>
          Your password was changed. You stay signed in here; every other session of your account was signed out.
        </p>
      ) : (
        <form onSubmit={(e) => { e.preventDefault(); void submit(); }}>
          <div className="form-group">
            <label htmlFor="cp-current">Current password</label>
            <input id="cp-current" type="password" autoComplete="current-password" value={currentPassword}
              onChange={(e) => setCurrentPassword(e.target.value)} autoFocus />
          </div>
          <div className="form-group">
            <label htmlFor="cp-new">New password</label>
            <input id="cp-new" type="password" autoComplete="new-password" value={newPassword} onChange={(e) => setNewPassword(e.target.value)} />
            <small>At least 12 characters (8 on a development install), at most 72 bytes, different from the current one.</small>
          </div>
          <div className="form-group">
            <label htmlFor="cp-confirm">New password again</label>
            <input id="cp-confirm" type="password" autoComplete="new-password" value={confirmPassword} onChange={(e) => setConfirmPassword(e.target.value)} />
          </div>
          {error && <div className="error-banner" role="alert" style={{ marginTop: 8 }}>{error}</div>}
          {/* Lets Enter submit the form */}
          <button type="submit" style={{ display: 'none' }} aria-hidden="true" tabIndex={-1} />
        </form>
      )}
    </Modal>
  );
}
