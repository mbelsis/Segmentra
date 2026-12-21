import { useEffect, useState } from 'react';

import { api, errorMessage } from '../lib/api';

/** Admin → the switch that lets the author of a change approve it (small teams). Off by default. */
export function ApprovalSettingCard() {
  const [allowed, setAllowed] = useState<boolean | null>(null);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState('');
  const [saved, setSaved] = useState('');

  useEffect(() => {
    api.approvalSetting().then((r) => setAllowed(r.allowSelfApproval), (e) => setError(errorMessage(e)));
  }, []);

  async function change(next: boolean) {
    if (next && !window.confirm(
      'Allow users to approve their own changes?\n\nA policy version or a deployment that needs approval can then be approved by the person who wrote it, if they have the approver or admin role. No second person is involved. Self-approvals are marked in the Audit Log.'
    )) return;
    setSaving(true);
    setError('');
    setSaved('');
    try {
      const r = await api.putApprovalSetting(next);
      setAllowed(r.allowSelfApproval);
      setSaved(r.allowSelfApproval ? 'Users can now approve their own changes.' : 'A second person must approve again.');
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setSaving(false);
    }
  }

  return (
    <div className="card">
      <h3>Approvals</h3>
      {error && <div className="error-banner" style={{ marginBottom: 12 }}>{error}</div>}
      <label style={{ display: 'flex', alignItems: 'center', gap: 8, fontWeight: 600 }}>
        <input type="checkbox" checked={allowed === true} disabled={allowed === null || saving} onChange={(e) => change(e.target.checked)} />
        Allow users to approve their own changes (small teams)
      </label>
      <p style={{ margin: '8px 0 0', color: '#666', fontSize: '0.9em' }}>
        <strong>Off:</strong> a policy version or a deployment that needs approval must be approved by a second person.{' '}
        <strong>On:</strong> the person who wrote it may approve it, if they have the approver or admin role. Self-approvals are marked in the Audit Log.
      </p>
      {allowed === true && (
        <div style={{ marginTop: 10, padding: 10, background: '#fff3cd', borderRadius: 4, fontSize: '0.9em' }}>
          ⚠️ This is on: one person can write, approve and deploy a firewall change alone. Turn it off as soon as a second approver is available.
        </div>
      )}
      {saved && <div style={{ marginTop: 10, color: '#2e7d32', fontSize: '0.9em' }}>{saved}</div>}
    </div>
  );
}
