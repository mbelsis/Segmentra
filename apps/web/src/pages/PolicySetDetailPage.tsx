import { useEffect, useState } from 'react';
import { useParams, useNavigate, Link } from 'react-router-dom';

import { api, errorMessage, isApiError } from '../lib/api';
import { copyText } from '../lib/clipboard';
import { Modal } from '../components/Modal';
import { useAuth, hasRole } from '../lib/auth-context';
import { createEmptyVersion, editableVersionId, editTargetHint, pickEditTarget, policyStatusLine } from '../lib/edit-policy';

export function PolicySetDetailPage() {
  const { policySetId } = useParams();
  const navigate = useNavigate();
  const { roles } = useAuth();
  const canManage = hasRole(roles, 'operator', 'admin');
  const [policySet, setPolicySet] = useState<any>(null);
  const [versions, setVersions] = useState<any[]>([]);
  const [tags, setTags] = useState<any[]>([]);
  const [vlans, setVlans] = useState<any[]>([]);
  const [error, setError] = useState<string>('');
  const [submitTarget, setSubmitTarget] = useState<any | null>(null);
  const [submitReason, setSubmitReason] = useState('');
  const [submitting, setSubmitting] = useState(false);
  // Set when the API refused the submission because the version has no rules (400 empty_version): the dialog then
  // asks for an explicit confirmation and resubmits with allowEmpty: true.
  const [emptyVersionWarning, setEmptyVersionWarning] = useState<string | null>(null);

  // Reload when the policy set changes (loadData only reads policySetId).
  useEffect(() => {
    if (!policySetId) return;
    loadData();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [policySetId]);

  async function exportVersion(v: any, format: 'yaml' | 'json') {
    if (!policySetId) return;
    try {
      const r = await api.exportPolicySet(policySetId, format, v.version_number);
      const blob = new Blob([r.text], { type: format === 'json' ? 'application/json' : 'application/yaml' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = r.filename;
      a.click();
      URL.revokeObjectURL(url);
    } catch (e: any) {
      setError(errorMessage(e));
    }
  }

  const [allSets, setAllSets] = useState<any[]>([]);
  const [baseChoice, setBaseChoice] = useState('');
  const [savingBase, setSavingBase] = useState(false);

  async function saveBase() {
    if (!policySetId || !policySet) return;
    const approved = versions.some((v) => v.status === 'APPROVED' || v.status === 'DEPLOYED');
    if (approved && !confirm('The base policy set is part of what an approval covers. After this change the approved versions of this policy set can no longer be deployed until a version is approved again (clone the current one and submit it). Change it?')) return;
    setSavingBase(true);
    try {
      await api.updatePolicySet(policySetId, { basePolicySetId: baseChoice || null });
      setError('');
      await loadData();
    } catch (e: any) {
      setError(errorMessage(e));
    } finally {
      setSavingBase(false);
    }
  }

  async function saveAddon(next: boolean) {
    if (!policySetId || !policySet) return;
    const approved = versions.some((v) => v.status === 'APPROVED' || v.status === 'DEPLOYED');
    const text = next
      ? 'Make this an add-on policy? It will no longer be deployed by itself: its rules are added to the servers in its scope whenever they are deployed with their own policy.'
      : 'Stop using this as an add-on policy? Its rules are then no longer added to other policies; the servers that have them show as out of date until they are deployed again.';
    if (!confirm(text + (approved ? '\n\nThis setting is part of what an approval covers: the approved versions of this policy set need a new approval afterwards (clone the version and have it approved).' : ''))) return;
    setSavingBase(true);
    try {
      await api.updatePolicySet(policySetId, { isAddon: next });
      setError('');
      await loadData();
    } catch (e: any) {
      setError(errorMessage(e));
    } finally {
      setSavingBase(false);
    }
  }

  async function loadData() {
    if (!policySetId) return;
    try {
      const [psRes, vRes, tagsRes, vlansRes] = await Promise.all([
        api.policySet(policySetId),
        api.versions(policySetId),
        api.tags(),
        api.vlans()
      ]);
      setPolicySet(psRes.policySet);
      setBaseChoice(psRes.policySet.base_policy_set_id ?? '');
      api.policySets().then((r) => setAllSets(r.policySets || [])).catch(() => setAllSets([]));
      setVersions(vRes.versions.sort((a: any, b: any) => b.version_number - a.version_number));
      setTags(tagsRes.tags);
      setVlans(vlansRes.vlans);
    } catch (e: any) {
      setError(errorMessage(e));
    }
  }

  function getScopeDisplay(ps: any) {
    if (ps.scope_type === 'TAG') {
      const tag = tags.find(t => t.id === ps.scope_tag_id);
      return tag ? `Tag: ${tag.name}` : 'Tag (unknown)';
    } else if (ps.scope_type === 'VLAN') {
      const vlan = vlans.find(v => v.id === ps.scope_vlan_id);
      return vlan ? `VLAN: ${vlan.name} (${vlan.vlan_tag})` : 'VLAN (unknown)';
    } else {
      return 'Host List';
    }
  }

  function getStatusBadge(status: string) {
    const colors: Record<string, string> = {
      DRAFT: '#888',
      PENDING_APPROVAL: '#2196F3',
      APPROVED: '#4CAF50',
      DEPLOYED: '#2e7d32',
      REJECTED: '#F44336',
      ARCHIVED: '#999'
    };
    return <span style={{ color: colors[status] || '#000', fontWeight: 'bold' }}>{status}</span>;
  }

  async function createVersion() {
    if (!policySetId) return;
    try {
      // Joins a request already running for this policy set, so a double click makes one draft.
      navigate(`/policy-version/${await createEmptyVersion(policySetId)}`);
    } catch (e: any) {
      setError(errorMessage(e));
    }
  }

  // Opens the dialog where the author says why the version is sent for approval; the approver sees it and it is
  // written to the audit log together with who asked and when.
  function submitForApproval(versionId: string) {
    const v = versions.find((x) => x.id === versionId);
    setSubmitTarget(v ?? { id: versionId });
    setSubmitReason('');
    setEmptyVersionWarning(null);
  }

  async function confirmSubmit() {
    if (!submitTarget) return;
    setSubmitting(true);
    try {
      await api.submitApproval(submitTarget.id, submitReason, { allowEmpty: emptyVersionWarning !== null });
      setSubmitTarget(null);
      setEmptyVersionWarning(null);
      loadData();
    } catch (e: any) {
      if (isApiError(e) && e.code === 'empty_version' && emptyVersionWarning === null) {
        // Keep the dialog open and ask the user to confirm the empty version.
        setEmptyVersionWarning(e.message);
        return;
      }
      // version_not_submittable: the message already lists every problem (details repeats them).
      setError(isApiError(e) && e.code === 'version_not_submittable' ? e.message : errorMessage(e));
      setSubmitTarget(null);
      setEmptyVersionWarning(null);
    } finally {
      setSubmitting(false);
    }
  }

  // "Edit rules": opens the draft, making it from the newest approved version when there is none (lib/edit-policy.ts).
  async function editRules() {
    if (!policySetId) return;
    try {
      const { versionId } = await editableVersionId(policySetId, versions);
      navigate(`/policy-version/${versionId}`);
    } catch (e: any) {
      setError(errorMessage(e));
    }
  }

  async function cloneVersion(versionId: string) {
    if (!confirm('Make a new draft with the rules of this version? Use this to go back to an older version; to change the current rules, "Edit rules" does it for you.')) return;
    try {
      const v = await api.cloneVersion(versionId);
      loadData();
      navigate(`/policy-version/${v.version.id}`);
    } catch (e: any) {
      setError(errorMessage(e));
    }
  }

  async function deleteVersion(versionId: string) {
    if (!confirm('Delete this DRAFT version? This will permanently remove the version and all its rules.')) return;
    try {
      await api.deleteVersion(versionId);
      loadData();
    } catch (e: any) {
      setError(errorMessage(e));
    }
  }

  async function archiveVersion(versionId: string) {
    if (!confirm('Archive this policy version? Archived versions cannot be deployed but remain visible for reference.')) return;
    try {
      await api.archiveVersion(versionId);
      loadData();
    } catch (e: any) {
      setError(errorMessage(e));
    }
  }

  if (!policySetId) return <div className="error">Missing policy set ID</div>;
  if (!policySet) {
    if (error) return <div className="error-banner">Failed to load policy set: {error}</div>;
    return <div>Loading...</div>;
  }

  return (
    <div className="page">
      <div className="page-header">
        <div>
          <button onClick={() => navigate('/policies')} className="btn-secondary" style={{ marginBottom: 8 }}>← Back to Policy Sets</button>
          <h2>{policySet.name}</h2>
        </div>
        {canManage && (
          <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
            <button onClick={createVersion} className="btn-secondary" title="Starts a new version with no rules. To change the current rules, use Edit rules instead">+ Empty version</button>
            <button onClick={editRules} className="btn-primary" title={editTargetHint(pickEditTarget(versions))}>Edit rules</button>
          </div>
        )}
      </div>

      {error && <div className="error-banner">{error}</div>}

      <div className="card">
        <h3>Policy Set Details</h3>
        {policySet.blueprint_id && (
          <div style={{ background: '#fbf1dc', padding: '8px 12px', borderRadius: 6, marginBottom: 12, fontSize: '13px' }}>
            Generated from a <Link to={`/project-blueprints?id=${policySet.blueprint_id}`}>Project Template</Link> for servers named <strong>{policySet.blueprint_role}</strong>.
            Change the project template's list instead of editing the rules here: the next "Generate policies" adds a new draft version with the project template's rules.
          </div>
        )}
        {policySet.is_addon && (
          <div style={{ background: '#e8f3ec', border: '1px solid #b7d7c2', padding: '10px 12px', borderRadius: 6, marginBottom: 12, fontSize: '13px', lineHeight: 1.5 }}>
            <strong>Add-on policy.</strong> These rules are added to the servers in the scope below, on top of the policy each server already has
            (for example the one a project template generated). How it reaches the servers:
            <ol style={{ margin: '6px 0 0 18px', padding: 0 }}>
              <li>Write the rules in a version and have it approved, as for any policy.</li>
              <li>Nothing is deployed from here. Within a few minutes the servers in the scope show as <strong>out of date</strong> (Dashboard, and "Keep the servers up to date" on a project template).</li>
              <li>Deploy those servers with their own policy as usual: the add-on rules are included, after the rules of their own policy.</li>
            </ol>
            A server that has no policy of its own gets nothing from an add-on.
          </div>
        )}
        <div className="form-grid">
          <div className="form-group">
            <label><strong>Name</strong></label>
            <div>{policySet.name}</div>
          </div>
          <div className="form-group">
            <label><strong>Description</strong></label>
            <div>{policySet.description || '-'}</div>
          </div>
          <div className="form-group">
            <label><strong>Scope</strong></label>
            <div>{getScopeDisplay(policySet)}</div>
          </div>
          <div className="form-group">
            <label><strong>Created</strong></label>
            <div>{new Date(policySet.created_at).toLocaleString()}</div>
          </div>
          <div className="form-group">
            <label><strong>Add-on policy</strong></label>
            <div style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap' }}>
              <span>{policySet.is_addon ? 'Yes: added to the servers\' other policies' : 'No: deployed by itself'}</span>
              {canManage && !policySet.blueprint_id && (
                <button className="btn-small btn-secondary" disabled={savingBase} onClick={() => saveAddon(!policySet.is_addon)}>
                  {policySet.is_addon ? 'Turn off' : 'Make it an add-on'}
                </button>
              )}
            </div>
            {policySet.is_addon && (
              <small style={{ color: '#666', fontSize: '0.85em' }}>
                When several add-on policies apply to a server, their rules are added in the order of the policies' names. Once a version is approved, only an admin can rename this policy set.
                {canManage && ' Whoever changes the add-on setting or the scope cannot approve this policy set\'s versions that are not approved yet.'}
              </small>
            )}
          </div>
          {!policySet.is_addon && <div className="form-group">
            <label><strong>Builds on</strong></label>
            {(() => {
              const dependents = allSets.filter((p) => p.base_policy_set_id === policySet.id);
              if (dependents.length > 0) {
                return <div>Base of: {dependents.map((p) => p.name).join(', ')}. A new approved version of this set reaches their hosts with their next deployment (the Dashboard lists them as out of date).</div>;
              }
              if (!canManage) return <div>{policySet.base_policy_set_name || 'Nothing (stands alone)'}</div>;
              return (
                <div style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap' }}>
                  <select value={baseChoice} onChange={(e) => setBaseChoice(e.target.value)}>
                    <option value="">Nothing — stands alone</option>
                    {allSets.filter((p) => p.id !== policySet.id && !p.base_policy_set_id && !p.is_addon).map((p) => (
                      <option key={p.id} value={p.id}>{p.name}</option>
                    ))}
                  </select>
                  {baseChoice !== (policySet.base_policy_set_id ?? '') && (
                    <button className="btn-small btn-primary" disabled={savingBase} onClick={saveBase}>Save</button>
                  )}
                </div>
              );
            })()}
            <small style={{ color: '#666', fontSize: '0.85em' }}>
              Layering: deployments of this set put the newest approved version of the base set on the hosts first, then this set's rules.
              {canManage && ' Changing the base, the add-on setting or the scope is part of what gets approved: whoever changes it cannot approve this policy set\'s versions that are not approved yet.'}
            </small>
          </div>}
        </div>
      </div>

      <div className="card">
        <h3>Policy Versions</h3>
        <p style={{ fontSize: '13px', margin: '0 0 10px' }}>
          <strong>Where it stands:</strong> {policyStatusLine(versions)}{' '}
          <span style={{ color: '#78644e' }}>An approved or deployed version is frozen, so that what was approved is exactly what runs. To change the rules, click "Edit rules": it opens the draft, or makes one from the newest version.</span>
        </p>
        <table className="data-table">
          <thead>
            <tr>
              <th>Version</th>
              <th>Version ID</th>
              <th>Status</th>
              <th>Approved By</th>
              <th>Interface Scope</th>
              <th>Change Summary</th>
              <th>Created</th>
              <th>Actions</th>
            </tr>
          </thead>
          <tbody>
            {versions.map((v) => {
              const isDraft = v.status === 'DRAFT';
              const isApproved = v.status === 'APPROVED';
              const isDeployed = v.status === 'DEPLOYED';
              const isRejected = v.status === 'REJECTED';
              return (
                <tr key={v.id}>
                  <td><strong>v{v.version_number}</strong></td>
                  <td>
                    <code
                      onClick={() => {
                        void copyText(v.id).then((ok) => {
                          if (ok) alert('Version ID copied to clipboard!');
                          else prompt('The browser did not allow copying. Copy the version ID yourself:', v.id);
                        });
                      }}
                      style={{ 
                        cursor: 'pointer', 
                        background: '#f0f0f0', 
                        padding: '4px 8px', 
                        borderRadius: 4,
                        fontSize: '0.85em',
                        userSelect: 'all'
                      }}
                      title="Click to copy"
                    >
                      {v.id}
                    </code>
                  </td>
                  <td>
                    {getStatusBadge(v.status)}
                    {v.active_host_count > 0 ? (
                      <div style={{ fontSize: '0.78em', color: '#2e7d32', marginTop: 4, fontWeight: 600 }}>
                        Active on {v.active_host_count} host{v.active_host_count === 1 ? '' : 's'}
                      </div>
                    ) : isDeployed ? (
                      <div style={{ fontSize: '0.78em', color: '#97846c', marginTop: 4 }}>Not active (superseded or removed)</div>
                    ) : null}
                  </td>
                  <td style={{ fontSize: '12.5px' }}>
                    {v.approved_by_username ? (
                      <span style={{ color: '#5a7a3a' }}>{v.approved_by_username}</span>
                    ) : v.rejected_by_username ? (
                      <span style={{ color: '#a63d2f' }}>{v.rejected_by_username} (rejected)</span>
                    ) : (
                      <span style={{ color: '#97846c' }}>-</span>
                    )}
                  </td>
                  <td>
                    <code>{v.interface_scope_type}</code>
                    {v.interface_scope_roles && v.interface_scope_roles.length > 0 && (
                      <div style={{ fontSize: '0.85em', color: '#666', marginTop: 4 }}>
                        Roles: {v.interface_scope_roles.join(', ')}
                      </div>
                    )}
                    {v.interface_scope_names && v.interface_scope_names.length > 0 && (
                      <div style={{ fontSize: '0.85em', color: '#666', marginTop: 4 }}>
                        Names: {v.interface_scope_names.join(', ')}
                      </div>
                    )}
                  </td>
                  <td>
                    {v.change_summary || (v.submission_note ? null : '-')}
                    {v.submission_note && (
                      <div style={{ fontSize: '0.85em', color: '#5c4633', marginTop: v.change_summary ? 4 : 0 }}>
                        Reason for approval: {v.submission_note}
                      </div>
                    )}
                    {isRejected && v.rejection_reason && (
                      <div style={{ color: '#a63d2f', fontSize: '0.85em', marginTop: 4 }}>
                        Reason: {v.rejection_reason}
                      </div>
                    )}
                  </td>
                  <td>{new Date(v.created_at).toLocaleString()}</td>
                  <td>
                    <div style={{ display: 'flex', gap: 4, flexWrap: 'wrap' }}>
                      <button onClick={() => navigate(`/policy-version/${v.id}`)} className="btn-small btn-primary">View Rules</button>
                      <button onClick={() => exportVersion(v, 'yaml')} className="btn-small btn-secondary" title="Download this version as a policy-as-code document">Export YAML</button>
                      <button onClick={() => exportVersion(v, 'json')} className="btn-small btn-secondary">JSON</button>
                      {canManage && isDraft && (
                        <button onClick={() => submitForApproval(v.id)} className="btn-small btn-secondary">Submit for Approval</button>
                      )}
                      {canManage && isRejected && (
                        <button onClick={() => submitForApproval(v.id)} className="btn-small btn-secondary">Resubmit for Approval</button>
                      )}
                      {canManage && (isApproved || isDeployed) && (
                        <button onClick={() => cloneVersion(v.id)} className="btn-small btn-secondary" title="Makes a new draft with the rules of this version">New draft from this</button>
                      )}
                      {canManage && (isApproved || isDeployed || v.status === 'PENDING_APPROVAL') && (
                        <button onClick={() => archiveVersion(v.id)} className="btn-small btn-secondary" style={{ color: '#78644e' }}>Archive</button>
                      )}
                      {canManage && (isDraft || isRejected) && (
                        <button onClick={() => deleteVersion(v.id)} className="btn-small btn-danger">Delete</button>
                      )}
                    </div>
                  </td>
                </tr>
              );
            })}
            {versions.length === 0 && (
              <tr>
                <td colSpan={8} className="empty-state">
                  No versions yet.{canManage && ' Click "New Version" to create one.'}
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
      {submitTarget && (
        <Modal
          title={submitTarget.version_number ? `Send version ${submitTarget.version_number} for approval` : 'Send for approval'}
          onClose={() => { setSubmitTarget(null); setEmptyVersionWarning(null); }}
          footer={
            <>
              <button className="btn-secondary" onClick={() => { setSubmitTarget(null); setEmptyVersionWarning(null); }} disabled={submitting}>Cancel</button>
              <button className="btn-primary" onClick={confirmSubmit} disabled={submitting}>
                {submitting ? 'Sending...' : emptyVersionWarning !== null ? 'Send the empty version for approval' : 'Send for approval'}
              </button>
            </>
          }
        >
          <p style={{ marginTop: 0, color: '#5c4633' }}>
            An approver will review this version before it can be deployed. Tell them what changed and why: the approver sees this text, and it is stored in the audit log with who asked and when.
          </p>
          {submitTarget.status === 'REJECTED' && submitTarget.rejection_reason && (
            <div style={{ background: '#faf0ee', border: '1px solid #e8c4bf', borderRadius: 8, padding: '8px 12px', marginBottom: 12, fontSize: 13, color: '#a63d2f' }}>
              Previously rejected: {submitTarget.rejection_reason}
            </div>
          )}
          <label htmlFor="submit-reason" style={{ display: 'block', fontWeight: 600, marginBottom: 6 }}>Reason / description</label>
          <textarea
            id="submit-reason"
            value={submitReason}
            onChange={(e) => setSubmitReason(e.target.value)}
            maxLength={1000}
            rows={5}
            placeholder="For example: open 443 for the new web tier, ticket CHG-1234. Needed before Friday's release."
            style={{ width: '100%', boxSizing: 'border-box' }}
            autoFocus
          />
          <div style={{ fontSize: 12, color: '#97846c', textAlign: 'right' }}>{submitReason.length}/1000, optional</div>
          {emptyVersionWarning !== null && (
            <div role="alert" style={{ background: '#fff8e6', border: '1px solid #f0d58c', color: '#6b5310', borderRadius: 8, padding: '8px 12px', marginTop: 12, fontSize: 13 }}>
              <strong>This version has no rules.</strong> {emptyVersionWarning || 'Deploying it leaves only the default deny and the SSH baseline on the hosts.'}
              {' '}Click the button again only if that is what you want.
            </div>
          )}
        </Modal>
      )}
    </div>
  );
}

