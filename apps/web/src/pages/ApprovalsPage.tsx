import { Fragment, useEffect, useRef, useState } from 'react';
import { useNavigate } from 'react-router-dom';

import { Modal } from '../components/Modal';
import { InterfaceScopeText, LayerNotice, ReviewRulesTable } from '../components/ReviewRules';
import { api, isApiError } from '../lib/api';
import { EMPTY_SELECTOR_NAMES, loadSelectorNames, type SelectorNames } from '../lib/selector-names';

function timeAgo(dateStr: string) {
  const diff = Date.now() - new Date(dateStr).getTime();
  const mins = Math.max(0, Math.floor(diff / 60000));
  if (mins < 60) return `${mins}m ago`;
  const hours = Math.floor(mins / 60);
  if (hours < 24) return `${hours}h ago`;
  return `${Math.floor(hours / 24)}d ago`;
}

const label = (v: any) => `${v.policy_set_name} v${v.version_number}`;

/** "TAG web" / "VLAN prod" / "3 hosts": which servers the policy set, and so the approval, is for. */
function scopeLabel(v: any): string {
  if (v.policy_set_scope_type === 'TAG') return `tag ${v.scope_tag_name ?? v.scope_tag_id ?? '(none)'}`;
  if (v.policy_set_scope_type === 'VLAN') return `VLAN ${v.scope_vlan_name ?? v.scope_vlan_id ?? '(none)'}`;
  if (v.policy_set_scope_type === 'HOST_LIST') return `${v.scope_host_count ?? 0} listed ${v.scope_host_count === 1 ? 'host' : 'hosts'}`;
  return String(v.policy_set_scope_type ?? '');
}

export function ApprovalsPage() {
  const navigate = useNavigate();
  const [pendingVersions, setPendingVersions] = useState<any[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string>('');
  const [success, setSuccess] = useState<string>('');
  const [actionLoading, setActionLoading] = useState<string | null>(null);

  // Dialogs: the version whose rules are shown, and the version being rejected
  const [rulesFor, setRulesFor] = useState<any | null>(null);
  const [rules, setRules] = useState<any[]>([]);
  const [rulesLoading, setRulesLoading] = useState(false);
  // The version whose rules are really on screen: only that one can be approved from the dialog.
  const [rulesLoadedFor, setRulesLoadedFor] = useState<string | null>(null);
  const [rulesError, setRulesError] = useState('');
  const rulesSeq = useRef(0); // answers for a dialog that was closed or reopened for another version are dropped
  const [rejectFor, setRejectFor] = useState<any | null>(null);
  const [rejectReason, setRejectReason] = useState('');
  // Names of tags, VLANs, hosts and devices, so rules read "TAG web" instead of an id
  const [names, setNames] = useState<SelectorNames>(EMPTY_SELECTOR_NAMES);
  // Admin setting: the author of a change may approve it (small teams). Off unless the API says otherwise.
  const [allowSelfApproval, setAllowSelfApproval] = useState(false);

  // Impact analysis (inside the rules dialog)
  const [currentVersionId, setCurrentVersionId] = useState('');
  const [approvedVersions, setApprovedVersions] = useState<any[]>([]);
  const [sampleHostIds, setSampleHostIds] = useState<string[]>([]);
  const [hosts, setHosts] = useState<any[]>([]);
  const [impactDiff, setImpactDiff] = useState<any>(null);
  const [loadingDiff, setLoadingDiff] = useState(false);

  useEffect(() => {
    loadPending();
    loadHosts();
    loadSelectorNames().then(setNames).catch(() => undefined);
  }, []);

  async function loadPending() {
    setLoading(true);
    setError('');
    try {
      const res = await api.pendingApprovals();
      setPendingVersions(res.versions || []);
      setAllowSelfApproval(res.allowSelfApproval === true);
    } catch (e: any) {
      setError(String(e.message || e));
    } finally {
      setLoading(false);
    }
  }

  async function loadHosts() {
    try {
      const res = await api.allHosts();
      setHosts(res.hosts || []);
    } catch {
      // The impact analysis is optional.
    }
  }

  async function openRules(v: any) {
    const seq = ++rulesSeq.current;
    setRulesFor(v);
    setRules([]);
    setRulesLoadedFor(null);
    setRulesError('');
    setLoadingDiff(false);
    setCurrentVersionId('');
    setImpactDiff(null);
    setSampleHostIds([]);
    setApprovedVersions([]);
    setRulesLoading(true);
    try {
      // The versions are only for the optional impact analysis: without them the rules can still be reviewed.
      const [r, vs] = await Promise.all([api.rules(v.id), api.versions(v.policy_set_id).catch(() => ({ versions: [] as any[] }))]);
      if (seq !== rulesSeq.current) return;
      setRulesLoadedFor(v.id);
      setRules((r.rules || []).slice().sort((a: any, b: any) => a.order_index - b.order_index));
      setApprovedVersions(
        (vs.versions || [])
          .filter((x: any) => x.status === 'APPROVED' || x.status === 'DEPLOYED')
          .sort((a: any, b: any) => b.version_number - a.version_number)
      );
    } catch (e: any) {
      if (seq === rulesSeq.current) setRulesError(String(e.message || e));
    } finally {
      if (seq === rulesSeq.current) setRulesLoading(false);
    }
  }

  async function handleApprove(v: any, fromList = false) {
    // One click for ordinary versions. A HIGH RISK one approved straight from the list, without opening its rules,
    // asks once.
    if (fromList && v.is_high_risk && !window.confirm(
      `${label(v)} is marked HIGH RISK (${v.rule_count} ${v.rule_count === 1 ? 'rule' : 'rules'}, scope: ${scopeLabel(v)}).\n\nApprove it without opening its rules?`
    )) return;
    setActionLoading(v.id);
    setError('');
    setSuccess('');
    try {
      // Bound to what is shown here: if the version was resubmitted since, or its policy set's scope, base policy or
      // add-on setting changed, the API refuses (409 version_changed).
      await api.approve(v.id, v.submitted_at ?? null, v.review_token ?? null);
      setSuccess(`Policy version ${label(v)} approved successfully`);
      setRulesFor(null);
      loadPending();
    } catch (e: any) {
      if (isApiError(e) && e.code === 'version_changed') {
        setError(`${label(v)} changed after this page loaded (it was resubmitted, or the scope, base policy or add-on setting of its policy set was changed), so it was NOT approved. The list has been reloaded: open the rules again and review the current state before approving.`);
        setRulesFor(null);
        loadPending();
      } else if (isApiError(e) && (e.code === 'cannot_approve_own_changes' || e.code === 'approver_must_differ')) {
        setError('You cannot approve a policy version that you created, edited or submitted. A different user with approver/admin role must review it.');
      } else {
        setError(e.message || String(e));
      }
    } finally {
      setActionLoading(null);
    }
  }

  async function confirmReject() {
    if (!rejectFor) return;
    const reason = rejectReason.trim();
    if (!reason) return;
    setActionLoading(rejectFor.id);
    setError('');
    setSuccess('');
    try {
      await api.reject(rejectFor.id, reason);
      setSuccess(`Policy version ${label(rejectFor)} rejected`);
      setRejectFor(null);
      setRejectReason('');
      setRulesFor(null);
      loadPending();
    } catch (e: any) {
      setError(String(e.message || e));
    } finally {
      setActionLoading(null);
    }
  }

  async function loadImpactDiff() {
    if (!rulesFor || !currentVersionId || sampleHostIds.length === 0) return;
    const seq = rulesSeq.current;
    setLoadingDiff(true);
    try {
      const result = await api.policyImpactDiff(rulesFor.id, currentVersionId, sampleHostIds);
      if (seq === rulesSeq.current) setImpactDiff(result.diff);
    } catch (e: any) {
      if (seq !== rulesSeq.current) return;
      setError(`Failed to load impact diff: ${e.message}`);
      setImpactDiff(null);
    } finally {
      if (seq === rulesSeq.current) setLoadingDiff(false);
    }
  }

  const requestedBy = (v: any) => v.submitted_by_display_name || v.submitted_by_username || v.created_by_display_name || v.created_by_username || '—';
  const requestedAt = (v: any) => v.submitted_at || v.created_at;
  const reasonOf = (v: any) => v.submission_note || v.change_summary;

  return (
    <div className="page">
      <div className="page-header">
        <div>
          <h2>Policy Approvals</h2>
          <p style={{ margin: 0, color: '#78644e', fontSize: '14px' }}>
            Review and approve or reject policy versions submitted for approval.
          </p>
        </div>
        <button onClick={loadPending} className="btn-secondary" disabled={loading}>
          Refresh
        </button>
      </div>

      {error && <div className="error-banner" style={{ marginBottom: 16 }}>{error} <button onClick={() => setError('')} style={{ marginLeft: 8, background: 'none', border: 'none', cursor: 'pointer', textDecoration: 'underline', color: 'inherit' }}>dismiss</button></div>}
      {success && (
        <div style={{ background: '#e8f5e9', color: '#2e7d32', padding: 12, borderRadius: 8, marginBottom: 16, borderLeft: '4px solid #5a7a3a' }}>
          {success}
          <button onClick={() => setSuccess('')} style={{ marginLeft: 8, background: 'none', border: 'none', cursor: 'pointer', textDecoration: 'underline', color: 'inherit' }}>dismiss</button>
        </div>
      )}

      <div className="card">
        <h3 style={{ marginTop: 0 }}>
          Pending Approvals
          {!loading && (
            <span style={{ fontSize: '14px', fontWeight: 400, color: '#78644e', marginLeft: 8 }}>
              ({pendingVersions.length} {pendingVersions.length === 1 ? 'version' : 'versions'} awaiting review)
            </span>
          )}
        </h3>

        {loading && <div style={{ padding: 30, textAlign: 'center', color: '#78644e' }}>Loading pending approvals...</div>}

        {!loading && pendingVersions.length === 0 && (
          <div style={{ padding: 30, textAlign: 'center', color: '#97846c' }}>
            No policy versions are currently awaiting approval.
          </div>
        )}

        {!loading && pendingVersions.length > 0 && (
          <table className="data-table">
            <thead>
              <tr>
                <th>Policy Set</th>
                <th>Version</th>
                <th>Rules</th>
                <th>Requested By</th>
                <th>Requested</th>
                <th>Reason</th>
                <th>Actions</th>
              </tr>
            </thead>
            <tbody>
              {pendingVersions.map((v) => (
                <Fragment key={v.id}>
                  <tr>
                    <td>
                      <strong
                        style={{ color: '#8b6914', cursor: 'pointer' }}
                        onClick={() => navigate(`/policy-set/${v.policy_set_id}`)}
                      >
                        {v.policy_set_name}
                      </strong>
                      <div style={{ fontSize: '11px', color: '#97846c' }}>Scope: {scopeLabel(v)}</div>
                      {v.policy_set_is_addon && <div style={{ fontSize: '11px', color: '#8b6914' }}>Add-on policy</div>}
                      {v.base_policy_set_id && <div style={{ fontSize: '11px', color: '#8b6914' }}>Builds on {v.base_policy_set_name}{v.base_version_number != null ? ` v${v.base_version_number}` : ''}</div>}
                    </td>
                    <td>
                      <span style={{ fontWeight: 600, color: '#5c4633' }}>v{v.version_number}</span>
                      {v.is_high_risk && (
                        <span style={{ display: 'inline-block', marginLeft: 6, padding: '1px 6px', borderRadius: 10, fontSize: '10px', fontWeight: 600, background: '#faf0ee', color: '#a63d2f', border: '1px solid #e8c4bf' }}>
                          HIGH RISK
                        </span>
                      )}
                    </td>
                    <td style={{ textAlign: 'center' }}><span style={{ fontWeight: 600 }}>{v.rule_count}</span></td>
                    <td>{requestedBy(v)}</td>
                    <td>
                      <span title={new Date(requestedAt(v)).toLocaleString()}>{timeAgo(requestedAt(v))}</span>
                      <div style={{ fontSize: '11px', color: '#97846c' }}>{new Date(requestedAt(v)).toLocaleDateString()}</div>
                    </td>
                    <td style={{ maxWidth: 280 }}>
                      <span style={{ fontSize: '13px', color: '#5c4633', whiteSpace: 'pre-wrap' }}>
                        {reasonOf(v) || <span style={{ color: '#b8a890', fontStyle: 'italic' }}>No reason given</span>}
                      </span>
                    </td>
                    <td>
                      <div className="host-actions">
                        <button
                          className="btn-small btn-primary"
                          onClick={() => handleApprove(v, true)}
                          disabled={actionLoading === v.id}
                        >
                          Approve
                        </button>
                        <button
                          className="btn-small btn-danger"
                          onClick={() => { setRejectFor(v); setRejectReason(''); }}
                          disabled={actionLoading === v.id}
                        >
                          Reject
                        </button>
                        <button className="btn-small btn-action" onClick={() => openRules(v)}>View Rules</button>
                      </div>
                      {v.own_change && (
                        <div style={{ fontSize: '11px', marginTop: 4, color: allowSelfApproval ? '#8b6914' : '#97846c' }}>
                          {allowSelfApproval ? 'Your own change: approving it is recorded as a self-approval.' : 'Your own change: someone else must approve it.'}
                        </div>
                      )}
                    </td>
                  </tr>
                </Fragment>
              ))}
            </tbody>
          </table>
        )}
      </div>

      {/* Rules dialog */}
      {rulesFor && !rejectFor && (
        <Modal
          title={`${label(rulesFor)}: rules`}
          width={1100}
          onClose={() => setRulesFor(null)}
          footer={
            <>
              <button className="btn-secondary" onClick={() => navigate(`/policy-version/${rulesFor.id}`)}>Open full page</button>
              <button className="btn-danger" onClick={() => { setRejectFor(rulesFor); setRejectReason(''); }}>Reject</button>
              <button className="btn-primary" onClick={() => handleApprove(rulesFor)} disabled={actionLoading === rulesFor.id || rulesLoadedFor !== rulesFor.id}
                title={rulesLoadedFor !== rulesFor.id ? 'The rules have not been loaded' : undefined}>Approve</button>
            </>
          }
        >
          <div style={{ fontSize: 13, color: '#5c4633', marginBottom: 12 }}>
            Requested by <strong>{requestedBy(rulesFor)}</strong> {timeAgo(requestedAt(rulesFor))}
            {' · '}Servers: <strong>{scopeLabel(rulesFor)}</strong>
            {' · '}Interface scope: <strong><InterfaceScopeText type={rulesFor.interface_scope_type} roles={rulesFor.interface_scope_roles} names={rulesFor.interface_scope_names} /></strong>
            <div style={{ marginTop: 6 }}>
              Reason: {reasonOf(rulesFor) ? <span style={{ whiteSpace: 'pre-wrap' }}>{reasonOf(rulesFor)}</span> : <span style={{ color: '#b8a890', fontStyle: 'italic' }}>none given</span>}
            </div>
          </div>

          <LayerNotice key={rulesFor.id} version={rulesFor} names={names} />

          {rulesLoading ? (
            <div style={{ padding: 20, textAlign: 'center', color: '#78644e' }}>Loading rules...</div>
          ) : rulesError ? (
            <div className="error-banner">
              The rules could not be loaded, so this version cannot be approved here: {rulesError}{' '}
              <button type="button" className="btn-small" onClick={() => openRules(rulesFor)}>Retry</button>
            </div>
          ) : rules.length === 0 ? (
            <div style={{ padding: 20, textAlign: 'center', color: '#97846c' }}>This version has no rules.</div>
          ) : (
            <ReviewRulesTable
              rules={rules}
              names={names}
              policyScope={{ type: rulesFor.interface_scope_type, roles: rulesFor.interface_scope_roles, names: rulesFor.interface_scope_names }}
            />
          )}
          <p style={{ fontSize: 12, color: '#97846c', margin: '10px 0 0' }}>
            Loopback, established/related connections and management SSH are added by the compiler at deploy time and are not listed.
          </p>

          <details style={{ marginTop: 16 }}>
            <summary style={{ cursor: 'pointer', fontWeight: 600, color: '#5c4633' }}>Impact analysis (optional)</summary>
            <div style={{ marginTop: 10 }}>
              <label style={{ display: 'block', fontSize: '12px', fontWeight: 600, color: '#5c4633', marginBottom: 4 }}>Compare against</label>
              {approvedVersions.length > 0 ? (
                <select
                  value={currentVersionId}
                  onChange={(e) => setCurrentVersionId(e.target.value)}
                  style={{ width: '100%', padding: '6px 8px', border: '1px solid #d4c9b8', borderRadius: 6, fontSize: '13px' }}
                >
                  <option value="">Select a version...</option>
                  {approvedVersions.map((av: any) => (
                    <option key={av.id} value={av.id}>
                      v{av.version_number} ({av.status}) {av.change_summary ? `: ${av.change_summary}` : ''}
                    </option>
                  ))}
                </select>
              ) : (
                <div style={{ fontSize: '12px', color: '#97846c' }}>No approved or deployed version to compare against.</div>
              )}
              <label style={{ display: 'block', fontSize: '12px', fontWeight: 600, color: '#5c4633', margin: '10px 0 4px' }}>Sample hosts (1 to 3)</label>
              <div style={{ display: 'flex', flexWrap: 'wrap', gap: '4px 14px', maxHeight: 90, overflowY: 'auto' }}>
                {hosts.slice(0, 15).map((h) => (
                  <label key={h.id} style={{ display: 'flex', alignItems: 'center', gap: 4, fontSize: '12px' }}>
                    <input
                      type="checkbox"
                      checked={sampleHostIds.includes(h.id)}
                      onChange={(e) => setSampleHostIds((prev) => (e.target.checked ? [...prev, h.id].slice(0, 3) : prev.filter((id) => id !== h.id)))}
                    />
                    {h.hostname}
                  </label>
                ))}
              </div>
              <button
                className="btn-small btn-primary"
                style={{ marginTop: 10 }}
                onClick={loadImpactDiff}
                disabled={!currentVersionId || sampleHostIds.length === 0 || loadingDiff}
              >
                {loadingDiff ? 'Analyzing...' : 'Analyze impact'}
              </button>
              {impactDiff && impactDiff.length > 0 && (
                <div style={{ marginTop: 12 }}>
                  {impactDiff.map((diff: any) => (
                    <div key={diff.hostId} style={{ padding: 8, background: '#f0ebe2', borderRadius: 6, marginBottom: 6, fontSize: '12px' }}>
                      <strong>{diff.hostname}</strong>
                      <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 4, marginTop: 4 }}>
                        <span style={{ color: '#5a7a3a' }}>+{diff.summary.totalNewAllows} new allows</span>
                        <span style={{ color: '#a63d2f' }}>+{diff.summary.totalNewDenies} new denies</span>
                        <span style={{ color: '#e65100' }}>-{diff.summary.totalRemovedAllows} removed allows</span>
                        <span style={{ color: '#e65100' }}>-{diff.summary.totalRemovedDenies} removed denies</span>
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </details>
        </Modal>
      )}

      {/* Rejection dialog: only opened by the Reject button */}
      {rejectFor && (
        <Modal
          title={`Reject ${label(rejectFor)}`}
          onClose={() => { setRejectFor(null); setRejectReason(''); }}
          footer={
            <>
              <button className="btn-secondary" onClick={() => { setRejectFor(null); setRejectReason(''); }}>Cancel</button>
              <button className="btn-danger" onClick={confirmReject} disabled={!rejectReason.trim() || actionLoading === rejectFor.id}>Confirm rejection</button>
            </>
          }
        >
          <p style={{ marginTop: 0, color: '#5c4633' }}>
            The author sees this reason and can fix the version and send it again. It is stored in the audit log with your name and the time.
          </p>
          {reasonOf(rejectFor) && (
            <div style={{ background: '#f0ebe2', borderRadius: 8, padding: '8px 12px', marginBottom: 12, fontSize: 13 }}>
              The author's reason: <span style={{ whiteSpace: 'pre-wrap' }}>{reasonOf(rejectFor)}</span>
            </div>
          )}
          <label htmlFor="reject-reason" style={{ display: 'block', fontWeight: 600, marginBottom: 6 }}>Reason for rejection *</label>
          <textarea
            id="reject-reason"
            value={rejectReason}
            onChange={(e) => setRejectReason(e.target.value)}
            rows={4}
            placeholder="For example: port 3306 must not be open to 0.0.0.0/0; restrict it to the app subnet."
            style={{ width: '100%', boxSizing: 'border-box' }}
            autoFocus
          />
        </Modal>
      )}
    </div>
  );
}
