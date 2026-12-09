import { Fragment, useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';

import { Pagination } from '../components/Pagination';
import { api, errorMessage, isApiError } from '../lib/api';
import { useAuth, hasRole } from '../lib/auth-context';
import { editableVersionId, editTargetHint, pickEditTarget, policyStatusLine } from '../lib/edit-policy';

export function PolicySetsPage() {
  const navigate = useNavigate();
  const { roles } = useAuth();
  const canManage = hasRole(roles, 'operator', 'admin');
  const [policySets, setPolicySets] = useState<any[]>([]);
  const [tags, setTags] = useState<any[]>([]);
  const [vlans, setVlans] = useState<any[]>([]);
  const [hosts, setHosts] = useState<any[]>([]);
  const [showCreate, setShowCreate] = useState(false);
  const [showImport, setShowImport] = useState(false);
  const [importText, setImportText] = useState('');
  const [importUpdateScope, setImportUpdateScope] = useState(false);
  const [importBusy, setImportBusy] = useState(false);
  const [importResult, setImportResult] = useState<any>(null);
  const [error, setError] = useState<string>('');
  const [loading, setLoading] = useState(true);

  // Form state
  const [formName, setFormName] = useState('');
  const [formDescription, setFormDescription] = useState('');
  const [formScopeType, setFormScopeType] = useState<'TAG' | 'VLAN' | 'HOST_LIST'>('TAG');
  const [formScopeTagId, setFormScopeTagId] = useState('');
  const [formScopeVlanId, setFormScopeVlanId] = useState('');
  const [formHostIds, setFormHostIds] = useState<string[]>([]);
  const [formBaseId, setFormBaseId] = useState('');
  const [formIsAddon, setFormIsAddon] = useState(false);
  // Rows opened with the arrow, and the versions loaded for them.
  const [expanded, setExpanded] = useState<Set<string>>(new Set());
  const [versionsBySet, setVersionsBySet] = useState<Record<string, any[] | 'loading' | 'error'>>({});

  async function toggleExpanded(policySetId: string) {
    const next = new Set(expanded);
    if (next.has(policySetId)) {
      next.delete(policySetId);
      setExpanded(next);
      return;
    }
    next.add(policySetId);
    setExpanded(next);
    setVersionsBySet((m) => ({ ...m, [policySetId]: 'loading' }));
    try {
      const { versions } = await api.versions(policySetId);
      setVersionsBySet((m) => ({ ...m, [policySetId]: versions }));
    } catch {
      setVersionsBySet((m) => ({ ...m, [policySetId]: 'error' }));
    }
  }

  const VERSION_STATUS: Record<string, { label: string; bg: string; color: string; next: string }> = {
    DRAFT: { label: 'Draft', bg: '#f5f5f5', color: '#666', next: 'Edit the rules, then submit for approval' },
    REJECTED: { label: 'Rejected', bg: '#faf0ee', color: '#a63d2f', next: 'Fix the rules, then resubmit' },
    PENDING_APPROVAL: { label: 'Waiting for approval', bg: '#fff3e0', color: '#e65100', next: 'An approver must approve or reject it' },
    APPROVED: { label: 'Approved', bg: '#f0ebe2', color: '#8b6914', next: 'Ready to deploy' },
    DEPLOYED: { label: 'Deployed', bg: '#e8f5e9', color: '#2e7d32', next: 'Frozen: "Edit rules" makes a new version from it' },
    ARCHIVED: { label: 'Archived', bg: '#f1eee8', color: '#97846c', next: 'Kept for reference' },
  };
  
  // Host selection filtering state
  const [hostSearchQuery, setHostSearchQuery] = useState('');
  const [hostFilterVlan, setHostFilterVlan] = useState<string>('');

  // Policy set filtering state
  const [filterSearch, setFilterSearch] = useState('');
  const [filterScopeType, setFilterScopeType] = useState<string>('');
  const [filterScopeTarget, setFilterScopeTarget] = useState<string>('');
  // Project: answered by the server (the policy sets whose scope contains a host of the project); null = no filter
  const [filterProject, setFilterProject] = useState('');
  const [projectSetIds, setProjectSetIds] = useState<Set<string> | null>(null);
  // Made by: '' = all, 'manual' = not from a blueprint, otherwise a blueprint id
  const [filterOrigin, setFilterOrigin] = useState('');
  const [filterStatus, setFilterStatus] = useState('');
  useEffect(() => {
    if (!filterProject) { setProjectSetIds(null); return; }
    let cancelled = false;
    api.policySets(filterProject)
      .then((r) => { if (!cancelled) setProjectSetIds(new Set((r.policySets || []).map((p: any) => p.id))); })
      .catch((e) => { if (!cancelled) { setProjectSetIds(new Set()); setError(`Failed to filter by project: ${e.message || e}`); } });
    return () => { cancelled = true; };
  }, [filterProject]);
  // Pagination (the list is loaded once and filtered in the browser, so it is paged in the browser too)
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(25);
  useEffect(() => { setPage(1); }, [filterSearch, filterScopeType, filterScopeTarget, filterProject, filterOrigin, filterStatus, pageSize]);

  useEffect(() => {
    loadData();
  }, []);

  async function runImport(dryRun: boolean) {
    setImportBusy(true);
    setError('');
    try {
      const r = await api.importPolicy(importText, { dryRun, updateScope: importUpdateScope });
      setImportResult(r);
      if (!dryRun && r.action !== 'unchanged') loadData();
    } catch (e: any) {
      // Validation problems come back as a structured 400
      const body = e?.body && typeof e.body === 'object' ? e.body : null;
      if (body?.problems) setImportResult({ problems: body.problems, message: body.message || 'The document is invalid' });
      else setError(errorMessage(e));
    }
    setImportBusy(false);
  }

  async function loadData() {
    try {
      setLoading(true);
      setError('');
      const [psRes, tagsRes, vlansRes, hostsRes] = await Promise.all([
        api.policySets(),
        api.tags(),
        api.vlans(),
        api.allHosts()
      ]);
      setPolicySets(psRes.policySets || []);
      setTags(tagsRes.tags || []);
      setVlans(vlansRes.vlans || []);
      setHosts(hostsRes.hosts || []);
    } catch (e: any) {
      const errorMsg = e.message || String(e);
      setError(`Failed to load data: ${errorMsg}`);
      console.error('Error loading policy sets:', e);
      // Set empty arrays on error to prevent undefined issues
      setPolicySets([]);
      setTags([]);
      setVlans([]);
      setHosts([]);
    } finally {
      setLoading(false);
    }
  }

  function resetForm() {
    setFormName('');
    setFormDescription('');
    setFormScopeType('TAG');
    setFormScopeTagId('');
    setFormScopeVlanId('');
    setFormHostIds([]);
    setFormBaseId('');
    setFormIsAddon(false);
    setShowCreate(false);
    setError('');
  }

  async function createPolicySet() {
    if (!formName.trim()) {
      setError('Name is required');
      return;
    }

    try {
      const payload: any = {
        name: formName.trim(),
        description: formDescription.trim() || undefined,
        scopeType: formScopeType
      };

      if (formScopeType === 'TAG') {
        if (!formScopeTagId) {
          setError('Please select a tag');
          return;
        }
        payload.scopeTagId = formScopeTagId;
      } else if (formScopeType === 'VLAN') {
        if (!formScopeVlanId) {
          setError('Please select a VLAN');
          return;
        }
        payload.scopeVlanId = formScopeVlanId;
      } else if (formScopeType === 'HOST_LIST') {
        if (formHostIds.length === 0) {
          setError('Please select at least one host');
          return;
        }
        payload.hostIds = formHostIds;
      }

      if (formIsAddon) payload.isAddon = true;
      else if (formBaseId) payload.basePolicySetId = formBaseId;
      await api.createPolicySet(payload);
      resetForm();
      loadData();
    } catch (e: any) {
      setError(errorMessage(e));
    }
  }

  // "Edit rules": opens the draft, making it from the newest approved version when there is none (lib/edit-policy.ts).
  async function editRules(policySetId: string) {
    try {
      const loaded = versionsBySet[policySetId];
      const { versionId } = await editableVersionId(policySetId, Array.isArray(loaded) ? loaded : undefined);
      navigate(`/policy-version/${versionId}`);
    } catch (e: any) {
      setError(errorMessage(e));
    }
  }

  async function deletePolicySet(id: string, name: string) {
    if (!confirm(`Delete policy set "${name}"? This can only be done if the policy set has no versions.`)) return;
    try {
      await api.deletePolicySet(id);
      setError('');
      loadData();
    } catch (e: any) {
      if (isApiError(e) && e.status === 409) {
        setError(`Cannot delete "${name}": ${e.message}`);
      } else {
        setError(errorMessage(e));
      }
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

  return (
    <div className="page">
      <div className="page-header">
        <h2>Policy Sets</h2>
        {canManage && (
          <div style={{ display: 'flex', gap: 8 }}>
            <button onClick={() => { setShowImport(true); setImportResult(null); }} className="btn-secondary" title="Policy as code: import a YAML/JSON policy document">Import YAML/JSON</button>
            <button onClick={() => setShowCreate(true)} className="btn-primary">+ Create Policy Set</button>
          </div>
        )}
      </div>

      {showImport && canManage && (
        <div className="card" style={{ border: '1px solid #d4c9b8' }}>
          <h3>Import a policy (policy as code)</h3>
          <p style={{ fontSize: '0.9em', color: '#666', marginTop: 0 }}>
            Paste or load a <code>segmentra.io/v1</code> <code>PolicySet</code> document (YAML or JSON; tags, VLANs and hosts by name). It creates the policy set, or a new
            <strong> DRAFT</strong> version of the policy set with the same name. Nothing is approved or deployed: the draft still goes through the normal approval.
            Use <strong>Check</strong> first to see exactly what would change. See <code>docs/policy-as-code.md</code>.
          </p>
          <input type="file" accept=".yaml,.yml,.json,text/yaml,application/json" onChange={async (e) => {
            const f = e.target.files?.[0];
            if (f) { setImportText(await f.text()); setImportResult(null); }
          }} />
          <textarea rows={14} value={importText} onChange={(e) => { setImportText(e.target.value); setImportResult(null); }} spellCheck={false}
            placeholder={'apiVersion: segmentra.io/v1\nkind: PolicySet\nmetadata:\n  name: web-servers\nspec:\n  scope:\n    type: TAG\n    tag: web\n  rules:\n    - action: ALLOW\n      protocol: tcp\n      ports: "443"\n      source: 10.0.0.0/8'}
            style={{ width: '100%', fontFamily: 'monospace', fontSize: '12px', marginTop: 8 }} />
          <label style={{ display: 'flex', gap: 6, alignItems: 'center', fontSize: '0.9em', marginTop: 6 }}>
            <input type="checkbox" checked={importUpdateScope} onChange={(e) => setImportUpdateScope(e.target.checked)} style={{ width: 'auto' }} />
            Also change the scope (which hosts the policy applies to) of an existing policy set to the one in the document
          </label>
          {importResult && (
            <div role="status" style={{ marginTop: 10, padding: '8px 12px', borderRadius: 6, fontSize: '0.9em', background: importResult.problems ? '#faf0ee' : '#eef4e8', border: `1px solid ${importResult.problems ? '#e8c4bd' : '#c9dcb8'}` }}>
              {importResult.problems ? (
                <>
                  <strong style={{ color: '#a63d2f' }}>{importResult.message}</strong>
                  <ul style={{ margin: '6px 0 0 18px' }}>{importResult.problems.map((p: any, i: number) => <li key={i}><code>{p.path}</code>: {p.message}</li>)}</ul>
                </>
              ) : (
                <>
                  <strong>{importResult.dryRun ? 'Check: ' : ''}{importResult.action === 'created'
                    ? `${importResult.dryRun ? 'Would create' : 'Created'} "${importResult.name}" with a DRAFT v1`
                    : importResult.action === 'new_version'
                      ? `${importResult.dryRun ? 'Would add' : 'Added'} DRAFT version v${importResult.versionNumber} of "${importResult.name}"`
                      : `No change: "${importResult.name}" already matches v${importResult.matchesVersion} (${importResult.versionStatus})`}</strong>
                  {(importResult.diff?.added?.length > 0 || importResult.diff?.removed?.length > 0 || importResult.diff?.reordered) && (
                    <ul style={{ margin: '6px 0 0 18px', fontFamily: 'monospace', fontSize: '12px', listStyle: 'none', padding: 0 }}>
                      {importResult.diff.added.map((a: string, i: number) => <li key={`a${i}`} style={{ color: '#3f5a26' }}>+ {a}</li>)}
                      {importResult.diff.removed.map((a: string, i: number) => <li key={`r${i}`} style={{ color: '#a63d2f' }}>- {a}</li>)}
                      {importResult.diff.reordered && <li>~ rules reordered</li>}
                    </ul>
                  )}
                  {importResult.warnings?.map((w: string, i: number) => <div key={i} style={{ color: '#8b6914', marginTop: 4 }}>! {w}</div>)}
                </>
              )}
            </div>
          )}
          <div className="form-actions" style={{ marginTop: 10 }}>
            <button className="btn-secondary" disabled={!importText.trim() || importBusy} onClick={() => runImport(true)}>Check (dry run)</button>
            <button className="btn-primary" disabled={!importText.trim() || importBusy || !!importResult?.problems} onClick={() => runImport(false)}>Import as DRAFT</button>
            <button className="btn-secondary" onClick={() => setShowImport(false)}>Close</button>
          </div>
        </div>
      )}

      {error && <div className="error-banner">{error}</div>}

      {loading && (
        <div style={{ padding: 20, textAlign: 'center', color: '#666' }}>Loading policy sets...</div>
      )}

      {!loading && showCreate && canManage && (
        <div className="card">
          <h3>Create Policy Set</h3>
          <div className="form-grid">
            <div className="form-group">
              <label>Name *</label>
              <input
                type="text"
                value={formName}
                onChange={(e) => setFormName(e.target.value)}
                placeholder="e.g., Web Servers Policy"
              />
            </div>
            <div className="form-group">
              <label>Description</label>
              <textarea
                value={formDescription}
                onChange={(e) => setFormDescription(e.target.value)}
                placeholder="Optional description"
                rows={3}
              />
            </div>
            <div className="form-group">
              <label style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                <input type="checkbox" checked={formIsAddon} onChange={(e) => setFormIsAddon(e.target.checked)} style={{ width: 'auto' }} />
                Additive: add this policy along with any other rules the servers run
              </label>
            </div>
            {!formIsAddon && <div className="form-group">
              <label>Builds on (optional)</label>
              <select value={formBaseId} onChange={(e) => setFormBaseId(e.target.value)}>
                <option value="">Nothing — this policy set stands alone</option>
                {policySets.filter((p) => !p.base_policy_set_id && !p.is_addon).map((p) => (
                  <option key={p.id} value={p.id}>{p.name}</option>
                ))}
              </select>
              <small style={{ color: '#666', fontSize: '0.85em' }}>
                Layering: every deployment of this set also puts the newest approved version of the chosen set on the
                hosts, ahead of this set's own rules. Use it for a shared baseline (SSH, monitoring) kept in one place.
              </small>
            </div>}
            <div className="form-group">
              <label>Scope Type *</label>
              <select value={formScopeType} onChange={(e) => setFormScopeType(e.target.value as any)}>
                <option value="TAG">Tag (all hosts with a tag)</option>
                <option value="VLAN">VLAN (all hosts in a VLAN)</option>
                <option value="HOST_LIST">Host List (specific hosts)</option>
              </select>
            </div>

            {formScopeType === 'TAG' && (
              <div className="form-group">
                <label>Tag *</label>
                <select value={formScopeTagId} onChange={(e) => setFormScopeTagId(e.target.value)}>
                  <option value="">Select tag</option>
                  {tags.map((t) => (
                    <option key={t.id} value={t.id}>{t.name}</option>
                  ))}
                </select>
              </div>
            )}

            {formScopeType === 'VLAN' && (
              <div className="form-group">
                <label>VLAN *</label>
                <select value={formScopeVlanId} onChange={(e) => setFormScopeVlanId(e.target.value)}>
                  <option value="">Select VLAN</option>
                  {vlans.map((v) => (
                    <option key={v.id} value={v.id}>{v.name} (VLAN {v.vlan_tag})</option>
                  ))}
                </select>
              </div>
            )}

            {formScopeType === 'HOST_LIST' && (
              <div className="form-group" style={{ gridColumn: '1 / -1' }}>
                <label>Hosts * (select multiple)</label>
                
                {/* Host Selection Filters */}
                <div style={{ marginBottom: 12, padding: 12, background: '#f5f5f5', borderRadius: 8 }}>
                  <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(200px, 1fr))', gap: 12, marginBottom: 8 }}>
                    <div>
                      <label style={{ display: 'block', marginBottom: 4, fontSize: '0.9em', fontWeight: 500 }}>Search Hostname</label>
                      <input
                        type="text"
                        value={hostSearchQuery}
                        onChange={(e) => setHostSearchQuery(e.target.value)}
                        placeholder="e.g., *.nginx.domain.com or web-*"
                        style={{ width: '100%', padding: '6px 8px', border: '1px solid #ddd', borderRadius: 4 }}
                      />
                      <small style={{ display: 'block', marginTop: 4, fontSize: '0.8em', color: '#666' }}>
                        Supports wildcards: * matches any characters
                      </small>
                    </div>
                    <div>
                      <label style={{ display: 'block', marginBottom: 4, fontSize: '0.9em', fontWeight: 500 }}>Filter by VLAN</label>
                      <select
                        value={hostFilterVlan}
                        onChange={(e) => setHostFilterVlan(e.target.value)}
                        style={{ width: '100%', padding: '6px 8px', border: '1px solid #ddd', borderRadius: 4 }}
                      >
                        <option value="">All VLANs</option>
                        {vlans.map((v) => (
                          <option key={v.id} value={v.id}>{v.name} (VLAN {v.vlan_tag})</option>
                        ))}
                      </select>
                    </div>
                  </div>
                  {(hostSearchQuery || hostFilterVlan) && (
                    <button
                      onClick={() => {
                        setHostSearchQuery('');
                        setHostFilterVlan('');
                      }}
                      className="btn-small btn-secondary"
                    >
                      Clear Filters
                    </button>
                  )}
                </div>

                {/* Filtered Hosts Table */}
                {(() => {
                  // Filter hosts based on search and VLAN
                  let filteredHosts = hosts;
                  
                  // Filter by VLAN
                  if (hostFilterVlan) {
                    filteredHosts = filteredHosts.filter((h) => h.vlan_id === hostFilterVlan);
                  }
                  
                  // Filter by search query (supports wildcards)
                  if (hostSearchQuery.trim()) {
                    const searchPattern = hostSearchQuery.trim().toLowerCase();
                    // Convert wildcard pattern to regex
                    const regexPattern = searchPattern
                      .replace(/[.*+?^${}()|[\]\\]/g, '\\$&') // Escape special regex chars
                      .replace(/\\\*/g, '.*') // Convert \* to .*
                      .replace(/\\\?/g, '.'); // Convert \? to . (optional, for future)
                    const regex = new RegExp(`^${regexPattern}$`, 'i');
                    
                    filteredHosts = filteredHosts.filter((h) => {
                      const hostname = (h.hostname || '').toLowerCase();
                      const mgmtIp = (h.mgmt_ip || '').toLowerCase();
                      return regex.test(hostname) || regex.test(mgmtIp);
                    });
                  }
                  
                  return (
                    <div style={{ border: '1px solid #ddd', borderRadius: 4, overflow: 'hidden' }}>
                      <div style={{ maxHeight: '400px', overflowY: 'auto' }}>
                        <table className="data-table" style={{ margin: 0 }}>
                          <thead style={{ position: 'sticky', top: 0, background: '#f5f5f5', zIndex: 10 }}>
                            <tr>
                              <th style={{ width: 40 }}>
                                <input
                                  type="checkbox"
                                  checked={filteredHosts.length > 0 && filteredHosts.every(h => formHostIds.includes(h.id))}
                                  onChange={(e) => {
                                    if (e.target.checked) {
                                      // Add all filtered hosts
                                      const newIds = [...new Set([...formHostIds, ...filteredHosts.map(h => h.id)])];
                                      setFormHostIds(newIds);
                                    } else {
                                      // Remove all filtered hosts
                                      const filteredIds = new Set(filteredHosts.map(h => h.id));
                                      setFormHostIds(formHostIds.filter(id => !filteredIds.has(id)));
                                    }
                                  }}
                                />
                              </th>
                              <th>Hostname</th>
                              <th>Mgmt IP</th>
                              <th>VLAN</th>
                              <th>Tags</th>
                            </tr>
                          </thead>
                          <tbody>
                            {filteredHosts.map((h) => (
                              <tr key={h.id}>
                                <td>
                                  <input
                                    type="checkbox"
                                    checked={formHostIds.includes(h.id)}
                                    onChange={(e) => {
                                      if (e.target.checked) {
                                        setFormHostIds([...formHostIds, h.id]);
                                      } else {
                                        setFormHostIds(formHostIds.filter(id => id !== h.id));
                                      }
                                    }}
                                  />
                                </td>
                                <td><strong>{h.hostname}</strong></td>
                                <td>{h.mgmt_ip || '-'}</td>
                                <td>
                                  {h.vlan_name ? (
                                    <span>{h.vlan_name} <code>({h.vlan_tag})</code></span>
                                  ) : (
                                    '-'
                                  )}
                                </td>
                                <td>
                                  {h.tags && h.tags.length > 0 ? (
                                    <div style={{ display: 'flex', flexWrap: 'wrap', gap: 4 }}>
                                      {h.tags.map((tag: any) => (
                                        <span key={tag.id} style={{ background: '#e3f2fd', padding: '2px 8px', borderRadius: 4, fontSize: '0.85em' }}>
                                          {tag.name}
                                        </span>
                                      ))}
                                    </div>
                                  ) : (
                                    '-'
                                  )}
                                </td>
                              </tr>
                            ))}
                            {filteredHosts.length === 0 && (
                              <tr>
                                <td colSpan={5} className="empty-state" style={{ textAlign: 'center', padding: '24px' }}>
                                  {hostSearchQuery || hostFilterVlan
                                    ? 'No hosts match your filters. Try adjusting your search criteria.'
                                    : 'No hosts available.'}
                                </td>
                              </tr>
                            )}
                          </tbody>
                        </table>
                      </div>
                      <div style={{ padding: 8, background: '#f5f5f5', borderTop: '1px solid #ddd', fontSize: '0.9em', color: '#666' }}>
                        Showing {filteredHosts.length} of {hosts.length} hosts
                        {formHostIds.length > 0 && (
                          <span style={{ marginLeft: 16, fontWeight: 500 }}>
                            • {formHostIds.length} selected
                          </span>
                        )}
                      </div>
                    </div>
                  );
                })()}
              </div>
            )}
          </div>

          <div className="form-actions">
            <button onClick={createPolicySet} className="btn-primary">Create</button>
            <button onClick={resetForm} className="btn-secondary">Cancel</button>
          </div>
        </div>
      )}

      {!loading && (() => {
        // Filter policy sets
        let filtered = policySets;
        if (filterSearch.trim()) {
          const q = filterSearch.toLowerCase();
          filtered = filtered.filter(ps =>
            (ps.name || '').toLowerCase().includes(q) ||
            (ps.description || '').toLowerCase().includes(q)
          );
        }
        if (filterScopeType) {
          filtered = filtered.filter(ps => ps.scope_type === filterScopeType);
        }
        if (filterScopeTarget) {
          filtered = filtered.filter(ps =>
            ps.scope_tag_id === filterScopeTarget || ps.scope_vlan_id === filterScopeTarget
          );
        }

        if (filterProject) {
          filtered = filtered.filter(ps => projectSetIds?.has(ps.id));
        }
        if (filterOrigin) {
          filtered = filtered.filter(ps => (filterOrigin === 'manual' ? !ps.blueprint_id : ps.blueprint_id === filterOrigin));
        }
        if (filterStatus) {
          const has: Record<string, (ps: any) => boolean> = {
            deployed: ps => ps.deployed_count > 0,
            approved: ps => ps.approved_count > 0,
            pending: ps => ps.pending_count > 0,
            draft: ps => ps.draft_count > 0,
            rejected: ps => ps.rejected_count > 0,
            none: ps => ps.approved_count === 0
          };
          filtered = filtered.filter(has[filterStatus] ?? (() => true));
        }
        const projectOptions = [...new Set(hosts.map((h: any) => h.project).filter(Boolean) as string[])].sort();
        const blueprintOptions = [...new Map(policySets.filter(ps => ps.blueprint_id).map(ps => [ps.blueprint_id, ps.blueprint_name || 'Project template'] as [string, string])).entries()]
          .sort((a, b) => a[1].localeCompare(b[1]));
        const selectStyle = { width: '100%', padding: '7px 10px', border: '1px solid #d4c9b8', borderRadius: 6, fontSize: '13px' };
        const labelStyle = { display: 'block', fontSize: '12px', fontWeight: 600, color: '#5c4633', marginBottom: 4 };

        const totalPages = Math.max(1, Math.ceil(filtered.length / pageSize));
        const currentPage = Math.min(page, totalPages);
        const pageStart = (currentPage - 1) * pageSize;
        const visible = filtered.slice(pageStart, pageStart + pageSize);

        // Build scope target options based on selected scope type
        const scopeTargetOptions: { id: string; label: string }[] = [];
        if (filterScopeType === 'TAG') {
          tags.forEach(t => scopeTargetOptions.push({ id: t.id, label: t.name }));
        } else if (filterScopeType === 'VLAN') {
          vlans.forEach(v => scopeTargetOptions.push({ id: v.id, label: `${v.name} (${v.vlan_tag})` }));
        } else if (!filterScopeType) {
          // Show all tags and vlans when no scope type selected
          tags.forEach(t => scopeTargetOptions.push({ id: t.id, label: `Tag: ${t.name}` }));
          vlans.forEach(v => scopeTargetOptions.push({ id: v.id, label: `VLAN: ${v.name} (${v.vlan_tag})` }));
        }

        return (
        <div className="card">
          <div style={{
            padding: 12,
            marginBottom: 16,
            background: '#f0ebe2',
            borderRadius: 8,
            border: '1px solid #d4c9b8',
            display: 'flex',
            alignItems: 'center',
            gap: 8
          }}>
            <div style={{ flex: 1, fontSize: '13px', color: '#5c4633' }}>
              <strong>Tip:</strong> To add firewall rules, click <strong>"New Version"</strong> on a policy set.
              This will create a new policy version where you can add, edit, and manage firewall rules.
              <br />
              <strong>OT/IoT:</strong> To create firewall policies for IoT devices, create a policy set scoped to TAG <code style={{ background: '#fdfcf9', padding: '1px 6px', borderRadius: 4 }}>iot-gateway</code> and add rules referencing IoT device IPs.
            </div>
          </div>

          {/* Filters */}
          <div style={{ display: 'flex', gap: 10, marginBottom: 16, flexWrap: 'wrap', alignItems: 'flex-end' }}>
            <div style={{ flex: '1 1 220px', minWidth: 180 }}>
              <label style={{ display: 'block', fontSize: '12px', fontWeight: 600, color: '#5c4633', marginBottom: 4 }}>Search</label>
              <input
                type="text"
                value={filterSearch}
                onChange={(e) => setFilterSearch(e.target.value)}
                placeholder="Search by name or description..."
                style={{ width: '100%', padding: '7px 10px', border: '1px solid #d4c9b8', borderRadius: 6, fontSize: '13px' }}
              />
            </div>
            <div style={{ minWidth: 150 }}>
              <label style={{ display: 'block', fontSize: '12px', fontWeight: 600, color: '#5c4633', marginBottom: 4 }}>Scope Type</label>
              <select
                value={filterScopeType}
                onChange={(e) => { setFilterScopeType(e.target.value); setFilterScopeTarget(''); }}
                style={{ width: '100%', padding: '7px 10px', border: '1px solid #d4c9b8', borderRadius: 6, fontSize: '13px' }}
              >
                <option value="">All Types</option>
                <option value="TAG">Tag</option>
                <option value="VLAN">VLAN</option>
                <option value="HOST_LIST">Host List</option>
              </select>
            </div>
            {scopeTargetOptions.length > 0 && filterScopeType !== 'HOST_LIST' && (
              <div style={{ minWidth: 180 }}>
                <label style={{ display: 'block', fontSize: '12px', fontWeight: 600, color: '#5c4633', marginBottom: 4 }}>
                  {filterScopeType === 'TAG' ? 'Tag' : filterScopeType === 'VLAN' ? 'VLAN' : 'Tag / VLAN'}
                </label>
                <select
                  value={filterScopeTarget}
                  onChange={(e) => setFilterScopeTarget(e.target.value)}
                  style={{ width: '100%', padding: '7px 10px', border: '1px solid #d4c9b8', borderRadius: 6, fontSize: '13px' }}
                >
                  <option value="">All</option>
                  {scopeTargetOptions.map(o => (
                    <option key={o.id} value={o.id}>{o.label}</option>
                  ))}
                </select>
              </div>
            )}
            {projectOptions.length > 0 && (
              <div style={{ minWidth: 200 }}>
                <label style={labelStyle} title="Policy sets whose scope (tag, VLAN or host list) contains a server of this project">Project</label>
                <select value={filterProject} onChange={(e) => setFilterProject(e.target.value)} style={selectStyle} aria-label="Filter by project">
                  <option value="">All Projects</option>
                  {projectOptions.map(p => <option key={p} value={p}>{p}</option>)}
                </select>
              </div>
            )}
            {blueprintOptions.length > 0 && (
              <div style={{ minWidth: 170 }}>
                <label style={labelStyle}>Made by</label>
                <select value={filterOrigin} onChange={(e) => setFilterOrigin(e.target.value)} style={selectStyle} aria-label="Filter by origin">
                  <option value="">All</option>
                  <option value="manual">Made by hand</option>
                  {blueprintOptions.map(([id, name]) => <option key={id} value={id}>Project template: {name}</option>)}
                </select>
              </div>
            )}
            <div style={{ minWidth: 170 }}>
              <label style={labelStyle}>Versions</label>
              <select value={filterStatus} onChange={(e) => setFilterStatus(e.target.value)} style={selectStyle} aria-label="Filter by version status">
                <option value="">Any</option>
                <option value="deployed">Has a deployed version</option>
                <option value="approved">Has an approved version</option>
                <option value="pending">Waiting for approval</option>
                <option value="draft">Has a draft</option>
                <option value="rejected">Has a rejected version</option>
                <option value="none">Nothing approved yet</option>
              </select>
            </div>
            {(filterSearch || filterScopeType || filterScopeTarget || filterProject || filterOrigin || filterStatus) && (
              <button
                onClick={() => { setFilterSearch(''); setFilterScopeType(''); setFilterScopeTarget(''); setFilterProject(''); setFilterOrigin(''); setFilterStatus(''); }}
                style={{
                  padding: '7px 14px',
                  background: 'transparent',
                  color: '#5c4633',
                  border: '1px solid #d4c9b8',
                  borderRadius: 6,
                  fontSize: '13px',
                  cursor: 'pointer',
                  alignSelf: 'flex-end',
                }}
              >
                Clear Filters
              </button>
            )}
            <div style={{ alignSelf: 'flex-end', fontSize: '12px', color: '#97846c' }}>
              {filtered.length} of {policySets.length} policy sets
            </div>
          </div>

          <table className="data-table">
            <thead>
              <tr>
                <th>Name</th>
                <th>Description</th>
                <th>Scope</th>
                <th>Versions</th>
                <th>Actions</th>
              </tr>
            </thead>
            <tbody>
              {visible.map((ps) => (
                <Fragment key={ps.id}>
                <tr>
                  <td>
                    <button
                      onClick={() => toggleExpanded(ps.id)}
                      aria-expanded={expanded.has(ps.id)}
                      title={expanded.has(ps.id) ? 'Hide the versions' : 'Show the versions of this policy'}
                      style={{ background: 'none', border: 'none', cursor: 'pointer', padding: '0 6px 0 0', fontSize: '13px', color: '#8b6914' }}
                    >{expanded.has(ps.id) ? '▼' : '▶'}</button>
                    <strong style={{ cursor: 'pointer' }} onClick={() => toggleExpanded(ps.id)}>{ps.name}</strong>
                    {ps.blueprint_id && <div style={{ fontSize: '11px', color: '#8b6914' }} title="Generated from a Project Template">Project template: {ps.blueprint_name}</div>}
                    {ps.base_policy_set_name && <div style={{ fontSize: '11px', color: '#78644e' }}>Builds on: {ps.base_policy_set_name}</div>}
                    {ps.is_addon && <div style={{ fontSize: '11px', color: '#2c6e49' }} title="Add-on policy: these rules are added to the servers in its scope on top of the policy each server already has (for example the one from a project template). It is approved like any policy but never deployed by itself.">Add-on policy: added to the servers' other policies</div>}
                  </td>
                  <td>{ps.description || '-'}</td>
                  <td>{getScopeDisplay(ps)}</td>
                  <td>
                    <div style={{ display: 'flex', gap: 4, flexWrap: 'wrap', alignItems: 'center' }}>
                      {ps.deployed_count > 0 && (
                        <span style={{ display: 'inline-block', padding: '2px 8px', borderRadius: 10, fontSize: '11px', fontWeight: 600, background: '#e8f5e9', color: '#2e7d32', border: '1px solid #a5d6a7' }}>
                          {ps.deployed_count} Deployed
                        </span>
                      )}
                      {ps.approved_count > 0 && (
                        <span style={{ display: 'inline-block', padding: '2px 8px', borderRadius: 10, fontSize: '11px', fontWeight: 600, background: '#f0ebe2', color: '#8b6914', border: '1px solid #d4c9b8' }}>
                          {ps.approved_count} Approved
                        </span>
                      )}
                      {ps.pending_count > 0 && (
                        <span style={{ display: 'inline-block', padding: '2px 8px', borderRadius: 10, fontSize: '11px', fontWeight: 600, background: '#fff3e0', color: '#e65100', border: '1px solid #ffcc80' }}>
                          {ps.pending_count} Pending
                        </span>
                      )}
                      {ps.rejected_count > 0 && (
                        <span title="Rejected by an approver: open the policy set, fix the rules and resubmit" style={{ padding: '2px 8px', borderRadius: 10, fontSize: 11, fontWeight: 600, background: '#faf0ee', color: '#a63d2f', border: '1px solid #e8c4bf' }}>
                          {ps.rejected_count} Rejected
                        </span>
                      )}
                      {ps.draft_count > 0 && (
                        <span style={{ display: 'inline-block', padding: '2px 8px', borderRadius: 10, fontSize: '11px', fontWeight: 600, background: '#f5f5f5', color: '#666', border: '1px solid #ddd' }}>
                          {ps.draft_count} Draft
                        </span>
                      )}
                      {ps.version_count === 0 && (
                        <span style={{ fontSize: '12px', color: '#97846c' }}>No versions</span>
                      )}
                    </div>
                  </td>
                  <td>
                    <div className="host-actions">
                      {canManage && (
                        <button
                          onClick={() => editRules(ps.id)}
                          className="btn-small btn-primary"
                          title={Array.isArray(versionsBySet[ps.id])
                            ? editTargetHint(pickEditTarget(versionsBySet[ps.id] as any[]))
                            : 'Opens the draft of this policy. When the newest version is approved or deployed, a new draft with the same rules is made for you'}
                        >
                          Edit rules
                        </button>
                      )}
                      <button onClick={() => navigate(`/policy-set/${ps.id}`)} className="btn-small btn-action">View</button>
                      {canManage && (ps.version_count === 0 || ps.version_count === '0') && (
                        <button onClick={() => deletePolicySet(ps.id, ps.name)} className="btn-small btn-danger">Delete</button>
                      )}
                    </div>
                  </td>
                </tr>
                {expanded.has(ps.id) && (
                  <tr>
                    <td colSpan={5} style={{ background: '#faf7f1', padding: '10px 16px 14px 34px' }}>
                      {versionsBySet[ps.id] === 'loading' && <span style={{ color: '#97846c' }}>Loading versions…</span>}
                      {versionsBySet[ps.id] === 'error' && <span style={{ color: '#a63d2f' }}>Could not load the versions.</span>}
                      {Array.isArray(versionsBySet[ps.id]) && (() => {
                        const versions = versionsBySet[ps.id] as any[];
                        return (
                          <>
                            <div style={{ fontSize: '13px', marginBottom: 8 }}><strong>Where it stands:</strong> {policyStatusLine(versions)}</div>
                            {versions.length > 0 && (
                              <table className="data-table" style={{ margin: 0 }}>
                                <thead>
                                  <tr><th>Version</th><th>Status</th><th>Next step</th><th>Change summary</th><th>Created</th><th></th></tr>
                                </thead>
                                <tbody>
                                  {versions.map((v) => {
                                    const st = VERSION_STATUS[v.status] ?? { label: v.status, bg: '#f5f5f5', color: '#666', next: '' };
                                    return (
                                      <tr key={v.id}>
                                        <td><strong>v{v.version_number}</strong></td>
                                        <td><span style={{ padding: '2px 8px', borderRadius: 10, fontSize: '11px', fontWeight: 600, background: st.bg, color: st.color }}>{st.label}</span></td>
                                        <td style={{ fontSize: '12px', color: '#78644e' }}>{st.next}</td>
                                        <td style={{ fontSize: '12px' }}>{v.change_summary || '-'}</td>
                                        <td style={{ fontSize: '12px' }}>{new Date(v.created_at).toLocaleString()}</td>
                                        <td><button onClick={() => navigate(`/policy-version/${v.id}`)} className="btn-small btn-action">{v.status === 'DRAFT' || v.status === 'REJECTED' ? 'Edit ›' : 'Open ›'}</button></td>
                                      </tr>
                                    );
                                  })}
                                </tbody>
                              </table>
                            )}
                          </>
                        );
                      })()}
                    </td>
                  </tr>
                )}
                </Fragment>
              ))}
              {filtered.length === 0 && (
                <tr>
                  <td colSpan={5} className="empty-state">
                    {policySets.length === 0
                      ? 'No policy sets yet. Click "Create Policy Set" to create one.'
                      : 'No policy sets match your filters.'}
                  </td>
                </tr>
              )}
            </tbody>
          </table>

          {filtered.length > 0 && <Pagination page={currentPage} pageSize={pageSize} total={filtered.length} onPage={setPage} onPageSize={setPageSize} noun="policy sets" />}
        </div>
        );
      })()}
    </div>
  );
}
