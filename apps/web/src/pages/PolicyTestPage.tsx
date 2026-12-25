import { useState, useEffect, useRef } from 'react';
import { api, errorMessage, isApiError } from '../lib/api';
import { useAuth, hasRole } from '../lib/auth-context';
import { Pagination } from '../components/Pagination';

const STATUS_COLORS: Record<string, string> = {
  PENDING: '#999', DEPLOYING: '#2196F3', RUNNING: '#FF9800', COLLECTING: '#9C27B0',
  ANALYZING: '#673AB7', COMPLETED: '#4CAF50', FAILED: '#f44336',
};

const STATUS_DESCRIPTIONS: Record<string, string> = {
  DEPLOYING: 'Connecting to host via SSH, backing up current rules, deploying log-only policy...',
  RUNNING: 'Log-only policy is active on the host. All traffic is being logged (nothing blocked). Original rules will be restored automatically when the timer expires.',
  COLLECTING: 'Original rules restored. Traffic logs collected. Ready for analysis.',
  COMPLETED: 'Analysis complete. See results below.',
  FAILED: 'Test failed. Check error details.',
};

export function PolicyTestPage() {
  const { roles } = useAuth();
  const canRunTests = hasRole(roles, 'operator', 'approver', 'admin');
  // Operators may only test reviewed (APPROVED/DEPLOYED) versions; approvers/admins can test any version.
  const canTestUnreviewed = hasRole(roles, 'approver', 'admin');
  const [sessions, setSessions] = useState<any[]>([]);
  const [selectedSession, setSelectedSession] = useState<any>(null);
  // What is open right now, for the refresh that runs from a timer.
  const selectedRef = useRef<{ id: string; status: string } | null>(null);
  selectedRef.current = selectedSession;
  const [hosts, setHosts] = useState<any[]>([]);
  const [policyVersions, setPolicyVersions] = useState<any[]>([]);
  const [loading, setLoading] = useState(true);
  // Background refreshes must not blank the page with the full-page loading state.
  const [refreshing, setRefreshing] = useState(false);
  const [actionLoading, setActionLoading] = useState(false);
  const [error, setError] = useState('');
  const [statusMessage, setStatusMessage] = useState('');
  const [showStart, setShowStart] = useState(false);
  const [startForm, setStartForm] = useState({ policyVersionId: '', hostId: '', durationMinutes: 30 });
  // The session list is paged by the API (it never contains the collected logs).
  const [sessionPage, setSessionPage] = useState(1);
  const [sessionPageSize, setSessionPageSize] = useState(25);
  const [sessionTotal, setSessionTotal] = useState(0);

  const load = async (opts: { background?: boolean; page?: number; pageSize?: number } = {}) => {
    if (opts.background) setRefreshing(true);
    else setLoading(true);
    const page = opts.page ?? sessionPage;
    const pageSize = opts.pageSize ?? sessionPageSize;
    try {
      const [sessRes, hostRes] = await Promise.all([
        api.policyTest.listSessions({ limit: pageSize, offset: (page - 1) * pageSize }),
        api.allHosts(),
      ]);
      setSessions(sessRes.sessions);
      setSessionTotal(sessRes.total ?? sessRes.sessions.length);
      setHosts(hostRes.hosts);
      // The open session is separate state (the list rows carry no logs): read it again when the list shows that
      // its status moved on, so the panel and its buttons follow the refresh.
      const open = selectedRef.current;
      const row = open ? sessRes.sessions.find((x) => x.id === open.id) : null;
      if (open && row && row.status !== open.status) {
        api.policyTest.getSession(open.id)
          .then((r) => { if (selectedRef.current?.id === open.id) setSelectedSession(r.session); })
          .catch(() => { /* the next refresh tries again */ });
      }
    } catch (e: any) { setError(errorMessage(e)); }
    if (opts.background) setRefreshing(false);
    else setLoading(false);
  };

  const refresh = () => load({ background: true });
  const changeSessionPage = (page: number, pageSize = sessionPageSize) => {
    setSessionPage(page);
    setSessionPageSize(pageSize);
    load({ background: true, page, pageSize });
  };

  // eslint-disable-next-line react-hooks/exhaustive-deps
  useEffect(() => { load(); }, []);

  // Auto-refresh running sessions every 30 seconds
  useEffect(() => {
    const hasRunning = sessions.some(s => s.status === 'RUNNING' || s.status === 'DEPLOYING');
    if (!hasRunning) return;
    const timer = setInterval(() => { refresh(); }, 30000);
    return () => clearInterval(timer);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [sessions]);

  const loadPolicyVersions = async () => {
    try {
      const psRes = await api.policySets();
      const allVersions: any[] = [];
      for (const ps of psRes.policySets) {
        const vRes = await api.versions(ps.id);
        for (const v of vRes.versions) {
          if (v.status === 'ARCHIVED' || v.status === 'REJECTED') continue;
          const reviewed = v.status === 'APPROVED' || v.status === 'DEPLOYED';
          if (!reviewed && !canTestUnreviewed) continue;
          allVersions.push({ ...v, policySetName: ps.name });
        }
      }
      setPolicyVersions(allVersions);
    } catch (e: any) { setError(errorMessage(e)); }
  };

  const startTest = async () => {
    setActionLoading(true);
    setError('');
    setStatusMessage('');
    try {
      const result = await api.policyTest.start({
        policyVersionId: startForm.policyVersionId,
        hostId: startForm.hostId,
        durationMinutes: startForm.durationMinutes,
      });
      setShowStart(false);
      setStartForm({ policyVersionId: '', hostId: '', durationMinutes: 30 });
      setStatusMessage(result.message);
      refresh();
      selectSession(result.session);
    } catch (e: any) { setError(errorMessage(e)); }
    setActionLoading(false);
  };

  const selectSession = async (s: any) => {
    try {
      const res = await api.policyTest.getSession(s.id);
      setSelectedSession(res.session);
      setStatusMessage('');
    } catch (e: any) { setError(errorMessage(e)); }
  };

  const stopSession = async (id: string) => {
    setActionLoading(true);
    setError('');
    setStatusMessage('Restoring original rules and collecting traffic logs...');
    try {
      const result = await api.policyTest.stop(id);
      setStatusMessage(result.message);
      refresh();
      const res = await api.policyTest.getSession(id);
      setSelectedSession(res.session);
    } catch (e: any) { setError(errorMessage(e)); setStatusMessage(''); }
    setActionLoading(false);
  };

  const collectLogs = async (id: string) => {
    setActionLoading(true);
    setError('');
    setStatusMessage('Connecting to host to collect current logs...');
    try {
      const result = await api.policyTest.collectLogs(id);
      setStatusMessage(result.message);
      // Refresh session to get updated raw_log_data
      const res = await api.policyTest.getSession(id);
      setSelectedSession(res.session);
    } catch (e: any) { setError(errorMessage(e)); setStatusMessage(''); }
    setActionLoading(false);
  };

  const analyzeSession = async (id: string) => {
    setActionLoading(true);
    setError('');
    setStatusMessage('Analyzing collected traffic against policy rules...');
    try {
      const result = await api.policyTest.analyze(id);
      setStatusMessage(result.message);
      const res = await api.policyTest.getSession(id);
      setSelectedSession(res.session);
      refresh();
    } catch (e: any) {
      // not_analyzable: the test is still running/starting or failed; only stopped tests with collected logs can be analyzed.
      setError(isApiError(e) && e.code === 'not_analyzable' ? `${e.message} Stop the test first (its logs are collected when the rules are restored).` : errorMessage(e));
      setStatusMessage('');
      refresh();
    }
    setActionLoading(false);
  };

  if (loading) return <div>Loading...</div>;

  const analysis = selectedSession?.analysis_results
    ? (typeof selectedSession.analysis_results === 'string' ? JSON.parse(selectedSession.analysis_results) : selectedSession.analysis_results)
    : null;

  const rawLogData = selectedSession?.raw_log_data
    ? (typeof selectedSession.raw_log_data === 'string' ? JSON.parse(selectedSession.raw_log_data) : selectedSession.raw_log_data)
    : null;

  const timeRemaining = selectedSession?.status === 'RUNNING' && selectedSession?.scheduled_end_at
    ? Math.max(0, Math.round((new Date(selectedSession.scheduled_end_at).getTime() - Date.now()) / 60000))
    : null;

  return (
    <div>
      <h2>Policy Impact Analysis</h2>
      <p style={{ color: '#666', marginBottom: 16 }}>
        Test a firewall policy against real traffic <strong>before enforcing it</strong>. The policy is deployed in log-only mode
        (nothing gets blocked), traffic is captured, then analyzed to find gaps.
      </p>

      {error && <div style={{ color: 'red', marginBottom: 8, padding: 8, background: '#FFEBEE', borderRadius: 4 }}>{error} <button onClick={() => setError('')}>dismiss</button></div>}
      {statusMessage && <div style={{ color: '#1565C0', marginBottom: 8, padding: 8, background: '#E3F2FD', borderRadius: 4 }}>{statusMessage}</div>}

      <div style={{ marginBottom: 16, display: 'flex', alignItems: 'center', gap: 12 }}>
        {canRunTests && (
          <button onClick={() => { setShowStart(true); loadPolicyVersions(); }} className="btn-primary">+ Start Policy Test</button>
        )}
        {refreshing && <span style={{ fontSize: '12px', color: '#97846c' }}>Refreshing…</span>}
      </div>

      {showStart && canRunTests && (
        <div style={{ border: '1px solid #d4c9b8', padding: 20, marginBottom: 16, borderRadius: 8, background: '#fdfcf9' }}>
          <h3 style={{ marginTop: 0, marginBottom: 8, color: '#292018' }}>Start Policy Test</h3>
          <p style={{ fontSize: '0.9em', color: '#78644e', marginBottom: 16 }}>
            Select a policy version and a target host. Segmentra will SSH into the host, backup its current firewall rules,
            deploy your policy in <strong>log-only mode</strong> (all traffic logged, nothing blocked), wait for the specified duration
            to capture real traffic, then automatically restore the original rules and let you analyze the results.
          </p>
          <div role="note" style={{ background: '#fff8e6', border: '1px solid #f0d58c', color: '#6b5310', padding: '10px 12px', borderRadius: 6, fontSize: '0.88em', marginBottom: 16 }}>
            <strong>Note:</strong> while the session runs, the host is in log-only mode and nothing is blocked. When it ends,
            Segmentra's own rules are restored to their state at the start; rules of Docker, Kubernetes or fail2ban are not touched.
          </div>
          <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 12 }}>
            <div>
              <label style={{ fontSize: '0.85em', fontWeight: 600, color: '#5c4633' }}>Policy Version</label>
              <select value={startForm.policyVersionId} onChange={e => setStartForm(f => ({ ...f, policyVersionId: e.target.value }))} style={{ width: '100%' }}>
                <option value="">Select policy version...</option>
                {policyVersions.map(v => <option key={v.id} value={v.id}>{v.policySetName} v{v.version_number} ({v.status})</option>)}
              </select>
              {!canTestUnreviewed && (
                <div style={{ fontSize: '0.8em', color: '#78644e', marginTop: 4 }}>Only APPROVED or DEPLOYED versions are listed (testing other versions requires approver/admin).</div>
              )}
            </div>
            <div>
              <label style={{ fontSize: '0.85em', fontWeight: 600, color: '#5c4633' }}>Target Host</label>
              <select value={startForm.hostId} onChange={e => setStartForm(f => ({ ...f, hostId: e.target.value }))} style={{ width: '100%' }}>
                <option value="">Select host...</option>
                {hosts.map(h => <option key={h.id} value={h.id}>{h.hostname} ({h.mgmt_ip})</option>)}
              </select>
              <div style={{ fontSize: '0.8em', color: '#78644e', marginTop: 4 }}>Hosts using firewalld or UFW cannot run policy tests yet.</div>
            </div>
            <div>
              <label style={{ fontSize: '0.85em', fontWeight: 600, color: '#5c4633' }}>Duration (minutes)</label>
              <input type="number" value={startForm.durationMinutes} onChange={e => setStartForm(f => ({ ...f, durationMinutes: parseInt(e.target.value) || 30 }))} min={1} max={1440} style={{ width: '100%' }} />
            </div>
          </div>
          <div style={{ marginTop: 16, display: 'flex', gap: 8 }}>
            <button
              onClick={startTest}
              disabled={!startForm.policyVersionId || !startForm.hostId || actionLoading}
              style={{
                padding: '9px 20px',
                background: (!startForm.policyVersionId || !startForm.hostId || actionLoading) ? '#b8a890' : '#5a7a3a',
                color: '#fdfcf9',
                border: 'none',
                borderRadius: 6,
                fontWeight: 600,
                fontSize: '14px',
                cursor: (!startForm.policyVersionId || !startForm.hostId || actionLoading) ? 'not-allowed' : 'pointer',
                opacity: (!startForm.policyVersionId || !startForm.hostId || actionLoading) ? 0.6 : 1,
              }}
            >
              {actionLoading ? 'Deploying...' : 'Start Test'}
            </button>
            <button
              onClick={() => setShowStart(false)}
              style={{
                padding: '9px 20px',
                background: 'transparent',
                color: '#5c4633',
                border: '1px solid #d4c9b8',
                borderRadius: 6,
                fontWeight: 500,
                fontSize: '14px',
                cursor: 'pointer',
              }}
            >
              Cancel
            </button>
          </div>
        </div>
      )}

      {/* Workflow Steps Indicator */}
      {(() => {
        const steps = [
          { num: '1', label: 'Deploy log-only', icon: '>' },
          { num: '2', label: 'Capture traffic', icon: '>' },
          { num: '3', label: 'Restore & collect', icon: '>' },
          { num: '4', label: 'Analyze gaps', icon: '' },
        ];
        // Determine active step from selected session
        const activeStep = !selectedSession ? -1
          : selectedSession.status === 'DEPLOYING' ? 0
          : selectedSession.status === 'RUNNING' ? 1
          : selectedSession.status === 'COLLECTING' ? 2
          : selectedSession.status === 'COMPLETED' || selectedSession.status === 'ANALYZING' ? 3
          : -1;
        return (
          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'center', marginBottom: 20, gap: 0 }}>
            {steps.map((step, i) => (
              <div key={i} style={{ display: 'contents' }}>
                <div style={{
                  display: 'flex', alignItems: 'center', gap: 8,
                  padding: '8px 18px',
                  borderRadius: 20,
                  fontSize: '13px',
                  fontWeight: i === activeStep ? 600 : 400,
                  background: i === activeStep ? '#8b6914' : i < activeStep ? '#f0ebe2' : '#f7f4ef',
                  color: i === activeStep ? '#fdfcf9' : i < activeStep ? '#5c4633' : '#97846c',
                  border: `1px solid ${i === activeStep ? '#8b6914' : i < activeStep ? '#d4c9b8' : '#e8e0d4'}`,
                  whiteSpace: 'nowrap',
                }}>
                  <span style={{
                    display: 'inline-flex', alignItems: 'center', justifyContent: 'center',
                    width: 20, height: 20, borderRadius: '50%', fontSize: '11px', fontWeight: 700,
                    background: i === activeStep ? 'rgba(255,255,255,0.25)' : i < activeStep ? '#d4c9b8' : '#e8e0d4',
                    color: i === activeStep ? '#fdfcf9' : i < activeStep ? '#5c4633' : '#97846c',
                  }}>{step.num}</span>
                  {step.label}
                </div>
                {step.icon && (
                  <svg width="24" height="12" viewBox="0 0 24 12" style={{ flex: '0 0 24px', margin: '0 4px' }}>
                    <path d="M4 6 L16 6 M13 2.5 L17 6 L13 9.5" fill="none" stroke={i < activeStep ? '#b8a890' : '#d4c9b8'} strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" />
                  </svg>
                )}
              </div>
            ))}
          </div>
        );
      })()}

      <div style={{ display: 'flex', gap: 24 }}>
        {/* Sessions list */}
        <div style={{ flex: 1 }}>
          <div className="card">
            <h4 style={{ margin: '0 0 8px', color: '#5c4633' }}>Test Sessions</h4>
            <p style={{ fontSize: '12.5px', color: '#97846c', margin: '0 0 12px' }}>Click a row to view details and analysis results.</p>
            <table className="data-table">
              <thead><tr><th>Host</th><th>Policy</th><th>Status</th><th>Duration</th><th>Started</th><th>Actions</th></tr></thead>
              <tbody>
                {sessions.map(s => (
                  <tr key={s.id} onClick={() => selectSession(s)} style={{ cursor: 'pointer', background: selectedSession?.id === s.id ? '#f0ebe2' : undefined }}>
                    <td><strong>{s.hostname}</strong></td>
                    <td style={{ fontSize: '13px' }}>{s.policy_set_name} v{s.version_number}</td>
                    <td><span style={{ color: STATUS_COLORS[s.status] || '#000', fontWeight: 600, fontSize: '12.5px' }}>{s.status}</span></td>
                    <td>{s.duration_minutes}m</td>
                    <td style={{ fontSize: '12.5px', color: '#78644e' }}>{s.started_at ? new Date(s.started_at).toLocaleString() : '-'}</td>
                    <td onClick={e => e.stopPropagation()}>
                      {canRunTests && s.status === 'RUNNING' && (
                        <>
                          <button onClick={() => collectLogs(s.id)} disabled={actionLoading} className="btn-small btn-secondary">Peek Logs</button>
                          <button onClick={() => stopSession(s.id)} disabled={actionLoading} className="btn-small btn-secondary" style={{ marginLeft: 4 }}>Stop & Collect</button>
                        </>
                      )}
                      {/* A test whose start was interrupted stays DEPLOYING: Stop restores the host. While the start
                          is still running the API answers "try again when it is RUNNING". */}
                      {canRunTests && (s.status === 'DEPLOYING' || s.status === 'PENDING') && (
                        <button onClick={() => stopSession(s.id)} disabled={actionLoading} className="btn-small btn-secondary">Stop</button>
                      )}
                      {canRunTests && s.status === 'COLLECTING' && (
                        <button onClick={() => analyzeSession(s.id)} disabled={actionLoading} className="btn-small" style={{ background: '#5a7a3a', color: '#fdfcf9', border: 'none' }}>
                          Analyze
                        </button>
                      )}
                    </td>
                  </tr>
                ))}
                {sessions.length === 0 && <tr><td colSpan={6} className="empty-state">No test sessions. Click "+ Start Policy Test" to begin.</td></tr>}
              </tbody>
            </table>
            {sessionTotal > sessionPageSize && (
              <Pagination page={sessionPage} pageSize={sessionPageSize} total={sessionTotal} noun="sessions"
                onPage={(p) => changeSessionPage(p)} onPageSize={(n) => changeSessionPage(1, n)} />
            )}
          </div>
        </div>

        {/* Session detail panel */}
        {selectedSession && (
          <div style={{ flex: 1, border: '1px solid #ccc', padding: 16, borderRadius: 4 }}>
            <h3>{selectedSession.hostname} — {selectedSession.policy_set_name} v{selectedSession.version_number}</h3>

            {/* Status description */}
            <div style={{ padding: 8, marginBottom: 12, borderRadius: 4, background: selectedSession.status === 'RUNNING' ? '#FFF3E0' : selectedSession.status === 'COMPLETED' ? '#E8F5E9' : selectedSession.status === 'FAILED' ? '#FFEBEE' : '#F3E5F5' }}>
              <strong style={{ color: STATUS_COLORS[selectedSession.status] }}>{selectedSession.status}</strong>
              {timeRemaining !== null && <span style={{ marginLeft: 8 }}>({timeRemaining} min remaining)</span>}
              <div style={{ fontSize: '0.85em', marginTop: 4 }}>{STATUS_DESCRIPTIONS[selectedSession.status] || ''}</div>
            </div>

            {/* Problems and notes recorded with the session (restore failures, log collection problems, truncation) */}
            {(() => {
              const notes: Array<{ text: string; bad?: boolean }> = [];
              const restoreError = selectedSession.restore_error || rawLogData?.restore_error;
              if (rawLogData?.start_error) notes.push({ text: `Start failed: ${rawLogData.start_error}`, bad: true });
              if (restoreError) notes.push({ text: `Restoring the original rules failed (retried automatically): ${restoreError}`, bad: true });
              if (rawLogData?.error && rawLogData.error !== restoreError) notes.push({ text: String(rawLogData.error), bad: true });
              if (rawLogData?.logWarning) notes.push({ text: `Log collection: ${rawLogData.logWarning}` });
              if (rawLogData?.restoreSkipped) notes.push({ text: typeof rawLogData.restoreSkipped === 'string' ? rawLogData.restoreSkipped : 'Restore skipped: a deployment succeeded on the host after the test started, so its rules were kept.' });
              if (rawLogData?.truncated) notes.push({ text: 'The collected log was larger than the download limit: only its first part was analyzed.' });
              if (rawLogData?.flowsTruncated) notes.push({ text: 'Too many distinct flows: the first flows seen were kept.' });
              if (selectedSession.restricted) notes.push({ text: 'Captured traffic is only shown to operators, approvers and admins.' });
              if (analysis?.rulesChangedSinceTest) notes.push({ text: "The effective policy rules changed after this test started. The analysis compares the traffic with the current rules." });
              if (notes.length === 0) return null;
              return (
                <ul style={{ margin: '0 0 12px', paddingLeft: 18, fontSize: '0.85em' }}>
                  {notes.map((n, i) => <li key={i} style={{ color: n.bad ? '#a63d2f' : '#6b5310' }}>{n.text}</li>)}
                </ul>
              );
            })()}

            {/* Action buttons */}
            <div style={{ marginBottom: 12 }}>
              {canRunTests && selectedSession.status === 'RUNNING' && (
                <>
                  <button onClick={() => collectLogs(selectedSession.id)} disabled={actionLoading} style={{ marginRight: 8 }}>
                    Peek at Logs (while running)
                  </button>
                  <button onClick={() => stopSession(selectedSession.id)} disabled={actionLoading}>
                    Stop Test & Collect Logs
                  </button>
                </>
              )}
              {canRunTests && (selectedSession.status === 'DEPLOYING' || selectedSession.status === 'PENDING') && (
                <button onClick={() => stopSession(selectedSession.id)} disabled={actionLoading}>
                  Stop Test (restore the original rules)
                </button>
              )}
              {canRunTests && selectedSession.status === 'COLLECTING' && (
                <button onClick={() => analyzeSession(selectedSession.id)} disabled={actionLoading}
                  style={{ background: '#4CAF50', color: 'white', border: 'none', padding: '8px 20px', borderRadius: 4, cursor: 'pointer', fontSize: '1em' }}>
                  Analyze Traffic vs. Policy Rules
                </button>
              )}
            </div>

            {/* Collected flows summary (before analysis) */}
            {rawLogData && !analysis && (
              <div style={{ marginBottom: 12 }}>
                <h4>Collected Traffic</h4>
                <p style={{ fontSize: '0.9em', color: '#666' }}>
                  {rawLogData.entryCount ?? rawLogData.entries?.length ?? 0} log entries parsed into {rawLogData.flowCount ?? rawLogData.flows?.length ?? 0} unique flows.
                  Click <strong>Analyze</strong> to compare these flows against your policy rules.
                </p>
                {rawLogData.flows?.length > 0 && (
                  <table style={{ width: '100%', fontSize: '0.85em' }}>
                    <thead><tr><th>Dir</th><th>Source</th><th>Dest</th><th>Proto</th><th>Port</th><th>Count</th></tr></thead>
                    <tbody>
                      {rawLogData.flows.slice(0, 10).map((f: any, i: number) => (
                        <tr key={i}>
                          <td>{f.direction}</td><td>{f.sourceIp}</td><td>{f.destinationIp}</td>
                          <td>{f.protocol}</td><td>{f.destinationPort || '*'}</td><td>{f.count}</td>
                        </tr>
                      ))}
                      {(rawLogData.flowCount ?? rawLogData.flows.length) > 10 && <tr><td colSpan={6} style={{ color: '#666' }}>... and {(rawLogData.flowCount ?? rawLogData.flows.length) - 10} more flows</td></tr>}
                    </tbody>
                  </table>
                )}
              </div>
            )}

            {/* Analysis results */}
            {analysis && (
              <>
                <h4>Analysis Results</h4>
                <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr 1fr', gap: 8, marginBottom: 16 }}>
                  <div style={{ textAlign: 'center', padding: 12, background: '#E8F5E9', borderRadius: 4 }}>
                    <div style={{ fontSize: '2em', fontWeight: 'bold', color: '#4CAF50' }}>{analysis.summary.matched}</div>
                    <div style={{ fontSize: '0.85em' }}>Matched Flows</div>
                    <div style={{ fontSize: '0.75em', color: '#666' }}>Traffic covered by ALLOW rules</div>
                  </div>
                  <div style={{ textAlign: 'center', padding: 12, background: '#FFF3E0', borderRadius: 4 }}>
                    <div style={{ fontSize: '2em', fontWeight: 'bold', color: '#FF9800' }}>{analysis.summary.unexpectedAllows}</div>
                    <div style={{ fontSize: '0.85em' }}>Unmatched Flows</div>
                    <div style={{ fontSize: '0.75em', color: '#666' }}>Default-deny would BLOCK these</div>
                  </div>
                  <div style={{ textAlign: 'center', padding: 12, background: '#FFEBEE', borderRadius: 4 }}>
                    <div style={{ fontSize: '2em', fontWeight: 'bold', color: '#f44336' }}>{analysis.summary.unexpectedBlocks}</div>
                    <div style={{ fontSize: '0.85em' }}>DENY Hits</div>
                    <div style={{ fontSize: '0.75em', color: '#666' }}>Active traffic matching DENY rules</div>
                  </div>
                </div>

                {analysis.summary.totalFlows === 0 ? (
                  <div role="note" style={{ marginBottom: 12, padding: 8, background: '#fff8e6', border: '1px solid #f0d58c', color: '#6b5310', borderRadius: 4 }}>
                    <strong>No traffic was captured</strong>, so this test can't confirm the policy is safe. Check that the host logs kernel
                    firewall messages (rsyslog/journald) and that traffic occurred during the test window.
                  </div>
                ) : (
                  <div style={{ marginBottom: 12, padding: 8, background: '#f5f5f5', borderRadius: 4 }}>
                    <strong>Coverage:</strong> {analysis.summary.coveragePercent == null ? 'n/a (no flows)' : `${analysis.summary.coveragePercent}% of observed traffic is covered by ALLOW rules`} |
                    <strong> Total Flows:</strong> {analysis.summary.totalFlows}
                  </div>
                )}

                {analysis.unexpectedAllows?.length > 0 && (
                  <>
                    <h4 style={{ color: '#FF9800' }}>Unmatched Flows — would be BLOCKED by default-deny</h4>
                    <p style={{ fontSize: '0.85em', color: '#666' }}>These flows have no matching rule. If you enforce this policy, this traffic will be dropped. Add ALLOW rules for any legitimate traffic.</p>
                    <table style={{ width: '100%', fontSize: '0.85em' }}>
                      <thead><tr><th>Dir</th><th>Source IP</th><th>Dest IP</th><th>Proto</th><th>Dest Port</th><th>Packet Count</th></tr></thead>
                      <tbody>
                        {analysis.unexpectedAllows.slice(0, 20).map((u: any, i: number) => (
                          <tr key={i} style={{ background: '#FFF8E1' }}>
                            <td>{u.flow.direction}</td><td>{u.flow.sourceIp}</td><td>{u.flow.destinationIp}</td>
                            <td>{u.flow.protocol}</td><td>{u.flow.destinationPort || '*'}</td><td>{u.flow.count}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                    {analysis.unexpectedAllows.length > 20 && <p style={{ color: '#666', fontSize: '0.85em' }}>Showing first 20 of {analysis.unexpectedAllows.length}</p>}
                  </>
                )}

                {analysis.unexpectedBlocks?.length > 0 && (
                  <>
                    <h4 style={{ color: '#f44336', marginTop: 16 }}>DENY Rule Hits — active traffic that would be blocked</h4>
                    <p style={{ fontSize: '0.85em', color: '#666' }}>These flows match a DENY rule in your policy, but the traffic is actively flowing. Enforcing this policy will break these connections.</p>
                    <table style={{ width: '100%', fontSize: '0.85em' }}>
                      <thead><tr><th>Dir</th><th>Source IP</th><th>Dest IP</th><th>Proto</th><th>Dest Port</th><th>Blocking Rule</th></tr></thead>
                      <tbody>
                        {analysis.unexpectedBlocks.slice(0, 20).map((u: any, i: number) => (
                          <tr key={i} style={{ background: '#FFEBEE' }}>
                            <td>{u.flow.direction}</td><td>{u.flow.sourceIp}</td><td>{u.flow.destinationIp}</td>
                            <td>{u.flow.protocol}</td><td>{u.flow.destinationPort || '*'}</td>
                            <td>{u.blockingRule?.comment || `Rule #${u.blockingRule?.order_index}`}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </>
                )}

                {analysis.matchedFlows?.length > 0 && (
                  <>
                    <h4 style={{ color: '#4CAF50', marginTop: 16 }}>Matched Flows — covered by ALLOW rules</h4>
                    <table style={{ width: '100%', fontSize: '0.85em' }}>
                      <thead><tr><th>Dir</th><th>Source IP</th><th>Dest IP</th><th>Proto</th><th>Port</th><th>Matched Rule</th></tr></thead>
                      <tbody>
                        {analysis.matchedFlows.slice(0, 15).map((m: any, i: number) => (
                          <tr key={i} style={{ background: '#F1F8E9' }}>
                            <td>{m.flow.direction}</td><td>{m.flow.sourceIp}</td><td>{m.flow.destinationIp}</td>
                            <td>{m.flow.protocol}</td><td>{m.flow.destinationPort || '*'}</td>
                            <td>{m.matchedRule?.comment || `Rule #${m.matchedRule?.order_index} (${m.expectedAction})`}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                    {analysis.matchedFlows.length > 15 && <p style={{ color: '#666', fontSize: '0.85em' }}>Showing first 15 of {analysis.matchedFlows.length}</p>}
                  </>
                )}
              </>
            )}
          </div>
        )}
      </div>
    </div>
  );
}
