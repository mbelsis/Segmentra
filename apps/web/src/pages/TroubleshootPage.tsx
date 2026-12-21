import { useState, useEffect } from 'react';
import { api, errorMessage } from '../lib/api';
import { EMPTY_SELECTOR_NAMES, loadSelectorNames, selectorText, type SelectorNames } from '../lib/selector-names';
import { useAuth, hasRole } from '../lib/auth-context';
import { Pagination } from '../components/Pagination';

// Flows of one learning session shown per page (the API pages the stored log).
const FLOW_PAGE_SIZE = 200;

export function TroubleshootPage() {
  const { roles } = useAuth();
  // Simulation and firewall learning (start/cancel/restore) are operator/admin only in the API
  const canOperate = hasRole(roles, 'operator', 'admin');
  const [searchType, setSearchType] = useState<'ip' | 'host' | 'policy'>('ip');
  const [searchValue, setSearchValue] = useState('');
  const [loading, setLoading] = useState(false);
  const [results, setResults] = useState<any>(null);
  const [error, setError] = useState<string | null>(null);
  // Candidate hosts when a host search is ambiguous (user picks one)
  const [hostMatches, setHostMatches] = useState<any[] | null>(null);

  // Simulation state
  const [simSourceIp, setSimSourceIp] = useState('');
  const [simSourcePort, setSimSourcePort] = useState('');
  const [simDestIp, setSimDestIp] = useState('');
  const [simDestPort, setSimDestPort] = useState('');
  const [simProtocol, setSimProtocol] = useState('tcp');
  const [simLoading, setSimLoading] = useState(false);
  const [simResults, setSimResults] = useState<any>(null);
  const [simError, setSimError] = useState<string | null>(null);

  async function handleSearch() {
    if (!searchValue.trim()) {
      setError('Please enter a search value');
      return;
    }

    setLoading(true);
    setError(null);
    setResults(null);
    setHostMatches(null);

    try {
      if (searchType === 'ip') {
        const data = await api.troubleshoot.policiesByIp(searchValue.trim());
        setResults(data);
      } else if (searchType === 'host') {
        // Find host by hostname or management IP (the API search is a fuzzy ILIKE match)
        const q = searchValue.trim();
        const looksLikeIp = /^\d+\.\d+\.\d+\.\d+/.test(q);
        const hostsRes = await api.allHosts(looksLikeIp ? { ip: q } : { hostname: q });
        const candidates = hostsRes.hosts;
        if (candidates.length === 0) {
          setError('Host not found');
          return;
        }
        const ql = q.toLowerCase();
        const exact = candidates.filter((h: any) =>
          String(h.hostname ?? '').toLowerCase() === ql ||
          String(h.mgmt_ip ?? '').split('/')[0] === q ||
          h.id === q
        );
        const chosen = exact.length === 1 ? exact[0] : candidates.length === 1 ? candidates[0] : null;
        if (!chosen) {
          // Ambiguous: let the user choose instead of silently picking the first fuzzy match
          setHostMatches(exact.length > 1 ? exact : candidates);
          return;
        }
        await loadHostPolicies(chosen.id);
      } else if (searchType === 'policy') {
        const data = await api.troubleshoot.policyVersionHosts(searchValue.trim());
        setResults(data);
      }
    } catch (e: any) {
      setError(String(e?.message ?? e));
    } finally {
      setLoading(false);
    }
  }

  async function loadHostPolicies(hostId: string) {
    const data = await api.troubleshoot.hostPolicies(hostId);
    setResults(data);
  }

  async function chooseHost(hostId: string) {
    setHostMatches(null);
    setLoading(true);
    setError(null);
    try {
      await loadHostPolicies(hostId);
    } catch (e: any) {
      setError(String(e?.message ?? e));
    } finally {
      setLoading(false);
    }
  }

  async function handleSimulate() {
    if (!simSourceIp.trim() || !simDestIp.trim()) {
      setSimError('Source IP and Destination IP are required');
      return;
    }

    setSimLoading(true);
    setSimError(null);
    setSimResults(null);

    try {
      const data = await api.troubleshoot.simulateCommunication({
        sourceIp: simSourceIp.trim(),
        sourcePort: simSourcePort ? parseInt(simSourcePort, 10) : null,
        destIp: simDestIp.trim(),
        destPort: simDestPort ? parseInt(simDestPort, 10) : null,
        protocol: simProtocol
      });
      setSimResults(data);
    } catch (e: any) {
      setSimError(String(e?.message ?? e));
    } finally {
      setSimLoading(false);
    }
  }

  // Firewall Learning state
  const [auditHosts, setAuditHosts] = useState<string[]>([]);
  const [auditHostFilter, setAuditHostFilter] = useState('');
  const [showHostDropdown, setShowHostDropdown] = useState(false);
  const [auditDuration, setAuditDuration] = useState(60);
  const [auditLoading, setAuditLoading] = useState(false);
  const [auditSessions, setAuditSessions] = useState<any[]>([]);
  const [selectedSessionHost, setSelectedSessionHost] = useState<string | null>(null);
  const [auditError, setAuditError] = useState<string | null>(null);
  const [auditStartFailures, setAuditStartFailures] = useState<Array<{ hostId: string; hostname: string | null; status: string; error?: string }>>([]);
  const [allHosts, setAllHosts] = useState<any[]>([]);
  // The session list is paged by the API and holds only a log summary; the flows of the selected session are
  // fetched page by page from GET /troubleshoot/audit/sessions/:id/logs.
  const [auditPage, setAuditPage] = useState(1);
  const [auditPageSize, setAuditPageSize] = useState(50);
  const [auditTotal, setAuditTotal] = useState(0);
  const [sessionLog, setSessionLog] = useState<any>(null);
  const [sessionLogPage, setSessionLogPage] = useState(1);
  const [sessionLogLoading, setSessionLogLoading] = useState(false);
  const [sessionLogError, setSessionLogError] = useState<string | null>(null);

  // Tag, VLAN, host and IoT asset names, so rule sources read "TAG = web" instead of an id
  const [names, setNames] = useState<SelectorNames>(EMPTY_SELECTOR_NAMES);
  useEffect(() => { loadSelectorNames().then(setNames).catch(() => {}); }, []);

  // Load all hosts for selection (only enabled hosts)
  useEffect(() => {
    api.allHosts({ enabled: true })
      .then((res) => setAllHosts(res.hosts))
      .catch((e: any) => setAuditError(`Failed to load hosts: ${String(e?.message ?? e)}`));
  }, []);

  // Load audit sessions
  useEffect(() => {
    loadAuditSessions();
    const interval = setInterval(loadAuditSessions, 30000); // Refresh every 30 seconds
    return () => clearInterval(interval);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [auditPage, auditPageSize]);

  async function loadAuditSessions() {
    try {
      const res = await api.troubleshoot.audit.listSessions({ limit: auditPageSize, offset: (auditPage - 1) * auditPageSize });
      setAuditSessions(res.sessions);
      setAuditTotal(res.total ?? res.sessions.length);
    } catch {
      // Ignore errors
    }
  }

  // Flows of the selected completed session, one page at a time.
  useEffect(() => {
    if (!selectedSessionHost) { setSessionLog(null); setSessionLogError(null); return; }
    let cancelled = false;
    setSessionLogLoading(true);
    setSessionLogError(null);
    api.troubleshoot.audit.getSessionLogs(selectedSessionHost, { flowOffset: (sessionLogPage - 1) * FLOW_PAGE_SIZE, flowLimit: FLOW_PAGE_SIZE, entryLimit: 0 })
      .then((res) => { if (!cancelled) setSessionLog(res.logData ?? null); })
      .catch((e) => { if (!cancelled) { setSessionLog(null); setSessionLogError(errorMessage(e)); } })
      .finally(() => { if (!cancelled) setSessionLogLoading(false); });
    return () => { cancelled = true; };
  }, [selectedSessionHost, sessionLogPage]);

  async function handleStartAudit() {
    if (auditHosts.length === 0) {
      setAuditError('Please select at least one host');
      return;
    }
    if (auditDuration < 1 || auditDuration > 1440) {
      setAuditError('Duration must be between 1 and 1440 minutes');
      return;
    }

    setAuditLoading(true);
    setAuditError(null);
    setAuditStartFailures([]);

    try {
      const res = await api.troubleshoot.audit.start({
        hosts: auditHosts,
        durationMinutes: auditDuration
      });
      // A 207 response means some hosts did not start; show why per host and
      // keep those hosts selected so they can be retried.
      const failures = (res.results ?? []).filter((r) => r.status !== 'RUNNING');
      if (failures.length > 0) {
        const started = res.summary?.started ?? (res.results.length - failures.length);
        setAuditError(`${failures.length} of ${res.summary?.requested ?? auditHosts.length} host(s) could not start firewall learning${started > 0 ? ` (${started} started)` : ''}.`);
        setAuditStartFailures(failures);
        setAuditHosts(failures.filter((f) => f.status === 'FAILED').map((f) => f.hostId).filter((id) => auditHosts.includes(id)));
      } else {
        setAuditHosts([]);
      }
      setAuditHostFilter('');
      await loadAuditSessions();
    } catch (e: any) {
      setAuditError(String(e?.message ?? e));
    } finally {
      setAuditLoading(false);
    }
  }

  function addHostToAudit(hostId: string) {
    if (!auditHosts.includes(hostId)) {
      setAuditHosts([...auditHosts, hostId]);
      setAuditHostFilter(''); // Clear filter after selection
      setShowHostDropdown(false); // Hide dropdown after selection
    }
  }

  function removeHostFromAudit(hostId: string) {
    setAuditHosts(auditHosts.filter((id) => id !== hostId));
  }

  // Filter hosts based on search input
  const filteredHosts = allHosts.filter((host) => {
    if (!auditHostFilter.trim()) return true;
    const filter = auditHostFilter.toLowerCase();
    return (
      host.hostname.toLowerCase().includes(filter) ||
      (host.mgmt_ip && String(host.mgmt_ip).toLowerCase().includes(filter)) ||
      host.id.toLowerCase().includes(filter)
    );
  });

  function formatTimeRemaining(session: any): string {
    if (session.status !== 'RUNNING') return '';
    const now = new Date();
    const restoreAt = new Date(session.scheduled_restore_at);
    const diff = restoreAt.getTime() - now.getTime();
    if (diff <= 0) return 'Restoring...';
    const minutes = Math.floor(diff / 60000);
    const hours = Math.floor(minutes / 60);
    const mins = minutes % 60;
    return `${hours}h ${mins}m`;
  }

  const activeSessions = auditSessions.filter((s) => s.status === 'RUNNING' || s.status === 'PENDING');
  const completedSessions = auditSessions.filter((s) => s.status === 'COMPLETED' || s.status === 'CANCELLED');
  // Anything else that is not running (FAILED, RESTORE_PENDING, statuses added later) is listed with its reason.
  const failedSessions = auditSessions.filter((s) => !['RUNNING', 'PENDING', 'COMPLETED', 'CANCELLED'].includes(s.status));
  const sessionFailureReason = (session: any): string =>
    session.restore_error || session.log_data?.error || session.log_data?.start_error || session.log_data?.restore_error || 'Unknown error';

  return (
    <div style={{ padding: 24 }}>
      <h1>Troubleshooting</h1>
      <p style={{ color: '#666', marginBottom: 24 }}>
        Simulate communication between IPs, search for policies by IP address, find policies deployed to a host, or find hosts with a specific policy.
      </p>

      {/* Firewall Learning Section */}
      <div className="card" style={{ marginBottom: 24 }}>
        <h2 style={{ marginTop: 0 }}>Firewall Learning</h2>
        <p style={{ color: '#666', marginBottom: 16 }}>
          Deploy log-only firewall rules to capture all network traffic without blocking. After the specified duration, original rules will be restored and communication flows will be displayed.
        </p>
        <div role="note" style={{ background: '#fff8e6', border: '1px solid #f0d58c', color: '#6b5310', padding: '10px 12px', borderRadius: 6, fontSize: '0.88em', marginBottom: 16 }}>
          <strong>Note:</strong> while the session runs, the host is in log-only mode and nothing is blocked. When it ends,
            Segmentra's own rules are restored to their state at the start; rules of Docker, Kubernetes or fail2ban are not touched.
          </div>

        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(250px, 1fr))', gap: 16, marginBottom: 16 }}>
          <div>
            <label style={{ display: 'block', marginBottom: 8, fontWeight: 500 }}>Select Host *</label>
            <div style={{ position: 'relative' }}>
              <input
                type="text"
                value={auditHostFilter}
                onChange={(e) => {
                  setAuditHostFilter(e.target.value);
                  setShowHostDropdown(true);
                }}
                onFocus={() => setShowHostDropdown(true)}
                onBlur={() => {
                  // Delay hiding to allow clicks on dropdown items
                  setTimeout(() => setShowHostDropdown(false), 200);
                }}
                placeholder="Search hostname or IP..."
                style={{ width: '100%', padding: '8px', border: '1px solid #ddd', borderRadius: 4 }}
              />
              {showHostDropdown && (
                <div
                  style={{
                    position: 'absolute',
                    top: '100%',
                    left: 0,
                    right: 0,
                    background: 'white',
                    border: '1px solid #ddd',
                    borderRadius: 4,
                    marginTop: 4,
                    maxHeight: '200px',
                    overflowY: 'auto',
                    zIndex: 1000,
                    boxShadow: '0 2px 8px rgba(0,0,0,0.1)'
                  }}
                  onMouseDown={(e) => e.preventDefault()} // Prevent blur when clicking dropdown
                >
                  {filteredHosts.length === 0 ? (
                    <div style={{ padding: '8px', color: '#666', fontStyle: 'italic' }}>No hosts found</div>
                  ) : filteredHosts.filter((host) => !auditHosts.includes(host.id)).length === 0 ? (
                    <div style={{ padding: '8px', color: '#666', fontStyle: 'italic' }}>
                      All available hosts are already selected
                    </div>
                  ) : (
                    filteredHosts
                      .filter((host) => !auditHosts.includes(host.id)) // Don't show already selected hosts
                      .map((host) => (
                        <div
                          key={host.id}
                          onClick={() => addHostToAudit(host.id)}
                          style={{
                            padding: '8px 12px',
                            cursor: 'pointer',
                            borderBottom: '1px solid #f0f0f0'
                          }}
                          onMouseEnter={(e) => {
                            e.currentTarget.style.background = '#f5f5f5';
                          }}
                          onMouseLeave={(e) => {
                            e.currentTarget.style.background = 'white';
                          }}
                        >
                          <strong>{host.hostname}</strong>
                          {host.mgmt_ip && <span style={{ color: '#666', marginLeft: 8 }}>| {host.mgmt_ip}</span>}
                        </div>
                      ))
                  )}
                </div>
              )}
            </div>
          </div>
          <div>
            <label style={{ display: 'block', marginBottom: 8, fontWeight: 500 }}>Duration (minutes) *</label>
            <input
              type="number"
              value={auditDuration}
              onChange={(e) => setAuditDuration(parseInt(e.target.value, 10) || 60)}
              min="1"
              max="1440"
              style={{ width: '100%', padding: '8px', border: '1px solid #ddd', borderRadius: 4 }}
            />
          </div>
        </div>

        {auditHosts.length > 0 && (
          <div style={{ marginBottom: 16 }}>
            <strong>Selected Hosts:</strong>
            <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8, marginTop: 8 }}>
              {auditHosts.map((hostId) => {
                const host = allHosts.find((h) => h.id === hostId);
                return (
                  <span
                    key={hostId}
                    style={{
                      padding: '4px 12px',
                      background: '#e3f2fd',
                      borderRadius: 16,
                      display: 'flex',
                      alignItems: 'center',
                      gap: 8
                    }}
                  >
                    {host?.hostname || hostId}
                    {host?.mgmt_ip && <span style={{ color: '#666', marginLeft: 4 }}>| {host.mgmt_ip}</span>}
                    <button
                      onClick={() => removeHostFromAudit(hostId)}
                      style={{
                        background: 'none',
                        border: 'none',
                        cursor: 'pointer',
                        fontSize: '18px',
                        color: '#666',
                        padding: 0,
                        width: 20,
                        height: 20
                      }}
                    >
                      ×
                    </button>
                  </span>
                );
              })}
            </div>
          </div>
        )}

        {canOperate ? (
          <button onClick={handleStartAudit} disabled={auditLoading || auditHosts.length === 0} className="btn-primary">
            {auditLoading ? 'Starting...' : 'Start Audit'}
          </button>
        ) : (
          <div style={{ color: '#666', fontSize: '0.9em', fontStyle: 'italic' }}>Starting firewall learning requires the operator or admin role.</div>
        )}

        {auditError && (
          <div className="error-banner" style={{ marginTop: 16 }}>
            {auditError}
            {auditStartFailures.length > 0 && (
              <ul style={{ margin: '8px 0 0', paddingLeft: 20 }}>
                {auditStartFailures.map((f) => (
                  <li key={f.hostId}>
                    <strong>{f.hostname ?? allHosts.find((h) => h.id === f.hostId)?.hostname ?? f.hostId}</strong>
                    {f.status === 'RESTORE_PENDING' ? ' (restore of original rules pending)' : ''}: {f.error || 'failed'}
                  </li>
                ))}
              </ul>
            )}
          </div>
        )}
      </div>

      {auditTotal > auditPageSize && (
        <div className="card" style={{ marginBottom: 24 }}>
          <Pagination page={auditPage} pageSize={auditPageSize} total={auditTotal} noun="learning sessions" sizes={[25, 50, 100, 200]}
            onPage={(p) => setAuditPage(p)} onPageSize={(n) => { setAuditPageSize(n); setAuditPage(1); }} />
        </div>
      )}

      {/* Active Sessions */}
      {activeSessions.length > 0 && (
        <div className="card" style={{ marginBottom: 24 }}>
          <h2 style={{ marginTop: 0 }}>Active Audit Sessions</h2>
          <table className="data-table">
            <thead>
              <tr>
                <th>Hostname</th>
                <th>Duration</th>
                <th>Time Remaining</th>
                <th>Started</th>
                <th>Actions</th>
              </tr>
            </thead>
            <tbody>
              {activeSessions.map((session) => (
                <tr key={session.id}>
                  <td><strong>{session.hostname}</strong></td>
                  <td>{session.duration_minutes} minutes</td>
                  <td>{session.status === 'PENDING' ? <em style={{ color: '#666' }}>Starting...</em> : formatTimeRemaining(session)}</td>
                  <td>{session.started_at ? new Date(session.started_at).toLocaleString() : '-'}</td>
                  <td>
                    {canOperate && session.status === 'RUNNING' && <button
                      onClick={async () => {
                        if (confirm('Cancel this audit session and restore original firewall rules?')) {
                          try {
                            await api.troubleshoot.audit.cancelSession(session.id);
                            await loadAuditSessions();
                          } catch (e: any) {
                            alert(`Error: ${e.message}`);
                          }
                        }
                      }}
                      style={{ padding: '4px 8px', fontSize: '0.9em' }}
                    >
                      Cancel
                    </button>}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {/* Failed Sessions */}
      {failedSessions.length > 0 && (
        <div className="card" style={{ marginBottom: 24 }}>
          <h2 style={{ marginTop: 0 }}>Failed Audit Sessions</h2>
          <table className="data-table">
            <thead>
              <tr>
                <th>Hostname</th>
                <th>Status</th>
                <th>Started</th>
                <th>Reason</th>
              </tr>
            </thead>
            <tbody>
              {failedSessions.map((session) => (
                <tr key={session.id}>
                  <td><strong>{session.hostname}</strong></td>
                  <td><code>{session.status}</code></td>
                  <td>{session.started_at ? new Date(session.started_at).toLocaleString() : '-'}</td>
                  <td style={{ color: '#a63d2f', whiteSpace: 'pre-wrap' }}>{sessionFailureReason(session)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {/* Completed Sessions Results */}
      {completedSessions.length > 0 && (
        <div className="card" style={{ marginBottom: 24 }}>
          <h2 style={{ marginTop: 0 }}>Completed Audit Sessions</h2>
          
          <div style={{ marginBottom: 16 }}>
            <label style={{ display: 'block', marginBottom: 8, fontWeight: 500 }}>Select Server:</label>
            <select
              value={selectedSessionHost || ''}
              onChange={(e) => { setSelectedSessionHost(e.target.value || null); setSessionLogPage(1); }}
              style={{ width: '100%', maxWidth: 400, padding: '8px', border: '1px solid #ddd', borderRadius: 4 }}
            >
              <option value="">-- Select a server --</option>
              {completedSessions.map((session) => (
                <option key={session.id} value={session.id}>
                  {session.hostname} - {new Date(session.started_at).toLocaleString()}{session.status === 'CANCELLED' ? ' (cancelled)' : ''}
                </option>
              ))}
            </select>
          </div>

          {selectedSessionHost && (() => {
            if (sessionLogLoading && !sessionLog) return <p style={{ color: '#666' }}>Loading the collected log...</p>;
            if (sessionLogError) return <div className="error-banner">{sessionLogError}</div>;
            if (!sessionLog) {
              return <p style={{ color: '#666' }}>No log data available for this session.</p>;
            }

            const logData = sessionLog;
            const flows: any[] = logData.flows || [];
            const flowCount: number = logData.flowCount ?? flows.length;
            const entryCount: number = logData.entryCount ?? logData.entries?.length ?? 0;

            return (
              <div>
                <h3>Communication Flows ({flowCount} unique flows)</h3>
                <p style={{ color: '#666', marginBottom: 16 }}>
                  Total log entries: {entryCount}
                  {logData.log_source ? <> · log source: <code>{logData.log_source}</code></> : null}
                </p>
                {(logData.logWarning || logData.truncated || logData.flowsTruncated || logData.restoreSkipped) && (
                  <ul style={{ margin: '0 0 12px', paddingLeft: 18, fontSize: '0.88em', color: '#6b5310' }}>
                    {logData.logWarning && <li>Log collection: {String(logData.logWarning)}</li>}
                    {logData.truncated && <li>The collected log was larger than the download limit: only its first part was parsed.</li>}
                    {logData.flowsTruncated && <li>Too many distinct flows: only the first ones seen were kept, so traffic that started later may be missing{logData.droppedFlowEntries ? ` (${logData.droppedFlowEntries} log entries not shown)` : ''}. Recommendations from this session are incomplete.</li>}
                    {logData.restoreSkipped && <li>{typeof logData.restoreSkipped === 'string' ? logData.restoreSkipped : 'Restore skipped: a deployment succeeded on the host after the session started.'}</li>}
                  </ul>
                )}
                {logData.restricted ? (
                  <p style={{ color: '#666' }}>Captured traffic is only shown to operators, approvers and admins.</p>
                ) : (
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Direction</th>
                      <th>Source IP</th>
                      <th>Destination IP</th>
                      <th>Protocol</th>
                      <th>Source Port</th>
                      <th>Dest Port</th>
                      <th>Count</th>
                      <th>First Seen</th>
                      <th>Last Seen</th>
                    </tr>
                  </thead>
                  <tbody>
                    {flows.map((flow: any, idx: number) => (
                      <tr key={idx}>
                        <td><code>{flow.direction}</code></td>
                        <td>{flow.sourceIp}</td>
                        <td>{flow.destinationIp}</td>
                        <td><code>{flow.protocol}</code></td>
                        <td title={flow.sourcePort == null ? 'Several connections with different source ports' : undefined}>{flow.sourcePort ?? '-'}</td>
                        <td>{flow.destinationPort ?? '-'}</td>
                        <td><strong>{flow.count}</strong></td>
                        <td>{new Date(flow.firstSeen).toLocaleString()}</td>
                        <td>{new Date(flow.lastSeen).toLocaleString()}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
                )}
                {!logData.restricted && flowCount > FLOW_PAGE_SIZE && (
                  <Pagination page={sessionLogPage} pageSize={FLOW_PAGE_SIZE} total={flowCount} noun="flows" sizes={[FLOW_PAGE_SIZE]}
                    onPage={(p) => setSessionLogPage(p)} onPageSize={() => setSessionLogPage(1)} />
                )}
              </div>
            );
          })()}
        </div>
      )}

      {/* Communication Simulation Section */}
      <div className="card" style={{ marginBottom: 24 }}>
        <h2 style={{ marginTop: 0 }}>Simulate Communication</h2>
        <p style={{ color: '#666', marginBottom: 16 }}>
          Check if communication between two IP addresses would be blocked by deployed firewall policies.
        </p>
        
        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(200px, 1fr))', gap: 16, marginBottom: 16 }}>
          <div>
            <label style={{ display: 'block', marginBottom: 8, fontWeight: 500 }}>Source IP *</label>
            <input
              type="text"
              value={simSourceIp}
              onChange={(e) => setSimSourceIp(e.target.value)}
              placeholder="e.g., 192.168.1.10"
              style={{ width: '100%', padding: '8px', border: '1px solid #ddd', borderRadius: 4 }}
            />
          </div>
          <div>
            <label style={{ display: 'block', marginBottom: 8, fontWeight: 500 }}>Source Port (optional)</label>
            <input
              type="number"
              value={simSourcePort}
              onChange={(e) => setSimSourcePort(e.target.value)}
              placeholder="e.g., 50000"
              min="1"
              max="65535"
              style={{ width: '100%', padding: '8px', border: '1px solid #ddd', borderRadius: 4 }}
            />
          </div>
          <div>
            <label style={{ display: 'block', marginBottom: 8, fontWeight: 500 }}>Destination IP *</label>
            <input
              type="text"
              value={simDestIp}
              onChange={(e) => setSimDestIp(e.target.value)}
              placeholder="e.g., 192.168.1.20"
              style={{ width: '100%', padding: '8px', border: '1px solid #ddd', borderRadius: 4 }}
            />
          </div>
          <div>
            <label style={{ display: 'block', marginBottom: 8, fontWeight: 500 }}>Destination Port (optional)</label>
            <input
              type="number"
              value={simDestPort}
              onChange={(e) => setSimDestPort(e.target.value)}
              placeholder="e.g., 80"
              min="1"
              max="65535"
              style={{ width: '100%', padding: '8px', border: '1px solid #ddd', borderRadius: 4 }}
            />
          </div>
          <div>
            <label style={{ display: 'block', marginBottom: 8, fontWeight: 500 }}>Protocol</label>
            <select
              value={simProtocol}
              onChange={(e) => setSimProtocol(e.target.value)}
              style={{ width: '100%', padding: '8px', border: '1px solid #ddd', borderRadius: 4 }}
            >
              <option value="tcp">TCP</option>
              <option value="udp">UDP</option>
              <option value="icmp">ICMP</option>
            </select>
          </div>
        </div>
        
        {canOperate ? (
          <button onClick={handleSimulate} disabled={simLoading} className="btn-primary">
            {simLoading ? 'Simulating...' : 'Simulate'}
          </button>
        ) : (
          <div style={{ color: '#666', fontSize: '0.9em', fontStyle: 'italic' }}>Simulation requires the operator or admin role.</div>
        )}
      </div>

      {simError && (
        <div className="error-banner" style={{ marginBottom: 24 }}>
          {simError}
        </div>
      )}

      {simResults && (
        <div className="card" style={{ marginBottom: 24 }}>
          <h2 style={{ marginTop: 0 }}>
            Simulation Results: {simResults.sourceIp}
            {simResults.sourcePort && `:${simResults.sourcePort}`} → {simResults.destIp}
            {simResults.destPort && `:${simResults.destPort}`} ({simResults.protocol.toUpperCase()})
          </h2>
          
          <div style={{ marginBottom: 24, padding: 16, background: simResults.wouldBlock ? '#ffebee' : '#e8f5e9', borderRadius: 8, border: `2px solid ${simResults.wouldBlock ? '#f44336' : '#4CAF50'}` }}>
            <div style={{ fontSize: '1.2em', fontWeight: 'bold', color: simResults.wouldBlock ? '#f44336' : '#4CAF50', marginBottom: 8 }}>
              {simResults.wouldBlock ? '❌ Communication Would Be BLOCKED' : '✅ Communication Would Be ALLOWED'}
            </div>
            {simResults.blockingRule && (
              <div style={{ marginTop: 12 }}>
                <strong>Blocked by:</strong> {simResults.blockingRule.policyVersion.policySetName} v{simResults.blockingRule.policyVersion.versionNumber} 
                - Rule #{simResults.blockingRule.rule.orderIndex} ({simResults.blockingRule.rule.action})
                {simResults.blockingRule.host && ` on host ${simResults.blockingRule.host.hostname}`}
              </div>
            )}
            {simResults.allRules.length === 0 && simResults.wouldBlock && (
              <div style={{ marginTop: 12 }}>
                <strong>Reason:</strong> {simResults.reason || 'No matching firewall rules found. Default policy is DENY.'}
              </div>
            )}
            {simResults.allRules.length > 0 && simResults.reason && (
              <div style={{ marginTop: 8, fontSize: '0.9em' }}><strong>Reason:</strong> {simResults.reason}</div>
            )}
            {simResults.uncertain && (
              <div role="note" style={{ marginTop: 8, fontSize: '0.9em', color: '#6b5310' }}>
                <strong>Not certain:</strong> the rules on a host may differ from the ones evaluated. See the notes below.
              </div>
            )}
            {Array.isArray(simResults.notes) && simResults.notes.length > 0 && (
              <ul style={{ marginTop: 8, marginBottom: 0, fontSize: '0.85em', color: '#555' }}>
                {simResults.notes.map((n: string, i: number) => <li key={i}>{n}</li>)}
              </ul>
            )}
          </div>

          {Array.isArray(simResults.gateways) && simResults.gateways.length > 0 && (
            <div style={{ marginBottom: 16 }}>
              <h3>Forwarded Through Gateway</h3>
              {simResults.gateways.map((g: any) => (
                <div key={g.gateway.id} style={{ padding: 12, background: '#f5f5f5', borderRadius: 4, marginBottom: 8, fontSize: '0.9em' }}>
                  <strong>{g.gateway.hostname}</strong> protects <strong>{g.protectedAsset.name}</strong> ({simResults.destIp}):{' '}
                  <strong style={{ color: g.decision === 'DENY' ? '#f44336' : '#4CAF50' }}>{g.decision}</strong>{' '}
                  {g.decidedBy === 'rule' && g.matchedRule
                    ? `by FORWARD rule #${g.matchedRule.rule.orderIndex}${g.matchedRule.rule.comment ? ` (${g.matchedRule.rule.comment})` : ''}`
                    : g.decidedBy === 'default_policy'
                      ? '(no FORWARD rule matched: protected-device default deny)'
                      : '(no policy deployed on the gateway: not filtered)'}
                  {g.policyVersion && <span style={{ color: '#666' }}> — {g.policyVersion.policy_set_name} v{g.policyVersion.version_number}</span>}
                </div>
              ))}
            </div>
          )}

          <div style={{ marginBottom: 16 }}>
            <h3>Host Information</h3>
            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(300px, 1fr))', gap: 16 }}>
              <div style={{ padding: 12, background: '#f5f5f5', borderRadius: 4 }}>
                <strong>Source Host:</strong>{' '}
                {simResults.sourceHost ? (
                  <span>
                    {simResults.sourceHost.hostname} ({simResults.sourceHost.mgmtIp})
                    {simResults.sourceHost.activeSession && (
                      <span style={{ marginLeft: 8, fontSize: '0.8em', padding: '1px 6px', borderRadius: 4, background: '#fff3cd', color: '#6b5310' }} title="Log-only session: the host accepts all traffic until the session ends">
                        {simResults.sourceHost.activeSession.kind === 'learning' ? 'learning session' : 'policy test'} ({simResults.sourceHost.activeSession.status})
                      </span>
                    )}
                  </span>
                ) : (
                  <span style={{ color: '#666' }}>Not found in inventory</span>
                )}
              </div>
              <div style={{ padding: 12, background: '#f5f5f5', borderRadius: 4 }}>
                <strong>Destination Host:</strong>{' '}
                {simResults.destHost ? (
                  <span>
                    {simResults.destHost.hostname} ({simResults.destHost.mgmtIp})
                    {simResults.destHost.activeSession && (
                      <span style={{ marginLeft: 8, fontSize: '0.8em', padding: '1px 6px', borderRadius: 4, background: '#fff3cd', color: '#6b5310' }} title="Log-only session: the host accepts all traffic until the session ends">
                        {simResults.destHost.activeSession.kind === 'learning' ? 'learning session' : 'policy test'} ({simResults.destHost.activeSession.status})
                      </span>
                    )}
                  </span>
                ) : (
                  <span style={{ color: '#666' }}>Not found in inventory</span>
                )}
              </div>
            </div>
          </div>

          {simResults.allRules.length > 0 && (
            <div>
              <h3>Matching Firewall Rules ({simResults.allRules.length})</h3>
              <div style={{ display: 'grid', gap: 16 }}>
                {simResults.allRules.map((ruleInfo: any, idx: number) => (
                  <div
                    key={idx}
                    style={{
                      padding: 16,
                      background: ruleInfo.rule.action === 'DENY' ? '#ffebee' : '#e8f5e9',
                      borderRadius: 8,
                      border: `2px solid ${ruleInfo.rule.action === 'DENY' ? '#f44336' : '#4CAF50'}`
                    }}
                  >
                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', marginBottom: 8 }}>
                      <div>
                        <strong style={{ color: ruleInfo.rule.action === 'DENY' ? '#f44336' : '#4CAF50' }}>
                          {ruleInfo.rule.action} Rule #{ruleInfo.rule.orderIndex}
                        </strong>
                        <div style={{ fontSize: '0.9em', color: '#666', marginTop: 4 }}>
                          Policy: {ruleInfo.policyVersion.policySetName} v{ruleInfo.policyVersion.versionNumber}
                        </div>
                        <div style={{ fontSize: '0.9em', color: '#666' }}>
                          Host: {ruleInfo.host.hostname} ({ruleInfo.appliesTo === 'source' ? 'Source' : ruleInfo.appliesTo === 'gateway' ? 'Gateway' : 'Destination'}, {ruleInfo.direction})
                        </div>
                      </div>
                    </div>
                    <div style={{ marginTop: 12, padding: 12, background: 'white', borderRadius: 4 }}>
                      <div><strong>Protocol:</strong> {ruleInfo.rule.protocol}</div>
                      {ruleInfo.rule.ports && <div><strong>Ports:</strong> {ruleInfo.rule.ports}</div>}
                      <div><strong>Source:</strong> {selectorText(ruleInfo.rule.sourceType, ruleInfo.rule.sourceValue, names)}{ruleInfo.rule.sourceSameProject ? ' (same project only)' : ''}</div>
                      {ruleInfo.rule.destinationType && <div><strong>Destination:</strong> {selectorText(ruleInfo.rule.destinationType, ruleInfo.rule.destinationValue, names)}</div>}
                      <div><strong>Direction:</strong> {ruleInfo.rule.direction}</div>
                      {ruleInfo.rule.comment && <div><strong>Comment:</strong> {ruleInfo.rule.comment}</div>}
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      )}

      {/* Existing Search Section */}
      <div style={{ borderTop: '2px solid #e0e0e0', paddingTop: 24, marginTop: 24 }}>
        <h2>Search Tools</h2>

        <div className="card" style={{ marginBottom: 24 }}>
          <div style={{ display: 'flex', gap: 16, alignItems: 'flex-end', flexWrap: 'wrap' }}>
          <div style={{ flex: 1, minWidth: 200 }}>
            <label style={{ display: 'block', marginBottom: 8, fontWeight: 500 }}>Search Type</label>
            <select
              value={searchType}
              onChange={(e) => { setSearchType(e.target.value as any); setResults(null); setHostMatches(null); }}
              style={{ width: '100%', padding: '8px', border: '1px solid #ddd', borderRadius: 4 }}
            >
              <option value="ip">Search Policies by IP Address</option>
              <option value="host">Find Policies on Host</option>
              <option value="policy">Find Hosts with Policy</option>
            </select>
          </div>
          <div style={{ flex: 2, minWidth: 200 }}>
            <label style={{ display: 'block', marginBottom: 8, fontWeight: 500 }}>
              {searchType === 'ip' ? 'IP Address' : searchType === 'host' ? 'Hostname' : 'Policy Version ID'}
            </label>
            <input
              type="text"
              value={searchValue}
              onChange={(e) => setSearchValue(e.target.value)}
              onKeyPress={(e) => e.key === 'Enter' && handleSearch()}
              placeholder={searchType === 'ip' ? 'e.g., 10.10.10.1' : searchType === 'host' ? 'e.g., web-server-01' : 'UUID'}
              style={{ width: '100%', padding: '8px', border: '1px solid #ddd', borderRadius: 4 }}
            />
          </div>
          <button onClick={handleSearch} disabled={loading} className="btn-primary">
            {loading ? 'Searching...' : 'Search'}
          </button>
          </div>
        </div>

        {error && (
          <div className="error-banner" style={{ marginBottom: 24 }}>
            {error}
          </div>
        )}

        {hostMatches && searchType === 'host' && (
          <div className="card" style={{ marginBottom: 24 }}>
            <h3 style={{ marginTop: 0 }}>Multiple hosts match "{searchValue.trim()}" — choose one</h3>
            <table className="data-table">
              <thead>
                <tr><th>Hostname</th><th>Mgmt IP</th><th></th></tr>
              </thead>
              <tbody>
                {hostMatches.map((h: any) => (
                  <tr key={h.id}>
                    <td><strong>{h.hostname}</strong></td>
                    <td>{h.mgmt_ip || '-'}</td>
                    <td><button className="btn-small btn-secondary" onClick={() => chooseHost(h.id)}>Select</button></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        {results && searchType === 'ip' && (
        <div className="card">
          <h2>Policies Matching IP: {results.ip}</h2>
          {Array.isArray(results.notes) && results.notes.length > 0 && (
            <ul role="note" style={{ marginTop: 0, fontSize: '0.85em', color: results.uncertain ? '#6b5310' : '#555' }}>
              {results.notes.map((n: string, i: number) => <li key={i}>{n}</li>)}
            </ul>
          )}
          {results.results.length === 0 ? (
            <p style={{ color: '#666', fontStyle: 'italic' }}>No policies found matching this IP address.</p>
          ) : (
            results.results.map((result: any, idx: number) => (
              <div key={idx} style={{ marginBottom: 32, padding: 16, background: '#f9f9f9', borderRadius: 8 }}>
                <h3 style={{ marginTop: 0 }}>
                  Policy: {result.policyVersion.policySetName} v{result.policyVersion.versionNumber}
                  <span style={{ marginLeft: 12, fontSize: '0.85em', fontWeight: 'normal', color: '#666' }}>
                    ({result.policyVersion.status})
                  </span>
                </h3>
                <div style={{ marginBottom: 16 }}>
                  <strong>Matching Rule:</strong>
                  <div style={{ marginLeft: 16, marginTop: 8, padding: 12, background: 'white', borderRadius: 4 }}>
                    <div><strong>Action:</strong> {result.rule.action}</div>
                    <div><strong>Protocol:</strong> {result.rule.protocol}</div>
                    {result.rule.ports && <div><strong>Ports:</strong> {result.rule.ports}</div>}
                    <div><strong>Source:</strong> {selectorText(result.rule.sourceType, result.rule.sourceValue, names)}{result.rule.sourceSameProject ? ' (same project only; this search does not check the project)' : ''}</div>
                    {result.rule.destinationType && <div><strong>Destination:</strong> {selectorText(result.rule.destinationType, result.rule.destinationValue, names)}</div>}
                    <div><strong>Direction:</strong> {result.rule.direction}</div>
                    {result.rule.comment && <div><strong>Comment:</strong> {result.rule.comment}</div>}
                  </div>
                </div>
                <div>
                  <strong>Deployed to {result.deployedHosts.length} host(s):</strong>
                  {result.deployedHosts.length === 0 ? (
                    <p style={{ color: '#666', fontStyle: 'italic', marginLeft: 16 }}>Not deployed to any hosts</p>
                  ) : (
                    <table className="data-table" style={{ marginTop: 8 }}>
                      <thead>
                        <tr>
                          <th>Hostname</th>
                          <th>Management IP</th>
                          <th>Deployment Status</th>
                          <th>Host Status</th>
                          <th>Deployed At</th>
                        </tr>
                      </thead>
                      <tbody>
                        {result.deployedHosts.map((dh: any, i: number) => (
                          <tr key={i}>
                            <td>
                              <strong>{dh.hostname}</strong>
                              {dh.layer === 'base' && ' (through its base policy)'}
                              {dh.layer === 'addon' && ' (through an add-on policy)'}
                              {dh.policyOutdated && ' (deployed rules out of date)'}
                            </td>
                            <td>{dh.mgmtIp || '-'}</td>
                            <td><code>{dh.deploymentStatus}</code></td>
                            <td><code>{dh.hostDeploymentStatus}</code></td>
                            <td>{new Date(dh.deployedAt).toLocaleString()}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  )}
                </div>
              </div>
            ))
          )}
        </div>
      )}

      {results && searchType === 'host' && (
        <div className="card">
          <h2>Policies on Host: {results.host.hostname}</h2>
          <p><strong>Management IP:</strong> {results.host.mgmtIp || 'N/A'}</p>
          {/* A learning / policy-test session replaces the enforced rules with log-only ones until it ends. */}
          {results.notice && (
            <div role="note" style={{ marginBottom: 12, padding: 8, background: '#fff8e6', border: '1px solid #f0d58c', color: '#6b5310', borderRadius: 4 }}>
              {results.notice}
            </div>
          )}
          {results.policies.length === 0 ? (
            <p style={{ color: '#666', fontStyle: 'italic' }}>No policies deployed to this host.</p>
          ) : (
            results.policies.map((policy: any, idx: number) => (
              <div key={idx} style={{ marginBottom: 32, padding: 16, background: '#f9f9f9', borderRadius: 8 }}>
                <h3 style={{ marginTop: 0 }}>
                  {policy.policyVersion.policySetName} v{policy.policyVersion.versionNumber}{policy.current && (policy.enforced === false
                    ? <span className="active-rules-badge" style={{ opacity: 0.6 }} title="Current deployment, but a log-only session runs on the host: its rules are not enforced until the session ends">ACTIVE (suspended by session)</span>
                    : <span className="active-rules-badge" title="The deployment whose rules are currently enforced on this host">ACTIVE NOW</span>)}
                  <span style={{ marginLeft: 12, fontSize: '0.85em', fontWeight: 'normal', color: '#666' }}>
                    ({policy.policyVersion.status})
                  </span>
                </h3>
                <div style={{ marginBottom: 16 }}>
                  <div><strong>Deployment Status:</strong> <code>{policy.hostDeploymentStatus}</code></div>
                  {policy.hostDeploymentMessage && <div><strong>Message:</strong> {policy.hostDeploymentMessage}</div>}
                  <div><strong>Deployed:</strong> {new Date(policy.deployment.createdAt).toLocaleString()}</div>
                </div>
                <div>
                  <strong>Rules ({policy.rules.length}):</strong>
                  <table className="data-table" style={{ marginTop: 8 }}>
                    <thead>
                      <tr>
                        <th>Order</th>
                        <th>Action</th>
                        <th>Protocol</th>
                        <th>Ports</th>
                        <th>Source</th>
                        <th>Direction</th>
                        <th>Comment</th>
                      </tr>
                    </thead>
                    <tbody>
                      {policy.rules.map((rule: any) => (
                        <tr key={rule.id}>
                          <td>{rule.orderIndex}</td>
                          <td><code>{rule.action}</code></td>
                          <td><code>{rule.protocol}</code></td>
                          <td>{rule.ports || '-'}</td>
                          <td>
                            {selectorText(rule.sourceType, rule.sourceValue, names, ': ')}{rule.sourceSameProject ? ' (same project)' : ''}
                            {rule.destinationType && <div style={{ fontSize: '0.85em', color: '#666' }}>→ {selectorText(rule.destinationType, rule.destinationValue, names, ': ')}</div>}
                          </td>
                          <td>{rule.direction}</td>
                          <td>{rule.comment || '-'}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            ))
          )}
        </div>
      )}

      {results && searchType === 'policy' && (
        <div className="card">
          <h2>Hosts with Policy: {results.policyVersion.policySetName} v{results.policyVersion.versionNumber}</h2>
          <p><strong>Status:</strong> {results.policyVersion.status}</p>
          {results.hosts.length === 0 ? (
            <p style={{ color: '#666', fontStyle: 'italic' }}>This policy is not deployed to any hosts.</p>
          ) : (
            <table className="data-table">
              <thead>
                <tr>
                  <th>Hostname</th>
                  <th>Management IP</th>
                  <th>Deployments</th>
                </tr>
              </thead>
              <tbody>
                {results.hosts.map((h: any, idx: number) => (
                  <tr key={idx}>
                    <td><strong>{h.host.hostname}</strong></td>
                    <td>{h.host.mgmtIp || '-'}</td>
                    <td>
                      <div style={{ display: 'flex', flexDirection: 'column', gap: 4 }}>
                        {h.deployments.map((dep: any, i: number) => (
                          <div key={i} style={{ fontSize: '0.9em' }}>
                            <code>{dep.hostDeploymentStatus}</code> - {new Date(dep.createdAt).toLocaleString()}
                            {dep.message && <span style={{ color: '#666' }}> ({dep.message})</span>}
                          </div>
                        ))}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      )}
      </div>
    </div>
  );
}

