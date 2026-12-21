import { useCallback, useEffect, useState } from 'react';

import { api } from '../lib/api';

type DriftStatus = Awaited<ReturnType<typeof api.driftStatus>>;

const when = (d: string | null) => (d ? new Date(d).toLocaleString() : '');

function schedule(minutes: number): string {
  if (minutes <= 0) return 'Scheduled checks are off (set SEGMENTRA_DRIFT_CHECK_INTERVAL_MINUTES to turn them on).';
  if (minutes % 1440 === 0) return `Checked every ${minutes / 1440} day${minutes === 1440 ? '' : 's'}.`;
  if (minutes % 60 === 0) return `Checked every ${minutes / 60} hour${minutes === 60 ? '' : 's'}.`;
  return `Checked every ${minutes} minutes.`;
}

/**
 * Result of the scheduled drift detection: hosts whose live Segmentra rules no longer match their last deployment.
 * Only operators and admins may read it; for other roles (403) the card is not shown. Hidden as well while scheduled
 * checks are off and no check has ever stored a result.
 */
export function DriftStatusCard() {
  const [data, setData] = useState<DriftStatus | null>(null);
  const [starting, setStarting] = useState(false);
  const [note, setNote] = useState<string | null>(null);

  const load = useCallback(() => api.driftStatus().then(setData).catch(() => setData(null)), []);

  useEffect(() => {
    load();
    const t = setInterval(load, 60000);
    return () => clearInterval(t);
  }, [load]);

  if (!data || (data.intervalMinutes <= 0 && data.hosts.length === 0)) return null;

  const drifted = data.hosts.filter((h) => h.status === 'drifted');
  // Hosts the check could not read: whatever status they show is an old result, so they are never "no drift".
  const unreadable = data.unreadable ?? [];
  const hostCount = (n: number) => `${n} host${n === 1 ? '' : 's'}`;
  const headline = [
    drifted.length > 0 ? `${drifted.length} drifted host${drifted.length === 1 ? '' : 's'}` : unreadable.length === 0 ? 'no drifted hosts' : '',
    unreadable.length > 0 ? `${hostCount(unreadable.length)} could not be checked` : '',
  ].filter(Boolean).join(', ');
  const lastChecked = data.hosts.reduce<string | null>((max, h) => (!max || h.checkedAt > max ? h.checkedAt : max), null);

  const run = async () => {
    setStarting(true);
    setNote(null);
    try {
      await api.runDriftCheck();
      setNote('Drift check started. Results appear here as hosts are read.');
      setTimeout(load, 5000);
    } catch (e) {
      setNote(e instanceof Error ? e.message : 'Could not start the drift check');
    } finally {
      setStarting(false);
    }
  };

  return (
    <div className="card">
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 12, flexWrap: 'wrap' }}>
        <h3 style={{ margin: 0 }}>
          Firewall drift: {headline}
        </h3>
        <button className="btn-small btn-secondary" onClick={run} disabled={starting || data.running}>
          {data.running ? 'Check running...' : 'Check now'}
        </button>
      </div>
      <p style={{ color: 'var(--text-secondary, #666)', marginTop: 8 }}>
        {schedule(data.intervalMinutes)} {data.hosts.length} host{data.hosts.length === 1 ? '' : 's'} with a result
        {lastChecked ? `, last read ${when(lastChecked)}` : ''}.
      </p>
      {note && <p>{note}</p>}
      {unreadable.length > 0 && (
        <>
          <p style={{ color: '#a63d2f', marginBottom: 4 }}>
            Could not be checked: {hostCount(unreadable.length)}. Their rules are not being verified; a status shown for them is from the last time they could be read.
          </p>
          <table className="data-table">
            <thead>
              <tr>
                <th>Host</th>
                <th>Last result</th>
                <th>Why it could not be checked</th>
              </tr>
            </thead>
            <tbody>
              {unreadable.slice(0, 50).map((h) => (
                <tr key={h.hostId}>
                  <td>{h.hostname}</td>
                  <td>{h.status ? `${h.status}, ${when(h.lastConclusiveAt)}` : 'none'}</td>
                  <td>{h.error ?? 'No check of this host has finished yet'}</td>
                </tr>
              ))}
            </tbody>
          </table>
          {unreadable.length > 50 && <p style={{ color: 'var(--text-secondary, #666)' }}>{unreadable.length - 50} more hosts are not shown.</p>}
        </>
      )}
      {drifted.length > 0 && (
        <table className="data-table">
          <thead>
            <tr>
              <th>Host</th>
              <th>Drifted since</th>
              <th>What differs</th>
            </tr>
          </thead>
          <tbody>
            {drifted.map((h) => (
              <tr key={h.hostId}>
                <td>{h.hostname}</td>
                <td>{when(h.driftedSince)}</td>
                <td>{h.message ?? h.reason ?? ''}{h.lastError ? ` (last check failed: ${h.lastError})` : ''}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </div>
  );
}
