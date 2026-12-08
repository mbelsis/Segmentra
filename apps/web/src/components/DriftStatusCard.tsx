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
          Firewall drift: {drifted.length === 0 ? 'no drifted hosts' : `${drifted.length} drifted host${drifted.length === 1 ? '' : 's'}`}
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
