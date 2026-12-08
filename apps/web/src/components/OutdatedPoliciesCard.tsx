import { useCallback, useEffect, useMemo, useState } from 'react';
import { useNavigate } from 'react-router-dom';

import { api } from '../lib/api';

type Outdated = Awaited<ReturnType<typeof api.outdatedPolicies>>;
type Row = Outdated['hosts'][number];

const when = (d: string | null) => (d ? new Date(d).toLocaleString() : '');
const DEPLOYABLE = new Set(['APPROVED', 'DEPLOYED']);

/**
 * Hosts whose deployed rules are a stale snapshot: the tags, VLANs or addresses their policy refers to changed after the
 * deployment, so a redeployment would change their rules. Grouped by the version they run. "Redeploy" only CREATES a
 * deployment of that same approved version for those hosts and opens it; starting it (with its readiness check and any
 * approval it needs) stays a decision on the deployment page. Shown to operators and admins only (403 for other roles).
 */
export function OutdatedPoliciesCard() {
  const navigate = useNavigate();
  const [data, setData] = useState<Outdated | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const [note, setNote] = useState<string | null>(null);

  const load = useCallback(() => api.outdatedPolicies().then(setData).catch(() => setData(null)), []);

  useEffect(() => {
    load();
    const t = setInterval(load, 60000);
    return () => clearInterval(t);
  }, [load]);

  const groups = useMemo(() => {
    const m = new Map<string, Row[]>();
    for (const h of data?.hosts ?? []) m.set(h.policyVersionId, [...(m.get(h.policyVersionId) ?? []), h]);
    return [...m.values()];
  }, [data]);

  if (!data || data.hosts.length === 0) return null;

  const redeploy = async (rows: Row[]) => {
    setBusy(rows[0].policyVersionId);
    setNote(null);
    try {
      const r = await api.createDeployment({
        policyVersionId: rows[0].policyVersionId,
        mode: 'FULL',
        targetQuery: { tags: [], vlans: [], hosts: rows.map((h) => h.hostId) },
      });
      navigate(`/deployment/${r.deployment.id}`);
    } catch (e) {
      setNote(e instanceof Error ? e.message : 'Could not create the deployment');
    } finally {
      setBusy(null);
    }
  };

  const recheck = async () => {
    setBusy('recheck');
    setNote(null);
    try {
      await api.recheckOutdatedPolicies();
      await load();
    } catch (e) {
      setNote(e instanceof Error ? e.message : 'Could not run the check');
    } finally {
      setBusy(null);
    }
  };

  return (
    <div className="card">
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 12, flexWrap: 'wrap' }}>
        <h3 style={{ margin: 0 }}>
          Out-of-date policies: {data.hosts.length} host{data.hosts.length === 1 ? '' : 's'}
        </h3>
        <button className="btn-small btn-secondary" onClick={recheck} disabled={busy !== null}>
          {busy === 'recheck' ? 'Checking...' : 'Check again'}
        </button>
      </div>
      <p style={{ color: 'var(--text-secondary, #666)', marginTop: 8 }}>
        The inventory these hosts' rules refer to (tag or VLAN members, addresses, interfaces) changed after they were deployed,
        so their firewall still enforces the old address lists. Redeploy the same version to bring them up to date.
        {data.checkedAt ? ` Last checked ${when(data.checkedAt)}.` : ''}
      </p>
      {note && <p className="error">{note}</p>}
      <table className="data-table">
        <thead>
          <tr>
            <th>Policy set</th>
            <th>Version</th>
            <th>Hosts</th>
            <th>Since</th>
            <th />
          </tr>
        </thead>
        <tbody>
          {groups.map((rows) => {
            const first = rows[0];
            const errors = rows.filter((r) => r.status === 'error');
            const oldest = rows.reduce<string | null>((min, r) => (r.outdatedSince && (!min || r.outdatedSince < min) ? r.outdatedSince : min), null);
            return (
              <tr key={first.policyVersionId}>
                <td>{first.policySetName}</td>
                <td>v{first.versionNumber}</td>
                <td>
                  {rows.slice(0, 8).map((r) => r.hostname).join(', ')}
                  {rows.length > 8 ? ` and ${rows.length - 8} more` : ''}
                  {errors.length > 0 && (
                    <div className="error">
                      {errors.length} host{errors.length === 1 ? '' : 's'} can no longer compile this version: {errors[0].message}
                    </div>
                  )}
                </td>
                <td>{when(oldest)}</td>
                <td>
                  {DEPLOYABLE.has(first.versionStatus) ? (
                    <button className="btn-small btn-primary" onClick={() => redeploy(rows)} disabled={busy !== null}>
                      {busy === first.policyVersionId ? 'Creating...' : 'Redeploy...'}
                    </button>
                  ) : (
                    <span>Version is {first.versionStatus.toLowerCase()}: deploy a current version instead</span>
                  )}
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}
