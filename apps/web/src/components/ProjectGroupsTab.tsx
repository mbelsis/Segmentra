import { Fragment, useEffect, useMemo, useState } from 'react';
import { api, errorMessage, type ProjectGroupHost, type ProjectGroupsOverview } from '../lib/api';

/**
 * Inventory -> Project Groups: every project group with the hosts in it, and the hosts that have none.
 * Read-only review before deploying policies whose rules use "Same project group only": what is listed
 * here is exactly what such a rule allows on each host.
 */
export function ProjectGroupsTab({ onShowHosts }: { onShowHosts: (group: string | null) => void }) {
  const [data, setData] = useState<ProjectGroupsOverview | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [search, setSearch] = useState('');
  const [open, setOpen] = useState<Set<string>>(new Set());

  useEffect(() => {
    api.projectGroups().then(setData).catch((e) => setError(errorMessage(e)));
  }, []);

  const groups = useMemo(() => {
    const q = search.trim().toLowerCase();
    if (!data) return [];
    if (!q) return data.groups;
    return data.groups.filter((g) => g.name.includes(q) || g.hosts.some((h) => h.hostname.toLowerCase().includes(q) || h.mgmtIp.includes(q)));
  }, [data, search]);

  function toggle(key: string) {
    setOpen((prev) => {
      const next = new Set(prev);
      if (next.has(key)) next.delete(key); else next.add(key);
      return next;
    });
  }

  if (error) return <div className="error-banner">{error}</div>;
  if (!data) return <div className="card">Loading project groups...</div>;

  const hostTable = (hosts: ProjectGroupHost[]) => (
    <table style={{ width: '100%', fontSize: '13px', margin: '4px 0 8px' }}>
      <thead>
        <tr>
          <th style={{ textAlign: 'left' }}>Hostname</th>
          <th style={{ textAlign: 'left' }}>Management IP</th>
          <th style={{ textAlign: 'left' }}>Tags</th>
          <th style={{ textAlign: 'left' }}>Backend</th>
          <th style={{ textAlign: 'left' }}>Status</th>
          <th style={{ textAlign: 'left' }}>Group comes from</th>
        </tr>
      </thead>
      <tbody>
        {hosts.map((h) => (
          <tr key={h.id}>
            <td><strong>{h.hostname}</strong></td>
            <td>{h.mgmtIp}</td>
            <td>{h.tags.length ? h.tags.join(', ') : <span style={{ color: '#a33' }}>no tags</span>}</td>
            <td>{h.firewallBackend}</td>
            <td>{h.enabled ? 'Enabled' : <span style={{ color: '#a33' }} title="A disabled host is not counted in any rule">Disabled (not counted in rules)</span>}</td>
            <td>{h.setByHand ? 'set by hand' : 'hostname'}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );

  return (
    <div className="card">
      <h3 style={{ marginTop: 0 }}>Project groups</h3>
      <p style={{ fontSize: '13px', color: '#78644e', marginTop: 0 }}>
        A rule with <strong>Same project group only</strong> allows, on each host, only the hosts of that host's own group.
        Groups are read from the hostnames (pattern <code>{data.pattern}</code>, changed in Admin) or set by hand on a host;
        nothing is stored separately, so this list always matches what a deployment will use. Review it before deploying:
        a group with one host, or a host under "No group", is usually a naming mistake.
      </p>
      <div style={{ display: 'flex', gap: 12, alignItems: 'center', margin: '8px 0 12px' }}>
        <input type="text" placeholder="Search group, hostname or IP" value={search} onChange={(e) => setSearch(e.target.value)} style={{ width: 320, flex: "none" }} />
        <span style={{ fontSize: '13px', color: '#78644e' }}>
          {data.groups.length} group{data.groups.length === 1 ? '' : 's'}, {data.groups.reduce((n, g) => n + g.hostCount, 0)} hosts in groups, {data.ungrouped.length} without a group
        </span>
      </div>
      <table style={{ width: '100%' }}>
        <thead>
          <tr>
            <th style={{ textAlign: 'left' }}>Project group</th>
            <th style={{ textAlign: 'left' }}>Hosts</th>
            <th style={{ textAlign: 'left' }}>Roles (tags) in the group</th>
            <th style={{ textAlign: 'left' }}>Actions</th>
          </tr>
        </thead>
        <tbody>
          {groups.map((g) => (
            <Fragment key={g.name}>
              <tr style={{ cursor: 'pointer' }} onClick={() => toggle(g.name)}>
                <td><strong>{open.has(g.name) ? '▾' : '▸'} {g.name}</strong></td>
                <td>
                  {g.hostCount}
                  {g.enabledCount < g.hostCount && <span style={{ color: '#a33' }}> ({g.hostCount - g.enabledCount} disabled)</span>}
                  {g.hostCount === 1 && <span style={{ color: '#a33' }} title="A group with one host is often a misspelled group name or hostname"> - only one host, check the spelling</span>}
                </td>
                <td style={{ fontSize: '13px' }}>{g.tags.length ? g.tags.map((t) => `${t.name} (${t.count})`).join(', ') : <span style={{ color: '#a33' }}>no tags</span>}</td>
                <td>
                  <button className="btn-secondary" onClick={(e) => { e.stopPropagation(); onShowHosts(g.name); }}>Show in Hosts list</button>
                </td>
              </tr>
              {open.has(g.name) && <tr><td colSpan={4} style={{ background: '#faf7f0' }}>{hostTable(g.hosts)}</td></tr>}
            </Fragment>
          ))}
          {groups.length === 0 && <tr><td colSpan={4} style={{ textAlign: 'center', color: '#78644e' }}>{data.groups.length ? 'No group matches the search.' : 'No host has a project group yet.'}</td></tr>}
          {data.ungrouped.length > 0 && (
            <Fragment>
              <tr style={{ cursor: 'pointer' }} onClick={() => toggle('')}>
                <td><strong>{open.has('') ? '▾' : '▸'} No group</strong></td>
                <td>{data.ungrouped.length}</td>
                <td style={{ fontSize: '13px', color: '#78644e' }}>Rules with "Same project group only" allow nothing from or to these hosts' groups: they have none.</td>
                <td><button className="btn-secondary" onClick={(e) => { e.stopPropagation(); onShowHosts(null); }}>Show in Hosts list</button></td>
              </tr>
              {open.has('') && <tr><td colSpan={4} style={{ background: '#faf7f0' }}>{hostTable(data.ungrouped)}</td></tr>}
            </Fragment>
          )}
        </tbody>
      </table>
    </div>
  );
}
