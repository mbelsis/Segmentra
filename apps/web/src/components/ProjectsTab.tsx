import { Link } from 'react-router-dom';
import { Fragment, useEffect, useMemo, useState } from 'react';
import { api, errorMessage, type ProjectHost, type ProjectsOverview } from '../lib/api';

/**
 * Inventory -> Projects: every project with the hosts in it, and the hosts that have none.
 * Read-only review before deploying policies whose rules use "Same project only": what is listed
 * here is exactly what such a rule allows on each host.
 */
export function ProjectsTab({ onShowHosts }: { onShowHosts: (project: string | null) => void }) {
  const [data, setData] = useState<ProjectsOverview | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [search, setSearch] = useState('');
  const [open, setOpen] = useState<Set<string>>(new Set());

  useEffect(() => {
    api.projects().then(setData).catch((e) => setError(errorMessage(e)));
  }, []);

  const projects = useMemo(() => {
    const q = search.trim().toLowerCase();
    if (!data) return [];
    if (!q) return data.projects;
    return data.projects.filter((g) => g.name.includes(q) || g.hosts.some((h) => h.hostname.toLowerCase().includes(q) || h.mgmtIp.includes(q)));
  }, [data, search]);

  function toggle(key: string) {
    setOpen((prev) => {
      const next = new Set(prev);
      if (next.has(key)) next.delete(key); else next.add(key);
      return next;
    });
  }

  if (error) return <div className="error-banner">{error}</div>;
  if (!data) return <div className="card">Loading projects...</div>;

  const hostTable = (hosts: ProjectHost[]) => (
    <table style={{ width: '100%', fontSize: '13px', margin: '4px 0 8px' }}>
      <thead>
        <tr>
          <th style={{ textAlign: 'left' }}>Hostname</th>
          <th style={{ textAlign: 'left' }}>Management IP</th>
          <th style={{ textAlign: 'left' }}>Tags</th>
          <th style={{ textAlign: 'left' }} title="The policy whose rules are on this server's firewall now: the last one deployed to it">Current policy</th>
          <th style={{ textAlign: 'left' }}>Backend</th>
          <th style={{ textAlign: 'left' }}>Status</th>
          <th style={{ textAlign: 'left' }}>Project comes from</th>
        </tr>
      </thead>
      <tbody>
        {hosts.map((h) => (
          <tr key={h.id}>
            <td><strong>{h.hostname}</strong></td>
            <td>{h.mgmtIp}</td>
            <td>{h.tags.length ? h.tags.join(', ') : <span style={{ color: '#a33' }}>no tags</span>}</td>
            <td>
              {h.currentPolicy
                ? <><Link to={`/policy-set/${h.currentPolicy.policySetId}`}>{h.currentPolicy.name}</Link> v{h.currentPolicy.version}{h.currentPolicy.baseName ? <span style={{ color: '#78644e' }}> + baseline {h.currentPolicy.baseName}</span> : null}</>
                : <span style={{ color: '#78644e' }}>none deployed</span>}
            </td>
            <td>{h.firewallBackend}</td>
            <td>{h.enabled ? 'Enabled' : <span style={{ color: '#a33' }} title="A disabled host is not counted in any rule">Disabled (not counted in rules)</span>}</td>
            <td>{h.excluded ? 'set by hand: not part of a project' : h.setByHand ? 'set by hand' : 'hostname'}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );

  return (
    <div className="card">
      <h3 style={{ marginTop: 0 }}>Projects</h3>
      <p style={{ fontSize: '13px', color: '#78644e', marginTop: 0 }}>
        A rule with <strong>Same project only</strong> allows, on each host, only the hosts of that host's own project.
        A project and a tag are only labels: they put no rules on a server. A server has the rules of one policy, the last one deployed to it (the <strong>Current policy</strong> column), plus that policy's baseline.
        Projects are read from the hostnames (pattern <code>{data.pattern}</code>, changed in Admin) or set by hand on a host;
        nothing is stored separately, so this list always matches what a deployment will use. Review it before deploying:
        a project with one host, or a host under "No project", is usually a naming mistake.
      </p>
      <div style={{ display: 'flex', gap: 12, alignItems: 'center', margin: '8px 0 12px' }}>
        <input type="text" placeholder="Search project, hostname or IP" value={search} onChange={(e) => setSearch(e.target.value)} style={{ width: 320, flex: "none" }} />
        <span style={{ fontSize: '13px', color: '#78644e' }}>
          {data.projects.length} project{data.projects.length === 1 ? '' : 's'}, {data.projects.reduce((n, g) => n + g.hostCount, 0)} hosts in projects, {data.noProject.length} without a project
        </span>
      </div>
      <table style={{ width: '100%' }}>
        <thead>
          <tr>
            <th style={{ textAlign: 'left' }}>Project</th>
            <th style={{ textAlign: 'left' }}>Hosts</th>
            <th style={{ textAlign: 'left' }}>Roles (tags) in the project</th>
            <th style={{ textAlign: 'left' }}>Actions</th>
          </tr>
        </thead>
        <tbody>
          {projects.map((g) => (
            <Fragment key={g.name}>
              <tr style={{ cursor: 'pointer' }} onClick={() => toggle(g.name)}>
                <td><strong>{open.has(g.name) ? '▾' : '▸'} {g.name}</strong></td>
                <td>
                  {g.hostCount}
                  {g.enabledCount < g.hostCount && <span style={{ color: '#a33' }}> ({g.hostCount - g.enabledCount} disabled)</span>}
                  {g.hostCount === 1 && <span style={{ color: '#a33' }} title="A project with one host is often a misspelled project name or hostname"> - only one host, check the spelling</span>}
                </td>
                <td style={{ fontSize: '13px' }}>{g.tags.length ? g.tags.map((t) => `${t.name} (${t.count})`).join(', ') : <span style={{ color: '#a33' }}>no tags</span>}</td>
                <td>
                  <button className="btn-secondary" onClick={(e) => { e.stopPropagation(); onShowHosts(g.name); }}>Show in Hosts list</button>
                </td>
              </tr>
              {open.has(g.name) && <tr><td colSpan={4} style={{ background: '#faf7f0' }}>{hostTable(g.hosts)}</td></tr>}
            </Fragment>
          ))}
          {projects.length === 0 && <tr><td colSpan={4} style={{ textAlign: 'center', color: '#78644e' }}>{data.projects.length ? 'No project matches the search.' : 'No host has a project yet.'}</td></tr>}
          {data.noProject.length > 0 && (
            <Fragment>
              <tr style={{ cursor: 'pointer' }} onClick={() => toggle('')}>
                <td><strong>{open.has('') ? '▾' : '▸'} No project</strong></td>
                <td>{data.noProject.length}</td>
                <td style={{ fontSize: '13px', color: '#78644e' }}>Rules with "Same project only" allow nothing from or to these hosts' projects: they have none.</td>
                <td><button className="btn-secondary" onClick={(e) => { e.stopPropagation(); onShowHosts(null); }}>Show in Hosts list</button></td>
              </tr>
              {open.has('') && <tr><td colSpan={4} style={{ background: '#faf7f0' }}>{hostTable(data.noProject)}</td></tr>}
            </Fragment>
          )}
        </tbody>
      </table>
    </div>
  );
}
