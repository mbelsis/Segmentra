import { useEffect, useState } from 'react';

import { api, errorMessage } from '../lib/api';

type Row = { hostname: string; project: string | null; overridden: boolean };

/**
 * Admin -> Projects: the pattern that reads a host's project from its hostname (used by rules with
 * "Same project only"). Preview shows what a pattern makes of the current hostnames before it is saved.
 */
export function HostProjectSettingCard() {
  const [pattern, setPattern] = useState('');
  const [saved, setSaved] = useState('');
  const [defaultPattern, setDefaultPattern] = useState('');
  const [preview, setPreview] = useState<Row[]>([]);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [message, setMessage] = useState<string | null>(null);

  useEffect(() => {
    api.hostProjectSetting()
      .then((r) => { setPattern(r.pattern); setSaved(r.pattern); setDefaultPattern(r.defaultPattern); setPreview(r.preview); })
      .catch((e) => setError(errorMessage(e)));
  }, []);

  async function run(save: boolean) {
    setBusy(true); setError(null); setMessage(null);
    try {
      if (save) {
        if (!window.confirm('Change the project pattern?\n\nIt decides which hosts every rule with "Same project only" allows, on every host. Nothing changes on a firewall until you deploy: affected hosts will be listed as out of date.')) return;
        const r = await api.putHostProjectSetting(pattern.trim());
        setSaved(r.pattern); setPattern(r.pattern); setPreview(r.preview);
        setMessage('Pattern saved. Hosts whose rules change are listed as out of date on the Dashboard within minutes.');
      } else {
        const r = await api.previewHostProjectSetting(pattern.trim());
        setPreview(r.preview);
        setMessage('Preview only: not saved.');
      }
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setBusy(false);
    }
  }

  const projects = new Map<string, number>();
  for (const r of preview) if (r.project) projects.set(r.project, (projects.get(r.project) ?? 0) + 1);
  const without = preview.filter((r) => !r.project).length;

  return (
    <div className="card">
      <h3>Projects</h3>
      <p style={{ marginBottom: 16, color: '#666', fontSize: '0.9em' }}>
        A host's project is read from its hostname. A rule whose tag source has <strong>Same project only</strong> allows,
        on each host, only the hosts with that tag in the host's own project, so one approved policy can serve many
        projects with the same layout (worker-1.customer.country.project, pgsql01.customer.country.project, ...) without
        opening one project to another. A host without a project gets no addresses for such rules.
      </p>
      {error && <div className="error" style={{ marginBottom: 12 }}>{error}</div>}
      {message && <div style={{ marginBottom: 12, padding: 8, background: '#eef4e8', borderRadius: 4, fontSize: '0.9em' }}>{message}</div>}
      <div className="form-grid">
        <div className="form-group">
          <label htmlFor="hg-pattern">Hostname pattern</label>
          <input id="hg-pattern" type="text" value={pattern} onChange={(e) => setPattern(e.target.value)} maxLength={200} style={{ fontFamily: 'monospace' }} />
          <small>
            A regular expression matched against the lower-cased hostname; the part in parentheses is the project.
            Default <code>{defaultPattern}</code> (everything after the first dot). Example for names like
            worker01-acme: <code>{'^[^-]+-(.+)$'}</code>. A single host can be given a project by hand in Inventory.
          </small>
        </div>
      </div>
      <div className="form-actions">
        <button className="btn-secondary" onClick={() => run(false)} disabled={busy || !pattern.trim()}>Preview</button>
        <button className="btn-primary" onClick={() => run(true)} disabled={busy || !pattern.trim() || pattern.trim() === saved}>Save pattern</button>
      </div>
      <div style={{ marginTop: 16, fontSize: '0.9em' }}>
        <strong>{projects.size} project{projects.size === 1 ? '' : 's'}</strong> among the first {preview.length} host{preview.length === 1 ? '' : 's'}
        {without > 0 && <>, <span style={{ color: '#8b5a14' }}>{without} without a project</span></>}
        {preview.length > 0 && (
          <div style={{ maxHeight: 220, overflowY: 'auto', marginTop: 8, border: '1px solid #e0d6c6', borderRadius: 4 }}>
            <table style={{ width: '100%', fontSize: '12px' }}>
              <thead><tr><th style={{ textAlign: 'left' }}>Hostname</th><th style={{ textAlign: 'left' }}>Project</th></tr></thead>
              <tbody>
                {preview.map((r) => (
                  <tr key={r.hostname}>
                    <td>{r.hostname}</td>
                    <td>{r.project ? <code>{r.project}</code> : <span style={{ color: '#8b5a14' }}>none</span>}{r.overridden ? ' (set by hand)' : ''}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
