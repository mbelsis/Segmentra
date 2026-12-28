import { useEffect, useMemo, useRef, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { api, ApiError, errorMessage, type BlueprintLine, type BlueprintOverview } from '../lib/api';
import { useAuth, hasRole } from '../lib/auth-context';
import { FlowSteps } from '../components/FlowSteps';

/**
 * Project Templates: one list of "who may talk to whom" between the servers of a project, written by server name,
 * applied to the projects the user ticks. Generating turns the list into ordinary tags, auto-tagging rules and
 * policy sets; submitting, approving and deploying use the ordinary endpoints, looped over the generated versions.
 */

type Line = BlueprintLine & { key: number };
let nextKey = 1;
const emptyLine = (): Line => ({ key: nextKey++, fromType: 'NAME', fromValue: '', toType: 'NAME', toValue: '', protocol: 'tcp', ports: '', comment: '' });
const toLines = (lines: BlueprintLine[]): Line[] => lines.map((l) => ({ ...l, ports: l.ports ?? '', comment: l.comment ?? '', key: nextKey++ }));
const lineText = (l: BlueprintLine) => JSON.stringify([l.fromType, l.fromValue.trim().toLowerCase(), l.toType, l.toValue.trim().toLowerCase(), l.protocol, (l.ports ?? '').replace(/\s+/g, ''), (l.comment ?? '').trim()]);

function lineProblemsText(e: unknown): string {
  const details = e instanceof ApiError ? e.body?.details : null;
  if (e instanceof ApiError && e.body?.error === 'invalid_lines' && Array.isArray(details)) {
    return details.map((d: any) => (d.line ? `Line ${d.line}: ${d.message}` : d.message)).join(' | ');
  }
  return errorMessage(e);
}

// Large inventories: how much of a long list is put on the page at once
const PROJECT_LIST_LIMIT = 300;
const HOST_LIST_INLINE = 6;
const HOST_LIST_LIMIT = 200;
const CHECK_ROW_LIMIT = 500;
const shortList = (items: string[], max = 12) => (items.length > max ? `${items.slice(0, max).join(', ')} and ${items.length - max} more` : items.join(', '));

/** The flow shown at the top of the page. */
const HOW_IT_WORKS = [
  { where: 'Inventory', title: 'Put the servers in projects', text: 'Each server belongs to a project, read from its hostname or set by hand.' },
  { where: 'this page', title: 'Write the list', text: 'Who may talk to whom, by server name. Tick the projects it applies to.' },
  { where: 'this page', title: 'Generate policies', text: 'Segmentra turns the list into one policy per server name, with the firewall rules (ACLs).' },
  { where: 'approver', title: 'Approve', text: 'A second person reviews and approves the policies, once for all projects.' },
  { where: 'Deployments', title: 'Deploy', text: 'The rules are pushed to the firewalls of the servers in the ticked projects.' }
];

/** A down arrow between two numbered cards: the page is read from top to bottom, one step after the other. */
function FlowArrow() {
  return <div aria-hidden="true" style={{ textAlign: 'center', color: '#8b6914', fontSize: '22px', lineHeight: 1, margin: '-8px 0 8px' }}>↓</div>;
}

export function ProjectBlueprintsPage() {
  const { roles } = useAuth();
  const canEdit = hasRole(roles, 'operator', 'admin');
  const canApprove = hasRole(roles, 'approver', 'admin');
  const isAdmin = hasRole(roles, 'admin');
  // the limit typed into "Automatic updates" before it is saved
  const [autoMax, setAutoMax] = useState('20');

  // The open blueprint is kept in the address (?id=), so a reload or a shared link opens the same one.
  const [searchParams, setSearchParams] = useSearchParams();
  const [list, setList] = useState<any[]>([]);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [creating, setCreating] = useState(false);
  const [data, setData] = useState<BlueprintOverview | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [results, setResults] = useState<string[]>([]);

  // Form
  const [name, setName] = useState('');
  const [description, setDescription] = useState('');
  const [lines, setLines] = useState<Line[]>([emptyLine()]);
  const [allProjects, setAllProjects] = useState(false);
  const [projects, setProjects] = useState<Set<string>>(new Set());
  const [availableProjects, setAvailableProjects] = useState<Array<{ name: string; hostCount: number }>>([]);
  const [knownNames, setKnownNames] = useState<string[]>([]);
  // Baseline: the policy set every generated policy set builds on ('' = none)
  const [baseId, setBaseId] = useState('');
  const [baseCandidates, setBaseCandidates] = useState<Array<{ id: string; name: string }>>([]);
  // Large inventories: the project list is searched, long lists are folded
  const [projectSearch, setProjectSearch] = useState('');
  const [openHosts, setOpenHosts] = useState<Set<string>>(new Set());
  const [showAllChecks, setShowAllChecks] = useState(false);

  async function loadList() {
    try { setList((await api.projectBlueprints.list()).blueprints); } catch (e) { setError(errorMessage(e)); }
  }

  function fill(o: BlueprintOverview) {
    setData(o);
    setAutoMax(String(o.blueprint.autoUpdate.maxHosts));
    setName(o.blueprint.name);
    setDescription(o.blueprint.description ?? '');
    setLines(o.lines.length ? toLines(o.lines) : [emptyLine()]);
    setAllProjects(o.blueprint.allProjects);
    setProjects(new Set(o.projects));
    setAvailableProjects(o.availableProjects);
    setKnownNames(o.knownServerNames);
    setBaseId(o.blueprint.base?.id ?? '');
    setBaseCandidates(o.baseCandidates);
  }

  // Only the answer for the template opened last may fill the form, and every action uses the id of the template that
  // is on screen (`shown`), never of one that is still loading.
  const openSeq = useRef(0);
  const openId = useRef<string | null>(null);
  const shown = data?.blueprint.id ?? null;
  /** An answer to Save, Generate, ... that arrives after another template was opened is dropped. */
  function fillIfShown(o: BlueprintOverview) {
    if (openId.current === o.blueprint.id) fill(o);
  }

  async function open(id: string) {
    const seq = ++openSeq.current;
    openId.current = id;
    if (id !== shown) setData(null);
    setError(null); setNotice(null); setResults([]); setCreating(false); setSelectedId(id);
    setSearchParams({ id }, { replace: true });
    try {
      const o = await api.projectBlueprints.get(id);
      if (seq === openSeq.current) fill(o);
    } catch (e) { if (seq === openSeq.current) setError(errorMessage(e)); }
  }

  /** A click in the list: opening another template replaces what is in the form. */
  function openFromList(id: string) {
    const typed = creating ? !!(name.trim() || description.trim() || filledLines.length) : dirty;
    if (typed && !confirm('Discard unsaved changes?')) return;
    open(id);
  }

  async function startNew() {
    openId.current = null;
    openSeq.current++; // a template still loading must not fill the new form
    setError(null); setNotice(null); setResults([]);
    setCreating(true); setSelectedId(null); setData(null);
    setSearchParams({}, { replace: true });
    setName(''); setDescription(''); setLines([emptyLine()]); setAllProjects(false); setProjects(new Set()); setBaseId('');
    try {
      api.policySets().then((r) => setBaseCandidates(r.policySets.filter((p: any) => !p.base_policy_set_id).map((p: any) => ({ id: p.id, name: p.name })).sort((a: any, b: any) => a.name.localeCompare(b.name)))).catch(() => {});
      const g = await api.projects();
      setAvailableProjects(g.projects.map((x) => ({ name: x.name, hostCount: x.hostCount })));
      setKnownNames([...new Set([...g.projects.flatMap((x) => x.hosts), ...g.noProject].map((h) => h.hostname.toLowerCase().split('.')[0]))].sort());
    } catch (e) { setError(errorMessage(e)); }
  }

  useEffect(() => {
    loadList();
    const id = searchParams.get('id');
    if (id) open(id);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const filledLines = useMemo(() => lines.filter((l) => l.fromValue.trim() || l.toValue.trim()), [lines]);
  const dirty = useMemo(() => {
    if (creating) return true;
    if (!data) return false;
    return name !== data.blueprint.name || description !== (data.blueprint.description ?? '') || allProjects !== data.blueprint.allProjects
      || baseId !== (data.blueprint.base?.id ?? '')
      || [...projects].sort().join('|') !== [...data.projects].sort().join('|')
      || filledLines.map(lineText).join('\n') !== data.lines.map(lineText).join('\n');
  }, [creating, data, name, description, allProjects, projects, filledLines, baseId]);

  function setLine(key: number, patch: Partial<Line>) {
    setLines((prev) => prev.map((l) => (l.key === key ? { ...l, ...patch } : l)));
  }

  async function save() {
    setError(null); setNotice(null); setResults([]);
    if (!name.trim()) { setError('Give the project template a name.'); return; }
    const body = {
      name: name.trim(),
      description: description.trim() || null,
      allProjects,
      projects: [...projects],
      basePolicySetId: baseId || null,
      lines: filledLines.map((l) => ({
        fromType: l.fromType, fromValue: l.fromValue.trim(), toType: l.toType, toValue: l.toValue.trim(),
        protocol: l.protocol, ports: (l.ports ?? '').trim() || null, comment: (l.comment ?? '').trim() || null
      }))
    };
    if (!creating && !shown) return;
    const seq = openSeq.current;
    setBusy(true);
    try {
      const o = creating ? await api.projectBlueprints.create(body) : await api.projectBlueprints.update(shown!, body);
      await loadList();
      if (seq !== openSeq.current) return; // another template was opened meanwhile
      openId.current = o.blueprint.id;
      fill(o); setCreating(false); setSelectedId(o.blueprint.id);
      setSearchParams({ id: o.blueprint.id }, { replace: true });
      setNotice(o.blueprint.generatedCurrent ? 'Saved.' : 'Saved. The policies do not contain these changes yet: click "Generate policies".');
    } catch (e) { setError(lineProblemsText(e)); } finally { setBusy(false); }
  }

  async function generate() {
    if (!shown) return;
    setError(null); setNotice(null); setResults([]); setBusy(true);
    try {
      const r = await api.projectBlueprints.generate(shown);
      fillIfShown(r.overview);
      const made = r.policies.filter((p: any) => p.action === 'created' || p.action === 'new_version');
      setNotice(made.length
        ? `Generated ${made.length} draft version${made.length === 1 ? '' : 's'} (${made.map((p: any) => p.serverName).join(', ')}). Nothing is active until they are approved and deployed.`
        : 'The policies already match the list. Nothing was changed.');
      const rebased = r.policies.filter((p: any) => p.baselineChanged);
      setResults([
        ...(rebased.length ? [`Baseline changed for ${rebased.map((p: any) => p.serverName).join(', ')}: their earlier approvals no longer count. Submit and approve the new drafts.`] : []),
        ...(r.taggingError ? [`Tagging: ${r.taggingError}`] : [])
      ]);
      await loadList();
    } catch (e) { setError(lineProblemsText(e)); } finally { setBusy(false); }
  }

  /** Runs one ordinary API call per item and reports each outcome; one failure does not stop the others. */
  async function forEachPolicy<T>(items: T[], label: (t: T) => string, run: (t: T) => Promise<string>) {
    setError(null); setNotice(null); setBusy(true);
    const out: string[] = [];
    for (const item of items) {
      try { out.push(`${label(item)}: ${await run(item)}`); } catch (e) { out.push(`${label(item)}: FAILED - ${errorMessage(e)}`); }
    }
    setResults(out);
    try { if (shown) fillIfShown(await api.projectBlueprints.get(shown)); } catch (e) { setError(errorMessage(e)); }
    setBusy(false);
  }

  const checkProblems = data?.projectCheck.filter((p) => p.missingNames.length > 0 || p.notCovered.length > 0) ?? [];
  // with nothing wrong anywhere every project is listed; otherwise only the ones to look at, unless asked for all
  const checkRows = (checkProblems.length === 0 || showAllChecks ? data?.projectCheck ?? [] : checkProblems).slice(0, CHECK_ROW_LIMIT);
  const drafts = data?.serverNames.filter((n) => n.draft) ?? [];
  const pendings = data?.serverNames.filter((n) => n.pending) ?? [];
  const deployables = data?.serverNames.filter((n) => n.deployable && n.hosts.some((h) => h.enabled)) ?? [];

  // Servers whose firewall a deployment of the approved version would change, and that no open deployment covers yet.
  const NEEDS = ['new', 'newer_version', 'outdated'];
  const behind = (data?.serverNames ?? []).flatMap((n) => n.hosts.filter((h) => NEEDS.includes(h.rollout)).map((h) => ({ ...h, serverName: n.name, policySetName: n.policySet?.name ?? '' })));
  const behindToDeploy = behind.filter((h) => !h.openDeployment);
  const waitingTag = (data?.serverNames ?? []).flatMap((n) => n.hosts.filter((h) => h.rollout === 'not_tagged'));
  const compileErrors = (data?.serverNames ?? []).flatMap((n) => n.hosts.filter((h) => h.rollout === 'error'));
  // One deployment per policy set; new servers go into their own, because they need a deployment approval
  // (they joined after the policy was approved) and must not hold back the others.
  const upToDateJobs = (data?.serverNames ?? []).flatMap((n) => {
    if (!n.deployable) return [];
    const todo = n.hosts.filter((h) => NEEDS.includes(h.rollout) && !h.openDeployment);
    const fresh = todo.filter((h) => h.rollout === 'new');
    const rest = todo.filter((h) => h.rollout !== 'new');
    return [
      ...(rest.length ? [{ n, hosts: rest, label: `${n.name} (update)` }] : []),
      ...(fresh.length ? [{ n, hosts: fresh, label: `${n.name} (new servers)` }] : [])
    ];
  });

  function bringUpToDate() {
    if (!data || upToDateJobs.length === 0) return;
    const lines = upToDateJobs.map((j) => `${j.n.policySet?.name} v${j.n.deployable!.number}: ${shortList(j.hosts.map((h) => h.hostname))}`);
    if (!confirm(`Deploy to ${behindToDeploy.length} server${behindToDeploy.length === 1 ? '' : 's'} now?\n\n${lines.join('\n')}\n\nEach deployment starts at once and changes the firewall of these servers. A deployment that needs approval (new servers, or a high-risk policy) is only created and waits under Approvals.`)) return;
    forEachPolicy(upToDateJobs, (j) => j.label, async (j) => {
      const count = `${j.hosts.length} server${j.hosts.length === 1 ? '' : 's'}`;
      const r = await api.createDeployment({ policyVersionId: j.n.deployable!.id, mode: 'FULL', targetQuery: { hosts: j.hosts.map((h) => h.id), tags: [], vlans: [] } });
      if (r.deployment?.requires_approval) return `deployment created for ${count}; it needs approval before it can start (Approvals)`;
      try {
        await api.startDeployment(r.deployment.id);
        return `deployment started for ${count} with v${j.n.deployable!.number}`;
      } catch (e) {
        return `deployment created for ${count} but NOT started: ${errorMessage(e)} Start it under Deployments.`;
      }
    });
  }

  async function saveAutoUpdate(enabled: boolean) {
    if (!shown || !data) return;
    const maxHosts = Math.round(Number(autoMax));
    if (!Number.isFinite(maxHosts) || maxHosts < 1 || maxHosts > 500) { setError('The limit must be a number from 1 to 500.'); return; }
    if (enabled && !data.blueprint.autoUpdate.enabled && !confirm(
      `Turn on automatic updates for "${data.blueprint.name}"?\n\n` +
      `From now on Segmentra changes firewalls by itself when a server joins or leaves a project of this project template: it deploys the already approved policies again so the address lists are right.\n\n` +
      `It never deploys new rules, never skips an approval, and does nothing when more than ${maxHosts} servers would change in one run. The deployments are created in your name.`)) return;
    setError(null); setBusy(true);
    try { fillIfShown(await api.projectBlueprints.setAutoUpdate(shown, { enabled, maxHosts })); } catch (e) { setError(errorMessage(e)); }
    setBusy(false);
  }

  async function runAutoNow() {
    if (!shown) return;
    setError(null); setBusy(true);
    try { fillIfShown((await api.projectBlueprints.runAutoUpdate(shown)).overview); } catch (e) { setError(errorMessage(e)); }
    setBusy(false);
  }

  async function recheck() {
    setError(null); setBusy(true);
    try {
      await api.recheckOutdatedPolicies();
      if (shown) fillIfShown(await api.projectBlueprints.get(shown));
    } catch (e) { setError(errorMessage(e)); }
    setBusy(false);
  }

  async function remove() {
    if (!shown || !data) return;
    if (!confirm(`Delete the project template "${data.blueprint.name}"?\n\nOnly the list is deleted. The policy sets it generated, their tags and auto-tagging rules stay, and nothing changes on any firewall.`)) return;
    try {
      const seq = openSeq.current;
      await api.projectBlueprints.remove(shown);
      if (seq !== openSeq.current) { await loadList(); return; }
      openId.current = null;
      setSelectedId(null); setData(null); setNotice('Project template deleted. Its policy sets were kept.');
      setSearchParams({}, { replace: true });
      await loadList();
    } catch (e) { setError(errorMessage(e)); }
  }

  const endpoint = (l: Line, side: 'from' | 'to') => {
    const type = side === 'from' ? l.fromType : l.toType;
    const value = side === 'from' ? l.fromValue : l.toValue;
    const set = (patch: { type?: 'NAME' | 'CIDR'; value?: string }) =>
      setLine(l.key, side === 'from'
        ? { ...(patch.type ? { fromType: patch.type, fromValue: '' } : {}), ...(patch.value !== undefined ? { fromValue: patch.value } : {}) }
        : { ...(patch.type ? { toType: patch.type, toValue: '' } : {}), ...(patch.value !== undefined ? { toValue: patch.value } : {}) });
    return (
      <div style={{ display: 'flex', gap: 4 }}>
        <select value={type} disabled={!canEdit} onChange={(e) => set({ type: e.target.value as 'NAME' | 'CIDR' })} style={{ width: 175, flex: 'none' }} aria-label={`${side} type`}>
          <option value="NAME">Server (by name)</option>
          <option value="CIDR">Outside address</option>
        </select>
        <input
          type="text" value={value} disabled={!canEdit} list={type === 'NAME' ? 'blueprint-server-names' : undefined}
          placeholder={type === 'NAME' ? 'e.g. worker-1 or worker-*' : 'e.g. 10.50.0.10 or 10.50.0.0/24'}
          onChange={(e) => set({ value: e.target.value })} aria-label={`${side} value`} style={{ flex: 1, minWidth: 0 }}
        />
      </div>
    );
  };

  const versionText = (n: BlueprintOverview['serverNames'][number]) => {
    if (!n.policySet) return <span style={{ color: '#a33' }}>not generated yet</span>;
    const parts: string[] = [];
    if (n.deployable) parts.push(`v${n.deployable.number} approved`);
    if (n.pending) parts.push(`v${n.pending.number} waiting for approval`);
    if (n.draft) parts.push(`v${n.draft.number} draft`);
    return parts.length ? parts.join(', ') : `v${n.latest?.number} ${String(n.latest?.status ?? '').toLowerCase()}`;
  };

  return (
    <div className="page">
      <div className="page-header">
        <h2>Project Templates</h2>
      </div>
      <div style={{ marginBottom: 16 }}>
        <p style={{ fontSize: '14px', marginTop: 0 }}>
          <strong>Why:</strong> many projects have the same servers with the same names (worker-1, pgsql01, ...). Instead of writing
          the firewall rules again for every project, you write them <strong>once</strong>, by server name, and use them for every project you tick.
        </p>
        <p style={{ fontSize: '14px' }}>
          <strong>The rule that always holds:</strong> servers talk only <strong>inside their own project</strong>. With the line
          "worker-1 to pgsql01", the pgsql01 of project A accepts the worker-1 of project A, and refuses the worker-1 of project B.
        </p>
        <FlowSteps steps={HOW_IT_WORKS} label="How a project template works" />
        <p style={{ fontSize: '13px', color: '#78644e', marginBottom: 0 }}>
          A server is recognised by its name: the hostname up to the first dot (worker-1.customer.country.project1 is "worker-1").
          Servers without a project are not covered. Nothing changes on a firewall until step 5.
        </p>
        <p style={{ fontSize: '13px', color: '#78644e', margin: '6px 0 0' }}>
          <strong>Project template or rule set template?</strong> A project template builds whole policies for the servers of a project from their hostnames.
          A <Link to="/policy-templates">rule set template</Link> is only a ready-made list of rules that you copy into a policy you write yourself.
        </p>
        <p style={{ fontSize: '13px', color: '#78644e', margin: '6px 0 0' }}>
          <strong>Extra rules for some servers?</strong> Rules that depend on a tag, a VLAN or a list of servers (monitoring, backup) do not go here.
          Create an <Link to="/policies">add-on policy</Link> for them: its rules are added on top of the policies this project template generates.
        </p>
      </div>
      {error && <div className="error-banner" style={{ marginBottom: 12 }}>{error}</div>}
      {notice && <div style={{ background: '#eef5ea', padding: '8px 12px', borderRadius: 6, marginBottom: 12 }}>{notice}</div>}

      <div style={{ display: 'grid', gridTemplateColumns: '280px 1fr', gap: 16, alignItems: 'start' }}>
        <div className="card">
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 8 }}>
            <h3 style={{ margin: 0 }}>Project templates</h3>
            {canEdit && <button className="btn-primary" onClick={startNew}>+ New</button>}
          </div>
          {list.length === 0 && <p style={{ color: '#78644e', fontSize: '13px' }}>No project templates yet.</p>}
          {list.length > 0 && <p style={{ color: '#97846c', fontSize: '12px', margin: '0 0 8px' }}>Click a project template to open it.</p>}
          {list.map((b) => (
            <div key={b.id} onClick={() => openFromList(b.id)} role="button" tabIndex={0} onKeyDown={(e) => { if (e.key === 'Enter') openFromList(b.id); }}
              style={{ padding: '8px 10px', borderRadius: 6, cursor: 'pointer', marginBottom: 4, background: selectedId === b.id ? '#f0e8d6' : 'transparent', border: '1px solid #e6dcc8' }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                <div style={{ flex: 1, minWidth: 0 }}>
                  <strong>{b.name}</strong>
                  <div style={{ fontSize: '12px', color: '#78644e' }}>
                    {b.lineCount} line{b.lineCount === 1 ? '' : 's'}, {b.allProjects ? 'all projects' : `${b.projectCount} project${b.projectCount === 1 ? '' : 's'}`}
                    {b.policySetCount ? `, ${b.policySetCount} policy sets` : ', not generated'}{b.baseName ? `, builds on ${b.baseName}` : ''}
                  </div>
                </div>
                <span aria-hidden="true" title="Open this project template" style={{ color: '#8b6914', fontSize: '20px', lineHeight: 1, fontWeight: selectedId === b.id ? 700 : 400 }}>›</span>
              </div>
            </div>
          ))}
        </div>

        {!creating && !data && <div className="card" style={{ color: '#78644e' }}>Choose a project template on the left{canEdit ? ', or create one with "+ New"' : ''}.</div>}

        {(creating || data) && (
          <div>
            <datalist id="blueprint-server-names">{knownNames.map((n) => <option key={n} value={n} />)}</datalist>

            <div className="card" style={{ marginBottom: 16 }}>
              <div style={{ display: 'grid', gridTemplateColumns: '300px 1fr 300px', gap: 12 }}>
                <div className="form-group"><label>Name</label><input type="text" value={name} disabled={!canEdit} onChange={(e) => setName(e.target.value)} maxLength={100} placeholder="e.g. Standard project" /></div>
                <div className="form-group"><label>Description (optional)</label><input type="text" value={description} disabled={!canEdit} onChange={(e) => setDescription(e.target.value)} maxLength={1000} /></div>
                <div className="form-group">
                  <label title="A policy set with the rules every server gets (for example monitoring and backup). Each generated policy builds on it.">Baseline policy (optional)</label>
                  <select value={baseId} disabled={!canEdit} onChange={(e) => setBaseId(e.target.value)} aria-label="Baseline policy">
                    <option value="">None</option>
                    {baseCandidates.map((b) => <option key={b.id} value={b.id}>{b.name}</option>)}
                  </select>
                </div>
              </div>
              {baseId && (
                <p style={{ fontSize: '12px', color: '#78644e', margin: '6px 0 0' }}>
                  Every server gets the baseline's rules first, then the rules of this list, in one deployment. Changing the baseline means the policies must be approved again.
                </p>
              )}
              {data?.blueprint.base && !data.blueprint.base.hasApprovedVersion && (
                <p style={{ fontSize: '13px', color: '#a33', margin: '6px 0 0' }}>
                  The baseline "{data.blueprint.base.name}" has no approved version yet. Deployments cannot be created until it has one.
                </p>
              )}
            </div>

            <div className="card" style={{ marginBottom: 16 }}>
              <h3 style={{ marginTop: 0 }}>1. Who may talk to whom</h3>
              <p style={{ fontSize: '13px', color: '#78644e', marginTop: 0 }}>
                One line per allowed communication. Everything inbound that is not listed is blocked on the servers named here;
                Segmentra's own management SSH always stays open. A name ending in * means any ending
                (worker-* covers worker-1, worker-2, ...). Use "Outside address" for something fixed outside the projects, such as a monitoring server.
              </p>
              <table style={{ width: '100%' }}>
                <thead>
                  <tr>
                    <th style={{ textAlign: 'left', width: 28 }}>#</th>
                    <th style={{ textAlign: 'left' }}>From</th>
                    <th style={{ textAlign: 'left' }}>To</th>
                    <th style={{ textAlign: 'left', width: 90 }}>Protocol</th>
                    <th style={{ textAlign: 'left', width: 130 }}>Ports</th>
                    <th style={{ textAlign: 'left', width: 200 }}>Comment</th>
                    <th style={{ width: 36 }}></th>
                  </tr>
                </thead>
                <tbody>
                  {lines.map((l, i) => (
                    <tr key={l.key}>
                      <td>{i + 1}</td>
                      <td>{endpoint(l, 'from')}</td>
                      <td>{endpoint(l, 'to')}</td>
                      <td>
                        <select value={l.protocol} disabled={!canEdit} onChange={(e) => setLine(l.key, { protocol: e.target.value as Line['protocol'], ...(e.target.value === 'icmp' || e.target.value === 'any' ? { ports: '' } : {}) })} aria-label="protocol">
                          <option value="tcp">TCP</option><option value="udp">UDP</option><option value="icmp">ICMP</option><option value="any">Any</option>
                        </select>
                      </td>
                      <td><input type="text" value={l.ports ?? ''} disabled={!canEdit || l.protocol === 'icmp' || l.protocol === 'any'} placeholder={l.protocol === 'icmp' || l.protocol === 'any' ? '-' : '5432 or 80,443'} onChange={(e) => setLine(l.key, { ports: e.target.value })} aria-label="ports" /></td>
                      <td><input type="text" value={l.comment ?? ''} disabled={!canEdit} maxLength={200} onChange={(e) => setLine(l.key, { comment: e.target.value })} aria-label="comment" /></td>
                      <td>{canEdit && <button className="btn-secondary" title="Remove this line" onClick={() => setLines((prev) => (prev.length > 1 ? prev.filter((x) => x.key !== l.key) : [emptyLine()]))}>x</button>}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
              {canEdit && <button className="btn-secondary" style={{ marginTop: 8 }} onClick={() => setLines((prev) => [...prev, emptyLine()])}>+ Add line</button>}
            </div>

            <FlowArrow />
            <div className="card" style={{ marginBottom: 16 }}>
              <h3 style={{ marginTop: 0 }}>2. Which projects</h3>
              <label style={{ display: 'flex', gap: 6, alignItems: 'center' }}>
                <input type="radio" checked={allProjects} disabled={!canEdit} onChange={() => setAllProjects(true)} style={{ width: 'auto' }} />
                All projects, including ones added later
              </label>
              <label style={{ display: 'flex', gap: 6, alignItems: 'center', marginTop: 4 }}>
                <input type="radio" checked={!allProjects} disabled={!canEdit} onChange={() => setAllProjects(false)} style={{ width: 'auto' }} />
                Only the projects ticked below
              </label>
              {!allProjects && (() => {
                const all = [...new Set([...availableProjects.map((g) => g.name), ...projects])].sort();
                const q = projectSearch.trim().toLowerCase();
                const matching = q ? all.filter((g) => g.includes(q)) : all;
                const shown = matching.slice(0, PROJECT_LIST_LIMIT);
                const hostCounts = new Map(availableProjects.map((x) => [x.name, x.hostCount]));
                const setMany = (names: string[], on: boolean) => setProjects((prev) => { const next = new Set(prev); for (const n of names) { if (on) next.add(n); else next.delete(n); } return next; });
                return (
                  <div style={{ marginTop: 8 }}>
                    {availableProjects.length === 0 && <span style={{ color: '#a33', fontSize: '13px' }}>No host has a project yet (Inventory - Projects).</span>}
                    {all.length > 8 && (
                      <div style={{ display: 'flex', gap: 8, alignItems: 'center', marginBottom: 8, flexWrap: 'wrap' }}>
                        <input type="text" value={projectSearch} onChange={(e) => setProjectSearch(e.target.value)} placeholder="Search projects" style={{ width: 260 }} aria-label="Search projects" />
                        {canEdit && <button className="btn-secondary" onClick={() => setMany(matching, true)}>Tick {q ? `the ${matching.length} found` : 'all'}</button>}
                        {canEdit && <button className="btn-secondary" onClick={() => setMany(matching, false)}>Untick {q ? `the ${matching.length} found` : 'all'}</button>}
                        <span style={{ fontSize: '13px', color: '#78644e' }}>{projects.size} of {all.length} ticked</span>
                      </div>
                    )}
                    <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fill, minmax(300px, 1fr))', gap: 4, maxHeight: 260, overflowY: 'auto' }}>
                      {shown.map((g) => {
                        const count = hostCounts.get(g);
                        return (
                          <label key={g} style={{ display: 'flex', gap: 6, alignItems: 'center', fontSize: '13px' }}>
                            <input type="checkbox" checked={projects.has(g)} disabled={!canEdit} style={{ width: 'auto' }}
                              onChange={(e) => setMany([g], e.target.checked)} />
                            {g} <span style={{ color: count !== undefined ? '#78644e' : '#a33' }}>({count !== undefined ? `${count} host${count === 1 ? '' : 's'}` : 'no hosts now'})</span>
                          </label>
                        );
                      })}
                    </div>
                    {matching.length > shown.length && <p style={{ fontSize: '12px', color: '#78644e' }}>Showing the first {shown.length} of {matching.length}. Search to narrow the list.</p>}
                  </div>
                );
              })()}
              <p style={{ fontSize: '12px', color: '#78644e', marginBottom: 0 }}>
                The projects decide which servers "Create deployments" targets. The rules themselves are the same for every project.
              </p>
            </div>

            {canEdit && (
              <div style={{ display: 'flex', gap: 8, alignItems: 'center', marginBottom: 16, flexWrap: 'wrap' }}>
                <button className="btn-primary" disabled={busy || !dirty} onClick={save}>{creating ? 'Create project template' : 'Save changes'}</button>
                {!creating && dirty && <span style={{ color: '#a33', fontSize: '13px' }}>Unsaved changes</span>}
                <span style={{ fontSize: '12.5px', color: '#78644e' }}>
                  Saves everything above: the name, description and baseline, the list (1) and the projects (2). Saving changes no policy and no firewall; that starts with "Generate policies" in step 3.
                </span>
                {!creating && <button className="btn-secondary" style={{ marginLeft: 'auto' }} disabled={busy} onClick={remove}>Delete project template</button>}
              </div>
            )}

            {data && !creating && (
              <>
                <FlowArrow />
                <div className="card" style={{ marginBottom: 16 }}>
                  <h3 style={{ marginTop: 0 }}>3. Policies</h3>
                  <p style={{ fontSize: '13px', color: '#78644e', marginTop: 0 }}>
                    One policy set per server name, generated from the list. They are ordinary policy sets: a version must be approved before it can be deployed, and nothing reaches a firewall until someone starts a deployment.
                    {data.blueprint.generatedAt ? ` Last generated ${new Date(data.blueprint.generatedAt).toLocaleString()}.` : ''}
                  </p>
                  {!data.blueprint.generatedCurrent && data.lines.length > 0 && (
                    <div style={{ background: '#fbf1dc', padding: '8px 12px', borderRadius: 6, marginBottom: 8, fontSize: '13px' }}>
                      {data.blueprint.generatedAt ? 'The list or the baseline was changed after the policies were generated.' : 'The policies have not been generated yet.'} Click "Generate policies".
                    </div>
                  )}
                  <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', marginBottom: 10 }}>
                    {canEdit && <button className="btn-primary" disabled={busy || dirty || data.lines.length === 0} title={dirty ? 'Save the changes first' : ''} onClick={generate}>Generate policies</button>}
                    {canEdit && (
                      <button className="btn-secondary" disabled={busy || dirty || drafts.length === 0}
                        onClick={() => forEachPolicy(drafts, (n) => n.name, async (n) => {
                          await api.submitApproval(n.draft!.id, `Project template "${data.blueprint.name}"`, { allowEmpty: n.draft!.rules === 0 });
                          return `v${n.draft!.number} submitted for approval`;
                        })}>
                        Submit drafts for approval ({drafts.length})
                      </button>
                    )}
                    {canApprove && (
                      <button className="btn-secondary" disabled={busy || pendings.length === 0}
                        title="Approves each waiting version through the normal approval; a version you created or edited yourself is refused as usual"
                        onClick={() => {
                          if (!confirm(`Approve ${pendings.length} waiting version${pendings.length === 1 ? '' : 's'}?\n\n${pendings.map((n) => `${n.policySet?.name} v${n.pending!.number} (${n.pending!.rules} rules)`).join('\n')}\n\nReview the rules first (open each policy set). A version you created or edited yourself is refused as usual.`)) return;
                          forEachPolicy(pendings, (n) => n.name, async (n) => { await api.approve(n.pending!.id, n.pending!.submittedAt); return `v${n.pending!.number} approved`; });
                        }}>
                        Approve waiting versions ({pendings.length})
                      </button>
                    )}
                    {canEdit && (
                      <button className="btn-secondary" disabled={busy || dirty || deployables.length === 0}
                        onClick={() => {
                          const total = deployables.reduce((n, d) => n + d.hosts.filter((h) => h.enabled).length, 0);
                          if (!confirm(`Create ${deployables.length} deployment${deployables.length === 1 ? '' : 's'} for ${total} server${total === 1 ? '' : 's'} in the selected projects?\n\nThey are only created. Each one is started (and, where needed, approved) on the Deployments page.`)) return;
                          forEachPolicy(deployables, (n) => n.name, async (n) => {
                            const hosts = n.hosts.filter((h) => h.enabled).map((h) => h.id);
                            const r = await api.createDeployment({ policyVersionId: n.deployable!.id, mode: 'FULL', targetQuery: { hosts, tags: [], vlans: [] } });
                            return `deployment created for ${hosts.length} server${hosts.length === 1 ? '' : 's'} with v${n.deployable!.number}${r.deployment?.requires_approval ? ' (needs approval before it can start)' : ''}`;
                          });
                        }}>
                        Create deployments ({deployables.length})
                      </button>
                    )}
                    <Link to="/deployments" style={{ alignSelf: 'center', fontSize: '13px' }}>Open Deployments</Link>
                  </div>
                  {results.length > 0 && (
                    <ul style={{ fontSize: '13px', background: '#f7f3ea', padding: '8px 12px 8px 28px', borderRadius: 6 }}>
                      {results.map((r, i) => <li key={i} style={{ color: /FAILED/.test(r) ? '#a33' : undefined }}>{r}</li>)}
                    </ul>
                  )}
                  <table style={{ width: '100%' }}>
                    <thead>
                      <tr>
                        <th style={{ textAlign: 'left' }}>Server name</th>
                        <th style={{ textAlign: 'left' }}>Policy set</th>
                        <th style={{ textAlign: 'left' }}>Versions</th>
                        <th style={{ textAlign: 'left' }}>Allowed in</th>
                        <th style={{ textAlign: 'left' }}>Servers in the selected projects</th>
                      </tr>
                    </thead>
                    <tbody>
                      {data.serverNames.map((n) => (
                        <tr key={n.name}>
                          <td><strong>{n.name}</strong></td>
                          <td>{n.policySet ? <Link to={`/policy-set/${n.policySet.id}`}>{n.policySet.name}</Link> : '-'}</td>
                          <td>{versionText(n)}</td>
                          <td>{n.inbound > 0 ? `${n.inbound} line${n.inbound === 1 ? '' : 's'}` : <span style={{ color: '#a33' }} title="No line has this server as destination">nothing (only management SSH)</span>}</td>
                          <td style={{ fontSize: '13px' }}>
                            {n.hosts.length === 0 ? <span style={{ color: '#a33' }}>none</span> : (() => {
                              const enabled = n.hosts.filter((h) => h.enabled).length;
                              const untagged = n.hosts.filter((h) => h.enabled && !h.tagged).length;
                              const folded = n.hosts.length > HOST_LIST_INLINE && !openHosts.has(n.name);
                              const list = openHosts.has(n.name) ? n.hosts.slice(0, HOST_LIST_LIMIT) : n.hosts.slice(0, HOST_LIST_INLINE);
                              return (
                                <>
                                  {n.hosts.length > HOST_LIST_INLINE && (
                                    <div>
                                      <strong>{n.hosts.length}</strong> servers in {new Set(n.hosts.map((h) => h.project)).size} projects
                                      {enabled < n.hosts.length && <span style={{ color: '#a33' }}>, {n.hosts.length - enabled} disabled</span>}
                                      {untagged > 0 && <span style={{ color: '#a33' }} title="The auto-tagging rule has not run for these servers yet; it runs every 5 minutes">, {untagged} tag pending</span>}
                                      {' '}<button className="btn-secondary" style={{ padding: '1px 8px', fontSize: '12px' }} onClick={() => setOpenHosts((prev) => { const next = new Set(prev); if (next.has(n.name)) next.delete(n.name); else next.add(n.name); return next; })}>{folded ? 'Show' : 'Hide'}</button>
                                    </div>
                                  )}
                                  {(!folded || n.hosts.length <= HOST_LIST_INLINE) && (
                                    <div style={{ maxHeight: 220, overflowY: 'auto' }}>
                                      {list.map((h) => (
                                        <div key={h.id}>
                                          {h.hostname} <span style={{ color: '#78644e' }}>({h.mgmtIp})</span>
                                          {!h.enabled && <span style={{ color: '#a33' }}> disabled</span>}
                                          {h.enabled && !h.tagged && <span style={{ color: '#a33' }} title="The auto-tagging rule has not run for this server yet; it runs every 5 minutes"> tag pending</span>}
                                        </div>
                                      ))}
                                      {n.hosts.length > list.length && <div style={{ color: '#78644e' }}>... and {n.hosts.length - list.length} more (Inventory - Hosts, filter by tag {n.tag})</div>}
                                    </div>
                                  )}
                                </>
                              );
                            })()}
                          </td>
                        </tr>
                      ))}
                      {data.serverNames.length === 0 && <tr><td colSpan={5} style={{ color: '#78644e' }}>Add lines and save.</td></tr>}
                    </tbody>
                  </table>
                  {data.noLongerInList.length > 0 && (
                    <p style={{ fontSize: '13px', color: '#a33' }}>
                      No longer in the list, policy sets left as they are: {data.noLongerInList.map((x) => x.policySetName).join(', ')}. Their servers keep the rules they have until you deploy something else or archive these.
                    </p>
                  )}
                </div>

                <FlowArrow />
                <div className="card" id="up-to-date-card" style={{ marginBottom: 16 }}>
                  <h3 style={{ marginTop: 0 }}>4. Keep the servers up to date</h3>
                  <p style={{ fontSize: '13px', color: '#78644e', marginTop: 0 }}>
                    When a server joins or leaves a project, the policies stay the same but firewalls must be written again: the new server needs its rules,
                    and the servers it talks to need its address in their lists. Segmentra finds these servers; nothing is deployed until you click the button.
                  </p>
                  {behind.length === 0 && waitingTag.length === 0 && compileErrors.length === 0 && (
                    <p style={{ fontSize: '13px', color: '#3a6b2a' }}>
                      {data.serverNames.some((n) => n.deployable) ? 'Every server in the selected projects runs the approved version with current address lists.' : 'Nothing to compare yet: no policy of this project template is approved.'}
                    </p>
                  )}
                  {behind.length > 0 && (
                    <div style={{ maxHeight: 300, overflowY: 'auto', marginBottom: 10 }}>
                      <table style={{ width: '100%' }}>
                        <thead><tr><th>Server</th><th>Project</th><th>Policy</th><th>Why it needs a deployment</th><th>Deployment</th></tr></thead>
                        <tbody>
                          {behind.slice(0, CHECK_ROW_LIMIT).map((h) => (
                            <tr key={`${h.serverName}-${h.id}`}>
                              <td><strong>{h.hostname}</strong></td>
                              <td>{h.project}</td>
                              <td>{h.policySetName}</td>
                              <td>{h.rolloutReason}</td>
                              <td>{h.openDeployment
                                ? <Link to="/deployments">{h.openDeployment.awaitsApproval ? 'created, waits for approval' : `created (${h.openDeployment.status.toLowerCase()})`}</Link>
                                : <span style={{ color: '#a33' }}>none yet</span>}</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                      {behind.length > CHECK_ROW_LIMIT && <p style={{ fontSize: '12px', color: '#78644e' }}>Showing {CHECK_ROW_LIMIT} of {behind.length} servers. The button covers all of them.</p>}
                    </div>
                  )}
                  {waitingTag.length > 0 && (
                    <p style={{ fontSize: '13px', color: '#78644e' }}>
                      Waiting for auto-tagging ({waitingTag.length}): {shortList(waitingTag.map((h) => h.hostname))}. New servers get their tag within a few minutes; then they appear above.
                    </p>
                  )}
                  {compileErrors.length > 0 && (
                    <p style={{ fontSize: '13px', color: '#a33' }}>
                      Cannot be deployed ({compileErrors.length}): {compileErrors.slice(0, 5).map((h) => `${h.hostname}: ${h.rolloutReason}`).join('; ')}
                    </p>
                  )}
                  <div style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap' }}>
                    {canEdit && (
                      <button className="btn-primary" disabled={busy || dirty || behindToDeploy.length === 0} onClick={bringUpToDate}
                        title="Creates one deployment per policy for exactly these servers and starts it. New servers get their own deployment, which needs approval first, as does a high-risk policy.">
                        Deploy to {behindToDeploy.length === 1 ? 'this server' : `these ${behindToDeploy.length} servers`}
                      </button>
                    )}
                    {canEdit && <button className="btn-secondary" disabled={busy || dirty} onClick={recheck} title="Compares what every server runs with what its policy gives today. No server is contacted.">Check again now</button>}
                    <span style={{ fontSize: '12px', color: '#78644e' }}>
                      Address lists last checked: {data.stalenessCheckedAt ? new Date(data.stalenessCheckedAt).toLocaleString() : 'never'}.
                    </span>
                  </div>

                  <div id="auto-update-box" style={{ marginTop: 14, padding: '10px 12px', border: '1px solid #e6dcc8', borderRadius: 8, background: data.blueprint.autoUpdate.enabled ? '#eef5ea' : '#fdfbf6' }}>
                    <div style={{ display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
                      <strong>Automatic updates: {data.blueprint.autoUpdate.enabled ? 'ON' : 'off'}</strong>
                      {isAdmin && (
                        <>
                          <label style={{ fontSize: '13px', display: 'flex', alignItems: 'center', gap: 6 }}>
                            At most
                            <input type="number" min={1} max={500} value={autoMax} onChange={(e) => setAutoMax(e.target.value)} style={{ width: 70 }} aria-label="Most servers one automatic run may change" />
                            servers per run
                          </label>
                          {data.blueprint.autoUpdate.enabled
                            ? <>
                                <button className="btn-secondary" disabled={busy || dirty || Number(autoMax) === data.blueprint.autoUpdate.maxHosts} onClick={() => saveAutoUpdate(true)}>Save limit</button>
                                <button className="btn-secondary" disabled={busy || dirty} onClick={runAutoNow} title="Does now what the automatic run does every few minutes">Run now</button>
                                <button className="btn-secondary" disabled={busy || dirty} onClick={() => saveAutoUpdate(false)}>Turn off</button>
                              </>
                            : <button className="btn-secondary" disabled={busy || dirty} onClick={() => saveAutoUpdate(true)}>Turn on</button>}
                        </>
                      )}
                    </div>
                    <p style={{ fontSize: '12.5px', color: '#78644e', margin: '6px 0 0' }}>
                      When on, Segmentra does the click above by itself every few minutes, but only for <strong>new servers</strong> and <strong>servers that are out of date</strong>: a server joined, left or changed address, or a setting the rules depend on changed (management VLAN, a server's own settings, a Segmentra upgrade).
                      Rule changes are never deployed automatically: a newer policy version, a new baseline version and a new add-on version are left to you, and so is a server that runs a policy from outside this project template. Time-limited policies, removals on expiry and changes to add-on membership also require manual deployment. A deployment that needs one (new servers, high-risk policies) is created and waits.
                      Nothing is deployed when more servers than the limit would change in one run, and a server whose last deployment failed or was cancelled is left to you.
                      {!isAdmin && ' Only an admin can turn this on or off.'}
                    </p>
                    {data.blueprint.autoUpdate.enabled && (
                      <p style={{ fontSize: '12.5px', margin: '6px 0 0' }}>
                        Turned on by {data.blueprint.autoUpdate.by ?? 'a user that no longer exists'}{data.blueprint.autoUpdate.at ? ` on ${new Date(data.blueprint.autoUpdate.at).toLocaleString()}` : ''}.{' '}
                        {data.blueprint.autoUpdate.lastRunAt
                          ? <>Last run {new Date(data.blueprint.autoUpdate.lastRunAt).toLocaleString()}: <span style={{ color: /^Not run|^Nothing deployed|not created/.test(data.blueprint.autoUpdate.lastResult ?? '') ? '#a33' : undefined }}>{data.blueprint.autoUpdate.lastResult}</span></>
                          : 'It has not run yet.'}
                      </p>
                    )}
                  </div>
                </div>

                <FlowArrow />
                <div className="card">
                  <h3 style={{ marginTop: 0 }}>5. Check the projects</h3>
                  {data.projectCheck.length === 0 && <p style={{ color: '#a33', fontSize: '13px' }}>No project is selected, so "Create deployments" has no servers to target.</p>}
                  {data.projectCheck.length > 0 && (
                    <p style={{ fontSize: '13px', marginTop: 0 }}>
                      {data.projectCheck.length} project{data.projectCheck.length === 1 ? '' : 's'} selected, {checkProblems.length === 0 ? 'all complete.' : <span style={{ color: '#a33' }}>{checkProblems.length} with something to look at.</span>}
                      {data.projectCheck.length > checkProblems.length && checkProblems.length > 0 && (
                        <> <button className="btn-secondary" style={{ padding: '1px 8px', fontSize: '12px' }} onClick={() => setShowAllChecks((v) => !v)}>{showAllChecks ? 'Show only those' : 'Show all projects'}</button></>
                      )}
                    </p>
                  )}
                  {checkRows.length > 0 && (
                    <table style={{ width: '100%' }}>
                      <thead>
                        <tr>
                          <th style={{ textAlign: 'left' }}>Project</th>
                          <th style={{ textAlign: 'left' }}>Servers</th>
                          <th style={{ textAlign: 'left' }}>Names in the list with no server here</th>
                          <th style={{ textAlign: 'left' }}>Servers here that the list does not name</th>
                        </tr>
                      </thead>
                      <tbody>
                        {checkRows.map((p) => (
                          <tr key={p.project}>
                            <td><strong>{p.project}</strong></td>
                            <td>{p.hostCount}</td>
                            <td style={{ fontSize: '13px' }}>{p.missingNames.length ? <span style={{ color: '#a33' }}>{p.missingNames.join(', ')}</span> : 'none'}</td>
                            <td style={{ fontSize: '13px' }}>{p.notCovered.length ? <span style={{ color: '#a33' }} title="These servers get no policy from this project template">{shortList(p.notCovered)}</span> : 'none'}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  )}
                  {data.hostsWithoutProject.length > 0 && (
                    <p style={{ fontSize: '13px', color: '#a33', marginBottom: 0 }}>
                      Servers with a name from the list but no project (not covered): {shortList(data.hostsWithoutProject)}.
                    </p>
                  )}
                </div>
              </>
            )}
          </div>
        )}
      </div>
    </div>
  );
}
