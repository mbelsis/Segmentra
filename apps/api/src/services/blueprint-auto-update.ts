/**
 * Project template auto-update (migration 068). A project template with `auto_update` on lets Segmentra create, by
 * itself, the deployments that only bring firewalls in line with today's inventory:
 *
 *   - `outdated` hosts: the version they run compiles differently today. Usually their address lists changed because
 *     a server joined, left or changed address. The out-of-date check cannot tell the cause, so this also covers a
 *     changed management VLAN, a changed setting of the host itself (SSH port, interfaces, Docker) and a Segmentra
 *     upgrade that changes compiler output. Those are redeployed too, bounded only by `auto_update_max_hosts`: after
 *     an upgrade that changes the output for more hosts than the limit, nothing is deployed and a person decides;
 *   - `new` hosts: a server joined a selected project and has no policy at all, or its current policy comes from
 *     another generated set of this same project template.
 *
 * It never rolls out rule changes. Left to a person's click, always:
 *   - a newer version of the generated policy set (`newer_version`);
 *   - a new baseline (base) version or a new add-on version: a host whose current deployment recorded another base
 *     version or other add-on versions than a deployment created today would use (`rulesChanged`);
 *   - a host whose current policy comes from a policy set outside this project template (`runsOtherPolicy`), for
 *     example a temporary incident policy or the set of another project template. That also keeps two templates that
 *     cover the same server from redeploying it in turns.
 *
 * It bypasses nothing: every deployment goes through `createDeploymentRecord`, the code behind POST /deployments. One
 * that needs no approval is handed to the scheduler, which starts it with its usual checks; one that needs an approval
 * (new servers joined after the policy was approved, high-risk policies) is only created and waits.
 *
 * Guards: off by default; only an admin turns it on and deployments are created on that admin's behalf (the run stops
 * when that user is no longer an active admin); more hosts than `auto_update_max_hosts` in one run means nothing is
 * deployed; a host whose last deployment of the version failed or was cancelled is left to a person.
 */
import { pool } from '../db/pool.js';
import { sameAppliedAddons } from './policy-addons.js';
import { blueprintOverview } from './project-blueprints.js';

export const AUTO_UPDATE_DEFAULT_MINUTES = 5;
export const AUTO_UPDATE_MAX_HOSTS_LIMIT = 500;

/** Minutes between runs (SEGMENTRA_TEMPLATE_AUTO_UPDATE_INTERVAL_MINUTES, default 5, 1-1440; 0 = never run). */
export function autoUpdateIntervalMinutes(raw = process.env.SEGMENTRA_TEMPLATE_AUTO_UPDATE_INTERVAL_MINUTES): number {
  if (raw === undefined || raw === null || String(raw).trim() === '') return AUTO_UPDATE_DEFAULT_MINUTES;
  const n = Number(raw);
  if (!Number.isFinite(n) || n < 0) return AUTO_UPDATE_DEFAULT_MINUTES;
  if (n === 0) return 0;
  return Math.min(1440, Math.max(1, Math.round(n)));
}

/**
 * Called under the executor's host lock. A queued job may have waited for approval
 * or another deployment. Never supersede a temporary policy or undo its removal.
 * Returns why this host must be left out, or null. The other hosts of the update go ahead.
 */
export async function automaticRefreshProblem(deploymentId: string, hostId: string, compiledAddons: string[]): Promise<string | null> {
  const { rows } = await pool.query(
    `SELECT d.expires_at, dh.expiry_status, dh.applied_addon_version_ids, d.addon_policy_version_ids,
            d.base_policy_version_id IS NOT DISTINCT FROM job.base_policy_version_id AS same_base,
            ps.blueprint_id = target.blueprint_id AS same_template,
            ps.id <> target.id OR d.policy_version_id = job.policy_version_id AS compatible_version
       FROM deployment_hosts dh
       JOIN deployments d ON d.id = dh.deployment_id
       JOIN policy_versions pv ON pv.id = d.policy_version_id
       JOIN policy_sets ps ON ps.id = pv.policy_set_id
       JOIN deployments job ON job.id = $1
       JOIN policy_versions wanted ON wanted.id = job.policy_version_id
       JOIN policy_sets target ON target.id = wanted.policy_set_id
      WHERE dh.host_id = $2 AND dh.status = 'SUCCEEDED'
      ORDER BY COALESCE(dh.applied_at, dh.finished_at, d.finished_at, d.created_at) DESC LIMIT 1`,
    [deploymentId, hostId]
  );
  const last = rows[0];
  if (last && (last.expires_at || last.expiry_status === 'REMOVED' || !last.same_template || !last.compatible_version
      || !last.same_base || !sameAppliedAddons(last.applied_addon_version_ids, last.addon_policy_version_ids, compiledAddons))) {
    return 'Automatic update stopped because the last policy is temporary, removed or has different layers. Review the host and deploy manually.';
  }
  return null;
}

export interface AutoUpdateJob {
  serverName: string;
  policySetName: string;
  policyVersionId: string;
  versionNumber: number;
  kind: 'update' | 'new';
  hostIds: string[];
  hostnames: string[];
}

export interface AutoUpdatePlan {
  jobs: AutoUpdateJob[];
  /** hosts the plan would deploy to */
  total: number;
  overLimit: boolean;
  /** hosts left to a person: their last deployment of this version failed or was cancelled */
  notRetried: string[];
  /** hosts left to a person: redeploying them would roll out a new baseline or add-on version */
  rulesChanged: string[];
  /** hosts left to a person: their current policy comes from a policy set outside this project template */
  otherPolicy: string[];
  expiryProtected: string[];
}

/** What one run would deploy (pure, for tests). `serverNames` is the overview's list. */
export function planAutoUpdate(serverNames: any[], maxHosts: number): AutoUpdatePlan {
  const jobs: AutoUpdateJob[] = [];
  const notRetried: string[] = [];
  const rulesChanged: string[] = [];
  const otherPolicy: string[] = [];
  const expiryProtected: string[] = [];
  let total = 0;
  for (const n of serverNames) {
    if (!n.deployable || !n.policySet) continue;
    const byKind: Record<'update' | 'new', any[]> = { update: [], new: [] };
    for (const h of n.hosts ?? []) {
      const kind = h.rollout === 'outdated' ? 'update' : h.rollout === 'new' ? 'new' : null;
      if (!kind) continue;
      // Never a rule change, never over a policy from elsewhere: both stay a person's click (see the header).
      if (h.expiryProtected) { expiryProtected.push(h.hostname); continue; }
      if (h.rulesChanged) { rulesChanged.push(h.hostname); continue; }
      if (kind === 'new' && h.runsOtherPolicy) { otherPolicy.push(h.hostname); continue; }
      if (h.openDeployment) continue;
      if (h.lastAttemptFailed) { notRetried.push(h.hostname); continue; }
      byKind[kind].push(h);
    }
    for (const kind of ['update', 'new'] as const) {
      if (byKind[kind].length === 0) continue;
      total += byKind[kind].length;
      jobs.push({
        serverName: n.name, policySetName: n.policySet.name, policyVersionId: n.deployable.id, versionNumber: n.deployable.number, kind,
        hostIds: byKind[kind].map((h) => h.id), hostnames: byKind[kind].map((h) => h.hostname)
      });
    }
  }
  return { jobs, total, overLimit: total > maxHosts, notRetried, rulesChanged, otherPolicy, expiryProtected };
}

export interface AutoUpdateRunResult {
  blueprintId: string;
  name: string;
  result: string;
  deployments: Array<{ id: string; policySetName: string; kind: 'update' | 'new'; hosts: number; awaitsApproval: boolean }>;
}

const short = (names: string[], max = 8) => (names.length > max ? `${names.slice(0, max).join(', ')} and ${names.length - max} more` : names.join(', '));

/** One project template. Exported for the "run now" route; the job calls it for every template with the switch on. */
export async function runBlueprintAutoUpdate(blueprintId: string): Promise<AutoUpdateRunResult | null> {
  const row = (await pool.query(
    `SELECT b.id, b.name, b.auto_update, b.auto_update_max_hosts, b.auto_update_last_result,
            u.username, u.is_active,
            COALESCE((SELECT array_agg(r.name) FROM user_roles ur JOIN roles r ON r.id = ur.role_id WHERE ur.user_id = u.id), '{}') AS roles
       FROM project_blueprints b LEFT JOIN users u ON u.id = b.auto_update_by
      WHERE b.id::text = $1`, [blueprintId]
  )).rows[0];
  if (!row || row.auto_update !== true) return null;

  const deployments: AutoUpdateRunResult['deployments'] = [];
  let result: string;
  const roles: string[] = row.roles ?? [];
  if (!row.username || row.is_active !== true || !roles.includes('admin')) {
    result = `Not run: ${row.username ? `"${row.username}", who turned automatic updates on, is no longer an active admin` : 'the admin who turned automatic updates on no longer exists'}. An admin must turn them on again.`;
  } else {
    const overview = await blueprintOverview(pool, row.id);
    const plan = planAutoUpdate(overview?.serverNames ?? [], Number(row.auto_update_max_hosts));
    const left = [
      plan.expiryProtected.length ? ' Manual deployment required after a time-limited or removed policy on ' + short(plan.expiryProtected) + '.' : '',
      plan.notRetried.length ? ` Left to a person, because their last deployment failed or was cancelled: ${short(plan.notRetried)}.` : '',
      plan.rulesChanged.length ? ` Left to a person, because the baseline or add-ons changed or cannot be verified (rule changes are never deployed automatically): ${short(plan.rulesChanged)}.` : '',
      plan.otherPolicy.length ? ` Left to a person, because they run a policy that is not from this project template: ${short(plan.otherPolicy)}.` : ''
    ].join('');
    if (plan.total === 0) {
      result = `Nothing to deploy.${left}`;
    } else if (plan.overLimit) {
      result = `Nothing deployed: ${plan.total} servers need a deployment, more than the limit of ${row.auto_update_max_hosts} for one automatic run. Check why so many changed, then use the "Deploy to these ... servers" button of the project template.${left}`;
    } else {
      const { createDeploymentRecord } = await import('../routes/deployments.js');
      const parts: string[] = [];
      for (const job of plan.jobs) {
        const label = `${job.policySetName} v${job.versionNumber} (${job.kind === 'new' ? 'new servers' : 'out of date'}: ${short(job.hostnames)})`;
        try {
          const r = await createDeploymentRecord(
            { policyVersionId: job.policyVersionId, mode: 'FULL', targetQuery: { hosts: job.hostIds, tags: [], vlans: [] }, expiryAction: 'NOTIFY_ONLY' },
            { username: row.username, roles },
            { startWhenNoApproval: true, automatic: `project template "${row.name}"` }
          );
          if (r.status !== 201) {
            parts.push(`${label}: not created (${r.body?.message ?? r.body?.error ?? r.status})`);
            continue;
          }
          const awaitsApproval = r.body.deployment.requires_approval === true;
          deployments.push({ id: r.body.deployment.id, policySetName: job.policySetName, kind: job.kind, hosts: job.hostIds.length, awaitsApproval });
          parts.push(`${label}: ${awaitsApproval ? 'created, waits for approval' : 'created, starts within a minute'}`);
        } catch (e: any) {
          parts.push(`${label}: not created (${e?.message ?? e})`);
        }
      }
      result = `${parts.join('; ')}.${left}`;
    }
  }

  await pool.query(`UPDATE project_blueprints SET auto_update_last_run_at = now(), auto_update_last_result = $2 WHERE id = $1`, [row.id, result]);
  // The audit log records what was done, and a changed outcome (stopped, over the limit); not every quiet run.
  if (deployments.length > 0 || (result !== row.auto_update_last_result && !result.startsWith('Nothing to deploy.'))) {
    await pool.query(
      `INSERT INTO audit_events (actor_user_id, action, entity_type, entity_id, metadata) VALUES (NULL, 'PROJECT_BLUEPRINT_AUTO_UPDATE', 'project_blueprint', $1, $2)`,
      [row.id, JSON.stringify({ actor: 'system', name: row.name, onBehalfOf: row.username ?? null, result, deployments })]
    );
  }
  return { blueprintId: row.id, name: row.name, result, deployments };
}

let running = false;

/** Every project template with automatic updates on. Refreshes the out-of-date check first, so it acts on today's inventory. */
export async function runBlueprintAutoUpdates(): Promise<AutoUpdateRunResult[]> {
  if (running) return [];
  running = true;
  try {
    const { rows } = await pool.query(`SELECT id FROM project_blueprints WHERE auto_update = true ORDER BY name`);
    if (rows.length === 0) return [];
    const { runStalenessCheck } = await import('./policy-staleness.js');
    await runStalenessCheck();
    const out: AutoUpdateRunResult[] = [];
    for (const r of rows) {
      const one = await runBlueprintAutoUpdate(String(r.id));
      if (one) out.push(one);
    }
    return out;
  } finally {
    running = false;
  }
}
