/**
 * Project blueprints (services/project-blueprints.ts): one list of allowed communications between the servers of a
 * project, applied to the projects the user selects.
 *
 *   GET    /project-blueprints            list
 *   POST   /project-blueprints            create (operator, admin)
 *   GET    /project-blueprints/:id        the list, the selected projects, generated policies and coverage
 *   PUT    /project-blueprints/:id        change name, description, lines, projects (operator, admin)
 *   DELETE /project-blueprints/:id        delete the list; generated policy sets, tags and tag rules stay
 *   POST   /project-blueprints/:id/generate   create/update the tags, auto-tagging rules and DRAFT policy versions
 *   PUT    /project-blueprints/:id/auto-update       turn automatic updates on or off, set the limit (admin)
 *   POST   /project-blueprints/:id/auto-update/run   run the automatic update now (admin)
 *
 * Generating never approves or deploys. Submitting, approving and deploying go through the ordinary endpoints.
 */
import { Router } from 'express';
import { z } from 'zod';

import { pool } from '../db/pool.js';
import { rejectNulBodies } from '../lib/policy-editors.js';
import { updateSchema } from '../lib/zod-update.js';
import { requireAuth, requireRole } from '../middleware/auth.js';
import {
  BlueprintError, blueprintOverview, generateFromBlueprint, lineProblems, listBlueprints, loadBlueprint,
  MAX_BLUEPRINT_LINES, normalizeLines, replaceProjects, replaceLines, blueprintBaseProblem, linesHash
} from '../services/project-blueprints.js';
import { lockPolicyLayering } from '../services/policy-layers.js';
import { evaluateAllRules } from '../services/tag-rule-engine.js';

export const projectBlueprintsRouter = Router();
projectBlueprintsRouter.use(requireAuth);
// PostgreSQL text cannot hold NUL: answer 400 instead of a database error.
projectBlueprintsRouter.use(rejectNulBodies);

const READ = requireRole('viewer', 'operator', 'approver', 'admin');
const WRITE = requireRole('operator', 'admin');

const lineSchema = z.object({
  fromType: z.enum(['NAME', 'CIDR']),
  fromValue: z.string().trim().min(1).max(100),
  toType: z.enum(['NAME', 'CIDR']),
  toValue: z.string().trim().min(1).max(100),
  protocol: z.enum(['tcp', 'udp', 'icmp', 'any']),
  ports: z.string().max(200).nullable().optional(),
  comment: z.string().max(200).nullable().optional()
});

const blueprintSchema = z.object({
  name: z.string().trim().min(1, 'name must not be blank').max(100),
  description: z.string().max(1000).nullable().optional(),
  allProjects: z.boolean().optional(),
  projects: z.array(z.string().trim().min(1).max(253)).max(2000).optional(),
  lines: z.array(lineSchema).max(MAX_BLUEPRINT_LINES).optional(),
  // Baseline: the policy set every generated policy set builds on (null = none)
  basePolicySetId: z.string().guid().nullable().optional()
});

function sendError(res: any, e: unknown): boolean {
  if (e instanceof BlueprintError) {
    res.status(e.status).json({ error: e.code, message: e.message, ...(e.details ? { details: e.details } : {}) });
    return true;
  }
  if ((e as any)?.code === '23505') {
    res.status(409).json({ error: 'blueprint_name_taken', message: 'A project template with this name already exists (names are compared ignoring case).' });
    return true;
  }
  return false;
}

function isAdmin(req: any): boolean {
  return Array.isArray(req.auth?.roles) && req.auth.roles.includes('admin');
}

projectBlueprintsRouter.get('/', READ, async (_req, res) => {
  res.json({ blueprints: await listBlueprints() });
});

projectBlueprintsRouter.post('/', WRITE, async (req, res) => {
  const parsed = blueprintSchema.safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: 'invalid_body', details: parsed.error.issues });
  const b = parsed.data;
  const lines = normalizeLines(b.lines ?? []);
  const problems = lineProblems(lines);
  if (problems.length) return res.status(400).json({ error: 'invalid_lines', message: 'The list has problems', details: problems });

  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    if (b.basePolicySetId) {
      await lockPolicyLayering(client);
      const problem = await blueprintBaseProblem(client, null, b.basePolicySetId);
      if (problem) throw new BlueprintError(400, 'base_policy_set_invalid', problem);
    }
    const row = (await client.query(
      `INSERT INTO project_blueprints (name, description, all_projects, created_by, base_policy_set_id) VALUES ($1, $2, $3, $4, $5) RETURNING id`,
      [b.name, b.description ?? null, b.allProjects ?? false, req.auth!.userId ?? null, b.basePolicySetId ?? null]
    )).rows[0];
    await replaceLines(client, row.id, lines);
    await replaceProjects(client, row.id, b.projects ?? []);
    await client.query(
      `INSERT INTO audit_events (actor_user_id, action, entity_type, entity_id, metadata) VALUES ($1, 'PROJECT_BLUEPRINT_CREATE', 'project_blueprint', $2, $3)`,
      [req.auth!.userId ?? null, row.id, JSON.stringify({ name: b.name, lines: lines.length })]
    );
    await client.query('COMMIT');
    res.status(201).json(await blueprintOverview(pool, row.id));
  } catch (e) {
    await client.query('ROLLBACK').catch(() => {});
    if (!sendError(res, e)) throw e;
  } finally {
    client.release();
  }
});

projectBlueprintsRouter.get('/:id', READ, async (req, res) => {
  const overview = await blueprintOverview(pool, req.params.id);
  if (!overview) return res.status(404).json({ error: 'not_found' });
  res.json(overview);
});

projectBlueprintsRouter.put('/:id', WRITE, async (req, res) => {
  const parsed = updateSchema(blueprintSchema).safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: 'invalid_body', details: parsed.error.issues });
  const b = parsed.data;
  const lines = b.lines ? normalizeLines(b.lines) : null;
  if (lines) {
    const problems = lineProblems(lines);
    if (problems.length) return res.status(400).json({ error: 'invalid_lines', message: 'The list has problems', details: problems });
  }

  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    if (b.basePolicySetId) await lockPolicyLayering(client); // before the row lock
    const existing = (await client.query(`SELECT id, name, base_policy_set_id FROM project_blueprints WHERE id::text = $1 FOR UPDATE`, [req.params.id])).rows[0];
    if (!existing) {
      await client.query('ROLLBACK');
      return res.status(404).json({ error: 'not_found' });
    }
    // Who changed the lines or the baseline may not approve the versions generated from them
    // (blueprintAuthorsSinceApproval reads these two flags from the audit event; the page sends the whole form).
    const linesChanged = !!lines && linesHash(lines) !== linesHash((await loadBlueprint(client, existing.id))?.lines ?? []);
    const baselineChanged = b.basePolicySetId !== undefined && (b.basePolicySetId ?? null) !== (existing.base_policy_set_id ?? null);
    if (b.basePolicySetId) {
      const problem = await blueprintBaseProblem(client, existing.id, b.basePolicySetId);
      if (problem) throw new BlueprintError(400, 'base_policy_set_invalid', problem);
    }
    await client.query(
      `UPDATE project_blueprints
          SET name = COALESCE($2, name),
              description = CASE WHEN $3 THEN $4 ELSE description END,
              all_projects = COALESCE($5, all_projects),
              base_policy_set_id = CASE WHEN $6 THEN $7::uuid ELSE base_policy_set_id END,
              updated_at = now()
        WHERE id = $1`,
      [existing.id, b.name ?? null, Object.prototype.hasOwnProperty.call(req.body ?? {}, 'description'), b.description ?? null, b.allProjects ?? null,
       b.basePolicySetId !== undefined, b.basePolicySetId ?? null]
    );
    if (lines) await replaceLines(client, existing.id, lines);
    if (b.projects) await replaceProjects(client, existing.id, b.projects);
    await client.query(
      `INSERT INTO audit_events (actor_user_id, action, entity_type, entity_id, metadata) VALUES ($1, 'PROJECT_BLUEPRINT_UPDATE', 'project_blueprint', $2, $3)`,
      [req.auth!.userId ?? null, existing.id, JSON.stringify({ name: b.name ?? existing.name, changed: Object.keys(req.body ?? {}), lines: lines?.length, linesChanged, baselineChanged })]
    );
    await client.query('COMMIT');
    res.json(await blueprintOverview(pool, existing.id));
  } catch (e) {
    await client.query('ROLLBACK').catch(() => {});
    if (!sendError(res, e)) throw e;
  } finally {
    client.release();
  }
});

const autoUpdateSchema = z.object({ enabled: z.boolean(), maxHosts: z.number().int().min(1).max(500).optional() }).strict();

/**
 * Automatic updates let Segmentra change firewalls without a click, so only an admin decides: the deployments are
 * created on behalf of the admin who turned them on (see services/blueprint-auto-update.ts).
 */
projectBlueprintsRouter.put('/:id/auto-update', requireRole('admin'), async (req, res) => {
  const parsed = autoUpdateSchema.safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: 'invalid_body', details: parsed.error.issues });
  const b = parsed.data;
  const { rows } = await pool.query(
    `UPDATE project_blueprints
        SET auto_update = $2,
            auto_update_max_hosts = COALESCE($3, auto_update_max_hosts),
            auto_update_by = CASE WHEN $2 THEN $4::uuid ELSE NULL END,
            auto_update_at = now(),
            auto_update_last_result = CASE WHEN $2 THEN auto_update_last_result ELSE NULL END,
            auto_update_last_run_at = CASE WHEN $2 THEN auto_update_last_run_at ELSE NULL END
      WHERE id::text = $1
      RETURNING id, name, auto_update_max_hosts`,
    [req.params.id, b.enabled, b.maxHosts ?? null, req.auth!.userId ?? null]
  );
  if (!rows[0]) return res.status(404).json({ error: 'not_found' });
  await pool.query(
    `INSERT INTO audit_events (actor_user_id, action, entity_type, entity_id, metadata) VALUES ($1, 'PROJECT_BLUEPRINT_AUTO_UPDATE_SETTING', 'project_blueprint', $2, $3)`,
    [req.auth!.userId ?? null, rows[0].id, JSON.stringify({ name: rows[0].name, enabled: b.enabled, maxHosts: rows[0].auto_update_max_hosts })]
  );
  res.json(await blueprintOverview(pool, rows[0].id));
});

projectBlueprintsRouter.post('/:id/auto-update/run', requireRole('admin'), async (req, res) => {
  const { runBlueprintAutoUpdate } = await import('../services/blueprint-auto-update.js');
  const { runStalenessCheck } = await import('../services/policy-staleness.js');
  const loaded = await loadBlueprint(pool, req.params.id);
  if (!loaded) return res.status(404).json({ error: 'not_found' });
  if (loaded.blueprint.auto_update !== true) return res.status(409).json({ error: 'auto_update_off', message: 'Automatic updates are off for this project template.' });
  await runStalenessCheck();
  const run = await runBlueprintAutoUpdate(loaded.blueprint.id);
  res.json({ run, overview: await blueprintOverview(pool, loaded.blueprint.id) });
});

projectBlueprintsRouter.delete('/:id', WRITE, async (req, res) => {
  const loaded = await loadBlueprint(pool, req.params.id);
  if (!loaded) return res.status(404).json({ error: 'not_found' });
  // The generated policy sets, tags and auto-tagging rules are ordinary objects and may be deployed: they stay.
  const { rows: kept } = await pool.query(`SELECT name FROM policy_sets WHERE blueprint_id = $1 ORDER BY name`, [loaded.blueprint.id]);
  await pool.query(`DELETE FROM project_blueprints WHERE id = $1`, [loaded.blueprint.id]);
  await pool.query(
    `INSERT INTO audit_events (actor_user_id, action, entity_type, entity_id, metadata) VALUES ($1, 'PROJECT_BLUEPRINT_DELETE', 'project_blueprint', $2, $3)`,
    [req.auth!.userId ?? null, loaded.blueprint.id, JSON.stringify({ name: loaded.blueprint.name, policySetsKept: kept.map((k) => k.name) })]
  );
  res.json({ ok: true, policySetsKept: kept.map((k) => k.name) });
});

projectBlueprintsRouter.post('/:id/generate', WRITE, async (req, res) => {
  const client = await pool.connect();
  let result;
  try {
    await client.query('BEGIN');
    result = await generateFromBlueprint(client, req.params.id, { userId: req.auth!.userId ?? null, username: req.auth!.username, isAdmin: isAdmin(req) });
    await client.query('COMMIT');
  } catch (e) {
    await client.query('ROLLBACK').catch(() => {});
    if (sendError(res, e)) return;
    throw e;
  } finally {
    client.release();
  }
  // Give the hosts their tags now instead of at the next 5-minute run. A failure here loses nothing: the job retries.
  let taggingError: string | null = null;
  try {
    const evaluated = await evaluateAllRules();
    if (evaluated.incomplete) taggingError = 'The auto-tagging rules could not all be evaluated now; they are retried every 5 minutes.';
  } catch (e: any) {
    taggingError = e?.message ?? 'tag rule evaluation failed';
  }
  res.json({ ...result, taggingError, overview: await blueprintOverview(pool, req.params.id) });
});
