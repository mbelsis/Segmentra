/**
 * Project templates (migration 064): one list of allowed communications between servers of the same project,
 * written by server name, applied to the projects the user selects.
 *
 * A blueprint adds no enforcement logic. "Generate" turns the list into things Segmentra already has:
 *   - per server name: a tag `bp-<name>` and an auto-tagging rule (hostname starts with `<name>.`);
 *   - per server name: a policy set scoped to that tag, created or given a new DRAFT version through the
 *     policy-as-code import (`applyPolicy`), so it is idempotent and never approves anything;
 *   - a line "A -> B" becomes, on B's policy set, ALLOW from tag `bp-A` with "same project only"
 *     (services/host-projects.ts), so each B only admits the A of its own project.
 * Approval and deployment stay the ordinary ones; the UI only loops over the generated versions.
 *
 * A "server name" is the hostname up to the first dot, lower case. A trailing `*` matches any ending
 * (`worker-*` = worker-1, worker-2, ...).
 */
import crypto from 'node:crypto';
import type { PoolClient } from 'pg';

import { pool } from '../db/pool.js';
import { OPEN_VERSION_STATUSES, recordPolicySetChangeEditor, recordPolicyVersionEditor, versionContentHash } from '../lib/policy-editors.js';
import { ruleCommentSchema } from '../lib/rule-validation.js';
import { hostProjectSql } from './host-projects.js';
import { isValidCidr, isValidPortSpec } from './ip-utils.js';
import { addonMembership, currentAddonVersions, sameAppliedAddons } from './policy-addons.js';
import { assertBaseAllowed, lockPolicyLayering, newestApprovedVersion, PolicyLayerError } from './policy-layers.js';
import { createDraftVersion, insertRule, loadVersionRules, lockPolicySetAndGetBase } from './policy-version-clone.js';
import { applyPolicy, ImportError, normalizeDocument, POLICY_API_VERSION, type ApplyResult } from './policy-as-code.js';
import { credentialScopedIds } from './ssh-credentials.js';
import { CREDENTIAL_SCOPE_CHANGE_FORBIDDEN } from './ssh-credentials.js';
import { ruleTagScopeGuard, validateRegexPattern } from './tag-rule-engine.js';

type Queryable = { query: (sql: string, params?: any[]) => Promise<{ rows: any[] }> };

export const BLUEPRINT_TAG_PREFIX = 'bp-';
export const MAX_BLUEPRINT_LINES = 200;
export const MAX_BLUEPRINT_NAMES = 60;
/** A server name: a hostname label in lower case, optionally ending in * (any ending). */
export const SERVER_NAME_REGEX = /^[a-z0-9][a-z0-9_-]{0,62}\*?$/;

export type EndpointType = 'NAME' | 'CIDR';
export type BlueprintLine = {
  fromType: EndpointType; fromValue: string;
  toType: EndpointType; toValue: string;
  protocol: 'tcp' | 'udp' | 'icmp' | 'any';
  ports: string | null;
  comment: string | null;
};

export class BlueprintError extends Error {
  constructor(public status: number, public code: string, message: string, public details?: unknown) {
    super(message);
  }
}

/** The part of a hostname a blueprint line names: everything before the first dot, lower case. */
export function serverNameOf(hostname: string): string {
  return String(hostname ?? '').trim().toLowerCase().split('.')[0];
}

/** Does a blueprint name (exact, or a prefix ending in *) cover this server name? */
export function nameCovers(blueprintName: string, serverName: string): boolean {
  return blueprintName.endsWith('*') ? serverName.startsWith(blueprintName.slice(0, -1)) : serverName === blueprintName;
}

/** The auto-tagging pattern for a blueprint name, matched against the whole hostname (case-insensitively). */
export function hostnamePatternFor(blueprintName: string): string {
  // Names are limited to [a-z0-9_-], none of which is special in a regular expression outside a character class.
  return blueprintName.endsWith('*') ? `^${blueprintName.slice(0, -1)}[^.]*(\\.|$)` : `^${blueprintName}(\\.|$)`;
}

export function tagNameFor(blueprintName: string): string {
  return `${BLUEPRINT_TAG_PREFIX}${blueprintName}`;
}

/** Server names used by the lines, in order of first appearance. */
export function namesOf(lines: BlueprintLine[]): string[] {
  const seen = new Set<string>();
  for (const l of lines) {
    if (l.fromType === 'NAME') seen.add(l.fromValue);
    if (l.toType === 'NAME') seen.add(l.toValue);
  }
  return [...seen];
}

/** Lower-cases names, trims, turns empty ports/comments into null. Does not validate. */
export function normalizeLines(lines: Array<Partial<BlueprintLine>>): BlueprintLine[] {
  const end = (type: unknown, value: unknown) => (type === 'NAME' ? String(value ?? '').trim().toLowerCase() : String(value ?? '').trim());
  return lines.map((l) => ({
    fromType: l.fromType as EndpointType, fromValue: end(l.fromType, l.fromValue),
    toType: l.toType as EndpointType, toValue: end(l.toType, l.toValue),
    protocol: l.protocol as BlueprintLine['protocol'],
    ports: l.ports == null || String(l.ports).trim() === '' ? null : String(l.ports).replace(/\s+/g, ''),
    comment: l.comment == null || String(l.comment).trim() === '' ? null : String(l.comment).trim()
  }));
}

/** Problems that make a list unusable, with the line number (1-based) they are on. */
export function lineProblems(lines: BlueprintLine[]): Array<{ line: number | null; message: string }> {
  const problems: Array<{ line: number | null; message: string }> = [];
  if (lines.length > MAX_BLUEPRINT_LINES) problems.push({ line: null, message: `At most ${MAX_BLUEPRINT_LINES} lines` });
  const seen = new Set<string>();
  lines.forEach((l, i) => {
    const n = i + 1;
    const endpoint = (side: 'From' | 'To', type: EndpointType, value: string) => {
      if (type === 'NAME') {
        if (!SERVER_NAME_REGEX.test(value)) {
          problems.push({ line: n, message: `${side}: "${value}" is not a server name. Use the hostname up to the first dot (letters, digits, - and _), optionally ending in * for "any ending".` });
        } else if (validateRegexPattern(hostnamePatternFor(value))) {
          problems.push({ line: n, message: `${side}: "${value}" cannot be used as a server name` });
        }
      } else if (!isValidCidr(value) || value.includes('%')) {
        problems.push({ line: n, message: `${side}: "${value}" is not an IP address or network (for example 10.1.2.3 or 10.1.0.0/24)` });
      }
    };
    endpoint('From', l.fromType, l.fromValue);
    endpoint('To', l.toType, l.toValue);
    if (l.fromType === 'CIDR' && l.toType === 'CIDR') problems.push({ line: n, message: 'At least one side must be a server of the project' });
    if (l.protocol === 'icmp' || l.protocol === 'any') {
      if (l.ports) problems.push({ line: n, message: `Ports are not used with protocol ${l.protocol}` });
    } else if (l.ports && !isValidPortSpec(l.ports)) {
      problems.push({ line: n, message: `"${l.ports}" is not a port list (for example 5432 or 80,443 or 8000-8100)` });
    }
    // The comment becomes a rule comment, so it follows the same rule now instead of failing at Generate.
    if (l.comment && !ruleCommentSchema.safeParse(l.comment).success) {
      problems.push({ line: n, message: 'The comment must not contain quotes, backslashes, backticks, $ or line breaks' });
    }
    const key = [l.fromType, l.fromValue, l.toType, l.toValue, l.protocol, l.ports ?? ''].join('|');
    if (seen.has(key)) problems.push({ line: n, message: 'This line is repeated' });
    seen.add(key);
  });
  // One host must fall under one name only: its rules come from one policy set, and a second one would replace them.
  const names = namesOf(lines);
  if (names.length > MAX_BLUEPRINT_NAMES) problems.push({ line: null, message: `At most ${MAX_BLUEPRINT_NAMES} different server names` });
  for (const a of names) {
    for (const b of names) {
      if (a !== b && a.endsWith('*') && nameCovers(a, b.endsWith('*') ? b.slice(0, -1) : b)) {
        problems.push({ line: null, message: `"${a}" also covers "${b}": a server must match one name only. Use one of them, or make the names distinct.` });
      }
    }
  }
  return problems;
}

/** Fingerprint of a list: changes when a generate would produce different policies. */
export function linesHash(lines: BlueprintLine[]): string {
  return crypto.createHash('sha256').update(JSON.stringify(lines.map((l) => [l.fromType, l.fromValue, l.toType, l.toValue, l.protocol, l.ports, l.comment]))).digest('hex');
}

/**
 * Fingerprint of what a generate would produce: the list, and the baseline when there is one (so blueprints without
 * a baseline keep the fingerprint they had).
 */
export function generationHash(lines: BlueprintLine[], basePolicySetId: string | null | undefined): string {
  const h = linesHash(lines);
  return basePolicySetId ? crypto.createHash('sha256').update(`${h}|base:${basePolicySetId}`).digest('hex') : h;
}

/**
 * A baseline for a blueprint: an existing policy set that builds on nothing itself (one level of layering) and that
 * this blueprint did not generate. Returns the problem as text, or null.
 */
export async function blueprintBaseProblem(db: Queryable, blueprintId: string | null, baseSetId: string): Promise<string | null> {
  const base = (await db.query(`SELECT name, base_policy_set_id, blueprint_id, is_addon FROM policy_sets WHERE id::text = $1`, [baseSetId])).rows[0];
  if (!base) return 'The baseline policy set does not exist.';
  if (base.is_addon) return `"${base.name}" is an add-on policy; an add-on cannot be a baseline.`;
  if (base.base_policy_set_id) return `"${base.name}" builds on another policy set itself; only one level of layering is supported.`;
  if (blueprintId && base.blueprint_id === blueprintId) return `"${base.name}" was generated by this project template and cannot be its baseline.`;
  return null;
}

/** The policy document (policy-as-code shape) for one server name. */
export function policyDocumentFor(blueprintName: string, policySetName: string, serverName: string, lines: BlueprintLine[]) {
  const rules: any[] = [];
  const push = (rule: any) => rules.push({ order: (rules.length + 1) * 10, ...rule });
  for (const l of lines) {
    const base = { action: 'ALLOW', protocol: l.protocol, ...(l.ports ? { ports: l.ports } : {}), log: 'NONE' };
    if (l.toType === 'NAME' && l.toValue === serverName) {
      // Inbound on the destination; a server-name source is narrowed to the destination's own project.
      push(l.fromType === 'NAME'
        ? { ...base, direction: 'IN', source: { type: 'TAG', name: tagNameFor(l.fromValue) }, sameProject: true, comment: l.comment ?? `${l.fromValue} to ${l.toValue}` }
        : { ...base, direction: 'IN', source: { type: 'CIDR', value: l.fromValue }, comment: l.comment ?? `${l.fromValue} to ${l.toValue}` });
    }
    if (l.fromType === 'NAME' && l.fromValue === serverName && l.toType === 'CIDR') {
      // Outbound to a fixed outside address. For OUT rules the rule's "source" field is the remote end.
      push({ ...base, direction: 'OUT', source: { type: 'CIDR', value: l.toValue }, comment: l.comment ?? `${l.fromValue} to ${l.toValue}` });
    }
  }
  return {
    apiVersion: POLICY_API_VERSION,
    kind: 'PolicySet',
    metadata: { name: policySetName, description: `Generated from project template "${blueprintName}" for servers named ${serverName}. Edit the project template, not this policy set.` },
    spec: { scope: { type: 'TAG', tag: tagNameFor(serverName) }, interfaceScope: { type: 'ALL_INTERFACES' }, changeSummary: `Project template "${blueprintName}"`, rules }
  };
}

export async function loadBlueprint(db: Queryable, id: string): Promise<{ blueprint: any; lines: BlueprintLine[]; projects: string[] } | null> {
  const bp = (await db.query(`SELECT * FROM project_blueprints WHERE id::text = $1`, [id])).rows[0];
  if (!bp) return null;
  const lines = (await db.query(
    `SELECT from_type, from_value, to_type, to_value, protocol, ports, comment FROM project_blueprint_lines WHERE blueprint_id = $1 ORDER BY position, id`, [bp.id]
  )).rows.map((r) => ({ fromType: r.from_type, fromValue: r.from_value, toType: r.to_type, toValue: r.to_value, protocol: r.protocol, ports: r.ports, comment: r.comment }));
  const projects = (await db.query(`SELECT project_name FROM project_blueprint_projects WHERE blueprint_id = $1 ORDER BY project_name`, [bp.id])).rows.map((r) => r.project_name);
  return { blueprint: bp, lines, projects };
}

export async function replaceLines(db: Queryable, blueprintId: string, lines: BlueprintLine[]): Promise<void> {
  await db.query(`DELETE FROM project_blueprint_lines WHERE blueprint_id = $1`, [blueprintId]);
  for (let i = 0; i < lines.length; i++) {
    const l = lines[i];
    await db.query(
      `INSERT INTO project_blueprint_lines (blueprint_id, position, from_type, from_value, to_type, to_value, protocol, ports, comment)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
      [blueprintId, i, l.fromType, l.fromValue, l.toType, l.toValue, l.protocol, l.ports, l.comment]
    );
  }
}

export async function replaceProjects(db: Queryable, blueprintId: string, projects: string[]): Promise<void> {
  await db.query(`DELETE FROM project_blueprint_projects WHERE blueprint_id = $1`, [blueprintId]);
  for (const g of [...new Set(projects.map((x) => x.trim().toLowerCase()).filter(Boolean))]) {
    await db.query(`INSERT INTO project_blueprint_projects (blueprint_id, project_name) VALUES ($1, $2)`, [blueprintId, g]);
  }
}

/**
 * Separation of duties for generated versions: the users whose changes to the list or the baseline are in what
 * Generate writes into `policySetId` and that nobody has approved yet. That is whoever created the project template
 * or changed its lines or baseline (audit events, entity project_blueprint) AFTER the newest Generate whose result
 * for this set was approved as it was generated; what came before was reviewed with that version. An approved version
 * that Generate did not produce (a clone, a hand-made one) or that was edited after Generate says nothing about the
 * template's list, so it does not move the cut. No such Generate: every author counts. Bounded this way on purpose:
 * counting every author ever would leave a two-person team with nobody to approve.
 * Generate events written before contentHash was recorded count by version number alone.
 * Update events written before the route recorded linesChanged / baselineChanged count when the request carried
 * lines or a baseline at all.
 */
export async function blueprintAuthorsSinceApproval(db: Queryable, blueprintId: string, policySetId: string): Promise<string[]> {
  const { rows } = await db.query(
    `WITH cut AS (
       SELECT (SELECT g.timestamp
                 FROM audit_events g
                CROSS JOIN LATERAL jsonb_array_elements(
                        CASE WHEN jsonb_typeof(g.metadata->'policies') = 'array' THEN g.metadata->'policies' ELSE '[]'::jsonb END) p
                 JOIN policy_sets ps ON ps.id = $2::uuid AND ps.blueprint_role = p->>'serverName'
                 JOIN policy_versions pv ON pv.policy_set_id = ps.id AND pv.version_number::text = p->>'version'
                WHERE g.entity_type = 'project_blueprint' AND g.entity_id = $1::uuid AND g.action = 'PROJECT_BLUEPRINT_GENERATE'
                  AND (pv.status IN ('APPROVED', 'DEPLOYED') OR (pv.status = 'ARCHIVED' AND pv.approved_by IS NOT NULL))
                  AND (p->>'contentHash' IS NULL OR p->>'contentHash' = pv.approved_rules_hash)
                ORDER BY g.timestamp DESC LIMIT 1) AS at
     )
     SELECT DISTINCT a.actor_user_id::text AS id
       FROM audit_events a, cut
      WHERE a.entity_type = 'project_blueprint' AND a.entity_id = $1::uuid AND a.actor_user_id IS NOT NULL
        AND (cut.at IS NULL OR a.timestamp > cut.at)
        AND (a.action = 'PROJECT_BLUEPRINT_CREATE'
             OR (a.action = 'PROJECT_BLUEPRINT_UPDATE' AND (
                   a.metadata->>'linesChanged' = 'true' OR a.metadata->>'baselineChanged' = 'true'
                   OR (a.metadata->>'linesChanged' IS NULL AND a.metadata->>'baselineChanged' IS NULL
                       AND jsonb_typeof(a.metadata->'changed') = 'array'
                       AND (a.metadata->'changed' @> '["lines"]'::jsonb OR a.metadata->'changed' @> '["basePolicySetId"]'::jsonb)))))
     UNION
     SELECT bp.created_by::text AS id
       FROM project_blueprints bp, cut
      WHERE bp.id = $1::uuid AND bp.created_by IS NOT NULL AND (cut.at IS NULL OR bp.created_at > cut.at)`,
    [blueprintId, policySetId]
  );
  return [...new Set(rows.map((r: any) => String(r.id)))];
}

export type GenerateResult = {
  tagsCreated: string[];
  tagRulesCreated: string[];
  /** baselineChanged: the set's baseline was changed by this run, so versions approved before it need a new approval. */
  policies: Array<{ serverName: string; policySetId: string | null; policySetName: string; action: ApplyResult['action']; versionNumber: number | null; versionStatus: string | null; rules: number; warnings: string[]; baselineChanged: boolean; contentHash?: string | null }>;
  /** Policy sets this blueprint generated earlier for names that are no longer in the list. Left as they are. */
  noLongerInList: Array<{ serverName: string; policySetId: string; policySetName: string }>;
};

/**
 * Turns the list into tags, auto-tagging rules and policy sets, inside the caller's transaction. Idempotent: a second
 * run with an unchanged list creates nothing. Never approves, never deploys. The caller re-evaluates the tag rules
 * after COMMIT (services/tag-rule-engine.ts `evaluateAllRules`) so the hosts get their tags at once.
 */
export async function generateFromBlueprint(client: PoolClient, blueprintId: string, opts: { userId: string | null; username: string; isAdmin: boolean }): Promise<GenerateResult> {
  // Non-admins: the guard's advisory lock goes first, before any row lock (see acquireRuleGuardLock).
  const ruleGuard = opts.isAdmin ? null : await ruleTagScopeGuard(client);
  // Generate may set the base of the generated sets: before the row locks it takes below.
  await lockPolicyLayering(client);
  const loaded = await loadBlueprint(client, blueprintId);
  if (!loaded) throw new BlueprintError(404, 'not_found', 'Project template not found');
  await client.query(`SELECT 1 FROM project_blueprints WHERE id = $1 FOR UPDATE`, [loaded.blueprint.id]);
  const { blueprint, lines } = loaded;
  if (lines.length === 0) throw new BlueprintError(400, 'empty_blueprint', 'The project template has no lines yet');
  const problems = lineProblems(lines);
  if (problems.length) throw new BlueprintError(400, 'invalid_lines', 'The list has problems', problems);

  const names = namesOf(lines);
  const result: GenerateResult = { tagsCreated: [], tagRulesCreated: [], policies: [], noLongerInList: [] };

  // 1. Tags and auto-tagging rules, one per server name.
  const tagIds = new Map<string, string>();
  for (const name of names) {
    const tagName = tagNameFor(name);
    let tag = (await client.query(`SELECT id FROM tags WHERE lower(name) = lower($1)`, [tagName])).rows[0];
    if (!tag) {
      tag = (await client.query(
        `INSERT INTO tags (name, description) VALUES ($1, $2) RETURNING id`,
        [tagName, `Servers named ${name} (the hostname up to the first dot). Managed by Project Templates.`]
      )).rows[0];
      result.tagsCreated.push(tagName);
    }
    tagIds.set(name, tag.id);
    const pattern = hostnamePatternFor(name);
    const criteria = { logic: 'AND', conditions: [{ field: 'hostname', operator: 'matches', value: pattern }] };
    const rule = (await client.query(`SELECT id FROM tag_rules WHERE tag_id = $1 AND criteria = $2::jsonb LIMIT 1`, [tag.id, JSON.stringify(criteria)])).rows[0];
    if (!rule) {
      const ruleName = `Project template: servers named ${name}`;
      await client.query(
        `INSERT INTO tag_rules (name, description, tag_id, enabled, priority, criteria, created_by) VALUES ($1, $2, $3, true, 0, $4, $5)`,
        [ruleName, `Gives tag ${tagName} to every server whose hostname starts with "${name.replace(/\*$/, '')}". Created by Project Templates.`, tag.id, JSON.stringify(criteria), opts.userId]
      );
      result.tagRulesCreated.push(ruleName);
    }
  }
  // A tag that chooses an SSH credential is an admin matter, as everywhere else.
  if (!opts.isAdmin) {
    if ((await credentialScopedIds('TAG', [...tagIds.values()], client)).size > 0) throw new BlueprintError(403, CREDENTIAL_SCOPE_CHANGE_FORBIDDEN.error, CREDENTIAL_SCOPE_CHANGE_FORBIDDEN.message);
    const blocked = ruleGuard ? await ruleGuard() : null;
    if (blocked) throw new BlueprintError(403, blocked.error, blocked.message);
  }

  // 2. One policy set per server name.
  for (const name of names) {
    const own = (await client.query(`SELECT id, name FROM policy_sets WHERE blueprint_id = $1 AND blueprint_role = $2`, [blueprint.id, name])).rows[0];
    const policySetName = own?.name ?? `${blueprint.name}: ${name}`;
    if (!own) {
      const clash = (await client.query(`SELECT name FROM policy_sets WHERE lower(name) = lower($1)`, [policySetName])).rows[0];
      if (clash) {
        throw new BlueprintError(409, 'policy_set_name_taken', `A policy set named "${clash.name}" already exists and does not belong to this project template. Rename it or the project template.`);
      }
    }
    const doc = policyDocumentFor(blueprint.name, policySetName, name, lines);
    const { policy, problems: docProblems } = await normalizeDocument(doc, client);
    if (!policy) throw new BlueprintError(400, 'invalid_lines', `The lines for "${name}" cannot be turned into rules`, docProblems);
    let applied: ApplyResult;
    try {
      applied = await applyPolicy(client, policy, { userId: opts.userId, updateScope: false, source: `project template "${blueprint.name}" (${opts.username})` });
    } catch (e) {
      if (e instanceof ImportError) throw new BlueprintError(e.status, e.code, e.message);
      throw e;
    }
    if (applied.policySetId && !own) {
      await client.query(`UPDATE policy_sets SET blueprint_id = $2, blueprint_role = $3 WHERE id = $1`, [applied.policySetId, blueprint.id, name]);
    }

    // The blueprint's baseline decides what its policy sets build on. The base set is part of what an approval
    // covers (versionContentHash), so after a change the versions approved before it answer
    // version_changed_since_approval: when the rules themselves did not change, a draft copy is created here so
    // there is something to submit and approve again.
    let action = applied.action;
    let versionNumber = applied.versionNumber;
    let versionStatus = applied.versionStatus;
    let baselineChanged = false;
    const warnings = [...applied.warnings];
    if (applied.policySetId) {
      const wantedBase: string | null = blueprint.base_policy_set_id ?? null;
      const currentBase: string | null = (await client.query(`SELECT base_policy_set_id FROM policy_sets WHERE id = $1 FOR UPDATE`, [applied.policySetId])).rows[0]?.base_policy_set_id ?? null;
      if (currentBase !== wantedBase) {
        if (wantedBase) {
          try { await assertBaseAllowed(client, applied.policySetId, wantedBase); }
          catch (e) { if (e instanceof PolicyLayerError) throw new BlueprintError(e.status, e.code, `${policySetName}: ${e.message}`); throw e; }
        }
        await client.query(`UPDATE policy_sets SET base_policy_set_id = $2 WHERE id = $1`, [applied.policySetId, wantedBase]);
        await client.query(
          `INSERT INTO audit_events (actor_user_id, action, entity_type, entity_id, metadata) VALUES ($1, 'POLICY_SET_UPDATE', 'policy_set', $2, $3)`,
          [opts.userId, applied.policySetId, JSON.stringify({ policySetId: applied.policySetId, basePolicySetChanged: true, oldBasePolicySetId: currentBase, newBasePolicySetId: wantedBase, source: `project template "${blueprint.name}"` })]
        );
        baselineChanged = action !== 'created';
        if (action === 'unchanged' && applied.versionId && (applied.versionStatus === 'APPROVED' || applied.versionStatus === 'DEPLOYED')) {
          const locked = await lockPolicySetAndGetBase(client, applied.policySetId);
          if (locked?.base) {
            const copyId = await createDraftVersion(client, {
              policySetId: applied.policySetId, versionNumber: locked.nextVersionNumber, base: locked.base, carriesBaseRules: true, createdBy: opts.userId,
              changeSummary: `Project template "${blueprint.name}": baseline changed, same rules as v${locked.base.version_number}`
            });
            for (const r of await loadVersionRules(client, locked.base.id)) await insertRule(client, copyId, r.order_index, r);
            action = 'new_version'; versionNumber = locked.nextVersionNumber; versionStatus = 'DRAFT';
          }
        }
        if (baselineChanged) warnings.push('The baseline changed: versions approved before this must be approved again before they can be deployed.');
        // Like PUT /policy-sets/:id: whoever changes what a set builds on may not approve its open versions.
        await recordPolicySetChangeEditor(client, applied.policySetId, opts.userId);
      }
      // The rules are the template authors' work, whoever clicked Generate: they may not approve them either.
      const authors = await blueprintAuthorsSinceApproval(client, blueprint.id, applied.policySetId);
      if (authors.length) {
        const open = await client.query(`SELECT id FROM policy_versions WHERE policy_set_id = $1 AND status = ANY($2::text[])`, [applied.policySetId, OPEN_VERSION_STATUSES]);
        for (const v of open.rows) for (const author of authors) await recordPolicyVersionEditor(client, v.id, author);
      }
    }
    // What this run produced, to recognise it later as "approved as generated" (blueprintAuthorsSinceApproval).
    const produced = applied.policySetId && versionNumber != null
      ? (await client.query(`SELECT id FROM policy_versions WHERE policy_set_id = $1 AND version_number = $2`, [applied.policySetId, versionNumber])).rows[0]
      : null;
    const contentHash = produced ? await versionContentHash(client, String(produced.id)) : null;
    result.policies.push({
      serverName: name, policySetId: applied.policySetId, policySetName, action,
      versionNumber, versionStatus, rules: policy.rules.length, warnings, baselineChanged, contentHash
    });
  }

  result.noLongerInList = (await client.query(
    `SELECT id, name, blueprint_role FROM policy_sets WHERE blueprint_id = $1 AND NOT (blueprint_role = ANY($2::text[])) ORDER BY name`, [blueprint.id, names]
  )).rows.map((r) => ({ serverName: r.blueprint_role, policySetId: r.id, policySetName: r.name }));

  await client.query(`UPDATE project_blueprints SET generated_at = now(), generated_hash = $2 WHERE id = $1`, [blueprint.id, generationHash(lines, blueprint.base_policy_set_id)]);
  await client.query(
    `INSERT INTO audit_events (actor_user_id, action, entity_type, entity_id, metadata) VALUES ($1, 'PROJECT_BLUEPRINT_GENERATE', 'project_blueprint', $2, $3)`,
    [opts.userId, blueprint.id, JSON.stringify({
      name: blueprint.name, tagsCreated: result.tagsCreated, tagRulesCreated: result.tagRulesCreated.length,
      basePolicySetId: blueprint.base_policy_set_id ?? null,
      policies: result.policies.map((p) => ({ serverName: p.serverName, action: p.action, version: p.versionNumber, ...(p.contentHash ? { contentHash: p.contentHash } : {}), ...(p.baselineChanged ? { baselineChanged: true } : {}) }))
    })]
  );
  return result;
}

/**
 * Everything the blueprint screen shows: the list, the selected projects, and per server name the generated policy
 * set with its versions and the hosts it covers in the selected projects. Read-only.
 */
export type RolloutState = 'current' | 'new' | 'newer_version' | 'outdated' | 'error' | 'not_tagged' | 'disabled' | 'no_approved_version';

/** States in which a deployment of the approved version would change the host's firewall. */
export const ROLLOUT_NEEDS_DEPLOYMENT: RolloutState[] = ['new', 'newer_version', 'outdated'];

/**
 * Where one covered host stands against the version its generated policy set would deploy (pure, for tests).
 * `current`: the host's latest successful deployment (null: none, or removed on expiry); `staleness`: the stored
 * result of the out-of-date check for that deployment.
 *
 * The two flags are for automatic updates only (services/blueprint-auto-update.ts skips a host that has one); the
 * states, and with them the "Keep the servers up to date" card a person clicks, are the same with or without them:
 *  - `runsOtherPolicy`: a `new` host whose current policy comes from a policy set outside this project template
 *    (`current.fromThisTemplate` false), for example a temporary incident policy or another template's set;
 *  - `rulesChanged`: an `outdated` host whose deployment recorded another baseline version or other add-on versions
 *    than a deployment created today would use (`current.layersChanged`), so redeploying would roll out rule changes.
 */
export function rolloutStateOf(input: {
  enabled: boolean; tagged: boolean;
  policySetId: string | null; deployableVersionId: string | null;
  current: {
    policySetId: string; policyVersionId: string; policySetName?: string; versionNumber?: number;
    fromThisTemplate?: boolean; layersChanged?: boolean;
  } | null;
  staleness: { status: string; message?: string | null } | null;
}): { state: RolloutState; reason: string; runsOtherPolicy: boolean; rulesChanged: boolean } {
  const plain = { runsOtherPolicy: false, rulesChanged: false };
  if (!input.policySetId || !input.deployableVersionId) return { state: 'no_approved_version', reason: 'No approved version of the policy yet', ...plain };
  if (!input.enabled) return { state: 'disabled', reason: 'The server is disabled in the inventory', ...plain };
  if (!input.current || input.current.policySetId !== input.policySetId) {
    if (!input.tagged) return { state: 'not_tagged', reason: 'New server: waiting for the auto-tagging rule (a few minutes at most)', ...plain };
    const runsOtherPolicy = !!input.current && input.current.fromThisTemplate !== true;
    return {
      state: 'new',
      reason: input.current
        ? `Has no rules from this project template yet (it runs "${input.current.policySetName ?? 'another policy'}")${runsOtherPolicy ? '. Automatic updates do not replace another policy' : ''}`
        : 'New server: it has no rules yet',
      runsOtherPolicy, rulesChanged: input.current?.layersChanged === true
    };
  }
  if (input.current.policyVersionId !== input.deployableVersionId) {
    return { state: 'newer_version', reason: `Runs v${input.current.versionNumber ?? '?'}; a newer version is approved`, ...plain };
  }
  if (input.staleness?.status === 'outdated') {
    if (input.current.layersChanged === true) {
      return {
        state: 'outdated',
        reason: 'The baseline or an add-on policy changed since this server was deployed. Automatic updates do not roll out rule changes',
        runsOtherPolicy: false, rulesChanged: true
      };
    }
    return {
      state: 'outdated',
      reason: 'Out of date: a server it talks to joined, left or changed address, or a setting its rules depend on changed (management VLAN, the server\'s own settings, a Segmentra upgrade)',
      ...plain
    };
  }
  if (input.staleness?.status === 'error') return { state: 'error', reason: input.staleness.message || 'The policy no longer compiles for this server', ...plain };
  return { state: 'current', reason: 'Up to date', ...plain };
}

// Compare ordered, per-host snapshots. Today's membership alone cannot detect departures.
async function hostsWithChangedAddons(db: Queryable, currentByHost: Map<string, any>): Promise<Set<string>> {
  const changed = new Set<string>();
  if (!currentByHost.size) return changed;
  const today = (await currentAddonVersions(db)).map((v) => v.versionId);
  const memberOf = new Map<string, Set<string>>();
  for (const m of await addonMembership(db, today, [...currentByHost.keys()])) {
    if (!memberOf.has(m.hostId)) memberOf.set(m.hostId, new Set());
    memberOf.get(m.hostId)!.add(m.versionId);
  }
  for (const [hostId, cur] of currentByHost) {
    const next = today.filter((id) => memberOf.get(hostId)?.has(id));
    if (!sameAppliedAddons(cur.applied_addon_version_ids, cur.addon_policy_version_ids, next)) changed.add(hostId);
  }
  return changed;
}

export async function blueprintOverview(db: Queryable, id: string) {
  const loaded = await loadBlueprint(db, id);
  if (!loaded) return null;
  const { blueprint, lines, projects } = loaded;
  const names = namesOf(lines);

  const hosts = (await db.query(
    `SELECT h.id, h.hostname, host(h.mgmt_ip) AS mgmt_ip, h.enabled, ${hostProjectSql('h')} AS project,
            COALESCE(array_agg(t.name) FILTER (WHERE t.id IS NOT NULL), '{}') AS tags
       FROM hosts h
       LEFT JOIN host_tags ht ON ht.host_id = h.id
       LEFT JOIN tags t ON t.id = ht.tag_id
      GROUP BY h.id
      ORDER BY h.hostname`
  )).rows;
  const allProjects = new Map<string, number>();
  for (const h of hosts) if (h.project) allProjects.set(h.project, (allProjects.get(h.project) ?? 0) + 1);
  const selected = blueprint.all_projects ? [...allProjects.keys()].sort() : projects;
  const selectedSet = new Set(selected);

  // Worked out once per host: large inventories (thousands of hosts) are read several times below.
  const nameCache = new Map<string, string | null>();
  const nameOfHost = (hostname: string) => {
    const sn = serverNameOf(hostname);
    let found = nameCache.get(sn);
    if (found === undefined) { found = names.find((n) => nameCovers(n, sn)) ?? null; nameCache.set(sn, found); }
    return found;
  };
  const hostsByProject = new Map<string, any[]>();
  const coveredByName = new Map<string, any[]>();
  for (const h of hosts) {
    if (!h.project) continue;
    if (!hostsByProject.has(h.project)) hostsByProject.set(h.project, []);
    hostsByProject.get(h.project)!.push(h);
    if (!selectedSet.has(h.project)) continue;
    const n = nameOfHost(h.hostname);
    if (!n) continue;
    if (!coveredByName.has(n)) coveredByName.set(n, []);
    coveredByName.get(n)!.push(h);
  }

  const sets = (await db.query(
    `SELECT ps.id, ps.name, ps.blueprint_role, ps.base_policy_set_id,
            (SELECT json_agg(json_build_object('id', v.id, 'number', v.version_number, 'status', v.status, 'submittedAt', v.submitted_at,
                                               'rules', (SELECT count(*) FROM policy_rules r WHERE r.policy_version_id = v.id)) ORDER BY v.version_number DESC)
               FROM policy_versions v WHERE v.policy_set_id = ps.id) AS versions
       FROM policy_sets ps WHERE ps.blueprint_id = $1 ORDER BY ps.name`, [blueprint.id]
  )).rows;
  const setByName = new Map<string, any>(sets.map((s) => [s.blueprint_role, s]));

  const baseRow = blueprint.base_policy_set_id
    ? (await db.query(
        `SELECT ps.id, ps.name, EXISTS (SELECT 1 FROM policy_versions v WHERE v.policy_set_id = ps.id AND v.status IN ('APPROVED', 'DEPLOYED')) AS approved
           FROM policy_sets ps WHERE ps.id = $1`, [blueprint.base_policy_set_id]
      )).rows[0]
    : null;
  const base = baseRow ? { id: baseRow.id, name: baseRow.name, hasApprovedVersion: baseRow.approved === true } : null;
  const baseCandidates = (await db.query(
    `SELECT id, name FROM policy_sets WHERE base_policy_set_id IS NULL AND is_addon = false AND blueprint_id IS DISTINCT FROM $1 ORDER BY lower(name)`, [blueprint.id]
  )).rows;

  // Rollout: what every covered host runs today, what the out-of-date check last said, and deployments still open.
  const coveredIds = [...new Set([...coveredByName.values()].flat().map((h) => h.id))];
  const heldForExpiry = new Set<string>();
  const currentByHost = new Map<string, any>();
  const stalenessByHost = new Map<string, any>();
  const openByHostVersion = new Map<string, any>();
  let stalenessCheckedAt: string | null = null;
  const failedLastByHostVersion = new Set<string>();
  if (coveredIds.length > 0) {
    for (const r of (await db.query(
      `SELECT DISTINCT ON (dh.host_id) dh.host_id, dh.deployment_id, dh.expiry_status, d.policy_version_id, pv.version_number, ps.id AS policy_set_id, ps.name AS policy_set_name,
              ps.blueprint_id, d.base_policy_version_id, d.addon_policy_version_ids, dh.applied_addon_version_ids, d.expires_at
         FROM deployment_hosts dh
         JOIN deployments d ON d.id = dh.deployment_id
         JOIN policy_versions pv ON pv.id = d.policy_version_id
         JOIN policy_sets ps ON ps.id = pv.policy_set_id
        WHERE dh.host_id = ANY($1::uuid[]) AND dh.status = 'SUCCEEDED'
        ORDER BY dh.host_id, COALESCE(dh.applied_at, dh.finished_at, d.finished_at, d.created_at) DESC`, [coveredIds]
    )).rows) {
      if (r.expires_at || r.expiry_status === 'REMOVED') heldForExpiry.add(r.host_id);
      if (r.expiry_status !== 'REMOVED') currentByHost.set(r.host_id, r);
    }
    for (const r of (await db.query(
      `SELECT host_id, deployment_id, status, message FROM host_policy_staleness WHERE host_id = ANY($1::uuid[])`, [coveredIds]
    )).rows) stalenessByHost.set(r.host_id, r);
    for (const r of (await db.query(
      `SELECT dh.host_id, d.id, d.policy_version_id, d.status, (d.requires_approval AND d.approved_by IS NULL) AS awaits_approval
         FROM deployment_hosts dh
         JOIN deployments d ON d.id = dh.deployment_id
         JOIN policy_versions pv ON pv.id = d.policy_version_id
         JOIN policy_sets ps ON ps.id = pv.policy_set_id
        WHERE ps.blueprint_id = $2 AND dh.host_id = ANY($1::uuid[])
          AND d.status IN ('QUEUED', 'SCHEDULED', 'RUNNING', 'PAUSED') AND dh.status IN ('PENDING', 'RUNNING', 'PAUSED')
        ORDER BY d.created_at`, [coveredIds, blueprint.id]
    )).rows) openByHostVersion.set(`${r.host_id}|${r.policy_version_id}`, r);
    stalenessCheckedAt = (await db.query(`SELECT max(checked_at) AS t FROM host_policy_staleness`)).rows[0]?.t ?? null;
    // The newest deployment row per host and version: a failed or cancelled one is not retried automatically.
    for (const r of (await db.query(
      `SELECT DISTINCT ON (dh.host_id, d.policy_version_id) dh.host_id, d.policy_version_id, dh.status
         FROM deployment_hosts dh
         JOIN deployments d ON d.id = dh.deployment_id
         JOIN policy_versions pv ON pv.id = d.policy_version_id
         JOIN policy_sets ps ON ps.id = pv.policy_set_id
        WHERE ps.blueprint_id = $2 AND dh.host_id = ANY($1::uuid[])
        ORDER BY dh.host_id, d.policy_version_id, d.created_at DESC`, [coveredIds, blueprint.id]
    )).rows) if (r.status === 'FAILED' || r.status === 'SKIPPED') failedLastByHostVersion.add(`${r.host_id}|${r.policy_version_id}`);
  }
  // Automatic updates must not roll out rule changes: which hosts were deployed with other add-on versions or another
  // baseline version than a deployment created today would record (currentBaseVersionIdOrNull, per generated set).
  const addonsChanged = await hostsWithChangedAddons(db, currentByHost);
  const baseVersionToday = new Map<string, string | null>();
  const newestOfBase = new Map<string, string | null>();
  for (const s of sets) {
    const baseId: string | null = s.base_policy_set_id ?? null;
    if (baseId && !newestOfBase.has(baseId)) newestOfBase.set(baseId, (await newestApprovedVersion(db, baseId))?.id ?? null);
    baseVersionToday.set(s.id, baseId ? newestOfBase.get(baseId) ?? null : null);
  }
  const autoUser = blueprint.auto_update_by
    ? (await db.query(`SELECT username FROM users WHERE id = $1`, [blueprint.auto_update_by])).rows[0]?.username ?? null
    : null;

  const serverNames = names.map((name) => {
    const set = setByName.get(name);
    const versions: any[] = set?.versions ?? [];
    const setBase: string | null = set?.base_policy_set_id ?? null;
    const pick = (...statuses: string[]) => versions.find((v) => statuses.includes(v.status)) ?? null;
    const covered = coveredByName.get(name) ?? [];
    return {
      name,
      tag: tagNameFor(name),
      // baselineCurrent false: the set does not build on the blueprint's baseline yet (generate again)
      policySet: set ? { id: set.id, name: set.name, baselineCurrent: setBase === (blueprint.base_policy_set_id ?? null) } : null,
      latest: versions[0] ?? null,
      draft: pick('DRAFT'),
      pending: pick('PENDING_APPROVAL'),
      // the version a deployment would use: the newest approved or deployed one
      deployable: pick('APPROVED', 'DEPLOYED'),
      inbound: lines.filter((l) => l.toType === 'NAME' && l.toValue === name).length,
      hosts: covered.map((h) => {
        const tagged = (h.tags as string[]).includes(tagNameFor(name));
        const deployableId: string | null = pick('APPROVED', 'DEPLOYED')?.id ?? null;
        const cur = currentByHost.get(h.id);
        const stale = stalenessByHost.get(h.id);
        const rollout = rolloutStateOf({
          enabled: h.enabled, tagged, policySetId: set?.id ?? null, deployableVersionId: deployableId,
          current: cur ? {
            policySetId: cur.policy_set_id, policyVersionId: cur.policy_version_id, policySetName: cur.policy_set_name, versionNumber: cur.version_number,
            fromThisTemplate: cur.blueprint_id === blueprint.id,
            layersChanged: addonsChanged.has(h.id)
              || (set ? (cur.base_policy_version_id ?? null) !== (baseVersionToday.get(set.id) ?? null) : false)
          } : null,
          // the stored check is about one deployment; it says nothing once the host runs another one
          staleness: cur && stale && stale.deployment_id === cur.deployment_id ? stale : null
        });
        const open = deployableId ? openByHostVersion.get(`${h.id}|${deployableId}`) : null;
        return {
          id: h.id, hostname: h.hostname, mgmtIp: h.mgmt_ip, enabled: h.enabled, project: h.project,
          // false until the auto-tagging rule has run for this host (a few minutes at most, or disabled hosts)
          tagged,
          // where the host stands against the approved version, and a deployment of that version still open for it
          rollout: rollout.state, expiryProtected: heldForExpiry.has(h.id),
          rolloutReason: heldForExpiry.has(h.id) ? 'Last deployment is time-limited or was removed on expiry. Manual deployment required.' : rollout.reason,
          // left to a person by automatic updates (see rolloutStateOf); the card above treats them like any other
          runsOtherPolicy: rollout.runsOtherPolicy, rulesChanged: rollout.rulesChanged,
          openDeployment: open ? { id: open.id, status: open.status, awaitsApproval: open.awaits_approval === true } : null,
          // the newest deployment of that version failed or was cancelled for this host: automatic updates leave it alone
          lastAttemptFailed: deployableId ? failedLastByHostVersion.has(`${h.id}|${deployableId}`) : false
        };
      })
    };
  });

  const projectCheck = selected.map((project) => {
    const inProject = hostsByProject.get(project) ?? [];
    const present = new Set(inProject.map((h) => nameOfHost(h.hostname)));
    return {
      project,
      hostCount: inProject.length,
      missingNames: names.filter((n) => !present.has(n)),
      notCovered: inProject.filter((h) => !nameOfHost(h.hostname)).map((h) => h.hostname)
    };
  });

  return {
    blueprint: {
      id: blueprint.id, name: blueprint.name, description: blueprint.description, allProjects: blueprint.all_projects,
      createdAt: blueprint.created_at, updatedAt: blueprint.updated_at, generatedAt: blueprint.generated_at,
      // the list was edited after the policies were generated from it
      generatedCurrent: !!blueprint.generated_hash && blueprint.generated_hash === generationHash(lines, blueprint.base_policy_set_id),
      // the baseline every generated policy set builds on; a deployment needs an approved version of it
      base,
      // automatic updates (services/blueprint-auto-update.ts): off unless an admin turned them on
      autoUpdate: {
        enabled: blueprint.auto_update === true, maxHosts: Number(blueprint.auto_update_max_hosts ?? 20),
        by: autoUser, at: blueprint.auto_update_at ?? null,
        lastRunAt: blueprint.auto_update_last_run_at ?? null, lastResult: blueprint.auto_update_last_result ?? null
      }
    },
    // policy sets that can be a baseline: they build on nothing themselves and were not generated by this blueprint
    baseCandidates,
    lines,
    projects,
    availableProjects: [...allProjects.entries()].sort((a, b) => a[0].localeCompare(b[0])).map(([name, hostCount]) => ({ name, hostCount })),
    // server names that exist in the inventory, to pick from
    knownServerNames: [...new Set(hosts.map((h) => serverNameOf(h.hostname)))].sort(),
    serverNames,
    // when the out-of-date check (services/policy-staleness.ts) last ran; `outdated` comes from it
    stalenessCheckedAt,
    projectCheck,
    noLongerInList: sets.filter((s) => !names.includes(s.blueprint_role)).map((s) => ({ serverName: s.blueprint_role, policySetId: s.id, policySetName: s.name })),
    hostsWithoutProject: hosts.filter((h) => !h.project && nameOfHost(h.hostname)).map((h) => h.hostname)
  };
}

export async function listBlueprints(db: Queryable = pool) {
  return (await db.query(
    `SELECT b.id, b.name, b.description, b.all_projects AS "allProjects", b.updated_at AS "updatedAt", b.generated_at AS "generatedAt",
            (SELECT count(*)::int FROM project_blueprint_lines l WHERE l.blueprint_id = b.id) AS "lineCount",
            (SELECT count(*)::int FROM project_blueprint_projects g WHERE g.blueprint_id = b.id) AS "projectCount",
            (SELECT ps.name FROM policy_sets ps WHERE ps.id = b.base_policy_set_id) AS "baseName",
            (SELECT count(*)::int FROM policy_sets ps WHERE ps.blueprint_id = b.id) AS "policySetCount"
       FROM project_blueprints b ORDER BY lower(b.name)`
  )).rows;
}
