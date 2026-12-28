import { appliedAt } from '../../services/deployment-applied.js';
import { Router } from 'express';
import { z } from 'zod';
import { updateSchema } from '../../lib/zod-update.js';

import { pool } from '../../db/pool.js';
import { ACTIVE_TEST_SESSION_STATUSES } from '../../services/host-lock.js';
import { requireAuth, requireRole } from '../../middleware/auth.js';
import { comparePolicyVersions, usedLinearReorderDetection } from '../../services/policy-diff.js';
import { isPolicyVersionHighRisk } from '../../services/high-risk.js';
import {
  MAX_CHANGE_SUMMARY,
  RULE_ORDER_SQL,
  inheritVersionEditors,
  lockPolicySetNextVersionNumber,
  recordPolicyVersionEditor,
  versionContentHash,
  versionReviewToken
} from '../../lib/policy-editors.js';
import { unresolvedRuleReferences } from '../../lib/rule-references.js';
import { auditRequest } from '../../services/audit.js';
import { selfApprovalAllowed } from '../../services/approval-setting.js';
import { pendingRevertsToVersion } from '../../services/deployment-expiry.js';
import { notifyPolicyVersionEvent } from '../../services/notifications.js';
import {
  interfaceNamesSchema,
  interfaceRolesSchema,
  interfaceScopeTypeSchema,
  normalizeReferenceValue,
  ruleCommentSchema,
  validateRuleSemantics
} from '../../lib/rule-validation.js';

const UUID_REGEX = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
/** Most sample hosts one impact-diff request may compile for (each host compiles both versions). */
export const MAX_IMPACT_DIFF_HOSTS = 50;

export const policyVersionsRouter = Router();
policyVersionsRouter.use(requireAuth);

// GET endpoints are read-only and accessible to viewers
policyVersionsRouter.get('/policy-sets/:id/versions', requireRole('viewer', 'operator', 'approver', 'admin'), async (req, res) => {
  const { rows } = await pool.query(
    `SELECT pv.*,
       u_created.username as created_by_username,
       u_approved.username as approved_by_username,
       u_rejected.username as rejected_by_username,
       COALESCE(act.active_host_count, 0)::int AS active_host_count
     FROM policy_versions pv
     LEFT JOIN users u_created ON u_created.id = pv.created_by
     LEFT JOIN users u_approved ON u_approved.id = pv.approved_by
     LEFT JOIN users u_rejected ON u_rejected.id = pv.rejected_by
     -- Hosts on which this version is the one currently enforced: each host's latest successful
     -- deployment (a deploy replaces the host's whole Segmentra ruleset), unless removed on expiry.
     LEFT JOIN (
       SELECT cur.policy_version_id, COUNT(*) AS active_host_count
       FROM (
         SELECT DISTINCT ON (dh.host_id) d.policy_version_id, dh.expiry_status
         FROM deployment_hosts dh
         JOIN deployments d ON d.id = dh.deployment_id
         WHERE dh.status = 'SUCCEEDED'
         ORDER BY dh.host_id, ${appliedAt('dh', 'd')} DESC
       ) cur
       WHERE cur.expiry_status IS DISTINCT FROM 'REMOVED'
       GROUP BY cur.policy_version_id
     ) act ON act.policy_version_id = pv.id
     WHERE pv.policy_set_id=$1 ORDER BY pv.version_number DESC`,
    [req.params.id]
  );
  res.json({ versions: rows });
});

const createVersionSchema = z.object({
  changeSummary: z.string().max(MAX_CHANGE_SUMMARY).optional(),
  interfaceScopeType: interfaceScopeTypeSchema.default('ALL_INTERFACES'),
  interfaceScopeRoles: interfaceRolesSchema.optional(),
  interfaceScopeNames: interfaceNamesSchema.optional()
});

/**
 * Lock the policy set row and compute the next version number inside the caller's transaction, so concurrent
 * creates/clones can't pick the same number (unique index from migration 025) and a deleted version's number is
 * never handed out again (migration 046). Returns null if the policy set does not exist.
 */
const nextVersionNumber = lockPolicySetNextVersionNumber;

/**
 * Why a version cannot be submitted: rules the API would refuse today (e.g. combined by a race, or stored before a
 * validation existed), interface scopes that match no interface (the compiler refuses them), and TAG / VLAN / HOST /
 * IoT asset references that no longer exist (the rule would silently match nothing).
 */
export async function versionSubmitProblems(
  db: { query: (text: string, params?: any[]) => Promise<{ rows: any[] }> },
  version: { id: string; interface_scope_type: string | null; interface_scope_roles: string[] | null; interface_scope_names: string[] | null }
): Promise<{ problems: string[]; ruleCount: number }> {
  const problems: string[] = [];
  const emptyScope = (type: string | null, roles: string[] | null, names: string[] | null) =>
    (type === 'INTERFACE_NAME' && !(names ?? []).length) || (type === 'INTERFACE_ROLE' && !(roles ?? []).length);
  if (emptyScope(version.interface_scope_type, version.interface_scope_roles, version.interface_scope_names)) {
    problems.push(`The policy interface scope ${version.interface_scope_type} lists no ${version.interface_scope_type === 'INTERFACE_NAME' ? 'interface names' : 'roles'}, so it matches no interface; add some or use ALL_INTERFACES`);
  }
  const { rows: rules } = await db.query(
    `SELECT * FROM policy_rules WHERE policy_version_id = $1 ORDER BY ${RULE_ORDER_SQL}`,
    [version.id]
  );
  for (const r of rules) {
    const label = `Rule #${r.order_index}`;
    for (const m of validateRuleSemantics({
      protocol: r.protocol, ports: r.ports, sourceType: r.source_type, sourceValue: r.source_value,
      direction: r.direction ?? 'IN', destinationType: r.destination_type ?? null, destinationValue: r.destination_value ?? null
    })) problems.push(`${label}: ${m}`);
    if (r.comment != null && r.comment !== '' && !ruleCommentSchema.safeParse(r.comment).success) {
      problems.push(`${label}: the comment contains characters that are not allowed (quotes, backslashes, backticks, $ or line breaks) or is longer than 255 characters`);
    }
    if (r.use_policy_interface_scope === false && emptyScope(r.interface_scope_type, r.interface_scope_roles, r.interface_scope_names)) {
      problems.push(`${label}: its interface scope ${r.interface_scope_type} lists nothing, so it matches no interface`);
    }
  }
  problems.push(...(await unresolvedRuleReferences(rules, db)));
  return { problems, ruleCount: rules.length };
}

// Write operations require operator/admin
policyVersionsRouter.post('/policy-sets/:id/versions', requireRole('operator', 'admin'), async (req, res) => {
  const parsed = createVersionSchema.safeParse(req.body ?? {});
  if (!parsed.success) return res.status(400).json({ error: 'invalid_body', details: parsed.error.issues });
  const b = parsed.data;

  const userId = req.auth!.userId;
  if (!userId) return res.status(401).json({ error: 'user_not_found' });

  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const nextVersion = await nextVersionNumber(client, req.params.id);
    if (nextVersion === null) {
      await client.query('ROLLBACK');
      return res.status(404).json({ error: 'policy_set_not_found' });
    }

    const { rows } = await client.query(
      `INSERT INTO policy_versions
        (policy_set_id, version_number, status, change_summary, created_by, interface_scope_type, interface_scope_roles, interface_scope_names)
       VALUES ($1,$2,'DRAFT',$3,$4,$5,$6,$7)
       RETURNING *`,
      [
        req.params.id,
        nextVersion,
        b.changeSummary ?? null,
        userId,
        b.interfaceScopeType,
        b.interfaceScopeRoles ?? null,
        b.interfaceScopeNames ?? null
      ]
    );
    await recordPolicyVersionEditor(client, rows[0].id, userId);
    await auditRequest(req, {
      action: 'POLICY_VERSION_CREATE', entityType: 'policy_version', entityId: rows[0].id,
      metadata: {
        policySetId: req.params.id, versionNumber: nextVersion, changeSummary: b.changeSummary ?? null,
        interfaceScope: { type: b.interfaceScopeType, roles: b.interfaceScopeRoles ?? null, names: b.interfaceScopeNames ?? null }
      }
    }, client);
    await client.query('COMMIT');
    res.status(201).json({ version: rows[0] });
  } catch (e) {
    await client.query('ROLLBACK').catch(() => {});
    throw e;
  } finally {
    client.release();
  }
});

/**
 * What else an approval of a version covers besides its own rules (lib/policy-editors.ts versionContentHash): whether
 * the set is an add-on, and the base set it builds on with the base version a deployment created now would use.
 * Columns for a query that has policy_sets as `ps`.
 */
const LAYER_COLUMNS_SQL = `
            ps.is_addon AS policy_set_is_addon,
            ps.base_policy_set_id,
            (SELECT b.name FROM policy_sets b WHERE b.id = ps.base_policy_set_id) AS base_policy_set_name,
            bv.id AS base_version_id, bv.version_number AS base_version_number,
            (SELECT COUNT(*)::int FROM policy_rules br WHERE br.policy_version_id = bv.id) AS base_rule_count`;
const LAYER_JOIN_SQL = `
     LEFT JOIN LATERAL (
       SELECT x.id, x.version_number FROM policy_versions x
        WHERE x.policy_set_id = ps.base_policy_set_id AND x.status IN ('APPROVED', 'DEPLOYED')
        ORDER BY x.version_number DESC LIMIT 1
     ) bv ON true`;

/**
 * List all policy versions pending approval, with policy set and creator info.
 * Must be defined BEFORE the :versionId param route to avoid shadowing.
 */
policyVersionsRouter.get('/policy-versions/pending-approval', requireRole('approver', 'admin'), async (req, res) => {
  const { rows } = await pool.query(
    `SELECT pv.id, pv.version_number, pv.status, pv.change_summary, pv.is_high_risk,
            pv.created_at, pv.submitted_at,
            pv.interface_scope_type, pv.interface_scope_roles, pv.interface_scope_names,
            pv.policy_set_id,
            ps.name AS policy_set_name, ps.scope_type AS policy_set_scope_type,
            ps.scope_tag_id, ps.scope_vlan_id,
            (SELECT t.name FROM tags t WHERE t.id = ps.scope_tag_id) AS scope_tag_name,
            (SELECT vl.name FROM vlans vl WHERE vl.id = ps.scope_vlan_id) AS scope_vlan_name,
            (SELECT COUNT(*)::int FROM policy_set_hosts psh WHERE psh.policy_set_id = ps.id) AS scope_host_count,${LAYER_COLUMNS_SQL},
            pv.submission_note,
            u.username AS created_by_username, u.display_name AS created_by_display_name,
            su.username AS submitted_by_username, su.display_name AS submitted_by_display_name,
            (SELECT COUNT(*)::int FROM policy_rules pr WHERE pr.policy_version_id = pv.id) AS rule_count,
            -- the reader created, submitted or edited it: needs another approver, unless self-approval is allowed
            (pv.created_by = $1 OR pv.submitted_by = $1
             OR EXISTS (SELECT 1 FROM policy_version_editors e WHERE e.policy_version_id = pv.id AND e.user_id = $1)) AS own_change
     FROM policy_versions pv
     JOIN policy_sets ps ON ps.id = pv.policy_set_id${LAYER_JOIN_SQL}
     LEFT JOIN users u ON u.id = pv.created_by
     LEFT JOIN users su ON su.id = pv.submitted_by
     WHERE pv.status = 'PENDING_APPROVAL'
     ORDER BY pv.submitted_at ASC`,
    [req.auth!.userId ?? null]
  );
  // What the approver is shown, as one value: approve sends it back as expectedReviewToken.
  for (const v of rows) v.review_token = await versionReviewToken(pool, v.id);
  res.json({ versions: rows, allowSelfApproval: await selfApprovalAllowed() });
});

// Whether the author of a change may approve it (services/approval-setting.ts). Every signed-in user may read it:
// authors and approvers need to know who can approve; only an admin changes it (PUT /api/admin/approval-setting).
policyVersionsRouter.get('/policy-versions/approval-setting', requireRole('viewer', 'operator', 'approver', 'admin'), async (_req, res) => {
  res.json({ allowSelfApproval: await selfApprovalAllowed() });
});

// The versions I sent for approval and what became of them (the author's "inbox"): pending, approved or rejected, with who
// decided, when and why. Shown on the dashboard so the author does not have to open each policy set to find out.
policyVersionsRouter.get('/policy-versions/my-requests', requireRole('viewer', 'operator', 'approver', 'admin'), async (req, res) => {
  const { rows } = await pool.query(
    `SELECT pv.id, pv.version_number, pv.status, pv.policy_set_id, ps.name AS policy_set_name,
            pv.submitted_at, pv.submission_note,
            au.username AS approved_by_username, pv.approved_at,
            ru.username AS rejected_by_username, pv.rejected_at, pv.rejection_reason,
            -- a rejected version no longer needs action when a newer version of the same policy set is already
            -- waiting, approved or deployed
            (pv.status = 'REJECTED' AND EXISTS (
               SELECT 1 FROM policy_versions nv
                WHERE nv.policy_set_id = pv.policy_set_id AND nv.version_number > pv.version_number
                  AND nv.status IN ('PENDING_APPROVAL', 'APPROVED', 'DEPLOYED')
            )) AS superseded
       FROM policy_versions pv
       JOIN policy_sets ps ON ps.id = pv.policy_set_id
       LEFT JOIN users au ON au.id = pv.approved_by
       LEFT JOIN users ru ON ru.id = pv.rejected_by
      WHERE pv.submitted_by = $1 AND pv.submitted_at > now() - interval '30 days'
        AND pv.status IN ('PENDING_APPROVAL', 'APPROVED', 'REJECTED', 'DEPLOYED')
      ORDER BY GREATEST(pv.submitted_at, COALESCE(pv.approved_at, pv.submitted_at), COALESCE(pv.rejected_at, pv.submitted_at)) DESC
      LIMIT 25`,
    [req.auth!.userId]
  );
  res.json({ requests: rows });
});

policyVersionsRouter.get('/policy-versions/:versionId', requireRole('viewer', 'operator', 'approver', 'admin'), async (req, res) => {
  const { rows } = await pool.query(
    `SELECT pv.*,${LAYER_COLUMNS_SQL}
       FROM policy_versions pv JOIN policy_sets ps ON ps.id = pv.policy_set_id${LAYER_JOIN_SQL}
      WHERE pv.id=$1`,
    [req.params.versionId]
  );
  if (!rows[0]) return res.status(404).json({ error: 'not_found' });
  if (rows[0].status === 'PENDING_APPROVAL') rows[0].review_token = await versionReviewToken(pool, rows[0].id);
  res.json({ version: rows[0] });
});

policyVersionsRouter.put('/policy-versions/:versionId', requireRole('operator', 'admin'), async (req, res) => {
  const parsed = updateSchema(createVersionSchema).safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: 'invalid_body', details: parsed.error.issues });
  const b = parsed.data;
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const cur = await client.query(
      `SELECT * FROM policy_versions WHERE id=$1 AND (status='DRAFT' OR status='REJECTED') FOR UPDATE`,
      [req.params.versionId]
    );
    if (!cur.rows[0]) {
      await client.query('ROLLBACK');
      return res.status(404).json({ error: 'not_found_or_not_editable' });
    }
    const { rows } = await client.query(
      `UPDATE policy_versions
       SET change_summary = COALESCE($2, change_summary),
           interface_scope_type = COALESCE($3, interface_scope_type),
           interface_scope_roles = COALESCE($4, interface_scope_roles),
           interface_scope_names = COALESCE($5, interface_scope_names)
       WHERE id=$1
       RETURNING *`,
      [req.params.versionId, b.changeSummary ?? null, b.interfaceScopeType ?? null, b.interfaceScopeRoles ?? null, b.interfaceScopeNames ?? null]
    );
    await recordPolicyVersionEditor(client, rows[0].id, req.auth!.userId);
    const fields = ['change_summary', 'interface_scope_type', 'interface_scope_roles', 'interface_scope_names'];
    const changed = fields.filter((f) => JSON.stringify(cur.rows[0][f] ?? null) !== JSON.stringify(rows[0][f] ?? null));
    await auditRequest(req, {
      action: 'POLICY_VERSION_UPDATE', entityType: 'policy_version', entityId: rows[0].id,
      metadata: {
        policySetId: rows[0].policy_set_id, versionNumber: rows[0].version_number, fields: changed,
        old: Object.fromEntries(changed.map((f) => [f, cur.rows[0][f] ?? null])),
        new: Object.fromEntries(changed.map((f) => [f, rows[0][f] ?? null]))
      }
    }, client);
    await client.query('COMMIT');
    res.json({ version: rows[0] });
  } catch (e) {
    await client.query('ROLLBACK').catch(() => {});
    throw e;
  } finally {
    client.release();
  }
});

/**
 * Who asked for the approval, when, why, and (for approve/reject) who decided and when. Written into every approval
 * audit event so the trail reads without joining other tables.
 */
async function approvalTrail(
  db: { query: (text: string, params?: any[]) => Promise<{ rows: any[] }> },
  version: any
): Promise<Record<string, unknown>> {
  const { rows } = await db.query(
    `SELECT ps.name AS policy_set_name,
            (SELECT username FROM users WHERE id = $2) AS requested_by,
            (SELECT username FROM users WHERE id = $3) AS created_by
       FROM policy_sets ps WHERE ps.id = $1`,
    [version.policy_set_id, version.submitted_by, version.created_by]
  );
  return {
    policySet: rows[0]?.policy_set_name ?? null,
    versionNumber: version.version_number,
    createdBy: rows[0]?.created_by ?? null,
    requestedBy: rows[0]?.requested_by ?? null,
    requestedAt: version.submitted_at ?? null,
    reason: version.submission_note ?? null,
  };
}

policyVersionsRouter.post('/policy-versions/:versionId/submit-approval', requireRole('operator', 'admin'), async (req, res) => {
  const userId = req.auth!.userId;
  const noteParse = z.object({ reason: z.string().trim().max(1000).optional(), allowEmpty: z.boolean().optional() }).safeParse(req.body ?? {});
  if (!noteParse.success) return res.status(400).json({ error: 'invalid_body', message: 'The reason can be at most 1000 characters' });
  const submissionNote = noteParse.data.reason ? noteParse.data.reason : null;

  const client = await pool.connect();
  let rows: any[] = [];
  let previousStatus: string | null = null;
  let isHighRisk = false;
  let refusal: { status: number; body: Record<string, unknown> } | null = null;
  try {
    await client.query('BEGIN');
    const prev = await client.query(`SELECT * FROM policy_versions WHERE id=$1 FOR UPDATE`, [req.params.versionId]);
    previousStatus = prev.rows[0]?.status ?? null;
    if (previousStatus === 'DRAFT' || previousStatus === 'REJECTED') {
      // Rules cannot change while the version row is locked, so what is checked here is what gets submitted.
      const { problems, ruleCount } = await versionSubmitProblems(client, prev.rows[0]);
      if (problems.length) {
        refusal = {
          status: 400,
          body: { error: 'version_not_submittable', message: `This version cannot be submitted: ${problems.join('; ')}`, details: problems }
        };
      } else if (ruleCount === 0 && noteParse.data.allowEmpty !== true) {
        refusal = {
          status: 400,
          body: {
            error: 'empty_version',
            message: 'This version has no rules: deploying it leaves only the default deny and the SSH baseline on the hosts. Submit again with allowEmpty: true if that is intended.'
          }
        };
      } else {
        isHighRisk = await isPolicyVersionHighRisk({ policyVersionId: req.params.versionId, db: client });
        // A resubmitted version starts a new review: earlier rejection/approval fields are cleared (the audit log
        // keeps the history), so the row never shows a rejection next to a later approval.
        const upd = await client.query(
          `UPDATE policy_versions
           SET status='PENDING_APPROVAL', submitted_at=now(), submitted_by=$3, is_high_risk=$2, submission_note=$4,
               rejection_reason=NULL, rejected_by=NULL, rejected_at=NULL,
               approved_by=NULL, approved_at=NULL, approved_rules_hash=NULL
           WHERE id=$1
           RETURNING *`,
          [req.params.versionId, isHighRisk, userId, submissionNote]
        );
        rows = upd.rows;
        // In the same transaction: a submission is never stored without its audit event.
        await client.query(
          `INSERT INTO audit_events (actor_user_id, action, entity_type, entity_id, metadata)
           VALUES ($1,'POLICY_SUBMIT','policy_version',$2,$3)`,
          [userId, req.params.versionId, { by: req.auth!.username, resubmitted: previousStatus === 'REJECTED', isHighRisk, ...(await approvalTrail(client, rows[0])) }]
        );
      }
    }
    await client.query(refusal ? 'ROLLBACK' : 'COMMIT');
  } catch (e) {
    await client.query('ROLLBACK').catch(() => {});
    throw e;
  } finally {
    client.release();
  }
  if (refusal) return res.status(refusal.status).json(refusal.body);
  if (!rows[0]) return res.status(404).json({ error: 'not_found_or_not_submittable' });
  const resubmitted = previousStatus === 'REJECTED';
  notifyPolicyVersionEvent('POLICY_SUBMITTED', req.params.versionId, { submittedBy: req.auth!.username, submittedAt: rows[0].submitted_at, resubmitted, ...(submissionNote ? { reason: submissionNote } : {}) });
  res.json({ version: rows[0] });
});

policyVersionsRouter.post(
  '/policy-versions/:versionId/approve',
  requireRole('approver', 'admin'),
  async (req, res) => {
    const approverId = req.auth!.userId;
    if (!approverId) return res.status(401).json({ error: 'user_not_found' });

    const bodyParse = z.object({
      expectedSubmittedAt: z.string().datetime({ offset: true }).optional(),
      expectedReviewToken: z.string().regex(/^[0-9a-f]{64}$/).optional()
    }).safeParse(req.body ?? {});
    if (!bodyParse.success) {
      return res.status(400).json({ error: 'invalid_body', message: 'expectedSubmittedAt must be an ISO 8601 date-time (the submitted_at of the version you reviewed); expectedReviewToken must be the review_token of the version you reviewed' });
    }
    const expectedSubmittedAt = bodyParse.data.expectedSubmittedAt ? new Date(bodyParse.data.expectedSubmittedAt) : null;
    const expectedReviewToken = bodyParse.data.expectedReviewToken ?? null;

    const client = await pool.connect();
    let rows: any[] = [];
    let isHighRisk = false;
    let selfApproved = false;
    let trail: Record<string, unknown> = {};
    let refusal: { status: number; body: Record<string, unknown> } | null = null;
    try {
      await client.query('BEGIN');
      // The policy set first, then the version: the order every writer uses (a set update holds the set and then
      // records editors on its versions). Held to the end, so scope, base and add-on switch cannot change between
      // the review-token check and the stored approval.
      await client.query(
        `SELECT ps.id FROM policy_sets ps JOIN policy_versions pv ON pv.policy_set_id = ps.id WHERE pv.id = $1 FOR SHARE OF ps`,
        [req.params.versionId]
      );
      const vRes = await client.query(
        `SELECT pv.*,
                EXISTS (SELECT 1 FROM policy_version_editors e WHERE e.policy_version_id = pv.id AND e.user_id = $2) AS is_editor
         FROM policy_versions pv WHERE id=$1 FOR UPDATE`,
        [req.params.versionId, approverId]
      );
      const v = vRes.rows[0];
      isHighRisk = v?.is_high_risk === true;
      selfApproved = !!v && (v.created_by === approverId || v.submitted_by === approverId || v.is_editor === true);
      if (!v) {
        refusal = { status: 404, body: { error: 'not_found' } };
      } else if (selfApproved && !(await selfApprovalAllowed(client))) {
        // Separation of duties: the approver must not have created, edited or submitted this version, unless an
        // admin turned that off for a small team (read here, in the approval's own transaction)
        refusal = {
          status: 403,
          body: {
            error: 'cannot_approve_own_changes',
            message: 'You cannot approve a policy version that you created, edited or submitted. A different approver is required for separation of duties.'
          }
        };
      } else if (v.status !== 'PENDING_APPROVAL') {
        refusal = { status: 404, body: { error: 'not_found_or_not_approvable' } };
      } else if (
        expectedSubmittedAt &&
        (!v.submitted_at || Math.abs(new Date(v.submitted_at).getTime() - expectedSubmittedAt.getTime()) >= 1)
      ) {
        // Approval is bound to the submission that was reviewed: after a reject, edit and resubmit, an approve
        // clicked on the old page must not approve the new content.
        refusal = {
          status: 409,
          body: {
            error: 'version_changed',
            message: 'This version was resubmitted after you opened it. Reload it and review the current rules before approving.',
            submittedAt: v.submitted_at
          }
        };
      } else if (expectedReviewToken && (await versionReviewToken(client, req.params.versionId)) !== expectedReviewToken) {
        // Also bound to what was on the approver's screen besides the rules: the policy set's scope, its base set
        // and the add-on switch can change while a version waits (PUT /policy-sets/:id).
        refusal = {
          status: 409,
          body: {
            error: 'version_changed',
            message: 'This version or its policy set (scope, base policy or add-on setting) changed after you opened it. Reload it and review the current state before approving.'
          }
        };
      } else {
        const hash = await versionContentHash(client, req.params.versionId);
        const upd = await client.query(
          `UPDATE policy_versions pv
           SET status='APPROVED', approved_by=$2, approved_at=now(), approved_rules_hash=$3
           WHERE pv.id=$1 AND pv.status='PENDING_APPROVAL'
           RETURNING *`,
          [req.params.versionId, approverId, hash]
        );
        rows = upd.rows;
        if (!rows[0]) refusal = { status: 404, body: { error: 'not_found_or_not_approvable' } };
        else {
          // In the same transaction: an approval is never stored without its audit event.
          trail = await approvalTrail(client, rows[0]);
          await client.query(
            `INSERT INTO audit_events (actor_user_id, action, entity_type, entity_id, metadata)
             VALUES ($1,'POLICY_APPROVE','policy_version',$2,$3)`,
            [approverId, req.params.versionId, { by: req.auth!.username, isHighRisk, ...(selfApproved ? { selfApproved: true } : {}), decision: 'APPROVED', decidedBy: req.auth!.username, decidedAt: rows[0].approved_at, contentHash: rows[0].approved_rules_hash, submittedAt: rows[0].submitted_at, ...trail }]
          );
        }
      }
      await client.query(refusal ? 'ROLLBACK' : 'COMMIT');
    } catch (e) {
      await client.query('ROLLBACK').catch(() => {});
      throw e;
    } finally {
      client.release();
    }
    if (refusal) return res.status(refusal.status).json(refusal.body);
    notifyPolicyVersionEvent('POLICY_APPROVED', req.params.versionId, {
      approvedBy: req.auth!.username, approvedAt: rows[0].approved_at, requestedBy: trail.requestedBy, requestedAt: trail.requestedAt,
      ...(trail.reason ? { requestReason: trail.reason } : {}),
    });
    res.json({ version: rows[0] });
  }
);

policyVersionsRouter.post(
  '/policy-versions/:versionId/reject',
  requireRole('approver', 'admin'),
  async (req, res) => {
    const body = z.object({ reason: z.string().min(1) }).safeParse(req.body);
    if (!body.success) return res.status(400).json({ error: 'invalid_body' });
    const approverId = req.auth!.userId;
    if (!approverId) return res.status(401).json({ error: 'user_not_found' });

    const client = await pool.connect();
    let rows: any[] = [];
    let trail: Record<string, unknown> = {};
    try {
      await client.query('BEGIN');
      ({ rows } = await client.query(
        `UPDATE policy_versions
         SET status='REJECTED', rejected_by=$2, rejected_at=now(), rejection_reason=$3
         WHERE id=$1 AND status='PENDING_APPROVAL'
         RETURNING *`,
        [req.params.versionId, approverId, body.data.reason]
      ));
      if (rows[0]) {
        trail = await approvalTrail(client, rows[0]);
        await client.query(
          `INSERT INTO audit_events (actor_user_id, action, entity_type, entity_id, metadata)
           VALUES ($1,'POLICY_REJECT','policy_version',$2,$3)`,
          [approverId, req.params.versionId, { by: req.auth!.username, decision: 'REJECTED', decidedBy: req.auth!.username, decidedAt: rows[0].rejected_at, rejectionReason: body.data.reason, ...trail }]
        );
      }
      await client.query('COMMIT');
    } catch (e) {
      await client.query('ROLLBACK').catch(() => {});
      throw e;
    } finally {
      client.release();
    }
    if (!rows[0]) return res.status(404).json({ error: 'not_found_or_not_rejectable' });
    // `reason` stays the rejection reason (as before); the author's own reason is requestReason
    notifyPolicyVersionEvent('POLICY_REJECTED', req.params.versionId, {
      rejectedBy: req.auth!.username, rejectedAt: rows[0].rejected_at, reason: body.data.reason, requestedBy: trail.requestedBy, requestedAt: trail.requestedAt,
      ...(trail.reason ? { requestReason: trail.reason } : {}),
    });
    res.json({ version: rows[0] });
  }
);

policyVersionsRouter.post('/policy-versions/:versionId/clone', requireRole('operator', 'admin'), async (req, res) => {
  const userId = req.auth!.userId;
  if (!userId) return res.status(401).json({ error: 'user_not_found' });

  const client = await pool.connect();
  try {
    await client.query('BEGIN');

    // Get the source version
    const sourceVersionRes = await client.query(`SELECT * FROM policy_versions WHERE id=$1`, [req.params.versionId]);
    if (!sourceVersionRes.rows[0]) {
      await client.query('ROLLBACK');
      return res.status(404).json({ error: 'not_found' });
    }
    let sourceVersion = sourceVersionRes.rows[0];

    // Get the next version number for this policy set (locks the policy set row)
    const nextVersion = await nextVersionNumber(client, sourceVersion.policy_set_id);
    if (nextVersion === null) {
      await client.query('ROLLBACK');
      return res.status(404).json({ error: 'policy_set_not_found' });
    }
    // Hold the source against rule edits and status changes until the clone is committed (rule writers lock the
    // version row FOR UPDATE), so the copied rules and the inherited editors belong together.
    const lockedSource = await client.query(`SELECT * FROM policy_versions WHERE id=$1 FOR SHARE`, [req.params.versionId]);
    if (!lockedSource.rows[0]) {
      await client.query('ROLLBACK');
      return res.status(404).json({ error: 'not_found' });
    }
    sourceVersion = lockedSource.rows[0];

    // Create new version with same settings but new version number
    const newVersionRes = await client.query(
      `INSERT INTO policy_versions
        (policy_set_id, version_number, status, change_summary, created_by, interface_scope_type, interface_scope_roles, interface_scope_names)
       VALUES ($1,$2,'DRAFT',$3,$4,$5,$6,$7)
       RETURNING *`,
      [
        sourceVersion.policy_set_id,
        nextVersion,
        sourceVersion.change_summary,
        userId,
        sourceVersion.interface_scope_type,
        sourceVersion.interface_scope_roles,
        sourceVersion.interface_scope_names
      ]
    );
    const newVersion = newVersionRes.rows[0];
    await recordPolicyVersionEditor(client, newVersion.id, userId);
    // Separation of duties: a source that was never approved is still its authors' own work, so whoever created,
    // edited or submitted it may not approve the clone either.
    const inheritedEditors = await inheritVersionEditors(client, sourceVersion.id, newVersion.id);

    // Clone all rules from source version
    const sourceRulesRes = await client.query(
      `SELECT order_index, direction, action, protocol, ports, source_type, source_value, log_mode, comment,
              use_policy_interface_scope, interface_scope_type, interface_scope_roles, interface_scope_names,
              destination_type, destination_value, source_same_project
       FROM policy_rules WHERE policy_version_id=$1 ORDER BY ${RULE_ORDER_SQL}`,
      [req.params.versionId]
    );

    for (const rule of sourceRulesRes.rows) {
      await client.query(
        `INSERT INTO policy_rules
          (policy_version_id, order_index, direction, action, protocol, ports, source_type, source_value, log_mode, comment,
           use_policy_interface_scope, interface_scope_type, interface_scope_roles, interface_scope_names,
           destination_type, destination_value, source_same_project)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17)`,
        [
          newVersion.id,
          rule.order_index,
          rule.direction,
          rule.action,
          rule.protocol,
          rule.ports,
          rule.source_type,
          normalizeReferenceValue(rule.source_type, rule.source_value),
          rule.log_mode,
          rule.comment,
          rule.use_policy_interface_scope,
          rule.interface_scope_type,
          rule.interface_scope_roles,
          rule.interface_scope_names,
          rule.destination_type,
          normalizeReferenceValue(rule.destination_type, rule.destination_value),
          rule.source_type === 'TAG' && rule.source_same_project === true
        ]
      );
    }

    // Log audit event
    await client.query(
      `INSERT INTO audit_events (actor_user_id, action, entity_type, entity_id, metadata)
       VALUES ($1,'POLICY_CLONE','policy_version',$2,$3)`,
      [userId, newVersion.id, {
        by: req.auth!.username, cloned_from: req.params.versionId, source_version_number: sourceVersion.version_number,
        source_status: sourceVersion.status, inherited_editors: inheritedEditors
      }]
    );

    await client.query('COMMIT');
    res.status(201).json({ version: newVersion });
  } catch (e) {
    await client.query('ROLLBACK').catch(() => {});
    throw e;
  } finally {
    client.release();
  }
});

policyVersionsRouter.get('/policy-versions/:versionId/diff', requireRole('viewer', 'operator', 'approver', 'admin'), async (req, res) => {
  const from = String(req.query.fromVersionId ?? '');
  if (!from) return res.status(400).json({ error: 'missing_fromVersionId' });

  const [a, b] = await Promise.all([
    pool.query(`SELECT * FROM policy_versions WHERE id=$1`, [from]),
    pool.query(`SELECT * FROM policy_versions WHERE id=$1`, [req.params.versionId])
  ]);
  if (!a.rows[0] || !b.rows[0]) return res.status(404).json({ error: 'not_found' });

  const [aRules, bRules] = await Promise.all([
    pool.query(
      `SELECT order_index, direction, action, protocol, ports, source_type, source_value, source_same_project, destination_type, destination_value, log_mode, comment,
              use_policy_interface_scope, interface_scope_type, interface_scope_roles, interface_scope_names
       FROM policy_rules WHERE policy_version_id=$1 ORDER BY ${RULE_ORDER_SQL}`,
      [from]
    ),
    pool.query(
      `SELECT order_index, direction, action, protocol, ports, source_type, source_value, source_same_project, destination_type, destination_value, log_mode, comment,
              use_policy_interface_scope, interface_scope_type, interface_scope_roles, interface_scope_names
       FROM policy_rules WHERE policy_version_id=$1 ORDER BY ${RULE_ORDER_SQL}`,
      [req.params.versionId]
    )
  ]);

  res.json({
    from: a.rows[0],
    to: b.rows[0],
    rulesFrom: aRules.rows,
    rulesTo: bRules.rows
  });
});

// Delete a DRAFT or REJECTED policy version
policyVersionsRouter.delete('/policy-versions/:versionId', requireRole('operator', 'admin'), async (req, res) => {
  const { rows } = await pool.query(`SELECT status, policy_set_id FROM policy_versions WHERE id=$1`, [req.params.versionId]);
  if (!rows[0]) return res.status(404).json({ error: 'not_found' });

  if (rows[0].status !== 'DRAFT' && rows[0].status !== 'REJECTED') {
    return res.status(400).json({
      error: 'cannot_delete',
      message: `Only DRAFT or REJECTED versions can be deleted. This version is ${rows[0].status}. Use archive instead.`
    });
  }

  // Delete atomically only if still DRAFT/REJECTED and no policy test of it is live (rules AND test sessions cascade:
  // deleting a live session would leave its host in log-only test mode with nothing left to restore it).
  // The version row is locked first (FOR UPDATE): a concurrent test start inserting a session takes a FOR KEY SHARE
  // lock on it through the foreign key, so it either committed before we look (and is seen) or waits and then fails.
  const client = await pool.connect();
  let refusal: { status: number; body: Record<string, unknown> } | null = null;
  try {
    await client.query('BEGIN');
    const locked = await client.query(
      `SELECT status FROM policy_versions WHERE id = $1 FOR UPDATE`,
      [req.params.versionId]
    );
    if (!locked.rows[0] || !['DRAFT', 'REJECTED'].includes(locked.rows[0].status)) {
      refusal = { status: 409, body: { error: 'cannot_delete', message: 'The version changed state and can no longer be deleted.' } };
    } else {
      const live = await client.query(
        `SELECT COUNT(*)::int AS n FROM policy_test_sessions WHERE policy_version_id = $1 AND status = ANY($2::text[])`,
        [req.params.versionId, [...ACTIVE_TEST_SESSION_STATUSES]]
      );
      if (live.rows[0].n > 0) {
        refusal = {
          status: 409,
          body: {
            error: 'policy_test_active',
            message: `This version has ${live.rows[0].n} policy test session(s) still running. Stop them (so the hosts' original rules are restored) before deleting the version.`
          }
        };
      } else {
        await client.query(`DELETE FROM policy_versions WHERE id = $1`, [req.params.versionId]);
        // In the transaction: no deletion without its audit event.
        await client.query(
          `INSERT INTO audit_events (actor_user_id, action, entity_type, entity_id, metadata)
           VALUES ((SELECT id FROM users WHERE username=$1 LIMIT 1), 'POLICY_VERSION_DELETE', 'policy_version', $2, $3)`,
          [req.auth!.username, req.params.versionId, JSON.stringify({ status: locked.rows[0].status })]
        );
      }
    }
    await client.query(refusal ? 'ROLLBACK' : 'COMMIT');
  } catch (e) {
    await client.query('ROLLBACK').catch(() => {});
    throw e;
  } finally {
    client.release();
  }
  if (refusal) return res.status(refusal.status).json(refusal.body);

  res.json({ ok: true });
});

// Archive a policy version (APPROVED, DEPLOYED, or PENDING_APPROVAL)
policyVersionsRouter.post('/policy-versions/:versionId/archive', requireRole('operator', 'admin'), async (req, res) => {
  // A temporary deployment with expiry action REVERT would put this version back on some hosts when it expires; an
  // archived version cannot be deployed, so the revert would be skipped and the expired policy would stay.
  const cur = await pool.query(`SELECT status FROM policy_versions WHERE id = $1`, [req.params.versionId]);
  if (cur.rows[0] && ['APPROVED', 'DEPLOYED'].includes(cur.rows[0].status)) {
    const pending = await pendingRevertsToVersion(req.params.versionId);
    if (pending.length > 0) {
      const list = pending.map((d) => `${d.id} (expires ${new Date(d.expires_at).toISOString()})`).join(', ');
      return res.status(409).json({
        error: 'version_needed_for_revert',
        message: `This version cannot be archived: the REVERT action for deployment ${list} needs this main, baseline or add-on version. Wait for the revert to finish or change the plan first.`,
        deploymentIds: pending.map((d) => d.id)
      });
    }
  }
  const client = await pool.connect();
  let archived: any = null;
  try {
    await client.query('BEGIN');
    // The prior status comes from the row locked in the CTE (RETURNING alone would only ever say ARCHIVED).
    const { rows } = await client.query(
      `WITH prev AS (SELECT id, status FROM policy_versions WHERE id = $1 FOR UPDATE)
       UPDATE policy_versions pv SET status = 'ARCHIVED'
         FROM prev
        WHERE pv.id = prev.id AND prev.status IN ('APPROVED', 'DEPLOYED', 'PENDING_APPROVAL')
       RETURNING pv.*, prev.status AS previous_status`,
      [req.params.versionId]
    );
    if (rows[0]) {
      const { previous_status: previousStatus, ...version } = rows[0];
      await client.query(
        `INSERT INTO audit_events (actor_user_id, action, entity_type, entity_id, metadata)
         VALUES ((SELECT id FROM users WHERE username=$1 LIMIT 1), 'POLICY_VERSION_ARCHIVE', 'policy_version', $2, $3)`,
        [req.auth!.username, req.params.versionId, JSON.stringify({ previousStatus })]
      );
      archived = version;
    }
    await client.query('COMMIT');
  } catch (e) {
    await client.query('ROLLBACK').catch(() => {});
    throw e;
  } finally {
    client.release();
  }
  if (!archived) return res.status(404).json({ error: 'not_found_or_not_archivable', message: 'Only APPROVED, DEPLOYED, or PENDING_APPROVAL versions can be archived.' });

  res.json({ version: archived });
});

/**
 * Get semantic diff between two policy versions for sample hosts
 * POST /policy-versions/:candidateVersionId/impact-diff
 * Body: { currentVersionId: string, hostIds: string[] }
 */
policyVersionsRouter.post('/policy-versions/:candidateVersionId/impact-diff', requireRole('viewer', 'operator', 'approver', 'admin'), async (req, res) => {
  const { currentVersionId, hostIds } = req.body ?? {};
  const candidateVersionId = req.params.candidateVersionId;

  if (
    typeof currentVersionId !== 'string' || !UUID_REGEX.test(currentVersionId) || !UUID_REGEX.test(candidateVersionId) ||
    !Array.isArray(hostIds) || hostIds.length === 0 || hostIds.length > MAX_IMPACT_DIFF_HOSTS ||
    !hostIds.every((h: unknown) => typeof h === 'string' && UUID_REGEX.test(h))
  ) {
    return res.status(400).json({
      error: 'invalid_body',
      message: `Send currentVersionId (uuid) and hostIds (1-${MAX_IMPACT_DIFF_HOSTS} host uuids).`
    });
  }

  try {
    const diffResults = await comparePolicyVersions({
      currentVersionId,
      candidateVersionId,
      hostIds
    });

    // Very large versions are compared with a linear-space method (policy-diff.ts stableOrderKeys); say so.
    const linear = usedLinearReorderDetection(diffResults);
    res.json({
      diff: diffResults,
      reorderMethod: linear ? 'lis' : 'lcs',
      ...(linear
        ? { message: 'These versions are too large for the detailed order comparison, so reordered rules were found with a faster method: the number of reordered rules is the same, but which of several equally moved rules is listed may differ.' }
        : {})
    });
  } catch (error: any) {
    // eslint-disable-next-line no-console
    console.error('[impact-diff] failed:', error?.message ?? error);
    res.status(500).json({ error: 'diff_failed', message: error?.name === 'CompileError' ? String(error.message) : 'The impact analysis failed.' });
  }
});


