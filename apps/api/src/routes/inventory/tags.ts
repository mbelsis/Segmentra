import { Router } from 'express';
import { z } from 'zod';
import { updateSchema } from '../../lib/zod-update.js';

import { pool } from '../../db/pool.js';
import { requireAuth, requireRole } from '../../middleware/auth.js';
import { countRuleReferences } from '../../lib/rule-references.js';
import { acquireRuleGuardLock, ruleTagScopeGuard } from '../../services/tag-rule-engine.js';

export const tagsRouter = Router();
tagsRouter.use(requireAuth);

// GET endpoints are read-only and accessible to viewers
tagsRouter.get('/', requireRole('viewer', 'operator', 'approver', 'admin'), async (_req, res) => {
  const { rows } = await pool.query(`SELECT * FROM tags ORDER BY name ASC`);
  res.json({ tags: rows });
});

const tagSchema = z.object({
  name: z.string().trim().min(1, 'tag name must not be blank').max(100),
  description: z.string().optional()
});

/** Tag names are unique ignoring case ("Web" and "web" would be indistinguishable in selectors and imports). */
async function tagNameTaken(name: string, exceptId: string | null): Promise<boolean> {
  const { rows } = await pool.query(
    `SELECT 1 FROM tags WHERE lower(name) = lower($1) AND ($2::uuid IS NULL OR id <> $2::uuid) LIMIT 1`,
    [name, exceptId]
  );
  return !!rows[0];
}
const TAG_EXISTS = { error: 'tag_exists', message: 'A tag with this name already exists (tag names are compared ignoring case).' } as const;

// Write operations require operator/admin
tagsRouter.post('/', requireRole('operator', 'admin'), async (req, res) => {
  const parsed = tagSchema.safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: 'invalid_body', details: parsed.error.issues });
  if (await tagNameTaken(parsed.data.name, null)) return res.status(409).json(TAG_EXISTS);
  const { rows } = await pool.query(
    `INSERT INTO tags (name, description) VALUES ($1, $2) RETURNING *`,
    [parsed.data.name, parsed.data.description ?? null]
  );
  await pool.query(
    `INSERT INTO audit_events (actor_user_id, action, entity_type, entity_id, metadata)
     VALUES ((SELECT id FROM users WHERE username=$1 LIMIT 1), $2, $3, $4, $5)`,
    [req.auth!.username, 'TAG_CREATE', 'tag', rows[0].id, JSON.stringify({ name: parsed.data.name })]
  );

  res.status(201).json({ tag: rows[0] });
});

tagsRouter.put('/:id', requireRole('operator', 'admin'), async (req, res) => {
  const parsed = updateSchema(tagSchema).safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: 'invalid_body', details: parsed.error.issues });
  if (parsed.data.name && (await tagNameTaken(parsed.data.name, req.params.id))) return res.status(409).json(TAG_EXISTS);

  // Prevent renaming system tags
  const { rows: existing } = await pool.query(`SELECT is_system, name FROM tags WHERE id=$1`, [req.params.id]);
  if (existing[0]?.is_system && parsed.data.name && parsed.data.name !== existing[0].name) {
    return res.status(400).json({ error: 'cannot_rename_system_tag', message: `The tag "${existing[0].name}" is a system tag and cannot be renamed.` });
  }

  const renamed = !!existing[0] && !!parsed.data.name && parsed.data.name !== existing[0].name;
  const admin = Boolean(req.auth?.roles?.includes('admin'));
  let tag: any;
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    // Non-admins: tag rules match tag NAMES (has_tag, tag equals/contains/matches); a rename must not make a rule
    // assign or remove a credential-scoped tag on the hosts carrying this tag.
    let ruleGuard: Awaited<ReturnType<typeof ruleTagScopeGuard>> | null = null;
    if (renamed && !admin) {
      const carriers = (await client.query(`SELECT host_id FROM host_tags WHERE tag_id = $1`, [req.params.id])).rows.map((r: any) => String(r.host_id));
      ruleGuard = await ruleTagScopeGuard(client, { hostIds: carriers });
    }
    const { rows } = await client.query(
      `UPDATE tags
       SET name = COALESCE($2, name),
           description = COALESCE($3, description)
       WHERE id=$1
       RETURNING *`,
      [req.params.id, parsed.data.name ?? null, parsed.data.description ?? null]
    );
    if (!rows[0]) {
      await client.query('ROLLBACK');
      return res.status(404).json({ error: 'not_found' });
    }
    const blocked = ruleGuard ? await ruleGuard() : null;
    if (blocked) {
      await client.query('ROLLBACK');
      return res.status(403).json(blocked);
    }
    tag = rows[0];
    await client.query(
      `INSERT INTO audit_events (actor_user_id, action, entity_type, entity_id, metadata)
       VALUES ((SELECT id FROM users WHERE username=$1 LIMIT 1), $2, $3, $4, $5)`,
      [req.auth!.username, 'TAG_UPDATE', 'tag', req.params.id, JSON.stringify({ tagId: req.params.id, changes: parsed.data })]
    );
    await client.query('COMMIT');
  } catch (e) {
    await client.query('ROLLBACK').catch(() => {});
    throw e;
  } finally {
    client.release();
  }

  res.json({ tag });
});

tagsRouter.delete('/:id', requireRole('operator', 'admin'), async (req, res) => {
  if (!z.string().guid().safeParse(req.params.id).success) return res.status(404).json({ error: 'not_found' });
  const tagId = req.params.id.toLowerCase();
  // Prevent deleting system tags
  const { rows: existing } = await pool.query(`SELECT is_system, name FROM tags WHERE id=$1`, [tagId]);
  if (existing[0]?.is_system) {
    return res.status(400).json({ error: 'cannot_delete_system_tag', message: `The tag "${existing[0].name}" is a system tag required for platform operation and cannot be deleted.` });
  }

  const refs = await countRuleReferences('TAG', tagId);
  if (refs.total > 0) {
    return res.status(409).json({
      error: 'tag_in_use',
      message: `Tag is used as a source or destination by ${refs.policyRules} policy rule(s) and ${refs.templateRules} template rule(s). Change those rules first.`,
      usage: refs
    });
  }

  // A credential scoped to the tag would silently stop matching (hosts switch to another credential).
  const { rows: creds } = await pool.query(
    `SELECT name FROM ssh_credentials WHERE scope_type = 'TAG' AND scope_id = $1 ORDER BY name`,
    [tagId]
  );
  if (creds.length > 0) {
    return res.status(409).json({
      error: 'tag_in_use_by_ssh_credential',
      message: `SSH credential(s) ${creds.map((c: any) => `"${c.name}"`).join(', ')} are scoped to this tag. Change their scope first.`,
      credentials: creds.map((c: any) => c.name)
    });
  }

  // Tag rules that assign the tag are deleted with it (ON DELETE CASCADE): refuse instead of deleting them silently.
  const { rows: assigningRules } = await pool.query(`SELECT name FROM tag_rules WHERE tag_id = $1 ORDER BY name`, [tagId]);
  if (assigningRules.length > 0) {
    return res.status(409).json({
      error: 'tag_in_use_by_tag_rule',
      message: `Tag rule(s) ${assigningRules.map((r: any) => `"${r.name}"`).join(', ')} assign this tag. Delete or change those rules first.`,
      tagRules: assigningRules.map((r: any) => r.name)
    });
  }

  const admin = Boolean(req.auth?.roles?.includes('admin'));
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    // Non-admins: tag rules match tag NAMES (has_tag, tag equals / not_equals / matches). Taking the tag away from the
    // hosts carrying it must not make a rule assign or remove a credential-scoped tag (as for a rename, or removing
    // the tag from one host).
    let ruleGuard: Awaited<ReturnType<typeof ruleTagScopeGuard>> | null = null;
    if (!admin) {
      await acquireRuleGuardLock(client);
      const carriers = (await client.query(`SELECT host_id FROM host_tags WHERE tag_id = $1`, [tagId])).rows.map((r: any) => String(r.host_id));
      ruleGuard = await ruleTagScopeGuard(client, { hostIds: carriers });
    }
    let rowCount: number | null;
    try {
      await client.query('SAVEPOINT tag_delete');
      ({ rowCount } = await client.query(`DELETE FROM tags WHERE id=$1`, [tagId]));
      await client.query('RELEASE SAVEPOINT tag_delete');
    } catch (e: any) {
      if (e?.code === '23503') {
        await client.query('ROLLBACK');
        return res.status(409).json({ error: 'tag_in_use', message: 'Tag is referenced by policy sets or other records. Remove those references first.' });
      }
      throw e;
    }
    if (!rowCount) {
      await client.query('ROLLBACK');
      return res.status(404).json({ error: 'not_found' });
    }
    const blocked = ruleGuard ? await ruleGuard() : null;
    if (blocked) {
      await client.query('ROLLBACK');
      return res.status(403).json(blocked);
    }
    await client.query(
      `INSERT INTO audit_events (actor_user_id, action, entity_type, entity_id, metadata)
       VALUES ((SELECT id FROM users WHERE username=$1 LIMIT 1), $2, $3, $4, $5)`,
      [req.auth!.username, 'TAG_DELETE', 'tag', tagId, JSON.stringify({ tagId, name: existing[0]?.name ?? null })]
    );
    await client.query('COMMIT');
  } catch (e) {
    await client.query('ROLLBACK').catch(() => {});
    throw e;
  } finally {
    client.release();
  }

  res.json({ ok: true });
});



