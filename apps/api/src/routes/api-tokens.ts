import { Router } from 'express';
import { z } from 'zod';

import { pool } from '../db/pool.js';
import { requireAuth, requireSession } from '../middleware/auth.js';
import { API_TOKEN_DEFAULT_DAYS, API_TOKEN_MAX_DAYS, API_TOKENS_PER_USER, generateApiToken } from '../services/api-tokens.js';
import { auditRequest } from '../services/audit.js';

/**
 * Personal API tokens, mounted at /api/auth/tokens. Every route needs a signed-in session (never an API token).
 *   GET    /            my tokens (admins: ?all=true lists every user's)
 *   POST   /            create one; the token is in this response only
 *   DELETE /:id         revoke mine (admins: anyone's)
 * Only local users can create tokens: a directory user's access is bounded by the short LDAP session lifetime, and a
 * token would outlive their removal from the directory.
 */
export const apiTokensRouter = Router();
apiTokensRouter.use(requireAuth, requireSession);

const LIST_COLUMNS = `t.id, t.name, t.token_prefix AS "tokenPrefix", t.scope, t.created_at AS "createdAt", t.expires_at AS "expiresAt",
  t.last_used_at AS "lastUsedAt", t.revoked_at AS "revokedAt", u.username`;

apiTokensRouter.get('/', async (req, res) => {
  const all = req.query.all === 'true' && req.auth!.roles.includes('admin');
  const { rows } = await pool.query(
    `SELECT ${LIST_COLUMNS}
       FROM api_tokens t JOIN users u ON u.id = t.user_id
      WHERE ($1::boolean OR t.user_id = $2)
      ORDER BY (t.revoked_at IS NULL AND t.expires_at > now()) DESC, t.created_at DESC
      LIMIT 500`,
    [all, req.auth!.userId]
  );
  return res.json({ tokens: rows });
});

const createSchema = z.object({
  name: z.string().trim().min(1).max(100),
  scope: z.enum(['full', 'read_only']).optional().default('full'),
  expiresInDays: z.number().int().min(1).max(API_TOKEN_MAX_DAYS).optional().default(API_TOKEN_DEFAULT_DAYS),
});

apiTokensRouter.post('/', async (req, res) => {
  const parsed = createSchema.safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: 'invalid_body', details: parsed.error.issues });
  const { name, scope, expiresInDays } = parsed.data;
  const userId = req.auth!.userId;

  const user = await pool.query(`SELECT password_hash IS NOT NULL AS local FROM users WHERE id=$1`, [userId]);
  if (!user.rows[0]?.local) {
    return res.status(403).json({ error: 'ldap_user_cannot_create_token', message: 'API tokens are available to local users only' });
  }

  const { token, hash, prefix } = generateApiToken();
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    // Serialises concurrent creates of one user, so the limit holds.
    await client.query(`SELECT id FROM users WHERE id=$1 FOR UPDATE`, [userId]);
    const active = await client.query(
      `SELECT count(*)::int AS n FROM api_tokens WHERE user_id=$1 AND revoked_at IS NULL AND expires_at > now()`,
      [userId]
    );
    if (active.rows[0].n >= API_TOKENS_PER_USER) {
      await client.query('ROLLBACK');
      return res.status(409).json({ error: 'too_many_tokens', message: `at most ${API_TOKENS_PER_USER} active API tokens per user; revoke one first` });
    }
    const ins = await client.query(
      `INSERT INTO api_tokens (user_id, name, token_hash, token_prefix, scope, expires_at)
       VALUES ($1, $2, $3, $4, $5, now() + make_interval(days => $6))
       RETURNING id, name, token_prefix AS "tokenPrefix", scope, created_at AS "createdAt", expires_at AS "expiresAt"`,
      [userId, name, hash, prefix, scope, expiresInDays]
    );
    await auditRequest(req, {
      action: 'API_TOKEN_CREATED', entityType: 'api_token', entityId: ins.rows[0].id,
      metadata: { name, scope, tokenPrefix: prefix, expiresAt: ins.rows[0].expiresAt },
    }, client);
    await client.query('COMMIT');
    return res.status(201).json({ token, apiToken: ins.rows[0] });
  } catch (e) {
    await client.query('ROLLBACK').catch(() => undefined);
    throw e;
  } finally {
    client.release();
  }
});

apiTokensRouter.delete('/:id', async (req, res) => {
  const id = z.string().guid().safeParse(req.params.id);
  if (!id.success) return res.status(400).json({ error: 'invalid_id' });
  const isAdmin = req.auth!.roles.includes('admin');
  const upd = await pool.query(
    `UPDATE api_tokens t SET revoked_at = now()
       FROM users u
      WHERE t.id = $1 AND u.id = t.user_id AND t.revoked_at IS NULL AND ($2::boolean OR t.user_id = $3)
      RETURNING t.id, t.name, t.token_prefix, u.username`,
    [id.data, isAdmin, req.auth!.userId]
  );
  if (!upd.rows[0]) return res.status(404).json({ error: 'not_found' });
  await auditRequest(req, {
    action: 'API_TOKEN_REVOKED', entityType: 'api_token', entityId: id.data,
    metadata: { name: upd.rows[0].name, tokenPrefix: upd.rows[0].token_prefix, owner: upd.rows[0].username },
  });
  return res.json({ ok: true });
});
