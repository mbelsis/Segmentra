import { Router } from 'express';
import { z } from 'zod';
import { updateSchema } from '../lib/zod-update.js';

import { pool } from '../db/pool.js';
import { requireAuth, requireRole, requireSession } from '../middleware/auth.js';
import { rejectNulBodies } from '../lib/policy-editors.js';
import { auditRequest } from '../services/audit.js';
import { NOTIFICATION_EVENT_TYPES, sendTestToChannel, validateWebhookUrl } from '../services/notifications.js';
import {
  NO_CONTROL_CHARS,
  ROLLBACK,
  configDestination,
  deleteConfigSecret,
  editedMaskedUrls,
  inTransaction,
  loadFullConfig,
  maskChannelConfig,
  mergeChannelConfig,
  secretsKeptForNewDestination,
  storeFullConfig,
} from '../services/config-secrets.js';

/**
 * Never return webhook URLs with tokens, auth headers or custom header values. The full config
 * lives encrypted in secret_store (config_secret_id); the `config` column only holds a masked
 * display copy (masked again here for rows not yet migrated).
 */
function redactChannel<T extends { config?: unknown; config_secret_id?: unknown }>(row: T): T {
  if (!row) return row;
  const { config_secret_id: _secretId, ...rest } = row;
  return { ...rest, config: maskChannelConfig(row.config) } as unknown as T;
}

async function validateChannelConfig(type: string, config: Record<string, any>): Promise<string | null> {
  try {
    if (type === 'slack' && config.webhookUrl) await validateWebhookUrl(config.webhookUrl, { resolveDns: false });
    if (type === 'webhook' && config.url) await validateWebhookUrl(config.url, { resolveDns: false });
    if (type === 'email') (await import('../services/email.js')).emailRecipients(config);
  } catch (e: any) {
    return e.message;
  }
  return null;
}

export const notificationsRouter = Router();
notificationsRouter.use(requireAuth);
// A NUL anywhere in the body is refused up front: jsonb and text columns reject it only when the row is written.
notificationsRouter.use(rejectNulBodies);

// List channels
notificationsRouter.get('/channels', requireRole('admin'), async (_req, res) => {
  const { rows } = await pool.query(
    `SELECT nc.*,
       (SELECT COUNT(*)::int FROM notification_rules nr WHERE nr.channel_id = nc.id) as rule_count,
       (SELECT COUNT(*)::int FROM notification_log nl WHERE nl.channel_id = nc.id AND nl.status = 'FAILED' AND nl.created_at > now() - interval '24 hours') as failed_24h
     FROM notification_channels nc ORDER BY nc.name ASC`
  );
  res.json({ channels: rows.map(redactChannel) });
});

// Get channel with rules and recent log
notificationsRouter.get('/channels/:id', requireRole('admin'), async (req, res) => {
  const { rows } = await pool.query(`SELECT * FROM notification_channels WHERE id = $1`, [req.params.id]);
  if (!rows[0]) return res.status(404).json({ error: 'not_found' });

  const { rows: rules } = await pool.query(
    `SELECT * FROM notification_rules WHERE channel_id = $1 ORDER BY event_type ASC`,
    [req.params.id]
  );

  const { rows: recentLog } = await pool.query(
    `SELECT * FROM notification_log WHERE channel_id = $1 ORDER BY created_at DESC LIMIT 25`,
    [req.params.id]
  );

  res.json({ channel: redactChannel(rows[0]), rules, recentLog });
});

const channelSchema = z.object({
  name: z.string().min(1).regex(NO_CONTROL_CHARS, 'must not contain control characters'),
  type: z.enum(['slack', 'email', 'webhook']),
  config: z.record(z.string(), z.any()).default({}),
  enabled: z.boolean().default(true),
});

// Create channel
notificationsRouter.post('/channels', requireRole('admin'), requireSession, async (req, res) => {
  const parsed = channelSchema.safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: 'invalid_body', details: parsed.error.issues });
  const b = parsed.data;
  const configError = await validateChannelConfig(b.type, b.config);
  if (configError) return res.status(400).json({ error: 'invalid_webhook_url', message: configError });

  const userRes = await pool.query(`SELECT id FROM users WHERE username=$1 LIMIT 1`, [req.auth!.username]);
  const userId = userRes.rows[0]?.id ?? null;

  // Full config encrypted in secret_store; only a masked copy goes to the plain column. Secret, row and audit
  // event are one transaction.
  const rows = await inTransaction(async (db) => {
    const stored = await storeFullConfig('notification_channel', b.name, b.config, null, db);
    const created = await db.query(
      `INSERT INTO notification_channels (name, type, config, config_secret_id, enabled, created_by)
       VALUES ($1, $2, $3, $4, $5, $6) RETURNING *`,
      [b.name, b.type, JSON.stringify(stored.displayConfig), stored.secretId, b.enabled, userId]
    );
    await auditRequest(req, {
      actorUserId: userId,
      action: 'NOTIFICATION_CHANNEL_CREATE',
      entityType: 'notification_channel',
      entityId: created.rows[0].id,
      // Destination host only: the URL path/query and headers may carry tokens.
      metadata: { name: b.name, type: b.type, enabled: b.enabled, destination: configDestination('notification_channel', b.config) },
    }, db);
    return created.rows as any[];
  }) as any[];

  res.status(201).json({ channel: redactChannel(rows[0]) });
});

// Update channel
notificationsRouter.put('/channels/:id', requireRole('admin'), requireSession, async (req, res) => {
  const parsed = updateSchema(channelSchema).safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: 'invalid_body', details: parsed.error.issues });
  const b = parsed.data;

  const existingRes = await pool.query(`SELECT name, type, enabled, config, config_secret_id FROM notification_channels WHERE id = $1`, [req.params.id]);
  if (!existingRes.rows[0]) return res.status(404).json({ error: 'not_found' });
  const before = existingRes.rows[0];
  let displayConfig: Record<string, any> | null = null;
  let configSecretId: string | null = null;
  let destination: { from: string | null; to: string | null; changed: boolean } | null = null;
  let newConfig: Record<string, any> | null = null;
  if (b.config) {
    const existingConfig = await loadFullConfig(before);
    const editedUrls = editedMaskedUrls('notification_channel', existingConfig, b.config);
    if (editedUrls.length > 0) {
      return res.status(400).json({
        error: 'masked_url_edited',
        message: `${editedUrls.join(', ')}: the masked URL was changed. Enter the full URL, or send the masked value back unchanged to keep the stored one.`,
        fields: editedUrls,
      });
    }
    const mergedConfig = mergeChannelConfig(existingConfig, b.config);
    const configError = await validateChannelConfig(b.type ?? before.type, mergedConfig);
    if (configError) return res.status(400).json({ error: 'invalid_webhook_url', message: configError });
    const dest = secretsKeptForNewDestination('notification_channel', existingConfig, b.config, mergedConfig);
    if (dest.keptSecrets.length > 0) {
      return res.status(400).json({
        error: 'secrets_required_for_new_destination',
        message: `The destination changed (${dest.from} -> ${dest.to ?? 'none'}): re-enter ${dest.keptSecrets.join(', ')} (or send an empty value to clear it). Stored secrets are never sent to a new destination.`,
        fields: dest.keptSecrets,
      });
    }
    destination = { from: dest.from, to: dest.to, changed: dest.changed };
    newConfig = mergedConfig;
  }

  // The encrypted config, the row (display copy) and the audit event are one transaction: a failure in between must
  // not leave a new destination in use behind the old display copy, with no audit event.
  const updated = await inTransaction(async (db) => {
  if (newConfig) {
    const stored = await storeFullConfig(
      'notification_channel', b.name ?? before.name, newConfig, before.config_secret_id, db
    );
    displayConfig = stored.displayConfig;
    configSecretId = stored.secretId;
  }

  const { rows } = await db.query(
    `UPDATE notification_channels
     SET name = COALESCE($2, name), type = COALESCE($3, type),
         config = COALESCE($4, config), enabled = COALESCE($5, enabled),
         config_secret_id = COALESCE($6, config_secret_id), updated_at = now()
     WHERE id = $1 RETURNING *`,
    [req.params.id, b.name ?? null, b.type ?? null, displayConfig ? JSON.stringify(displayConfig) : null, b.enabled ?? null,
     configSecretId]
  );
  if (!rows[0]) return ROLLBACK;
  const changes: Record<string, { old: unknown; new: unknown }> = {};
  for (const [k, col] of [['name', 'name'], ['type', 'type'], ['enabled', 'enabled']] as const) {
    if (before[col] !== rows[0][col]) changes[k] = { old: before[col], new: rows[0][col] };
  }
  await auditRequest(req, {
    action: 'NOTIFICATION_CHANNEL_UPDATE',
    entityType: 'notification_channel',
    entityId: req.params.id,
    metadata: {
      name: rows[0].name,
      changes,
      configChanged: Boolean(b.config),
      ...(destination?.changed ? { destinationChanged: true, oldDestination: destination.from, newDestination: destination.to } : {}),
    },
  }, db);
  return rows as any[];
  });
  if (updated === ROLLBACK) return res.status(404).json({ error: 'not_found' });
  res.json({ channel: redactChannel(updated[0]) });
});

// Delete channel
notificationsRouter.delete('/channels/:id', requireRole('admin'), requireSession, async (req, res) => {
  const gone = await inTransaction(async (db) => {
    const { rows: deleted } = await db.query(
      `DELETE FROM notification_channels WHERE id = $1 RETURNING name, type, config, config_secret_id`, [req.params.id]
    );
    if (!deleted[0]) return ROLLBACK;
    await deleteConfigSecret(deleted[0].config_secret_id, db);
    await auditRequest(req, {
      action: 'NOTIFICATION_CHANNEL_DELETE',
      entityType: 'notification_channel',
      entityId: req.params.id,
      metadata: { name: deleted[0].name, type: deleted[0].type, destination: configDestination('notification_channel', maskChannelConfig(deleted[0].config)) },
    }, db);
    return true;
  });
  if (gone === ROLLBACK) return res.status(404).json({ error: 'not_found' });
  res.json({ ok: true });
});

// Add notification rule to channel
const ruleSchema = z.object({
  eventType: z.enum(NOTIFICATION_EVENT_TYPES),
  enabled: z.boolean().default(true),
  // Field-equality filter on the event payload (see notificationFilterMatches in services/notifications.ts):
  // { "field": value | [value, ...] }, all keys must match.
  filter: z
    .record(z.string(), z.union([z.string(), z.number(), z.boolean(), z.array(z.union([z.string(), z.number(), z.boolean()])).min(1)]))
    .optional()
    .nullable(),
});

notificationsRouter.post('/channels/:id/rules', requireRole('admin'), requireSession, async (req, res) => {
  const parsed = ruleSchema.safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: 'invalid_body', details: parsed.error.issues });
  const b = parsed.data;

  const filterJson = b.filter && Object.keys(b.filter).length > 0 ? JSON.stringify(b.filter) : null;

  const channel = await pool.query(`SELECT name FROM notification_channels WHERE id::text = $1`, [req.params.id]);
  if (!channel.rows[0]) return res.status(404).json({ error: 'not_found' });

  // Same channel + event type + filter would only send the same message twice.
  const dup = await pool.query(
    `SELECT id FROM notification_rules
     WHERE channel_id = $1 AND event_type = $2 AND md5(coalesce(filter::text, '')) = md5(coalesce($3::jsonb::text, ''))`,
    [req.params.id, b.eventType, filterJson]
  );
  if (dup.rows[0]) {
    return res.status(409).json({ error: 'duplicate_rule', message: 'This channel already has a rule for this event type and filter.' });
  }

  try {
    const { rows } = await pool.query(
      `INSERT INTO notification_rules (channel_id, event_type, enabled, filter)
       VALUES ($1, $2, $3, $4) RETURNING *`,
      [req.params.id, b.eventType, b.enabled, filterJson]
    );
    await auditRequest(req, {
      action: 'NOTIFICATION_RULE_ADD',
      entityType: 'notification_rule',
      entityId: rows[0].id,
      metadata: { channelId: req.params.id, channelName: channel.rows[0].name, eventType: b.eventType, enabled: b.enabled, filter: b.filter ?? null },
    });
    res.status(201).json({ rule: rows[0] });
  } catch (e: any) {
    if (e?.code === '23505') {
      return res.status(409).json({ error: 'duplicate_rule', message: 'This channel already has a rule for this event type and filter.' });
    }
    throw e;
  }
});

// Delete notification rule
notificationsRouter.delete('/rules/:ruleId', requireRole('admin'), requireSession, async (req, res) => {
  if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(req.params.ruleId)) return res.status(404).json({ error: 'not_found' });
  const { rows: deleted } = await pool.query(
    `DELETE FROM notification_rules nr WHERE nr.id = $1
     RETURNING nr.channel_id, nr.event_type, nr.filter, (SELECT name FROM notification_channels WHERE id = nr.channel_id) AS channel_name`,
    [req.params.ruleId]
  );
  if (!deleted[0]) return res.status(404).json({ error: 'not_found' });
  await auditRequest(req, {
    action: 'NOTIFICATION_RULE_DELETE',
    entityType: 'notification_rule',
    entityId: req.params.ruleId,
    metadata: { channelId: deleted[0].channel_id, channelName: deleted[0].channel_name, eventType: deleted[0].event_type, filter: deleted[0].filter ?? null },
  });
  res.json({ ok: true });
});

// Get notification log
notificationsRouter.get('/log', requireRole('admin'), async (req, res) => {
  const parsedLimit = parseInt(String(req.query.limit ?? '50'), 10);
  const limit = Number.isFinite(parsedLimit) ? Math.min(Math.max(parsedLimit, 1), 500) : 50;
  const status = req.query.status ? String(req.query.status) : null;

  let query = `SELECT nl.*, nc.name as channel_name, nc.type as channel_type
   FROM notification_log nl
   LEFT JOIN notification_channels nc ON nc.id = nl.channel_id
   WHERE 1=1`;
  const params: any[] = [];
  let idx = 1;

  if (status) {
    query += ` AND nl.status = $${idx++}`;
    params.push(status);
  }
  query += ` ORDER BY nl.created_at DESC LIMIT $${idx++}`;
  params.push(limit);

  const { rows } = await pool.query(query, params);
  res.json({ log: rows });
});

// Test channel (send directly to this specific channel, bypassing rule matching)
notificationsRouter.post('/channels/:id/test', requireRole('admin'), async (req, res) => {
  const { rows } = await pool.query(`SELECT * FROM notification_channels WHERE id = $1`, [req.params.id]);
  if (!rows[0]) return res.status(404).json({ error: 'not_found' });

  // The test sends the stored secrets (auth header, webhook token): audited with the outcome, like the Kubernetes
  // test-connection. The destination is shown without path or query.
  const auditTest = (ok: boolean, error?: string) => auditRequest(req, {
    action: 'NOTIFICATION_CHANNEL_TEST',
    entityType: 'notification_channel',
    entityId: req.params.id,
    metadata: {
      name: rows[0].name, type: rows[0].type, ok,
      destination: configDestination('notification_channel', maskChannelConfig(rows[0].config)),
      ...(error ? { error: String(error).slice(0, 300) } : {}),
    },
  });
  try {
    await sendTestToChannel({
      id: rows[0].id,
      type: rows[0].type,
      config: await loadFullConfig(rows[0]),
      name: rows[0].name,
    });
    await auditTest(true);
    res.json({ success: true, message: `Test notification sent to ${rows[0].name} (${rows[0].type})` });
  } catch (e: any) {
    await auditTest(false, e.message);
    res.status(502).json({ success: false, error: 'test_failed', message: `Failed to send to ${rows[0].name}: ${e.message}` });
  }
});
