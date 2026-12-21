import { Router } from 'express';
import { z } from 'zod';
import { updateSchema } from '../lib/zod-update.js';

import { pool } from '../db/pool.js';
import { requireAuth, requireRole, requireSession } from '../middleware/auth.js';
import { rejectNulBodies } from '../lib/policy-editors.js';
import { auditRequest } from '../services/audit.js';
import {
  NO_CONTROL_CHARS,
  ROLLBACK,
  configDestination,
  deleteConfigSecret,
  editedMaskedUrls,
  inTransaction,
  loadFullConfig,
  maskIntegrationConfig,
  mergeIntegrationConfig,
  secretsKeptForNewDestination,
  storeFullConfig,
} from '../services/config-secrets.js';
import {
  invalidateSiemIntegrationCache, markSiemForwardingStarted, sendSiemFarewell, SIEM_UDP_WARNING, siemDestinationError, siemProtocol,
} from '../services/siem-forwarder.js';
import { threatIntelConfigError } from '../services/threat-intel-abuseipdb.js';

/** `{ warning }` for a SIEM integration that sends over UDP, otherwise `{}`. */
function transportWarning(type: string, config: unknown): { warning?: string } {
  return type === 'siem' && siemProtocol(config) === 'udp' ? { warning: SIEM_UDP_WARNING } : {};
}

/**
 * A SIEM integration that is about to stop receiving events (disabled, deleted, retargeted or turned into another
 * type) gets one last event at its CURRENT destination before the change is stored: the change's own audit event is
 * written afterwards and never reaches it. Best effort and bounded (sendSiemFarewell); the outcome goes into the
 * change's audit event. Returns null when the integration was not an enabled, configured SIEM.
 */
async function siemFarewell(
  before: { type: string; enabled: boolean; name: string; config?: unknown; config_secret_id?: string | null },
  previousConfig: Record<string, any> | null,
  req: { auth?: { username?: string } },
  integrationId: string,
  change: 'disabled' | 'deleted' | 'retargeted' | 'type_changed',
  newDestination: string | null
): Promise<{ sent: boolean; error?: string } | null> {
  if (before.type !== 'siem' || !before.enabled) return null;
  let config = previousConfig;
  if (!config) {
    try {
      config = await loadFullConfig(before);
    } catch (e: any) {
      return { sent: false, error: String(e?.message ?? e).slice(0, 200) };
    }
  }
  if (!config?.host || !config?.port) return null;
  return sendSiemFarewell(config, {
    action: change === 'deleted' ? 'INTEGRATION_DELETE' : 'INTEGRATION_UPDATE',
    actorUsername: req.auth?.username,
    entityType: 'integration',
    entityId: integrationId,
    metadata: {
      name: before.name,
      siemForwarding: 'stopping',
      change,
      ...(newDestination ? { newDestination } : {}),
      message: 'Segmentra stops forwarding audit events to this destination after this event',
    },
  });
}

/** Type-specific checks of a (merged) integration config. Returns an error message or null. */
function integrationConfigError(type: string, config: Record<string, any>): string | null {
  if (type === 'siem') {
    if (config.host === undefined && config.port === undefined) return null; // not configured yet
    const hostError = siemDestinationError(config.host);
    if (hostError) return hostError;
    const port = Number(config.port);
    if (!Number.isInteger(port) || port < 1 || port > 65535) return 'SIEM "port" must be an integer between 1 and 65535';
    if (config.protocol !== undefined && config.protocol !== 'udp' && config.protocol !== 'tcp') return 'SIEM "protocol" must be "udp" or "tcp"';
    return null;
  }
  if (type === 'threat_intel') return threatIntelConfigError(config);
  return null;
}

/**
 * Never return API keys / tokens. The full config lives encrypted in secret_store
 * (config_secret_id); the `config` column only holds a masked display copy, masked again here
 * for rows not yet migrated.
 */
function redactIntegration<T extends { config?: unknown; config_secret_id?: unknown }>(row: T): T {
  if (!row) return row;
  const { config_secret_id: _secretId, ...rest } = row;
  return { ...rest, config: maskIntegrationConfig(row.config) } as unknown as T;
}

export const integrationsRouter = Router();
integrationsRouter.use(requireAuth);
// A NUL anywhere in the body is refused up front: jsonb and text columns reject it only when the row is written.
integrationsRouter.use(rejectNulBodies);

// List integrations
integrationsRouter.get('/', requireRole('admin'), async (_req, res) => {
  const { rows } = await pool.query(
    `SELECT id, type, provider, name, description, enabled, config, last_sync_at, last_sync_status, created_at
     FROM integrations ORDER BY type ASC, name ASC`
  );
  res.json({ integrations: rows.map(redactIntegration) });
});

// Host vulnerabilities
integrationsRouter.get('/vulnerabilities/by-host/:hostId', requireRole('admin'), async (req, res) => {
  const { rows } = await pool.query(
    `SELECT hv.*, i.name as integration_name, i.provider as integration_provider
     FROM host_vulnerabilities hv
     JOIN integrations i ON i.id = hv.integration_id
     WHERE hv.host_id = $1
     ORDER BY CASE hv.severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END, hv.last_seen_at DESC`,
    [req.params.hostId]
  );
  res.json({ vulnerabilities: rows });
});

// Threat intel entries
integrationsRouter.get('/threat-intel', requireRole('admin'), async (_req, res) => {
  const { rows } = await pool.query(
    `SELECT tie.*, i.name as integration_name
     FROM threat_intel_entries tie
     JOIN integrations i ON i.id = tie.integration_id
     WHERE tie.expires_at IS NULL OR tie.expires_at > now()
     ORDER BY tie.confidence DESC`
  );
  res.json({ entries: rows });
});

// Get single integration
integrationsRouter.get('/:id', requireRole('admin'), async (req, res) => {
  const { rows } = await pool.query(
    `SELECT id, type, provider, name, description, enabled, config, last_sync_at, last_sync_status, created_at
     FROM integrations WHERE id = $1`,
    [req.params.id]
  );
  if (!rows[0]) return res.status(404).json({ error: 'not_found' });

  const { rows: events } = await pool.query(
    `SELECT * FROM integration_events WHERE integration_id = $1 ORDER BY created_at DESC LIMIT 50`,
    [req.params.id]
  );

  res.json({ integration: redactIntegration(rows[0]), recentEvents: events });
});

const integrationSchema = z.object({
  type: z.enum(['siem', 'soar', 'vulnerability_db', 'threat_intel']),
  provider: z.string().min(1).regex(NO_CONTROL_CHARS, 'must not contain control characters'),
  name: z.string().min(1).regex(NO_CONTROL_CHARS, 'must not contain control characters'),
  description: z.string().optional(),
  enabled: z.boolean().default(false),
  config: z.record(z.string(), z.any()).default({}),
  credentialsSecretId: z.string().guid().optional().nullable(),
});

// Create integration
integrationsRouter.post('/', requireRole('admin'), requireSession, async (req, res) => {
  const parsed = integrationSchema.safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: 'invalid_body', details: parsed.error.issues });
  const b = parsed.data;
  // TCP is the default for new SIEM integrations (delivery is confirmed and failed events are resent).
  // Existing integrations without a protocol keep UDP (siemProtocol), so an upgrade never moves them.
  if (b.type === 'siem' && b.config.protocol === undefined) b.config = { ...b.config, protocol: 'tcp' };
  const configError = integrationConfigError(b.type, b.config);
  if (configError) return res.status(400).json({ error: 'invalid_config', message: configError });

  const userRes = await pool.query(`SELECT id FROM users WHERE username=$1 LIMIT 1`, [req.auth!.username]);
  const userId = userRes.rows[0]?.id ?? null;

  // Full config encrypted in secret_store; only a masked copy goes to the plain column. Secret, row and audit
  // event are one transaction.
  const rows = await inTransaction(async (db) => {
    const stored = await storeFullConfig('integration', b.name, b.config, null, db);
    const created = await db.query(
      `INSERT INTO integrations (type, provider, name, description, enabled, config, config_secret_id, credentials_secret_id, created_by)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) RETURNING *`,
      [b.type, b.provider, b.name, b.description ?? null, b.enabled,
       JSON.stringify(stored.displayConfig), stored.secretId, b.credentialsSecretId ?? null, userId]
    );
    await auditRequest(req, {
      actorUserId: userId,
      action: 'INTEGRATION_CREATE',
      entityType: 'integration',
      entityId: created.rows[0].id,
      metadata: { type: b.type, provider: b.provider, name: b.name, enabled: b.enabled, destination: configDestination('integration', b.config) },
    }, db);
    return created.rows as any[];
  }) as any[];

  if (b.type === 'siem' && b.enabled) await markSiemForwardingStarted();
  invalidateSiemIntegrationCache();
  res.status(201).json({ integration: redactIntegration(rows[0]), ...transportWarning(b.type, b.config) });
});

// Update integration
integrationsRouter.put('/:id', requireRole('admin'), requireSession, async (req, res) => {
  const parsed = updateSchema(integrationSchema).safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: 'invalid_body', details: parsed.error.issues });
  const b = parsed.data;

  // Masked secrets ("••••1234") or omitted secret keys keep the stored value, but never for a new destination.
  const existing = await pool.query(`SELECT type, name, provider, enabled, config, config_secret_id FROM integrations WHERE id = $1`, [req.params.id]);
  if (!existing.rows[0]) return res.status(404).json({ error: 'not_found' });
  const before = existing.rows[0];
  let displayConfig: Record<string, unknown> | null = null;
  let configSecretId: string | null = null;
  let destination: { from: string | null; to: string | null; changed: boolean } | null = null;
  let effectiveConfig: Record<string, any> | null = null;
  let previousConfig: Record<string, any> | null = null;
  let protocolChanged = false;
  if (b.config) {
    const existingConfig = await loadFullConfig(existing.rows[0]);
    previousConfig = existingConfig;
    const editedUrls = editedMaskedUrls('integration', existingConfig, b.config);
    if (editedUrls.length > 0) {
      return res.status(400).json({
        error: 'masked_url_edited',
        message: `${editedUrls.join(', ')}: the masked URL was changed. Enter the full URL, or send the masked value back unchanged to keep the stored one.`,
        fields: editedUrls,
      });
    }
    const merged = mergeIntegrationConfig(existingConfig, b.config);
    effectiveConfig = merged;
    const configError = integrationConfigError(b.type ?? before.type, merged);
    if (configError) return res.status(400).json({ error: 'invalid_config', message: configError });
    const dest = secretsKeptForNewDestination('integration', existingConfig, b.config, merged);
    if (dest.keptSecrets.length > 0) {
      return res.status(400).json({
        error: 'secrets_required_for_new_destination',
        message: `The destination changed (${dest.from} -> ${dest.to ?? 'none'}): re-enter ${dest.keptSecrets.join(', ')} (or send an empty value to clear it). Stored secrets are never sent to a new destination.`,
        fields: dest.keptSecrets,
      });
    }
    destination = { from: dest.from, to: dest.to, changed: dest.changed };
    protocolChanged = before.type === 'siem' && siemProtocol(existingConfig) !== siemProtocol(merged);
  }

  // The previous SIEM destination hears about the change before it takes effect (see siemFarewell).
  const farewellChange = b.type !== undefined && b.type !== before.type ? 'type_changed'
    : b.enabled === false ? 'disabled'
      : destination?.changed || protocolChanged ? 'retargeted' : null;
  const farewell = farewellChange
    ? await siemFarewell(before, previousConfig, req, req.params.id, farewellChange, destination?.changed ? destination.to : null)
    : null;

  // The encrypted config, the row (display copy) and the audit event are one transaction: a failure in between must
  // not leave a new destination in use behind the old display copy, with no audit event. The farewell above is
  // network I/O and stays outside.
  const updated = await inTransaction(async (db) => {
  if (b.config && effectiveConfig) {
    const stored = await storeFullConfig('integration', b.name ?? existing.rows[0].name, effectiveConfig, existing.rows[0].config_secret_id, db);
    displayConfig = stored.displayConfig;
    configSecretId = stored.secretId;
  }

  const { rows } = await db.query(
    `UPDATE integrations
     SET type = COALESCE($2, type),
         provider = COALESCE($3, provider),
         name = COALESCE($4, name),
         description = COALESCE($5, description),
         enabled = COALESCE($6, enabled),
         config = COALESCE($7, config),
         credentials_secret_id = COALESCE($8, credentials_secret_id),
         config_secret_id = COALESCE($9, config_secret_id),
         updated_at = now()
     WHERE id = $1 RETURNING *`,
    [req.params.id, b.type ?? null, b.provider ?? null, b.name ?? null,
     b.description ?? null, b.enabled ?? null, displayConfig ? JSON.stringify(displayConfig) : null,
     b.credentialsSecretId ?? null, configSecretId]
  );
  if (!rows[0]) return ROLLBACK;

  const changes: Record<string, { old: unknown; new: unknown }> = {};
  for (const col of ['type', 'provider', 'name', 'enabled'] as const) {
    if (before[col] !== rows[0][col]) changes[col] = { old: before[col], new: rows[0][col] };
  }
  await auditRequest(req, {
    action: 'INTEGRATION_UPDATE',
    entityType: 'integration',
    entityId: req.params.id,
    metadata: {
      name: rows[0].name,
      changes,
      configChanged: Boolean(b.config),
      ...(destination?.changed ? { destinationChanged: true, oldDestination: destination.from, newDestination: destination.to } : {}),
      ...(farewell ? { previousSiemNotified: farewell.sent, ...(farewell.error ? { previousSiemError: farewell.error } : {}) } : {}),
    },
  }, db);
  return rows as any[];
  });
  if (updated === ROLLBACK) return res.status(404).json({ error: 'not_found' });
  const rows = updated;

  if (rows[0].type === 'siem' && rows[0].enabled) await markSiemForwardingStarted();
  invalidateSiemIntegrationCache();
  res.json({ integration: redactIntegration(rows[0]), ...transportWarning(rows[0].type, effectiveConfig ?? await loadFullConfig(rows[0])) });
});

// Delete integration
integrationsRouter.delete('/:id', requireRole('admin'), requireSession, async (req, res) => {
  // An enabled SIEM integration gets a farewell event at its destination before it is deleted (siemFarewell).
  const current = await pool.query(`SELECT type, name, enabled, config, config_secret_id FROM integrations WHERE id = $1`, [req.params.id]);
  if (!current.rows[0]) return res.status(404).json({ error: 'not_found' });
  const farewell = await siemFarewell(current.rows[0], null, req, req.params.id, 'deleted', null);
  const gone = await inTransaction(async (db) => {
    const { rows: deleted } = await db.query(
      `DELETE FROM integrations WHERE id = $1 RETURNING type, provider, name, config, config_secret_id`, [req.params.id]
    );
    if (!deleted[0]) return ROLLBACK;
    await deleteConfigSecret(deleted[0].config_secret_id, db);
    await auditRequest(req, {
      action: 'INTEGRATION_DELETE',
      entityType: 'integration',
      entityId: req.params.id,
      metadata: {
        integrationId: req.params.id, type: deleted[0].type, provider: deleted[0].provider, name: deleted[0].name,
        destination: configDestination('integration', maskIntegrationConfig(deleted[0].config)),
        ...(farewell ? { previousSiemNotified: farewell.sent, ...(farewell.error ? { previousSiemError: farewell.error } : {}) } : {}),
      },
    }, db);
    return true;
  });
  invalidateSiemIntegrationCache();
  if (gone === ROLLBACK) return res.status(404).json({ error: 'not_found' });

  res.json({ ok: true });
});

// Test integration connectivity — dispatches to real adapter for supported types
integrationsRouter.post('/:id/test', requireRole('admin'), async (req, res) => {
  const { rows } = await pool.query(`SELECT * FROM integrations WHERE id = $1`, [req.params.id]);
  if (!rows[0]) return res.status(404).json({ error: 'not_found' });
  // A test uses the stored secrets (API key, collector address): who tested what, and the outcome, is audited
  // (like the Kubernetes test-connection). The destination is shown without path or query.
  const auditTest = (ok: boolean, error?: string) => auditRequest(req, {
    action: 'INTEGRATION_TEST',
    entityType: 'integration',
    entityId: req.params.id,
    metadata: {
      name: rows[0].name, type: rows[0].type, provider: rows[0].provider, ok,
      destination: configDestination('integration', maskIntegrationConfig(rows[0].config)),
      ...(error ? { error: String(error).slice(0, 300) } : {}),
    },
  });

  try {
    if (rows[0].type === 'siem') {
      // Real test: send a test syslog message to THIS integration only; errors propagate.
      const { testSiemIntegration } = await import('../services/siem-forwarder.js');
      await testSiemIntegration(req.params.id, {
        action: 'INTEGRATION_TEST',
        actorUsername: req.auth!.username,
        entityType: 'integration',
        entityId: req.params.id,
        metadata: { message: 'Segmentra SIEM connectivity test' },
      });

      await pool.query(
        `INSERT INTO integration_events (integration_id, direction, event_type, payload, status)
         VALUES ($1, 'outbound', 'connectivity_test', '{}', 'SUCCESS')`,
        [req.params.id]
      );
      await pool.query(
        `UPDATE integrations SET last_sync_at = now(), last_sync_status = 'connected' WHERE id = $1`,
        [req.params.id]
      );
      const siemConfig = await loadFullConfig(rows[0]);
      const viaUdp = siemProtocol(siemConfig) === 'udp';
      await auditTest(true);
      res.json({
        success: true,
        message: viaUdp
          ? 'Test syslog message sent over UDP (delivery cannot be confirmed for UDP). Check your SIEM for the test event.'
          : 'Test syslog message delivered over TCP. Check your SIEM for the test event.',
      });

    } else if (rows[0].type === 'threat_intel') {
      // Real test: verify API key by checking a known safe IP
      const config = await loadFullConfig(rows[0]);
      if (!config.apiKey) {
        await auditTest(false, 'missing_api_key');
        return res.status(400).json({ error: 'missing_api_key', message: 'Set apiKey in the integration config: {"apiKey": "your-abuseipdb-key"}' });
      }
      const testResp = await fetch(`https://api.abuseipdb.com/api/v2/check?ipAddress=8.8.8.8&maxAgeInDays=90`, {
        headers: { 'Key': config.apiKey, 'Accept': 'application/json' },
        signal: AbortSignal.timeout(15000),
      });
      if (!testResp.ok) {
        const errText = await testResp.text().catch(() => '');
        throw new Error(`AbuseIPDB returned ${testResp.status}: ${errText}`);
      }
      const testData = await testResp.json() as any;

      await pool.query(
        `INSERT INTO integration_events (integration_id, direction, event_type, payload, status)
         VALUES ($1, 'outbound', 'connectivity_test', $2, 'SUCCESS')`,
        [req.params.id, JSON.stringify({ testIp: '8.8.8.8', result: testData.data?.abuseConfidenceScore })]
      );
      await pool.query(
        `UPDATE integrations SET last_sync_at = now(), last_sync_status = 'connected' WHERE id = $1`,
        [req.params.id]
      );
      await auditTest(true);
      res.json({ success: true, message: `AbuseIPDB API key is valid. Test lookup: 8.8.8.8 (confidence: ${testData.data?.abuseConfidenceScore}%)` });

    } else {
      // Other types: placeholder
      await pool.query(
        `INSERT INTO integration_events (integration_id, direction, event_type, payload, status)
         VALUES ($1, 'outbound', 'connectivity_test', '{}', 'SUCCESS')`,
        [req.params.id]
      );
      await auditTest(true);
      res.json({ success: true, message: 'Configuration saved. Actual connectivity testing requires a custom adapter for this provider.' });
    }
  } catch (e: any) {
    await pool.query(
      `INSERT INTO integration_events (integration_id, direction, event_type, payload, status, error_message)
       VALUES ($1, 'outbound', 'connectivity_test', '{}', 'FAILED', $2)`,
      [req.params.id, e.message]
    );
    await pool.query(
      `UPDATE integrations SET last_sync_status = 'error' WHERE id = $1`,
      [req.params.id]
    );
    await auditTest(false, e.message);
    res.status(502).json({ success: false, error: 'test_failed', message: e.message });
  }
});

// Sync integration — dispatches to real adapter for supported types
integrationsRouter.post('/:id/sync', requireRole('admin'), async (req, res) => {
  const { rows } = await pool.query(`SELECT * FROM integrations WHERE id = $1`, [req.params.id]);
  if (!rows[0]) return res.status(404).json({ error: 'not_found' });

  try {
    if (rows[0].type === 'threat_intel') {
      // Real sync: AbuseIPDB threat intelligence
      const { syncAbuseIPDB } = await import('../services/threat-intel-abuseipdb.js');
      const actor = await pool.query(`SELECT id FROM users WHERE username=$1 LIMIT 1`, [req.auth!.username]);
      const result = await syncAbuseIPDB(req.params.id, actor.rows[0]?.id ?? null);

      await auditRequest(req, { action: 'INTEGRATION_SYNC', entityType: 'integration', entityId: req.params.id, metadata: result });

      res.json({
        success: true,
        message: `Synced ${result.fetched} entries from AbuseIPDB (${result.newEntries} new, ${result.updatedEntries} updated${result.autoBlockedRules > 0 ? `, ${result.autoBlockedRules} auto-block rules created` : ''})`,
        ...result,
      });
    } else {
      // Other types: placeholder
      await pool.query(
        `UPDATE integrations SET last_sync_at = now(), last_sync_status = 'pending_adapter' WHERE id = $1`,
        [req.params.id]
      );
      await pool.query(
        `INSERT INTO integration_events (integration_id, direction, event_type, payload, status)
         VALUES ($1, 'inbound', 'sync', '{}', 'SUCCESS')`,
        [req.params.id]
      );
      res.json({ success: true, message: 'Sync event logged. Actual data synchronization requires a custom adapter for this provider.' });
    }
  } catch (e: any) {
    await pool.query(
      `UPDATE integrations SET last_sync_at = now(), last_sync_status = 'error' WHERE id = $1`,
      [req.params.id]
    );
    await pool.query(
      `INSERT INTO integration_events (integration_id, direction, event_type, payload, status, error_message)
       VALUES ($1, 'inbound', 'sync', '{}', 'FAILED', $2)`,
      [req.params.id, e.message]
    );
    res.status(502).json({ success: false, error: 'sync_failed', message: e.message });
  }
});

// Get integration events
integrationsRouter.get('/:id/events', requireRole('admin'), async (req, res) => {
  const parsedLimit = parseInt(String(req.query.limit ?? '50'), 10);
  const limit = Number.isFinite(parsedLimit) ? Math.min(Math.max(parsedLimit, 1), 500) : 50;
  const { rows } = await pool.query(
    `SELECT * FROM integration_events WHERE integration_id = $1 ORDER BY created_at DESC LIMIT $2`,
    [req.params.id, limit]
  );
  res.json({ events: rows });
});
