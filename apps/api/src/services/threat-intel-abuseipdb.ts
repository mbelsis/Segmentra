import net from 'node:net';

import { pool } from '../db/pool.js';
import { loadFullConfig } from './config-secrets.js';
import { createDraftVersion, insertRule, loadVersionRules, lockPolicySetAndGetBase } from './policy-version-clone.js';
import { lockEditableVersion, recordPolicyVersionEditor } from '../lib/policy-editors.js';

interface AbuseIPDBEntry {
  ipAddress: string;
  abuseConfidenceScore: number;
  countryCode?: string;
  totalReports?: number;
  lastReportedAt?: string;
}

/** An AbuseIPDB key is printable ASCII without spaces; surrounding whitespace (a pasted line break) is ignored. */
function cleanApiKey(value: unknown): string | null {
  const key = typeof value === 'string' ? value.trim() : '';
  return /^[\x21-\x7e]{1,512}$/.test(key) ? key : null;
}

/**
 * Request headers for AbuseIPDB. fetch() repeats an invalid header value in its error, and that error is audited and
 * shown, so a key that cannot be a header never reaches it.
 */
export function abuseIpdbHeaders(apiKey: unknown): Record<string, string> {
  const key = cleanApiKey(apiKey);
  if (!key) throw new Error('The stored AbuseIPDB API key contains spaces, line breaks or other characters a key cannot have. Enter it again.');
  return { Key: key, Accept: 'application/json' };
}

/**
 * Validate the AbuseIPDB settings of a threat_intel integration config (before they go into the request URL).
 * Returns an error message, or null when the config is acceptable. Missing values use the defaults.
 */
export function threatIntelConfigError(config: Record<string, any>): string | null {
  const intIn = (v: unknown, min: number, max: number) => typeof v === 'number' && Number.isInteger(v) && v >= min && v <= max;
  if (config.confidenceMinimum !== undefined && !intIn(config.confidenceMinimum, 25, 100)) {
    return '"confidenceMinimum" must be an integer between 25 and 100';
  }
  if (config.maxResults !== undefined && !intIn(config.maxResults, 1, 10000)) return '"maxResults" must be an integer between 1 and 10000';
  if (config.expiryDays !== undefined && !intIn(config.expiryDays, 1, 365)) return '"expiryDays" must be an integer between 1 and 365';
  if (config.apiKey !== undefined && config.apiKey !== null && config.apiKey !== '' && !cleanApiKey(config.apiKey)) {
    return '"apiKey" contains spaces, line breaks or other characters an API key cannot have';
  }
  if (config.autoBlock !== undefined && typeof config.autoBlock !== 'boolean') return '"autoBlock" must be true or false';
  if (config.autoBlockPolicySetId !== undefined && config.autoBlockPolicySetId !== null && config.autoBlockPolicySetId !== ''
      && !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(String(config.autoBlockPolicySetId))) {
    return '"autoBlockPolicySetId" must be a policy set id (uuid)';
  }
  return null;
}

/**
 * Sync threat intelligence from AbuseIPDB blacklist API.
 * Requires a free API key from https://www.abuseipdb.com/
 *
 * Integration config format:
 * {
 *   "apiKey": "your-abuseipdb-api-key",
 *   "confidenceMinimum": 90,
 *   "maxResults": 100,
 *   "expiryDays": 7,
 *   "autoBlock": false,
 *   "autoBlockPolicySetId": "uuid-of-policy-set"
 * }
 */
export async function syncAbuseIPDB(integrationId: string, actorUserId?: string | null): Promise<{
  fetched: number;
  newEntries: number;
  updatedEntries: number;
  autoBlockedRules: number;
}> {
  const { rows } = await pool.query(
    `SELECT config, config_secret_id, created_by FROM integrations WHERE id = $1 AND type = 'threat_intel' AND enabled = true`,
    [integrationId]
  );
  if (!rows[0]) throw new Error('Integration not found or not enabled');

  // Full config (apiKey) is decrypted from secret_store.
  const config = await loadFullConfig(rows[0]);
  if (!config.apiKey) {
    throw new Error('AbuseIPDB API key is required. Set it in config: {"apiKey": "your-key", "confidenceMinimum": 90}');
  }

  const configError = threatIntelConfigError(config);
  if (configError) throw new Error(`Invalid AbuseIPDB settings: ${configError}`);
  const confidenceMin: number = config.confidenceMinimum ?? 90;
  const maxResults: number = config.maxResults ?? 100;
  const expiryDays: number = config.expiryDays ?? 7;

  // Call AbuseIPDB Blacklist API
  const query = new URLSearchParams({ confidenceMinimum: String(confidenceMin), limit: String(maxResults) });
  const url = `https://api.abuseipdb.com/api/v2/blacklist?${query.toString()}`;
  const resp = await fetch(url, {
    headers: abuseIpdbHeaders(config.apiKey),
    signal: AbortSignal.timeout(30000),
  });

  if (!resp.ok) {
    const errorText = await resp.text().catch(() => '');
    throw new Error(`AbuseIPDB API returned ${resp.status}: ${errorText}`);
  }

  const data = await resp.json() as { data: AbuseIPDBEntry[] };
  const entries = data.data || [];
  const expiresAt = new Date(Date.now() + expiryDays * 24 * 60 * 60 * 1000);

  // The upsert below relies on the unique index idx_threat_intel_unique (migration 049).
  let newEntries = 0;
  let updatedEntries = 0;

  for (const entry of entries) {
    const result = await pool.query(
      `INSERT INTO threat_intel_entries (integration_id, entry_type, value, threat_type, confidence, source_name, expires_at)
       VALUES ($1, 'ip', $2, $3, $4, 'AbuseIPDB', $5)
       ON CONFLICT (integration_id, entry_type, value)
         DO UPDATE SET confidence = EXCLUDED.confidence, expires_at = EXCLUDED.expires_at, threat_type = EXCLUDED.threat_type
       RETURNING (xmax = 0) as is_new`,
      [
        integrationId,
        entry.ipAddress,
        entry.countryCode ? `abuse (${entry.countryCode})` : 'abuse',
        entry.abuseConfidenceScore,
        expiresAt,
      ]
    );
    if (result.rows[0]?.is_new) newEntries++;
    else updatedEntries++;
  }

  // Update sync status
  await pool.query(
    `UPDATE integrations SET last_sync_at = now(), last_sync_status = 'synced' WHERE id = $1`,
    [integrationId]
  );

  await pool.query(
    `INSERT INTO integration_events (integration_id, direction, event_type, payload, status)
     VALUES ($1, 'inbound', 'threat_intel_sync', $2, 'SUCCESS')`,
    [integrationId, JSON.stringify({ fetched: entries.length, new: newEntries, updated: updatedEntries })]
  );

  // Auto-block if configured
  let autoBlockedRules = 0;
  if (config.autoBlock && config.autoBlockPolicySetId) {
    autoBlockedRules = await createAutoBlockRules(
      config.autoBlockPolicySetId,
      entries,
      integrationId,
      actorUserId ?? rows[0].created_by ?? null
    );
  }

  return { fetched: entries.length, newEntries, updatedEntries, autoBlockedRules };
}

function normalizeBlockCidr(ip: string): string | null {
  const trimmed = String(ip ?? '').trim();
  const family = net.isIP(trimmed);
  if (family === 4) return `${trimmed}/32`;
  if (family === 6) return `${trimmed.toLowerCase()}/128`;
  return null;
}

function normalizeExistingCidr(value: string): string {
  const v = String(value ?? '').trim().toLowerCase();
  if (v.includes('/')) return v;
  const family = net.isIP(v);
  return family === 6 ? `${v}/128` : `${v}/32`;
}

/**
 * A rule that blocks everything from its CIDR source on the way in, like the ones auto-block writes. A DENY for some
 * ports, one protocol or some interfaces leaves the rest of the address's traffic open, so it does not count.
 */
export function blocksSourceCompletely(r: any): boolean {
  const direction = r.direction ?? 'IN';
  return r.action === 'DENY' && r.source_type === 'CIDR' && (direction === 'IN' || direction === 'BOTH')
    && String(r.protocol ?? '').toLowerCase() === 'any' && !String(r.ports ?? '').trim()
    && (r.use_policy_interface_scope !== false || (r.interface_scope_type ?? 'ALL_INTERFACES') === 'ALL_INTERFACES');
}

const AUTO_BLOCK_SUMMARY_PREFIX = 'Auto-generated from AbuseIPDB threat intel';

/**
 * Create a new DRAFT version of the policy set that keeps every existing rule of the base
 * version (latest APPROVED/DEPLOYED, else latest) and prepends DENY rules for newly
 * reported IPs. IPs already blocked in the base version or in a newer version that is still
 * open (DRAFT / PENDING_APPROVAL) are not duplicated, and while an earlier auto-block draft is
 * still a DRAFT, new DENY rules are added to that draft instead of creating another version.
 */
async function createAutoBlockRules(
  policySetId: string,
  entries: AbuseIPDBEntry[],
  integrationId: string,
  actorUserId: string | null
): Promise<number> {
  const client = await pool.connect();
  try {
    await client.query('BEGIN');

    const locked = await lockPolicySetAndGetBase(client, policySetId);
    if (!locked) throw new Error(`Auto-block policy set ${policySetId} not found`);
    const { base, nextVersionNumber } = locked;

    const existingRules = base ? await loadVersionRules(client, base.id) : [];
    const blockedBy = (r: any): string[] => String(r.source_value ?? '').split(',').filter((v) => v.trim()).map(normalizeExistingCidr);
    const alreadyBlocked = new Set(existingRules.filter(blocksSourceCompletely).flatMap(blockedBy));

    // Versions newer than the base that are not approved yet (e.g. the draft from the last sync)
    const { rows: openVersions } = await client.query(
      `SELECT id, status, change_summary FROM policy_versions
        WHERE policy_set_id = $1 AND status IN ('DRAFT', 'PENDING_APPROVAL') AND version_number > $2
        ORDER BY version_number DESC`,
      [policySetId, base?.version_number ?? 0]
    );
    let reusableDraft = openVersions.find(
      (v: any) => v.status === 'DRAFT' && String(v.change_summary ?? '').startsWith(AUTO_BLOCK_SUMMARY_PREFIX)
    );
    if (reusableDraft) {
      // Lock the draft like every other rule writer (a concurrent submit/approve or rule edit waits, or has
      // already moved it out of DRAFT, in which case a new version is created instead).
      const lock = await lockEditableVersion(client, reusableDraft.id);
      if (!lock.ok || lock.version.status !== 'DRAFT') reusableDraft = undefined;
      else reusableDraft = { ...reusableDraft, change_summary: lock.version.change_summary };
    }
    for (const v of openVersions) {
      for (const r of await loadVersionRules(client, v.id)) {
        if (blocksSourceCompletely(r)) for (const cidr of blockedBy(r)) alreadyBlocked.add(cidr);
      }
    }

    const maxRules = 100;
    const newRules: Array<{ cidr: string; entry: AbuseIPDBEntry }> = [];
    for (const entry of entries) {
      if (newRules.length >= maxRules) break;
      const cidr = normalizeBlockCidr(entry.ipAddress);
      if (!cidr || alreadyBlocked.has(cidr)) continue;
      alreadyBlocked.add(cidr);
      newRules.push({ cidr, entry });
    }

    if (newRules.length === 0) {
      await client.query('ROLLBACK');
      return 0;
    }

    let versionId: string;
    if (reusableDraft) {
      // Add to the still-open auto-block draft: shift its rules down, new DENY rules go on top.
      versionId = reusableDraft.id;
      await client.query(
        `UPDATE policy_rules SET order_index = order_index + $2 WHERE policy_version_id = $1`,
        [versionId, newRules.length]
      );
      await client.query(
        `UPDATE policy_versions SET change_summary = $2 WHERE id = $1`,
        [versionId, `${reusableDraft.change_summary}; +${newRules.length} DENY rules (${new Date().toISOString()})`]
      );
    } else {
      versionId = await createDraftVersion(client, {
        policySetId,
        versionNumber: nextVersionNumber,
        base,
        changeSummary: `${AUTO_BLOCK_SUMMARY_PREFIX}: ${newRules.length} new DENY rules prepended to v${base?.version_number ?? 0}`,
        createdBy: actorUserId,
        // The base's rules are carried over below: when it was never approved, its authors become editors too.
        carriesBaseRules: true,
      });
    }

    let orderIndex = 0;
    for (const { cidr, entry } of newRules) {
      await insertRule(client, versionId, orderIndex++, {
        direction: 'IN',
        action: 'DENY',
        protocol: 'any',
        ports: null,
        source_type: 'CIDR',
        source_value: cidr,
        log_mode: 'LOG',
        comment: `Threat Intel: AbuseIPDB confidence ${entry.abuseConfidenceScore}%${entry.countryCode ? ` (${entry.countryCode})` : ''}`,
      });
    }
    // Separation of duties: whoever ran the sync changed this version's content and may not approve it.
    await recordPolicyVersionEditor(client, versionId, actorUserId);
    // New draft: keep all existing rules (all columns), shifted after the new DENY rules, preserving order.
    if (!reusableDraft) {
      for (const r of existingRules) {
        await insertRule(client, versionId, orderIndex++, r);
      }
    }

    await client.query(
      `INSERT INTO audit_events (actor_user_id, action, entity_type, entity_id, metadata)
       VALUES ($1, 'THREAT_INTEL_AUTO_BLOCK', 'policy_version', $2, $3)`,
      [
        actorUserId,
        versionId,
        JSON.stringify({
          integrationId,
          rulesCreated: newRules.length,
          rulesCarriedOver: reusableDraft ? 0 : existingRules.length,
          addedToExistingDraft: Boolean(reusableDraft),
          baseVersionId: base?.id ?? null,
          source: 'AbuseIPDB',
        }),
      ]
    );

    await client.query('COMMIT');
    return newRules.length;
  } catch (e) {
    await client.query('ROLLBACK').catch(() => {});
    throw e;
  } finally {
    client.release();
  }
}
