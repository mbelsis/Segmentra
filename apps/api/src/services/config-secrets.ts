/**
 * Encrypted storage for integration and notification-channel configuration.
 *
 * The whole config object (API keys, webhook URLs with tokens, auth headers, custom headers...)
 * is stored encrypted in secret_store (AES-256-GCM, see crypto.ts) and referenced by
 * integrations.config_secret_id / notification_channels.config_secret_id. The plain `config`
 * jsonb column only holds a MASKED copy, used for display; it is never read to talk to an
 * external system. Rows created before migration 031 are encrypted once at startup by
 * migratePlaintextConfigs().
 */
import type { PoolClient } from 'pg';

import { pool } from '../db/pool.js';
import { decryptBlob, encryptBlob } from './crypto.js';
import { MASK_PREFIX, isMaskedValue, isSensitiveKey, maskConfigSecrets, maskSecret, maskUrlSecrets, mergeConfigSecrets } from './secret-mask.js';

export type ConfigKind = 'integration' | 'notification_channel';

const SECRET_TYPE: Record<ConfigKind, string> = {
  integration: 'INTEGRATION_CONFIG',
  notification_channel: 'NOTIFICATION_CONFIG',
};
const TABLE: Record<ConfigKind, string> = {
  integration: 'integrations',
  notification_channel: 'notification_channels',
};

type Queryable = Pick<PoolClient, 'query'>;

/** Returned by an inTransaction callback to roll back without an error (for example: the row is gone, answer 404). */
export const ROLLBACK = Symbol('rollback');

/**
 * Run `fn` in one transaction on its own connection. Used where an encrypted secret, the row that points to it and
 * the audit event of the change must be stored together or not at all: a failure after the secret was replaced must
 * not leave a new destination behind the old display copy with no audit event. Never do network I/O inside.
 */
export async function inTransaction<T>(fn: (db: PoolClient) => Promise<T | typeof ROLLBACK>): Promise<T | typeof ROLLBACK> {
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const result = await fn(client);
    await client.query(result === ROLLBACK ? 'ROLLBACK' : 'COMMIT');
    return result;
  } catch (e) {
    await client.query('ROLLBACK').catch(() => {});
    throw e;
  } finally {
    client.release();
  }
}

/** No control characters (names are shown in lists, audit events and syslog; PostgreSQL text cannot store NUL). */
export const NO_CONTROL_CHARS = /^[^\u0000-\u001f\u007f]*$/;

export function parseConfigValue(raw: unknown): Record<string, any> {
  if (!raw) return {};
  if (typeof raw === 'string') {
    try {
      const v = JSON.parse(raw);
      return v && typeof v === 'object' && !Array.isArray(v) ? v : {};
    } catch {
      return {};
    }
  }
  return typeof raw === 'object' && !Array.isArray(raw) ? (raw as Record<string, any>) : {};
}

// ---- Masking (display copies) --------------------------------------------------------------

const CHANNEL_URL_KEYS = ['url', 'webhookUrl'] as const;
/** Integration keys that may hold a URL (a bare SIEM `host` is not a URL and stays as it is). */
const INTEGRATION_URL_KEYS = ['url', 'webhookUrl', 'baseUrl', 'endpoint', 'apiUrl'] as const;
const URL_RE = /^[a-z][a-z0-9+.-]*:\/\//i;

/** URL-valued keys: shown as scheme://host[:port]/•••• only (maskUrlSecrets). */
function maskUrlKeys(c: Record<string, any>, keys: readonly string[]): Record<string, any> {
  for (const k of keys) {
    if (typeof c[k] === 'string' && URL_RE.test(c[k].trim())) c[k] = maskUrlSecrets(c[k]);
  }
  return c;
}

/** A URL sent back in its masked display form keeps the stored URL. */
function keepMaskedUrls(merged: Record<string, any>, existing: Record<string, any>, incoming: Record<string, any>, keys: readonly string[]) {
  for (const k of keys) {
    if (typeof incoming[k] === 'string' && typeof existing[k] === 'string' && incoming[k] !== existing[k]
        && incoming[k] === maskUrlSecrets(existing[k])) {
      merged[k] = existing[k];
    }
  }
}

/**
 * URL keys of an incoming config that carry the mask marker without being the masked form of the stored URL: the
 * masked display value was edited (for example its host). Saving it would store the marker as the path and leave a
 * channel that silently fails, so the update is refused (400 masked_url_edited) and the full URL must be typed.
 */
function editedMaskedUrlKeys(existing: Record<string, any>, incoming: Record<string, any>, keys: readonly string[]): string[] {
  return keys.filter((k) => typeof incoming[k] === 'string' && incoming[k].includes(MASK_PREFIX)
    && !(typeof existing[k] === 'string' && (incoming[k] === existing[k] || incoming[k] === maskUrlSecrets(existing[k]))));
}

export function editedMaskedUrls(kind: ConfigKind, existing: Record<string, any>, incoming: Record<string, any>): string[] {
  return editedMaskedUrlKeys(existing, incoming, kind === 'integration' ? INTEGRATION_URL_KEYS : CHANNEL_URL_KEYS);
}

/** Display copy of an integration config: sensitive keys and everything after the authority of URL keys masked. */
export function maskIntegrationConfig(config: unknown): Record<string, any> {
  return maskUrlKeys(maskConfigSecrets(parseConfigValue(config)), INTEGRATION_URL_KEYS);
}

/** Display copy of a channel config: authHeader/tokens, webhook URLs (all but scheme, host, port) and custom header values masked. */
export function maskChannelConfig(config: unknown): Record<string, any> {
  const c = maskConfigSecrets(parseConfigValue(config));
  for (const k of CHANNEL_URL_KEYS) {
    if (typeof c[k] === 'string') c[k] = maskUrlSecrets(c[k]);
  }
  if (c.customHeaders && typeof c.customHeaders === 'object') {
    c.customHeaders = Object.fromEntries(
      // maskSecret: a short value (8 characters or fewer) is hidden entirely, never shown as its own "last 4".
      Object.entries(c.customHeaders).map(([k, v]) => [k, typeof v === 'string' && v.length > 0 ? maskSecret(v) : v])
    );
  }
  return c;
}

export function maskConfigFor(kind: ConfigKind, config: unknown): Record<string, any> {
  return kind === 'integration' ? maskIntegrationConfig(config) : maskChannelConfig(config);
}

/**
 * Apply an incoming channel config on top of the stored (decrypted) one: masked/omitted secrets
 * keep their value, a URL equal to the masked form of the stored URL keeps the stored URL, and a
 * masked custom header value keeps the stored header value.
 */
export function mergeChannelConfig(existing: Record<string, any>, incoming: Record<string, any>): Record<string, any> {
  const merged = mergeConfigSecrets(existing, incoming) as Record<string, any>;
  keepMaskedUrls(merged, existing, incoming, CHANNEL_URL_KEYS);
  if (incoming.customHeaders && typeof incoming.customHeaders === 'object') {
    const prev = existing.customHeaders && typeof existing.customHeaders === 'object' ? existing.customHeaders : {};
    merged.customHeaders = Object.fromEntries(
      Object.entries(incoming.customHeaders)
        .map(([k, v]) => (typeof v === 'string' && v.startsWith(MASK_PREFIX)
          ? (prev[k] !== undefined ? [k, prev[k]] : null)
          : [k, v]))
        .filter((e): e is [string, unknown] => e !== null)
    );
  }
  return merged;
}

export function mergeIntegrationConfig(existing: Record<string, any>, incoming: Record<string, any>): Record<string, any> {
  const merged = mergeConfigSecrets(existing, incoming) as Record<string, any>;
  keepMaskedUrls(merged, existing, incoming, INTEGRATION_URL_KEYS);
  return merged;
}

// ---- Encrypted storage ---------------------------------------------------------------------

/** Decrypt the full config of a row. Falls back to the plain column only for not-yet-migrated rows. */
export async function loadFullConfig(row: { config?: unknown; config_secret_id?: string | null }): Promise<Record<string, any>> {
  if (!row.config_secret_id) return parseConfigValue(row.config);
  const { rows } = await pool.query(`SELECT encrypted_blob FROM secret_store WHERE id = $1`, [row.config_secret_id]);
  if (!rows[0]) throw new Error('Encrypted configuration not found (secret_store row missing); re-enter the configuration');
  return parseConfigValue(decryptBlob(rows[0].encrypted_blob as Buffer).toString('utf8'));
}

/**
 * Encrypt a full config. Updates the existing secret_store row in place when secretId is given,
 * otherwise creates one. Returns the secret id and the masked display copy for the `config` column.
 */
export async function storeFullConfig(
  kind: ConfigKind,
  name: string,
  config: Record<string, any>,
  secretId: string | null | undefined,
  db: Queryable = pool
): Promise<{ secretId: string; displayConfig: Record<string, any> }> {
  const blob = encryptBlob(Buffer.from(JSON.stringify(config ?? {}), 'utf8'));
  if (secretId) {
    const { rowCount } = await db.query(
      `UPDATE secret_store SET encrypted_blob = $2, rotated_at = now(), is_active = true WHERE id = $1`,
      [secretId, blob]
    );
    if (rowCount) return { secretId, displayConfig: maskConfigFor(kind, config) };
  }
  const { rows } = await db.query(
    `INSERT INTO secret_store (name, type, encrypted_blob) VALUES ($1, $2, $3) RETURNING id`,
    [`${kind}:${name}`.slice(0, 200), SECRET_TYPE[kind], blob]
  );
  return { secretId: rows[0].id, displayConfig: maskConfigFor(kind, config) };
}

export async function deleteConfigSecret(secretId: string | null | undefined, db: Queryable = pool): Promise<void> {
  if (!secretId) return;
  await db.query(`DELETE FROM secret_store WHERE id = $1 AND type IN ('INTEGRATION_CONFIG', 'NOTIFICATION_CONFIG')`, [secretId]);
}

/**
 * One-time, idempotent startup migration: encrypt plaintext configs left by versions before
 * migration 031 (rows with config_secret_id IS NULL and a non-empty config) and replace the
 * plain column with the masked copy. Safe with several API replicas (row lock + SKIP LOCKED).
 */
export async function migratePlaintextConfigs(): Promise<{ integrations: number; channels: number; remasked: number }> {
  const result = { integrations: 0, channels: 0, remasked: 0 };
  for (const kind of ['integration', 'notification_channel'] as ConfigKind[]) {
    const table = TABLE[kind];
    for (;;) {
      const client = await pool.connect();
      let migrated = false;
      try {
        await client.query('BEGIN');
        const { rows } = await client.query(
          `SELECT id, name, config FROM ${table}
            WHERE config_secret_id IS NULL AND config IS NOT NULL AND config <> '{}'::jsonb AND config <> 'null'::jsonb
            LIMIT 1 FOR UPDATE SKIP LOCKED`
        );
        if (!rows[0]) {
          await client.query('COMMIT');
          break;
        }
        const full = parseConfigValue(rows[0].config);
        const { secretId, displayConfig } = await storeFullConfig(kind, rows[0].name, full, null, client);
        await client.query(`UPDATE ${table} SET config = $2::jsonb, config_secret_id = $3 WHERE id = $1`, [
          rows[0].id, JSON.stringify(displayConfig), secretId,
        ]);
        await client.query('COMMIT');
        migrated = true;
      } catch (e) {
        await client.query('ROLLBACK').catch(() => {});
        throw e;
      } finally {
        client.release();
      }
      if (migrated) {
        if (kind === 'integration') result.integrations++;
        else result.channels++;
      }
    }
    // Display copies written by older versions may still show secrets that their masking missed (a webhook token
    // in an ordinary path segment or query parameter): rewrite them with the current masking. Idempotent.
    const { rows: shown } = await pool.query(`SELECT id, config FROM ${table} WHERE config_secret_id IS NOT NULL`);
    for (const row of shown) {
      const current = parseConfigValue(row.config);
      const remasked = maskConfigFor(kind, current);
      if (JSON.stringify(remasked) !== JSON.stringify(current)) {
        await pool.query(`UPDATE ${table} SET config = $2::jsonb WHERE id = $1 AND config_secret_id IS NOT NULL`, [row.id, JSON.stringify(remasked)]);
        result.remasked++;
      }
    }
  }
  return result;
}

// ---- Destination changes (F-10) ------------------------------------------------------------------------------------

const DESTINATION_KEYS: Record<ConfigKind, readonly string[]> = {
  notification_channel: ['url', 'webhookUrl'],
  integration: ['host', 'url', 'webhookUrl', 'baseUrl', 'endpoint', 'apiUrl'],
};

const DEFAULT_PORTS: Record<string, string> = { 'http:': '80', 'https:': '443' };

/**
 * Where a destination value sends data. `display`: scheme://host:port (or host[:port] for a bare host such as the
 * SIEM `host` with its separate `port` field), safe for audit events and messages. `key`: what is compared to decide
 * whether the destination changed: for a URL also the path (another path on the same server can be another
 * receiver), never the query (it may carry the very secrets that are being protected).
 */
function destinationOf(value: unknown, port: unknown): { display: string; key: string } | null {
  if (typeof value !== 'string' || !value.trim()) return null;
  const v = value.trim();
  if (URL_RE.test(v)) {
    try {
      const u = new URL(v);
      const host = u.hostname.replace(/^\[|\]$/g, '').toLowerCase().replace(/\.$/, '');
      const effectivePort = u.port || DEFAULT_PORTS[u.protocol] || '';
      const authority = `${u.protocol}//${host.includes(':') ? `[${host}]` : host}${effectivePort ? `:${effectivePort}` : ''}`;
      return { display: authority, key: `${authority}${u.pathname.replace(/\/+$/, '') || ''}` };
    } catch {
      return { display: '(invalid URL)', key: v.toLowerCase() };
    }
  }
  const host = v.replace(/^\[|\]$/g, '').toLowerCase().replace(/\.$/, '');
  const p = port === undefined || port === null || port === '' ? '' : `:${String(port).trim()}`;
  return { display: `${host}${p}`, key: `${host}${p}` };
}

function destinationParts(kind: ConfigKind, config: Record<string, any> | null | undefined): { display: string; key: string } | null {
  const display: string[] = [];
  const key: string[] = [];
  for (const k of DESTINATION_KEYS[kind]) {
    // The separate port field belongs to the bare host (SIEM); URLs carry their own.
    const d = destinationOf(config?.[k], k === 'host' ? config?.port : undefined);
    if (d) {
      display.push(`${k}=${d.display}`);
      key.push(`${k}=${d.key}`);
    }
  }
  return display.length ? { display: display.join(' '), key: key.join(' ') } : null;
}

/** The destinations of a config ("url=https://hooks.example.com:443"), or null when it has none. Never a path or query. */
export function configDestination(kind: ConfigKind, config: Record<string, any> | null | undefined): string | null {
  return destinationParts(kind, config)?.display ?? null;
}

/**
 * Sensitive values (dotted paths) of `merged` that are the stored ones and were not re-entered in `incoming`:
 * omitted or sent back masked, at any depth.
 */
function keptSensitivePaths(existing: unknown, incoming: unknown, merged: unknown, prefix: string, out: string[]) {
  if (!merged || typeof merged !== 'object') return;
  const ex = (existing && typeof existing === 'object' ? existing : {}) as Record<string, any>;
  const inc = (incoming && typeof incoming === 'object' ? incoming : null) as Record<string, any> | null;
  for (const [k, v] of Object.entries(merged as Record<string, any>)) {
    if (prefix === '' && k === 'customHeaders') continue; // header values are checked below (their names need not look secret)
    const path = prefix ? `${prefix}.${k}` : k;
    if (isSensitiveKey(k) && (typeof v === 'string' || typeof v === 'number') && v !== '') {
      const reEntered = inc !== null && k in inc && !isMaskedValue(inc[k]);
      if (!reEntered && ex[k] === v) out.push(path);
    } else if (isSensitiveKey(k) && Array.isArray(v)) {
      // A list of secrets: an element is kept when it is a stored one that was not typed again (it came back masked,
      // or the list was omitted).
      const exList: unknown[] = Array.isArray(ex[k]) ? ex[k] : [];
      const incList: unknown[] | null = inc !== null && Array.isArray(inc[k]) ? inc[k] : null;
      v.forEach((el, i) => {
        if ((typeof el === 'string' || typeof el === 'number') && el !== '') {
          const reEntered = incList !== null && incList.includes(el);
          if (!reEntered && exList.includes(el)) out.push(`${path}[${i}]`);
        } else if (el && typeof el === 'object') {
          keptSensitivePaths(exList[i], incList ? incList[i] : undefined, el, `${path}[${i}]`, out);
        }
      });
    } else if (v && typeof v === 'object') {
      keptSensitivePaths(ex[k], inc ? inc[k] : undefined, v, path, out);
    }
  }
}

/**
 * When an update sends a config to a different destination (scheme, host, effective port, or the path of a URL),
 * secrets that the update did not re-enter (omitted or sent back masked, also in nested objects) must not follow
 * it: an admin who only sees masked values could otherwise point the channel at a server of their choice and
 * receive the stored Authorization header or API key.
 * Returns the secret keys that would be kept for the new destination (empty: fine) and the old/new destination
 * (display form, without path or query).
 */
export function secretsKeptForNewDestination(
  kind: ConfigKind,
  existing: Record<string, any>,
  incoming: Record<string, any>,
  merged: Record<string, any>
): { from: string | null; to: string | null; changed: boolean; keptSecrets: string[] } {
  const before = destinationParts(kind, existing);
  const after = destinationParts(kind, merged);
  const from = before?.display ?? null;
  const to = after?.display ?? null;
  const changed = before !== null && before.key !== (after?.key ?? null);
  const keptSecrets: string[] = [];
  if (!changed) return { from, to, changed, keptSecrets };
  keptSensitivePaths(existing, incoming, merged, '', keptSecrets);
  const prevHeaders = existing.customHeaders && typeof existing.customHeaders === 'object' ? existing.customHeaders : {};
  const inHeaders = incoming.customHeaders && typeof incoming.customHeaders === 'object' ? incoming.customHeaders : null;
  const mergedHeaders = merged.customHeaders && typeof merged.customHeaders === 'object' ? merged.customHeaders : {};
  for (const [h, v] of Object.entries(mergedHeaders)) {
    if (typeof v !== 'string' || !v) continue;
    const reEntered = inHeaders !== null && h in inHeaders && !isMaskedValue(inHeaders[h]);
    if (!reEntered && prevHeaders[h] === v) keptSecrets.push(`customHeaders.${h}`);
  }
  return { from, to, changed, keptSecrets };
}
