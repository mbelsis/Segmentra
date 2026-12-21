import dgram from 'node:dgram';
import net from 'node:net';
import { pool } from '../db/pool.js';
import { BlockedDestinationError, destinationChecksDisabled, isBlockedAddress, isBlockedHostname, normalizeHost, safeLookup } from '../lib/safe-http.js';
import { loadFullConfig } from './config-secrets.js';
import { maskConfigSecrets } from './secret-mask.js';

interface SyslogConfig {
  host: string;
  port: number;
  protocol: 'udp' | 'tcp';
  facility: number; // 1=user, 4=auth, 10=security, 13=audit, 16-23=local0-7
  severity: number; // 6=info, 4=warning, 3=error
}

export type SiemAuditEvent = {
  /** audit_events.id (sent as the eventId SD parameter so a receiver can deduplicate and correlate with /api/audit). */
  id?: string;
  /** audit_events.timestamp: the RFC 5424 TIMESTAMP is the time of the event, not the time it was sent. */
  timestamp?: Date | string;
  /** Source IP recorded with the event (audit_events.ip_address). */
  ipAddress?: string | null;
  action: string;
  actorUsername?: string;
  entityType: string;
  entityId: string;
  metadata?: Record<string, any>;
};

/** Escape an SD-PARAM value per RFC 5424 section 6.3.3: '"', '\' and ']' must be escaped. */
export function escapeSdParamValue(value: string): string {
  return value.replace(/["\\\]]/g, '\\$&');
}

/**
 * Neutralise control characters (below 0x20, and 0x7f) so a value can never end the syslog line and start a
 * forged message (LF / CR on line-oriented collectors) or carry terminal escapes: each one becomes "#" plus its
 * three-digit octal code, the rsyslog convention (LF -> "#012").
 */
export function neutralizeControlChars(value: string): string {
  return value.replace(/[\u0000-\u001f\u007f]/g, (c) => `#${c.charCodeAt(0).toString(8).padStart(3, '0')}`);
}

/** Marker appended to a value or to the SD element when something was cut. */
export const SIEM_TRUNCATION_MARKER = '...(truncated)';
const SD_VALUE_MAX = 200;
const SD_META_MAX_KEYS = 10;

function sdParamName(name: string): string {
  return name.replace(/[^a-zA-Z0-9_]/g, '_').slice(0, 32) || 'param';
}

/**
 * SD-PARAM names Segmentra sets itself. A metadata key that maps to one of them (or to a name already used) is
 * renamed with the prefix "meta_" (and a numeric suffix if still taken): RFC 5424 does not forbid repeated names
 * and many parsers keep the last value, so metadata { action: "x" } must never override the audit action.
 */
export const SIEM_RESERVED_SD_PARAMS = ['action', 'actor', 'entityType', 'entityId', 'eventId', 'sourceIp', 'truncated'] as const;

function uniqueSdParamName(key: string, used: Set<string>): string {
  let name = sdParamName(key);
  if (!used.has(name)) return name;
  name = sdParamName(`meta_${key}`);
  for (let i = 2; used.has(name); i++) name = `${sdParamName(`meta_${key}`).slice(0, 28)}_${i}`;
  return name;
}

function sdParam(name: string, value: string, maxLen = SD_VALUE_MAX): string {
  const safeName = sdParamName(name);
  // Neutralise, then truncate (with a marker), then escape, so we never cut an escape sequence in half.
  let v = neutralizeControlChars(value);
  if (v.length > maxLen) v = v.slice(0, maxLen - SIEM_TRUNCATION_MARKER.length) + SIEM_TRUNCATION_MARKER;
  return `${safeName}="${escapeSdParamValue(v)}"`;
}

function eventTimestamp(ts: Date | string | undefined): string {
  if (ts !== undefined && ts !== null) {
    const d = ts instanceof Date ? ts : new Date(String(ts));
    if (!Number.isNaN(d.getTime())) return d.toISOString();
  }
  return new Date().toISOString();
}

export function buildSyslogMessage(event: SiemAuditEvent, config: Partial<SyslogConfig>): string {
  const timestamp = eventTimestamp(event.timestamp);
  const hostname = 'segmentra';
  const appName = 'segmentra-audit';
  // Build structured data (RFC 5424 SD-ELEMENT). The first four parameters keep their historical order
  // (collectors parse them positionally); eventId and sourceIp follow.
  const sdParams = [
    sdParam('action', event.action),
    sdParam('actor', event.actorUsername || 'system'),
    sdParam('entityType', event.entityType),
    sdParam('entityId', event.entityId),
    ...(event.id ? [sdParam('eventId', event.id)] : []),
    ...(event.ipAddress ? [sdParam('sourceIp', String(event.ipAddress))] : []),
  ];
  if (event.metadata && typeof event.metadata === 'object') {
    // Add top-level metadata fields (limited to prevent oversized messages). Values under
    // secret-like keys (password, token, apiKey, ...) are masked as defense in depth: audit
    // metadata must never carry secrets, but it is written by many call sites.
    const allEntries = Object.entries(maskConfigSecrets(event.metadata));
    const used = new Set<string>(SIEM_RESERVED_SD_PARAMS);
    for (const [k, v] of allEntries.slice(0, SD_META_MAX_KEYS)) {
      const val = v !== null && typeof v === 'object' ? JSON.stringify(v) : String(v);
      const name = uniqueSdParamName(k, used);
      used.add(name);
      sdParams.push(sdParam(name, val));
    }
    if (allEntries.length > SD_META_MAX_KEYS) {
      // Say what was left out so the receiver knows the metadata is incomplete (the full event is in /api/audit).
      sdParams.push(sdParam('truncated', `${allEntries.length - SD_META_MAX_KEYS} more metadata keys: ${allEntries.slice(SD_META_MAX_KEYS).map(([k]) => k).join(',')}`));
    }
  }
  const structuredData = `[audit@segmentra ${sdParams.join(' ')}]`;
  const msgText = neutralizeControlChars(`${event.action} by ${event.actorUsername || 'system'} on ${event.entityType}:${event.entityId}`);

  const facility = config.facility ?? 13; // default: audit
  const severity = config.severity ?? 6; // default: informational
  const priority = facility * 8 + severity;

  // RFC 5424 format: <priority>VERSION TIMESTAMP HOSTNAME APP-NAME PROCID MSGID SD MSG
  return `<${priority}>1 ${timestamp} ${hostname} ${appName} - - ${structuredData} ${msgText}`;
}

function parseConfig(raw: unknown): Partial<SyslogConfig> {
  return (typeof raw === 'string' ? JSON.parse(raw) : raw ?? {}) as Partial<SyslogConfig>;
}

/**
 * Static destination check for a SIEM collector host, the same rules as webhook URLs (lib/safe-http.ts):
 * loopback, link-local / cloud metadata and unspecified addresses and names such as "localhost" or
 * "metadata.google.internal" are refused unless SEGMENTRA_ALLOW_PRIVATE_WEBHOOKS=true; RFC1918 is allowed.
 * DNS names are checked again at send time (safeLookup), so a name that later resolves to a blocked
 * address is refused too. Returns an error message, or null when the host is acceptable.
 */
export function siemDestinationError(rawHost: unknown): string | null {
  if (typeof rawHost !== 'string' || !rawHost.trim()) return 'SIEM integration config requires "host"';
  const host = normalizeHost(rawHost.trim());
  if (/[\s/]/.test(host)) return `SIEM host "${host}" is not a host name or IP address`;
  if (destinationChecksDisabled()) return null;
  if (isBlockedHostname(host)) return `destination host "${host}" is not allowed`;
  if (net.isIP(host) && isBlockedAddress(host)) return `destination address ${host} is not allowed`;
  return null;
}

/**
 * Transport of a SIEM config. A config without `protocol` is UDP: that was the default before TCP became the
 * default for new integrations (the create route stores `protocol: "tcp"` explicitly), so existing integrations
 * keep sending where their collector listens.
 */
export function siemProtocol(rawConfig: unknown): 'udp' | 'tcp' {
  return parseConfig(rawConfig).protocol === 'tcp' ? 'tcp' : 'udp';
}

/** Shown when a SIEM integration sends over UDP. */
export const SIEM_UDP_WARNING =
  'This SIEM integration uses UDP: Segmentra cannot tell whether events arrive, so events lost while the collector is down or the network drops them are never resent. Use TCP ("protocol": "tcp") if the collector supports it.';

/** Send one event to one SIEM config. Throws on misconfiguration or transport errors. */
export async function sendEventToSiem(rawConfig: unknown, event: SiemAuditEvent): Promise<void> {
  const config = parseConfig(rawConfig);
  if (!config.host || !config.port) {
    throw new Error('SIEM integration config requires "host" and "port"');
  }
  const port = Number(config.port);
  if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error('Invalid SIEM port');
  const destError = siemDestinationError(config.host);
  if (destError) throw new BlockedDestinationError(destError);
  const host = normalizeHost(String(config.host).trim());
  const message = buildSyslogMessage(event, config);
  if (siemProtocol(config) === 'udp') {
    await sendUdp(host, port, message);
  } else {
    await sendTcp(host, port, message);
  }
}

/**
 * Connectivity test for a single SIEM integration. Throws with the real error so the caller
 * can report failure (UDP can only detect local/DNS errors; TCP detects connection failures).
 */
export async function testSiemIntegration(integrationId: string, event: SiemAuditEvent): Promise<void> {
  const { rows } = await pool.query(
    `SELECT config, config_secret_id FROM integrations WHERE id = $1 AND type = 'siem'`,
    [integrationId]
  );
  if (!rows[0]) throw new Error('SIEM integration not found');
  await sendEventToSiem(await loadFullConfig(rows[0]), event);
}

/** How long the farewell event to a SIEM that is being disabled, deleted or retargeted may take. */
export const SIEM_FAREWELL_TIMEOUT_MS = 5_000;

/**
 * Best effort, bounded: tell a SIEM destination that it stops receiving Segmentra's audit events (the integration is
 * disabled, deleted or pointed elsewhere) BEFORE the change takes effect. The audit event of the change itself is
 * written afterwards and therefore only reaches the new configuration (if any), so without this the old collector
 * would simply go quiet. Never throws; returns what happened, for the audit event of the change.
 */
export async function sendSiemFarewell(rawConfig: unknown, event: SiemAuditEvent, timeoutMs = SIEM_FAREWELL_TIMEOUT_MS): Promise<{ sent: boolean; error?: string }> {
  let timer: NodeJS.Timeout | undefined;
  try {
    await Promise.race([
      sendEventToSiem(rawConfig, { ...event, timestamp: event.timestamp ?? new Date() }),
      new Promise<never>((_, reject) => { timer = setTimeout(() => reject(new Error(`no answer within ${timeoutMs} ms`)), timeoutMs); timer.unref?.(); }),
    ]);
    return { sent: true };
  } catch (e: any) {
    return { sent: false, error: String(e?.message ?? e).slice(0, 200) };
  } finally {
    if (timer) clearTimeout(timer);
  }
}

/** system_settings key: when SIEM forwarding was first active (never cleared; the forwarding-gap check counts from it). */
export const SIEM_FORWARDING_SINCE_KEY = 'siem_forwarding_since';

/**
 * Record (once) that SIEM forwarding is active. Called when a SIEM integration is created or updated enabled and by
 * the catch-up sweep. The marker survives deleting or disabling every SIEM integration, so a period without forwarding
 * after one existed is reported as SIEM_FORWARDING_GAP. Never throws.
 */
export async function markSiemForwardingStarted(db: { query: (sql: string, params?: any[]) => Promise<any> } = pool): Promise<void> {
  try {
    await db.query(
      `INSERT INTO system_settings (key, value, description, updated_at)
       VALUES ($1, now()::text, 'First time an enabled SIEM integration existed (audit forwarding gap check)', now())
       ON CONFLICT (key) DO NOTHING`,
      [SIEM_FORWARDING_SINCE_KEY]
    );
  } catch (e: any) {
    // eslint-disable-next-line no-console
    console.error(`[SIEM] Cannot record that forwarding is active: ${e?.message ?? e}`);
  }
}

const ENABLED_CACHE_MS = 10_000;
let enabledCache: { at: number; configs: Partial<SyslogConfig>[] } | null = null;

/**
 * How long a collector that failed is left out while another collector still takes the events. Without it one
 * collector that silently drops TCP connections costs the 5 s connect timeout for every event, for all collectors.
 */
export const SIEM_COLLECTOR_COOLDOWN_MS = 60_000;
/** Collector ("protocol:host:port") -> time until which it is skipped. */
const collectorDownUntil = new Map<string, number>();

function collectorKey(config: Partial<SyslogConfig>): string {
  return `${siemProtocol(config)}:${String(config.host).trim().toLowerCase()}:${config.port}`;
}

/** Drop the cached list of enabled SIEM integrations and the collector cooldowns (call after integrations change). */
export function invalidateSiemIntegrationCache(): void {
  enabledCache = null;
  collectorDownUntil.clear();
}

/** For tests: forget which collectors are cooling down. */
export function resetSiemCollectorCooldownForTests(): void {
  collectorDownUntil.clear();
}

/** Enabled SIEM integration configs (decrypted), cached for 10 seconds. */
export async function getEnabledSiemConfigs(): Promise<Partial<SyslogConfig>[]> {
  if (enabledCache && Date.now() - enabledCache.at < ENABLED_CACHE_MS) return enabledCache.configs;
  const { rows } = await pool.query(
    `SELECT id, config, config_secret_id FROM integrations WHERE type = 'siem' AND enabled = true`
  );
  const configs: Partial<SyslogConfig>[] = [];
  for (const row of rows) {
    try {
      const config = parseConfig(await loadFullConfig(row));
      if (config.host && config.port) configs.push(config);
    } catch (e: any) {
      // eslint-disable-next-line no-console
      console.error(`[SIEM] Cannot load config of integration ${row.id}: ${e.message}`);
    }
  }
  enabledCache = { at: Date.now(), configs };
  return configs;
}

/**
 * Send a syslog message (RFC 5424 format) to every enabled SIEM collector, in parallel.
 * Never throws; returns how many collectors accepted the message and how many there were.
 *
 * A collector whose send failed is skipped for SIEM_COLLECTOR_COOLDOWN_MS, but only while another collector takes
 * the event: when none did, the skipped ones are tried as well, so a single collector and "all down" behave as
 * before (the listener's collectorsDownSince handling and the sweep decide when to retry). A skipped collector
 * still counts in `targets`. It does not get the events it missed: delivery is at-least-once to the
 * collector set, not per collector (see siem-audit-listener.ts).
 *
 * Do not call this for audit events: every audit_events row is forwarded by siem-audit-listener.ts
 * (DB trigger + LISTEN, two-phase claim). Calling it as well would send duplicates.
 */
export async function forwardAuditToSiem(event: SiemAuditEvent): Promise<{ sent: number; targets: number }> {
  let sent = 0;
  let targets = 0;
  try {
    const configs = await getEnabledSiemConfigs();
    targets = configs.length;
    const now = Date.now();
    const ready = configs.filter((c) => (collectorDownUntil.get(collectorKey(c)) ?? 0) <= now);
    const cooling = configs.filter((c) => !ready.includes(c));
    const sendTo = async (list: Partial<SyslogConfig>[]): Promise<number> => {
      const results = await Promise.all(list.map(async (config) => {
        const key = collectorKey(config);
        try {
          await sendEventToSiem(config, event);
          collectorDownUntil.delete(key);
          return true;
        } catch (e: any) {
          if (configs.length > 1) collectorDownUntil.set(key, Date.now() + SIEM_COLLECTOR_COOLDOWN_MS);
          // eslint-disable-next-line no-console
          console.error(`[SIEM] Failed to send syslog to ${config.host}:${config.port}: ${e.message}`);
          return false;
        }
      }));
      return results.filter(Boolean).length;
    };
    sent = await sendTo(ready);
    // Nobody took the event: the collectors that are cooling down are tried too, so "no collector accepted it"
    // always means every collector was tried.
    if (sent === 0 && cooling.length > 0) sent = await sendTo(cooling);
  } catch (e) {
    // eslint-disable-next-line no-console
    console.error('[SIEM] Error in forwardAuditToSiem:', e);
  }
  return { sent, targets };
}

function sendUdp(host: string, port: number, message: string): Promise<void> {
  return new Promise((resolve, reject) => {
    // The destination is resolved once with safeLookup (refused when it points at a blocked address) and
    // the datagram goes to that address. The socket itself must NOT use safeLookup: dgram also resolves
    // its own bind address (0.0.0.0 / ::) through the socket's lookup, which the check would refuse and
    // emit as an unhandled socket error.
    safeLookup(host, { all: false }, (lookupErr, address, family) => {
      if (lookupErr) return reject(lookupErr);
      const ip = String(address);
      const client = dgram.createSocket(family === 6 || net.isIPv6(ip) ? 'udp6' : 'udp4');
      let settled = false;
      const finish = (err?: Error | null) => {
        if (settled) return;
        settled = true;
        try { client.close(); } catch { /* already closed */ }
        if (err) reject(err);
        else resolve();
      };
      client.on('error', (err) => finish(err));
      const buf = Buffer.from(message, 'utf8');
      client.send(buf, 0, buf.length, port, ip, (err) => finish(err));
    });
  });
}

function sendTcp(host: string, port: number, message: string): Promise<void> {
  return new Promise((resolve, reject) => {
    const client = new net.Socket();
    const timeout = setTimeout(() => {
      client.destroy();
      reject(new Error('TCP syslog connection timeout'));
    }, 5000);

    client.connect({ port, host, lookup: safeLookup as any }, () => {
      // TCP syslog with octet-counting framing (RFC 6587): MSG-LEN SP SYSLOG-MSG
      client.write(`${Buffer.byteLength(message, 'utf8')} ${message}`, (err) => {
        clearTimeout(timeout);
        if (err) {
          // The write failed (connection reset, ...): the event was not delivered and must stay unforwarded.
          client.destroy();
          reject(err);
          return;
        }
        client.end();
        resolve();
      });
    });

    client.on('error', (err) => {
      clearTimeout(timeout);
      client.destroy();
      reject(err);
    });
  });
}
