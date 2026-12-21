import { pool } from '../db/pool.js';
import { loadFullConfig } from './config-secrets.js';
import {
  DEFAULT_OUTBOUND_TIMEOUT_MS,
  normalizeHost,
  postJsonSafe,
  safeResolve,
  validateOutboundUrl,
  type SafeHttpResponse,
} from '../lib/safe-http.js';

/**
 * Validate an outbound webhook URL (SSRF guard). Only http/https are allowed; loopback,
 * link-local and cloud-metadata destinations are rejected unless
 * SEGMENTRA_ALLOW_PRIVATE_WEBHOOKS=true. With resolveDns (default) the hostname is also
 * resolved and every address checked — this is advisory (e.g. when saving a channel); the
 * authoritative check happens at connect time inside postJsonSafe's lookup, so DNS
 * rebinding between this check and the request cannot bypass it.
 * Throws an Error whose message starts with "invalid_webhook_url:".
 */
export async function validateWebhookUrl(rawUrl: unknown, opts: { resolveDns?: boolean } = {}): Promise<URL> {
  const url = validateOutboundUrl(rawUrl);
  if (opts.resolveDns === false || process.env.SEGMENTRA_ALLOW_PRIVATE_WEBHOOKS === 'true') return url;
  const host = normalizeHost(url.hostname);
  try {
    await safeResolve(host);
  } catch (e: any) {
    if (e?.name === 'BlockedDestinationError') throw new Error(`invalid_webhook_url: ${e.message}`);
    throw new Error(`invalid_webhook_url: cannot resolve host "${host}"`);
  }
  return url;
}

/** POST JSON with the SSRF-safe client (validated IP is the one connected to; no redirects; 10s timeout). */
async function postJson(rawUrl: string, headers: Record<string, string>, body: unknown): Promise<SafeHttpResponse> {
  try {
    return await postJsonSafe(rawUrl, headers, body, { timeoutMs: DEFAULT_OUTBOUND_TIMEOUT_MS });
  } catch (e: any) {
    if (e?.name === 'BlockedDestinationError') throw new Error(`invalid_webhook_url: ${e.message}`);
    throw e;
  }
}

function describeBadResponse(service: string, resp: SafeHttpResponse): string {
  if (resp.status >= 300 && resp.status < 400) {
    return `${service} returned redirect ${resp.status} (redirects are not followed)`;
  }
  return `${service} returned ${resp.status}`;
}

/**
 * Every notification event type. This list is the single source of truth: the rule schema of
 * routes/notifications.ts accepts exactly these, so add new event types HERE.
 */
export const NOTIFICATION_EVENT_TYPES = [
  'POLICY_SUBMITTED',
  'POLICY_APPROVED',
  'POLICY_REJECTED',
  'DEPLOYMENT_STARTED',
  'DEPLOYMENT_COMPLETED',
  'DEPLOYMENT_FAILED',
  'COMPLIANCE_DRIFT',
  // Deployed rules no longer match what the version compiles to with today's inventory (services/policy-staleness.ts).
  'POLICY_OUT_OF_DATE',
  'POLICY_EXPIRING_SOON',
  'POLICY_EXPIRED',
  'EXCESSIVE_RULES_DETECTED',
  'AUDIT_RESTORE_FAILED',
  // A learning or policy-test session put hosts into log-only mode (fixer G, G-04). Restore failures of both kinds
  // use AUDIT_RESTORE_FAILED (body.kind = 'learning' | 'policy_test').
  'FIREWALL_SESSION_STARTED',
] as const;

export type NotificationEventType = (typeof NOTIFICATION_EVENT_TYPES)[number];

export interface NotificationPayload {
  eventType: NotificationEventType;
  subject: string;
  body: Record<string, any>;
}

type FilterScalar = string | number | boolean;

/**
 * Rule filter semantics (notification_rules.filter): a JSON object whose keys name fields of the event
 * payload body (dotted paths such as "host.name" reach into nested objects). Every key must match
 * (AND); a scalar value must equal the field (compared as strings, so 42 and "42" match), an array value
 * matches when the field equals any element (OR). A field missing from the event never matches. An
 * empty or absent filter matches every event of the rule's type.
 */
export function notificationFilterMatches(filter: unknown, body: Record<string, any>): boolean {
  if (filter == null) return true;
  if (typeof filter !== 'object' || Array.isArray(filter)) return false;
  for (const [key, expected] of Object.entries(filter as Record<string, unknown>)) {
    let actual: any = body;
    for (const part of key.split('.')) {
      actual = actual != null && typeof actual === 'object' ? actual[part] : undefined;
    }
    if (actual === undefined || actual === null) return false;
    const candidates = (Array.isArray(expected) ? expected : [expected]) as FilterScalar[];
    const actualValues = Array.isArray(actual) ? actual : [actual];
    const ok = candidates.some((c) => actualValues.some((a) => (typeof a === 'object' ? false : String(a) === String(c))));
    if (!ok) return false;
  }
  return true;
}

/** Upper bound for one channel's delivery of one event, retry included. */
export const NOTIFICATION_CHANNEL_DEADLINE_MS = 25_000;
const NOTIFICATION_RETRY_DELAY_MS = 2_000;

/**
 * True for a failure worth one retry: network errors, timeouts, HTTP 429 and 5xx. Configuration
 * errors (missing URL, blocked destination, email not configured) and other 4xx answers are not retried.
 */
export function isRetryableNotificationError(e: unknown): boolean {
  const msg = String((e as any)?.message ?? e ?? '');
  if (/invalid_webhook_url|not configured|not implemented|Unknown channel type|redirect/i.test(msg)) return false;
  const status = /returned (\d{3})/.exec(msg);
  if (status) {
    const code = Number(status[1]);
    return code === 429 || code >= 500;
  }
  return true; // timeouts, ECONNRESET, ECONNREFUSED, DNS errors, ...
}

function withDeadline<T>(p: Promise<T>, ms: number, what: string): Promise<T> {
  let timer: NodeJS.Timeout | undefined;
  return Promise.race([
    p,
    new Promise<T>((_, reject) => { timer = setTimeout(() => reject(new Error(`${what} did not finish within ${ms}ms`)), ms); }),
  ]).finally(() => { if (timer) clearTimeout(timer); });
}

async function deliverToChannel(channelType: string, channelConfig: any, payload: NotificationPayload): Promise<void> {
  if (channelType === 'slack') await sendSlack(channelConfig, payload);
  else if (channelType === 'email') await sendEmail(channelConfig, payload);
  else if (channelType === 'webhook') await sendWebhook(channelConfig, payload);
  else throw new Error(`Unknown channel type: ${channelType}`);
}

/** One delivery attempt, then at most one retry for a transient failure, all within the channel deadline. */
async function deliverWithRetry(channelType: string, channelConfig: any, payload: NotificationPayload): Promise<void> {
  const deadline = Date.now() + NOTIFICATION_CHANNEL_DEADLINE_MS;
  try {
    await withDeadline(deliverToChannel(channelType, channelConfig, payload), NOTIFICATION_CHANNEL_DEADLINE_MS, 'delivery');
  } catch (e) {
    const left = deadline - Date.now() - NOTIFICATION_RETRY_DELAY_MS;
    if (!isRetryableNotificationError(e) || left < 1_000) throw e;
    await new Promise((r) => setTimeout(r, NOTIFICATION_RETRY_DELAY_MS));
    try {
      await withDeadline(deliverToChannel(channelType, channelConfig, payload), left, 'retry');
    } catch (e2: any) {
      throw new Error(`${e2?.message ?? e2} (after one retry; first attempt: ${(e as any)?.message ?? e})`);
    }
  }
}

export async function sendNotification(payload: NotificationPayload): Promise<void> {
  try {
    // Find all enabled rules matching this event type
    const { rows: rules } = await pool.query(
      `SELECT nr.*, nc.name as channel_name, nc.type as channel_type, nc.config as channel_config,
              nc.config_secret_id as channel_config_secret_id
       FROM notification_rules nr
       JOIN notification_channels nc ON nc.id = nr.channel_id
       WHERE nr.event_type = $1 AND nr.enabled = true AND nc.enabled = true`,
      [payload.eventType]
    );

    // Apply each rule's filter, then send at most once per channel even when several rules match.
    const seenChannels = new Set<string>();
    const matching = rules.filter((rule) => {
      if (seenChannels.has(rule.channel_id)) return false;
      if (!notificationFilterMatches(rule.filter, payload.body ?? {})) return false;
      seenChannels.add(rule.channel_id);
      return true;
    });

    // Channels are independent: deliver in parallel so a slow or hanging channel never delays the others.
    await Promise.all(matching.map(async (rule) => {
      let logId: string | null = null;
      try {
        logId = await createLogEntry(rule.channel_id, payload);
        // Full config (webhook URL, auth headers) is decrypted from secret_store.
        const channelConfig = await loadFullConfig({
          config: rule.channel_config,
          config_secret_id: rule.channel_config_secret_id,
        });
        await deliverWithRetry(rule.channel_type, channelConfig, payload);

        await pool.query(
          `UPDATE notification_log SET status = 'SENT', sent_at = now() WHERE id = $1`,
          [logId]
        );
      } catch (e: any) {
        if (logId) {
          await pool.query(
            `UPDATE notification_log SET status = 'FAILED', error_message = $2 WHERE id = $1`,
            [logId, e.message]
          ).catch(() => {});
        }
        // Don't throw — notification failures should never block the main operation
        // eslint-disable-next-line no-console
        console.error(`[Notifications] Failed to send to ${rule.channel_name}:`, e.message);
      }
    }));
  } catch (e) {
    // eslint-disable-next-line no-console
    console.error('[Notifications] Error processing notification:', e);
  }
}

/** Default retention of operational logs, in days (SEGMENTRA_OPERATIONAL_LOG_RETENTION_DAYS). */
export const OPERATIONAL_LOG_RETENTION_DEFAULT_DAYS = 180;

/** Runs of a discovery profile that the retention never deletes, however old. */
export const DISCOVERY_RUNS_KEPT_PER_PROFILE = 20;

export function operationalLogRetentionDays(raw = process.env.SEGMENTRA_OPERATIONAL_LOG_RETENTION_DAYS): number {
  const n = Number.parseInt(String(raw ?? ''), 10);
  if (!Number.isFinite(n) || n < 1) return OPERATIONAL_LOG_RETENTION_DEFAULT_DAYS;
  return Math.min(n, 36_500);
}

/**
 * Delete operational log rows older than the retention (SEGMENTRA_OPERATIONAL_LOG_RETENTION_DAYS, default 180
 * days): notification_log, integration_events, security_audit_results (the newest scan is always kept, the
 * compliance report reads it) and finished discovery_runs (the newest DISCOVERY_RUNS_KEPT_PER_PROFILE of every
 * profile are always kept, a RUNNING run is never deleted). The audit trail (audit_events) and compliance reports
 * are never pruned.
 * Deletes in batches so a large backlog does not hold long locks. Meant to run daily.
 */
export async function pruneOperationalLogs(opts: { retentionDays?: number; batchSize?: number } = {}): Promise<Record<string, number>> {
  const days = opts.retentionDays ?? operationalLogRetentionDays();
  const batch = opts.batchSize ?? 5_000;
  const tables: Array<{ name: string; sql: string }> = [
    { name: 'notification_log', sql: `DELETE FROM notification_log WHERE id IN (SELECT id FROM notification_log WHERE created_at < now() - make_interval(days => $1) LIMIT $2)` },
    { name: 'integration_events', sql: `DELETE FROM integration_events WHERE id IN (SELECT id FROM integration_events WHERE created_at < now() - make_interval(days => $1) LIMIT $2)` },
    {
      name: 'security_audit_results',
      sql: `DELETE FROM security_audit_results WHERE id IN (
              SELECT id FROM security_audit_results
               WHERE created_at < now() - make_interval(days => $1)
                 AND id <> (SELECT id FROM security_audit_results ORDER BY created_at DESC, id DESC LIMIT 1)
               LIMIT $2)`,
    },
    {
      // A profile can run every minute and each run stores its per-address results.
      name: 'discovery_runs',
      sql: `DELETE FROM discovery_runs WHERE id IN (
              SELECT r.id FROM (
                SELECT id, status, started_at,
                       row_number() OVER (PARTITION BY profile_id ORDER BY started_at DESC, id DESC) AS rn
                  FROM discovery_runs
              ) r
               WHERE r.status <> 'RUNNING' AND r.rn > ${DISCOVERY_RUNS_KEPT_PER_PROFILE}
                 AND r.started_at < now() - make_interval(days => $1)
               LIMIT $2)`,
    },
  ];
  const deleted: Record<string, number> = {};
  for (const t of tables) {
    deleted[t.name] = 0;
    for (;;) {
      const { rowCount } = await pool.query(t.sql, [days, batch]);
      deleted[t.name] += rowCount ?? 0;
      if (!rowCount || rowCount < batch) break;
    }
  }
  return deleted;
}

async function createLogEntry(channelId: string, payload: NotificationPayload): Promise<string> {
  const { rows } = await pool.query(
    `INSERT INTO notification_log (channel_id, event_type, subject, payload, status)
     VALUES ($1, $2, $3, $4, 'PENDING') RETURNING id`,
    [channelId, payload.eventType, payload.subject, JSON.stringify(payload.body)]
  );
  return rows[0].id;
}

/**
 * Escape text for Slack message formatting (https://api.slack.com/reference/surfaces/formatting#escaping): &, < and >
 * become HTML entities, so a policy set name or a remote error such as "<!channel>" or "<https://x|label>" is shown
 * literally instead of becoming a mention or a disguised link. Applied to every value Segmentra puts into a Slack
 * payload. (Webhook channels receive JSON data, not markup; email is plain text, see services/email.ts; there is no Teams channel.)
 */
export function escapeSlackText(value: unknown): string {
  return String(value ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
}

/** The Slack payload of a notification (exported for tests). */
export function buildSlackPayload(payload: NotificationPayload, nowSeconds = Math.floor(Date.now() / 1000)) {
  const color = payload.eventType.includes('FAILED') || payload.eventType.includes('DRIFT') || payload.eventType.includes('EXCESSIVE')
    ? '#a63d2f'
    : payload.eventType.includes('APPROVED') || payload.eventType.includes('COMPLETED')
    ? '#5a7a3a'
    : '#8b6914';
  return {
    attachments: [{
      color,
      title: escapeSlackText(payload.subject),
      text: formatBody(payload.body),
      footer: 'Segmentra',
      ts: nowSeconds,
    }],
  };
}

async function sendSlack(config: any, payload: NotificationPayload): Promise<void> {
  const webhookUrl = config.webhookUrl;
  if (!webhookUrl) throw new Error('Slack webhook URL not configured');

  const slackPayload = buildSlackPayload(payload);

  const resp = await postJson(webhookUrl, { 'Content-Type': 'application/json' }, slackPayload);
  if (!resp.ok) throw new Error(describeBadResponse('Slack', resp));
}

async function sendEmail(config: any, payload: NotificationPayload): Promise<void> {
  // SMTP server from the environment, recipients from the channel (services/email.ts). Loaded on first use.
  const { sendEmailNotification } = await import('./email.js');
  await sendEmailNotification(config, payload);
}

async function sendWebhook(config: any, payload: NotificationPayload): Promise<void> {
  const url = config.url;
  if (!url) throw new Error('Webhook URL not configured');

  const headers: Record<string, string> = { 'Content-Type': 'application/json' };
  if (config.authHeader) {
    headers['Authorization'] = config.authHeader;
  }
  if (config.customHeaders && typeof config.customHeaders === 'object') {
    for (const [k, v] of Object.entries(config.customHeaders)) {
      if (typeof v === 'string' && /^[A-Za-z0-9-]+$/.test(k)) headers[k] = v;
    }
  }

  const resp = await postJson(url, headers, {
    event: payload.eventType,
    subject: payload.subject,
    data: payload.body,
    timestamp: new Date().toISOString(),
    source: 'segmentra',
  });
  if (!resp.ok) throw new Error(describeBadResponse('Webhook', resp));
}

/**
 * Send a test notification directly to a specific channel, bypassing rule matching.
 * This actually tests the channel's connectivity and configuration.
 */
export async function sendTestToChannel(channel: { id: string; type: string; config: any; name: string }): Promise<void> {
  const payload: NotificationPayload = {
    eventType: 'DEPLOYMENT_COMPLETED',
    subject: 'Segmentra Test Notification',
    body: {
      message: 'This is a test notification from Segmentra.',
      channel: channel.name,
      timestamp: new Date().toISOString(),
    },
  };

  const logId = await createLogEntry(channel.id, payload);

  try {
    await deliverToChannel(channel.type, channel.config, payload);

    await pool.query(
      `UPDATE notification_log SET status = 'SENT', sent_at = now() WHERE id = $1`,
      [logId]
    );
  } catch (e: any) {
    await pool.query(
      `UPDATE notification_log SET status = 'FAILED', error_message = $2 WHERE id = $1`,
      [logId, e.message]
    );
    throw e; // Re-throw so caller knows it failed
  }
}

/** Slack mrkdwn body: one "*key*: value" line per field, keys and values escaped (escapeSlackText). */
function formatBody(body: Record<string, any>): string {
  return Object.entries(body)
    .filter(([, v]) => v !== null && v !== undefined)
    .map(([k, v]) => `*${escapeSlackText(k)}*: ${escapeSlackText(typeof v === 'object' ? JSON.stringify(v) : v)}`)
    .join('\n');
}

/**
 * Fire-and-forget notification about a policy version (submitted / approved / rejected).
 * Never throws and never delays the caller.
 */
export function notifyPolicyVersionEvent(
  eventType: 'POLICY_SUBMITTED' | 'POLICY_APPROVED' | 'POLICY_REJECTED',
  versionId: string,
  extra: Record<string, any> = {}
): void {
  void (async () => {
    const { rows } = await pool.query(
      `SELECT ps.name AS policy_set_name, pv.version_number, pv.is_high_risk
       FROM policy_versions pv JOIN policy_sets ps ON ps.id = pv.policy_set_id WHERE pv.id = $1`,
      [versionId]
    );
    const v = rows[0];
    if (!v) return;
    const verb = eventType === 'POLICY_SUBMITTED' ? 'submitted for approval' : eventType === 'POLICY_APPROVED' ? 'approved' : 'rejected';
    await sendNotification({
      eventType,
      subject: `Policy ${v.policy_set_name} v${v.version_number} ${verb}`,
      body: { policySet: v.policy_set_name, version: v.version_number, versionId, highRisk: v.is_high_risk === true, ...extra },
    });
  })().catch((e) => {
    // eslint-disable-next-line no-console
    console.error('[Notifications] policy event failed:', e?.message ?? e);
  });
}

/**
 * Fire-and-forget notification about a deployment (started / completed / failed).
 * Never throws and never delays the caller.
 */
export function notifyDeploymentEvent(
  eventType: 'DEPLOYMENT_STARTED' | 'DEPLOYMENT_COMPLETED' | 'DEPLOYMENT_FAILED',
  deploymentId: string,
  extra: Record<string, any> = {}
): void {
  void (async () => {
    const { rows } = await pool.query(
      `SELECT d.status, d.mode, d.target_count, ps.name AS policy_set_name, pv.version_number,
              (SELECT COUNT(*)::int FROM deployment_hosts dh WHERE dh.deployment_id = d.id AND dh.status = 'SUCCEEDED') AS succeeded,
              (SELECT COUNT(*)::int FROM deployment_hosts dh WHERE dh.deployment_id = d.id AND dh.status = 'FAILED') AS failed,
              (SELECT COUNT(*)::int FROM deployment_hosts dh WHERE dh.deployment_id = d.id AND dh.status = 'SKIPPED') AS skipped
       FROM deployments d
       LEFT JOIN policy_versions pv ON pv.id = d.policy_version_id
       LEFT JOIN policy_sets ps ON ps.id = pv.policy_set_id
       WHERE d.id = $1`,
      [deploymentId]
    );
    const d = rows[0];
    if (!d) return;
    const what = eventType === 'DEPLOYMENT_STARTED' ? 'started' : eventType === 'DEPLOYMENT_COMPLETED' ? 'completed' : `finished with status ${d.status}`;
    const body: Record<string, any> = {
      deploymentId,
      policySet: d.policy_set_name,
      version: d.version_number,
      mode: d.mode,
      status: d.status,
      targets: d.target_count,
      ...extra,
    };
    if (eventType !== 'DEPLOYMENT_STARTED') Object.assign(body, { succeeded: d.succeeded, failed: d.failed, skipped: d.skipped });
    await sendNotification({
      eventType,
      subject: `Deployment of ${d.policy_set_name ?? 'policy'} v${d.version_number ?? '?'} ${what}`,
      body,
    });
  })().catch((e) => {
    // eslint-disable-next-line no-console
    console.error('[Notifications] deployment event failed:', e?.message ?? e);
  });
}
