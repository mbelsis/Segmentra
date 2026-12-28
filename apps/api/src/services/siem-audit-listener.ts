/**
 * Forwards EVERY audit_events row to the enabled SIEM integrations, at least once, however the
 * row was inserted (createAuditEvent or a direct INSERT in a route/service).
 *
 * Mechanism (migrations 031 and 049):
 *  - An AFTER INSERT trigger on audit_events runs pg_notify('segmentra_audit', NEW.id). NOTIFY
 *    is delivered on commit, so rolled-back inserts are never forwarded.
 *  - Each API process keeps ONE dedicated pg connection that LISTENs on that channel and queues
 *    the ids (processed one at a time, in arrival order).
 *  - Two-phase delivery. For each id the row is first CLAIMED:
 *      UPDATE audit_events SET siem_claimed_at = now()
 *       WHERE id = $1 AND siem_forwarded_at IS NULL
 *         AND (siem_claimed_at IS NULL OR siem_claimed_at < now() - <lease>)
 *    Only the process whose UPDATE returned the row sends it, so several API processes never
 *    send an event at the same time. siem_forwarded_at is set only AFTER at least one collector
 *    accepted the message; if every collector failed the claim is released.
 *  - A claim older than SIEM_CLAIM_LEASE_SECONDS (the process crashed or was killed between
 *    claim and send) is taken over by the sweep, so that event is still delivered. A crash after
 *    the send but before siem_forwarded_at is written sends the event again: the receiver can
 *    deduplicate on the eventId SD parameter.
 *  - Nothing is claimed while no SIEM integration is enabled (checked through a 10s cache).
 *  - A catch-up sweep runs at startup, after every LISTEN reconnect and every minute: it forwards
 *    unforwarded rows from the last SEGMENTRA_SIEM_CATCHUP_MINUTES (default 1440 = 24 h; bounded, at
 *    most SWEEP_BATCH per run). This covers notifications lost while the LISTEN connection was down
 *    and retries failures. The sweep stops at the first event that no collector accepted (the
 *    collector is down: a TCP black hole would otherwise cost the 5 s timeout per event), and until a
 *    later sweep delivers again new events are left to the sweep instead of being sent one by one.
 *  - Events that are still unforwarded when they leave the catch-up window are never sent. The sweep
 *    reports them: a warning in the log and ONE audit event SIEM_FORWARDING_GAP (count, oldest, newest)
 *    per gap occurrence. A gap is open from its first report until a sweep finds no newly aged-out
 *    events; events aging out meanwhile are counted in the log only. Across restarts the newest
 *    timestamp of the last SIEM_FORWARDING_GAP event marks what was already reported. Only events
 *    created after SIEM forwarding was first active are considered: the system_settings row
 *    siem_forwarding_since (migration 056; written when an enabled SIEM integration is created or
 *    enabled, and by the sweep; never cleared), else the creation time of the oldest enabled SIEM
 *    integration. Because the marker outlives the integrations, the check also runs while no SIEM is
 *    enabled: deleting or disabling forwarding, acting, and re-creating it later is reported as a gap.
 *  - Disabling, deleting or retargeting a SIEM integration first sends a farewell event to the previous
 *    destination (routes/integrations.ts, sendSiemFarewell; best effort, bounded).
 *  - UDP: a datagram send "succeeds" whether or not a collector receives it, so over UDP events lost
 *    in the network are recorded as forwarded. TCP is the transport with delivery feedback.
 *  - The LISTEN connection is health-checked every minute and reconnected with exponential
 *    backoff (1s .. 30s) when it drops.
 *  - stopSiemAuditListener() (shutdown) stops listening and waits, bounded, for the event being
 *    sent to finish; events still unsent stay unforwarded and are picked up by the next process.
 *
 * Delivery is at-least-once to the collector set as a whole but not per collector: with several
 * enabled SIEM integrations, an event that reached at least one of them is not retried for the
 * others. Collectors are sent to in parallel, and one that failed is skipped for a minute while another
 * still takes the events (forwardAuditToSiem), so a collector that silently drops TCP connections does
 * not slow the others down to one event per connect timeout.
 */
import pg from 'pg';

import { pool } from '../db/pool.js';
import { env } from '../lib/env.js';
import {
  SIEM_FORWARDING_SINCE_KEY, forwardAuditToSiem, getEnabledSiemConfigs, markSiemForwardingStarted, resetSiemCollectorCooldownForTests,
} from './siem-forwarder.js';

const CHANNEL = 'segmentra_audit';
/** How far back the catch-up sweep looks for events that were never forwarded (SEGMENTRA_SIEM_CATCHUP_MINUTES, default 24 h). */
export const SIEM_CATCHUP_MINUTES = env.SEGMENTRA_SIEM_CATCHUP_MINUTES;
/** Audit action written once per forwarding gap (unforwarded events that left the catch-up window). */
export const SIEM_GAP_ACTION = 'SIEM_FORWARDING_GAP';
const GAP_ENTITY_ID = '00000000-0000-0000-0000-000000000000';
const GAP_LOG_INTERVAL_MS = 60 * 60 * 1000;
const SWEEP_BATCH = 500;
const SWEEP_INTERVAL_MS = 60_000;
const MIN_BACKOFF_MS = 1_000;
const MAX_BACKOFF_MS = 30_000;
/** A claim older than this is considered abandoned (crashed process) and is taken over by the sweep. */
export const SIEM_CLAIM_LEASE_SECONDS = 120;
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

let active: pg.Client | null = null;
let backoffMs = MIN_BACKOFF_MS;
let reconnectTimer: NodeJS.Timeout | null = null;
let sweepTimer: NodeJS.Timeout | null = null;
let started = false;
let queue: Promise<void> = Promise.resolve();
let sweeping = false;
let stopping = false;
/** A stop that has not finished yet; a start waits for it (the primary lock can be lost and won again within seconds). */
let stopInProgress: Promise<void> | null = null;
/** Set when no collector accepted an event; cleared when a sweep delivers again. While set, LISTEN notifications are left to the sweep. */
let collectorsDownSince: number | null = null;
/** An open forwarding gap (already reported by one SIEM_FORWARDING_GAP event). */
let openGap: { newest: Date; count: number; lastLogAt: number } | null = null;
/** markSiemForwardingStarted() already ran in this process. */
let forwardingMarked = false;

function log(msg: string, err?: unknown): void {
  // eslint-disable-next-line no-console
  if (err) console.error(`[SIEM] ${msg}`, (err as any)?.message ?? err);
  // eslint-disable-next-line no-console
  else console.log(`[SIEM] ${msg}`);
}

function enqueue(id: string): void {
  if (stopping) return; // left unforwarded: the sweep of the next process sends it
  // While the collectors are down, do not spend a send timeout per new event: the next sweep sends it.
  if (collectorsDownSince !== null) return;
  queue = queue.then(async () => { await forwardAuditEventById(id); }).catch((e) => log(`Failed to forward audit event ${id}:`, e));
}

/** For tests: forget the in-memory collector and gap state. */
export function resetSiemListenerStateForTests(): void {
  collectorsDownSince = null;
  openGap = null;
  sweeping = false;
  stopping = false;
  forwardingMarked = false;
  resetSiemCollectorCooldownForTests();
}

/** Claim one audit event and forward it. Returns true when this process sent it. */
export async function forwardAuditEventById(id: string): Promise<boolean> {
  return (await forwardOne(id)) === 'sent';
}

/** 'sent': delivered; 'skipped': nothing to do (no SIEM, already forwarded or claimed elsewhere); 'failed': no collector accepted it. */
async function forwardOne(id: string): Promise<'sent' | 'skipped' | 'failed'> {
  const configs = await getEnabledSiemConfigs();
  if (configs.length === 0) return 'skipped'; // nothing to send to; leave the row unclaimed

  const { rows } = await pool.query(
    `WITH claimed AS (
       UPDATE audit_events SET siem_claimed_at = now()
        WHERE id = $1 AND siem_forwarded_at IS NULL
          AND (siem_claimed_at IS NULL OR siem_claimed_at < now() - make_interval(secs => $2))
        RETURNING id, timestamp, ip_address, actor_user_id, action, entity_type, entity_id, metadata
     )
     SELECT c.id, c.timestamp, host(c.ip_address) AS ip_address, c.action, c.entity_type, c.entity_id, c.metadata,
            u.username AS actor_username
       FROM claimed c LEFT JOIN users u ON u.id = c.actor_user_id`,
    [id, SIEM_CLAIM_LEASE_SECONDS]
  );
  const row = rows[0];
  if (!row) return 'skipped'; // already forwarded, or being sent by another process (or the sweep)

  let result: { sent: number; targets: number };
  try {
    result = await forwardAuditToSiem({
      id: String(row.id),
      timestamp: row.timestamp,
      ipAddress: row.ip_address ?? null,
      action: row.action,
      actorUsername: row.actor_username ?? undefined,
      entityType: row.entity_type,
      entityId: String(row.entity_id),
      metadata: row.metadata && typeof row.metadata === 'object' ? row.metadata : undefined,
    });
  } catch (e) {
    await pool.query(`UPDATE audit_events SET siem_claimed_at = NULL WHERE id = $1 AND siem_forwarded_at IS NULL`, [id]).catch(() => {});
    collectorsDownSince ??= Date.now();
    throw e;
  }
  if (result.sent > 0) {
    // Second phase: only now is the event recorded as forwarded.
    await pool.query(`UPDATE audit_events SET siem_forwarded_at = now(), siem_claimed_at = NULL WHERE id = $1`, [id]);
    return 'sent';
  }
  // Every collector failed (or none is configured any more): release the claim so the sweep retries
  // within the catch-up window.
  await pool.query(`UPDATE audit_events SET siem_claimed_at = NULL WHERE id = $1 AND siem_forwarded_at IS NULL`, [id]);
  if (result.targets > 0) {
    collectorsDownSince ??= Date.now();
    return 'failed';
  }
  return 'skipped';
}

/**
 * Report unforwarded events that left the catch-up window (they will never be sent): a log warning and one
 * SIEM_FORWARDING_GAP audit event per gap occurrence (see the header). Never throws.
 */
export async function checkForwardingGap(): Promise<void> {
  try {
    // Only events newer than the last reported gap (persisted in the audit trail, so a restart does not report it again).
    const last = await pool.query(
      `SELECT metadata->>'newest' AS newest FROM audit_events WHERE action = $1 ORDER BY timestamp DESC LIMIT 1`,
      [SIEM_GAP_ACTION]
    );
    const persisted = last.rows[0]?.newest ? new Date(String(last.rows[0].newest)) : null;
    const after = [openGap?.newest, persisted].filter((d): d is Date => !!d && !Number.isNaN(d.getTime()))
      .reduce<Date | null>((a, d) => (!a || d > a ? d : a), null);
    // From when forwarding was first active (persisted marker, see the header); without one, the oldest enabled
    // SIEM integration. No start (forwarding never active): the one-time filter skips the scan.
    const { rows } = await pool.query(
      `WITH since AS (
         SELECT COALESCE(
           (SELECT value::timestamptz FROM system_settings WHERE key = $4),
           (SELECT min(created_at) FROM integrations WHERE type = 'siem' AND enabled = true)
         ) AS t
       )
       SELECT count(*)::int AS n, min(timestamp) AS oldest, max(timestamp) AS newest
         FROM audit_events
        WHERE (SELECT t FROM since) IS NOT NULL
          AND siem_forwarded_at IS NULL
          AND timestamp <= now() - make_interval(mins => $1)
          -- The mark went through a JavaScript Date (milliseconds): compare at that precision, or the newest event
          -- already reported (.123456 > .123) is found again by every check and the gap never closes.
          AND ($2::timestamptz IS NULL OR date_trunc('milliseconds', timestamp) > $2::timestamptz)
          AND timestamp >= (SELECT t FROM since)
          AND action <> $3`,
      [SIEM_CATCHUP_MINUTES, after ? after.toISOString() : null, SIEM_GAP_ACTION, SIEM_FORWARDING_SINCE_KEY]
    );
    const n = Number(rows[0]?.n ?? 0);
    if (n === 0) {
      if (openGap) log(`Forwarding gap closed: ${openGap.count} audit event(s) were never forwarded (older than ${SIEM_CATCHUP_MINUTES} minutes)`);
      openGap = null;
      return;
    }
    const oldest = new Date(rows[0].oldest);
    const newest = new Date(rows[0].newest);
    const now = Date.now();
    if (openGap) {
      // The same outage: count it, log at most hourly, no further audit event.
      openGap.count += n;
      openGap.newest = newest;
      if (now - openGap.lastLogAt >= GAP_LOG_INTERVAL_MS) {
        openGap.lastLogAt = now;
        log(`WARNING: forwarding gap continues: ${openGap.count} audit event(s) so far left the ${SIEM_CATCHUP_MINUTES}-minute catch-up window unforwarded (newest ${newest.toISOString()})`);
      }
      return;
    }
    openGap = { newest, count: n, lastLogAt: now };
    log(`WARNING: ${n} audit event(s) from ${oldest.toISOString()} to ${newest.toISOString()} were never forwarded to the SIEM and are older than the ${SIEM_CATCHUP_MINUTES}-minute catch-up window (SEGMENTRA_SIEM_CATCHUP_MINUTES); they will not be sent. Export them from /api/audit.`);
    await pool.query(
      `INSERT INTO audit_events (actor_user_id, action, entity_type, entity_id, ip_address, metadata)
       VALUES (NULL, $1, 'siem', $2, NULL, $3::jsonb)`,
      [SIEM_GAP_ACTION, GAP_ENTITY_ID, JSON.stringify({ count: n, oldest: oldest.toISOString(), newest: newest.toISOString(), catchupMinutes: SIEM_CATCHUP_MINUTES })]
    );
  } catch (e) {
    log('Forwarding gap check failed:', e);
  }
}

/** Forward unforwarded events (unclaimed, or claimed longer ago than the lease) from the last SIEM_CATCHUP_MINUTES (bounded), then report a forwarding gap. */
export async function sweepPendingAuditEvents(): Promise<number> {
  if (sweeping || stopping) return 0;
  sweeping = true;
  try {
    if ((await getEnabledSiemConfigs()).length === 0) {
      // Nothing to send to, but events may be aging out unforwarded after forwarding was active (see the header).
      await checkForwardingGap();
      return 0;
    }
    if (!forwardingMarked) {
      await markSiemForwardingStarted();
      forwardingMarked = true;
    }
    const { rows } = await pool.query(
      `SELECT id FROM audit_events
        WHERE siem_forwarded_at IS NULL
          AND (siem_claimed_at IS NULL OR siem_claimed_at < now() - make_interval(secs => $3))
          AND timestamp > now() - make_interval(mins => $1)
          AND timestamp < now() - interval '5 seconds'
        ORDER BY timestamp ASC
        LIMIT $2`,
      [SIEM_CATCHUP_MINUTES, SWEEP_BATCH, SIEM_CLAIM_LEASE_SECONDS]
    );
    let sent = 0;
    let failedAt = -1;
    for (let i = 0; i < rows.length; i++) {
      if (stopping) break;
      const r = rows[i];
      // Run through the same queue as notifications so ordering/claims stay consistent.
      const result: { outcome: 'sent' | 'skipped' | 'failed' } = { outcome: 'failed' };
      await new Promise<void>((resolve) => {
        queue = queue
          .then(async () => {
            result.outcome = await forwardOne(r.id);
          })
          .catch((e) => log(`Failed to forward audit event ${r.id}:`, e))
          .finally(resolve);
      });
      if (result.outcome === 'sent') sent++;
      else if (result.outcome === 'failed') {
        // No collector accepted it: the collector is down. Stop instead of paying the send timeout for every
        // remaining event; the next sweep tries again.
        failedAt = i;
        break;
      }
    }
    if (failedAt >= 0) {
      log(`No SIEM collector accepted an event; catch-up stopped with ${rows.length - failedAt} event(s) left for the next sweep`);
    } else if (sent > 0 || rows.length === 0) {
      collectorsDownSince = null;
    }
    if (sent > 0) log(`Catch-up forwarded ${sent} pending audit event(s)`);
    await checkForwardingGap();
    return sent;
  } finally {
    sweeping = false;
  }
}

function scheduleReconnect(client: pg.Client): void {
  if (client !== active) return; // stale client, already handled
  active = null;
  client.removeAllListeners('notification');
  client.end().catch(() => {});
  if (reconnectTimer || stopping) return;
  const delay = backoffMs;
  backoffMs = Math.min(backoffMs * 2, MAX_BACKOFF_MS);
  log(`LISTEN connection lost; reconnecting in ${Math.round(delay / 1000)}s`);
  reconnectTimer = setTimeout(() => {
    reconnectTimer = null;
    void connect();
  }, delay);
}

async function connect(): Promise<void> {
  if (stopping) return;
  const client = new pg.Client({ connectionString: env.DATABASE_URL, keepAlive: true });
  active = client;
  client.on('notification', (msg) => {
    if (msg.channel === CHANNEL && msg.payload && UUID_RE.test(msg.payload)) enqueue(msg.payload);
  });
  client.on('error', (err) => {
    log('LISTEN connection error:', err);
    scheduleReconnect(client);
  });
  client.on('end', () => scheduleReconnect(client));
  try {
    await client.connect();
    await client.query(`LISTEN ${CHANNEL}`);
    backoffMs = MIN_BACKOFF_MS;
    log(`Listening for audit events (channel ${CHANNEL})`);
    // Pick up anything inserted while we were not listening.
    void sweepPendingAuditEvents().catch((e) => log('Catch-up sweep failed:', e));
  } catch (e) {
    log('Cannot start LISTEN connection:', e);
    scheduleReconnect(client);
  }
}

/** Start the audit -> SIEM forwarder (idempotent). Can be started again after a stop. */
export function startSiemAuditListener(): void {
  if (started) return;
  started = true;
  if (stopInProgress) {
    // stopSiemAuditListener() resets `started`, so a stop that came after this start wins.
    void stopInProgress.then(() => { if (started && !sweepTimer) begin(); });
    return;
  }
  begin();
}

function begin(): void {
  stopping = false;
  backoffMs = MIN_BACKOFF_MS;
  void connect();
  sweepTimer = setInterval(() => {
    // Health-check the LISTEN connection; a silently dead socket is ended so it reconnects.
    const c = active;
    if (c) {
      c.query('SELECT 1').catch(() => {
        c.end().catch(() => {});
      });
    }
    void sweepPendingAuditEvents().catch((e) => log('Catch-up sweep failed:', e));
  }, SWEEP_INTERVAL_MS);
  sweepTimer.unref();
}

/**
 * Stop the forwarder (shutdown, or this process is no longer the primary instance): no new events are taken, the LISTEN connection is closed and the
 * event being sent is allowed to finish (at most timeoutMs). Unsent events stay unforwarded (siem_forwarded_at
 * NULL, claim released or expiring after the lease) and are sent by the next process's catch-up sweep.
 */
export function stopSiemAuditListener(timeoutMs = 10_000): Promise<void> {
  started = false;
  stopInProgress ??= stopNow(timeoutMs).finally(() => { stopInProgress = null; });
  return stopInProgress;
}

async function stopNow(timeoutMs: number): Promise<void> {
  stopping = true;
  if (sweepTimer) clearInterval(sweepTimer);
  sweepTimer = null;
  if (reconnectTimer) clearTimeout(reconnectTimer);
  reconnectTimer = null;
  const c = active;
  active = null;
  if (c) {
    c.removeAllListeners('notification');
    c.removeAllListeners('end');
    await c.end().catch(() => {});
  }
  let timer: NodeJS.Timeout | undefined;
  await Promise.race([
    queue.catch(() => {}),
    new Promise<void>((resolve) => { timer = setTimeout(resolve, timeoutMs); timer.unref(); }),
  ]);
  if (timer) clearTimeout(timer);
}
