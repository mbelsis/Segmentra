import 'dotenv/config';
import './lib/async-errors.js';

import fs from 'node:fs';
import http from 'node:http';

import cors from 'cors';
import express from 'express';

import { ZodError } from 'zod';

import { env, parseTrustProxy } from './lib/env.js';
import { corsOptions } from './lib/cors.js';
import { pool } from './db/pool.js';
import { warnIfKekDerivedFromJwtSecret } from './services/crypto.js';
import { apiTokensRouter } from './routes/api-tokens.js';
import { authRouter } from './routes/auth.js';
import { adminRouter } from './routes/admin.js';
import { healthRouter } from './routes/health.js';
import { inventoryRouter } from './routes/inventory/index.js';
import { policiesRouter } from './routes/policies/index.js';
import { deploymentsRouter } from './routes/deployments.js';
import { sshCredentialsRouter } from './routes/ssh-credentials.js';
import { auditRouter } from './routes/audit.js';
import { dashboardRouter } from './routes/dashboard.js';
import { troubleshootRouter } from './routes/troubleshoot.js';
import complianceRouter from './routes/compliance.js';
import { backupRouter } from './routes/backup.js';
import { complianceReportsRouter } from './routes/compliance-reports.js';
import hostReadinessRouter from './routes/host-readiness.js';
import { topologyRouter } from './routes/topology.js';
import { recommendationsRouter } from './routes/recommendations.js';
import { integrationsRouter } from './routes/integrations.js';
import { policyTestingRouter } from './routes/policy-testing.js';
import { kubernetesRouter } from './routes/kubernetes.js';
import { iotAssetsRouter } from './routes/iot-assets.js';
import { iotExtrasRouter } from './routes/iot-extras.js';
import { flowCollectorsRouter } from './routes/flow-collectors.js';
import { enforcementPointsRouter } from './routes/enforcement-points.js';
import { metricsRouter } from './routes/metrics.js';
import { notificationsRouter } from './routes/notifications.js';
import { securityAuditRouter } from './routes/security-audit.js';
import { projectBlueprintsRouter } from './routes/project-blueprints.js';

warnIfKekDerivedFromJwtSecret();

const app = express();
// Behind a reverse proxy, set TRUST_PROXY so req.ip (used by the login rate limiter) is the client IP.
const trustProxy = parseTrustProxy(env.TRUST_PROXY);
if (trustProxy !== undefined) app.set('trust proxy', trustProxy);
// Same-origin nginx requests work without CORS; cross-origin clients require an allowlist in production.
app.use(cors(corsOptions(env.NODE_ENV, env.CORS_ORIGIN)));
// JSON bodies are capped at 1 MB, except a backup import: that route parses its own body (up to
// BACKUP_IMPORT_BODY_LIMIT, see routes/backup.ts) only AFTER the admin check, so an unauthenticated
// client can never make the API buffer a large body. nginx's client_max_body_size must allow it.
const jsonBody = express.json({ limit: '1mb' });
const BACKUP_IMPORT_PATH = /^\/api\/backup\/import\/?$/i;
app.use((req, res, next) => (BACKUP_IMPORT_PATH.test(req.path) ? next() : jsonBody(req, res, next)));

app.use('/api/health', healthRouter);
app.use('/api/metrics', metricsRouter);
app.use('/api/auth/tokens', apiTokensRouter);
app.use('/api/auth', authRouter);
app.use('/api/admin', adminRouter);
app.use('/api/backup', backupRouter);
app.use('/api', inventoryRouter);
app.use('/api', policiesRouter);
app.use('/api', deploymentsRouter);
app.use('/api/ssh-credentials', sshCredentialsRouter);
app.use('/api', auditRouter);
app.use('/api', dashboardRouter);
app.use('/api/project-blueprints', projectBlueprintsRouter);
app.use('/api/troubleshoot', troubleshootRouter);
// Reports first: the host compliance router below is operator/admin only, reports are readable by every role.
app.use('/api/compliance/reports', complianceReportsRouter);
app.use('/api/compliance', complianceRouter);
app.use('/api/host-readiness', hostReadinessRouter);
app.use('/api/topology', topologyRouter);
app.use('/api/recommendations', recommendationsRouter);
app.use('/api/integrations', integrationsRouter);
app.use('/api/policy-test', policyTestingRouter);
app.use('/api/k8s', kubernetesRouter);
// IoT extras first: single-segment paths such as /protocols and /coverage must not be taken for an asset id.
app.use('/api/iot-assets', iotExtrasRouter);
app.use('/api/iot-assets', iotAssetsRouter);
app.use('/api/flow-collectors', flowCollectorsRouter);
app.use('/api/enforcement-points', enforcementPointsRouter);
app.use('/api/notifications', notificationsRouter);
app.use('/api/security-audit', securityAuditRouter);

const isProduction = env.NODE_ENV === 'production';

/** Map known error types (pg, zod, body-parser) to a client-facing status + payload. */
function mapError(err: any): { status: number; body: Record<string, unknown> } | null {
  if (err instanceof ZodError) {
    return { status: 400, body: { error: 'invalid_body', details: err.issues } };
  }
  // body-parser errors (malformed JSON, payload too large)
  if (err && typeof err.status === 'number' && err.status >= 400 && err.status < 500 && err.type) {
    return { status: err.status, body: { error: err.type === 'entity.parse.failed' ? 'invalid_json' : String(err.type) } };
  }
  const code = typeof err?.code === 'string' ? err.code : null;
  switch (code) {
    case 'secret_decrypt_failed': // services/crypto.ts SecretDecryptError: the message is safe and tells the admin what to fix
      return { status: 500, body: { error: 'secret_decrypt_failed', message: String(err.message ?? 'A stored secret could not be decrypted.') } };
    case '22P02': // invalid_text_representation (e.g. malformed uuid)
    case '22007': // invalid_datetime_format
    case '22008': // datetime_field_overflow
      return { status: 400, body: { error: 'invalid_input', message: 'One or more values have an invalid format.' } };
    case '23505':
      return { status: 409, body: { error: 'conflict', message: 'A record with these values already exists.', constraint: err.constraint } };
    case '23503':
      return {
        status: 409,
        body: {
          error: 'referenced_by_other_records',
          message: 'This record is in use by other records (or references a record that does not exist) and cannot be changed or deleted.',
          constraint: err.constraint
        }
      };
    case '23502':
      return { status: 400, body: { error: 'missing_required_field', message: `A required field is missing${err.column ? `: ${err.column}` : ''}.` } };
    case '23514':
      return { status: 400, body: { error: 'constraint_violation', message: 'A value violates a data constraint.', constraint: err.constraint } };
    default:
      return null;
  }
}

// Global error handler middleware (must be last)
app.use((err: any, req: express.Request, res: express.Response, _next: express.NextFunction) => {
  const mapped = mapError(err);
  if (mapped) {
    if (mapped.status >= 500 || !isProduction) {
      // eslint-disable-next-line no-console
      console.warn(`[Request Error] ${req.method} ${req.originalUrl} -> ${mapped.status}`, err?.message ?? err);
    }
    if (res.headersSent) return;
    return res.status(mapped.status).json(mapped.body);
  }

  // eslint-disable-next-line no-console
  console.error(`[Unhandled Error] ${req.method} ${req.originalUrl}`, err);
  if (res.headersSent) return;
  res.status(500).json({
    error: 'internal_server_error',
    message: isProduction ? 'An unexpected error occurred' : (err?.message || 'An unexpected error occurred')
  });
});

// Log unhandled promise rejections (async handler rejections are routed to the error middleware
// by lib/async-errors; anything reaching here is a bug in a background task).
process.on('unhandledRejection', (reason: unknown) => {
  // eslint-disable-next-line no-console
  console.error('[Unhandled Promise Rejection]', reason);
});

// An uncaught exception leaves the process in an undefined state: log it and exit so the
// supervisor (Docker/systemd) restarts a clean instance.
process.on('uncaughtException', (error: Error) => {
  // eslint-disable-next-line no-console
  console.error('[Uncaught Exception] Shutting down:', error);
  process.exit(1);
});

type AnyModule = Record<string, any>;
/** Call an optional startup/shutdown hook of another module (no-op when the module does not export it). */
async function callHook(load: () => Promise<AnyModule>, name: string, ...args: unknown[]): Promise<unknown> {
  const mod = await load();
  return typeof mod[name] === 'function' ? mod[name](...args) : undefined;
}

// Decrypt one stored secret now, so a wrong SEGMENTRA_KEK_B64 shows up at startup, not at the first deployment.
void callHook(() => import('./services/crypto.js'), 'verifyKekAtStartup').catch((e) => {
  // eslint-disable-next-line no-console
  console.error('[Secrets] KEK check failed:', e);
});

const recoveryStep = async (label: string, fn: () => Promise<unknown>) => {
  try {
    await fn();
  } catch (e) {
    // eslint-disable-next-line no-console
    console.error(`[Recovery] ${label} failed:`, e);
  }
};

/**
 * Restart recovery, run by the primary instance only (at startup, before the HTTP server accepts requests, so a new
 * deployment or a status read cannot race it; or when this process takes over from a dead primary). Database-only
 * steps (plus stopping a leftover playbook in the runner); anything that connects to hosts over SSH runs afterwards in
 * the background (runBackgroundRecovery), so a slow or unreachable host never delays startup.
 */
async function runPrimaryRecovery(): Promise<void> {
  const step = recoveryStep;
  // Decrypted keys / passwords a crashed process left on the bundles volume or in temp dirs.
  await step('secret sweep', async () => {
    const { sweepStaleSecrets } = await import('./routes/deployments.js');
    const r = await sweepStaleSecrets();
    // eslint-disable-next-line no-console
    if (r.removed > 0) console.warn(`[Recovery] Removed ${r.removed} leftover secret file(s)/dir(s) of interrupted runs`);
  });
  // Deployments left RUNNING by a process that is gone: fail their unfinished hosts ("outcome unknown") and finalize.
  await step('deployment recovery', async () => {
    const { recoverInterruptedDeployments } = await import('./routes/deployments.js');
    await recoverInterruptedDeployments();
  });
  await step('learning-session restore leases', () => callHook(() => import('./services/audit-scheduler.js'), 'clearStaleAuditRestoreLeases'));
  await step('discovery runs', async () => {
    const { failStaleDiscoveryRuns } = await import('./services/discovery.js');
    const n = await failStaleDiscoveryRuns({ all: true });
    // eslint-disable-next-line no-console
    if (n > 0) console.log(`[Discovery] Marked ${n} interrupted run(s) as FAILED`);
  });
}

/**
 * Recovery that talks to hosts over SSH, started in the background once the server listens (and on takeover): expiry
 * actions claimed but never finished (REMOVE/REVERT resumed host by host, outcome + audit + notification recorded).
 * recoverInterruptedExpiries holds the expiry job's re-entrancy guard, so the 1-minute expiry tick does not run alongside.
 */
function runBackgroundRecovery(): void {
  void (async () => {
    // The first expiry tick runs a minute after startPrimaryTasks(), long after this import resolved and the recovery took
    // the guard; a tick that is already running is waited for (see recoverInterruptedExpiries).
    const { recoverInterruptedExpiries } = await import('./services/deployment-expiry.js');
    await recoveryStep('expiry recovery', async () => {
      const n = await recoverInterruptedExpiries();
      // eslint-disable-next-line no-console
      if (n > 0) console.log(`[Policy Expiry] Finished ${n} expiry action(s) interrupted by an API restart`);
    });
  })();
}

/** Interval jobs of the primary instance (stopped when this process loses the primary lock or shuts down). */
let jobTimers: NodeJS.Timeout[] = [];
let siemStarted = false;

function every(ms: number, label: string, fn: () => Promise<unknown>, runNow = false) {
  const run = async () => {
    try {
      await fn();
    } catch (e) {
      // eslint-disable-next-line no-console
      console.error(`[${label}] Error:`, e);
    }
  };
  if (runNow) void run();
  jobTimers.push(setInterval(run, ms));
}

function startPrimaryTasks(): void {
  if (jobTimers.length > 0) return;

  // One-time (idempotent) encryption of integration / notification channel configs stored in
  // plaintext by versions before migration 031. Then start forwarding audit events to SIEM:
  // a trigger on audit_events NOTIFYs this process for every row (see siem-audit-listener.ts).
  void import('./services/config-secrets.js')
    .then(({ migratePlaintextConfigs }) => migratePlaintextConfigs())
    .then(({ integrations, channels }) => {
      if (integrations > 0 || channels > 0) {
        // eslint-disable-next-line no-console
        console.log(`[Secrets] Encrypted plaintext config of ${integrations} integration(s) and ${channels} notification channel(s)`);
      }
    })
    .catch((e) => {
      // eslint-disable-next-line no-console
      console.error('[Secrets] Error encrypting plaintext integration/notification configs:', e);
    });
  if (!siemStarted) {
    siemStarted = true;
    void import('./services/siem-audit-listener.js')
      .then(({ startSiemAuditListener }) => startSiemAuditListener())
      .catch((e) => {
        siemStarted = false;
        // eslint-disable-next-line no-console
        console.error('[SIEM] Error starting audit forwarder:', e);
      });
  }

  // Stale host deployments (every 2 minutes)
  every(2 * 60 * 1000, 'Timeout Check', async () => {
    const { checkAndTimeoutStaleHosts } = await import('./routes/deployments.js');
    const timeoutCount = await checkAndTimeoutStaleHosts();
    // eslint-disable-next-line no-console
    if (timeoutCount > 0) console.log(`[Timeout Check] Timed out ${timeoutCount} stale host deployment(s)`);
  });

  // Scheduled deployments (every minute)
  every(60 * 1000, 'Scheduled Deployments', async () => {
    const { processScheduledDeployments } = await import('./routes/deployments.js');
    const processedCount = await processScheduledDeployments();
    // eslint-disable-next-line no-console
    if (processedCount > 0) console.log(`[Scheduled Deployments] Processed ${processedCount} scheduled deployment(s)`);
  });

  // Expired firewall learning sessions (now + every minute; at start so sessions that ended, or whose start was
  // interrupted, while the API was down do not wait another minute)
  every(60 * 1000, 'Audit Scheduler', async () => {
    const { processExpiredAuditSessions } = await import('./services/audit-scheduler.js');
    await processExpiredAuditSessions();
  }, true);

  // Project template auto-update (services/blueprint-auto-update.ts): only templates an admin switched on.
  void import('./services/blueprint-auto-update.js').then(({ autoUpdateIntervalMinutes, runBlueprintAutoUpdates }) => {
    const minutes = autoUpdateIntervalMinutes();
    // jobTimers empty: the primary lock was lost before this import resolved. A timer pushed now would keep running
    // on a non-primary process and make the next startPrimaryTasks() return early with no other job started.
    if (minutes <= 0 || jobTimers.length === 0) return;
    every(minutes * 60 * 1000, 'Project Template Auto-Update', async () => {
      for (const r of await runBlueprintAutoUpdates()) {
        // eslint-disable-next-line no-console
        if (r.deployments.length > 0) console.log(`[Project Template Auto-Update] ${r.name}: ${r.result}`);
      }
    });
  }).catch((e) => {
    // eslint-disable-next-line no-console
    console.error('[Project Template Auto-Update] Error starting:', e);
  });

  // Tag rule evaluation (every 5 minutes)
  every(5 * 60 * 1000, 'Tag Rules', async () => {
    const { evaluateAllRules } = await import('./services/tag-rule-engine.js');
    const result = await evaluateAllRules();
    if (result.rulesEvaluated > 0) {
      // eslint-disable-next-line no-console
      console.log(`[Tag Rules] Evaluated ${result.rulesEvaluated} rule(s), ${result.totalMatches} match(es)`);
    }
  });

  // Deployment expiry (every minute). Expired deployments are claimed atomically, then their expiry action runs:
  // NOTIFY_ONLY notifies, REMOVE strips Segmentra rules from the hosts, REVERT redeploys the previously applied
  // version. Interrupted actions are resumed after their lease. Also sends 24h "expiring soon" warnings.
  every(60 * 1000, 'Policy Expiry', async () => {
    const { processExpiredDeployments } = await import('./services/deployment-expiry.js');
    await processExpiredDeployments();
  });

  // Inventory discovery scheduler (every minute): due profiles are claimed atomically (SKIP LOCKED) and each run
  // executes in the background.
  every(60 * 1000, 'Discovery', async () => {
    const { processScheduledDiscovery } = await import('./services/discovery.js');
    const started = await processScheduledDiscovery();
    // eslint-disable-next-line no-console
    if (started > 0) console.log(`[Discovery] Started ${started} scheduled discovery run(s)`);
  });

  // Policy test session expiry (now + every minute): restores the original rules of expired tests and collects
  // their logs, retries failed restores (sessions stay RUNNING with scheduled_end_at pulled forward), and restores tests
  // whose start was interrupted (API stopped while DEPLOYING). Passes never overlap (see processExpiredTestSessions).
  every(60 * 1000, 'Policy Test', async () => {
    const { processExpiredTestSessions } = await import('./lib/policy-test-session.js');
    await processExpiredTestSessions();
  }, true);

  // Out-of-date policies (every SEGMENTRA_POLICY_STALENESS_INTERVAL_MINUTES, default 10; database and compiler only):
  // hosts whose deployed rules no longer match what their version compiles to with today's inventory.
  void import('./services/policy-staleness.js').then(({ stalenessIntervalMinutes, runStalenessCheck }) => {
    const minutes = stalenessIntervalMinutes();
    if (minutes <= 0 || jobTimers.length === 0) return;
    every(minutes * 60 * 1000, 'Policy Staleness', async () => {
      const r = await runStalenessCheck();
      // eslint-disable-next-line no-console
      if (r.newlyOutdated.length > 0) console.log(`[Policy Staleness] ${r.newlyOutdated.length} host(s) became out of date (${r.outdated + r.errors} of ${r.checked} in total)`);
    });
  }).catch((e) => {
    // eslint-disable-next-line no-console
    console.error('[Policy Staleness] Error starting:', e);
  });

  // Scheduled drift detection (off unless SEGMENTRA_DRIFT_CHECK_INTERVAL_MINUTES is set): read-only SSH check of every
  // host with a deployed policy; newly drifted hosts get an audit event and one COMPLIANCE_DRIFT notification per run.
  void import('./services/drift-monitor.js').then(({ driftCheckIntervalMinutes, runDriftMonitor }) => {
    const minutes = driftCheckIntervalMinutes();
    if (minutes <= 0 || jobTimers.length === 0) return;
    every(minutes * 60 * 1000, 'Drift Monitor', async () => {
      const r = await runDriftMonitor();
      // eslint-disable-next-line no-console
      if (r.newlyDrifted.length > 0 || r.resolved.length > 0) console.log(`[Drift Monitor] ${r.checked} host(s) checked: ${r.newlyDrifted.length} newly drifted, ${r.resolved.length} resolved`);
    });
  }).catch((e) => {
    // eslint-disable-next-line no-console
    console.error('[Drift Monitor] Error starting:', e);
  });

  // Retention of operational logs (notification log, integration events, security-audit results): daily.
  every(24 * 60 * 60 * 1000, 'Log Retention', () => callHook(() => import('./services/notifications.js'), 'pruneOperationalLogs'), true);
  // Same retention for the bundle directories (rule files, run logs) of deployments that ended that long ago.
  every(24 * 60 * 60 * 1000, 'Bundle Retention', () => callHook(() => import('./routes/deployments.js'), 'pruneOldBundles'), true);
}

function stopPrimaryTasks(): void {
  for (const t of jobTimers) clearInterval(t);
  jobTimers = [];
  if (siemStarted) {
    siemStarted = false;
    void callHook(() => import('./services/siem-audit-listener.js'), 'stopSiemAuditListener').catch(() => undefined);
  }
}

/**
 * Where the API listens. Production (the container) and any process running inside a container: all interfaces.
 * Elsewhere (development on a workstation, with the default admin/admin123): loopback only. HOST overrides both.
 */
function listenHosts(): string[] {
  const explicit = (process.env.HOST ?? '').trim();
  if (explicit) return [explicit];
  const inContainer = fs.existsSync('/.dockerenv') || fs.existsSync('/run/.containerenv');
  if (isProduction || inContainer) return [''];
  // Both loopbacks: tools that resolve "localhost" to ::1 (Vite's proxy, curl) keep working.
  return ['127.0.0.1', '::1'];
}

const servers: http.Server[] = [];
let shuttingDown = false;
const SHUTDOWN_GRACE_MS = (() => {
  const n = Number(process.env.SEGMENTRA_SHUTDOWN_GRACE_MS);
  return Number.isFinite(n) && n >= 0 ? Math.floor(n) : 5000; // docker stop waits 10 s by default
})();

/**
 * SIGTERM / SIGINT (docker stop, systemd, Ctrl+C): stop accepting requests and jobs, give in-flight deployment hosts a
 * short grace period (no new host is started), record the runs that could not finish ("outcome unknown"), remove their
 * decrypted secrets, stop the SIEM listener and close the pools. A second signal or the hard timeout exits at once.
 */
async function shutdown(signal: string): Promise<void> {
  if (shuttingDown) {
    process.exit(1);
  }
  shuttingDown = true;
  // eslint-disable-next-line no-console
  console.log(`[Shutdown] ${signal} received: stopping (grace ${SHUTDOWN_GRACE_MS} ms)`);
  const hardExit = setTimeout(() => process.exit(1), SHUTDOWN_GRACE_MS + 20_000);
  hardExit.unref();
  for (const srv of servers) srv.close();
  stopPrimaryTasks();
  try {
    const deployments = await import('./routes/deployments.js');
    deployments.beginDeploymentShutdown();
    const deadline = Date.now() + SHUTDOWN_GRACE_MS;
    while (deployments.activeDeploymentIds().length > 0 && Date.now() < deadline) {
      await new Promise((r) => setTimeout(r, 250));
    }
    const ids = deployments.activeDeploymentIds();
    if (ids.length > 0) {
      // eslint-disable-next-line no-console
      console.warn(`[Shutdown] ${ids.length} deployment run(s) still executing: recording them as interrupted`);
      await deployments.interruptActiveDeployments();
    }
    await deployments.sweepStaleSecrets({ onlyDeployments: ids, ownTempFiles: true });
  } catch (e) {
    // eslint-disable-next-line no-console
    console.error('[Shutdown] Could not finish deployment bookkeeping:', e);
  }
  // Collapsed LOGIN_FAILED / LOGIN_RATE_LIMITED counts live in memory: write them before the pool closes (best effort).
  await callHook(() => import('./routes/auth.js'), 'flushCollapsedLoginAudit', Date.now(), { all: true }).catch(() => undefined);
  await callHook(() => import('./services/siem-audit-listener.js'), 'stopSiemAuditListener').catch(() => undefined);
  try {
    const { stopInstanceLock } = await import('./services/instance-lock.js');
    await stopInstanceLock();
    const { endHostLockPool } = await import('./services/host-lock.js');
    await endHostLockPool().catch(() => undefined);
    await pool.end().catch(() => undefined);
  } catch { /* exiting anyway */ }
  process.exit(0);
}
process.on('SIGTERM', () => void shutdown('SIGTERM'));
process.on('SIGINT', () => void shutdown('SIGINT'));

async function main(): Promise<void> {
  const { startInstanceLock } = await import('./services/instance-lock.js');
  let listening = false;
  const primary = await startInstanceLock({
    // Takeover (the previous primary died) or the lock regained after a lost connection.
    onAcquired: async () => {
      if (!listening || shuttingDown) return;
      await runPrimaryRecovery();
      runBackgroundRecovery();
      startPrimaryTasks();
    },
    onLost: stopPrimaryTasks
  });
  if (primary) await runPrimaryRecovery();

  const hosts = listenHosts();
  for (const host of hosts) {
    const srv = http.createServer(app);
    srv.on('error', (e: NodeJS.ErrnoException) => {
      // The IPv6 loopback is optional (hosts without IPv6); anything else is fatal.
      if (host === '::1' && hosts.length > 1 && (e.code === 'EADDRNOTAVAIL' || e.code === 'EAFNOSUPPORT')) return;
      // eslint-disable-next-line no-console
      console.error(`[Startup] Cannot listen on ${host || '*'}:${env.PORT}:`, e.message);
      process.exit(1);
    });
    if (host) srv.listen(env.PORT, host);
    else srv.listen(env.PORT);
    servers.push(srv);
  }
  listening = true;
  // eslint-disable-next-line no-console
  console.log(`Segmentra API listening on ${hosts.map((h) => (h ? (h.includes(':') ? `[${h}]` : h) : '*')).join(', ')}:${env.PORT}`);
  if (primary) {
    runBackgroundRecovery();
    startPrimaryTasks();
  }
}

void main().catch((e) => {
  // eslint-disable-next-line no-console
  console.error('[Startup] Failed:', e);
  process.exit(1);
});
