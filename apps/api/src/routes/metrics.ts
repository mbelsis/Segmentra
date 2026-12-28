import crypto from 'node:crypto';

import { Router } from 'express';

import { pool } from '../db/pool.js';

/**
 * Prometheus metrics, GET /api/metrics (text exposition format). Off unless SEGMENTRA_METRICS_TOKEN is set (at least
 * 16 characters): the scraper sends it as `Authorization: Bearer <token>`. Without the variable the route answers 404,
 * so an installation never exposes fleet counts by accident. Counts only: no host names, addresses or users.
 */
export const metricsRouter = Router();

export const METRICS_TOKEN_MIN_LENGTH = 16;

export function metricsToken(raw = process.env.SEGMENTRA_METRICS_TOKEN): string | null {
  const t = (raw ?? '').trim();
  return t.length >= METRICS_TOKEN_MIN_LENGTH ? t : null;
}

function sameToken(given: string, expected: string): boolean {
  const a = crypto.createHash('sha256').update(given).digest();
  const b = crypto.createHash('sha256').update(expected).digest();
  return crypto.timingSafeEqual(a, b);
}

type Sample = { labels?: Record<string, string>; value: number };
type Metric = { name: string; help: string; type: 'gauge' | 'counter'; samples: Sample[] };

const escapeLabel = (v: string) => v.replace(/\\/g, '\\\\').replace(/\n/g, '\\n').replace(/"/g, '\\"');

/** Render metrics in the Prometheus text format (exported for tests). */
export function renderMetrics(metrics: Metric[]): string {
  const lines: string[] = [];
  for (const m of metrics) {
    lines.push(`# HELP ${m.name} ${m.help}`, `# TYPE ${m.name} ${m.type}`);
    for (const s of m.samples) {
      const labels = Object.entries(s.labels ?? {}).map(([k, v]) => `${k}="${escapeLabel(String(v))}"`).join(',');
      lines.push(`${m.name}${labels ? `{${labels}}` : ''} ${Number.isFinite(s.value) ? s.value : 0}`);
    }
  }
  return `${lines.join('\n')}\n`;
}

const byLabel = (rows: any[], label: string): Sample[] => rows.map((r) => ({ labels: { [label]: String(r.k ?? 'none') }, value: Number(r.n) }));

async function collect(): Promise<Metric[]> {
  const q = (sql: string) => pool.query(sql).then((r) => r.rows as any[]);
  const [hosts, backends, deployments, versions, sessions, drift, stale, awaiting] = await Promise.all([
    q(`SELECT enabled AS k, count(*)::int AS n FROM hosts GROUP BY enabled`),
    q(`SELECT COALESCE(firewall_backend, 'auto') AS k, count(*)::int AS n FROM hosts WHERE enabled GROUP BY 1`),
    q(`SELECT status AS k, count(*)::int AS n FROM deployments GROUP BY status`),
    q(`SELECT status AS k, count(*)::int AS n FROM policy_versions GROUP BY status`),
    q(`SELECT 'learning' AS k, count(*)::int AS n FROM firewall_audit_sessions WHERE status IN ('PENDING','RUNNING')
       UNION ALL
       SELECT 'policy_test', count(*)::int FROM policy_test_sessions WHERE status IN ('PENDING','DEPLOYING','RUNNING')`),
    q(`SELECT s.status AS k, count(*)::int AS n FROM host_drift_status s JOIN hosts h ON h.id = s.host_id WHERE h.enabled GROUP BY s.status`),
    q(`SELECT s.status AS k, count(*)::int AS n FROM host_policy_staleness s JOIN hosts h ON h.id = s.host_id WHERE h.enabled GROUP BY s.status`),
    q(`SELECT count(*)::int AS n FROM deployments WHERE requires_approval AND approved_by IS NULL AND status = 'QUEUED'`),
  ]);
  return [
    { name: 'segmentra_up', help: 'The API answered and reached its database.', type: 'gauge', samples: [{ value: 1 }] },
    { name: 'segmentra_hosts', help: 'Hosts in the inventory.', type: 'gauge', samples: hosts.map((r) => ({ labels: { enabled: String(r.k) }, value: Number(r.n) })) },
    { name: 'segmentra_hosts_by_backend', help: 'Enabled hosts per firewall backend.', type: 'gauge', samples: byLabel(backends, 'backend') },
    { name: 'segmentra_deployments', help: 'Deployments per status.', type: 'gauge', samples: byLabel(deployments, 'status') },
    { name: 'segmentra_deployments_awaiting_approval', help: 'Queued deployments that still need a deployment approval.', type: 'gauge', samples: [{ value: Number(awaiting[0]?.n ?? 0) }] },
    { name: 'segmentra_policy_versions', help: 'Policy versions per status.', type: 'gauge', samples: byLabel(versions, 'status') },
    { name: 'segmentra_firewall_sessions_active', help: 'Hosts currently in a log-only learning or policy-test session.', type: 'gauge', samples: byLabel(sessions, 'kind') },
    { name: 'segmentra_hosts_drift', help: 'Hosts per result of the last scheduled drift check.', type: 'gauge', samples: byLabel(drift, 'status') },
    { name: 'segmentra_hosts_policy_staleness', help: 'Hosts per result of the out-of-date policy check.', type: 'gauge', samples: byLabel(stale, 'status') },
  ];
}

metricsRouter.get('/', async (req, res) => {
  const expected = metricsToken();
  if (!expected) return res.status(404).json({ error: 'not_found' });
  const m = (req.header('authorization') ?? '').match(/^Bearer\s+(.+)$/i);
  if (!m || !sameToken(m[1], expected)) return res.status(401).json({ error: 'invalid_token' });
  try {
    const body = renderMetrics(await collect());
    return res.type('text/plain; version=0.0.4; charset=utf-8').send(body);
  } catch {
    return res.status(503).type('text/plain; version=0.0.4; charset=utf-8').send(renderMetrics([
      { name: 'segmentra_up', help: 'The API answered and reached its database.', type: 'gauge', samples: [{ value: 0 }] },
    ]));
  }
});
