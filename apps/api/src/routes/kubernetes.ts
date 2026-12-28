import { Router, type Request } from 'express';
import { z } from 'zod';
import { updateSchema } from '../lib/zod-update.js';

import { pool } from '../db/pool.js';
import { rejectNulBodies } from '../lib/policy-editors.js';
import { requireAuth, requireRole, requireSession } from '../middleware/auth.js';
import { auditRequest, type AuditQueryable } from '../services/audit.js';
import { NO_CONTROL_CHARS, ROLLBACK, inTransaction } from '../services/config-secrets.js';
import { cidrContains, cidrsOverlap, parseCidr, parsePortSpec, type PortRange } from '../services/ip-utils.js';
import { encryptBlob } from '../services/crypto.js';
import {
  K8sError, MANAGED_BY_LABEL, MANAGED_BY_VALUE, applyNetworkPolicy, canListNetworkPolicies, canonicalJson, deleteNetworkPolicy,
  getNetworkPolicy, getVersion, isManagedBySegmentra, loadConnection, parseKubeconfig, validateClusterUrl, validateCredentials,
  type K8sConnection,
} from '../services/k8s-client.js';
import { acquireHostLock } from '../services/host-lock.js';
import { readSecretPlaintext } from '../services/secrets.js';
import { createSourceResolver } from '../services/source-resolver.js';

export const kubernetesRouter = Router();
kubernetesRouter.use(requireAuth);
// A NUL anywhere in the body is refused up front: PostgreSQL text and jsonb reject it only when the row is written.
kubernetesRouter.use(rejectNulBodies);

// api_server_url is where requests go (for kubeconfig clusters: the kubeconfig's server). tls_skip_verify is the admin's
// switch; kubeconfig_tls_skip_verify is set when the stored kubeconfig disables verification itself; the connection is
// unverified when either is true (effective_tls_skip_verify). G-10.
const CLUSTER_COLUMNS = `id, name, description, api_server_url, auth_type, cni, default_namespace, last_sync_at, last_sync_status, enabled, created_at,
     tls_skip_verify, kubeconfig_tls_skip_verify, (tls_skip_verify OR kubeconfig_tls_skip_verify) AS effective_tls_skip_verify,
     (credentials_secret_id IS NOT NULL) AS has_credentials, (ca_cert_secret_id IS NOT NULL) AS has_ca_cert`;

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
/** 400 for a route parameter that is not a uuid (instead of a database error). */
function badIds(res: any, ...ids: Array<string | undefined>): boolean {
  if (ids.every((id) => id && UUID_RE.test(id))) return false;
  res.status(400).json({ error: 'invalid_id', message: 'ids must be UUIDs' });
  return true;
}

/** Serialises apply and remove of one NetworkPolicy (cluster/namespace/name) across requests and API processes (G-08). */
function lockNetworkPolicy(clusterId: string, namespace: string, name: string) {
  // The host-lock pool's advisory locks, under a key that cannot collide with a host id.
  return acquireHostLock(`k8s-networkpolicy:${clusterId}/${namespace}/${name}`, { timeoutMs: 2 * 60 * 1000 });
}

// List clusters. Secret ids are never returned; has_credentials / has_ca_cert say whether they exist.
kubernetesRouter.get('/clusters', requireRole('viewer', 'operator', 'approver', 'admin'), async (_req, res) => {
  const { rows } = await pool.query(`SELECT ${CLUSTER_COLUMNS} FROM k8s_clusters ORDER BY name ASC`);
  res.json({ clusters: rows });
});

// Get single cluster with workload summary
kubernetesRouter.get('/clusters/:id', requireRole('viewer', 'operator', 'approver', 'admin'), async (req, res) => {
  if (badIds(res, req.params.id)) return;
  const { rows } = await pool.query(`SELECT ${CLUSTER_COLUMNS} FROM k8s_clusters WHERE id = $1`, [req.params.id]);
  if (!rows[0]) return res.status(404).json({ error: 'not_found' });

  const { rows: workloadCounts } = await pool.query(
    `SELECT kind, COUNT(*)::int as count FROM k8s_workloads WHERE cluster_id = $1 GROUP BY kind`,
    [req.params.id]
  );

  const { rows: namespaceCounts } = await pool.query(
    `SELECT namespace, COUNT(*)::int as count FROM k8s_workloads WHERE cluster_id = $1 GROUP BY namespace ORDER BY namespace`,
    [req.params.id]
  );

  res.json({ cluster: rows[0], workloadSummary: workloadCounts, namespaces: namespaceCounts });
});

const CNIS = ['unknown', 'calico', 'cilium', 'kindnet', 'antrea', 'weave', 'kube-router', 'other'] as const;

const clusterSchema = z.object({
  cni: z.enum(CNIS).default('unknown'),
  name: z.string().min(1).regex(NO_CONTROL_CHARS, 'must not contain control characters'),
  description: z.string().optional(),
  // Required, except when a kubeconfig is supplied (it carries the server URL).
  apiServerUrl: z.string().default(''),
  authType: z.enum(['kubeconfig', 'service_account', 'token', 'eks', 'gke', 'aks']).default('kubeconfig'),
  // Write-only: a kubeconfig (authType kubeconfig), a bearer token (service_account / token) or the
  // cloud login JSON (eks: region/clusterName/accessKeyId/secretAccessKey; gke: service account key;
  // aks: tenantId/clientId/clientSecret).
  // Stored encrypted in secret_store; omitted on update = keep the stored one, null = remove it.
  credentials: z.string().max(200_000).nullable().optional(),
  // Write-only PEM CA certificate of the API server (a kubeconfig may embed its own).
  caCert: z.string().max(100_000).nullable().optional(),
  // Disables API server certificate verification. Insecure; prefer providing the CA certificate.
  tlsSkipVerify: z.boolean().default(false),
  defaultNamespace: z.string().default('default'),
  enabled: z.boolean().default(true),
});

async function actorId(username: string): Promise<string | null> {
  const r = await pool.query(`SELECT id FROM users WHERE username=$1 LIMIT 1`, [username]);
  return r.rows[0]?.id ?? null;
}

/** Audit event of a request: actor and source IP come from the request (auditRequest). `db`: write inside a transaction. */
async function audit(req: Request, action: string, entityType: string, entityId: string, metadata: Record<string, any>, db?: AuditQueryable) {
  await auditRequest(req, { action, entityType, entityId, metadata }, db);
}

type SecretDb = { query: (text: string, params?: any[]) => Promise<{ rows: any[]; rowCount?: number | null }> };

/** Encrypt a cluster secret into secret_store on `db` (the caller's transaction). */
async function insertClusterSecret(db: SecretDb, name: string, type: 'K8S_CREDENTIALS' | 'TLS_CA_CERT', value: string): Promise<string> {
  const { rows } = await db.query(
    `INSERT INTO secret_store (name, type, encrypted_blob) VALUES ($1, $2, $3) RETURNING id`,
    [name.slice(0, 200), type, encryptBlob(Buffer.from(value.trim(), 'utf8'))]
  );
  return rows[0].id;
}

/** Validate a credential for the auth type; returns an error response body or null. */
function checkCredentials(authType: string, credentials: string, caCert?: string | null): { error: string; message: string } | null {
  try {
    validateCredentials(authType, credentials);
  } catch (e: any) {
    return { error: 'invalid_credentials', message: e.message };
  }
  if (caCert && !/-----BEGIN CERTIFICATE-----/.test(caCert)) {
    return { error: 'invalid_ca_cert', message: 'caCert must be a PEM certificate' };
  }
  return null;
}

/** Scheme, lower-case host, explicit port and path without trailing slash, for comparing API server URLs. */
export function normalizeClusterUrl(raw: string): string {
  const v = raw.trim();
  try {
    const u = new URL(v);
    const port = u.port || (u.protocol === 'https:' ? '443' : u.protocol === 'http:' ? '80' : '');
    return `${u.protocol}//${u.hostname.toLowerCase().replace(/\.$/, '')}:${port}${u.pathname.replace(/\/+$/, '')}`;
  } catch {
    return v.replace(/\/+$/, '').toLowerCase();
  }
}

function checkServerUrl(url: string): { error: string; message: string } | null {
  try {
    validateClusterUrl(url);
    return null;
  } catch (e: any) {
    return { error: 'invalid_api_server_url', message: e.message };
  }
}

// Create cluster
kubernetesRouter.post('/clusters', requireRole('admin'), requireSession, async (req, res) => {
  const parsed = clusterSchema.safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: 'invalid_body', details: parsed.error.issues });
  const b = parsed.data;

  // With credentials the API server URL must be a valid https URL; a kubeconfig carries its own,
  // which is what Segmentra will connect to, so it replaces the typed one.
  let apiServerUrl = b.apiServerUrl;
  let kubeconfigSkipTls = false;
  if (b.credentials) {
    const problem = checkCredentials(b.authType, b.credentials, b.caCert);
    if (problem) return res.status(400).json(problem);
    if (b.authType === 'kubeconfig') {
      apiServerUrl = validateCredentials('kubeconfig', b.credentials).serverUrl ?? apiServerUrl;
      kubeconfigSkipTls = parseKubeconfig(b.credentials.trim()).insecureSkipTlsVerify === true;
    } else {
      const urlProblem = checkServerUrl(apiServerUrl);
      if (urlProblem) return res.status(400).json(urlProblem);
    }
  }

  if (!apiServerUrl.trim()) return res.status(400).json({ error: 'invalid_body', message: 'apiServerUrl is required (a kubeconfig supplies it)' });

  const userId = await actorId(req.auth!.username);
  // The encrypted secrets, the cluster row and the audit event are one transaction (nothing is left behind when one fails).
  const rows = await inTransaction(async (db) => {
    const credSecretId = b.credentials ? await insertClusterSecret(db, `k8s:${b.name}`, 'K8S_CREDENTIALS', b.credentials) : null;
    const caSecretId = b.caCert ? await insertClusterSecret(db, `k8s-ca:${b.name}`, 'TLS_CA_CERT', b.caCert) : null;
    const created = await db.query(
      `INSERT INTO k8s_clusters (name, description, api_server_url, auth_type, cni, credentials_secret_id, ca_cert_secret_id, tls_skip_verify, default_namespace, enabled, created_by, kubeconfig_tls_skip_verify)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12) RETURNING id`,
      [b.name, b.description ?? null, apiServerUrl, b.authType, b.cni, credSecretId, caSecretId,
       b.tlsSkipVerify, b.defaultNamespace, b.enabled, userId, kubeconfigSkipTls]
    );
    await auditRequest(req, {
      actorUserId: userId, action: 'K8S_CLUSTER_CREATE', entityType: 'k8s_cluster', entityId: created.rows[0].id,
      metadata: { name: b.name, apiServerUrl, authType: b.authType, hasCredentials: !!credSecretId, tlsSkipVerify: b.tlsSkipVerify, kubeconfigInsecureSkipTlsVerify: kubeconfigSkipTls },
    }, db);
    return created.rows as any[];
  }) as any[];

  const created = await pool.query(`SELECT ${CLUSTER_COLUMNS} FROM k8s_clusters WHERE id = $1`, [rows[0].id]);
  res.status(201).json({ cluster: created.rows[0] });
});

// Update cluster
kubernetesRouter.put('/clusters/:id', requireRole('admin'), requireSession, async (req, res) => {
  if (badIds(res, req.params.id)) return;
  const parsed = updateSchema(z.object({ ...clusterSchema.shape, cni: z.enum(CNIS), tlsSkipVerify: z.boolean() })).safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: 'invalid_body' });
  const b = parsed.data;

  const cur = await pool.query(`SELECT * FROM k8s_clusters WHERE id = $1`, [req.params.id]);
  if (!cur.rows[0]) return res.status(404).json({ error: 'not_found' });
  const c = cur.rows[0];

  const authType = b.authType ?? c.auth_type;
  // Stored credentials are kept by this request (not replaced, not removed).
  const keepsStoredCredentials = !!c.credentials_secret_id && b.credentials === undefined;
  // Another auth type reads the stored secret differently (a token sent as a bearer token, a kubeconfig's server or
  // TLS settings ignored, ...): never reinterpret stored credentials, they must be sent again with the new type.
  if (keepsStoredCredentials && b.authType !== undefined && b.authType !== c.auth_type) {
    return res.status(400).json({
      error: 'credentials_required_for_new_destination',
      message: `The auth type changed (${c.auth_type} -> ${b.authType}): send the credentials again in the same request. Stored credentials are never reused for another auth type.`,
    });
  }
  let apiServerUrl = b.apiServerUrl;
  let kubeconfigSkipTls: boolean | null = null; // null = unchanged
  /** The stored kubeconfig was parsed and pins the destination (its own server URL). */
  let kubeconfigPinsUrl = false;
  if (typeof b.credentials === 'string' && b.credentials.trim()) {
    const problem = checkCredentials(authType, b.credentials, typeof b.caCert === 'string' ? b.caCert : null);
    if (problem) return res.status(400).json(problem);
    if (authType === 'kubeconfig') {
      apiServerUrl = validateCredentials('kubeconfig', b.credentials).serverUrl ?? apiServerUrl;
      kubeconfigSkipTls = parseKubeconfig(b.credentials.trim()).insecureSkipTlsVerify === true;
    } else {
      kubeconfigSkipTls = false;
    }
  } else if (authType === 'kubeconfig' && c.credentials_secret_id && b.credentials === undefined) {
    // A kubeconfig cluster connects to the kubeconfig's server: the stored URL must say so (G-10). A different URL
    // without a new kubeconfig is refused instead of being shown while credentials go elsewhere.
    let stored: ReturnType<typeof parseKubeconfig> | null = null;
    try {
      stored = parseKubeconfig((await readSecretPlaintext(c.credentials_secret_id)).toString('utf8').trim());
    } catch {
      stored = null;
    }
    if (stored) {
      const effective = stored.server.toString().replace(/\/$/, '');
      if (apiServerUrl !== undefined && apiServerUrl.trim() && apiServerUrl.trim().replace(/\/$/, '') !== effective) {
        return res.status(400).json({
          error: 'api_server_url_from_kubeconfig',
          message: `This cluster connects to the server named in its kubeconfig (${effective}); upload a new kubeconfig to change it.`
        });
      }
      apiServerUrl = effective;
      kubeconfigSkipTls = stored.insecureSkipTlsVerify === true;
      kubeconfigPinsUrl = true;
    } else if (b.authType === 'kubeconfig') {
      // The stored secret is not a kubeconfig: refuse instead of letting the typed URL decide where it goes.
      return res.status(400).json({
        error: 'credentials_required_for_new_destination',
        message: 'The stored credentials are not a kubeconfig: upload the kubeconfig in the same request.',
      });
    }
  } else if (authType !== 'kubeconfig' && b.authType !== undefined && b.authType !== c.auth_type) {
    kubeconfigSkipTls = false;
  }
  if (typeof b.caCert === 'string' && b.caCert.trim() && !/-----BEGIN CERTIFICATE-----/.test(b.caCert)) {
    return res.status(400).json({ error: 'invalid_ca_cert', message: 'caCert must be a PEM certificate' });
  }
  const hasCreds = typeof b.credentials === 'string' ? !!b.credentials.trim() : !!c.credentials_secret_id;
  if (hasCreds && authType !== 'kubeconfig' && (apiServerUrl ?? c.api_server_url)) {
    const urlProblem = checkServerUrl(apiServerUrl ?? c.api_server_url);
    if (urlProblem) return res.status(400).json(urlProblem);
  }

  // Stored credentials never follow a new destination: a bearer token (token / service_account) or the cloud login
  // (eks / gke / aks, which mints a fresh token for whatever URL is stored) is sent to api_server_url. Changing that
  // URL, turning TLS verification off, or replacing / adding / removing the CA certificate (it decides which server
  // is accepted), needs the credentials in the same request (like integrations' secrets_required_for_new_destination).
  // The URL is compared with the stored one whatever the auth type; a parsed kubeconfig pins its own server URL
  // (above), and turning TLS verification off would send its token / client certificate unverified too.
  if (keepsStoredCredentials) {
    const urlChanged = !kubeconfigPinsUrl && apiServerUrl !== undefined && apiServerUrl.trim() !== ''
      && normalizeClusterUrl(apiServerUrl) !== normalizeClusterUrl(String(c.api_server_url ?? ''));
    const tlsTurnedOff = b.tlsSkipVerify === true && !c.tls_skip_verify;
    const caChanged = (typeof b.caCert === 'string' && b.caCert.trim() !== '') || ((b.caCert === null || b.caCert === '') && !!c.ca_cert_secret_id);
    if (urlChanged || tlsTurnedOff || caChanged) {
      return res.status(400).json({
        error: 'credentials_required_for_new_destination',
        message: urlChanged
          ? `The API server URL changed (${c.api_server_url} -> ${apiServerUrl!.trim()}): send the credentials again in the same request. Stored credentials are never sent to a new destination.`
          : tlsTurnedOff
            ? 'Turning TLS verification off sends the stored credentials to an unverified server: send the credentials again in the same request.'
            : 'The CA certificate was replaced or removed, which changes which server is trusted: send the credentials again in the same request.',
      });
    }
  }

  // The secrets, the cluster row and the audit event are one transaction: a failure after the credentials or the CA
  // were replaced must not leave them in use behind the old row, with no audit event.
  await inTransaction(async (db) => {
  // Replace / remove the encrypted secrets (updated in place so references stay valid).
  const upsertSecret = async (existingId: string | null, type: 'K8S_CREDENTIALS' | 'TLS_CA_CERT', value: string | null | undefined) => {
    if (value === undefined) return existingId;                      // untouched
    if (value === null || value.trim() === '') {                     // removed (the cluster's reference is ON DELETE SET NULL)
      if (existingId) await db.query(`DELETE FROM secret_store WHERE id = $1`, [existingId]);
      return null;
    }
    const blob = encryptBlob(Buffer.from(value.trim(), 'utf8'));
    if (existingId) {
      const r = await db.query(`UPDATE secret_store SET encrypted_blob = $2, rotated_at = now(), is_active = true WHERE id = $1`, [existingId, blob]);
      if (r.rowCount) return existingId;
    }
    return insertClusterSecret(db, `k8s:${b.name ?? c.name}`, type, value);
  };
  const credId = await upsertSecret(c.credentials_secret_id, 'K8S_CREDENTIALS', b.credentials);
  const caId = await upsertSecret(c.ca_cert_secret_id, 'TLS_CA_CERT', b.caCert);

  await db.query(
    `UPDATE k8s_clusters
     SET name = COALESCE($2, name),
         description = COALESCE($3, description),
         api_server_url = COALESCE($4, api_server_url),
         auth_type = COALESCE($5, auth_type),
         credentials_secret_id = $6,
         ca_cert_secret_id = $7,
         default_namespace = COALESCE($8, default_namespace),
         enabled = COALESCE($9, enabled),
         cni = COALESCE($10, cni),
         tls_skip_verify = COALESCE($11, tls_skip_verify),
         kubeconfig_tls_skip_verify = CASE WHEN $6::uuid IS NULL THEN false ELSE COALESCE($12, kubeconfig_tls_skip_verify) END,
         updated_at = now()
     WHERE id = $1`,
    [req.params.id, b.name ?? null, b.description ?? null, apiServerUrl ?? null, b.authType ?? null, credId, caId,
     b.defaultNamespace ?? null, b.enabled ?? null, b.cni ?? null, b.tlsSkipVerify ?? null, kubeconfigSkipTls]
  );

  const after = await db.query(`SELECT api_server_url, tls_skip_verify, kubeconfig_tls_skip_verify, auth_type FROM k8s_clusters WHERE id = $1`, [req.params.id]);
  const a = after.rows[0] ?? {};
  // Where credentials are sent is security relevant: old and new URL / TLS mode are part of the audit trail (G-10).
  await audit(req, 'K8S_CLUSTER_UPDATE', 'k8s_cluster', req.params.id, {
    name: b.name ?? c.name,
    credentialsChanged: b.credentials !== undefined,
    caCertChanged: b.caCert !== undefined,
    authType: { old: c.auth_type, new: a.auth_type ?? c.auth_type },
    apiServerUrl: { old: c.api_server_url, new: a.api_server_url ?? c.api_server_url },
    urlChanged: (a.api_server_url ?? c.api_server_url) !== c.api_server_url,
    tlsSkipVerify: { old: !!c.tls_skip_verify, new: !!(a.tls_skip_verify ?? c.tls_skip_verify) },
    kubeconfigInsecureSkipTlsVerify: { old: !!c.kubeconfig_tls_skip_verify, new: !!a.kubeconfig_tls_skip_verify },
  }, db);
  return true;
  });

  const updated = await pool.query(`SELECT ${CLUSTER_COLUMNS} FROM k8s_clusters WHERE id = $1`, [req.params.id]);
  res.json({ cluster: updated.rows[0] });
});

// Delete cluster (the cluster's own Kubernetes resources are not touched; remove policies first)
kubernetesRouter.delete('/clusters/:id', requireRole('admin'), requireSession, async (req, res) => {
  if (badIds(res, req.params.id)) return;
  const gone = await inTransaction(async (db) => {
    const { rows } = await db.query(`DELETE FROM k8s_clusters WHERE id = $1 RETURNING name, credentials_secret_id, ca_cert_secret_id`, [req.params.id]);
    if (!rows[0]) return ROLLBACK;
    for (const sid of [rows[0].credentials_secret_id, rows[0].ca_cert_secret_id].filter(Boolean)) {
      await db.query(`DELETE FROM secret_store WHERE id = $1`, [sid]);
    }
    await audit(req, 'K8S_CLUSTER_DELETE', 'k8s_cluster', req.params.id, { clusterId: req.params.id, name: rows[0].name }, db);
    return true;
  });
  if (gone === ROLLBACK) return res.status(404).json({ error: 'not_found' });
  res.json({ ok: true });
});

async function loadCluster(id: string) {
  if (!UUID_RE.test(id)) return null;
  const { rows } = await pool.query(`SELECT * FROM k8s_clusters WHERE id = $1`, [id]);
  return rows[0] ?? null;
}

/**
 * loadConnection plus G-10 bookkeeping: for kubeconfig clusters the stored URL and the kubeconfig's TLS mode follow
 * what the connection really uses (clusters saved by older versions could show another URL); a correction is audited.
 */
async function connect(cluster: any, req: Request): Promise<K8sConnection> {
  const conn = await loadConnection(cluster);
  if (cluster.auth_type === 'kubeconfig') {
    const effectiveUrl = conn.server.toString().replace(/\/$/, '');
    const kcSkip = conn.insecureSkipTlsVerify && !cluster.tls_skip_verify;
    if (effectiveUrl !== cluster.api_server_url || kcSkip !== !!cluster.kubeconfig_tls_skip_verify) {
      await pool.query(`UPDATE k8s_clusters SET api_server_url = $2, kubeconfig_tls_skip_verify = $3 WHERE id = $1`, [cluster.id, effectiveUrl, kcSkip]);
      await audit(req, 'K8S_CLUSTER_CONNECTION_SYNC', 'k8s_cluster', cluster.id, {
        apiServerUrl: { old: cluster.api_server_url, new: effectiveUrl },
        kubeconfigInsecureSkipTlsVerify: { old: !!cluster.kubeconfig_tls_skip_verify, new: kcSkip },
      });
      cluster.api_server_url = effectiveUrl;
      cluster.kubeconfig_tls_skip_verify = kcSkip;
    }
  }
  return conn;
}

// Test the stored credentials: API server version and read access to NetworkPolicies.
kubernetesRouter.post('/clusters/:id/test-connection', requireRole('operator', 'admin'), async (req, res) => {
  const cluster = await loadCluster(req.params.id);
  if (!cluster) return res.status(404).json({ error: 'not_found' });
  let result: { ok: boolean; serverVersion?: string; namespaceAccess?: { ok: boolean; message?: string }; error?: string; message?: string };
  try {
    const conn = await connect(cluster, req);
    const serverVersion = await getVersion(conn);
    const namespaceAccess = await canListNetworkPolicies(conn, cluster.default_namespace || 'default');
    result = { ok: namespaceAccess.ok, serverVersion, namespaceAccess, ...(namespaceAccess.ok ? {} : { error: 'forbidden', message: namespaceAccess.message }) };
  } catch (e: any) {
    result = { ok: false, error: e.code ?? 'k8s_error', message: e.message };
  }
  // Stored and shown to every role: the outcome only, never text from the remote endpoint (G-10).
  await pool.query(
    `UPDATE k8s_clusters SET last_sync_at = now(), last_sync_status = $2 WHERE id = $1`,
    [req.params.id, result.ok ? `connected (${result.serverVersion})` : `error: ${result.error ?? 'k8s_error'}`.slice(0, 100)]
  );
  await audit(req, 'K8S_CLUSTER_TEST', 'k8s_cluster', req.params.id, { ok: result.ok, error: result.error });
  res.status(result.ok ? 200 : 502).json(result);
});

// Sync cluster workloads (discovery)
kubernetesRouter.post('/clusters/:id/sync', requireRole('operator', 'admin'), async (req, res) => {
  if (badIds(res, req.params.id)) return;
  const { rows } = await pool.query(`SELECT id FROM k8s_clusters WHERE id = $1`, [req.params.id]);
  if (!rows[0]) return res.status(404).json({ error: 'not_found' });
  // Workload discovery is not implemented. Report that honestly instead of pretending it succeeded.
  res.status(501).json({
    error: 'not_implemented',
    message: 'Kubernetes workload discovery is not implemented yet. Register workloads on the Workloads tab (or with POST /api/k8s/clusters/:id/workloads) and map them to tags.'
  });
});

// List workloads
kubernetesRouter.get('/clusters/:id/workloads', requireRole('viewer', 'operator', 'approver', 'admin'), async (req, res) => {
  if (badIds(res, req.params.id)) return;
  const namespace = req.query.namespace ? String(req.query.namespace) : null;
  const kind = req.query.kind ? String(req.query.kind) : null;

  let query = `SELECT w.*,
    (SELECT array_agg(t.name) FROM k8s_workload_tags wt JOIN tags t ON t.id = wt.tag_id WHERE wt.workload_id = w.id) as tag_names,
    (SELECT json_agg(json_build_object('id', t.id, 'name', t.name)) FROM k8s_workload_tags wt JOIN tags t ON t.id = wt.tag_id WHERE wt.workload_id = w.id) as tags
   FROM k8s_workloads w WHERE w.cluster_id = $1`;
  const params: any[] = [req.params.id];
  let idx = 2;

  if (namespace) {
    query += ` AND w.namespace = $${idx++}`;
    params.push(namespace);
  }
  if (kind) {
    query += ` AND w.kind = $${idx++}`;
    params.push(kind);
  }
  query += ` ORDER BY w.namespace, w.kind, w.name`;

  const { rows } = await pool.query(query, params);
  res.json({ workloads: rows });
});

const workloadSchema = z.object({
  namespace: z.string().min(1),
  kind: z.string().min(1).default('Pod'),
  name: z.string().min(1),
  // Labels of the pods (for Deployments etc. the pod-template labels). Used as podSelector.
  labels: z.record(z.string(), z.string()).default({}),
  podIps: z.array(z.string()).optional(),
});

// Register a workload by hand (there is no cluster discovery yet). Re-registering the same
// namespace/kind/name updates its labels.
kubernetesRouter.post('/clusters/:id/workloads', requireRole('operator', 'admin'), async (req, res) => {
  if (badIds(res, req.params.id)) return;
  const parsed = workloadSchema.safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: 'invalid_body', details: parsed.error.issues });
  const b = parsed.data;
  const cluster = await pool.query(`SELECT id FROM k8s_clusters WHERE id = $1`, [req.params.id]);
  if (!cluster.rows[0]) return res.status(404).json({ error: 'not_found' });

  const existing = await pool.query(
    `SELECT id, labels FROM k8s_workloads WHERE cluster_id = $1 AND namespace = $2 AND kind = $3 AND name = $4`,
    [req.params.id, b.namespace, b.kind, b.name]
  );
  const { rows } = existing.rows[0]
    ? await pool.query(
        `UPDATE k8s_workloads SET labels = $2, pod_ips = COALESCE($3, pod_ips), last_seen_at = now() WHERE id = $1 RETURNING *`,
        [existing.rows[0].id, JSON.stringify(b.labels), b.podIps ?? null]
      )
    : await pool.query(
        `INSERT INTO k8s_workloads (cluster_id, namespace, kind, name, labels, pod_ips)
         VALUES ($1, $2, $3, $4, $5, $6) RETURNING *`,
        [req.params.id, b.namespace, b.kind, b.name, JSON.stringify(b.labels), b.podIps ?? null]
      );
  // Workloads decide which pods a TAG rule's selector peers allow: every change is audited (G-11).
  await audit(req, existing.rows[0] ? 'K8S_WORKLOAD_UPDATE' : 'K8S_WORKLOAD_CREATE', 'k8s_workload', rows[0].id, {
    clusterId: req.params.id, namespace: b.namespace, kind: b.kind, name: b.name, labels: b.labels,
    ...(existing.rows[0] ? { oldLabels: existing.rows[0].labels ?? {} } : {}),
  });
  res.status(existing.rows[0] ? 200 : 201).json({ workload: rows[0] });
});

// Map workload labels to tags
kubernetesRouter.post('/workloads/:workloadId/map-tag', requireRole('operator', 'admin'), async (req, res) => {
  if (badIds(res, req.params.workloadId)) return;
  const bodySchema = z.object({ tagId: z.string().guid() });
  const parsed = bodySchema.safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: 'invalid_body' });

  const wl = await pool.query(`SELECT id, cluster_id, namespace, kind, name FROM k8s_workloads WHERE id = $1`, [req.params.workloadId]);
  if (!wl.rows[0]) return res.status(404).json({ error: 'workload_not_found' });
  const tag = await pool.query(`SELECT id, name FROM tags WHERE id = $1`, [parsed.data.tagId]);
  if (!tag.rows[0]) return res.status(404).json({ error: 'tag_not_found' });

  const ins = await pool.query(
    `INSERT INTO k8s_workload_tags (workload_id, tag_id, source) VALUES ($1, $2, 'manual')
     ON CONFLICT (workload_id, tag_id) DO NOTHING RETURNING workload_id`,
    [req.params.workloadId, parsed.data.tagId]
  );
  if (ins.rows[0]) {
    const w = wl.rows[0];
    await audit(req, 'K8S_WORKLOAD_TAG_MAP', 'k8s_workload', w.id, {
      clusterId: w.cluster_id, namespace: w.namespace, kind: w.kind, name: w.name, tagId: tag.rows[0].id, tagName: tag.rows[0].name,
    });
  }
  res.json({ ok: true, alreadyMapped: !ins.rows[0] });
});

// Remove a workload record (does not touch the cluster)
kubernetesRouter.delete('/workloads/:workloadId', requireRole('operator', 'admin'), async (req, res) => {
  if (badIds(res, req.params.workloadId)) return;
  const { rows } = await pool.query(
    `DELETE FROM k8s_workloads WHERE id = $1 RETURNING id, cluster_id, namespace, kind, name, labels`,
    [req.params.workloadId]
  );
  if (!rows[0]) return res.status(404).json({ error: 'not_found' });
  const w = rows[0];
  await audit(req, 'K8S_WORKLOAD_DELETE', 'k8s_workload', w.id, {
    clusterId: w.cluster_id, namespace: w.namespace, kind: w.kind, name: w.name, labels: w.labels ?? {},
  });
  res.json({ ok: true });
});

// Unmap a workload from a tag
kubernetesRouter.delete('/workloads/:workloadId/tags/:tagId', requireRole('operator', 'admin'), async (req, res) => {
  if (badIds(res, req.params.workloadId, req.params.tagId)) return;
  const { rowCount } = await pool.query(`DELETE FROM k8s_workload_tags WHERE workload_id = $1 AND tag_id = $2`, [req.params.workloadId, req.params.tagId]);
  if (!rowCount) return res.status(404).json({ error: 'not_found' });
  await audit(req, 'K8S_WORKLOAD_TAG_UNMAP', 'k8s_workload', req.params.workloadId, { tagId: req.params.tagId });
  res.json({ ok: true });
});

// List network policies for cluster
kubernetesRouter.get('/clusters/:id/network-policies', requireRole('viewer', 'operator', 'approver', 'admin'), async (req, res) => {
  if (badIds(res, req.params.id)) return;
  const { rows } = await pool.query(
    `SELECT np.*, pv.version_number, ps.name as policy_set_name
     FROM k8s_network_policies np
     LEFT JOIN policy_versions pv ON pv.id = np.policy_version_id
     LEFT JOIN policy_sets ps ON ps.id = pv.policy_set_id
     WHERE np.cluster_id = $1 ORDER BY np.namespace, np.policy_name`,
    [req.params.id]
  );
  res.json({ networkPolicies: rows });
});

// ---- NetworkPolicy generation helpers (pure; exported for tests) ---------------------------------

/** DNS-1123 label (namespaces): lower-case alphanumerics and '-', starting and ending alphanumeric, <= 63. */
export const DNS1123_LABEL = /^[a-z0-9]([-a-z0-9]*[a-z0-9])?$/;
/** DNS-1123 subdomain (object names): dot-separated DNS-1123 labels, <= 253. */
export const DNS1123_SUBDOMAIN = /^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$/;

/** Traffic a rule matches: protocol (lower case: tcp/udp/sctp/icmp/any) and port ranges (null = all ports). */
export type K8sTraffic = { proto: string; ranges: PortRange[] | null };

/** One rule, in rule order, as seen by the NetworkPolicy translation. */
export type K8sRuleEntry = {
  action: 'ALLOW' | 'DENY';
  label: string;
  traffic: K8sTraffic;
  /** ipBlock CIDRs the source resolves to. */
  cidrs: string[];
  /** ALLOW: label-selector peers (TAG workloads). DENY: the workloads mapped to the TAG source. */
  selectorPeers: any[];
  /** ALLOW only: the NetworkPolicy `ports` list (undefined = all ports and protocols). */
  ports?: Array<{ protocol: string; port?: number; endPort?: number }>;
};

const PORTLESS = (proto: string) => proto === 'icmp';

function rangesIntersect(a: PortRange[], b: PortRange[]): boolean {
  return a.some((x) => b.some((y) => x.from <= y.to && y.from <= x.to));
}

/** True when the union of `outer` covers every port in `inner`. */
function rangesCover(outer: PortRange[], inner: PortRange[]): boolean {
  const sorted = [...outer].sort((a, b) => a.from - b.from);
  return inner.every((r) => {
    let cursor = r.from;
    for (const o of sorted) {
      if (o.from > cursor) break;
      if (o.to >= cursor) cursor = o.to + 1;
      if (cursor > r.to) return true;
    }
    return cursor > r.to;
  });
}

/** True when some packet matches both traffic specs. */
export function trafficOverlaps(a: K8sTraffic, b: K8sTraffic): boolean {
  if (a.proto !== 'any' && b.proto !== 'any' && a.proto !== b.proto) return false;
  if (PORTLESS(a.proto) || PORTLESS(b.proto) || !a.ranges || !b.ranges) return true;
  return rangesIntersect(a.ranges, b.ranges);
}

/** True when every packet matched by `inner` is also matched by `outer` (protocol and ports). */
export function trafficCovers(outer: K8sTraffic, inner: K8sTraffic): boolean {
  if (outer.proto === 'any' && !outer.ranges) return true;
  if (inner.proto === 'any') return false; // inner includes protocols outer does not match
  if (outer.proto !== 'any' && outer.proto !== inner.proto) return false;
  if (PORTLESS(inner.proto) || !outer.ranges) return true;
  return rangesCover(outer.ranges, inner.ranges ?? [{ from: 1, to: 65535 }]);
}

function sameFamily(a: string, b: string): boolean {
  return parseCidr(a)?.family === parseCidr(b)?.family;
}

/**
 * Translate ALLOW/DENY rules (in rule order, first match wins) into NetworkPolicy ingress rules.
 * NetworkPolicy has no DENY and its allows are an unordered union, so an ALLOW that follows an
 * overlapping DENY would let the denied traffic through. Traffic is allowed iff some ALLOW matches it
 * and no DENY before that ALLOW does, so each ALLOW is narrowed by the DENYs before it:
 *  - the DENY covers the ALLOW's protocol/ports and its CIDR lies strictly inside an ALLOW ipBlock
 *    -> added to that ipBlock's `except` (same address family only);
 *  - the DENY covers the ALLOW's protocol/ports and its CIDR contains the ALLOW ipBlock -> that peer is dropped;
 *  - anything else that overlaps (DENY on a subset of the ALLOW's ports, label-selector peers on either
 *    side) cannot be expressed and is returned as a conflict; the caller refuses generation then.
 */
export function buildIngressRules(entries: K8sRuleEntry[]): { ingress: any[]; warnings: string[]; conflicts: string[] } {
  const ingress: any[] = [];
  const warnings: string[] = [];
  const conflicts: string[] = [];
  const denies: K8sRuleEntry[] = [];
  for (const e of entries) {
    if (e.action === 'DENY') { denies.push(e); continue; }
    const blocks = e.cidrs.map((cidr) => ({ cidr, except: [] as string[], dropped: null as string | null }));
    let selectorPeers = e.selectorPeers;
    for (const d of denies) {
      if (!trafficOverlaps(d.traffic, e.traffic)) continue;
      const covers = trafficCovers(d.traffic, e.traffic);
      if (d.selectorPeers.length > 0 && (blocks.some((bl) => !bl.dropped) || selectorPeers.length > 0)) {
        conflicts.push(`${d.label} (DENY) precedes ${e.label} (ALLOW) and its TAG source selects Kubernetes workloads by label; NetworkPolicy cannot subtract label-selected pods from an allow`);
        continue;
      }
      for (const bl of blocks) {
        if (bl.dropped) continue;
        for (const dc of d.cidrs) {
          if (!sameFamily(dc, bl.cidr) || !cidrsOverlap(dc, bl.cidr)) continue;
          if (!covers) {
            conflicts.push(`${d.label} (DENY ${d.traffic.proto}${d.traffic.ranges ? `/${d.traffic.ranges.map((r) => (r.from === r.to ? r.from : `${r.from}-${r.to}`)).join(',')}` : ''} from ${dc}) precedes ${e.label} (ALLOW from ${bl.cidr}) and covers only part of its protocols/ports; NetworkPolicy cannot express a port-specific exception, split the ALLOW rule so the denied ports are separate`);
          } else if (cidrContains(dc, bl.cidr)) {
            bl.dropped = d.label;
            break;
          } else {
            bl.except.push(dc);
          }
        }
      }
      if (selectorPeers.length > 0 && d.cidrs.length > 0) {
        const allAddresses = d.cidrs.includes('0.0.0.0/0') && d.cidrs.includes('::/0');
        if (covers && allAddresses) {
          warnings.push(`${e.label}: label-selected workloads are already denied by ${d.label}; not emitted`);
          selectorPeers = [];
        } else {
          conflicts.push(`${d.label} (DENY from ${d.cidrs.join(', ')}) precedes ${e.label} (ALLOW), whose TAG source also selects Kubernetes workloads by label; pods with addresses inside the denied range cannot be excluded from a label selector`);
        }
      }
    }
    const peers: any[] = [];
    for (const bl of blocks) {
      if (bl.dropped) {
        warnings.push(`${e.label}: source ${bl.cidr} is entirely denied by the earlier ${bl.dropped}; not emitted`);
        continue;
      }
      // Drop excepts that are inside another except (redundant).
      const except = Array.from(new Set(bl.except)).filter((x, i, all) => !all.some((y, j) => j !== i && y !== x && cidrContains(y, x)));
      peers.push({ ipBlock: except.length ? { cidr: bl.cidr, except } : { cidr: bl.cidr } });
      if (except.length) warnings.push(`${e.label}: ${except.join(', ')} excluded from ${bl.cidr} (ipBlock.except) because earlier DENY rules match them`);
    }
    peers.push(...selectorPeers);
    if (peers.length === 0) {
      if (e.cidrs.length + e.selectorPeers.length > 0) warnings.push(`${e.label}: every source is denied by earlier DENY rules; not emitted`);
      continue;
    }
    ingress.push({ ...(e.ports ? { ports: e.ports } : {}), from: peers });
  }
  return { ingress, warnings, conflicts };
}

/**
 * Normalize a NetworkPolicy spec for drift comparison, applying what the API server does on admission:
 * empty `ingress`/`egress`/`from`/`to`/`ports`/`except` lists are omitted (omitempty), ports default
 * to protocol TCP, and empty label selectors inside a peer are dropped.
 */
export function normalizeNetworkPolicySpec(spec: any): any {
  if (!spec || typeof spec !== 'object') return spec ?? null;
  const out: any = JSON.parse(JSON.stringify(spec));
  const dropEmpty = (o: any, key: string) => { if (o && Array.isArray(o[key]) && o[key].length === 0) delete o[key]; if (o && o[key] == null) delete o[key]; };
  const normSelector = (s: any) => {
    if (!s || typeof s !== 'object') return s;
    if (s.matchLabels && Object.keys(s.matchLabels).length === 0) delete s.matchLabels;
    dropEmpty(s, 'matchExpressions');
    return s;
  };
  if (out.podSelector) normSelector(out.podSelector); else out.podSelector = {};
  for (const dir of ['ingress', 'egress'] as const) {
    const peerKey = dir === 'ingress' ? 'from' : 'to';
    if (Array.isArray(out[dir])) {
      for (const r of out[dir]) {
        if (Array.isArray(r.ports)) r.ports = r.ports.map((p: any) => ({ ...p, protocol: p?.protocol ?? 'TCP' }));
        dropEmpty(r, 'ports');
        if (Array.isArray(r[peerKey])) {
          for (const peer of r[peerKey]) {
            if (peer.ipBlock) dropEmpty(peer.ipBlock, 'except');
            if (peer.podSelector) normSelector(peer.podSelector);
            if (peer.namespaceSelector) normSelector(peer.namespaceSelector);
          }
        }
        dropEmpty(r, peerKey);
      }
    }
    dropEmpty(out, dir);
  }
  return out;
}

// ---- Second gate for cluster-wide impact (operator vs admin) --------------------------------------------------------
// Operators generate and apply Segmentra-managed policies into ordinary namespaces. Admin only: the system namespaces
// (kube-system, kube-public, kube-node-lease, plus SEGMENTRA_K8S_PROTECTED_NAMESPACES, comma-separated), a
// namespace-wide deny-all (allowDenyAll, or applying a manifest without ingress rules), and overwriting a same-named
// NetworkPolicy that Segmentra does not manage.
export const DEFAULT_PROTECTED_NAMESPACES = ['kube-system', 'kube-public', 'kube-node-lease'] as const;

export function protectedNamespaces(raw = process.env.SEGMENTRA_K8S_PROTECTED_NAMESPACES): Set<string> {
  const extra = String(raw ?? '').split(',').map((s) => s.trim().toLowerCase()).filter(Boolean);
  return new Set<string>([...DEFAULT_PROTECTED_NAMESPACES, ...extra]);
}

const isAdmin = (req: any) => Array.isArray(req.auth?.roles) && req.auth.roles.includes('admin');

function protectedNamespaceRefusal(req: any, namespace: string): { error: string; message: string } | null {
  if (isAdmin(req) || !protectedNamespaces().has(String(namespace).toLowerCase())) return null;
  return {
    error: 'protected_namespace_requires_admin',
    message: `Namespace ${namespace} is a protected system namespace; only an admin can generate, apply, check or remove NetworkPolicies there.`,
  };
}

/** A NetworkPolicy spec without ingress rules: it denies all inbound traffic to the selected pods. */
export function isDenyAllSpec(spec: any): boolean {
  return !Array.isArray(spec?.ingress) || spec.ingress.length === 0;
}

function manifestOf(row: any): any {
  return typeof row?.manifest === 'string' ? JSON.parse(row.manifest) : row?.manifest;
}

/** Disabled clusters are not contacted (apply, check and remove alike). */
const CLUSTER_DISABLED = { error: 'cluster_disabled', message: 'This cluster is disabled; enable it first' };

/**
 * A same-named live NetworkPolicy that Segmentra does not manage: refused (409) without overwrite, and with overwrite
 * only an admin may replace it (403). null = go ahead.
 */
export function overwriteRefusal(existing: any, overwrite: boolean, req: any, namespace: string, name: string): { status: number; body: { error: string; message: string } } | null {
  if (!existing || isManagedBySegmentra(existing)) return null;
  if (!overwrite) {
    return { status: 409, body: {
      error: 'not_managed_by_segmentra',
      message: `NetworkPolicy ${namespace}/${name} already exists and was not created by Segmentra; refusing to overwrite it. Remove it, pick another name, or apply with overwrite (admin only).`,
    } };
  }
  if (!isAdmin(req)) {
    return { status: 403, body: {
      error: 'overwrite_requires_admin',
      message: `NetworkPolicy ${namespace}/${name} was not created by Segmentra; only an admin can overwrite it.`,
    } };
  }
  return null;
}

const POLICY_VERSION_ANNOTATION = 'segmentra.io/policy-version-id';

/**
 * Replacing the NetworkPolicy that is in force (the APPLIED record of this cluster/namespace/name, or the live managed
 * object named by `liveVersionId`) with a manifest generated from ANOTHER policy set is admin only, like overwrite and
 * deny-all: any approved version of any set could otherwise take the place of the approved policy of this namespace.
 * A newer version of the same set stays an operator action. Judged when applying, by who applies, so who generated
 * the manifest does not matter. null = go ahead.
 */
export async function differentPolicySetRefusal(req: any, clusterId: string, row: any, liveVersionId?: unknown): Promise<{ error: string; message: string } | null> {
  if (isAdmin(req)) return null;
  const live = typeof liveVersionId === 'string' && UUID_RE.test(liveVersionId) ? liveVersionId : null;
  const { rows } = await pool.query(
    `SELECT ps.name
       FROM policy_versions pv LEFT JOIN policy_sets ps ON ps.id = pv.policy_set_id
      WHERE (pv.id IN (SELECT n.policy_version_id FROM k8s_network_policies n
                        WHERE n.cluster_id = $1 AND n.namespace = $2 AND n.policy_name = $3 AND n.status = 'APPLIED' AND n.id <> $4)
             OR pv.id = $5::uuid)
        AND pv.policy_set_id IS DISTINCT FROM (SELECT me.policy_set_id FROM policy_versions me WHERE me.id = $6)
      LIMIT 1`,
    [clusterId, row.namespace, row.policy_name, row.id, live, row.policy_version_id]
  );
  if (!rows[0]) return null;
  return {
    error: 'different_policy_set_requires_admin',
    message: `NetworkPolicy ${row.namespace}/${row.policy_name} is applied from policy set "${rows[0].name ?? 'unknown'}". This manifest comes from another policy set; only an admin can replace it.`,
  };
}

// Deploy policy to cluster
kubernetesRouter.post('/clusters/:id/deploy-policy', requireRole('operator', 'admin'), async (req, res) => {
  const bodySchema = z.object({
    policyVersionId: z.string().guid(),
    namespace: z.string().min(1).max(63).regex(DNS1123_LABEL, 'namespace must be a DNS-1123 label (lower-case letters, digits and "-", starting and ending with a letter or digit, at most 63 characters)'),
    policyName: z.string().min(1).max(253).regex(DNS1123_SUBDOMAIN, 'policyName must be a DNS-1123 subdomain (lower-case letters, digits, "-" and ".", at most 253 characters)'),
    // Generate a namespace-wide deny-all ingress policy when no rule can be translated. Without it
    // generation is refused, so a policy whose rules were all skipped never silently blocks everything.
    allowDenyAll: z.boolean().default(false),
  });
  const parsed = bodySchema.safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: 'invalid_body', details: parsed.error.issues });
  const b = parsed.data;
  const nsRefusal = protectedNamespaceRefusal(req, b.namespace);
  if (nsRefusal) return res.status(403).json(nsRefusal);
  if (b.allowDenyAll && !isAdmin(req)) {
    return res.status(403).json({ error: 'deny_all_requires_admin', message: 'allowDenyAll generates a namespace-wide deny-all policy; only an admin can request it.' });
  }

  const clusterRes = await pool.query(`SELECT id, cni FROM k8s_clusters WHERE id = $1`, [req.params.id]);
  if (!clusterRes.rows[0]) return res.status(404).json({ error: 'not_found' });
  const cni: string = clusterRes.rows[0].cni ?? 'unknown';

  const pvRes = await pool.query(`SELECT status, interface_scope_type FROM policy_versions WHERE id = $1`, [b.policyVersionId]);
  if (!pvRes.rows[0]) return res.status(404).json({ error: 'policy_version_not_found' });
  if (!['APPROVED', 'DEPLOYED'].includes(pvRes.rows[0].status)) {
    return res.status(409).json({
      error: 'policy_version_not_approved',
      message: `Policy version is ${pvRes.rows[0].status}; only APPROVED or DEPLOYED versions can be exported as NetworkPolicy.`
    });
  }

  // Get policy rules
  const { rows: rules } = await pool.query(
    `SELECT * FROM policy_rules WHERE policy_version_id = $1 ORDER BY order_index ASC, id ASC`,
    [b.policyVersionId]
  );

  // Build the NetworkPolicy manifest. NetworkPolicy is allow-only and its rules are an unordered union,
  // while Segmentra rules are first-match. DENY rules are therefore not emitted themselves; each one is
  // subtracted from the later ALLOW rules it overlaps (ipBlock.except, or dropping a fully denied peer),
  // and generation is refused when that cannot be expressed exactly (see buildIngressRules). Rules with
  // no NetworkPolicy equivalent (FORWARD, ICMP allows, ...) are skipped with a warning, never widened.
  const warnings: string[] = [];
  const entries: K8sRuleEntry[] = [];
  const resolve = createSourceResolver({ vlanMode: 'subnet' });

  const toIpBlockCidr = (addr: string): string | null => {
    const parsedAddr = parseCidr(addr);
    if (!parsedAddr) return null;
    return addr.includes('/') ? addr : `${addr}/${parsedAddr.family === 4 ? 32 : 128}`;
  };
  const resolveCidrs = async (rule: any) =>
    Array.from(new Set((await resolve(rule.source_type, rule.source_value)).map(toIpBlockCidr).filter((c): c is string => !!c)));

  const cniIgnoresIpBlockForPods = cni === 'cilium' || cni === 'unknown';
  const workloadPeers = async (tagId: string, label: string, quiet = false) => {
    if (!z.string().guid().safeParse(tagId).success) return { peers: [], total: 0 }; // matches no workload
    const { rows: wl } = await pool.query(
      `SELECT DISTINCT w.namespace, w.name, w.labels
         FROM k8s_workloads w JOIN k8s_workload_tags wt ON wt.workload_id = w.id
        WHERE w.cluster_id = $1 AND wt.tag_id = $2 ORDER BY w.namespace, w.name`,
      [req.params.id, tagId]
    );
    const out: any[] = [];
    for (const w of wl) {
      const labels = w.labels && typeof w.labels === 'object' ? w.labels : {};
      if (Object.keys(labels).length === 0) {
        if (!quiet) warnings.push(`${label}: workload ${w.namespace}/${w.name} has no labels; skipped because an empty podSelector would match every pod in the namespace`);
        continue;
      }
      out.push({
        namespaceSelector: { matchLabels: { 'kubernetes.io/metadata.name': w.namespace } },
        podSelector: { matchLabels: labels },
      });
    }
    return { peers: out, total: wl.length };
  };

  const versionScope: string | null = pvRes.rows[0].interface_scope_type;
  // A pod has no Segmentra interfaces: what a rule or the version limits to some interfaces applies to all traffic here.
  if (versionScope && versionScope !== 'ALL_INTERFACES') {
    warnings.push('The policy version is limited to some network interfaces; a NetworkPolicy has no interfaces, so its rules apply to all traffic of the selected pods');
  }
  for (const rule of rules) {
    const label = `rule #${rule.order_index}${rule.comment ? ` (${rule.comment})` : ''}`;
    if (rule.use_policy_interface_scope === false && rule.interface_scope_type && rule.interface_scope_type !== 'ALL_INTERFACES') {
      warnings.push(`${label}: it is limited to some network interfaces, which a NetworkPolicy cannot express; it applies to all traffic of the selected pods`);
    }

    if (rule.direction === 'FORWARD') {
      warnings.push(`${label}: FORWARD rules (traffic routed through a gateway) have no NetworkPolicy equivalent; skipped`);
      continue;
    }
    // "Same project only" is resolved per host; a namespace has no project. An ALLOW is left out rather than
    // widened to every host with the tag (it would open the namespace to other projects). A DENY is kept and
    // applied to the whole tag: leaving it out would let later ALLOW rules through un-narrowed, and a DENY that
    // is too wide only narrows (or ends in 422 deny_not_expressible), it never opens anything.
    if (rule.source_same_project === true && rule.source_type === 'TAG') {
      warnings.push(rule.action === 'ALLOW'
        ? `${label}: its source is limited to the same project, which has no meaning for a cluster namespace; skipped`
        : `${label}: its source is limited to the same project, which has no meaning for a cluster namespace; this DENY is applied to every host with the tag`);
      if (rule.action === 'ALLOW') continue;
    }

    if (rule.action !== 'ALLOW') {
      if (rule.direction === 'OUT') {
        warnings.push(`${label}: outbound DENY rules are not translated (egress is not restricted); skipped`);
        continue;
      }
      warnings.push(`${label}: DENY rules have no NetworkPolicy equivalent (allow-only); not emitted, but excluded from later ALLOW rules they overlap`);
      const denyCidrs = await resolveCidrs(rule);
      const denyWorkloads = rule.source_type === 'TAG' ? await workloadPeers(rule.source_value, label, true) : { peers: [], total: 0 };
      const ranges = rule.ports && String(rule.ports).trim() ? parsePortSpec(rule.ports) : null; // invalid ports: treat as all ports (narrows, never widens)
      entries.push({
        action: 'DENY', label, cidrs: denyCidrs,
        selectorPeers: denyWorkloads.total ? [{ workloads: denyWorkloads.total }] : [],
        traffic: { proto: String(rule.protocol).toLowerCase(), ranges },
      });
      continue;
    }
    if (rule.protocol === 'icmp') {
      warnings.push(`${label}: ICMP is not supported by NetworkPolicy; skipped`);
      continue;
    }

    const proto = String(rule.protocol).toUpperCase();
    let ports: Array<{ protocol: string; port?: number; endPort?: number }> | undefined;
    let ranges: PortRange[] | null = null;
    if (rule.ports && String(rule.ports).trim()) {
      if (!['TCP', 'UDP', 'SCTP'].includes(proto)) {
        warnings.push(`${label}: ports require protocol TCP/UDP/SCTP (got ${rule.protocol}); skipped`);
        continue;
      }
      ranges = parsePortSpec(rule.ports);
      if (!ranges) {
        warnings.push(`${label}: invalid port specification "${rule.ports}"; skipped`);
        continue;
      }
      ports = ranges.map((r) => (r.from === r.to ? { protocol: proto, port: r.from } : { protocol: proto, port: r.from, endPort: r.to }));
    } else if (['TCP', 'UDP', 'SCTP'].includes(proto)) {
      ports = [{ protocol: proto }];
    } else if (rule.protocol !== 'any') {
      warnings.push(`${label}: unsupported protocol "${rule.protocol}"; skipped`);
      continue;
    }
    // protocol 'any' without ports: omit `ports` (= all ports and protocols)

    if (rule.direction === 'OUT' || rule.direction === 'BOTH') {
      // Segmentra's outbound default is allow, so OUT ALLOW rules don't restrict anything.
      // Emitting them as NetworkPolicy egress would deny every other outbound connection (DNS too).
      warnings.push(`${label}: outbound allow is already the default (egress is not restricted); not emitted`);
    }
    if (rule.direction !== 'IN' && rule.direction !== 'BOTH') continue;

    const cidrs = await resolveCidrs(rule);
    // TAG sources also select the workloads registered in this cluster and mapped to the tag,
    // by label. Unlike ipBlock, selector peers match in-cluster pods on every CNI.
    const selectorPeers = rule.source_type === 'TAG' ? (await workloadPeers(rule.source_value, label)).peers : [];
    if (cidrs.length === 0 && selectorPeers.length === 0) {
      warnings.push(`${label}: ${rule.source_type} source "${rule.source_value}" resolves to no IP addresses${rule.source_type === 'TAG' ? ' or labelled workloads' : ''}; skipped instead of allowing 0.0.0.0/0`);
      continue;
    }
    if (cidrs.length > 0 && cniIgnoresIpBlockForPods) {
      warnings.push(`${label}: ${cni === 'cilium' ? 'Cilium does not apply ipBlock to cluster-internal pod and node traffic' : 'the cluster CNI is not set, and some CNIs (for example Cilium) do not apply ipBlock to cluster-internal traffic'}, so the ipBlock source(s) ${cidrs.join(', ')} only match clients outside the cluster; map in-cluster workloads to a Segmentra tag and use that TAG as the source (selector peers work on every CNI)`);
    }
    entries.push({ action: 'ALLOW', label, cidrs, selectorPeers, ports, traffic: { proto: String(rule.protocol).toLowerCase(), ranges } });
  }

  const built = buildIngressRules(entries);
  warnings.push(...built.warnings);
  if (built.conflicts.length > 0) {
    return res.status(422).json({
      error: 'deny_not_expressible',
      message: `This policy version cannot be translated into a NetworkPolicy without allowing traffic an earlier DENY rule blocks: ${built.conflicts.join('; ')}`,
      conflicts: built.conflicts,
      warnings,
    });
  }
  const ingressRules = built.ingress;
  if (ingressRules.length === 0 && !b.allowDenyAll) {
    return res.status(422).json({
      error: 'no_ingress_rules',
      message: `No rule of this policy version can be translated into a NetworkPolicy ingress rule, so the result would deny all inbound traffic to every pod in namespace ${b.namespace}. Skipped: ${warnings.join('; ') || 'the version has no rules'}. Send allowDenyAll: true to generate the deny-all policy deliberately.`,
      warnings,
    });
  }

  const manifest = {
    apiVersion: 'networking.k8s.io/v1',
    kind: 'NetworkPolicy',
    metadata: {
      name: b.policyName,
      namespace: b.namespace,
      // The label marks the policy as Segmentra's: apply/remove refuse to touch same-named policies
      // that are not labelled, so a hand-written policy is never overwritten by accident.
      labels: { [MANAGED_BY_LABEL]: MANAGED_BY_VALUE },
      annotations: { [POLICY_VERSION_ANNOTATION]: b.policyVersionId },
    },
    spec: {
      podSelector: {},
      // Only Ingress is restricted, matching Segmentra (inbound default deny, outbound default
      // allow). Listing Egress would make Kubernetes deny all outbound traffic not listed.
      policyTypes: ['Ingress'],
      ingress: ingressRules,
    },
  };

  const crypto = await import('node:crypto');
  const hash = crypto.createHash('sha256').update(JSON.stringify(manifest)).digest('hex');

  const { rows } = await pool.query(
    `INSERT INTO k8s_network_policies (cluster_id, policy_version_id, namespace, policy_name, manifest, status, deployed_hash, deployed_at, warnings)
     VALUES ($1, $2, $3, $4, $5, 'GENERATED', $6, now(), $7) RETURNING *`,
    [req.params.id, b.policyVersionId, b.namespace, b.policyName, JSON.stringify(manifest), hash, JSON.stringify(warnings)]
  );

  const userRes = await pool.query(`SELECT id FROM users WHERE username=$1 LIMIT 1`, [req.auth!.username]);
  const userId = userRes.rows[0]?.id ?? null;
  await auditRequest(req, {
    actorUserId: userId, action: 'K8S_POLICY_DEPLOY', entityType: 'k8s_network_policy', entityId: rows[0].id,
    metadata: { clusterId: req.params.id, namespace: b.namespace, policyName: b.policyName, warnings },
  });

  res.status(201).json({ networkPolicy: rows[0], warnings });
});


// ---- Apply / check / remove on the cluster -----------------------------------------------------

const RECORD_ANNOTATION = 'segmentra.io/record-id';

async function loadPolicyRow(clusterId: string, npId: string) {
  if (!UUID_RE.test(clusterId) || !UUID_RE.test(npId)) return null;
  const { rows } = await pool.query(`SELECT * FROM k8s_network_policies WHERE id = $1 AND cluster_id = $2`, [npId, clusterId]);
  if (!rows[0]) return null;
  const row = rows[0];
  // Compared inside SQL: a JS Date would truncate created_at to milliseconds.
  const { rows: newer } = await pool.query(
    `SELECT 1 FROM k8s_network_policies n2
       JOIN k8s_network_policies me ON me.id = $2
      WHERE n2.cluster_id = $1 AND n2.namespace = me.namespace AND n2.policy_name = me.policy_name
        AND (n2.created_at, n2.id) > (me.created_at, me.id)
      LIMIT 1`,
    [clusterId, row.id]
  );
  return { row, isLatest: newer.length === 0 };
}

function httpStatusFor(e: unknown): number {
  const err = e as K8sError;
  if (err?.code === 'no_credentials') return 409;
  if (err?.code === 'namespace_not_found') return 404;
  return 502;
}

// Apply (create or update) a generated NetworkPolicy on the cluster. Body: { dryRun?, overwrite? }.
// dryRun asks the API server to validate without persisting. overwrite allows replacing a
// same-named policy that Segmentra did not create.
kubernetesRouter.post('/clusters/:id/network-policies/:npId/apply', requireRole('operator', 'admin'), async (req, res) => {
  const body = z.object({ dryRun: z.boolean().default(false), overwrite: z.boolean().default(false) }).safeParse(req.body ?? {});
  if (!body.success) return res.status(400).json({ error: 'invalid_body' });
  const { dryRun, overwrite } = body.data;

  const cluster = await loadCluster(req.params.id);
  if (!cluster) return res.status(404).json({ error: 'not_found' });
  if (!cluster.enabled) return res.status(409).json(CLUSTER_DISABLED);
  const first = await loadPolicyRow(req.params.id, req.params.npId);
  if (!first) return res.status(404).json({ error: 'policy_not_found' });
  const nsRefusal = protectedNamespaceRefusal(req, first.row.namespace);
  if (nsRefusal) return res.status(403).json(nsRefusal);
  if (isDenyAllSpec(manifestOf(first.row)?.spec) && !isAdmin(req)) {
    return res.status(403).json({ error: 'deny_all_requires_admin', message: 'This manifest has no ingress rules: it denies all inbound traffic to every pod in the namespace. Only an admin can apply it.' });
  }
  // Checked again under the lock, and against the live object once it was read.
  const earlySetRefusal = await differentPolicySetRefusal(req, req.params.id, first.row);
  if (earlySetRefusal) return res.status(403).json(earlySetRefusal);

  // One apply or remove of this namespace/name at a time (G-08): a remove of an older record that read the live
  // object before this apply replaced it could otherwise delete the freshly applied policy.
  let release: () => Promise<void>;
  try {
    release = await lockNetworkPolicy(req.params.id, first.row.namespace, first.row.policy_name);
  } catch (e: any) {
    return res.status(409).json({ error: 'busy', message: `Another apply or remove of ${first.row.namespace}/${first.row.policy_name} is still running: ${e?.message ?? e}` });
  }
  try {
    // Re-read under the lock: the record may have been applied, superseded or removed meanwhile.
    const found = await loadPolicyRow(req.params.id, req.params.npId);
    if (!found) return res.status(404).json({ error: 'policy_not_found' });
    const { row, isLatest } = found;
    if (!isLatest) {
      return res.status(409).json({ error: 'superseded', message: 'A newer manifest with this name exists; apply that one (applying an older one would revert the policy)' });
    }
    // The manifest was generated while its source version was approved; that may no longer be true (archived,
    // rejected or deleted since), and applying it would enforce a policy that was withdrawn. Check again now.
    const pv = await pool.query(`SELECT status FROM policy_versions WHERE id = $1`, [row.policy_version_id]);
    if (!pv.rows[0] || !['APPROVED', 'DEPLOYED'].includes(pv.rows[0].status)) {
      return res.status(409).json({
        error: 'version_not_approved',
        message: pv.rows[0]
          ? `The source policy version is ${pv.rows[0].status}; only APPROVED or DEPLOYED versions can be applied. Generate a new manifest from a current version.`
          : 'The source policy version no longer exists; generate a new manifest from a current version.',
      });
    }
    const setRefusal = await differentPolicySetRefusal(req, req.params.id, row);
    if (setRefusal) return res.status(403).json(setRefusal);
    const stored = typeof row.manifest === 'string' ? JSON.parse(row.manifest) : row.manifest;
    // Stamp the record that owns the live object, so a later removal can tell whose policy it is deleting.
    const manifest = { ...stored, metadata: { ...stored.metadata, annotations: { ...(stored.metadata?.annotations ?? {}), [RECORD_ANNOTATION]: row.id } } };

    const markApplied = async (existing: any, reconciled: boolean) => {
      const userId = await actorId(req.auth!.username);
      await pool.query(
        `UPDATE k8s_network_policies
            SET status = 'APPLIED', applied_at = now(), applied_by = $2, last_error = NULL, live_state = 'IN_SYNC', live_checked_at = now()
          WHERE id = $1`,
        [row.id, userId]
      );
      await pool.query(
        `UPDATE k8s_network_policies SET status = 'SUPERSEDED'
          WHERE cluster_id = $1 AND namespace = $2 AND policy_name = $3 AND id <> $4 AND status <> 'REMOVED'`,
        [req.params.id, row.namespace, row.policy_name, row.id]
      );
      await audit(req, 'K8S_POLICY_APPLY', 'k8s_network_policy', row.id, {
        clusterId: req.params.id, namespace: row.namespace, policyName: row.policy_name, hash: row.deployed_hash, replaced: !!existing, overwrite,
        ...(reconciled ? { reconciled: true } : {}),
      });
      const { rows } = await pool.query(`SELECT * FROM k8s_network_policies WHERE id = $1`, [row.id]);
      return res.json({
        ok: true, networkPolicy: rows[0], replaced: !!existing,
        ...(reconciled ? { reconciled: true, message: 'The API server did not answer the apply, but reading the policy back shows it was applied from this manifest.' } : {}),
      });
    };

    let conn: K8sConnection | null = null;
    let existing: any = null;
    try {
      conn = await connect(cluster, req);
      existing = await getNetworkPolicy(conn, row.namespace, row.policy_name);
      const refusal = overwriteRefusal(existing, overwrite, req, row.namespace, row.policy_name);
      if (refusal) return res.status(refusal.status).json(refusal.body);
      // The live object says which version it was applied from, also when no record is APPLIED (a FAILED apply
      // whose answer was lost).
      const liveVersionId = existing && isManagedBySegmentra(existing) ? existing.metadata?.annotations?.[POLICY_VERSION_ANNOTATION] : null;
      if (liveVersionId && liveVersionId !== row.policy_version_id) {
        const liveRefusal = await differentPolicySetRefusal(req, req.params.id, row, liveVersionId);
        if (liveRefusal) return res.status(403).json(liveRefusal);
      }
      await applyNetworkPolicy(conn, manifest, { dryRun });
      if (dryRun) return res.json({ ok: true, dryRun: true, replaces: !!existing, message: existing ? 'Valid; would update the existing policy' : 'Valid; would create the policy' });
      return await markApplied(existing, false);
    } catch (e: any) {
      // G-09: the apply may have reached the API server although its response was lost. Read the object back: if it
      // carries this record's annotation and the manifest's spec, the apply happened and the record is APPLIED.
      if (!dryRun && conn) {
        try {
          const live = await getNetworkPolicy(conn, row.namespace, row.policy_name);
          if (
            live && live.metadata?.annotations?.[RECORD_ANNOTATION] === row.id &&
            canonicalJson(normalizeNetworkPolicySpec(live.spec)) === canonicalJson(normalizeNetworkPolicySpec(manifest.spec))
          ) {
            return await markApplied(existing, true);
          }
        } catch {
          // still unknown: recorded as FAILED below; Remove can still take the object away when it carries this record id
        }
      }
      if (!dryRun) {
        await pool.query(`UPDATE k8s_network_policies SET status = 'FAILED', last_error = $2 WHERE id = $1`, [row.id, String(e.message).slice(0, 1000)]);
      }
      await audit(req, 'K8S_POLICY_APPLY_FAILED', 'k8s_network_policy', row.id, { clusterId: req.params.id, dryRun, error: e.message });
      return res.status(httpStatusFor(e)).json({ error: e.code ?? 'k8s_error', message: e.message });
    }
  } finally {
    await release();
  }
});

// Compare the stored manifest with what is live in the cluster (drift detection).
kubernetesRouter.post('/clusters/:id/network-policies/:npId/check', requireRole('operator', 'admin'), async (req, res) => {
  const cluster = await loadCluster(req.params.id);
  if (!cluster) return res.status(404).json({ error: 'not_found' });
  if (!cluster.enabled) return res.status(409).json(CLUSTER_DISABLED);
  const found = await loadPolicyRow(req.params.id, req.params.npId);
  if (!found) return res.status(404).json({ error: 'policy_not_found' });
  const { row } = found;
  // Reading a system namespace's policies is part of the same admin gate as writing them.
  const nsRefusal = protectedNamespaceRefusal(req, row.namespace);
  if (nsRefusal) return res.status(403).json(nsRefusal);
  const manifest = manifestOf(row);
  try {
    const conn = await connect(cluster, req);
    const live = await getNetworkPolicy(conn, row.namespace, row.policy_name);
    // Compared after the API server's defaulting (omitted empty lists, protocol TCP), so a policy that
    // round-trips unchanged is IN_SYNC.
    const state = !live ? 'MISSING'
      : canonicalJson(normalizeNetworkPolicySpec(live.spec)) === canonicalJson(normalizeNetworkPolicySpec(manifest.spec)) ? 'IN_SYNC' : 'DRIFTED';
    await pool.query(`UPDATE k8s_network_policies SET live_state = $2, live_checked_at = now() WHERE id = $1`, [row.id, state]);
    // The live spec is returned only for policies Segmentra manages: a same-named foreign policy is not Segmentra's to show.
    const managed = live ? isManagedBySegmentra(live) : null;
    res.json({ ok: true, state, managedBySegmentra: managed, liveSpec: live && managed ? live.spec ?? null : null });
  } catch (e: any) {
    res.status(httpStatusFor(e)).json({ error: e.code ?? 'k8s_error', message: e.message });
  }
});

// Remove the policy from the cluster. Only policies carrying Segmentra's managed-by label are deleted.
kubernetesRouter.post('/clusters/:id/network-policies/:npId/remove', requireRole('operator', 'admin'), async (req, res) => {
  const cluster = await loadCluster(req.params.id);
  if (!cluster) return res.status(404).json({ error: 'not_found' });
  if (!cluster.enabled) return res.status(409).json(CLUSTER_DISABLED);
  const first = await loadPolicyRow(req.params.id, req.params.npId);
  if (!first) return res.status(404).json({ error: 'policy_not_found' });
  // The same admin gates as apply: system namespaces, and taking away a deny-all (which opens the whole namespace).
  const nsRefusal = protectedNamespaceRefusal(req, first.row.namespace);
  if (nsRefusal) return res.status(403).json(nsRefusal);
  const denyAllRefusal = { error: 'deny_all_requires_admin', message: 'This policy has no ingress rules (namespace-wide deny-all); removing it opens the namespace to all inbound traffic. Only an admin can remove it.' };
  if (isDenyAllSpec(manifestOf(first.row)?.spec) && !isAdmin(req)) return res.status(403).json(denyAllRefusal);

  // Serialised with apply of the same namespace/name (G-08).
  let release: () => Promise<void>;
  try {
    release = await lockNetworkPolicy(req.params.id, first.row.namespace, first.row.policy_name);
  } catch (e: any) {
    return res.status(409).json({ error: 'busy', message: `Another apply or remove of ${first.row.namespace}/${first.row.policy_name} is still running: ${e?.message ?? e}` });
  }
  let row: any = first.row;
  try {
    const found = await loadPolicyRow(req.params.id, req.params.npId);
    if (!found) return res.status(404).json({ error: 'policy_not_found' });
    row = found.row;
    // The record that owns the live object is the one that was APPLIED last (applying a record marks every other record
    // of the same namespace/name SUPERSEDED), confirmed below by the live object's record annotation. A newer manifest
    // that was only GENERATED does not own anything, so it must not block removing the applied one. A superseded or
    // never-applied record does not own the live object: removing it by name would delete its replacement.
    // A FAILED apply may still have created the object (lost response): it can be removed when the live object names
    // this record (G-09).
    if (row.status === 'SUPERSEDED') {
      return res.status(409).json({ error: 'superseded', message: 'A newer manifest with this name was applied after this one, so this record does not own the live policy; remove the applied manifest instead' });
    }
    if (row.status !== 'APPLIED' && row.status !== 'FAILED') {
      return res.status(409).json({ error: 'not_applied', message: `This manifest is ${row.status}, not applied; there is nothing of it to remove from the cluster` });
    }
    const conn = await connect(cluster, req);
    const live = await getNetworkPolicy(conn, row.namespace, row.policy_name);
    if (live && isManagedBySegmentra(live) && isDenyAllSpec(live.spec) && !isAdmin(req)) return res.status(403).json(denyAllRefusal);
    if (live && !isManagedBySegmentra(live)) {
      return res.status(409).json({ error: 'not_managed_by_segmentra', message: `NetworkPolicy ${row.namespace}/${row.policy_name} was not created by Segmentra; refusing to delete it` });
    }
    // The live object names the record it was applied from; objects applied before the annotation existed have none,
    // and then the single APPLIED record for the name (this one) is the owner.
    const owner = live?.metadata?.annotations?.[RECORD_ANNOTATION];
    if (row.status === 'FAILED' && (!live || owner !== row.id)) {
      return res.status(409).json({
        error: 'not_applied',
        message: live
          ? `This manifest's apply FAILED and the live policy ${row.namespace}/${row.policy_name} was not applied from it; refusing to delete it from this record`
          : 'This manifest is FAILED and nothing of it is live in the cluster; there is nothing to remove',
      });
    }
    if (live && owner && owner !== row.id) {
      return res.status(409).json({ error: 'owned_by_other_record', message: `The live policy ${row.namespace}/${row.policy_name} was applied from another manifest record; refusing to delete it from this one` });
    }
    if (live && !owner) {
      const newerApplied = await pool.query(
        `SELECT 1 FROM k8s_network_policies n2 JOIN k8s_network_policies me ON me.id = $2
          WHERE n2.cluster_id = $1 AND n2.namespace = me.namespace AND n2.policy_name = me.policy_name AND n2.status = 'APPLIED'
            AND n2.id <> me.id AND COALESCE(n2.applied_at, n2.created_at) > COALESCE(me.applied_at, me.created_at)
          LIMIT 1`,
        [req.params.id, row.id]
      );
      if (newerApplied.rows[0]) {
        return res.status(409).json({ error: 'owned_by_other_record', message: `The live policy ${row.namespace}/${row.policy_name} was applied later from another manifest record; refusing to delete it from this one` });
      }
    }
    // UID and resourceVersion preconditions: the object is deleted only as it was read above (G-08).
    if (live) await deleteNetworkPolicy(conn, row.namespace, row.policy_name, { uid: live.metadata?.uid, resourceVersion: live.metadata?.resourceVersion });
    await pool.query(
      `UPDATE k8s_network_policies SET status = 'REMOVED', last_error = NULL, live_state = 'MISSING', live_checked_at = now() WHERE id = $1`,
      [row.id]
    );
    await audit(req, 'K8S_POLICY_REMOVE', 'k8s_network_policy', row.id, {
      clusterId: req.params.id, namespace: row.namespace, policyName: row.policy_name, alreadyAbsent: !live,
      ...(found.row.status === 'FAILED' ? { removedAfterFailedApply: true } : {}),
    });
    res.json({ ok: true, alreadyAbsent: !live });
  } catch (e: any) {
    await audit(req, 'K8S_POLICY_REMOVE_FAILED', 'k8s_network_policy', row.id, { clusterId: req.params.id, error: e.message });
    res.status(httpStatusFor(e)).json({ error: e.code ?? 'k8s_error', message: e.message });
  } finally {
    await release();
  }
});
