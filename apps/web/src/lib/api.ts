import { clearToken, getToken } from './auth';

const API_BASE = (import.meta as any).env?.VITE_API_URL || '/api';

/**
 * Error thrown for non-2xx API responses. `message` stays a human-readable
 * string (so existing `e.message` usages keep working) while the structured
 * response is available via `status`, `code`, `details` and `body`.
 */
export class ApiError extends Error {
  status: number;
  code: string | undefined;
  details: any;
  body: any;

  constructor(message: string, status: number, body: any) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.body = body;
    this.code = body && typeof body === 'object' ? body.error : undefined;
    this.details = body && typeof body === 'object' ? body.details : undefined;
  }
}

export function isApiError(e: unknown): e is ApiError {
  return e instanceof ApiError;
}

/** Format zod-style `details` (array of issues) into a readable string, if present. */
export function formatErrorDetails(e: unknown): string | null {
  if (!isApiError(e) || !e.details) return null;
  const d = e.details;
  if (Array.isArray(d)) {
    const parts = d.map((issue: any) => {
      if (issue && typeof issue === 'object') {
        const path = Array.isArray(issue.path) && issue.path.length ? `${issue.path.join('.')}: ` : '';
        return `${path}${issue.message ?? JSON.stringify(issue)}`;
      }
      return String(issue);
    });
    return parts.join('; ');
  }
  if (typeof d === 'object') {
    // zod flatten() shape: { formErrors: [], fieldErrors: { field: [msg] } }
    if (d.fieldErrors || d.formErrors) {
      const parts: string[] = [...(d.formErrors ?? [])];
      for (const [k, v] of Object.entries(d.fieldErrors ?? {})) {
        parts.push(`${k}: ${(v as string[]).join(', ')}`);
      }
      return parts.join('; ') || null;
    }
    return JSON.stringify(d);
  }
  return String(d);
}

/** Human-readable message including validation details when available. */
export function errorMessage(e: unknown): string {
  const base = String((e as any)?.message ?? e);
  const details = formatErrorDetails(e);
  return details ? `${base} (${details})` : base;
}

/** Result line of a deployment stop/cancel (`hostsSkipped` / `hostsStillRunning` from the API). */
export function cancelResultText(r: { hostsSkipped?: number; hostsStillRunning?: number } | null | undefined): string {
  const skipped = Number(r?.hostsSkipped ?? 0);
  const running = Number(r?.hostsStillRunning ?? 0);
  return `Deployment stopped: ${skipped} host(s) not started were skipped` +
    (running > 0 ? `; ${running} host(s) already running will finish and record their real outcome.` : '.');
}

let redirectingToLogin = false;

function handleUnauthorized(path: string, token: string) {
  // Login failures are 401s too; let the login page show the error.
  if (path.startsWith('/auth/login')) return;
  // The answer to a request of an earlier session (the user signed in again or changed the password meanwhile).
  if (getToken() !== token) return;
  clearToken();
  if (redirectingToLogin) return;
  if (typeof window === 'undefined') return;
  if (window.location.pathname.startsWith('/login')) return;
  redirectingToLogin = true;
  const next = `${window.location.pathname}${window.location.search}${window.location.hash}`;
  window.location.assign(`/login?next=${encodeURIComponent(next)}`);
}

/**
 * Shared fetch: adds the session token, applies the 401 -> login handling and
 * turns non-2xx responses into an ApiError carrying the API's JSON `message`.
 * Returns the raw Response so callers can read JSON, text or a Blob.
 */
async function fetchApi(path: string, init: RequestInit = {}): Promise<Response> {
  const token = getToken();
  const headers = new Headers(init.headers);
  if (init.body !== undefined && !headers.has('content-type')) headers.set('content-type', 'application/json');
  if (token) headers.set('authorization', `Bearer ${token}`);

  const resp = await fetch(`${API_BASE}${path}`, { ...init, headers });
  if (!resp.ok) {
    let errorMessage = `${resp.status} ${resp.statusText}`;
    let body: any = undefined;
    try {
      const text = await resp.text();
      try {
        const json = JSON.parse(text);
        body = json;
        if (json && json.error) {
          errorMessage = json.message || json.error;
        } else if (json && json.message) {
          errorMessage = json.message;
        }
      } catch {
        body = text || undefined;
        if (text) errorMessage = `${errorMessage}: ${text}`;
      }
    } catch {
      // Could not read response body
    }
    // Only treat auth-middleware failures as session expiry (not e.g. a wrong
    // current password on change-password, which is also a 401).
    const code = body && typeof body === 'object' ? body.error : undefined;
    if (resp.status === 401 && token && code !== 'invalid_current_password' && code !== 'invalid_credentials') {
      handleUnauthorized(path, token);
    }
    throw new ApiError(errorMessage, resp.status, body);
  }
  return resp;
}

async function request<T>(path: string, init: RequestInit = {}): Promise<T> {
  const resp = await fetchApi(path, init);
  if (resp.status === 204) return undefined as T;
  return (await resp.json()) as T;
}

/** File name from a Content-Disposition header, or the fallback. */
function dispositionFilename(resp: Response, fallback: string): string {
  const disposition = resp.headers.get('content-disposition') || '';
  return /filename="([^"]+)"/.exec(disposition)?.[1] ?? fallback;
}

/** Query string for the paged session-log endpoints. */
function logPageQuery(page: { flowOffset?: number; flowLimit?: number; entryOffset?: number; entryLimit?: number }): string {
  const q = new URLSearchParams();
  for (const [k, v] of Object.entries(page)) if (v !== undefined) q.append(k, String(v));
  return q.toString();
}

type HostListParams = { hostname?: string; ip?: string; tag?: string; vlan?: string; project?: string; noproject?: boolean; enabled?: boolean; page?: number; limit?: number };

export type ProjectHost = { id: string; hostname: string; mgmtIp: string; enabled: boolean; firewallBackend: string; setByHand: boolean; excluded: boolean; tags: string[]; currentPolicy: { policySetId: string; name: string; version: number; baseName: string | null } | null };
export type BlueprintLine = { fromType: 'NAME' | 'CIDR'; fromValue: string; toType: 'NAME' | 'CIDR'; toValue: string; protocol: 'tcp' | 'udp' | 'icmp' | 'any'; ports: string | null; comment: string | null };
type BlueprintVersion = { id: string; number: number; status: string; submittedAt: string | null; rules: number };
export type BlueprintOverview = {
  blueprint: { id: string; name: string; description: string | null; allProjects: boolean; createdAt: string; updatedAt: string; generatedAt: string | null; generatedCurrent: boolean; base: { id: string; name: string; hasApprovedVersion: boolean } | null;
    autoUpdate: { enabled: boolean; maxHosts: number; by: string | null; at: string | null; lastRunAt: string | null; lastResult: string | null } };
  baseCandidates: Array<{ id: string; name: string }>;
  lines: BlueprintLine[];
  projects: string[];
  availableProjects: Array<{ name: string; hostCount: number }>;
  knownServerNames: string[];
  serverNames: Array<{
    name: string; tag: string; policySet: { id: string; name: string; baselineCurrent: boolean } | null;
    latest: BlueprintVersion | null; draft: BlueprintVersion | null; pending: BlueprintVersion | null; deployable: BlueprintVersion | null;
    inbound: number;
    hosts: Array<{
      id: string; hostname: string; mgmtIp: string; enabled: boolean; project: string; tagged: boolean;
      rollout: 'current' | 'new' | 'newer_version' | 'outdated' | 'error' | 'not_tagged' | 'disabled' | 'no_approved_version';
      rolloutReason: string;
      openDeployment: { id: string; status: string; awaitsApproval: boolean } | null;
      lastAttemptFailed: boolean;
    }>;
  }>;
  stalenessCheckedAt: string | null;
  projectCheck: Array<{ project: string; hostCount: number; missingNames: string[]; notCovered: string[] }>;
  noLongerInList: Array<{ serverName: string; policySetId: string; policySetName: string }>;
  hostsWithoutProject: string[];
};
export type ProjectsOverview = {
  pattern: string;
  projects: Array<{ name: string; hostCount: number; enabledCount: number; tags: Array<{ name: string; count: number }>; hosts: ProjectHost[] }>;
  noProject: ProjectHost[];
};

function fetchHosts(params?: HostListParams) {
  const query = new URLSearchParams();
  if (params?.hostname) query.append('hostname', params.hostname);
  if (params?.ip) query.append('ip', params.ip);
  if (params?.tag) query.append('tag', params.tag);
  if (params?.vlan) query.append('vlan', params.vlan);
  if (params?.noproject) query.append('noproject', 'true');
  else if (params?.project) query.append('project', params.project);
  if (params?.enabled !== undefined) query.append('enabled', String(params.enabled));
  if (params?.page) query.append('page', String(params.page));
  if (params?.limit) query.append('limit', String(params.limit));
  const queryString = query.toString();
  return request<{ hosts: any[]; pagination: { page: number; limit: number; total: number; totalPages: number } }>(`/hosts${queryString ? `?${queryString}` : ''}`);
}

/** Fetch every host matching the filters by paging through the hosts endpoint. */
async function fetchAllHosts(params?: Omit<HostListParams, 'page' | 'limit'>): Promise<{ hosts: any[] }> {
  const limit = 100;
  const all: any[] = [];
  let page = 1;
  // Hard stop to avoid infinite loops if the server misbehaves.
  for (let i = 0; i < 1000; i++) {
    const res = await fetchHosts({ ...params, page, limit });
    all.push(...(res.hosts ?? []));
    const totalPages = res.pagination?.totalPages ?? 1;
    if (page >= totalPages || (res.hosts ?? []).length === 0) break;
    page++;
  }
  return { hosts: all };
}

export const api = {
  login: (username: string, password: string) =>
    request<{ token: string }>('/auth/login', { method: 'POST', body: JSON.stringify({ username, password }) }),
  me: () => request<{ user: any; roles: string[] }>('/auth/me'),
  /**
   * Log out: the token is always cleared locally first, then the server is
   * told (best effort) so it can invalidate the session. Never throws.
   */
  logout: async () => {
    const token = getToken();
    clearToken();
    if (!token) return;
    try {
      await fetch(`${API_BASE}/auth/logout`, { method: 'POST', headers: { authorization: `Bearer ${token}` }, keepalive: true });
    } catch {
      // Ignore: the local session is gone either way.
    }
  },
  changePassword: (currentPassword: string, newPassword: string) =>
    request<{ ok: boolean; token: string }>('/auth/change-password', { method: 'POST', body: JSON.stringify({ currentPassword, newPassword }) }),

  hosts: (params?: HostListParams) => fetchHosts(params),
  /** All hosts (pages through the API). Use for pickers. */
  swarms: () => request<{ swarms: Array<{ name: string; nodes: any[] }> }>('/hosts/swarms/overview'),
  allHosts: (params?: Omit<HostListParams, 'page' | 'limit'>) => fetchAllHosts(params),
  projects: () => request<ProjectsOverview>('/hosts/projects/overview'),
  projectBlueprints: {
    list: () => request<{ blueprints: any[] }>('/project-blueprints'),
    get: (id: string) => request<BlueprintOverview>(`/project-blueprints/${id}`),
    create: (b: any) => request<BlueprintOverview>('/project-blueprints', { method: 'POST', body: JSON.stringify(b) }),
    update: (id: string, b: any) => request<BlueprintOverview>(`/project-blueprints/${id}`, { method: 'PUT', body: JSON.stringify(b) }),
    remove: (id: string) => request<{ ok: boolean; policySetsKept: string[] }>(`/project-blueprints/${id}`, { method: 'DELETE' }),
    setAutoUpdate: (id: string, b: { enabled: boolean; maxHosts?: number }) => request<BlueprintOverview>(`/project-blueprints/${id}/auto-update`, { method: 'PUT', body: JSON.stringify(b) }),
    runAutoUpdate: (id: string) => request<{ run: { result: string } | null; overview: BlueprintOverview }>(`/project-blueprints/${id}/auto-update/run`, { method: 'POST' }),
    generate: (id: string) => request<{ policies: any[]; tagsCreated: string[]; tagRulesCreated: string[]; taggingError: string | null; overview: BlueprintOverview }>(`/project-blueprints/${id}/generate`, { method: 'POST', body: '{}' })
  },
  createHost: (b: any) => request<{ host: any }>('/hosts', { method: 'POST', body: JSON.stringify(b) }),
  updateHost: (id: string, b: any) => request<{ host: any }>(`/hosts/${id}`, { method: 'PUT', body: JSON.stringify(b) }),
  deleteHost: (id: string) => request<{ ok: boolean }>(`/hosts/${id}`, { method: 'DELETE' }),
  bulkDeleteHosts: (hostIds: string[]) => request<{ ok: boolean; deleted: number }>('/hosts/bulk/delete', { method: 'POST', body: JSON.stringify({ hostIds }) }),
  bulkAssignVlan: (hostIds: string[], vlanId: string | null) => request<{ ok: boolean; updated: number }>('/hosts/bulk/assign-vlan', { method: 'POST', body: JSON.stringify({ hostIds, vlanId }) }),
  bulkAssignTag: (hostIds: string[], tagId: string) => request<{ ok: boolean; added: number }>('/hosts/bulk/assign-tag', { method: 'POST', body: JSON.stringify({ hostIds, tagId }) }),
  bulkSetEnabled: (hostIds: string[], enabled: boolean) => request<{ ok: boolean; updated: number }>('/hosts/bulk/set-enabled', { method: 'POST', body: JSON.stringify({ hostIds, enabled }) }),
  bulkImportHosts: (csvData: string) => request<{ imported: number; failed: number; results: Array<{ hostname: string; success: boolean; error?: string }>; ignoredColumns?: string[] }>('/hosts/bulk/import', { method: 'POST', body: JSON.stringify({ csvData }) }),

  tags: () => request<{ tags: any[] }>('/tags'),
  createTag: (b: any) => request<{ tag: any }>('/tags', { method: 'POST', body: JSON.stringify(b) }),
  updateTag: (id: string, b: any) => request<{ tag: any }>(`/tags/${id}`, { method: 'PUT', body: JSON.stringify(b) }),
  deleteTag: (id: string) => request<{ ok: boolean }>(`/tags/${id}`, { method: 'DELETE' }),
  vlans: () => request<{ vlans: any[] }>('/vlans'),
  createVlan: (b: any) => request<{ vlan: any }>('/vlans', { method: 'POST', body: JSON.stringify(b) }),
  updateVlan: (id: string, b: any) => request<{ vlan: any }>(`/vlans/${id}`, { method: 'PUT', body: JSON.stringify(b) }),
  deleteVlan: (id: string) => request<{ ok: boolean }>(`/vlans/${id}`, { method: 'DELETE' }),

  policySets: (project?: string) => request<{ policySets: any[] }>(`/policy-sets${project ? `?project=${encodeURIComponent(project)}` : ''}`),
  // === Compliance evidence reports ===
  complianceReports: (before?: string) => request<{ reports: any[]; nextCursor?: string | null }>(`/compliance/reports${before ? `?before=${encodeURIComponent(before)}` : ''}`),
  complianceReport: (id: string) => request<any>(`/compliance/reports/${id}`),
  generateComplianceReport: (body: any) => request<any>('/compliance/reports', { method: 'POST', body: JSON.stringify(body) }),
  /** Fetch a report in another format (html, csv) with the session token; returns the text and the file name. */
  complianceReportFile: async (id: string, format: 'html' | 'csv', dataset?: string) => {
    const q = `format=${format}${dataset ? `&dataset=${encodeURIComponent(dataset)}` : ''}`;
    const resp = await fetchApi(`/compliance/reports/${id}?${q}`);
    return { text: await resp.text(), filename: dispositionFilename(resp, `report.${format}`) };
  },
  /** Download a policy set (or one version) as a policy-as-code document (YAML or JSON). */
  exportPolicySet: async (id: string, format: 'yaml' | 'json' = 'yaml', version?: number | string) => {
    const q = `format=${format}${version !== undefined ? `&version=${encodeURIComponent(String(version))}` : ''}`;
    const resp = await fetchApi(`/policy-sets/${id}/export?${q}`);
    return {
      text: await resp.text(),
      filename: dispositionFilename(resp, `policy.${format}`),
      versionNumber: resp.headers.get('x-segmentra-version'),
    };
  },
  /** Validate (dryRun) or import a policy-as-code document; creates a DRAFT version, never approves. */
  importPolicy: (content: string, opts: { dryRun?: boolean; updateScope?: boolean } = {}) =>
    request<any>(`/policy-sets/import?dryRun=${!!opts.dryRun}&updateScope=${!!opts.updateScope}`, { method: 'POST', body: JSON.stringify({ content }) }),
  policySet: (id: string) => request<{ policySet: any }>(`/policy-sets/${id}`),
  createPolicySet: (b: any) => request<{ policySet: any }>('/policy-sets', { method: 'POST', body: JSON.stringify(b) }),
  updatePolicySet: (id: string, b: any) => request<{ policySet: any }>(`/policy-sets/${id}`, { method: 'PUT', body: JSON.stringify(b) }),
  deletePolicySet: (id: string) => request<{ ok: boolean }>(`/policy-sets/${id}`, { method: 'DELETE' }),
  versions: (policySetId: string) => request<{ versions: any[] }>(`/policy-sets/${policySetId}/versions`),
  createVersion: (policySetId: string, b: any) =>
    request<{ version: any }>(`/policy-sets/${policySetId}/versions`, { method: 'POST', body: JSON.stringify(b) }),
  version: (versionId: string) => request<{ version: any }>(`/policy-versions/${versionId}`),
  updateVersion: (versionId: string, b: any) =>
    request<{ version: any }>(`/policy-versions/${versionId}`, { method: 'PUT', body: JSON.stringify(b) }),
  rules: (versionId: string) => request<{ rules: any[] }>(`/policy-versions/${versionId}/rules`),
  addRule: (versionId: string, b: any) =>
    request<{ rule: any }>(`/policy-versions/${versionId}/rules`, { method: 'POST', body: JSON.stringify(b) }),
  updateRule: (ruleId: string, b: any) =>
    request<{ rule: any }>(`/policy-rules/${ruleId}`, { method: 'PUT', body: JSON.stringify(b) }),
  /** Appends copies of the rules of one or more rule set templates to a draft version. */
  addRulesFromTemplates: (versionId: string, templateIds: string[]) =>
    request<{ rules: any[]; rulesAdded: number; skippedDuplicates: number; skippedMissing: string[] }>(
      `/policy-versions/${versionId}/rules/from-templates`, { method: 'POST', body: JSON.stringify({ templateIds }) }),
  deleteRule: (ruleId: string) =>
    request<{ ok: boolean }>(`/policy-rules/${ruleId}`, { method: 'DELETE' }),
  /** Submit for approval. A version without rules is refused (400 empty_version) unless allowEmpty is true. */
  submitApproval: (versionId: string, reason?: string, opts: { allowEmpty?: boolean } = {}) =>
    request<{ version: any }>(`/policy-versions/${versionId}/submit-approval`, {
      method: 'POST',
      body: JSON.stringify({ ...(reason?.trim() ? { reason: reason.trim() } : {}), ...(opts.allowEmpty ? { allowEmpty: true } : {}) })
    }),
  deploymentCreators: () => request<{ creators: Array<{ username: string; display_name: string | null; deployments: number }> }>(`/deployments/creators`),
  myApprovalRequests: () => request<{
    requests: Array<{
      id: string;
      version_number: number;
      status: string;
      policy_set_id: string;
      policy_set_name: string;
      submitted_at: string | null;
      submission_note: string | null;
      approved_by_username: string | null;
      approved_at: string | null;
      rejected_by_username: string | null;
      rejected_at: string | null;
      rejection_reason: string | null;
      superseded: boolean;
    }>;
  }>(`/policy-versions/my-requests`),
  pendingApprovals: () => request<{ versions: any[]; allowSelfApproval?: boolean }>(`/policy-versions/pending-approval`),
  /**
   * Approve. expectedSubmittedAt = the submitted_at of the version the approver reviewed: the API answers
   * 409 version_changed when the version was resubmitted since (reload and review again).
   * expectedReviewToken = the review_token shown with it: the same answer when the policy set's scope, base policy or
   * add-on setting changed since.
   */
  approve: (versionId: string, expectedSubmittedAt?: string | null, expectedReviewToken?: string | null) =>
    request<{ version: any }>(`/policy-versions/${versionId}/approve`, {
      method: 'POST',
      body: JSON.stringify({ ...(expectedSubmittedAt ? { expectedSubmittedAt } : {}), ...(expectedReviewToken ? { expectedReviewToken } : {}) })
    }),
  reject: (versionId: string, reason: string) =>
    request<{ version: any }>(`/policy-versions/${versionId}/reject`, { method: 'POST', body: JSON.stringify({ reason }) }),
  cloneVersion: (versionId: string) =>
    request<{ version: any }>(`/policy-versions/${versionId}/clone`, { method: 'POST' }),
  deleteVersion: (versionId: string) =>
    request<{ ok: boolean }>(`/policy-versions/${versionId}`, { method: 'DELETE' }),
  archiveVersion: (versionId: string) =>
    request<{ version: any }>(`/policy-versions/${versionId}/archive`, { method: 'POST' }),

  render: (versionId: string, hostId: string, deploymentId?: string) =>
    request<{ backend: string; sha256: string; text: string }>(`/policy-versions/${versionId}/render/host/${hostId}${deploymentId ? `?deploymentId=${encodeURIComponent(deploymentId)}` : ''}`),

  deployments: (params?: {
    search?: string;
    mode?: string;
    status?: string;
    createdBy?: string;
    tag?: string;
    vlan?: string;
    fromDate?: string;
    toDate?: string;
    sortBy?: string;
    sortOrder?: 'ASC' | 'DESC';
    page?: number;
    limit?: number;
  }) => {
    const query = new URLSearchParams();
    if (params?.search) query.append('search', params.search);
    if (params?.mode) query.append('mode', params.mode);
    if (params?.status) query.append('status', params.status);
    if (params?.createdBy) query.append('createdBy', params.createdBy);
    if (params?.tag) query.append('tag', params.tag);
    if (params?.vlan) query.append('vlan', params.vlan);
    if (params?.fromDate) query.append('fromDate', params.fromDate);
    if (params?.toDate) query.append('toDate', params.toDate);
    if (params?.sortBy) query.append('sortBy', params.sortBy);
    if (params?.sortOrder) query.append('sortOrder', params.sortOrder);
    if (params?.page) query.append('page', String(params.page));
    if (params?.limit) query.append('limit', String(params.limit));
    const queryString = query.toString();
    return request<{ deployments: any[]; pagination: { page: number; limit: number; total: number; totalPages: number } }>(`/deployments${queryString ? `?${queryString}` : ''}`);
  },
  deployment: (deploymentId: string) => request<{ deployment: any }>(`/deployments/${deploymentId}`),
  /**
   * 201 body: the deployment (requires_approval + approval_reason when it needs a deployment approval, e.g. targets
   * outside the policy set's scope) and, for CANARY / PROGRESSIVE, the lockout `safetyCheck` result.
   */
  createDeployment: (b: any) => request<{ deployment: any; safetyCheck?: any }>('/deployments', { method: 'POST', body: JSON.stringify(b) }),
  startDeployment: (deploymentId: string, opts: { acceptReadinessNotes?: boolean } = {}) =>
    request<any>(`/deployments/${deploymentId}/start`, { method: 'POST', body: JSON.stringify(opts) }),
  pauseDeployment: (deploymentId: string) => request<{ ok: boolean }>(`/deployments/${deploymentId}/pause`, { method: 'POST' }),
  resumeDeployment: (deploymentId: string) => request<{ ok: boolean }>(`/deployments/${deploymentId}/resume`, { method: 'POST' }),
  // Stop/cancel: only hosts that had not started are skipped; hosts already running finish and record their real outcome.
  stopDeployment: (deploymentId: string) =>
    request<{ ok: boolean; hostsSkipped?: number; hostsStillRunning?: number }>(`/deployments/${deploymentId}/stop`, { method: 'POST' }),
  cancelDeployment: (deploymentId: string) =>
    request<{ ok: boolean; hostsSkipped?: number; hostsStillRunning?: number }>(`/deployments/${deploymentId}/cancel`, { method: 'POST' }),
  retryFailedHosts: (deploymentId: string) => request<{ ok: boolean; deployment: any; hostsReset: number }>(`/deployments/${deploymentId}/retry-failed`, { method: 'POST' }),
  /** `shownReason`: the approval reason on screen; the API refuses (409 approval_scope_changed) when it is another one by now. */
  approveDeployment: (deploymentId: string, shownReason: string | null) =>
    request<{ deployment: any }>(`/deployments/${deploymentId}/approve`, { method: 'POST', body: JSON.stringify({ expectedApprovalReason: shownReason }) }),
  deploymentHosts: (deploymentId: string) => request<{ hosts: any[] }>(`/deployments/${deploymentId}/hosts`),

  // Paged: pass `before` = the previous response's nextCursor to get the next (older) page; nextCursor is null
  // on the last page. `limit` 1..5000 (server default 500).
  audit: (params?: { actor?: string; action?: string; entityType?: string; from?: string; to?: string; limit?: number; before?: string }) => {
    const query = new URLSearchParams();
    if (params?.limit) query.append('limit', String(params.limit));
    if (params?.before) query.append('before', params.before);
    if (params?.actor) query.append('actor', params.actor);
    if (params?.action) query.append('action', params.action);
    if (params?.entityType) query.append('entityType', params.entityType);
    if (params?.from) query.append('from', params.from);
    if (params?.to) query.append('to', params.to);
    const queryString = query.toString();
    return request<{ events: any[]; nextCursor: string | null; limit: number }>(`/audit${queryString ? `?${queryString}` : ''}`);
  },

  // ldapSettings: { ..., use_ldaps, start_tls, has_ca_cert }. putLdapSettings accepts startTls (boolean) and
  // caCert (PEM string; omitted / '' = keep the stored one, null = remove it).
  ldapSettings: () => request<{ ldapSettings: any }>('/admin/ldap-settings'),
  putLdapSettings: (b: any) => request<{ ldapSettings: any }>('/admin/ldap-settings', { method: 'PUT', body: JSON.stringify(b) }),
  addGroupMap: (b: any) => request<{ map: any }>('/admin/ad-group-role-map', { method: 'POST', body: JSON.stringify(b) }),
  groupMaps: () => request<{ maps: Array<{ id: string; ad_group_dn: string; role_name: string }> }>('/admin/ad-group-role-map'),
  deleteGroupMap: (id: string) => request<{ ok: boolean }>(`/admin/ad-group-role-map/${id}`, { method: 'DELETE' }),
  // Configuration backup (admin): JSON export and name-based import
  backup: {
    export: async () => {
      const resp = await fetchApi('/backup/export');
      return {
        text: await resp.text(),
        filename: dispositionFilename(resp, 'segmentra-backup.json'),
        warnings: Number(resp.headers.get('x-segmentra-backup-warnings') || 0)
      };
    },
    /** The file is sent as it is (raw body, no JSON wrapping, so the size limit applies to the file itself). */
    import: (content: string, dryRun: boolean) =>
      request<{
        dryRun: boolean;
        counts: Record<string, { created: number; skipped: number }>;
        warnings: string[];
        problems: Array<{ path: string; message: string }>;
      }>(`/backup/import?dryRun=${dryRun}`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: content })
  },
  // May the author of a change approve it? Admin setting; the approval queue reports it to approvers.
  approvalSetting: () => request<{ allowSelfApproval: boolean }>('/admin/approval-setting'),
  putApprovalSetting: (allowSelfApproval: boolean) =>
    request<{ allowSelfApproval: boolean }>('/admin/approval-setting', { method: 'PUT', body: JSON.stringify({ allowSelfApproval }) }),
  executorSetting: () => request<{ executor: string }>('/admin/executor-setting'),
  putExecutorSetting: (b: any) => request<{ executor: string }>('/admin/executor-setting', { method: 'PUT', body: JSON.stringify(b) }),
  managementVlanSetting: () => request<{ managementVlan: any }>('/admin/management-vlan-setting'),
  putManagementVlanSetting: (b: any) => request<{ managementVlan: any }>('/admin/management-vlan-setting', { method: 'PUT', body: JSON.stringify(b) }),
  // Projects ("Same project only" on tag sources)
  hostProjectSetting: () => request<{ pattern: string; defaultPattern: string; preview: Array<{ hostname: string; project: string | null; overridden: boolean }> }>('/admin/host-project-setting'),
  previewHostProjectSetting: (pattern: string) => request<{ pattern: string; preview: Array<{ hostname: string; project: string | null; overridden: boolean }> }>('/admin/host-project-setting/preview', { method: 'POST', body: JSON.stringify({ pattern }) }),
  putHostProjectSetting: (pattern: string) => request<{ pattern: string; defaultPattern: string; preview: Array<{ hostname: string; project: string | null; overridden: boolean }> }>('/admin/host-project-setting', { method: 'PUT', body: JSON.stringify({ pattern }) }),

  sshCredentials: () => request<{ sshCredentials: any[] }>('/ssh-credentials'),
  createSshCredential: (b: any) => request<{ sshCredential: any }>('/ssh-credentials', { method: 'POST', body: JSON.stringify(b) }),
  updateSshCredential: (id: string, b: any) => request<{ sshCredential: any }>(`/ssh-credentials/${id}`, { method: 'PUT', body: JSON.stringify(b) }),
  // force: delete even though hosts use it right now (they switch to the next matching credential); the API answers
  // 409 credential_in_effective_use with `hosts` / `hostCount` otherwise.
  deleteSshCredential: (id: string, opts?: { force?: boolean }) =>
    request<{ ok: boolean }>(`/ssh-credentials/${id}${opts?.force ? '?force=true' : ''}`, { method: 'DELETE' }),

  dashboardStats: () => request<{
    totalDeployments: number;
    runningDeployments: number;
    successRate: number;
    statusBreakdown: Array<{ status: string; count: number }>;
    topDeployers: Array<{ userId: string; username: string; displayName: string | null; deploymentCount: number }>;
    recentDeployments: any[];
    currentDeployments: Array<{
      id: string;
      status: string;
      mode: string;
      targetCount: number;
      createdAt: string;
      startedAt: string | null;
      policySetName: string | null;
      versionNumber: number | null;
      totalHosts: number;
      succeededHosts: number;
      failedHosts: number;
      runningHosts: number;
      progressPercent: number;
    }>;
    deploymentActivity: Array<{
      date: string;
      total: number;
      succeeded: number;
      failed: number;
      running: number;
    }>;
  }>('/dashboard/stats'),

  troubleshoot: {
    policiesByIp: (ip: string) => request<{
      ip: string;
      results: Array<{
        rule: any;
        policyVersion: any;
        deployedHosts: any[];
      }>;
    }>(`/troubleshoot/policies/by-ip?ip=${encodeURIComponent(ip)}`),
    hostPolicies: (hostId: string) => request<{
      host: any;
      policies: Array<{
        deployment: any;
        policyVersion: any;
        hostDeploymentStatus: string;
        hostDeploymentMessage: string | null;
        /** True for the deployment whose rules are currently active on the host. */
        current?: boolean;
        /** False for the current deployment while a log-only session runs on the host. */
        enforced?: boolean;
        rules: any[];
      }>;
      /** Learning / policy-test session running on the host (it enforces nothing until it ends), with an explanation. */
      activeSession?: { kind: 'learning' | 'policy_test' | string; id: string; status: string } | null;
      notice?: string;
    }>(`/troubleshoot/hosts/${hostId}/policies`),
    policyVersionHosts: (versionId: string) => request<{
      policyVersion: any;
      hosts: Array<{
        host: any;
        deployments: any[];
      }>;
    }>(`/troubleshoot/policy-versions/${versionId}/hosts`),
    simulateCommunication: (params: {
      sourceIp: string;
      sourcePort?: number | null;
      destIp: string;
      destPort?: number | null;
      protocol?: string;
    }) => request<{
      sourceIp: string;
      sourcePort: number | null;
      destIp: string;
      destPort: number | null;
      protocol: string;
      sourceHost: any | null;
      destHost: any | null;
      wouldBlock: boolean;
      blockingRule: any | null;
      blockingRules: any[];
      allowingRules: any[];
      allRules: any[];
    }>('/troubleshoot/simulate-communication', {
      method: 'POST',
      body: JSON.stringify(params)
    }),
    audit: {
      start: (params: { hosts: string[]; durationMinutes: number }) =>
        // 201 when every host started, 207 (still a 2xx body) when some failed: check summary.failed.
        request<{
          sessions: any[];
          results: Array<{ hostId: string; hostname: string | null; status: 'RUNNING' | 'FAILED' | 'RESTORE_PENDING'; sessionId: string | null; error?: string }>;
          summary: { requested: number; started: number; failed: number };
        }>('/troubleshoot/audit/start', {
          method: 'POST',
          body: JSON.stringify(params)
        }),
      /** Paged (limit 1..200, default 50); log_data is only a summary (counts, errors): logs via getSessionLogs. */
      listSessions: (params: { limit?: number; offset?: number } = {}) =>
        request<{ sessions: any[]; total?: number; limit?: number; offset?: number; hasMore?: boolean }>(
          `/troubleshoot/audit/sessions?limit=${params.limit ?? 50}&offset=${params.offset ?? 0}`),
      getSession: (id: string) => request<{ session: any }>(`/troubleshoot/audit/sessions/${id}`),
      restoreSession: (id: string) =>
        request<{ success: boolean; flows: any[]; entryCount: number }>(`/troubleshoot/audit/sessions/${id}/restore`, {
          method: 'POST'
        }),
      /** One page of the collected log: flows (flowOffset/flowLimit, max 5000) and entries (entryOffset/entryLimit, max 1000). */
      getSessionLogs: (id: string, page: { flowOffset?: number; flowLimit?: number; entryOffset?: number; entryLimit?: number } = {}) =>
        request<{ logData: any }>(`/troubleshoot/audit/sessions/${id}/logs?${logPageQuery(page)}`),
      cancelSession: (id: string) =>
        request<{ success: boolean }>(`/troubleshoot/audit/sessions/${id}/cancel`, {
          method: 'POST'
        })
    }
  },

  // Remove Segmentra's rules of a firewall backend the host no longer uses (after its backend was changed)
  removeHostBackendRules: (hostId: string, backend: 'nftables' | 'iptables' | 'firewalld' | 'ufw') =>
    request<{ ok: boolean; removedBackend: string; message: string }>(`/hosts/${hostId}/firewall/remove-backend-rules`, {
      method: 'POST',
      body: JSON.stringify({ backend })
    }),
  // Live firewall rules as currently enforced on the host (read over SSH; operator/admin)
  hostLiveRules: (hostId: string) => request<{
    hostId: string;
    hostname: string;
    success: boolean;
    backend: 'nftables' | 'iptables' | 'firewalld' | 'ufw';
    segmentraPresent: boolean | null;
    rulesText: string;
    rulesHash: string | null;
    expectedHash: string | null;
    error: string | null;
    readAt: string;
  }>(`/compliance/hosts/${hostId}/live-rules`),
  // Compliance/Drift Detection
  checkHostCompliance: (hostId: string) => request<{
    hostId: string;
    hostname: string;
    /** Other values may be added by newer APIs: render them neutrally. */
    status: 'compliant' | 'drifted' | 'unknown' | 'error' | (string & {});
    /** Why the host is drifted beyond a hash mismatch, e.g. 'bypass_possible' (with the rules listed in bypassRules). */
    reason?: string;
    bypassRules?: string[];
    message?: string | null;
    activeSession?: { kind: 'learning' | 'policy_test'; id: string; status: string } | null;
    currentHash: string | null;
    expectedHash: string | null;
    backend: 'nftables' | 'iptables' | 'firewalld' | 'ufw';
    lastDeployment: {
      hash: string;
      createdAt: string;
      policyVersion: number;
      policySetName: string;
    } | null;
    error?: string;
  }>(`/compliance/hosts/${hostId}`),
  hostFirewallLogs: (hostId: string, limit = 200) => request<{
    hostname: string;
    success: boolean;
    source: 'rsyslog' | 'journald' | 'kernel-log-file' | 'mixed-log-file' | 'dmesg' | 'audit-file' | 'none';
    /** Lines from /var/log/messages or /var/log/syslog (no kernel-only source): local users can forge them. */
    unverified?: boolean;
    warning?: string;
    activeSession: 'learning' | 'policy_test' | null;
    entries: Array<{
      at: number | null;
      timestamp: string;
      action: string;
      logOnly: boolean;
      direction: 'IN' | 'OUT' | 'FORWARD';
      sourceIp: string;
      destinationIp: string;
      protocol: string;
      sourcePort: number | null;
      destinationPort: number | null;
      rule: string | null;
      inInterface: string | null;
      outInterface: string | null;
    }>;
    error: string | null;
    readAt: string;
  }>(`/compliance/hosts/${hostId}/firewall-logs?limit=${limit}`),
  // Personal API tokens (for scripts and CI). The token itself is only in the create response.
  apiTokens: () => request<{ tokens: Array<{
    id: string; name: string; tokenPrefix: string; scope: 'full' | 'read_only'; createdAt: string; expiresAt: string;
    lastUsedAt: string | null; revokedAt: string | null; username: string;
  }> }>('/auth/tokens'),
  createApiToken: (b: { name: string; scope: 'full' | 'read_only'; expiresInDays: number }) =>
    request<{ token: string; apiToken: { id: string } }>('/auth/tokens', { method: 'POST', body: JSON.stringify(b) }),
  revokeApiToken: (id: string) => request<{ ok: boolean }>(`/auth/tokens/${id}`, { method: 'DELETE' }),

  /** Hosts whose deployed rules no longer match what their version compiles to with today's inventory (operator/admin). */
  outdatedPolicies: () => request<{
    intervalMinutes: number;
    checkedAt: string | null;
    hostsChecked: number;
    hosts: Array<{
      hostId: string;
      hostname: string;
      status: 'outdated' | 'error';
      message: string | null;
      checkedAt: string;
      outdatedSince: string | null;
      deploymentId: string;
      policyVersionId: string;
      versionNumber: number;
      versionStatus: string;
      policySetId: string;
      policySetName: string;
    }>;
  }>('/compliance/outdated'),
  recheckOutdatedPolicies: () => request<{ summary: { checked: number; outdated: number; errors: number } }>('/compliance/outdated/run', { method: 'POST' }),
  /** Scheduled drift detection: stored result of the last automatic check per host (operator/admin). */
  driftStatus: () => request<{
    intervalMinutes: number;
    running: boolean;
    drifted: number;
    /** Hosts the scheduled check should cover but could not read (their stored status, if any, is an old result). */
    unreadableCount?: number;
    unreadable?: Array<{ hostId: string; hostname: string; error: string | null; status: 'compliant' | 'drifted' | null; lastConclusiveAt: string | null }>;
    hosts: Array<{
      hostId: string;
      hostname: string;
      status: 'compliant' | 'drifted';
      reason: string | null;
      message: string | null;
      checkedAt: string;
      driftedSince: string | null;
      lastError: string | null;
    }>;
  }>('/compliance/drift'),
  runDriftCheck: () => request<{ started: boolean }>('/compliance/drift/run', { method: 'POST' }),
  bulkCheckCompliance: (hostIds: string[]) => request<{
    results: Array<{
      hostId: string;
      hostname: string;
      status: 'compliant' | 'drifted' | 'unknown' | 'error' | (string & {});
      reason?: string;
      bypassRules?: string[];
      message?: string | null;
      currentHash: string | null;
      expectedHash: string | null;
      error?: string;
    }>;
  }>('/compliance/hosts/bulk', {
    method: 'POST',
    body: JSON.stringify({ hostIds })
  }),

  // Host Readiness
  checkHostReadiness: (hostId: string) => request<{
    hostname: string;
    ready: boolean;
    backend: 'nftables' | 'iptables' | 'firewalld' | 'ufw' | 'unknown';
    nftVersion?: string;
    iptablesVersion?: string;
    sudoAccess: boolean;
    kernelSupport: boolean;
    errors: string[];
    warnings: string[];
    /** Reboot persistence with the distribution's own service (only when sudo works). */
    persistence?: {
      distro: 'debian' | 'rhel' | 'unsupported' | null;
      method: 'nftables.service' | 'netfilter-persistent' | 'iptables-services' | 'firewalld' | 'ufw' | null;
      available: boolean;
      status: string;
      warnings: string[];
      notes: string[];
    };
  }>(`/host-readiness/hosts/${hostId}/check`, { method: 'POST' }),

  // Policy Diff
  policyImpactDiff: (candidateVersionId: string, currentVersionId: string, hostIds: string[]) =>
    request<{
      diff: Array<{
        hostId: string;
        hostname: string;
        changes: {
          newAllows: Array<{
            type: 'added';
            orderIndex: number;
            direction: string;
            action: string;
            protocol: string;
            ports?: string;
            sourceType: string;
            sourceValue: string;
            comment?: string;
          }>;
          removedAllows: Array<{
            type: 'removed';
            orderIndex: number;
            direction: string;
            action: string;
            protocol: string;
            ports?: string;
            sourceType: string;
            sourceValue: string;
            comment?: string;
          }>;
          newDenies: Array<{
            type: 'added';
            orderIndex: number;
            direction: string;
            action: string;
            protocol: string;
            ports?: string;
            sourceType: string;
            sourceValue: string;
            comment?: string;
          }>;
          removedDenies: Array<{
            type: 'removed';
            orderIndex: number;
            direction: string;
            action: string;
            protocol: string;
            ports?: string;
            sourceType: string;
            sourceValue: string;
            comment?: string;
          }>;
        };
        summary: {
          totalNewAllows: number;
          totalRemovedAllows: number;
          totalNewDenies: number;
          totalRemovedDenies: number;
        };
      }>;
    }>(`/policy-versions/${candidateVersionId}/impact-diff`, {
      method: 'POST',
      body: JSON.stringify({ currentVersionId, hostIds })
    }),

  // === Capability 1: Tag Rules (Auto-Tagging) ===
  // === Inventory discovery (/api/discovery) ===
  discovery: {
    profiles: () => request<{ profiles: any[]; limits: { maxAddressesPerRun: number; minPrefix: number } }>('/discovery/profiles'),
    profile: (id: string) => request<{ profile: any }>(`/discovery/profiles/${id}`),
    createProfile: (b: any) => request<{ profile: any }>('/discovery/profiles', { method: 'POST', body: JSON.stringify(b) }),
    updateProfile: (id: string, b: any) => request<{ profile: any }>(`/discovery/profiles/${id}`, { method: 'PUT', body: JSON.stringify(b) }),
    deleteProfile: (id: string) => request<{ ok: boolean }>(`/discovery/profiles/${id}`, { method: 'DELETE' }),
    run: (id: string) => request<{ runId: string; status: string }>(`/discovery/profiles/${id}/run`, { method: 'POST' }),
    runs: (id: string, limit = 20) => request<{ runs: any[] }>(`/discovery/profiles/${id}/runs?limit=${limit}`),
    getRun: (runId: string) => request<{ run: any }>(`/discovery/runs/${runId}`),
  },

  tagRules: {
    list: () => request<{ tagRules: any[] }>('/tag-rules'),
    get: (id: string) => request<{ tagRule: any; matchedHosts: any[] }>(`/tag-rules/${id}`),
    create: (b: any) => request<{ tagRule: any }>('/tag-rules', { method: 'POST', body: JSON.stringify(b) }),
    /** Dry-run: which hosts would match this rule (no writes). */
    preview: (b: any) => request<{ hosts: Array<{ id: string; hostname: string }> }>('/tag-rules/preview', { method: 'POST', body: JSON.stringify(b) }),
    update: (id: string, b: any) => request<{ tagRule: any }>(`/tag-rules/${id}`, { method: 'PUT', body: JSON.stringify(b) }),
    delete: (id: string) => request<{ ok: boolean }>(`/tag-rules/${id}`, { method: 'DELETE' }),
    evaluate: (id: string) => request<{ matched: number; total: number }>(`/tag-rules/${id}/evaluate`, { method: 'POST' }),
    evaluateAll: () => request<{ rulesEvaluated: number; totalMatches: number }>('/tag-rules/evaluate-all', { method: 'POST' }),
    evaluateHost: (hostId: string) => request<{ rulesMatched: number; tagsAssigned: string[] }>(`/tag-rules/evaluate-host/${hostId}`, { method: 'POST' }),
  },

  // === Capability 2: Policy Templates ===
  templates: {
    list: (category?: string) => {
      const q = category ? `?category=${encodeURIComponent(category)}` : '';
      return request<{ templates: any[] }>(`/policy-templates${q}`);
    },
    categories: () => request<{ categories: string[] }>('/policy-templates/categories'),
    get: (id: string) => request<{ template: any; rules: any[] }>(`/policy-templates/${id}`),
    create: (b: any) => request<{ template: any }>('/policy-templates', { method: 'POST', body: JSON.stringify(b) }),
    update: (id: string, b: any) => request<{ template: any }>(`/policy-templates/${id}`, { method: 'PUT', body: JSON.stringify(b) }),
    delete: (id: string) => request<{ ok: boolean }>(`/policy-templates/${id}`, { method: 'DELETE' }),
    getRules: (id: string) => request<{ rules: any[] }>(`/policy-templates/${id}/rules`),
    addRule: (id: string, b: any) => request<{ rule: any }>(`/policy-templates/${id}/rules`, { method: 'POST', body: JSON.stringify(b) }),
    updateRule: (ruleId: string, b: any) => request<{ rule: any }>(`/policy-templates/rules/${ruleId}`, { method: 'PUT', body: JSON.stringify(b) }),
    deleteRule: (ruleId: string) => request<{ ok: boolean }>(`/policy-templates/rules/${ruleId}`, { method: 'DELETE' }),
    instantiate: (id: string, b?: any) => request<{ policySet: any; version: any; rulesCreated: number }>(`/policy-templates/${id}/instantiate`, { method: 'POST', body: JSON.stringify(b ?? {}) }),
    preview: (id: string) => request<{ template: any; rules: any[]; targetHosts: any[] }>(`/policy-templates/${id}/preview`, { method: 'POST' }),
  },

  // === Capability 3: Visual Topology ===
  topology: {
    listViews: () => request<{ views: any[] }>('/topology/views'),
    getView: (id: string) => request<{ view: any; flows: any[] }>(`/topology/views/${id}`),
    createView: (b: any) => request<{ view: any }>('/topology/views', { method: 'POST', body: JSON.stringify(b) }),
    updateView: (id: string, b: any) => request<{ view: any }>(`/topology/views/${id}`, { method: 'PUT', body: JSON.stringify(b) }),
    deleteView: (id: string) => request<{ ok: boolean }>(`/topology/views/${id}`, { method: 'DELETE' }),
    addFlow: (viewId: string, b: any) => request<{ flow: any }>(`/topology/views/${viewId}/flows`, { method: 'POST', body: JSON.stringify(b) }),
    deleteFlow: (flowId: string) => request<{ ok: boolean }>(`/topology/flows/${flowId}`, { method: 'DELETE' }),
    generatePolicies: (viewId: string, name?: string) => request<{ policySetId: string; versionId: string; rulesCreated: number }>(`/topology/views/${viewId}/generate-policies`, { method: 'POST', body: JSON.stringify({ name }) }),
    autoDiscover: () => request<{ nodes: any[]; edges: any[] }>('/topology/auto-discover'),
  },

  // === Capability 4: Policy Recommendations ===
  recommendations: {
    list: (params?: { status?: string; hostId?: string }) => {
      const q = new URLSearchParams();
      if (params?.status) q.append('status', params.status);
      if (params?.hostId) q.append('hostId', params.hostId);
      const qs = q.toString();
      return request<{ recommendations: any[] }>(`/recommendations${qs ? `?${qs}` : ''}`);
    },
    get: (id: string) => request<{ recommendation: any }>(`/recommendations/${id}`),
    generate: (auditSessionId: string, hostId: string) =>
      request<{ recommendationId: string; ruleCount: number; avgConfidence: number }>('/recommendations/generate', {
        method: 'POST', body: JSON.stringify({ auditSessionId, hostId })
      }),
    accept: (id: string) => request<{ recommendation: any }>(`/recommendations/${id}/accept`, { method: 'POST' }),
    reject: (id: string) => request<{ recommendation: any }>(`/recommendations/${id}/reject`, { method: 'POST' }),
    apply: (id: string, policySetId?: string) =>
      request<{ versionId: string; rulesCreated: number }>(`/recommendations/${id}/apply`, {
        method: 'POST', body: JSON.stringify({ policySetId })
      }),
  },

  // === Capability 5: Integrations ===
  integrations: {
    list: () => request<{ integrations: any[] }>('/integrations'),
    get: (id: string) => request<{ integration: any; recentEvents: any[] }>(`/integrations/${id}`),
    create: (b: any) => request<{ integration: any }>('/integrations', { method: 'POST', body: JSON.stringify(b) }),
    update: (id: string, b: any) => request<{ integration: any }>(`/integrations/${id}`, { method: 'PUT', body: JSON.stringify(b) }),
    delete: (id: string) => request<{ ok: boolean }>(`/integrations/${id}`, { method: 'DELETE' }),
    test: (id: string) => request<{ success: boolean; message: string }>(`/integrations/${id}/test`, { method: 'POST' }),
    sync: (id: string) => request<{ success: boolean; message: string }>(`/integrations/${id}/sync`, { method: 'POST' }),
    events: (id: string, limit?: number) => request<{ events: any[] }>(`/integrations/${id}/events${limit ? `?limit=${limit}` : ''}`),
    hostVulnerabilities: (hostId: string) => request<{ vulnerabilities: any[] }>(`/integrations/vulnerabilities/by-host/${hostId}`),
    threatIntel: () => request<{ entries: any[] }>('/integrations/threat-intel'),
  },

  // === Capability 6: Policy Testing ===
  policyTest: {
    /** Paged (limit 1..200, default 50); raw_log_data is only a summary: the log comes from getSession / logs. */
    listSessions: (params?: { hostId?: string; status?: string; limit?: number; offset?: number }) => {
      const q = new URLSearchParams();
      if (params?.hostId) q.append('hostId', params.hostId);
      if (params?.status) q.append('status', params.status);
      if (params?.limit) q.append('limit', String(params.limit));
      if (params?.offset) q.append('offset', String(params.offset));
      const qs = q.toString();
      return request<{ sessions: any[]; total?: number; limit?: number; offset?: number; hasMore?: boolean }>(`/policy-test/sessions${qs ? `?${qs}` : ''}`);
    },
    /** raw_log_data is paged like the logs endpoints (entryOffset/entryLimit, flowOffset/flowLimit). */
    getSession: (id: string, page: { flowOffset?: number; flowLimit?: number; entryOffset?: number; entryLimit?: number } = {}) =>
      request<{ session: any }>(`/policy-test/sessions/${id}?${logPageQuery(page)}`),
    start: (b: { policyVersionId: string; hostId: string; durationMinutes?: number }) =>
      request<{ session: any; message: string; compiled?: any }>('/policy-test/start', { method: 'POST', body: JSON.stringify(b) }),
    stop: (id: string) => request<{ session: any; message: string; flowCount: number; entryCount: number }>(`/policy-test/sessions/${id}/stop`, { method: 'POST' }),
    collectLogs: (id: string) => request<{ message: string; flowCount: number; entryCount: number; flows: any[] }>(`/policy-test/sessions/${id}/collect-logs`, { method: 'POST' }),
    analyze: (id: string) => request<{ analysis: any; message: string }>(`/policy-test/sessions/${id}/analyze`, { method: 'POST' }),
  },

  // === Capability 7: Kubernetes ===
  k8s: {
    clusters: () => request<{ clusters: any[] }>('/k8s/clusters'),
    cluster: (id: string) => request<{ cluster: any; workloadSummary: any[]; namespaces: any[] }>(`/k8s/clusters/${id}`),
    createCluster: (b: any) => request<{ cluster: any }>('/k8s/clusters', { method: 'POST', body: JSON.stringify(b) }),
    updateCluster: (id: string, b: any) => request<{ cluster: any }>(`/k8s/clusters/${id}`, { method: 'PUT', body: JSON.stringify(b) }),
    deleteCluster: (id: string) => request<{ ok: boolean }>(`/k8s/clusters/${id}`, { method: 'DELETE' }),
    workloads: (clusterId: string, params?: { namespace?: string; kind?: string }) => {
      const q = new URLSearchParams();
      if (params?.namespace) q.append('namespace', params.namespace);
      if (params?.kind) q.append('kind', params.kind);
      const qs = q.toString();
      return request<{ workloads: any[] }>(`/k8s/clusters/${clusterId}/workloads${qs ? `?${qs}` : ''}`);
    },
    mapWorkloadTag: (workloadId: string, tagId: string) =>
      request<{ ok: boolean }>(`/k8s/workloads/${workloadId}/map-tag`, { method: 'POST', body: JSON.stringify({ tagId }) }),
    networkPolicies: (clusterId: string) => request<{ networkPolicies: any[] }>(`/k8s/clusters/${clusterId}/network-policies`),
    deployPolicy: (clusterId: string, b: any) =>
      request<{ networkPolicy: any }>(`/k8s/clusters/${clusterId}/deploy-policy`, { method: 'POST', body: JSON.stringify(b) }),
    testConnection: (clusterId: string) =>
      request<{ ok: boolean; serverVersion?: string; message?: string }>(`/k8s/clusters/${clusterId}/test-connection`, { method: 'POST', body: '{}' }),
    applyPolicy: (clusterId: string, npId: string, b: { dryRun?: boolean; overwrite?: boolean } = {}) =>
      request<{ ok: boolean; dryRun?: boolean; replaced?: boolean; replaces?: boolean; reconciled?: boolean; message?: string; networkPolicy?: any }>(`/k8s/clusters/${clusterId}/network-policies/${npId}/apply`, { method: 'POST', body: JSON.stringify(b) }),
    checkPolicy: (clusterId: string, npId: string) =>
      request<{ ok: boolean; state: 'IN_SYNC' | 'DRIFTED' | 'MISSING'; managedBySegmentra: boolean | null }>(`/k8s/clusters/${clusterId}/network-policies/${npId}/check`, { method: 'POST', body: '{}' }),
    removePolicy: (clusterId: string, npId: string) =>
      request<{ ok: boolean; alreadyAbsent: boolean }>(`/k8s/clusters/${clusterId}/network-policies/${npId}/remove`, { method: 'POST', body: '{}' }),
    createWorkload: (clusterId: string, b: { namespace: string; name: string; kind?: string; labels?: Record<string, string> }) =>
      request<{ workload: any }>(`/k8s/clusters/${clusterId}/workloads`, { method: 'POST', body: JSON.stringify(b) }),
    deleteWorkload: (workloadId: string) => request<{ ok: boolean }>(`/k8s/workloads/${workloadId}`, { method: 'DELETE' }),
    unmapWorkloadTag: (workloadId: string, tagId: string) => request<{ ok: boolean }>(`/k8s/workloads/${workloadId}/tags/${tagId}`, { method: 'DELETE' }),
  },

  // === Capability 8: OT/IoT ===
  iot: {
    assets: (params?: { assetType?: string; zone?: string; vlanId?: string; gatewayId?: string }) => {
      const q = new URLSearchParams();
      if (params?.assetType) q.append('assetType', params.assetType);
      if (params?.zone) q.append('zone', params.zone);
      if (params?.vlanId) q.append('vlanId', params.vlanId);
      if (params?.gatewayId) q.append('gatewayId', params.gatewayId);
      const qs = q.toString();
      return request<{ assets: any[] }>(`/iot-assets${qs ? `?${qs}` : ''}`);
    },
    asset: (id: string) => request<{ asset: any; gateways: any[]; observedFlows: any[]; tags: any[] }>(`/iot-assets/${id}`),
    createAsset: (b: any) => request<{ asset: any }>('/iot-assets', { method: 'POST', body: JSON.stringify(b) }),
    updateAsset: (id: string, b: any) => request<{ asset: any }>(`/iot-assets/${id}`, { method: 'PUT', body: JSON.stringify(b) }),
    deleteAsset: (id: string) => request<{ ok: boolean }>(`/iot-assets/${id}`, { method: 'DELETE' }),
    bulkImport: (assets: any[]) => request<{ imported: number; total: number }>('/iot-assets/bulk-import', { method: 'POST', body: JSON.stringify({ assets }) }),
    addTag: (assetId: string, tagId: string) => request<{ ok: boolean }>(`/iot-assets/${assetId}/tags`, { method: 'POST', body: JSON.stringify({ tagId }) }),
    removeTag: (assetId: string, tagId: string) => request<{ ok: boolean }>(`/iot-assets/${assetId}/tags/${tagId}`, { method: 'DELETE' }),
    flows: (assetId: string) => request<{ flows: any[] }>(`/iot-assets/${assetId}/flows`),
    baseline: (assetId: string) => request<{ ok: boolean; baselineFlows: number }>(`/iot-assets/${assetId}/baseline`, { method: 'POST' }),
    assignGateways: (assetId: string, gatewayIds: string[]) => request<{ ok: boolean }>(`/iot-assets/${assetId}/gateways`, { method: 'POST', body: JSON.stringify({ gatewayIds }) }),
    removeGateway: (assetId: string, hostId: string) => request<{ ok: boolean }>(`/iot-assets/${assetId}/gateways/${hostId}`, { method: 'DELETE' }),
    // Gateway views
    gateways: () => request<{ gateways: any[] }>('/iot-assets/gateways/list'),
    gateway: (hostId: string) => request<{ gateway: any; protectedAssets: any[]; recentDeployments: any[] }>(`/iot-assets/gateways/${hostId}`),
    // Protocol catalog, protection coverage, passive discovery from a gateway, vendor list
    protocols: () => request<{ protocols: any[] }>('/iot-assets/protocols'),
    coverage: () => request<{ assets: any[]; summary: Record<string, number>; zones: any[] }>('/iot-assets/coverage'),
    discover: (gatewayId: string, probe?: { sweepCidr: string }) =>
      request<any>('/iot-assets/discover', { method: 'POST', body: JSON.stringify(probe ? { gatewayId, sweepCidr: probe.sweepCidr, confirmActiveProbe: true } : { gatewayId }) }),
    discoverImport: (body: any) => request<{ created: any[]; skipped: any[]; note: string }>('/iot-assets/discover/import', { method: 'POST', body: JSON.stringify(body) }),
    ouiStatus: () => request<{ entries: number }>('/iot-assets/oui/status'),
    importOui: (text: string, replace: boolean) =>
      request<{ imported: number; entries: number }>(`/iot-assets/oui?replace=${replace}`, { method: 'POST', headers: { 'content-type': 'text/csv' }, body: text }),
  },

  // === Notifications ===
  notifications: {
    channels: () => request<{ channels: any[] }>('/notifications/channels'),
    channel: (id: string) => request<{ channel: any; rules: any[]; recentLog: any[] }>(`/notifications/channels/${id}`),
    createChannel: (b: any) => request<{ channel: any }>('/notifications/channels', { method: 'POST', body: JSON.stringify(b) }),
    updateChannel: (id: string, b: any) => request<{ channel: any }>(`/notifications/channels/${id}`, { method: 'PUT', body: JSON.stringify(b) }),
    deleteChannel: (id: string) => request<{ ok: boolean }>(`/notifications/channels/${id}`, { method: 'DELETE' }),
    testChannel: (id: string) => request<{ success: boolean; message: string }>(`/notifications/channels/${id}/test`, { method: 'POST' }),
    addRule: (channelId: string, b: any) => request<{ rule: any }>(`/notifications/channels/${channelId}/rules`, { method: 'POST', body: JSON.stringify(b) }),
    deleteRule: (ruleId: string) => request<{ ok: boolean }>(`/notifications/rules/${ruleId}`, { method: 'DELETE' }),
    log: (params?: { limit?: number; status?: string }) => {
      const q = new URLSearchParams();
      if (params?.limit) q.append('limit', String(params.limit));
      if (params?.status) q.append('status', params.status);
      const qs = q.toString();
      return request<{ log: any[] }>(`/notifications/log${qs ? `?${qs}` : ''}`);
    },
  },

  // === User Management ===
  users: {
    list: () => request<{ users: any[] }>('/admin/users'),
    get: (id: string) => request<{ user: any }>(`/admin/users/${id}`),
    create: (b: any) => request<{ user: any }>('/admin/users', { method: 'POST', body: JSON.stringify(b) }),
    update: (id: string, b: any) => request<{ user: any }>(`/admin/users/${id}`, { method: 'PUT', body: JSON.stringify(b) }),
    resetPassword: (id: string, newPassword: string) =>
      request<{ ok: boolean; apiTokensRevoked?: number; message?: string }>(`/admin/users/${id}/reset-password`, { method: 'POST', body: JSON.stringify({ newPassword }) }),
    delete: (id: string) => request<{ ok: boolean }>(`/admin/users/${id}`, { method: 'DELETE' }),
  },

  // === Security Audit ===
  securityAudit: {
    /** Runs a new scan (POST; GET /scan only returns the latest result). */
    scan: () => request<{ findings: any[]; summary: any; scanId: string; scannedAt: string }>('/security-audit/scan', { method: 'POST', body: '{}' }),
    latest: () => request<{ findings: any[]; summary: any; scanId?: string; scannedAt?: string; triggeredBy?: string }>('/security-audit/latest'),
    history: () => request<{ history: any[] }>('/security-audit/history'),
    summary: () => request<{ summary: any }>('/security-audit/summary'),
  },
};

export const previewTagRule = (b: any) => api.tagRules.preview(b);
export const deletePolicySet = (id: string) => api.deletePolicySet(id);
