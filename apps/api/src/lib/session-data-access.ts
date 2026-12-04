/**
 * Who may read what learning / policy-test sessions captured. The captured traffic (flows, parsed entries, raw kernel
 * log lines) and the session's file paths on the host are operator / approver / admin data, like the live rules and
 * firewall logs of a host. Viewers still see the session list and each session's status and counts, without them.
 */
export const SESSION_TRAFFIC_ROLES = ['operator', 'approver', 'admin'] as const;

export function canSeeSessionTraffic(auth: { roles?: string[] } | undefined): boolean {
  return !!auth?.roles?.some((r) => (SESSION_TRAFFIC_ROLES as readonly string[]).includes(r));
}

/** Shown in place of the traffic for viewers (the response carries `restricted: true`). */
export const SESSION_TRAFFIC_RESTRICTED_MESSAGE = 'Captured traffic is only shown to operators, approvers and admins.';

/** A stored / paged session log without its traffic: counts, warnings and status fields stay. */
export function redactSessionLog<T>(log: T): T {
  if (!log || typeof log !== 'object' || Array.isArray(log)) return log;
  return { ...(log as Record<string, unknown>), entries: [], flows: [], sampleLines: [], restricted: true } as T;
}

/** A session list row without the host paths of its backup and log file (list rows carry no traffic). */
export function withoutHostPaths<T extends Record<string, any>>(row: T): T {
  const { backup_path: _b, log_file_path: _l, ...rest } = row;
  return rest as T;
}

/** A session row without the host paths of its backup and log file; `logKey` is redacted with redactSessionLog. */
export function redactSessionRow<T extends Record<string, any>>(row: T, logKey?: string): T {
  const { backup_path: _b, log_file_path: _l, ...rest } = row;
  const out: Record<string, any> = { ...rest, restricted: true };
  if (logKey && logKey in row) out[logKey] = redactSessionLog(row[logKey]);
  // Policy-test analysis lists the flows it judged: only its summary stays.
  if ('analysis_results' in row) {
    const a = row.analysis_results;
    out.analysis_results = a && typeof a === 'object' && a.summary
      ? { summary: a.summary, rulesChangedSinceTest: a.rulesChangedSinceTest ?? false, restricted: true }
      : null;
  }
  return out as T;
}
