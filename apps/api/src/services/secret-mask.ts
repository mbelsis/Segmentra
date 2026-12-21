/**
 * Masking helpers so secrets stored in JSON config columns (integration API keys,
 * webhook auth headers / URL tokens) are never returned verbatim by GET endpoints.
 *
 * Contract for clients: a masked value looks like "••••" + last 4 chars (or just "••••"
 * for very short values). Sending a masked value back on update — or omitting the field —
 * keeps the stored value. Sending an empty string clears it.
 */

export const MASK_PREFIX = '••••';

// No bare "key": it would match ordinary names (keyword, monkey, ...).
const SENSITIVE_KEY_RE = /(api[_-]?key|apikey|token|secret|password|passwd|passphrase|pwd|psk|bearer|auth[_-]?header|authorization|credential|private[_-]?key)/i;

export function isSensitiveKey(key: string): boolean {
  return SENSITIVE_KEY_RE.test(key);
}

export function maskSecret(value: unknown): string {
  if (value === null || value === undefined) return '';
  const s = String(value);
  if (s.length === 0) return '';
  if (s.startsWith(MASK_PREFIX)) return s; // already masked (idempotent)
  if (s.length <= 8) return MASK_PREFIX;
  return `${MASK_PREFIX}${s.slice(-4)}`;
}

export function isMaskedValue(value: unknown): boolean {
  return typeof value === 'string' && value.startsWith(MASK_PREFIX);
}

/** Return a copy of a (shallow or nested) config object with sensitive values masked. */
export function maskConfigSecrets<T>(config: T): T {
  if (Array.isArray(config)) return config.map((v) => maskConfigSecrets(v)) as unknown as T;
  if (!config || typeof config !== 'object') return config;
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(config as Record<string, unknown>)) {
    if (isSensitiveKey(k) && (typeof v === 'string' || typeof v === 'number')) {
      out[k] = maskSecret(v);
    } else if (isSensitiveKey(k) && Array.isArray(v)) {
      // A list of secrets ({"apiKeys": ["...", "..."]}): every string / number element is one.
      // mergeConfigSecrets keeps the stored element when the masked one comes back at the same index.
      out[k] = v.map((el) => (typeof el === 'string' || typeof el === 'number' ? maskSecret(el) : maskConfigSecrets(el)));
    } else if (v && typeof v === 'object') {
      out[k] = maskConfigSecrets(v);
    } else {
      out[k] = v;
    }
  }
  return out as T;
}

const isPlainObject = (v: unknown): v is Record<string, unknown> => !!v && typeof v === 'object' && !Array.isArray(v);

/**
 * Merge an incoming config onto the stored one: for sensitive keys, a masked value or an
 * omitted key keeps the stored value. Non-sensitive keys follow the incoming object exactly.
 * Recursive, like maskConfigSecrets: a nested object (or an array element at the same index) sent back with
 * masked secrets keeps the stored secrets inside it, and so does a list of secrets under a sensitive key.
 */
export function mergeConfigSecrets(
  existing: Record<string, unknown> | null | undefined,
  incoming: Record<string, unknown>
): Record<string, unknown> {
  const prev = existing ?? {};
  const out: Record<string, unknown> = { ...incoming };
  for (const [k, v] of Object.entries(prev)) {
    if (!isSensitiveKey(k)) continue;
    if (!(k in incoming) || isMaskedValue(incoming[k])) out[k] = v;
  }
  for (const [k, v] of Object.entries(out)) {
    if (isSensitiveKey(k) && (typeof prev[k] === 'string' || typeof prev[k] === 'number') && !Array.isArray(v)) continue;
    if (isPlainObject(v)) {
      out[k] = mergeConfigSecrets(isPlainObject(prev[k]) ? prev[k] : {}, v);
    } else if (Array.isArray(v)) {
      const p = Array.isArray(prev[k]) ? (prev[k] as unknown[]) : [];
      const merged = v.map((el, i) => (isPlainObject(el) ? mergeConfigSecrets(isPlainObject(p[i]) ? p[i] : {}, el) : el));
      // Under a sensitive key the elements are secrets themselves (masked by maskConfigSecrets): a masked element
      // keeps the stored one it is the mask of (the same index first, so a list sent back unchanged is unchanged),
      // and is dropped when there is none (never stored literally).
      const isSecret = (x: unknown): x is string | number => (typeof x === 'string' || typeof x === 'number') && !isMaskedValue(x);
      out[k] = !isSensitiveKey(k) ? merged : merged.flatMap((el, i) => {
        if (!isMaskedValue(el)) return [el];
        if (isSecret(p[i]) && maskSecret(p[i]) === el) return [p[i]];
        const other = p.find((x) => isSecret(x) && maskSecret(x) === el);
        return other === undefined ? [] : [other];
      });
    }
  }
  // A masked value for a key that never existed must not be stored literally.
  for (const [k, v] of Object.entries(out)) {
    if (isMaskedValue(v) && !(k in prev)) delete out[k];
  }
  return out;
}

/**
 * Display copy of a URL that may carry credentials (webhook tokens in the path, query parameters, userinfo): only
 * scheme, host and port are kept, followed by a fixed marker ("https://hooks.example.com/••••"). Guessing which part
 * of a URL is secret (token-like path segments, known parameter names) missed secrets in plain words or in unknown
 * parameters, so nothing after the authority is shown. A URL that is only an origin is returned as it is; text that
 * is not a URL is masked entirely. The marker form is stable: sending it back on update keeps the stored URL.
 */
export function maskUrlSecrets(rawUrl: unknown): string {
  if (typeof rawUrl !== 'string' || !rawUrl) return typeof rawUrl === 'string' ? rawUrl : '';
  let u: URL;
  try {
    u = new URL(rawUrl);
  } catch {
    return MASK_PREFIX;
  }
  if (!u.host) return MASK_PREFIX;
  const bare = !u.username && !u.password && (u.pathname === '/' || u.pathname === '') && !u.search && !u.hash;
  const origin = `${u.protocol}//${u.host}`;
  if (bare) return rawUrl.trim() === origin || rawUrl.trim() === `${origin}/` ? rawUrl : `${origin}/`;
  return `${origin}/${MASK_PREFIX}`;
}
