import { z } from 'zod';

const isProduction = process.env.NODE_ENV === 'production';

const envSchema = z.object({
  NODE_ENV: z.string().optional(),
  PORT: z.coerce.number().default(8080),
  DATABASE_URL: z.string().min(1),
  // Production requires a long secret; shorter secrets are tolerated for local dev only.
  JWT_SECRET: z.string().min(isProduction ? 32 : 16),
  SEGMENTRA_KEK_B64: z.string().optional().default('').superRefine((value, ctx) => {
    if (!value) {
      if (isProduction) ctx.addIssue({ code: 'custom', message: 'SEGMENTRA_KEK_B64 is required in production' });
      return;
    }
    const decoded = Buffer.from(value, 'base64');
    if (decoded.length !== 32 || decoded.toString('base64') !== value) {
      ctx.addIssue({ code: 'custom', message: 'SEGMENTRA_KEK_B64 must encode exactly 32 bytes in canonical base64' });
    }
  }),
  BUNDLES_DIR: z.string().optional().default('./data/bundles'),
  ANSIBLE_RUNNER_CONTAINER: z.string().optional().default('segmentra-ansible-runner'),
  // Empty disables POST /api/admin/bootstrap. When set, at least 16 characters: the endpoint is unauthenticated
  // and its rate limit (per address, IPv6 per /64) only slows guessing down.
  SEGMENTRA_BOOTSTRAP_TOKEN: z.string().optional().default('').refine(
    (value) => !value || value.length >= 16,
    { message: 'SEGMENTRA_BOOTSTRAP_TOKEN must be at least 16 characters when set (empty disables bootstrap)' }
  ),
  // Empty allows all in development, but grants no cross-origin access in production.
  CORS_ORIGIN: z.string().optional().default('').superRefine((value, ctx) => {
    if (!value) return;
    for (const origin of value.split(',').map(s => s.trim())) {
      try {
        const url = new URL(origin);
        if (!['http:', 'https:'].includes(url.protocol) || url.origin !== origin) throw new Error('invalid origin');
      } catch {
        ctx.addIssue({ code: 'custom', message: 'CORS_ORIGIN must contain comma-separated HTTP(S) origins without paths or wildcards' });
      }
    }
  }),
  // Express 'trust proxy' setting. Set when running behind a reverse proxy so req.ip reflects the client
  // address: the number of proxy hops in front of the API ("1" for the bundled nginx; add one per extra
  // load balancer) or the proxies' addresses ("loopback", "10.0.0.0/8"). Do not use "true": it trusts any
  // X-Forwarded-For value, so every client can choose its own address and bypass the login and bootstrap
  // rate limits (a warning is logged at startup).
  TRUST_PROXY: z.string().optional().default(''),
  // Lifetime of sessions of directory (LDAP) users in minutes. Directory group membership and account state
  // are only checked at login, so this bounds how long a user removed in the directory keeps access.
  // Local users keep 12 hours.
  SEGMENTRA_LDAP_TOKEN_TTL_MINUTES: z.coerce.number().int().min(5).max(720).default(60),
  // Failed logins for one username, summed over ALL source addresses, within a sliding 15-minute window
  // before further attempts for that username are refused (against distributed guessing). Kept well above
  // the per-address backoff so a single attacker cannot lock an account out by trickling wrong passwords.
  SEGMENTRA_LOGIN_USER_MAX_FAILURES: z.coerce.number().int().min(10).max(100_000).default(50),
  // How far back (minutes) the SIEM forwarder catches up on audit events it could not deliver while the
  // collector was unreachable. Older undelivered events are reported once as SIEM_FORWARDING_GAP.
  SEGMENTRA_SIEM_CATCHUP_MINUTES: z.coerce.number().int().min(5).max(43_200).default(1440)
});

export const env = envSchema.parse(process.env);

/** Convert TRUST_PROXY into a value accepted by app.set('trust proxy', ...). Returns undefined when unset. */
export function parseTrustProxy(raw: string): boolean | number | string | undefined {
  const value = raw.trim();
  if (!value) return undefined;
  if (value === 'true') return true;
  if (value === 'false') return false;
  if (/^\d+$/.test(value)) return Number(value);
  return value;
}

if (env.TRUST_PROXY.trim().toLowerCase() === 'true') {
  // eslint-disable-next-line no-console
  console.warn(
    '[SECURITY WARNING] TRUST_PROXY=true trusts every X-Forwarded-For header: any client can choose its own ' +
      'address and bypass the login and bootstrap rate limits. Set the number of proxy hops instead ' +
      '(TRUST_PROXY=1 behind the bundled nginx, one more per additional load balancer).'
  );
}

// Refuse (production) or warn loudly (dev) when running with a known default JWT secret
const KNOWN_UNSAFE_SECRETS = [
  'change-me-to-a-long-random-string',
  'dev-secret-change-me-in-production'
];
if (KNOWN_UNSAFE_SECRETS.includes(env.JWT_SECRET)) {
  if (env.NODE_ENV === 'production') {
    // eslint-disable-next-line no-console
    console.error('[FATAL] JWT_SECRET is set to an unsafe default. Set a strong, unique secret before running in production.');
    process.exit(1);
  } else {
    // eslint-disable-next-line no-console
    console.warn('[SECURITY WARNING] JWT_SECRET is set to an unsafe default. Tokens are forgeable. Set a strong, unique JWT_SECRET for any non-dev environment.');
  }
}
