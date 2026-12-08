import crypto from 'node:crypto';

/** Every API token starts with this, so requireAuth can tell it from a session JWT without parsing either. */
export const API_TOKEN_PREFIX = 'sgm_';
export const API_TOKEN_MAX_DAYS = 365;
export const API_TOKEN_DEFAULT_DAYS = 90;
export const API_TOKENS_PER_USER = 20;
/** last_used_at is written at most this often per token, so a busy script does not cause a write per request. */
export const API_TOKEN_TOUCH_INTERVAL_SECONDS = 60;

export const isApiToken = (bearer: string): boolean => bearer.startsWith(API_TOKEN_PREFIX);

/** SHA-256 (hex) of a token: what api_tokens.token_hash holds. Tokens are 256 random bits, so no salt is needed. */
export const hashApiToken = (token: string): string => crypto.createHash('sha256').update(token, 'utf8').digest('hex');

/** A new token and what to store for it. `prefix` (the first characters) lets a user recognise a token in a list. */
export function generateApiToken(): { token: string; hash: string; prefix: string } {
  const token = API_TOKEN_PREFIX + crypto.randomBytes(32).toString('base64url');
  return { token, hash: hashApiToken(token), prefix: token.slice(0, API_TOKEN_PREFIX.length + 6) };
}
