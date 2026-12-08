-- Personal API tokens (routes/api-tokens.ts, middleware/auth.ts): long-lived bearer credentials for scripts and CI
-- (for example scripts/segmentra-policy.mjs), so automation does not need a user's password. Only the SHA-256 of a
-- token is stored; the token itself is shown once, when it is created. A token acts as its user (roles are read live
-- on every request; a deactivated user's tokens stop working) or, with scope 'read_only', as a viewer.
CREATE TABLE IF NOT EXISTS api_tokens (
  id uuid PRIMARY KEY DEFAULT uuid_generate_v4(),
  user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  name text NOT NULL,
  token_hash text NOT NULL UNIQUE,
  token_prefix text NOT NULL,
  scope text NOT NULL DEFAULT 'full' CHECK (scope IN ('full', 'read_only')),
  created_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz NOT NULL,
  last_used_at timestamptz,
  revoked_at timestamptz
);
CREATE INDEX IF NOT EXISTS api_tokens_user_idx ON api_tokens (user_id);
