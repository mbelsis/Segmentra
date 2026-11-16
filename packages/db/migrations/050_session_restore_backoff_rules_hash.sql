-- Audit round 6 (fixer G): policy-test sessions.
--  * restore_retry_at: a failed automatic restore of a policy test is retried with backoff (2, 4, 8 ... 60 min),
--    like firewall learning sessions, instead of every minute without end.
--  * rules_hash: hash of the tested version's rules (and interface scope) when the test started, so Analyze can say
--    when the rules changed since the traffic was captured.
-- Both columns are nullable; existing rows keep NULL (no backoff pending; no hash recorded = "unknown").
ALTER TABLE policy_test_sessions ADD COLUMN IF NOT EXISTS restore_retry_at timestamptz;
ALTER TABLE policy_test_sessions ADD COLUMN IF NOT EXISTS rules_hash text;

-- Session lists are ordered by creation time and paginated.
CREATE INDEX IF NOT EXISTS idx_policy_test_sessions_created_at ON policy_test_sessions (created_at DESC);
CREATE INDEX IF NOT EXISTS idx_firewall_audit_sessions_created_at ON firewall_audit_sessions (created_at DESC);

-- Kubernetes (G-10): a kubeconfig can disable TLS verification itself (insecure-skip-tls-verify: true). Recorded when the
-- kubeconfig is stored or used, so the cluster list shows the effective TLS mode, not only the admin's own switch.
ALTER TABLE k8s_clusters ADD COLUMN IF NOT EXISTS kubeconfig_tls_skip_verify boolean NOT NULL DEFAULT false;
