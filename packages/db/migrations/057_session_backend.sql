-- Firewall backend a learning / policy-test session started with. The session backs up and later restores the rules of
-- THAT backend; if the host's backend is changed while the session runs, the restore must still use the original one.
-- NULL for sessions started before this migration (they restore with the host's current backend, as before).
ALTER TABLE firewall_audit_sessions ADD COLUMN IF NOT EXISTS session_backend text;
ALTER TABLE policy_test_sessions ADD COLUMN IF NOT EXISTS session_backend text;
