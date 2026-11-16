-- Audit round 6 (authentication / admin).
-- Login, logout, password and LDAP events are now written to audit_events, and deleting a user first checks
-- every table that references users(id) (409 user_in_use when the user has history). These indexes keep the
-- per-user lookup (and the existing ?actor= filter of GET /api/audit) and the per-action queries of the
-- compliance report from scanning the whole audit log.
CREATE INDEX IF NOT EXISTS idx_audit_events_actor_user_id ON audit_events (actor_user_id) WHERE actor_user_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_audit_events_action_timestamp ON audit_events (action, timestamp);
