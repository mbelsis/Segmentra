-- Up Migration
-- Audit trail, SIEM forwarding and compliance report integrity (audit round 6, area F). Every statement is
-- idempotent and safe on a populated database.

-- 1) Two-phase SIEM delivery ---------------------------------------------------------------------------------------
-- siem_claimed_at: a process claimed the event and is sending it. siem_forwarded_at is set only AFTER at least
-- one collector accepted the message. A claim older than the lease (apps/api/src/services/siem-audit-listener.ts)
-- is taken over by the catch-up sweep, so an event in flight when the API crashed is still delivered
-- (at-least-once; the receiver can deduplicate on the eventId SD parameter).
ALTER TABLE audit_events ADD COLUMN IF NOT EXISTS siem_claimed_at timestamptz;

-- 2) Keyed integrity for compliance reports -----------------------------------------------------------------------
-- content_hmac: HMAC-SHA256 of the canonical JSON content, keyed with a key derived from the application KEK.
-- Reports created before this migration have NULL here and are verified with the plain SHA-256 ("legacy").
ALTER TABLE compliance_reports ADD COLUMN IF NOT EXISTS content_hmac text;

-- Stored reports are immutable: UPDATE and DELETE are rejected. The only change allowed is the one PostgreSQL
-- makes itself when the generating user is deleted (generated_by ON DELETE SET NULL); generated_by_username keeps
-- the name in that case.
CREATE OR REPLACE FUNCTION segmentra_compliance_reports_immutable() RETURNS trigger AS $$
BEGIN
  IF TG_OP = 'UPDATE'
     AND NEW.generated_by IS NULL
     AND NEW.id = OLD.id
     AND NEW.title IS NOT DISTINCT FROM OLD.title
     AND NEW.frameworks IS NOT DISTINCT FROM OLD.frameworks
     AND NEW.period_from IS NOT DISTINCT FROM OLD.period_from
     AND NEW.period_to IS NOT DISTINCT FROM OLD.period_to
     AND NEW.parameters IS NOT DISTINCT FROM OLD.parameters
     AND NEW.summary IS NOT DISTINCT FROM OLD.summary
     AND NEW.content IS NOT DISTINCT FROM OLD.content
     AND NEW.content_sha256 IS NOT DISTINCT FROM OLD.content_sha256
     AND NEW.content_hmac IS NOT DISTINCT FROM OLD.content_hmac
     AND NEW.generated_by_username IS NOT DISTINCT FROM OLD.generated_by_username
     AND NEW.created_at IS NOT DISTINCT FROM OLD.created_at THEN
    RETURN NEW;
  END IF;
  RAISE EXCEPTION 'compliance reports are immutable (% refused)', TG_OP
    USING ERRCODE = 'insufficient_privilege';
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS compliance_reports_immutable ON compliance_reports;
CREATE TRIGGER compliance_reports_immutable
  BEFORE UPDATE OR DELETE ON compliance_reports
  FOR EACH ROW EXECUTE FUNCTION segmentra_compliance_reports_immutable();

-- 3) Threat intel upsert index (was created at runtime by every AbuseIPDB sync) -------------------------------------
-- threat_intel_entries is a cache of the provider's list (refreshed on every sync), so duplicate rows left by
-- older versions are removed (the newest row of each (integration, type, value) is kept) before the index is built.
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_indexes WHERE schemaname = current_schema() AND indexname = 'idx_threat_intel_unique') THEN
    DELETE FROM threat_intel_entries t
     USING threat_intel_entries newer
     WHERE t.integration_id = newer.integration_id
       AND t.entry_type = newer.entry_type
       AND t.value = newer.value
       AND (t.created_at, t.id) < (newer.created_at, newer.id);
    CREATE UNIQUE INDEX IF NOT EXISTS idx_threat_intel_unique ON threat_intel_entries (integration_id, entry_type, value);
  END IF;
END $$;

-- 4) Retention of operational logs (pruneOperationalLogs in apps/api/src/services/notifications.ts) -----------------
CREATE INDEX IF NOT EXISTS idx_integration_events_created ON integration_events (created_at);

-- Down Migration
DROP TRIGGER IF EXISTS compliance_reports_immutable ON compliance_reports;
DROP FUNCTION IF EXISTS segmentra_compliance_reports_immutable();
ALTER TABLE compliance_reports DROP COLUMN IF EXISTS content_hmac;
ALTER TABLE audit_events DROP COLUMN IF EXISTS siem_claimed_at;
DROP INDEX IF EXISTS idx_integration_events_created;
