-- Up Migration
-- Audit round 8 (authentication and integrations). Idempotent; safe on a populated database.

-- 1) Genuine legacy compliance reports ------------------------------------------------------------------------------
-- Reports created before keyed integrity (migration 049) have no content_hmac and can only be checked with the
-- unkeyed SHA-256. Which reports those are is recorded ONCE, here, from the rows that exist now: the API treats any
-- other report without an HMAC as altered (an HMAC-less row inserted or back-dated later to downgrade the check),
-- instead of deciding by created_at. The table is filled only when it is created, and afterwards refuses every write
-- (like compliance_reports itself, migrations 049 and 055: this stops mistakes and application bugs, not the table's
-- owner or a superuser).
DO $$
BEGIN
  IF to_regclass('compliance_reports_legacy') IS NULL THEN
    CREATE TABLE compliance_reports_legacy (
      report_id uuid PRIMARY KEY,
      recorded_at timestamptz NOT NULL DEFAULT now()
    );
    INSERT INTO compliance_reports_legacy (report_id)
      SELECT id FROM compliance_reports WHERE content_hmac IS NULL;
  END IF;
END $$;

CREATE OR REPLACE FUNCTION segmentra_compliance_reports_legacy_frozen() RETURNS trigger AS $$
BEGIN
  RAISE EXCEPTION 'the set of legacy compliance reports is fixed (% refused)', TG_OP
    USING ERRCODE = 'insufficient_privilege';
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS compliance_reports_legacy_frozen ON compliance_reports_legacy;
CREATE TRIGGER compliance_reports_legacy_frozen
  BEFORE INSERT OR UPDATE OR DELETE ON compliance_reports_legacy
  FOR EACH ROW EXECUTE FUNCTION segmentra_compliance_reports_legacy_frozen();
DROP TRIGGER IF EXISTS compliance_reports_legacy_no_truncate ON compliance_reports_legacy;
CREATE TRIGGER compliance_reports_legacy_no_truncate
  BEFORE TRUNCATE ON compliance_reports_legacy
  FOR EACH STATEMENT EXECUTE FUNCTION segmentra_compliance_reports_legacy_frozen();

-- 2) SIEM forwarding start marker -----------------------------------------------------------------------------------
-- The forwarding-gap check (apps/api/src/services/siem-audit-listener.ts) counts unforwarded audit events from the
-- first time SIEM forwarding was active. The marker is never cleared, so deleting or disabling every SIEM integration
-- and creating one later still reports the events of the period in between. Seeded from the enabled SIEM
-- integrations that exist now; the API writes it when one is created or enabled.
INSERT INTO system_settings (key, value, description, updated_at)
  SELECT 'siem_forwarding_since', min(created_at)::text,
         'First time an enabled SIEM integration existed (audit forwarding gap check)', now()
    FROM integrations WHERE type = 'siem' AND enabled = true
  HAVING min(created_at) IS NOT NULL
ON CONFLICT (key) DO NOTHING;

-- Down Migration
DROP TABLE IF EXISTS compliance_reports_legacy;
DROP FUNCTION IF EXISTS segmentra_compliance_reports_legacy_frozen();
DELETE FROM system_settings WHERE key = 'siem_forwarding_since';
