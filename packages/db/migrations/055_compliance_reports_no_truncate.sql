-- Up Migration
-- Compliance reports are immutable (migration 049: UPDATE and DELETE are rejected by a row-level trigger). Row-level
-- triggers do not fire on TRUNCATE, so a statement-level trigger refuses that as well. Idempotent.
-- Like every trigger this stops mistakes and application bugs, not the table's owner: a role that owns the table (or
-- a superuser) can disable or drop it. See docs/security.md ("Database role").
CREATE OR REPLACE FUNCTION segmentra_compliance_reports_no_truncate() RETURNS trigger AS $$
BEGIN
  RAISE EXCEPTION 'compliance reports are immutable (% refused)', TG_OP
    USING ERRCODE = 'insufficient_privilege';
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS compliance_reports_no_truncate ON compliance_reports;
CREATE TRIGGER compliance_reports_no_truncate
  BEFORE TRUNCATE ON compliance_reports
  FOR EACH STATEMENT EXECUTE FUNCTION segmentra_compliance_reports_no_truncate();

-- Down Migration
DROP TRIGGER IF EXISTS compliance_reports_no_truncate ON compliance_reports;
DROP FUNCTION IF EXISTS segmentra_compliance_reports_no_truncate();
