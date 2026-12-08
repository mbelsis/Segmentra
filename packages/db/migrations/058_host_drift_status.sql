-- Scheduled drift detection (services/drift-monitor.ts): the result of the last automatic drift check per host.
-- status is the last conclusive result ('compliant' | 'drifted'); a check that could not conclude (host unreachable,
-- no comparable baseline) only updates checked_at / last_error and keeps the previous status.
CREATE TABLE IF NOT EXISTS host_drift_status (
  host_id uuid PRIMARY KEY REFERENCES hosts(id) ON DELETE CASCADE,
  status text NOT NULL CHECK (status IN ('compliant', 'drifted')),
  reason text,
  message text,
  checked_at timestamptz NOT NULL DEFAULT now(),
  drifted_since timestamptz,
  last_error text
);
CREATE INDEX IF NOT EXISTS host_drift_status_drifted_idx ON host_drift_status (status) WHERE status = 'drifted';
