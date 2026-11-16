-- Deployment lifecycle integrity (audit round 6, area C).
--
-- deployments.approval_reason: why a deployment needs a deployment approval (high-risk version / target count, targets
--   outside the policy set scope). Shown to the approver and returned by the API.
-- deployments.expiry_started_at / expiry_heartbeat_at: the expiry job claims a deployment by setting expired=true and
--   expiry_started_at, and only sets status EXPIRED + expiry_outcome once the action has finished. A claim without an
--   outcome is resumed at startup or once its heartbeat is older than the lease (the API stopped mid-action).
-- deployments.expiring_soon_notified_at: claim for the 24h "expiring soon" warning (sent at most once per 24h).

ALTER TABLE deployments ADD COLUMN IF NOT EXISTS approval_reason text;
ALTER TABLE deployments ADD COLUMN IF NOT EXISTS expiry_started_at timestamptz;
ALTER TABLE deployments ADD COLUMN IF NOT EXISTS expiry_heartbeat_at timestamptz;
ALTER TABLE deployments ADD COLUMN IF NOT EXISTS expiring_soon_notified_at timestamptz;

-- Existing high-risk deployments that required an approval get a generic reason.
UPDATE deployments
   SET approval_reason = 'High-risk policy version or target count'
 WHERE requires_approval = true AND approval_reason IS NULL;

-- Expiries claimed by an older version and never finished (the API stopped between the claim and the outcome): mark them
-- as started so the API resumes them at startup. REMOVE skips hosts already recorded and any host whose rules were
-- replaced by a later deployment; REVERT reuses a revert deployment that already exists. Only REMOVE/REVERT (they leave
-- rules enforced when lost); deployments expired before migration 026 (no outcome column, notify-only) are left alone.
UPDATE deployments
   SET expiry_started_at = COALESCE(expires_at, now())
 WHERE expired = true AND expiry_outcome IS NULL AND expiry_started_at IS NULL
   AND expiry_action IN ('REMOVE', 'REVERT');

CREATE INDEX IF NOT EXISTS deployments_expiry_unfinished_idx
  ON deployments (expiry_started_at)
  WHERE expired = true AND expiry_outcome IS NULL;
