-- Audit round 8: deployment expiry and scope approval integrity.
--
-- deployment_hosts.applied_at: when this deployment's rules (may have) reached the host. Written when the host row
-- becomes SUCCEEDED (time of the success) and whenever may_be_applied is set (start of that attempt), and by nothing
-- else: retry-failed, cancel, a rollout halt and the expiry job (which mark hosts PENDING / SKIPPED and clear or stamp
-- finished_at) leave it alone. Expiry REMOVE/REVERT use it to decide whether a later deployment replaced the expiring
-- rules on a host, and which deployment was applied there before (services/deployment-applied.ts).
-- Backfill: SUCCEEDED rows from finished_at; may_be_applied rows (outcome unknown) from the start of the attempt, as the
-- API now records them, and when that is gone (reset to PENDING by retry-failed, SKIPPED afterwards: their finished_at
-- is not an apply time) from the deployment's first start, then its creation. Earlier is the safe side: a later success
-- elsewhere then supersedes the row.
--
-- deployments.approved_out_of_scope_host_ids: the target hosts that were outside the policy set scope when the
-- deployment was approved (written at approval). At start, resume and the scheduled run, hosts outside the scope that the
-- approval did not cover require a new approval. NULL (approved before this column, or never approved) = not checked.
--
-- Idempotent: every statement can run again.

ALTER TABLE deployment_hosts ADD COLUMN IF NOT EXISTS applied_at timestamptz;

UPDATE deployment_hosts dh
   SET applied_at = COALESCE(CASE WHEN dh.status = 'SUCCEEDED' THEN dh.finished_at END,
                             dh.started_at,
                             CASE WHEN dh.status = 'FAILED' THEN dh.finished_at END,
                             d.started_at, d.created_at)
  FROM deployments d
 WHERE d.id = dh.deployment_id
   AND dh.applied_at IS NULL
   AND (dh.status = 'SUCCEEDED' OR dh.may_be_applied = true);

ALTER TABLE deployments ADD COLUMN IF NOT EXISTS approved_out_of_scope_host_ids uuid[];
