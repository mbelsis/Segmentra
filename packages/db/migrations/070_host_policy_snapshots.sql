-- Ordered add-on versions in the host's compiled bundle. NULL means unknown (including
-- pre-upgrade history), whereas an empty array records a known absence of add-ons.
ALTER TABLE deployment_hosts ADD COLUMN IF NOT EXISTS applied_addon_version_ids uuid[];
-- Recheck automatic refreshes after waiting for the host lock, including resumed runs.
ALTER TABLE deployments ADD COLUMN IF NOT EXISTS automatic_update boolean NOT NULL DEFAULT false;

-- Include jobs scheduled before the upgrade when their creation audit is available.
UPDATE deployments d SET automatic_update = true
 WHERE d.status IN ('QUEUED', 'SCHEDULED', 'PAUSED', 'RUNNING')
   AND EXISTS (SELECT 1 FROM audit_events a WHERE a.entity_id = d.id
     AND a.action = 'DEPLOYMENT_CREATED' AND a.metadata->>'automatic' IS NOT NULL);
