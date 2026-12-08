-- Policy layering: a policy set can build on one base policy set. A deployment of the set compiles the base set's
-- newest approved version first, then the deployed version's own rules, into one ruleset per host. The base version
-- used is recorded on the deployment when it is created.
ALTER TABLE policy_sets ADD COLUMN IF NOT EXISTS base_policy_set_id uuid REFERENCES policy_sets(id);
ALTER TABLE deployments ADD COLUMN IF NOT EXISTS base_policy_version_id uuid REFERENCES policy_versions(id);

DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'policy_sets_base_not_self') THEN
    ALTER TABLE policy_sets ADD CONSTRAINT policy_sets_base_not_self CHECK (base_policy_set_id IS NULL OR base_policy_set_id <> id);
  END IF;
END $$;

CREATE INDEX IF NOT EXISTS policy_sets_base_policy_set_id_idx ON policy_sets (base_policy_set_id) WHERE base_policy_set_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS deployments_base_policy_version_id_idx ON deployments (base_policy_version_id) WHERE base_policy_version_id IS NOT NULL;
