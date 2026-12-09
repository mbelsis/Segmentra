-- A project blueprint can name a baseline: the policy set every policy set it generates builds on (policy layering,
-- migration 062). Generate writes it to policy_sets.base_policy_set_id of the generated sets.
-- No ON DELETE action: a policy set that a blueprint uses as its baseline cannot be deleted (the API answers 409
-- policy_set_in_use_as_base before the constraint would).
ALTER TABLE project_blueprints ADD COLUMN IF NOT EXISTS base_policy_set_id uuid REFERENCES policy_sets(id);
CREATE INDEX IF NOT EXISTS project_blueprints_base_idx ON project_blueprints (base_policy_set_id) WHERE base_policy_set_id IS NOT NULL;
