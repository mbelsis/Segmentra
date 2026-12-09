-- Add-on policies (services/policy-addons.ts). A policy set marked is_addon is never deployed by itself: the rules of
-- its newest approved version are added, after the host's own policy, to every deployment that reaches a host in its
-- scope. deployments.addon_policy_version_ids records which add-on versions a deployment was created with (sorted;
-- per host only those whose scope contains the host apply), like base_policy_version_id does for the base layer.
ALTER TABLE policy_sets ADD COLUMN IF NOT EXISTS is_addon boolean NOT NULL DEFAULT false;
ALTER TABLE deployments ADD COLUMN IF NOT EXISTS addon_policy_version_ids uuid[] NOT NULL DEFAULT '{}';

CREATE INDEX IF NOT EXISTS policy_sets_is_addon_idx ON policy_sets (id) WHERE is_addon;
CREATE INDEX IF NOT EXISTS deployments_addon_policy_version_ids_idx ON deployments USING gin (addon_policy_version_ids);
