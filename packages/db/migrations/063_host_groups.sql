-- Project groups ("same project group only" on TAG sources).
--
-- Many fleets are several copies of one layout: worker-1.customer.country.project1, pgsql01.customer.country.project1, worker-1.customer.country2.project1, ...
-- A host's group is the part of its hostname that names the copy (by default everything after the first dot), or
-- hosts.group_override. A rule whose TAG source has source_same_group = true resolves, on each host, to the hosts with
-- that tag IN THE HOST'S OWN GROUP, so one approved policy serves every copy without opening one copy to another.

ALTER TABLE hosts ADD COLUMN IF NOT EXISTS group_override text;
ALTER TABLE policy_rules ADD COLUMN IF NOT EXISTS source_same_group boolean NOT NULL DEFAULT false;
ALTER TABLE policy_template_rules ADD COLUMN IF NOT EXISTS source_same_group boolean NOT NULL DEFAULT false;

DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'policy_rules_same_group_tag_only') THEN
    ALTER TABLE policy_rules ADD CONSTRAINT policy_rules_same_group_tag_only
      CHECK (source_same_group = false OR source_type = 'TAG');
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'policy_template_rules_same_group_tag_only') THEN
    ALTER TABLE policy_template_rules ADD CONSTRAINT policy_template_rules_same_group_tag_only
      CHECK (source_same_group = false OR source_type = 'TAG');
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'hosts_group_override_shape') THEN
    ALTER TABLE hosts ADD CONSTRAINT hosts_group_override_shape
      CHECK (group_override IS NULL OR (group_override = lower(btrim(group_override)) AND length(group_override) BETWEEN 1 AND 253));
  END IF;
END $$;

-- The pattern is a PostgreSQL regular expression with one capture group, matched against the lower-cased hostname.
INSERT INTO system_settings (key, value, description)
VALUES ('host_group_pattern', '^[^.]+\.(.+)$',
        'Regular expression with one capture group: the part of a hostname that names its project group')
ON CONFLICT (key) DO NOTHING;

-- The group of a host: its override, else what the pattern captures from the hostname, else NULL (no group).
-- STABLE: it reads the pattern from system_settings. Every query that needs a group calls this one function, so the
-- deployment bundle, the preview, the out-of-date check and the simulation cannot disagree.
CREATE OR REPLACE FUNCTION segmentra_host_group(p_hostname text, p_override text) RETURNS text
LANGUAGE sql STABLE AS $fn$
  SELECT COALESCE(
    NULLIF(lower(btrim(p_override)), ''),
    NULLIF(substring(lower(p_hostname) from COALESCE(
      (SELECT s.value FROM system_settings s WHERE s.key = 'host_group_pattern'), '^[^.]+\.(.+)$')), '')
  )
$fn$;

CREATE INDEX IF NOT EXISTS idx_policy_rules_same_group ON policy_rules (policy_version_id) WHERE source_same_group;
