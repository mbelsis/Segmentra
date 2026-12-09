-- "Project group" is now called "project" everywhere (tags are the platform's grouping, so "group" was confusing).
-- Renames only: no data changes, and no compiled ruleset changes (the approval hash and the per-host address set
-- names are untouched). Every step checks what is there, so the file can run again.

DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema = current_schema() AND table_name = 'hosts' AND column_name = 'group_override') THEN
    ALTER TABLE hosts RENAME COLUMN group_override TO project_override;
  END IF;
  IF EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema = current_schema() AND table_name = 'policy_rules' AND column_name = 'source_same_group') THEN
    ALTER TABLE policy_rules RENAME COLUMN source_same_group TO source_same_project;
  END IF;
  IF EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema = current_schema() AND table_name = 'policy_template_rules' AND column_name = 'source_same_group') THEN
    ALTER TABLE policy_template_rules RENAME COLUMN source_same_group TO source_same_project;
  END IF;
  IF EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema = current_schema() AND table_name = 'project_blueprints' AND column_name = 'all_groups') THEN
    ALTER TABLE project_blueprints RENAME COLUMN all_groups TO all_projects;
  END IF;
  IF to_regclass('project_blueprint_groups') IS NOT NULL AND to_regclass('project_blueprint_projects') IS NULL THEN
    ALTER TABLE project_blueprint_groups RENAME TO project_blueprint_projects;
  END IF;
  IF EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema = current_schema() AND table_name = 'project_blueprint_projects' AND column_name = 'group_name') THEN
    ALTER TABLE project_blueprint_projects RENAME COLUMN group_name TO project_name;
  END IF;

  IF EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'policy_rules_same_group_tag_only') THEN
    ALTER TABLE policy_rules RENAME CONSTRAINT policy_rules_same_group_tag_only TO policy_rules_same_project_tag_only;
  END IF;
  IF EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'policy_template_rules_same_group_tag_only') THEN
    ALTER TABLE policy_template_rules RENAME CONSTRAINT policy_template_rules_same_group_tag_only TO policy_template_rules_same_project_tag_only;
  END IF;
  IF EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'hosts_group_override_shape') THEN
    ALTER TABLE hosts RENAME CONSTRAINT hosts_group_override_shape TO hosts_project_override_shape;
  END IF;
  IF EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'project_blueprint_groups_pkey') THEN
    ALTER TABLE project_blueprint_projects RENAME CONSTRAINT project_blueprint_groups_pkey TO project_blueprint_projects_pkey;
  END IF;
END $$;

ALTER INDEX IF EXISTS idx_policy_rules_same_group RENAME TO idx_policy_rules_same_project;

-- The pattern setting keeps its value under the new key.
UPDATE system_settings
   SET key = 'host_project_pattern',
       description = 'Regular expression with one capture group: the part of a hostname that names its project'
 WHERE key = 'host_group_pattern'
   AND NOT EXISTS (SELECT 1 FROM system_settings WHERE key = 'host_project_pattern');
DELETE FROM system_settings WHERE key = 'host_group_pattern';
INSERT INTO system_settings (key, value, description)
VALUES ('host_project_pattern', '^[^.]+\.(.+)$',
        'Regular expression with one capture group: the part of a hostname that names its project')
ON CONFLICT (key) DO NOTHING;

-- The project of a host: its override, else what the pattern captures from the hostname, else NULL (no project).
-- Same body as segmentra_host_group (migration 063), reading the renamed setting.
CREATE OR REPLACE FUNCTION segmentra_host_project(p_hostname text, p_override text) RETURNS text
LANGUAGE sql STABLE AS $fn$
  SELECT COALESCE(
    NULLIF(lower(btrim(p_override)), ''),
    NULLIF(substring(lower(p_hostname) from COALESCE(
      (SELECT s.value FROM system_settings s WHERE s.key = 'host_project_pattern'), '^[^.]+\.(.+)$')), '')
  )
$fn$;
DROP FUNCTION IF EXISTS segmentra_host_group(text, text);
