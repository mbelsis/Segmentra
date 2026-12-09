-- Project blueprints: one list of allowed communications between servers of the same project, written by server
-- name ("worker-1 may reach pgsql01 on tcp/5432"), applied to the project groups the user selects.
--
-- A blueprint stores only the list. "Generate" turns it into what Segmentra already has: one tag and one
-- auto-tagging rule per server name, and one policy set per server name whose rules use tag sources with
-- "same project group only" (migration 063). Approval and deployment are the ordinary ones. Nothing here is read
-- by the compiler.

CREATE TABLE IF NOT EXISTS project_blueprints (
  id uuid PRIMARY KEY DEFAULT uuid_generate_v4(),
  name text NOT NULL,
  description text,
  -- true: every project group, including ones that appear later; false: the groups in project_blueprint_groups
  all_groups boolean NOT NULL DEFAULT false,
  created_by uuid REFERENCES users(id) ON DELETE SET NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  -- when the policies were last generated from the list, and the list's fingerprint at that time
  generated_at timestamptz,
  generated_hash text
);

CREATE UNIQUE INDEX IF NOT EXISTS project_blueprints_name_key ON project_blueprints (lower(name));

CREATE TABLE IF NOT EXISTS project_blueprint_lines (
  id uuid PRIMARY KEY DEFAULT uuid_generate_v4(),
  blueprint_id uuid NOT NULL REFERENCES project_blueprints(id) ON DELETE CASCADE,
  position integer NOT NULL,
  -- NAME: a server name (the hostname up to the first dot, lower case; a trailing * matches any ending).
  -- CIDR: a fixed address or network outside the project.
  from_type text NOT NULL CHECK (from_type IN ('NAME', 'CIDR')),
  from_value text NOT NULL,
  to_type text NOT NULL CHECK (to_type IN ('NAME', 'CIDR')),
  to_value text NOT NULL,
  protocol text NOT NULL CHECK (protocol IN ('tcp', 'udp', 'icmp', 'any')),
  ports text,
  comment text,
  -- at least one end is a server of the project
  CHECK (from_type = 'NAME' OR to_type = 'NAME')
);

CREATE INDEX IF NOT EXISTS project_blueprint_lines_blueprint_idx ON project_blueprint_lines (blueprint_id, position);

CREATE TABLE IF NOT EXISTS project_blueprint_groups (
  blueprint_id uuid NOT NULL REFERENCES project_blueprints(id) ON DELETE CASCADE,
  group_name text NOT NULL CHECK (group_name = lower(btrim(group_name)) AND group_name <> ''),
  PRIMARY KEY (blueprint_id, group_name)
);

-- The policy sets a blueprint generated: which blueprint, and for which server name.
ALTER TABLE policy_sets ADD COLUMN IF NOT EXISTS blueprint_id uuid REFERENCES project_blueprints(id) ON DELETE SET NULL;
ALTER TABLE policy_sets ADD COLUMN IF NOT EXISTS blueprint_role text;
CREATE UNIQUE INDEX IF NOT EXISTS policy_sets_blueprint_role_key ON policy_sets (blueprint_id, blueprint_role) WHERE blueprint_id IS NOT NULL;
