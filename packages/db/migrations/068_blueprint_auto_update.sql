-- Project template auto-update (services/blueprint-auto-update.ts): per project template, an admin can let Segmentra
-- create the deployments that only rewrite address lists (a server joined or left a project) by itself. Off by default.
-- auto_update_by is the admin who turned it on: automatic deployments are created on that user's behalf.
ALTER TABLE project_blueprints ADD COLUMN IF NOT EXISTS auto_update boolean NOT NULL DEFAULT false;
ALTER TABLE project_blueprints ADD COLUMN IF NOT EXISTS auto_update_max_hosts integer NOT NULL DEFAULT 20;
ALTER TABLE project_blueprints ADD COLUMN IF NOT EXISTS auto_update_by uuid REFERENCES users(id) ON DELETE SET NULL;
ALTER TABLE project_blueprints ADD COLUMN IF NOT EXISTS auto_update_at timestamptz;
ALTER TABLE project_blueprints ADD COLUMN IF NOT EXISTS auto_update_last_run_at timestamptz;
ALTER TABLE project_blueprints ADD COLUMN IF NOT EXISTS auto_update_last_result text;

DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'project_blueprints_auto_update_max_hosts_range') THEN
    ALTER TABLE project_blueprints ADD CONSTRAINT project_blueprints_auto_update_max_hosts_range
      CHECK (auto_update_max_hosts BETWEEN 1 AND 500);
  END IF;
END $$;
