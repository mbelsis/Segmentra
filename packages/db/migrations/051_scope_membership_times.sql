-- Audit round 7: deployment scope and expiry integrity.
--
-- Scope membership times. A deployment target is inside the policy set scope (no deployment approval needed) only when
-- it was a member when the deployed version was approved and the scope itself has not changed since then:
--  * host_tags.assigned_at, policy_set_hosts.assigned_at: when the host joined the tag / the host list. Existing rows
--    get '-infinity' (they stay valid members for every approved version); new rows get now().
--  * hosts.vlan_assigned_at: when the host's VLAN was last set (trigger). Existing hosts '-infinity'; a new host with a
--    VLAN, or a host whose VLAN changes, gets now().
--  * policy_sets.scope_changed_at: when scope_type / scope_tag_id / scope_vlan_id last changed (trigger); NULL = never.
--
-- deployment_hosts.may_be_applied: a FAILED host whose outcome is unknown (interrupted by a restart/shutdown, the
-- stale-host timeout, a run that failed while the host was being deployed, or Ansible "Policy applied, but the host is
-- not reachable"): the policy may be on the host, so expiry REMOVE/REVERT act on it too.
--
-- Idempotent: every statement can run again.

ALTER TABLE host_tags ADD COLUMN IF NOT EXISTS assigned_at timestamptz;
UPDATE host_tags SET assigned_at = '-infinity' WHERE assigned_at IS NULL;
ALTER TABLE host_tags ALTER COLUMN assigned_at SET DEFAULT now();
ALTER TABLE host_tags ALTER COLUMN assigned_at SET NOT NULL;

ALTER TABLE policy_set_hosts ADD COLUMN IF NOT EXISTS assigned_at timestamptz;
UPDATE policy_set_hosts SET assigned_at = '-infinity' WHERE assigned_at IS NULL;
ALTER TABLE policy_set_hosts ALTER COLUMN assigned_at SET DEFAULT now();
ALTER TABLE policy_set_hosts ALTER COLUMN assigned_at SET NOT NULL;

ALTER TABLE hosts ADD COLUMN IF NOT EXISTS vlan_assigned_at timestamptz NOT NULL DEFAULT '-infinity';

CREATE OR REPLACE FUNCTION segmentra_hosts_vlan_assigned_at() RETURNS trigger AS $$
BEGIN
  IF TG_OP = 'INSERT' THEN
    IF NEW.vlan_id IS NOT NULL THEN
      NEW.vlan_assigned_at := now();
    END IF;
  ELSIF NEW.vlan_id IS DISTINCT FROM OLD.vlan_id THEN
    NEW.vlan_assigned_at := now();
  ELSE
    NEW.vlan_assigned_at := OLD.vlan_assigned_at;
  END IF;
  RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_hosts_vlan_assigned_at ON hosts;
CREATE TRIGGER trg_hosts_vlan_assigned_at
  BEFORE INSERT OR UPDATE ON hosts
  FOR EACH ROW EXECUTE FUNCTION segmentra_hosts_vlan_assigned_at();

ALTER TABLE policy_sets ADD COLUMN IF NOT EXISTS scope_changed_at timestamptz;

CREATE OR REPLACE FUNCTION segmentra_policy_sets_scope_changed_at() RETURNS trigger AS $$
BEGIN
  IF NEW.scope_type IS DISTINCT FROM OLD.scope_type
     OR NEW.scope_tag_id IS DISTINCT FROM OLD.scope_tag_id
     OR NEW.scope_vlan_id IS DISTINCT FROM OLD.scope_vlan_id THEN
    NEW.scope_changed_at := now();
  ELSE
    NEW.scope_changed_at := OLD.scope_changed_at;
  END IF;
  RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_policy_sets_scope_changed_at ON policy_sets;
CREATE TRIGGER trg_policy_sets_scope_changed_at
  BEFORE UPDATE ON policy_sets
  FOR EACH ROW EXECUTE FUNCTION segmentra_policy_sets_scope_changed_at();

ALTER TABLE deployment_hosts ADD COLUMN IF NOT EXISTS may_be_applied boolean NOT NULL DEFAULT false;
-- Rows recorded before this column: the messages these outcomes were stored with.
UPDATE deployment_hosts SET may_be_applied = true
 WHERE status = 'FAILED' AND may_be_applied = false
   AND (message LIKE 'Interrupted by API restart: outcome unknown%'
        OR message LIKE 'Interrupted by API shutdown: outcome unknown%'
        OR (message LIKE 'Deployment timeout:%' AND message LIKE '%outcome unknown%')
        OR message LIKE 'Policy applied, but the host is not reachable%');

-- Expiry claims every deployment with an expired time and a host that may run its rules, whatever its status.
CREATE INDEX IF NOT EXISTS idx_deployments_expiry_pending ON deployments (expires_at) WHERE expired = false AND expires_at IS NOT NULL;
