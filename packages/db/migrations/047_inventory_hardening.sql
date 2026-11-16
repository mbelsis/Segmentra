-- Inventory / discovery / credential hardening (audit round 6, E-02 E-10 E-11). Idempotent, safe on populated
-- databases: uniqueness indexes are only created when the existing data allows it, otherwise a WARNING lists
-- the duplicates (the API enforces the same rules for new writes regardless).

-- E-02: the VLAN subnets an admin approved when saving a discovery target set ({"<vlan id>": "<subnet>"|null}).
-- A run refuses to start while a VLAN's current subnet differs from this snapshot (until an admin re-saves).
ALTER TABLE discovery_targets ADD COLUMN IF NOT EXISTS approved_vlan_subnets jsonb;
-- Existing target sets: snapshot the subnets as they are at upgrade time.
UPDATE discovery_targets t
   SET approved_vlan_subnets = COALESCE(
         (SELECT jsonb_object_agg(v.id::text, NULLIF(btrim(v.subnet), '')) FROM vlans v WHERE v.id = ANY (t.vlan_ids)),
         '{}'::jsonb)
 WHERE t.approved_vlan_subnets IS NULL;

-- E-10: per-run heartbeat; only runs whose heartbeat stopped are failed as abandoned.
ALTER TABLE discovery_runs ADD COLUMN IF NOT EXISTS heartbeat_at timestamptz;

-- E-11: case-insensitive uniqueness and one interface name / one primary interface per host.
DO $$
DECLARE
  dups text;
BEGIN
  -- ssh_credentials: name unique ignoring case
  IF to_regclass('public.uq_ssh_credentials_name_ci') IS NULL THEN
    SELECT string_agg(n, ', ') INTO dups FROM (
      SELECT lower(name) AS n FROM ssh_credentials GROUP BY lower(name) HAVING count(*) > 1) d;
    IF dups IS NULL THEN
      CREATE UNIQUE INDEX uq_ssh_credentials_name_ci ON ssh_credentials (lower(name));
    ELSE
      RAISE WARNING 'Segmentra: SSH credential names differ only in case (%): unique index not created; rename them.', dups;
    END IF;
  END IF;

  -- hosts: hostname unique ignoring case
  IF to_regclass('public.uq_hosts_hostname_ci') IS NULL THEN
    SELECT string_agg(n, ', ') INTO dups FROM (
      SELECT lower(hostname) AS n FROM hosts GROUP BY lower(hostname) HAVING count(*) > 1) d;
    IF dups IS NULL THEN
      CREATE UNIQUE INDEX uq_hosts_hostname_ci ON hosts (lower(hostname));
    ELSE
      RAISE WARNING 'Segmentra: hostnames differ only in case (%): unique index not created; rename them.', dups;
    END IF;
  END IF;

  -- tags: name unique ignoring case
  IF to_regclass('public.uq_tags_name_ci') IS NULL THEN
    SELECT string_agg(n, ', ') INTO dups FROM (
      SELECT lower(name) AS n FROM tags GROUP BY lower(name) HAVING count(*) > 1) d;
    IF dups IS NULL THEN
      CREATE UNIQUE INDEX uq_tags_name_ci ON tags (lower(name));
    ELSE
      RAISE WARNING 'Segmentra: tag names differ only in case (%): unique index not created; rename them.', dups;
    END IF;
  END IF;

  -- host_interfaces: one row per (host, interface name)
  IF to_regclass('public.uq_host_interfaces_host_name') IS NULL THEN
    SELECT string_agg(n, ', ') INTO dups FROM (
      SELECT h.hostname || '/' || i.name AS n FROM host_interfaces i JOIN hosts h ON h.id = i.host_id
       GROUP BY h.hostname, i.host_id, i.name HAVING count(*) > 1) d;
    IF dups IS NULL THEN
      CREATE UNIQUE INDEX uq_host_interfaces_host_name ON host_interfaces (host_id, name);
    ELSE
      RAISE WARNING 'Segmentra: duplicate interface names (%): unique index not created; remove the duplicates.', dups;
    END IF;
  END IF;

  -- host_interfaces: at most one primary interface per host
  IF to_regclass('public.uq_host_interfaces_one_primary') IS NULL THEN
    SELECT string_agg(n, ', ') INTO dups FROM (
      SELECT h.hostname AS n FROM host_interfaces i JOIN hosts h ON h.id = i.host_id
       WHERE i.is_primary GROUP BY h.hostname, i.host_id HAVING count(*) > 1) d;
    IF dups IS NULL THEN
      CREATE UNIQUE INDEX uq_host_interfaces_one_primary ON host_interfaces (host_id) WHERE is_primary;
    ELSE
      RAISE WARNING 'Segmentra: hosts with more than one primary interface (%): unique index not created; keep one primary.', dups;
    END IF;
  END IF;
END $$;
