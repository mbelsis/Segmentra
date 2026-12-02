-- One host row per management address (audit round 7). Two rows for one machine got separate host locks, so their
-- deployments and sessions were not serialised and each deploy replaced the other's ruleset. The API refuses a
-- duplicate address on every write path (409 mgmt_ip_taken); this index backs it up. Idempotent and safe on populated
-- databases: the index is only created when no duplicates exist, otherwise a WARNING lists them.
DO $$
DECLARE
  dups text;
BEGIN
  IF to_regclass('public.uq_hosts_mgmt_ip') IS NULL THEN
    SELECT string_agg(a, ', ') INTO dups FROM (
      SELECT host(mgmt_ip) AS a FROM hosts WHERE mgmt_ip IS NOT NULL GROUP BY host(mgmt_ip) HAVING count(*) > 1) d;
    IF dups IS NULL THEN
      CREATE UNIQUE INDEX uq_hosts_mgmt_ip ON hosts ((host(mgmt_ip))) WHERE mgmt_ip IS NOT NULL;
    ELSE
      RAISE WARNING 'Segmentra: several hosts share a management address (%): unique index not created; give each machine one host row.', dups;
    END IF;
  END IF;
END $$;
