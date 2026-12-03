-- One host row per SSH target: management address AND SSH port. Replaces uq_hosts_mgmt_ip (052, address only), which
-- refused machines that share one address and are reached through port forwards (several hosts behind a NAT gateway
-- or bastion on ports 2201, 2202, ...). Two rows for the same address and port are still one machine: they would take
-- separate host locks and overwrite each other's rulesets. The API refuses them on every write path (409
-- mgmt_ip_taken); this index backs it up. Idempotent and safe on populated databases: the new index is only created
-- when no duplicates exist, otherwise a WARNING lists them (and 052's stricter index, if present, is kept).
DO $$
DECLARE
  dups text;
BEGIN
  IF to_regclass('public.uq_hosts_mgmt_ip_port') IS NULL THEN
    SELECT string_agg(a, ', ') INTO dups FROM (
      SELECT host(mgmt_ip) || ':' || ssh_port AS a FROM hosts WHERE mgmt_ip IS NOT NULL
       GROUP BY host(mgmt_ip), ssh_port HAVING count(*) > 1) d;
    IF dups IS NULL THEN
      CREATE UNIQUE INDEX uq_hosts_mgmt_ip_port ON hosts ((host(mgmt_ip)), ssh_port) WHERE mgmt_ip IS NOT NULL;
    ELSE
      RAISE WARNING 'Segmentra: several hosts share a management address and SSH port (%): unique index not created; give each machine one host row.', dups;
    END IF;
  END IF;
  IF to_regclass('public.uq_hosts_mgmt_ip_port') IS NOT NULL THEN
    DROP INDEX IF EXISTS uq_hosts_mgmt_ip;
  END IF;
END $$;
