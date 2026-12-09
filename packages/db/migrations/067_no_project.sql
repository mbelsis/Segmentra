-- "Not part of a project": hosts.project_override = '-' means the host has no project, whatever its hostname looks
-- like (for example server.example.org next to worker-1.customer.country.project1). '-' cannot be a project name
-- (names start with a letter or digit), so the existing column carries it and no query changes.
-- Same function as migration 065 with that one case added.
CREATE OR REPLACE FUNCTION segmentra_host_project(p_hostname text, p_override text) RETURNS text
LANGUAGE sql STABLE AS $fn$
  SELECT CASE WHEN btrim(COALESCE(p_override, '')) = '-' THEN NULL ELSE COALESCE(
    NULLIF(lower(btrim(p_override)), ''),
    NULLIF(substring(lower(p_hostname) from COALESCE(
      (SELECT s.value FROM system_settings s WHERE s.key = 'host_project_pattern'), '^[^.]+\.(.+)$')), '')
  ) END
$fn$;

-- Discovery: the project the hosts a profile finds are put in. NULL = automatic (from the hostname),
-- '-' = not part of a project, otherwise a project name. Written to hosts.project_override when a host is imported.
ALTER TABLE discovery_profiles ADD COLUMN IF NOT EXISTS host_project text;
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'discovery_profiles_host_project_shape') THEN
    ALTER TABLE discovery_profiles ADD CONSTRAINT discovery_profiles_host_project_shape
      CHECK (host_project IS NULL OR (host_project = lower(btrim(host_project)) AND length(host_project) BETWEEN 1 AND 253));
  END IF;
END $$;
