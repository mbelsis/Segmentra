-- Removes everything that packages/db/demo/demo-data.sql inserted (matched by the fixed demo ids
-- and the demo user names). Tags created by the demo are removed only when no other host, asset,
-- policy (scope or rule), template, tag rule, SSH credential or workload still uses them; the system tags (iot-gateway, bastion) are always kept.
--   npm run db:demo -- --remove
BEGIN;

DELETE FROM audit_events      WHERE id::text LIKE '77777777-0000-4000-8000-%';
DELETE FROM execution_runs    WHERE id::text LIKE '66666666-0000-4000-8000-%';
DELETE FROM deployment_hosts  WHERE deployment_id::text LIKE '55555555-0000-4000-8000-%';
DELETE FROM deployment_artifacts WHERE deployment_id::text LIKE '55555555-0000-4000-8000-%';
DELETE FROM deployments       WHERE id::text LIKE '55555555-0000-4000-8000-%';
-- Deployments made later (in the UI) of a demo policy version cannot outlive it: remove them too
-- (their hosts, artifacts and runs cascade). Other deployments keep their history, minus the
-- rows of demo hosts, which would otherwise block deleting those hosts.
DELETE FROM deployments       WHERE policy_version_id::text LIKE '33333333-0000-4000-8000-%';
DELETE FROM deployment_hosts  WHERE host_id::text LIKE '11111111-0000-4000-8000-%';
DELETE FROM policy_rules      WHERE policy_version_id::text LIKE '33333333-0000-4000-8000-%';
DELETE FROM policy_versions   WHERE id::text LIKE '33333333-0000-4000-8000-%';
DELETE FROM policy_set_hosts  WHERE policy_set_id::text LIKE '22222222-0000-4000-8000-%';
DELETE FROM policy_sets       WHERE id::text LIKE '22222222-0000-4000-8000-%';
DELETE FROM iot_asset_gateways WHERE asset_id::text LIKE 'eeeeeeee-0000-4000-8000-%';
DELETE FROM iot_asset_tags    WHERE asset_id::text LIKE 'eeeeeeee-0000-4000-8000-%';
DELETE FROM iot_assets        WHERE id::text LIKE 'eeeeeeee-0000-4000-8000-%';
DELETE FROM host_interfaces   WHERE id::text LIKE 'dddddddd-0000-4000-8000-%';
DELETE FROM host_tags         WHERE host_id::text LIKE '11111111-0000-4000-8000-%';
DELETE FROM hosts             WHERE id::text LIKE '11111111-0000-4000-8000-%';
DELETE FROM vlans             WHERE id::text LIKE 'bbbbbbbb-0000-4000-8000-%';
DELETE FROM tags t
 WHERE t.id::text LIKE 'cccccccc-0000-4000-8000-%'
   AND t.is_system = false
   AND NOT EXISTS (SELECT 1 FROM host_tags ht WHERE ht.tag_id = t.id)
   AND NOT EXISTS (SELECT 1 FROM iot_asset_tags it WHERE it.tag_id = t.id)
   AND NOT EXISTS (SELECT 1 FROM policy_sets ps WHERE ps.scope_tag_id = t.id)
   -- Rules name a tag by id without a foreign key: they would silently match nothing.
   AND NOT EXISTS (SELECT 1 FROM policy_rules pr
                    WHERE (pr.source_type = 'TAG' AND lower(btrim(pr.source_value)) = t.id::text)
                       OR (pr.destination_type = 'TAG' AND lower(btrim(pr.destination_value)) = t.id::text))
   AND NOT EXISTS (SELECT 1 FROM policy_template_rules tr
                    WHERE (tr.source_type = 'TAG' AND lower(btrim(tr.source_value)) = t.id::text)
                       OR (tr.destination_type = 'TAG' AND lower(btrim(tr.destination_value)) = t.id::text))
   AND NOT EXISTS (SELECT 1 FROM policy_templates pt WHERE pt.target_tag_id = t.id)
   AND NOT EXISTS (SELECT 1 FROM tag_rules r WHERE r.tag_id = t.id)
   AND NOT EXISTS (SELECT 1 FROM ssh_credentials c WHERE c.scope_type = 'TAG' AND c.scope_id = t.id)
   AND NOT EXISTS (SELECT 1 FROM k8s_workload_tags wt WHERE wt.tag_id = t.id);
-- Demo users. References to users (created_by, approved_by, audit actor, ...) are ON DELETE SET
-- NULL, so a demo user who also acted outside the demo rows is still deleted (those records lose
-- the attribution). Should a reference ever block the delete, the account is disabled instead
-- (no roles, unusable password, sessions revoked) so the well-known password stops working.
DO $$
DECLARE
  u record;
BEGIN
  FOR u IN SELECT id, username FROM users WHERE id::text LIKE 'aaaaaaaa-0000-4000-8000-%' LOOP
    BEGIN
      DELETE FROM user_roles WHERE user_id = u.id;
      DELETE FROM users WHERE id = u.id;
    EXCEPTION WHEN foreign_key_violation THEN
      -- The block's own changes are rolled back; disable the account instead.
      DELETE FROM user_roles WHERE user_id = u.id;
      UPDATE users
         SET is_active = false,
             password_hash = '$2b$12$8MskDED.L7BiTpDploxGrufMArm/uC23AKnDO6D/ofRTAC4.vj3KC',
             token_version = token_version + 1
       WHERE id = u.id;
      RAISE NOTICE 'Demo user % is still referenced by other records; disabled instead of deleted', u.username;
    END;
  END LOOP;
END $$;

COMMIT;
