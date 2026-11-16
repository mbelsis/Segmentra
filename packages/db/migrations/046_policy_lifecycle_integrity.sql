-- Policy lifecycle integrity (audit round 6, B-01 / B-05 / B-07 / B-12 / B-13). Idempotent; safe on populated databases.

-- 1. One rule order everywhere (B-01): rules of a version are ordered by (order_index, id), and order_index is unique
--    within a version. Existing ties are renumbered first, stably in (order_index, id) order, changing as few rows as
--    possible: each rule keeps its order_index unless it is not greater than the previous rule's, in which case it
--    becomes previous + 1 (10, 20, 20, 30 -> 10, 20, 21, 30). The resulting order is exactly the (order_index, id)
--    order every reader uses from now on.
DO $$
DECLARE
  v record;
  r record;
  prev bigint;
  renumbered int := 0;
BEGIN
  FOR v IN
    SELECT policy_version_id FROM policy_rules GROUP BY policy_version_id, order_index HAVING COUNT(*) > 1
  LOOP
    prev := NULL;
    FOR r IN SELECT id, order_index FROM policy_rules WHERE policy_version_id = v.policy_version_id ORDER BY order_index, id
    LOOP
      IF prev IS NOT NULL AND r.order_index <= prev THEN
        prev := prev + 1;
        UPDATE policy_rules SET order_index = prev WHERE id = r.id;
        renumbered := renumbered + 1;
      ELSE
        prev := r.order_index;
      END IF;
    END LOOP;
  END LOOP;
  IF renumbered > 0 THEN
    RAISE WARNING 'Segmentra migration 046: renumbered % policy rule(s) that shared an order index with another rule of the same version (order kept: order index, then rule id)', renumbered;
  END IF;
END $$;

-- DEFERRABLE INITIALLY IMMEDIATE: checked at the end of each statement, so one UPDATE that shifts all rules of a
-- version (order_index = order_index + n) does not collide with itself.
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'uq_policy_rules_version_order') THEN
    ALTER TABLE policy_rules
      ADD CONSTRAINT uq_policy_rules_version_order UNIQUE (policy_version_id, order_index) DEFERRABLE INITIALLY IMMEDIATE;
  END IF;
END $$;

-- 2. Approval bound to content (B-05): SHA-256 of the canonical rule content at approval time.
ALTER TABLE policy_versions ADD COLUMN IF NOT EXISTS approved_rules_hash text;

-- 3. Version numbers are never reused (B-12): per-set high-water mark, maintained by a trigger so every writer
--    (API, import, backup restore, demo data) is covered. The next number is GREATEST(counter, MAX(version_number)) + 1.
ALTER TABLE policy_sets ADD COLUMN IF NOT EXISTS last_version_number int NOT NULL DEFAULT 0;

UPDATE policy_sets ps
   SET last_version_number = m.v
  FROM (SELECT policy_set_id, MAX(version_number) AS v FROM policy_versions GROUP BY policy_set_id) m
 WHERE m.policy_set_id = ps.id AND ps.last_version_number < m.v;

CREATE OR REPLACE FUNCTION segmentra_track_last_version_number() RETURNS trigger AS $$
BEGIN
  UPDATE policy_sets SET last_version_number = NEW.version_number
   WHERE id = NEW.policy_set_id AND last_version_number < NEW.version_number;
  RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_policy_versions_last_number ON policy_versions;
CREATE TRIGGER trg_policy_versions_last_number
  AFTER INSERT OR UPDATE OF version_number ON policy_versions
  FOR EACH ROW EXECUTE FUNCTION segmentra_track_last_version_number();

-- 4. Template attribution (B-07): who last changed a template or its rules (recorded as an editor of versions
--    instantiated from it, for separation of duties).
ALTER TABLE policy_templates ADD COLUMN IF NOT EXISTS updated_by uuid REFERENCES users(id) ON DELETE SET NULL;

-- 5. Policy set names unique case-insensitively (B-13). The API enforces it regardless; the index is only created
--    when no duplicates exist; otherwise the duplicates are listed in a warning and must be renamed (the API refuses
--    new duplicates either way, and import refuses an ambiguous name).
DO $$
DECLARE
  dups text;
BEGIN
  IF to_regclass('public.uq_policy_sets_name_ci') IS NOT NULL THEN
    RETURN;
  END IF;
  SELECT string_agg(format('%s (%s sets)', n, c), ', ') INTO dups
    FROM (SELECT lower(name) AS n, COUNT(*) AS c FROM policy_sets GROUP BY lower(name) HAVING COUNT(*) > 1) d;
  IF dups IS NULL THEN
    CREATE UNIQUE INDEX uq_policy_sets_name_ci ON policy_sets (lower(name));
  ELSE
    RAISE WARNING 'Segmentra migration 046: policy set names are not unique (case-insensitive): %. Rename them; the unique index uq_policy_sets_name_ci was not created.', dups;
  END IF;
END $$;
