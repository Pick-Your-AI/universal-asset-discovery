-- Rollback for invariants.sql. Apply as a superuser in one transaction.
-- Removes the event trigger, the table triggers, the exclusion constraint, the
-- finite-time CHECKs and the functions. The tables and their data stay. The
-- btree_gist extension stays, because other objects may use it.

DROP EVENT TRIGGER IF EXISTS uad_inv_ddl;
DROP TRIGGER IF EXISTS consent_events_supersedes_order ON user_data.consent_events;
DROP TRIGGER IF EXISTS device_lifecycle_events_order ON user_data.device_lifecycle_events;
ALTER TABLE IF EXISTS user_data.device_associations DROP CONSTRAINT IF EXISTS device_associations_one_primary_user;

DO $$
DECLARE
    r record;
BEGIN
    FOR r IN SELECT event_object_schema AS s, event_object_table AS t, trigger_name AS name
               FROM information_schema.triggers
              WHERE trigger_name LIKE '%\_ingested\_at\_bounds' AND event_object_schema = 'user_data'
              GROUP BY 1, 2, 3 LOOP
        EXECUTE format('DROP TRIGGER %I ON %I.%I', r.name, r.s, r.t);
    END LOOP;
    FOR r IN SELECT n.nspname AS s, c.relname AS t, k.conname AS name
               FROM pg_constraint k JOIN pg_class c ON c.oid = k.conrelid JOIN pg_namespace n ON n.oid = c.relnamespace
              WHERE k.contype = 'c' AND k.conname LIKE '%\_finite'
                AND n.nspname IN ('user_data', 'hardware_catalog', 'software_catalog')
                AND pg_get_constraintdef(k.oid) LIKE '%isfinite(%' LOOP
        EXECUTE format('ALTER TABLE %I.%I DROP CONSTRAINT %I', r.s, r.t, r.name);
    END LOOP;
END $$;

DROP FUNCTION IF EXISTS public.uad_inv_reject_invariant_ddl();
DROP FUNCTION IF EXISTS public.uad_inv_foreign_key_violations();
DROP FUNCTION IF EXISTS public.uad_inv_enum_type_violations();
DROP FUNCTION IF EXISTS public.uad_inv_check_ingested_at();
DROP FUNCTION IF EXISTS public.uad_inv_check_consent_supersedes();
DROP FUNCTION IF EXISTS public.uad_inv_check_lifecycle_order();
