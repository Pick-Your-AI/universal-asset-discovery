-- Rollback for storage.sql. Apply as a superuser in one
-- transaction. It drops the three schemas with all their data, then the
-- storage roles. DROP ROLE fails if a role still holds privileges or objects in
-- another database of the cluster; that failure is intended.

DROP SCHEMA IF EXISTS user_data CASCADE;
DROP SCHEMA IF EXISTS hardware_catalog CASCADE;
DROP SCHEMA IF EXISTS software_catalog CASCADE;

DO $$
DECLARE
    role_name text;
BEGIN
    FOREACH role_name IN ARRAY ARRAY[
        'uad_migrator',
        'uad_ingest_writer',
        'uad_tenant_reader',
        'uad_raw_envelope_reader',
        'uad_hw_catalog_writer',
        'uad_sw_catalog_writer',
        'uad_catalog_reader'
    ] LOOP
        IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = role_name) THEN
            EXECUTE format('DROP OWNED BY %I', role_name);
            EXECUTE format('DROP ROLE %I', role_name);
        END IF;
    END LOOP;
END $$;
