-- Rollback for raw_observations.sql. Apply as a superuser in one transaction.
-- Drops the table with its data, the two functions and the three roles. The
-- user_data schema stays: the base user_data migration owns it.

DROP TABLE IF EXISTS user_data.raw_observations;
DROP FUNCTION IF EXISTS user_data.redact_raw_observation(uuid, text);
DROP FUNCTION IF EXISTS user_data.raw_observations_append_only();

DO $$
DECLARE
    role_name text;
BEGIN
    FOREACH role_name IN ARRAY ARRAY['uad_raw_writer', 'uad_raw_reader', 'uad_raw_redactor'] LOOP
        IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = role_name) THEN
            EXECUTE format('DROP OWNED BY %I', role_name);
            EXECUTE format('DROP ROLE %I', role_name);
        END IF;
    END LOOP;
END $$;
