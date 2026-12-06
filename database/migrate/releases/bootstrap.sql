-- One-time bootstrap for the migration runner. Apply as a superuser; it is
-- safe to run again. It creates the owner role and the runtime reader role,
-- the three schemas owned by uad_migrator, and the ledger.
--
-- uad_migrator owns every schema object and runs every release. It has
-- BYPASSRLS so that backfills and archives see all tenants; it cannot log in.
-- uad_app_reader is the runtime stand-in: USAGE only, never CREATE.

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'uad_migrator') THEN
        CREATE ROLE uad_migrator NOLOGIN BYPASSRLS;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'uad_app_reader') THEN
        CREATE ROLE uad_app_reader NOLOGIN;
    END IF;
END $$;

CREATE SCHEMA IF NOT EXISTS user_data AUTHORIZATION uad_migrator;
CREATE SCHEMA IF NOT EXISTS hardware_catalog AUTHORIZATION uad_migrator;
CREATE SCHEMA IF NOT EXISTS software_catalog AUTHORIZATION uad_migrator;
REVOKE ALL ON SCHEMA user_data, hardware_catalog, software_catalog FROM PUBLIC;
GRANT USAGE ON SCHEMA user_data, hardware_catalog, software_catalog TO uad_app_reader;

-- Ledger: one row per applied or rolled-back step. It lives in public, outside
-- the three application schemas, like other migration tools' history tables.
CREATE TABLE IF NOT EXISTS public.uad_migration_ledger (
    event_id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    release_id text NOT NULL CHECK (release_id ~ '^[0-9]{4}$'),
    action text NOT NULL CHECK (action IN ('up', 'down')),
    checksum char(64) NOT NULL CHECK (checksum ~ '^[0-9a-f]{64}$'),
    approval text NULL,
    executed_by text NOT NULL DEFAULT session_user,
    executed_at timestamptz NOT NULL DEFAULT now()
);
ALTER TABLE public.uad_migration_ledger OWNER TO uad_migrator;
REVOKE ALL ON public.uad_migration_ledger FROM PUBLIC;
