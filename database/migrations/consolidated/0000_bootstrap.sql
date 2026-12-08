-- Consolidated Phase B Bootstrap (PostgreSQL 16).
-- Run as a privileged bootstrap superuser in one transaction:
--   psql --single-transaction -v ON_ERROR_STOP=1 -f 0000_bootstrap.sql
--
-- Responsibilities:
--   1. Enforce pinned PostgreSQL 16 release (160000..169999).
--   2. Idempotently create/harden all 13 NOLOGIN group roles.
--   3. Lock down database and public schema creation.
--   4. Create the three isolated application schemas owned by uad_migrator.
--   5. Install required extensions (pg_trgm, btree_gin, btree_gist).
--   6. Create public.uad_migration_ledger owned by uad_migrator.
--   7. Configure default privileges for objects created by uad_migrator.

-- ---------------------------------------------------------------------------
-- 1. Pinned PostgreSQL 16 release guard
-- ---------------------------------------------------------------------------
DO $$
DECLARE
    v_ver integer := current_setting('server_version_num')::integer;
BEGIN
    IF v_ver < 160000 OR v_ver >= 170000 THEN
        RAISE EXCEPTION
            'Pinned supported PostgreSQL 16 release required (160000..169999), got server_version_num=%',
            v_ver;
    END IF;
END $$;

-- ---------------------------------------------------------------------------
-- 2. All 13 cluster-wide NOLOGIN group roles (idempotent and self-healing)
-- ---------------------------------------------------------------------------
DO $$
DECLARE
    role_name text;
BEGIN
    -- Migration owner: owns schemas and objects, runs DDL; BYPASSRLS only for
    -- migrations/backfills across tenants. Never used for runtime traffic.
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'uad_migrator') THEN
        CREATE ROLE uad_migrator NOLOGIN BYPASSRLS NOSUPERUSER NOCREATEDB NOCREATEROLE;
    ELSE
        ALTER ROLE uad_migrator NOLOGIN BYPASSRLS NOSUPERUSER NOCREATEDB NOCREATEROLE;
    END IF;

    -- Backup reader: read-only across all three schemas; BYPASSRLS only so
    -- pg_dump (which sets row_security=off) can read RLS-protected tables.
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'uad_backup_reader') THEN
        CREATE ROLE uad_backup_reader NOLOGIN BYPASSRLS NOSUPERUSER NOCREATEDB NOCREATEROLE;
    ELSE
        ALTER ROLE uad_backup_reader NOLOGIN BYPASSRLS NOSUPERUSER NOCREATEDB NOCREATEROLE;
    END IF;

    -- Application / service / worker roles: strictly NOBYPASSRLS, NOLOGIN, no DDL.
    FOREACH role_name IN ARRAY ARRAY[
        'uad_app_reader',
        'uad_ingest_writer',
        'uad_tenant_reader',
        'uad_raw_envelope_reader',
        'uad_hw_catalog_writer',
        'uad_sw_catalog_writer',
        'uad_catalog_reader',
        'uad_raw_writer',
        'uad_raw_reader',
        'uad_raw_redactor',
        'uad_retention_worker'
    ] LOOP
        IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = role_name) THEN
            EXECUTE format(
                'CREATE ROLE %I NOLOGIN NOBYPASSRLS NOSUPERUSER NOCREATEDB NOCREATEROLE',
                role_name
            );
        ELSE
            EXECUTE format(
                'ALTER ROLE %I NOLOGIN NOBYPASSRLS NOSUPERUSER NOCREATEDB NOCREATEROLE',
                role_name
            );
        END IF;
    END LOOP;
END $$;

-- ---------------------------------------------------------------------------
-- 3. Database-level schema-creation lockdown and three isolated schemas
-- ---------------------------------------------------------------------------
DO $$
DECLARE
    db_name text := current_database();
    role_name text;
BEGIN
    EXECUTE format('REVOKE CREATE ON DATABASE %I FROM PUBLIC', db_name);
    FOREACH role_name IN ARRAY ARRAY[
        'uad_app_reader',
        'uad_ingest_writer',
        'uad_tenant_reader',
        'uad_raw_envelope_reader',
        'uad_hw_catalog_writer',
        'uad_sw_catalog_writer',
        'uad_catalog_reader',
        'uad_raw_writer',
        'uad_raw_reader',
        'uad_raw_redactor',
        'uad_retention_worker',
        'uad_backup_reader'
    ] LOOP
        EXECUTE format('REVOKE CREATE ON DATABASE %I FROM %I', db_name, role_name);
    END LOOP;
END $$;

REVOKE CREATE ON SCHEMA public FROM PUBLIC;

CREATE SCHEMA IF NOT EXISTS user_data AUTHORIZATION uad_migrator;
CREATE SCHEMA IF NOT EXISTS hardware_catalog AUTHORIZATION uad_migrator;
CREATE SCHEMA IF NOT EXISTS software_catalog AUTHORIZATION uad_migrator;

ALTER SCHEMA user_data OWNER TO uad_migrator;
ALTER SCHEMA hardware_catalog OWNER TO uad_migrator;
ALTER SCHEMA software_catalog OWNER TO uad_migrator;

REVOKE ALL ON SCHEMA user_data, hardware_catalog, software_catalog FROM PUBLIC;

DO $$
DECLARE
    role_name text;
BEGIN
    FOREACH role_name IN ARRAY ARRAY[
        'uad_app_reader',
        'uad_ingest_writer',
        'uad_tenant_reader',
        'uad_raw_envelope_reader',
        'uad_hw_catalog_writer',
        'uad_sw_catalog_writer',
        'uad_catalog_reader',
        'uad_raw_writer',
        'uad_raw_reader',
        'uad_raw_redactor',
        'uad_retention_worker',
        'uad_backup_reader'
    ] LOOP
        EXECUTE format(
            'REVOKE ALL ON SCHEMA user_data, hardware_catalog, software_catalog FROM %I',
            role_name
        );
    END LOOP;
END $$;

COMMENT ON SCHEMA user_data IS 'Private tenant, device, raw envelope and observation records.';
COMMENT ON SCHEMA hardware_catalog IS 'Hardware products only: no unit serials, device IDs, tenant IDs or raw payloads.';
COMMENT ON SCHEMA software_catalog IS 'Software releases only: no installations, device IDs, tenant IDs or raw payloads.';

-- ---------------------------------------------------------------------------
-- 4. Required PostgreSQL extensions (superuser only)
-- ---------------------------------------------------------------------------
CREATE EXTENSION IF NOT EXISTS pg_trgm;
CREATE EXTENSION IF NOT EXISTS btree_gin;
CREATE EXTENSION IF NOT EXISTS btree_gist;

-- ---------------------------------------------------------------------------
-- 5. Migration ledger in public, owned by uad_migrator
-- ---------------------------------------------------------------------------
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

-- ---------------------------------------------------------------------------
-- 6. Default privileges for objects created by uad_migrator
-- ---------------------------------------------------------------------------
ALTER DEFAULT PRIVILEGES FOR ROLE uad_migrator
    IN SCHEMA user_data, hardware_catalog, software_catalog
    REVOKE ALL ON TABLES FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE uad_migrator
    IN SCHEMA user_data, hardware_catalog, software_catalog
    REVOKE ALL ON SEQUENCES FROM PUBLIC;

ALTER DEFAULT PRIVILEGES FOR ROLE uad_migrator
    IN SCHEMA user_data, hardware_catalog, software_catalog
    GRANT SELECT ON TABLES TO uad_backup_reader;
ALTER DEFAULT PRIVILEGES FOR ROLE uad_migrator
    IN SCHEMA user_data, hardware_catalog, software_catalog
    GRANT SELECT ON SEQUENCES TO uad_backup_reader;

ALTER DEFAULT PRIVILEGES FOR ROLE uad_migrator
    IN SCHEMA hardware_catalog, software_catalog
    GRANT SELECT ON TABLES TO uad_catalog_reader, uad_tenant_reader;
ALTER DEFAULT PRIVILEGES FOR ROLE uad_migrator
    IN SCHEMA hardware_catalog
    GRANT SELECT, INSERT, UPDATE ON TABLES TO uad_hw_catalog_writer;
ALTER DEFAULT PRIVILEGES FOR ROLE uad_migrator
    IN SCHEMA software_catalog
    GRANT SELECT, INSERT, UPDATE ON TABLES TO uad_sw_catalog_writer;

GRANT USAGE ON SCHEMA user_data, hardware_catalog, software_catalog TO uad_app_reader, uad_backup_reader;
