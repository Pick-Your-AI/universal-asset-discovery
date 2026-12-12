-- Idempotent PostgreSQL bootstrap for UAD-E17-WP08-T01 (#1285) and
-- UAD-E17-WP08-T01-ST01 (#1308).
--
-- Pinned supported release: PostgreSQL 16 (dev/CI image postgres:16.8-alpine,
-- server_version_num 160000..169999).
-- Apply as a privileged bootstrap superuser in one transaction:
--   psql --single-transaction -v ON_ERROR_STOP=1 -f deploy/postgres/bootstrap.sql
--
-- Design invariants:
--   1. Safe to rerun repeatedly (all roles, schemas, tables, policies,
--      default privileges, and grants are idempotent).
--   2. Three logically independent schemas owned by uad_migrator:
--      user_data, hardware_catalog, software_catalog.
--   3. Strict separation between migration (uad_migrator), application
--      service roles, and backup (uad_backup_reader).
--   4. Service and backup roles cannot create schemas or execute DDL.
--   5. Hardware and software catalogs describe products/releases only and
--      never carry serial_number, device_id, tenant_id, or raw_payload.
--   6. No real credentials or connection strings appear in this file.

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
-- 2. Roles (cluster-wide NOLOGIN groups; idempotent and self-healing)
-- ---------------------------------------------------------------------------
DO $$
DECLARE
    role_name text;
BEGIN
    -- Migration owner: owns schemas and objects, runs DDL; BYPASSRLS for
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

    -- Application / service roles: strictly NOBYPASSRLS, NOLOGIN, no DDL.
    FOREACH role_name IN ARRAY ARRAY[
        'uad_ingest_writer',
        'uad_tenant_reader',
        'uad_raw_envelope_reader',
        'uad_hw_catalog_writer',
        'uad_sw_catalog_writer',
        'uad_catalog_reader',
        'uad_app_reader'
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
        'uad_ingest_writer',
        'uad_tenant_reader',
        'uad_raw_envelope_reader',
        'uad_hw_catalog_writer',
        'uad_sw_catalog_writer',
        'uad_catalog_reader',
        'uad_app_reader',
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
        'uad_ingest_writer',
        'uad_tenant_reader',
        'uad_raw_envelope_reader',
        'uad_hw_catalog_writer',
        'uad_sw_catalog_writer',
        'uad_catalog_reader',
        'uad_app_reader',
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
-- 4. Migration-owned baseline tables, RLS, and no-serial catalog guards
-- ---------------------------------------------------------------------------
SET LOCAL ROLE uad_migrator;

CREATE TABLE IF NOT EXISTS user_data.tenants (
    tenant_id uuid PRIMARY KEY,
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS user_data.devices (
    device_id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL REFERENCES user_data.tenants (tenant_id),
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (device_id, tenant_id)
);

-- Immutable raw observation source lineage kept as received.
CREATE TABLE IF NOT EXISTS user_data.raw_envelopes (
    envelope_id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL,
    device_id uuid NOT NULL,
    source_id uuid NOT NULL,
    source_record_id text NOT NULL CHECK (length(source_record_id) BETWEEN 1 AND 256),
    observed_at timestamptz NOT NULL,
    ingested_at timestamptz NOT NULL,
    collector_version text NOT NULL CHECK (length(collector_version) >= 1),
    schema_version text NOT NULL,
    raw_value jsonb NOT NULL,
    payload_sha256 char(64) NOT NULL CHECK (payload_sha256 ~ '^[0-9a-f]{64}$'),
    UNIQUE (envelope_id, tenant_id),
    UNIQUE (tenant_id, source_id, source_record_id),
    FOREIGN KEY (device_id, tenant_id) REFERENCES user_data.devices (device_id, tenant_id)
);

-- Normalized observations with explicit nullable catalog resolution and no
-- cross-schema foreign keys.
CREATE TABLE IF NOT EXISTS user_data.observations (
    observation_id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL,
    device_id uuid NOT NULL,
    envelope_id uuid NOT NULL UNIQUE,
    source_id uuid NOT NULL,
    source_record_id text NOT NULL CHECK (length(source_record_id) BETWEEN 1 AND 256),
    observed_at timestamptz NOT NULL,
    ingested_at timestamptz NOT NULL,
    collector_version text NOT NULL CHECK (length(collector_version) >= 1),
    schema_version text NOT NULL CHECK (schema_version = '1.0.0'),
    normalized_value jsonb NOT NULL,
    catalog_id uuid NULL,
    match_confidence numeric NULL CHECK (match_confidence BETWEEN 0 AND 1),
    quality_state text NULL CHECK (quality_state IN ('observed', 'partial', 'unknown', 'conflicting')),
    quality_reasons text[] NOT NULL DEFAULT '{}',
    CONSTRAINT observations_confidence_needs_catalog
        CHECK (catalog_id IS NOT NULL OR match_confidence IS NULL),
    FOREIGN KEY (envelope_id, tenant_id) REFERENCES user_data.raw_envelopes (envelope_id, tenant_id),
    FOREIGN KEY (device_id, tenant_id) REFERENCES user_data.devices (device_id, tenant_id)
);

ALTER TABLE user_data.tenants OWNER TO uad_migrator;
ALTER TABLE user_data.devices OWNER TO uad_migrator;
ALTER TABLE user_data.raw_envelopes OWNER TO uad_migrator;
ALTER TABLE user_data.observations OWNER TO uad_migrator;

-- Tenant-aware row-level security on every user_data table (forced even on owner).
ALTER TABLE user_data.tenants ENABLE ROW LEVEL SECURITY;
ALTER TABLE user_data.tenants FORCE ROW LEVEL SECURITY;
ALTER TABLE user_data.devices ENABLE ROW LEVEL SECURITY;
ALTER TABLE user_data.devices FORCE ROW LEVEL SECURITY;
ALTER TABLE user_data.raw_envelopes ENABLE ROW LEVEL SECURITY;
ALTER TABLE user_data.raw_envelopes FORCE ROW LEVEL SECURITY;
ALTER TABLE user_data.observations ENABLE ROW LEVEL SECURITY;
ALTER TABLE user_data.observations FORCE ROW LEVEL SECURITY;

DO $$
DECLARE
    tbl text;
BEGIN
    FOREACH tbl IN ARRAY ARRAY['tenants', 'devices', 'raw_envelopes', 'observations'] LOOP
        IF NOT EXISTS (
            SELECT 1 FROM pg_policies
            WHERE schemaname = 'user_data'
              AND tablename = tbl
              AND policyname = 'tenant_isolation'
        ) THEN
            EXECUTE format(
                'CREATE POLICY tenant_isolation ON user_data.%I '
                'USING (tenant_id = NULLIF(current_setting(''uad.tenant_id'', true), '''')::uuid) '
                'WITH CHECK (tenant_id = NULLIF(current_setting(''uad.tenant_id'', true), '''')::uuid)',
                tbl
            );
        END IF;
    END LOOP;
END $$;

-- Hardware catalog: products only, no serial/device/tenant/raw_payload columns or JSON keys.
CREATE TABLE IF NOT EXISTS hardware_catalog.hardware_products (
    product_id uuid PRIMARY KEY,
    manufacturer text NOT NULL,
    model_name text NOT NULL,
    specs jsonb NOT NULL DEFAULT '{}'::jsonb,
    CONSTRAINT hardware_products_specs_object CHECK (jsonb_typeof(specs) = 'object'),
    CONSTRAINT hardware_products_no_unit_data CHECK (NOT jsonb_path_exists(specs,
        'lax $.** ? (exists(@.serial_number) || exists(@.device_id) || exists(@.tenant_id) || exists(@.raw_payload))'))
);

-- Software catalog: releases only, no serial/device/tenant/raw_payload columns or JSON keys.
CREATE TABLE IF NOT EXISTS software_catalog.software_releases (
    release_id uuid PRIMARY KEY,
    publisher text NOT NULL,
    product_name text NOT NULL,
    version text NOT NULL,
    metadata jsonb NOT NULL DEFAULT '{}'::jsonb,
    CONSTRAINT software_releases_metadata_object CHECK (jsonb_typeof(metadata) = 'object'),
    CONSTRAINT software_releases_no_unit_data CHECK (NOT jsonb_path_exists(metadata,
        'lax $.** ? (exists(@.serial_number) || exists(@.device_id) || exists(@.tenant_id) || exists(@.raw_payload))'))
);

ALTER TABLE hardware_catalog.hardware_products OWNER TO uad_migrator;
ALTER TABLE software_catalog.software_releases OWNER TO uad_migrator;

-- Migration ledger in public, owned exclusively by uad_migrator.
-- PostgreSQL 15+ gives PUBLIC no CREATE on schema public, and step 3 revokes
-- it on older servers, so the bootstrap role creates the ledger and then
-- hands ownership to uad_migrator.
RESET ROLE;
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
SET LOCAL ROLE uad_migrator;

-- ---------------------------------------------------------------------------
-- 5. Default privileges for uad_migrator objects and least-privilege grants
-- ---------------------------------------------------------------------------
REVOKE ALL ON TABLE
    user_data.tenants,
    user_data.devices,
    user_data.raw_envelopes,
    user_data.observations,
    hardware_catalog.hardware_products,
    software_catalog.software_releases
FROM PUBLIC,
    uad_ingest_writer,
    uad_tenant_reader,
    uad_raw_envelope_reader,
    uad_hw_catalog_writer,
    uad_sw_catalog_writer,
    uad_catalog_reader,
    uad_app_reader,
    uad_backup_reader;

-- Default privileges for objects created in future migrations by uad_migrator.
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

-- Application: ingest writer (write-only intake in user_data; no reads, no catalogs, no DDL).
GRANT USAGE ON SCHEMA user_data TO uad_ingest_writer;
GRANT INSERT ON user_data.devices, user_data.raw_envelopes, user_data.observations TO uad_ingest_writer;

-- Application: tenant reader (tenant-scoped reads on devices/observations + catalog reads; no raw_envelopes).
GRANT USAGE ON SCHEMA user_data, hardware_catalog, software_catalog TO uad_tenant_reader;
GRANT SELECT ON user_data.devices, user_data.observations TO uad_tenant_reader;
GRANT SELECT ON hardware_catalog.hardware_products, software_catalog.software_releases TO uad_tenant_reader;

-- Application: raw envelope reader (tenant-scoped replay/export of raw envelopes only).
GRANT USAGE ON SCHEMA user_data TO uad_raw_envelope_reader;
GRANT SELECT ON user_data.raw_envelopes TO uad_raw_envelope_reader;

-- Application: catalog writers (isolated per catalog, no user_data).
GRANT USAGE ON SCHEMA hardware_catalog TO uad_hw_catalog_writer;
GRANT SELECT, INSERT, UPDATE ON hardware_catalog.hardware_products TO uad_hw_catalog_writer;

GRANT USAGE ON SCHEMA software_catalog TO uad_sw_catalog_writer;
GRANT SELECT, INSERT, UPDATE ON software_catalog.software_releases TO uad_sw_catalog_writer;

-- Application: catalog reader (read-only catalogs, no user_data).
GRANT USAGE ON SCHEMA hardware_catalog, software_catalog TO uad_catalog_reader;
GRANT SELECT ON hardware_catalog.hardware_products, software_catalog.software_releases TO uad_catalog_reader;

-- Application: compatibility migration-runner reader stand-in (USAGE only, never CREATE).
GRANT USAGE ON SCHEMA user_data, hardware_catalog, software_catalog TO uad_app_reader;

-- Backup: read-only coverage across all three schemas; zero writes, zero DDL.
GRANT USAGE ON SCHEMA user_data, hardware_catalog, software_catalog TO uad_backup_reader;
GRANT SELECT ON ALL TABLES IN SCHEMA user_data, hardware_catalog, software_catalog TO uad_backup_reader;
GRANT SELECT ON ALL SEQUENCES IN SCHEMA user_data, hardware_catalog, software_catalog TO uad_backup_reader;

RESET ROLE;
