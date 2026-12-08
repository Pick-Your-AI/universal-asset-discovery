-- Storage ownership and access roles for UAD-E14-WP01-T01 (#1014). Target: PostgreSQL 16.
-- Exactly three logical schemas: user_data, hardware_catalog, software_catalog.
-- Apply as a superuser in one transaction (psql --single-transaction -v ON_ERROR_STOP=1).
-- Rollback: storage_rollback.sql. Access matrix: access_matrix.json (the GRANTs
-- below must equal it; verify_storage.py checks this statically and live).
--
-- uad_migrator owns the schemas and every object. All roles are NOLOGIN groups:
-- services log in as their own login roles that are granted one of them.
-- Tenant scope comes from the session setting uad.tenant_id; when it is unset
-- or empty, policies match no rows.

-- ---------------------------------------------------------------------------
-- 1. Roles (cluster-wide, created only when absent)
-- ---------------------------------------------------------------------------
DO $$
DECLARE
    role_name text;
BEGIN
    -- Migration owner: owns all DDL; BYPASSRLS so backfills see every tenant.
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'uad_migrator') THEN
        CREATE ROLE uad_migrator NOLOGIN BYPASSRLS;
    END IF;
    FOREACH role_name IN ARRAY ARRAY[
        'uad_ingest_writer',
        'uad_tenant_reader',
        'uad_raw_envelope_reader',
        'uad_hw_catalog_writer',
        'uad_sw_catalog_writer',
        'uad_catalog_reader'
    ] LOOP
        IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = role_name) THEN
            EXECUTE format('CREATE ROLE %I NOLOGIN', role_name);
        END IF;
    END LOOP;
END $$;

-- ---------------------------------------------------------------------------
-- 2. Schemas
-- ---------------------------------------------------------------------------
CREATE SCHEMA user_data AUTHORIZATION uad_migrator;
CREATE SCHEMA hardware_catalog AUTHORIZATION uad_migrator;
CREATE SCHEMA software_catalog AUTHORIZATION uad_migrator;

REVOKE ALL ON SCHEMA user_data FROM PUBLIC;
REVOKE ALL ON SCHEMA hardware_catalog FROM PUBLIC;
REVOKE ALL ON SCHEMA software_catalog FROM PUBLIC;

COMMENT ON SCHEMA user_data IS 'Private tenant, device, raw envelope and observation records.';
COMMENT ON SCHEMA hardware_catalog IS 'Hardware products only: no unit serials, device IDs, tenant IDs or raw payloads.';
COMMENT ON SCHEMA software_catalog IS 'Software releases only: no installations, device IDs, tenant IDs or raw payloads.';

-- Everything below is created and granted by the owner, so uad_migrator owns it.
SET LOCAL ROLE uad_migrator;

-- ---------------------------------------------------------------------------
-- 3. user_data
-- ---------------------------------------------------------------------------
CREATE TABLE user_data.tenants (
    tenant_id uuid PRIMARY KEY,
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE user_data.devices (
    device_id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL REFERENCES user_data.tenants (tenant_id),
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (device_id, tenant_id)
);

-- Immutable source fact, kept as received. Encryption at rest is not part
-- of this migration.
CREATE TABLE user_data.raw_envelopes (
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

-- One normalized observation per envelope (observation envelope v1).
CREATE TABLE user_data.observations (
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
    -- Stable hardware or software catalog ID. Not a foreign key: resolution
    -- across schemas needs explicit authorization (ADR 0001).
    catalog_id uuid NULL,
    match_confidence numeric NULL CHECK (match_confidence BETWEEN 0 AND 1),
    quality_state text NULL CHECK (quality_state IN ('observed', 'partial', 'unknown', 'conflicting')),
    quality_reasons text[] NOT NULL DEFAULT '{}',
    CONSTRAINT observations_confidence_needs_catalog
        CHECK (catalog_id IS NOT NULL OR match_confidence IS NULL),
    FOREIGN KEY (envelope_id, tenant_id) REFERENCES user_data.raw_envelopes (envelope_id, tenant_id),
    FOREIGN KEY (device_id, tenant_id) REFERENCES user_data.devices (device_id, tenant_id)
);

-- Who may see a device: the subject-to-device mapping that scopes raw exports
-- (fail-closed: no active association means no raw rows).
CREATE TABLE user_data.tenant_members (
    tenant_id uuid NOT NULL REFERENCES user_data.tenants (tenant_id),
    member_id uuid NOT NULL,
    role text NOT NULL CHECK (role IN ('owner', 'admin', 'member')),
    effective_from timestamptz NOT NULL,
    effective_to timestamptz NULL CHECK (effective_to IS NULL OR effective_to > effective_from),
    PRIMARY KEY (tenant_id, member_id)
);

CREATE TABLE user_data.device_associations (
    tenant_id uuid NOT NULL,
    association_id uuid NOT NULL,
    member_id uuid NOT NULL,
    device_id uuid NOT NULL,
    role text NOT NULL CHECK (role IN ('primary_user', 'shared_user', 'administrator')),
    effective_from timestamptz NOT NULL,
    effective_to timestamptz NULL CHECK (effective_to IS NULL OR effective_to > effective_from),
    PRIMARY KEY (tenant_id, association_id),
    FOREIGN KEY (tenant_id, member_id) REFERENCES user_data.tenant_members (tenant_id, member_id),
    FOREIGN KEY (device_id, tenant_id) REFERENCES user_data.devices (device_id, tenant_id)
);

-- Tenant isolation. FORCE applies the policies to the table owner too.
-- Superusers and BYPASSRLS roles still bypass them.
ALTER TABLE user_data.tenants ENABLE ROW LEVEL SECURITY;
ALTER TABLE user_data.tenants FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON user_data.tenants
    USING (tenant_id = NULLIF(current_setting('uad.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('uad.tenant_id', true), '')::uuid);

ALTER TABLE user_data.devices ENABLE ROW LEVEL SECURITY;
ALTER TABLE user_data.devices FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON user_data.devices
    USING (tenant_id = NULLIF(current_setting('uad.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('uad.tenant_id', true), '')::uuid);

ALTER TABLE user_data.raw_envelopes ENABLE ROW LEVEL SECURITY;
ALTER TABLE user_data.raw_envelopes FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON user_data.raw_envelopes
    USING (tenant_id = NULLIF(current_setting('uad.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('uad.tenant_id', true), '')::uuid);

ALTER TABLE user_data.observations ENABLE ROW LEVEL SECURITY;
ALTER TABLE user_data.observations FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON user_data.observations
    USING (tenant_id = NULLIF(current_setting('uad.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('uad.tenant_id', true), '')::uuid);

ALTER TABLE user_data.tenant_members ENABLE ROW LEVEL SECURITY;
ALTER TABLE user_data.tenant_members FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON user_data.tenant_members
    USING (tenant_id = NULLIF(current_setting('uad.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('uad.tenant_id', true), '')::uuid);

ALTER TABLE user_data.device_associations ENABLE ROW LEVEL SECURITY;
ALTER TABLE user_data.device_associations FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON user_data.device_associations
    USING (tenant_id = NULLIF(current_setting('uad.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('uad.tenant_id', true), '')::uuid);

-- ---------------------------------------------------------------------------
-- 4. hardware_catalog and software_catalog: products, never units
-- ---------------------------------------------------------------------------
-- The CHECK rejects the forbidden keys at any depth of the JSON document.
CREATE TABLE hardware_catalog.hardware_products (
    product_id uuid PRIMARY KEY,
    manufacturer text NOT NULL,
    model_name text NOT NULL,
    specs jsonb NOT NULL DEFAULT '{}'::jsonb,
    CONSTRAINT hardware_products_specs_object CHECK (jsonb_typeof(specs) = 'object'),
    CONSTRAINT hardware_products_no_unit_data CHECK (NOT jsonb_path_exists(specs,
        'lax $.** ? (exists(@.serial_number) || exists(@.device_id) || exists(@.tenant_id) || exists(@.raw_payload))'))
);

CREATE TABLE software_catalog.software_releases (
    release_id uuid PRIMARY KEY,
    publisher text NOT NULL,
    product_name text NOT NULL,
    version text NOT NULL,
    metadata jsonb NOT NULL DEFAULT '{}'::jsonb,
    CONSTRAINT software_releases_metadata_object CHECK (jsonb_typeof(metadata) = 'object'),
    CONSTRAINT software_releases_no_unit_data CHECK (NOT jsonb_path_exists(metadata,
        'lax $.** ? (exists(@.serial_number) || exists(@.device_id) || exists(@.tenant_id) || exists(@.raw_payload))'))
);

-- ---------------------------------------------------------------------------
-- 5. Grants (least privilege; nothing is granted that is not listed here)
-- ---------------------------------------------------------------------------
-- Ingest: write tenant-scoped intake rows only; no reads, no catalog access.
GRANT USAGE ON SCHEMA user_data TO uad_ingest_writer;
GRANT INSERT ON user_data.devices, user_data.raw_envelopes, user_data.observations TO uad_ingest_writer;

-- Tenant API: read devices and observations of its tenant, read catalogs;
-- no raw envelopes.
GRANT USAGE ON SCHEMA user_data, hardware_catalog, software_catalog TO uad_tenant_reader;
GRANT SELECT ON user_data.devices, user_data.observations TO uad_tenant_reader;
GRANT SELECT ON hardware_catalog.hardware_products, software_catalog.software_releases TO uad_tenant_reader;

-- Authorized replay or export of raw envelopes, still tenant-scoped by RLS.
-- Subject scoping: the raw export resolves the subject's device associations
-- before it may read any envelope (fail-closed when none exist).
GRANT USAGE ON SCHEMA user_data TO uad_raw_envelope_reader;
GRANT SELECT ON user_data.raw_envelopes TO uad_raw_envelope_reader;
GRANT SELECT ON user_data.device_associations, user_data.tenant_members TO uad_raw_envelope_reader;

-- Catalog writers: one catalog each, no user_data.
GRANT USAGE ON SCHEMA hardware_catalog TO uad_hw_catalog_writer;
GRANT SELECT, INSERT, UPDATE ON hardware_catalog.hardware_products TO uad_hw_catalog_writer;

GRANT USAGE ON SCHEMA software_catalog TO uad_sw_catalog_writer;
GRANT SELECT, INSERT, UPDATE ON software_catalog.software_releases TO uad_sw_catalog_writer;

-- Catalog reader: both catalogs read-only, no user_data.
GRANT USAGE ON SCHEMA hardware_catalog, software_catalog TO uad_catalog_reader;
GRANT SELECT ON hardware_catalog.hardware_products, software_catalog.software_releases TO uad_catalog_reader;

RESET ROLE;
