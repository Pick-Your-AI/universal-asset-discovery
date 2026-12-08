-- 0001 (expand): Core storage tables, forced RLS, and base least-privilege grants.
-- Consolidated from database/architecture/storage/storage.sql (#1014).
-- Retains hardware_catalog.hardware_products and software_catalog.software_releases
-- through the expand phase for verifier and access_matrix compatibility.

SET LOCAL ROLE uad_migrator;

-- ---------------------------------------------------------------------------
-- 1. user_data core tables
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

-- ---------------------------------------------------------------------------
-- 2. Expand-phase catalog placeholders (dropped only in 0013+ contract)
-- ---------------------------------------------------------------------------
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
-- 3. Least-privilege grants (access_matrix.json parity)
-- ---------------------------------------------------------------------------
GRANT USAGE ON SCHEMA user_data TO uad_ingest_writer;
GRANT INSERT ON user_data.devices, user_data.raw_envelopes, user_data.observations TO uad_ingest_writer;

GRANT USAGE ON SCHEMA user_data, hardware_catalog, software_catalog TO uad_tenant_reader;
GRANT SELECT ON user_data.devices, user_data.observations TO uad_tenant_reader;
GRANT SELECT ON hardware_catalog.hardware_products, software_catalog.software_releases TO uad_tenant_reader;

GRANT USAGE ON SCHEMA user_data TO uad_raw_envelope_reader;
GRANT SELECT ON user_data.raw_envelopes TO uad_raw_envelope_reader;

GRANT USAGE ON SCHEMA hardware_catalog TO uad_hw_catalog_writer;
GRANT SELECT, INSERT, UPDATE ON hardware_catalog.hardware_products TO uad_hw_catalog_writer;

GRANT USAGE ON SCHEMA software_catalog TO uad_sw_catalog_writer;
GRANT SELECT, INSERT, UPDATE ON software_catalog.software_releases TO uad_sw_catalog_writer;

GRANT USAGE ON SCHEMA hardware_catalog, software_catalog TO uad_catalog_reader;
GRANT SELECT ON hardware_catalog.hardware_products, software_catalog.software_releases TO uad_catalog_reader;

RESET ROLE;
