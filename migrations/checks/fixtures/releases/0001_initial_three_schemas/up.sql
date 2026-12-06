-- Initial N-1 three-schema fixture baseline for migration journal gating.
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
    CONSTRAINT observations_confidence_needs_catalog CHECK (catalog_id IS NOT NULL OR match_confidence IS NULL),
    FOREIGN KEY (envelope_id, tenant_id) REFERENCES user_data.raw_envelopes (envelope_id, tenant_id),
    FOREIGN KEY (device_id, tenant_id) REFERENCES user_data.devices (device_id, tenant_id)
);

CREATE TABLE IF NOT EXISTS user_data.device_labels (
    device_id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL REFERENCES user_data.tenants (tenant_id),
    label text NOT NULL,
    FOREIGN KEY (device_id, tenant_id) REFERENCES user_data.devices (device_id, tenant_id)
);

CREATE TABLE IF NOT EXISTS user_data.quarantined_rows (
    quarantine_id uuid PRIMARY KEY,
    tenant_id uuid NULL,
    source_id text NULL,
    source_record_id text NULL,
    quarantine_reason text NOT NULL,
    payload_sha256 char(64) NOT NULL,
    raw_payload jsonb NOT NULL,
    quarantined_at timestamptz NOT NULL DEFAULT now()
);

ALTER TABLE user_data.tenants ENABLE ROW LEVEL SECURITY;
ALTER TABLE user_data.tenants FORCE ROW LEVEL SECURITY;
ALTER TABLE user_data.devices ENABLE ROW LEVEL SECURITY;
ALTER TABLE user_data.devices FORCE ROW LEVEL SECURITY;
ALTER TABLE user_data.raw_envelopes ENABLE ROW LEVEL SECURITY;
ALTER TABLE user_data.raw_envelopes FORCE ROW LEVEL SECURITY;
ALTER TABLE user_data.observations ENABLE ROW LEVEL SECURITY;
ALTER TABLE user_data.observations FORCE ROW LEVEL SECURITY;
ALTER TABLE user_data.device_labels ENABLE ROW LEVEL SECURITY;
ALTER TABLE user_data.device_labels FORCE ROW LEVEL SECURITY;
ALTER TABLE user_data.quarantined_rows ENABLE ROW LEVEL SECURITY;
ALTER TABLE user_data.quarantined_rows FORCE ROW LEVEL SECURITY;

GRANT SELECT ON user_data.device_labels TO uad_app_reader;

CREATE TABLE IF NOT EXISTS hardware_catalog.hardware_products (
    product_id uuid PRIMARY KEY,
    manufacturer text NOT NULL,
    model_name text NOT NULL,
    specs jsonb NOT NULL DEFAULT '{}'::jsonb,
    CONSTRAINT hardware_products_specs_object CHECK (jsonb_typeof(specs) = 'object'),
    CONSTRAINT hardware_products_no_unit_data CHECK (NOT jsonb_path_exists(specs,
        'lax $.** ? (exists(@.serial_number) || exists(@.device_id) || exists(@.tenant_id) || exists(@.raw_payload))'))
);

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
