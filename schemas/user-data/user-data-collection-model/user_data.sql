-- UAD-E02-WP03-T01 (#237): user_data collection model, PostgreSQL 16. Synthetic contract, version 1.0.0.
-- Tenant-scoped keys: every primary key starts with tenant_id, and every foreign key inside
-- user_data carries tenant_id, so a row cannot point into another tenant.
-- Catalog IDs are stored without a foreign key: no cross-schema foreign keys (#235 contract).
-- The table section between the pg-only blocks is also valid SQLite; the tests run it there.

-- pg-only:begin
CREATE SCHEMA IF NOT EXISTS user_data;
SET search_path TO user_data;
-- pg-only:end

CREATE TABLE tenant (
    tenant_id uuid NOT NULL,
    display_name text NOT NULL,
    created_at timestamptz NOT NULL,
    PRIMARY KEY (tenant_id)
);

CREATE TABLE tenant_member (
    tenant_id uuid NOT NULL,
    member_id uuid NOT NULL,
    role text NOT NULL CHECK (role IN ('owner', 'admin', 'member')),
    effective_from timestamptz NOT NULL,
    effective_to timestamptz,
    PRIMARY KEY (tenant_id, member_id),
    FOREIGN KEY (tenant_id) REFERENCES tenant (tenant_id),
    CHECK (effective_to IS NULL OR effective_to > effective_from)
);

CREATE TABLE device (
    tenant_id uuid NOT NULL,
    device_id uuid NOT NULL,
    registered_at timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, device_id),
    UNIQUE (device_id),
    FOREIGN KEY (tenant_id) REFERENCES tenant (tenant_id)
);

CREATE TABLE device_association (
    tenant_id uuid NOT NULL,
    association_id uuid NOT NULL,
    member_id uuid NOT NULL,
    device_id uuid NOT NULL,
    role text NOT NULL CHECK (role IN ('primary_user', 'shared_user', 'administrator')),
    effective_from timestamptz NOT NULL,
    effective_to timestamptz,
    PRIMARY KEY (tenant_id, association_id),
    FOREIGN KEY (tenant_id, member_id) REFERENCES tenant_member (tenant_id, member_id),
    FOREIGN KEY (tenant_id, device_id) REFERENCES device (tenant_id, device_id),
    CHECK (effective_to IS NULL OR effective_to > effective_from)
);

CREATE TABLE software_installation_observation (
    tenant_id uuid NOT NULL,
    observation_id uuid NOT NULL,
    device_id uuid NOT NULL,
    source_id uuid NOT NULL,
    source_record_id text NOT NULL,
    observed_at timestamptz NOT NULL,
    ingested_at timestamptz NOT NULL,
    collector_version text NOT NULL,
    schema_version text NOT NULL,
    raw_value jsonb NOT NULL,
    normalized_value jsonb,
    software_catalog_id uuid,
    match_confidence numeric CHECK (match_confidence IS NULL OR (match_confidence >= 0 AND match_confidence <= 1)),
    PRIMARY KEY (tenant_id, observation_id),
    FOREIGN KEY (tenant_id, device_id) REFERENCES device (tenant_id, device_id),
    CHECK ((software_catalog_id IS NULL) = (match_confidence IS NULL))
);

CREATE TABLE consent_event (
    tenant_id uuid NOT NULL,
    consent_event_id uuid NOT NULL,
    member_id uuid NOT NULL,
    purpose text NOT NULL CHECK (purpose IN ('passive_discovery', 'compute_participation')),
    decision text NOT NULL CHECK (decision IN ('granted', 'revoked')),
    recorded_at timestamptz NOT NULL,
    supersedes_event_id uuid,
    PRIMARY KEY (tenant_id, consent_event_id),
    FOREIGN KEY (tenant_id, member_id) REFERENCES tenant_member (tenant_id, member_id),
    FOREIGN KEY (tenant_id, supersedes_event_id) REFERENCES consent_event (tenant_id, consent_event_id)
);

-- pg-only:begin
-- Consent history is append-only: a change is a new event, never an UPDATE or DELETE.
-- Authorized erasure is a separate lifecycle path (retention work), not this trigger.
CREATE FUNCTION reject_consent_rewrite() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'consent_event is append-only (%)', TG_OP;
END;
$$;
CREATE TRIGGER consent_event_append_only
    BEFORE UPDATE OR DELETE ON consent_event
    FOR EACH ROW EXECUTE FUNCTION reject_consent_rewrite();
CREATE TRIGGER consent_event_no_truncate
    BEFORE TRUNCATE ON consent_event
    FOR EACH STATEMENT EXECUTE FUNCTION reject_consent_rewrite();
-- pg-only:end
