-- 0002 (expand): Tenant-side user_data domain tables and append-only guards.
-- Consolidated from database/user_data/tables/user_data_tables.sql (#1015).

SET LOCAL ROLE uad_migrator;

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

CREATE TABLE user_data.device_lifecycle_events (
    tenant_id uuid NOT NULL,
    event_id uuid NOT NULL,
    device_id uuid NOT NULL,
    event text NOT NULL CHECK (event IN ('enrolled', 'credential_revoked', 'transferred_out', 'retired')),
    occurred_at timestamptz NOT NULL,
    reason text NULL,
    PRIMARY KEY (tenant_id, event_id),
    FOREIGN KEY (device_id, tenant_id) REFERENCES user_data.devices (device_id, tenant_id)
);

CREATE TABLE user_data.device_identifiers (
    tenant_id uuid NOT NULL,
    device_id uuid NOT NULL,
    namespace text NOT NULL CHECK (namespace ~ '^[a-z][a-z0-9_.-]{0,63}$'),
    identifier text NOT NULL CHECK (length(identifier) BETWEEN 1 AND 256),
    source_id uuid NOT NULL,
    first_seen_at timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, namespace, identifier),
    FOREIGN KEY (device_id, tenant_id) REFERENCES user_data.devices (device_id, tenant_id)
);

CREATE TABLE user_data.device_variables (
    tenant_id uuid NOT NULL,
    variable_event_id uuid NOT NULL,
    device_id uuid NOT NULL,
    name text NOT NULL CHECK (name ~ '^[a-z][a-z0-9_.]{0,127}$'),
    value jsonb NOT NULL,
    envelope_id uuid NOT NULL,
    observed_at timestamptz NULL,
    ingested_at timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, variable_event_id),
    FOREIGN KEY (device_id, tenant_id) REFERENCES user_data.devices (device_id, tenant_id),
    FOREIGN KEY (envelope_id, tenant_id) REFERENCES user_data.raw_envelopes (envelope_id, tenant_id)
);

CREATE TABLE user_data.software_installations (
    tenant_id uuid NOT NULL,
    installation_id uuid NOT NULL,
    device_id uuid NOT NULL,
    envelope_id uuid NOT NULL,
    source_id uuid NOT NULL,
    source_record_id text NOT NULL CHECK (length(source_record_id) BETWEEN 1 AND 256),
    observed_at timestamptz NULL,
    ingested_at timestamptz NOT NULL,
    collector_version text NOT NULL CHECK (length(collector_version) >= 1),
    schema_version text NOT NULL CHECK (length(schema_version) >= 1),
    normalized_value jsonb NOT NULL,
    software_catalog_id uuid NULL,
    match_confidence numeric NULL CHECK (match_confidence BETWEEN 0 AND 1),
    PRIMARY KEY (tenant_id, installation_id),
    CONSTRAINT software_installations_catalog_pair CHECK ((software_catalog_id IS NULL) = (match_confidence IS NULL)),
    FOREIGN KEY (device_id, tenant_id) REFERENCES user_data.devices (device_id, tenant_id),
    FOREIGN KEY (envelope_id, tenant_id) REFERENCES user_data.raw_envelopes (envelope_id, tenant_id)
);

CREATE TABLE user_data.consent_events (
    tenant_id uuid NOT NULL,
    consent_event_id uuid NOT NULL,
    member_id uuid NOT NULL,
    purpose text NOT NULL CHECK (purpose IN ('passive_discovery', 'compute_participation')),
    decision text NOT NULL CHECK (decision IN ('granted', 'revoked')),
    recorded_at timestamptz NOT NULL,
    supersedes_event_id uuid NULL,
    PRIMARY KEY (tenant_id, consent_event_id),
    FOREIGN KEY (tenant_id, member_id) REFERENCES user_data.tenant_members (tenant_id, member_id),
    FOREIGN KEY (tenant_id, supersedes_event_id) REFERENCES user_data.consent_events (tenant_id, consent_event_id)
);

CREATE FUNCTION user_data.reject_history_rewrite() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION '%.% is append-only: % refused', TG_TABLE_SCHEMA, TG_TABLE_NAME, TG_OP
        USING ERRCODE = 'insufficient_privilege';
END $$;

DO $$
DECLARE
    t text;
BEGIN
    FOREACH t IN ARRAY ARRAY['consent_events', 'device_lifecycle_events', 'device_identifiers',
                             'device_variables', 'software_installations'] LOOP
        EXECUTE format('CREATE TRIGGER %I BEFORE UPDATE OR DELETE ON user_data.%I '
                       'FOR EACH ROW EXECUTE FUNCTION user_data.reject_history_rewrite()', t || '_append_only', t);
        EXECUTE format('CREATE TRIGGER %I BEFORE UPDATE OR DELETE ON user_data.%I '
                       'FOR EACH STATEMENT EXECUTE FUNCTION user_data.reject_history_rewrite()', t || '_append_only_stmt', t);
        EXECUTE format('CREATE TRIGGER %I BEFORE TRUNCATE ON user_data.%I '
                       'FOR EACH STATEMENT EXECUTE FUNCTION user_data.reject_history_rewrite()', t || '_no_truncate', t);
    END LOOP;
    FOREACH t IN ARRAY ARRAY['tenant_members', 'device_associations', 'device_lifecycle_events',
                             'device_identifiers', 'device_variables', 'software_installations',
                             'consent_events'] LOOP
        EXECUTE format('ALTER TABLE user_data.%I ENABLE ROW LEVEL SECURITY', t);
        EXECUTE format('ALTER TABLE user_data.%I FORCE ROW LEVEL SECURITY', t);
        EXECUTE format('CREATE POLICY tenant_isolation ON user_data.%I '
                       'USING (tenant_id = NULLIF(current_setting(''uad.tenant_id'', true), '''')::uuid) '
                       'WITH CHECK (tenant_id = NULLIF(current_setting(''uad.tenant_id'', true), '''')::uuid)', t);
    END LOOP;
END $$;

GRANT INSERT ON user_data.device_identifiers, user_data.device_variables, user_data.software_installations
    TO uad_ingest_writer;
GRANT SELECT ON user_data.tenant_members, user_data.device_associations, user_data.device_lifecycle_events,
    user_data.device_identifiers, user_data.device_variables, user_data.software_installations,
    user_data.consent_events TO uad_tenant_reader;
-- The raw export resolves the exporting subject's device associations before it
-- reads any raw row (fail-closed: no active association means no export).
GRANT SELECT ON user_data.tenant_members, user_data.device_associations TO uad_raw_envelope_reader;

RESET ROLE;
