-- 0005 (expand): Append-only encrypted raw observations and retention tables.
-- Consolidated from database/raw_observations/raw_observations.sql (#1025) and
-- database/retention/retention_schema.sql (#1081), fixing missing SET LOCAL ROLE uad_migrator
-- and adding the tenant-qualified device FK on user_data.raw_observations.

SET LOCAL ROLE uad_migrator;

-- ---------------------------------------------------------------------------
-- 1. Raw observations (encrypted ciphertext or object URI + redaction hook)
-- ---------------------------------------------------------------------------
CREATE TABLE user_data.raw_observations (
    envelope_id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL,
    device_id uuid NOT NULL,
    source_id uuid NOT NULL,
    source_record_id text NOT NULL CHECK (length(source_record_id) BETWEEN 1 AND 256),
    observed_at timestamptz NOT NULL,
    ingested_at timestamptz NOT NULL,
    collector_version text NOT NULL CHECK (length(collector_version) >= 1),
    schema_version text NOT NULL CHECK (length(schema_version) >= 1),
    content_type text NOT NULL CHECK (content_type = 'application/json'),
    payload_size integer NOT NULL CHECK (payload_size BETWEEN 1 AND 1048576),
    payload_sha256 char(64) NOT NULL CHECK (payload_sha256 ~ '^[0-9a-f]{64}$'),
    cipher_suite text NOT NULL CHECK (length(cipher_suite) >= 1),
    key_id text NOT NULL CHECK (length(key_id) >= 1),
    nonce bytea NOT NULL,
    storage_backend text NOT NULL CHECK (storage_backend IN ('postgres_inline', 'object_store')),
    ciphertext bytea NULL CHECK (octet_length(ciphertext) <= 1048576 + 4096),
    object_uri text NULL,
    sealed_at timestamptz NOT NULL DEFAULT now(),
    redacted_at timestamptz NULL,
    redaction_reason text NULL,
    UNIQUE (tenant_id, source_id, source_record_id),
    FOREIGN KEY (device_id, tenant_id) REFERENCES user_data.devices (device_id, tenant_id),
    CONSTRAINT raw_observations_storage CHECK (
        (redacted_at IS NULL AND storage_backend = 'postgres_inline' AND ciphertext IS NOT NULL AND object_uri IS NULL)
        OR (redacted_at IS NULL AND storage_backend = 'object_store' AND ciphertext IS NULL AND object_uri IS NOT NULL)
        OR (redacted_at IS NOT NULL AND ciphertext IS NULL AND object_uri IS NULL
            AND length(redaction_reason) >= 1)
    )
);

CREATE FUNCTION user_data.raw_observations_append_only() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'UPDATE'
       AND current_setting('uad.raw_redaction', true) = 'allow'
       AND OLD.redacted_at IS NULL AND NEW.redacted_at IS NOT NULL
       AND (to_jsonb(NEW) - ARRAY['ciphertext', 'object_uri', 'redacted_at', 'redaction_reason'])
         = (to_jsonb(OLD) - ARRAY['ciphertext', 'object_uri', 'redacted_at', 'redaction_reason']) THEN
        RETURN NEW;
    END IF;
    RAISE EXCEPTION 'user_data.raw_observations is append-only: % refused', TG_OP
        USING ERRCODE = 'insufficient_privilege';
END $$;

CREATE TRIGGER raw_observations_append_only
    BEFORE UPDATE OR DELETE ON user_data.raw_observations
    FOR EACH ROW EXECUTE FUNCTION user_data.raw_observations_append_only();
CREATE TRIGGER raw_observations_no_truncate
    BEFORE TRUNCATE ON user_data.raw_observations
    FOR EACH STATEMENT EXECUTE FUNCTION user_data.raw_observations_append_only();

CREATE FUNCTION user_data.redact_raw_observation(p_envelope_id uuid, p_reason text) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF p_reason IS NULL OR length(p_reason) = 0 THEN
        RAISE EXCEPTION 'a redaction reason is required' USING ERRCODE = 'invalid_parameter_value';
    END IF;
    PERFORM set_config('uad.raw_redaction', 'allow', true);
    UPDATE user_data.raw_observations
       SET ciphertext = NULL, object_uri = NULL, redacted_at = now(), redaction_reason = p_reason
     WHERE envelope_id = p_envelope_id
       AND tenant_id = NULLIF(current_setting('uad.tenant_id', true), '')::uuid
       AND redacted_at IS NULL;
    IF NOT FOUND THEN
        PERFORM set_config('uad.raw_redaction', '', true);
        RAISE EXCEPTION 'no unredacted envelope % in the session tenant', p_envelope_id
            USING ERRCODE = 'no_data_found';
    END IF;
    PERFORM set_config('uad.raw_redaction', '', true);
END $$;
REVOKE ALL ON FUNCTION user_data.redact_raw_observation(uuid, text) FROM PUBLIC;

ALTER TABLE user_data.raw_observations ENABLE ROW LEVEL SECURITY;
ALTER TABLE user_data.raw_observations FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON user_data.raw_observations
    USING (tenant_id = NULLIF(current_setting('uad.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('uad.tenant_id', true), '')::uuid);

-- ---------------------------------------------------------------------------
-- 2. Retention policies, consents, legal holds, tombstones, and audit counts
-- ---------------------------------------------------------------------------
CREATE TABLE user_data.retention_policies (
    tenant_id uuid NOT NULL,
    record_class text NOT NULL
        CHECK (record_class IN ('raw_data', 'projected_history', 'audit_logs', 'platform_backups')),
    ttl interval NOT NULL CHECK (ttl >= interval '0'),
    consent_grace interval NOT NULL DEFAULT interval '0' CHECK (consent_grace >= interval '0'),
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, record_class)
);

CREATE TABLE user_data.consents (
    consent_id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL,
    device_id uuid NULL,
    purpose text NOT NULL CHECK (length(purpose) >= 1),
    granted_at timestamptz NOT NULL,
    revoked_at timestamptz NULL CHECK (revoked_at IS NULL OR revoked_at >= granted_at)
);

CREATE TABLE user_data.legal_holds (
    hold_id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL,
    scope text NOT NULL CHECK (scope IN ('tenant', 'device', 'record')),
    target_id uuid NULL,
    reason text NOT NULL CHECK (length(reason) >= 1),
    placed_at timestamptz NOT NULL,
    released_at timestamptz NULL CHECK (released_at IS NULL OR released_at >= placed_at),
    CONSTRAINT legal_holds_target_matches_scope CHECK ((scope = 'tenant') = (target_id IS NULL))
);

CREATE TABLE user_data.retention_tombstones (
    tombstone_id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL,
    record_class text NOT NULL
        CHECK (record_class IN ('raw_data', 'projected_history', 'platform_backups')),
    record_id uuid NOT NULL,
    device_id uuid NULL,
    source_id uuid NULL,
    source_record_id text NULL,
    payload_sha256 char(64) NOT NULL CHECK (payload_sha256 ~ '^[0-9a-f]{64}$'),
    reason text NOT NULL CHECK (reason IN ('expired_ttl', 'expired_consent')),
    effective_at timestamptz NOT NULL,
    UNIQUE (tenant_id, record_id)
);

CREATE TABLE user_data.retention_audit_counts (
    run_id uuid NOT NULL,
    run_at timestamptz NOT NULL,
    tenant_id uuid NOT NULL,
    record_class text NOT NULL
        CHECK (record_class IN ('raw_data', 'projected_history', 'audit_logs', 'platform_backups')),
    action text NOT NULL CHECK (action IN ('retained', 'held', 'expired_ttl', 'expired_consent')),
    record_count integer NOT NULL CHECK (record_count >= 0),
    PRIMARY KEY (run_id, tenant_id, record_class, action)
);

ALTER TABLE user_data.retention_policies ENABLE ROW LEVEL SECURITY;
ALTER TABLE user_data.retention_policies FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON user_data.retention_policies
    USING (tenant_id = NULLIF(current_setting('uad.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('uad.tenant_id', true), '')::uuid);

ALTER TABLE user_data.consents ENABLE ROW LEVEL SECURITY;
ALTER TABLE user_data.consents FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON user_data.consents
    USING (tenant_id = NULLIF(current_setting('uad.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('uad.tenant_id', true), '')::uuid);

ALTER TABLE user_data.legal_holds ENABLE ROW LEVEL SECURITY;
ALTER TABLE user_data.legal_holds FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON user_data.legal_holds
    USING (tenant_id = NULLIF(current_setting('uad.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('uad.tenant_id', true), '')::uuid);

ALTER TABLE user_data.retention_tombstones ENABLE ROW LEVEL SECURITY;
ALTER TABLE user_data.retention_tombstones FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON user_data.retention_tombstones
    USING (tenant_id = NULLIF(current_setting('uad.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('uad.tenant_id', true), '')::uuid);

ALTER TABLE user_data.retention_audit_counts ENABLE ROW LEVEL SECURITY;
ALTER TABLE user_data.retention_audit_counts FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON user_data.retention_audit_counts
    USING (tenant_id = NULLIF(current_setting('uad.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('uad.tenant_id', true), '')::uuid);

-- ---------------------------------------------------------------------------
-- 3. Least-privilege grants
-- ---------------------------------------------------------------------------
GRANT USAGE ON SCHEMA user_data TO uad_raw_writer, uad_raw_reader, uad_raw_redactor, uad_retention_worker;
GRANT INSERT ON user_data.raw_observations TO uad_raw_writer;
GRANT SELECT ON user_data.raw_observations TO uad_raw_reader;
GRANT EXECUTE ON FUNCTION user_data.redact_raw_observation(uuid, text) TO uad_raw_redactor;

GRANT SELECT ON user_data.retention_policies, user_data.consents, user_data.legal_holds TO uad_retention_worker;
GRANT SELECT, INSERT ON user_data.retention_tombstones, user_data.retention_audit_counts TO uad_retention_worker;

RESET ROLE;
