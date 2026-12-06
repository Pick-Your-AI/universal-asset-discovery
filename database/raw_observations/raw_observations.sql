-- Raw observation envelopes for UAD-E14-WP12-T01 (#1025). Target: PostgreSQL 16.
-- Not yet numbered: it joins the migration sequence when the base user_data
-- migration lands. Apply as a superuser in one transaction
-- (psql --single-transaction -v ON_ERROR_STOP=1). Rollback: raw_observations_rollback.sql.
--
-- The database stores ciphertext and metadata only. Encryption and digest
-- sealing happen in the user-data service before INSERT (raw_observations.py).

CREATE SCHEMA IF NOT EXISTS user_data;
REVOKE ALL ON SCHEMA user_data FROM PUBLIC;

DO $$
DECLARE
    role_name text;
BEGIN
    FOREACH role_name IN ARRAY ARRAY['uad_raw_writer', 'uad_raw_reader', 'uad_raw_redactor'] LOOP
        IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = role_name) THEN
            EXECUTE format('CREATE ROLE %I NOLOGIN', role_name);
        END IF;
    END LOOP;
END $$;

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
    -- Plaintext size. 1048576 is a provisional bound (contract section 6).
    payload_size integer NOT NULL CHECK (payload_size BETWEEN 1 AND 1048576),
    payload_sha256 char(64) NOT NULL CHECK (payload_sha256 ~ '^[0-9a-f]{64}$'),
    cipher_suite text NOT NULL CHECK (length(cipher_suite) >= 1),
    key_id text NOT NULL CHECK (length(key_id) >= 1),
    nonce bytea NOT NULL,
    storage_backend text NOT NULL CHECK (storage_backend IN ('postgres_inline', 'object_store')),
    -- Ciphertext includes the authentication tag; 4096 bytes of room for it.
    ciphertext bytea NULL CHECK (octet_length(ciphertext) <= 1048576 + 4096),
    object_uri text NULL,
    sealed_at timestamptz NOT NULL DEFAULT now(),
    redacted_at timestamptz NULL,
    redaction_reason text NULL,
    UNIQUE (tenant_id, source_id, source_record_id),
    CONSTRAINT raw_observations_storage CHECK (
        (redacted_at IS NULL AND storage_backend = 'postgres_inline' AND ciphertext IS NOT NULL AND object_uri IS NULL)
        OR (redacted_at IS NULL AND storage_backend = 'object_store' AND ciphertext IS NULL AND object_uri IS NOT NULL)
        OR (redacted_at IS NOT NULL AND ciphertext IS NULL AND object_uri IS NULL
            AND length(redaction_reason) >= 1)
    )
);

-- Append-only: no DELETE or TRUNCATE, and no UPDATE except redaction through
-- user_data.redact_raw_observation, which may only clear the ciphertext or
-- object URI and set redacted_at and redaction_reason.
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

-- Redaction hook for retention and deletion, scoped to the session tenant.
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

GRANT USAGE ON SCHEMA user_data TO uad_raw_writer, uad_raw_reader, uad_raw_redactor;
GRANT INSERT ON user_data.raw_observations TO uad_raw_writer;
GRANT SELECT ON user_data.raw_observations TO uad_raw_reader;
GRANT EXECUTE ON FUNCTION user_data.redact_raw_observation(uuid, text) TO uad_raw_redactor;
