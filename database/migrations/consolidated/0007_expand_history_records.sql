-- 0007 (expand): Time-versioned bitemporal observation history.
-- Consolidated from database/history/records/history_records.sql (#1021).
-- The covering observation_history_device_order_idx (#1023) is created in 0010.

SET LOCAL ROLE uad_migrator;

CREATE TABLE user_data.observation_history (
    tenant_id uuid NOT NULL,
    history_id uuid NOT NULL,
    device_id uuid NOT NULL,
    attribute text NOT NULL CHECK (attribute ~ '^[a-z][a-z0-9_.]{0,127}$'),
    source_id uuid NOT NULL,
    source_record_id text NOT NULL CHECK (length(source_record_id) BETWEEN 1 AND 256),
    revision integer NOT NULL CHECK (revision >= 1),
    supersedes_history_id uuid NULL,
    envelope_id uuid NOT NULL,
    observed_at timestamptz NULL,
    ingested_at timestamptz NOT NULL,
    value jsonb NOT NULL,
    collector_version text NOT NULL CHECK (length(collector_version) >= 1),
    schema_version text NOT NULL CHECK (length(schema_version) >= 1),
    PRIMARY KEY (tenant_id, history_id),
    CONSTRAINT observation_history_revision_key
        UNIQUE (tenant_id, source_id, source_record_id, attribute, revision),
    CONSTRAINT observation_history_first_revision_supersedes_nothing
        CHECK ((revision = 1) = (supersedes_history_id IS NULL)),
    CONSTRAINT observation_history_observed_at_finite CHECK (observed_at IS NULL OR isfinite(observed_at)),
    CONSTRAINT observation_history_ingested_at_finite CHECK (isfinite(ingested_at)),
    FOREIGN KEY (device_id, tenant_id) REFERENCES user_data.devices (device_id, tenant_id),
    FOREIGN KEY (envelope_id, tenant_id) REFERENCES user_data.raw_envelopes (envelope_id, tenant_id),
    FOREIGN KEY (tenant_id, supersedes_history_id) REFERENCES user_data.observation_history (tenant_id, history_id)
);

CREATE FUNCTION user_data.check_history_supersession() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    prior user_data.observation_history;
BEGIN
    IF NEW.supersedes_history_id IS NULL THEN
        RETURN NEW;
    END IF;
    SELECT * INTO prior FROM user_data.observation_history
     WHERE tenant_id = NEW.tenant_id AND history_id = NEW.supersedes_history_id;
    IF NOT FOUND THEN
        RETURN NEW;
    END IF;
    IF (prior.source_id, prior.source_record_id, prior.attribute, prior.device_id)
       IS DISTINCT FROM (NEW.source_id, NEW.source_record_id, NEW.attribute, NEW.device_id) THEN
        RAISE EXCEPTION 'history: a revision may only supersede the same source record, attribute and device'
            USING ERRCODE = 'check_violation';
    END IF;
    IF NEW.revision <> prior.revision + 1 THEN
        RAISE EXCEPTION 'history: revision % does not follow revision %', NEW.revision, prior.revision
            USING ERRCODE = 'check_violation';
    END IF;
    IF NEW.ingested_at < prior.ingested_at THEN
        RAISE EXCEPTION 'history: revision % was ingested before the revision it supersedes', NEW.revision
            USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END $$;
-- Trigger functions need no EXECUTE grant for trigger firing, so keep PUBLIC out.
REVOKE ALL ON FUNCTION user_data.check_history_supersession() FROM PUBLIC;

CREATE TRIGGER observation_history_supersession BEFORE INSERT ON user_data.observation_history
    FOR EACH ROW EXECUTE FUNCTION user_data.check_history_supersession();
CREATE TRIGGER observation_history_append_only BEFORE UPDATE OR DELETE ON user_data.observation_history
    FOR EACH ROW EXECUTE FUNCTION user_data.reject_history_rewrite();
CREATE TRIGGER observation_history_no_truncate BEFORE TRUNCATE ON user_data.observation_history
    FOR EACH STATEMENT EXECUTE FUNCTION user_data.reject_history_rewrite();

ALTER TABLE user_data.observation_history ENABLE ROW LEVEL SECURITY;
ALTER TABLE user_data.observation_history FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON user_data.observation_history
    USING (tenant_id = NULLIF(current_setting('uad.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('uad.tenant_id', true), '')::uuid);

CREATE VIEW user_data.observation_history_ordered WITH (security_invoker = true) AS
SELECT h.*, row_number() OVER (
           PARTITION BY h.tenant_id, h.device_id
           ORDER BY h.observed_at ASC NULLS LAST, h.ingested_at, h.source_id, h.source_record_id, h.attribute, h.revision
       ) AS position,
       NOT EXISTS (SELECT 1 FROM user_data.observation_history n
                    WHERE n.tenant_id = h.tenant_id AND n.supersedes_history_id = h.history_id) AS is_current
  FROM user_data.observation_history h;

CREATE FUNCTION user_data.observation_history_as_of(p_tenant uuid, p_device uuid, valid_at timestamptz,
                                                    known_at timestamptz)
RETURNS SETOF user_data.observation_history
LANGUAGE sql STABLE SECURITY INVOKER AS $$
    SELECT k.* FROM (
        SELECT DISTINCT ON (h.source_id, h.source_record_id, h.attribute) h.*
          FROM user_data.observation_history h
         WHERE h.tenant_id = p_tenant AND h.device_id = p_device AND h.ingested_at <= known_at
         ORDER BY h.source_id, h.source_record_id, h.attribute, h.revision DESC
    ) k
     WHERE k.observed_at <= valid_at
     ORDER BY k.observed_at, k.ingested_at, k.source_id, k.source_record_id, k.attribute, k.revision
$$;

GRANT INSERT ON user_data.observation_history TO uad_ingest_writer;
GRANT SELECT ON user_data.observation_history, user_data.observation_history_ordered TO uad_tenant_reader;
GRANT EXECUTE ON FUNCTION user_data.observation_history_as_of(uuid, uuid, timestamptz, timestamptz) TO uad_tenant_reader;

RESET ROLE;
