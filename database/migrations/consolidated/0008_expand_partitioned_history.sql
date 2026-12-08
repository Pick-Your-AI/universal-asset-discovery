-- 0008 (expand): Bounded monthly partitioned observation history + initial seed partitions.
-- Consolidated from database/partition/observations/partition_observations.sql (#1022).

SET LOCAL ROLE uad_migrator;

CREATE TABLE user_data.observation_history_monthly (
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
    late boolean GENERATED ALWAYS AS (
        observed_at IS NULL
        OR ingested_at - observed_at > interval '7 days'
        OR observed_at - ingested_at > interval '1 day') STORED,
    PRIMARY KEY (tenant_id, history_id, ingested_at),
    CONSTRAINT observation_history_monthly_first_revision_supersedes_nothing
        CHECK ((revision = 1) = (supersedes_history_id IS NULL)),
    CONSTRAINT observation_history_monthly_observed_at_finite CHECK (observed_at IS NULL OR isfinite(observed_at)),
    CONSTRAINT observation_history_monthly_ingested_at_finite CHECK (isfinite(ingested_at)),
    CONSTRAINT observation_history_monthly_ingested_at_bounded CHECK (ingested_at >= timestamptz '2020-01-01T00:00:00Z'),
    FOREIGN KEY (device_id, tenant_id) REFERENCES user_data.devices (device_id, tenant_id),
    FOREIGN KEY (envelope_id, tenant_id) REFERENCES user_data.raw_envelopes (envelope_id, tenant_id)
) PARTITION BY RANGE (ingested_at);

CREATE INDEX observation_history_monthly_device_observed_idx
    ON user_data.observation_history_monthly (tenant_id, device_id, observed_at);
CREATE INDEX observation_history_monthly_late_idx
    ON user_data.observation_history_monthly (tenant_id, device_id, observed_at) WHERE late;
CREATE INDEX observation_history_monthly_revision_idx
    ON user_data.observation_history_monthly (tenant_id, source_id, source_record_id, attribute, revision);

CREATE FUNCTION user_data.check_monthly_history_revision() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    prior record;
BEGIN
    PERFORM pg_advisory_xact_lock(hashtextextended(
        NEW.tenant_id::text || NEW.source_id::text || NEW.source_record_id || NEW.attribute, 1022));
    IF EXISTS (SELECT 1 FROM user_data.observation_history_monthly
                WHERE tenant_id = NEW.tenant_id AND source_id = NEW.source_id AND source_record_id = NEW.source_record_id
                  AND attribute = NEW.attribute AND revision = NEW.revision) THEN
        RAISE EXCEPTION 'duplicate revision % of this source record (observation_history_monthly_revision_key)', NEW.revision
            USING ERRCODE = 'unique_violation';
    END IF;
    IF EXISTS (SELECT 1 FROM user_data.observation_history_monthly
                WHERE tenant_id = NEW.tenant_id AND history_id = NEW.history_id) THEN
        RAISE EXCEPTION 'duplicate history_id % (observation_history_monthly_history_key)', NEW.history_id
            USING ERRCODE = 'unique_violation';
    END IF;
    IF NEW.supersedes_history_id IS NULL THEN
        RETURN NEW;
    END IF;
    SELECT source_id, source_record_id, attribute, device_id, revision, ingested_at INTO prior
      FROM user_data.observation_history_monthly
     WHERE tenant_id = NEW.tenant_id AND history_id = NEW.supersedes_history_id;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'superseded history row % does not exist in this tenant', NEW.supersedes_history_id
            USING ERRCODE = 'foreign_key_violation';
    END IF;
    IF (prior.source_id, prior.source_record_id, prior.attribute, prior.device_id)
       IS DISTINCT FROM (NEW.source_id, NEW.source_record_id, NEW.attribute, NEW.device_id) THEN
        RAISE EXCEPTION 'history: a revision may only supersede the same source record, attribute and device'
            USING ERRCODE = 'check_violation';
    END IF;
    IF NEW.revision <> prior.revision + 1 OR NEW.ingested_at < prior.ingested_at THEN
        RAISE EXCEPTION 'history: revision % does not follow revision % in order', NEW.revision, prior.revision
            USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END $$;
-- Trigger functions need no EXECUTE grant for trigger firing, so keep PUBLIC out.
REVOKE ALL ON FUNCTION user_data.check_monthly_history_revision() FROM PUBLIC;

CREATE TRIGGER observation_history_monthly_revision BEFORE INSERT ON user_data.observation_history_monthly
    FOR EACH ROW EXECUTE FUNCTION user_data.check_monthly_history_revision();
CREATE TRIGGER observation_history_monthly_append_only BEFORE UPDATE OR DELETE ON user_data.observation_history_monthly
    FOR EACH ROW EXECUTE FUNCTION user_data.reject_history_rewrite();
CREATE TRIGGER observation_history_monthly_no_truncate BEFORE TRUNCATE ON user_data.observation_history_monthly
    FOR EACH STATEMENT EXECUTE FUNCTION user_data.reject_history_rewrite();

ALTER TABLE user_data.observation_history_monthly ENABLE ROW LEVEL SECURITY;
ALTER TABLE user_data.observation_history_monthly FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON user_data.observation_history_monthly
    USING (tenant_id = NULLIF(current_setting('uad.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('uad.tenant_id', true), '')::uuid);

CREATE FUNCTION user_data.ensure_observation_history_partitions(p_from timestamptz, p_through timestamptz)
RETURNS SETOF text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    month_start timestamptz := date_trunc('month', p_from AT TIME ZONE 'UTC') AT TIME ZONE 'UTC';
    last_start timestamptz := date_trunc('month', p_through AT TIME ZONE 'UTC') AT TIME ZONE 'UTC';
    part text;
BEGIN
    IF month_start < timestamptz '2020-01-01T00:00:00Z'
       OR last_start > date_trunc('month', (now() + interval '2 months') AT TIME ZONE 'UTC') AT TIME ZONE 'UTC'
       OR last_start < month_start THEN
        RAISE EXCEPTION 'partition range % to % is outside 2020-01 .. now + 2 months', p_from, p_through
            USING ERRCODE = 'invalid_parameter_value';
    END IF;
    WHILE month_start <= last_start LOOP
        part := 'observation_history_m' || to_char(month_start AT TIME ZONE 'UTC', 'YYYY_MM');
        IF to_regclass('user_data.' || part) IS NULL THEN
            EXECUTE format('CREATE TABLE user_data.%I PARTITION OF user_data.observation_history_monthly '
                           'FOR VALUES FROM (%L) TO (%L)', part, month_start, month_start + interval '1 month');
            EXECUTE format('ALTER TABLE user_data.%I ENABLE ROW LEVEL SECURITY', part);
            EXECUTE format('ALTER TABLE user_data.%I FORCE ROW LEVEL SECURITY', part);
            EXECUTE format('CREATE POLICY tenant_isolation ON user_data.%I '
                           'USING (tenant_id = NULLIF(current_setting(''uad.tenant_id'', true), '''')::uuid) '
                           'WITH CHECK (tenant_id = NULLIF(current_setting(''uad.tenant_id'', true), '''')::uuid)', part);
            EXECUTE format('CREATE TRIGGER %I BEFORE TRUNCATE ON user_data.%I '
                           'FOR EACH STATEMENT EXECUTE FUNCTION user_data.reject_history_rewrite()', part || '_no_truncate', part);
            EXECUTE format('REVOKE ALL ON user_data.%I FROM PUBLIC', part);
            RETURN NEXT part;
        END IF;
        month_start := month_start + interval '1 month';
    END LOOP;
END $$;
REVOKE ALL ON FUNCTION user_data.ensure_observation_history_partitions(timestamptz, timestamptz) FROM PUBLIC;

-- Seed initial bounded window: [current_month, current_month + 2 months].
SELECT user_data.ensure_observation_history_partitions(
    date_trunc('month', now() AT TIME ZONE 'UTC') AT TIME ZONE 'UTC',
    date_trunc('month', (now() + interval '2 months') AT TIME ZONE 'UTC') AT TIME ZONE 'UTC'
);

CREATE FUNCTION user_data.observation_history_observed_between(p_tenant uuid, p_device uuid,
                                                               p_from timestamptz, p_to timestamptz)
RETURNS SETOF user_data.observation_history_monthly
LANGUAGE sql STABLE SECURITY INVOKER AS $$
    SELECT * FROM user_data.observation_history_monthly
     WHERE tenant_id = p_tenant AND device_id = p_device AND NOT late
       AND ingested_at >= p_from - interval '1 day' AND ingested_at < p_to + interval '7 days'
       AND observed_at >= p_from AND observed_at < p_to
    UNION ALL
    SELECT * FROM user_data.observation_history_monthly
     WHERE tenant_id = p_tenant AND device_id = p_device AND late
       AND observed_at >= p_from AND observed_at < p_to
$$;

GRANT INSERT ON user_data.observation_history_monthly TO uad_ingest_writer;
GRANT SELECT ON user_data.observation_history_monthly TO uad_tenant_reader;
GRANT EXECUTE ON FUNCTION user_data.observation_history_observed_between(uuid, uuid, timestamptz, timestamptz)
    TO uad_tenant_reader;

RESET ROLE;
