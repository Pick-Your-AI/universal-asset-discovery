-- Bounded monthly partition plan for observation history, UAD-E14-WP09-T01 (#1022).
-- Target: PostgreSQL 16. Applies after #1014 storage.sql, #1015 user_data_tables.sql and
-- #1021 history_records.sql; compatible with the #1019 invariants when present.
-- Apply as a superuser in one transaction. Rollback: partition_observations_rollback.sql.
--
-- user_data.observation_history_monthly is the partitioned form of #1021's
-- observation_history, for evaluation next to it (the switch-over is a later,
-- separate migration). Layout:
-- - RANGE (ingested_at), one partition per calendar month (UTC). ingested_at is
--   server time: never NULL, and bounded to [2020-01-01, now() + 5 minutes] by #1019.
-- - no DEFAULT partition: a row whose month has no partition is refused, so
--   partitions are created ahead by ensure_observation_history_partitions()
-- - late arrivals are explicit: the stored column "late" is true when the source
--   gave no observed time, or ingest is more than 7 days after the observed time,
--   or the observed time is more than 1 day after ingest
-- - RLS is enabled, forced and has the tenant policy on the parent AND on every
--   partition (partitions do not inherit RLS); partitions get no grants, so roles
--   reach rows only through the parent
-- - unique keys must contain the partition key, so #1021's revision key and the
--   supersession foreign key become a trigger with an advisory lock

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

-- Device timeline by observed time (non-late rows), and the late-arrival branch.
CREATE INDEX observation_history_monthly_device_observed_idx
    ON user_data.observation_history_monthly (tenant_id, device_id, observed_at);
CREATE INDEX observation_history_monthly_late_idx
    ON user_data.observation_history_monthly (tenant_id, device_id, observed_at) WHERE late;
CREATE INDEX observation_history_monthly_revision_idx
    ON user_data.observation_history_monthly (tenant_id, source_id, source_record_id, attribute, revision);

-- Revision uniqueness and supersession across partitions (a global unique key
-- or self foreign key would have to include ingested_at).
CREATE FUNCTION user_data.check_monthly_history_revision() RETURNS trigger
LANGUAGE plpgsql AS $$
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

CREATE TRIGGER observation_history_monthly_revision BEFORE INSERT ON user_data.observation_history_monthly
    FOR EACH ROW EXECUTE FUNCTION user_data.check_monthly_history_revision();
-- Append-only (reuses #1015's function); row triggers are cloned onto every partition.
CREATE TRIGGER observation_history_monthly_append_only BEFORE UPDATE OR DELETE ON user_data.observation_history_monthly
    FOR EACH ROW EXECUTE FUNCTION user_data.reject_history_rewrite();
CREATE TRIGGER observation_history_monthly_no_truncate BEFORE TRUNCATE ON user_data.observation_history_monthly
    FOR EACH STATEMENT EXECUTE FUNCTION user_data.reject_history_rewrite();

ALTER TABLE user_data.observation_history_monthly ENABLE ROW LEVEL SECURITY;
ALTER TABLE user_data.observation_history_monthly FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON user_data.observation_history_monthly
    USING (tenant_id = NULLIF(current_setting('uad.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('uad.tenant_id', true), '')::uuid);

-- Bounded rollover: create the monthly partitions from p_from through p_through
-- (inclusive months). Refuses months before 2020-01 or more than 2 months ahead.
-- Each partition gets RLS enabled and forced, the tenant policy, a TRUNCATE guard
-- (statement triggers are not cloned) and no grants.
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

-- Observed-time window with explicit late arrivals. Non-late rows observed in
-- [p_from, p_to) were ingested in [p_from - 1 day, p_to + 7 days), so that
-- branch is pruned by ingested_at; late rows come from the small partial index.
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

-- With the #1019 invariants present, bound ingested_at like every other user_data table.
DO $$
BEGIN
    IF to_regprocedure('public.uad_inv_check_ingested_at()') IS NOT NULL THEN
        CREATE TRIGGER observation_history_monthly_ingested_at_bounds
            BEFORE INSERT OR UPDATE OF ingested_at ON user_data.observation_history_monthly
            FOR EACH ROW EXECUTE FUNCTION public.uad_inv_check_ingested_at();
    END IF;
END $$;
