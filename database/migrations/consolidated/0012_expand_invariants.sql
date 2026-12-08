-- 0012 (expand): Referential, enumeration, and temporal invariants across all tables.
-- Consolidated from database/constraints/invariants/invariants.sql (#1019).
-- Runs AFTER all table creation steps (0001..0009) so finite CHECKs and
-- ingested_at triggers cover every table. Extension btree_gist is in 0000_bootstrap.sql.

-- ---------------------------------------------------------------------------
-- 1. Superuser invariant functions in public (no fourth application schema)
-- ---------------------------------------------------------------------------
CREATE FUNCTION public.uad_inv_foreign_key_violations()
RETURNS TABLE (constraint_name text, problem text)
LANGUAGE sql STABLE AS $$
    WITH fk AS (
        SELECT k.conname::text AS name,
               na.nspname AS src_schema, nb.nspname AS dst_schema,
               (SELECT array_agg(a.attname::text) FROM pg_attribute a
                 WHERE a.attrelid = k.conrelid AND a.attnum = ANY (k.conkey)) AS src_cols,
               (SELECT array_agg(a.attname::text) FROM pg_attribute a
                 WHERE a.attrelid = k.confrelid AND a.attnum = ANY (k.confkey)) AS dst_cols,
               EXISTS (SELECT 1 FROM pg_attribute a WHERE a.attrelid = k.confrelid
                        AND a.attname = 'tenant_id' AND NOT a.attisdropped) AS dst_tenant_scoped
          FROM pg_constraint k
          JOIN pg_class ca ON ca.oid = k.conrelid JOIN pg_namespace na ON na.oid = ca.relnamespace
          JOIN pg_class cb ON cb.oid = k.confrelid JOIN pg_namespace nb ON nb.oid = cb.relnamespace
         WHERE k.contype = 'f'
           AND (na.nspname IN ('user_data', 'hardware_catalog', 'software_catalog')
                OR nb.nspname IN ('user_data', 'hardware_catalog', 'software_catalog'))
    )
    SELECT name, 'crosses ' || src_schema || ' -> ' || dst_schema FROM fk WHERE src_schema <> dst_schema
    UNION ALL
    SELECT name, 'tenant-scoped target without tenant_id on both sides' FROM fk
     WHERE src_schema = 'user_data' AND dst_schema = 'user_data' AND dst_tenant_scoped
       AND NOT ('tenant_id' = ANY (src_cols) AND 'tenant_id' = ANY (dst_cols));
$$;

CREATE FUNCTION public.uad_inv_enum_type_violations()
RETURNS TABLE (type_name text)
LANGUAGE sql STABLE AS $$
    SELECT n.nspname || '.' || t.typname FROM pg_type t JOIN pg_namespace n ON n.oid = t.typnamespace
     WHERE t.typtype = 'e' AND n.nspname IN ('user_data', 'hardware_catalog', 'software_catalog');
$$;

CREATE FUNCTION public.uad_inv_reject_invariant_ddl() RETURNS event_trigger
LANGUAGE plpgsql AS $$
DECLARE
    bad text;
BEGIN
    SELECT string_agg(constraint_name || ' (' || problem || ')', '; ') INTO bad
      FROM public.uad_inv_foreign_key_violations();
    IF bad IS NOT NULL THEN
        RAISE EXCEPTION 'referential invariant: %', bad USING ERRCODE = 'invalid_foreign_key';
    END IF;
    SELECT string_agg(type_name, ', ') INTO bad FROM public.uad_inv_enum_type_violations();
    IF bad IS NOT NULL THEN
        RAISE EXCEPTION 'enumeration invariant: use a CHECK list with an explicit unknown token, not ENUM type %', bad
            USING ERRCODE = 'invalid_table_definition';
    END IF;
END $$;

CREATE FUNCTION public.uad_inv_check_ingested_at() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.ingested_at < timestamptz '2020-01-01T00:00:00Z' OR NEW.ingested_at > now() + interval '5 minutes' THEN
        RAISE EXCEPTION 'temporal invariant: ingested_at % is outside [2020-01-01, now() + 5 minutes]', NEW.ingested_at
            USING ERRCODE = 'datetime_field_overflow';
    END IF;
    RETURN NEW;
END $$;

CREATE FUNCTION public.uad_inv_check_consent_supersedes() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
    prior record;
BEGIN
    IF NEW.supersedes_event_id IS NULL THEN
        RETURN NEW;
    END IF;
    SELECT member_id, purpose, recorded_at INTO prior FROM user_data.consent_events
     WHERE tenant_id = NEW.tenant_id AND consent_event_id = NEW.supersedes_event_id;
    IF FOUND AND (prior.member_id <> NEW.member_id OR prior.purpose <> NEW.purpose) THEN
        RAISE EXCEPTION 'temporal invariant: consent event supersedes another member or purpose'
            USING ERRCODE = 'check_violation';
    END IF;
    IF FOUND AND NEW.recorded_at <= prior.recorded_at THEN
        RAISE EXCEPTION 'temporal invariant: consent event at % does not follow the event it supersedes (%)',
            NEW.recorded_at, prior.recorded_at USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END $$;

CREATE FUNCTION public.uad_inv_check_lifecycle_order() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    PERFORM pg_advisory_xact_lock(hashtextextended(NEW.tenant_id::text || NEW.device_id::text, 0));
    IF EXISTS (SELECT 1 FROM user_data.device_lifecycle_events
                WHERE tenant_id = NEW.tenant_id AND device_id = NEW.device_id AND event = 'retired'
                  AND occurred_at <= NEW.occurred_at) THEN
        RAISE EXCEPTION 'temporal invariant: device % is retired; no later lifecycle event', NEW.device_id
            USING ERRCODE = 'check_violation';
    END IF;
    IF NEW.event <> 'enrolled' AND EXISTS (SELECT 1 FROM user_data.device_lifecycle_events
                WHERE tenant_id = NEW.tenant_id AND device_id = NEW.device_id AND event = 'enrolled'
                  AND occurred_at > NEW.occurred_at) THEN
        RAISE EXCEPTION 'temporal invariant: % at % predates the enrollment of device %', NEW.event, NEW.occurred_at,
            NEW.device_id USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END $$;

-- ---------------------------------------------------------------------------
-- 2. Owner-scoped table constraints and triggers (as uad_migrator)
-- ---------------------------------------------------------------------------
SET LOCAL ROLE uad_migrator;

-- 2a. Every timestamp and date column across all three schemas is finite.
DO $$
DECLARE
    c record;
    con_name text;
BEGIN
    FOR c IN
        SELECT cols.table_schema, cols.table_name, cols.column_name
          FROM information_schema.columns cols
          JOIN pg_namespace ns ON ns.nspname = cols.table_schema
          JOIN pg_class pc ON pc.relnamespace = ns.oid AND pc.relname = cols.table_name
         WHERE cols.table_schema IN ('user_data', 'hardware_catalog', 'software_catalog')
           AND cols.data_type IN ('timestamp with time zone', 'timestamp without time zone', 'date')
           AND pc.relkind IN ('r', 'p')
           AND NOT pc.relispartition
         ORDER BY 1, 2, 3
    LOOP
        con_name := left(c.table_name || '_' || c.column_name, 56) || '_finite';
        IF NOT EXISTS (
            SELECT 1 FROM pg_constraint k
             WHERE k.conrelid = format('%I.%I', c.table_schema, c.table_name)::regclass
               AND k.conname = con_name
        ) THEN
            EXECUTE format(
                'ALTER TABLE %I.%I ADD CONSTRAINT %I CHECK (%I IS NULL OR isfinite(%I))',
                c.table_schema, c.table_name, con_name, c.column_name, c.column_name
            );
        END IF;
    END LOOP;
END $$;

-- 2b. Server-assigned ingested_at bounds across all user_data tables.
DO $$
DECLARE
    t text;
    trig_name text;
BEGIN
    FOR t IN
        SELECT cols.table_name
          FROM information_schema.columns cols
          JOIN pg_namespace ns ON ns.nspname = cols.table_schema
          JOIN pg_class pc ON pc.relnamespace = ns.oid AND pc.relname = cols.table_name
         WHERE cols.table_schema = 'user_data'
           AND cols.column_name = 'ingested_at'
           AND pc.relkind IN ('r', 'p')
           AND NOT pc.relispartition
         ORDER BY 1
    LOOP
        trig_name := t || '_ingested_at_bounds';
        IF NOT EXISTS (
            SELECT 1 FROM pg_trigger tg
             WHERE tg.tgrelid = format('user_data.%I', t)::regclass
               AND tg.tgname = trig_name
        ) THEN
            EXECUTE format(
                'CREATE TRIGGER %I BEFORE INSERT OR UPDATE OF ingested_at ON user_data.%I '
                'FOR EACH ROW EXECUTE FUNCTION public.uad_inv_check_ingested_at()',
                trig_name, t
            );
        END IF;
    END LOOP;
END $$;

-- 2c. Consent supersession ordering.
CREATE TRIGGER consent_events_supersedes_order BEFORE INSERT ON user_data.consent_events
    FOR EACH ROW EXECUTE FUNCTION public.uad_inv_check_consent_supersedes();

-- 2d. Device lifecycle ordering.
CREATE TRIGGER device_lifecycle_events_order BEFORE INSERT ON user_data.device_lifecycle_events
    FOR EACH ROW EXECUTE FUNCTION public.uad_inv_check_lifecycle_order();

-- 2e. One primary user per device at any moment.
ALTER TABLE user_data.device_associations ADD CONSTRAINT device_associations_one_primary_user
    EXCLUDE USING gist (tenant_id WITH =, device_id WITH =, tstzrange(effective_from, effective_to) WITH &&)
    WHERE (role = 'primary_user');

RESET ROLE;

-- ---------------------------------------------------------------------------
-- 3. Superuser future-DDL guard and immediate invariant check
-- ---------------------------------------------------------------------------
CREATE EVENT TRIGGER uad_inv_ddl ON ddl_command_end
    WHEN TAG IN ('CREATE TABLE', 'ALTER TABLE', 'CREATE TYPE', 'CREATE TABLE AS')
    EXECUTE FUNCTION public.uad_inv_reject_invariant_ddl();

DO $$
DECLARE
    bad text;
BEGIN
    SELECT string_agg(constraint_name || ' (' || problem || ')', '; ') INTO bad
      FROM public.uad_inv_foreign_key_violations();
    IF bad IS NOT NULL THEN
        RAISE EXCEPTION 'referential invariant failed on consolidated stack: %', bad
            USING ERRCODE = 'invalid_foreign_key';
    END IF;
    SELECT string_agg(type_name, ', ') INTO bad FROM public.uad_inv_enum_type_violations();
    IF bad IS NOT NULL THEN
        RAISE EXCEPTION 'enumeration invariant failed on consolidated stack: ENUM type(s) %', bad
            USING ERRCODE = 'invalid_table_definition';
    END IF;
END $$;
