-- Controlled catalog update staging and provenance-preserving promotions
-- for UAD-E14-WP13-T01 (#1026). Target: PostgreSQL 16.
-- Applies after database/architecture/storage/storage.sql (#1014),
-- database/hardware_catalog/tables/hardware_catalog_tables.sql (#1016) and
-- database/software_catalog/tables/software_catalog_tables.sql (#1017).
-- Rollback: catalog_updates_rollback.sql.
--
-- Path note: the work-item path db/catalog/updates/ maps to
-- database/catalog/updates/ (repo convention: zero top-level db/).
--
-- Model:
-- - Assertions land in staged_updates with full provenance (source id and
--   record id, rights basis, evidence checksum) and an explicit
--   verification state; nothing is applied without approval.
-- - apply_update promotes an approved, verified assertion to the live
--   catalog in the SAME transaction, preserving provenance (the hardware
--   product gains a catalog_update evidence entry; every promotion is
--   recorded in the append-only applied_updates history).
-- - Conflicting claims for the same subject and assertion version fail
--   closed: the promotion is refused and every claim stays source-tagged.
-- - Staging is isolated from user_data: no tenant, device, serial or raw
--   payload fields, and no cross-schema references to user_data.

-- ---------------------------------------------------------------------------
-- 1. hardware_catalog staging and history
-- ---------------------------------------------------------------------------
CREATE TABLE hardware_catalog.staged_updates (
    update_id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    target text NOT NULL CHECK (target = 'product'),
    target_id text NULL,
    assertion jsonb NOT NULL,
    assertion_version text NOT NULL CHECK (length(assertion_version) >= 1),
    provenance jsonb NOT NULL,
    verification_state text NOT NULL DEFAULT 'unverified'
        CHECK (verification_state IN ('verified', 'unverified', 'unknown')),
    update_state text NOT NULL DEFAULT 'staged'
        CHECK (update_state IN ('staged', 'approved', 'applied', 'rejected')),
    recorded_at timestamptz NOT NULL DEFAULT now(),
    approved_at timestamptz NULL,
    applied_at timestamptz NULL,
    CONSTRAINT staged_updates_assertion_object CHECK (jsonb_typeof(assertion) = 'object'),
    CONSTRAINT staged_updates_provenance_object CHECK (jsonb_typeof(provenance) = 'object'),
    CONSTRAINT staged_updates_provenance_fields CHECK (
        jsonb_path_exists(provenance, 'lax $.source_id.type() == "string"')
        AND jsonb_path_exists(provenance, 'lax $.source_record_id.type() == "string"')
        AND jsonb_path_exists(provenance, 'lax $.rights_basis.type() == "string"')
        AND jsonb_path_exists(provenance, 'lax $.evidence_checksum.type() == "string"')
        AND provenance->>'rights_basis' IN ('cleared', 'synthetic')),
    CONSTRAINT staged_updates_no_unit_data CHECK (NOT jsonb_path_exists(assertion,
        'lax $.** ? (exists(@.serial_number) || exists(@.device_id) || exists(@.tenant_id)
            || exists(@.raw_payload) || exists(@.raw_value))'))
);

CREATE TABLE hardware_catalog.applied_updates (
    update_id uuid PRIMARY KEY,
    target text NOT NULL,
    target_id text NULL,
    assertion jsonb NOT NULL,
    assertion_version text NOT NULL,
    provenance jsonb NOT NULL,
    applied_at timestamptz NOT NULL DEFAULT now()
);

CREATE FUNCTION hardware_catalog.approve_update(p_update_id uuid) RETURNS void
LANGUAGE plpgsql AS $$
BEGIN
    UPDATE hardware_catalog.staged_updates
       SET update_state = 'approved', approved_at = now()
     WHERE update_id = p_update_id AND update_state = 'staged';
    IF NOT FOUND THEN
        RAISE EXCEPTION 'update % is not staged', p_update_id
            USING ERRCODE = 'integrity_constraint_violation';
    END IF;
END $$;

CREATE FUNCTION hardware_catalog.apply_update(p_update_id uuid) RETURNS void
LANGUAGE plpgsql AS $$
DECLARE
    rec hardware_catalog.staged_updates%ROWTYPE;
    assertion_key text;
    competing int;
    competing_sources text;
BEGIN
    SELECT * INTO rec FROM hardware_catalog.staged_updates
     WHERE update_id = p_update_id FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'unknown update %', p_update_id USING ERRCODE = 'no_data_found';
    END IF;
    IF rec.update_state <> 'approved' THEN
        RAISE EXCEPTION 'update % is not approved (state %)', p_update_id, rec.update_state
            USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    IF rec.verification_state <> 'verified' THEN
        RAISE EXCEPTION 'update % is not verified', p_update_id
            USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    IF rec.target_id IS NULL OR rec.target_id = '' THEN
        RAISE EXCEPTION 'new-subject promotion is out of scope for this release'
            USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    FOREACH assertion_key IN ARRAY ARRAY(SELECT jsonb_object_keys(rec.assertion)) LOOP
        IF assertion_key <> 'title' THEN
            RAISE EXCEPTION 'unsupported assertion key % for hardware products', assertion_key
                USING ERRCODE = 'integrity_constraint_violation';
        END IF;
    END LOOP;
    -- Fail-closed conflict check: another claim for the same subject and
    -- assertion version with different content blocks this promotion.
    SELECT count(*), string_agg(provenance->>'source_record_id', ', ')
      INTO competing, competing_sources
      FROM hardware_catalog.staged_updates
     WHERE update_id <> p_update_id
       AND target = rec.target
       AND target_id IS NOT DISTINCT FROM rec.target_id
       AND assertion_version = rec.assertion_version
       AND update_state IN ('staged', 'approved', 'applied')
       AND assertion::text <> rec.assertion::text;
    IF competing > 0 THEN
        RAISE EXCEPTION 'catalog_update_conflict: conflicting claim(s) from %', competing_sources
            USING ERRCODE = 'unique_violation';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM hardware_catalog.products WHERE product_id = rec.target_id) THEN
        RAISE EXCEPTION 'unknown product %', rec.target_id USING ERRCODE = 'foreign_key_violation';
    END IF;
    IF rec.assertion ? 'title' THEN
        UPDATE hardware_catalog.products
           SET title = rec.assertion->>'title'
         WHERE product_id = rec.target_id;
        -- Provenance-preserving promotion: the product gains a catalog_update
        -- evidence entry pointing at the staged source record.
        UPDATE hardware_catalog.products
           SET evidence = evidence || jsonb_build_object(
                   'kind', 'catalog_update',
                   'source', rec.provenance->>'source_id',
                   'rights', rec.provenance->>'rights_basis',
                   'retrieved_at', now()::text)
         WHERE product_id = rec.target_id;
    END IF;
    INSERT INTO hardware_catalog.applied_updates
        (update_id, target, target_id, assertion, assertion_version, provenance, applied_at)
    VALUES (rec.update_id, rec.target, rec.target_id, rec.assertion,
            rec.assertion_version, rec.provenance, now());
    UPDATE hardware_catalog.staged_updates
       SET update_state = 'applied', applied_at = now()
     WHERE update_id = p_update_id;
END $$;

-- Promotion history is append-only: provenance is never rewritten.
CREATE FUNCTION hardware_catalog.reject_applied_rewrite() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION '%.% is append-only: % refused', TG_TABLE_SCHEMA, TG_TABLE_NAME, TG_OP
        USING ERRCODE = 'insufficient_privilege';
END $$;

CREATE TRIGGER applied_updates_append_only
    BEFORE UPDATE OR DELETE ON hardware_catalog.applied_updates
    FOR EACH ROW EXECUTE FUNCTION hardware_catalog.reject_applied_rewrite();

-- ---------------------------------------------------------------------------
-- 2. software_catalog staging and history
-- ---------------------------------------------------------------------------
CREATE TABLE software_catalog.staged_updates (
    update_id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    target text NOT NULL CHECK (target = 'product'),
    target_id uuid NULL,
    assertion jsonb NOT NULL,
    assertion_version text NOT NULL CHECK (length(assertion_version) >= 1),
    provenance jsonb NOT NULL,
    verification_state text NOT NULL DEFAULT 'unverified'
        CHECK (verification_state IN ('verified', 'unverified', 'unknown')),
    update_state text NOT NULL DEFAULT 'staged'
        CHECK (update_state IN ('staged', 'approved', 'applied', 'rejected')),
    recorded_at timestamptz NOT NULL DEFAULT now(),
    approved_at timestamptz NULL,
    applied_at timestamptz NULL,
    CONSTRAINT staged_updates_assertion_object CHECK (jsonb_typeof(assertion) = 'object'),
    CONSTRAINT staged_updates_provenance_object CHECK (jsonb_typeof(provenance) = 'object'),
    CONSTRAINT staged_updates_provenance_fields CHECK (
        jsonb_path_exists(provenance, 'lax $.source_id.type() == "string"')
        AND jsonb_path_exists(provenance, 'lax $.source_record_id.type() == "string"')
        AND jsonb_path_exists(provenance, 'lax $.rights_basis.type() == "string"')
        AND jsonb_path_exists(provenance, 'lax $.evidence_checksum.type() == "string"')
        AND provenance->>'rights_basis' IN ('cleared', 'synthetic')),
    CONSTRAINT staged_updates_no_unit_data CHECK (NOT jsonb_path_exists(assertion,
        'lax $.** ? (exists(@.serial_number) || exists(@.device_id) || exists(@.tenant_id)
            || exists(@.raw_payload) || exists(@.raw_value))'))
);

CREATE TABLE software_catalog.applied_updates (
    update_id uuid PRIMARY KEY,
    target text NOT NULL,
    target_id uuid NULL,
    assertion jsonb NOT NULL,
    assertion_version text NOT NULL,
    provenance jsonb NOT NULL,
    applied_at timestamptz NOT NULL DEFAULT now()
);

CREATE FUNCTION software_catalog.approve_update(p_update_id uuid) RETURNS void
LANGUAGE plpgsql AS $$
BEGIN
    UPDATE software_catalog.staged_updates
       SET update_state = 'approved', approved_at = now()
     WHERE update_id = p_update_id AND update_state = 'staged';
    IF NOT FOUND THEN
        RAISE EXCEPTION 'update % is not staged', p_update_id
            USING ERRCODE = 'integrity_constraint_violation';
    END IF;
END $$;

CREATE FUNCTION software_catalog.apply_update(p_update_id uuid) RETURNS void
LANGUAGE plpgsql AS $$
DECLARE
    rec software_catalog.staged_updates%ROWTYPE;
    assertion_key text;
    competing int;
    competing_sources text;
BEGIN
    SELECT * INTO rec FROM software_catalog.staged_updates
     WHERE update_id = p_update_id FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'unknown update %', p_update_id USING ERRCODE = 'no_data_found';
    END IF;
    IF rec.update_state <> 'approved' THEN
        RAISE EXCEPTION 'update % is not approved (state %)', p_update_id, rec.update_state
            USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    IF rec.verification_state <> 'verified' THEN
        RAISE EXCEPTION 'update % is not verified', p_update_id
            USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    IF rec.target_id IS NULL THEN
        RAISE EXCEPTION 'new-subject promotion is out of scope for this release'
            USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    FOREACH assertion_key IN ARRAY ARRAY(SELECT jsonb_object_keys(rec.assertion)) LOOP
        IF assertion_key NOT IN ('product_name', 'publisher', 'family') THEN
            RAISE EXCEPTION 'unsupported assertion key % for software products', assertion_key
                USING ERRCODE = 'integrity_constraint_violation';
        END IF;
    END LOOP;
    SELECT count(*), string_agg(provenance->>'source_record_id', ', ')
      INTO competing, competing_sources
      FROM software_catalog.staged_updates
     WHERE update_id <> p_update_id
       AND target = rec.target
       AND target_id IS NOT DISTINCT FROM rec.target_id
       AND assertion_version = rec.assertion_version
       AND update_state IN ('staged', 'approved', 'applied')
       AND assertion::text <> rec.assertion::text;
    IF competing > 0 THEN
        RAISE EXCEPTION 'catalog_update_conflict: conflicting claim(s) from %', competing_sources
            USING ERRCODE = 'unique_violation';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM software_catalog.software_products WHERE product_id = rec.target_id) THEN
        RAISE EXCEPTION 'unknown software product %', rec.target_id USING ERRCODE = 'foreign_key_violation';
    END IF;
    UPDATE software_catalog.software_products
       SET product_name = coalesce(rec.assertion->>'product_name', product_name),
           publisher = coalesce(rec.assertion->>'publisher', publisher),
           family = coalesce(rec.assertion->>'family', family)
     WHERE product_id = rec.target_id;
    INSERT INTO software_catalog.applied_updates
        (update_id, target, target_id, assertion, assertion_version, provenance, applied_at)
    VALUES (rec.update_id, rec.target, rec.target_id, rec.assertion,
            rec.assertion_version, rec.provenance, now());
    UPDATE software_catalog.staged_updates
       SET update_state = 'applied', applied_at = now()
     WHERE update_id = p_update_id;
END $$;

CREATE FUNCTION software_catalog.reject_applied_rewrite() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION '%.% is append-only: % refused', TG_TABLE_SCHEMA, TG_TABLE_NAME, TG_OP
        USING ERRCODE = 'insufficient_privilege';
END $$;

CREATE TRIGGER applied_updates_append_only
    BEFORE UPDATE OR DELETE ON software_catalog.applied_updates
    FOR EACH ROW EXECUTE FUNCTION software_catalog.reject_applied_rewrite();

-- ---------------------------------------------------------------------------
-- 3. Least-privilege grants
-- ---------------------------------------------------------------------------
GRANT SELECT, INSERT, UPDATE ON hardware_catalog.staged_updates TO uad_hw_catalog_writer;
GRANT SELECT ON hardware_catalog.applied_updates TO uad_hw_catalog_writer, uad_catalog_reader, uad_tenant_reader;
REVOKE EXECUTE ON FUNCTION hardware_catalog.approve_update(uuid) FROM PUBLIC;
REVOKE EXECUTE ON FUNCTION hardware_catalog.apply_update(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION hardware_catalog.approve_update(uuid) TO uad_hw_catalog_writer;
GRANT EXECUTE ON FUNCTION hardware_catalog.apply_update(uuid) TO uad_hw_catalog_writer;

GRANT SELECT, INSERT, UPDATE ON software_catalog.staged_updates TO uad_sw_catalog_writer;
GRANT SELECT ON software_catalog.applied_updates TO uad_sw_catalog_writer, uad_catalog_reader, uad_tenant_reader;
REVOKE EXECUTE ON FUNCTION software_catalog.approve_update(uuid) FROM PUBLIC;
REVOKE EXECUTE ON FUNCTION software_catalog.apply_update(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION software_catalog.approve_update(uuid) TO uad_sw_catalog_writer;
GRANT EXECUTE ON FUNCTION software_catalog.apply_update(uuid) TO uad_sw_catalog_writer;
