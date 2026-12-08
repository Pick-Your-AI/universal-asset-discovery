-- 0003 (expand): Normalized hardware catalog tables and unit-column DDL guard.
-- Consolidated from database/hardware_catalog/tables/hardware_catalog_tables.sql (#1016).

SET LOCAL ROLE uad_migrator;

CREATE FUNCTION hardware_catalog.no_unit_keys(doc jsonb) RETURNS boolean
LANGUAGE sql IMMUTABLE PARALLEL SAFE AS $$
    SELECT NOT jsonb_path_exists(doc,
        'lax $.** ? (@.type() == "object").keyvalue() ? (@.key like_regex "serial" flag "i"
            || @.key == "tenant_id" || @.key == "user_id" || @.key == "device_id" || @.key == "device_uuid"
            || @.key == "enrollment_id" || @.key == "observation_id" || @.key == "installation_id"
            || @.key == "hostname" || @.key == "mac_address" || @.key == "asset_tag" || @.key == "system_uuid"
            || @.key == "smbios_uuid" || @.key == "raw_value" || @.key == "raw_payload")')
$$;

CREATE FUNCTION hardware_catalog.evidence_ok(evidence jsonb) RETURNS boolean
LANGUAGE sql IMMUTABLE PARALLEL SAFE AS $$
    SELECT jsonb_typeof(evidence) = 'array'
       AND jsonb_array_length(evidence) > 0
       AND NOT jsonb_path_exists(evidence, 'lax $[*] ? (!(exists(@.kind) && exists(@.source) && exists(@.retrieved_at)))')
       AND NOT jsonb_path_exists(evidence, 'lax $[*] ? (!(@.rights == "cleared" || @.rights == "synthetic"))')
       AND NOT jsonb_path_exists(evidence, 'lax $[*] ? (@.rights == "cleared" && !exists(@.terms))')
       AND hardware_catalog.no_unit_keys(evidence)
$$;

CREATE TABLE hardware_catalog.vendors (
    vendor_id text PRIMARY KEY CHECK (vendor_id LIKE 'uad-hw-ven:%'),
    name text NOT NULL UNIQUE CHECK (length(name) >= 1),
    evidence jsonb NOT NULL CONSTRAINT vendors_evidence CHECK (hardware_catalog.evidence_ok(evidence))
);

CREATE TABLE hardware_catalog.products (
    product_id text PRIMARY KEY CHECK (product_id LIKE 'uad-hw-prod:%'),
    vendor_id text NOT NULL REFERENCES hardware_catalog.vendors (vendor_id),
    category text NOT NULL
        CHECK (category IN ('cpu', 'gpu', 'memory', 'storage', 'motherboard', 'network', 'other')),
    title text NOT NULL CHECK (length(title) >= 1),
    evidence jsonb NOT NULL CONSTRAINT products_evidence CHECK (hardware_catalog.evidence_ok(evidence)),
    UNIQUE (vendor_id, title),
    UNIQUE (product_id, vendor_id)
);

CREATE TABLE hardware_catalog.revisions (
    revision_id text PRIMARY KEY CHECK (revision_id LIKE 'uad-hw-rev:%'),
    product_id text NOT NULL REFERENCES hardware_catalog.products (product_id),
    revision_label text NULL CHECK (revision_label IS NULL OR length(revision_label) >= 1),
    revision_status text NOT NULL CHECK (revision_status IN ('evidenced', 'unresolved')),
    evidence jsonb NOT NULL CONSTRAINT revisions_evidence CHECK (hardware_catalog.evidence_ok(evidence)),
    CONSTRAINT revisions_label_matches_status
        CHECK ((revision_status = 'evidenced') = (revision_label IS NOT NULL)),
    UNIQUE (product_id, revision_label)
);
CREATE UNIQUE INDEX revisions_one_unresolved_per_product
    ON hardware_catalog.revisions (product_id) WHERE revision_status = 'unresolved';

CREATE TABLE hardware_catalog.identifiers (
    identifier_id text PRIMARY KEY CHECK (identifier_id LIKE 'uad-hw-idf:%'),
    product_id text NULL REFERENCES hardware_catalog.products (product_id),
    revision_id text NULL REFERENCES hardware_catalog.revisions (revision_id),
    namespace text NOT NULL CHECK (namespace IN ('pci', 'usb', 'smbios_product')),
    value text NOT NULL,
    evidence jsonb NOT NULL CONSTRAINT identifiers_evidence CHECK (hardware_catalog.evidence_ok(evidence)),
    CONSTRAINT identifiers_one_subject CHECK ((product_id IS NULL) <> (revision_id IS NULL)),
    CONSTRAINT identifiers_value_format CHECK (CASE namespace
        WHEN 'pci' THEN value ~ '^[0-9a-f]{4}:[0-9a-f]{4}(:[0-9a-f]{4}:[0-9a-f]{4})?$'
        WHEN 'usb' THEN value ~ '^[0-9a-f]{4}:[0-9a-f]{4}$'
        WHEN 'smbios_product' THEN value ~ '^type[124]:[^|]+\|[^|]+$'
        END),
    UNIQUE (namespace, value)
);

CREATE TABLE hardware_catalog.aliases (
    alias_id text PRIMARY KEY CHECK (alias_id LIKE 'uad-hw-als:%'),
    product_id text NOT NULL,
    vendor_id text NOT NULL,
    alias text NOT NULL CHECK (length(alias) >= 1),
    evidence jsonb NOT NULL CONSTRAINT aliases_evidence CHECK (hardware_catalog.evidence_ok(evidence)),
    FOREIGN KEY (product_id, vendor_id) REFERENCES hardware_catalog.products (product_id, vendor_id)
);
CREATE UNIQUE INDEX aliases_unique_per_vendor ON hardware_catalog.aliases (vendor_id, lower(alias));

CREATE TABLE hardware_catalog.specifications (
    specification_id text PRIMARY KEY CHECK (specification_id LIKE 'uad-hw-spec:%'),
    product_id text NULL REFERENCES hardware_catalog.products (product_id),
    revision_id text NULL REFERENCES hardware_catalog.revisions (revision_id),
    name text NOT NULL,
    value numeric NULL,
    unit text NOT NULL,
    value_status text NOT NULL CHECK (value_status IN ('published', 'measured', 'unknown')),
    evidence jsonb NOT NULL CONSTRAINT specifications_evidence CHECK (hardware_catalog.evidence_ok(evidence)),
    CONSTRAINT specifications_one_subject CHECK ((product_id IS NULL) <> (revision_id IS NULL)),
    CONSTRAINT specifications_unit CHECK (unit = CASE name
        WHEN 'cores' THEN 'count' WHEN 'threads' THEN 'count' WHEN 'compute_units' THEN 'count'
        WHEN 'base_frequency' THEN 'Hz' WHEN 'max_frequency' THEN 'Hz'
        WHEN 'cache_l2' THEN 'byte' WHEN 'cache_l3' THEN 'byte' WHEN 'memory_size' THEN 'byte'
        WHEN 'tdp' THEN 'W' END),
    CONSTRAINT specifications_unknown_is_null CHECK ((value_status = 'unknown') = (value IS NULL)),
    CONSTRAINT specifications_value_evidence CHECK (CASE value_status
        WHEN 'published' THEN jsonb_path_exists(evidence, 'lax $[*] ? (@.kind == "publisher_document")')
        WHEN 'measured' THEN jsonb_path_exists(evidence, 'lax $[*] ? (@.kind == "measurement")')
        ELSE true END)
);
CREATE UNIQUE INDEX specifications_one_value_per_subject
    ON hardware_catalog.specifications (coalesce(product_id, revision_id), name);

GRANT SELECT, INSERT, UPDATE ON hardware_catalog.vendors, hardware_catalog.products, hardware_catalog.revisions,
    hardware_catalog.identifiers, hardware_catalog.aliases, hardware_catalog.specifications TO uad_hw_catalog_writer;
GRANT SELECT ON hardware_catalog.vendors, hardware_catalog.products, hardware_catalog.revisions,
    hardware_catalog.identifiers, hardware_catalog.aliases, hardware_catalog.specifications
    TO uad_catalog_reader, uad_tenant_reader;

RESET ROLE;

-- Event trigger creation requires superuser privileges.
CREATE FUNCTION hardware_catalog.reject_unit_columns() RETURNS event_trigger
LANGUAGE plpgsql AS $$
DECLARE
    bad text;
BEGIN
    SELECT string_agg(table_name || '.' || column_name, ', ') INTO bad
      FROM information_schema.columns
     WHERE table_schema = 'hardware_catalog'
       AND (column_name ~* 'serial'
            OR column_name IN ('tenant_id', 'user_id', 'device_id', 'device_uuid', 'enrollment_id',
                               'observation_id', 'installation_id', 'hostname', 'mac_address', 'asset_tag',
                               'system_uuid', 'smbios_uuid', 'raw_value', 'raw_payload'));
    IF bad IS NOT NULL THEN
        RAISE EXCEPTION 'hardware_catalog holds products, not units: forbidden column(s) %', bad
            USING ERRCODE = 'invalid_table_definition';
    END IF;
END $$;

CREATE EVENT TRIGGER hardware_catalog_no_unit_columns ON ddl_command_end
    WHEN TAG IN ('CREATE TABLE', 'ALTER TABLE', 'CREATE TABLE AS', 'SELECT INTO', 'CREATE VIEW')
    EXECUTE FUNCTION hardware_catalog.reject_unit_columns();
