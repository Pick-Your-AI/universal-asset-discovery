-- 0011 (expand): Dual-plane deterministic search normalization and GIN trigram indexes.
-- Consolidated from database/search/index/search_index.sql (#1024).
-- Extensions pg_trgm and btree_gin are installed in 0000_bootstrap.sql.

SET LOCAL ROLE uad_migrator;

-- ---------------------------------------------------------------------------
-- 1. Explicit normalization, one identical copy per data plane
-- ---------------------------------------------------------------------------
CREATE FUNCTION hardware_catalog.normalize_search_text(input text) RETURNS text
LANGUAGE sql IMMUTABLE PARALLEL SAFE AS $$
    SELECT btrim(regexp_replace(
        translate(normalize(coalesce(input, ''), NFKC),
                  'ABCDEFGHIJKLMNOPQRSTUVWXYZ',
                  'abcdefghijklmnopqrstuvwxyz'),
        '[]!"#$%&''()*+,./:;<=>?@[\\^_`{|}~ -]+', ' ', 'g'));
$$;

CREATE FUNCTION software_catalog.normalize_search_text(input text) RETURNS text
LANGUAGE sql IMMUTABLE PARALLEL SAFE AS $$
    SELECT btrim(regexp_replace(
        translate(normalize(coalesce(input, ''), NFKC),
                  'ABCDEFGHIJKLMNOPQRSTUVWXYZ',
                  'abcdefghijklmnopqrstuvwxyz'),
        '[]!"#$%&''()*+,./:;<=>?@[\\^_`{|}~ -]+', ' ', 'g'));
$$;

CREATE FUNCTION user_data.normalize_search_text(input text) RETURNS text
LANGUAGE sql IMMUTABLE PARALLEL SAFE AS $$
    SELECT btrim(regexp_replace(
        translate(normalize(coalesce(input, ''), NFKC),
                  'ABCDEFGHIJKLMNOPQRSTUVWXYZ',
                  'abcdefghijklmnopqrstuvwxyz'),
        '[]!"#$%&''()*+,./:;<=>?@[\\^_`{|}~ -]+', ' ', 'g'));
$$;

-- ---------------------------------------------------------------------------
-- 2. Shared hardware_catalog search (products, never units)
-- ---------------------------------------------------------------------------
CREATE INDEX vendors_search_trgm ON hardware_catalog.vendors
    USING gin (hardware_catalog.normalize_search_text(name) gin_trgm_ops);
CREATE INDEX products_search_trgm ON hardware_catalog.products
    USING gin (hardware_catalog.normalize_search_text(title) gin_trgm_ops);
CREATE INDEX aliases_search_trgm ON hardware_catalog.aliases
    USING gin (hardware_catalog.normalize_search_text(alias) gin_trgm_ops);
CREATE INDEX identifiers_search_identifier_idx ON hardware_catalog.identifiers
    (namespace, lower(value));

-- ---------------------------------------------------------------------------
-- 3. Shared software_catalog search (products, aliases, packages)
-- ---------------------------------------------------------------------------
CREATE INDEX software_products_search_trgm ON software_catalog.software_products
    USING gin (software_catalog.normalize_search_text(
        publisher || ' ' || product_name || ' ' || coalesce(family, '')) gin_trgm_ops);
CREATE INDEX software_product_aliases_search_trgm ON software_catalog.software_product_aliases
    USING gin (software_catalog.normalize_search_text(alias) gin_trgm_ops);
CREATE INDEX software_packages_search_trgm ON software_catalog.software_packages
    USING gin (software_catalog.normalize_search_text(
        coalesce(namespace, '') || ' ' || name) gin_trgm_ops);
CREATE INDEX software_packages_search_identifier_idx ON software_catalog.software_packages
    (package_type, name);

-- ---------------------------------------------------------------------------
-- 4. user_data search: tenant_id is the leading column; RLS stays intact
-- ---------------------------------------------------------------------------
CREATE INDEX device_identifiers_search_trgm ON user_data.device_identifiers
    USING gin (tenant_id, user_data.normalize_search_text(identifier) gin_trgm_ops);
CREATE INDEX software_installations_search_trgm ON user_data.software_installations
    USING gin (tenant_id, user_data.normalize_search_text(
        coalesce(normalized_value ->> 'name', normalized_value ->> 'field_name', '')) gin_trgm_ops);
CREATE INDEX device_variables_search_identifier_idx ON user_data.device_variables
    (tenant_id, name);

RESET ROLE;
