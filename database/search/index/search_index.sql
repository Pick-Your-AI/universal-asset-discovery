-- Text and identifier search indexes scoped by data plane for
-- UAD-E14-WP11-T01 (#1024). Target: PostgreSQL 16.
-- Applies after database/architecture/storage/storage.sql (#1014),
-- database/user_data/tables/user_data_tables.sql (#1015),
-- database/hardware_catalog/tables/hardware_catalog_tables.sql (#1016),
-- database/software_catalog/tables/software_catalog_tables.sql (#1017) and
-- database/indexing/access/indexes.sql (#1020).
-- Rollback: search_index_rollback.sql.
--
-- Path note: the work-item path db/search/index/ maps to
-- database/search/index/ (repo convention: zero top-level db/).
--
-- Scope by data plane:
-- - hardware_catalog and software_catalog indexes serve shared catalog search
--   (vendors, products, aliases, packages) and never touch user data.
-- - user_data indexes are tenant-scoped: tenant_id is the leading column and
--   every table keeps its FORCE ROW LEVEL SECURITY policies from #1015. This
--   file never disables, drops or rewrites RLS.
-- - Every text search goes through an explicit, deterministic normalization:
--   NFKC, ASCII-only lowercasing, punctuation/whitespace collapsed to single
--   spaces. Unsupported locales are never silently mangled: non-ASCII
--   characters are preserved verbatim (no locale-specific folding).

CREATE EXTENSION IF NOT EXISTS pg_trgm;
CREATE EXTENSION IF NOT EXISTS btree_gin;

-- ---------------------------------------------------------------------------
-- Explicit normalization, one identical copy per data plane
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
-- Shared hardware_catalog search (products, never units)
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
-- Shared software_catalog search (products, aliases, packages)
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
-- user_data search: tenant_id is the leading column; RLS policies stay intact
-- ---------------------------------------------------------------------------
CREATE INDEX device_identifiers_search_trgm ON user_data.device_identifiers
    USING gin (tenant_id, user_data.normalize_search_text(identifier) gin_trgm_ops);
CREATE INDEX software_installations_search_trgm ON user_data.software_installations
    USING gin (tenant_id, user_data.normalize_search_text(
        coalesce(normalized_value ->> 'name', normalized_value ->> 'field_name', '')) gin_trgm_ops);
CREATE INDEX device_variables_search_identifier_idx ON user_data.device_variables
    (tenant_id, name);
