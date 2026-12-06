-- Rollback for search_index.sql (UAD-E14-WP11-T01, #1024).
-- Apply as a superuser in one transaction
-- (psql --single-transaction -v ON_ERROR_STOP=1).

DROP INDEX IF EXISTS user_data.device_variables_search_identifier_idx;
DROP INDEX IF EXISTS user_data.software_installations_search_trgm;
DROP INDEX IF EXISTS user_data.device_identifiers_search_trgm;
DROP INDEX IF EXISTS software_catalog.software_packages_search_identifier_idx;
DROP INDEX IF EXISTS software_catalog.software_packages_search_trgm;
DROP INDEX IF EXISTS software_catalog.software_product_aliases_search_trgm;
DROP INDEX IF EXISTS software_catalog.software_products_search_trgm;
DROP INDEX IF EXISTS hardware_catalog.identifiers_search_identifier_idx;
DROP INDEX IF EXISTS hardware_catalog.aliases_search_trgm;
DROP INDEX IF EXISTS hardware_catalog.products_search_trgm;
DROP INDEX IF EXISTS hardware_catalog.vendors_search_trgm;
DROP FUNCTION IF EXISTS user_data.normalize_search_text(text);
DROP FUNCTION IF EXISTS software_catalog.normalize_search_text(text);
DROP FUNCTION IF EXISTS hardware_catalog.normalize_search_text(text);
-- The pg_trgm and btree_gin extensions stay installed: shared cluster
-- infrastructure owned by the migration layer, not by this deliverable.
