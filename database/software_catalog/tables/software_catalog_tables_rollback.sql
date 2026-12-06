-- Rollback for software_catalog_tables.sql (UAD-E14-WP04-T01, #1017).
-- Apply as a superuser in one transaction
-- (psql --single-transaction -v ON_ERROR_STOP=1).

DROP TABLE IF EXISTS software_catalog.software_release_licenses CASCADE;
DROP TABLE IF EXISTS software_catalog.software_licenses CASCADE;
DROP TABLE IF EXISTS software_catalog.software_packages CASCADE;
DROP TABLE IF EXISTS software_catalog.software_release_platforms CASCADE;
DROP TABLE IF EXISTS software_catalog.software_release_versions CASCADE;
DROP TABLE IF EXISTS software_catalog.software_editions CASCADE;
DROP TABLE IF EXISTS software_catalog.software_product_aliases CASCADE;
DROP TABLE IF EXISTS software_catalog.software_products CASCADE;
