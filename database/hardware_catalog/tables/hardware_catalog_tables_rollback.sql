-- Rollback for hardware_catalog_tables.sql. Apply as a superuser in one transaction.
-- Drops the event trigger, the six tables (with their data) and the functions.
-- The #1014 base (schemas, roles, hardware_catalog.hardware_products) stays.

DROP EVENT TRIGGER IF EXISTS hardware_catalog_no_unit_columns;
DROP FUNCTION IF EXISTS hardware_catalog.reject_unit_columns();
DROP TABLE IF EXISTS hardware_catalog.specifications;
DROP TABLE IF EXISTS hardware_catalog.aliases;
DROP TABLE IF EXISTS hardware_catalog.identifiers;
DROP TABLE IF EXISTS hardware_catalog.revisions;
DROP TABLE IF EXISTS hardware_catalog.products;
DROP TABLE IF EXISTS hardware_catalog.vendors;
DROP FUNCTION IF EXISTS hardware_catalog.evidence_ok(jsonb);
DROP FUNCTION IF EXISTS hardware_catalog.no_unit_keys(jsonb);
