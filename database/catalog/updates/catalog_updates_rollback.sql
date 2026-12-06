-- Rollback for catalog_updates.sql (UAD-E14-WP13-T01, #1026).
-- Apply as a superuser in one transaction
-- (psql --single-transaction -v ON_ERROR_STOP=1).

DROP TRIGGER IF EXISTS applied_updates_append_only ON software_catalog.applied_updates;
DROP TRIGGER IF EXISTS applied_updates_append_only ON hardware_catalog.applied_updates;
DROP FUNCTION IF EXISTS software_catalog.reject_applied_rewrite();
DROP FUNCTION IF EXISTS hardware_catalog.reject_applied_rewrite();
DROP FUNCTION IF EXISTS software_catalog.apply_update(uuid);
DROP FUNCTION IF EXISTS software_catalog.approve_update(uuid);
DROP FUNCTION IF EXISTS hardware_catalog.apply_update(uuid);
DROP FUNCTION IF EXISTS hardware_catalog.approve_update(uuid);
DROP TABLE IF EXISTS software_catalog.applied_updates CASCADE;
DROP TABLE IF EXISTS software_catalog.staged_updates CASCADE;
DROP TABLE IF EXISTS hardware_catalog.applied_updates CASCADE;
DROP TABLE IF EXISTS hardware_catalog.staged_updates CASCADE;
