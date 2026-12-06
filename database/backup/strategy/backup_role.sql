-- Least-privilege backup role for UAD-E14-WP15-T01 (#1082). Target: PostgreSQL 16.
-- Applies after the deployable stack (database/architecture/storage/storage.sql and the
-- table migrations). Apply as a superuser in one transaction. Rollback: backup_role_rollback.sql.
--
-- uad_backup_reader can read the three schemas and nothing else, and cannot write.
-- It needs BYPASSRLS because pg_dump refuses to dump a table whose row-level
-- security would hide rows (it sets row_security = off). It is NOLOGIN: a
-- backup job logs in as its own login role granted this group, from the
-- backup host only. Physical base backups use a separate REPLICATION role,
-- which this file does not create.

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'uad_backup_reader') THEN
        CREATE ROLE uad_backup_reader NOLOGIN BYPASSRLS;
    END IF;
END $$;

GRANT USAGE ON SCHEMA user_data, hardware_catalog, software_catalog TO uad_backup_reader;
GRANT SELECT ON ALL TABLES IN SCHEMA user_data, hardware_catalog, software_catalog TO uad_backup_reader;
GRANT SELECT ON ALL SEQUENCES IN SCHEMA user_data, hardware_catalog, software_catalog TO uad_backup_reader;
