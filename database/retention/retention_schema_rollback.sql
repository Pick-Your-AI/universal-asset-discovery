-- Rollback for retention_schema.sql. Apply as a superuser in one transaction.
-- Drops the five retention tables and the worker role. The user_data schema
-- stays: the base user_data migration owns it.

DROP TABLE IF EXISTS user_data.retention_audit_counts;
DROP TABLE IF EXISTS user_data.retention_tombstones;
DROP TABLE IF EXISTS user_data.legal_holds;
DROP TABLE IF EXISTS user_data.consents;
DROP TABLE IF EXISTS user_data.retention_policies;

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'uad_retention_worker') THEN
        DROP OWNED BY uad_retention_worker;
        DROP ROLE uad_retention_worker;
    END IF;
END $$;
