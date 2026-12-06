-- Rollback for backup_role.sql. Apply as a superuser in one transaction.
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'uad_backup_reader') THEN
        EXECUTE 'DROP OWNED BY uad_backup_reader';
        EXECUTE 'DROP ROLE uad_backup_reader';
    END IF;
END $$;
