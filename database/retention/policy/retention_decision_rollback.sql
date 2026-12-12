-- Rollback for database/retention/policy/retention_decision.sql (UAD-E14-WP14, #1065).
SET LOCAL ROLE uad_migrator;

DROP FUNCTION IF EXISTS user_data.retention_decide(uuid, text, uuid, uuid, timestamptz, timestamptz);

RESET ROLE;
