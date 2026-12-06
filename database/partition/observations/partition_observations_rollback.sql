-- Rollback for partition_observations.sql. Apply as a superuser in one transaction.
-- Drops the partitioned table with all attached partitions, any detached monthly
-- partitions left by a detach, and the functions. #1015's reject_history_rewrite stays.

DROP FUNCTION IF EXISTS user_data.observation_history_observed_between(uuid, uuid, timestamptz, timestamptz);
DROP TABLE IF EXISTS user_data.observation_history_monthly;
DO $$
DECLARE
    t text;
BEGIN
    FOR t IN SELECT tablename FROM pg_tables
              WHERE schemaname = 'user_data' AND tablename ~ '^observation_history_m[0-9]{4}_[0-9]{2}$' LOOP
        EXECUTE format('DROP TABLE user_data.%I', t);
    END LOOP;
END $$;
DROP FUNCTION IF EXISTS user_data.ensure_observation_history_partitions(timestamptz, timestamptz);
DROP FUNCTION IF EXISTS user_data.check_monthly_history_revision();
