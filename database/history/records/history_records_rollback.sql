-- Rollback for history_records.sql. Apply as a superuser in one transaction.
-- Drops the as-of function, the ordered view, the history table (with its data)
-- and the supersession trigger function. user_data.reject_history_rewrite()
-- belongs to #1015 and stays.

DROP FUNCTION IF EXISTS user_data.observation_history_as_of(uuid, uuid, timestamptz, timestamptz);
DROP VIEW IF EXISTS user_data.observation_history_ordered;
DROP TABLE IF EXISTS user_data.observation_history;
DROP FUNCTION IF EXISTS user_data.check_history_supersession();
