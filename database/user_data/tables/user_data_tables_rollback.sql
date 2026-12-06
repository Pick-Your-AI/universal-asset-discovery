-- Rollback for user_data_tables.sql. Apply as a superuser in one transaction.
-- Drops the seven tables (with their data) and the trigger function. The
-- #1014 base (schemas, roles, tenants, devices, raw_envelopes, observations) stays.

DROP TABLE IF EXISTS user_data.consent_events;
DROP TABLE IF EXISTS user_data.software_installations;
DROP TABLE IF EXISTS user_data.device_variables;
DROP TABLE IF EXISTS user_data.device_identifiers;
DROP TABLE IF EXISTS user_data.device_lifecycle_events;
DROP TABLE IF EXISTS user_data.device_associations;
DROP TABLE IF EXISTS user_data.tenant_members;
DROP FUNCTION IF EXISTS user_data.reject_history_rewrite();
