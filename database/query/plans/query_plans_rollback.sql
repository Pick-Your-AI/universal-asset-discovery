-- Rollback for query_plans.sql: drops its new indexes and restores the #1020 and #1021 indexes it replaced.
DROP INDEX IF EXISTS user_data.software_installations_tenant_catalog_idx;
CREATE INDEX IF NOT EXISTS software_installations_tenant_device_observed_idx
    ON user_data.software_installations (tenant_id, device_id, observed_at DESC NULLS LAST);
DROP INDEX IF EXISTS user_data.software_installations_tenant_device_observed_id_idx;
DROP INDEX IF EXISTS user_data.observation_history_device_order_idx;
CREATE INDEX observation_history_device_order_idx ON user_data.observation_history
    (tenant_id, device_id, attribute, observed_at, ingested_at, source_id, source_record_id, revision);
