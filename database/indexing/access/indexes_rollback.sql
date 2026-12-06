-- Rollback for indexes.sql: drops the six indexes. Tables and data stay.
DROP INDEX IF EXISTS user_data.observations_tenant_device_observed_idx;
DROP INDEX IF EXISTS user_data.observations_tenant_ingested_idx;
DROP INDEX IF EXISTS user_data.observations_tenant_catalog_idx;
DROP INDEX IF EXISTS user_data.software_installations_tenant_device_observed_idx;
DROP INDEX IF EXISTS user_data.device_variables_tenant_device_name_observed_idx;
DROP INDEX IF EXISTS software_catalog.software_packages_release_idx;
