-- Indexes for measured query shapes, UAD-E14-WP07-T01 (#1020). Target: PostgreSQL 16.
-- Applies after the deployable stack: database/architecture/storage/storage.sql (#1014),
-- database/user_data/tables/user_data_tables.sql (#1015),
-- database/hardware_catalog/tables/hardware_catalog_tables.sql (#1016),
-- database/software_catalog/tables/software_catalog_tables.sql (#1017).
-- Rollback: indexes_rollback.sql.
--
-- Every index here serves a named query shape in
-- tests/fixtures/uad/e14/indexing/access/shapes.json and nothing else; the
-- verifier requires the set of new indexes to equal the shapes' index names
-- and each index to be used by its shape. Shapes already served by a
-- constraint index get no new index.
--
-- Plain CREATE INDEX so that this file runs in one transaction in tests.
-- On a populated production database, apply each statement with
-- CREATE INDEX CONCURRENTLY outside a transaction (contract section 6).

-- device_timeline: latest observations of one device in one tenant.
CREATE INDEX observations_tenant_device_observed_idx
    ON user_data.observations (tenant_id, device_id, observed_at DESC);

-- tenant_recent_ingest: what one tenant ingested since a time.
CREATE INDEX observations_tenant_ingested_idx
    ON user_data.observations (tenant_id, ingested_at);

-- tenant_catalog_reverse: observations in one tenant matched to one catalog id.
-- Partial: unmatched observations (catalog_id NULL) are most rows and never looked up this way.
CREATE INDEX observations_tenant_catalog_idx
    ON user_data.observations (tenant_id, catalog_id) WHERE catalog_id IS NOT NULL;

-- device_installations: latest software installations of one device.
CREATE INDEX software_installations_tenant_device_observed_idx
    ON user_data.software_installations (tenant_id, device_id, observed_at DESC NULLS LAST);

-- variable_history: history of one variable on one device.
CREATE INDEX device_variables_tenant_device_name_observed_idx
    ON user_data.device_variables (tenant_id, device_id, name, observed_at DESC NULLS LAST);

-- release_packages: packages of one release; also the ON DELETE CASCADE path
-- from software_release_versions, which otherwise scans the whole table.
CREATE INDEX software_packages_release_idx
    ON software_catalog.software_packages (release_id);
