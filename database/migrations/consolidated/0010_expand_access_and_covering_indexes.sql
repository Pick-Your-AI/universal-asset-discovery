-- 0010 (expand): Final access and #1023 covering indexes (omits superseded intermediates).
-- Consolidated from database/indexing/access/indexes.sql (#1020) and
-- database/query/plans/query_plans.sql (#1023).

SET LOCAL ROLE uad_migrator;

-- device_timeline: latest observations of one device in one tenant.
CREATE INDEX observations_tenant_device_observed_idx
    ON user_data.observations (tenant_id, device_id, observed_at DESC);

-- tenant_recent_ingest: what one tenant ingested since a time.
CREATE INDEX observations_tenant_ingested_idx
    ON user_data.observations (tenant_id, ingested_at);

-- tenant_catalog_reverse: observations in one tenant matched to one catalog uuid.
CREATE INDEX observations_tenant_catalog_idx
    ON user_data.observations (tenant_id, catalog_id) WHERE catalog_id IS NOT NULL;

-- tenant_catalog_subject_reverse: observations matched to text catalog subject IDs.
CREATE INDEX observations_tenant_catalog_subject_idx
    ON user_data.observations (tenant_id, catalog_kind, catalog_subject_id)
    WHERE catalog_subject_id IS NOT NULL;

-- variable_history: history of one variable on one device.
CREATE INDEX device_variables_tenant_device_name_observed_idx
    ON user_data.device_variables (tenant_id, device_id, name, observed_at DESC NULLS LAST);

-- release_packages: packages of one release (and ON DELETE CASCADE path).
CREATE INDEX software_packages_release_idx
    ON software_catalog.software_packages (release_id);

-- #1023 authorized_timeline: covering index for ordered index-only scans.
CREATE INDEX observation_history_device_order_idx ON user_data.observation_history
    (tenant_id, device_id, attribute, observed_at, ingested_at, source_id, source_record_id, revision)
    INCLUDE (history_id, value);

-- #1023 many_installs: tie-broken keyset pagination index (replaces #1020 shape).
CREATE INDEX software_installations_tenant_device_observed_id_idx
    ON user_data.software_installations (tenant_id, device_id, observed_at DESC NULLS LAST, installation_id DESC);

-- #1023 catalog_devices: partial index for software catalog release lookups.
CREATE INDEX software_installations_tenant_catalog_idx
    ON user_data.software_installations (tenant_id, software_catalog_id, device_id, installation_id)
    WHERE software_catalog_id IS NOT NULL;

RESET ROLE;
