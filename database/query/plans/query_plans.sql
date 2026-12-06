-- Read-path indexes for representative high-cardinality queries, UAD-E14-WP10-T01 (#1023).
-- Target: PostgreSQL 16. Applies after the stack: #1014 storage.sql, #1015 user_data_tables.sql,
-- #1016, #1017, #1019 invariants, #1021 history_records.sql and #1020 indexes.sql.
-- Rollback: query_plans_rollback.sql (restores the #1020 index it replaces).
--
-- Each index serves a query in tests/fixtures/uad/e14/query/plans/queries.json,
-- measured before and after as uad_tenant_reader under RLS with keyset pagination.
-- RLS, policies and grants are not touched. Plain CREATE INDEX so that this file
-- runs in one transaction in tests; production uses CREATE INDEX CONCURRENTLY
-- through the #1018 runner.

-- authorized_timeline: with 1,440 rows in a 24-hour window the planner read the
-- whole window by bitmap and top-N sorted it, because an ordered scan of the
-- #1021 index must visit the heap for history_id on every row. The same key with
-- INCLUDE (history_id, value) lets a page come from an ordered index-only scan.
-- Same name and key as #1021's index, so it replaces it (the rollback restores it).
DROP INDEX user_data.observation_history_device_order_idx;
CREATE INDEX observation_history_device_order_idx ON user_data.observation_history
    (tenant_id, device_id, attribute, observed_at, ingested_at, source_id, source_record_id, revision)
    INCLUDE (history_id, value);

-- many_installs: a snapshot puts thousands of installations of one device on the
-- same observed_at. The #1020 index (tenant_id, device_id, observed_at DESC NULLS LAST)
-- leaves that tie unordered, so a keyset page must sort the whole tie group.
-- This index adds installation_id as the tie-breaker and still serves the #1020
-- device_installations shape (same leading columns and direction), so it replaces it.
CREATE INDEX software_installations_tenant_device_observed_id_idx
    ON user_data.software_installations (tenant_id, device_id, observed_at DESC NULLS LAST, installation_id DESC);
DROP INDEX user_data.software_installations_tenant_device_observed_idx;

-- catalog_devices: which devices in one tenant have one catalog release installed.
-- Partial: unmatched installations (software_catalog_id NULL) are never looked up this way.
CREATE INDEX software_installations_tenant_catalog_idx
    ON user_data.software_installations (tenant_id, software_catalog_id, device_id, installation_id)
    WHERE software_catalog_id IS NOT NULL;
