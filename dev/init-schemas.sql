-- Synthetic dev-only bootstrap for the disposable local stack
-- (UAD-E17-WP01-T01, #1278). Runs once on an empty data volume via the
-- postgres image entrypoint. Throwaway schemas and deterministic seeds only:
-- never pointed at a production database.

CREATE SCHEMA IF NOT EXISTS user_data;
CREATE SCHEMA IF NOT EXISTS hardware_catalog;
CREATE SCHEMA IF NOT EXISTS software_catalog;

CREATE TABLE IF NOT EXISTS user_data.synthetic_observations (
    observation_id uuid PRIMARY KEY,
    source text NOT NULL CHECK (source IN ('boinc', 'foldingathome')),
    device_uuid text NOT NULL,
    raw_value jsonb NOT NULL,
    observed_at timestamptz NOT NULL DEFAULT now()
);

INSERT INTO user_data.synthetic_observations (observation_id, source, device_uuid, raw_value)
SELECT gen_random_uuid(), seed.source, seed.device_uuid, seed.raw_value::jsonb
  FROM (VALUES
    ('boinc', '15941709-aeca-49bd-bad5-7bda6f21a620',
     '{"p_ncpus": 8, "workload_started": false}'),
    ('foldingathome', '15941709-aeca-49bd-bad5-7bda6f21a620',
     '{"cpus": 8, "slot": "01", "workload_started": false}')
  ) AS seed(source, device_uuid, raw_value);

CREATE TABLE IF NOT EXISTS hardware_catalog.product_entries (
    product_id uuid PRIMARY KEY,
    vendor text NOT NULL,
    model text NOT NULL,
    synthetic boolean NOT NULL DEFAULT true
);

INSERT INTO hardware_catalog.product_entries (product_id, vendor, model) VALUES
    (gen_random_uuid(), 'SyntheticVendor', 'Synthetic CPU A'),
    (gen_random_uuid(), 'SyntheticVendor', 'Synthetic GPU A');
