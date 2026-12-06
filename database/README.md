# Database

Place PostgreSQL migrations, schema checks and synthetic seeds here. Use private user data roles and separately managed hardware and software catalog grants. Test forward migration, rollback and historical readback.

## Migration 0001

- `migrations/0001_three_schemas_and_rls.sql` creates `user_data`, `hardware_catalog` and `software_catalog`, six NOLOGIN least-privilege roles, `user_data.raw_envelopes` and `user_data.observations` with forced row-level security on every `user_data` table (scope: session setting `uad.tenant_id`), and CHECK constraints that reject `serial_number`, `device_id`, `tenant_id` and `raw_payload` keys at any depth of catalog JSON.
- `migrations/0001_rollback.sql` drops the three schemas and the six roles.
- Raw envelopes are stored as received in `jsonb`; encryption at rest is not part of 0001.

## Verification

```sh
python3 database/verify_postgres.py --check-sql-only        # static checks, no server
docker run -d --rm --name uad-pg16 -e POSTGRES_PASSWORD=local postgres:16
UAD_TEST_PG_CONTAINER=uad-pg16 python3 database/verify_postgres.py
UAD_TEST_PG_DSN=postgresql://postgres@localhost/postgres python3 database/verify_postgres.py
pytest -q database/    # live test runs only when one of the variables above is set
```

Live mode needs a superuser on a disposable PostgreSQL 16+ server: it works in a scratch database, but the 0001 roles are cluster-wide.

## Retention

`retention/` holds the retention engine, its SQL schema snippet and tests for UAD-E14-WP14-T01. Contract: `docs/architecture/contracts/e14-14-retention-policy.md`. Run `pytest -q database/retention/`; set `UAD_TEST_PG_CONTAINER` to a disposable PostgreSQL 16 container to also apply the SQL.

## Raw observations

`raw_observations/` holds the append-only raw envelope store, its SQL and tests for UAD-E14-WP12-T01 (the work item's `db/raw/observations/` maps here). Contract: `docs/architecture/contracts/e14-12-raw-observations.md`. Run `pytest -q database/raw_observations/`; set `UAD_TEST_PG_CONTAINER` (docker exec) or `UAD_TEST_PG_DSN` (host psql, superuser) to also run the live PostgreSQL 16 test.

## Migration releases

`migrate/releases/` holds the release runner, bootstrap and synthetic release set for UAD-E14-WP05-T01 (the work item's `db/migrate/releases/` maps here). Contract: `docs/architecture/contracts/e14-05-migrate-releases.md`. Run `pytest -q database/migrate/`; set `UAD_TEST_PG_CONTAINER` or `UAD_TEST_PG_DSN` to also run the live PostgreSQL 16 test.

## Storage ownership and access roles

`architecture/storage/` holds the three-schema DDL, roles, access matrix and verifier for UAD-E14-WP01-T01 (the work item's `db/architecture/storage/` maps here). Contract: `docs/architecture/contracts/e14-01-architecture-storage.md`. Run `pytest -q database/architecture/`; set `UAD_TEST_PG_CONTAINER` or `UAD_TEST_PG_DSN` to also run the live PostgreSQL 16 checks.
