# Database

Place PostgreSQL migrations, schema checks and synthetic seeds here. Use private user data roles and separately managed hardware and software catalog grants. Test forward migration, rollback and historical readback.

## Retention

`retention/` holds the retention engine, its SQL schema snippet and tests for UAD-E14-WP14-T01. Contract: `docs/architecture/contracts/e14-14-retention-policy.md`. Run `pytest -q database/retention/`; set `UAD_TEST_PG_CONTAINER` to a disposable PostgreSQL 16 container to also apply the SQL.
