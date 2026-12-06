# Database

Place PostgreSQL migrations, schema checks and synthetic seeds here. Use private user data roles and separately managed hardware and software catalog grants. Test forward migration, rollback and historical readback.

## Raw observations

`raw_observations/` holds the append-only raw envelope store, its SQL and tests for UAD-E14-WP12-T01 (the work item's `db/raw/observations/` maps here). Contract: `docs/architecture/contracts/e14-12-raw-observations.md`. Run `pytest -q database/raw_observations/`; set `UAD_TEST_PG_CONTAINER` (docker exec) or `UAD_TEST_PG_DSN` (host psql, superuser) to also run the live PostgreSQL 16 test.
