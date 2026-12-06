# Database

Place PostgreSQL migrations, schema checks and synthetic seeds here. Use private user data roles and separately managed hardware and software catalog grants. Test forward migration, rollback and historical readback.

## Migration releases

`migrate/releases/` holds the release runner, bootstrap and synthetic release set for UAD-E14-WP05-T01 (the work item's `db/migrate/releases/` maps here). Contract: `docs/architecture/contracts/e14-05-migrate-releases.md`. Run `pytest -q database/migrate/`; set `UAD_TEST_PG_CONTAINER` or `UAD_TEST_PG_DSN` to also run the live PostgreSQL 16 test.
