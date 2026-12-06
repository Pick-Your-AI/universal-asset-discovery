# Database

Place PostgreSQL migrations, schema checks and synthetic seeds here. Use private user data roles and separately managed hardware and software catalog grants. Test forward migration, rollback and historical readback.

## Storage ownership and access roles

`architecture/storage/` holds the three-schema DDL, roles, access matrix and verifier for UAD-E14-WP01-T01 (the work item's `db/architecture/storage/` maps here). Contract: `docs/architecture/contracts/e14-01-architecture-storage.md`. Run `pytest -q database/architecture/`; set `UAD_TEST_PG_CONTAINER` or `UAD_TEST_PG_DSN` to also run the live PostgreSQL 16 checks.
