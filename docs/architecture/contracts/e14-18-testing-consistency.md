# E14-18: Transactional Consistency Testing — Snapshots, Migrations, RLS

Contract for `UAD-E14-WP18-T01` ([#1085](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1085)). Defines the consistency harness that validates transactional integrity across snapshots, migrations and retries: forward+rollback+reapply integrity, the cross-schema boundary, append-only history triggers, and RLS isolation — plus negative controls for orphan, duplication and race-rollback scenarios. Implementation: `database/testing/consistency/verify_db_testing_consistency.py` (Python 3.12+ stdlib only), test suite `test_db_testing_consistency.py`, synthetic scenario `fixtures/consistency-cases.json`.

## 1. Path mapping

The work-item deliverable path `db/testing/consistency/` **maps to `database/testing/consistency/`**. The repository convention forbids a top-level `db/` directory (enforced by the advisory pre-flight audit); all database artifacts live under `database/`. Tests assert that no top-level `db/` path exists.

## 2. The four consistency dimensions

The harness applies the full deployable stack (storage #1014, user_data tables #1015, hardware catalog tables #1016, software catalog tables #1017, invariants #1019, history records #1021), seeds the synthetic scenario, and validates:

1. **Snapshot integrity**: a snapshot captures per-table row counts, lineage FK violations (`public.uad_inv_foreign_key_violations()`), ENUM-type violations and unit/tenant columns in the catalogs. After a **full rollback** (schemas gone), **reapply + reseed**, the second snapshot must equal the first — row counts, lineage FKs and catalog tenant-data absence reconcile across fixture repeats.
2. **Cross-schema boundary**: zero cross-schema foreign keys, zero PG ENUM types, zero `tenant_id` / `device_id` / `serial_number` / `raw_payload` columns in `hardware_catalog` / `software_catalog` (invariant functions from #1019).
3. **Append-only history**: `UPDATE`, `DELETE` and `TRUNCATE` on the history tables (`device_identifiers`, `consent_events`, `device_lifecycle_events`, `device_variables`, `software_installations`) are each refused (SQLSTATE `42501`, "append-only") and row counts are unchanged.
4. **RLS isolation**: tenant A sees exactly its one observation, tenant B exactly its one, an unset `uad.tenant_id` sees none; `uad_ingest_writer` cannot insert a row for another tenant (`42501`, policy check).

## 3. Negative controls

- **Race rollback**: a transaction that inserts and then `ROLLBACK`s leaves no partial rows (count unchanged).
- **Orphan**: an observation referencing an unknown device is refused (`23503`, foreign key).
- **Duplication**: a second raw envelope with the same tenant+source+record is refused (`23505`, unique).

## 4. Synthetic scenario (`fixtures/consistency-cases.json`)

Two tenants and two devices; two raw envelopes, observations, device identifiers and software installations (one per tenant); one hardware vendor/product and one software product. Expected counts, the append-only table list, the forbidden catalog columns and the RLS expectations are all pinned in the fixture — all data synthetic and deterministic, so repeats are byte-comparable.

## 5. Static checks

The static layer (always run, no SQL) validates: fixture well-formedness (UUIDs, table/count map, RLS expectations), presence of all four dimension functions in the harness, presence and completeness of the stack and rollback stack files, the contract mapping and semantics, and unique bare module names.

## 6. Verification

Static:

```sh
PYTHONPATH=packages pytest -p no:cacheprovider -q database/testing/consistency/
```

Live (PostgreSQL 16+, only when `UAD_TEST_PG_CONTAINER` or `UAD_TEST_PG_DSN` is set; otherwise skipped, never reported as passed):

```sh
python3 database/testing/consistency/verify_db_testing_consistency.py --live
```

The live run performs the full apply → seed → verify → rollback → reapply → reseed → verify cycle on a disposable scratch database and reports the reconciled snapshots and every dimension's outcome.
