# Data Lifecycle Architecture Contract (`uad.data-lifecycle-architecture.v1`)

End-to-end lifecycle for every record across the three collections:

    ingest -> active -> archived -> tombstoned -> reconciled

- **Sealed ingest**: payload SHA-256 digest and auth tag verified on read; unsealed records never activate.
- **Archival**: offload to detached partitions (3B offload) with restore back to active.
- **Legal hold**: an overlay on `ingest`/`active`/`archived` with highest precedence; suppresses deletion and restore-time deletion promotion.
- **Deletion**: `erasure` (consent revoke) or `retention_expiry` purges the value, keeps lineage ids and digest, and emits a LineageTombstone with a scoped deletion receipt.
- **Reconciliation**: `gate_m6_restore_deletion_drill` confirms a tombstoned record is absent from the restored dataset before promotion to the terminal `reconciled` (`RECONCILED_DELETED`).
- **Domain owners**: collection owners per the three-collection contract; user_data retention-class owners per the retention policy contract (#1081).

Artifacts:

- [Reference module](data_lifecycle.py) — stdlib state machine and fixture replayer.
- [Tests](test_data_lifecycle_architecture.py) — replay and invariant tests.
- [Synthetic fixture](../../../tests/fixtures/planning/e02/lifecycle.json) — 21 cases across all three collections.
- [Planning specification](../../planning/e02/lifecycle.md).
