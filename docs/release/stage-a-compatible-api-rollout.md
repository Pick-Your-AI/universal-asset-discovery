# Stage a Compatible API Rollout

- **Work item:** `UAD-E17-WP11-T01` ([#1288](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1288)) · parent `UAD-E17-WP11` ([#1267](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1267)) · subtask `UAD-E17-WP11-T01-ST01` ([#1311](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1311))
- **Deliverable:** [`deploy/api/rollout.yaml`](../../deploy/api/rollout.yaml)
- **Rollout verifier & handoff harness:** [`deploy/api/e17_wp11_stage_a_compatible_api_rollout.py`](../../deploy/api/e17_wp11_stage_a_compatible_api_rollout.py)
- **Contract tests:** [`tests/contracts/test_e17_wp11_stage_a_compatible_api_rollout.py`](../../tests/contracts/test_e17_wp11_stage_a_compatible_api_rollout.py)

## 1. Expand-Schema Compatibility Window & Readiness Gate

`deploy/api/rollout.yaml` stages candidate `uad-api` instances (`1.1.0`) alongside active `1.0.0` instances strictly inside the `0002_display_name_expand` window (`phase: expand`, active readers `[1, 2]`):

| Schema / Ledger State | `/readyz` Status | Reason Code | Traffic Routed |
| --- | --- | --- | --- |
| Revision `0002`, `expand`, readers `[1, 2]`, checksum valid, no pending migrations | `200 OK` | `ready` | Allowed |
| Revision `0001` (pre-expand `N-1`) | `503 Service Unavailable` | `old_schema_revision` | Blocked (`0` requests) |
| Missing/empty schema revision (`None`) | `503 Service Unavailable` | `missing_schema_revision` | Blocked (`0` requests) |
| Pending unapplied migrations (`("0002_display_name_expand",)`) | `503 Service Unavailable` | `pending_migrations` | Blocked (`0` requests) |
| Revision `0003` (`contract`, reader `1` dropped) | `503 Service Unavailable` | `schema_revision_blocked` | Blocked (`0` requests) |
| Ledger checksum mismatch | `503 Service Unavailable` | `ledger_checksum_mismatch` | Blocked (`0` requests) |
| Instance draining | `503 Service Unavailable` | `instance_draining` | Blocked (`0` requests) |

## 2. Graceful Drain & Rolling Handoff

1. Candidate instance (`1.1.0`) starts unready while migrations are pending; the readiness-gated router routes `0` ingest requests to it (`rejected_unready_count` / router probe count blocks traffic).
2. Once `0002_display_name_expand` is applied and `/readyz` returns `200`, the router promotes the candidate and the retiring instance (`1.0.0`) enters drain (`max_unavailable: 0`, `max_surge: 1`).
3. New ingest requests hitting a draining instance immediately fail closed with retryable `503 Service Unavailable` (`error: "instance_draining"`, `retryable: true`, `Retry-After: 2`).
4. In-flight requests either:
   - **Complete before `drain_deadline_ms`:** commit once (`commit_count: 1`, `receipt_count: 1`), then any client retry with the same `Idempotency-Key` against the candidate yields `202` (`outcome: "duplicate"`, `committed_now: false`) with the **exact same `receipt_id`** and **one logical record**.
   - **Exceed `drain_deadline_ms`:** abort before commit (`aborted_in_flight_count: 1`, `commit_count: 0`) and return retryable `503` (`error: "drain_deadline_exceeded"`, `retryable: true`, `committed: false`); retrying with the same `Idempotency-Key` against the ready candidate commits cleanly once (`commit_count: 1`, `receipt_count: 1`).

## 3. Three-Collection Separation & Passive Discovery Invariants

- All unit-specific envelopes, observations, and idempotency receipts are persisted exclusively in `user_data`.
- `hardware_catalog` and `software_catalog` reject unit/tenant fields (`serial_number`, `device_id`, `tenant_id`, `raw_payload`, `raw_value`) at any JSON depth.
- Observations preserve raw source payload lineage (`source_id`, `source_record_id`, `observed_at`, `ingested_at`, `collector_version`, `schema_version`, `payload_sha256`), keep `catalog_id: null` and `match_confidence: null` (`unverified: true`) until matched, and enforce passive discovery (`passive_only: true`, `compute_opt_in: false`) with zero workload keys.

## 4. Offline Verification Commands

```sh
python3 -B deploy/api/e17_wp11_stage_a_compatible_api_rollout.py --check-only
python3 -B deploy/api/e17_wp11_stage_a_compatible_api_rollout.py --simulate-handoff graceful_complete
python3 -B deploy/api/e17_wp11_stage_a_compatible_api_rollout.py --simulate-handoff deadline_exceeded
PYTHONPATH=packages /tmp/uad-pytest-venv/bin/pytest -p no:cacheprovider -q tests/contracts/test_e17_wp11_stage_a_compatible_api_rollout.py
PYTHONPATH=packages /tmp/uad-pytest-venv/bin/pytest -p no:cacheprovider -q tests/contracts/test_e17_wp11_st01_readiness_and_graceful_drain.py
```

## 5. ST01 Readiness & Graceful Drain Verification Matrix (`UAD-E17-WP11-T01-ST01`, #1311)

- **Synthetic fixture matrix:** [`tests/fixtures/release/e17-wp11-st01/readiness-and-drain-cases.json`](../../tests/fixtures/release/e17-wp11-st01/readiness-and-drain-cases.json)
- **ST01 contract test suite:** [`tests/contracts/test_e17_wp11_st01_readiness_and_graceful_drain.py`](../../tests/contracts/test_e17_wp11_st01_readiness_and_graceful_drain.py)

<!-- BEGIN e17-wp11-st01-readiness-drain-matrix -->
| Case ID | Kind | Expected Outcome / Reason |
| --- | --- | --- |
| `st01_probe_ready_expand_0002` | `positive` | `200 ready` |
| `st01_probe_neg_pending_migrations_on_0002` | `negative_control` | `503 pending_migrations` |
| `st01_probe_neg_old_revision_with_pending_expand` | `negative_control` | `503 old_schema_revision` |
| `st01_probe_neg_missing_revision` | `negative_control` | `503 missing_schema_revision` |
| `st01_probe_neg_contract_revision_blocked` | `negative_control` | `503 schema_revision_blocked` |
| `st01_probe_neg_ledger_checksum_mismatch` | `negative_control` | `503 ledger_checksum_mismatch` |
| `st01_probe_neg_schema_window_reader_mismatch` | `negative_control` | `503 schema_window_mismatch` |
| `st01_probe_neg_database_unavailable` | `negative_control` | `503 database_unavailable` |
| `st01_probe_neg_instance_draining` | `negative_control` | `503 instance_draining` |
| `st01_pos_unready_candidate_zero_traffic_and_graceful_drain` | `positive` | `drained_cleanly`, `duplicate` replay, `commit_count=1` |
| `st01_pos_pending_migration_on_0002_blocks_candidate_until_cleared` | `positive` | `0` routed before clear, `200` after clear |
| `st01_pos_drain_deadline_exceeded_retryable_then_single_commit` | `positive` | `drain_deadline_exceeded` (`503`), retry commits once |
| `st01_pos_mixed_outstanding_requests_partial_commit_and_deadline_abort` | `positive` | fast commits, slow aborts `503`, retry yields `commit_count=2` |
| `st01_neg_direct_ingest_to_unready_pending_candidate_fails_closed` | `negative_control` | `503 pending_migrations`, `commit_count=0` |
| `st01_neg_idempotency_key_conflict_on_retry_after_drain` | `negative_control` | `409 idempotency_conflict`, `commit_count=1` |
| `st01_neg_missing_idempotency_key_rejected` | `negative_control` | `400 missing_idempotency_key`, `commit_count=0` |
| `st01_neg_passive_discovery_and_catalog_isolation_guards` | `negative_control` | `400 passive_discovery_violation` / `CatalogIsolationError` |
| `st01_neg_manifest_policy_violations` | `negative_control` | `RolloutConfigError` fail-closed |
<!-- END e17-wp11-st01-readiness-drain-matrix -->
