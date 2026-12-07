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
```
