# E12-01 ingest pipeline architecture contract

- Work item: `UAD-E12-WP01-T01` ([#853](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/853)), parent `UAD-E12-WP01` ([#833](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/833))
- Contract version: `1.0.0` (`PIPELINE_VERSION` in the model; a test keeps them equal)
- Executable model: [`services/ingest/architecture/pipeline/pipeline.py`](../../../services/ingest/architecture/pipeline/pipeline.py), tests in [`test_pipeline.py`](../../../services/ingest/architecture/pipeline/test_pipeline.py)
- Related: [data flow](../data-flow.md), [source provenance](../../data-model/source-provenance.md), [three collections](../three-collections.md), [observation schema v1](../../../schemas/observations/v1.json)

## 1. Scope

This contract defines the boundaries between the six ingest stages, what each stage keeps durable, and what happens when the process dies between stages.

The model in `pipeline.py` is a contract model, not a service. Its in-memory stores stand in for PostgreSQL `user_data` and a queue, and their durability rules are the contract. Transport, the queue product and the database migrations belong to other issues.

## 2. Pipeline diagram (v1.0.0)

```mermaid
flowchart LR
    C[passive collector] -->|envelope v1 + credential| S1[receive]
    S1 --> S2[validate_seal]
    S2 -->|one transaction| S3[persist_raw]
    S3 -->|outbox row| S4[queue_publish]
    S4 -->|ids only, at least once| S5[normalize]
    S5 --> S6[project]
    S3 -.-> UD[(user_data: raw envelopes, outbox)]
    S5 -.-> UD
    S6 -.-> UD
```

Every arrow carries `tenant_id`, `device_id` and `source_namespace`. The tenant comes from the collector credential. A `tenant_id` field in the envelope body is rejected, not trusted.

## 3. Stages

| Stage | Input | Checks and work | Durable effect | Output |
|---|---|---|---|---|
| `receive` | body bytes, credential | size bound (256 KiB, provisional) before parsing; credential known and not revoked; body is a JSON object | none | parsed envelope + credential binding |
| `validate_seal` | envelope | exact v1 field set and `schema_version` 1.0.0; UUID formats; `device_id` equals the credential's device; registered passive source; no workload keys at any depth; `raw_value` keys in the source's allowlist; **then** SHA-256 of the canonical `raw_value` | none | sealed fields with tenant, device, namespace |
| `persist_raw` | sealed fields | idempotency key `(tenant_id, source_namespace, source_id, source_record_id)`: same digest gives a duplicate receipt; a different digest is kept as a new revision with `conflict = true` and `supersedes` | envelope, key index and outbox row, in **one** transaction | receipt (`stored`, `duplicate`, `conflict_preserved`): the collector's ack |
| `queue_publish` | outbox rows in state `pending` | relay publishes `{kind: observation, envelope_id, tenant_id, device_id, source_namespace, pipeline_version}`; no payload in the queue | outbox row set to `published` after publish | at-least-once message |
| `normalize` | message | rejects any message kind except `observation`; loads the raw envelope from `user_data`; runs the namespace's normalizer (`boinc`, `fah`); missing values stay `null` and are listed as `unresolved` | normalized observation keyed by `envelope_id` (skipped if already present) | normalized observation |
| `project` | normalized observation | adds it to the `(tenant_id, device_id, kind)` projection; keeps every revision of every source; state is `consistent` when the latest revision of each source agrees, otherwise `conflicting` | projection entry keyed by `envelope_id`; then the message is acknowledged | projection |

## 4. Failure table

A crash loses process memory only. `Durable` (user_data rows, outbox, queue) survives. The collector retries until it gets a receipt. The queue returns unacknowledged messages after a restart.

| Fault point | Durable state at the crash | Recovery | Result | Preserved |
|---|---|---|---|---|
| `before_raw_persist` | nothing | collector gets no receipt and retries | stored once | tenant, device and namespace come from the credential and source again on retry |
| `after_raw_persist` | envelope + key + outbox `pending` (all or none) | collector retries without the receipt; the idempotency key matches the digest | `duplicate` receipt with the same `envelope_id`; the relay still publishes once | the stored envelope, unchanged |
| `before_queue_publish` | outbox `pending`, no message | relay on restart scans `pending` rows | published once, then normalized and projected | message carries tenant, device, namespace from the stored envelope |
| `after_queue_publish` | message in the queue, outbox still `pending` | relay publishes again | two messages; normalize and project are idempotent per `envelope_id` | one observation, one projection entry |
| `after_normalize` | normalized observation, message not acknowledged | queue redelivers after restart | normalize is skipped (already present); project runs once; ack | one observation, one projection entry |

Rejections at `receive` or `validate_seal` store nothing and are not retried automatically.

## 5. Idempotency and conflict preservation

- **Duplicates.** The same source record with the same digest is a duplicate. The pipeline writes nothing new and returns the original `envelope_id`.
- **Same source record, different content.** This is a new revision. The pipeline sets `revision = n + 1`, `supersedes` = the previous `envelope_id`, and `conflict = true`. Both revisions stay in raw storage and in the projection history, so nothing is overwritten.
- **Two sources for the same fact.** They keep separate envelopes and observations. The dual-source fixture (BOINC and Folding@home on one synthetic device) projects as `consistent`. If the sources disagree, the projection is `conflicting`, and both observations stay.

Conflict resolution itself (choosing or versioning a winner) belongs to the matching and resolution issues. This contract only guarantees that the evidence is kept.

## 6. Passive-only boundary

Collectors discover; they never run work. The pipeline enforces this boundary in four places:

1. Only sources registered with `passive = true` are accepted. A non-passive source cannot be registered: compute participation (BOINC or Folding@home workloads) needs a separate opt-in service with resource controls (AGENTS.md).
2. Workload keys (`command`, `exec`, `execute`, `run`, `start`, `start_workload`, `workload`, `attach_project`, `project_url`, `schedule`, `enable_compute`) anywhere in `raw_value` or `normalized_value` are rejected before anything is sealed.
3. The queue carries only `kind = observation`, and `normalize` rejects any other kind.
4. The pipeline's public interface is `submit`, `relay`, `consume_one` and `run_until_idle`. Nothing in it sends to a device or starts a workload. A test pins this interface.

## 7. Acceptance traceability

| Requirement | Section | Tests |
|---|---|---|
| Versioned diagram | 2 | `test_contract_version_and_stage_order_match_the_code` |
| Failure table preserves tenant, device UUID and source namespace | 2, 4 | `test_dual_source_keeps_tenant_device_and_namespace_through_every_stage`, `test_every_fault_point_has_a_failure_table_row_and_a_test` |
| Passive collectors cannot start workloads | 6 | `test_workload_keys_are_rejected_before_anything_is_stored`, `test_non_passive_source_cannot_be_registered`, `test_pipeline_emits_observations_only_and_has_no_workload_interface` |
| Tabletop crash before and after raw persist | 4 | `test_crash_before_raw_persist_stores_nothing_and_retry_stores_once`, `test_crash_after_raw_persist_retry_is_a_duplicate_and_relay_still_publishes` |
| Tabletop crash before and after queue publish | 4 | `test_crash_before_queue_publish_relay_publishes_after_restart`, `test_crash_after_queue_publish_duplicate_message_is_absorbed`, `test_crash_after_normalize_redelivers_and_projects_once` |
| Idempotency without dropping observations | 5 | `test_identical_resubmission_is_idempotent`, `test_changed_payload_for_same_source_record_is_kept_as_a_conflicting_revision`, `test_disagreeing_sources_are_both_kept_and_marked_conflicting` |
| Allowlist before digest; unverified fields explicit | 3 | `test_rejections_store_nothing`, `test_digest_is_over_the_allowlisted_raw_value`, `test_missing_raw_field_stays_explicitly_unresolved` |

## 8. Open items

- The queue product and the relay schedule.
- The PostgreSQL tables for the outbox and the projections (database issues).
- Collector authentication and credential issuance (security issues).
- A measured envelope size bound to replace the provisional 256 KiB.
- The normalizers here cover only the two fixture sources. Normalizers for other sources are separate work.
- The role prompt lists `services/ingestion`; this work item names `services/ingest/architecture/pipeline/`, which is the path used here.
