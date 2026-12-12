# E12-02 HTTP observation batches contract

- Work item: `UAD-E12-WP02-T01` ([#854](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/854))
- Depends on, both merged on `main`:
  - `UAD-E02-WP10-T01` (#251): observation envelope v2, in [`schemas/observations/observation-envelope/`](../../../schemas/observations/observation-envelope/)
  - `UAD-E12-WP01-T01` (#853): the six-stage pipeline in [`e12-01-architecture-pipeline.md`](e12-01-architecture-pipeline.md); this endpoint is its `receive` stage
- Uses: [`e13-02-auth-identity.md`](e13-02-auth-identity.md) (#913) typed principals, and [`e12-04-validate-envelope.md`](e12-04-validate-envelope.md) (#856) passive-only control keys
- Contract version: `1.0.0`
- Implementation: [`services/ingest/http/observations/observations_endpoint.py`](../../../services/ingest/http/observations/observations_endpoint.py), tests in [`test_observations_endpoint.py`](../../../services/ingest/http/observations/test_observations_endpoint.py)

## 1. Request

`POST /v1/observations:batch`, with `Content-Type: application/json` and `Authorization: Bearer <collector credential>`.

```json
{"batch_version": "1.0.0", "batch_id": "<uuid>", "observations": [<observation envelope v2>, ...]}
```

The body has exactly these three keys. `batch_version` must be a supported version (now only `1.0.0`). Each element of `observations` is an observation envelope v2 (#251, `schema_version` `2.0.0`).

## 2. Limits

| Limit | Value | Where | Answer |
|---|---|---|---|
| Batch bytes | `1048576` | `Content-Length`, then the actual body, **before parsing** | 413 `batch_too_large` |
| Records per batch | `500` | after parsing the batch structure | 413 `too_many_records` |
| Records per batch, minimum | 1 | same | 400 `empty_batch` |
| Inline raw value per record | 64 KiB | #251 rule `raw_inline_too_large` | record `rejected` |
| Raw reference size | 16 MiB | #251 schema and rule | record `rejected` |

The batch and record limits are provisional, not measured. The WSGI adapter reads at most `batch bytes + 1` from the socket.

## 3. Order of checks and side effects

| Step | Check | On failure | Durable side effect |
|---|---|---|---|
| 1 | method `POST`, `application/json` | 405, 415 | none |
| 2 | credential resolves (#913 `PrincipalResolver`) to a `collector_service` principal with scope `ingest:write` | 401 or 403 with the #913 code and its safe message; no internal reason | none |
| 3 | batch byte bound | 413 | none |
| 4 | batch is JSON with exactly the three keys, a UUID `batch_id`, a supported `batch_version` | 400 `malformed_batch`, `unsupported_batch_version` | none |
| 5 | record count bound | 413, 400 | none |
| 6 | every record's `tenant_id` and `device_id` equal the principal's | 403 `mixed_tenant`, `device_mismatch`: **the whole batch** | none |
| 7 | each record: #251 `validate`, plus no #856 control keys at any depth of `raw_value` or `normalized_value`, plus `ingested_at` inside the `user_data` store bounds `[2020-01-01, now + 5 minutes]` (migration 0012 trigger `uad_inv_check_ingested_at`) | that record is `rejected` with its error codes (`ingested_at_out_of_bounds` for the time bound) | none |
| 8 | accepted records written in **one transaction** | the request fails; nothing is kept, and no receipt is returned | all accepted records, or none |

Steps 1 to 6 refuse the whole batch before any durable side effect. A receipt is returned only after step 8 commits.

## 4. Tenant and device context

The tenant and the device come from the credential, never from the body:

- The principal's `tenant_id` and `device_id` come from the signed credential, checked against the identity store (#913). A token whose tenant claim differs from the stored credential is refused (401).
- A body record that names another tenant or device does not move the batch into that scope; it refuses the batch (step 6).
- The stored row takes `tenant_id`, `device_id` and `source_namespace` (the credential's `collector_type`) from the principal.

## 5. Receipt and per-record status

Answer `202 Accepted`:

```json
{"receipt": {"receipt_id": "<uuid>", "batch_id": "...", "batch_version": "1.0.0", "tenant_id": "...",
             "device_id": "...", "received_at": "...", "counts": {"accepted": 0, "duplicate": 0, "conflict": 0, "rejected": 0}},
 "records": [{"index": 0, "status": "accepted", "observation_id": "<uuid>", "collector_observation_id": "<uuid>", "errors": []}]}
```

| Status | Meaning | `observation_id` |
|---|---|---|
| `accepted` | stored in this request | stable ID |
| `duplicate` | same tenant source record with the same content was stored before, in this or an earlier batch; nothing new written | the same stable ID as the first time |
| `conflict` | same tenant source record with different content; the stored record is never overwritten | the stable ID of the stored record |
| `rejected` | failed record validation; `errors` lists the codes | `null` |

**Stable observation ID** = UUIDv5 of the #251 tenant-qualified `idempotency_key`:

- Every retry of the same tenant source record gets the same ID, even with a new collector `observation_id` or `ingested_at`. Those fields are outside the #251 content digest.
- Two tenants never share an ID, because the key contains the tenant.
- The collector's own `observation_id` is kept in the stored envelope and echoed as `collector_observation_id`.

Duplicate and conflict decisions use the #251 content digest (`raw_value`, `raw_ref`, `normalized_value`, `observed_at`, `payload_schema`).

## 6. Storage

The reference sink is SQLite (`sqlite3`, WAL, `synchronous = FULL`): one `BEGIN IMMEDIATE` transaction for all accepted records of a batch, with `idempotency_key` unique.

In production, the same transaction writes the `user_data` raw envelope rows and the durable queue outbox, through the #904 adapter in `services/ingest/queue/durable/`. That wiring and its PostgreSQL tables are not part of this PR.

## 7. Passive-only

The endpoint accepts observations only. Records whose `raw_value` or `normalized_value` contain a #856 control key (`workload_started`, `project_attach`, `attach_project`, `benchmark`, `run_benchmarks`, `workload_control`, `control`) are rejected. The endpoint never returns instructions to the collector.

## 8. Acceptance traceability

| Requirement | Sections | Tests |
|---|---|---|
| Receipt and per-record status with stable observation IDs | 5 | `test_receipt_and_per_record_status_with_stable_ids`, `test_duplicate_retry_returns_the_same_observation_ids_and_writes_nothing` |
| Oversize input rejected before durable side effects | 2, 3 | `test_oversized_batch_is_refused_before_parsing_and_writes_nothing`, `test_too_many_records_and_empty_batch` |
| Mixed-tenant input rejected before durable side effects | 3, 4 | `test_mixed_tenant_batch_is_refused_whole_and_writes_nothing`, `test_foreign_device_is_refused_whole` |
| Batch limits | 2 | the two limit tests above |
| Duplicate retry | 5, 6 | `test_duplicate_retry_returns_the_same_observation_ids_and_writes_nothing`, `test_duplicate_inside_one_batch_and_conflicting_content`, `test_crash_during_the_batch_transaction_then_retry` |
| Malformed envelope | 3, 7 | `test_malformed_envelopes_are_rejected_per_record`, `test_malformed_batch_is_refused_whole` |
| Tenant-derived context | 4 | `test_tenant_comes_from_the_credential_not_the_body`, `test_credential_refusals_write_nothing` |
| All or nothing per batch | 3, 6 | `test_failed_write_returns_no_receipt_and_keeps_nothing` |
| One record outside the store's `ingested_at` bounds does not fail the batch | 3 | `test_ingested_at_outside_store_bounds_is_rejected_per_record` |

## 9. Open items

- Wire the sink to the `user_data` raw envelope table and the #904 outbox, in PostgreSQL.
- Measure and set the batch limits.
- Rate limits per credential and per tenant.
- Hosting the WSGI adapter behind the API gateway (TLS and request IDs belong to the API layer).
