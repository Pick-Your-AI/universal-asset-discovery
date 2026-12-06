# E02 planning: observation envelope (#251, UAD-E02-WP10-T01)

Dependency: [UAD-E02-WP06-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/243) (canonical device identity). Deliverable: [`schemas/observations/observation-envelope/`](../../../schemas/observations/observation-envelope/README.md).

## Scope

Observation ID, tenant and device UUID, observed and ingested times, clock quality, source and version, consent, payload schema and raw digest pointer, as envelope v2. `schemas/observations/v1.json` is not changed; v2 reuses its field definitions by `$ref`.

Out of scope: storage tables, the raw store, signature and sealing of raw envelopes (decision 3A work), and per-payload schemas.

## Acceptance criteria and evidence

| Criterion | Evidence |
|---|---|
| Publish schema and synthetic valid/invalid examples with tenant-qualified idempotency keys | `envelope.schema.json`; `tests/fixtures/planning/e02/envelope.json` (5 valid, 9 invalid cases); `test_key_is_tenant_qualified` |
| The contract passes the named fixture cases | `test_all_cases_and_batches_behave_as_declared` |
| Out-of-order, missing timestamps and oversized raw reference handled without inventing times | batch `out-of-order-arrival-with-retry-and-conflict`; `test_out_of_order_arrival_is_ordered_by_observed_time`, `test_missing_timestamp_is_never_invented`, `test_oversized_raw_reference_rejected_at_the_limit` |

## Decisions for review

1. New `schema_version` 2.0.0 instead of editing v1: v1 forbids extra properties and pins `1.0.0`.
2. `observed_at` must be present but may be `null`; no default time.
3. The idempotency key hashes `source_id` and `source_record_id` and prefixes the tenant.
4. Size limits: inline raw at most 64 KiB, `raw_ref` at most 16 MiB. Proposed values.
5. Same key with different content is a conflict that is reported, not an overwrite.

## Follow-up

- Storage of envelopes in `user_data` (tables from #237).
- Raw store and digest sealing (3A).
- Payload schemas named by `payload_schema.id`.
