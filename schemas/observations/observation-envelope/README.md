# Observation envelope v2 (UAD-E02-WP10-T01, #251)

Status: proposed. `schema_version` = `2.0.0`. Depends on canonical device identity (#243): `device_id` is the server-issued tenant device UUID.

- [`envelope.schema.json`](envelope.schema.json): JSON Schema (draft 2020-12). It reuses the v1 field definitions by `$ref` into [`../v1.json`](../v1.json), which is unchanged.
- [`observation_envelope.py`](observation_envelope.py): standard-library validator (Python 3.12+): the schema subset this contract uses, semantic rules, deduplication and ordering.
- [`test_observation_envelope.py`](test_observation_envelope.py): tests, including negative controls.

## What v2 adds to v1

| Field | Rule |
|---|---|
| `tenant_id` | required UUID |
| `idempotency_key` | `uad-idem-v1/<tenant_id>/<sha256(source_id ␟ source_record_id)>`. The tenant is part of the key, so deduplication never crosses tenants. The validator recomputes it. |
| `observed_at` | required, but may be `null` when the source gives no time. Never filled in. |
| `clock` | `origin` (`device`, `collector`, `source_record`, `none`), `quality` (`synchronized`, `unsynchronized`, `unknown`, `missing`), optional `skew_ms` |
| `consent` | `purpose` (`passive_discovery` or `compute_participation`) and the `consent_event_id` from the user data model (#237) |
| `payload_schema` | `id` (`uad.payload.<name>`) and semantic `version` of `normalized_value` |
| `raw_ref` | raw digest pointer: `digest` (`sha256:<hex>`), `size_bytes` (1 to 16 MiB), `media_type`, `location` (`raw-store://…`, at most 512 characters) |
| `raw_value` | now optional: exactly one of `raw_value` (inline, at most 64 KiB serialized) or `raw_ref` |

All other v1 fields keep their v1 definitions.

## Rules beyond the schema

| Code | Rule |
|---|---|
| `idempotency_key_mismatch` | key does not match tenant, source and source record |
| `raw_evidence_needs_exactly_one_of_value_or_ref` | both or neither raw form present |
| `raw_inline_too_large` | inline raw over 64 KiB; use `raw_ref` |
| `raw_ref_oversized` | `size_bytes` over 16 MiB (the schema also rejects this) |
| `missing_time_needs_clock_missing` | `observed_at` is null but the clock does not say `none`/`missing` |
| `clock_missing_but_time_present` | a time is present but the clock says `none`/`missing` |
| `synchronized_clock_after_ingest` | a synchronized clock claims a time after ingest |

An unsynchronized clock may report a time after ingest. The time is kept as reported.

## Out-of-order and missing times

- `order_for_history()` orders by `observed_at`, then `ingested_at`. Envelopes without `observed_at` are returned separately, in arrival order, with no time assigned.
- `ingest_batch()` deduplicates by idempotency key: same key and same content is a duplicate; same key with different content is a conflict, reported and never overwritten.

## Verification

```sh
PYTHONDONTWRITEBYTECODE=1 pytest -p no:cacheprovider -q schemas/observations/observation-envelope/
python3 -B schemas/observations/observation-envelope/observation_envelope.py tests/fixtures/planning/e02/envelope.json
```

Synthetic and in memory. The size limits are proposals for review. Not verified: storage in PostgreSQL, the raw store behind `raw-store://`, and a full JSON Schema implementation (the validator covers only the keywords this schema uses).
