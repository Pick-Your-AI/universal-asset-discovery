# E12-04: Observation Envelope, Version and Per-Source Payload Validation

Contract for `UAD-E12-WP04-T01` ([#856](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/856)). Defines how the ingestion boundary validates every admitted observation: the shared envelope, the schema version, and per-source payloads — with explicit unknown rules and a strict no-silent-coercion guarantee. Implementation: `services/ingest/validate/envelope/` (Python 3.12+ standard library only). Canonical replay fixtures: `services/ingest/validate/envelope/fixtures/canonical-cases.json`. Unit suite: `tests/unit/test_envelope_validation.py`.

## 1. Validation contract

`validate_observation(observation, *, source)` returns `{"valid": bool, "errors": [{"code", "path", "detail"}]}`.

- Pure function: never mutates, drops, coerces, defaults or invents any value in the input.
- The `source` argument names the registered adapter (`boinc`, `foldingathome`); it selects the per-source payload schema. The envelope's own `source_id` field remains the source-bound UUID.
- Any error makes the record invalid; all applicable errors are reported, not just the first.

## 2. Dispositions

Three failure classes are distinguished explicitly; none of them silently alter data:

| Class | Meaning | Error codes |
| --- | --- | --- |
| **Malformed** | Structure or values violate the v1 contract | `missing_field`, `invalid_uuid`, `invalid_timestamp`, `timestamp_skew`, `invalid_type`, `invalid_value`, `schema_mismatch` |
| **Unknown extension** | Fields outside the known envelope/payload surface | `unknown_extension`, `unsupported_source` |
| **Unsupported version** | `schema_version` outside `SUPPORTED_SCHEMA_VERSIONS` | `unsupported_schema_version` |

## 3. Envelope contract (v1)

Required fields (all twelve):

| Field | Rule |
| --- | --- |
| `source_id` | UUID string |
| `source_record_id` | non-empty string, at most 256 characters |
| `device_id` | UUID string |
| `observation_id` | UUID string |
| `observed_at` | ISO-8601 UTC timestamp (received value is retained verbatim) |
| `ingested_at` | ISO-8601 UTC timestamp, not earlier than `observed_at` |
| `collector_version` | non-empty string |
| `schema_version` | exactly `"1.0.0"` (anything else → `unsupported_schema_version`) |
| `raw_value` | object (JSON) |
| `normalized_value` | object (JSON); a non-object → `schema_mismatch` |
| `catalog_id` | `null` or UUID string |
| `match_confidence` | `null` or a number in `[0, 1]` |

Optional: `quality` — `{"state": observed|partial|unknown|conflicting, "reasons": [non-empty strings]}`.

## 4. Per-source payload schemas

Payload keys are validated strictly against the registered source schema; keys outside the schema are `unknown_extension` (never dropped).

`boinc` `raw_value` keys: `p_ncpus`, `p_vendor`, `p_model`, `p_fpops`, `m_nbytes`, `m_cache`, `d_total`, `d_free`, `os_name`, `os_version`, `coproc`, `gpu_ram`, `opencl`, `cuda`, `error`.

`foldingathome` `raw_value` keys: `cpus`, `gpus`, `os`, `os_version`, `slot`, `status`, `error`, `cuda`, `opencl`.

`normalized_value` keys (both sources): `field_name`, `value`, `value_state`, `specificity`, `permission_state`, `lineage_group`, `derived_from_record_id`, `passive_only`.

Enum constraints: `value_state` ∈ `observed | unknown | unavailable`; `permission_state` ∈ `granted | partial | denied | restricted`; `specificity` ∈ `exact_identifier | structured_attribute | heuristic_label`.

An unregistered `source` is rejected with `unsupported_source` — unsupported inputs are recorded explicitly, never accepted as generic envelopes.

## 5. Explicit unknown rules

- **Unknown values**: `value_state` of `unknown`/`unavailable`, or `permission_state` of `denied`/`restricted`, requires `value` to be `null`. A non-null value in that state is `explicit_unknown_requires_null`.
- **Never coerced**: the validator never rewrites an unknown value to `false`, `0`, `""` or a default. `null` is the only representation of "not known" at this boundary.
- **Unknown fields**: surfaced as `unknown_extension` errors with the exact path; the field is not deleted, renamed or reinterpreted.
- **Missing values**: missing required fields are `missing_field`; the validator never invents a timestamp, identifier or confidence value.

## 6. Passive-only rejection

Phase 1 is passive: no workload starts, project attaches, benchmarks or control writes.

- Presence of any workload/control key in `raw_value` — `workload_started`, `project_attach`, `attach_project`, `benchmark`, `run_benchmarks`, `workload_control`, `control` — is rejected with `passive_phase1_violation`.
- `normalized_value.passive_only` present and not `true` is rejected with `passive_phase1_violation`.

## 7. Timestamp policy

- Valid `observed_at` / `ingested_at` are retained exactly as received — no normalization, rounding or timezone rewriting.
- `ingested_at` earlier than `observed_at` is reported as `timestamp_skew` (invalid), never silently repaired.
- Missing or unparsable timestamps are `missing_field` / `invalid_timestamp`; nothing is backfilled.

## 8. Payload limits

- `raw_value` / `normalized_value` serialized size above `8192` bytes → `payload_too_large`.
- Nested depth above `8` → `payload_too_deep`.
- Limits exist to bound parser and storage cost on untrusted input; exceeding them is an explicit rejection, not truncation.

## 9. Error code summary

| Code | Trigger |
| --- | --- |
| `missing_field` | required envelope field absent |
| `invalid_uuid` | non-UUID `source_id`/`device_id`/`observation_id`/`catalog_id` |
| `invalid_timestamp` | timestamp not ISO-8601 UTC |
| `timestamp_skew` | `ingested_at` < `observed_at` |
| `invalid_type` | field present with wrong JSON type |
| `invalid_value` | value violates length/range/enum constraints |
| `schema_mismatch` | `normalized_value` is not an object |
| `unknown_extension` | unknown envelope/payload/quality field |
| `unsupported_source` | `source` not registered |
| `unsupported_schema_version` | `schema_version` not supported |
| `explicit_unknown_requires_null` | unknown/denied state with non-null `value` |
| `passive_phase1_violation` | workload/control key or non-passive flag |
| `payload_too_large` / `payload_too_deep` | size/depth limits exceeded |

## 10. Enforcement

- Implementation: `services/ingest/validate/envelope/envelope_validator.py`.
- Canonical cases (skew, schema mismatch, unknown extension, unsupported version, oversized nesting, missing timestamp, workload key, non-passive flag, unknown-not-null, explicit-unknown-valid, unregistered source): `services/ingest/validate/envelope/fixtures/canonical-cases.json`.
- Unit suite: `tests/unit/test_envelope_validation.py` (table-driven over the fixture plus mutation/retention/limit checks).

```sh
PYTHONDONTWRITEBYTECODE=1 pytest -p no:cacheprovider -q tests/unit/test_envelope_validation.py
```
