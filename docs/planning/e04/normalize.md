# BOINC Observation Normalization (`UAD-E04-WP12-T01`)

Status: Versioned contract `1.0.0` — implementation in [`collectors/boinc/observation-normalization/`](../../../collectors/boinc/observation-normalization/).

## 1. Purpose

Map the BOINC host / CPU / GPU / benchmark / availability claims (produced by
#354–#366) into the E02 observation envelope v2 (#251). Raw units are
preserved, every value is `unverified`, nothing is coerced, and no mutating RPC
is ever issued.

## 2. Field mapping

`extract_claims()` maps `<host_info>` (+ nested `<cc_status>`) fields into a
`normalized_value` object; each claim records `value`, `unit`, `source_field`,
`source_value`, and `unverified`:

| Category | Fields (unit) |
| --- | --- |
| `host` | `os_name`, `os_version`, `cpu_vendor`, `cpu_model` |
| `cpu` | `logical_processors` (`count`), `feature_flags` |
| `gpu` | `coprocessors` |
| `benchmarks` | `fpops` (`flops`), `iops` (`iops`), `membw` (`bytes_per_second`), `calculated_at` (`unix_seconds`) |
| `availability` | `task_mode`, `gpu_mode`, `network_mode`, `suspend_reason`, `disk_total_bytes` (`bytes`), `disk_available_bytes` (`bytes`) |

## 3. Envelope v2 construction

`normalize_observation(raw_xml, context)` builds a
[`schema_version: "2.0.0"`](../../../schemas/observations/observation-envelope/envelope.schema.json)
envelope: tenant/device/observation identity, tenant-qualified
`idempotency_key`, `clock`, `consent.purpose = "passive_discovery"`,
`payload_schema`, `raw_value` (the raw XML), `normalized_value` (claims),
`catalog_id = null`, `match_confidence = null`, and `quality` (`observed` /
`partial`).

## 4. No invention, no coercion

- **Identity / timestamp / precision are never invented:** `observation_id`,
  `observed_at`, `ingested_at`, clock, and consent event are supplied by the
  caller and validated by type; a missing `observed_at` stays `null`.
- **No coercion:** raw values are preserved as `source_value`; numeric fields
  are parsed without rounding; units are carried explicitly.
- **Unverified:** every claim is `unverified=True`.

## 5. Replay, dedup, and invalid input

Envelopes validate via the #251 `observation_envelope.validate()` and replay
through `ingest_batch()`: the same idempotency key with identical content is a
duplicate; different content under the same key is a conflict. A non-string
`raw_xml` or a wrongly-typed context field is rejected with `ValueError`.

## 6. Passive boundary

`FORBIDDEN_RPCS` (`run_benchmarks`, `set_run_mode`, `set_gpu_mode`,
`set_network_mode`, `project_attach`) are never issued.

## 7. Synthetic verification

The fixture [`tests/fixtures/planning/e04/normalize.json`](../../../tests/fixtures/planning/e04/normalize.json)
covers full and partial normalization, verified by
[`collectors/boinc/observation-normalization/test_boinc_normalize.py`](../../../collectors/boinc/observation-normalization/test_boinc_normalize.py):

```bash
PYTHONPATH=packages PYTHONDONTWRITEBYTECODE=1 pytest -p no:cacheprovider -q collectors/boinc/observation-normalization/
```

## 8. Dependencies

- **#251 (Observation envelope v2)** — target envelope schema and validator.
- **#294 (Common collector interface)** — claim/result typing.
- **#354–#366 (BOINC collectors)** — the host/CPU/GPU/benchmark/availability
  claims this contract normalizes.
