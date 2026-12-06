# E12-05: Canonical Ingest Normalization

Contract for `UAD-E12-WP05-T01` ([#857](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/857)). Defines the canonical normalization stage: validated v1 observation envelopes are transformed into typed hardware/software observations and catalog-safe projections. Implementation: `services/ingest/normalize/canonical/canonical_normalizer.py` (Python 3.12+ standard library plus the repo's stdlib-only `uad_provenance` package). Test suite: `services/ingest/normalize/canonical/test_canonical_normalize.py`.

## 1. Stage contract

`normalize_record(observation)` returns:

```json
{
  "ok": true,
  "errors": [],
  "observation": {"...": "typed observation"},
  "catalog_projection": {"...": "catalog-safe projection"}
}
```

- Input is a **validated** v1 envelope (the `validate_seal` stage runs first; this stage does not re-validate the whole envelope but reports missing/mistyped inputs explicitly).
- Output is a pure function of the input: **deterministic**, no wall-clock data, stable under `sort_keys` serialization.

## 2. Typing rules

| field_name | observation_type | kind |
| --- | --- | --- |
| `cpu_logical_processors`, `cpu_model`, `cpu_clock_mhz` | `hardware` | `cpu` |
| `gpu_vram_mb`, `gpu_model`, `cuda_capable`, `opencl_capable` | `hardware` | `gpu` |
| `memory_total_bytes` | `hardware` | `memory` |
| `storage_total_bytes` | `hardware` | `storage` |
| `pci_device_id` | `hardware` | `system` |
| `os_name`, `os_version` | `software` | `operating_system` |
| `firmware_version` | `software` | `firmware` |
| `installed_software_name` | `software` | `installed_software` |
| anything else | `hardware` | `generic` (field name carried in `unrecognized_label`) |

Value typing:

- Numbers stay numbers with **original precision** (no rounding, `precision_preserved: true`); units come from the field-name suffix map (`_mb`→`megabytes`, `_mhz`→`megahertz`, `_processors`→`count`, …).
- **Unknown units** produce `unit: "unknown"` with the original suffix in `unit_original` — recoverable, never coerced to a guessed unit.
- Strings stay strings. **Locale-formatted numeric strings** (e.g. `"3,14"`) are preserved verbatim with `numeric_interpretation: null` and `unverified_reason: "locale_separator_unparsed"` — never silently reinterpreted.
- Firmware strings (e.g. `"v1.2.3-beta"`) are preserved exactly.
- `null` values stay `null`; unrecognized JSON types stay `unrecognized` with the original value.

## 3. Explicit verification states

| State | When |
| --- | --- |
| `verified` | `value_state: observed` AND `permission_state: granted` AND `specificity` ∈ `exact_identifier` / `structured_attribute` |
| `unverified` | observed but heuristic/partial evidence, or unrecognized typing |
| `unknown` | `value_state` `unknown`/`unavailable`, or `permission_state` `denied`/`restricted` |

Unknown never becomes `false`/`0`; `verification_state` is recorded alongside the value, never substituted into it.

## 4. Raw lineage and immutability

- The typed observation carries `raw_lineage`: `source_id`, `source_record_id`, `device_id`, `observed_at`, `ingested_at`, `collector_version`, `schema_version`, and `raw_digest` (canonical SHA-256 of `raw_value`, `sha256:`-prefixed, per the provenance package).
- `raw_value` and `normalized_value` are **deep-copied verbatim** into the observation. The input record is never mutated, and mutation of the output's raw copies does not affect the input or each other.
- Unrecognized field names, units and labels remain recoverable in `unrecognized_label` / `unit_original`; nothing is dropped.

## 5. Catalog projection boundary

`catalog_projection` contains product-class data only:

- `record_kind` (`hardware_product` / `software_product`), `kind`, `field_name`, `typed_value`, `verification_state`, `unrecognized_label`.
- `lineage` = `{source_id, source_record_id, raw_digest}` — traceability without unit identity.
- **Zero unit/tenant/serial leakage**: `device_id`, `device_uuid`, `tenant_id`, `serial`, `serial_number` and `mac_address` never appear in a projection; `projection_leaks_unit_identity()` verifies this at any depth. Unit records remain `user_data`-only.

## 6. Error codes

| Code | Trigger |
| --- | --- |
| `invalid_type` | `observation` / `raw_value` / `normalized_value` not objects |
| `missing_field` | `normalized_value.field_name` missing or empty |

## 7. Golden cases

The test suite pins a golden mixed-source output: a locale-formatted clock string (`"3,14"`), a firmware version string (`"v1.2.3-beta"`), and an unknown-unit numeric (`gpu_flops: 900`) — each asserted against its exact expected typed observation, plus raw-immutability, determinism and catalog-leakage checks.

## 8. Enforcement

```sh
PYTHONPATH=packages pytest -p no:cacheprovider -q services/ingest/normalize/canonical/
```

Runs the full normalization suite offline: no network, no database, no wall-clock dependence.
