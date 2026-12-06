# E06-WP06: Duplicate Detection

Contract for `UAD-E06-WP06-T01` ([#445](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/445)). Makes ingestion idempotent using tenant, device UUID, source ID, stable source record and source event identity; distinguishes exact retries from later readings and independent reports. Passive Phase 1 only: synthetic replay with no workload, credentials, live endpoints or execution claim. Implementation: `tests/integration/compute/duplicate-detection/e06_duplicate_detection.py`. Test suite: `tests/integration/compute/duplicate-detection/test_e06_duplicate_detection.py`. Fixtures: `tests/fixtures/uad/initial-inventory/duplicate-detection.json`.

## 1. Input contract

`Observation{tenant_id, device_uuid, source_id, source_record_id, event_id, observed_at, ingested_at, adapter_version, schema_version, payload}` — every provenance field non-empty, `payload` an object; anything else fails closed. The stable identity is `event_key = (tenant_id, device_uuid, source_id, source_record_id, event_id)`.

## 2. Dispositions

| Situation | Outcome | Effect |
| --- | --- | --- |
| first record for its key | `new` | stored |
| exact retry (same key + same payload + same `observed_at`) | `duplicate` | ignored — exact retries emit one observation |
| same key, different payload | `variant` | stored; previous lineage retained |
| same key, same payload, different `observed_at` | `later_reading` | stored; previous lineage retained |
| a second source reports the same event | `corroborated` | stored under its own source; both sources retained |
| provenance incomplete | raise (`DuplicateDetectionError`) | never stored |

## 3. Hard rules

- **Idempotent by identity, not by arrival order.** Out-of-order delivery dedups correctly: each unique key+payload+observed_at triple is stored exactly once.
- **Changed readings and independent reports retain their own lineage.** `lineage(key)` returns every stored variant/reading; nothing is overwritten or dropped.
- **Provenance preserved verbatim** for every admitted observation: original observation time, ingestion time, device UUID, source record, adapter and schema versions.
- **Passive boundaries**: the fixture explicitly negates workload, credentials, live endpoints and execution claims.

## 4. Fixture cases (`tests/fixtures/uad/initial-inventory/duplicate-detection.json`)

| Case | Disposition |
| --- | --- |
| `dd-01-duplicate-delivery` | same record three times → `new, duplicate, duplicate`; exactly one stored observation |
| `dd-02-out-of-order-delivery` | records 2, 1, 2 → `new, new, duplicate`; two unique events |
| `dd-03-payload-variant-same-key` | same key, `gpu_count` 1 then 2 → `new, variant`; lineage keeps both values |
| `dd-04-second-collector-corroboration` | boinc + foldingathome on the same event → `new, corroborated`; both source records retained |
| `dd-05-later-reading` | same payload, later `observed_at` → `new, later_reading`; both times retained |
| `dd-06-provenance-preserved` | stored record carries every provenance field verbatim |

## 5. Relation to the three collections

Records are unit-specific and belong to `user_data`; catalog linkage is out of scope. All passive-discovery boundaries follow the [three collections](../../../architecture/three-collections.md) contract unchanged.

## 6. Enforcement

```sh
PYTHONPATH=packages PYTHONDONTWRITEBYTECODE=1 pytest -p no:cacheprovider -q tests/integration/compute/
```

Runs the full compute-tree suite (this contract plus the combined-discovery, adapter-integration and source-confidence suites) offline on synthetic data only.
