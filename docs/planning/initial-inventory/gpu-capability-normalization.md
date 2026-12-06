# GPU Capability Normalization (`UAD-E06-WP04-T01`)

- **Issue:** [#443](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/443)
- **Harness:** `tests/integration/compute/gpu-capability-normalization/` (zero `__init__.py`, unique `e06_*` basenames)
- **Fixture:** `tests/fixtures/uad/initial-inventory/gpu-capability-normalization.json` (synthetic only, zero secrets)
- **Depends on:** [BOINC and Folding@home adapter integration](boinc-and-folding-home-adapter-integration.md) (#440)

## 1. Purpose

Represent each enumerated GPU separately with its vendor/device tuple where present, backend, memory unit and memory type. Shared RAM is never assumed to be dedicated VRAM; a driver API is never assumed available; a backend reported without a device link keeps its device fields explicitly unknown. Passive Phase 1 only: synthetic replay, no workload, credentials, live endpoints, or execution claims.

## 2. Input contract

<!-- BEGIN input -->
| Field | Meaning |
| --- | --- |
| vendor_id / device_id | PCI tuple where present; missing -> explicit `unknown`, slot key falls back to `enum:<index>` |
| model | display label; never used to collapse multiple GPUs |
| backend | one of `boinc:cuda`, `boinc:opencl`, `fah:cuda`, `fah:opencl`; anything else -> `unknown` |
| memory.value / memory.unit | kept verbatim; decimal GB and binary GiB are never converted |
| memory.type | `dedicated` / `shared` / `unknown`; never inferred from the value |
| adapter_kind | `integrated` / `discrete` / `unknown`; kept distinct |
| driver_api_available | reported fact; when false, missing memory stays `null`, never synthesized |
<!-- END input -->

## 3. Output shape

<!-- BEGIN output -->
```text
gpu_record
  slot_key: pci:<vendor>:<device>:<index> | enum:<index>
  vendor_id: <hex> | unknown
  device_id: <hex> | unknown
  model: <label> | unreported
  backend: boinc:cuda | boinc:opencl | fah:cuda | fah:opencl | unknown
  memory_value: <number> | null
  memory_unit: GB | GiB | unknown | unreported
  memory_type: dedicated | shared | unknown
  adapter_kind: integrated | discrete | unknown
  driver_api_available: true | false
  provenance: {device_uuid, source_id, source_record_id, observed_at, ingested_at, adapter_version, schema_version}
```
<!-- END output -->

## 4. Rules

<!-- BEGIN rules -->
- Multiple GPUs are never collapsed by model label; two same-model GPUs yield two records with distinct slot keys.
- Shared memory stays `shared`; it is never promoted to dedicated VRAM.
- Decimal GB and binary GiB remain separate units; values are never merged or converted.
- A backend reported without a device link yields explicit `unknown` device fields, never fabricated identifiers.
- Unsupported backends stay `unknown`.
<!-- END rules -->

## 5. Verification

```text
PYTHONPATH=packages PYTHONDONTWRITEBYTECODE=1 pytest -p no:cacheprovider -q tests/integration/compute/
PYTHONDONTWRITEBYTECODE=1 python3 -B scripts/validation/validate_artifacts.py
git diff --check main...HEAD
python3 /tmp/uad-preflight-audit.py . main
```
