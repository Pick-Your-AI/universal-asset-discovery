# Folding@home CPU Detection (`UAD-E05-WP05-T01`)

Status: Versioned contract `1.0.0` — implementation in [`collectors/foldingathome/cpu-detection/`](../../../collectors/foldingathome/cpu-detection/).

## 1. Purpose

Extract CPU fields from the passive Bastet v8.5 state snapshot's `info` branch
only where the authorized read surface supports them, recording counts and
unknown topology separately. No active benchmarking or workload call is made,
and absent/unreported fields stay `unknown` rather than being inferred.

## 2. Typed field mapping

`detect_cpu()` maps the read-only `info` fields into a frozen
[`CpuObservation`](../../../collectors/foldingathome/cpu-detection/cpu_models.py):

| `info` field | Claim | Type | Semantics |
| --- | --- | --- | --- |
| `cpu` | `architecture` | string \| null | e.g. `amd64`, `x86_64`, `aarch64` |
| `cpu_brand` | `brand` | string \| null | Reported brand string, verbatim |
| `cpu_brand` | `vendor` | string \| null | Derived from brand only (never probed) |
| `cpus` | `logical_processors` | int \| null | Logical threads, never cores |
| — | `physical_cores` | null | Never inferred from the thread count |

## 3. Vendor derivation and logical/physical distinction

- `derive_vendor()` maps brand substrings (`Intel`, `AMD`, `Apple`, `ARM`,
  `QEMU`, `KVM`, `Microsoft`) to a normalized vendor; an unmatched brand stays
  `None` (unknown). No native probing or driver call is performed.
- `cpus` is reported as **logical processors** (threads); `physical_cores` is
  always `None`. A virtualized CPU (e.g. `QEMU Virtual CPU version 2.5+`) is
  reported with `vendor="QEMU"` and no physical SKU inferred.

## 4. Unknown and absent values

A missing `cpu`, `cpu_brand`, or `cpus` yields `None` for that claim and is
listed in `unknown_fields`; the observation's `quality_state` becomes `partial`
(or `unknown` when nothing is reported). Values are never fabricated.

## 5. Passive and privacy boundaries

- **Zero active benchmarking/workload:** `workload_executed` is always `False`;
  `assert_no_probe_modules_loaded()` guarantees no CUDA/OpenCL/ROCm/torch module
  is imported.
- **Zero identifier leakage:** `host_cpid`, serials, tenant/device IDs, and
  UUIDs never enter the CPU observation, so they cannot reach
  `hardware_catalog`.

## 6. Fail-closed snapshot validation

`detect_cpu()` reuses the sibling client contract's `validate_state_snapshot`
(#384), so a malformed snapshot (e.g. missing `info.version`) fails closed
rather than producing partial output.

## 7. Synthetic verification

The fixture [`tests/fixtures/planning/e05/cpu.json`](../../../tests/fixtures/planning/e05/cpu.json)
covers a normal Intel CPU, absent core count, unknown architecture, and a
virtualized CPU, verified by
[`collectors/foldingathome/cpu-detection/test_fah_cpu_detection.py`](../../../collectors/foldingathome/cpu-detection/test_fah_cpu_detection.py):

```bash
PYTHONPATH=packages PYTHONDONTWRITEBYTECODE=1 pytest -p no:cacheprovider -q collectors/foldingathome/cpu-detection/
```

## 8. Dependencies

- **#380 (Folding@home upstream review)** — supplies the pinned `info` read
  surface (`cpu`, `cpu_brand`, `cpus`) this detection consumes.
- **#384 (Folding@home client architecture assessment)** — supplies the
  fail-closed `validate_state_snapshot` used here.
