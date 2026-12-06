# BOINC GPU Capability Collection (`UAD-E04-WP08-T01`)

Status: Versioned contract `1.0.0` — implementation in [`collectors/boinc/gpu-capability-collection/`](../../../collectors/boinc/gpu-capability-collection/).

## 1. Purpose

Read reported GPU capability signals from the passive BOINC `<coprocs>` block —
backend/runtime (CUDA / OpenCL / HIP / Metal), the OpenCL runtime version, and
available/total VRAM — as typed, source-scoped claims. No active
CUDA/OpenCL/ROCm kernel probing or workload init occurs, so every capability is
`unverified` (reported, never re-confirmed).

## 2. Capability claims

`collect_gpu_capabilities()` emits one [`GpuCapabilityClaim`](../../../collectors/boinc/gpu-capability-collection/gpu_capability.py)
per `<coprocs>` child:

| Claim | Source | Type |
| --- | --- | --- |
| `backend` | child tag -> `BACKEND_MAP` | `CUDA` / `OpenCL` / `Metal` / null |
| `runtime` | child `type` attribute | `CUDA` / `OpenCL` / `HIP` / `Metal` / null |
| `opencl_version` | `<opencl_device_version>` | string \| null |
| `available_vram_bytes` | `<available_ram>` | int \| null (unit: `bytes`) |
| `total_vram_bytes` | `<total_ram>` | int \| null (unit: `bytes`) |
| `unverified` | — | always `True` (never probed) |
| `source_tag` | child tag | string |
| `unmapped` | tag not in `BACKEND_MAP` | bool |

## 3. Runtime and capability signals

The `type` attribute records the runtime/driver signal (`CUDA`, `OpenCL`,
`HIP`, `Metal`); `opencl_device_version` records the OpenCL runtime version
string (e.g. `OpenCL 3.0 CUDA`). An unknown tag is preserved as an `unmapped`
claim (`backend=None`, `runtime=None`), never assumed absent.

## 4. VRAM units and unverified/unknown states

- `available_ram` / `total_ram` are reported in **bytes** (`VRAM_UNIT = "bytes"`).
- Absent or empty `<coprocs>` -> `unknown=True` (never "no GPU").
- Unparseable VRAM -> `partial=True` with `None` bytes.
- Every capability is `unverified=True`; no benchmark is run and no hardware
  tier is inferred.

## 5. Passive and privacy boundaries

- **Zero active probing / workload init:** `workload_executed` is always
  `False`; no CUDA/OpenCL/ROCm import or context is created.
- **Zero identifier leakage:** GPU UUIDs, serials, tenant/device IDs and
  `host_cpid` (`PRIVACY_GATED_FIELDS`) never enter the capability claims.

## 6. Synthetic verification

The fixture [`tests/fixtures/planning/e04/gpu-capability.json`](../../../tests/fixtures/planning/e04/gpu-capability.json)
covers NVIDIA CUDA, AMD OpenCL, AMD HIP, Apple Metal, absent `<coprocs>`, and
unparseable VRAM, verified by
[`collectors/boinc/gpu-capability-collection/test_boinc_gpu_capability.py`](../../../collectors/boinc/gpu-capability-collection/test_boinc_gpu_capability.py):

```bash
PYTHONPATH=packages PYTHONDONTWRITEBYTECODE=1 pytest -p no:cacheprovider -q collectors/boinc/gpu-capability-collection/
```

## 7. Dependencies

- **#358 (BOINC GPU discovery)** — supplies the `<coprocs>` backend map and
  per-device identity this capability collection extends.
