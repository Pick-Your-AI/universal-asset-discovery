# BOINC GPU Discovery (`UAD-E04-WP06-T01`)

Status: Versioned contract `1.0.0` — implementation in [`collectors/boinc/gpu-discovery/`](../../../collectors/boinc/gpu-discovery/).

## 1. Purpose

Read reported coprocessors from the passive BOINC `<coprocs>` block (inside
`<get_host_info>`, allowlisted in #348 and normalized in #354) as per-device,
source-scoped GPU claims. Vendor/backend mapping is explicit, unmapped
accelerator records are preserved, and no CUDA/OpenCL/ROCm probing or workload
initialization ever occurs.

## 2. Vendor / backend mapping

`BACKEND_MAP` maps each `<coprocs>` child tag to `(vendor, backend)`:

| `<coprocs>` tag | Vendor | Backend / API |
| --- | --- | --- |
| `coproc_cuda` | NVIDIA | CUDA |
| `coproc_ati` | AMD | CAL/OpenCL |
| `coproc_intel_gpu` | Intel | OpenCL |
| `coproc_apple_gpu` | Apple | Metal |

Unknown tags are preserved as **unmapped** claims (`vendor=None`,
`backend=None`, `unmapped=True`) — the device is recorded, never assumed to
not exist.

## 3. Per-device claims and multi-GPU handling

`discover_gpus()` emits one [`GpuClaim`](../../../collectors/boinc/gpu-discovery/gpu_discovery.py)
per device. The `<count>` field drives multi-GPU expansion; each device carries
an `ordinal` (position within its type, never a stable device ID). Two
same-model GPUs therefore produce two distinct claims sharing a name — never
merged.

| Claim field | Source | Type |
| --- | --- | --- |
| `vendor` / `backend` | child tag -> `BACKEND_MAP` | string \| null |
| `ordinal` | per-type position | int |
| `count` | `<count>` | int \| null |
| `name` | `<name>` | string \| null |
| `available_ram_bytes` | `<available_ram>` | int \| null (unit: `bytes`) |
| `opencl_device_version` | `<opencl_device_version>` | string \| null |
| `source_tag` | child tag | string |

## 4. Unknown, absent, and partial values

- Absent or empty `<coprocs>` -> `GpuDiscovery(claims=(), unknown=True)` —
  reported as **unknown**, never as "no GPU".
- Unparseable `<count>` / `<available_ram>` -> `partial=True` with `None` for
  the unparseable value (single device with unknown count).

## 5. Passive and privacy boundaries

- **Zero probing / workload init:** the adapter only parses the reply; it never
  compiles CUDA/OpenCL/ROCm kernels, creates contexts, or starts compute.
  `workload_executed` is always `False`.
- **Zero identifier leakage:** GPU UUIDs, serials, tenant/device IDs and
  `host_cpid` (`PRIVACY_GATED_FIELDS`) are never extracted into the GPU claims,
  so they cannot reach `hardware_catalog`.

## 6. Synthetic verification

The fixture [`tests/fixtures/planning/e04/gpu.json`](../../../tests/fixtures/planning/e04/gpu.json)
covers NVIDIA CUDA, two same-model GPUs, mixed vendor, Intel, a driver-hidden
accelerator, absent `<coprocs>`, and an unparseable count, verified by
[`collectors/boinc/gpu-discovery/test_boinc_gpu_discovery.py`](../../../collectors/boinc/gpu-discovery/test_boinc_gpu_discovery.py):

```bash
PYTHONPATH=packages PYTHONDONTWRITEBYTECODE=1 pytest -p no:cacheprovider -q collectors/boinc/gpu-discovery/
```

## 7. Dependencies

- **#354 (BOINC host metadata normalization)** — supplies the allowlisted
  `<host_info>` field set (including `<coprocs>`) and the privacy-gated
  identifiers this GPU discovery honors.
