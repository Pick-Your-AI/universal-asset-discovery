# Folding@home GPU Acceleration Capabilities (`UAD-E05-WP07-T01`)

Status: Versioned contract `1.0.0` — implementation in [`collectors/foldingathome/gpu-acceleration-capabilities/`](../../../collectors/foldingathome/gpu-acceleration-capabilities/).

## 1. Purpose

Represent the vendor backend, driver, and acceleration readiness for the
reported CUDA / OpenCL / HIP support claims from the passive Folding@home
client state, using only positive / negative / unknown states derived from
evidence. No test kernel is ever run and no folding command is issued.

## 2. Capability labels and evidence

`CAPABILITY_EVIDENCE` maps each capability key to a documented label and
support URL:

| Key | Label | Evidence URL |
| --- | --- | --- |
| `cuda` | CUDA | https://developer.nvidia.com/cuda-gpus |
| `opencl` | OpenCL | https://www.khronos.org/opencl/ |
| `hip` | HIP | https://rocm.docs.amd.com/ |

## 3. Readiness (positive / negative / unknown)

`collect_acceleration(gpu_entry)` derives each capability's
[`Readiness`](../../../collectors/foldingathome/gpu-acceleration-capabilities/fah_gpu_acceleration.py)
strictly from reported evidence:

| Evidence | Driver | Readiness |
| --- | --- | --- |
| key reported with a value | `active` | `positive` |
| key reported with a value | `disabled` | `negative` |
| key reported but empty | `active` | `negative` |
| key absent (untested) | any | `unknown` |
| key reported | `unknown` | `unknown` |

`gpu_present` distinguishes an installed GPU (vendor/device reported) from an
absent descriptor; `backend_visible` is true only when at least one capability
is `positive`.

## 4. Provenance and passive boundaries

- **Unverified provenance:** every claim is `unverified=True` and carries its
  `reported_value` (source-reported version string).
- **No test kernels / no probing:** `assert_no_probe_modules_loaded()` forbids
  CUDA/OpenCL/ROCm/torch imports; `workload_executed` is always `False`.
- **No folding commands:** `FORBIDDEN_COMMANDS` (`fold`, `pause`, `finish`,
  `state`, `config`, `link`, …) are never sent.
- **Zero identifier leakage:** GPU UUIDs, serials, tenant/device IDs, and raw
  payloads never enter the claims.

## 5. Synthetic verification

The fixture [`tests/fixtures/planning/e05/acceleration.json`](../../../tests/fixtures/planning/e05/acceleration.json)
covers an installed GPU with a positive backend, a visible backend with a
disabled driver, an untested capability, and an absent GPU, verified by
[`collectors/foldingathome/gpu-acceleration-capabilities/test_fah_gpu_acceleration.py`](../../../collectors/foldingathome/gpu-acceleration-capabilities/test_fah_gpu_acceleration.py):

```bash
PYTHONPATH=packages PYTHONDONTWRITEBYTECODE=1 pytest -p no:cacheprovider -q collectors/foldingathome/gpu-acceleration-capabilities/
```

## 6. Dependencies

- **#416 (Folding@home GPU detection)** — supplies the parsed `info.gpus`
  descriptors (vendor, driver, capability keys) this contract classifies.
