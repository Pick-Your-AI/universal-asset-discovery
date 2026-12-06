# Folding@home GPU Detection (`UAD-E05-WP06-T01`)

- **Issue:** [#416](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/416)
- **Source:** Folding@home v8.5 `fah-client-bastet`, pinned `7c4363ae7981ece320047e26200fc244442a91bf` (see [upstream.md](upstream.md))
- **Read surface:** `ws://127.0.0.1:7396/api/websocket` — the already-received passive state snapshot branch `info.gpus` (and the `gpus` dynamic-pool branch)
- **Implementation:** `collectors/foldingathome/gpu-detection/`
- **Fixture:** `tests/fixtures/planning/e05/gpu.json` (synthetic only)
- **Depends on:** client discovery contract [#384](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/384) (`collectors/foldingathome/client.py`), whose fail-closed snapshot validation is reused; PR notes dependency on #380.

## 1. Purpose and boundary

Read source-visible GPU descriptors from the passive Bastet snapshot as observations, distinguish configured slots/pools from physical devices, and never assume identity that the snapshot does not prove. The adapter is receive-only: zero native GPU probing, zero compute initialization, zero sockets opened by this package. Missing accelerator metadata stays `unknown` — never fabricated, never read as "no GPU".

## 2. Record and source-scoped instance aliases

Each physical `info.gpus` entry becomes a `GpuObservation` with:

| Field | Rule |
| --- | --- |
| `instance_alias` | `"{source_id}::gpu::{ordinal}"` — scoped to one snapshot source; stable only within that ordinal space, never across snapshots or machines |
| `kind` | `physical` for `info.gpus` entries; `configured_pool` for `gpus` branch pool entries (v8.5 dynamic pools, not v7 static slots). Pools are never merged with or substituted for physical devices |
| `capability_claims` | `cuda` / `opencl` / `hip` exactly as reported by the daemon; absent claims stay absent |
| `driver_state` | `active` / `disabled` / `unknown` |
| `pci_bus` / `pci_slot` | Present only when the snapshot carries them; absent PCI stays explicit `unknown` |
| `vram_bytes` | Present only when reported; never estimated |

### Mapping states

| State | Meaning |
| --- | --- |
| `verified` | Distinct PCI identifiers, active driver, device name, and at least one reported capability claim — identity is unambiguous within this snapshot |
| `ambiguous` | Ordinal-only identity: no PCI identifiers, driver disabled, or no capability claims. Identical devices are never merged and never assumed distinct |
| `unmapped` | Nothing identifiable; configured pools always stay unmapped |

### Quality and claim states

| Condition | `quality_state` | `claim_state` |
| --- | --- | --- |
| Claims reported, driver active | `observed` | `reported` (source claim, not independently probed) |
| Driver disabled | `partial` | `unverified` for any reported claims |
| No accelerator claims (missing metadata) | `unknown` | `unknown` |
| No device name and no claims | `unknown` | `unknown` |

Absent fields are listed in `unknown_fields` (e.g. `capabilities`, `pci_id`, `driver_state`, `vram_bytes`); claims that exist but cannot be verified are listed in `unverified_fields`. No CUDA/OpenCL/HIP inference ever happens.

## 3. hardware_catalog non-leakage

Unit identity stays in `user_data`. `to_catalog_claim()` builds a product/spec-level claim (vendor, model, source-reported capabilities with explicit claim states, PCI catalog identifiers, quality/mapping state) and refuses with `GpuCatalogAdmissionError` when any forbidden key is present, including nested: `serial_number`, `unit_serial`, `uuid`, `gpu_uuid`, `device_uuid`, `device_id`, `tenant_id`, `raw_value`, `raw_payload`. Instance aliases, ordinals, and unit VRAM never reach the catalog. Configured pools can never produce a catalog claim.

## 4. Fixture cases (tests/fixtures/planning/e05/gpu.json)

| Case | Scenario | Expected |
| --- | --- | --- |
| `case_mixed_providers` | NVIDIA (CUDA+OpenCL), AMD (OpenCL), Intel (no accelerator claims) | NVIDIA/AMD `verified`/`observed`; Intel `ambiguous`/`unknown`, claims absent |
| `case_multiple_identical_devices_no_pci` | Two identical NVIDIA entries, no PCI IDs | Both `ambiguous`/`observed`, distinct ordinal aliases, never merged |
| `case_identical_devices_distinct_pci` | Two identical NVIDIA entries with distinct PCI | Both `verified` |
| `case_disabled_driver_listing` | AMD entry with disabled driver | `partial`, claims `unverified`, mapping `ambiguous`, never inferred functional |
| `case_missing_accelerator_metadata` | Entry with no vendor/device/claims | `unknown`/`unmapped`, explicit `unknown_fields` |

## 5. Verification

```text
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=packages pytest -p no:cacheprovider -q collectors/foldingathome/gpu-detection/
# -> 13 passed
PYTHONDONTWRITEBYTECODE=1 python3 -B scripts/validation/validate_artifacts.py
# -> Verified 1508 planned issues, 417 work packages and 2 independent synthetic observations
git diff --check main...HEAD
python3 /tmp/uad-preflight-audit.py <worktree> main
```

Zero side effects: the package imports no accelerator stack (test asserts no `cuda`/`cupy`/`pycuda`/`pyopencl`/`hip`/`rocm`/`torch`/`tensorflow` module is loaded), sends no frames, and never touches the v7 legacy port 36330 (see [client.md](client.md)).
