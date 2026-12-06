# Hardware Capability Detection (`UAD-E03-WP05-T01`)

- **Issue:** [#300](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/300)
- **Implementation:** `packages/uad_hardware_capability_detection/`
- **Pointer directory:** `packages/agent-runtime/hardware-capability-detection/README.md` (zero `.py`, per preflight check 7)
- **Fixture:** `tests/fixtures/planning/e03/hardware-detection.json` (synthetic only, zero secrets)

## 1. Purpose

Read CPU, GPU, and memory capability claims from platform read surfaces only — no active benchmarks, no compute initialization. Every claim is typed, carries per-field support and verification states plus adapter/read-surface evidence. A baseline mock device with unknown driver fields demonstrates explicit unknowns.

## 2. Typed adapter output

<!-- BEGIN output -->
| Field | Unit | Meaning |
| --- | --- | --- |
| claim.field | — | capability field id (cpu.*, gpu.*, memory.*) |
| claim.value | typed | the observed value, or `null` when unknown |
| claim.support | enum | supported / unknown / unsupported |
| claim.verification_state | enum | verified / unverified / unknown |
| claim.evidence.adapter | — | adapter that produced the claim |
| claim.evidence.read_surface | — | platform read surface used |
<!-- END output -->

## 3. Rules

<!-- BEGIN rules -->
- Unknown VRAM (`gpu.vram_bytes: null`) stays `None` with support `unknown` — NEVER treated as zero.
- Unknown driver fields (`gpu.driver_version: null`) are explicit unknowns on the baseline mock device.
- Restricted permissions fail soft per adapter: its fields report `unknown`, never fabricated values.
- Multi-adapter runs merge every adapter's claims; each claim keeps its own evidence.
- `PROBE_MODULES` (`benchmark`, `pytest_benchmark`, `cupy`, `torch`, `tensorflow`) must never be imported.
<!-- END rules -->

## 4. Verification

```text
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=packages pytest -p no:cacheprovider -q packages/uad_hardware_capability_detection/
PYTHONDONTWRITEBYTECODE=1 python3 -B scripts/validation/validate_artifacts.py
git diff --check main...HEAD
python3 /tmp/uad-preflight-audit.py <worktree> main
```
