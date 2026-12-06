# E05 Folding@home Integration Testing (`UAD-E05-WP17-T01`)

- **Issue:** [#438](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/438)
- **Test suite:** `docs/planning/e05/test_fah_integration_contract.py`
- **Fixture:** `tests/fixtures/planning/e05/fah-integration.json` (synthetic only, zero secrets, platform-limited)
- **Composes:** [#426](passive.md) discovery-only gate, [#428](workload-consent.md) explicit opt-in, [#430](normalize.md) normalization, [#432](lineage.md) attribution/lineage, [#434](resource-controls.md) budget/resource controls, [#436](sync.md) synchronization
- **Style reference:** [E04 integration contract](../e04/tests.md) (#378)

## 1. Purpose

Qualify the passive Folding@home adapter end to end against an isolated mock client, fully offline. The qualification covers normalize, lineage, budget/resource controls, and synchronization across pinned supported read modes, absent/unsupported states, and the no-work policy — release qualification is separate.

## 2. Platform-limited fixture pack

The integration fixture declares `platforms: ["linux", "macos", "windows"]` (Bastet's supported hosts). All scenarios use the mock transport and mock server; no live client is contacted, and the legacy v7 transport is never used.

## 3. Supported read modes (exactly logged)

<!-- BEGIN allowed-ops -->
| Operation | Class |
| --- | --- |
| receive_initial_snapshot | passive read |
| read_info | passive read |
| read_gpus | passive read |
| read_groups | passive read |
| read_config_non_secret | passive read |
| read_units_consented | passive read (consent-gated) |
<!-- END allowed-ops -->

## 4. No-work receipt

<!-- BEGIN no-work -->
The end-to-end op log must contain ONLY the supported read modes above, exactly as logged, and ZERO `{"cmd":…}` frames. Any of the following anywhere in the log fails the qualification: `launch`, `register`, `start`, `resume`, `pause`, `fold`, `finish`, `config` (mutation), `slot`, `set_slot`, `network_fallback`, `run_benchmarks`, `workload`, `install`, `startup`.
<!-- END no-work -->

## 5. Scenario inventory

1. **Happy snapshot with lineage** — a mock initial snapshot (partial fields, e.g. missing `os`) normalizes explicitly; attribution builds digests and audit verifies clean.
2. **Absent client** — missing client → `missing`; no install attempted, op log empty.
3. **Unsupported state** — unknown/unsupported version → `unsupported`; no fallback transport.
4. **Origin rejection** — `origin_rejected` → `permission_denied` (fail-closed origin allowlist).
5. **Budget/resource controls** — a request above the owner ceiling is denied; a request carrying a workload command is refused with `command_accepted: false` (zero workload commands).
6. **Explicit opt-in lifecycle** — workload consent defaults OFF; request → pending; owner confirm → active; revoke → revoked.
7. **Synchronization** — ordered, checkpointed, consent-checked sync; duplicates and consent failures quarantine; reconnect from checkpoint continues.

## 6. Verification

```text
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=packages pytest -p no:cacheprovider -q docs/planning/e05/test_fah_integration_contract.py
PYTHONDONTWRITEBYTECODE=1 python3 -B scripts/validation/validate_artifacts.py
git diff --check main...HEAD
python3 /tmp/uad-preflight-audit.py <worktree> main
```
