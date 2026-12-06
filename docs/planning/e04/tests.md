# E04 BOINC Integration Testing (`UAD-E04-WP16-T01`)

- **Issue:** [#378](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/378)
- **Test suite:** `docs/planning/e04/test_boinc_integration_contract.py`
- **Fixture:** `tests/fixtures/planning/e04/boinc-integration.json` (synthetic only, zero secrets, platform-limited)
- **Composes:** [#368](rpc.md) RPC client, [#370](normalize.md) normalization, [#372](attribution.md) attribution, [#374](sync.md) synchronization, [#376](errors.md) error handling

## 1. Purpose

Qualify the passive BOINC adapter end to end against synthetic mock host/status replies and an isolated queue replay, entirely offline. The qualification proves the chain — discovery, read-only RPC, normalization, attribution, synchronization, and error handling — with no install, benchmark, or workload anywhere.

## 2. Platform-limited fixtures

The integration fixture declares `platforms: ["linux", "macos"]`. Scenarios use synthetic loopback replies only; no live BOINC host is ever contacted and no legacy transport fallback exists.

## 3. Allowlisted operations (exactly logged)

<!-- BEGIN allowed-ops -->
| Operation | Class |
| --- | --- |
| auth1, auth2 | handshake |
| get_state | passive read (filtered) |
| get_host_info | passive read |
| get_cc_status | passive read |
| get_disk_usage | passive read |
<!-- END allowed-ops -->

## 4. No-work negative assertion

<!-- BEGIN no-work -->
The end-to-end op log must contain ONLY the allowlisted operations above, exactly as logged. Any of the following anywhere in the log fails the qualification: `install`, `benchmark`, `run_benchmarks`, `project_attach`, `set_run_mode`, `set_gpu_mode`, `quit`, `workload`.
<!-- END no-work -->

## 5. Scenario inventory

1. **Happy inventory with partial host fields** — a valid `<host_info>` reply missing `os_version` normalizes to explicit `None` (no fabrication); attribution produces stable digests.
2. **Auth denial** — `<unauthorized/>` → `permission_denied`, permanent, never retried.
3. **Transient timeout with bounded retry** — two timeouts then success; only the allowlisted read is re-issued; retry count bounded.
4. **Isolated queue replay** — replay of the same observation is idempotent (duplicate detected, no new rows); opt-out rows are skipped before upload.
5. **Stable replay** — digests are identical across runs (deterministic offline CI).

## 6. Verification

```text
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=packages pytest -p no:cacheprovider -q docs/planning/e04/test_boinc_integration_contract.py
PYTHONDONTWRITEBYTECODE=1 python3 -B scripts/validation/validate_artifacts.py
git diff --check main...HEAD
python3 /tmp/uad-preflight-audit.py <worktree> main
```
