# BOINC and Folding@home Adapter Integration (`UAD-E06-WP01-T01`)

- **Issue:** [#440](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/440)
- **Harness:** `tests/integration/compute/boinc-and-folding-home-adapter-integration/` (zero `__init__.py`, unique `e06_*` basenames)
- **Fixture:** `tests/fixtures/uad/initial-inventory/boinc-and-folding-home-adapter-integration.json` (synthetic only, zero secrets)

## 1. Purpose

Wire an already-running BOINC client's approved GUI RPC read surface and a separately verified Folding@home v8.5 WebSocket read surface into the same offline replay. Endpoint and command allowlists stay SEPARATE per adapter. Passive Phase 1 only: zero client starts, project attaches, setting changes, workloads, credentials, or live endpoints.

## 2. Adapter specs

<!-- BEGIN specs -->
| Adapter | Endpoint | Pinned revision | Read surface |
| --- | --- | --- | --- |
| boinc | loopback tcp 127.0.0.1:31416 (GUI RPC) | 2feb97963f86a2e483d399adbf627696b8b05b82 | get_host_info, get_cc_status, get_simple_gui_info, get_project_status, get_disk_usage, get_state, get_results, get_file_transfers |
| foldingathome | loopback ws 127.0.0.1:7396/api/websocket (Bastet v8.5) | 7c4363ae7981ece320047e26200fc244442a91bf | receive_initial_snapshot, read_info, read_gpus, read_groups, read_config_non_secret, read_units_consumed |
<!-- END specs -->

## 3. Envelope and provenance

<!-- BEGIN provenance -->
Every admitted observation preserves, verbatim: `device_uuid`, `source_id`, `source_record_id`, `observed_at`, `ingested_at`, `adapter_version`, and `schema_version`. The adapter result carries the pinned revision. Two versioned adapter envelopes are produced per replay, or an explicit `unavailable`/`unsupported` result with a reason — never fabricated data.
<!-- END provenance -->

## 4. Traps and dispositions

<!-- BEGIN traps -->
- Control traps (BOINC: project_attach, run_benchmarks, set_*_mode, quit, ...; F@H: cmd_frame, config_write, launch, pause, ...) are recorded and never executed; outbound/control logs contain no allowlisted reads when only traps were requested.
- `client_absent` → explicit `unavailable`; `access_denied` → explicit `unavailable`; missing v8 contract → explicit `unsupported`.
- Unknown read methods → per-observation `status: unsupported` with unknown fields kept explicit.
<!-- END traps -->

## 5. Verification

```text
PYTHONPATH=packages PYTHONDONTWRITEBYTECODE=1 pytest -p no:cacheprovider -q tests/integration/compute/
PYTHONDONTWRITEBYTECODE=1 python3 -B scripts/validation/validate_artifacts.py
git diff --check main...HEAD
python3 /tmp/uad-preflight-audit.py . main
```
