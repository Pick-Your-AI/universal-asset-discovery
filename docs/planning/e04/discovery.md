# BOINC Client Discovery Assessment (`UAD-E04-WP03-T01`)

- **Issue:** [#352](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/352)
- **Test suite:** `docs/planning/e04/test_boinc_discovery_assessment.py`
- **Depends on:** [upstream review](upstream.md) (#348)
- **Grounding:** [ADR 0002 — separate discovery from compute participation](../../adrs/0002-passive-source-contract.md), [BOINC upstream](https://github.com/BOINC/boinc) pinned at `2feb97963f86a2e483d399adbf627696b8b05b82`

## 1. Purpose

Detect whether an already-installed BOINC client exists and whether it is running, using only authorized local signals. The assessment never starts, installs, configures, or contacts another host. It classifies the probe into one of five states, detects the client version, and emits a fail-closed disposition.

## 2. Authorized local signals

1. **Local GUI RPC listener.** TCP connect to `127.0.0.1:31416` only (`local_loopback_only`). Any non-loopback target is rejected before any socket is opened.
2. **`client_state.xml`.** Local file read in the BOINC data directory, when the OS grants read permission.
3. **`gui_rpc_auth.cfg`.** Read only for the auth handshake; its contents are never logged, stored, or transmitted.

No active network scan exists: nothing is broadcast, pinged, or probed beyond the two local signals above.

## 3. Probe states and dispositions

<!-- BEGIN probe-states -->
| State | Signals observed | Disposition |
| --- | --- | --- |
| absent | no GUI RPC listener, no `client_state.xml` | report absent; no install or start attempted |
| stopped | `client_state.xml` present (or binary present) but no GUI RPC listener | report stopped with last-known state; no start attempted |
| running | GUI RPC listener accepts a passive read; version parsed | record version and observed host facts |
| unsupported | client present but version missing or unparseable | record `version_unknown`, disposition unsupported; no inference |
| denied | local signal present but access denied (`<unauthorized/>` reply or unreadable auth file) | fail closed `PERMISSION_DENIED`; never brute-force or mutate |
<!-- END probe-states -->

## 4. Version detection

- The version comes from the `<client_version>` element of the local `client_state.xml`, or from the allowlisted `get_state` filtered read.
- The version must match `major.minor[.patch]` (`\d+\.\d+(\.\d+)?`). Anything else — missing, malformed, or an unknown binary version — yields `version_unknown` and state `unsupported`. The assessment never infers a version.
- A version below the supported floor (currently `7.0.0`) is recorded as `unsupported` with the observed string preserved.

## 5. Read-only allowlist

The assessment may issue only the passive read RPCs pinned by the #348 upstream review: `get_host_info`, `get_cc_status`, `get_simple_gui_info`, `get_project_status`, `get_disk_usage`, `get_state` (filtered), `get_results` (optional, consented), `get_file_transfers` (optional, consented), plus the `auth1`/`auth2` handshake. Every other RPC — in particular `project_attach`, `run_benchmarks`, `set_run_mode`, `set_gpu_mode`, `quit` — is rejected pre-wire with `FORBIDDEN_RUNTIME_ACTION`.

## 6. Zero-launch invariant

The assessment operation log may contain only: `connect_loopback`, `read_file`, `auth_handshake`, `rpc_allowlisted_read`, `version_parse`. A probe carrying any launch, install, configure, or remote-contact operation is rejected before execution, and the log never records one.

## 7. Failure dispositions

- Connection refused or timeout with no local state file → `absent`.
- Connection refused with a present state file → `stopped`.
- `<unauthorized/>` or unreadable `gui_rpc_auth.cfg` → `denied` (`PERMISSION_DENIED`), no retry-with-secrets, no mutation.
- Truncated or malformed XML → payload rejected, `quality.state: "partial"`, runtime does not crash.

## 8. Verification

```text
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=packages pytest -p no:cacheprovider -q docs/planning/e04/test_boinc_discovery_assessment.py
PYTHONDONTWRITEBYTECODE=1 python3 -B scripts/validation/validate_artifacts.py
git diff --check main...HEAD
python3 /tmp/uad-preflight-audit.py <worktree> main
```
