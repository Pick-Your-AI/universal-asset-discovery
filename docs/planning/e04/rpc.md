# BOINC RPC/API Integration (`UAD-E04-WP11-T01`)

- **Issue:** [#368](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/368)
- **Implementation:** `collectors/boinc/boinc-rpc-api-integration/boinc_rpc_client.py`
- **Test suite:** `collectors/boinc/boinc-rpc-api-integration/test_boinc_rpc.py`
- **Fixture:** `tests/fixtures/planning/e04/rpc.json` (synthetic only, zero credentials)
- **Depends on:** [upstream review](upstream.md) (#348), [discovery assessment](discovery.md) (#352)
- **Grounding:** [ADR 0002](../../adrs/0002-passive-source-contract.md), research brief W16 (`/tmp/uad-research-w16-boinc-fah-protocols.md`), upstream pinned at `2feb97963f86a2e483d399adbf627696b8b05b82`

## 1. Scope

A bounded, read-only GUI RPC XML client for the local BOINC loopback endpoint. It speaks the ETX-framed protocol with a version-scoped allowlist, validates framing and XML, enforces time and size bounds, and refuses every mutating RPC and every non-loopback endpoint before any byte is written.

## 2. Version-scoped allowlist

<!-- BEGIN allowlist -->
| RPC | Policy |
| --- | --- |
| auth1, auth2 | ALLOW_AUTH_HANDSHAKE |
| get_state | ALLOW_PASSIVE_READ (filtered; version and host facts only) |
| get_host_info | ALLOW_PASSIVE_READ |
| get_cc_status | ALLOW_PASSIVE_READ |
| get_disk_usage | ALLOW_PASSIVE_READ |
<!-- END allowlist -->

Every other RPC — including `run_benchmarks`, `project_attach`, `project_attach_poll`, `project_op`, `set_run_mode`, `set_gpu_mode`, `set_network_mode`, `set_host_info`, `set_global_prefs_override`, `read_cc_config`, `result_op`, `file_transfer_op`, `acct_mgr_rpc`, `quit`, and `get_messages` — is denied by default and rejected pre-wire with `FORBIDDEN_RUNTIME_ACTION`.

## 3. Bounds

<!-- BEGIN bounds -->
| Bound | Value |
| --- | --- |
| default host | `127.0.0.1` (loopback only) |
| default port | `31416` |
| frame delimiter | `0x03` (ETX) |
| request wrapper | `boinc_gui_rpc_request` |
| reply wrapper | `boinc_gui_rpc_reply` |
| timeout | `5.0` seconds |
| max reply bytes | `2097152` |
| max request bytes | `4096` |
<!-- END bounds -->

## 4. Credential handling

The client never reads, logs, stores, or transmits `gui_rpc_auth.cfg` contents. Authentication is an injected `AuthHashProvider`: the caller computes `md5(nonce + secret)` at call time and passes only the resulting hash. No password, hash, or nonce appears in this contract, its fixture, or its tests.

## 5. Dispositions

| Disposition | Meaning |
| --- | --- |
| `forbidden_runtime_action` | mutating or unlisted RPC, or over-bound request — rejected before send |
| `unsupported_transport` | non-loopback host — rejected before any socket |
| `permission_denied` | `<unauthorized/>` reply or missing auth nonce — fail closed |
| `malformed_frame` | missing wrapper, multiple delimiters, DOCTYPE/ENTITY, or unparseable XML |
| `reply_too_large` | reply exceeds `max_reply_bytes` |
| `timeout` | read exceeds the deadline |
| `daemon_offline` | connect refused or transport failure |
| `unsupported_version` | `client_version` missing or unparseable; never inferred |

## 6. Verification

```text
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=packages pytest -p no:cacheprovider -q collectors/boinc/boinc-rpc-api-integration/
PYTHONDONTWRITEBYTECODE=1 python3 -B scripts/validation/validate_artifacts.py
git diff --check main...HEAD
python3 /tmp/uad-preflight-audit.py <worktree> main
```
