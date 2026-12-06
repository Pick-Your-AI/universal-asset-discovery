# BOINC Upstream Architecture Review (`UAD-E04-WP01-T01`)

- **Upstream repository:** `https://github.com/BOINC/boinc`
- **Pinned revision:** `2feb97963f86a2e483d399adbf627696b8b05b82` ([pinned tree](https://github.com/BOINC/boinc/tree/2feb97963f86a2e483d399adbf627696b8b05b82))
- **Primary documentation:** [BOINC GUI RPC documentation](https://boinc.berkeley.edu/gui_rpc.php) and [GUI RPC Protocol Wiki](https://github.com/BOINC/boinc/wiki/GuiRpcProtocol)
- **Upstream dispatcher sources:** `client/gui_rpc_server.cpp` and `client/gui_rpc_server_ops.cpp`
- **License boundary:** Per [upstream-review.md](../../../third-party/notices/upstream-review.md), the BOINC tree contains GPLv3 and LGPLv3 components. UAD's passive adapter communicates strictly across the local XML-over-TCP GUI RPC protocol boundary and does **not** vendor or link upstream BOINC C++ sources.

## 1. BOINC components and OS packaging at pinned revision

| Component | Role | Pinned Source / Packaging Notes |
| --- | --- | --- |
| `boinc` (core client daemon) | Runs local host detection, scheduler/project state, and GUI RPC server | Built from `client/` (`configure.ac` requires `libcurl`; optional static paths for TLS/compression). Typically managed as `boinc-client` systemd service on Debian/Ubuntu (`/var/lib/boinc-client/`), Windows service, or macOS application/daemon. |
| `boincmgr` / `boinccmd` | Official GUI manager and CLI RPC clients | Reference consumers of the GUI RPC XML protocol; UAD replaces these with a bounded, read-only adapter. |
| `gui_rpc_auth.cfg` | Local shared secret file in BOINC data directory | Stores random RPC password; readable only by authorized OS users/groups (e.g., `boinc` group on Linux). |

## 2. Protocol framing and authentication (`TCP 31416`)

1. **Transport:** Local TCP loopback (`127.0.0.1:31416` by default; remote RPC disabled unless `remote_hosts.cfg` explicitly permits it). UAD Phase 1 restricts discovery to authorized local loopback endpoints (`local_loopback_only`).
2. **Framing:** Requests are wrapped in `<boinc_gui_rpc_request>...</boinc_gui_rpc_request>` and replies in `<boinc_gui_rpc_reply>...</boinc_gui_rpc_reply>`, each terminated by ASCII `ETX` (`0x03`).
3. **Authentication (`auth1` / `auth2`):**
   - Local read-only status RPCs may succeed without auth depending on local host configuration; authenticated sessions send `<auth1/>`, receive `<nonce>...</nonce>`, and reply with `<auth2><nonce_hash>md5(nonce + password)</nonce_hash></auth2>` yielding `<authorized/>` or `<unauthorized/>`.
   - The adapter never logs, stores, or transmits the contents of `gui_rpc_auth.cfg` or derived hashes in observation payloads or telemetry logs.

## 3. Upstream cross-reference table (Wiki vs Source Dispatcher)

Every GUI RPC operation in `client/gui_rpc_server_ops.cpp` and `gui_rpc.php` is **denied by default** unless explicitly classified `ALLOW_PASSIVE_READ` below:

| GUI RPC Tag | Wiki / Protocol Purpose | Dispatcher Handler Scope (`gui_rpc_server_ops.cpp`) | UAD Policy | Rationale |
| --- | --- | --- | --- | --- |
| `<auth1/>`, `<auth2>` | Challenge-response session auth | Session nonce & MD5 hash check against `gui_rpc_auth.cfg` | `ALLOW_AUTH_HANDSHAKE` | Required only when local client enforces auth for read RPCs; credentials redacted |
| `<get_host_info/>` | Host CPU, RAM, OS, disk, existing benchmarks, coprocessors | `host_info.write(fout, ...)` | `ALLOW_PASSIVE_READ` | Core passive hardware/OS/benchmark inventory |
| `<get_cc_status/>` | Core client run/GPU/network modes & suspension state | Writes `<cc_status>` flags | `ALLOW_PASSIVE_READ` | Reports compute eligibility/paused state without altering it |
| `<get_simple_gui_info/>` | Summarized attached projects and active task metadata | Writes `<simple_gui_info>` | `ALLOW_PASSIVE_READ` | Lightweight project/task summary without full state volume |
| `<get_project_status/>` | Attached project metadata & credit totals | Writes `<projects>` list | `ALLOW_PASSIVE_READ` | Read-only volunteer participation metadata |
| `<get_disk_usage/>` | Per-project and BOINC disk usage | Writes `<disk_usage_summary>` | `ALLOW_PASSIVE_READ` | Passive storage resource metadata |
| `<get_state/>` | Full client state (`host_info`, projects, apps, workunits, results) | `client_state.write_state(fout)` | `ALLOW_PASSIVE_READ` (filtered) | Heavyweight fallback; strip non-permitted transient/user-identifying fields before storage |
| `<get_results/>` | Active/queued task status | Writes `<results>` | `ALLOW_PASSIVE_READ` (optional) | Read-only workload telemetry if user consented |
| `<get_file_transfers/>` | Active file transfer status | Writes `<file_transfers>` | `ALLOW_PASSIVE_READ` (optional) | Read-only transfer telemetry |
| `<get_messages/>` | Client event log lines | Writes `<msgs>` | `DENY_BY_DEFAULT` | May contain usernames, host paths, or sensitive log lines |
| `<project_attach>` / `<project_attach_poll>` | Attach host to a BOINC project | Mutates `client_state` project list | `DENY_BY_DEFAULT` | Violates ADR 0002 (no implicit enrollment) |
| `<project_op>` | Update/reset/detach/suspend project | Mutates project state | `DENY_BY_DEFAULT` | Write/control operation |
| `<run_benchmarks/>` | Trigger CPU benchmark execution | Starts CPU benchmark workload | `DENY_BY_DEFAULT` | Violates ADR 0002 (benchmark execution is explicit opt-in) |
| `<set_run_mode>` / `<set_gpu_mode>` / `<set_network_mode>` | Change CPU/GPU/network scheduling modes | Mutates `cc_status` modes | `DENY_BY_DEFAULT` | Write/control operation |
| `<set_host_info>` / `<set_global_prefs_override>` / `<read_cc_config>` | Override host info or client config | Mutates client config/state | `DENY_BY_DEFAULT` | Config mutation prohibited |
| `<result_op>` / `<file_transfer_op>` | Abort/suspend/retry tasks or transfers | Mutates active compute/network | `DENY_BY_DEFAULT` | Workload control prohibited |
| `<acct_mgr_rpc>` / `<quit/>` | Account manager attach or daemon shutdown | Mutates enrollment / stops daemon | `DENY_BY_DEFAULT` | Enrollment and daemon lifecycle prohibited |

## 4. Candidate field trace and three-collections mapping

All passive BOINC outputs enter **`user_data`** as [Observation Envelope v1](../../../schemas/observations/v1.json) records (`raw_value` preserves exact parsed XML fragment; `catalog_id` starts `null` unless resolved by the separate catalog matcher).

| BOINC XML Field | Source RPC | Unit / Type | Target Collection | Notes / Unknown Handling |
| --- | --- | --- | --- | --- |
| `os_name`, `os_version` | `<get_host_info/>` | String | `user_data` (matches `software_catalog` later) | Empty/absent -> `quality.state: "unknown"` |
| `p_vendor`, `p_model`, `p_features` | `<get_host_info/>` | String | `user_data` (matches `hardware_catalog` later) | Preserve vendor/model verbatim in `raw_value` |
| `p_ncpus` | `<get_host_info/>` | Integer (logical CPUs) | `user_data` | Reported logical count; do not infer physical cores |
| `p_fpops`, `p_iops`, `p_calculated` | `<get_host_info/>` | FLOPS / IOPS (float), epoch sec | `user_data` | Historical benchmark only; tag with `p_calculated` timestamp (ADR 0002) |
| `m_nbytes`, `m_swap`, `m_cache` | `<get_host_info/>` | Bytes (float/int) | `user_data` | Preserve bytes unit in `normalized_value` |
| `d_total`, `d_free` | `<get_host_info/>` | Bytes | `user_data` | Host disk capacity/free space |
| `<coprocs>` (`coproc_cuda`, `coproc_ati`, `coproc_intel_gpu`, `opencl_prop`) | `<get_host_info/>` | Nested XML elements | `user_data` (matches `hardware_catalog` later) | Multi-GPU hosts emit per-device normalized array; missing OpenCL/CUDA fields remain `unknown` |
| `task_mode`, `gpu_mode`, `network_mode`, `task_suspend_reason` | `<get_cc_status/>` | Integer enums | `user_data` | Records compute eligibility/suspension without changing mode |
| `host_cpid`, `domain_name`, `ip_addr` | `<get_host_info/>` | String | `user_data` (privacy-gated) | Never exported to `hardware_catalog` or `software_catalog`; redact if policy disallows |

## 5. Inputs, expected outputs, owner gates, and failure cases

- **Inputs:** Loopback target (`127.0.0.1:31416`), optional read-only auth secret path (`gui_rpc_auth.cfg`), and allowlisted RPC list (`["get_host_info", "get_cc_status", "get_simple_gui_info"]`).
- **Expected outputs:** Validated `user_data` v1 observation envelopes containing `source_id`, `source_record_id`, `device_id`, `observed_at`, `ingested_at`, `collector_version`, `schema_version: "1.0.0"`, `raw_value`, `normalized_value`, `catalog_id: null`, `match_confidence: null`, and explicit `quality` metadata.
- **Owner gates:**
  1. `BOINC_ENGINEER` + `SECURITY_ENGINEER` verify fake-client integration tests block all `DENY_BY_DEFAULT` RPCs (`project_attach`, `run_benchmarks`, `set_run_mode`, `quit`).
  2. `LICENSE_COMPLIANCE_ENGINEER` confirms zero GPLv3/LGPLv3 BOINC source vendoring in `collectors/boinc/`.
  3. `PRIVACY_ENGINEER` signs off on `host_cpid` / `ip_addr` handling and `gui_rpc_auth.cfg` redaction.
- **Failure cases (verified in synthetic fixture [`tests/fixtures/planning/e04/upstream.json`](../../../tests/fixtures/planning/e04/upstream.json) and [`collectors/boinc/test_boinc_upstream_contract.py`](../../../collectors/boinc/test_boinc_upstream_contract.py)):**
  - **Client offline / port unreachable:** TCP connect refused/timeout -> emit no fabricated hardware; report collector health `unavailable` and retry via bounded backoff.
  - **Auth / permission denied:** Missing read permission on `gui_rpc_auth.cfg` or `<unauthorized/>` reply -> fail closed with `PERMISSION_DENIED`, never brute-force or mutate config.
  - **Truncated / malformed XML:** Missing `0x03` terminator or invalid XML -> reject payload, record `quality.state: "partial"` or error telemetry without crashing runtime.
  - **Write-command attempt:** Any call to `project_attach`, `run_benchmarks`, `set_run_mode`, `set_gpu_mode`, or `quit` -> rejected pre-wire by passive guard (`FORBIDDEN_RUNTIME_ACTION`) and rejected by test fake server.
