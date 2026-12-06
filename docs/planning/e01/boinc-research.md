# E01 BOINC Research: GUI RPC Read-Only Capability Matrix

- **Issue:** [#190](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/190) (`UAD-E01-WP08-T01`)
- **Opens:** E01 product definition (parent `UAD-E01-WP08` #65)
- **Contract:** version-checked, read-only BOINC GUI RPC capability matrix with field-level upstream references; mutation surfaces identified as excluded
- **Test suite:** `docs/planning/e01/test_e01_boinc_research.py`
- **Source:** [BOINC GUI RPC protocol](https://github.com/BOINC/boinc/wiki/GuiRpcProtocol) (pinned as the upstream reference)
- **Boundary:** synthetic inputs only. No live network, no BOINC client commands run, no tokens or secrets committed. Every recorded operation is read-shaped.

## 1. Purpose

Map the BOINC GUI RPC surface (status/host calls, transport, platform caveats) onto the fields the passive collector may require, with field-level upstream references and a version gate per call. All mutation surfaces are **excluded**: the matrix records them as control traps so the passive path can never issue them.

## 2. Transport and platform caveats

- **Transport**: localhost TCP (default `127.0.0.1:31416`), XML request/response frames with a 4-byte length prefix.
- **Authentication**: the RPC is password-authenticated by default (GUI RPC password); unauthenticated mode exists only when the client was started with `--allow_remote_gui_rpc` (platform caveat — treat as degraded, consent-gated).
- **Privacy caveats**: `host_cpid` / `hostinfo_cpid` are cross-project identifiers: excluded from passive fields unless explicit consent; `domain_name`, `ip_addr` are host-identity fields: never collected by the passive path.
- **Version caveats**: some fields (`p_vm_extensions_disabled`, `p_working_set_size_smoothing`) exist only on newer clients; `get_state` returns a large reply and is optional.

## 3. Read-only capability matrix (version-checked)

| Call | Kind | Required fields (host XML mapping) | Min client version | Sensitive / consent-gated | Upstream reference |
| --- | --- | --- | --- | --- | --- |
| `get_cc_status` | status | `task_mode`, `network_mode`, `gpu_mode`, `network_status` | 6.0 | no | GuiRpcProtocol §get_cc_status |
| `get_host_info` | host | `p_ncpus`, `p_vendor`, `p_model`, `p_fpops`, `m_nbytes`, `m_cache`, `m_swap`, `d_total`, `d_free`, `os_name`, `os_version` | 6.0 | `host_cpid` excluded without consent | GuiRpcProtocol §get_host_info |
| `get_simple_gui_info` | host+status | `host_info`, `projects[]`, `results[]`, `time_stats` | 6.10 | no (already summarized) | GuiRpcProtocol §get_simple_gui_info |
| `get_project_status` | status | `project_name`, `master_url`, `suspended_via_gui`, `sched_rpc_pending` | 6.0 | `master_url` is account-free | GuiRpcProtocol §get_project_status |
| `get_disk_usage` | disk | `projects[].disk_usage`, `d_total`, `d_free` | 6.0 | no | GuiRpcProtocol §get_disk_usage |
| `get_state` | state (large) | full client state; optional for passive path | 6.0 | excluded by default (large reply) | GuiRpcProtocol §get_state |
| `get_results` | results | `results[].name`, `wu_name`, `project_url`, `report_deadline` | 6.0 | no | GuiRpcProtocol §get_results |
| `get_file_transfers` | transfers | `file_transfers[].name`, `project_url`, `nbytes`, `status` | 6.0 | no | GuiRpcProtocol §get_file_transfers |

## 4. Excluded mutation surfaces (control traps)

`project_attach`, `project_attach_poll`, `project_op`, `run_benchmarks`, `set_run_mode`, `set_gpu_mode`, `set_network_mode`, `set_host_info`, `set_global_prefs_override`, `read_cc_config`, `result_op`, `file_transfer_op`, `acct_mgr_rpc`, `quit`, `get_messages`. The passive path records these as traps; any request for one is refused, never executed — no BOINC client command runs.

## 5. Dispositions

- **Representative host XML fixture** → parsed required fields extracted; provenance fields recorded.
- **Absent client stub** → `unavailable` (`client_absent`), no fields invented.
- **Auth-denied stub** → `unavailable` (`access_denied`), no fields invented.
- **Client version below a call's minimum** → `unsupported` (`version_below_minimum`).
- **Mutation request** → `refused` (`control_trap`), never executed.

## 6. Relation to the three collections

This research maps the BOINC passive read surface only. All passive-discovery boundaries follow the [three collections](../../architecture/three-collections.md) contract unchanged; no workload starts, no compute commands, no global device identity.

## 7. Verification

```text
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=packages pytest -p no:cacheprovider -q docs/planning/e01/
PYTHONDONTWRITEBYTECODE=1 python3 -B scripts/validation/validate_artifacts.py
git diff --check main...HEAD
python3 /tmp/uad-preflight-audit.py <worktree> main
```
