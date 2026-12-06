# Collector Plugin Architecture (`UAD-E03-WP01-T01`)

Status: Versioned contract `1.0.0` — reference implementation in [`packages/uad_runtime/`](../../../packages/uad_runtime/).

## 1. Purpose and architectural boundaries

Collector plugins implement passive asset and computational discovery under [ADR 0001](../../adrs/0001-separate-collections.md), [ADR 0002](../../adrs/0002-passive-source-contract.md), and [Three Independent Collections](../../architecture/three-collections.md).

- **Passive-only discovery:** Plugins read permitted host, hardware, software, capability, and existing benchmark metadata. They never enroll devices into volunteer projects, never start compute workloads, never trigger benchmarks, and never execute arbitrary remote commands.
- **Three-collection isolation:** Collector outputs target `user_data` exclusively via [Observation Envelope v1](../../../schemas/observations/v1.json). Plugins must never write directly to `hardware_catalog` or `software_catalog`, nor emit device serials or tenant-private payloads into catalog schemas.
- **Explicit unknowns:** Unavailable or unsupported platform fields remain `unknown` (`capabilities.declared_unknowns: true`) rather than inferred or fabricated.

## 2. Runtime language floor

The reference contract is a **standard-library-only Python package** with a declared **Python 3.12 floor**:

- [`packages/uad_runtime/pyproject.toml`](../../../packages/uad_runtime/pyproject.toml) sets `requires-python = ">=3.12"` and `dependencies = []` (zero external runtime dependencies).
- [`packages/uad_runtime/__init__.py`](../../../packages/uad_runtime/__init__.py) exports `PYTHON_FLOOR = (3, 12)` and `PYTHON_FLOOR_STR = "3.12"`.
- [`tests/fixtures/planning/e03/plugins.json`](../../../tests/fixtures/planning/e03/plugins.json) records the same floor in its `runtime` block (`"minimum_version": "3.12"`, `"runtime_dependencies": []`).

The package is importable directly from the source tree without installation:

```bash
PYTHONPATH=packages python3 -B -c 'import uad_runtime'
```

## 3. Versioned plugin descriptor (`contract_version: "1.0.0"`)

Every plugin ships an immutable JSON manifest validated by `validate_manifest()` in [`manifest.py`](../../../packages/uad_runtime/manifest.py):

| Field | Type / Format | Constraint |
| --- | --- | --- |
| `plugin_id` | `^[a-z][a-z0-9-]{2,63}$` | Globally unique within `PluginRegistry` |
| `name` | Non-empty string | Human-readable adapter name |
| `version` | Strict SemVer (`MAJOR.MINOR.PATCH`) | Emitted as `collector_version` provenance |
| `contract_version` | Strict SemVer (`"1.0.0"`) | Must be in `SUPPORTED_CONTRACT_VERSIONS` |
| `min_runtime_version` | Strict SemVer | Same major as runtime and `<= runtime_version` |
| `max_runtime_version` | Optional Strict SemVer | Must be `>= min_runtime_version` and `>= runtime_version` |
| `adapter_kind` | Enum | Must be `"passive_discovery"` |
| `source_family` | Enum | `"boinc"`, `"foldingathome"`, `"fleet"`, `"osquery"`, `"android"`, `"apple_mdm"`, `"snmp"`, `"synthetic"` |
| `entrypoint` | `module.path:Symbol` | Static module symbol; shell/URL characters rejected |
| `capabilities` | Object | `read_domains`, `target_collections: ["user_data"]`, `declared_unknowns: true` |
| `permissions` | Object | `allowed` (allowlist only), `implicit_enrollment: false`, `remote_execution: false`, `workload_start: false` |
| `isolation` | Object | `process_isolation`, `network_egress`, `filesystem_access`, `allowed_read_paths`, `resource_budget` |
| `signature` | Optional Object | `algorithm` (`ed25519` or `ecdsa-p256`), `key_id`, `digest_sha256` (required in strict mode) |
| `upstream_pin` | Optional String | Pinned upstream commit/tag reference |

## 4. Passive-only permission guard and isolation policy

Implemented in [`guard.py`](../../../packages/uad_runtime/guard.py):

1. **Allowlisted passive permissions (`ALLOWED_PASSIVE_PERMISSIONS`):**
   - `local_rpc_read`
   - `local_websocket_read`
   - `local_file_read`
   - `os_inventory_read`
   - `network_api_read`
   - `telemetry_buffer_write` (bounded local encrypted/offline retry buffer only)
2. **Explicitly blocked capability classes (`FORBIDDEN_PERMISSIONS`):**
   - Implicit enrollment: `implicit_enrollment`, `auto_enroll`, `project_attach`
   - Generic remote execution: `generic_remote_execution`, `remote_exec`, `shell_exec`
   - Workload/compute control: `workload_start`, `compute_start`, `run_benchmarks`, `task_schedule`
   - Mutation & catalog bypass: `config_write`, `resource_ceiling_write`, `daemon_control`, `catalog_direct_write`
3. **Runtime action guard (`guard_runtime_action`):**
   - Deny-by-default dispatch table (`PASSIVE_ACTION_PERMISSIONS`). Actions not explicitly allowlisted or missing their declared permission in `permissions.allowed` fail closed.
   - Write/control actions (`boinc.project_attach`, `boinc.run_benchmarks`, `boinc.set_run_mode`, `fah.cmd_state`, `fah.cmd_config`, `runtime.exec_shell`, `runtime.implicit_enroll`, etc.) are permanently rejected with `FORBIDDEN_RUNTIME_ACTION`.
4. **Isolation & resource budgets:**
   - `process_isolation`: `subprocess_sandbox`, `container_sandbox`, or `os_sandbox` (`none` rejected).
   - `network_egress`: `local_loopback_only` or `deny_except_control_plane` (`unrestricted` rejected).
   - `filesystem_access`: `read_only_allowlist` or `none`; `allowed_read_paths` rejects `..` traversal.
   - `resource_budget`: bounded passive ceilings (`max_cpu_percent <= 25`, `max_memory_mb <= 512`, `max_execution_seconds <= 120`, `1024 <= max_payload_bytes <= 10485760`).

## 5. Load / Deny contract and output validation

`PluginRegistry.evaluate_load()` in [`registry.py`](../../../packages/uad_runtime/registry.py) produces an auditable `LoadDecision(decision="ALLOW" | "DENY", code=..., reason=...)`:

| Condition | Decision | Reason Code |
| --- | --- | --- |
| Valid passive manifest, unique `plugin_id`, matching version | `ALLOW` | `LOADED` |
| Permission not in `ALLOWED_PASSIVE_PERMISSIONS` | `DENY` | `UNDECLARED_OR_UNKNOWN_PERMISSION` |
| `implicit_enrollment: true` or `project_attach` / `auto_enroll` | `DENY` | `IMPLICIT_ENROLLMENT_FORBIDDEN` |
| `remote_execution: true` or `generic_remote_execution` / `shell_exec` | `DENY` | `REMOTE_EXECUTION_FORBIDDEN` |
| `workload_start: true` or `workload_start` / `run_benchmarks` | `DENY` | `WORKLOAD_START_FORBIDDEN` |
| Duplicate `plugin_id` already registered | `DENY` | `DUPLICATE_PLUGIN_ID` |
| Unsupported `contract_version` or out-of-range runtime bounds | `DENY` | `UNSUPPORTED_CONTRACT_VERSION` / `MIN_RUNTIME_VERSION_MISMATCH` / `MAX_RUNTIME_VERSION_MISMATCH` |
| `target_collections` includes anything outside `user_data` | `DENY` | `FORBIDDEN_TARGET_COLLECTION` |
| Missing signature when `require_signature=True` | `DENY` | `SIGNATURE_REQUIRED` |

`validate_observation_output()` in [`output_validator.py`](../../../packages/uad_runtime/output_validator.py) enforces [`schemas/observations/v1.json`](../../../schemas/observations/v1.json): required UUIDs, timezone-aware ISO-8601 `observed_at` and `ingested_at`, `schema_version == "1.0.0"`, non-null `raw_value` provenance preservation, `match_confidence is None` whenever `catalog_id is None`, and strict `user_data` routing.

Synthetic positive and negative cases are stored in [`tests/fixtures/planning/e03/plugins.json`](../../../tests/fixtures/planning/e03/plugins.json) and verified offline by [`packages/uad_runtime/tests/test_uad_runtime.py`](../../../packages/uad_runtime/tests/test_uad_runtime.py):

```bash
PYTHONPATH=packages PYTHONDONTWRITEBYTECODE=1 pytest -p no:cacheprovider -q packages/uad_runtime/tests/
```

## 6. Open M2 daemon language trigger (for ADR 0003)

The **Runtime and SDK language** gate in [ADR 0003](../../adrs/0003-open-decisions.md) remains **open**. It is the trigger for selecting the language of the **M1–M2 endpoint collector runtime/daemon** (the Fleet/osquery integration milestone), which this Python package does **not** pre-decide.

| Criterion (ADR 0003) | Python (3.12+ stdlib / wheel) | Go (1.22+ static binary) | Rust (stable static binary) |
| --- | --- | --- | --- |
| Cross-platform packaging | Requires bundled interpreter or PyInstaller/pex per OS; larger footprint | Single static binary per OS/arch; cross-compilation built in | Single native binary; cross-compilation needs C/OS sysroot setup |
| Permission & signature tooling | Mature crypto libraries; stdlib lacks native Ed25519 verification | `crypto/ed25519` and TLS in stdlib; strong Sigstore/in-toto ecosystem | `ed25519-dalek` / `ring`; strong memory safety |
| Typed schema evolution | Runtime validation (`dataclasses`) unless static typing enforced in CI | Struct tags + codegen; compile-time types | `serde` + `schemars`; exhaustive compile-time matching |
| Service interoperability | Excellent for XML/JSON/WebSocket prototyping | First-class HTTP/gRPC/WebSocket stdlib; aligns with Fleet (Go) | Strong async/FFI via `tokio` |
| Release & runtime overhead | Higher RAM (~30–60 MB/subprocess) | Low memory (~10–25 MB), fast startup | Lowest memory (~3–10 MB), slower CI matrix |

The fixture's `open_decisions.m2_daemon_language` block records this gate as `"status": "open"` with candidates `["python", "go", "rust"]`. Because the plugin contract and [Observation Envelope v1](../../../schemas/observations/v1.json) use language-neutral JSON schemas over process/IPC boundaries, the eventual daemon runtime can be validated directly against this Python contract test suite before ADR 0003 sign-off.
