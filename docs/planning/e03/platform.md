# Platform Abstraction (`UAD-E03-WP04-T01`)

Status: Versioned contract `1.0.0` — implementation in [`packages/uad_platform/`](../../../packages/uad_platform/). The path [`packages/agent-runtime/platform-abstraction/`](../../../packages/agent-runtime/platform-abstraction/README.md) is a pointer only (hyphenated directories under `packages/` cannot hold importable Python, preflight finding `F6`).

## 1. Purpose

The platform abstraction contract defines how passive collectors identify the
host OS and query service state across Linux, Windows and macOS without ever
changing privileges or mutating the system. Mobile and unavailable paths are
reported explicitly. It is a standard-library-only Python 3.12+ contract
(issue [#298](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/298),
parent [#98](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/98))
that sits beside the common collector interface of
[#294](../../../packages/uad_collector_interface/) and honors the
passive-discovery boundaries of [ADR 0002](../../adrs/0002-passive-source-contract.md).

## 2. OS identity

[`detect_platform(system, machine, injected)`](../../../packages/uad_platform/platform_abstraction.py)
normalizes OS identity into a frozen [`PlatformIdentity`](../../../packages/uad_platform/platform_abstraction.py):

| Input system | Normalized `platform` | Notes |
| --- | --- | --- |
| `Linux` | `linux` | available desktop platform |
| `Windows` | `windows` | available desktop platform |
| `Darwin` | `macos` | available desktop platform |
| `Android`, `iOS`, `iPadOS`, `visionOS`, ... | `mobile` | explicit; never silently treated as desktop |
| empty, `unknown` | `unavailable` | reason `system-query-unavailable` |
| anything else | `unavailable` | reason `unrecognized-system:<key>` |

Detection never raises: an unanswerable identity query reports
`unavailable_reason` instead of fabricating a platform.

## 3. Read-only service adapters

[`ServiceAdapter`](../../../packages/uad_platform/platform_abstraction.py)
exposes one read-only operation, `query_service(name) -> ServiceQueryResult`,
plus `capabilities()`. The result carries `exists`, `running`, `query_ok`,
an optional normalized `error_code` and `elevated_attempted` (always `False`).

Every mutating or elevating action is refused with a stable code:

| Action | Refusal | Code |
| --- | --- | --- |
| `start_service` | `PlatformWriteRefusedError` | `SERVICE_START_FORBIDDEN` |
| `stop_service` | `PlatformWriteRefusedError` | `SERVICE_STOP_FORBIDDEN` |
| `restart_service` | `PlatformWriteRefusedError` | `SERVICE_RESTART_FORBIDDEN` |
| `request_elevation` | `EscalationRefusedError` | `ELEVATION_FORBIDDEN` |
| `execute_shell` | `ShellFallbackRefusedError` | `SHELL_FALLBACK_FORBIDDEN` |

`AdapterCapabilities` reports `read_only=True`, `side_effects=False` and
`supports_start/stop/restart/elevation=False` on every adapter. Desktop
service queries on a mobile platform return
`error_code=unsupported` explicitly.

## 4. Normalized platform errors

[`normalize_platform_error`](../../../packages/uad_platform/platform_abstraction.py)
maps raw failures to a frozen [`NormalizedPlatformError`](../../../packages/uad_platform/platform_abstraction.py):

| Raw failure | `error_code` |
| --- | --- |
| `PermissionError`, `EPERM`/`EACCES`, Windows error 5 | `permission_denied` |
| `ModuleNotFoundError`/`ImportError`, DLL load failure, Windows error 126/127 | `dependency_missing` |
| `FileNotFoundError` | `not_found` |
| `NotImplementedError`, policy refusals | `unsupported` |
| other `OSError` | `unavailable` |
| anything unrecognized | `unknown` |

Normalization never attempts elevation: `elevated_attempted` is always
`False`, and permission failures are reported, not worked around.

## 5. No privilege change

[`PrivilegeGuard.check_no_change(before, after)`](../../../packages/uad_platform/platform_abstraction.py)
compares frozen [`PrivilegeSnapshot`](../../../packages/uad_platform/platform_abstraction.py)
markers (effective uid, elevation state, capabilities, platform). Adapter
queries — including permission-denied and missing-dependency failures on all
three declared platforms — must leave the snapshot untouched
(`changed=False`, empty `violations`).

## 6. Collection boundary

Platform identity and service query records target `user_data` only;
`hardware_catalog` and `software_catalog` are refused with
`forbidden_target_collection`. Unit-scoped platform state stays in
`user_data` per the three-collections architecture.

## 7. Operations

| Operation | Method | Contract |
| --- | --- | --- |
| `detect_platform` | `detect_platform(...)` | Normalized OS identity; explicit mobile/unavailable. Never raises. |
| `query_service` | `adapter.query_service(name)` | Read-only state query with normalized errors. |
| `assert_read_only` | adapter write methods | All five mutating/elevating actions refuse with stable codes. |
| `verify_no_privilege_change` | `PrivilegeGuard.check_no_change` | Snapshot unchanged across failures. |

## 8. Fixture cases

| Case ID | Scenario | Outcome |
| --- | --- | --- |
| `PLAT-001`..`PLAT-003` | Linux/Windows/macOS identity | normalized, available |
| `PLAT-004`/`PLAT-005` | Android/iOS identity | `mobile`, explicit, not desktop |
| `PLAT-006` | empty system query | `unavailable` with reason |
| `PLAT-007`..`PLAT-009` | fake permission denial on each platform | `permission_denied`, no elevation |
| `PLAT-010`..`PLAT-012` | fake missing dependency on each platform | `dependency_missing` |
| `PLAT-013` | write actions on a read-only adapter | all five stable refusal codes |
| `PLAT-014`..`PLAT-017` | failed queries on each platform | no privilege change |
| `PLAT-018`/`PLAT-019` | known running / unknown service | `query_ok` / `not_found` |
| `PLAT-020` | desktop query on mobile | `unsupported` |
