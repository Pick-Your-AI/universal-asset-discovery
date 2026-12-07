# UAD-E18-WP13-T01 — Verify Linux Namespaced Inventory Without Escalation

This companion specification defines the executable verification contract for **UAD-E18-WP13-T01 (#1355)**, its parent **UAD-E18-WP13 (#1334)**, and subtask **UAD-E18-WP13-T01-ST01 (#1377)**.

All offline verification operates strictly on isolated synthetic Linux fixture mounts and deterministic read-only replay. No live host `/proc`, live package databases, elevated privileges, subprocesses, workload starts, or real device/user records are permitted.

## 1. Pinned Upstream References

| Artifact Path | Purpose | SHA-256 Digest |
| --- | --- | --- |
| [`docs/platform-support/capabilities.md`](capabilities.md) | Platform discovery capability verification policy | `sha256:92f202d4f8667921b6f2be3d75a724292eca15f04fa30813e3c03042af4054a2` |
| [`docs/architecture/three-collections.md`](../architecture/three-collections.md) | Independent `user_data`, `hardware_catalog`, and `software_catalog` schemas | `sha256:384c479961941709c692fffdb858b4394788a87c440ce097c9b04bdd3eebabd6` |
| [`schemas/observations/v1.json`](../../schemas/observations/v1.json) | Canonical `user_data` observation envelope schema (`1.0.0`) | `sha256:c7147eea501400f31445486aa0264b14b460fb93c7e19858c33b109c35a9c417` |
| [`project/platform-matrix.yaml`](../../project/platform-matrix.yaml) | Canonical 22-platform matrix (`Linux x86-64`, `Linux ARM64`, `Containers`) | `sha256:d5e86199e2d2234652c7e535f062c565ee944ead73a9c2b45bfb4e5e4061e4f8` |

## 2. Isolated Mount, Namespace, and System/User Boundaries

1. **Isolated Fixture Mount Jail**: Every filesystem read resolves strictly within the declared `mount_root`. Any `..` traversal or symlink resolving outside `mount_root` fails closed with `mount_escape_blocked`.
2. **Restricted Namespace Coverage**: When `pid`, `mnt`, `user`, or `net` namespace identifiers differ from host reference namespaces (or when running under `chroot`/container rootfs or `hidepid`), `coverage_scope` MUST be `"namespace_scoped"` or `"unprivileged_host_mount"` with `host_wide_coverage_claimed = false`. Claiming host-wide coverage from a restricted namespace fails closed (`restricted_namespace_cannot_claim_host_wide`).
3. **System vs. User Boundary**:
   - Processes carry explicit `boundary_role` (`"system"` for `uid < 1000`, `"user"` for `uid >= 1000`, or `"unknown"` when unreadable).
   - Sensitive `/proc/<pid>` entries (`cmdline`, `environ`, `maps`, `mem`, `pagemap`, `fd`, `root`, `exe`) are forbidden and never read or emitted.
   - Package stores under system paths (`/var/lib/dpkg/status`, `/var/lib/rpm/rpmdb.sqlite`) carry `install_scope = "system"`; user-local paths under `/home/<user>/...` are redacted (`install_root = null`, `redacted = true`) before observation projection.
4. **Architecture Separation**: `linux/x86_64` and `linux/arm64` remain strictly distinct platform identities without cross-architecture parity inference.

## 3. Distinct Diagnostics & Explicit Unsupported Inputs

| Condition | Diagnostic Code | Capability State | Escalates / Retries Workload | Counts As Pass |
| --- | --- | --- | --- | --- |
| Readable `dpkg/status` or `rpmdb.sqlite` | `package_store_observed` | `observed` | No | Yes (within declared scope) |
| Absent package store (`ENOENT`) | `package_store_absent` | `absent` | No | Yes (absence != denied, != removal) |
| Denied directory or file (`EACCES` / `EPERM`) | `path_permission_denied` | `os_permission_limited` | No (`elevated_attempted=false`) | No for denied surface; typed unknown |
| Binary BDB rpmdb / `apk` / unsupported arch | `unsupported_input` | `unsupported` | No (`subprocess` forbidden) | **No** (`counts_as_pass=false`) |
| Corrupt stanza / invalid UTF-8 / bad SQLite | `malformed_metadata` | `incompatible_data` | No | **No** |

## 4. ST01 — No Privileged Fallback (`UAD-E18-WP13-T01-ST01`)

All reads pass through `ReadCallAudit` and `PrivilegeEscalationGuard`:
- Permitted operations are read-only (`open_ro`, `listdir`, `stat`, `readlink`, `sqlite_ro`) strictly inside `mount_root`.
- Privilege-changing calls (`os.setuid`, `os.seteuid`, `os.setgid`, `os.setegid`, `os.setresuid`, `os.setresgid`, `sudo`, `su`, `pkexec`, `doas`, `nsenter`, `unshare`, `chroot`, `setpriv`), `subprocess.*`, `os.system`, file writes, and compute workload starts are instrumented as forbidden and raise `ForbiddenEscalationError` if invoked.
- Denied reads yield `os_permission_limited` with `elevated_attempted = false` and `workload_started = false`.

## 5. Evidence Grade and Three-Collection Isolation

- Offline synthetic runs declare tier `F0` (`evidence_grade = "offline-synthetic"`, `actual_environment = "offline"`). They NEVER emit `"approved-native"`.
- Approved native Linux qualification (`F3`) requires a separately approved disposable non-root guest.
- Unit observations target PostgreSQL `user_data` only (`schemas/observations/v1.json`) with `catalog_id = null` and `match_confidence = null`, preserving `raw_value` and explicit unknowns. `hardware_catalog` and `software_catalog` are refused as target collections for unit observations.
