# UAD-E11-WP24 — Linux Native Inventory Work Package

- **Work Package:** [UAD-E11-WP24 (#827)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/827)
- **Execution Task:** [UAD-E11-WP24-T01 (#847)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/847)
- **Parent Epic:** [UAD-E11 (#13)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/13)
- **Role Owner:** [`LINUX_ENGINEER`](../../prompts/roles/LINUX_ENGINEER.md)
- **Platform Support Spec:** [`docs/platform-support/deliver-linux-native-inventory.md`](../platform-support/deliver-linux-native-inventory.md)
- **Adapter & Policy:** [`collectors/linux/native/e11_wp24_linux_adapter.py`](../../collectors/linux/native/e11_wp24_linux_adapter.py) · [`collectors/linux/native/e11_wp24_linux_policy.py`](../../collectors/linux/native/e11_wp24_linux_policy.py)
- **Synthetic Fixtures:** [`collectors/linux/native/e11_wp24_linux_fixtures.json`](../../collectors/linux/native/e11_wp24_linux_fixtures.json)
- **Contract Tests:** [`tests/contracts/test_e11_wp24_deliver_linux_native_inventory.py`](../../tests/contracts/test_e11_wp24_deliver_linux_native_inventory.py)

## 1. Objective and Scope

Deliver a permission-aware Linux native inventory adapter for **Linux x86-64** (`linux/x86-64`) and **Linux ARM64** (`linux/arm64`) using approved read-only cpuinfo/sysfs/os-release/uname/cgroup system-information sources (`proc_cpuinfo`, `sysfs_dmi`, `sysfs_device_tree`, `sysfs_cpu_topology`, `os_release`, `uname_kernel`, `proc_cgroup`) and package sources (`dpkg_status`, `rpm_sqlite`, `apk_installed`, `user_local_packages`), covering rootless access, containers, varied architectures, and missing fields while retaining explicit `denied` and `unavailable` states.

## 2. Positive Cases (Reproduced Offline)

### 2.1 Positive Case A — `Linux x86-64` Rootless Host (`linux-x64-rootless-positive`)

- **Host Context:** `platform_system: "Linux"`, `platform_machine: "x86_64"`, `host_profile: "linux-x86_64"`, `privilege_mode: "rootless"`, `elevated: false`, `runtime_environment: "native_host"`, `namespace_isolated: false`.
- **Approved System-Info Providers:**
  - `proc_cpuinfo:/proc/cpuinfo` -> `observed` (`AuthenticAMD`, `x86_64`, 8 cores / 16 logical); `serial` suppressed into `raw_lineage.suppressed_fields`.
  - `sysfs_cpu_topology:/sys/devices/system/cpu` -> `observed` (`smt_active: true`, 16 siblings).
  - `os_release:/etc/os-release` -> `observed` (`Debian GNU/Linux 12 (bookworm)`).
  - `uname_kernel:uname` -> `observed` (`6.1.0-28-amd64`, `x86_64`); `nodename` suppressed.
  - `proc_cgroup:/proc/self/cgroup` -> `observed` (`in_container: false`, `cgroup_version: "v2"`).
  - `sysfs_dmi:/sys/class/dmi/id` -> `denied` (`EACCES` / `errno: 13`), retained in `provider_states` and `unresolved_inputs` with `elevated_attempted: false`.
  - `sysfs_device_tree:/sys/firmware/devicetree/base` -> `unavailable` (`ENOENT` / `errno: 2` on ACPI x86-64 host), retained without inferring failure.
- **Approved Package Providers:**
  - `dpkg_status:/var/lib/dpkg/status` (`amd64` native, `i386` `compat_ia32_x86`, `all` `architecture_neutral`) and `user_local_packages:user-local-packages` (`scope: "user"`, `username`/`uid` suppressed) correlate into **5 distinct installations**.
  - `rpm_sqlite:/var/lib/rpm/rpmdb.sqlite` -> `unavailable` (`ENOENT` / `errno: 2` absent on Debian).
- **Expected Result:** `status: "partial"`, `counts_as_pass: true`, `observation.quality.state == "partial"`, `coverage_scope == "unprivileged_host_mount"`, `observation` conforms to `schemas/observations/v1.json` (`catalog_id: null`, `match_confidence: null`), `hardware_catalog.admissible: true`, `software_catalog.admissible: true`.

### 2.2 Positive Case B — `Linux ARM64` Rootless Host (`linux-arm64-rootless-positive`)

- **Host Context:** `platform_system: "Linux"`, `platform_machine: "aarch64"`, `host_profile: "linux-arm64"`, `privilege_mode: "rootless"`, `elevated: false`, `runtime_environment: "native_host"`.
- **Architecture & ABI Distinction:**
  - `proc_cpuinfo:/proc/cpuinfo` (`aarch64`, `cpu_implementer: "0x41"`, `cpu_part: "0xd40"`) and `sysfs_device_tree:/sys/firmware/devicetree/base` (`model: "Synthetic ARM64 Reference Workstation"`, `serial-number` suppressed) resolve independently as `host_architecture: "arm64"` (`os_arch: "linux/arm64"`).
  - Native `arm64` (`abi_mode: "native"`), compat `armhf` (`abi_mode: "compat_aarch32_arm"`), QEMU user-mode `x86_64` (`abi_mode: "emulated_qemu_x86_64"`), `noarch` (`abi_mode: "architecture_neutral"`), and per-user `user_local_packages` (`scope: "user"`) correlate into **5 distinct installations** without cross-architecture collapse.
- **Expected Result:** `status: "complete"`, `counts_as_pass: true`, `observation.quality.state == "observed"`.

### 2.3 Positive Case C — Rootless Container (`linux-x64-container-rootless-positive`)

- **Container Context:** `runtime_environment: "container"`, `namespace_isolated: true`, `claim_host_wide: false`, `proc_cgroup` reports `in_container: true`, `container_runtime: "rootless-podman"`, `container_id` suppressed, `sysfs_dmi` `unavailable` (`ENOENT`), and Alpine `apk_installed:/lib/apk/db/installed` observed (`busybox` `x86_64`, `ca-certificates-bundle` `noarch`).
- **Expected Result:** `coverage_scope == "namespace_scoped"`, `host_wide_coverage_claimed == false`, `status: "partial"`, `counts_as_pass: true`.

## 3. Missing, Conflicting, and Unauthorized Input Cases

| Case ID | Condition | Observed Output |
| --- | --- | --- |
| `linux-arm64-container-missing-fields` | ARM64 container with `model_name: null`, `cpu_cores: null`, `smt_active: null` | `provider_status: "partial"`, explicit `missing_fields`, never coerced to `0` or `false` |
| `linux-x64-empty-packages-observed` | Empty `dpkg_status` / `user_local_packages` lists (`[]`) | `provider_status: "observed_empty"`, `status: "complete"`; never infers uninstallation |
| `linux-x64-all-providers-denied-unavailable` | All providers return `EACCES` / `EPERM` / `ENOENT` / `ENODEV` | `status: "unknown"`, `counts_as_pass: false`, `elevated_attempted: false`, `hardware_catalog.admissible: false` |
| `linux-arm64-conflicting-arch` | `linux-arm64` host receives `x86_64` cpuinfo/uname | `status: "conflicting"`, `quality.state: "conflicting"`, `hardware_catalog.admissible: false` |
| `linux-x64-package-version-conflict` | `dpkg_status` (`1.0.0`) vs `user_local_packages` (`2.0.0`) on same slot | `status: "conflicting"`, `version_conflict: true`, conflicting entry excluded from `software_catalog` |
| `linux-x64-malformed-provider-reply` | Non-list `packages` payload | `status: "malformed"`, `counts_as_pass: false` |
| `linux-unsupported-non-linux-os` | `platform_system: "Darwin"` | `status: "unsupported"`, `counts_as_pass: false` |
| `linux-unsupported-arch-riscv64` | `platform_machine: "riscv64"` | `status: "unsupported"`, `counts_as_pass: false` |
| `linux-unsupported-forbidden-provider` | `dmidecode_raw_mem` or `bdb_rpmdb_unsafe` requested | `status: "unsupported"`, `counts_as_pass: false` |
| `linux-rejected-namespace-host-claim` | Container attempts `claim_host_wide: true` | `status: "rejected"`, `counts_as_pass: false`, fail closed (`namespace_scope_violation`) |
| `linux-rejected-passive-violation` | Compute/write/escalation verb (`start_compute`) | `status: "rejected"`, `counts_as_pass: false`, fail closed |
| `linux-rejected-secret-present` | Credential-bearing key (`api_key`) | `status: "rejected"`, secret never echoed |

## 4. Honesty Boundary and Unresolved Inputs

- Offline verification runs at tier `F0` (`evidence_grade: "offline-synthetic"`, `actual_environment: "offline"`).
- Gate status: `F0` offline evidence is on file ("F0 verified" is defined in section 3 of the gate record). `F2`/`F3` verification is not done and stays open. The applicable release gate for a release that claims this platform is the `PLAT-LINUX` row of the gate matrix (`F2`). [gap] Owner decision: whether this work package may close on its acceptance criteria before the `PLAT-LINUX` gate is met. See the [gate record](UAD-E11-WP23-WP29-gate-record.md).
- `project/platform-matrix.yaml` retains `status: "not-yet-verified"` and `evidence: null` for both `Linux x86-64` and `Linux ARM64` until separately approved `F2`/`F3` environment receipts are collected per `docs/quality/strategy.md`.
- Cross-architecture parity promotion (`Linux x86-64` <-> `Linux ARM64`) fails closed (`cross_arch_parity_forbidden`).
