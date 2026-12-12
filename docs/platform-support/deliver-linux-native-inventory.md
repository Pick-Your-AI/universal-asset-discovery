# UAD-E11-WP24-T01 — Deliver Linux Native Inventory

- **Work items:** [UAD-E11-WP24-T01 (#847)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/847) · parent [UAD-E11-WP24 (#827)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/827) · work package [`docs/work-packages/UAD-E11-WP24.md`](../work-packages/UAD-E11-WP24.md)
- **Adapter & Policy:** [`collectors/linux/native/e11_wp24_linux_adapter.py`](../../collectors/linux/native/e11_wp24_linux_adapter.py) · [`collectors/linux/native/e11_wp24_linux_policy.py`](../../collectors/linux/native/e11_wp24_linux_policy.py)
- **Synthetic Fixtures:** [`collectors/linux/native/e11_wp24_linux_fixtures.json`](../../collectors/linux/native/e11_wp24_linux_fixtures.json)
- **Contract Tests:** [`tests/contracts/test_e11_wp24_deliver_linux_native_inventory.py`](../../tests/contracts/test_e11_wp24_deliver_linux_native_inventory.py)

This document defines the offline contract for the **permission-aware Linux native inventory adapter** covering **Linux x86-64** (`linux/x86-64`) and **Linux ARM64** (`linux/arm64`) across rootless hosts and namespace-isolated containers using approved read-only cpuinfo/sysfs and package sources while retaining every observed provider alongside explicit `denied`, `unavailable`, and missing-field states.

All execution in this contract is 100% offline with Python 3.12+ standard library only and synthetic fixtures only. Live Linux hosts, production credentials, and real unit serial numbers are prohibited.

---

## 1. Pinned Upstream References

### 1.1 Repository Upstream Contracts

| Artifact Path | Purpose | SHA-256 Digest |
| --- | --- | --- |
| [`docs/architecture/three-collections.md`](../architecture/three-collections.md) | Independent `user_data`, `hardware_catalog`, and `software_catalog` schemas | `sha256:384c479961941709c692fffdb858b4394788a87c440ce097c9b04bdd3eebabd6` |
| [`docs/architecture/platform-support.md`](../architecture/platform-support.md) | Platform support vocabulary and non-parity rules | `sha256:7af3237b6866761b262e5b125421c34af01d3ddf58f9b868e967282a3660a5a6` |
| [`docs/platform-support/capabilities.md`](capabilities.md) | Platform discovery capability verification policy | `sha256:92f202d4f8667921b6f2be3d75a724292eca15f04fa30813e3c03042af4054a2` |
| [`docs/quality/strategy.md`](../quality/strategy.md) | Fixture tiers `F0`-`F3`, evidence grades, negative controls | `sha256:f4c434c540277cff89c563a13b9742772bade2d5316f93cc34dc493ac78aa9d6` |
| [`docs/adrs/0002-passive-source-contract.md`](../adrs/0002-passive-source-contract.md) | Passive discovery separation from compute participation | `sha256:4a761c043b7ae28189235445f1e8460b207437ac381b4aaf13c649677d24ea4c` |
| [`project/platform-matrix.yaml`](../../project/platform-matrix.yaml) | Authoritative `Linux x86-64` and `Linux ARM64` `not-yet-verified` baseline | `sha256:d5e86199e2d2234652c7e535f062c565ee944ead73a9c2b45bfb4e5e4061e4f8` |
| [`schemas/observations/v1.json`](../../schemas/observations/v1.json) | Canonical `user_data` observation envelope schema (`1.0.0`) | `sha256:c7147eea501400f31445486aa0264b14b460fb93c7e19858c33b109c35a9c417` |

### 1.2 Pinned Linux Platform Documentation (Checked 2026-12-07 UTC)

- `proc_cpuinfo`: https://docs.kernel.org/filesystems/proc.html
- `sysfs_dmi`: https://docs.kernel.org/ABI/testing/sysfs-class-dmi
- `sysfs_cpu_topology`: https://docs.kernel.org/admin-guide/cputopology.html
- `devicetree_bindings`: https://docs.kernel.org/devicetree/usage-model.html
- `os_release_spec`: https://www.freedesktop.org/software/systemd/man/latest/os-release.html
- `cgroups_v2`: https://docs.kernel.org/admin-guide/cgroup-v2.html
- `user_namespaces`: https://man7.org/linux/man-pages/man7/user_namespaces.7.html
- `dpkg_status`: https://man7.org/linux/man-pages/man5/deb.5.html
- `debian_multiarch`: https://wiki.debian.org/Multiarch/HOWTO
- `rpm_packaging`: https://rpm-software-management.github.io/rpm/manual/
- `apk_database`: https://wiki.alpinelinux.org/wiki/Apk_spec
- `linux_arm64_abi`: https://docs.kernel.org/arch/arm64/elf_hwcaps.html

---

## 2. Independent Linux x86-64 and ARM64 Architecture Profiles

`Linux x86-64` and `Linux ARM64` are tracked independently in `project/platform-matrix.yaml` (`status: "not-yet-verified"`, `evidence: null`). Neither architecture inherits verification or capability parity from the other.

Gate status: `F0` offline evidence is on file ("F0 verified" is defined in section 3 of the gate record). `F2`/`F3` verification is not done and stays open. The applicable release gate for a release that claims this platform is the `PLAT-LINUX` row of the gate matrix (`F2`). [gap] Owner decision: whether this work package may close on its acceptance criteria before the `PLAT-LINUX` gate is met. See the [gate record](../work-packages/UAD-E11-WP23-WP29-gate-record.md). This spec does not claim lab, emulator or native verification.

<!-- BEGIN ARCHITECTURE POLICY TABLE -->
| Profile ID | Matrix Platform | `os_arch` | Native ABIs | Compat / Emulated ABIs | Matrix Status |
| --- | --- | --- | --- | --- | --- |
| `linux-x86_64` | `Linux x86-64` | `linux/x86-64` | `x86_64` | `x86_32` | `not-yet-verified` |
| `linux-arm64` | `Linux ARM64` | `linux/arm64` | `arm64` | `armhf`, `armel`, `x86_64`, `x86_32` | `not-yet-verified` |
<!-- END ARCHITECTURE POLICY TABLE -->

### Correlation, Container, and Non-Collapse Rules

1. **Native vs. Compat vs. Emulated ABI Separation:** On `Linux ARM64`, native `arm64` (`abi_mode: "native"`), compat 32-bit ARM `armhf`/`armel` (`abi_mode: "compat_aarch32_arm"`), QEMU user-mode `x86_64` (`abi_mode: "emulated_qemu_x86_64"`), and QEMU `x86_32` (`abi_mode: "emulated_qemu_x86_32"`) remain distinct package correlation keys. On `Linux x86-64`, native `x86_64` stays distinct from `i386` (`abi_mode: "compat_ia32_x86"`).
2. **Container & Namespace Isolation:** Container or namespace-isolated runs (`runtime_environment: "container"` or `namespace_isolated: true` or `proc_cgroup.in_container: true`) always report `coverage_scope: "namespace_scoped"` and `host_wide_coverage_claimed: false`. Setting `claim_host_wide: true` inside a container/namespace fails closed (`namespace_scope_violation`).
3. **Case, Unicode, and Scope Preservation:** Package correlation keys preserve exact `install_path_exact` strings (including case and NFC/NFD Unicode form) and `scope` (`system` vs `user`) without lossy folding.
4. **Cross-Provider Correlation & Conflict Detection:** Observations across approved package providers with matching `(package_id, scope, canonical_architecture, abi_mode, install_path_exact)` correlate into a single record retaining `observed_providers` and `provider_count`. Version mismatches across correlated providers mark `version_conflict: true` and `status: "conflicting"` without overwriting either provider's raw evidence.

---

## 3. Approved System-Information and Package Providers

<!-- BEGIN PROVIDER POLICY TABLE -->
| Provider | Target | Category | Least Privilege | Rootless Expectation |
| --- | --- | --- | --- | --- |
| `proc_cpuinfo` | `/proc/cpuinfo` | `system_info` | `rootless_procfs_read` | `observed_or_partial` |
| `sysfs_dmi` | `/sys/class/dmi/id` | `system_info` | `restricted_dmi_sysfs_read` | `denied_or_observed_or_unavailable` |
| `sysfs_device_tree` | `/sys/firmware/devicetree/base` | `system_info` | `rootless_sysfs_read` | `observed_on_arm64_dt_or_unavailable` |
| `sysfs_cpu_topology` | `/sys/devices/system/cpu` | `system_info` | `rootless_sysfs_read` | `observed_or_partial` |
| `os_release` | `/etc/os-release` | `system_info` | `rootless_etc_read` | `observed` |
| `uname_kernel` | `uname` | `system_info` | `rootless_uname_syscall` | `observed` |
| `proc_cgroup` | `/proc/self/cgroup` | `system_info` | `rootless_procfs_read` | `observed` |
| `dpkg_status` | `/var/lib/dpkg/status` | `package` | `rootless_dpkg_status_read` | `observed_or_unavailable` |
| `rpm_sqlite` | `/var/lib/rpm/rpmdb.sqlite` | `package` | `rootless_rpm_sqlite_read` | `observed_or_unavailable` |
| `apk_installed` | `/lib/apk/db/installed` | `package` | `rootless_apk_db_read` | `observed_or_unavailable` |
| `user_local_packages` | `user-local-packages` | `package` | `rootless_user_pkg_read` | `observed_or_empty` |
<!-- END PROVIDER POLICY TABLE -->

### Denied, Unavailable, Missing Fields, and Unresolved Inputs

- **Denied (`provider_status: "denied"`, `capability_state: "unknown"`):** `EACCES` (`errno: 13`) or `EPERM` (`errno: 1`) (e.g. restricted `/sys/class/dmi/id` attributes under `rootless`) is retained explicitly in `provider_states` and `unresolved_inputs` with `elevated_attempted: false` and `null` values never coerced to `false` or `0`.
- **Unavailable (`provider_status: "unavailable"`, `capability_state: "unknown"`):** `ENOENT` (`errno: 2`, e.g. `/sys/firmware/devicetree/base` on x86-64 ACPI hosts, `/sys/class/dmi/id` in containers, or `/var/lib/rpm/rpmdb.sqlite` on Debian) or `ENODEV` (`errno: 19`) is retained in `provider_states` and `unresolved_inputs` without inferring package removal or failure.
- **Missing Fields (`provider_status: "partial"`):** Explicitly null or blank fields (such as ARM64 `/proc/cpuinfo` missing `model_name`/`cpu_cores` or container `/sys/devices/system/cpu` missing `smt_active`) remain `null` in `observed_fields` and are listed in `missing_fields` and `unresolved_inputs`.
- **Unresolved Inputs Tracked Offline:**
  1. Root-only SMBIOS/DMI sysfs attributes (`/sys/class/dmi/id`) under `rootless` access.
  2. Host-level hardware sysfs attributes masked or absent inside rootless containers.
  3. Distro-specific package stores absent on a given distribution (`rpm_sqlite` on Debian, `dpkg_status` on Fedora/Alpine).
  4. Native `F2`/`F3` environment verification receipts for `Linux x86-64` and `Linux ARM64` (absent in offline CI; `project/platform-matrix.yaml` stays `not-yet-verified`).

---

## 4. Three-Collection Separation & Passive Discovery Boundary

- **`user_data`:** Emits observations conforming strictly to [`schemas/observations/v1.json`](../../schemas/observations/v1.json) (`schema_version: "1.0.0"`, `catalog_id: null`, `match_confidence: null`) preserving `raw_payload_sha256` and explicit `quality` (`state`, `reasons`). Unit identifiers (`serial`, `serial-number`, `product_serial`, `product_uuid`, `nodename`, `container_id`, `username`, `uid`) are suppressed from `normalized_value` and catalog projections while their paths are recorded in `raw_lineage.suppressed_fields`.
- **`hardware_catalog` & `software_catalog`:** Admit only unit-free, tenant-free product and package metadata. Conflicting, unsupported, or malformed runs mark `admissible: false`. Injecting unit keys (`device_id`, `tenant_id`, `serial_number`, `product_uuid`, `container_id`, `install_path`, `username`) raises `LinuxCatalogBoundaryError`.
- **Passive Discovery Only (`ADR 0002`):** `passive_only: true`, `compute_opt_in_granted: false`, `elevated_attempted: false`, `zero_device_control_commands: true`. Forbidden surfaces (`sudo_exec`, `nsenter`, `dmidecode_raw_mem`, `proc_pid_mem`, `proc_pid_environ`, `bdb_rpmdb_unsafe`, `wmi_cim`, `registry_uninstall`) fail closed as `unsupported`; compute/write/escalation/secret/namespace-violation keys fail closed as `rejected`.

---

## 5. Fixture Case Matrix

<!-- BEGIN CASE MATRIX TABLE -->
| Case ID | Host Profile | Runtime | Expected Status | Quality State | Correlated Packages | Retained Denied/Unavailable |
| --- | --- | --- | --- | --- | --- | --- |
| `linux-x64-rootless-positive` | `linux-x86_64` | `native_host` | `partial` | `partial` | `5` | `sysfs_dmi:/sys/class/dmi/id=denied`, `sysfs_device_tree:/sys/firmware/devicetree/base=unavailable`, `rpm_sqlite:/var/lib/rpm/rpmdb.sqlite=unavailable` |
| `linux-arm64-rootless-positive` | `linux-arm64` | `native_host` | `complete` | `observed` | `5` | none |
| `linux-x64-container-rootless-positive` | `linux-x86_64` | `container` | `partial` | `partial` | `2` | `sysfs_dmi:/sys/class/dmi/id=unavailable` |
| `linux-arm64-container-missing-fields` | `linux-arm64` | `container` | `partial` | `partial` | `0` | none |
| `linux-x64-empty-packages-observed` | `linux-x86_64` | `native_host` | `complete` | `observed` | `0` | none |
| `linux-x64-all-providers-denied-unavailable` | `linux-x86_64` | `native_host` | `unknown` | `unknown` | `0` | `proc_cpuinfo:/proc/cpuinfo=denied`, `sysfs_dmi:/sys/class/dmi/id=denied`, `sysfs_cpu_topology:/sys/devices/system/cpu=unavailable`, `dpkg_status:/var/lib/dpkg/status=denied`, `rpm_sqlite:/var/lib/rpm/rpmdb.sqlite=unavailable` |
| `linux-arm64-conflicting-arch` | `linux-arm64` | `native_host` | `conflicting` | `conflicting` | `0` | none |
| `linux-x64-package-version-conflict` | `linux-x86_64` | `native_host` | `conflicting` | `conflicting` | `1` | none |
| `linux-x64-malformed-provider-reply` | `linux-x86_64` | `native_host` | `malformed` | `unknown` | `0` | none |
| `linux-unsupported-non-linux-os` | `linux-arm64` | `native_host` | `unsupported` | `rejected` | `0` | none |
| `linux-unsupported-arch-riscv64` | `linux-riscv64` | `native_host` | `unsupported` | `rejected` | `0` | none |
| `linux-unsupported-forbidden-provider` | `linux-x86_64` | `native_host` | `unsupported` | `unknown` | `0` | none |
| `linux-rejected-namespace-host-claim` | `linux-x86_64` | `container` | `rejected` | `rejected` | `0` | none |
| `linux-rejected-passive-violation` | `linux-x86_64` | `native_host` | `rejected` | `rejected` | `0` | none |
| `linux-rejected-secret-present` | `linux-x86_64` | `native_host` | `rejected` | `rejected` | `0` | none |
<!-- END CASE MATRIX TABLE -->

---

## 6. Offline Verification

```bash
cd <worktree>
PYTHONPATH=packages /tmp/uad-pytest-venv/bin/pytest -p no:cacheprovider -q tests/contracts/test_e11_wp24_deliver_linux_native_inventory.py
python3 -B scripts/validation/validate_artifacts.py
python3 -B /tmp/uad-preflight-audit.py <worktree> main
```
