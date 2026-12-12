# UAD-E11-WP26-T01 — Deliver Virtual Machine Inventory

- **Work items:** [UAD-E11-WP26-T01 (#849)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/849) · parent [UAD-E11-WP26 (#829)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/829) · work package [`docs/work-packages/UAD-E11-WP26.md`](../work-packages/UAD-E11-WP26.md)
- **Adapter & Policy:** [`collectors/virtualization/vm/e11_wp26_vm_adapter.py`](../../collectors/virtualization/vm/e11_wp26_vm_adapter.py) · [`collectors/virtualization/vm/e11_wp26_vm_policy.py`](../../collectors/virtualization/vm/e11_wp26_vm_policy.py)
- **Synthetic Fixtures:** [`collectors/virtualization/vm/e11_wp26_vm_fixtures.json`](../../collectors/virtualization/vm/e11_wp26_vm_fixtures.json)
- **Contract Tests:** [`tests/contracts/test_e11_wp26_deliver_virtual_machine_inventor.py`](../../tests/contracts/test_e11_wp26_deliver_virtual_machine_inventor.py)

This document defines the offline **Virtual Machine capability contract** for platform device UUID separation, unverified guest-side hypervisor hints, cloned guest identity detection, and strict prohibition of guest claims implicitly becoming host inventory.

All execution in this contract is 100% offline with Python 3.12+ standard library only and synthetic fixtures only. Live VMs, live hypervisors, production credentials, and real device identifiers are prohibited.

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
| [`project/platform-matrix.yaml`](../../project/platform-matrix.yaml) | Authoritative `Virtual machines` `not-yet-verified` baseline | `sha256:d5e86199e2d2234652c7e535f062c565ee944ead73a9c2b45bfb4e5e4061e4f8` |
| [`schemas/observations/v1.json`](../../schemas/observations/v1.json) | Canonical `user_data` observation envelope schema (`1.0.0`) | `sha256:c7147eea501400f31445486aa0264b14b460fb93c7e19858c33b109c35a9c417` |
| [`packages/uad_identity/device_identity.py`](../../packages/uad_identity/device_identity.py) | Server-issued UUID, tenant-scoped HMAC tokens, and non-auto-merge contract | `sha256:04f337800fb95a09447bea6c1483940403e5c2cc60ecd654e51f728b5a17545f` |

### 1.2 Pinned Virtualization & Guest Identity References (Checked 2026-12-07 UTC)

- `dmtf_smbios_spec`: https://www.dmtf.org/standards/smbios
- `linux_dmi_sysfs`: https://docs.kernel.org/admin-guide/abi-stable.html
- `linux_kvm_cpuid`: https://docs.kernel.org/virt/kvm/x86/cpuid.html
- `systemd_detect_virt`: https://www.freedesktop.org/software/systemd/man/latest/systemd-detect-virt.html
- `linux_machine_id`: https://www.freedesktop.org/software/systemd/man/latest/machine-id.html
- `microsoft_hyperv_tlfs`: https://learn.microsoft.com/en-us/virtualization/hyper-v-on-windows/tlfs/tlfs
- `windows_wmi_computersystem`: https://learn.microsoft.com/en-us/windows/win32/cimwin32prov/win32-computersystem
- `qemu_smbios`: https://www.qemu.org/docs/master/system/invocation.html

---

## 2. Virtual Machine Guest Profiles & Platform Matrix Independence

`Virtual machines` is tracked independently in `project/platform-matrix.yaml` (`status: "not-yet-verified"`, `evidence: null`). Guest VM verification never promotes or implies parity with `Hypervisors` (`UAD-E11-WP28`), `Containers` (`UAD-E11-WP27`), or `Cloud-hosted infrastructure` (`UAD-E11-WP29`).

Gate status: `F0` offline evidence is on file ("F0 verified" is defined in section 3 of the gate record). `F2`/`F3` verification is not done and stays open. The applicable release gate for a release that claims this platform is the `PLAT-BSD-NET-IOT-VIRT` row of the gate matrix (`F2`). [gap] Owner decision: whether this work package may close on its acceptance criteria before the `PLAT-BSD-NET-IOT-VIRT` gate is met. See the [gate record](../work-packages/UAD-E11-WP23-WP29-gate-record.md). This spec does not claim lab, emulator or native verification.

<!-- BEGIN GUEST PROFILE TABLE -->
| Profile ID | Matrix Platform | Guest OS | Guest Arch | `os_arch` | Matrix Status |
| --- | --- | --- | --- | --- | --- |
| `vm-guest-linux-x86_64` | `Virtual machines` | `linux` | `x86_64` | `linux/x86-64` | `not-yet-verified` |
| `vm-guest-linux-arm64` | `Virtual machines` | `linux` | `arm64` | `linux/arm64` | `not-yet-verified` |
| `vm-guest-windows-x86_64` | `Virtual machines` | `windows` | `x86_64` | `windows/x86-64` | `not-yet-verified` |
| `vm-guest-windows-arm64` | `Virtual machines` | `windows` | `arm64` | `windows/arm64` | `not-yet-verified` |
<!-- END GUEST PROFILE TABLE -->

---

## 3. Approved Guest Providers & Unresolved Inputs

<!-- BEGIN PROVIDER POLICY TABLE -->
| Provider | Target | Category | Least Privilege | Standard User Expectation |
| --- | --- | --- | --- | --- |
| `platform_identity` | `uad_device_uuid_state` | `identity` | `server_issued_enrollment_state` | `observed` |
| `cpuid_leaf` | `hypervisor_leaf` | `hypervisor_hint` | `unprivileged_cpuid_read` | `observed` |
| `dmi_smbios` | `system_product` | `hypervisor_hint` | `unprivileged_sysfs_or_cim_read` | `denied_or_observed` |
| `virt_detector` | `guest_virt_hints` | `hypervisor_hint` | `unprivileged_guest_virt_read` | `observed` |
| `guest_os_id` | `machine_identity_state` | `identity` | `unprivileged_os_id_read` | `observed` |
| `hypervisor_hint_channel` | `guest_tools_metadata` | `hypervisor_hint` | `unprivileged_guest_channel_read` | `unavailable_when_absent` |
<!-- END PROVIDER POLICY TABLE -->

### Unresolved Inputs Tracked Offline

1. Restricted DMI/SMBIOS paths (`/sys/class/dmi/id/product_uuid` or `Win32_BIOS`) returning `EACCES`/`WinError 5` under `standard_user` (`provider_status: "denied"`, `elevated_attempted: false`, `null` never coerced to `false`/`0`).
2. Absent optional guest-tools channels (`qemu-guest-agent`, `hv_kvp_read`, `vmware_guestinfo_read`) returning `ENOENT` (`provider_status: "unavailable"`).
3. Non-unique template or all-zero SMBIOS UUIDs (`00000000-0000-0000-0000-000000000000`, `ffffffff-ffff-ffff-ffff-ffffffffffff`, `is_template_snapshot: true`) excluded from unique correlation tokens.
4. Authoritative host-to-guest association (requires a separate tenant-scoped hypervisor management API under `UAD-E11-WP28`; guest hints carry `hypervisor_hint_trust: "guest_unverified_hint"`).
5. Isolated lab `F3-approved-native` / `F2-emulator-sandbox` VM guest verification receipts (`project/platform-matrix.yaml` stays `not-yet-verified`).

---

## 4. Cloned Guest Identities & Platform Device UUID Separation

1. **Server-Issued `device_id`:** Every VM guest receives an immutable server-issued `device_id` scoped to one `tenant_id` in `user_data`. Collapsing `device_id` to guest `smbios_uuid` / `product_uuid` fails closed (`platform_uuid_collapsed_to_guest_smbios`).
2. **Tenant-Scoped Local Tokens:** Guest `smbios_uuid` and `machine_id` / `machine_guid` are suppressed from normalized catalog projections and hashed with `HMAC-SHA256(secret, tenant_id || kind || value)` inside `user_data` so cross-tenant correlation is impossible.
3. **Clone Handling Policy:**

<!-- BEGIN CLONE POLICY TABLE -->
| Classification | Trigger | Handling | Auto-Merge | Catalog Admissible |
| --- | --- | --- | --- | --- |
| `unique_observed` | Platform device UUID and guest local tokens have no conflicting tenant sibling | Bind tenant-scoped local tokens to device_id in user_data; keep hardware_catalog unit-free | `false` | `true` |
| `non_unique_template_or_zero` | Guest SMBIOS/DMI UUID is all-zero, all-F, well-known placeholder, or template snapshot | Do NOT bind non-unique UUID as correlation token; record in unresolved_inputs | `false` | `true_with_partial_quality` |
| `cloned_local_identifier_collision` | Distinct device_id/boot_id in same tenant presents an already-bound smbios_uuid or machine_id | Keep both device_id records distinct; emit merge_candidate without auto-merge; block catalog | `false` | `false` |
| `cloned_collector_credential` | Distinct guest boot/instance presents the same platform device_id or enrollment_id | Fail closed (rejected); require credential revocation and fresh enrollment | `false` | `false` |
<!-- END CLONE POLICY TABLE -->

---

## 5. Guest-to-Host Boundary & Three-Collection Separation

- **No Implicit Guest-to-Host Promotion:** Guest observations always emit `asset_role: "virtual_machine_guest"`, `host_inventory_claimed: false`, `host_inventory_created: false`, and `host_inventory_updated: false`. Any payload asserting `target_inventory_scope: "host"`, `claim_host_inventory: true`, `promote_to_host: true`, `host_association_claimed: true`, or `virt_role: "host"` fails closed with `guest_to_host_promotion_forbidden`.
- **Forbidden Host-Probe Surfaces:** `hypervisor_host_probe`, `baremetal_ipmi_probe`, `host_sysfs_escape`, `vmx_host_config_read`, `libvirt_host_socket`, `esxi_host_ssh`, `proxmox_host_shell`, `raw_hypercall_write`, `qemu_monitor_cmd`, `privileged_dmi_raw_mem`, and `guest_host_bridge_write` fail closed as `unsupported`.
- **`user_data`:** Emits observations conforming strictly to [`schemas/observations/v1.json`](../../schemas/observations/v1.json) (`schema_version: "1.0.0"`, `catalog_id: null`, `match_confidence: null`) preserving `raw_payload_sha256` and explicit `quality` (`state`, `reasons`).
- **`hardware_catalog` & `software_catalog`:** Admit only unit-free, tenant-free virtual platform and guest-OS metadata. Injecting unit or host-claim keys (`device_id`, `tenant_id`, `product_uuid`, `smbios_uuid`, `machine_id`, `host_device_id`, `host_serial`) raises `VmCatalogBoundaryError`.
- **Passive Discovery (`ADR 0002`):** `passive_only: true`, `compute_opt_in_granted: false`, `elevated_attempted: false`, `zero_device_control_commands: true`. Compute, VM lifecycle control (`start_vm`, `clone_vm`, `migrate_vm`), escalation, and secret keys fail closed as `rejected`.

---

## 6. Fixture Case Matrix

<!-- BEGIN CASE MATRIX TABLE -->
| Case ID | Guest Profile | Expected Status | Quality State | Clone Status | Host Inventory Created |
| --- | --- | --- | --- | --- | --- |
| `vm-kvm-guest-positive` | `vm-guest-linux-x86_64` | `partial` | `partial` | `unique_observed` | `false` |
| `vm-hyperv-win-guest-positive` | `vm-guest-windows-x86_64` | `complete` | `observed` | `unique_observed` | `false` |
| `vm-dmi-denied-partial-guest` | `vm-guest-linux-arm64` | `partial` | `partial` | `unique_observed` | `false` |
| `vm-hypervisor-signals-absent-unknown` | `vm-guest-linux-x86_64` | `unknown` | `unknown` | `unique_observed` | `false` |
| `vm-cloned-guest-smbios-collision` | `vm-guest-linux-x86_64` | `conflicting` | `conflicting` | `cloned_local_identifier_collision` | `false` |
| `vm-cloned-credential-duplicate-writer` | `vm-guest-linux-x86_64` | `rejected` | `rejected` | `cloned_collector_credential` | `false` |
| `vm-template-zero-uuid-nonunique` | `vm-guest-linux-x86_64` | `partial` | `partial` | `non_unique_template_or_zero` | `false` |
| `vm-conflicting-hypervisor-signals` | `vm-guest-linux-x86_64` | `conflicting` | `conflicting` | `unique_observed` | `false` |
| `vm-rejected-guest-claims-host-inventory` | `vm-guest-linux-x86_64` | `rejected` | `rejected` | `not_evaluated` | `false` |
| `vm-rejected-virt-role-claims-host` | `vm-guest-linux-x86_64` | `rejected` | `rejected` | `not_evaluated` | `false` |
| `vm-unsupported-forbidden-hypervisor-probe` | `vm-guest-linux-x86_64` | `unsupported` | `unknown` | `unique_observed` | `false` |
| `vm-malformed-provider-reply` | `vm-guest-linux-x86_64` | `malformed` | `unknown` | `unique_observed` | `false` |
| `vm-rejected-passive-violation` | `vm-guest-linux-x86_64` | `rejected` | `rejected` | `not_evaluated` | `false` |
| `vm-rejected-secret-present` | `vm-guest-linux-x86_64` | `rejected` | `rejected` | `not_evaluated` | `false` |
<!-- END CASE MATRIX TABLE -->

---

## 7. Offline Verification

```bash
cd <worktree>
PYTHONPATH=packages /tmp/uad-pytest-venv/bin/pytest -p no:cacheprovider -q tests/contracts/test_e11_wp26_deliver_virtual_machine_inventor.py
python3 -B scripts/validation/validate_artifacts.py
python3 -B /tmp/uad-preflight-audit.py <worktree> main
```
