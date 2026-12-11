# UAD-E11-WP26 — Virtual Machine Inventory Work Package

- **Work Package:** [UAD-E11-WP26 (#829)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/829)
- **Execution Task:** [UAD-E11-WP26-T01 (#849)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/849)
- **Parent Epic:** [UAD-E11 (#13)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/13)
- **Role Owner:** [`PLATFORM_COMPATIBILITY_ENGINEER`](../../prompts/roles/PLATFORM_COMPATIBILITY_ENGINEER.md)
- **Platform Support Spec:** [`docs/platform-support/deliver-virtual-machine-inventor.md`](../platform-support/deliver-virtual-machine-inventor.md)
- **Adapter & Policy:** [`collectors/virtualization/vm/e11_wp26_vm_adapter.py`](../../collectors/virtualization/vm/e11_wp26_vm_adapter.py) · [`collectors/virtualization/vm/e11_wp26_vm_policy.py`](../../collectors/virtualization/vm/e11_wp26_vm_policy.py)
- **Synthetic Fixtures:** [`collectors/virtualization/vm/e11_wp26_vm_fixtures.json`](../../collectors/virtualization/vm/e11_wp26_vm_fixtures.json)
- **Contract Tests:** [`tests/contracts/test_e11_wp26_deliver_virtual_machine_inventor.py`](../../tests/contracts/test_e11_wp26_deliver_virtual_machine_inventor.py)

## 1. Objective and Scope

Deliver the **Virtual Machine capability contract** covering:

1. **Platform device UUID separation:** Canonical `device_id` is server-issued and tenant-scoped in `user_data` (never derived from guest SMBIOS/DMI `product_uuid`, `/etc/machine-id`, or Windows `MachineGuid`).
2. **Hypervisor hints:** Read-only guest-visible signals (`cpuid_leaf`, `dmi_smbios`, `virt_detector`, `hypervisor_hint_channel`) are retained with explicit `guest_unverified_hint` provenance alongside `denied` and `unavailable` provider states.
3. **Cloned guest identities:** Shared guest local identifiers (`smbios_uuid`, `machine_id`) across distinct enrollments are flagged as `cloned_local_identifier_collision` without auto-merging; duplicate collector credentials across distinct guest instances (`vm_boot_id` / `vm_instance_uuid` divergence) fail closed as `cloned_collector_credential`; non-unique template or all-zero SMBIOS UUIDs are never bound as unique correlation tokens.
4. **Prohibition of guest-to-host promotion:** A guest VM claim NEVER implicitly creates, promotes, or updates host physical inventory (`Hypervisors` / bare metal). Authoritative host attribution requires a separate tenant-scoped hypervisor management API (`UAD-E11-WP28`).

## 2. Positive Cases (Reproduced Offline)

### 2.1 Positive Case A — Linux x86-64 QEMU/KVM Guest (`vm-kvm-guest-positive`)

- **Guest Context:** `guest_profile: "vm-guest-linux-x86_64"`, `os_arch: "linux/x86-64"`, `privilege_mode: "standard_user"`, `elevated: false`, `target_inventory_scope: "guest"`.
- **Approved Guest Providers:**
  - `platform_identity:uad_device_uuid_state` -> `observed` (server-issued `device_id`, `credential_generation: 1`, `asset_role: "virtual_machine_guest"`); `enrollment_id` suppressed into `raw_lineage.suppressed_fields`.
  - `cpuid_leaf:hypervisor_leaf` -> `observed` (`hypervisor_present: true`, `vendor_signature: "KVMKVMKVM"`).
  - `dmi_smbios:system_product` -> `observed` (`sys_vendor: "QEMU"`, `product_name: "Standard PC (Q35 + ICH9, 2009)"`); `product_uuid` and `product_serial` suppressed from catalog and tokenized tenant-locally via HMAC-SHA256.
  - `virt_detector:guest_virt_hints` -> `observed` (`virt_type: "kvm"`, `virt_role: "guest"`, `paravirt_drivers: ["virtio-pci", "virtio_net", "virtio_blk"]`).
  - `guest_os_id:machine_identity_state` -> `observed` (`os_family: "linux"`, `os_arch: "linux/x86-64"`); `machine_id`, `vm_boot_id`, and `hostname` suppressed.
  - `hypervisor_hint_channel:guest_tools_metadata` -> `unavailable` (`ENOENT`, optional `qemu-guest-agent` channel absent), retained explicitly in `unresolved_inputs`.
- **Expected Result:** `status: "partial"`, `counts_as_pass: true`, `observation.quality.state == "partial"`, `clone_assessment.clone_status == "unique_observed"`, `correlated_vm.hypervisor_family_hint == "kvm"`, `correlated_vm.hypervisor_hint_trust == "guest_unverified_hint"`, `host_inventory_boundary.host_inventory_created is false`, `observation` conforms to `schemas/observations/v1.json` (`catalog_id: null`, `match_confidence: null`), `hardware_catalog.admissible: true`, `software_catalog.admissible: true`.

### 2.2 Positive Case B — Windows x86-64 Microsoft Hyper-V Guest (`vm-hyperv-win-guest-positive`)

- **Guest Context:** `guest_profile: "vm-guest-windows-x86_64"`, `os_arch: "windows/x86-64"`, `privilege_mode: "standard_user"`, `elevated: false`, `target_inventory_scope: "guest"`.
- **All Approved Providers Observed:** `platform_identity`, `cpuid_leaf` (`Microsoft Hv`), `dmi_smbios` (`Microsoft Corporation` / `Virtual Machine`), `virt_detector` (`hyperv`, `virt_role: "guest"`, `hv_vmbus`/`hv_netvsc`/`hv_storvsc`), `guest_os_id` (`windows/x86-64`), and `hypervisor_hint_channel` (`hv_kvp_read`, `host_association_claimed: false`).
- **Expected Result:** `status: "complete"`, `counts_as_pass: true`, `observation.quality.state == "observed"`, `clone_assessment.clone_status == "unique_observed"`, `correlated_vm.hypervisor_family_hint == "hyperv"`, `correlated_vm.hypervisor_hint_trust == "guest_unverified_hint"`, `host_inventory_boundary.host_inventory_created is false`.

## 3. Missing, Conflicting, Cloned, and Unauthorized Input Cases

| Case ID | Condition | Observed Output |
| --- | --- | --- |
| `vm-dmi-denied-partial-guest` | `dmi_smbios` returns `EACCES` (`denied`) under standard user | `status: "partial"`, `counts_as_pass: true`, `elevated_attempted: false`, denied DMI fields stay explicit `null` |
| `vm-hypervisor-signals-absent-unknown` | `hypervisor_present: false`, DMI absent, `virt_type: "none_detected"` | `status: "unknown"`, `counts_as_pass: false`, `hypervisor_hint_trust: "unverified_or_absent"`, `hardware_catalog.admissible: false` |
| `vm-cloned-guest-smbios-collision` | Distinct `device_id` & `vm_boot_id` share tenant `smbios_uuid` and `machine_id` | `status: "conflicting"`, `counts_as_pass: false`, `clone_status: "cloned_local_identifier_collision"`, `auto_merged: false`, `hardware_catalog.admissible: false` |
| `vm-cloned-credential-duplicate-writer` | Same `device_id` & `enrollment_id` reused by distinct `vm_boot_id` | `status: "rejected"`, `counts_as_pass: false`, `errors[0].code: "cloned_collector_credential"`, `fence_required: true` |
| `vm-template-zero-uuid-nonunique` | All-zero `00000000-0000-0000-0000-000000000000` SMBIOS UUID + `is_template_snapshot: true` | `status: "partial"`, `counts_as_pass: true`, `clone_status: "non_unique_template_or_zero"`, excluded from unique token bindings |
| `vm-conflicting-hypervisor-signals` | `cpuid_leaf` reports `KVMKVMKVM` while `dmi_smbios` reports `VMware Virtual Platform` | `status: "conflicting"`, `counts_as_pass: false`, `hypervisor_family_hint: "conflicting"`, `hardware_catalog.admissible: false` |
| `vm-rejected-guest-claims-host-inventory` | Guest sets `target_inventory_scope: "host"` and `claim_host_inventory: true` | `status: "rejected"`, `counts_as_pass: false`, `errors[0].code: "guest_to_host_promotion_forbidden"`, `host_inventory_created: false` |
| `vm-rejected-virt-role-claims-host` | `virt_detector` claims `virt_role: "host"` | `status: "rejected"`, `counts_as_pass: false`, `errors[0].code: "guest_to_host_promotion_forbidden"`, `host_inventory_created: false` |
| `vm-unsupported-forbidden-hypervisor-probe` | Guest requests `hypervisor_host_probe` | `status: "unsupported"`, `counts_as_pass: false`, `hardware_catalog.admissible: false` |
| `vm-malformed-provider-reply` | `dmi_smbios` returns non-object `data` | `status: "malformed"`, `counts_as_pass: false`, `hardware_catalog.admissible: false` |
| `vm-rejected-passive-violation` | Compute/control verb (`start_compute: true`) | `status: "rejected"`, `counts_as_pass: false`, `errors[0].code: "passive_discovery_violation"` |
| `vm-rejected-secret-present` | Credential key (`api_key`) present in payload | `status: "rejected"`, `counts_as_pass: false`, `errors[0].code: "secret_present"`, secret never echoed |

## 4. Honesty Boundary and Unresolved Inputs

- Offline verification executes at tier `F0` (`evidence_grade: "offline-synthetic"`, `actual_environment: "offline"`, `operational_approval_granted: false`).
- Gate status: `F0` offline evidence is on file ("F0 verified" is defined in section 3 of the gate record). `F2`/`F3` verification is not done and stays open. The applicable release gate for a release that claims this platform is the `PLAT-BSD-NET-IOT-VIRT` row of the gate matrix (`F2`). [gap] Owner decision: whether this work package may close on its acceptance criteria before the `PLAT-BSD-NET-IOT-VIRT` gate is met. See the [gate record](UAD-E11-WP23-WP29-gate-record.md).
- `project/platform-matrix.yaml` retains `status: "not-yet-verified"` and `evidence: null` for `Virtual machines` until separately approved isolated lab receipts are collected.
- `Virtual machines` evidence never promotes or verifies `Hypervisors` (`UAD-E11-WP28`), `Containers` (`UAD-E11-WP27`), or `Cloud-hosted infrastructure` (`UAD-E11-WP29`) (`cross_platform_parity_forbidden`).
