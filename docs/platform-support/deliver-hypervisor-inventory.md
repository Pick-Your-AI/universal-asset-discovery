# UAD-E11-WP28-T01 — Deliver Hypervisor Inventory

- **Work items:** [UAD-E11-WP28-T01 (#851)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/851) · parent [UAD-E11-WP28 (#831)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/831) · work package [`docs/work-packages/UAD-E11-WP28.md`](../work-packages/UAD-E11-WP28.md)
- **Adapter & Policy:** [`collectors/hypervisor/inventory/e11_wp28_hypervisor_adapter.py`](../../collectors/hypervisor/inventory/e11_wp28_hypervisor_adapter.py) · [`collectors/hypervisor/inventory/e11_wp28_hypervisor_policy.py`](../../collectors/hypervisor/inventory/e11_wp28_hypervisor_policy.py)
- **Synthetic Fixtures:** [`collectors/hypervisor/inventory/e11_wp28_hypervisor_fixtures.json`](../../collectors/hypervisor/inventory/e11_wp28_hypervisor_fixtures.json)
- **Contract Tests:** [`tests/contracts/test_e11_wp28_deliver_hypervisor_inventory.py`](../../tests/contracts/test_e11_wp28_deliver_hypervisor_inventory.py)

This document defines the offline contract for the **scoped hypervisor inventory adapter** using authorized, tenant-scoped read-only metadata APIs (`libvirt_ro`, `proxmox_api_ro`, `vsphere_rest_ro`, `hyperv_wmi_ro`) and **explicit host versus guest relationships** (`hypervisor_host` vs `virtual_machine_guest` via `hosted_on`).

All execution in this contract is 100% offline with Python 3.12+ standard library only and synthetic fixtures only. Live hypervisor clusters, production tokens, and real hardware serial numbers are prohibited.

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
| [`project/platform-matrix.yaml`](../../project/platform-matrix.yaml) | Authoritative `Hypervisors` `not-yet-verified` baseline | `sha256:d5e86199e2d2234652c7e535f062c565ee944ead73a9c2b45bfb4e5e4061e4f8` |
| [`schemas/observations/v1.json`](../../schemas/observations/v1.json) | Canonical `user_data` observation envelope schema (`1.0.0`) | `sha256:c7147eea501400f31445486aa0264b14b460fb93c7e19858c33b109c35a9c417` |

### 1.2 Pinned Hypervisor API Documentation (Checked 2026-12-07 UTC)

- `libvirt_domain_api`: https://libvirt.org/html/libvirt-libvirt-domain.html
- `libvirt_host_api`: https://libvirt.org/html/libvirt-libvirt-host.html
- `libvirt_access_acl`: https://libvirt.org/aclpolkit.html
- `proxmox_api_viewer`: https://pve.proxmox.com/pve-docs/api-viewer/index.html
- `proxmox_pveauditor`: https://pve.proxmox.com/pve-docs/pve-admin-guide.html#pveum_roles
- `vsphere_rest_vm`: https://developer.broadcom.com/xapis/vsphere-automation-api/latest/vcenter/api/vcenter/vm/get/
- `vsphere_rest_host`: https://developer.broadcom.com/xapis/vsphere-automation-api/latest/vcenter/api/vcenter/host/get/
- `hyperv_wmi_v2`: https://learn.microsoft.com/en-us/windows/win32/hyperv_v2/windows-virtualization-portal

---

## 2. Hypervisor Profiles and Non-Parity Rules

`Hypervisors` is tracked independently in `project/platform-matrix.yaml` (`status: "not-yet-verified"`, `evidence: null`). Hypervisor host evidence never verifies `Virtual machines` guest platforms or `Containers`, and each hypervisor management family remains independently scoped.

Gate status: `F0` offline evidence is on file ("F0 verified" is defined in section 3 of the gate record). `F2`/`F3` verification is not done and stays open. The applicable release gate for a release that claims this platform is the `PLAT-BSD-NET-IOT-VIRT` row of the gate matrix (`F2`). [gap] Owner decision: whether this work package may close on its acceptance criteria before the `PLAT-BSD-NET-IOT-VIRT` gate is met. See the [gate record](../work-packages/UAD-E11-WP23-WP29-gate-record.md). This spec does not claim lab, emulator or native verification.

<!-- BEGIN PROFILE POLICY TABLE -->
| Profile ID | Hypervisor Family | Management API | Least-Privilege Scope | Supported OS Arches | Matrix Status |
| --- | --- | --- | --- | --- | --- |
| `kvm-libvirt` | `kvm` | `libvirt_ro` | `libvirt_ro_socket_or_tls_readonly` | `linux/x86-64`, `linux/arm64` | `not-yet-verified` |
| `proxmox-ve` | `proxmox_ve` | `proxmox_api_ro` | `PVEAuditor_readonly_token` | `linux/x86-64` | `not-yet-verified` |
| `vmware-esxi` | `vmware_esxi` | `vsphere_rest_ro` | `ReadOnly_vCenter_or_ESXi_role` | `esxi/x86-64`, `esxi/arm64` | `not-yet-verified` |
| `hyperv-v2` | `microsoft_hyperv` | `hyperv_wmi_ro` | `Hyper-V_ReadOnly_WMI_v2` | `windows/x86-64`, `windows/arm64` | `not-yet-verified` |
<!-- END PROFILE POLICY TABLE -->

### Host vs. Guest Relationship Rules

1. **Explicit Host vs. Guest Roles (`no_implicit_host_guest_collapse: true`):** Hypervisor hosts declare `entity_role: "hypervisor_host"`, while hosted guests declare `entity_role: "virtual_machine_guest"` with `relationship_type: "hosted_on"` and explicit `parent_hypervisor_id`. Guest OSes are never collapsed into the hypervisor host's `software_catalog` entry, and a guest claiming `role: "hypervisor_host"` or `claims_host_inventory: true` fails as `conflicting` (`guest_claimed_as_host`).
2. **Cloned Guest UUID & Parent Mismatch Protection:** Duplicate `guest_uuid` values across distinct guest IDs mark `cloned_guest_uuid_conflict` (`status: "conflicting"`), and mismatched `parent_hypervisor_id` values mark `parent_hypervisor_mismatch`. Missing `parent_hypervisor_id` or `guest_tenant_id` leaves `relationship_status: "unverified"` (`relationship_verified: false`) and records an explicit entry in `unresolved_inputs`.
3. **Tenant Scope Isolation (`NC-02`):** Every run requires `privilege_role` in `{"readonly_auditor", "readonly_observer", "tenant_scoped_ro"}` and validates `tenant_id` against `authorized_tenants` as well as each guest's `guest_tenant_id`. Any cross-tenant guest record fails closed immediately (`cross_tenant_access_denied`, zero rows leaked).

---

## 3. Approved Read-Only Metadata API Targets

<!-- BEGIN API POLICY TABLE -->
| API Source | Endpoint | Category | Least Privilege | Read-Only Expectation |
| --- | --- | --- | --- | --- |
| `libvirt_ro` | `getCapabilities` | `host_metadata` | `libvirt_ro_socket_or_tls_readonly` | `observed` |
| `libvirt_ro` | `getNodeInfo` | `host_metadata` | `libvirt_ro_socket_or_tls_readonly` | `observed` |
| `libvirt_ro` | `getSysinfo` | `host_metadata` | `libvirt_ro_privileged_smbios` | `denied_or_observed` |
| `libvirt_ro` | `listAllDomains` | `guest_inventory` | `libvirt_ro_socket_or_tls_readonly` | `observed` |
| `proxmox_api_ro` | `GET /api2/json/nodes/{node}/status` | `host_metadata` | `PVEAuditor_readonly_token` | `observed` |
| `proxmox_api_ro` | `GET /api2/json/cluster/resources` | `cluster_metadata` | `PVEAuditor_readonly_token` | `observed_or_denied` |
| `proxmox_api_ro` | `GET /api2/json/nodes/{node}/qemu` | `guest_inventory` | `PVEAuditor_readonly_token` | `observed` |
| `proxmox_api_ro` | `GET /api2/json/nodes/{node}/lxc` | `guest_inventory` | `PVEAuditor_readonly_token` | `observed` |
| `vsphere_rest_ro` | `GET /api/vcenter/host` | `host_metadata` | `ReadOnly_vCenter_or_ESXi_role` | `observed` |
| `vsphere_rest_ro` | `GET /api/vcenter/host/hardware/tpm` | `host_metadata` | `vcenter_hardware_attestation_ro` | `denied_or_unavailable` |
| `vsphere_rest_ro` | `GET /api/vcenter/vm` | `guest_inventory` | `ReadOnly_vCenter_or_ESXi_role` | `observed` |
| `hyperv_wmi_ro` | `root\virtualization\v2:Msvm_ComputerSystem` | `host_metadata` | `Hyper-V_ReadOnly_WMI_v2` | `observed` |
| `hyperv_wmi_ro` | `root\virtualization\v2:Msvm_VirtualSystemSettingData` | `guest_inventory` | `Hyper-V_ReadOnly_WMI_v2` | `observed` |
<!-- END API POLICY TABLE -->

### Denied, Unavailable, and Unresolved Inputs

- **Denied (`provider_status: "denied"`, `capability_state: "unknown"`):** HTTP `401`/`403`, `EACCES`, or `VIR_ERR_ACCESS_DENIED` (e.g. `libvirt_ro:getSysinfo`) is retained explicitly in `endpoint_states` and `unresolved_inputs` with `elevated_attempted: false` and `null` values never coerced to `false` or `0`.
- **Unavailable (`provider_status: "unavailable"`, `capability_state: "unknown"`):** HTTP `404`/`502`/`503`/`504` or endpoint timeout (e.g. `vsphere_rest_ro:GET /api/vcenter/host/hardware/tpm`) is retained without inferring host failure or guest removal.
- **Unresolved Inputs Tracked Offline:**
  1. Privileged host SMBIOS/sysinfo tables (`libvirt_ro:getSysinfo`) under unprivileged read-only clients.
  2. Optional hardware attestation endpoints (`vsphere_rest_ro:GET /api/vcenter/host/hardware/tpm`).
  3. Unlinked guest relationships lacking `parent_hypervisor_id` or `guest_tenant_id`.
  4. Approved `F2`/`F3` isolated hypervisor lab verification receipts (`project/platform-matrix.yaml` `Hypervisors` remains `not-yet-verified`).

---

## 4. Three-Collection Separation & Passive Discovery Boundary

- **`user_data`:** Emits observations conforming strictly to [`schemas/observations/v1.json`](../../schemas/observations/v1.json) (`schema_version: "1.0.0"`, `catalog_id: null`, `match_confidence: null`) preserving `raw_payload_sha256` and explicit `quality` (`state`, `reasons`). Host/network identifiers (`host_uuid`, `serial_number`, `management_ip`, `node_ip`, `hostname`) are suppressed from catalog projections while their paths are recorded in `raw_lineage.suppressed_fields`.
- **`hardware_catalog` & `software_catalog`:** Admit only unit-free, tenant-free, guest-free hypervisor hardware and software stack metadata. Conflicting, unsupported, or malformed runs mark `admissible: false`. Injecting unit/tenant/guest keys (`device_id`, `tenant_id`, `hypervisor_id`, `guest_id`, `guest_uuid`, `serial_number`, `management_ip`) raises `HypervisorCatalogBoundaryError`.
- **Passive Discovery Only (`ADR 0002`):** `passive_only: true`, `compute_opt_in_granted: false`, `elevated_attempted: false`, `zero_vm_control_commands: true`. Forbidden surfaces (`virsh_shell`, `esxi_ssh`, `proxmox_pvesh_exec`, `vm_console_exec`, `guest_agent_exec`, `hypervisor_write_api`) fail closed as `unsupported`; VM lifecycle/compute/escalation/secret keys fail closed as `rejected`.

---

## 5. Fixture Case Matrix

<!-- BEGIN CASE MATRIX TABLE -->
| Case ID | Hypervisor Profile | Expected Status | Quality State | Guest Relationships | Retained Denied/Unavailable |
| --- | --- | --- | --- | --- | --- |
| `hyp-kvm-libvirt-positive` | `kvm-libvirt` | `partial` | `partial` | `3` | `libvirt_ro:getSysinfo=denied` |
| `hyp-proxmox-cluster-ro-positive` | `proxmox-ve` | `complete` | `observed` | `2` | none |
| `hyp-esxi-empty-guests-observed` | `vmware-esxi` | `complete` | `observed` | `0` | none |
| `hyp-partial-missing-fields` | `kvm-libvirt` | `partial` | `partial` | `1` | none |
| `hyp-all-apis-denied-unavailable` | `vmware-esxi` | `unknown` | `unknown` | `0` | `vsphere_rest_ro:GET /api/vcenter/host=denied`, `vsphere_rest_ro:GET /api/vcenter/host/hardware/tpm=unavailable`, `vsphere_rest_ro:GET /api/vcenter/vm=denied` |
| `hyp-rejected-cross-tenant-guest` | `kvm-libvirt` | `rejected` | `rejected` | `0` | none |
| `hyp-conflicting-cloned-guest-uuid` | `kvm-libvirt` | `conflicting` | `conflicting` | `2` | none |
| `hyp-conflicting-host-guest-collapse` | `kvm-libvirt` | `conflicting` | `conflicting` | `1` | none |
| `hyp-conflicting-host-arch` | `kvm-libvirt` | `conflicting` | `conflicting` | `0` | none |
| `hyp-malformed-api-reply` | `kvm-libvirt` | `malformed` | `unknown` | `0` | none |
| `hyp-unsupported-forbidden-surface` | `kvm-libvirt` | `unsupported` | `unknown` | `0` | none |
| `hyp-rejected-write-role-escalation` | `kvm-libvirt` | `rejected` | `rejected` | `0` | none |
| `hyp-rejected-passive-violation` | `kvm-libvirt` | `rejected` | `rejected` | `0` | none |
| `hyp-rejected-secret-present` | `proxmox-ve` | `rejected` | `rejected` | `0` | none |
<!-- END CASE MATRIX TABLE -->

---

## 6. Offline Verification

```bash
cd <worktree>
PYTHONPATH=packages /tmp/uad-pytest-venv/bin/pytest -p no:cacheprovider -q tests/contracts/test_e11_wp28_deliver_hypervisor_inventory.py
python3 -B scripts/validation/validate_artifacts.py
python3 -B /tmp/uad-preflight-audit.py <worktree> main
```
