# UAD-E11-WP28 — Hypervisor Inventory Work Package

- **Work Package:** [UAD-E11-WP28 (#831)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/831)
- **Execution Task:** [UAD-E11-WP28-T01 (#851)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/851)
- **Parent Epic:** [UAD-E11 (#13)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/13)
- **Role Owner:** [`PLATFORM_COMPATIBILITY_ENGINEER`](../../prompts/roles/PLATFORM_COMPATIBILITY_ENGINEER.md)
- **Platform Support Spec:** [`docs/platform-support/deliver-hypervisor-inventory.md`](../platform-support/deliver-hypervisor-inventory.md)
- **Adapter & Policy:** [`collectors/hypervisor/inventory/e11_wp28_hypervisor_adapter.py`](../../collectors/hypervisor/inventory/e11_wp28_hypervisor_adapter.py) · [`collectors/hypervisor/inventory/e11_wp28_hypervisor_policy.py`](../../collectors/hypervisor/inventory/e11_wp28_hypervisor_policy.py)
- **Synthetic Fixtures:** [`collectors/hypervisor/inventory/e11_wp28_hypervisor_fixtures.json`](../../collectors/hypervisor/inventory/e11_wp28_hypervisor_fixtures.json)
- **Contract Tests:** [`tests/contracts/test_e11_wp28_deliver_hypervisor_inventory.py`](../../tests/contracts/test_e11_wp28_deliver_hypervisor_inventory.py)

## 1. Objective and Scope

Deliver a scoped hypervisor inventory adapter design using authorized, tenant-scoped read-only metadata APIs (`libvirt_ro`, `proxmox_api_ro`, `vsphere_rest_ro`, `hyperv_wmi_ro`) and explicit host versus guest relationships (`hypervisor_host` vs `virtual_machine_guest` via `hosted_on`). Retain observed, denied (`401`/`403`/`EACCES`), and unavailable (`404`/`503`) endpoints without privilege escalation or implicit host-guest collapse.

## 2. Positive Cases (Reproduced Offline)

### 2.1 Positive Case A — KVM/libvirt Read-Only Snapshot (`hyp-kvm-libvirt-positive`)

- **Host Context:** `hypervisor_profile: "kvm-libvirt"`, `os_arch: "linux/x86-64"`, `privilege_role: "readonly_observer"`, `elevated: false`, `tenant_id: "22222222-0851-4000-8000-000000000001"`.
- **Approved Host Metadata Endpoints:**
  - `libvirt_ro:getCapabilities` -> `observed` (`KVM/QEMU` `9.1.0`, `x86_64`, `AuthenticAMD`, `iommu_enabled: true`); `host_uuid`, `management_ip`, and `hostname` suppressed into `raw_lineage.suppressed_fields`.
  - `libvirt_ro:getNodeInfo` -> `observed` (64 CPUs, 2 sockets, 262144 MB memory).
  - `libvirt_ro:getSysinfo` -> `denied` (`403` `VIR_ERR_ACCESS_DENIED`), retained explicitly in `endpoint_states` and `unresolved_inputs` with `elevated_attempted: false`.
- **Approved Guest Inventory Endpoint:**
  - `libvirt_ro:listAllDomains` -> `observed` (**3 distinct guests**: `guest-kvm-app-01` `running`, `guest-kvm-batch-02` `paused`, `guest-kvm-archive-03` `shutoff`), each declaring `entity_role: "virtual_machine_guest"`, `relationship_type: "hosted_on"`, `parent_hypervisor_id: "hyp-synthetic-kvm-01"`, `relationship_verified: true`, and `tenant_verified: true`.
- **Expected Result:** `status: "partial"`, `counts_as_pass: true`, `observation.quality.state == "partial"`, `observation` conforms to `schemas/observations/v1.json` (`catalog_id: null`, `match_confidence: null`), `hardware_catalog.admissible: true`, `software_catalog.admissible: true`.

### 2.2 Positive Case B — Proxmox VE Read-Only Cluster & Guest Snapshot (`hyp-proxmox-cluster-ro-positive`)

- **Host Context:** `hypervisor_profile: "proxmox-ve"`, `os_arch: "linux/x86-64"`, `privilege_role: "readonly_auditor"`, `elevated: false`.
- **Approved Endpoints:**
  - `proxmox_api_ro:GET /api2/json/nodes/{node}/status` -> `observed` (`Proxmox VE` `8.3.1`, `GenuineIntel`, 32 CPUs, 131072 MB memory); `node_ip` and `serial_number` suppressed.
  - `proxmox_api_ro:GET /api2/json/cluster/resources` -> `observed` (`synthetic-lab-cluster`, `quorum_state: "quorate"`, `node_count: 3`).
  - `proxmox_api_ro:GET /api2/json/nodes/{node}/qemu` & `GET /api2/json/nodes/{node}/lxc` -> `observed` (**2 distinct guests** `qemu-101` and `lxc-201`) linked explicitly to `hyp-synthetic-pve-01` without collapsing guest OSes into host `software_catalog`.
- **Expected Result:** `status: "complete"`, `counts_as_pass: true`, `observation.quality.state == "observed"`.

## 3. Missing, Conflicting, and Unauthorized Input Cases

| Case ID | Condition | Observed Output |
| --- | --- | --- |
| `hyp-esxi-empty-guests-observed` | ESXi `GET /api/vcenter/vm` returns `guests: []` | `provider_status: "observed_empty"`, `status: "complete"`; never infers VM deletion |
| `hyp-partial-missing-fields` | Host `cpu_model: null`, `memory_mb: null`, guest `parent_hypervisor_id: null` | `status: "partial"`, explicit `null`, guest relationship `unverified` in `unresolved_inputs` |
| `hyp-all-apis-denied-unavailable` | All ESXi endpoints return `401`/`403` denied or `503` unavailable | `status: "unknown"`, `counts_as_pass: false`, `elevated_attempted: false`, catalogs `admissible: false` |
| `hyp-rejected-cross-tenant-guest` | Guest `guest_tenant_id` differs from authorized `tenant_id` | `status: "rejected"`, `cross_tenant_access_denied`, zero guest rows leaked |
| `hyp-conflicting-cloned-guest-uuid` | Two distinct guests share identical `guest_uuid` | `status: "conflicting"`, `cloned_guest_uuid_conflict`, catalogs `admissible: false` |
| `hyp-conflicting-host-guest-collapse` | Guest claims `role: "hypervisor_host"` & mismatched `parent_hypervisor_id` | `status: "conflicting"`, `guest_claimed_as_host`, `parent_hypervisor_mismatch` |
| `hyp-conflicting-host-arch` | `linux/arm64` host profile receives `x86_64` capability reply | `status: "conflicting"`, `host_architecture_conflict`, catalogs `admissible: false` |
| `hyp-malformed-api-reply` | Non-list `guests` payload | `status: "malformed"`, `counts_as_pass: false` |
| `hyp-unsupported-forbidden-surface` | `virsh_shell` forbidden surface requested | `status: "unsupported"`, `counts_as_pass: false` |
| `hyp-rejected-write-role-escalation` | `privilege_role: "admin_rw"` / `elevated: true` | `status: "rejected"`, `escalation_forbidden`, fail closed |
| `hyp-rejected-passive-violation` | VM control / compute verb (`migrate_vm`) | `status: "rejected"`, `passive_discovery_violation`, fail closed |
| `hyp-rejected-secret-present` | Credential key (`api_token`) present | `status: "rejected"`, `secret_present`, secret never echoed |

## 4. Honesty Boundary and Unresolved Inputs

- Offline verification executes at tier `F0` (`evidence_grade: "offline-synthetic"`, `actual_environment: "offline"`).
- Gate status: `F0` offline evidence is on file ("F0 verified" is defined in section 3 of the gate record). `F2`/`F3` verification is not done and stays open. The applicable release gate for a release that claims this platform is the `PLAT-BSD-NET-IOT-VIRT` row of the gate matrix (`F2`). [gap] Owner decision: whether this work package may close on its acceptance criteria before the `PLAT-BSD-NET-IOT-VIRT` gate is met. See the [gate record](UAD-E11-WP23-WP29-gate-record.md).
- `project/platform-matrix.yaml` retains `status: "not-yet-verified"` and `evidence: null` for `Hypervisors` until separately approved isolated `F2`/`F3` hypervisor lab receipts are collected.
- Cross-platform parity promotion (`Hypervisors` <-> `Virtual machines` <-> `Containers`, or across hypervisor families) fails closed (`cross_platform_parity_forbidden`).
