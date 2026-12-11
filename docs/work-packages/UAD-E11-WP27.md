# UAD-E11-WP27 — Container Inventory Work Package

- **Work Package:** [UAD-E11-WP27 (#830)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/830)
- **Execution Task:** [UAD-E11-WP27-T01 (#850)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/850)
- **Parent Epic:** [UAD-E11 (#13)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/13)
- **Role Owner:** [`PLATFORM_COMPATIBILITY_ENGINEER`](../../prompts/roles/PLATFORM_COMPATIBILITY_ENGINEER.md)
- **Platform Support Spec:** [`docs/platform-support/deliver-container-inventory.md`](../platform-support/deliver-container-inventory.md)
- **Adapter & Policy:** [`collectors/containers/e11_wp27_container_adapter.py`](../../collectors/containers/e11_wp27_container_adapter.py) · [`collectors/containers/e11_wp27_container_policy.py`](../../collectors/containers/e11_wp27_container_policy.py)
- **Synthetic Fixtures:** [`collectors/containers/e11_wp27_container_fixtures.json`](../../collectors/containers/e11_wp27_container_fixtures.json)
- **Contract Tests:** [`tests/contracts/test_e11_wp27_deliver_container_inventory.py`](../../tests/contracts/test_e11_wp27_deliver_container_inventory.py)

## 1. Objective and Scope

Deliver an offline container inventory contract distinguishing **container namespace context**, **OCI image metadata**, and **bounded host context** using approved read-only sources (`containerd_cri_ro`, `podman_rootless_ro`, `docker_rootless_ro`, `oci_runtime_bundle_ro`, `container_proc_cgroup_ro`) and minimized identifiers, while keeping `project/platform-matrix.yaml` (`Containers`) honestly at `not-yet-verified` until isolated `F2`/`F3` runtime receipts are collected.

## 2. Positive Cases (Reproduced Offline)

### 2.1 Positive Case A — `containerd` CRI Read-Only Namespace Snapshot (`ctr-containerd-ns-positive`)

- **Scope Profile:** `containerd-cri-namespace` (`observation_vantage: "unprivileged_runtime_socket_ro"`, `coverage_scope: "runtime_namespace_scoped"`, `host_wide_coverage_claimed: false`).
- **Approved Read-Only Sources:**
  - `containerd_cri_ro:containers_list_ro` -> `observed` (2 distinct running containers across `k8s.io` / `ns-alpha` and `k8s.io` / `ns-beta` referencing the same image digest; raw `container_id`, `sandbox_id`, `container_name`, `pod_name`, `mount_source_host_path`, and `container_ip` are suppressed and replaced by deterministic `cid-sha256:...` / `sbid-sha256:...` minimized refs).
  - `containerd_cri_ro:images_list_ro` -> `observed` (2 distinct OCI images: `worker:1.4.2` correlated across namespace + image sources with `provider_count == 2`, plus cached `sidecar-cache:0.9.0` with `provider_count == 1`).
  - `containerd_cri_ro:runtime_version_ro` -> `observed` (`containerd`, `linux` / `x86_64`, `cgroup_driver: "systemd"`; `node_name`, `hostname`, `machine_id`, and `host_ip` suppressed).
  - `docker_socket_privileged:daemon_host_root_sock` -> `denied` (`EACCES`), retained explicitly in `provider_states` and `unresolved_inputs` with `elevated_attempted: false`.
- **Expected Result:** `status: "partial"`, `counts_as_pass: true`, `observation.quality.state == "partial"`, `observation` conforms to `schemas/observations/v1.json` (`catalog_id: null`, `match_confidence: null`), `software_catalog.admissible: true` (2 unit-free OCI image entries), `hardware_catalog.admissible: false`.

### 2.2 Positive Case B — Rootless Podman on ARM64 (`ctr-podman-rootless-positive`)

- **Scope Profile:** `podman-rootless-namespace` (`observation_vantage: "rootless_user_socket_ro"`, `coverage_scope: "container_namespace_scoped"`, `rootless: true`).
- **Architecture & Multi-Arch Distinction:**
  - `podman_rootless_ro:system_info_ro` reports `host_arch: "arm64"` (`aarch64`).
  - Native `arm64` (`abi_mode: "native"`), binfmt-emulated `amd64` (`canonical_architecture: "x86_64"`, `abi_mode: "emulated_binfmt"`), and `noarch` (`abi_mode: "architecture_neutral"`) OCI images remain 3 distinct image records without collapsing shared `image_ref` tags across digests or architectures.
- **Expected Result:** `status: "complete"`, `counts_as_pass: true`, `observation.quality.state == "observed"`, `software_catalog.admissible: true` (3 entries), `hardware_catalog.admissible: false`.

### 2.3 Positive Case C — Inside-Container Opaque Host (`ctr-inside-container-opaque-host`)

- **Scope Profile:** `inside-container-opaque-host` (`observation_vantage: "inside_container"`, `host_visibility: "opaque_isolated"`).
- **Host Isolation Honesty:**
  - `oci_runtime_bundle_ro:config_json_ro` and `oci_runtime_bundle_ro:image_manifest_ro` observe the container namespace and OCI image metadata cleanly while suppressing `process_environ`.
  - `container_proc_cgroup_ro:self_cgroup_ns_ro` records `host_visibility: "opaque_isolated"` with `host_os: null`, `host_arch: null`, `kernel_release: null`, `runtime_name: null`, `runtime_version: null` explicitly preserved as `null`/`unknown` and `host_hardware_inferred: false`.
- **Expected Result:** `status: "partial"`, `counts_as_pass: true`, `observation.quality.state == "partial"`, `software_catalog.admissible: true`, `hardware_catalog.admissible: false`.

## 3. Missing, Conflicting, and Unauthorized Input Cases

| Case ID | Condition | Observed Output |
| --- | --- | --- |
| `ctr-empty-containers-observed` | Empty `containers` and `images` lists (`[]`) | `provider_status: "observed_empty"`, `status: "complete"`; zero fabricated containers |
| `ctr-partial-missing-image-fields` | `image_variant: null`, `layer_count: null`, `kernel_release: null` | `provider_status: "partial"`, explicit `missing_fields`, never coerced to `0` or `false` |
| `ctr-all-providers-denied-unavailable` | All providers return `EACCES`/`EPERM` (`denied`) or `ENOENT` (`unavailable`) | `status: "unknown"`, `counts_as_pass: false`, `elevated_attempted: false`, `software_catalog.admissible: false` |
| `ctr-image-digest-conflict` | Namespace provider vs image provider disagree on `sha256` digest for same `image_ref` | `status: "conflicting"`, `quality.state: "conflicting"`, conflicting image excluded from `software_catalog` |
| `ctr-host-arch-conflict` | Two host context providers report `arm64` vs `x86_64` | `status: "conflicting"`, `quality.state: "conflicting"`, `software_catalog.admissible: false` |
| `ctr-malformed-provider-reply` | Non-list `containers` payload | `status: "malformed"`, `counts_as_pass: false` |
| `ctr-unsupported-forbidden-provider` | `docker_exec` requested | `status: "unsupported"`, `counts_as_pass: false` |
| `ctr-rejected-host-wide-claim` | `claim_host_wide_coverage: true` from container namespace | `status: "rejected"`, `counts_as_pass: false`, fail closed |
| `ctr-rejected-passive-violation` | Lifecycle/compute verb (`start_container`) | `status: "rejected"`, `counts_as_pass: false`, fail closed |
| `ctr-rejected-secret-present` | Credential-bearing key (`registry_token`) | `status: "rejected"`, secret never echoed |

## 4. Honesty Boundary and Unresolved Inputs

- Offline verification runs at tier `F0` (`evidence_grade: "offline-synthetic"`, `actual_environment: "offline"`).
- Gate status: `F0` offline evidence is on file ("F0 verified" is defined in section 3 of the gate record). `F2`/`F3` verification is not done and stays open. The applicable release gate for a release that claims this platform is the `PLAT-BSD-NET-IOT-VIRT` row of the gate matrix (`F2`). [gap] Owner decision: whether this work package may close on its acceptance criteria before the `PLAT-BSD-NET-IOT-VIRT` gate is met. See the [gate record](UAD-E11-WP23-WP29-gate-record.md).
- `project/platform-matrix.yaml` retains `status: "not-yet-verified"` and `evidence: null` for `Containers` until separately approved isolated container runtime receipts are collected.
- Container-scoped evidence never claims host-wide OS or physical hardware verification (`host_container_parity_forbidden`, `hardware_catalog.admissible: false`).
