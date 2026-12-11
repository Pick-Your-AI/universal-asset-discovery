# UAD-E11-WP27-T01 — Deliver Container Inventory

- **Work items:** [UAD-E11-WP27-T01 (#850)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/850) · parent [UAD-E11-WP27 (#830)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/830) · work package [`docs/work-packages/UAD-E11-WP27.md`](../work-packages/UAD-E11-WP27.md)
- **Adapter & Policy:** [`collectors/containers/e11_wp27_container_adapter.py`](../../collectors/containers/e11_wp27_container_adapter.py) · [`collectors/containers/e11_wp27_container_policy.py`](../../collectors/containers/e11_wp27_container_policy.py)
- **Synthetic Fixtures:** [`collectors/containers/e11_wp27_container_fixtures.json`](../../collectors/containers/e11_wp27_container_fixtures.json)
- **Contract Tests:** [`tests/contracts/test_e11_wp27_deliver_container_inventory.py`](../../tests/contracts/test_e11_wp27_deliver_container_inventory.py)

This document defines the offline contract for **container inventory** (`Containers` in `project/platform-matrix.yaml`) distinguishing **container namespace context**, **OCI image metadata**, and **bounded host context** using approved read-only sources and minimized identifiers while retaining explicit `denied` and `unavailable` states.

All execution in this contract is 100% offline with Python 3.12+ standard library only and synthetic fixtures only. Live container daemons, host `/proc` scraping, production registry tokens, and real unit identifiers are prohibited.

---

## 1. Pinned Upstream References

### 1.1 Repository Upstream Contracts

| Artifact Path | Purpose | SHA-256 Digest |
| --- | --- | --- |
| [`docs/architecture/three-collections.md`](../architecture/three-collections.md) | Independent `user_data`, `hardware_catalog`, and `software_catalog` schemas | `sha256:384c479961941709c692fffdb858b4394788a87c440ce097c9b04bdd3eebabd6` |
| [`docs/architecture/platform-support.md`](../architecture/platform-support.md) | Platform support vocabulary and non-parity rules | `sha256:7af3237b6866761b262e5b125421c34af01d3ddf58f9b868e967282a3660a5a6` |
| [`docs/platform-support/capabilities.md`](capabilities.md) | Platform discovery capability verification policy | `sha256:92f202d4f8667921b6f2be3d75a724292eca15f04fa30813e3c03042af4054a2` |
| [`docs/quality/strategy.md`](../quality/strategy.md) | Fixture tiers `F0`-`F3`, evidence grades, negative controls | `sha256:f4c434c540277cff89c563a13b9742772bade2d5316f93cc34dc493ac78aa9d6` |
| [`docs/quality/platform-matrix.md`](../quality/platform-matrix.md) | Cross-platform route evidence matrix (`RTE-CONTAINER-NOTRUN`) | `sha256:196071517351304590a7218ae4348e00f83c79fc14e81c4a6db93b7ea9de52bd` |
| [`docs/adrs/0002-passive-source-contract.md`](../adrs/0002-passive-source-contract.md) | Passive discovery separation from compute participation | `sha256:4a761c043b7ae28189235445f1e8460b207437ac381b4aaf13c649677d24ea4c` |
| [`project/platform-matrix.yaml`](../../project/platform-matrix.yaml) | Authoritative `Containers` `not-yet-verified` baseline | `sha256:d5e86199e2d2234652c7e535f062c565ee944ead73a9c2b45bfb4e5e4061e4f8` |
| [`schemas/observations/v1.json`](../../schemas/observations/v1.json) | Canonical `user_data` observation envelope schema (`1.0.0`) | `sha256:c7147eea501400f31445486aa0264b14b460fb93c7e19858c33b109c35a9c417` |

### 1.2 Pinned OCI, Runtime, and Linux Namespace References (Checked 2026-12-07 UTC)

- `oci_image_spec`: https://github.com/opencontainers/image-spec/blob/main/spec.md
- `oci_image_annotations`: https://github.com/opencontainers/image-spec/blob/main/annotations.md
- `oci_runtime_spec`: https://github.com/opencontainers/runtime-spec/blob/main/config.md
- `oci_linux_namespaces`: https://github.com/opencontainers/runtime-spec/blob/main/config-linux.md
- `containerd_cri_api`: https://github.com/containerd/containerd/blob/main/docs/cri/architecture.md
- `podman_rootless`: https://docs.podman.io/en/latest/markdown/podman-system-info.1.html
- `linux_namespaces_man`: https://man7.org/linux/man-pages/man7/namespaces.7.html
- `linux_cgroups_man`: https://man7.org/linux/man-pages/man7/cgroups.7.html

---

## 2. Container Namespace, Image Metadata, and Host Context Separation

`Containers` is tracked independently in `project/platform-matrix.yaml` (`status: "not-yet-verified"`, `evidence: null`). Container-scoped discovery NEVER claims host-wide OS or hardware parity (`host_wide_coverage_claimed: false`, `host_hardware_inferred: false`).

Gate status: `F0` offline evidence is on file ("F0 verified" is defined in section 3 of the gate record). `F2`/`F3` verification is not done and stays open. The applicable release gate for a release that claims this platform is the `PLAT-BSD-NET-IOT-VIRT` row of the gate matrix (`F2`). [gap] Owner decision: whether this work package may close on its acceptance criteria before the `PLAT-BSD-NET-IOT-VIRT` gate is met. See the [gate record](../work-packages/UAD-E11-WP23-WP29-gate-record.md). This spec does not claim lab, emulator or native verification.

<!-- BEGIN SCOPE POLICY TABLE -->
| Profile ID | Observation Vantage | Coverage Scope | Default Host Visibility | Host-Wide Claimed | Matrix Status |
| --- | --- | --- | --- | --- | --- |
| `containerd-cri-namespace` | `unprivileged_runtime_socket_ro` | `runtime_namespace_scoped` | `runtime_reported_partial` | `false` | `not-yet-verified` |
| `podman-rootless-namespace` | `rootless_user_socket_ro` | `container_namespace_scoped` | `runtime_reported_partial` | `false` | `not-yet-verified` |
| `docker-rootless-namespace` | `rootless_user_socket_ro` | `container_namespace_scoped` | `runtime_reported_partial` | `false` | `not-yet-verified` |
| `inside-container-opaque-host` | `inside_container` | `container_namespace_scoped` | `opaque_isolated` | `false` | `not-yet-verified` |
<!-- END SCOPE POLICY TABLE -->

### Domain Separation & Identifier Minimization Rules

1. **Container Namespace Context (`namespace_records`):** Captures `runtime_namespace`, `k8s_namespace`, `state`, `namespace_isolation` (`pid`, `mnt`, `net`, `uts`, `ipc`, `user`, `cgroup`), `cgroup_scope`, `rootless`, and `coverage_scope`. Containers sharing an `image_digest` across different namespaces remain distinct namespace records. Raw `container_id` and `sandbox_id`/`pod_uid` values are suppressed and replaced by deterministic non-reversible references (`cid-sha256:<12-hex>`, `sbid-sha256:<12-hex>`).
2. **OCI Image Metadata (`image_records`):** Captures immutable `image_digest`, `image_ref`, `oci_media_type`, `image_os`, normalized `canonical_architecture` (`x86_64`, `arm64`, `arm32`, `x86_32`, `noarch`), `abi_mode` (`native`, `emulated_binfmt`, `architecture_neutral`), `layer_count`, and allowlisted unit-free OCI labels. Multi-arch images sharing a tag across `arm64` and `amd64` remain distinct; tag-to-digest or namespace-vs-image digest mismatches mark `digest_conflict: true` and `status: "conflicting"`.
3. **Bounded Host Context (`host_context`):** Records `observation_vantage`, `host_visibility` (`opaque_isolated`, `runtime_reported_partial`, `unknown`), `runtime_name`, `runtime_version`, `cgroup_driver`, and bounded `host_os`/`host_arch`/`kernel_release` (remaining `null` inside `opaque_isolated` containers). Host unit identifiers (`node_name`, `hostname`, `machine_id`, `host_ip`, `mount_source_host_path`, `user_home_path`) are suppressed into `raw_lineage.suppressed_fields`.

---

## 3. Approved Read-Only Container Sources

<!-- BEGIN PROVIDER POLICY TABLE -->
| Provider | Target | Category | Least Privilege | Unprivileged Expectation |
| --- | --- | --- | --- | --- |
| `containerd_cri_ro` | `containers_list_ro` | `namespace` | `read_only_cri_status_scope` | `observed` |
| `containerd_cri_ro` | `images_list_ro` | `image` | `read_only_cri_image_scope` | `observed` |
| `containerd_cri_ro` | `runtime_version_ro` | `host_context` | `read_only_cri_version_scope` | `observed` |
| `podman_rootless_ro` | `containers_ps_ro` | `namespace` | `rootless_user_socket_read_only` | `observed` |
| `podman_rootless_ro` | `images_inspect_ro` | `image` | `rootless_user_socket_read_only` | `observed` |
| `podman_rootless_ro` | `system_info_ro` | `host_context` | `rootless_user_socket_read_only` | `observed` |
| `docker_rootless_ro` | `containers_json_ro` | `namespace` | `rootless_user_socket_read_only` | `observed_or_unavailable` |
| `docker_rootless_ro` | `images_json_ro` | `image` | `rootless_user_socket_read_only` | `observed_or_unavailable` |
| `docker_rootless_ro` | `info_ro` | `host_context` | `rootless_user_socket_read_only` | `observed_or_unavailable` |
| `oci_runtime_bundle_ro` | `config_json_ro` | `namespace` | `unprivileged_bundle_read_only` | `observed` |
| `oci_runtime_bundle_ro` | `image_manifest_ro` | `image` | `unprivileged_bundle_read_only` | `observed` |
| `container_proc_cgroup_ro` | `self_cgroup_ns_ro` | `host_context` | `inside_container_self_proc_read` | `observed` |
| `docker_socket_privileged` | `daemon_host_root_sock` | `host_context` | `root_equivalent_daemon_socket` | `denied` |
<!-- END PROVIDER POLICY TABLE -->

### Denied, Unavailable, and Unresolved Inputs

- **Denied (`provider_status: "denied"`, `capability_state: "unknown"`):** `EACCES` / `EPERM` (e.g., `docker_socket_privileged:daemon_host_root_sock` under unprivileged execution) is retained explicitly in `provider_states` and `unresolved_inputs` with `elevated_attempted: false` and `null` values never coerced to `false` or `0`.
- **Unavailable (`provider_status: "unavailable"`, `capability_state: "unknown"`):** `ENOENT` / absent rootless socket is retained explicitly without fabricating container removal.
- **Unresolved Inputs Tracked Offline:**
  1. Privileged root-equivalent container daemon sockets (`daemon_host_root_sock`) under unprivileged collection.
  2. Opaque host kernel, runtime, and hardware attributes when observing from `inside_container`.
  3. Isolated `F2`/`F3` runtime verification receipts for `Containers` (absent in offline CI; `project/platform-matrix.yaml` stays `not-yet-verified`).

---

## 4. Three-Collection Separation & Passive Discovery Boundary

- **`user_data`:** Emits observations conforming strictly to [`schemas/observations/v1.json`](../../schemas/observations/v1.json) (`schema_version: "1.0.0"`, `catalog_id: null`, `match_confidence: null`) preserving `raw_payload_sha256` and explicit `quality` (`state`, `reasons`). Minimized container/sandbox refs stay inside `user_data`.
- **`software_catalog`:** Admits only unit-free, tenant-free, non-conflicting OCI image metadata (`artifact_kind: "oci_container_image"`). Conflicting, unsupported, or malformed runs mark `admissible: false`. Injecting unit/namespace/host keys (`device_id`, `tenant_id`, `container_id`, `minimized_container_ref`, `k8s_namespace`, `hostname`, `mount_source_host_path`) raises `ContainerCatalogBoundaryError`.
- **`hardware_catalog`:** Remains `admissible: false` (`container_scope_does_not_verify_physical_hardware`) for container-scoped discovery because container namespaces and cgroup limits never establish physical host hardware models or revisions.
- **Passive Discovery Only (`ADR 0002`):** `passive_only: true`, `compute_opt_in_granted: false`, `elevated_attempted: false`, `zero_container_control_commands: true`. Forbidden surfaces (`docker_exec`, `crictl_exec`, `kubectl_exec`, `nsenter_host`, `chroot_host_fs`, `host_proc_environ_dump`) fail closed as `unsupported`; compute/lifecycle/escalation/host-wide-claim/secret inputs fail closed as `rejected`.

---

## 5. Fixture Case Matrix

<!-- BEGIN CASE MATRIX TABLE -->
| Case ID | Scope Profile | Expected Status | Quality State | Namespaces | Images | Retained Denied/Unavailable |
| --- | --- | --- | --- | --- | --- | --- |
| `ctr-containerd-ns-positive` | `containerd-cri-namespace` | `partial` | `partial` | `2` | `2` | `docker_socket_privileged:daemon_host_root_sock=denied` |
| `ctr-podman-rootless-positive` | `podman-rootless-namespace` | `complete` | `observed` | `1` | `3` | none |
| `ctr-inside-container-opaque-host` | `inside-container-opaque-host` | `partial` | `partial` | `1` | `1` | none |
| `ctr-empty-containers-observed` | `docker-rootless-namespace` | `complete` | `observed` | `0` | `0` | none |
| `ctr-partial-missing-image-fields` | `containerd-cri-namespace` | `partial` | `partial` | `0` | `1` | none |
| `ctr-all-providers-denied-unavailable` | `containerd-cri-namespace` | `unknown` | `unknown` | `0` | `0` | `containerd_cri_ro:containers_list_ro=denied`, `docker_socket_privileged:daemon_host_root_sock=denied`, `podman_rootless_ro:containers_ps_ro=unavailable` |
| `ctr-image-digest-conflict` | `containerd-cri-namespace` | `conflicting` | `conflicting` | `1` | `1` | none |
| `ctr-host-arch-conflict` | `containerd-cri-namespace` | `conflicting` | `conflicting` | `0` | `0` | none |
| `ctr-malformed-provider-reply` | `containerd-cri-namespace` | `malformed` | `unknown` | `0` | `0` | none |
| `ctr-unsupported-forbidden-provider` | `containerd-cri-namespace` | `unsupported` | `unknown` | `0` | `0` | none |
| `ctr-rejected-host-wide-claim` | `inside-container-opaque-host` | `rejected` | `rejected` | `0` | `0` | none |
| `ctr-rejected-passive-violation` | `podman-rootless-namespace` | `rejected` | `rejected` | `0` | `0` | none |
| `ctr-rejected-secret-present` | `containerd-cri-namespace` | `rejected` | `rejected` | `0` | `0` | none |
<!-- END CASE MATRIX TABLE -->

---

## 6. Offline Verification

```bash
cd <worktree>
PYTHONPATH=packages /tmp/uad-pytest-venv/bin/pytest -p no:cacheprovider -q tests/contracts/test_e11_wp27_deliver_container_inventory.py
python3 -B scripts/validation/validate_artifacts.py
python3 -B /tmp/uad-preflight-audit.py <worktree> main
```
