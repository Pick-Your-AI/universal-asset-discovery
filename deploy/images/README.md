# Isolated API and Dashboard OCI Images

- **Work item:** `UAD-E17-WP05-T01` ([#1282](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1282))
- **Subtask:** `UAD-E17-WP05-T01-ST01` ([#1305](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1305))
- **Parent:** `UAD-E17-WP05` ([#1261](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1261))
- **Grounding:** [Three independent collections](../../docs/architecture/three-collections.md), [Security architecture](../../docs/security/architecture.md), [ADR 0001](../../docs/adrs/0001-separate-collections.md), [ADR 0002](../../docs/adrs/0002-passive-source-contract.md)

## 1. Isolation and Security Invariants

1. **Digest-pinned multi-stage builds:** Both `api` (`deploy/images/api/Containerfile`) and `dashboard` (`deploy/images/dashboard/Containerfile`) use two-stage `builder` -> `runtime` OCI builds where every `FROM` instruction is pinned by `@sha256:<64-hex>` digest and recorded in `deploy/images/image-manifest.json`. Floating tags (`:latest`, unpinned branch tags) are prohibited.
   *(Note: Base image SHA-256 digests in `image-manifest.json` and the `Containerfile`s are synthetic pinned-format examples for offline verification pending live registry lock in the release pipeline.)*
2. **Non-root runtime identity:** Both images run strictly as UID/GID `65532:65532` (`nonroot`).
3. **Read-only root filesystem with scoped writable scratch mounts:** Containers run with `readOnlyRootFilesystem: true` and permit writes only to declared, `noexec,nosuid,nodev` tmpfs scratch mounts.
4. **No privileged source inventory, fixtures, caches, or credentials:** `collectors/`, `services/ingest/`, `database/`, `tests/`, `*fixtures*.json`, `test_*.py`, `.env*`, key material, and OS/Python package index caches (`apt`, `apk`, `pip`, `__pycache__`, `.pytest_cache`) are excluded by `.containerignore`, multi-stage `COPY` scoping, and verified by the filesystem allowlist gate.
5. **Component plane separation:** The `api` image excludes `apps/dashboard/`; the `dashboard` image excludes `services/api/`. Neither image bundles direct database admin scripts or passive/active collector binaries.

## 2. Documented Image Specifications

<!-- BEGIN image-spec-table -->
| Component | Containerfile | User (UID:GID) | Documented Ports | Read-Only Rootfs | Declared Writable Mounts | Probes |
| --- | --- | --- | --- | --- | --- | --- |
| `api` | `deploy/images/api/Containerfile` | `65532:65532` (`nonroot`) | `8080/tcp` | `true` | `/tmp`, `/run/uad-api` | `/healthz`, `/readyz` |
| `dashboard` | `deploy/images/dashboard/Containerfile` | `65532:65532` (`nonroot`) | `8081/tcp` | `true` | `/tmp`, `/run/uad-dashboard` | `/healthz`, `/readyz` |
<!-- END image-spec-table -->

## 3. Verification and Inspection CLI

Run all offline image checks (Containerfile inspection, disposable OCI archive build & allowlist gate, synthetic file injection rejection, and read-only rootfs startup/probe/unwritable-path verification):

```sh
python3 -B deploy/images/e17_wp05_package_isolated_api_and_dashboard_images.py verify-all
PYTHONPATH=packages /tmp/uad-pytest-venv/bin/pytest -p no:cacheprovider -q tests/contracts/test_e17_wp05_package_isolated_api_and_dashboard_images.py
```

## 4. ST01 OCI Inputs and Runtime Mounts (`#1305`)

Synthetic ST01 verification scenarios and negative controls are cataloged in `deploy/images/st01-oci-inputs-and-runtime-mounts-cases.json` and exercised offline by `tests/contracts/test_e17_wp05_st01_oci_inputs_and_runtime_mounts.py`:

- **Base digest recording:** Both `api` and `dashboard` Containerfiles and candidate OCI `config.json` files record SHA-256-pinned `builder` and `runtime` digests matching `deploy/images/image-manifest.json`.
- **Filesystem inventory allowlist:** Candidate archives are compared against `filesystem_allowlist`; unexpected synthetic files, `*fixtures*.json`, `*.fixture.json`, `test_*.py`, OS/Python/Node dependency caches, privileged source paths, and credentials abort verification.
- **Declared writable mounts only:** Runtime startup and OCI archive inspection enforce `readOnlyRootFilesystem: true`, reject undeclared or missing scratch mounts, and verify writes succeed in declared tmpfs mounts while failing on unwritable root paths.

```sh
PYTHONPATH=packages /tmp/uad-pytest-venv/bin/pytest -p no:cacheprovider -q tests/contracts/test_e17_wp05_st01_oci_inputs_and_runtime_mounts.py tests/contracts/test_e17_wp05_package_isolated_api_and_dashboard_images.py
```
