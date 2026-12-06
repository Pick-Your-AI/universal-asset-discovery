# Lock-Bound Dependency Checking (`UAD-E16-WP16-T01`)

- **Issue:** [#1218](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1218) (`UAD-E16-WP16-T01`)
- **Parent:** [#1202](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1202) (`UAD-E16-WP16` — Dependency scanning)
- **Subtasks:** [#1245](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1245) (`UAD-E16-WP16-T01-ST01` — Map dependency inputs), [#1246](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1246) (`UAD-E16-WP16-T01-ST02` — Define remediation evidence)
- **Fixture:** [`tests/fixtures/security/dependency-scanning.json`](../../tests/fixtures/security/dependency-scanning.json) (synthetic only, offline deterministic snapshots, zero live network calls)
- **Implementation & verifier:** [`e16_wp16_lock_bound_dependency_checking.py`](e16_wp16_lock_bound_dependency_checking.py)
- **Test suite:** [`test_e16_wp16_lock_bound_dependency_checking.py`](test_e16_wp16_lock_bound_dependency_checking.py)
- **Grounding:** [Three independent collections](../architecture/three-collections.md), [Security architecture](architecture.md), [Threat model](threat-model.md), [Security audit records](audit.md), [Secret issuance, storage, and rotation](secrets.md)

## 1. Architectural Invariants and Three-Collection Isolation

1. **Three-collection isolation.** Software dependency manifests, lockfiles, package-manager resolution graphs, advisory provenance, and remediation evidence reside strictly in release integrity gates and `software_catalog` metadata. They must never be mixed into `user_data` or `hardware_catalog`, and must never contain `device_id`, `tenant_id`, `user_id`, `subject_id`, `unit_serial`, `serial_number`, `raw_value`, or `raw_payload`. Individual endpoint software installations remain exclusively in `user_data`.
2. **Exact lockfile digests and pinned advisory snapshots.** Every shipped lock set carries a canonical SHA-256 `lockfile_digest_sha256`, explicit package-manager resolution metadata (`package_manager`, `lockfile_format`, `lockfile_schema_version`, `resolution_algorithm`), and a pinned offline advisory snapshot reference (`advisory_snapshot_ref`, `advisory_snapshot_digest_sha256`, `pinned_at`, `source_feed`). Floating or unpinned feeds fail closed.
3. **Unresolved scans stay visible.** Missing lockfile digests, digest mismatches, unavailable or unpinned advisory snapshots, and unresolved transitive dependency nodes never silently pass or disappear from reports. They are recorded with `scan_status: "unresolved"`, `unresolved_visible: true`, explicit `unresolved_reasons`, explicit `unverified_fields`, and `release_gate_blocked: true`.
4. **Passive discovery vs. compute participation.** Passive collector/runtime components and optional compute workers declare separate root scopes. The `optional_compute` scope requires `compute_opt_in_required: true` in inventory and explicit opt-in authorization before traversal or remediation verification.
5. **100% offline deterministic verification.** All contract checks, fixture graphs, and remediation comparisons evaluate against pinned offline snapshots and synthetic lock graphs with zero live network calls.

## 2. Dependency Inputs and Lockfile Inventory (`UAD-E16-WP16-T01-ST01`)

Every buildable or deployable component inventories its lockfile path, package manager, lockfile format, resolution algorithm, allowed root scopes, collection boundary, and compute opt-in gate:

<!-- BEGIN lock-inventory -->
| Component ID | Package Manager | Lockfile Path | Lockfile Format | Resolution Algorithm | Root Scopes | Collection Boundary | Compute Opt-In Required |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `uad-runtime-synthetic` | `uv` | `packages/uad_runtime/uv.lock` | `uv_lock_v1` | `pubgrub_sat_deterministic` | `production, development` | `software_catalog_and_release_integrity` | `false` |
| `uad-api-synthetic` | `uv` | `services/api/uv.lock` | `uv_lock_v1` | `pubgrub_sat_deterministic` | `production, development, build` | `software_catalog_and_release_integrity` | `false` |
| `uad-dashboard-synthetic` | `pnpm` | `apps/dashboard/pnpm-lock.yaml` | `pnpm_lockfile_v9` | `pnpm_content_addressable_graph` | `production, development` | `release_integrity_no_user_data` | `false` |
| `uad-collector-passive-synthetic` | `cargo` | `collectors/passive/Cargo.lock` | `cargo_lock_v3` | `cargo_resolver_v2` | `production, build` | `release_integrity_no_user_data` | `false` |
| `uad-compute-worker-synthetic` | `uv` | `services/compute/uv.lock` | `uv_lock_v1` | `pubgrub_sat_deterministic` | `optional_compute, development` | `release_integrity_no_user_data` | `true` |
| `uad-catalog-matcher-synthetic` | `uv` | `services/matcher/uv.lock` | `uv_lock_v1` | `pubgrub_sat_deterministic` | `production, development` | `software_catalog_only` | `false` |
<!-- END lock-inventory -->

## 3. Transitive Graph, Duplicate Versions, and Scope Separation

1. **Version- and scope-distinct node identity.** Graph nodes are keyed by `node_id` (`<package_name>@<resolved_version>#<scope>`), ensuring multiple versions of the same package (for example `example-codec@1.2.0` under `example-ingest-core@3.0.0` and `example-codec@2.0.1` under `example-archive-adapter@1.1.0`) remain distinct and identify their exact `parent_ids`.
2. **Diamond dependency traversal.** Transitive traversal walks all parent-to-child edges from the requested root scope (`production`, `development`, `build`, `optional_compute`, or `all`) without lossy collapsing. When a transitive package has multiple parents in a diamond graph, every root-to-node `affected_paths` chain is preserved on the resulting `AdvisoryFinding`.
3. **Production vs. development scope isolation.** A vulnerable package present only in `development` (such as `example-yaml-parser@1.4.0` while `production` pins `example-yaml-parser@1.5.0`) is reported only when scanning `development` or `all` scope, keeping `production` scans accurate while keeping scope boundaries explicit.

## 4. Advisory Provenance and Unresolved Scan Visibility

Every finding emitted by `scan_lock_snapshot` carries:

- `advisory_id`, `severity`, `affected_range`, `fixed_version`
- `source_feed`, `advisory_snapshot_ref` (`snapshot://<feed>/<YYYY-MM-DD>/<pin-id>`), `advisory_snapshot_digest_sha256`
- `provenance_status` (`verified_pinned` when snapshot signature/digest matches; otherwise scan transitions to `unresolved`)
- `affected_paths` (sorted tuple of full root-to-node parent chains)

When any required verification input is missing, unpinned, or fails digest verification (`missing_lockfile_digest`, `lockfile_digest_mismatch`, `unpinned_advisory_snapshot`, `advisory_snapshot_digest_mismatch`, `advisory_snapshot_unavailable`, or `unresolved_dependency_node`), the scan report sets `scan_status = "unresolved"`, `unresolved_visible = true`, `release_gate_blocked = true`, and lists every affected `unverified_fields` entry explicitly.

## 5. Scoped Update Workflow and Remediation Evidence (`UAD-E16-WP16-T01-ST02`)

Every dependency patch or update claim is verified by `verify_remediation` against two concrete lock snapshots (`before_snapshot` and `after_snapshot`) and the pinned advisory snapshot:

1. **Recorded evidence fields.** A remedy record specifies `remedy_id`, `advisory_id`, `package_name`, `ecosystem`, `intended_scope`, `allowed_boundary_packages`, `test_scope`, `test_results_passed`, and `residual_advisory_state` (`resolved`, `mitigated_scope_excluded`, `partially_resolved`, or `unchanged_still_vulnerable`).
2. **False-fix denial on unchanged or still-affected versions.** Claiming `residual_advisory_state = "resolved"` is denied fail-closed if:
   - `before_snapshot` and `after_snapshot` share the same `lockfile_digest_sha256` (`remediation_lockfile_unchanged`),
   - the target package's resolved version in `intended_scope` did not change while remaining vulnerable (`remediation_unchanged_version`),
   - the updated version still falls inside the advisory's `affected_range` (`remediation_still_affected`), or
   - the `after_snapshot` scan is `unresolved`.
3. **Scoped patch and test boundary enforcement.** Modifying packages outside `allowed_boundary_packages` or mutating dependencies in a scope different from `intended_scope` fails closed (`remediation_out_of_scope`). Omitting `intended_scope` from `test_scope` or failing offline tests fails closed (`remediation_insufficient_test_scope`).
4. **Honest non-resolved residual states.** When an affected package has not yet been upgraded and the remedy explicitly records `residual_advisory_state = "unchanged_still_vulnerable"` (with matching `test_scope` and zero out-of-scope edits), the remediation record is accepted as accurate non-resolved tracking evidence without falsely claiming the advisory is fixed.

## 6. Fail-Closed Reason Codes

<!-- BEGIN reason-codes -->
| Reason Code | Fail Closed | Trigger Condition |
| --- | --- | --- |
| `missing_lockfile_digest` | `true` | Shipped lock set omits or supplies an invalid SHA-256 lockfile digest |
| `lockfile_digest_mismatch` | `true` | Lockfile payload canonical SHA-256 differs from declared lockfile_digest_sha256 |
| `unpinned_advisory_snapshot` | `true` | Advisory snapshot reference is floating, unpinned, or lacks a valid SHA-256 digest |
| `advisory_snapshot_digest_mismatch` | `true` | Advisory snapshot canonical SHA-256 differs from pinned advisory_snapshot_digest_sha256 |
| `advisory_snapshot_unavailable` | `true` | Pinned offline advisory snapshot cannot be loaded; unresolved scan stays visible |
| `unresolved_dependency_node` | `true` | Graph contains a node with missing parent, missing version, or unresolved state |
| `duplicate_node_collision` | `true` | Two graph nodes share an identical node_id instead of remaining version- and scope-distinct |
| `scope_boundary_violation` | `true` | Inventory entry or dependency graph node specifies an unknown or disallowed scope |
| `remediation_unchanged_version` | `true` | Remediation claims resolved while affected package version remained unchanged between snapshots |
| `remediation_still_affected` | `true` | Remediation claims resolved while after-snapshot version still falls within advisory affected_range |
| `remediation_lockfile_unchanged` | `true` | Remediation claims resolved without changing lockfile_digest_sha256 |
| `remediation_out_of_scope` | `true` | Patch mutated packages outside allowed_boundary_packages or outside intended_scope |
| `remediation_insufficient_test_scope` | `true` | Remediation test_scope omitted intended_scope or failed offline verification checks |
| `collection_boundary_violation` | `true` | Dependency or catalog record contains user_data or unit identifiers such as device_id or tenant_id |
| `compute_opt_in_required` | `true` | optional_compute lock scope accessed or configured without explicit compute opt-in |
<!-- END reason-codes -->

## 7. Doc-Sync Guarantee and Verification

The normative tables in §2 (`<!-- BEGIN lock-inventory -->`) and §6 (`<!-- BEGIN reason-codes -->`) are verified for exact parity against `tests/fixtures/security/dependency-scanning.json` by `docs/security/test_e16_wp16_lock_bound_dependency_checking.py`.

```text
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=packages /tmp/uad-pytest-venv/bin/pytest -p no:cacheprovider -q docs/security/test_e16_wp16_lock_bound_dependency_checking.py
PYTHONDONTWRITEBYTECODE=1 python3 -B scripts/validation/validate_artifacts.py
git diff --check 8443e67e375dee81a87983988b9f44c2b9a4bc8d...HEAD
python3 -B /tmp/uad-preflight-audit.py /Users/adalsteinnhelgason/Projects/uad-pr-wt/b100-1218 8443e67e375dee81a87983988b9f44c2b9a4bc8d
```
