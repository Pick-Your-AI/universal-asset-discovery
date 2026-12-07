# Reproducible Release SBOM Specification (`UAD-E16-WP17-T01`)

- **Issue:** [#1219](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1219) (Parent: `UAD-E16-WP17` / [#1203](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1203); Subtasks: `UAD-E16-WP17-T01-ST01` / [#1247](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1247), `UAD-E16-WP17-T01-ST02` / [#1248](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1248))
- **Fixture:** [`tests/fixtures/security/sbom.json`](../../tests/fixtures/security/sbom.json) (synthetic release inventory and golden SBOM only; zero real PII, serials, or secrets)
- **Implementation & verifier:** [`e16_wp17_specify_reproducible_sbom_for_release_outputs.py`](e16_wp17_specify_reproducible_sbom_for_release_outputs.py)
- **Contract tests:** [`test_e16_wp17_specify_reproducible_sbom_for_release_outputs.py`](test_e16_wp17_specify_reproducible_sbom_for_release_outputs.py)
- **Grounding:** [Three independent collections](../architecture/three-collections.md), [Security architecture](architecture.md), [Threat model](threat-model.md), [Release automation](../release/automation.md), [ADR 0003](../adrs/0003-open-decisions.md)

## 1. Architectural Invariants and Three-Collection Isolation

1. **Release integrity metadata stays separate from `user_data` and `hardware_catalog`.** Release SBOMs describe shipped product/runtime artifacts and align with `software_catalog` licensing/provenance rules (`release_integrity`). They must **never** carry `tenant_id`, `device_id`, `user_id`, `subject_id`, `unit_serial`, `serial_number`, `raw_value`, raw observation payloads, or credential fields at any nesting depth (`collection_boundary_violation`).
2. **Passive discovery vs. compute execution separation.** Each shipped package records its `capability_boundary` (`passive_discovery`, `control_plane`, `compute_opt_in`, or `build_time`), preserving the boundary between passive inventory collectors and optional opt-in compute execution artifacts.
3. **Explicit unverified and unknown fields.** Unknown or unverified licenses and suppliers are never guessed or silently defaulted. Packages lacking verified SPDX license evidence must record `declared` / `concluded = "NOASSERTION"`, `status = "unknown"` (or `"unverified"` / `"conflicting"`), a non-empty `unknown_reason`, and list `"license.concluded"` in `evidence.unverified_fields`.
4. **Preserved source manifest lineage.** Every entry retains `evidence.source_manifest`, `evidence.source_record_id`, and `evidence.retrieval_date` so normalized SBOM rows remain traceable back to exact lockfiles and release manifests.

## 2. Agreed Schema Profile, Ordering, Identifiers, and Evidence Metadata (`UAD-E16-WP17-T01-ST01`)

Every generated release SBOM conforms to:

- `schema_profile`: `"uad-sbom-spdx-2.3-v1"`
- `schema_version`: `"1.0.0"`
- `policy_version`: `"e16-wp17-v1"`
- `reproducibility_mode`: `"deterministic_canonical_json"`

### Deterministic Generation & Multi-Runtime Identity Rules

1. **Pinned build timestamp (`source_date_epoch`).** Wall-clock timestamps and random UUIDs are prohibited. `release.build_timestamp_utc` and `sbom_id` derive deterministically from `source_date_epoch`, `release_id`, `artifact_digest`, `policy_version`, and `manifest_digest`.
2. **Collision-free runtime-qualified `bom_ref`.** Package identifiers use `pkg:<ecosystem>/<name>@<version>?runtime=<runtime_id>&sha256=<short12>`. Two shipped runtimes carrying the **same package name at different versions** (for example `uad-shared-codec-example@1.2.0` in `runtime-collector-py312` and `uad-shared-codec-example@2.0.1` in `runtime-api-py312`) always emit distinct SBOM entries with separate `bom_ref`, `purl`, `version`, `runtime_id`, and `hashes`.
3. **Canonical ordering.**
   - `packages` are sorted strictly by `(name.lower(), version, runtime_id, ecosystem, bom_ref)`.
   - `dependency_graph` edges are sorted strictly by `(parent_bom_ref, child_bom_ref, relationship)`.
   - JSON serialization uses `sort_keys=True`, ASCII-safe canonical separators, and sorted `unverified_fields` / `source_manifests` lists so repeated runs over fixed inputs produce byte-for-byte identical output.

### Normative Package Entry Schema (`sbom-schema-fields`)

<!-- BEGIN sbom-schema-fields -->
| Field | Type / Constraint | Required | Purpose |
| --- | --- | --- | --- |
| `bom_ref` | `Unique URI string` | `true` | Collision-free identifier binding ecosystem, name, version, runtime_id, and sha256 prefix |
| `purl` | `Package URL string` | `true` | Canonical pkg:<ecosystem>/<name>@<version> package identity |
| `name` | `Non-empty string` | `true` | Artifact or package name |
| `version` | `Non-empty string` | `true` | Exact shipped package version |
| `ecosystem` | `Allowed ecosystem enum` | `true` | Package ecosystem (uad-first-party, pypi, system-lib, oci-layer, npm, go) |
| `runtime_id` | `Non-empty string` | `true` | Target shipped runtime distinguishing same-name packages across runtimes |
| `shipped_artifact_path` | `Non-empty relative path` | `true` | Exact path of the shipped artifact inside the release bundle |
| `hashes` | `Object with sha256:<64hex>` | `true` | Cryptographic artifact hash(es) bound to the shipped binary or archive |
| `scope` | `required \| optional \| build_only \| dev_excluded` | `true` | Dependency inclusion scope in the shipped release |
| `capability_boundary` | `passive_discovery \| control_plane \| compute_opt_in \| build_time` | `true` | Enforces separation of passive discovery from opt-in compute execution |
| `supplier` | `{name, kind, source_url, verified}` | `true` | Originating supplier identity and verification status |
| `license` | `{declared, concluded, status, unknown_reason}` | `true` | SPDX expression or explicit NOASSERTION with unknown_reason |
| `evidence` | `{source_manifest, source_record_id, retrieval_date, unverified_fields}` | `true` | Source manifest lineage and explicit unverified field list |
<!-- END sbom-schema-fields -->

## 3. Artifact Binding, Completeness, and Provenance Verification (`UAD-E16-WP17-T01-ST02`)

`verify_sbom_provenance(sbom, expected_manifest=..., expected_release_digest=..., release_artifact_bytes=..., expected_policy_version=...)` binds each SBOM to:

1. **Release artifact digest**: `release_artifact.artifact_digest == provenance_binding.release_digest == expected_release_digest == sha256(release_artifact_bytes)`.
2. **Policy version**: `sbom.policy_version == provenance_binding.policy_version == expected_policy_version`.
3. **Manifest & dependency graph digests**: `provenance_binding.manifest_digest`, `provenance_binding.dependency_graph_digest`, and recomputed `provenance_binding.sbom_canonical_sha256` must match without tampering.
4. **Completeness against packaged dependency graph**: every package in `expected_manifest` must exist in `sbom.packages` with matching `(ecosystem, name, version, runtime_id, hashes.sha256, scope, shipped_artifact_path)`, every packaged dependency edge must be present with zero dangling `bom_ref` endpoints, and no unmanifested packages may appear.
5. **Release license gate distinction**: schema round-trip and provenance verification accept explicit unknown licenses (`status = "unknown"`, `concluded = "NOASSERTION"`), while reporting `license_gate_status = "blocked_unknown_or_conflicting_license"` so `gate_release_sbom_and_license` blocks release promotion until unknown/conflicting licenses are resolved.

### Fail-Closed Provenance Failure Codes (`provenance-failure-codes`)

<!-- BEGIN provenance-failure-codes -->
| Failure Code | Fail Closed | Trigger Condition |
| --- | --- | --- |
| `schema_validation_failed` | `true` | SBOM document violates uad-sbom-spdx-2.3-v1 schema, ordering, or explicit unknown-license rules |
| `collection_boundary_violation` | `true` | SBOM or inventory contains forbidden tenant_id, device_id, user_id, unit_serial, raw_value, or secret keys |
| `release_digest_mismatch` | `true` | provenance_binding.release_digest or release_artifact.artifact_digest differs from expected release digest |
| `artifact_bytes_digest_mismatch` | `true` | SHA-256 of supplied release artifact bytes does not match recorded artifact_digest |
| `policy_version_mismatch` | `true` | SBOM or provenance_binding policy_version is missing or differs from expected active policy version |
| `sbom_canonical_digest_mismatch` | `true` | Recomputed canonical SBOM SHA-256 differs from provenance_binding.sbom_canonical_sha256 |
| `manifest_digest_mismatch` | `true` | provenance_binding.manifest_digest does not match canonical digest of expected packaged manifest |
| `dependency_graph_digest_mismatch` | `true` | provenance_binding.dependency_graph_digest does not match expected packaged dependency graph |
| `missing_packaged_dependency` | `true` | A packaged dependency present in expected_manifest is omitted from sbom.packages |
| `unexpected_sbom_package` | `true` | An extra package in sbom.packages is absent from the authoritative packaged manifest |
| `package_digest_mismatch` | `true` | Recorded package hashes.sha256 disagrees with expected packaged manifest hash |
| `package_version_or_runtime_mismatch` | `true` | Recorded package scope or shipped_artifact_path disagrees with expected packaged manifest |
| `missing_dependency_edge` | `true` | An edge in the packaged dependency graph is omitted from sbom.dependency_graph |
| `dangling_dependency_edge` | `true` | A dependency_graph edge references a parent_bom_ref or child_bom_ref absent from sbom.packages |
<!-- END provenance-failure-codes -->

## 4. Doc-Sync Guarantee and Verification

`docs/security/test_e16_wp17_specify_reproducible_sbom_for_release_outputs.py` parses both marker-delimited tables (`sbom-schema-fields` in §2 and `provenance-failure-codes` in §3) and asserts exact alignment with `tests/fixtures/security/sbom.json`.

```text
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=packages /tmp/uad-pytest-venv/bin/pytest -p no:cacheprovider -q docs/security/test_e16_wp17_specify_reproducible_sbom_for_release_outputs.py
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=packages /tmp/uad-pytest-venv/bin/pytest -p no:cacheprovider -q tests/contracts/test_e16_wp17_st01_generate_normalized_inventory.py
PYTHONDONTWRITEBYTECODE=1 python3 -B scripts/validation/validate_artifacts.py
git diff --check 8443e67e375dee81a87983988b9f44c2b9a4bc8d...HEAD
python3 -B /tmp/uad-preflight-audit.py /Users/adalsteinnhelgason/Projects/uad-pr-wt/b100-1219 8443e67e375dee81a87983988b9f44c2b9a4bc8d
```

## 5. Normalized Inventory Scenario Matrix (`UAD-E16-WP17-T01-ST01`)

- **Sub-issue:** [#1247](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1247)
- **ST01 fixture block:** `st01_normalized_inventory_cases` in [`tests/fixtures/security/sbom.json`](../../tests/fixtures/security/sbom.json)
- **ST01 contract test suite:** [`tests/contracts/test_e16_wp17_st01_generate_normalized_inventory.py`](../../tests/contracts/test_e16_wp17_st01_generate_normalized_inventory.py)

Every ST01 scenario in `st01_normalized_inventory_cases.scenarios` verifies deterministic canonical generation under `uad-sbom-spdx-2.3-v1`, runtime-qualified `bom_ref` uniqueness across same-name packages, JSON round-trip schema validation including explicit unknown/unverified/conflicting licenses, and fail-closed rejection of collection boundary leaks and schema tampering:

<!-- BEGIN st01-normalized-inventory-matrix -->
| Case ID | Kind | Valid | Failure Code |
| --- | --- | --- | --- |
| `st01_pos_golden_multi_runtime_unknown_license` | `positive` | `true` | `none` |
| `st01_pos_shuffled_inventory_deterministic_canonical_output` | `positive` | `true` | `none` |
| `st01_pos_three_runtimes_and_conflicting_unverified_licenses` | `positive` | `true` | `none` |
| `st01_pos_same_version_across_two_runtimes_distinct_bom_ref` | `positive` | `true` | `none` |
| `st01_pos_derived_artifact_digest_from_synthetic_payload` | `positive` | `true` | `none` |
| `st01_neg_unknown_license_claims_concluded_mit` | `negative_control` | `false` | `schema_validation_failed` |
| `st01_neg_unknown_license_missing_reason` | `negative_control` | `false` | `schema_validation_failed` |
| `st01_neg_unknown_license_missing_unverified_field` | `negative_control` | `false` | `schema_validation_failed` |
| `st01_neg_spdx_verified_uses_noassertion` | `negative_control` | `false` | `schema_validation_failed` |
| `st01_neg_unverified_supplier_missing_unverified_field` | `negative_control` | `false` | `schema_validation_failed` |
| `st01_neg_duplicate_package_bom_ref_in_inventory` | `negative_control` | `false` | `schema_validation_failed` |
| `st01_neg_unsorted_packages_in_sbom` | `negative_control` | `false` | `schema_validation_failed` |
| `st01_neg_unsorted_dependency_graph_in_sbom` | `negative_control` | `false` | `schema_validation_failed` |
| `st01_neg_unsupported_schema_profile` | `negative_control` | `false` | `schema_validation_failed` |
| `st01_neg_empty_policy_version` | `negative_control` | `false` | `policy_version_mismatch` |
| `st01_neg_collection_boundary_tenant_id_in_inventory` | `negative_control` | `false` | `collection_boundary_violation` |
| `st01_neg_collection_boundary_unit_serial_in_sbom` | `negative_control` | `false` | `collection_boundary_violation` |
| `st01_neg_collection_boundary_secret_key_in_inventory` | `negative_control` | `false` | `collection_boundary_violation` |
| `st01_neg_dangling_dependency_edge_in_sbom` | `negative_control` | `false` | `schema_validation_failed` |
| `st01_neg_invalid_ecosystem_and_capability_boundary` | `negative_control` | `false` | `schema_validation_failed` |
<!-- END st01-normalized-inventory-matrix -->
