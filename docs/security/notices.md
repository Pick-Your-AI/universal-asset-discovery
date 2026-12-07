# Third-Party Release Notices (`UAD-E16-WP20-T01`)

- **Issue:** [#1222](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1222) (`UAD-E16-WP20-T01`)
- **Parent:** [#1206](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1206) (`UAD-E16-WP20`)
- **Subtasks:** [#1253](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1253) (`UAD-E16-WP20-T01-ST01` — define notice selection rules), [#1254](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1254) (`UAD-E16-WP20-T01-ST02` — verify notices in packaged artifacts)
- **Fixture:** [`tests/fixtures/security/notices.json`](../../tests/fixtures/security/notices.json) (synthetic only; zero real PII, device serials, or credentials)
- **Contract implementation & tests:** [`e16_wp20_assemble_third_party_release_notices.py`](e16_wp20_assemble_third_party_release_notices.py), [`test_e16_wp20_assemble_third_party_release_notices.py`](test_e16_wp20_assemble_third_party_release_notices.py), [`test_e16_wp20_st01_define_notice_selection_rules.py`](../../tests/contracts/test_e16_wp20_st01_define_notice_selection_rules.py)
- **Grounding:** [Three independent collections](../architecture/three-collections.md), [Security architecture](architecture.md), [License compatibility intake](licenses.md), [Upstream attribution binding](attribution.md), [Reproducible release SBOM](sbom.md), [Upstream integration and licensing review](../../third-party/notices/upstream-review.md)

## 1. Architectural Invariants and Three-Collection Isolation

1. **Notice records consume only `software_catalog` and `release_integrity` metadata.** Authorized inventory entries, concluded license clearances, verified attribution records, and exact notice texts belong strictly to `software_catalog` (`source_collection = "software_catalog"`). Unit-specific `user_data` or `hardware_catalog` fields (`tenant_id`, `device_id`, `device_uuid`, `installation_id`, `installed_at`, `user_id`, `subject_id`, `serial_number`, `unit_serial`, `cpid`, `host_cpid`, `raw_value`, `raw_payload`) and secret keys are rejected fail closed at any nesting depth (`collection_boundary_violation`).
2. **Passive discovery vs. explicit compute opt-in.** Notice selection and artifact verification run strictly in `execution_mode = "passive_metadata_only"`. Optional compute execution packages (`compute_opt_in_optional`) are excluded unless shipped with explicit `compute_opt_in_enabled = true` (`compute_opt_in_required`).
3. **Preserved source lineage and explicit unverified fields.** Every assembled notice entry preserves `source_license_ref`, `source_attribution_ref`, `source_revision`, `license_text_ref`, and `license_text_digest`. Any non-empty `unverified_fields`, unapproved/hold/unknown license conclusion, unverified attribution status, mutable source revision, or missing copyright/notice text blocks the notice check fail closed.
4. **Once per scoped release without collapsing version-specific obligations.** Within a scoped release, identical `(component_id, version)` occurrences across multiple runtimes (for example `runtime-collector-py312` and `runtime-api-py312`) are deduplicated to appear once in `NOTICE.txt` and `notices/index.json` while preserving `shipped_in_runtimes`. Distinct versions of the same component (for example `1.2.0` vs. `2.0.0`) retain separate notice entries, attachment files, and SHA-256 digests so version-specific obligations are never collapsed.

## 2. Notice Selection Rules (`UAD-E16-WP20-T01-ST01`)

Notice generation separates distributed runtime components from unshipped developer, build-time, and clean-room API-boundary packages. Comparing a developer manifest against a runtime manifest must yield identical runtime notice outputs while rejecting any `dev_only` or `build_only` leak into packaged notices.

<!-- BEGIN notice-selection-rules -->
| Distribution Scope | Shipped In Release | Notice Obligation | Included In Runtime Notices | Rule Rationale |
| --- | --- | --- | --- | --- |
| `bundled_runtime` | `true` | `required` | `true` | Bundled third-party runtime artifacts require exact license and copyright notices per shipped version |
| `referenced_runtime` | `true` | `required \| attribution_only` | `true` | Referenced runtime libraries shipped or linked in the release manifest require attribution/notice inclusion |
| `compute_opt_in_optional` | `true` | `required` | `true` | Included only when explicitly shipped with compute_opt_in_enabled=true; blocked otherwise |
| `api_boundary_only` | `false` | `none` | `false` | Clean-room API boundary targets are not shipped and do not enter runtime notice bundles |
| `dev_only` | `false` | `none` | `false` | Developer-only unshipped packages must never appear in runtime notice dependencies |
| `build_only` | `false` | `none` | `false` | Build-time tooling not packaged in the release artifact is excluded from runtime notices |
| `first_party_original` | `false` | `none` | `false` | Original UAD first-party modules do not create third-party notice obligations |
<!-- END notice-selection-rules -->

## 3. Synthetic Release Notice Catalog (`UAD-E16-WP20-T01`)

The synthetic release `rel-synth-uad-2026-12-0` (`2026.12.0-synth`) demonstrates:

- Deduplication of `synth-json-codec@1.2.0` across `runtime-collector-py312` and `runtime-api-py312` into a single notice entry;
- Distinct notice retention for two shipped versions of the same package (`synth-json-codec@1.2.0` MIT vs. `synth-json-codec@2.0.0` Apache-2.0);
- Inclusion of a referenced runtime library (`synth-tls-shim@3.1.0` BSD-3-Clause);
- Exclusion of developer-only (`synth-dev-linter`), build-only (`synth-build-packager`), and clean-room API-boundary (`synth-boinc-api-boundary`) packages.

<!-- BEGIN demo-release-notices -->
| Component ID | Version | Distribution Scope | License (SPDX) | Included In Notices | Notice Attachment Path |
| --- | --- | --- | --- | --- | --- |
| `synth-json-codec` | `1.2.0` | `bundled_runtime` | `MIT` | `true` | `notices/synth-json-codec/1.2.0/NOTICE.txt` |
| `synth-json-codec` | `2.0.0` | `bundled_runtime` | `Apache-2.0` | `true` | `notices/synth-json-codec/2.0.0/NOTICE.txt` |
| `synth-tls-shim` | `3.1.0` | `referenced_runtime` | `BSD-3-Clause` | `true` | `notices/synth-tls-shim/3.1.0/NOTICE.txt` |
| `synth-dev-linter` | `0.8.0` | `dev_only` | `MIT` | `false` | `excluded` |
| `synth-build-packager` | `1.1.0` | `build_only` | `ISC` | `false` | `excluded` |
| `synth-boinc-api-boundary` | `1.0.0` | `api_boundary_only` | `GPL-3.0-only` | `false` | `excluded` |
<!-- END demo-release-notices -->

## 4. Packaged Artifact Layout, Checksum Binding & Failure Codes (`UAD-E16-WP20-T01-ST02`)

Every packaged release artifact places third-party notice materials in a deterministic layout:

- `NOTICE.txt`: canonical aggregated human-readable notices ordered by `(component_id.lower(), version)`.
- `notices/index.json`: canonical JSON index listing every included `(component_id, version)`, license SPDX, immutable source revision, copyright text, attachment path, SHA-256 digest, shipped runtimes, and excluded unshipped keys.
- `notices/<component_id>/<version>/NOTICE.txt`: per-component/per-version exact applicable notice attachment so distinct versions never collide.
- `release-evidence.json`: release evidence binding `release_artifact_digest`, `notice_bundle_sha256`, `notice_index_sha256`, `included_component_keys`, and `attachment_digests`.

`safe_unpack_release_archive` unpacks packaged release archives locally while rejecting path traversal (`..`), absolute paths, backslashes, symlinks, duplicate entries, and oversized archives. `verify_unpacked_release_notices` verifies every unpacked notice attachment text and SHA-256 digest against `notices/index.json` and `release-evidence.json`.

<!-- BEGIN notice-failure-codes -->
| Reason Code | Blocks Release | Trigger Condition |
| --- | --- | --- |
| `invalid_notice_schema` | `true` | Required release metadata, component key, or schema field is missing or malformed |
| `collection_boundary_violation` | `true` | Payload leaves software_catalog or contains tenant_id, device_id, unit_serial, or secret keys |
| `compute_opt_in_required` | `true` | Execution mode leaves passive_metadata_only or compute_opt_in_optional ships without opt-in |
| `invalid_distribution_scope` | `true` | Component declares an unrecognized distribution_scope outside the selection table |
| `dev_package_leak` | `true` | A dev_only, build_only, or unshipped package is marked shipped or appears in runtime notices/index |
| `missing_license_evidence` | `true` | Distributed component with a notice obligation lacks an authorized license record |
| `unapproved_or_unknown_license` | `true` | License record is not cleared, concludes unknown/NOASSERTION, or lacks license_text_present |
| `missing_attribution_evidence` | `true` | Distributed component lacks a verified attribution record |
| `unverified_evidence_fields` | `true` | License or attribution record retains non-empty unverified_fields |
| `non_immutable_source_revision` | `true` | Attribution source_revision uses a mutable branch/tag instead of commit SHA or digest |
| `missing_copyright_text` | `true` | Attribution record omits retained_copyright_text |
| `missing_license_text_reference` | `true` | License or attribution record omits license_text_ref or valid license_text_digest |
| `missing_notice_text` | `true` | Exact applicable notice_text is missing or blank for a notice-bearing component |
| `notice_digest_mismatch` | `true` | Normalized notice_text SHA-256 differs from expected_sha256 |
| `missing_source_lineage` | `true` | source_license_ref or source_attribution_ref lineage is missing |
| `conflicting_notice_obligation` | `true` | Duplicate component@version records disagree on license, text ref, or distribution scope |
| `unsafe_archive_member` | `true` | Release archive contains path traversal, absolute path, backslash, duplicate, or symlink |
| `archive_limit_exceeded` | `true` | Release archive exceeds bounded member count or uncompressed byte ceiling |
| `missing_notice_attachment` | `true` | Unpacked release omits NOTICE.txt, notices/index.json, release-evidence.json, or a versioned attachment |
| `unexpected_notice_attachment` | `true` | Unpacked notices/ directory contains an unindexed or unbound attachment file |
| `bundle_digest_mismatch` | `true` | Unpacked NOTICE.txt digest or content disagrees with release-evidence.json or attachments |
| `index_digest_mismatch` | `true` | Unpacked notices/index.json or release-evidence.json disagrees with expected release evidence |
| `attachment_digest_mismatch` | `true` | Unpacked per-version notice attachment text or SHA-256 differs from bound digest |
<!-- END notice-failure-codes -->

## 5. Doc-Sync Guarantee and Verification

`docs/security/test_e16_wp20_assemble_third_party_release_notices.py` parses all three marker-delimited tables (`notice-selection-rules` in §2, `demo-release-notices` in §3, and `notice-failure-codes` in §4) and verifies exact alignment with `tests/fixtures/security/notices.json` and `NoticeErrorCode`.

```text
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=packages /tmp/uad-pytest-venv/bin/pytest -p no:cacheprovider -q docs/security/test_e16_wp20_assemble_third_party_release_notices.py
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=packages /tmp/uad-pytest-venv/bin/pytest -p no:cacheprovider -q tests/contracts/test_e16_wp20_st01_define_notice_selection_rules.py
PYTHONDONTWRITEBYTECODE=1 python3 -B scripts/validation/validate_artifacts.py
git diff --check 7145f686f02d5e82da9795bac446226d3c73efa3...HEAD
python3 -B /tmp/uad-preflight-audit.py /Users/adalsteinnhelgason/Projects/uad-pr-wt/b100-1222 7145f686f02d5e82da9795bac446226d3c73efa3
```

## 6. Notice Selection Rule Scenario Matrix (`UAD-E16-WP20-T01-ST01`)

- **Sub-issue:** [#1253](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1253)
- **ST01 fixture block:** `st01_notice_selection_cases` in [`tests/fixtures/security/notices.json`](../../tests/fixtures/security/notices.json)
- **ST01 contract test suite:** [`tests/contracts/test_e16_wp20_st01_define_notice_selection_rules.py`](../../tests/contracts/test_e16_wp20_st01_define_notice_selection_rules.py)

Every distributed component must record its required `source_license_ref`, `source_attribution_ref`, `license_text_ref`, and `license_text_digest` while keeping `dev_only`, `build_only`, `api_boundary_only`, `first_party_original`, and unshipped `compute_opt_in_optional` packages excluded from runtime notice dependencies.

<!-- BEGIN st01-component-selection-matrix -->
| Case ID | Kind | Distribution Scope | Status | Included In Notices | Error Code |
| --- | --- | --- | --- | --- | --- |
| `st01_sel_pos_bundled_runtime_required` | `positive` | `bundled_runtime` | `evaluated` | `true` | `none` |
| `st01_sel_pos_referenced_runtime_attribution_only` | `positive` | `referenced_runtime` | `evaluated` | `true` | `none` |
| `st01_sel_pos_compute_opt_in_enabled` | `positive` | `compute_opt_in_optional` | `evaluated` | `true` | `none` |
| `st01_sel_excl_compute_opt_in_not_shipped` | `positive` | `compute_opt_in_optional` | `evaluated` | `false` | `none` |
| `st01_sel_excl_dev_only_unshipped` | `positive` | `dev_only` | `evaluated` | `false` | `none` |
| `st01_sel_excl_build_only_unshipped` | `positive` | `build_only` | `evaluated` | `false` | `none` |
| `st01_sel_excl_api_boundary_only` | `positive` | `api_boundary_only` | `evaluated` | `false` | `none` |
| `st01_sel_excl_first_party_original` | `positive` | `first_party_original` | `evaluated` | `false` | `none` |
| `st01_sel_excl_runtime_not_shipped` | `positive` | `referenced_runtime` | `evaluated` | `false` | `none` |
| `st01_sel_excl_shipped_no_obligation` | `positive` | `bundled_runtime` | `evaluated` | `false` | `none` |
| `st01_sel_neg_dev_only_marked_shipped` | `negative_control` | `dev_only` | `rejected` | `n/a` | `dev_package_leak` |
| `st01_sel_neg_dev_only_force_included` | `negative_control` | `dev_only` | `rejected` | `n/a` | `dev_package_leak` |
| `st01_sel_neg_build_only_marked_shipped` | `negative_control` | `build_only` | `rejected` | `n/a` | `dev_package_leak` |
| `st01_sel_neg_api_boundary_marked_shipped` | `negative_control` | `api_boundary_only` | `rejected` | `n/a` | `dev_package_leak` |
| `st01_sel_neg_first_party_marked_shipped` | `negative_control` | `first_party_original` | `rejected` | `n/a` | `dev_package_leak` |
| `st01_sel_neg_compute_opt_in_without_consent` | `negative_control` | `compute_opt_in_optional` | `rejected` | `n/a` | `compute_opt_in_required` |
| `st01_sel_neg_unknown_distribution_scope` | `negative_control` | `unclassified_runtime_scope` | `rejected` | `n/a` | `invalid_distribution_scope` |
| `st01_sel_neg_invalid_notice_obligation` | `negative_control` | `bundled_runtime` | `rejected` | `n/a` | `invalid_notice_schema` |
| `st01_sel_neg_non_boolean_shipped_flag` | `negative_control` | `bundled_runtime` | `rejected` | `n/a` | `invalid_notice_schema` |
| `st01_sel_neg_collection_boundary_user_data` | `negative_control` | `bundled_runtime` | `rejected` | `n/a` | `collection_boundary_violation` |
| `st01_sel_neg_nested_hardware_identifier` | `negative_control` | `bundled_runtime` | `rejected` | `n/a` | `collection_boundary_violation` |
| `st01_sel_neg_compute_active_execution_mode` | `negative_control` | `bundled_runtime` | `rejected` | `n/a` | `compute_opt_in_required` |
<!-- END st01-component-selection-matrix -->

<!-- BEGIN st01-manifest-comparison-matrix -->
| Case ID | Kind | Identical Scope | Status | Error Code |
| --- | --- | --- | --- | --- |
| `st01_cmp_pos_baseline_dev_vs_runtime_identical` | `positive` | `true` | `matched` | `none` |
| `st01_cmp_pos_referenced_attribution_only_included` | `positive` | `true` | `matched` | `none` |
| `st01_cmp_pos_compute_opt_in_enabled_included` | `positive` | `true` | `matched` | `none` |
| `st01_cmp_neg_dev_only_in_runtime_manifest` | `negative_control` | `false` | `rejected` | `dev_package_leak` |
| `st01_cmp_neg_dev_only_shipped_in_runtime_manifest` | `negative_control` | `false` | `rejected` | `dev_package_leak` |
| `st01_cmp_neg_compute_opt_in_shipped_without_consent` | `negative_control` | `false` | `rejected` | `compute_opt_in_required` |
| `st01_cmp_neg_missing_license_reference_for_distributed_component` | `negative_control` | `false` | `rejected` | `missing_license_evidence` |
<!-- END st01-manifest-comparison-matrix -->
