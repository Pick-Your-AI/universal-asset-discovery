# Upstream Attribution Binding and Drift Verification (`UAD-E16-WP19-T01`)

- **Issue:** [#1221](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1221) (`UAD-E16-WP19-T01`)
- **Parent:** [#1205](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1205) (`UAD-E16-WP19`)
- **Subtasks:** [#1251](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1251) (`UAD-E16-WP19-T01-ST01` — create attribution records), [#1252](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1252) (`UAD-E16-WP19-T01-ST02` — check drift and omissions)
- **Fixture:** [`tests/fixtures/security/attribution.json`](../../tests/fixtures/security/attribution.json) (synthetic only; zero real PII, device serials, or credentials)
- **Contract implementation & tests:** [`e16_wp19_bind_upstream_attribution_to_exact_source.py`](e16_wp19_bind_upstream_attribution_to_exact_source.py), [`test_e16_wp19_bind_upstream_attribution_to_exact_source.py`](test_e16_wp19_bind_upstream_attribution_to_exact_source.py)
- **Grounding:** [Three independent collections](../architecture/three-collections.md), [Security architecture](architecture.md), [Third-party overview](../../third-party/README.md), [Upstream integration and licensing review](../../third-party/notices/upstream-review.md)

## 1. Architectural Invariants and Three-Collection Isolation

1. **Attribution records belong to `software_catalog`.** Upstream component identity, immutable source revisions, authorship, retained copyright notices, license text references, and local derivative descriptions belong exclusively in `software_catalog` (`source_collection = "software_catalog"`). Attribution records never store `user_data` identifiers (`tenant_id`, `device_id`, `installation_id`, `installed_at`, `serial_number`, `unit_serial`, `cpid`) or `hardware_catalog` physical unit records, and never include credentials or key material.
2. **Primary origin or documented multi-origin lineage.** Every vendored artifact or source derivative must map either to one primary immutable origin (`lineage_kind = "single_origin"`) or to a documented multi-origin lineage (`lineage_kind = "multi_origin"` with at least two explicit origin entries detailing each origin's role, immutable revision, authorship, retained copyright text, pinned license text reference, and upstream digest).
3. **Preserved source lineage and explicit unverified fields.** Upstream source digests, pinned revisions, copied paths, and local modification summaries are preserved alongside vendored digests without overwriting raw lineage. Any unverified field must remain explicitly listed in `unverified_fields`, and a record may hold `verification_status = "verified"` only when `unverified_fields` is empty and a matching `review_record` confirms the current `recorded_vendored_digest`.
4. **Passive metadata inspection only.** Attribution validation and drift detection operate strictly in `execution_mode = "passive_metadata_only"`, inspecting metadata and canonical text digests without executing vendored code or triggering compute participation (which requires a separate explicit opt-in).

## 2. Attribution Record Schema and Origin Lineage (`UAD-E16-WP19-T01`, `UAD-E16-WP19-T01-ST01`)

Every attribution record conforms to `schema_version = "1.0.0"`, `source_collection = "software_catalog"`, and `execution_mode = "passive_metadata_only"`:

<!-- BEGIN attribution-fields -->
| Field | Level | Requirement | Constraint / Format | Purpose |
| --- | --- | --- | --- | --- |
| `component_id` | `record` | `required` | Non-empty stable slug | Unique identifier for the vendored component or derivative |
| `component_name` | `record` | `required` | Non-empty human/package name | Canonical upstream component title |
| `source_collection` | `record` | `required` | Fixed `"software_catalog"` | Enforces three-collection isolation boundary |
| `execution_mode` | `record` | `required` | Fixed `"passive_metadata_only"` | Enforces passive metadata inspection separate from compute opt-in |
| `lineage_kind` | `record` | `required` | `single_origin \| multi_origin` | Distinguishes single upstream origin from combined multi-origin lineage |
| `modification_status` | `record` | `required` | `verbatim \| modified_derivative \| multi_origin_derivative` | Tracks whether local code is unmodified or locally modified |
| `origins` | `record` | `required` | List (`1` for `single_origin`; `>= 2` for `multi_origin`) | Immutable upstream origin entries with exact revisions and license refs |
| `copied_paths` | `record` | `required` | Non-empty sorted list of relative POSIX paths | Exact local paths bound to the attribution record |
| `changed_files` | `record` | `conditional` | Empty for `verbatim`; non-empty `{path, change_summary, diff_digest, retained_copyright_text}` for derivatives | Documents every locally altered or combined file |
| `local_modifications` | `record` | `required` | `"none"` for `verbatim`; non-empty modification description for derivatives | Human-readable record of local adaptations |
| `recorded_vendored_digest` | `record` | `required` | Canonical `sha256:<64-hex>` over sorted `(path, text)` entries | Integrity anchor detecting late edits or drift |
| `verification_status` | `record` | `required` | `verified \| unverified \| invalidated_pending_review` | Explicit verification state; drift transitions evidence to invalidated |
| `unverified_fields` | `record` | `required` | List of field names (must be empty when `verified`) | Keeps unverified metadata explicit rather than silently approved |
| `review_record` | `record` | `conditional` | `{reviewer, reviewed_at, review_decision, reviewed_digest}` required when `verified` | Binds human/automated review approval to an exact digest |
| `origin_id` | `origin` | `required` | Non-empty stable slug | Identifies each origin within single or multi-origin lineage |
| `origin_role` | `origin` | `required` | `primary \| contributing` | Clarifies primary vs contributing origin role |
| `upstream_repo_url` | `origin` | `required` | Non-empty HTTPS/VCS reference | Exact upstream repository or archive locator |
| `source_revision` | `origin` | `required` | 40-hex commit SHA, 64-hex digest, or `sha256:<64-hex>` | Immutable upstream pin (mutable branches/tags rejected) |
| `upstream_path` | `origin` | `required` | Non-empty relative upstream path | Exact path within the upstream revision |
| `authorship` | `origin` | `required` | Non-empty author/maintainer string | Recorded upstream authorship |
| `retained_copyright_text` | `origin` | `required` | Non-empty verbatim copyright notice | Preserved copyright notice required for attribution |
| `license_spdx` | `origin` | `required` | Non-empty SPDX license identifier or expression | Declared upstream license identifier |
| `license_text_ref` | `origin` | `required` | Pinned upstream or local license text reference | Exact reference to applicable license text |
| `license_text_digest` | `origin` | `required` | Canonical `sha256:<64-hex>` | Integrity digest of the referenced license text |
| `upstream_source_digest` | `origin` | `required` | Canonical `sha256:<64-hex>` | Digest of the exact pinned upstream source prior to local edits |
<!-- END attribution-fields -->

### Synthetic Demo Attribution Catalog (`UAD-E16-WP19-T01-ST01`)

Three synthetic demo entries demonstrate verbatim single-origin attribution, a modified single-origin derivative, and a documented multi-origin derivative:

<!-- BEGIN demo-attribution-catalog -->
| Component ID | Component Name | Lineage Kind | Modification Status | Origin Count | Changed File Count | Verification Status |
| --- | --- | --- | --- | --- | --- | --- |
| `synth-parser-verbatim` | `Synthetic Token Parser` | `single_origin` | `verbatim` | `1` | `0` | `verified` |
| `synth-telemetry-derivative` | `Synthetic Telemetry Mapper` | `single_origin` | `modified_derivative` | `1` | `1` | `verified` |
| `synth-bridge-multi-origin` | `Synthetic Bridge Codec` | `multi_origin` | `multi_origin_derivative` | `2` | `1` | `verified` |
<!-- END demo-attribution-catalog -->

## 3. Drift Detection, Pin/Path Tracking, and Omission Rules (`UAD-E16-WP19-T01-ST02`)

1. **Canonical digest calculation.** `compute_vendored_digest` normalizes line endings (`\r\n` / `\r` -> `\n`), sorts copied paths lexicographically, and hashes `<path>\0<normalized_utf8_text>\0` pairs with SHA-256 (`sha256:<64-hex>`). Path traversal (`..`) or absolute paths are rejected fail-closed.
2. **Late drift invalidates evidence until reviewed.** Comparing an artificial vendored text (including an isolated one-line edit) against `recorded_vendored_digest` and `review_record.reviewed_digest` immediately raises `digest_drift_detected` and transitions effective evidence to `invalidated_pending_review` (`evidence_valid = false`, `requires_review = true`) until the attribution record and `review_record` are updated for the new digest.
3. **Tracked pin and copied path enforcement.** Whenever a tracked upstream pin (`source_revision`) or tracked copied path set (`copied_paths`) changes without updating the attribution record, the checker reports `source_pin_drift_detected` or `copied_path_drift_detected` and invalidates evidence until reviewed.

<!-- BEGIN failure-codes -->
| Reason Code | Disposition | Invalidates Evidence | Trigger Condition |
| --- | --- | --- | --- |
| `missing_required_field` | `rejected` | `true` | Required component, origin, authorship, or metadata field is missing or blank |
| `non_immutable_source_revision` | `rejected` | `true` | Origin `source_revision` uses a mutable branch/tag instead of an immutable commit SHA or digest |
| `missing_copyright_retention` | `rejected` | `true` | Origin or modified file omits `retained_copyright_text` |
| `missing_license_text_reference` | `rejected` | `true` | Origin omits `license_spdx`, `license_text_ref`, or valid `license_text_digest` |
| `incomplete_multi_origin_lineage` | `rejected` | `true` | `multi_origin` record defines fewer than two origins or omits `origin_role` |
| `verbatim_modification_mismatch` | `rejected` | `true` | `verbatim` entry declares `changed_files`, non-`"none"` modifications, or `recorded_vendored_digest != upstream_source_digest` |
| `missing_modification_details` | `rejected` | `true` | `modified_derivative` or `multi_origin_derivative` omits `changed_files`, `local_modifications`, or valid `diff_digest` |
| `digest_drift_detected` | `invalidated` | `true` | Computed digest of current vendored text differs from `recorded_vendored_digest` or `reviewed_digest` |
| `source_pin_drift_detected` | `invalidated` | `true` | Tracked upstream source pin changed without updating the attribution record |
| `copied_path_drift_detected` | `invalidated` | `true` | Tracked copied paths were added, removed, or renamed without updating `copied_paths` |
| `unverified_fields_claim_conflict` | `rejected` | `true` | Record claims `verification_status == "verified"` while `unverified_fields` is non-empty or `review_record` is missing/unapproved |
| `collection_boundary_violation` | `rejected` | `true` | Record leaves `software_catalog` or includes forbidden `user_data`, unit serial, or secret keys |
| `compute_opt_in_required` | `rejected` | `true` | Attribution checker invoked outside `passive_metadata_only` execution mode |
| `invalid_copied_path` | `rejected` | `true` | Copied path is empty, absolute, contains `..` traversal, or duplicates entries |
<!-- END failure-codes -->

## 4. Doc-Sync Guarantee and Verification

`docs/security/test_e16_wp19_bind_upstream_attribution_to_exact_source.py` parses the three marker-delimited tables (`attribution-fields` in §2, `demo-attribution-catalog` in §2, and `failure-codes` in §3) and asserts exact alignment with `tests/fixtures/security/attribution.json`.

```text
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=packages /tmp/uad-pytest-venv/bin/pytest -p no:cacheprovider -q docs/security/test_e16_wp19_bind_upstream_attribution_to_exact_source.py
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=packages /tmp/uad-pytest-venv/bin/pytest -p no:cacheprovider -q tests/contracts/test_e16_wp19_st01_create_attribution_records.py
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=packages /tmp/uad-pytest-venv/bin/pytest -p no:cacheprovider -q docs/security/
PYTHONDONTWRITEBYTECODE=1 python3 -B scripts/validation/validate_artifacts.py
git diff --check 8443e67e375dee81a87983988b9f44c2b9a4bc8d...HEAD
python3 -B /tmp/uad-preflight-audit.py /Users/adalsteinnhelgason/Projects/uad-pr-wt/b100-1221 8443e67e375dee81a87983988b9a4bc8d
```

## 5. Attribution Record Creation & Negative Control Matrix (`UAD-E16-WP19-T01-ST01`)

- **Sub-issue:** [#1251](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1251)
- **ST01 fixture block:** `st01_attribution_record_cases` in [`tests/fixtures/security/attribution.json`](../../tests/fixtures/security/attribution.json)
- **ST01 contract test suite:** [`tests/contracts/test_e16_wp19_st01_create_attribution_records.py`](../../tests/contracts/test_e16_wp19_st01_create_attribution_records.py)

Every ST01 positive case and negative control in `st01_attribution_record_cases` binds synthetic `software_catalog` attribution records to immutable upstream source revisions, retained copyright notices, pinned license text references, documented `changed_files` for derivatives, explicit `unverified_fields`, and `passive_metadata_only` execution:

<!-- BEGIN st01-attribution-records-matrix -->
| Case ID | Kind | Valid Record | Evidence Valid | Expected Status | Expected Reason |
| --- | --- | --- | --- | --- | --- |
| `st01_pos_single_origin_verbatim_commit_sha` | `positive` | `true` | `true` | `verified` | `none` |
| `st01_pos_single_origin_modified_derivative` | `positive` | `true` | `true` | `verified` | `none` |
| `st01_pos_multi_origin_derivative` | `positive` | `true` | `true` | `verified` | `none` |
| `st01_pos_sha256_pinned_single_origin_verbatim` | `positive` | `true` | `true` | `verified` | `none` |
| `st01_pos_explicit_unverified_fields_pending_review` | `positive` | `true` | `false` | `unverified` | `none` |
| `st01_neg_mutable_branch_revision` | `negative_control` | `false` | `false` | `verified` | `non_immutable_source_revision` |
| `st01_neg_semver_tag_revision` | `negative_control` | `false` | `false` | `verified` | `non_immutable_source_revision` |
| `st01_neg_missing_component_name` | `negative_control` | `false` | `false` | `verified` | `missing_required_field` |
| `st01_neg_missing_authorship` | `negative_control` | `false` | `false` | `verified` | `missing_required_field` |
| `st01_neg_missing_upstream_source_digest` | `negative_control` | `false` | `false` | `verified` | `missing_required_field` |
| `st01_neg_missing_origin_copyright` | `negative_control` | `false` | `false` | `verified` | `missing_copyright_retention` |
| `st01_neg_missing_changed_file_copyright` | `negative_control` | `false` | `false` | `verified` | `missing_copyright_retention` |
| `st01_neg_missing_license_text_ref` | `negative_control` | `false` | `false` | `verified` | `missing_license_text_reference` |
| `st01_neg_missing_license_spdx` | `negative_control` | `false` | `false` | `verified` | `missing_license_text_reference` |
| `st01_neg_multi_origin_single_entry` | `negative_control` | `false` | `false` | `verified` | `incomplete_multi_origin_lineage` |
| `st01_neg_multi_origin_missing_primary_role` | `negative_control` | `false` | `false` | `verified` | `incomplete_multi_origin_lineage` |
| `st01_neg_multi_origin_duplicate_origin_id` | `negative_control` | `false` | `false` | `verified` | `incomplete_multi_origin_lineage` |
| `st01_neg_verbatim_with_changed_files` | `negative_control` | `false` | `false` | `verified` | `verbatim_modification_mismatch` |
| `st01_neg_verbatim_digest_diverges_from_upstream` | `negative_control` | `false` | `false` | `verified` | `verbatim_modification_mismatch` |
| `st01_neg_derivative_missing_changed_files` | `negative_control` | `false` | `false` | `verified` | `missing_modification_details` |
| `st01_neg_derivative_missing_diff_digest` | `negative_control` | `false` | `false` | `verified` | `missing_modification_details` |
| `st01_neg_verified_with_unverified_fields` | `negative_control` | `false` | `false` | `verified` | `unverified_fields_claim_conflict` |
| `st01_neg_verified_without_approved_review` | `negative_control` | `false` | `false` | `verified` | `unverified_fields_claim_conflict` |
| `st01_neg_wrong_collection_user_data` | `negative_control` | `false` | `false` | `verified` | `collection_boundary_violation` |
| `st01_neg_wrong_collection_hardware_catalog` | `negative_control` | `false` | `false` | `verified` | `collection_boundary_violation` |
| `st01_neg_forbidden_user_data_key_tenant_id` | `negative_control` | `false` | `false` | `verified` | `collection_boundary_violation` |
| `st01_neg_forbidden_secret_key_api_key` | `negative_control` | `false` | `false` | `verified` | `collection_boundary_violation` |
| `st01_neg_compute_opt_in_execution_mode` | `negative_control` | `false` | `false` | `verified` | `compute_opt_in_required` |
| `st01_neg_path_traversal_copied_path` | `negative_control` | `false` | `false` | `verified` | `invalid_copied_path` |
| `st01_neg_absolute_copied_path` | `negative_control` | `false` | `false` | `verified` | `invalid_copied_path` |
| `st01_neg_duplicate_copied_path` | `negative_control` | `false` | `false` | `invalidated_pending_review` | `invalid_copied_path` |
<!-- END st01-attribution-records-matrix -->
