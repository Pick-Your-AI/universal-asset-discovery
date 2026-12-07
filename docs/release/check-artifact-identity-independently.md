# Check Artifact Identity Independently

- **Issue:** [UAD-E17-WP03-T01-ST01 (#1303)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1303)
- **Parent:** [UAD-E17-WP03-T01 (#1280)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1280) · [UAD-E17-WP03 (#1259)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1259)
- **Role:** `DEVOPS_ENGINEER`
- **Parent Packager:** [build_release.py](../../scripts/build-release/build_release.py)
- **Independent Verifier:** [check_artifact_identity.py](../../scripts/build-release/check_artifact_identity.py)
- **Synthetic Fixtures:** [artifact-identity-cases.json](../../tests/fixtures/release/e17-wp03-st01/artifact-identity-cases.json)
- **Contract Tests:** [test_e17_wp03_st01_check_artifact_identity_independently.py](../../tests/contracts/test_e17_wp03_st01_check_artifact_identity_independently.py)

## 1. Pre-Unpack Verification Contract

`check_artifact_identity.py` verifies release archives built from `build_release.py` outputs (`api`, `dashboard`, `collector`) fail-closed before unpacking and without executing any package entry points:

1. **SHA-256 verification before opening or unpacking:** The raw archive byte stream is hashed with SHA-256 and compared in constant time against `expected_sha256`. Any single-byte tampering or mismatched expected SHA-256 fails immediately (`archive_sha256_mismatch`) before any `tarfile`/`zipfile` inspection or filesystem extraction occurs.
2. **Inert archive inspection:** Verified `.tar.gz`, `.tgz`, `.tar`, or `.zip` archives are inspected in memory purely as data. Path traversal (`..`), absolute paths, duplicate members, symlinks/hardlinks, and files outside `api/`, `dashboard/`, and `collector/` are rejected (`unsafe_archive_member`, `unexpected_archive_member`).
3. **Commit claim & component digest checks:** Each component's `build-metadata.json` is parsed as JSON and verified for `schema_version == "1.0.0"`, `source.sha == expected_commit_sha` (`commit_claim_mismatch`), pinned `toolchain`, valid `dependency_locks` digest, exact per-file byte sizes and SHA-256 digests (`payload_file_tampered`), no unlisted files (`unexpected_payload_file`), and matching `payload_sha256` (`payload_digest_mismatch`).
4. **Expected output listing without code execution:** `verify_artifact_identity` returns every expected component file path, byte size, and SHA-256 digest (`entry_points_executed: false`) without importing or executing package entry points. Optional `unpack_dir` extraction occurs only after all checks succeed.

## 2. Scenario Matrix (`UAD-E17-WP03-T01-ST01`)

<!-- BEGIN e17-wp03-st01-artifact-identity-matrix -->
| Case ID | Kind | Expected Valid | Expected Reason |
| --- | --- | --- | --- |
| `st01_pos_tar_gz_verified_without_unpack` | `positive` | `true` | `verified` |
| `st01_pos_tar_verified_and_unpacked` | `positive` | `true` | `verified` |
| `st01_pos_zip_verified_with_prefixed_sha` | `positive` | `true` | `verified` |
| `st01_neg_single_byte_archive_tamper` | `negative_control` | `false` | `archive_sha256_mismatch` |
| `st01_neg_deliberately_mismatched_expected_sha` | `negative_control` | `false` | `archive_sha256_mismatch` |
| `st01_neg_malformed_expected_sha` | `negative_control` | `false` | `invalid_expected_sha256` |
| `st01_neg_incorrect_commit_claim` | `negative_control` | `false` | `commit_claim_mismatch` |
| `st01_neg_malformed_commit_claim` | `negative_control` | `false` | `invalid_expected_commit_sha` |
| `st01_neg_cross_component_commit_drift` | `negative_control` | `false` | `commit_claim_mismatch` |
| `st01_neg_tampered_payload_byte_repacked` | `negative_control` | `false` | `payload_file_tampered` |
| `st01_neg_injected_unlisted_file` | `negative_control` | `false` | `unexpected_payload_file` |
| `st01_neg_missing_component_metadata` | `negative_control` | `false` | `missing_build_metadata` |
| `st01_neg_tampered_payload_digest_header` | `negative_control` | `false` | `payload_digest_mismatch` |
| `st01_neg_path_traversal_member` | `negative_control` | `false` | `unsafe_archive_member` |
| `st01_neg_symlink_member` | `negative_control` | `false` | `unsafe_archive_member` |
| `st01_neg_unexpected_top_level_member` | `negative_control` | `false` | `unexpected_archive_member` |
| `st01_neg_source_name_mismatch` | `negative_control` | `false` | `source_name_mismatch` |
<!-- END e17-wp03-st01-artifact-identity-matrix -->

## 3. Architectural Constraints & Offline Verification

- PostgreSQL separates `user_data`, `hardware_catalog`, and `software_catalog`; unit-specific records stay inside `user_data` and never enter release build manifests or outputs.
- All verification executes 100% offline with Python 3.12+ standard library only and synthetic fixtures (`synthetic_only: true`, `contains_real_pii_or_serials: false`, `operational_approval_granted: false`).
