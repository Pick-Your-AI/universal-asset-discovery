"""Offline contract tests for third-party release notice assembly & verification (#1222).

Covers UAD-E16-WP20 (#1206), UAD-E16-WP20-T01 (#1222), UAD-E16-WP20-T01-ST01
(#1253), and UAD-E16-WP20-T01-ST02 (#1254) using Python 3.12+ stdlib + pytest:
  - Doc-sync parity between docs/security/notices.md and
    tests/fixtures/security/notices.json for selection rules, demo catalog,
    and failure codes.
  - ST01: Comparison of synthetic dev/runtime manifests confirming developer-only,
    build-only, and clean-room API-boundary packages are never included in
    runtime notice dependencies.
  - T01: Deterministic assembly of notices for bundled and referenced runtime
    components, deduplicating shared (component_id, version) across runtimes
    while keeping two versions with distinct notices separate, and blocking on
    any missing, unapproved, unverified, or mismatched evidence.
  - ST02: Safe local archive packing/unpacking, release layout and notice index
    inspection without collapsed version obligations, and checksum binding to
    release-evidence.json.
"""

from __future__ import annotations

import copy
import importlib.util
import io
import json
from pathlib import Path
import sys
import zipfile

import pytest

HERE = Path(__file__).resolve().parent  # docs/security
ROOT = HERE.parents[1]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

MODULE_PATH = HERE / "e16_wp20_assemble_third_party_release_notices.py"
SPEC = importlib.util.spec_from_file_location(
    "e16_wp20_assemble_third_party_release_notices",
    MODULE_PATH,
)
assert SPEC is not None and SPEC.loader is not None
MOD = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = MOD
SPEC.loader.exec_module(MOD)

NoticeComplianceError = MOD.NoticeComplianceError
NoticeErrorCode = MOD.NoticeErrorCode
assemble_release_notices = MOD.assemble_release_notices
canonical_json_dumps = MOD.canonical_json_dumps
compare_dev_and_runtime_manifests = MOD.compare_dev_and_runtime_manifests
compute_text_sha256 = MOD.compute_text_sha256
evaluate_component_selection = MOD.evaluate_component_selection
pack_release_notice_artifact = MOD.pack_release_notice_artifact
parse_demo_release_notices_from_doc = MOD.parse_demo_release_notices_from_doc
parse_notice_failure_codes_from_doc = MOD.parse_notice_failure_codes_from_doc
parse_notice_selection_rules_from_doc = MOD.parse_notice_selection_rules_from_doc
safe_unpack_release_archive = MOD.safe_unpack_release_archive
verify_unpacked_release_notices = MOD.verify_unpacked_release_notices

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "security" / "notices.json"
DOC_PATH = HERE / "notices.md"


def _fixture() -> dict:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _doc() -> str:
    return DOC_PATH.read_text(encoding="utf-8")


def _release_inputs() -> tuple[dict, list[dict], list[dict], list[dict], list[dict], dict]:
    rel = copy.deepcopy(_fixture()["synthetic_release"])
    return (
        rel["release_meta"],
        rel["runtime_manifest_components"],
        rel["dev_manifest_components"],
        rel["license_records"],
        rel["attribution_records"],
        rel["notice_texts"],
    )


# --------------------------------------------------------------- doc-sync & meta

def test_fixture_metadata_is_synthetic_and_software_catalog_scoped() -> None:
    fixture = _fixture()
    assert fixture["schema_version"] == "1.0.0"
    assert fixture["policy_version"] == "e16-wp20-v1"
    assert fixture["source_collection"] == "software_catalog"
    assert fixture["execution_mode"] == "passive_metadata_only"
    assert fixture["synthetic_only"] is True
    assert fixture["contains_real_pii_or_serials"] is False
    assert fixture["no_key_material_committed"] is True
    assert fixture["issue_refs"] == [
        "UAD-E16-WP20",
        "UAD-E16-WP20-T01",
        "UAD-E16-WP20-T01-ST01",
        "UAD-E16-WP20-T01-ST02",
    ]


def test_doc_sync_notice_selection_rules_matches_fixture() -> None:
    fixture = _fixture()
    assert parse_notice_selection_rules_from_doc(_doc()) == fixture["notice_selection_rules"]


def test_doc_sync_demo_release_notices_matches_fixture() -> None:
    fixture = _fixture()
    assert parse_demo_release_notices_from_doc(_doc()) == fixture["demo_release_notices"]


def test_doc_sync_failure_codes_matches_fixture_and_enum() -> None:
    fixture = _fixture()
    doc_rows = parse_notice_failure_codes_from_doc(_doc())
    assert doc_rows == fixture["notice_failure_codes"]
    assert {row["reason_code"] for row in doc_rows} == {c.value for c in NoticeErrorCode}


# ------------------------------------------------------- ST01: selection & dev/runtime manifests

def test_dev_and_runtime_manifests_produce_identical_runtime_notices() -> None:
    meta, runtime_manifest, dev_manifest, licenses, attrs, texts = _release_inputs()
    comparison = compare_dev_and_runtime_manifests(dev_manifest, runtime_manifest)
    assert comparison["identical_notice_scope"] is True
    assert comparison["dev_included_keys"] == [
        "synth-json-codec@1.2.0",
        "synth-json-codec@2.0.0",
        "synth-tls-shim@3.1.0",
    ]
    assert comparison["dev_excluded_keys"] == [
        "synth-boinc-api-boundary@1.0.0",
        "synth-build-packager@1.1.0",
        "synth-compute-worker-opt@0.5.0",
        "synth-dev-linter@0.8.0",
    ]

    bundle_from_dev = assemble_release_notices(meta, dev_manifest, licenses, attrs, texts)
    bundle_from_runtime = assemble_release_notices(meta, runtime_manifest, licenses, attrs, texts)
    assert bundle_from_dev.notice_bundle_text == bundle_from_runtime.notice_bundle_text
    assert bundle_from_dev.notice_bundle_sha256 == bundle_from_runtime.notice_bundle_sha256
    assert bundle_from_dev.notice_index["components"] == bundle_from_runtime.notice_index["components"]
    assert bundle_from_dev.attachments == bundle_from_runtime.attachments
    assert (
        bundle_from_dev.release_evidence["attachment_digests"]
        == bundle_from_runtime.release_evidence["attachment_digests"]
    )
    assert bundle_from_dev.notice_index["excluded_dev_or_unshipped_keys"] == comparison["dev_excluded_keys"]
    assert bundle_from_runtime.notice_index["excluded_dev_or_unshipped_keys"] == []
    assert "synth-dev-linter" not in bundle_from_dev.notice_bundle_text
    assert "synth-build-packager" not in bundle_from_dev.notice_bundle_text
    assert "synth-boinc-api-boundary" not in bundle_from_dev.notice_bundle_text


@pytest.mark.parametrize(
    "bad_scope",
    ["dev_only", "build_only", "api_boundary_only", "first_party_original"],
)
def test_unshipped_scope_marked_shipped_or_forced_fails_closed(bad_scope: str) -> None:
    entry = {
        "component_id": "synth-unshipped-test",
        "version": "1.0.0",
        "distribution_scope": bad_scope,
        "shipped_in_release": True,
        "notice_obligation": "required",
        "runtime_id": "runtime-collector-py312",
    }
    with pytest.raises(NoticeComplianceError) as exc:
        evaluate_component_selection(entry)
    assert exc.value.code == NoticeErrorCode.DEV_PACKAGE_LEAK


def test_dev_only_in_runtime_manifest_is_rejected() -> None:
    _, runtime_manifest, dev_manifest, _, _, _ = _release_inputs()
    leaked_runtime = [*runtime_manifest, dev_manifest[4]]  # synth-dev-linter
    with pytest.raises(NoticeComplianceError) as exc:
        compare_dev_and_runtime_manifests(dev_manifest, leaked_runtime)
    assert exc.value.code == NoticeErrorCode.DEV_PACKAGE_LEAK


def test_invalid_distribution_scope_rejected() -> None:
    entry = {
        "component_id": "synth-unknown-scope",
        "version": "1.0.0",
        "distribution_scope": "mystery_scope",
        "shipped_in_release": True,
        "notice_obligation": "required",
    }
    with pytest.raises(NoticeComplianceError) as exc:
        evaluate_component_selection(entry)
    assert exc.value.code == NoticeErrorCode.INVALID_DISTRIBUTION_SCOPE


def test_compute_opt_in_optional_requires_explicit_opt_in_when_shipped() -> None:
    meta, runtime_manifest, _, licenses, attrs, texts = _release_inputs()
    opt_component = {
        "component_id": "synth-compute-worker-opt",
        "version": "0.5.0",
        "distribution_scope": "compute_opt_in_optional",
        "shipped_in_release": True,
        "notice_obligation": "required",
        "runtime_id": "runtime-compute-opt",
        "shipped_artifact_path": "runtimes/compute/worker.whl",
        "source_collection": "software_catalog",
    }
    with pytest.raises(NoticeComplianceError) as exc:
        assemble_release_notices(
            meta, [*runtime_manifest, opt_component], licenses, attrs, texts, compute_opt_in_enabled=False
        )
    assert exc.value.code == NoticeErrorCode.COMPUTE_OPT_IN_REQUIRED

    # With explicit opt-in and complete evidence, assembly succeeds
    opt_notice = "Synthetic Compute Worker v0.5.0\nCopyright (c) 2026 Example Contributors\nMIT\n"
    opt_digest = compute_text_sha256(opt_notice)
    opt_lic = {
        "component_id": "synth-compute-worker-opt",
        "version": "0.5.0",
        "component_name": "Synthetic Compute Worker",
        "source_collection": "software_catalog",
        "license_spdx": "MIT",
        "concluded_status": "concluded",
        "approval_state": "cleared",
        "release_gate_status": "cleared",
        "license_text_present": True,
        "license_text_ref": "licenses/synth-compute-worker-opt/0.5.0/LICENSE.txt",
        "license_text_digest": opt_digest,
        "source_license_ref": "src-lic-synth-compute-050",
        "unverified_fields": [],
    }
    opt_attr = {
        "component_id": "synth-compute-worker-opt",
        "version": "0.5.0",
        "component_name": "Synthetic Compute Worker",
        "source_collection": "software_catalog",
        "execution_mode": "passive_metadata_only",
        "source_revision": "dddddddddddddddddddddddddddddddddddddddd",
        "upstream_repo_url": "https://example.invalid/synth/compute-worker",
        "authorship": "Example Contributors",
        "retained_copyright_text": "Copyright (c) 2026 Example Contributors",
        "license_spdx": "MIT",
        "license_text_ref": "licenses/synth-compute-worker-opt/0.5.0/LICENSE.txt",
        "license_text_digest": opt_digest,
        "source_attribution_ref": "src-attr-synth-compute-050",
        "verification_status": "verified",
        "unverified_fields": [],
    }
    opt_texts = {
        **texts,
        "synth-compute-worker-opt@0.5.0": {
            "notice_text": opt_notice,
            "notice_text_digest": opt_digest,
        },
    }
    assembled = assemble_release_notices(
        meta,
        [*runtime_manifest, opt_component],
        [*licenses, opt_lic],
        [*attrs, opt_attr],
        opt_texts,
        compute_opt_in_enabled=True,
    )
    assert "synth-compute-worker-opt@0.5.0" in assembled.release_evidence["included_component_keys"]


# ------------------------------------------------------- T01: deduplication, multi-version & blocking

def test_assemble_deduplicates_across_runtimes_and_preserves_two_versions() -> None:
    meta, _, dev_manifest, licenses, attrs, texts = _release_inputs()
    expected_evidence = _fixture()["synthetic_release"]["expected_release_evidence"]

    run1 = assemble_release_notices(meta, dev_manifest, licenses, attrs, texts)
    run2 = assemble_release_notices(meta, dev_manifest, licenses, attrs, texts)

    # Deterministic byte-for-byte reproducibility
    assert run1.notice_bundle_text == run2.notice_bundle_text
    assert run1.notice_index_json == run2.notice_index_json
    assert run1.release_evidence == expected_evidence

    # Each distributed (component_id, version) appears once per scoped release
    keys = [f"{e.component_id}@{e.version}" for e in run1.entries]
    assert keys == [
        "synth-json-codec@1.2.0",
        "synth-json-codec@2.0.0",
        "synth-tls-shim@3.1.0",
    ]
    assert run1.notice_index["component_count"] == 3

    # Shared component across two runtimes is deduplicated and records both runtimes
    codec_120 = run1.entries[0]
    assert codec_120.shipped_in_runtimes == ("runtime-api-py312", "runtime-collector-py312")
    assert codec_120.license_spdx == "MIT"

    # Second version has distinct license, notice text, and digest
    codec_200 = run1.entries[1]
    assert codec_200.license_spdx == "Apache-2.0"
    assert codec_200.notice_text != codec_120.notice_text
    assert codec_200.notice_text_digest != codec_120.notice_text_digest
    assert codec_200.notice_attachment_path != codec_120.notice_attachment_path

    # Referenced runtime component is included
    tls_310 = run1.entries[2]
    assert tls_310.distribution_scope == "referenced_runtime"
    assert tls_310.license_spdx == "BSD-3-Clause"


def test_crlf_notice_text_normalizes_deterministically() -> None:
    meta, runtime_manifest, _, licenses, attrs, texts = _release_inputs()
    baseline = assemble_release_notices(meta, runtime_manifest, licenses, attrs, texts)
    crlf_texts = copy.deepcopy(texts)
    crlf_texts["synth-json-codec@1.2.0"]["notice_text"] = (
        crlf_texts["synth-json-codec@1.2.0"]["notice_text"].replace("\n", "\r\n")
    )
    normalized = assemble_release_notices(meta, runtime_manifest, licenses, attrs, crlf_texts)
    assert normalized.notice_bundle_sha256 == baseline.notice_bundle_sha256


def test_missing_or_invalid_evidence_blocks_notice_check() -> None:
    meta, runtime_manifest, _, licenses, attrs, texts = _release_inputs()

    # 1. Missing license record
    with pytest.raises(NoticeComplianceError) as exc:
        assemble_release_notices(meta, runtime_manifest, licenses[:-1], attrs, texts)
    assert exc.value.code == NoticeErrorCode.MISSING_LICENSE_EVIDENCE

    # 2. Unapproved / hold license gate or unknown concluded status
    for field, bad_val in (
        ("release_gate_status", "hold"),
        ("approval_state", "compatibility_review"),
        ("concluded_status", "unknown"),
        ("license_spdx", "NOASSERTION"),
        ("license_text_present", False),
    ):
        bad_lic = copy.deepcopy(licenses)
        bad_lic[0][field] = bad_val
        with pytest.raises(NoticeComplianceError) as exc:
            assemble_release_notices(meta, runtime_manifest, bad_lic, attrs, texts)
        assert exc.value.code == NoticeErrorCode.UNAPPROVED_OR_UNKNOWN_LICENSE

    # 3. Missing attribution record & unverified attribution status
    with pytest.raises(NoticeComplianceError) as exc:
        assemble_release_notices(meta, runtime_manifest, licenses, attrs[:-1], texts)
    assert exc.value.code == NoticeErrorCode.MISSING_ATTRIBUTION_EVIDENCE

    bad_attr = copy.deepcopy(attrs)
    bad_attr[0]["verification_status"] = "invalidated_pending_review"
    with pytest.raises(NoticeComplianceError) as exc:
        assemble_release_notices(meta, runtime_manifest, licenses, bad_attr, texts)
    assert exc.value.code == NoticeErrorCode.MISSING_ATTRIBUTION_EVIDENCE

    # 4. Non-empty unverified_fields
    unver_lic = copy.deepcopy(licenses)
    unver_lic[0]["unverified_fields"] = ["license_text_ref"]
    with pytest.raises(NoticeComplianceError) as exc:
        assemble_release_notices(meta, runtime_manifest, unver_lic, attrs, texts)
    assert exc.value.code == NoticeErrorCode.UNVERIFIED_EVIDENCE_FIELDS

    # 5. Mutable source_revision
    mut_attr = copy.deepcopy(attrs)
    mut_attr[0]["source_revision"] = "main"
    with pytest.raises(NoticeComplianceError) as exc:
        assemble_release_notices(meta, runtime_manifest, licenses, mut_attr, texts)
    assert exc.value.code == NoticeErrorCode.NON_IMMUTABLE_SOURCE_REVISION

    # 6. Missing copyright text
    nocopy_attr = copy.deepcopy(attrs)
    nocopy_attr[0]["retained_copyright_text"] = "   "
    with pytest.raises(NoticeComplianceError) as exc:
        assemble_release_notices(meta, runtime_manifest, licenses, nocopy_attr, texts)
    assert exc.value.code == NoticeErrorCode.MISSING_COPYRIGHT_TEXT

    # 7. Missing license_text_ref or digest
    noref_lic = copy.deepcopy(licenses)
    noref_lic[0]["license_text_ref"] = ""
    with pytest.raises(NoticeComplianceError) as exc:
        assemble_release_notices(meta, runtime_manifest, noref_lic, attrs, texts)
    assert exc.value.code == NoticeErrorCode.MISSING_LICENSE_TEXT_REFERENCE

    # 8. Missing notice text & digest mismatch
    missing_texts = copy.deepcopy(texts)
    missing_texts.pop("synth-tls-shim@3.1.0")
    with pytest.raises(NoticeComplianceError) as exc:
        assemble_release_notices(meta, runtime_manifest, licenses, attrs, missing_texts)
    assert exc.value.code == NoticeErrorCode.MISSING_NOTICE_TEXT

    tampered_texts = copy.deepcopy(texts)
    tampered_texts["synth-tls-shim@3.1.0"]["notice_text"] += "\nTampered line\n"
    with pytest.raises(NoticeComplianceError) as exc:
        assemble_release_notices(meta, runtime_manifest, licenses, attrs, tampered_texts)
    assert exc.value.code == NoticeErrorCode.NOTICE_DIGEST_MISMATCH

    # 9. Missing source lineage
    nolin_attr = copy.deepcopy(attrs)
    nolin_attr[0]["source_attribution_ref"] = ""
    with pytest.raises(NoticeComplianceError) as exc:
        assemble_release_notices(meta, runtime_manifest, licenses, nolin_attr, texts)
    assert exc.value.code == NoticeErrorCode.MISSING_SOURCE_LINEAGE


def test_collection_boundary_and_passive_execution_enforced() -> None:
    meta, runtime_manifest, _, licenses, attrs, texts = _release_inputs()

    bad_meta = copy.deepcopy(meta)
    bad_meta["source_collection"] = "user_data"
    with pytest.raises(NoticeComplianceError) as exc:
        assemble_release_notices(bad_meta, runtime_manifest, licenses, attrs, texts)
    assert exc.value.code == NoticeErrorCode.COLLECTION_BOUNDARY_VIOLATION

    nested_secret_attr = copy.deepcopy(attrs)
    nested_secret_attr[0]["extra"] = {"unit_serial": "synthetic-unit-001"}
    with pytest.raises(NoticeComplianceError) as exc:
        assemble_release_notices(meta, runtime_manifest, licenses, nested_secret_attr, texts)
    assert exc.value.code == NoticeErrorCode.COLLECTION_BOUNDARY_VIOLATION

    bad_mode_meta = copy.deepcopy(meta)
    bad_mode_meta["execution_mode"] = "compute_active"
    with pytest.raises(NoticeComplianceError) as exc:
        assemble_release_notices(bad_mode_meta, runtime_manifest, licenses, attrs, texts)
    assert exc.value.code == NoticeErrorCode.COMPUTE_OPT_IN_REQUIRED


def test_conflicting_duplicate_records_rejected() -> None:
    meta, runtime_manifest, _, licenses, attrs, texts = _release_inputs()
    dup_licenses = [*licenses, copy.deepcopy(licenses[0])]
    with pytest.raises(NoticeComplianceError) as exc:
        assemble_release_notices(meta, runtime_manifest, dup_licenses, attrs, texts)
    assert exc.value.code == NoticeErrorCode.CONFLICTING_NOTICE_OBLIGATION


# ------------------------------------------------------- ST02: unpack & verify packaged artifact

def test_pack_unpack_and_verify_packaged_release_notices(tmp_path: Path) -> None:
    meta, _, dev_manifest, licenses, attrs, texts = _release_inputs()
    bundle = assemble_release_notices(meta, dev_manifest, licenses, attrs, texts)

    archive_path = tmp_path / "uad-synth-2026.12.0.zip"
    pack_release_notice_artifact(bundle, archive_path)

    unpacked_dir = tmp_path / "unpacked"
    extracted = safe_unpack_release_archive(archive_path, unpacked_dir)
    assert extracted == [
        "NOTICE.txt",
        "notices/index.json",
        "notices/synth-json-codec/1.2.0/NOTICE.txt",
        "notices/synth-json-codec/2.0.0/NOTICE.txt",
        "notices/synth-tls-shim/3.1.0/NOTICE.txt",
        "release-evidence.json",
    ]

    expected_texts_map = {k: v["notice_text"] for k, v in texts.items()}
    result = verify_unpacked_release_notices(
        unpacked_dir,
        bundle.release_evidence,
        expected_notice_texts=expected_texts_map,
        forbidden_dev_keys=["synth-dev-linter@0.8.0", "synth-build-packager@1.1.0"],
    )
    assert result.passed is True
    assert result.verified_component_keys == (
        "synth-json-codec@1.2.0",
        "synth-json-codec@2.0.0",
        "synth-tls-shim@3.1.0",
    )
    assert len(result.verified_attachments) == 3
    assert result.notice_bundle_sha256 == bundle.notice_bundle_sha256
    assert result.notice_index_sha256 == bundle.notice_index_sha256


@pytest.mark.parametrize(
    "unsafe_name",
    ["../escape.txt", "/etc/passwd", "notices\\bad.txt", "notices/../evil.txt"],
)
def test_safe_unpack_rejects_path_traversal(tmp_path: Path, unsafe_name: str) -> None:
    archive_path = tmp_path / "unsafe.zip"
    with zipfile.ZipFile(archive_path, "w") as zf:
        zf.writestr(unsafe_name, "evil")

    with pytest.raises(NoticeComplianceError) as exc:
        safe_unpack_release_archive(archive_path, tmp_path / "out")
    assert exc.value.code == NoticeErrorCode.UNSAFE_ARCHIVE_MEMBER


def test_safe_unpack_rejects_symlinks_and_oversized_archives(tmp_path: Path) -> None:
    sym_zip = tmp_path / "symlink.zip"
    with zipfile.ZipFile(sym_zip, "w") as zf:
        info = zipfile.ZipInfo("notices/link")
        info.external_attr = (0o120777 & 0xFFFF) << 16
        zf.writestr(info, "/etc/hosts")

    with pytest.raises(NoticeComplianceError) as exc:
        safe_unpack_release_archive(sym_zip, tmp_path / "out_sym")
    assert exc.value.code == NoticeErrorCode.UNSAFE_ARCHIVE_MEMBER

    big_zip = tmp_path / "big.zip"
    with zipfile.ZipFile(big_zip, "w") as zf:
        zf.writestr("NOTICE.txt", "A" * 2048)

    with pytest.raises(NoticeComplianceError) as exc:
        safe_unpack_release_archive(big_zip, tmp_path / "out_big", max_total_bytes=1024)
    assert exc.value.code == NoticeErrorCode.ARCHIVE_LIMIT_EXCEEDED


def test_verify_unpacked_detects_tampered_attachment_collapsed_version_and_dev_leak(
    tmp_path: Path,
) -> None:
    meta, _, dev_manifest, licenses, attrs, texts = _release_inputs()
    bundle = assemble_release_notices(meta, dev_manifest, licenses, attrs, texts)
    archive_path = tmp_path / "release.zip"
    pack_release_notice_artifact(bundle, archive_path)

    # 1. Tampered per-version attachment text on disk
    dir_tamper = tmp_path / "tamper_att"
    safe_unpack_release_archive(archive_path, dir_tamper)
    (dir_tamper / "notices/synth-json-codec/2.0.0/NOTICE.txt").write_text(
        "Collapsed or modified notice\n", encoding="utf-8"
    )
    with pytest.raises(NoticeComplianceError) as exc:
        verify_unpacked_release_notices(dir_tamper, bundle.release_evidence)
    assert exc.value.code == NoticeErrorCode.ATTACHMENT_DIGEST_MISMATCH

    # 2. Unexpected extra attachment file under notices/
    dir_extra = tmp_path / "extra_att"
    safe_unpack_release_archive(archive_path, dir_extra)
    (dir_extra / "notices/rogue.txt").write_text("rogue", encoding="utf-8")
    with pytest.raises(NoticeComplianceError) as exc:
        verify_unpacked_release_notices(dir_extra, bundle.release_evidence)
    assert exc.value.code == NoticeErrorCode.UNEXPECTED_NOTICE_ATTACHMENT

    # 3. Tampered NOTICE.txt
    dir_bundle = tmp_path / "tamper_bundle"
    safe_unpack_release_archive(archive_path, dir_bundle)
    (dir_bundle / "NOTICE.txt").write_text("tampered bundle\n", encoding="utf-8")
    with pytest.raises(NoticeComplianceError) as exc:
        verify_unpacked_release_notices(dir_bundle, bundle.release_evidence)
    assert exc.value.code == NoticeErrorCode.BUNDLE_DIGEST_MISMATCH

    # 4. Missing/collapsed version in notices/index.json (with matching updated index digest)
    dir_collapsed = tmp_path / "collapsed"
    safe_unpack_release_archive(archive_path, dir_collapsed)
    idx_doc = json.loads((dir_collapsed / "notices/index.json").read_text(encoding="utf-8"))
    idx_doc["components"] = [
        c for c in idx_doc["components"] if not (c["component_id"] == "synth-json-codec" and c["version"] == "2.0.0")
    ]
    new_idx_json = canonical_json_dumps(idx_doc)
    (dir_collapsed / "notices/index.json").write_text(new_idx_json, encoding="utf-8")
    modified_evidence = copy.deepcopy(bundle.release_evidence)
    modified_evidence["notice_index_sha256"] = compute_text_sha256(new_idx_json)
    (dir_collapsed / "release-evidence.json").write_text(
        canonical_json_dumps(modified_evidence), encoding="utf-8"
    )
    with pytest.raises(NoticeComplianceError) as exc:
        verify_unpacked_release_notices(dir_collapsed, modified_evidence)
    assert exc.value.code == NoticeErrorCode.MISSING_NOTICE_ATTACHMENT

    # 5. Developer-only package leaked into notices/index.json
    dir_leak = tmp_path / "dev_leak"
    safe_unpack_release_archive(archive_path, dir_leak)
    idx_leak = json.loads((dir_leak / "notices/index.json").read_text(encoding="utf-8"))
    idx_leak["components"].append(
        {
            "component_id": "synth-dev-linter",
            "version": "0.8.0",
            "distribution_scope": "dev_only",
            "notice_attachment_path": "notices/synth-dev-linter/0.8.0/NOTICE.txt",
            "notice_text_digest": compute_text_sha256("dev\n"),
        }
    )
    leak_idx_json = canonical_json_dumps(idx_leak)
    (dir_leak / "notices/index.json").write_text(leak_idx_json, encoding="utf-8")
    leak_evidence = copy.deepcopy(bundle.release_evidence)
    leak_evidence["notice_index_sha256"] = compute_text_sha256(leak_idx_json)
    (dir_leak / "release-evidence.json").write_text(
        canonical_json_dumps(leak_evidence), encoding="utf-8"
    )
    with pytest.raises(NoticeComplianceError) as exc:
        verify_unpacked_release_notices(dir_leak, leak_evidence)
    assert exc.value.code == NoticeErrorCode.DEV_PACKAGE_LEAK
