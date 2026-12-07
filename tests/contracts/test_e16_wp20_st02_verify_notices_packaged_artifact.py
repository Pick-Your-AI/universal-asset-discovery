"""Offline stdlib-only contract verification suite for UAD-E16-WP20-T01-ST02 (#1254).

Independently verifies packaged release notice layout, safe local archive
unpacking, notice index completeness without collapsed version-specific
obligations, and checksum binding to ``release-evidence.json`` across:
  - ``docs/security/notices.md`` (pinned policy & doc-sync tables)
  - ``tests/fixtures/security/notices.json`` (synthetic release & ST01 fixtures)
  - ``docs/security/e16_wp20_assemble_third_party_release_notices.py`` (parent
    T01 notice assembly, archive packing, safe unpacking, and verification)
  - ``docs/security/test_e16_wp20_assemble_third_party_release_notices.py``
    (parent T01 test suite)
  - ``tests/contracts/test_e16_wp20_st01_define_notice_selection_rules.py``
    (sibling ST01 contract suite)

Package-specific invariants verified:
  - Every notice attachment in a packaged release artifact has the exact
    expected normalized text and SHA-256 digest without collapsing
    version-specific obligations across distinct versions of a component.
  - Safe local archive unpacking rejects path traversal, absolute paths,
    backslashes, dot segments, null bytes, duplicate members, symlinks, and
    archive file-count / uncompressed-byte limits fail closed.
  - Unpacked ``NOTICE.txt``, ``notices/index.json``, ``release-evidence.json``,
    and ``notices/<component_id>/<version>/NOTICE.txt`` bindings fail closed on
    missing attachments, unexpected files, collapsed versions, leaked dev/build
    packages, or digest/content mismatches.
  - Three-collection isolation keeps ``user_data`` / ``hardware_catalog``
    identifiers and secrets out of ``software_catalog`` notice bundles and
    evidence records, while ``compute_opt_in_optional`` requires explicit
    opt-in (``passive_discovery_only: true``,
    ``operational_approval_granted: false`` by default).
  - Unexercised capabilities (``unknown``, ``not_run``, ``not_supported``) and
    unverified evidence fields remain explicit without mutating receipts,
    fixtures, or docs.

Python 3.12+ standard library + pytest only; 100% offline; synthetic data only.
"""

from __future__ import annotations

import ast
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import socket
import stat
import sys
from typing import Any
import unittest.mock
import zipfile

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

WORK_ITEM_ID = "UAD-E16-WP20-T01-ST02"
ISSUE_NUMBER = 1254
PARENT_WORK_ITEM_ID = "UAD-E16-WP20-T01"
PARENT_ISSUE_NUMBER = 1222
SIBLING_WORK_ITEM_ID = "UAD-E16-WP20-T01-ST01"
SIBLING_ISSUE_NUMBER = 1253
WP_ID = "UAD-E16-WP20"
WP_ISSUE_NUMBER = 1206

PACKAGE_INVARIANT = (
    "Every packaged notice attachment carries the exact applicable text and "
    "SHA-256 digest bound to notices/index.json and release-evidence.json "
    "without collapsing version-specific obligations or leaking unshipped/dev "
    "packages, while keeping software_catalog isolated from user_data and "
    "compute opt-in."
)

PARENT_MODULE_KEY = "uad_e16_wp20_st02_notices_module"
PARENT_TESTS_KEY = "uad_e16_wp20_st02_parent_tests"
SIBLING_ST01_KEY = "uad_e16_wp20_st02_sibling_st01"

PARENT_MODULE_PATH = (
    ROOT / "docs" / "security" / "e16_wp20_assemble_third_party_release_notices.py"
)
PARENT_TEST_PATH = (
    ROOT / "docs" / "security" / "test_e16_wp20_assemble_third_party_release_notices.py"
)
SIBLING_ST01_PATH = (
    ROOT / "tests" / "contracts" / "test_e16_wp20_st01_define_notice_selection_rules.py"
)
FIXTURE_PATH = ROOT / "tests" / "fixtures" / "security" / "notices.json"
DOC_PATH = ROOT / "docs" / "security" / "notices.md"
SECURITY_ARCH_DOC_PATH = ROOT / "docs" / "security" / "architecture.md"
THREE_COLLECTIONS_DOC_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E16-WP20-T01-ST02.md"


def _load_unique_module(unique_name: str, file_path: Path) -> Any:
    """Load a Python module under a unique sys.modules key before execution."""
    existing = sys.modules.get(unique_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(unique_name, file_path)
    assert spec is not None and spec.loader is not None, f"Unable to load {file_path}"
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


T01_MOD = _load_unique_module(PARENT_MODULE_KEY, PARENT_MODULE_PATH)
T01_TESTS = _load_unique_module(PARENT_TESTS_KEY, PARENT_TEST_PATH)

NoticeComplianceError = T01_MOD.NoticeComplianceError
NoticeErrorCode = T01_MOD.NoticeErrorCode
assemble_release_notices = T01_MOD.assemble_release_notices
canonical_json_dumps = T01_MOD.canonical_json_dumps
compute_bytes_sha256 = T01_MOD.compute_bytes_sha256
compute_text_sha256 = T01_MOD.compute_text_sha256
normalize_notice_text = T01_MOD.normalize_notice_text
pack_release_notice_artifact = T01_MOD.pack_release_notice_artifact
parse_demo_release_notices_from_doc = T01_MOD.parse_demo_release_notices_from_doc
parse_notice_failure_codes_from_doc = T01_MOD.parse_notice_failure_codes_from_doc
parse_notice_selection_rules_from_doc = T01_MOD.parse_notice_selection_rules_from_doc
safe_unpack_release_archive = T01_MOD.safe_unpack_release_archive
verify_unpacked_release_notices = T01_MOD.verify_unpacked_release_notices

ALLOWED_TEST_IMPORTS: frozenset[str] = frozenset(
    {
        "__future__",
        "ast",
        "copy",
        "hashlib",
        "importlib",
        "json",
        "pathlib",
        "pytest",
        "re",
        "socket",
        "stat",
        "sys",
        "typing",
        "unittest",
        "zipfile",
    }
)

FORBIDDEN_RUNTIME_IMPORTS: frozenset[str] = frozenset(
    {
        "aiohttp",
        "asyncpg",
        "ftplib",
        "http",
        "httpx",
        "os",
        "psycopg",
        "psycopg2",
        "requests",
        "smtplib",
        "sqlalchemy",
        "sqlite3",
        "ssl",
        "subprocess",
        "urllib",
        "urllib3",
    }
)

SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"), "private_key_block"),
    (re.compile(r"AKIA[0-9A-Z]{16}"), "aws_access_key"),
    (re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"), "github_token"),
    (re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"), "slack_token"),
    (re.compile(r"sk[-_]live_[A-Za-z0-9]{10,}"), "stripe_live_key"),
    (re.compile(r"rk[-_]live_[A-Za-z0-9]{10,}"), "stripe_restricted_key"),
    (re.compile(r"AIza[0-9A-Za-z_-]{20,}"), "google_api_key"),
    (re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"), "jwt"),
)

UNEXERCISED_CAPABILITIES: tuple[dict[str, str], ...] = (
    {
        "capability_id": "UNEXERCISED-LIVE-RELEASE-ARCHIVE-BUILD",
        "area": "live_ci_container_or_tarball_artifact_publishing",
        "status": "not_run",
        "reason": (
            "No live CI release pipeline or external OCI/tarball build executes "
            "offline; packaged artifact layout and checksum binding are verified "
            "against deterministic synthetic zip archives for rel-synth-uad-2026-12-0."
        ),
        "evidence_ref": "docs/security/notices.md",
        "contract_keyword": "rel-synth-uad-2026-12-0",
    },
    {
        "capability_id": "UNEXERCISED-LIVE-POSTGRES-THREE-COLLECTION-RLS",
        "area": "live_postgresql_three_collection_schema_isolation",
        "status": "not_run",
        "reason": (
            "No live PostgreSQL server or Row-Level Security (RLS) policy "
            "executes in offline stdlib verification; software_catalog vs. "
            "user_data isolation is verified via fail-closed boundary checks."
        ),
        "evidence_ref": "docs/security/architecture.md",
        "contract_keyword": "Row-Level Security (RLS)",
    },
    {
        "capability_id": "UNEXERCISED-LIVE-KMS-RELEASE-SIGNING",
        "area": "live_kms_or_hsm_detached_signature_verification",
        "status": "not_supported",
        "reason": (
            "Detached cryptographic signing via external KMS/HSM keys is outside "
            "the offline stdlib-only scope; release-evidence.json binds SHA-256 "
            "notice bundle, index, and attachment digests locally without key material."
        ),
        "evidence_ref": "docs/security/notices.md",
        "contract_keyword": "release-evidence.json",
    },
    {
        "capability_id": "UNEXERCISED-FUTURE-UPSTREAM-LICENSE-DRIFT",
        "area": "unobserved_future_upstream_notice_text_changes",
        "status": "unknown",
        "reason": (
            "Future unpinned upstream dependency versions or uncataloged license "
            "texts cannot be observed offline and remain unknown until licensed "
            "and attributed in software_catalog."
        ),
        "evidence_ref": "docs/architecture/three-collections.md",
        "contract_keyword": "software_catalog",
    },
)


def _load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _load_doc() -> str:
    return DOC_PATH.read_text(encoding="utf-8")


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _release_inputs(
    fixture: dict[str, Any] | None = None,
) -> tuple[dict[str, Any], list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]], dict[str, Any]]:
    data = _load_fixture() if fixture is None else fixture
    rel = copy.deepcopy(data["synthetic_release"])
    return (
        rel["release_meta"],
        rel["runtime_manifest_components"],
        rel["dev_manifest_components"],
        rel["license_records"],
        rel["attribution_records"],
        rel["notice_texts"],
    )


def _assemble_and_unpack(
    tmp_path: Path,
    *,
    use_dev_manifest: bool = True,
    subdir: str = "unpacked",
) -> tuple[Any, Path, Path, dict[str, str]]:
    meta, runtime_manifest, dev_manifest, licenses, attrs, texts = _release_inputs()
    manifest = dev_manifest if use_dev_manifest else runtime_manifest
    bundle = assemble_release_notices(meta, manifest, licenses, attrs, texts)
    archive_path = tmp_path / "release-notices.zip"
    pack_release_notice_artifact(bundle, archive_path)
    unpacked_dir = tmp_path / subdir
    safe_unpack_release_archive(archive_path, unpacked_dir)
    expected_texts = {key: val["notice_text"] for key, val in texts.items()}
    return bundle, archive_path, unpacked_dir, expected_texts


def _rewrite_index_and_evidence(
    unpacked_dir: Path,
    index_doc: dict[str, Any],
    base_evidence: dict[str, Any],
) -> dict[str, Any]:
    """Update unpacked notices/index.json and release-evidence.json consistently."""
    new_index_json = canonical_json_dumps(index_doc)
    (unpacked_dir / "notices" / "index.json").write_text(new_index_json, encoding="utf-8")
    updated_evidence = copy.deepcopy(base_evidence)
    updated_evidence["notice_index_sha256"] = compute_text_sha256(new_index_json)
    (unpacked_dir / "release-evidence.json").write_text(
        canonical_json_dumps(updated_evidence),
        encoding="utf-8",
    )
    return updated_evidence


def _imported_top_level_modules(file_path: Path) -> set[str]:
    tree = ast.parse(file_path.read_text(encoding="utf-8"), filename=str(file_path))
    mods: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                mods.add(alias.name.split(".", 1)[0])
        elif isinstance(node, ast.ImportFrom) and node.module:
            mods.add(node.module.split(".", 1)[0])
    return mods


# ------------------------------------------- 1. Hygiene, offline & doc-sync


def test_st02_offline_stdlib_hygiene_and_pinned_artifact_presence() -> None:
    for required_file in (
        PARENT_MODULE_PATH,
        PARENT_TEST_PATH,
        SIBLING_ST01_PATH,
        FIXTURE_PATH,
        DOC_PATH,
        SECURITY_ARCH_DOC_PATH,
        THREE_COLLECTIONS_DOC_PATH,
        PROMPT_PATH,
    ):
        assert required_file.is_file(), f"missing required file: {required_file}"

    for directory in ("tests/contracts", "docs", "schemas", "collectors", "apps", "tests/integration"):
        assert not (ROOT / directory / "__init__.py").exists(), f"unexpected __init__.py in {directory}"

    self_imports = _imported_top_level_modules(Path(__file__).resolve())
    assert self_imports <= ALLOWED_TEST_IMPORTS
    assert not (self_imports & FORBIDDEN_RUNTIME_IMPORTS)

    module_imports = _imported_top_level_modules(PARENT_MODULE_PATH)
    assert not (module_imports & FORBIDDEN_RUNTIME_IMPORTS)

    raw_fixture = FIXTURE_PATH.read_text(encoding="utf-8")
    for pattern, label in SECRET_PATTERNS:
        assert not pattern.search(raw_fixture), f"fixture matched secret pattern: {label}"

    fixture = _load_fixture()
    assert fixture["synthetic_only"] is True
    assert fixture["contains_real_pii_or_serials"] is False
    assert fixture["no_key_material_committed"] is True
    assert fixture["source_collection"] == "software_catalog"
    assert fixture["execution_mode"] == "passive_metadata_only"
    assert WORK_ITEM_ID in fixture["issue_refs"]


def test_st02_doc_sync_layout_failure_codes_and_sibling_parity() -> None:
    doc = _load_doc()
    fixture = _load_fixture()

    assert WORK_ITEM_ID in doc
    assert f"#{ISSUE_NUMBER}" in doc
    assert "safe_unpack_release_archive" in doc
    assert "verify_unpacked_release_notices" in doc
    assert "release-evidence.json" in doc
    assert "notices/index.json" in doc

    assert parse_notice_selection_rules_from_doc(doc) == fixture["notice_selection_rules"]
    assert parse_demo_release_notices_from_doc(doc) == fixture["demo_release_notices"]

    doc_codes = parse_notice_failure_codes_from_doc(doc)
    assert doc_codes == fixture["notice_failure_codes"]
    assert {row["reason_code"] for row in doc_codes} == {c.value for c in NoticeErrorCode}

    st02_required_codes = {
        "unsafe_archive_member",
        "archive_limit_exceeded",
        "missing_notice_attachment",
        "unexpected_notice_attachment",
        "bundle_digest_mismatch",
        "index_digest_mismatch",
        "attachment_digest_mismatch",
    }
    assert st02_required_codes <= {row["reason_code"] for row in doc_codes}

    # Verify sibling ST01 and parent T01 doc-sync invariants remain intact.
    st01_mod = _load_unique_module(SIBLING_ST01_KEY, SIBLING_ST01_PATH)
    T01_TESTS.test_fixture_metadata_is_synthetic_and_software_catalog_scoped()
    T01_TESTS.test_doc_sync_failure_codes_matches_fixture_and_enum()
    st01_mod.test_doc_sync_st01_selection_rules_and_scenario_matrices()


# ------------------- 2. Positive cases: pack, safe unpack, layout & checksums


def test_st02_pos_pack_unpack_and_verify_expected_release_evidence(tmp_path: Path) -> None:
    fixture = _load_fixture()
    expected_evidence = fixture["synthetic_release"]["expected_release_evidence"]
    meta, runtime_manifest, dev_manifest, licenses, attrs, texts = _release_inputs(fixture)

    with (
        unittest.mock.patch.object(socket, "socket", side_effect=AssertionError("offline only")),
        unittest.mock.patch.object(
            socket, "create_connection", side_effect=AssertionError("offline only")
        ),
    ):
        dev_bundle = assemble_release_notices(meta, dev_manifest, licenses, attrs, texts)
        rt_bundle = assemble_release_notices(meta, runtime_manifest, licenses, attrs, texts)

        assert dev_bundle.release_evidence == expected_evidence
        assert rt_bundle.notice_bundle_sha256 == dev_bundle.notice_bundle_sha256
        assert rt_bundle.notice_index["components"] == dev_bundle.notice_index["components"]
        assert rt_bundle.attachments == dev_bundle.attachments
        assert (
            rt_bundle.release_evidence["attachment_digests"]
            == expected_evidence["attachment_digests"]
        )
        assert (
            rt_bundle.release_evidence["included_component_keys"]
            == expected_evidence["included_component_keys"]
        )
        assert rt_bundle.notice_index["excluded_dev_or_unshipped_keys"] == []

        archive_dev = tmp_path / "release-dev.zip"
        archive_rt = tmp_path / "release-rt.zip"
        pack_release_notice_artifact(dev_bundle, archive_dev)
        pack_release_notice_artifact(rt_bundle, archive_rt)

        unpacked_dir = tmp_path / "unpacked"
        extracted = safe_unpack_release_archive(archive_dev, unpacked_dir)
        assert extracted == [
            "NOTICE.txt",
            "notices/index.json",
            "notices/synth-json-codec/1.2.0/NOTICE.txt",
            "notices/synth-json-codec/2.0.0/NOTICE.txt",
            "notices/synth-tls-shim/3.1.0/NOTICE.txt",
            "release-evidence.json",
        ]

        expected_texts = {k: v["notice_text"] for k, v in texts.items()}
        forbidden_dev = [
            "synth-dev-linter@0.8.0",
            "synth-build-packager@1.1.0",
            "synth-boinc-api-boundary@1.0.0",
            "synth-compute-worker-opt@0.5.0",
        ]
        result = verify_unpacked_release_notices(
            unpacked_dir,
            expected_evidence,
            expected_notice_texts=expected_texts,
            forbidden_dev_keys=forbidden_dev,
        )
        unpacked_rt_dir = tmp_path / "unpacked-rt"
        assert safe_unpack_release_archive(archive_rt, unpacked_rt_dir) == extracted
        rt_result = verify_unpacked_release_notices(
            unpacked_rt_dir,
            rt_bundle.release_evidence,
            expected_notice_texts=expected_texts,
            forbidden_dev_keys=forbidden_dev,
        )
        assert rt_result.passed is True
        assert rt_result.notice_bundle_sha256 == expected_evidence["notice_bundle_sha256"]

    assert result.passed is True
    assert result.release_id == "rel-synth-uad-2026-12-0"
    assert result.verified_component_keys == (
        "synth-json-codec@1.2.0",
        "synth-json-codec@2.0.0",
        "synth-tls-shim@3.1.0",
    )
    assert result.verified_attachments == (
        "notices/synth-json-codec/1.2.0/NOTICE.txt",
        "notices/synth-json-codec/2.0.0/NOTICE.txt",
        "notices/synth-tls-shim/3.1.0/NOTICE.txt",
    )
    assert result.notice_bundle_sha256 == expected_evidence["notice_bundle_sha256"]
    assert result.notice_index_sha256 == expected_evidence["notice_index_sha256"]


def test_st02_pos_unpacked_index_and_attachments_preserve_distinct_versions(
    tmp_path: Path,
) -> None:
    bundle, _, unpacked_dir, expected_texts = _assemble_and_unpack(tmp_path)

    index_doc = json.loads((unpacked_dir / "notices" / "index.json").read_text(encoding="utf-8"))
    evidence_doc = json.loads((unpacked_dir / "release-evidence.json").read_text(encoding="utf-8"))
    bundle_text = (unpacked_dir / "NOTICE.txt").read_text(encoding="utf-8")

    assert index_doc["component_count"] == 3
    assert index_doc["notice_bundle_sha256"] == compute_bytes_sha256(
        (unpacked_dir / "NOTICE.txt").read_bytes()
    )
    assert evidence_doc["notice_bundle_sha256"] == index_doc["notice_bundle_sha256"]
    assert evidence_doc["notice_index_sha256"] == compute_bytes_sha256(
        (unpacked_dir / "notices" / "index.json").read_bytes()
    )

    by_key = {f"{c['component_id']}@{c['version']}": c for c in index_doc["components"]}
    assert set(by_key.keys()) == {
        "synth-json-codec@1.2.0",
        "synth-json-codec@2.0.0",
        "synth-tls-shim@3.1.0",
    }

    # Version 1.2.0 vs 2.0.0 of synth-json-codec remain completely distinct.
    v120 = by_key["synth-json-codec@1.2.0"]
    v200 = by_key["synth-json-codec@2.0.0"]
    assert v120["license_spdx"] == "MIT"
    assert v200["license_spdx"] == "Apache-2.0"
    assert v120["notice_attachment_path"] == "notices/synth-json-codec/1.2.0/NOTICE.txt"
    assert v200["notice_attachment_path"] == "notices/synth-json-codec/2.0.0/NOTICE.txt"
    assert v120["notice_text_digest"] != v200["notice_text_digest"]
    assert v120["source_revision"] != v200["source_revision"]
    assert v120["retained_copyright_text"] != v200["retained_copyright_text"]
    assert v120["shipped_in_runtimes"] == ["runtime-api-py312", "runtime-collector-py312"]
    assert v200["shipped_in_runtimes"] == ["runtime-worker-py312"]

    for key, comp_row in by_key.items():
        att_path = comp_row["notice_attachment_path"]
        att_bytes = (unpacked_dir / att_path).read_bytes()
        att_digest = compute_bytes_sha256(att_bytes)
        assert att_digest == comp_row["notice_text_digest"]
        assert att_digest == evidence_doc["attachment_digests"][att_path]
        assert att_bytes.decode("utf-8") == normalize_notice_text(expected_texts[key])
        assert att_bytes.decode("utf-8").strip() in bundle_text
        assert comp_row["unverified_fields"] == []

    # Verify attribution-only referenced runtime component also packs & binds cleanly.
    fixture = _load_fixture()
    extra_attr = copy.deepcopy(
        fixture["st01_notice_selection_cases"]["extra_synthetic_records"]["attribution_only_component"]
    )
    meta, rt_manifest, _, licenses, attrs, texts = _release_inputs(fixture)
    rt_manifest.append(extra_attr["manifest_component"])
    licenses.append(extra_attr["license_record"])
    attrs.append(extra_attr["attribution_record"])
    texts["synth-metrics-exporter@1.4.0"] = extra_attr["notice_text_entry"]

    attr_bundle = assemble_release_notices(meta, rt_manifest, licenses, attrs, texts)
    attr_zip = tmp_path / "attr-release.zip"
    attr_dir = tmp_path / "attr-unpacked"
    pack_release_notice_artifact(attr_bundle, attr_zip)
    safe_unpack_release_archive(attr_zip, attr_dir)
    attr_res = verify_unpacked_release_notices(
        attr_dir,
        attr_bundle.release_evidence,
        expected_notice_texts={k: v["notice_text"] for k, v in texts.items()},
    )
    assert attr_res.passed is True
    assert "synth-metrics-exporter@1.4.0" in attr_res.verified_component_keys
    assert "notices/synth-metrics-exporter/1.4.0/NOTICE.txt" in attr_res.verified_attachments


def test_st02_pos_safe_unpack_allows_explicit_safe_directories(tmp_path: Path) -> None:
    bundle, _, _, expected_texts = _assemble_and_unpack(tmp_path, subdir="seed")
    archive_with_dirs = tmp_path / "with-dirs.zip"
    with zipfile.ZipFile(archive_with_dirs, "w") as zf:
        for d in ("notices/", "notices/synth-json-codec/", "notices/synth-json-codec/1.2.0/"):
            dir_info = zipfile.ZipInfo(d, date_time=(2026, 12, 6, 0, 0, 0))
            dir_info.external_attr = ((stat.S_IFDIR | 0o755) << 16) | 0x10
            zf.writestr(dir_info, b"")
        zf.writestr("NOTICE.txt", bundle.notice_bundle_text)
        zf.writestr("notices/index.json", bundle.notice_index_json)
        zf.writestr("release-evidence.json", canonical_json_dumps(bundle.release_evidence))
        for rel_path, content in bundle.attachments.items():
            zf.writestr(rel_path, content)

    out_dir = tmp_path / "dir-unpacked"
    extracted = safe_unpack_release_archive(archive_with_dirs, out_dir)
    assert "notices/index.json" in extracted
    res = verify_unpacked_release_notices(
        out_dir,
        bundle.release_evidence,
        expected_notice_texts=expected_texts,
    )
    assert res.passed is True


# ----------------------- 3. Negative controls: safe_unpack_release_archive


@pytest.mark.parametrize(
    "unsafe_member",
    [
        "../escape.txt",
        "notices/../../escape.txt",
        "notices/../evil.txt",
        "/etc/passwd",
        "/notices/index.json",
        "notices\\bad.txt",
        "notices\\synth-json-codec\\1.2.0\\NOTICE.txt",
        "./NOTICE.txt",
        "notices/./index.json",
        "/",
    ],
)
def test_st02_neg_safe_unpack_rejects_unsafe_paths(tmp_path: Path, unsafe_member: str) -> None:
    bad_zip = tmp_path / "unsafe-path.zip"
    with zipfile.ZipFile(bad_zip, "w") as zf:
        zf.writestr(unsafe_member, "synthetic-unsafe-content")

    with pytest.raises(NoticeComplianceError) as exc_info:
        safe_unpack_release_archive(bad_zip, tmp_path / "out")
    assert exc_info.value.code is NoticeErrorCode.UNSAFE_ARCHIVE_MEMBER


def test_st02_neg_validate_member_path_rejects_null_byte_and_empty() -> None:
    for raw_name in ("", "notices/null\x00byte.txt"):
        with pytest.raises(NoticeComplianceError) as exc_info:
            T01_MOD._validate_archive_member_path(raw_name)
        assert exc_info.value.code is NoticeErrorCode.UNSAFE_ARCHIVE_MEMBER


def test_st02_neg_safe_unpack_rejects_duplicate_entries_symlinks_and_limits(
    tmp_path: Path,
) -> None:
    # 1. Duplicate member path in zip archive
    dup_zip = tmp_path / "duplicate.zip"
    with zipfile.ZipFile(dup_zip, "w") as zf:
        zf.writestr("NOTICE.txt", "first")
        with pytest.warns(UserWarning, match="Duplicate name"):
            zf.writestr("NOTICE.txt", "second")
    with pytest.raises(NoticeComplianceError) as exc_dup:
        safe_unpack_release_archive(dup_zip, tmp_path / "out_dup")
    assert exc_dup.value.code is NoticeErrorCode.UNSAFE_ARCHIVE_MEMBER

    # 2. Symlink member
    sym_zip = tmp_path / "symlink.zip"
    with zipfile.ZipFile(sym_zip, "w") as zf:
        info = zipfile.ZipInfo("notices/symlink-member")
        info.external_attr = ((stat.S_IFLNK | 0o777) & 0xFFFF) << 16
        zf.writestr(info, "../outside")
    with pytest.raises(NoticeComplianceError) as exc_sym:
        safe_unpack_release_archive(sym_zip, tmp_path / "out_sym")
    assert exc_sym.value.code is NoticeErrorCode.UNSAFE_ARCHIVE_MEMBER

    # 3. Exceeds max_files limit
    many_zip = tmp_path / "many.zip"
    with zipfile.ZipFile(many_zip, "w") as zf:
        for idx in range(5):
            zf.writestr(f"notices/file-{idx}.txt", "x")
    with pytest.raises(NoticeComplianceError) as exc_count:
        safe_unpack_release_archive(many_zip, tmp_path / "out_many", max_files=4)
    assert exc_count.value.code is NoticeErrorCode.ARCHIVE_LIMIT_EXCEEDED

    # 4. Single entry exceeds max_total_bytes
    big_single_zip = tmp_path / "big-single.zip"
    with zipfile.ZipFile(big_single_zip, "w") as zf:
        zf.writestr("NOTICE.txt", "A" * 2048)
    with pytest.raises(NoticeComplianceError) as exc_single:
        safe_unpack_release_archive(big_single_zip, tmp_path / "out_single", max_total_bytes=1024)
    assert exc_single.value.code is NoticeErrorCode.ARCHIVE_LIMIT_EXCEEDED

    # 5. Cumulative uncompressed bytes across entries exceed max_total_bytes
    cum_zip = tmp_path / "cumulative-big.zip"
    with zipfile.ZipFile(cum_zip, "w") as zf:
        zf.writestr("a.txt", "A" * 600)
        zf.writestr("b.txt", "B" * 600)
    with pytest.raises(NoticeComplianceError) as exc_cum:
        safe_unpack_release_archive(cum_zip, tmp_path / "out_cum", max_total_bytes=1024)
    assert exc_cum.value.code is NoticeErrorCode.ARCHIVE_LIMIT_EXCEEDED


# ------------------- 4. Negative controls: verify_unpacked_release_notices


@pytest.mark.parametrize(
    "rel_path_to_delete",
    [
        "NOTICE.txt",
        "notices/index.json",
        "release-evidence.json",
        "notices/synth-json-codec/2.0.0/NOTICE.txt",
    ],
)
def test_st02_neg_missing_required_release_file_or_attachment(
    tmp_path: Path,
    rel_path_to_delete: str,
) -> None:
    bundle, _, unpacked_dir, _ = _assemble_and_unpack(tmp_path)
    (unpacked_dir / rel_path_to_delete).unlink()

    with pytest.raises(NoticeComplianceError) as exc_info:
        verify_unpacked_release_notices(unpacked_dir, bundle.release_evidence)
    assert exc_info.value.code is NoticeErrorCode.MISSING_NOTICE_ATTACHMENT


def test_st02_neg_collapsed_version_in_index_or_evidence_fails_closed(tmp_path: Path) -> None:
    bundle, _, unpacked_dir, _ = _assemble_and_unpack(tmp_path)
    index_doc = json.loads((unpacked_dir / "notices" / "index.json").read_text(encoding="utf-8"))
    # Drop v2.0.0 from index while keeping v1.2.0 (simulating collapsed version entries)
    index_doc["components"] = [
        row
        for row in index_doc["components"]
        if not (row["component_id"] == "synth-json-codec" and row["version"] == "2.0.0")
    ]
    index_doc["component_count"] = len(index_doc["components"])
    updated_evidence = _rewrite_index_and_evidence(
        unpacked_dir, index_doc, bundle.release_evidence
    )

    with pytest.raises(NoticeComplianceError) as exc_info:
        verify_unpacked_release_notices(unpacked_dir, updated_evidence)
    assert exc_info.value.code is NoticeErrorCode.MISSING_NOTICE_ATTACHMENT


def test_st02_neg_unexpected_unindexed_or_unbound_attachment_fails_closed(
    tmp_path: Path,
) -> None:
    # 1. Extra unindexed attachment file under notices/
    bundle, _, unpacked_dir, _ = _assemble_and_unpack(tmp_path, subdir="extra_disk")
    (unpacked_dir / "notices" / "synth-json-codec" / "3.0.0").mkdir(parents=True, exist_ok=True)
    (unpacked_dir / "notices" / "synth-json-codec" / "3.0.0" / "NOTICE.txt").write_text(
        "Unindexed synthetic notice\n", encoding="utf-8"
    )
    with pytest.raises(NoticeComplianceError) as exc_extra:
        verify_unpacked_release_notices(unpacked_dir, bundle.release_evidence)
    assert exc_extra.value.code is NoticeErrorCode.UNEXPECTED_NOTICE_ATTACHMENT

    # 2. Index row references attachment path not bound in release_evidence.attachment_digests
    bundle2, _, unpacked_dir2, _ = _assemble_and_unpack(tmp_path, subdir="unbound_idx")
    idx_doc = json.loads((unpacked_dir2 / "notices" / "index.json").read_text(encoding="utf-8"))
    idx_doc["components"][0]["notice_attachment_path"] = "notices/unbound/1.0.0/NOTICE.txt"
    updated_ev = _rewrite_index_and_evidence(unpacked_dir2, idx_doc, bundle2.release_evidence)
    with pytest.raises(NoticeComplianceError) as exc_unbound:
        verify_unpacked_release_notices(unpacked_dir2, updated_ev)
    assert exc_unbound.value.code is NoticeErrorCode.UNEXPECTED_NOTICE_ATTACHMENT


def test_st02_neg_attachment_bundle_and_index_digest_tampering(tmp_path: Path) -> None:
    # 1. Tampered attachment file on disk
    bundle, _, dir_att, _ = _assemble_and_unpack(tmp_path, subdir="tamper_att")
    (dir_att / "notices" / "synth-json-codec" / "1.2.0" / "NOTICE.txt").write_text(
        "Tampered MIT notice\n", encoding="utf-8"
    )
    with pytest.raises(NoticeComplianceError) as exc_att:
        verify_unpacked_release_notices(dir_att, bundle.release_evidence)
    assert exc_att.value.code is NoticeErrorCode.ATTACHMENT_DIGEST_MISMATCH

    # 2. Tampered attachment that self-signs its own index/evidence but violates expected_notice_texts
    bundle2, _, dir_exp, expected_texts = _assemble_and_unpack(tmp_path, subdir="tamper_exp")
    replaced_text = "Synthetic JSON Codec v2.0.0\nReplaced notice body\n"
    att_rel = "notices/synth-json-codec/2.0.0/NOTICE.txt"
    (dir_exp / att_rel).write_text(replaced_text, encoding="utf-8")
    new_att_sha = compute_text_sha256(replaced_text)
    idx2 = json.loads((dir_exp / "notices" / "index.json").read_text(encoding="utf-8"))
    for row in idx2["components"]:
        if row["notice_attachment_path"] == att_rel:
            row["notice_text_digest"] = new_att_sha
    ev2 = copy.deepcopy(bundle2.release_evidence)
    ev2["attachment_digests"][att_rel] = new_att_sha
    ev2 = _rewrite_index_and_evidence(dir_exp, idx2, ev2)
    with pytest.raises(NoticeComplianceError) as exc_exp:
        verify_unpacked_release_notices(
            dir_exp,
            ev2,
            expected_notice_texts=expected_texts,
        )
    assert exc_exp.value.code is NoticeErrorCode.ATTACHMENT_DIGEST_MISMATCH

    # 3. Tampered NOTICE.txt
    bundle3, _, dir_bnd, _ = _assemble_and_unpack(tmp_path, subdir="tamper_bnd")
    (dir_bnd / "NOTICE.txt").write_text("Tampered top-level NOTICE.txt\n", encoding="utf-8")
    with pytest.raises(NoticeComplianceError) as exc_bnd:
        verify_unpacked_release_notices(dir_bnd, bundle3.release_evidence)
    assert exc_bnd.value.code is NoticeErrorCode.BUNDLE_DIGEST_MISMATCH

    # 4. NOTICE.txt missing component text even when bundle sha is rewritten to match
    bundle4, _, dir_missing_text, _ = _assemble_and_unpack(tmp_path, subdir="missing_in_bnd")
    truncated_bundle = "THIRD-PARTY SOFTWARE NOTICES\nTruncated bundle.\n"
    (dir_missing_text / "NOTICE.txt").write_text(truncated_bundle, encoding="utf-8")
    new_bnd_sha = compute_text_sha256(truncated_bundle)
    idx4 = json.loads((dir_missing_text / "notices" / "index.json").read_text(encoding="utf-8"))
    idx4["notice_bundle_sha256"] = new_bnd_sha
    ev4 = copy.deepcopy(bundle4.release_evidence)
    ev4["notice_bundle_sha256"] = new_bnd_sha
    ev4 = _rewrite_index_and_evidence(dir_missing_text, idx4, ev4)
    with pytest.raises(NoticeComplianceError) as exc_missing_in_bnd:
        verify_unpacked_release_notices(dir_missing_text, ev4)
    assert exc_missing_in_bnd.value.code is NoticeErrorCode.BUNDLE_DIGEST_MISMATCH

    # 5. Tampered notices/index.json on disk
    bundle5, _, dir_idx, _ = _assemble_and_unpack(tmp_path, subdir="tamper_idx")
    idx5 = json.loads((dir_idx / "notices" / "index.json").read_text(encoding="utf-8"))
    idx5["release_version"] = "tampered-version"
    (dir_idx / "notices" / "index.json").write_text(canonical_json_dumps(idx5), encoding="utf-8")
    with pytest.raises(NoticeComplianceError) as exc_idx:
        verify_unpacked_release_notices(dir_idx, bundle5.release_evidence)
    assert exc_idx.value.code is NoticeErrorCode.INDEX_DIGEST_MISMATCH

    # 6. Tampered release-evidence.json on disk
    bundle6, _, dir_ev, _ = _assemble_and_unpack(tmp_path, subdir="tamper_ev")
    ev6 = copy.deepcopy(bundle6.release_evidence)
    ev6["release_artifact_digest"] = f"sha256:{'9' * 64}"
    (dir_ev / "release-evidence.json").write_text(canonical_json_dumps(ev6), encoding="utf-8")
    with pytest.raises(NoticeComplianceError) as exc_ev:
        verify_unpacked_release_notices(dir_ev, bundle6.release_evidence)
    assert exc_ev.value.code is NoticeErrorCode.INDEX_DIGEST_MISMATCH


def test_st02_neg_schema_duplicate_index_and_dev_leak_detected(tmp_path: Path) -> None:
    # 1. Invalid notices/index.json components schema
    bundle, _, dir_schema, _ = _assemble_and_unpack(tmp_path, subdir="bad_schema")
    idx_schema = json.loads((dir_schema / "notices" / "index.json").read_text(encoding="utf-8"))
    idx_schema["components"] = {"not": "a list"}
    ev_schema = _rewrite_index_and_evidence(dir_schema, idx_schema, bundle.release_evidence)
    with pytest.raises(NoticeComplianceError) as exc_schema:
        verify_unpacked_release_notices(dir_schema, ev_schema)
    assert exc_schema.value.code is NoticeErrorCode.INVALID_SCHEMA

    # 2. Duplicate component@version entry in notices/index.json
    bundle2, _, dir_dup, _ = _assemble_and_unpack(tmp_path, subdir="dup_idx")
    idx_dup = json.loads((dir_dup / "notices" / "index.json").read_text(encoding="utf-8"))
    idx_dup["components"].append(copy.deepcopy(idx_dup["components"][0]))
    ev_dup = _rewrite_index_and_evidence(dir_dup, idx_dup, bundle2.release_evidence)
    with pytest.raises(NoticeComplianceError) as exc_dup:
        verify_unpacked_release_notices(dir_dup, ev_dup)
    assert exc_dup.value.code is NoticeErrorCode.CONFLICTING_NOTICE_OBLIGATION

    # 3. Forbidden dev key leaked into NOTICE.txt text
    bundle3, _, dir_leak_txt, _ = _assemble_and_unpack(tmp_path, subdir="leak_txt")
    leaked_bundle_txt = bundle3.notice_bundle_text + "\nsynth-dev-linter@0.8.0\n"
    (dir_leak_txt / "NOTICE.txt").write_text(leaked_bundle_txt, encoding="utf-8")
    new_bnd_sha = compute_text_sha256(leaked_bundle_txt)
    idx_leak = json.loads((dir_leak_txt / "notices" / "index.json").read_text(encoding="utf-8"))
    idx_leak["notice_bundle_sha256"] = new_bnd_sha
    ev_leak = copy.deepcopy(bundle3.release_evidence)
    ev_leak["notice_bundle_sha256"] = new_bnd_sha
    ev_leak = _rewrite_index_and_evidence(dir_leak_txt, idx_leak, ev_leak)
    with pytest.raises(NoticeComplianceError) as exc_leak:
        verify_unpacked_release_notices(
            dir_leak_txt,
            ev_leak,
            forbidden_dev_keys=["synth-dev-linter@0.8.0"],
        )
    assert exc_leak.value.code is NoticeErrorCode.DEV_PACKAGE_LEAK


# ------ 5. Three-collection isolation, compute opt-in, & unverified states


def test_st02_three_collection_isolation_and_secret_rejection_in_packaged_evidence(
    tmp_path: Path,
) -> None:
    bundle, _, unpacked_dir, _ = _assemble_and_unpack(tmp_path)

    for bad_collection in ("user_data", "hardware_catalog"):
        bad_evidence = copy.deepcopy(bundle.release_evidence)
        bad_evidence["source_collection"] = bad_collection
        with pytest.raises(NoticeComplianceError) as exc_col:
            verify_unpacked_release_notices(unpacked_dir, bad_evidence)
        assert exc_col.value.code is NoticeErrorCode.COLLECTION_BOUNDARY_VIOLATION

    for forbidden_key in (
        "tenant_id",
        "device_id",
        "device_uuid",
        "installation_id",
        "user_id",
        "subject_id",
        "unit_serial",
        "serial_number",
        "cpid",
        "raw_value",
        "raw_payload",
        "api_key",
        "private_key",
    ):
        idx_doc = json.loads((unpacked_dir / "notices" / "index.json").read_text(encoding="utf-8"))
        idx_doc["components"][0]["nested"] = {forbidden_key: "synthetic-placeholder"}
        ev_poisoned = _rewrite_index_and_evidence(unpacked_dir, idx_doc, bundle.release_evidence)
        with pytest.raises(NoticeComplianceError) as exc_key:
            verify_unpacked_release_notices(unpacked_dir, ev_poisoned)
        assert exc_key.value.code is NoticeErrorCode.COLLECTION_BOUNDARY_VIOLATION, forbidden_key


def test_st02_passive_discovery_vs_compute_opt_in_gate(tmp_path: Path) -> None:
    posture = {
        "passive_discovery_only": True,
        "operational_approval_granted": False,
    }
    fixture = _load_fixture()
    opt_bundle_data = copy.deepcopy(
        fixture["st01_notice_selection_cases"]["extra_synthetic_records"]["compute_opt_in_component"]
    )
    meta, rt_manifest, _, licenses, attrs, texts = _release_inputs(fixture)
    rt_manifest.append(opt_bundle_data["manifest_component"])
    licenses.append(opt_bundle_data["license_record"])
    attrs.append(opt_bundle_data["attribution_record"])
    texts["synth-compute-worker-opt@0.5.0"] = opt_bundle_data["notice_text_entry"]

    # Passive default posture blocks shipped optional compute component.
    with pytest.raises(NoticeComplianceError) as exc_opt:
        assemble_release_notices(
            meta,
            rt_manifest,
            licenses,
            attrs,
            texts,
            compute_opt_in_enabled=posture["operational_approval_granted"],
        )
    assert exc_opt.value.code is NoticeErrorCode.COMPUTE_OPT_IN_REQUIRED

    # Non-passive execution_mode inside unpacked release evidence also fails closed.
    bundle_seed, _, unpacked_seed, _ = _assemble_and_unpack(tmp_path, subdir="passive_seed")
    active_ev = copy.deepcopy(bundle_seed.release_evidence)
    active_ev["execution_mode"] = "compute_active"
    with pytest.raises(NoticeComplianceError) as exc_mode:
        verify_unpacked_release_notices(unpacked_seed, active_ev)
    assert exc_mode.value.code is NoticeErrorCode.COMPUTE_OPT_IN_REQUIRED

    # With explicit opt-in granted, packing, unpacking, and verification succeed.
    opt_bundle = assemble_release_notices(
        meta,
        rt_manifest,
        licenses,
        attrs,
        texts,
        compute_opt_in_enabled=True,
    )
    opt_zip = tmp_path / "opt-in.zip"
    opt_dir = tmp_path / "opt-in-unpacked"
    pack_release_notice_artifact(opt_bundle, opt_zip)
    safe_unpack_release_archive(opt_zip, opt_dir)
    res = verify_unpacked_release_notices(
        opt_dir,
        opt_bundle.release_evidence,
        expected_notice_texts={k: v["notice_text"] for k, v in texts.items()},
    )
    assert res.passed is True
    assert "synth-compute-worker-opt@0.5.0" in res.verified_component_keys


def test_st02_explicit_unverified_and_unknown_states_block_assembly() -> None:
    meta, rt_manifest, _, licenses, attrs, texts = _release_inputs()

    unverified_attr = copy.deepcopy(attrs)
    unverified_attr[0]["unverified_fields"] = ["retained_copyright_text"]
    with pytest.raises(NoticeComplianceError) as exc_unver:
        assemble_release_notices(meta, rt_manifest, licenses, unverified_attr, texts)
    assert exc_unver.value.code is NoticeErrorCode.UNVERIFIED_EVIDENCE_FIELDS

    for bad_field, bad_value in (("concluded_status", "unknown"), ("license_spdx", "UNKNOWN")):
        unknown_lic = copy.deepcopy(licenses)
        unknown_lic[0][bad_field] = bad_value
        with pytest.raises(NoticeComplianceError) as exc_unk:
            assemble_release_notices(meta, rt_manifest, unknown_lic, attrs, texts)
        assert exc_unk.value.code is NoticeErrorCode.UNAPPROVED_OR_UNKNOWN_LICENSE


# ------- 6. Scoped verification report & explicit unexercised capabilities


def collect_unexercised_capabilities() -> list[dict[str, str]]:
    """Return explicit unexercised capability records for offline verification."""
    return [dict(item) for item in UNEXERCISED_CAPABILITIES]


def build_st02_verification_report() -> dict[str, Any]:
    """Replay ST02 packaging & checksum invariants in-memory with zero disk mutation."""
    pinned_paths = {
        "notices_doc": DOC_PATH,
        "notices_fixture": FIXTURE_PATH,
        "parent_t01_module": PARENT_MODULE_PATH,
        "parent_t01_tests": PARENT_TEST_PATH,
        "sibling_st01_tests": SIBLING_ST01_PATH,
    }
    pre_hashes = {name: _sha256_file(path) for name, path in pinned_paths.items()}

    fixture = _load_fixture()
    expected_evidence = fixture["synthetic_release"]["expected_release_evidence"]
    meta, rt_manifest, dev_manifest, licenses, attrs, texts = _release_inputs(fixture)

    dev_bundle = assemble_release_notices(meta, dev_manifest, licenses, attrs, texts)
    rt_bundle = assemble_release_notices(meta, rt_manifest, licenses, attrs, texts)

    post_hashes = {name: _sha256_file(path) for name, path in pinned_paths.items()}

    return {
        "work_item": WORK_ITEM_ID,
        "issue": ISSUE_NUMBER,
        "parent_work_item": PARENT_WORK_ITEM_ID,
        "parent_issue": PARENT_ISSUE_NUMBER,
        "sibling_work_item": SIBLING_WORK_ITEM_ID,
        "sibling_issue": SIBLING_ISSUE_NUMBER,
        "work_package": WP_ID,
        "work_package_issue": WP_ISSUE_NUMBER,
        "invariant": PACKAGE_INVARIANT,
        "offline_only": True,
        "live_network_used": False,
        "live_database_used": False,
        "passive_discovery_only": True,
        "operational_approval_granted": False,
        "pinned_artifacts_unmutated": pre_hashes == post_hashes,
        "all_passed": (
            dev_bundle.release_evidence == expected_evidence
            and rt_bundle.notice_bundle_sha256 == expected_evidence["notice_bundle_sha256"]
            and rt_bundle.notice_index["components"] == dev_bundle.notice_index["components"]
            and rt_bundle.release_evidence["attachment_digests"]
            == expected_evidence["attachment_digests"]
        ),
        "exercised": {
            "included_component_keys": list(expected_evidence["included_component_keys"]),
            "attachment_count": len(expected_evidence["attachment_digests"]),
            "notice_failure_codes": len(fixture["notice_failure_codes"]),
            "notice_selection_rules": len(fixture["notice_selection_rules"]),
        },
        "unexercised_capabilities": collect_unexercised_capabilities(),
    }


def test_st02_scoped_verification_report_and_unexercised_capabilities() -> None:
    report = build_st02_verification_report()
    assert report["work_item"] == WORK_ITEM_ID
    assert report["issue"] == ISSUE_NUMBER
    assert report["parent_work_item"] == PARENT_WORK_ITEM_ID
    assert report["parent_issue"] == PARENT_ISSUE_NUMBER
    assert report["sibling_work_item"] == SIBLING_WORK_ITEM_ID
    assert report["sibling_issue"] == SIBLING_ISSUE_NUMBER
    assert report["work_package"] == WP_ID
    assert report["work_package_issue"] == WP_ISSUE_NUMBER
    assert report["offline_only"] is True
    assert report["live_network_used"] is False
    assert report["live_database_used"] is False
    assert report["passive_discovery_only"] is True
    assert report["operational_approval_granted"] is False
    assert report["pinned_artifacts_unmutated"] is True
    assert report["all_passed"] is True
    assert report["exercised"] == {
        "included_component_keys": [
            "synth-json-codec@1.2.0",
            "synth-json-codec@2.0.0",
            "synth-tls-shim@3.1.0",
        ],
        "attachment_count": 3,
        "notice_failure_codes": len(NoticeErrorCode),
        "notice_selection_rules": 7,
    }

    unexercised = report["unexercised_capabilities"]
    assert len(unexercised) == len(UNEXERCISED_CAPABILITIES) == 4
    assert {item["status"] for item in unexercised} == {
        "not_run",
        "unknown",
        "not_supported",
    }

    seen_ids: set[str] = set()
    for item in unexercised:
        cid = item["capability_id"]
        assert cid.startswith("UNEXERCISED-")
        assert cid not in seen_ids
        seen_ids.add(cid)
        assert item["area"]
        assert item["reason"]
        evidence_path = ROOT / item["evidence_ref"]
        assert evidence_path.is_file(), item["evidence_ref"]
        assert item["contract_keyword"] in evidence_path.read_text(encoding="utf-8"), cid
