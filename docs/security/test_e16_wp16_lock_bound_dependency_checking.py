"""Offline contract tests for lock-bound dependency checking (#1218).

Covers:
  - UAD-E16-WP16 (#1202) & UAD-E16-WP16-T01 (#1218): Exact lockfile SHA-256
    digest binding, pinned advisory snapshot provenance, visibility of
    unresolved scans, and duplicate versions across production vs. development
    scopes.
  - UAD-E16-WP16-T01-ST01 (#1245): Component lockfile inventory and resolution
    metadata, version/parent preservation, and diamond dependency traversal with
    a transitive advisory.
  - UAD-E16-WP16-T01-ST02 (#1246): Snapshot-to-snapshot remediation evidence,
    scoped patch boundaries, test scope verification, residual advisory state,
    and denial of false-fix claims when an affected version is unchanged or
    still vulnerable.

Stdlib-only Python 3.12+ (plus pytest). 100% offline, synthetic fixtures only.
"""

from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
import sys

import pytest

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
MODULE_PATH = HERE / "e16_wp16_lock_bound_dependency_checking.py"

SPEC = importlib.util.spec_from_file_location(
    "e16_wp16_lock_bound_dependency_checking",
    MODULE_PATH,
)
assert SPEC is not None and SPEC.loader is not None
MOD = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = MOD
SPEC.loader.exec_module(MOD)

DependencyCheckError = MOD.DependencyCheckError
DependencyCheckReasonCode = MOD.DependencyCheckReasonCode
DependencyGraph = MOD.DependencyGraph
assert_collection_boundary = MOD.assert_collection_boundary
compute_canonical_sha256 = MOD.compute_canonical_sha256
parse_lock_inventory_from_doc = MOD.parse_lock_inventory_from_doc
parse_reason_codes_from_doc = MOD.parse_reason_codes_from_doc
scan_lock_snapshot = MOD.scan_lock_snapshot
validate_lock_inventory_entry = MOD.validate_lock_inventory_entry
verify_remediation = MOD.verify_remediation
version_satisfies_range = MOD.version_satisfies_range

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "security" / "dependency-scanning.json"
DOC_PATH = HERE / "dependency-scanning.md"

FORBIDDEN_SECURITY_FIXTURE_KEYS = frozenset(
    {
        "client_secret",
        "api_key",
        "password",
        "serial_number",
        "private_key",
        "secret",
        "token",
    }
)


def _fixture() -> dict:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _doc() -> str:
    return DOC_PATH.read_text(encoding="utf-8")


# --------------------------------------------------------------- fixture & doc parity


def test_fixture_is_synthetic_offline_and_free_of_forbidden_keys() -> None:
    fixture = _fixture()
    assert fixture["synthetic_only"] is True
    assert fixture["contains_real_pii_or_serials"] is False
    assert fixture["offline_only"] is True
    assert fixture["no_live_network_calls"] is True

    keys: set[str] = set()

    def _collect(obj: object) -> None:
        if isinstance(obj, dict):
            for k, v in obj.items():
                keys.add(str(k).lower())
                _collect(v)
        elif isinstance(obj, list):
            for item in obj:
                _collect(item)

    _collect(fixture)
    assert not (keys & FORBIDDEN_SECURITY_FIXTURE_KEYS), sorted(
        keys & FORBIDDEN_SECURITY_FIXTURE_KEYS
    )
    assert_collection_boundary(fixture)


def test_doc_tables_match_fixture_exact_parity() -> None:
    fixture = _fixture()
    doc_text = _doc()

    doc_inventory = parse_lock_inventory_from_doc(doc_text)
    assert doc_inventory == fixture["lock_inventory"]

    doc_reasons = parse_reason_codes_from_doc(doc_text)
    assert doc_reasons == fixture["reason_codes"]

    enum_codes = {code.value for code in DependencyCheckReasonCode}
    fixture_codes = {item["reason_code"] for item in fixture["reason_codes"]}
    assert fixture_codes == enum_codes


# --------------------------------------------------------------- ST01: inventory & graph


def test_lock_inventory_entries_validate_and_reject_bad_boundaries() -> None:
    fixture = _fixture()
    for entry in fixture["lock_inventory"]:
        validate_lock_inventory_entry(entry)

    bad_compute = copy.deepcopy(fixture["lock_inventory"][0])
    bad_compute["root_scopes"] = ["optional_compute"]
    bad_compute["compute_opt_in_required"] = False
    with pytest.raises(DependencyCheckError) as exc_info:
        validate_lock_inventory_entry(bad_compute)
    assert exc_info.value.reason_code is DependencyCheckReasonCode.COMPUTE_OPT_IN_REQUIRED

    bad_scope = copy.deepcopy(fixture["lock_inventory"][0])
    bad_scope["root_scopes"] = ["unknown_scope"]
    with pytest.raises(DependencyCheckError) as exc_info2:
        validate_lock_inventory_entry(bad_scope)
    assert exc_info2.value.reason_code is DependencyCheckReasonCode.SCOPE_BOUNDARY_VIOLATION

    bad_boundary = copy.deepcopy(fixture["lock_inventory"][0])
    bad_boundary["collection_boundary"] = "user_data"
    with pytest.raises(DependencyCheckError) as exc_info3:
        validate_lock_inventory_entry(bad_boundary)
    assert (
        exc_info3.value.reason_code
        is DependencyCheckReasonCode.COLLECTION_BOUNDARY_VIOLATION
    )


def test_diamond_dependency_traversal_with_transitive_advisory_st01() -> None:
    fixture = _fixture()
    diamond = fixture["lock_snapshots"]["diamond_transitive_advisory"]
    adv_snap = fixture["advisory_snapshots"]["pinned_2026_06_01"]

    report = scan_lock_snapshot(diamond, adv_snap, scope="production")
    assert report.scan_status == "vulnerable"
    assert report.release_gate_blocked is True
    assert report.unresolved_visible is False
    assert report.lockfile_digest_sha256 == diamond["lockfile_digest_sha256"]
    assert report.advisory_snapshot_ref == adv_snap["advisory_snapshot_ref"]
    assert (
        report.advisory_snapshot_digest_sha256
        == adv_snap["advisory_snapshot_digest_sha256"]
    )

    assert len(report.findings) == 1
    finding = report.findings[0]
    assert finding.advisory_id == "GHSA-0000-test-1001"
    assert finding.package_name == "example-tls-parser"
    assert finding.resolved_version == "1.0.3"
    assert finding.provenance_status == "verified_pinned"
    assert finding.affected_paths == (
        (
            "uad-api-synthetic@1.0.0#production",
            "example-http-client@2.1.0#production",
            "example-tls-parser@1.0.3#production",
        ),
        (
            "uad-api-synthetic@1.0.0#production",
            "example-telemetry-sdk@1.4.0#production",
            "example-tls-parser@1.0.3#production",
        ),
    )


def test_duplicate_versions_stay_distinct_and_separate_prod_vs_dev_scopes() -> None:
    fixture = _fixture()
    dup_snap = fixture["lock_snapshots"]["duplicate_versions_and_scopes"]
    adv_snap = fixture["advisory_snapshots"]["pinned_2026_06_01"]

    prod_report = scan_lock_snapshot(dup_snap, adv_snap, scope="production")
    assert prod_report.scan_status == "verified_clean"
    assert prod_report.release_gate_blocked is False
    assert prod_report.findings == ()

    prod_codecs = [
        n for n in prod_report.traversed_nodes if n.package_name == "example-codec"
    ]
    assert len(prod_codecs) == 2
    assert {(n.resolved_version, n.parent_ids) for n in prod_codecs} == {
        ("1.2.0", ("example-ingest-core@3.0.0#production",)),
        ("2.0.1", ("example-archive-adapter@1.1.0#production",)),
    }

    dev_report = scan_lock_snapshot(dup_snap, adv_snap, scope="development")
    assert dev_report.scan_status == "vulnerable"
    assert dev_report.release_gate_blocked is True
    assert len(dev_report.findings) == 1
    dev_finding = dev_report.findings[0]
    assert dev_finding.advisory_id == "GHSA-0000-test-2002"
    assert dev_finding.package_name == "example-yaml-parser"
    assert dev_finding.resolved_version == "1.4.0"
    assert dev_finding.scope == "development"
    assert dev_finding.affected_paths == (
        (
            "uad-dev-harness@0.4.0#development",
            "example-test-runner@0.9.0#development",
            "example-yaml-parser@1.4.0#development",
        ),
    )

    all_nodes = DependencyGraph(dup_snap).traverse_scope("all")
    yaml_nodes = [n for n in all_nodes if n.package_name == "example-yaml-parser"]
    assert {(n.resolved_version, n.scope) for n in yaml_nodes} == {
        ("1.5.0", "production"),
        ("1.4.0", "development"),
    }


def test_duplicate_node_id_collision_fails_closed() -> None:
    fixture = _fixture()
    snap = copy.deepcopy(fixture["lock_snapshots"]["clean_shipped_lock_set"])
    snap["nodes"].append(copy.deepcopy(snap["nodes"][0]))
    with pytest.raises(DependencyCheckError) as exc_info:
        DependencyGraph(snap)
    assert exc_info.value.reason_code is DependencyCheckReasonCode.DUPLICATE_NODE_COLLISION


# --------------------------------------------------------------- T01: digests & unresolved


def test_clean_shipped_lock_set_passes_with_pinned_digests() -> None:
    fixture = _fixture()
    clean = fixture["lock_snapshots"]["clean_shipped_lock_set"]
    adv_snap = fixture["advisory_snapshots"]["pinned_2026_06_01"]

    report = scan_lock_snapshot(clean, adv_snap, scope="production")
    assert report.scan_status == "verified_clean"
    assert report.release_gate_blocked is False
    assert report.unresolved_visible is False
    assert report.unresolved_reasons == ()
    assert report.unverified_fields == ()
    assert report.findings == ()


@pytest.mark.parametrize(
    ("lock_key", "adv_key", "expected_reason", "expected_unverified"),
    [
        (
            "unresolved_missing_digest",
            "pinned_2026_06_01",
            "missing_lockfile_digest",
            "lockfile_digest_sha256",
        ),
        (
            "unresolved_digest_mismatch",
            "pinned_2026_06_01",
            "lockfile_digest_mismatch",
            "lockfile_digest_sha256",
        ),
        (
            "clean_shipped_lock_set",
            "unpinned_floating",
            "unpinned_advisory_snapshot",
            "advisory_snapshot_digest_sha256",
        ),
        (
            "clean_shipped_lock_set",
            "tampered_digest",
            "advisory_snapshot_digest_mismatch",
            "advisory_snapshot_digest_sha256",
        ),
        (
            "clean_shipped_lock_set",
            None,
            "advisory_snapshot_unavailable",
            "advisory_snapshot_digest_sha256",
        ),
        (
            "unresolved_transitive_node",
            "pinned_2026_06_01",
            "unresolved_dependency_node",
            "resolved_version",
        ),
    ],
)
def test_unresolved_scans_stay_visible_and_block_release(
    lock_key: str,
    adv_key: str | None,
    expected_reason: str,
    expected_unverified: str,
) -> None:
    fixture = _fixture()
    lock_snap = fixture["lock_snapshots"][lock_key]
    adv_snap = fixture["advisory_snapshots"][adv_key] if adv_key else None

    report = scan_lock_snapshot(lock_snap, adv_snap, scope="production")
    assert report.scan_status == "unresolved"
    assert report.unresolved_visible is True
    assert report.release_gate_blocked is True
    assert expected_reason in report.unresolved_reasons
    assert expected_unverified in report.unverified_fields


# --------------------------------------------------------------- ST02: remediation evidence


def test_remediation_cases_verify_snapshot_comparison_and_deny_false_fixes() -> None:
    fixture = _fixture()
    adv_snap = fixture["advisory_snapshots"]["pinned_2026_06_01"]

    for case in fixture["remediation_cases"]:
        before_snap = fixture["lock_snapshots"][case["before_snapshot_key"]]
        after_snap = fixture["lock_snapshots"][case["after_snapshot_key"]]
        result = verify_remediation(
            remedy=case["remedy"],
            before_snapshot=before_snap,
            after_snapshot=after_snap,
            advisory_snapshot=adv_snap,
        )
        assert result.accepted is case["expected_accepted"], (
            case["case_id"],
            result.reason_codes,
        )
        assert list(result.reason_codes) == case["expected_reason_codes"], case["case_id"]
        assert result.residual_advisory_state == case["remedy"]["residual_advisory_state"]
        assert list(result.test_scope) == case["remedy"]["test_scope"]


def test_remediation_rejects_failed_test_results_and_unresolved_after_snapshot() -> None:
    fixture = _fixture()
    adv_snap = fixture["advisory_snapshots"]["pinned_2026_06_01"]
    before_snap = fixture["lock_snapshots"]["diamond_transitive_advisory"]
    clean_snap = fixture["lock_snapshots"]["clean_shipped_lock_set"]
    unresolved_after = fixture["lock_snapshots"]["unresolved_missing_digest"]

    valid_remedy = copy.deepcopy(fixture["remediation_cases"][0]["remedy"])
    valid_remedy["test_results_passed"] = False
    failed_tests = verify_remediation(
        remedy=valid_remedy,
        before_snapshot=before_snap,
        after_snapshot=clean_snap,
        advisory_snapshot=adv_snap,
    )
    assert failed_tests.accepted is False
    assert "remediation_insufficient_test_scope" in failed_tests.reason_codes

    valid_remedy["test_results_passed"] = True
    unresolved_claim = verify_remediation(
        remedy=valid_remedy,
        before_snapshot=before_snap,
        after_snapshot=unresolved_after,
        advisory_snapshot=adv_snap,
    )
    assert unresolved_claim.accepted is False
    assert "missing_lockfile_digest" in unresolved_claim.reason_codes


# --------------------------------------------------------------- architectural constraints


def test_three_collection_isolation_rejects_user_and_unit_identifiers() -> None:
    fixture = _fixture()
    adv_snap = fixture["advisory_snapshots"]["pinned_2026_06_01"]

    for forbidden_key in ("device_id", "tenant_id", "unit_serial", "raw_value"):
        poisoned = copy.deepcopy(fixture["lock_snapshots"]["clean_shipped_lock_set"])
        poisoned[forbidden_key] = "synthetic-forbidden-value"
        with pytest.raises(DependencyCheckError) as exc_info:
            scan_lock_snapshot(poisoned, adv_snap, scope="production")
        assert (
            exc_info.value.reason_code
            is DependencyCheckReasonCode.COLLECTION_BOUNDARY_VIOLATION
        )


def test_optional_compute_scope_requires_explicit_opt_in() -> None:
    fixture = _fixture()
    compute_snap = fixture["lock_snapshots"]["optional_compute_scoped"]
    adv_snap = fixture["advisory_snapshots"]["pinned_2026_06_01"]

    with pytest.raises(DependencyCheckError) as exc_info:
        scan_lock_snapshot(
            compute_snap,
            adv_snap,
            scope="optional_compute",
            compute_opt_in_granted=False,
        )
    assert exc_info.value.reason_code is DependencyCheckReasonCode.COMPUTE_OPT_IN_REQUIRED

    opted_in = scan_lock_snapshot(
        compute_snap,
        adv_snap,
        scope="optional_compute",
        compute_opt_in_granted=True,
    )
    assert opted_in.scan_status == "vulnerable"
    assert len(opted_in.findings) == 1
    assert opted_in.findings[0].advisory_id == "GHSA-0000-test-4004"


def test_semver_boundaries_including_prerelease() -> None:
    assert version_satisfies_range("1.0.3", ">= 1.0.0, < 1.0.4") is True
    assert version_satisfies_range("1.0.4-rc.1", ">= 1.0.0, < 1.0.4") is True
    assert version_satisfies_range("1.0.4", ">= 1.0.0, < 1.0.4") is False
    assert version_satisfies_range("0.9.9", ">= 1.0.0, < 1.0.4") is False
    assert (
        compute_canonical_sha256({"a": 1, "b": 2})
        == compute_canonical_sha256({"b": 2, "a": 1})
    )
