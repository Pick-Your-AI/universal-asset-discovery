"""Offline contract & unit tests for UAD-E11-WP22-T01 (#845).

Exercises:
- ``collectors/testing/platform/e11_wp22_platform_contract_policy.py``
- ``collectors/testing/platform/e11_wp22_platform_contract_harness.py``
- ``collectors/testing/platform/e11_wp22_platform_fixtures.json``
- ``docs/architecture/contracts/e11-22-testing-platform.md``

Covers managed and unmanaged device/API fixtures, explicit unknown coverage,
honest per-target native skips, tamper-evident SHA-256 receipts, JUnit XML
export, non-inference of device-runtime proof from mock results, three-collection
separation (``user_data``, ``hardware_catalog``, ``software_catalog``), source
payload lineage, and passive Phase 1 fail-closed negative controls.

Python 3.12+ standard library + pytest only; 100% offline.
"""
from __future__ import annotations

import ast
import copy
import importlib.util
import json
from pathlib import Path
import re
import socket
import subprocess
import sys
from types import ModuleType
from typing import Any
from xml.etree import ElementTree as ET

import pytest

ROOT = Path(__file__).resolve().parents[2]
PLATFORM_TEST_DIR = ROOT / "collectors" / "testing" / "platform"
POLICY_PATH = PLATFORM_TEST_DIR / "e11_wp22_platform_contract_policy.py"
HARNESS_PATH = PLATFORM_TEST_DIR / "e11_wp22_platform_contract_harness.py"
FIXTURES_PATH = PLATFORM_TEST_DIR / "e11_wp22_platform_fixtures.json"
CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e11-22-testing-platform.md"
OBS_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"
PLATFORM_MATRIX_PATH = ROOT / "project" / "platform-matrix.yaml"

_UUID_RE = re.compile(r"^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$")


def _load_module(name: str, path: Path) -> ModuleType:
    """Load module via spec_from_file_location, registering sys.modules first."""
    existing = sys.modules.get(name)
    if existing is not None and getattr(existing, "__file__", None) == str(path):
        return existing
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot create module spec for {path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


policy = _load_module("e11_wp22_platform_contract_policy", POLICY_PATH)
harness = _load_module("e11_wp22_platform_contract_harness", HARNESS_PATH)

PlatformContractError = policy.PlatformContractError


@pytest.fixture
def offline_guard(monkeypatch: pytest.MonkeyPatch) -> None:
    """Fail closed if any network socket or subprocess is invoked."""

    def _blocked(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError(f"forbidden network/subprocess call: {args!r}")

    monkeypatch.setattr(socket, "socket", _blocked)
    monkeypatch.setattr(socket, "create_connection", _blocked)
    for attr in ("run", "Popen", "call", "check_call", "check_output"):
        monkeypatch.setattr(subprocess, attr, _blocked)


def _load_raw_fixtures() -> dict[str, Any]:
    return json.loads(FIXTURES_PATH.read_text(encoding="utf-8"))


def _markdown_block(text: str, marker: str) -> str:
    begin = f"<!-- BEGIN {marker} -->"
    end = f"<!-- END {marker} -->"
    assert text.count(begin) == 1 and text.count(end) == 1, marker
    return text.split(begin, 1)[1].split(end, 1)[0].strip()


def _assert_observation_v1(obs: dict[str, Any], schema: dict[str, Any]) -> None:
    assert set(schema["required"]) <= set(obs)
    assert set(obs) <= set(schema["properties"])
    for uuid_field in ("source_id", "device_id", "observation_id"):
        assert isinstance(obs[uuid_field], str)
        assert _UUID_RE.fullmatch(obs[uuid_field]), uuid_field
    assert 1 <= len(obs["source_record_id"]) <= 256
    assert obs["schema_version"] == "1.0.0"
    assert isinstance(obs["collector_version"], str) and obs["collector_version"]
    assert obs["catalog_id"] is None
    assert obs["match_confidence"] is None
    assert obs["ingested_at"] >= obs["observed_at"]
    quality = obs["quality"]
    assert set(quality) <= {"state", "reasons"}
    assert quality["state"] in ("observed", "partial", "unknown", "conflicting")
    assert isinstance(quality["reasons"], list) and quality["reasons"]


def test_deliverable_layout_hygiene_and_no_network_imports() -> None:
    for required in (POLICY_PATH, HARNESS_PATH, FIXTURES_PATH, CONTRACT_DOC_PATH):
        assert required.is_file(), f"missing deliverable: {required}"

    for no_init_dir in (
        PLATFORM_TEST_DIR,
        ROOT / "collectors" / "testing",
        ROOT / "collectors",
        ROOT / "tests" / "contracts",
        ROOT / "docs" / "architecture" / "contracts",
    ):
        assert not (no_init_dir / "__init__.py").exists(), f"forbidden __init__.py in {no_init_dir}"

    assert not (ROOT / "db").exists()

    forbidden_modules = {"socket", "urllib", "requests", "subprocess", "http", "ctypes"}
    for src_path in (POLICY_PATH, HARNESS_PATH):
        tree = ast.parse(src_path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".", 1)[0]
                    assert top not in forbidden_modules, f"forbidden import {alias.name} in {src_path}"
            elif isinstance(node, ast.ImportFrom) and node.module:
                top = node.module.split(".", 1)[0]
                assert top not in forbidden_modules, f"forbidden import {node.module} in {src_path}"


def test_contract_doc_matrix_and_references_stay_in_sync() -> None:
    doc_text = CONTRACT_DOC_PATH.read_text(encoding="utf-8")
    matrix_block = _markdown_block(doc_text, "EXPECTED FIXTURE MATRIX")
    rows = [
        line.strip()
        for line in matrix_block.splitlines()
        if line.strip().startswith("|") and not line.strip().startswith("|---")
    ]
    # Header row + 1 row per expected spec
    assert len(rows) == 1 + len(policy.EXPECTED_FIXTURE_MATRIX)

    parsed_ids: list[str] = []
    for row, spec in zip(rows[1:], policy.EXPECTED_FIXTURE_MATRIX, strict=True):
        cols = [c.strip().strip("`") for c in row.strip("|").split("|")]
        assert len(cols) == 7
        tid, platform, arch, mgmt, enrollment, skip_reason, unknown_csv = cols
        assert tid == spec.target_id
        assert platform == spec.platform
        assert arch == spec.architecture
        assert mgmt == spec.management_category
        assert enrollment == spec.enrollment_mode
        assert skip_reason == spec.native_skip_reason
        doc_unknowns = [u.strip().strip("`") for u in unknown_csv.split(",")]
        assert doc_unknowns == list(spec.expected_unknown_fields)
        parsed_ids.append(tid)

    assert len(set(parsed_ids)) == len(policy.EXPECTED_FIXTURE_MATRIX)
    for skip_code in policy.NATIVE_SKIP_REASONS:
        assert skip_code in doc_text
    for ref_url in policy.PINNED_REFERENCES.values():
        assert ref_url in doc_text


def test_expected_matrix_aligns_with_unmodified_platform_matrix() -> None:
    matrix_doc = json.loads(PLATFORM_MATRIX_PATH.read_text(encoding="utf-8"))
    platforms = {entry["platform"]: entry for entry in matrix_doc["platforms"]}

    for spec in policy.EXPECTED_FIXTURE_MATRIX:
        assert spec.platform in platforms, f"unknown platform {spec.platform!r}"
        assert platforms[spec.platform]["status"] == "not-yet-verified"
        assert platforms[spec.platform]["evidence"] is None


def test_full_offline_harness_run_skips_receipts_and_junit(offline_guard: None) -> None:
    bundle = harness.load_fixtures(FIXTURES_PATH)
    receipt = harness.run_platform_contract_harness(
        bundle,
        executed_at="2026-12-07T18:00:00Z",
        host_platform="linux-ci-offline",
    )

    assert receipt["contract"] == policy.CONTRACT_ID
    assert receipt["offline_only"] is True
    assert receipt["passive_only"] is True
    assert receipt["compute_opt_in_granted"] is False
    assert receipt["platform_matrix_promotion_allowed"] is False
    assert receipt["full_matrix_verified"] is True
    assert receipt["overall_status"] == "passed_offline_with_skips"

    summary = receipt["summary"]
    expected_count = len(policy.EXPECTED_FIXTURE_MATRIX)
    assert summary["total_targets_evaluated"] == expected_count
    assert summary["expected_matrix_targets"] == expected_count
    assert summary["fixture_passed_count"] == expected_count
    assert summary["fixture_failed_count"] == 0
    assert summary["native_skipped_count"] == expected_count
    assert summary["native_passed_count"] == 0
    assert summary["device_runtime_proven_count"] == 0
    assert summary["managed_targets"] >= 7
    assert summary["unmanaged_targets"] >= 11
    assert summary["unknown_coverage_count"] >= expected_count
    assert summary["negative_controls_passed"] == len(bundle["negative_controls"])

    verified = harness.verify_receipt(receipt)
    assert verified == {
        "verified": True,
        "receipt_sha256": receipt["receipt_sha256"],
        "targets_verified": expected_count,
        "native_skipped_count": expected_count,
        "device_runtime_proven_count": 0,
    }

    obs_schema = json.loads(OBS_SCHEMA_PATH.read_text(encoding="utf-8"))
    for tr in receipt["target_receipts"]:
        assert tr["fixture_outcome"] == "passed"
        assert tr["native_check_outcome"] == "skipped_native"
        assert tr["native_skip_reason"] in policy.NATIVE_SKIP_REASONS
        assert tr["device_runtime_proven"] is False
        assert tr["device_runtime_proven_inferred"] is False
        assert tr["platform_matrix_status"] == "not-yet-verified"
        assert tr["platform_matrix_promotion_allowed"] is False
        assert tr["coverage"]["unknown_coverage_count"] >= 1

        # user_data observation envelope conforms to schemas/observations/v1.json
        obs = tr["user_data"]["observation_envelope"]
        _assert_observation_v1(obs, obs_schema)
        assert tr["user_data"]["collection"] == "user_data"
        assert tr["user_data"]["passive_only"] is True
        assert tr["user_data"]["compute_opt_in_granted"] is False

        # Three-collection isolation: unit-only fields stay out of shared catalogs
        for coll in ("hardware_catalog", "software_catalog"):
            proj = tr["catalog_projection"][coll]
            assert proj["collection"] == coll
            assert proj["unit_identifiers_excluded"] is True
            assert proj["admissible"] is True
            for field in proj["record"]:
                assert field.lower() not in policy.UNIT_ONLY_FIELDS

    # JUnit XML verification
    xml_text = harness.render_junit_xml(receipt)
    root = ET.fromstring(xml_text)
    suite = root.find("testsuite")
    assert suite is not None
    assert int(suite.attrib["tests"]) == expected_count * 3
    assert int(suite.attrib["failures"]) == 0
    assert int(suite.attrib["skipped"]) == expected_count
    skipped_nodes = list(suite.iter("skipped"))
    assert len(skipped_nodes) == expected_count
    assert all(node.attrib.get("type") == "skipped_native" for node in skipped_nodes)


def test_receipt_is_deterministic_and_tamper_evident(offline_guard: None) -> None:
    bundle = harness.load_fixtures(FIXTURES_PATH)
    r1 = harness.run_platform_contract_harness(bundle, executed_at="2026-12-07T18:00:00Z")
    r2 = harness.run_platform_contract_harness(bundle, executed_at="2026-12-07T18:00:00Z")
    assert r1["receipt_sha256"] == r2["receipt_sha256"]

    tampered_top = copy.deepcopy(r1)
    tampered_top["overall_status"] = "verified_on_device"
    with pytest.raises(PlatformContractError) as exc_info:
        harness.verify_receipt(tampered_top)
    assert exc_info.value.code == "receipt_tampered"

    tampered_target = copy.deepcopy(r1)
    tampered_target["target_receipts"][0]["device_runtime_proven"] = True
    with pytest.raises(PlatformContractError) as exc_info:
        harness.verify_receipt(tampered_target)
    assert exc_info.value.code == "receipt_tampered"

    # Re-signing a forged receipt claiming device_runtime_proven=True must still fail
    forged = copy.deepcopy(r1)
    forged["target_receipts"][0]["device_runtime_proven"] = True
    tr0_body = {k: v for k, v in forged["target_receipts"][0].items() if k != "receipt_sha256"}
    forged["target_receipts"][0]["receipt_sha256"] = harness._sha256_json(tr0_body)
    top_body = {k: v for k, v in forged.items() if k != "receipt_sha256"}
    forged["receipt_sha256"] = harness._sha256_json(top_body)
    with pytest.raises(PlatformContractError) as exc_info:
        harness.verify_receipt(forged)
    assert exc_info.value.code == "mock_cannot_prove_device_runtime"


def test_filtered_target_run_records_unselected_skips_and_never_claims_full_matrix(
    offline_guard: None,
) -> None:
    bundle = harness.load_fixtures(FIXTURES_PATH)
    receipt = harness.run_platform_contract_harness(
        bundle,
        executed_at="2026-12-07T18:00:00Z",
        target_filter=["android-unmanaged-api35", "android-managed-device-owner-api35"],
        verify_negative_controls=False,
    )
    assert receipt["full_matrix_verified"] is False
    assert receipt["overall_status"] == "partial_filtered_with_skips"
    assert receipt["summary"]["total_targets_evaluated"] == 2
    assert receipt["summary"]["native_skipped_count"] == 2
    assert receipt["summary"]["unselected_targets_skipped"] == len(policy.EXPECTED_FIXTURE_MATRIX) - 2
    assert len(receipt["unselected_targets"]) == len(policy.EXPECTED_FIXTURE_MATRIX) - 2
    assert harness.verify_receipt(receipt)["verified"] is True

    with pytest.raises(PlatformContractError) as exc_info:
        harness.run_platform_contract_harness(
            bundle,
            executed_at="2026-12-07T18:00:00Z",
            target_filter=["nonexistent-target"],
        )
    assert exc_info.value.code == "unknown_target_filter"


def test_probe_mismatch_marks_fixture_failed_and_keeps_native_skip_honest(
    offline_guard: None,
) -> None:
    bundle = _load_raw_fixtures()
    bundle["targets"][0]["capability_probes"][0]["observed_status"] = "unavailable"
    receipt = harness.run_platform_contract_harness(bundle, executed_at="2026-12-07T18:00:00Z")

    assert receipt["overall_status"] == "failed"
    assert receipt["summary"]["fixture_failed_count"] == 1
    assert receipt["summary"]["native_skipped_count"] == len(policy.EXPECTED_FIXTURE_MATRIX)
    assert receipt["summary"]["device_runtime_proven_count"] == 0
    failed_tr = receipt["target_receipts"][0]
    assert failed_tr["fixture_outcome"] == "failed"
    assert failed_tr["native_check_outcome"] == "skipped_native"
    assert failed_tr["user_data"]["observation_envelope"]["quality"]["state"] == "conflicting"
    assert failed_tr["catalog_projection"]["hardware_catalog"]["admissible"] is False

    xml_root = ET.fromstring(harness.render_junit_xml(receipt))
    suite = xml_root.find("testsuite")
    assert suite is not None
    assert int(suite.attrib["failures"]) == 1
    assert int(suite.attrib["skipped"]) == len(policy.EXPECTED_FIXTURE_MATRIX)


def test_negative_controls_and_matrix_gap_rejections(offline_guard: None) -> None:
    raw = _load_raw_fixtures()

    # Missing expected target
    missing_target_bundle = copy.deepcopy(raw)
    missing_target_bundle["targets"] = missing_target_bundle["targets"][1:]
    with pytest.raises(PlatformContractError) as exc_info:
        harness.validate_fixture_bundle(missing_target_bundle)
    assert exc_info.value.code == "missing_matrix_target"

    # Duplicate target_id
    dup_bundle = copy.deepcopy(raw)
    dup_bundle["targets"][1]["target_id"] = dup_bundle["targets"][0]["target_id"]
    with pytest.raises(PlatformContractError) as exc_info:
        harness.validate_fixture_bundle(dup_bundle)
    assert exc_info.value.code == "duplicate_target_id"

    # Unregistered target_id
    extra_bundle = copy.deepcopy(raw)
    extra_target = copy.deepcopy(extra_bundle["targets"][0])
    extra_target["target_id"] = "unregistered-synthetic-target"
    extra_bundle["targets"].append(extra_target)
    with pytest.raises(PlatformContractError) as exc_info:
        harness.validate_fixture_bundle(extra_bundle)
    assert exc_info.value.code == "unexpected_matrix_target"

    # Missing expected unknown coverage field
    missing_unknown_case = copy.deepcopy(raw["targets"][0])
    missing_unknown_case["unknown_fields"] = [missing_unknown_case["unknown_fields"][0]]
    with pytest.raises(PlatformContractError) as exc_info:
        harness.evaluate_target_case(missing_unknown_case, executed_at="2026-12-07T18:00:00Z")
    assert exc_info.value.code == "missing_unknown_coverage"

    # Secret must never be echoed in exception message
    secret_case = copy.deepcopy(raw["targets"][0])
    secret_sentinel = "test-placeholder-never-echo-987654"
    secret_case["raw_input"]["private_key"] = secret_sentinel
    with pytest.raises(PlatformContractError) as exc_info:
        harness.evaluate_target_case(secret_case, executed_at="2026-12-07T18:00:00Z")
    assert exc_info.value.code == "secret_present"
    assert secret_sentinel not in str(exc_info.value)
    assert secret_sentinel not in repr(exc_info.value.details)

    # Invalid timestamp order (ingested_at < observed_at)
    bad_ts_case = copy.deepcopy(raw["targets"][0])
    bad_ts_case["ingested_at"] = "2026-12-07T09:59:59Z"
    with pytest.raises(PlatformContractError) as exc_info:
        harness.evaluate_target_case(bad_ts_case, executed_at="2026-12-07T18:00:00Z")
    assert exc_info.value.code == "invalid_timestamp_order"

    # Invalid UUID
    bad_uuid_case = copy.deepcopy(raw["targets"][0])
    bad_uuid_case["device_id"] = "not-a-valid-uuid"
    with pytest.raises(PlatformContractError) as exc_info:
        harness.evaluate_target_case(bad_uuid_case, executed_at="2026-12-07T18:00:00Z")
    assert exc_info.value.code == "invalid_uuid"

    # catalog_admission fails closed for unknown fields and unit identifiers
    assert policy.catalog_admission("serial_number") == "user_data_only"
    assert policy.catalog_admission("unknown_unclassified_field") == "user_data_only"
    assert policy.catalog_admission("device_model") == "hardware_catalog"
    assert policy.catalog_admission("os_version") == "software_catalog"
    assert policy.catalog_admission("platform", collection="hardware_catalog") == "hardware_catalog"
    assert policy.catalog_admission("platform", collection="software_catalog") == "software_catalog"

    # Missing native_check block fails closed
    no_native_case = copy.deepcopy(raw["targets"][0])
    del no_native_case["native_check"]
    with pytest.raises(PlatformContractError) as exc_info:
        harness.evaluate_target_case(no_native_case, executed_at="2026-12-07T18:00:00Z")
    assert exc_info.value.code == "missing_native_skip_record"

    # Invalid native skip reason fails closed
    bad_skip_case = copy.deepcopy(raw["targets"][0])
    bad_skip_case["native_check"]["skip_reason"] = "arbitrary_unregistered_skip"
    with pytest.raises(PlatformContractError) as exc_info:
        harness.evaluate_target_case(bad_skip_case, executed_at="2026-12-07T18:00:00Z")
    assert exc_info.value.code == "invalid_native_skip_reason"

    # Dual-mode platform mismatch fails closed
    bad_mgmt_bundle = copy.deepcopy(raw)
    bad_mgmt_bundle["targets"][0]["management_category"] = "managed"
    with pytest.raises(PlatformContractError) as exc_info:
        harness.validate_fixture_bundle(bad_mgmt_bundle)
    assert exc_info.value.code == "matrix_management_mismatch"


@pytest.mark.parametrize(
    "spec",
    policy.EXPECTED_FIXTURE_MATRIX,
    ids=[s.target_id for s in policy.EXPECTED_FIXTURE_MATRIX],
)
def test_each_matrix_target_evaluates_with_honest_skip_and_unknown_coverage(
    spec: Any,
    offline_guard: None,
) -> None:
    raw = _load_raw_fixtures()
    case = next(t for t in raw["targets"] if t["target_id"] == spec.target_id)
    tr = harness.evaluate_target_case(case, executed_at="2026-12-07T18:00:00Z")

    assert tr["target_id"] == spec.target_id
    assert tr["platform"] == spec.platform
    assert tr["management_category"] == spec.management_category
    assert tr["enrollment_mode"] == spec.enrollment_mode
    assert tr["fixture_outcome"] == "passed"
    assert tr["native_check_outcome"] == "skipped_native"
    assert tr["native_skip_reason"] == spec.native_skip_reason
    assert tr["device_runtime_proven"] is False
    assert tr["device_runtime_proven_inferred"] is False
    unknown_names = {u["field"] for u in tr["coverage"]["unknown_coverage"]}
    assert set(spec.expected_unknown_fields) <= unknown_names
    assert all(u["inferred"] is False for u in tr["coverage"]["unknown_coverage"])


@pytest.mark.parametrize(
    "control",
    _load_raw_fixtures()["negative_controls"],
    ids=[c["id"] for c in _load_raw_fixtures()["negative_controls"]],
)
def test_each_negative_control_fails_closed_with_expected_code(
    control: dict[str, Any],
    offline_guard: None,
) -> None:
    with pytest.raises(PlatformContractError) as exc_info:
        if control["kind"] == "bundle":
            harness.validate_fixture_bundle(control["payload"], require_full_matrix=False)
        else:
            harness.evaluate_target_case(control["payload"], executed_at="2026-12-07T18:00:00Z")
    assert exc_info.value.code == control["expected_error_code"]
