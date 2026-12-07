"""Offline contract tests for UAD-E11-WP22-T01-ST01 (#869).

Loads the synthetic platform contract testing fixture bundle at:
  - ``tests/fixtures/uad/e11/testing/platform/cases.json``
  - ``tests/fixtures/uad/e11/testing/platform/expected_output.json``
  - ``tests/fixtures/uad/e11/testing/platform/negative_controls.json``

and verifies every target case, expected output, expected unknown coverage,
honest per-target native check skips, tamper-evident SHA-256 receipts,
JUnit XML output, three-collection isolation (``user_data``,
``hardware_catalog``, ``software_catalog``), passive Phase 1 rules, and
fail-closed negative controls against:
  - ``collectors/testing/platform/e11_wp22_platform_contract_policy.py``
  - ``collectors/testing/platform/e11_wp22_platform_contract_harness.py``

Python 3.12+ standard library + pytest only; 100% offline, synthetic data only.
"""
from __future__ import annotations

import ast
import copy
import importlib.util
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
from types import ModuleType
from typing import Any
import urllib.request
from xml.etree import ElementTree as ET

import pytest

ROOT = Path(__file__).resolve().parents[2]
COLLECTOR_DIR = ROOT / "collectors" / "testing" / "platform"
POLICY_PATH = COLLECTOR_DIR / "e11_wp22_platform_contract_policy.py"
HARNESS_PATH = COLLECTOR_DIR / "e11_wp22_platform_contract_harness.py"

FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e11" / "testing" / "platform"
CASES_PATH = FIXTURE_DIR / "cases.json"
EXPECTED_OUTPUT_PATH = FIXTURE_DIR / "expected_output.json"
NEGATIVE_CONTROLS_PATH = FIXTURE_DIR / "negative_controls.json"

CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e11-22-testing-platform.md"
OBS_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"
PLATFORM_MATRIX_PATH = ROOT / "project" / "platform-matrix.yaml"

_UUID_RE = re.compile(r"^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$")
_UTC_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$")
_MAC_RE = re.compile(r"\b(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}\b")
_LOCAL_HOME_RE = re.compile(
    r"(?i)(?:/Users/[A-Za-z0-9._-]+/|/home/[A-Za-z0-9._-]+/|C:\\\\?Users\\\\?[A-Za-z0-9._-]+\\\\?)"
)


def _load_module(module_name: str, path: Path) -> ModuleType:
    """Load module with per-WP sys.modules key registered before exec_module."""
    existing = sys.modules.get(module_name)
    if existing is not None and getattr(existing, "__file__", None) == str(path):
        return existing
    spec = importlib.util.spec_from_file_location(module_name, path)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot create module spec for {path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = mod
    spec.loader.exec_module(mod)
    return mod


policy = _load_module("uad_e11_wp22_st01_platform_contract_policy", POLICY_PATH)
harness = _load_module("uad_e11_wp22_st01_platform_contract_harness", HARNESS_PATH)

PlatformContractError = harness.PlatformContractError

CASES_DOC: dict[str, Any] = json.loads(CASES_PATH.read_text(encoding="utf-8"))
EXPECTED_DOC: dict[str, Any] = json.loads(EXPECTED_OUTPUT_PATH.read_text(encoding="utf-8"))
NEG_DOC: dict[str, Any] = json.loads(NEGATIVE_CONTROLS_PATH.read_text(encoding="utf-8"))
OBS_SCHEMA: dict[str, Any] = json.loads(OBS_SCHEMA_PATH.read_text(encoding="utf-8"))

TARGET_BY_ID: dict[str, dict[str, Any]] = {
    t["target_id"]: t for t in CASES_DOC["targets"]
}
EXPECTED_BY_ID: dict[str, dict[str, Any]] = EXPECTED_DOC["expected_by_target_id"]
EXECUTED_AT: str = EXPECTED_DOC["executed_at"]


@pytest.fixture(autouse=True)
def _offline_guard(monkeypatch: pytest.MonkeyPatch) -> None:
    """Fail closed if any test attempts live network sockets or subprocesses."""

    def _deny(label: str):
        def _blocked(*_args: Any, **_kwargs: Any) -> None:
            raise AssertionError(f"Offline contract test attempted forbidden call: {label}")

        return _blocked

    monkeypatch.setattr(socket, "socket", _deny("socket.socket"))
    monkeypatch.setattr(socket, "create_connection", _deny("socket.create_connection"))
    monkeypatch.setattr(urllib.request, "urlopen", _deny("urllib.request.urlopen"))
    for attr in ("run", "Popen", "call", "check_call", "check_output"):
        monkeypatch.setattr(subprocess, attr, _deny(f"subprocess.{attr}"))
    monkeypatch.setattr(os, "system", _deny("os.system"))


def _assert_v1_envelope(obs: dict[str, Any]) -> None:
    assert set(OBS_SCHEMA["required"]) <= set(obs)
    assert set(obs) <= set(OBS_SCHEMA["properties"])
    for uuid_field in ("source_id", "device_id", "observation_id"):
        assert isinstance(obs[uuid_field], str)
        assert _UUID_RE.fullmatch(obs[uuid_field]), uuid_field
    assert isinstance(obs["source_record_id"], str)
    assert 1 <= len(obs["source_record_id"]) <= 256
    assert _UTC_RE.fullmatch(obs["observed_at"]), obs["observed_at"]
    assert _UTC_RE.fullmatch(obs["ingested_at"]), obs["ingested_at"]
    assert obs["observed_at"] <= obs["ingested_at"]
    assert obs["schema_version"] == "1.0.0"
    assert isinstance(obs["collector_version"], str) and obs["collector_version"]
    assert obs["catalog_id"] is None
    assert obs["match_confidence"] is None
    quality = obs["quality"]
    assert set(quality) <= {"state", "reasons"}
    assert quality["state"] in OBS_SCHEMA["properties"]["quality"]["properties"]["state"]["enum"]
    assert isinstance(quality["reasons"], list) and all(
        isinstance(r, str) and r for r in quality["reasons"]
    )


def _apply_receipt_mutation(receipt: dict[str, Any], control: dict[str, Any]) -> dict[str, Any]:
    mutated = copy.deepcopy(receipt)
    kind = control["mutation"]
    value = control["value"]
    if kind == "set_top_overall_status":
        mutated["overall_status"] = value
    elif kind == "set_target0_device_runtime_proven":
        mutated["target_receipts"][0]["device_runtime_proven"] = value
    elif kind == "set_target0_native_outcome":
        mutated["target_receipts"][0]["native_check_outcome"] = value
    elif kind == "set_summary_native_passed_count":
        mutated["summary"]["native_passed_count"] = value
    elif kind == "inject_serial_in_target0_hw_catalog":
        mutated["target_receipts"][0]["catalog_projection"]["hardware_catalog"]["record"]["serial_number"] = value
    elif kind == "set_summary_native_skipped_count":
        mutated["summary"]["native_skipped_count"] = value
    else:
        raise ValueError(f"unsupported receipt mutation: {kind!r}")

    if control.get("resign"):
        tr0_body = {k: v for k, v in mutated["target_receipts"][0].items() if k != "receipt_sha256"}
        mutated["target_receipts"][0]["receipt_sha256"] = harness._sha256_json(tr0_body)
        top_body = {k: v for k, v in mutated.items() if k != "receipt_sha256"}
        mutated["receipt_sha256"] = harness._sha256_json(top_body)
    return mutated


def test_layout_hygiene_and_no_network_imports() -> None:
    for required in (
        POLICY_PATH,
        HARNESS_PATH,
        CASES_PATH,
        EXPECTED_OUTPUT_PATH,
        NEGATIVE_CONTROLS_PATH,
        CONTRACT_DOC_PATH,
    ):
        assert required.is_file(), f"missing file: {required}"

    for no_init_dir in (
        ROOT / "tests" / "contracts",
        FIXTURE_DIR,
        COLLECTOR_DIR,
        COLLECTOR_DIR.parent,
        ROOT / "collectors",
    ):
        assert not (no_init_dir / "__init__.py").exists(), f"forbidden __init__.py in {no_init_dir}"

    assert not (ROOT / "db").exists()

    forbidden = {"socket", "urllib", "http", "subprocess", "requests", "httpx", "ctypes"}
    for src_path in (POLICY_PATH, HARNESS_PATH):
        tree = ast.parse(src_path.read_text(encoding="utf-8"))
        imported: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported.update(alias.name.split(".", 1)[0] for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module.split(".", 1)[0])
        assert imported.isdisjoint(forbidden), (src_path.name, imported & forbidden)


def test_sys_modules_registration_and_policy_alignment() -> None:
    assert "uad_e11_wp22_st01_platform_contract_policy" in sys.modules
    assert "uad_e11_wp22_st01_platform_contract_harness" in sys.modules
    assert [s.target_id for s in policy.EXPECTED_FIXTURE_MATRIX] == [
        s.target_id for s in harness.EXPECTED_FIXTURE_MATRIX
    ]


def test_fixture_bundle_synthetic_hygiene_and_matrix_alignment() -> None:
    for doc in (CASES_DOC, EXPECTED_DOC, NEG_DOC):
        assert doc["work_item"] == "UAD-E11-WP22-T01-ST01"
        assert doc["parent_work_item"] == "UAD-E11-WP22-T01"
        assert doc["issue"] == 869
        assert doc["parent_issue"] == 845
        assert doc["contract"] == policy.CONTRACT_ID
        assert doc["contract_version"] == policy.CONTRACT_VERSION
        assert doc["schema_version"] == policy.SCHEMA_VERSION
        assert doc["synthetic"] is True
        assert doc["synthetic_only"] is True
        assert doc["contains_real_pii_or_serials"] is False

    for path in (CASES_PATH, EXPECTED_OUTPUT_PATH, NEGATIVE_CONTROLS_PATH):
        raw_text = path.read_text(encoding="utf-8")
        assert not _LOCAL_HOME_RE.search(raw_text), f"local home path found in {path.name}"
        for mac in _MAC_RE.findall(raw_text):
            assert mac.lower().startswith("02:00:00:"), f"non-local MAC {mac!r} in {path.name}"

    identities = CASES_DOC["identities"]
    for host_key in ("ci_runner_host", "mdm_lab_host", "enterprise_gateway_host"):
        assert identities[host_key].endswith(".example.invalid"), host_key

    for target in CASES_DOC["targets"]:
        raw_host = target["raw_input"].get("hostname")
        assert isinstance(raw_host, str) and raw_host.endswith(".example.invalid"), target["target_id"]
        for k, v in target["unit_identifiers"].items():
            if k in ("mac_address", "wifi_mac", "ethernet_mac", "if_phys_address"):
                assert isinstance(v, str) and v.lower().startswith("02:00:00:"), (target["target_id"], k)
            if k in ("serial_number", "udid"):
                assert isinstance(v, str) and v.startswith(("EXAMPLE-", "SYNTH-")), (target["target_id"], k)
            if k == "hostname":
                assert isinstance(v, str) and v.endswith(".example.invalid"), target["target_id"]

    matrix_ids = [spec.target_id for spec in policy.EXPECTED_FIXTURE_MATRIX]
    assert [t["target_id"] for t in CASES_DOC["targets"]] == matrix_ids
    assert set(EXPECTED_BY_ID) == set(matrix_ids)

    # project/platform-matrix.yaml remains unpromoted for every target platform.
    pm_doc = json.loads(PLATFORM_MATRIX_PATH.read_text(encoding="utf-8"))
    pm_by_platform = {row["platform"]: row for row in pm_doc["platforms"]}
    for spec in policy.EXPECTED_FIXTURE_MATRIX:
        assert spec.platform in pm_by_platform
        assert pm_by_platform[spec.platform]["status"] == "not-yet-verified"
        assert pm_by_platform[spec.platform]["evidence"] is None


def test_full_offline_harness_run_matches_expected_output_and_junit() -> None:
    bundle = harness.load_fixtures(CASES_PATH)
    receipt = harness.run_platform_contract_harness(
        bundle,
        executed_at=EXECUTED_AT,
        host_platform="linux-ci-offline",
    )
    receipt_repeat = harness.run_platform_contract_harness(
        bundle,
        executed_at=EXECUTED_AT,
        host_platform="linux-ci-offline",
    )
    assert receipt["receipt_sha256"] == receipt_repeat["receipt_sha256"]

    exp = EXPECTED_DOC["expected_harness_summary"]
    assert receipt["overall_status"] == exp["overall_status"]
    assert receipt["offline_only"] is exp["offline_only"]
    assert receipt["passive_only"] is exp["passive_only"]
    assert receipt["compute_opt_in_granted"] is exp["compute_opt_in_granted"]
    assert receipt["platform_matrix_promotion_allowed"] is exp["platform_matrix_promotion_allowed"]
    assert receipt["full_matrix_verified"] is exp["full_matrix_verified"]

    summary = receipt["summary"]
    for key in (
        "total_targets_evaluated",
        "expected_matrix_targets",
        "managed_targets",
        "unmanaged_targets",
        "fixture_passed_count",
        "fixture_failed_count",
        "native_skipped_count",
        "native_passed_count",
        "device_runtime_proven_count",
        "unknown_coverage_count",
        "negative_controls_passed",
    ):
        assert summary[key] == exp[key], key

    verified = harness.verify_receipt(receipt)
    assert verified == {
        "verified": True,
        "receipt_sha256": receipt["receipt_sha256"],
        "targets_verified": exp["total_targets_evaluated"],
        "native_skipped_count": exp["native_skipped_count"],
        "device_runtime_proven_count": 0,
    }

    xml_text = harness.render_junit_xml(receipt)
    root = ET.fromstring(xml_text)
    suite = root.find("testsuite")
    assert suite is not None
    assert int(suite.attrib["tests"]) == exp["junit_total_tests"]
    assert int(suite.attrib["failures"]) == exp["junit_failures"]
    assert int(suite.attrib["errors"]) == exp["junit_errors"]
    assert int(suite.attrib["skipped"]) == exp["junit_skipped"]
    skipped_nodes = list(suite.iter("skipped"))
    assert len(skipped_nodes) == exp["junit_skipped"]
    assert all(node.attrib.get("type") == "skipped_native" for node in skipped_nodes)


@pytest.mark.parametrize(
    "target_id",
    [spec.target_id for spec in policy.EXPECTED_FIXTURE_MATRIX],
    ids=[spec.target_id for spec in policy.EXPECTED_FIXTURE_MATRIX],
)
def test_each_target_case_matches_expected_output_and_isolates_collections(target_id: str) -> None:
    case = TARGET_BY_ID[target_id]
    exp = EXPECTED_BY_ID[target_id]
    tr = harness.evaluate_target_case(case, executed_at=EXECUTED_AT)

    for key in (
        "target_id",
        "platform",
        "architecture",
        "os_version",
        "management_category",
        "enrollment_mode",
        "fixture_outcome",
        "native_check_outcome",
        "native_skip_reason",
        "device_runtime_proven",
        "device_runtime_proven_inferred",
        "platform_matrix_status",
        "platform_matrix_promotion_allowed",
        "passive_only",
        "compute_opt_in_granted",
    ):
        assert tr[key] == exp[key], (target_id, key)

    assert tr["coverage"]["unknown_coverage"] == exp["expected_unknown_fields"]
    assert tr["coverage"]["probes"] == exp["expected_probes"]
    assert tr["user_data"]["collection"] == "user_data"
    assert tr["user_data"]["passive_only"] is True
    assert tr["user_data"]["compute_opt_in_granted"] is False
    assert tr["user_data"]["unit_identifiers_present"] == exp["expected_unit_identifiers_present"]

    envelope = tr["user_data"]["observation_envelope"]
    _assert_v1_envelope(envelope)
    assert envelope["quality"] == exp["expected_quality"]
    assert envelope["raw_value"]["suppressed_unit_fields"] == exp["expected_suppressed_unit_fields"]

    hw_proj = tr["catalog_projection"]["hardware_catalog"]
    sw_proj = tr["catalog_projection"]["software_catalog"]
    assert hw_proj["admissible"] is True
    assert sw_proj["admissible"] is True
    assert hw_proj["unit_identifiers_excluded"] is True
    assert sw_proj["unit_identifiers_excluded"] is True
    assert hw_proj["record"] == exp["expected_hardware_catalog_record"]
    assert sw_proj["record"] == exp["expected_software_catalog_record"]

    # Zero unit identifiers/serials/MACs/hostnames/tenant IDs may appear in catalog records.
    catalog_serialized = json.dumps(
        {"hardware_catalog": hw_proj["record"], "software_catalog": sw_proj["record"]},
        sort_keys=True,
    )
    for token in exp["forbidden_tokens_in_catalogs"]:
        assert token not in catalog_serialized, (target_id, token)


@pytest.mark.parametrize(
    "scenario",
    CASES_DOC["filtered_run_scenarios"],
    ids=[s["id"] for s in CASES_DOC["filtered_run_scenarios"]],
)
def test_filtered_target_runs_match_expected_and_never_claim_full_matrix(
    scenario: dict[str, Any],
) -> None:
    exp = EXPECTED_DOC["expected_filtered_scenarios"][scenario["id"]]
    receipt = harness.run_platform_contract_harness(
        CASES_DOC,
        executed_at=EXECUTED_AT,
        host_platform="linux-ci-offline",
        target_filter=scenario["target_filter"],
        verify_negative_controls=False,
    )
    assert receipt["overall_status"] == exp["overall_status"]
    assert receipt["full_matrix_verified"] is exp["full_matrix_verified"]
    assert receipt["summary"]["total_targets_evaluated"] == exp["total_targets_evaluated"]
    assert receipt["summary"]["native_skipped_count"] == exp["native_skipped_count"]
    assert receipt["summary"]["native_passed_count"] == exp["native_passed_count"]
    assert receipt["summary"]["device_runtime_proven_count"] == exp["device_runtime_proven_count"]
    assert receipt["summary"]["unselected_targets_skipped"] == exp["unselected_targets_skipped"]
    assert harness.verify_receipt(receipt)["verified"] is True


def test_probe_mismatch_scenario_fails_fixture_but_preserves_honest_skips() -> None:
    pm_cfg = CASES_DOC["probe_mismatch_scenario"]
    exp = EXPECTED_DOC["expected_probe_mismatch_outcome"]
    mutated = copy.deepcopy(CASES_DOC)
    target = next(t for t in mutated["targets"] if t["target_id"] == pm_cfg["target_id"])
    target["capability_probes"][pm_cfg["probe_index"]]["observed_status"] = pm_cfg["mutated_observed_status"]

    receipt = harness.run_platform_contract_harness(
        mutated,
        executed_at=EXECUTED_AT,
        host_platform="linux-ci-offline",
    )
    assert receipt["overall_status"] == exp["overall_status"]
    assert receipt["summary"]["fixture_failed_count"] == exp["fixture_failed_count"]
    assert receipt["summary"]["native_skipped_count"] == exp["native_skipped_count"]
    assert receipt["summary"]["native_passed_count"] == exp["native_passed_count"]
    assert receipt["summary"]["device_runtime_proven_count"] == exp["device_runtime_proven_count"]

    tr0 = next(r for r in receipt["target_receipts"] if r["target_id"] == pm_cfg["target_id"])
    assert tr0["fixture_outcome"] == exp["fixture_outcome"]
    assert tr0["native_check_outcome"] == exp["native_check_outcome"]
    assert tr0["user_data"]["observation_envelope"]["quality"]["state"] == exp["quality_state"]
    assert tr0["catalog_projection"]["hardware_catalog"]["admissible"] is exp["hardware_catalog_admissible"]
    assert tr0["catalog_projection"]["software_catalog"]["admissible"] is exp["software_catalog_admissible"]

    root = ET.fromstring(harness.render_junit_xml(receipt))
    suite = root.find("testsuite")
    assert suite is not None
    assert int(suite.attrib["failures"]) == exp["junit_failures"]
    assert int(suite.attrib["skipped"]) == exp["junit_skipped"]


@pytest.mark.parametrize(
    "control",
    NEG_DOC["bundle_and_target_rejections"],
    ids=[c["id"] for c in NEG_DOC["bundle_and_target_rejections"]],
)
def test_negative_control_bundle_and_target_rejections(control: dict[str, Any]) -> None:
    with pytest.raises(PlatformContractError) as exc_info:
        if control["kind"] == "bundle":
            harness.validate_fixture_bundle(
                control["payload"],
                require_full_matrix=bool(control.get("check_matrix", False)),
            )
        else:
            harness.evaluate_target_case(control["payload"], executed_at=EXECUTED_AT)
    assert exc_info.value.code == control["expected_error_code"]
    sentinel = control.get("must_not_echo_sentinel")
    if sentinel:
        assert sentinel not in str(exc_info.value)
        assert sentinel not in repr(exc_info.value.details)


@pytest.mark.parametrize(
    "control",
    NEG_DOC["target_filter_rejections"],
    ids=[c["id"] for c in NEG_DOC["target_filter_rejections"]],
)
def test_negative_control_target_filter_rejections(control: dict[str, Any]) -> None:
    with pytest.raises(PlatformContractError) as exc_info:
        harness.run_platform_contract_harness(
            CASES_DOC,
            executed_at=EXECUTED_AT,
            target_filter=control["target_filter"],
        )
    assert exc_info.value.code == control["expected_error_code"]


@pytest.mark.parametrize(
    "control",
    NEG_DOC["receipt_tamper_controls"],
    ids=[c["id"] for c in NEG_DOC["receipt_tamper_controls"]],
)
def test_negative_control_receipt_tampering_and_forgery(control: dict[str, Any]) -> None:
    receipt = harness.run_platform_contract_harness(
        CASES_DOC,
        executed_at=EXECUTED_AT,
        host_platform="linux-ci-offline",
    )
    tampered = _apply_receipt_mutation(receipt, control)
    with pytest.raises(PlatformContractError) as exc_info:
        harness.verify_receipt(tampered)
    assert exc_info.value.code == control["expected_error_code"]


@pytest.mark.parametrize(
    "control",
    NEG_DOC["catalog_admission_controls"],
    ids=[f"{c['field_path']}:{c['collection']}" for c in NEG_DOC["catalog_admission_controls"]],
)
def test_negative_control_catalog_admission_boundaries(control: dict[str, Any]) -> None:
    actual = policy.catalog_admission(control["field_path"], collection=control["collection"])
    assert actual == control["expected_admission"]
