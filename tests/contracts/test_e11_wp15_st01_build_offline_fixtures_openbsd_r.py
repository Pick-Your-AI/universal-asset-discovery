"""Offline contract tests for UAD-E11-WP15-T01-ST01 (#815): OpenBSD research fixtures.

Loads the synthetic offline OpenBSD research fixture bundle under
``tests/fixtures/uad/e11/bsd/openbsd-study/`` (``cases.json``,
``expected_output.json``, ``negative_controls.json``) and exercises every
documented command/license source check, privilege boundary, unit-identifier
suppression rule, three-collection isolation guard, no-production-registration
invariant, and negative control against
``collectors/bsd/openbsd-study/e11_wp15_openbsd_study.py``.

Python 3.12+ standard library + pytest only; 100% offline, synthetic data only.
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
import subprocess
import sys
from types import ModuleType
from typing import Any
import urllib.request

import pytest

ROOT = Path(__file__).resolve().parents[2]
STUDY_DIR = ROOT / "collectors" / "bsd" / "openbsd-study"
MODULE_PATH = STUDY_DIR / "e11_wp15_openbsd_study.py"
PARENT_FIXTURES_PATH = STUDY_DIR / "e11_wp15_openbsd_study_fixtures.json"

FIXTURES_DIR = ROOT / "tests" / "fixtures" / "uad" / "e11" / "bsd" / "openbsd-study"
CASES_PATH = FIXTURES_DIR / "cases.json"
EXPECTED_PATH = FIXTURES_DIR / "expected_output.json"
NEGATIVES_PATH = FIXTURES_DIR / "negative_controls.json"

NETBSD_STUDY_DIR = ROOT / "collectors" / "bsd" / "netbsd-study"
NETBSD_FIXTURES_PATH = ROOT / "tests" / "fixtures" / "uad" / "e11" / "bsd" / "netbsd-study" / "cases.json"
NETBSD_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e11-16-bsd-netbsd-study.md"

CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e11-15-bsd-openbsd-study.md"
OBS_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"
PLATFORM_MATRIX_PATH = ROOT / "project" / "platform-matrix.yaml"


def _load_module(name: str, path: Path) -> ModuleType:
    """Load a module via spec_from_file_location with sys.modules registered first."""
    existing = sys.modules.get(name)
    if existing is not None and getattr(existing, "__file__", None) == str(path):
        return existing
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot create module spec for {path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


_MOD = _load_module("uad_e11_wp15_st01_openbsd_study", MODULE_PATH)

CONTRACT_ID = _MOD.CONTRACT_ID
DOCUMENTED_INTERFACES = _MOD.DOCUMENTED_INTERFACES
GO_NOGO_DECISIONS = _MOD.GO_NOGO_DECISIONS
OpenBSDStudyError = _MOD.OpenBSDStudyError
PINNED_PLATFORM_MATRIX_STATUS = _MOD.PINNED_PLATFORM_MATRIX_STATUS
PINNED_SOURCES = _MOD.PINNED_SOURCES
compare_documented_interfaces = _MOD.compare_documented_interfaces
evaluate_license_source = _MOD.evaluate_license_source
evaluate_openbsd_study = _MOD.evaluate_openbsd_study

_UUID_RE = re.compile(r"^[\da-f]{8}-(?:[\da-f]{4}-){3}[\da-f]{12}$")
_UTC_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$")
_LOCAL_HOME_RE = re.compile(
    r"(?i)(?:/" + r"Users/[A-Za-z0-9._-]+/|/" + r"home/[A-Za-z0-9._-]+/|C:\\\\?" + r"Users\\\\?[A-Za-z0-9._-]+\\\\?)"
)
_PRIVATE_KEY_RE = re.compile(r"-----BEGIN " + r"[A-Z0-9 ]*PRIVATE KEY-----")


def _load_json(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


_CASES_DOC = _load_json(CASES_PATH)
_EXPECTED_DOC = _load_json(EXPECTED_PATH)
_NEGATIVES_DOC = _load_json(NEGATIVES_PATH)
_PARENT_FIXTURES_DOC = _load_json(PARENT_FIXTURES_PATH)
_OBS_SCHEMA = _load_json(OBS_SCHEMA_PATH)


@pytest.fixture(autouse=True)
def offline_guard(monkeypatch: pytest.MonkeyPatch) -> None:
    """Fail closed if any network socket, HTTP fetch, or subprocess is invoked."""

    def _blocked(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError(f"forbidden network/subprocess call: {args!r}")

    monkeypatch.setattr(socket, "socket", _blocked)
    monkeypatch.setattr(socket, "create_connection", _blocked)
    monkeypatch.setattr(urllib.request, "urlopen", _blocked)
    for attr in ("run", "Popen", "call", "check_call", "check_output"):
        monkeypatch.setattr(subprocess, attr, _blocked)


def _assert_observation_matches_v1_schema(obs: dict[str, Any], schema: dict[str, Any]) -> None:
    required = set(schema["required"])
    assert required <= set(obs), f"missing required v1 keys: {required - set(obs)}"
    assert set(obs) <= set(schema["properties"]), f"unexpected v1 keys: {set(obs) - set(schema['properties'])}"
    for uuid_field in ("source_id", "device_id", "observation_id"):
        assert isinstance(obs[uuid_field], str)
        assert _UUID_RE.fullmatch(obs[uuid_field]), uuid_field
    assert isinstance(obs["source_record_id"], str)
    assert 1 <= len(obs["source_record_id"]) <= 256
    assert _UTC_RE.fullmatch(obs["observed_at"]), obs["observed_at"]
    assert _UTC_RE.fullmatch(obs["ingested_at"]), obs["ingested_at"]
    assert obs["schema_version"] == "1.0.0"
    assert isinstance(obs["collector_version"], str) and obs["collector_version"]
    assert obs["catalog_id"] is None
    assert obs["match_confidence"] is None
    quality = obs["quality"]
    assert set(quality) <= {"state", "reasons"}
    assert quality["state"] in ("observed", "partial", "unknown", "conflicting")
    assert isinstance(quality["reasons"], list)
    assert all(isinstance(r, str) and len(r) >= 1 for r in quality["reasons"])


def _assert_subset_matches(expected: Any, actual: Any, path: str = "$") -> None:
    if isinstance(expected, dict):
        assert isinstance(actual, dict), f"{path}: expected dict, got {type(actual).__name__}"
        for key, exp_val in expected.items():
            assert key in actual, f"{path}.{key} missing"
            _assert_subset_matches(exp_val, actual[key], f"{path}.{key}")
    elif isinstance(expected, list):
        assert isinstance(actual, list), f"{path}: expected list, got {type(actual).__name__}"
        assert len(actual) == len(expected), f"{path}: len {len(actual)} != {len(expected)}"
        for idx, (exp_item, act_item) in enumerate(zip(expected, actual)):
            _assert_subset_matches(exp_item, act_item, f"{path}[{idx}]")
    else:
        assert actual == expected, f"{path}: {actual!r} != {expected!r}"


def test_layout_no_init_py_and_no_network_imports() -> None:
    assert MODULE_PATH.is_file()
    assert CASES_PATH.is_file()
    assert EXPECTED_PATH.is_file()
    assert NEGATIVES_PATH.is_file()
    assert CONTRACT_DOC_PATH.is_file()

    assert not (ROOT / "collectors" / "__init__.py").exists()
    assert not (ROOT / "collectors" / "bsd" / "__init__.py").exists()
    assert not (STUDY_DIR / "__init__.py").exists()
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (FIXTURES_DIR / "__init__.py").exists()
    assert not (ROOT / "db").exists()

    tree = ast.parse(MODULE_PATH.read_text(encoding="utf-8"))
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module.split(".")[0])

    forbidden = {"socket", "urllib", "http", "subprocess", "requests", "httpx", "os", "pathlib"}
    assert imported.isdisjoint(forbidden), imported & forbidden


def test_bundle_metadata_synthetic_hygiene_and_bsd_research_isolation() -> None:
    for doc in (_CASES_DOC, _EXPECTED_DOC, _NEGATIVES_DOC):
        assert doc["work_item"] == "UAD-E11-WP15-T01-ST01"
        assert doc["issue"] == 815
        assert doc["parent_work_item"] == "UAD-E11-WP15-T01"
        assert doc["parent_issue"] == 786
        assert doc["synthetic"] is True
        assert doc["contains_real_pii_or_serials"] is False

    assert _CASES_DOC["contract"] == CONTRACT_ID
    assert _CASES_DOC["pinned_platform_matrix_status"] == PINNED_PLATFORM_MATRIX_STATUS
    assert _CASES_DOC["production_registration_allowed"] is False

    # No production registration from research: OpenBSD stays not-yet-verified.
    matrix = _load_json(PLATFORM_MATRIX_PATH)
    openbsd_entry = next(p for p in matrix["platforms"] if p["platform"] == "OpenBSD")
    assert openbsd_entry["status"] == "not-yet-verified"
    assert openbsd_entry["evidence"] is None

    # OpenBSD and NetBSD research bundles stay strictly isolated with pinned doc/fixture pairs.
    assert STUDY_DIR != NETBSD_STUDY_DIR
    assert FIXTURES_DIR != NETBSD_FIXTURES_PATH.parent
    assert NETBSD_DOC_PATH.is_file()
    assert NETBSD_FIXTURES_PATH.is_file()

    # Contract doc aligns with pinned sources and documented interfaces.
    doc_text = CONTRACT_DOC_PATH.read_text(encoding="utf-8")
    for src in PINNED_SOURCES.values():
        assert src["url"] in doc_text, src["url"]
    for iface in DOCUMENTED_INTERFACES:
        assert iface["interface_id"] in doc_text
        assert iface["go_nogo_decision"] in GO_NOGO_DECISIONS

    case_ids = [c["id"] for c in _CASES_DOC["cases"]]
    assert len(case_ids) == len(set(case_ids))
    assert set(case_ids) == set(_EXPECTED_DOC["expected_by_case_id"])

    all_ids = (
        case_ids
        + [c["id"] for c in _NEGATIVES_DOC["cases"]]
        + [c["id"] for c in _NEGATIVES_DOC["catalog_boundary_controls"]]
    )
    assert len(all_ids) == len(set(all_ids))

    categories = {c["category"] for c in _CASES_DOC["cases"]}
    assert {
        "go_candidate_passive_cli",
        "dmesg_unit_identifier_suppression",
        "privilege_denied_boundary",
        "conditional_privileged_study",
        "no_go_unsupported_interface",
        "unknown_license_and_missing_sources",
        "cross_bsd_isolation",
        "license_source_verification",
    } <= categories

    cases_text = CASES_PATH.read_text(encoding="utf-8")
    assert "02:00:00:" in cases_text
    assert ".example.invalid" in cases_text
    assert "EXAMPLE-" in cases_text
    assert "SYNTH-" in cases_text

    for path in (CASES_PATH, EXPECTED_PATH, NEGATIVES_PATH, Path(__file__)):
        text = path.read_text(encoding="utf-8")
        assert not _LOCAL_HOME_RE.search(text), str(path)
        assert not _PRIVATE_KEY_RE.search(text), str(path)
        assert not re.search(r"AKIA[0-9A-Z]{16}", text), str(path)
        assert not re.search(r"gh[pousr]_[A-Za-z0-9]{20,}", text), str(path)
        assert not re.search(r"AIza[0-9A-Za-z_-]{20,}", text), str(path)


def test_go_nogo_summary_matches_expected_output() -> None:
    summary = compare_documented_interfaces()
    _assert_subset_matches(_EXPECTED_DOC["expected_go_nogo_summary"], summary, path="go_nogo_summary")


@pytest.mark.parametrize(
    "case",
    _CASES_DOC["cases"],
    ids=[c["id"] for c in _CASES_DOC["cases"]],
)
def test_st01_fixture_cases_and_three_collection_isolation(case: dict[str, Any]) -> None:
    assert case.get("synthetic") is True
    before = copy.deepcopy(case["payload"])
    result = evaluate_openbsd_study(case["payload"])
    assert case["payload"] == before

    expect = case["expect"]
    assert result["valid"] is expect["valid"], f"{case['id']}: {result['errors']}"
    assert result["status"] == expect["status"], f"{case['id']}: {result}"
    assert result["production_registration_allowed"] is False
    assert result["platform_matrix_status"] == "not-yet-verified"
    assert result["passive_only"] is True
    assert result["compute_opt_in_granted"] is False

    expected_sha = hashlib.sha256(
        json.dumps(case["payload"], sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    ).hexdigest()
    assert result["raw_payload_sha256"] == expected_sha

    dumped_all = json.dumps(result, sort_keys=True)
    for forbidden_val in expect.get("must_not_contain", []):
        assert forbidden_val not in dumped_all, f"{case['id']}: leaked {forbidden_val!r}"

    obs = result["observation"]
    proj = result["catalog_projection"]
    assert obs is not None and proj is not None
    _assert_observation_matches_v1_schema(obs, _OBS_SCHEMA)

    assert obs["quality"]["state"] == expect["quality_state"]
    assert obs["normalized_value"]["go_nogo_decision"] == expect["go_nogo_decision"]
    assert obs["normalized_value"]["production_registration_allowed"] is False

    assert proj["hardware_catalog"]["admissible"] is expect["hardware_admissible"]
    assert proj["software_catalog"]["admissible"] is expect["software_admissible"]

    lic = result["license_evaluation"]
    assert lic["license_spdx"] == expect["license_spdx"]
    assert lic["license_status"] == expect["license_status"]
    if "permit_package" in expect:
        assert lic["permit_package"] == expect["permit_package"]
    if "clean_room_cli_allowed" in expect:
        assert lic["clean_room_cli_allowed"] is expect["clean_room_cli_allowed"]
    if "redistribution_allowed" in expect:
        assert lic["redistribution_allowed"] is expect["redistribution_allowed"]

    for field in expect["supported_must_include"]:
        assert field in result["supported_fields"], f"{case['id']}: missing supported {field}"
    for field in expect["denied_must_include"]:
        assert field in result["denied_fields"], f"{case['id']}: missing denied {field}"
    for field in expect["unknown_must_include"]:
        assert field in result["unknown_fields"], f"{case['id']}: missing unknown {field}"
    for path in expect["suppressed_must_include"]:
        assert path in result["suppressed_fields"], f"{case['id']}: missing suppressed {path}"
        assert path in proj["suppressed_fields"]

    # Every provenance entry must point to a pinned HTTPS source and carry payload SHA-256.
    prov_fields = {entry["field"] for entry in result["provenance"]}
    assert set(result["supported_fields"]) <= prov_fields or "dmesg.boot" in prov_fields
    assert set(result["denied_fields"]) <= prov_fields
    for entry in result["provenance"]:
        assert entry["source_url"].startswith("https://")
        assert entry["raw_payload_sha256"] == expected_sha

    # Strict user_data vs hardware_catalog / software_catalog isolation.
    proj_dump = json.dumps(proj, sort_keys=True)
    assert case["payload"]["device_id"] not in proj_dump
    assert case["payload"]["source_id"] not in proj_dump
    assert case["payload"]["observation_id"] not in proj_dump


@pytest.mark.parametrize(
    "case_id",
    list(_EXPECTED_DOC["expected_by_case_id"]),
)
def test_st01_expected_output_matches_case_explicitly(case_id: str) -> None:
    cases_by_id = {case["id"]: case for case in _CASES_DOC["cases"]}
    result = evaluate_openbsd_study(cases_by_id[case_id]["payload"])
    assert result["valid"] is True
    _assert_subset_matches(_EXPECTED_DOC["expected_by_case_id"][case_id], result, path=case_id)


@pytest.mark.parametrize(
    "check",
    _CASES_DOC["license_source_checks"],
    ids=[c["id"] for c in _CASES_DOC["license_source_checks"]],
)
def test_st01_documented_license_source_checks(check: dict[str, Any]) -> None:
    assert check.get("synthetic") is True
    actual = evaluate_license_source(
        check["license_text_or_spdx"],
        usage_mode=check["usage_mode"],
        permit_package=check["permit_package"],
    )
    _assert_subset_matches(check["expect"], actual, path=check["id"])


@pytest.mark.parametrize(
    "case",
    _NEGATIVES_DOC["cases"],
    ids=[c["id"] for c in _NEGATIVES_DOC["cases"]],
)
def test_st01_negative_controls_fail_closed(case: dict[str, Any]) -> None:
    assert case.get("synthetic") is True
    before = copy.deepcopy(case["payload"])
    result = evaluate_openbsd_study(case["payload"])
    assert case["payload"] == before

    expect = case["expect"]
    assert result["valid"] is expect["valid"]
    assert result["status"] == expect["status"]
    assert result["production_registration_allowed"] is False
    assert result["platform_matrix_status"] == "not-yet-verified"
    assert result["observation"] is None
    assert result["catalog_projection"] is None

    actual_codes = [err["code"] for err in result["errors"]]
    for code in expect["error_codes"]:
        assert code in actual_codes, f"{case['id']}: expected {code!r} in {actual_codes}"

    dumped = json.dumps(result, sort_keys=True)
    for forbidden_val in expect.get("must_not_contain", []):
        assert forbidden_val not in dumped


@pytest.mark.parametrize(
    "control",
    _NEGATIVES_DOC["catalog_boundary_controls"],
    ids=[c["id"] for c in _NEGATIVES_DOC["catalog_boundary_controls"]],
)
def test_st01_catalog_boundary_controls_reject_unit_leaks(control: dict[str, Any]) -> None:
    assert control.get("synthetic") is True
    with pytest.raises(OpenBSDStudyError):
        _MOD._assert_no_unit_identifiers(control["projection"])


def test_parent_fixture_bundle_also_passes_st01_harness() -> None:
    for case in _PARENT_FIXTURES_DOC["cases"]:
        assert case.get("synthetic") is True
        res = evaluate_openbsd_study(case["payload"])
        expect = case["expect"]
        assert res["valid"] is expect["valid"], f"parent:{case['id']}: {res['errors']}"
        assert res["status"] == expect["status"]
        assert res["production_registration_allowed"] is False
        assert res["platform_matrix_status"] == "not-yet-verified"
        if not expect["valid"]:
            assert [err["code"] for err in res["errors"]] == expect["error_codes"]
        else:
            _assert_observation_matches_v1_schema(res["observation"], _OBS_SCHEMA)
