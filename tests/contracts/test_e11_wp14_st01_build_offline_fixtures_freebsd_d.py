"""Offline contract tests for UAD-E11-WP14-T01-ST01 (#813).

Loads the synthetic FreeBSD offline fixture bundle under
``tests/fixtures/uad/e11/bsd/freebsd/`` (``st01_cases.json``,
``st01_expected_output.json``, ``st01_negative_controls.json``, plus the
parent fixture bundle) and exercises every authorized scripted host/jail
snapshot, unknown package origin, unknown revision, unknown execution context,
conflict, unsupported OS/arch, negative control, and three-collection isolation
boundary against ``collectors/bsd/freebsd/e11_wp14_freebsd_collector.py``.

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
COLLECTOR_DIR = ROOT / "collectors" / "bsd" / "freebsd"
MODULE_PATH = COLLECTOR_DIR / "e11_wp14_freebsd_collector.py"
FIXTURES_DIR = ROOT / "tests" / "fixtures" / "uad" / "e11" / "bsd" / "freebsd"

ST01_CASES_PATH = FIXTURES_DIR / "st01_cases.json"
ST01_EXPECTED_PATH = FIXTURES_DIR / "st01_expected_output.json"
ST01_NEGATIVES_PATH = FIXTURES_DIR / "st01_negative_controls.json"

PARENT_CASES_PATH = FIXTURES_DIR / "cases.json"
PARENT_EXPECTED_PATH = FIXTURES_DIR / "expected_output.json"
PARENT_NEGATIVES_PATH = FIXTURES_DIR / "negative_controls.json"

CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e11-14-bsd-freebsd.md"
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
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


_MOD = _load_module("uad_e11_wp14_st01_freebsd_collector", MODULE_PATH)

APPROVED_FREEBSD_RELEASES = _MOD.APPROVED_FREEBSD_RELEASES
DEFAULT_SOURCE_ID = _MOD.DEFAULT_SOURCE_ID
FreeBSDContractError = _MOD.FreeBSDContractError
PINNED_REFERENCES = _MOD.PINNED_REFERENCES
parse_freebsd_snapshot = _MOD.parse_freebsd_snapshot

_UUID_RE = re.compile(r"^[\da-f]{8}-(?:[\da-f]{4}-){3}[\da-f]{12}$")
_UTC_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$")
_LOCAL_HOME_RE = re.compile(
    r"(?i)(?:/" + r"Users/[A-Za-z0-9._-]+/|/" + r"home/[A-Za-z0-9._-]+/|C:\\\\?" + r"Users\\\\?[A-Za-z0-9._-]+\\\\?)"
)
_PRIVATE_KEY_RE = re.compile(r"-----BEGIN " + r"[A-Z0-9 ]*PRIVATE KEY-----")


def _load_json(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


_ST01_CASES_DOC = _load_json(ST01_CASES_PATH)
_ST01_EXPECTED_DOC = _load_json(ST01_EXPECTED_PATH)
_ST01_NEGATIVES_DOC = _load_json(ST01_NEGATIVES_PATH)
_PARENT_CASES_DOC = _load_json(PARENT_CASES_PATH)
_PARENT_EXPECTED_DOC = _load_json(PARENT_EXPECTED_PATH)
_PARENT_NEGATIVES_DOC = _load_json(PARENT_NEGATIVES_PATH)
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
    assert ST01_CASES_PATH.is_file()
    assert ST01_EXPECTED_PATH.is_file()
    assert ST01_NEGATIVES_PATH.is_file()
    assert CONTRACT_DOC_PATH.is_file()

    assert not (ROOT / "collectors" / "__init__.py").exists()
    assert not (ROOT / "collectors" / "bsd" / "__init__.py").exists()
    assert not (COLLECTOR_DIR / "__init__.py").exists()
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (FIXTURES_DIR / "__init__.py").exists()
    assert not (ROOT / "db").exists()

    tree = ast.parse(MODULE_PATH.read_text(encoding="utf-8"))
    imported_modules: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported_modules.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported_modules.add(node.module.split(".")[0])
    for forbidden in ("socket", "urllib", "requests", "subprocess", "http", "pathlib", "os"):
        assert forbidden not in imported_modules, forbidden


def test_st01_bundle_metadata_synthetic_hygiene_and_doc_alignment() -> None:
    for doc in (_ST01_CASES_DOC, _ST01_EXPECTED_DOC, _ST01_NEGATIVES_DOC):
        assert doc["work_item"] == "UAD-E11-WP14-T01-ST01"
        assert doc["issue"] == 813
        assert doc["parent_work_item"] == "UAD-E11-WP14-T01"
        assert doc["parent_issue"] == 785
        assert doc["synthetic"] is True
        assert doc["contains_real_pii_or_serials"] is False

    assert _ST01_CASES_DOC["pinned_platform_matrix_status"] == "not-yet-verified"
    assert _ST01_CASES_DOC["pinned_references"] == PINNED_REFERENCES

    matrix = _load_json(PLATFORM_MATRIX_PATH)
    freebsd_entry = next(p for p in matrix["platforms"] if p["platform"] == "FreeBSD")
    assert freebsd_entry["status"] == "not-yet-verified"
    assert freebsd_entry["evidence"] is None

    doc_text = CONTRACT_DOC_PATH.read_text(encoding="utf-8")
    for ref_url in PINNED_REFERENCES.values():
        assert ref_url in doc_text, ref_url
    for release in APPROVED_FREEBSD_RELEASES:
        assert f"`{release}`" in doc_text, release

    st01_case_ids = [c["id"] for c in _ST01_CASES_DOC["cases"]]
    assert len(st01_case_ids) == len(set(st01_case_ids))
    assert set(st01_case_ids) == set(_ST01_EXPECTED_DOC["expected_by_case_id"])

    all_st01_ids = (
        st01_case_ids
        + [c["id"] for c in _ST01_NEGATIVES_DOC["cases"]]
        + [c["id"] for c in _ST01_NEGATIVES_DOC["catalog_boundary_controls"]]
    )
    assert len(all_st01_ids) == len(set(all_st01_ids))

    categories = {c["category"] for c in _ST01_CASES_DOC["cases"]}
    assert {
        "host_complete",
        "jail_vs_host",
        "unknown_package_origin",
        "kernel_userland_distinction",
        "unknown_revision",
        "unknown_execution_context",
        "conflict",
        "unapproved_os",
    } <= categories

    cases_text = ST01_CASES_PATH.read_text(encoding="utf-8")
    assert "02:00:00:" in cases_text
    assert ".example.invalid" in cases_text
    assert "EXAMPLE-" in cases_text
    assert "SYNTH-" in cases_text

    for path in (ST01_CASES_PATH, ST01_EXPECTED_PATH, ST01_NEGATIVES_PATH, Path(__file__)):
        text = path.read_text(encoding="utf-8")
        assert not _LOCAL_HOME_RE.search(text), str(path)
        assert not _PRIVATE_KEY_RE.search(text), str(path)
        assert not re.search(r"AKIA[0-9A-Z]{16}", text), str(path)
        assert not re.search(r"gh[pousr]_[A-Za-z0-9]{20,}", text), str(path)
        assert not re.search(r"AIza[0-9A-Za-z_-]{20,}", text), str(path)


@pytest.mark.parametrize(
    "case",
    _ST01_CASES_DOC["cases"],
    ids=[c["id"] for c in _ST01_CASES_DOC["cases"]],
)
def test_st01_authorized_fixture_cases(case: dict[str, Any]) -> None:
    assert case["synthetic"] is True
    before = copy.deepcopy(case["payload"])
    result = parse_freebsd_snapshot(case["payload"])
    assert case["payload"] == before

    expect = case["expect"]
    assert result["valid"] is expect["valid"], f"{case['id']}: {result['errors']}"
    assert result["status"] == expect["status"], f"{case['id']}: {result}"

    expected_sha = hashlib.sha256(
        json.dumps(case["payload"], sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    assert result["raw_lineage"]["raw_payload_sha256"] == expected_sha

    dumped_all = json.dumps(result, sort_keys=True)
    for forbidden_val in expect.get("must_not_contain", []):
        assert forbidden_val not in dumped_all, f"{case['id']}: leaked {forbidden_val!r}"

    obs = result["observation"]
    proj = result["catalog_projection"]
    assert obs is not None and proj is not None
    _assert_observation_matches_v1_schema(obs, _OBS_SCHEMA)

    assert obs["quality"]["state"] == expect["quality_state"]
    for reason in expect.get("reasons_must_include", []):
        assert reason in obs["quality"]["reasons"], f"{case['id']}: missing reason {reason!r}"

    norm = obs["normalized_value"]
    assert norm["execution_context"]["context_type"] == expect["context_type"]
    assert norm["execution_context"]["inferred"] is False
    assert norm["hardware"]["revision_status"] == expect["hardware_revision_status"]
    assert norm["hardware"]["inferred"] is False
    assert norm["base_system"]["kernel"]["collection_surface"] == "base_system_kernel"
    assert norm["base_system"]["userland"]["collection_surface"] == "base_system_userland"
    assert norm["base_system"]["kernel"]["release"] == expect["kernel_release"]
    assert norm["base_system"]["userland"]["release"] == expect["userland_release"]
    assert norm["base_system"]["kernel_userland_skew"] is expect["kernel_userland_skew"]

    assert norm["package_summary"]["total_count"] == expect["package_count"]
    assert norm["package_summary"]["unknown_origin_count"] == expect["unknown_origin_count"]
    assert norm["package_summary"]["malformed_origin_count"] == expect["malformed_origin_count"]
    for pkg in norm["packages"]:
        assert pkg["collection_surface"] == "pkg"
        assert pkg["inferred"] is False

    assert norm["passive_only"] is True
    assert norm["compute_opt_in_granted"] is False

    assert proj["hardware_catalog"]["admissible"] is expect["hardware_admissible"]
    assert proj["software_catalog"]["admissible"] is expect["software_admissible"]
    assert proj["software_catalog"]["os_admissible"] is expect["os_admissible"]
    assert proj["software_catalog"]["packages_all_verified"] is expect["packages_all_verified"]

    if expect["context_type"] == "jail":
        assert proj["hardware_catalog"]["admissible"] is False
        assert proj["hardware_catalog"]["blocked_reason"] == "jail_context_cannot_claim_host_hardware"

    for suppressed_path in expect.get("suppressed_must_include", []):
        assert suppressed_path in result["suppressed_fields"]
        assert suppressed_path in proj["suppressed_fields"]

    # Strict user_data vs hardware_catalog/software_catalog isolation
    proj_dump = json.dumps(proj, sort_keys=True)
    assert case["payload"]["device_id"] not in proj_dump
    assert case["payload"]["source_id"] not in proj_dump
    assert DEFAULT_SOURCE_ID not in proj_dump
    jail_name = norm["execution_context"]["jail_name"]
    if jail_name:
        assert jail_name not in proj_dump


@pytest.mark.parametrize(
    "case_id",
    list(_ST01_EXPECTED_DOC["expected_by_case_id"]),
)
def test_st01_expected_output_matches_case_explicitly(case_id: str) -> None:
    cases_by_id = {case["id"]: case for case in _ST01_CASES_DOC["cases"]}
    result = parse_freebsd_snapshot(cases_by_id[case_id]["payload"])
    assert result["valid"] is True
    obs = result["observation"]
    proj = result["catalog_projection"]
    actual = {
        "status": result["status"],
        "quality": obs["quality"],
        "execution_context": obs["normalized_value"]["execution_context"],
        "base_system": obs["normalized_value"]["base_system"],
        "hardware_catalog": proj["hardware_catalog"],
        "software_catalog": proj["software_catalog"],
    }
    _assert_subset_matches(_ST01_EXPECTED_DOC["expected_by_case_id"][case_id], actual, path=case_id)


@pytest.mark.parametrize(
    "case",
    _ST01_NEGATIVES_DOC["cases"],
    ids=[c["id"] for c in _ST01_NEGATIVES_DOC["cases"]],
)
def test_st01_negative_controls_fail_closed(case: dict[str, Any]) -> None:
    assert case["synthetic"] is True
    before = copy.deepcopy(case["payload"])
    result = parse_freebsd_snapshot(case["payload"])
    assert case["payload"] == before

    expect = case["expect"]
    assert result["valid"] is expect["valid"]
    assert result["status"] == expect["status"]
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
    _ST01_NEGATIVES_DOC["catalog_boundary_controls"],
    ids=[c["id"] for c in _ST01_NEGATIVES_DOC["catalog_boundary_controls"]],
)
def test_st01_catalog_boundary_controls_reject_unit_leaks(control: dict[str, Any]) -> None:
    assert control["synthetic"] is True
    with pytest.raises(FreeBSDContractError):
        _MOD._assert_no_unit_identifiers(control["projection"])


def test_parent_fixture_bundle_also_passes_st01_harness() -> None:
    parent_cases_by_id = {c["id"]: c for c in _PARENT_CASES_DOC["cases"]}
    for case_id, expected_slice in _PARENT_EXPECTED_DOC["expected_by_case_id"].items():
        res = parse_freebsd_snapshot(parent_cases_by_id[case_id]["payload"])
        assert res["valid"] is True
        obs = res["observation"]
        proj = res["catalog_projection"]
        actual = {
            "status": res["status"],
            "quality": obs["quality"],
            "execution_context": obs["normalized_value"]["execution_context"],
            "base_system": obs["normalized_value"]["base_system"],
            "hardware_catalog": proj["hardware_catalog"],
            "software_catalog": proj["software_catalog"],
        }
        _assert_subset_matches(expected_slice, actual, path=case_id)

    for neg in _PARENT_NEGATIVES_DOC["cases"]:
        res = parse_freebsd_snapshot(neg["payload"])
        assert res["valid"] is neg["expect"]["valid"]
        assert res["status"] == neg["expect"]["status"]
