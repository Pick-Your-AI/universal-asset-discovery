"""Offline contract tests for UAD-E11-WP16-T01-ST01 (#817): NetBSD research fixtures.

Loads the synthetic NetBSD research fixture bundle under
``tests/fixtures/uad/e11/bsd/netbsd-study/`` (``st01_cases.json``,
``st01_expected_output.json``, ``st01_negative_controls.json``, plus parent
``cases.json``) and verifies every tested release/architecture target, capability
visibility state, explicit ``unknown`` and ``os_permission_limited`` handling,
raw payload lineage, unit-identifier suppression, PostgreSQL three-collection
isolation, strict NetBSD vs OpenBSD/FreeBSD research isolation, and fail-closed
negative controls against ``collectors/bsd/netbsd-study/e11_wp16_netbsd_study.py``.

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
STUDY_DIR = ROOT / "collectors" / "bsd" / "netbsd-study"
OPENBSD_STUDY_DIR = ROOT / "collectors" / "bsd" / "openbsd-study"
MODULE_PATH = STUDY_DIR / "e11_wp16_netbsd_study.py"
FIXTURES_DIR = ROOT / "tests" / "fixtures" / "uad" / "e11" / "bsd" / "netbsd-study"

ST01_CASES_PATH = FIXTURES_DIR / "st01_cases.json"
ST01_EXPECTED_PATH = FIXTURES_DIR / "st01_expected_output.json"
ST01_NEGATIVES_PATH = FIXTURES_DIR / "st01_negative_controls.json"
PARENT_CASES_PATH = FIXTURES_DIR / "cases.json"

CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e11-16-bsd-netbsd-study.md"
OBS_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"
PLATFORM_MATRIX_PATH = ROOT / "project" / "platform-matrix.yaml"


def _load_module(name: str, path: Path) -> ModuleType:
    """Load a module via spec_from_file_location, registering sys.modules first."""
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


_MOD = _load_module("uad_e11_wp16_st01_netbsd_study", MODULE_PATH)

CAPABILITY_SPECS = _MOD.CAPABILITY_SPECS
DEFAULT_SOURCE_ID = _MOD.DEFAULT_SOURCE_ID
NetBSDStudyError = _MOD.NetBSDStudyError
OTHER_BSD_OS_NAMES = _MOD.OTHER_BSD_OS_NAMES
PINNED_PLATFORM_MATRIX_STATUS = _MOD.PINNED_PLATFORM_MATRIX_STATUS
PINNED_REFERENCES = _MOD.PINNED_REFERENCES
TESTED_RELEASE_ARCH_MATRIX = _MOD.TESTED_RELEASE_ARCH_MATRIX
build_coverage_chart = _MOD.build_coverage_chart
evaluate_netbsd_inventory = _MOD.evaluate_netbsd_inventory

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
_OBS_SCHEMA = _load_json(OBS_SCHEMA_PATH)


@pytest.fixture(autouse=True)
def offline_guard(monkeypatch: pytest.MonkeyPatch) -> None:
    """Fail closed if any network socket, HTTP fetch, or subprocess is invoked."""

    def _blocked(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError(f"forbidden offline-violation call: {args!r}")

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
    assert PARENT_CASES_PATH.is_file()
    assert CONTRACT_DOC_PATH.is_file()

    assert not (ROOT / "collectors" / "__init__.py").exists()
    assert not (ROOT / "collectors" / "bsd" / "__init__.py").exists()
    assert not (STUDY_DIR / "__init__.py").exists()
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
    for forbidden in ("socket", "urllib", "requests", "httpx", "subprocess", "http", "pathlib", "os"):
        assert forbidden not in imported_modules, forbidden


def test_bsd_research_guard_and_netbsd_openbsd_isolation() -> None:
    # Strictly research-only: no production registration from research.
    assert PINNED_PLATFORM_MATRIX_STATUS == "not-yet-verified"
    matrix = _load_json(PLATFORM_MATRIX_PATH)
    netbsd_entry = next(p for p in matrix["platforms"] if p["platform"] == "NetBSD")
    assert netbsd_entry["status"] == "not-yet-verified"
    assert netbsd_entry["evidence"] is None

    # Keep bsd/openbsd-study/ and bsd/netbsd-study/ strictly isolated with zero cross-BSD inference.
    assert OPENBSD_STUDY_DIR.is_dir()
    netbsd_source = MODULE_PATH.read_text(encoding="utf-8")
    assert "openbsd-study" not in netbsd_source
    assert "e11_wp15_openbsd_study" not in netbsd_source
    assert "openbsd" in OTHER_BSD_OS_NAMES
    assert "freebsd" in OTHER_BSD_OS_NAMES

    # NetBSD has one distinct pinned doc/fixture pair per proposed capability.
    doc_text = CONTRACT_DOC_PATH.read_text(encoding="utf-8")
    parent_by_id = {c["id"]: c for c in _PARENT_CASES_DOC["cases"]}
    pinned_ids = [spec["pinned_fixture_id"] for spec in CAPABILITY_SPECS.values()]
    assert len(pinned_ids) == len(set(pinned_ids))
    for cap_id, spec in CAPABILITY_SPECS.items():
        assert cap_id in doc_text, cap_id
        assert spec["doc_anchor"] in doc_text, spec["doc_anchor"]
        pinned_id = spec["pinned_fixture_id"]
        assert pinned_id in parent_by_id, f"missing pinned fixture {pinned_id!r} for {cap_id}"
        assert pinned_id in doc_text, pinned_id
        assert parent_by_id[pinned_id]["doc_ref"].endswith(f"#{spec['doc_anchor']}")


def test_st01_bundle_metadata_synthetic_hygiene_and_doc_alignment() -> None:
    for doc in (_ST01_CASES_DOC, _ST01_EXPECTED_DOC, _ST01_NEGATIVES_DOC):
        assert doc["work_item"] == "UAD-E11-WP16-T01-ST01"
        assert doc["issue"] == 817
        assert doc["parent_work_item"] == "UAD-E11-WP16-T01"
        assert doc["parent_issue"] == 787
        assert doc["synthetic"] is True
        assert doc["contains_real_pii_or_serials"] is False
        assert doc["production_registration_allowed"] is False

    assert _ST01_CASES_DOC["pinned_platform_matrix_status"] == "not-yet-verified"
    assert _ST01_CASES_DOC["pinned_references"] == PINNED_REFERENCES

    doc_text = CONTRACT_DOC_PATH.read_text(encoding="utf-8")
    for ref_url in PINNED_REFERENCES.values():
        assert ref_url in doc_text, ref_url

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
        "tested_release_arch_full",
        "missing_pkgin_optional",
        "tested_release_arch_legacy_pkgdb",
        "partial_cpu_and_missing_dmi",
        "permission_limited_hardware",
        "missing_source_unknown",
        "untested_release_arch",
        "conflict",
    } <= categories

    covered_caps = {cap for c in _ST01_CASES_DOC["cases"] for cap in c.get("capabilities_covered", [])}
    assert set(CAPABILITY_SPECS) <= covered_caps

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
def test_st01_fixture_cases_and_three_collection_isolation(case: dict[str, Any]) -> None:
    assert case["synthetic"] is True
    assert case["doc_ref"].startswith("docs/architecture/contracts/e11-16-bsd-netbsd-study.md#")
    before = copy.deepcopy(case["payload"])
    result = evaluate_netbsd_inventory(case["payload"])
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
    cov = result["coverage_row"]
    assert obs is not None and proj is not None and cov is not None
    _assert_observation_matches_v1_schema(obs, _OBS_SCHEMA)

    assert obs["quality"]["state"] == expect["quality_state"]
    for reason in expect.get("reasons_must_include", []):
        assert reason in obs["quality"]["reasons"], f"{case['id']}: missing reason {reason!r}"

    norm = obs["normalized_value"]
    assert norm["platform"] == "NetBSD"
    assert norm["platform_matrix_status"] == "not-yet-verified"
    assert norm["independent_from_other_bsds"] is True
    assert norm["passive_only"] is True
    assert norm["compute_opt_in_granted"] is False
    assert norm["osquery_parity_assumed"] is False
    assert norm["release_arch_tested"] is expect["release_arch_tested"]
    assert norm["kernel"]["osrelease"] == expect["osrelease"]
    assert norm["kernel"]["machine_port"] == expect["machine_port"]
    assert norm["kernel"]["machine_arch"] == expect["machine_arch"]
    assert norm["hardware"]["visibility"] == expect["hardware_visibility"]
    assert norm["hardware"]["inferred"] is False
    assert norm["pkgsrc"]["pkgsrc_visibility"] == expect["pkgsrc_visibility"]
    assert norm["pkgsrc"]["pkgin_visibility"] == expect["pkgin_visibility"]
    assert norm["pkgsrc"]["base_sets_visibility"] == expect["base_sets_visibility"]
    assert norm["pkgsrc"]["pkgsrc_package_count"] == expect["pkgsrc_package_count"]
    assert norm["pkgsrc"]["pkgdb_matches_release_default"] == expect["pkgdb_matches_release_default"]
    assert norm["pkgsrc"]["base_vs_pkgsrc_separated"] is True
    assert norm["pkgsrc"]["inferred"] is False

    for cap_id, cap_state in expect.get("expected_capabilities", {}).items():
        assert result["capability_visibility"][cap_id] == cap_state, f"{case['id']}: {cap_id}"

    assert proj["hardware_catalog"]["admissible"] is expect["hardware_admissible"]
    assert proj["software_catalog"]["admissible"] is expect["software_admissible"]

    for suppressed_path in expect.get("suppressed_must_include", []):
        assert suppressed_path in result["suppressed_fields"]
        assert suppressed_path in proj["suppressed_fields"]

    # Strict user_data vs hardware_catalog/software_catalog isolation.
    proj_dump = json.dumps(proj, sort_keys=True)
    assert case["payload"]["device_id"] not in proj_dump
    assert case["payload"]["source_id"] not in proj_dump
    assert DEFAULT_SOURCE_ID not in proj_dump
    if "tenant_id" in case["payload"]:
        assert case["payload"]["tenant_id"] not in proj_dump


@pytest.mark.parametrize(
    "case_id",
    list(_ST01_EXPECTED_DOC["expected_by_case_id"]),
)
def test_st01_expected_output_matches_case_explicitly(case_id: str) -> None:
    cases_by_id = {case["id"]: case for case in _ST01_CASES_DOC["cases"]}
    result = evaluate_netbsd_inventory(cases_by_id[case_id]["payload"])
    assert result["valid"] is True
    obs = result["observation"]
    proj = result["catalog_projection"]
    actual = {
        "status": result["status"],
        "quality": obs["quality"],
        "kernel": obs["normalized_value"]["kernel"],
        "hardware": obs["normalized_value"]["hardware"],
        "pkgsrc": obs["normalized_value"]["pkgsrc"],
        "capability_visibility": result["capability_visibility"],
        "hardware_catalog": proj["hardware_catalog"],
        "software_catalog": proj["software_catalog"],
    }
    _assert_subset_matches(_ST01_EXPECTED_DOC["expected_by_case_id"][case_id], actual, path=case_id)


def test_st01_coverage_chart_covers_all_tested_release_arch_targets() -> None:
    baseline_ids = {
        "st01-netbsd-10-0-amd64-complete-sysctl-text",
        "st01-netbsd-10-1-evbarm-aarch64-fdt",
        "st01-netbsd-10-0-evbarm-earmv7hf-missing-pkgin",
        "st01-netbsd-9-4-amd64-legacy-var-db-pkg",
    }
    cases = [c for c in _ST01_CASES_DOC["cases"] if c["id"] in baseline_ids]
    evals = [evaluate_netbsd_inventory(c["payload"]) for c in cases]
    chart = build_coverage_chart(evals)

    assert chart["platform"] == "NetBSD"
    assert chart["platform_matrix_status"] == "not-yet-verified"
    assert chart["independent_from_other_bsds"] is True
    assert len(chart["rows"]) == len(TESTED_RELEASE_ARCH_MATRIX)
    assert chart["missing_tested_targets"] == []

    # Removing one tested release/arch target leaves it explicit unknown.
    partial_chart = build_coverage_chart(evals[:-1])
    assert len(partial_chart["missing_tested_targets"]) == 1
    assert partial_chart["missing_tested_targets"][0]["hardware_visibility"] == "unknown"
    assert partial_chart["missing_tested_targets"][0]["pkgsrc_visibility"] == "unknown"


@pytest.mark.parametrize(
    "case",
    _ST01_NEGATIVES_DOC["cases"],
    ids=[c["id"] for c in _ST01_NEGATIVES_DOC["cases"]],
)
def test_st01_negative_controls_fail_closed(case: dict[str, Any]) -> None:
    assert case["synthetic"] is True
    before = copy.deepcopy(case["payload"])
    result = evaluate_netbsd_inventory(case["payload"])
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
    with pytest.raises(NetBSDStudyError):
        _MOD._assert_no_unit_identifiers(control["projection"])


def test_parent_fixture_bundle_passes_under_st01_harness() -> None:
    for case in _PARENT_CASES_DOC["cases"]:
        assert case["synthetic"] is True
        res = evaluate_netbsd_inventory(case["payload"])
        assert res["valid"] is case["expect"]["valid"]
        assert res["status"] == case["expect"]["status"]
