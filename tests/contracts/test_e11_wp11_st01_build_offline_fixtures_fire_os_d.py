"""Offline contract tests for UAD-E11-WP11-T01-ST01 (#807).

Loads the synthetic Fire OS collector fixture bundle at:
  - ``tests/fixtures/uad/e11/fireos/collector/fixtures.json``
  - ``tests/fixtures/uad/e11/fireos/collector/expected_output.json``
  - ``tests/fixtures/uad/e11/fireos/collector/negative_controls.json``

and verifies every case, expected output, observation envelope, three-collection
isolation boundary, and negative control against
``collectors/fireos/collector/e11_wp11_fireos_collector.py`` and
``collectors/android/platform/capability_registry.py``.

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
from typing import Any
import urllib.request

import pytest

ROOT = Path(__file__).resolve().parents[2]
PACKAGES_DIR = ROOT / "packages"
if str(PACKAGES_DIR) not in sys.path:
    sys.path.insert(0, str(PACKAGES_DIR))

from uad_provenance.source_provenance import (  # noqa: E402
    LineageMismatch,
    ProvenanceStore,
    canonical,
    check_origin,
    sha256,
)

FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e11" / "fireos" / "collector"
FIXTURES_PATH = FIXTURE_DIR / "fixtures.json"
EXPECTED_OUTPUT_PATH = FIXTURE_DIR / "expected_output.json"
NEGATIVE_CONTROLS_PATH = FIXTURE_DIR / "negative_controls.json"
PARENT_CASES_PATH = FIXTURE_DIR / "cases.json"

COLLECTOR_PATH = (
    ROOT / "collectors" / "fireos" / "collector" / "e11_wp11_fireos_collector.py"
)
ANDROID_REGISTRY_PATH = (
    ROOT / "collectors" / "android" / "platform" / "capability_registry.py"
)
CONTRACT_DOC_PATH = (
    ROOT / "docs" / "architecture" / "contracts" / "e11-11-fireos-collector.md"
)
OBS_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"


def _load_module(module_name: str, path: Path) -> Any:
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


android_registry = _load_module(
    "uad_e11_wp11_st01_android_capability_registry",
    ANDROID_REGISTRY_PATH,
)
fireos = _load_module(
    "uad_e11_wp11_st01_fireos_collector",
    COLLECTOR_PATH,
)

FIXTURES_DOC: dict[str, Any] = json.loads(FIXTURES_PATH.read_text(encoding="utf-8"))
EXPECTED_DOC: dict[str, Any] = json.loads(EXPECTED_OUTPUT_PATH.read_text(encoding="utf-8"))
NEGATIVE_DOC: dict[str, Any] = json.loads(NEGATIVE_CONTROLS_PATH.read_text(encoding="utf-8"))
OBS_SCHEMA: dict[str, Any] = json.loads(OBS_SCHEMA_PATH.read_text(encoding="utf-8"))

IDENTITIES: dict[str, str] = FIXTURES_DOC["identities"]
EXPECTED_BY_ID: dict[str, Any] = EXPECTED_DOC["expected_by_case_id"]

_UUID_RE = re.compile(r"^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$")
_UTC_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$")
_LOCAL_HOME_RE = re.compile(
    r"(?i)(?:/Users/[A-Za-z0-9._-]+/|/home/[A-Za-z0-9._-]+/|C:\\\\?Users\\\\?[A-Za-z0-9._-]+\\\\?)"
)
_PRIVATE_KEY_RE = re.compile(r"-----BEGIN " + r"[A-Z0-9 ]*PRIVATE KEY-----")


@pytest.fixture(autouse=True)
def _offline_guard(monkeypatch: pytest.MonkeyPatch) -> None:
    """Fail closed if any test attempts live network or subprocess execution."""

    def _deny(*_args: Any, **_kwargs: Any) -> None:
        raise AssertionError("Offline contract test attempted network or subprocess call")

    monkeypatch.setattr(socket, "create_connection", _deny)
    monkeypatch.setattr(socket.socket, "connect", _deny)
    monkeypatch.setattr(urllib.request, "urlopen", _deny)
    for attr in ("run", "Popen", "call", "check_call", "check_output"):
        monkeypatch.setattr(subprocess, attr, _deny)


def _assert_valid_v1_envelope(envelope: dict[str, Any]) -> None:
    required = set(OBS_SCHEMA["required"])
    allowed = set(OBS_SCHEMA["properties"])
    assert required <= set(envelope), f"Missing v1 required keys: {required - set(envelope)}"
    assert set(envelope) <= allowed, f"Unexpected top-level keys: {set(envelope) - allowed}"

    for uuid_field in ("source_id", "device_id", "observation_id"):
        assert isinstance(envelope[uuid_field], str)
        assert _UUID_RE.fullmatch(envelope[uuid_field]), uuid_field

    assert isinstance(envelope["source_record_id"], str)
    assert 1 <= len(envelope["source_record_id"]) <= 256
    assert _UTC_RE.fullmatch(envelope["observed_at"])
    assert _UTC_RE.fullmatch(envelope["ingested_at"])
    assert envelope["observed_at"] <= envelope["ingested_at"]
    assert envelope["schema_version"] == "1.0.0"
    assert isinstance(envelope["collector_version"], str) and envelope["collector_version"]
    assert isinstance(envelope["raw_value"], dict)
    assert isinstance(envelope["normalized_value"], dict)
    assert envelope["catalog_id"] is None
    assert envelope["match_confidence"] is None

    quality = envelope["quality"]
    assert set(quality) <= {"state", "reasons"}
    assert quality["state"] in OBS_SCHEMA["properties"]["quality"]["properties"]["state"]["enum"]
    assert isinstance(quality["reasons"], list) and all(
        isinstance(r, str) and r for r in quality["reasons"]
    )


def test_fixture_bundle_metadata_coverage_and_synthetic_hygiene() -> None:
    assert FIXTURE_DIR.is_dir()
    assert FIXTURES_PATH.is_file()
    assert EXPECTED_OUTPUT_PATH.is_file()
    assert NEGATIVE_CONTROLS_PATH.is_file()
    assert PARENT_CASES_PATH.is_file()
    assert CONTRACT_DOC_PATH.is_file()
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (ROOT / "db").exists()

    for doc in (FIXTURES_DOC, EXPECTED_DOC, NEGATIVE_DOC):
        assert doc["contract"] == fireos.CONTRACT_ID
        assert doc["work_item"] == "UAD-E11-WP11-T01-ST01"
        assert doc["issue"] == 807
        assert doc["parent_work_item"] == "UAD-E11-WP11-T01"
        assert doc["parent_issue"] == 782
        assert doc["synthetic"] is True
        assert doc["synthetic_only"] is True
        assert doc["contains_real_pii_or_serials"] is False

    assert IDENTITIES["collector_host"].endswith(".example.invalid")
    assert IDENTITIES["mdm_host"].endswith(".example.invalid")

    # 1-to-1 coverage between fixtures and expected_output
    case_ids = [c["id"] for c in FIXTURES_DOC["cases"]]
    assert len(case_ids) == len(set(case_ids))
    assert set(case_ids) == set(EXPECTED_BY_ID)

    # Required Fire OS coverage: multiple API levels without Google services + unsupported models
    categories = {c["category"] for c in FIXTURES_DOC["cases"]}
    assert {
        "two_api_levels_no_gms",
        "package_visibility_boundary",
        "enterprise_enrollment",
        "unsupported_fire_model",
    } <= categories

    no_gms_api_levels = {
        c["input"]["api_level"]
        for c in FIXTURES_DOC["cases"]
        if c["category"] == "two_api_levels_no_gms"
    }
    assert len(no_gms_api_levels) >= 2
    for case in FIXTURES_DOC["cases"]:
        assert case["input"]["google_services_present"] is False

    # Synthetic MAC, serial placeholder, and hygiene checks across all bundle files
    fixtures_text = FIXTURES_PATH.read_text(encoding="utf-8")
    assert "02:00:00:" in fixtures_text
    assert ".example.invalid" in fixtures_text
    assert "EXAMPLE-" in fixtures_text
    assert "SYNTH-" in fixtures_text

    for path in (FIXTURES_PATH, EXPECTED_OUTPUT_PATH, NEGATIVE_CONTROLS_PATH, Path(__file__)):
        text = path.read_text(encoding="utf-8")
        assert not _LOCAL_HOME_RE.search(text), str(path)
        assert not _PRIVATE_KEY_RE.search(text), str(path)
        assert not re.search(r"AKIA[0-9A-Z]{16}", text), str(path)
        assert not re.search(r"gh[pousr]_[A-Za-z0-9]{20,}", text), str(path)


def test_collector_is_offline_and_aligned_with_contract_doc() -> None:
    tree = ast.parse(COLLECTOR_PATH.read_text(encoding="utf-8"))
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module.split(".")[0])

    forbidden = {"socket", "urllib", "http", "subprocess", "requests", "httpx"}
    assert imported.isdisjoint(forbidden), imported & forbidden

    doc_text = CONTRACT_DOC_PATH.read_text(encoding="utf-8")
    assert "UAD-E11-WP11-T01-ST01" in doc_text
    assert fireos.PINNED_PLATFORM_MATRIX_STATUS in doc_text
    for url in fireos.REFERENCE_URLS.values():
        assert url in doc_text, url


@pytest.mark.parametrize(
    "case",
    FIXTURES_DOC["cases"],
    ids=[c["id"] for c in FIXTURES_DOC["cases"]],
)
def test_fireos_fixture_case_matches_expected_output_and_invariants(case: dict[str, Any]) -> None:
    assert case["synthetic"] is True
    expected = EXPECTED_BY_ID[case["id"]]

    result = fireos.qualify_and_collect_fireos_record(case["input"])

    assert result["synthetic"] is True
    assert result["collection_status"] == expected["collection_status"]
    assert result["reason_code"] == expected["reason_code"]
    assert result["google_services_status"] == expected["google_services_status"]
    assert result["passive_discovery_only"] is True
    assert result["compute_opt_in_granted"] is False
    assert result["platform_matrix_status"] == "not-yet-verified"

    qual = result["qualification"]
    assert qual["model_qualification_status"] == expected["model_qualification_status"]
    assert qual["hardware_profile_status"] == expected["hardware_profile_status"]
    assert qual["fireos_compatibility_status"] == expected["fireos_compatibility_status"]
    assert qual["inferred"] is False

    pkg_vis = result["package_visibility"]
    for key, exp_val in expected["package_visibility"].items():
        assert pkg_vis[key] == exp_val, f"{case['id']}: package_visibility.{key}"

    user_rec = result["user_data_record"]
    assert user_rec["collection"] == "user_data"
    observed_names = [p["package_name"] for p in user_rec["visible_packages"]]
    assert observed_names == expected["visible_package_names"]
    for excluded_pkg in expected["excluded_undeclared_packages"]:
        assert excluded_pkg not in observed_names

    assert result["redacted_fields"] == expected["redacted_fields"]
    assert user_rec["omitted_restricted_fields"] == expected["omitted_restricted_fields"]
    assert sorted(user_rec["identifiers"]) == sorted(expected["user_data_identifier_keys"])
    for redacted_key in expected["redacted_fields"]:
        assert redacted_key not in user_rec["identifiers"]

    for cap_id, exp_status in expected["expected_capability_statuses"].items():
        cap = result["capabilities"][cap_id]
        assert cap["status"] == exp_status, (case["id"], cap_id, cap)
        assert cap["inferred"] is False

    for cap_id, exp_reason in expected["expected_reason_codes"].items():
        assert result["capabilities"][cap_id]["evidence"]["reason_code"] == exp_reason

    # All GMS capabilities must degrade cleanly without Google services.
    for gms_cap in fireos.GOOGLE_SERVICE_CAPABILITIES:
        gms_res = result["capabilities"][gms_cap]
        assert gms_res["status"] == "unsupported"
        assert gms_res["degraded"] is True
        assert gms_res["inferred"] is False
        assert gms_res["evidence"]["reason_code"] == "google_services_unavailable"

    # Observation envelope matches v1 schema and preserves raw lineage / redactions.
    env = result["observation_envelope"]
    _assert_valid_v1_envelope(env)
    assert env["quality"]["state"] == expected["quality_state"]
    for reason in expected["required_degraded_reasons"]:
        assert reason in env["quality"]["reasons"]
    for redacted_key in expected["redacted_fields"]:
        assert env["raw_value"]["identifiers"][redacted_key] == "[REDACTED-SYNTHETIC]"

    # Three-collection isolation: user_data_only fields never enter shared catalogs.
    projection = fireos.catalog_projection(result)
    hw_cat = projection["hardware_catalog"]
    sw_cat = projection["software_catalog"]
    assert hw_cat == expected["hardware_catalog_projection"]
    assert sw_cat == expected["software_catalog_projection"]
    assert set(hw_cat).isdisjoint(fireos.USER_DATA_ONLY_FIELDS)
    for sw_entry in sw_cat:
        assert set(sw_entry).isdisjoint(fireos.USER_DATA_ONLY_FIELDS)
        assert isinstance(sw_entry["version_code"], int) and not isinstance(
            sw_entry["version_code"], bool
        )
        assert isinstance(sw_entry["version_name"], str)

    # Restricted unit identifiers and tenant/device UUIDs must not leak into catalogs.
    catalog_dump = json.dumps({"hw": hw_cat, "sw": sw_cat}, sort_keys=True)
    for ident_key, ident_val in case["input"].get("identifiers", {}).items():
        assert str(ident_val) not in catalog_dump, ident_key
    assert case["input"]["tenant_id"] not in catalog_dump
    assert case["input"]["device_id"] not in catalog_dump


def test_provenance_store_verifies_fireos_envelope_and_detects_tamper() -> None:
    baseline = next(
        c for c in FIXTURES_DOC["cases"] if c["id"] == "st01-fireos8-api30-no-gms-filtered-visibility"
    )
    res = fireos.qualify_and_collect_fireos_record(baseline["input"])
    env = res["observation_envelope"]
    raw_canon = canonical(env["raw_value"])
    raw_digest = sha256(raw_canon)

    origin = {
        "kind": "device_local",
        "tenant_id": IDENTITIES["tenant_id"],
        "device_id": env["device_id"],
        "collector": "e11-wp11-fireos-collector",
        "locator": "fireos-synthetic-snapshot/st01-fireos8-api30",
    }
    check_origin(origin)

    store = ProvenanceStore()
    perm = {
        "tenant_id": IDENTITIES["tenant_id"],
        "purpose": "passive_discovery",
        "allowed_roles": ["auditor"],
    }
    raw_ref = store.put_raw(
        tenant_id=IDENTITIES["tenant_id"],
        source_id=env["source_id"],
        source_record_id=env["source_record_id"],
        origin=origin,
        raw=raw_canon,
        permission=perm,
        retain=True,
    )
    projection = store.project(
        tenant_id=IDENTITIES["tenant_id"],
        raw_ref=raw_ref,
        parser={"id": "e11-wp11-fireos-collector", "version": fireos.COLLECTOR_VERSION},
        parser_output={
            "google_services_status": env["normalized_value"]["google_services_status"],
            "undeclared_packages_visibility": env["normalized_value"]["package_visibility"][
                "undeclared_packages_visibility"
            ],
        },
        redact=[],
        permission=perm,
    )
    claim_id = store.claim(
        IDENTITIES["tenant_id"],
        projection["projection_id"],
        "undeclared_packages_visibility",
    )
    traced = store.trace(IDENTITIES["tenant_id"], claim_id)
    assert traced["value"] == "unknown"
    assert traced["raw_digest"] == raw_digest

    store._projections[projection["projection_id"]]["fields"]["undeclared_packages_visibility"] = (
        "uninstalled_inferred"
    )
    with pytest.raises(LineageMismatch):
        store.trace(IDENTITIES["tenant_id"], claim_id)


def test_parent_cases_fixture_remains_compatible_and_passing() -> None:
    parent_doc = json.loads(PARENT_CASES_PATH.read_text(encoding="utf-8"))
    assert parent_doc["synthetic"] is True
    for case in parent_doc["record_cases"]:
        res = fireos.qualify_and_collect_fireos_record(case["input"])
        assert res["collection_status"] == case["expected"]["collection_status"]
        assert res["google_services_status"] == case["expected"]["google_services_status"]


@pytest.mark.parametrize(
    "control",
    NEGATIVE_DOC["collection_refusals"],
    ids=[c["id"] for c in NEGATIVE_DOC["collection_refusals"]],
)
def test_negative_control_collection_refusals(control: dict[str, Any]) -> None:
    assert control["synthetic"] is True
    result = fireos.qualify_and_collect_fireos_record(control["input"])
    expected = control["expected"]
    assert result["collection_status"] == expected["collection_status"]
    assert result["reason_code"] == expected["reason_code"]
    assert (result["user_data_record"] is None) is expected["user_data_record_is_none"]
    assert (result["observation_envelope"] is None) is expected["observation_envelope_is_none"]
    assert result["passive_discovery_only"] is True
    assert result["compute_opt_in_granted"] is False

    projection = fireos.catalog_projection(result)
    assert (projection["hardware_catalog"] is None) is expected["hardware_catalog_is_none"]
    assert (projection["software_catalog"] == []) is expected["software_catalog_empty"]


def test_negative_control_passive_phase1_controls_refused() -> None:
    control = NEGATIVE_DOC["passive_phase1_controls"][0]
    assert control["synthetic"] is True
    assert set(control["actions"]) == fireos.CONTROL_CAPABILITIES

    base_input = copy.deepcopy(FIXTURES_DOC["cases"][0]["input"])
    base_input["requested_actions"] = control["actions"]
    result = fireos.qualify_and_collect_fireos_record(base_input)
    refusals = result["user_data_record"]["passive_refusals"]
    assert len(refusals) == len(control["actions"])
    for refusal in refusals:
        assert refusal["status"] == control["expected"]["status"]
        assert refusal["inferred"] is control["expected"]["inferred"]
        assert refusal["degraded"] is control["expected"]["degraded"]
        assert refusal["evidence"]["reason_code"] == control["expected"]["reason_code"]


def test_negative_control_unverified_gms_claim_and_gms_packages_filtered() -> None:
    control = NEGATIVE_DOC["unverified_gms_claims"][0]
    assert control["synthetic"] is True
    result = fireos.qualify_and_collect_fireos_record(control["input"])
    expected = control["expected"]

    assert result["collection_status"] == expected["collection_status"]
    assert result["google_services_status"] == expected["google_services_status"]

    for gms_cap in fireos.GOOGLE_SERVICE_CAPABILITIES:
        res = result["capabilities"][gms_cap]
        assert res["status"] == expected["gms_capability_status"]
        assert res["degraded"] is True
        assert res["inferred"] is False
        assert res["evidence"]["reason_code"] == expected["gms_reason_code"]

    visible_names = [p["package_name"] for p in result["user_data_record"]["visible_packages"]]
    assert visible_names == expected["visible_package_names"]
    for gms_pkg in expected["excluded_gms_packages"]:
        assert gms_pkg not in visible_names


@pytest.mark.parametrize(
    "control",
    NEGATIVE_DOC["invalid_inputs"],
    ids=[c["id"] for c in NEGATIVE_DOC["invalid_inputs"]],
)
def test_negative_control_invalid_inputs_fail_closed(control: dict[str, Any]) -> None:
    assert control["synthetic"] is True
    payload = copy.deepcopy(FIXTURES_DOC["cases"][0]["input"])
    payload.update(control["override"])
    with pytest.raises(fireos.FireOSContractError, match=control["expected_error"]):
        fireos.qualify_and_collect_fireos_record(payload)


@pytest.mark.parametrize(
    "control",
    NEGATIVE_DOC["capability_boundary_controls"],
    ids=[c["id"] for c in NEGATIVE_DOC["capability_boundary_controls"]],
)
def test_negative_control_capability_boundaries_stay_explicit(control: dict[str, Any]) -> None:
    res = fireos.resolve_fireos_capability(
        control["capability_id"],
        api_level=control["api_level"],
        target_sdk=control["target_sdk"],
        fireos_major=control["fireos_major"],
        model_qualified=control["model_qualified"],
        permissions=control["permissions"],
        enrollment=control["enrollment"],
    )
    assert res["status"] == control["expected_status"]
    assert res["evidence"]["reason_code"] == control["expected_reason_code"]
    assert res["inferred"] is control["expected_inferred"]


def test_negative_control_three_collection_catalog_boundary() -> None:
    boundary = NEGATIVE_DOC["catalog_boundary_controls"]
    assert boundary["synthetic"] is True
    assert set(boundary["forbidden_user_data_fields"]) == fireos.USER_DATA_ONLY_FIELDS

    for field in boundary["forbidden_user_data_fields"]:
        for target in ("hardware_catalog", "software_catalog"):
            with pytest.raises(fireos.FireOSCatalogBoundaryError):
                fireos.validate_catalog_candidate(
                    {"model": "KFRAWI-SYNTH", field: "synthetic-leak-check"},
                    target_catalog=target,
                )

    for bad_target in boundary["invalid_target_catalogs"]:
        with pytest.raises(fireos.FireOSContractError):
            fireos.validate_catalog_candidate({"model": "KFRAWI-SYNTH"}, target_catalog=bad_target)
