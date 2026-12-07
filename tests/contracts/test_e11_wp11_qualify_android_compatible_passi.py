"""Offline contract tests for UAD-E11-WP11-T01 (#782).

Qualifies Android-compatible passive APIs by Fire OS device/API level against
``collectors/fireos/collector/e11_wp11_fireos_collector.py``,
``docs/architecture/contracts/e11-11-fireos-collector.md``, and synthetic
fixtures at ``tests/fixtures/uad/e11/fireos/collector/cases.json``.

Python 3.12+ standard library only (with pytest); 100% offline.
"""
from __future__ import annotations

import ast
import copy
import importlib.util
import json
from pathlib import Path
import re
import sys
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
COLLECTOR_PATH = ROOT / "collectors" / "fireos" / "collector" / "e11_wp11_fireos_collector.py"
FIXTURE_PATH = ROOT / "tests" / "fixtures" / "uad" / "e11" / "fireos" / "collector" / "cases.json"
CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e11-11-fireos-collector.md"
OBS_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"

_UUID_RE = re.compile(r"^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$")


def _load_collector() -> Any:
    mod_name = "e11_wp11_fireos_collector"
    existing = sys.modules.get(mod_name)
    if existing is not None and getattr(existing, "__file__", None) == str(COLLECTOR_PATH):
        return existing
    spec = importlib.util.spec_from_file_location(mod_name, COLLECTOR_PATH)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot create spec for {COLLECTOR_PATH}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


fireos = _load_collector()
FIXTURE = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
OBS_SCHEMA = json.loads(OBS_SCHEMA_PATH.read_text(encoding="utf-8"))


def test_fixture_metadata_is_synthetic_and_free_of_secrets() -> None:
    assert FIXTURE["contract"] == fireos.CONTRACT_ID
    assert FIXTURE["work_item"] == "UAD-E11-WP11-T01"
    assert FIXTURE["parent_work_item"] == "UAD-E11-WP11"
    assert FIXTURE["synthetic"] is True

    raw = FIXTURE_PATH.read_text(encoding="utf-8")
    assert "BEGIN " not in raw
    assert not re.search(r"AKIA[0-9A-Z]{16}", raw)
    assert not re.search(r"gh[pousr]_[A-Za-z0-9]{20,}", raw)


def test_collector_module_is_offline_with_zero_network_or_shell_imports() -> None:
    tree = ast.parse(COLLECTOR_PATH.read_text(encoding="utf-8"))
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module.split(".")[0])

    forbidden = {"socket", "urllib", "http", "subprocess", "requests", "httpx"}
    assert imported.isdisjoint(forbidden), imported & forbidden


def test_contract_doc_and_pinned_references_align_with_collector() -> None:
    doc_text = CONTRACT_DOC_PATH.read_text(encoding="utf-8")
    assert "UAD-E11-WP11-T01" in doc_text
    assert fireos.PINNED_PLATFORM_MATRIX_STATUS in doc_text
    for url in fireos.REFERENCE_URLS.values():
        assert url in doc_text, url
    for model_code in fireos.QUALIFIED_FIRE_MODELS:
        assert model_code in doc_text, model_code
    for status in fireos.VALID_CAPABILITY_STATUSES:
        assert status in doc_text, status


def test_fixture_covers_two_api_levels_no_gms_and_unsupported_models() -> None:
    categories = {case["category"] for case in FIXTURE["record_cases"]}
    assert {"two_api_levels_no_gms", "unsupported_fire_model"} <= categories

    two_api_levels = {
        case["input"]["api_level"]
        for case in FIXTURE["record_cases"]
        if case["category"] == "two_api_levels_no_gms"
    }
    assert len(two_api_levels) >= 2
    for case in FIXTURE["record_cases"]:
        if case["category"] == "two_api_levels_no_gms":
            assert case["input"]["google_services_present"] is False


@pytest.mark.parametrize(
    "case",
    FIXTURE["record_cases"],
    ids=[case["id"] for case in FIXTURE["record_cases"]],
)
def test_fireos_record_case_matches_contract(case: dict[str, Any]) -> None:
    result = fireos.qualify_and_collect_fireos_record(case["input"])
    expected = case["expected"]

    assert result["synthetic"] is True
    assert result["collection_status"] == expected["collection_status"]
    assert result["google_services_status"] == expected["google_services_status"]
    assert result["passive_discovery_only"] is True
    assert result["compute_opt_in_granted"] is False
    assert result["platform_matrix_status"] == "not-yet-verified"

    assert result["qualification"]["model_qualification_status"] == expected["model_qualification_status"]
    assert result["qualification"]["inferred"] is False

    pkg_vis = result["package_visibility"]
    assert pkg_vis["status"] == expected["package_visibility_status"]
    assert pkg_vis["visibility_limited"] is expected["visibility_limited"]
    assert pkg_vis["undeclared_packages_visibility"] == expected["undeclared_packages_visibility"]
    assert pkg_vis["cross_profile_visibility"] == expected["cross_profile_visibility"]

    user_rec = result["user_data_record"]
    assert user_rec["collection"] == "user_data"
    assert [p["package_name"] for p in user_rec["visible_packages"]] == expected["visible_package_names"]
    assert result["redacted_fields"] == expected["redacted_fields"]

    # Enrollment UUID always serves as the primary unit identity in user_data.
    assert user_rec["identifiers"]["enrollment_uuid"]
    for redacted_key in expected["redacted_fields"]:
        assert redacted_key not in user_rec["identifiers"]

    for cap_id, exp_status in expected["expected_capability_statuses"].items():
        cap = result["capabilities"][cap_id]
        assert cap["status"] == exp_status, (case["id"], cap_id, cap)
        assert cap["inferred"] is False

    for cap_id, exp_reason in expected.get("expected_reason_codes", {}).items():
        assert result["capabilities"][cap_id]["evidence"]["reason_code"] == exp_reason

    # All GMS capabilities must degrade without fabrication on Fire OS.
    for gms_cap in fireos.GOOGLE_SERVICE_CAPABILITIES:
        gms_res = result["capabilities"][gms_cap]
        assert gms_res["status"] == "unsupported"
        assert gms_res["degraded"] is True
        assert gms_res["inferred"] is False
        assert gms_res["evidence"]["reason_code"] == "google_services_unavailable"

    # Observation envelope validates against schemas/observations/v1.json.
    env = result["observation_envelope"]
    assert set(OBS_SCHEMA["required"]) <= set(env)
    for uuid_field in ("source_id", "device_id", "observation_id"):
        assert _UUID_RE.fullmatch(env[uuid_field]), uuid_field
    assert env["schema_version"] == "1.0.0"
    assert env["catalog_id"] is None
    assert env["match_confidence"] is None
    assert env["quality"]["state"] == expected["quality_state"]
    assert env["quality"]["state"] in OBS_SCHEMA["properties"]["quality"]["properties"]["state"]["enum"]
    for redacted_key in expected["redacted_fields"]:
        assert env["raw_value"]["identifiers"][redacted_key] == "[REDACTED-SYNTHETIC]"

    # Three-collection isolation: user_data_only fields never enter shared catalogs.
    projection = fireos.catalog_projection(result)
    hw_cat = projection["hardware_catalog"]
    assert hw_cat["collection"] == "hardware_catalog"
    assert hw_cat["catalog_id"] is None
    assert hw_cat["match_confidence"] is None
    assert set(hw_cat).isdisjoint(fireos.USER_DATA_ONLY_FIELDS)
    if expected["model_qualification_status"] == "unknown":
        assert hw_cat["model"] == "unknown"
        assert hw_cat["model_qualification_status"] == "unknown"

    for sw_cat in projection["software_catalog"]:
        assert sw_cat["collection"] == "software_catalog"
        assert set(sw_cat).isdisjoint(fireos.USER_DATA_ONLY_FIELDS)
        assert isinstance(sw_cat["version_code"], int) and not isinstance(sw_cat["version_code"], bool)
        assert isinstance(sw_cat["version_name"], str)


@pytest.mark.parametrize(
    "control",
    [c for c in FIXTURE["negative_controls"] if c["kind"] == "collection_refusal"],
    ids=[c["id"] for c in FIXTURE["negative_controls"] if c["kind"] == "collection_refusal"],
)
def test_negative_control_collection_refusals(control: dict[str, Any]) -> None:
    result = fireos.qualify_and_collect_fireos_record(control["input"])
    expected = control["expected"]
    assert result["collection_status"] == expected["collection_status"]
    assert result["reason_code"] == expected["reason_code"]
    assert (result["user_data_record"] is None) is expected["user_data_record_is_none"]
    assert (result["observation_envelope"] is None) is expected["observation_envelope_is_none"]
    assert result["passive_discovery_only"] is True
    assert result["compute_opt_in_granted"] is False


def test_negative_control_passive_phase1_controls_always_refused() -> None:
    controls = [c for c in FIXTURE["negative_controls"] if c["kind"] == "passive_phase1_control"]
    assert len(controls) == 1
    control = controls[0]
    assert set(control["actions"]) == fireos.CONTROL_CAPABILITIES

    base_input = copy.deepcopy(FIXTURE["record_cases"][1]["input"])
    base_input["requested_actions"] = control["actions"]
    result = fireos.qualify_and_collect_fireos_record(base_input)
    refusals = result["user_data_record"]["passive_refusals"]
    assert len(refusals) == len(control["actions"])
    for refusal in refusals:
        assert refusal["status"] == control["expected"]["status"]
        assert refusal["inferred"] is control["expected"]["inferred"]
        assert refusal["evidence"]["reason_code"] == control["expected"]["reason_code"]


def test_negative_control_unverified_gms_claim_never_promoted() -> None:
    controls = [c for c in FIXTURE["negative_controls"] if c["kind"] == "unverified_gms_claim"]
    assert len(controls) == 1
    control = controls[0]
    result = fireos.qualify_and_collect_fireos_record(control["input"])
    expected = control["expected"]
    assert result["collection_status"] == expected["collection_status"]
    assert result["google_services_status"] == expected["google_services_status"]
    for gms_cap in fireos.GOOGLE_SERVICE_CAPABILITIES:
        res = result["capabilities"][gms_cap]
        assert res["status"] == expected["gms_capability_status"]
        assert res["evidence"]["reason_code"] == expected["gms_reason_code"]
        assert res["inferred"] is False


@pytest.mark.parametrize(
    "control",
    [c for c in FIXTURE["negative_controls"] if c["kind"] == "invalid_input"],
    ids=[c["id"] for c in FIXTURE["negative_controls"] if c["kind"] == "invalid_input"],
)
def test_negative_control_invalid_inputs_fail_closed(control: dict[str, Any]) -> None:
    payload = copy.deepcopy(FIXTURE["record_cases"][0]["input"])
    payload.update(control["override"])
    with pytest.raises(fireos.FireOSContractError, match=control["expected_error"]):
        fireos.qualify_and_collect_fireos_record(payload)


def test_negative_control_catalog_boundary_rejects_user_data_only_fields() -> None:
    controls = [c for c in FIXTURE["negative_controls"] if c["kind"] == "catalog_boundary"]
    assert len(controls) == 1
    forbidden = controls[0]["forbidden_fields"]
    assert set(forbidden) == fireos.USER_DATA_ONLY_FIELDS

    for field in forbidden:
        for target in ("hardware_catalog", "software_catalog"):
            with pytest.raises(fireos.FireOSCatalogBoundaryError):
                fireos.validate_catalog_candidate(
                    {"model": "KFRAWI-SYNTH", field: "synthetic-leak-test"},
                    target_catalog=target,
                )


def test_fireos_api_boundaries_and_unknown_capability_refusal() -> None:
    # Fire OS 5 (API 22) Fire TV baseline qualifies cleanly without GMS.
    fos5 = fireos.qualify_fireos_device(
        manufacturer="Amazon",
        model="AFTT-SYNTH",
        fireos_major=5,
        api_level=22,
    )
    assert fos5["model_qualification_status"] == "qualified_offline_synthetic"

    # Build.SUPPORTED_ABIS boundary: API 20 unsupported, API 21 available.
    abis_20 = fireos.resolve_fireos_capability(
        "build.SUPPORTED_ABIS", api_level=20, target_sdk=20, fireos_major=5
    )
    assert abis_20["status"] == "unsupported"
    abis_21 = fireos.resolve_fireos_capability(
        "build.SUPPORTED_ABIS", api_level=21, target_sdk=21, fireos_major=5
    )
    assert abis_21["status"] == "available"

    # Profile Owner serial exception applies at API 29+, not API 28.
    serial_28 = fireos.resolve_fireos_capability(
        "build_serial", api_level=28, target_sdk=28, fireos_major=7, enrollment="profile_owner"
    )
    assert serial_28["status"] == "restricted"
    serial_30 = fireos.resolve_fireos_capability(
        "build_serial", api_level=30, target_sdk=30, fireos_major=8, enrollment="profile_owner"
    )
    assert serial_30["status"] == "available"

    # Out-of-scope capability returns explicit structured refusal.
    unknown_cap = fireos.resolve_fireos_capability(
        "ios_app_attest", api_level=30, target_sdk=30, fireos_major=8
    )
    assert unknown_cap["status"] == "unsupported"
    assert unknown_cap["inferred"] is False
    assert unknown_cap["evidence"]["reason_code"] == "unknown_capability"
