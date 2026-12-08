"""Offline contract tests for UAD-E11-WP19-T01-ST01 (#863).

Loads the synthetic IoT discovery offline fixture bundle at:
  - ``tests/fixtures/uad/e11/iot/import/cases.json``
  - ``tests/fixtures/uad/e11/iot/import/expected_output.json``
  - ``tests/fixtures/uad/e11/iot/import/negative_controls.json``

and exercises every synthetic fleet export, duplicate SKU (consistent and
conflicting), unknown/unverified firmware, per-device and export-level consent
withdrawal, independent controller-capability vs device-firmware sourcing,
raw 02:00:00:* MAC / private address suppression, passive-only boundary, secret
suppression, signature boundary, and three-collection isolation against
``collectors/iot/import/e11_wp19_iot_import.py``.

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
COLLECTOR_DIR = ROOT / "collectors" / "iot" / "import"
MODULE_PATH = COLLECTOR_DIR / "e11_wp19_iot_import.py"
PARENT_FIXTURES_PATH = COLLECTOR_DIR / "e11_wp19_iot_fixtures.json"

FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e11" / "iot" / "import"
CASES_PATH = FIXTURE_DIR / "cases.json"
EXPECTED_PATH = FIXTURE_DIR / "expected_output.json"
NEGATIVES_PATH = FIXTURE_DIR / "negative_controls.json"

CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e11-19-iot-import.md"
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


_MOD = _load_module("uad_e11_wp19_st01_iot_import", MODULE_PATH)

CONTRACT_ID = _MOD.CONTRACT_ID
PINNED_PLATFORM_MATRIX_STATUS = _MOD.PINNED_PLATFORM_MATRIX_STATUS
PINNED_REFERENCES = _MOD.PINNED_REFERENCES
UNIT_ONLY_KEYS = _MOD.UNIT_ONLY_KEYS
PARENT_WORK_ITEM_ID = _MOD.WORK_ITEM_ID
import_iot_inventory = _MOD.import_iot_inventory
sign_export = _MOD.sign_export

_UUID_RE = re.compile(r"^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$")
_UTC_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$")
_LOCAL_HOME_RE = re.compile(
    r"(?i)(?:/"
    + r"Users/[A-Za-z0-9._-]+/|/"
    + r"home/[A-Za-z0-9._-]+/|C:\\\\?"
    + r"Users\\\\?[A-Za-z0-9._-]+\\\\?)"
)
_PRIVATE_KEY_RE = re.compile(r"-----BEGIN " + r"[A-Z0-9 ]*PRIVATE KEY-----")


def _load_json(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


_CASES_DOC = _load_json(CASES_PATH)
_EXPECTED_DOC = _load_json(EXPECTED_PATH)
_NEGATIVES_DOC = _load_json(NEGATIVES_PATH)
_OBS_SCHEMA = _load_json(OBS_SCHEMA_PATH)

_CASES_BY_ID: dict[str, dict[str, Any]] = {
    case["id"]: case for case in _CASES_DOC["cases"]
}
_EXPECTED_BY_ID: dict[str, dict[str, Any]] = _EXPECTED_DOC["expected_by_case_id"]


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


def _assert_observation_matches_v1_schema(obs: dict[str, Any]) -> None:
    required = set(_OBS_SCHEMA["required"])
    assert required <= set(obs), f"missing v1 required keys: {required - set(obs)}"
    assert set(obs) <= set(_OBS_SCHEMA["properties"]), (
        f"unexpected v1 keys: {set(obs) - set(_OBS_SCHEMA['properties'])}"
    )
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
    assert isinstance(obs["raw_value"], dict)
    assert isinstance(obs["normalized_value"], dict)
    assert obs["catalog_id"] is None
    assert obs["match_confidence"] is None

    quality = obs["quality"]
    assert set(quality) <= {"state", "reasons"}
    assert quality["state"] in ("observed", "partial", "unknown", "conflicting")
    assert isinstance(quality["reasons"], list)
    assert all(isinstance(r, str) and len(r) >= 1 for r in quality["reasons"])


def _collect_dict_keys(obj: Any) -> set[str]:
    keys: set[str] = set()
    if isinstance(obj, dict):
        for k, v in obj.items():
            keys.add(str(k))
            keys.update(_collect_dict_keys(v))
    elif isinstance(obj, list):
        for item in obj:
            keys.update(_collect_dict_keys(item))
    return keys


def _build_signed_case_payload(case: dict[str, Any]) -> dict[str, Any]:
    signing_keys: dict[str, str] = _CASES_DOC["signing_keys"]
    payload = copy.deepcopy(case["payload"])
    mode = case["signature_mode"]
    if mode == "presigned":
        return payload
    sign_key_id = case["sign_with_key_id"]
    assert sign_key_id is not None
    payload["signature"] = sign_export(payload, signing_keys[sign_key_id].encode("utf-8"))
    return payload


def _build_negative_payload(control: dict[str, Any]) -> dict[str, Any]:
    signing_keys: dict[str, str] = _CASES_DOC["signing_keys"]
    base_case = _CASES_BY_ID[control["base_case_id"]]
    payload = copy.deepcopy(base_case["payload"])
    payload.pop("signature", None)

    if "keep_device_indices" in control:
        payload["devices"] = [
            payload["devices"][idx] for idx in control["keep_device_indices"]
        ]
    if "top_level_set" in control:
        payload.update(copy.deepcopy(control["top_level_set"]))
    if "consent_set" in control:
        payload["consent"].update(copy.deepcopy(control["consent_set"]))
    if "capability_set" in control:
        payload["controller_capability"].update(copy.deepcopy(control["capability_set"]))
    if "device0_set" in control:
        payload["devices"][0].update(copy.deepcopy(control["device0_set"]))
    if "device0_firmware_set" in control:
        payload["devices"][0]["firmware"].update(
            copy.deepcopy(control["device0_firmware_set"])
        )
    if control.get("duplicate_device0"):
        dup = copy.deepcopy(payload["devices"][0])
        dup["source_record_id"] = f"{dup['source_record_id']}-dup"
        payload["devices"].append(dup)

    mode = control["signature_mode"]
    if mode == "missing":
        payload.pop("signature", None)
        return payload

    sign_key_id = control["sign_with_key_id"]
    assert sign_key_id is not None
    payload["signature"] = sign_export(payload, signing_keys[sign_key_id].encode("utf-8"))
    return payload


def test_layout_no_init_py_and_no_network_imports() -> None:
    assert MODULE_PATH.is_file()
    assert CASES_PATH.is_file()
    assert EXPECTED_PATH.is_file()
    assert NEGATIVES_PATH.is_file()
    assert CONTRACT_DOC_PATH.is_file()

    assert not (ROOT / "collectors" / "__init__.py").exists()
    assert not (ROOT / "collectors" / "iot" / "__init__.py").exists()
    assert not (COLLECTOR_DIR / "__init__.py").exists()
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (FIXTURE_DIR / "__init__.py").exists()
    assert not (ROOT / "db").exists()

    tree = ast.parse(MODULE_PATH.read_text(encoding="utf-8"))
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module.split(".")[0])

    forbidden = {"socket", "urllib", "http", "subprocess", "requests", "httpx", "bleak", "scapy"}
    assert imported.isdisjoint(forbidden), imported & forbidden


def test_st01_bundle_metadata_synthetic_hygiene_and_doc_alignment() -> None:
    for doc in (_CASES_DOC, _EXPECTED_DOC, _NEGATIVES_DOC):
        assert doc["work_item"] == "UAD-E11-WP19-T01-ST01"
        assert doc["issue"] == 863
        assert doc["parent_work_item"] == PARENT_WORK_ITEM_ID
        assert doc["parent_issue"] == 842
        assert doc["synthetic"] is True
        assert doc["contains_real_pii_or_serials"] is False

    assert _CASES_DOC["contract"] == CONTRACT_ID
    assert _CASES_DOC["pinned_platform_matrix_status"] == PINNED_PLATFORM_MATRIX_STATUS
    assert _CASES_DOC["pinned_references"] == PINNED_REFERENCES

    matrix = _load_json(PLATFORM_MATRIX_PATH)
    iot_row = next(p for p in matrix["platforms"] if p["platform"] == "IoT devices")
    assert iot_row["status"] == PINNED_PLATFORM_MATRIX_STATUS
    assert iot_row["evidence"] is None

    doc_text = CONTRACT_DOC_PATH.read_text(encoding="utf-8")
    assert "UAD-E11-WP19-T01-ST01" in doc_text
    assert "#863" in doc_text
    assert PINNED_PLATFORM_MATRIX_STATUS in doc_text
    for ref_url in PINNED_REFERENCES.values():
        assert ref_url in doc_text, ref_url

    case_ids = [c["id"] for c in _CASES_DOC["cases"]]
    assert len(case_ids) == len(set(case_ids))
    assert set(case_ids) == set(_EXPECTED_BY_ID)

    neg_ids = [c["id"] for c in _NEGATIVES_DOC["cases"]]
    assert len(neg_ids) == len(set(neg_ids))
    assert set(case_ids).isdisjoint(set(neg_ids))

    categories = {c["category"] for c in _CASES_DOC["cases"]}
    assert {
        "fleet_export_mixed",
        "duplicate_sku_consistent",
        "duplicate_sku_conflict",
        "unknown_firmware",
        "consent_boundary",
        "presigned_export",
    } <= categories

    neg_categories = {c["category"] for c in _NEGATIVES_DOC["cases"]}
    assert {
        "consent_boundary",
        "unknown_firmware",
        "independent_sourcing",
        "no_raw_private_addresses",
        "no_beacon_or_unsolicited",
        "passive_only",
        "secret_boundary",
        "signature_boundary",
        "allowlist_boundary",
        "protocol_boundary",
        "schema_boundary",
    } <= neg_categories

    cases_text = CASES_PATH.read_text(encoding="utf-8")
    negatives_text = NEGATIVES_PATH.read_text(encoding="utf-8")
    assert ".example.invalid" in cases_text
    assert "EXAMPLE-" in cases_text
    assert "SYNTH-" in cases_text
    assert "02:00:00:" in negatives_text

    boundary_controls = _NEGATIVES_DOC["catalog_boundary_controls"]
    assert boundary_controls["synthetic"] is True
    assert set(boundary_controls["unit_only_keys"]) == UNIT_ONLY_KEYS

    for path in (CASES_PATH, EXPECTED_PATH, NEGATIVES_PATH, Path(__file__)):
        text = path.read_text(encoding="utf-8")
        assert not _LOCAL_HOME_RE.search(text), str(path)
        assert not _PRIVATE_KEY_RE.search(text), str(path)
        assert not re.search(r"AKIA[0-9A-Z]{16}", text), str(path)
        assert not re.search(r"gh[pousr]_[A-Za-z0-9]{20,}", text), str(path)
        assert not re.search(r"AIza[0-9A-Za-z_-]{20,}", text), str(path)


def test_presigned_fixture_signature_verifies_directly() -> None:
    presigned = _CASES_BY_ID["st01-presigned-single-unit-export"]
    key = _CASES_DOC["signing_keys"][presigned["signing_key_id"]].encode("utf-8")
    assert presigned["payload"]["signature"] == sign_export(presigned["payload"], key)


@pytest.mark.parametrize(
    "case",
    _CASES_DOC["cases"],
    ids=[c["id"] for c in _CASES_DOC["cases"]],
)
def test_st01_fixture_case_matches_expected_output_and_isolation(
    case: dict[str, Any],
) -> None:
    assert case["synthetic"] is True
    payload = _build_signed_case_payload(case)
    snapshot = copy.deepcopy(payload)
    verify_key = _CASES_DOC["signing_keys"][case["signing_key_id"]].encode("utf-8")

    result = import_iot_inventory(payload, signature_key=verify_key)
    assert payload == snapshot

    expected = _EXPECTED_BY_ID[case["id"]]
    assert result["valid"] is expected["valid"], f"{case['id']}: {result['errors']}"
    assert result["status"] == expected["status"]
    assert result["passive_discovery_only"] is expected["passive_discovery_only"]
    assert result["compute_opt_in_granted"] is expected["compute_opt_in_granted"]
    assert [e["code"] for e in result["errors"]] == expected["error_codes"]
    assert result["excluded_devices"] == expected["excluded_devices"]
    assert result["unverified_fields"] == expected["unverified_fields"]

    # Raw payload SHA-256 lineage matches canonical payload excluding signature.
    expected_sha = hashlib.sha256(
        json.dumps(
            {k: v for k, v in payload.items() if k != "signature"},
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
    ).hexdigest()
    assert result["raw_payload_sha256"] == expected_sha

    observations = result["observations"]
    assert len(observations) == expected["observation_count"]
    actual_obs_summary = []
    for obs in observations:
        _assert_observation_matches_v1_schema(obs)
        norm = obs["normalized_value"]
        assert norm["passive_only"] is True
        assert norm["compute_opt_in_granted"] is False
        assert norm["firmware"]["independently_sourced"] is True
        actual_obs_summary.append(
            {
                "device_id": obs["device_id"],
                "observation_id": obs["observation_id"],
                "source_record_id": obs["source_record_id"],
                "quality": obs["quality"],
                "unverified_fields": norm["unverified_fields"],
                "hardware": norm["hardware"],
                "firmware": norm["firmware"],
            }
        )
    assert actual_obs_summary == expected["observations_summary"]

    # Strict three-collection separation: hardware_catalog & software_catalog are unit-free.
    proj = result["catalog_projection"]
    assert proj == expected["catalog_projection"]
    assert _collect_dict_keys(proj).isdisjoint(UNIT_ONLY_KEYS)

    catalog_dump = json.dumps(proj, sort_keys=True)
    for forbidden_unit_token in expected["catalog_must_not_contain"]:
        assert forbidden_unit_token not in catalog_dump, forbidden_unit_token
    for boundary_token in _NEGATIVES_DOC["catalog_boundary_controls"]["forbidden_unit_tokens"]:
        assert boundary_token not in catalog_dump, boundary_token

    full_dump = json.dumps(result, sort_keys=True)
    for secret_token in expected["must_not_contain"]:
        assert secret_token not in full_dump, secret_token


@pytest.mark.parametrize(
    "control",
    _NEGATIVES_DOC["cases"],
    ids=[c["id"] for c in _NEGATIVES_DOC["cases"]],
)
def test_st01_negative_controls_fail_closed(control: dict[str, Any]) -> None:
    assert control["synthetic"] is True
    payload = _build_negative_payload(control)
    snapshot = copy.deepcopy(payload)
    verify_key = _CASES_DOC["signing_keys"][control["signing_key_id"]].encode("utf-8")

    result = import_iot_inventory(payload, signature_key=verify_key)
    assert payload == snapshot

    expect = control["expect"]
    assert result["valid"] is expect["valid"]
    assert result["status"] == expect["status"]
    assert result["passive_discovery_only"] is True
    assert result["compute_opt_in_granted"] is False
    assert [e["code"] for e in result["errors"]] == expect["error_codes"]
    assert len(result["observations"]) == expect["observation_count"]
    assert result["catalog_projection"] == {"hardware_catalog": [], "software_catalog": []}

    if "excluded_device_ids" in expect:
        assert [d["device_id"] for d in result["excluded_devices"]] == expect[
            "excluded_device_ids"
        ]

    dumped = json.dumps(result, sort_keys=True)
    for forbidden_str in expect.get("must_not_contain", []):
        assert forbidden_str not in dumped, forbidden_str
    assert _CASES_DOC["signing_keys"][control["signing_key_id"]] not in dumped


def test_parent_fixture_bundle_compatibility() -> None:
    parent_doc = _load_json(PARENT_FIXTURES_PATH)
    assert parent_doc["synthetic"] is True
    keys = parent_doc["signing_keys"]
    for case in parent_doc["cases"]:
        payload = copy.deepcopy(parent_doc["baseline_fleet_export"])
        if "keep_device_indices" in case:
            payload["devices"] = [payload["devices"][i] for i in case["keep_device_indices"]]
        if "top_level_set" in case:
            payload.update(copy.deepcopy(case["top_level_set"]))
        if "consent_set" in case:
            payload["consent"].update(copy.deepcopy(case["consent_set"]))
        if "device0_set" in case:
            payload["devices"][0].update(copy.deepcopy(case["device0_set"]))
        if "device0_firmware_set" in case:
            payload["devices"][0]["firmware"].update(copy.deepcopy(case["device0_firmware_set"]))
        if "device1_hardware_set" in case:
            payload["devices"][1]["hardware"].update(copy.deepcopy(case["device1_hardware_set"]))

        if case["signature_mode"] == "missing":
            payload.pop("signature", None)
        else:
            payload["signature"] = sign_export(payload, keys[case["sign_with_key_id"]].encode("utf-8"))

        res = import_iot_inventory(payload, signature_key=keys[case["signing_key_id"]].encode("utf-8"))
        assert res["valid"] is case["expect"]["valid"], case["name"]
        assert res["status"] == case["expect"]["status"], case["name"]
