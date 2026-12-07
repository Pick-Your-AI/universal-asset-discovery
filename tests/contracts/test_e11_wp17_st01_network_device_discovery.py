"""Contract tests for UAD-E11-WP17-T01-ST01 (#819): Network device discovery fixtures.

Exercises every synthetic device export, invalid signature, out-of-allowlist
source, SNMPv3 authPriv read-only boundary, passive-only/secret rejection, and
schema/OID validation negative control in tests/fixtures/uad/e11/network/import/
against collectors/network/import/inventory_import.py.

100% offline, Python 3.12+ stdlib + pytest only.
"""
from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
import socket
import subprocess
import sys
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e11" / "network" / "import"
CASES_PATH = FIXTURE_DIR / "cases.json"
EXPECTED_OUTPUT_PATH = FIXTURE_DIR / "expected_baseline_output.json"
CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e11-17-network-import.md"
MODULE_PATH = ROOT / "collectors" / "network" / "import" / "inventory_import.py"

_SPEC = importlib.util.spec_from_file_location("uad_e11_wp17_inventory_import", MODULE_PATH)
assert _SPEC is not None and _SPEC.loader is not None
_MOD = importlib.util.module_from_spec(_SPEC)
sys.modules[_SPEC.name] = _MOD
_SPEC.loader.exec_module(_MOD)

DEFAULT_ALLOWED_SOURCE_IDS = _MOD.DEFAULT_ALLOWED_SOURCE_IDS
RFC_REFERENCES = _MOD.RFC_REFERENCES
SENSITIVE_OIDS = _MOD.SENSITIVE_OIDS
classify_oid = _MOD.classify_oid
import_inventory = _MOD.import_inventory
sign_export = _MOD.sign_export


def _load_json(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def _build_case_export(fixture_doc: dict[str, Any], case: dict[str, Any]) -> Any:
    signing_keys: dict[str, str] = fixture_doc["signing_keys"]
    mode = case["signature_mode"]

    if "export" in case:
        payload = copy.deepcopy(case["export"])
    else:
        payload = copy.deepcopy(fixture_doc["baseline_export"])

    if isinstance(payload, dict):
        for key, value in case.get("top_level_set", {}).items():
            payload[key] = copy.deepcopy(value)
        for key in case.get("top_level_delete", []):
            payload.pop(key, None)
        if "protocol_set" in case:
            payload["protocol"].update(copy.deepcopy(case["protocol_set"]))
        if "device0_set" in case:
            payload["devices"][0].update(copy.deepcopy(case["device0_set"]))
        if "append_oid_values" in case:
            payload["devices"][0]["oid_values"].extend(
                copy.deepcopy(case["append_oid_values"])
            )

    if mode in ("presigned", "raw"):
        return payload

    if mode == "missing":
        if isinstance(payload, dict):
            payload.pop("signature", None)
        return payload

    if mode == "empty":
        payload["signature"] = ""
        return payload

    if mode == "malformed":
        payload["signature"] = "not-a-valid-hmac-sha256-test-signature"
        return payload

    sign_key_id = case["sign_with_key_id"]
    assert sign_key_id is not None, f"{case['name']}: sign_with_key_id required for mode {mode}"
    sign_key = signing_keys[sign_key_id].encode("utf-8")
    payload["signature"] = sign_export(payload, sign_key)

    if mode in ("valid", "wrong_key"):
        return payload

    if mode == "tamper_oid_value":
        payload["devices"][0]["oid_values"][0]["value"] = "tampered-synthetic-os-value"
        return payload

    if mode == "tamper_exported_at":
        payload["exported_at"] = "2026-12-06T12:05:00Z"
        return payload

    raise AssertionError(f"unsupported signature_mode: {mode!r}")


@pytest.fixture
def offline_guard(monkeypatch: pytest.MonkeyPatch) -> None:
    """Fail closed if any network socket or subprocess is invoked."""

    def _blocked(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError(f"forbidden network/subprocess call: {args!r}")

    monkeypatch.setattr(socket, "socket", _blocked)
    monkeypatch.setattr(socket, "create_connection", _blocked)
    for attr in ("run", "Popen", "call", "check_call", "check_output"):
        monkeypatch.setattr(subprocess, attr, _blocked)


def test_fixture_deliverables_layout_and_synthetic_markers() -> None:
    assert FIXTURE_DIR.is_dir(), FIXTURE_DIR
    assert CASES_PATH.is_file(), CASES_PATH
    assert EXPECTED_OUTPUT_PATH.is_file(), EXPECTED_OUTPUT_PATH
    assert CONTRACT_DOC_PATH.is_file(), CONTRACT_DOC_PATH
    assert MODULE_PATH.is_file(), MODULE_PATH

    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (ROOT / "collectors" / "__init__.py").exists()
    assert not (ROOT / "db").exists()

    cases_doc = _load_json(CASES_PATH)
    expected_doc = _load_json(EXPECTED_OUTPUT_PATH)

    assert cases_doc["synthetic"] is True
    assert expected_doc["synthetic"] is True
    assert cases_doc["contract"] == "uad.e11.network.import"
    assert cases_doc["issue"] == "UAD-E11-WP17-T01-ST01"

    categories = {case["category"] for case in cases_doc["cases"]}
    assert {
        "synthetic_device_export",
        "invalid_signature",
        "out_of_allowlist_source",
        "snmp_boundary",
        "passive_only",
        "schema_and_oid_validation",
    } <= categories

    names = [case["name"] for case in cases_doc["cases"]]
    assert len(names) == len(set(names)), "fixture case names must be unique"
    for case in cases_doc["cases"]:
        assert case.get("synthetic") is True, case["name"]
        assert "expect" in case and isinstance(case["expect"], dict), case["name"]


def test_importer_module_has_no_network_dependencies() -> None:
    source = MODULE_PATH.read_text(encoding="utf-8")
    for forbidden in ("socket", "urllib", "requests", "subprocess", "http.client"):
        assert forbidden not in source


def test_presigned_fixture_signature_matches_canonical_export(offline_guard: None) -> None:
    cases_doc = _load_json(CASES_PATH)
    presigned = next(
        c for c in cases_doc["cases"] if c["name"] == "valid-presigned-single-device-export"
    )
    key = cases_doc["signing_keys"][presigned["signing_key_id"]].encode("utf-8")
    assert presigned["export"]["signature"] == sign_export(presigned["export"], key)


def test_baseline_expected_output_and_three_collection_boundaries(
    offline_guard: None,
) -> None:
    cases_doc = _load_json(CASES_PATH)
    expected_doc = _load_json(EXPECTED_OUTPUT_PATH)
    baseline_case = next(
        c for c in cases_doc["cases"] if c["name"] == "valid-baseline-multi-device-walk"
    )

    export = _build_case_export(cases_doc, baseline_case)
    verify_key = cases_doc["signing_keys"][baseline_case["signing_key_id"]].encode("utf-8")
    result = import_inventory(export, signature_key=verify_key)

    assert result == expected_doc["expected_result"]
    assert result["valid"] is True
    assert result["errors"] == []
    assert result["exported_at"] == "2026-12-06T12:00:00Z"

    for obs in result["observations"]:
        assert obs["catalog_id"] is None
        assert obs["match_confidence"] is None
        assert obs["schema_version"] == "1.0.0"

    catalog_dump = json.dumps(result["catalog_records"], sort_keys=True)
    for sensitive_value in baseline_case["expect"]["catalog_must_not_contain"]:
        assert sensitive_value not in catalog_dump


def test_oid_classification_and_rfc_provenance() -> None:
    assert classify_oid("1.3.6.1.2.1.1.1.0")["scope"] == "catalog_safe"
    assert classify_oid("1.3.6.1.2.1.1.2.0")["scope"] == "catalog_safe"
    assert classify_oid("1.3.6.1.2.1.1.5.0")["scope"] == "user_data_only"
    assert classify_oid("1.3.6.1.2.1.25.3.2.1.3")["name"] == "hrDeviceTable"
    assert classify_oid("1.3.6.1.2.1.25.6.3.1.2")["name"] == "hrSWInstalledTable"
    assert classify_oid("1.3.6.1.2.1.47.31.1.1.1.2")["name"] == "entPhysicalTable"
    assert classify_oid("1.3.6.1.2.1.47.31.1.1.1.11")["scope"] == "user_data_only"
    assert classify_oid("1.3.6.1.2.1.2.2.1.6")["scope"] == "user_data_only"
    assert classify_oid("1.3.6.1.4.1.99999.9.9") is None
    assert set(SENSITIVE_OIDS) == {
        "1.3.6.1.2.1.47.31.1.1.1.11",
        "1.3.6.1.2.1.2.2.1.6",
    }
    assert set(DEFAULT_ALLOWED_SOURCE_IDS) == {"network-owner-export"}
    assert set(RFC_REFERENCES) >= {"RFC 1213", "RFC 2790", "RFC 3418", "RFC 4133"}


_CASES_DOC = _load_json(CASES_PATH)


@pytest.mark.parametrize("case", _CASES_DOC["cases"], ids=[c["name"] for c in _CASES_DOC["cases"]])
def test_fixture_case_matches_expected_outcome(
    case: dict[str, Any], offline_guard: None
) -> None:
    export = _build_case_export(_CASES_DOC, case)
    verify_key = _CASES_DOC["signing_keys"][case["signing_key_id"]].encode("utf-8")
    allowed = case.get("allowed_source_ids")

    result = import_inventory(export, allowed_source_ids=allowed, signature_key=verify_key)
    expect = case["expect"]

    assert result["valid"] is expect["valid"], f"{case['name']}: {result['errors']}"

    actual_codes = [err["code"] for err in result["errors"]]
    assert actual_codes == expect["error_codes"], f"{case['name']}: {result['errors']}"

    if "error_paths" in expect:
        actual_paths = [err["path"] for err in result["errors"]]
        assert actual_paths == expect["error_paths"], f"{case['name']}: {result['errors']}"

    if "detail_contains" in expect:
        assert any(
            expect["detail_contains"] in err.get("detail", "")
            for err in result["errors"]
        ), result["errors"]

    if expect.get("exported_at_is_none"):
        assert result["exported_at"] is None

    if "source_id" in expect:
        assert result["source_id"] == expect["source_id"]

    if "observation_count" in expect:
        assert len(result["observations"]) == expect["observation_count"]

    if "catalog_record_count" in expect:
        assert len(result["catalog_records"]) == expect["catalog_record_count"]

    dumped_result = json.dumps(result, sort_keys=True)
    for forbidden_str in expect.get("must_not_contain", []):
        assert forbidden_str not in dumped_result

    dumped_catalog = json.dumps(result["catalog_records"], sort_keys=True)
    for sensitive_str in expect.get("catalog_must_not_contain", []):
        assert sensitive_str not in dumped_catalog
