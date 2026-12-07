"""Offline contract tests for UAD-E11-WP19-T01 (#842): Opt-in IoT controller inventory import.

Exercises approved IoT controller export import, independent sourcing of
controller capability and device firmware, zero beacon tracking / unsolicited
discovery / raw private addresses, consent withdrawal, duplicate SKU handling,
unknown firmware explicitness, PostgreSQL three-collection separation, and
passive-only fail-closed boundaries.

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

import pytest

ROOT = Path(__file__).resolve().parents[2]
COLLECTOR_DIR = ROOT / "collectors" / "iot" / "import"
MODULE_PATH = COLLECTOR_DIR / "e11_wp19_iot_import.py"
FIXTURES_PATH = COLLECTOR_DIR / "e11_wp19_iot_fixtures.json"
CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e11-19-iot-import.md"
OBS_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"
PLATFORM_MATRIX_PATH = ROOT / "project" / "platform-matrix.yaml"

_SPEC = importlib.util.spec_from_file_location("uad_e11_wp19_iot_import", MODULE_PATH)
assert _SPEC is not None and _SPEC.loader is not None
_MOD = importlib.util.module_from_spec(_SPEC)
sys.modules[_SPEC.name] = _MOD
_SPEC.loader.exec_module(_MOD)

CONTRACT_ID = _MOD.CONTRACT_ID
PINNED_PLATFORM_MATRIX_STATUS = _MOD.PINNED_PLATFORM_MATRIX_STATUS
PINNED_REFERENCES = _MOD.PINNED_REFERENCES
WORK_ITEM_ID = _MOD.WORK_ITEM_ID
import_iot_inventory = _MOD.import_iot_inventory
sign_export = _MOD.sign_export

_UUID_RE = re.compile(r"^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$")


def _load_json(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


FIXTURES = _load_json(FIXTURES_PATH)
OBS_SCHEMA = _load_json(OBS_SCHEMA_PATH)


def _assert_observation_matches_v1_schema(obs: dict[str, Any]) -> None:
    required = set(OBS_SCHEMA["required"])
    assert required <= set(obs)
    assert set(obs) <= set(OBS_SCHEMA["properties"])
    for uuid_field in ("source_id", "device_id", "observation_id"):
        assert isinstance(obs[uuid_field], str)
        assert _UUID_RE.fullmatch(obs[uuid_field]), uuid_field
    assert isinstance(obs["source_record_id"], str)
    assert 1 <= len(obs["source_record_id"]) <= 256
    assert obs["schema_version"] == "1.0.0"
    assert isinstance(obs["collector_version"], str) and obs["collector_version"]
    assert obs["catalog_id"] is None
    assert obs["match_confidence"] is None
    quality = obs["quality"]
    assert set(quality) <= {"state", "reasons"}
    assert quality["state"] in ("observed", "partial", "unknown", "conflicting")
    assert isinstance(quality["reasons"], list)
    assert all(isinstance(r, str) and len(r) >= 1 for r in quality["reasons"])


def _build_case_export(case: dict[str, Any]) -> dict[str, Any]:
    signing_keys: dict[str, str] = FIXTURES["signing_keys"]
    payload = copy.deepcopy(FIXTURES["baseline_fleet_export"])

    if "keep_device_indices" in case:
        payload["devices"] = [
            payload["devices"][idx] for idx in case["keep_device_indices"]
        ]
    if "top_level_set" in case:
        payload.update(copy.deepcopy(case["top_level_set"]))
    if "consent_set" in case:
        payload["consent"].update(copy.deepcopy(case["consent_set"]))
    if "device0_set" in case:
        payload["devices"][0].update(copy.deepcopy(case["device0_set"]))
    if "device0_firmware_set" in case:
        payload["devices"][0]["firmware"].update(
            copy.deepcopy(case["device0_firmware_set"])
        )
    if "device1_hardware_set" in case:
        payload["devices"][1]["hardware"].update(
            copy.deepcopy(case["device1_hardware_set"])
        )

    mode = case["signature_mode"]
    if mode == "missing":
        payload.pop("signature", None)
        return payload

    key_id = case["sign_with_key_id"]
    assert key_id is not None
    payload["signature"] = sign_export(payload, signing_keys[key_id].encode("utf-8"))
    return payload


@pytest.fixture
def offline_guard(monkeypatch: pytest.MonkeyPatch) -> None:
    """Fail closed if any network socket or subprocess is invoked."""

    def _blocked(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError(f"forbidden network/subprocess call: {args!r}")

    monkeypatch.setattr(socket, "socket", _blocked)
    monkeypatch.setattr(socket, "create_connection", _blocked)
    for attr in ("run", "Popen", "call", "check_call", "check_output"):
        monkeypatch.setattr(subprocess, attr, _blocked)


def test_deliverables_layout_and_hygiene() -> None:
    assert MODULE_PATH.is_file()
    assert FIXTURES_PATH.is_file()
    assert CONTRACT_DOC_PATH.is_file()
    assert not (ROOT / "collectors" / "__init__.py").exists()
    assert not (ROOT / "collectors" / "iot" / "__init__.py").exists()
    assert not (COLLECTOR_DIR / "__init__.py").exists()
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (ROOT / "db").exists()

    assert FIXTURES["synthetic"] is True
    assert FIXTURES["contract"] == CONTRACT_ID
    assert FIXTURES["work_item"] == WORK_ITEM_ID

    names = [c["name"] for c in FIXTURES["cases"]]
    assert len(names) == len(set(names))
    for case in FIXTURES["cases"]:
        assert case.get("synthetic") is True, case["name"]


def test_importer_module_has_zero_network_or_scan_imports() -> None:
    tree = ast.parse(MODULE_PATH.read_text(encoding="utf-8"))
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module.split(".")[0])

    forbidden = {"socket", "urllib", "http", "subprocess", "requests", "httpx", "bleak", "scapy"}
    assert imported.isdisjoint(forbidden), imported & forbidden


def test_contract_doc_and_platform_matrix_honesty() -> None:
    doc_text = CONTRACT_DOC_PATH.read_text(encoding="utf-8")
    assert WORK_ITEM_ID in doc_text
    assert PINNED_PLATFORM_MATRIX_STATUS in doc_text
    for url in PINNED_REFERENCES.values():
        assert url in doc_text, url

    matrix = _load_json(PLATFORM_MATRIX_PATH)
    iot_row = next(p for p in matrix["platforms"] if p["platform"] == "IoT devices")
    assert iot_row["status"] == PINNED_PLATFORM_MATRIX_STATUS
    assert iot_row["evidence"] is None


def test_fleet_export_duplicate_sku_unknown_firmware_and_consent_withdrawn(
    offline_guard: None,
) -> None:
    case = next(
        c
        for c in FIXTURES["cases"]
        if c["name"] == "valid-fleet-duplicate-sku-unknown-firmware-consent-withdrawn"
    )
    export = _build_case_export(case)
    snapshot = copy.deepcopy(export)
    verify_key = FIXTURES["signing_keys"][case["signing_key_id"]].encode("utf-8")

    result = import_iot_inventory(export, signature_key=verify_key)

    # Pure function: input payload must never be mutated.
    assert export == snapshot
    assert result["valid"] is True
    assert result["status"] == "partial"
    assert result["passive_discovery_only"] is True
    assert result["compute_opt_in_granted"] is False
    assert result["errors"] == []

    # Unit 3 (consent withdrawn) is excluded with zero payload retention or catalog projection.
    assert len(result["excluded_devices"]) == 1
    excluded = result["excluded_devices"][0]
    assert excluded == {
        "device_id": "d1119000-0000-4000-8000-000000000003",
        "reason": "consent_withdrawn",
        "consent_status": "withdrawn",
        "payload_retained": False,
        "catalog_projected": False,
    }

    # Unit 1 and Unit 2 remain distinct user_data observations despite sharing the same SKU.
    observations = result["observations"]
    assert len(observations) == 2
    for obs in observations:
        _assert_observation_matches_v1_schema(obs)
        assert obs["normalized_value"]["passive_only"] is True
        assert obs["normalized_value"]["compute_opt_in_granted"] is False
        assert obs["normalized_value"]["firmware"]["independently_sourced"] is True

    obs_by_dev = {o["device_id"]: o for o in observations}
    assert set(obs_by_dev) == {
        "d1119000-0000-4000-8000-000000000001",
        "d1119000-0000-4000-8000-000000000002",
    }

    unit1 = obs_by_dev["d1119000-0000-4000-8000-000000000001"]
    assert unit1["quality"]["state"] == "observed"
    assert "duplicate_sku_unit" in unit1["quality"]["reasons"]
    assert unit1["normalized_value"]["firmware"]["version"] == "2.4.1"
    assert unit1["normalized_value"]["unverified_fields"] == []

    unit2 = obs_by_dev["d1119000-0000-4000-8000-000000000002"]
    assert unit2["quality"]["state"] == "partial"
    assert "unknown_firmware" in unit2["quality"]["reasons"]
    assert "duplicate_sku_unit" in unit2["quality"]["reasons"]
    assert unit2["normalized_value"]["firmware"]["version"] is None
    assert unit2["normalized_value"]["firmware"]["status"] == "unknown"
    assert unit2["normalized_value"]["unverified_fields"] == ["firmware.version"]

    # Three-collection separation: hardware_catalog deduplicates SKU without unit IDs.
    hw_cat = result["catalog_projection"]["hardware_catalog"]
    assert len(hw_cat) == 1
    assert hw_cat[0]["sku"] == "SYNTH-IOT-GW-100"
    assert hw_cat[0]["observed_unit_count"] == 2
    assert hw_cat[0]["duplicate_sku_observed"] is True
    assert hw_cat[0]["admissible"] is True

    # software_catalog separates controller capability from independently sourced device firmware.
    sw_cat = result["catalog_projection"]["software_catalog"]
    roles = [entry["role"] for entry in sw_cat]
    assert roles.count("controller_capability") == 1
    assert roles.count("device_firmware") == 2
    fw_entries = [entry for entry in sw_cat if entry["role"] == "device_firmware"]
    assert any(e["version"] == "2.4.1" and e["admissible"] is True for e in fw_entries)
    assert any(
        e["version"] is None and e["firmware_status"] == "unknown" and e["admissible"] is False
        for e in fw_entries
    )

    # No unit IDs, serials, tenant IDs, or withdrawn devices leak into catalog_projection.
    catalog_dump = json.dumps(result["catalog_projection"], sort_keys=True)
    for forbidden in case["expect"]["catalog_must_not_contain"]:
        assert forbidden not in catalog_dump


@pytest.mark.parametrize(
    "case",
    FIXTURES["cases"],
    ids=[case["name"] for case in FIXTURES["cases"]],
)
def test_fixture_case_matches_expected_outcome(
    case: dict[str, Any], offline_guard: None
) -> None:
    export = _build_case_export(case)
    verify_key = FIXTURES["signing_keys"][case["signing_key_id"]].encode("utf-8")
    result = import_iot_inventory(export, signature_key=verify_key)
    expect = case["expect"]

    assert result["valid"] is expect["valid"], f"{case['name']}: {result['errors']}"
    assert result["status"] == expect["status"], f"{case['name']}: {result}"
    assert [e["code"] for e in result["errors"]] == expect["error_codes"]
    assert len(result["observations"]) == expect["observation_count"]

    if "excluded_device_ids" in expect:
        assert [d["device_id"] for d in result["excluded_devices"]] == expect[
            "excluded_device_ids"
        ]
    if "hardware_catalog_skus" in expect:
        assert [h["sku"] for h in result["catalog_projection"]["hardware_catalog"]] == expect[
            "hardware_catalog_skus"
        ]
    if "hardware_catalog_admissible" in expect:
        assert [
            h["admissible"] for h in result["catalog_projection"]["hardware_catalog"]
        ] == expect["hardware_catalog_admissible"]
    if "software_catalog_count" in expect:
        assert len(result["catalog_projection"]["software_catalog"]) == expect[
            "software_catalog_count"
        ]
    if "unverified_fields" in expect:
        assert result["unverified_fields"] == expect["unverified_fields"]

    dumped = json.dumps(result, sort_keys=True)
    for secret_or_raw in expect.get("must_not_contain", []):
        assert secret_or_raw not in dumped

    catalog_dump = json.dumps(result["catalog_projection"], sort_keys=True)
    for unit_token in expect.get("catalog_must_not_contain", []):
        assert unit_token not in catalog_dump


def test_boundary_and_negative_controls_comprehensive(offline_guard: None) -> None:
    key = FIXTURES["signing_keys"]["synthetic-test-key-iot-01"].encode("utf-8")

    # 1. Non-object root fails closed.
    bad_root = import_iot_inventory(["not-an-object"], signature_key=key)
    assert bad_root["valid"] is False
    assert [e["code"] for e in bad_root["errors"]] == ["invalid_type"]

    # 2. Unsupported schema_version fails closed.
    bad_ver = copy.deepcopy(FIXTURES["baseline_fleet_export"])
    bad_ver["devices"] = [bad_ver["devices"][0]]
    bad_ver["schema_version"] = "2.0.0"
    bad_ver["signature"] = sign_export(bad_ver, key)
    res_ver = import_iot_inventory(bad_ver, signature_key=key)
    assert res_ver["valid"] is False
    assert any(e["code"] == "unsupported_schema_version" for e in res_ver["errors"])

    # 3. Duplicate device_id and duplicate observation_id fail closed.
    dup_dev = copy.deepcopy(FIXTURES["baseline_fleet_export"])
    dup_dev["devices"] = [dup_dev["devices"][0], copy.deepcopy(dup_dev["devices"][0])]
    dup_dev["devices"][1]["source_record_id"] = "iot-export-unit-dup"
    dup_dev["signature"] = sign_export(dup_dev, key)
    res_dup = import_iot_inventory(dup_dev, signature_key=key)
    assert res_dup["valid"] is False
    codes = {e["code"] for e in res_dup["errors"]}
    assert {"duplicate_device_id", "duplicate_observation_id"} <= codes

    # 4. controller_capability.derived_from_device_firmware=true fails closed.
    conflated_cap = copy.deepcopy(FIXTURES["baseline_fleet_export"])
    conflated_cap["devices"] = [conflated_cap["devices"][0]]
    conflated_cap["controller_capability"]["derived_from_device_firmware"] = True
    conflated_cap["signature"] = sign_export(conflated_cap, key)
    res_cap = import_iot_inventory(conflated_cap, signature_key=key)
    assert res_cap["valid"] is False
    assert any(e["code"] == "firmware_capability_conflated" for e in res_cap["errors"])

    # 5. Firmware sharing source_record_id with controller_capability fails closed.
    same_rec = copy.deepcopy(FIXTURES["baseline_fleet_export"])
    same_rec["devices"] = [same_rec["devices"][0]]
    same_rec["devices"][0]["firmware"]["source_record_id"] = same_rec["controller_capability"][
        "source_record_id"
    ]
    same_rec["signature"] = sign_export(same_rec, key)
    res_rec = import_iot_inventory(same_rec, signature_key=key)
    assert res_rec["valid"] is False
    assert any(e["code"] == "firmware_capability_conflated" for e in res_rec["errors"])

    # 6. Four-part firmware version string like "10.0.1.5" is NOT falsely treated as an IPv4 literal.
    four_part_fw = copy.deepcopy(FIXTURES["baseline_fleet_export"])
    four_part_fw["devices"] = [four_part_fw["devices"][0]]
    four_part_fw["devices"][0]["firmware"]["version"] = "10.0.1.5"
    four_part_fw["signature"] = sign_export(four_part_fw, key)
    res_fw = import_iot_inventory(four_part_fw, signature_key=key)
    assert res_fw["valid"] is True
    assert res_fw["observations"][0]["normalized_value"]["firmware"]["version"] == "10.0.1.5"

    # 7. Additional private/CGNAT/link-local/loopback IPv4, link-local IPv6, and EUI-64 literals fail closed.
    for raw_addr in (
        "10.20.30.40",
        "172.16.4.5",
        "100.64.1.2",
        "169.254.10.20",
        "127.0.0.1",
        "fe80::1",
        "aa-bb-cc-dd-ee-ff-00-11",
    ):
        bad_addr = copy.deepcopy(FIXTURES["baseline_fleet_export"])
        bad_addr["devices"] = [bad_addr["devices"][0]]
        bad_addr["devices"][0]["controller_unit_ref"] = f"ref-{raw_addr}"
        bad_addr["signature"] = sign_export(bad_addr, key)
        res_addr = import_iot_inventory(bad_addr, signature_key=key)
        assert res_addr["valid"] is False, raw_addr
        assert any(e["code"] == "raw_private_address_disallowed" for e in res_addr["errors"])
        assert raw_addr not in json.dumps(res_addr, sort_keys=True)

    # 8. Protocol not supported by controller_capability fails closed.
    bad_proto = copy.deepcopy(FIXTURES["baseline_fleet_export"])
    bad_proto["devices"] = [bad_proto["devices"][0]]
    bad_proto["devices"][0]["protocol"] = "lwm2m"
    bad_proto["signature"] = sign_export(bad_proto, key)
    res_proto = import_iot_inventory(bad_proto, signature_key=key)
    assert res_proto["valid"] is False
    assert any(e["code"] == "capability_protocol_mismatch" for e in res_proto["errors"])
