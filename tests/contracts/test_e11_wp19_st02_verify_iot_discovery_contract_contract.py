"""Offline contract verification suite for UAD-E11-WP19-T01-ST02 (#864).

Verifies the E11-19 opt-in IoT controller inventory import contract
(``docs/architecture/contracts/e11-19-iot-import.md``) and the parent T01
collector module (``collectors/iot/import/e11_wp19_iot_import.py``, #842)
against all sibling ST01 synthetic fixtures and negative controls under
``tests/fixtures/uad/e11/iot/import/`` (#863).

Package-specific invariant:
    Controller capability and firmware are independently sourced; no beacon
    tracking, unsolicited discovery or raw private addresses.

Enforces:
    - All ST01 synthetic cases (mixed fleet export with duplicate SKU, unknown
      firmware, withdrawn/pending consent, hardware conflict, unverified
      capability/firmware, and pre-signed export) and all ST01 negative controls
      against the real collector module.
    - Independent provenance separation between controller capability and
      device firmware (``firmware_capability_conflated`` and
      ``missing_independent_firmware_source`` fail closed; zero inference from
      controller capability or hardware SKU).
    - Zero beacon tracking, zero unsolicited discovery, zero raw private/link-
      layer addresses (RFC 1918, RFC 3927, RFC 4193, RFC 6598, loopback, MAC/EUI),
      zero secrets, and zero device-control commands (runtime + static AST).
    - Strict PostgreSQL three-collection separation (``user_data``,
      ``hardware_catalog``, ``software_catalog``) and explicit ``unknown`` vs
      ``denied`` vs ``malformed`` separation.
    - Explicit reporting of unexercised live-controller, hardware-lab, and
      database capabilities.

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
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
OBS_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"
PLATFORM_MATRIX_PATH = ROOT / "project" / "platform-matrix.yaml"
PARENT_TEST_PATH = (
    ROOT / "tests" / "contracts" / "test_e11_wp19_import_opt_inventory_from_existi.py"
)
ST01_TEST_PATH = (
    ROOT / "tests" / "contracts" / "test_e11_wp19_st01_build_offline_fixtures_iot_disco.py"
)

COLLECTOR_MODULE_KEY = "uad_e11_wp19_st02_iot_import"

INVARIANT_STATEMENT = (
    "Controller capability and firmware are independently sourced; "
    "no beacon tracking, unsolicited discovery or raw private addresses."
)


def _load_collector_module(module_key: str, path: Path) -> ModuleType:
    """Register per-WP sys.modules key before spec.loader.exec_module(mod)."""
    existing = sys.modules.get(module_key)
    if existing is not None and getattr(existing, "__file__", None) == str(path):
        return existing
    spec = importlib.util.spec_from_file_location(module_key, path)
    if spec is None or spec.loader is None:
        raise ImportError(f"Unable to load collector module from {path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[module_key] = mod
    spec.loader.exec_module(mod)
    return mod


collector = _load_collector_module(COLLECTOR_MODULE_KEY, MODULE_PATH)

ALLOWED_PROTOCOLS = collector.ALLOWED_PROTOCOLS
BEACON_UNSOLICITED_KEYS = collector.BEACON_UNSOLICITED_KEYS
CONTRACT_ID = collector.CONTRACT_ID
DISALLOWED_EXPORT_MODES = collector.DISALLOWED_EXPORT_MODES
PASSIVE_VIOLATION_KEYS = collector.PASSIVE_VIOLATION_KEYS
PINNED_PLATFORM_MATRIX_STATUS = collector.PINNED_PLATFORM_MATRIX_STATUS
PINNED_REFERENCES = collector.PINNED_REFERENCES
RAW_ADDRESS_KEYS = collector.RAW_ADDRESS_KEYS
SECRET_KEYS = collector.SECRET_KEYS
UNIT_ONLY_KEYS = collector.UNIT_ONLY_KEYS
WORK_ITEM_ID = collector.WORK_ITEM_ID
import_iot_inventory = collector.import_iot_inventory
sign_export = collector.sign_export

COLLECTOR_SRC = MODULE_PATH.read_text(encoding="utf-8")
CONTRACT_DOC = CONTRACT_DOC_PATH.read_text(encoding="utf-8")
THREE_COLLECTIONS_DOC = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")

CASES_DOC: dict[str, Any] = json.loads(CASES_PATH.read_text(encoding="utf-8"))
EXPECTED_DOC: dict[str, Any] = json.loads(EXPECTED_PATH.read_text(encoding="utf-8"))
NEGATIVES_DOC: dict[str, Any] = json.loads(NEGATIVES_PATH.read_text(encoding="utf-8"))
OBS_SCHEMA: dict[str, Any] = json.loads(OBS_SCHEMA_PATH.read_text(encoding="utf-8"))

CASES_BY_ID: dict[str, dict[str, Any]] = {
    case["id"]: case for case in CASES_DOC["cases"]
}
EXPECTED_BY_ID: dict[str, dict[str, Any]] = EXPECTED_DOC["expected_by_case_id"]

# Disjoint error-code classification enforcing explicit unknown vs denied vs malformed separation.
DENIED_ERROR_CODES = frozenset(
    {
        "consent_withdrawn",
        "consent_not_granted",
        "out_of_allowlist_source",
        "out_of_allowlist_controller",
        "invalid_signature",
        "beacon_or_unsolicited_discovery_disallowed",
        "unsolicited_discovery_disallowed",
        "raw_private_address_disallowed",
        "passive_discovery_violation",
        "secret_present",
        "firmware_capability_conflated",
    }
)
UNKNOWN_ERROR_CODES = frozenset(
    {
        "unknown_extension",
    }
)
MALFORMED_ERROR_CODES = frozenset(
    {
        "unsupported_schema_version",
        "missing_field",
        "invalid_type",
        "invalid_value",
        "invalid_uuid",
        "invalid_timestamp",
        "timestamp_skew",
        "missing_independent_firmware_source",
        "explicit_unknown_requires_null",
        "capability_protocol_mismatch",
        "duplicate_device_id",
        "duplicate_observation_id",
    }
)
ALL_CONTRACT_ERROR_CODES = (
    DENIED_ERROR_CODES | UNKNOWN_ERROR_CODES | MALFORMED_ERROR_CODES
)

ALLOWED_COLLECTOR_STDLIB_IMPORTS = frozenset(
    {
        "__future__",
        "collections",
        "copy",
        "datetime",
        "hashlib",
        "hmac",
        "ipaddress",
        "json",
        "re",
        "typing",
        "uuid",
    }
)
FORBIDDEN_IO_AND_CONTROL_MODULES = frozenset(
    {
        "aiohttp",
        "bleak",
        "coapthon",
        "ctypes",
        "http",
        "httpx",
        "os",
        "paho",
        "pathlib",
        "psycopg",
        "psycopg2",
        "pty",
        "requests",
        "scapy",
        "shutil",
        "socket",
        "sqlite3",
        "subprocess",
        "urllib",
    }
)
FORBIDDEN_IO_AND_CONTROL_CALLS = frozenset(
    {
        "Popen",
        "bind",
        "call",
        "check_call",
        "check_output",
        "command_dispatch",
        "connect",
        "create_connection",
        "eval",
        "exec",
        "firmware_flash",
        "listen",
        "ota_push",
        "popen",
        "reboot_device",
        "run",
        "socket",
        "system",
        "urlopen",
    }
)
REQUIRED_DEVICE_CONTROL_BLOCK_KEYS = frozenset(
    {
        "device_control",
        "firmware_flash",
        "ota_push",
        "reboot_device",
        "set_state",
        "command_dispatch",
        "actuator_write",
        "start_compute",
        "attach_project",
        "workload",
        "benchmark",
    }
)

# Explicit record of capabilities intentionally not exercised by this offline suite.
UNEXERCISED_CAPABILITIES: tuple[dict[str, Any], ...] = (
    {
        "id": "live-iot-controller-export-and-protocol-transport",
        "capability": (
            "Live Matter, Thread, Zigbee, LwM2M, CoAP, and opt-in MQTT "
            "controller runtime export generation and protocol transport"
        ),
        "scope": "controller_runtime",
        "reason": (
            "E11-19 collector processes signed controller export payloads offline "
            "with zero network I/O, zero RF scanning, and zero device-control commands."
        ),
        "status": "unexercised_offline",
        "device_runtime_proven": False,
        "evidence_ref": "collectors/iot/import/e11_wp19_iot_import.py",
    },
    {
        "id": "live-postgres-three-collection-persistence",
        "capability": (
            "Live PostgreSQL DDL, row-level isolation, and transaction persistence "
            "across user_data, hardware_catalog, and software_catalog"
        ),
        "scope": "database_storage",
        "reason": (
            "Collector emits in-memory observation dicts and catalog projections; "
            "PostgreSQL storage writes and role policies are not executed offline."
        ),
        "status": "unexercised_offline",
        "device_runtime_proven": False,
        "evidence_ref": "docs/architecture/three-collections.md",
    },
    {
        "id": "downstream-catalog-matching-and-compute-opt-in",
        "capability": (
            "Downstream hardware/software catalog matching resolution and separate "
            "compute participation opt-in gating"
        ),
        "scope": "downstream_enrichment",
        "reason": (
            "Collector sets catalog_id=None, match_confidence=None, and "
            "compute_opt_in_granted=False; matching and compute opt-in live downstream."
        ),
        "status": "unexercised_offline",
        "device_runtime_proven": False,
        "evidence_ref": "docs/architecture/contracts/e11-19-iot-import.md",
    },
    {
        "id": "production-hmac-key-lifecycle",
        "capability": (
            "KMS/HSM storage, issuance, and rotation of owner controller export "
            "HMAC-SHA256 signing keys"
        ),
        "scope": "key_management",
        "reason": (
            "Offline verification passes synthetic in-memory signing keys per call; "
            "key management infrastructure is outside this collector boundary."
        ),
        "status": "unexercised_offline",
        "device_runtime_proven": False,
        "evidence_ref": "tests/fixtures/uad/e11/iot/import/cases.json",
    },
    {
        "id": "physical-iot-lab-platform-matrix-promotion",
        "capability": (
            "Physical lab IoT controller evidence required to promote IoT devices "
            "beyond not-yet-verified in project/platform-matrix.yaml"
        ),
        "scope": "platform_qualification",
        "reason": (
            "Offline synthetic fixture verification cannot promote "
            "project/platform-matrix.yaml without approved lab controller evidence."
        ),
        "status": "unexercised_offline",
        "device_runtime_proven": False,
        "evidence_ref": "project/platform-matrix.yaml",
    },
)

_UUID_RE = re.compile(r"^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$")
_UTC_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$")
_LOCAL_HOME_RE = re.compile(
    r"(?i)(?:/"
    + r"Users/[A-Za-z0-9._-]+/|/"
    + r"home/[A-Za-z0-9._-]+/|C:\\\\?"
    + r"Users\\\\?[A-Za-z0-9._-]+\\\\?)"
)
_PRIVATE_KEY_RE = re.compile(r"-----BEGIN " + r"[A-Z0-9 ]*PRIVATE KEY-----")


def _build_signed_case_payload(case: dict[str, Any]) -> dict[str, Any]:
    signing_keys: dict[str, str] = CASES_DOC["signing_keys"]
    payload = copy.deepcopy(case["payload"])
    if case["signature_mode"] == "presigned":
        return payload
    sign_key_id = case["sign_with_key_id"]
    assert sign_key_id is not None
    payload["signature"] = sign_export(
        payload, signing_keys[sign_key_id].encode("utf-8")
    )
    return payload


def _build_negative_payload(control: dict[str, Any]) -> dict[str, Any]:
    signing_keys: dict[str, str] = CASES_DOC["signing_keys"]
    base_case = CASES_BY_ID[control["base_case_id"]]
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
        payload["controller_capability"].update(
            copy.deepcopy(control["capability_set"])
        )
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

    if control["signature_mode"] == "missing":
        payload.pop("signature", None)
        return payload

    sign_key_id = control["sign_with_key_id"]
    assert sign_key_id is not None
    payload["signature"] = sign_export(
        payload, signing_keys[sign_key_id].encode("utf-8")
    )
    return payload


def _signed_baseline_single_device(*, key: bytes = b"synthetic-st02-test-key") -> dict[str, Any]:
    payload = copy.deepcopy(CASES_BY_ID["st01-presigned-single-unit-export"]["payload"])
    payload.pop("signature", None)
    payload["signature"] = sign_export(payload, key)
    return payload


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


def _extract_error_codes_from_source(source: str) -> set[str]:
    tree = ast.parse(source)
    codes: set[str] = set()
    for node in ast.walk(tree):
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id == "_error"
            and node.args
        ):
            arg0 = node.args[0]
            if isinstance(arg0, ast.Constant) and isinstance(arg0.value, str):
                codes.add(arg0.value)
    # _validate_consent_block / import_iot_inventory compute consent_not_granted dynamically.
    if '"consent_not_granted"' in source:
        codes.add("consent_not_granted")
    return codes


def _classify_error_code(code: str) -> str:
    if code in DENIED_ERROR_CODES:
        return "denied"
    if code in UNKNOWN_ERROR_CODES:
        return "unknown"
    if code in MALFORMED_ERROR_CODES:
        return "malformed"
    return "unclassified"


def _assert_observation_matches_v1_schema(obs: dict[str, Any]) -> None:
    required = set(OBS_SCHEMA["required"])
    assert required <= set(obs), f"missing v1 required keys: {required - set(obs)}"
    assert set(obs) <= set(OBS_SCHEMA["properties"]), (
        f"unexpected v1 keys: {set(obs) - set(OBS_SCHEMA['properties'])}"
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


def build_contract_verification_report() -> dict[str, Any]:
    """Execute all ST01 positive cases and negative controls offline."""
    positive_summaries: list[dict[str, Any]] = []
    for case in CASES_DOC["cases"]:
        payload = _build_signed_case_payload(case)
        verify_key = CASES_DOC["signing_keys"][case["signing_key_id"]].encode("utf-8")
        result = import_iot_inventory(payload, signature_key=verify_key)
        codes = [err["code"] for err in result["errors"]]
        positive_summaries.append(
            {
                "id": case["id"],
                "category": case["category"],
                "valid": result["valid"],
                "status": result["status"],
                "error_codes": codes,
                "error_classes": [_classify_error_code(c) for c in codes],
                "observation_count": len(result["observations"]),
                "excluded_count": len(result["excluded_devices"]),
                "hardware_catalog_count": len(
                    result["catalog_projection"]["hardware_catalog"]
                ),
                "software_catalog_count": len(
                    result["catalog_projection"]["software_catalog"]
                ),
            }
        )

    negative_summaries: list[dict[str, Any]] = []
    for control in NEGATIVES_DOC["cases"]:
        payload = _build_negative_payload(control)
        verify_key = CASES_DOC["signing_keys"][control["signing_key_id"]].encode(
            "utf-8"
        )
        result = import_iot_inventory(payload, signature_key=verify_key)
        codes = [err["code"] for err in result["errors"]]
        negative_summaries.append(
            {
                "id": control["id"],
                "category": control["category"],
                "valid": result["valid"],
                "status": result["status"],
                "error_codes": codes,
                "error_classes": [_classify_error_code(c) for c in codes],
                "observation_count": len(result["observations"]),
            }
        )

    return {
        "issue": "UAD-E11-WP19-T01-ST02",
        "issue_number": 864,
        "contract": CONTRACT_ID,
        "invariant": INVARIANT_STATEMENT,
        "positive_cases_verified": len(positive_summaries),
        "negative_controls_verified": len(negative_summaries),
        "zero_network_io": True,
        "zero_device_control_commands": True,
        "error_class_partition": {
            "denied": sorted(DENIED_ERROR_CODES),
            "unknown": sorted(UNKNOWN_ERROR_CODES),
            "malformed": sorted(MALFORMED_ERROR_CODES),
        },
        "positive_summaries": positive_summaries,
        "negative_summaries": negative_summaries,
        "unexercised_capabilities": list(UNEXERCISED_CAPABILITIES),
    }


@pytest.fixture(autouse=True)
def _offline_guard(monkeypatch: pytest.MonkeyPatch) -> None:
    """Fail closed if any network socket, HTTP fetch, or subprocess is invoked."""

    def _blocked(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError(f"forbidden offline network/subprocess call: {args!r}")

    monkeypatch.setattr(socket, "socket", _blocked)
    monkeypatch.setattr(socket, "create_connection", _blocked)
    monkeypatch.setattr(urllib.request, "urlopen", _blocked)
    for attr in ("run", "Popen", "call", "check_call", "check_output"):
        monkeypatch.setattr(subprocess, attr, _blocked)


def test_layout_sys_modules_and_hygiene() -> None:
    for required in (
        MODULE_PATH,
        PARENT_FIXTURES_PATH,
        CASES_PATH,
        EXPECTED_PATH,
        NEGATIVES_PATH,
        CONTRACT_DOC_PATH,
        THREE_COLLECTIONS_PATH,
        OBS_SCHEMA_PATH,
        PLATFORM_MATRIX_PATH,
        PARENT_TEST_PATH,
        ST01_TEST_PATH,
    ):
        assert required.exists(), f"Missing required artifact: {required}"

    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (ROOT / "collectors" / "__init__.py").exists()
    assert not (ROOT / "collectors" / "iot" / "__init__.py").exists()
    assert not (COLLECTOR_DIR / "__init__.py").exists()
    assert not (FIXTURE_DIR / "__init__.py").exists()
    assert not (ROOT / "db").exists()

    assert COLLECTOR_MODULE_KEY in sys.modules
    assert sys.modules[COLLECTOR_MODULE_KEY] is collector
    assert collector.__name__ == COLLECTOR_MODULE_KEY

    for doc in (CASES_DOC, EXPECTED_DOC, NEGATIVES_DOC):
        assert doc["work_item"] == "UAD-E11-WP19-T01-ST01"
        assert doc["issue"] == 863
        assert doc["parent_work_item"] == WORK_ITEM_ID
        assert doc["parent_issue"] == 842
        assert doc["synthetic"] is True
        assert doc["contains_real_pii_or_serials"] is False

    for path in (CASES_PATH, EXPECTED_PATH, NEGATIVES_PATH, Path(__file__)):
        text = path.read_text(encoding="utf-8")
        assert not _LOCAL_HOME_RE.search(text), str(path)
        assert not _PRIVATE_KEY_RE.search(text), str(path)


def test_collector_ast_pure_stdlib_and_zero_device_control_commands() -> None:
    tree = ast.parse(COLLECTOR_SRC)

    imported_roots: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imported_roots.add(alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported_roots.add(node.module.split(".")[0])

    assert imported_roots <= ALLOWED_COLLECTOR_STDLIB_IMPORTS, (
        imported_roots - ALLOWED_COLLECTOR_STDLIB_IMPORTS
    )
    assert imported_roots.isdisjoint(FORBIDDEN_IO_AND_CONTROL_MODULES), (
        imported_roots & FORBIDDEN_IO_AND_CONTROL_MODULES
    )

    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name):
                assert node.func.id not in FORBIDDEN_IO_AND_CONTROL_CALLS, node.func.id
            elif isinstance(node.func, ast.Attribute):
                assert node.func.attr not in FORBIDDEN_IO_AND_CONTROL_CALLS, (
                    node.func.attr
                )

    assert REQUIRED_DEVICE_CONTROL_BLOCK_KEYS <= PASSIVE_VIOLATION_KEYS


def test_contract_doc_error_codes_and_platform_matrix_honesty() -> None:
    emitted_codes = _extract_error_codes_from_source(COLLECTOR_SRC)
    assert emitted_codes == ALL_CONTRACT_ERROR_CODES

    for code in sorted(emitted_codes):
        assert code in CONTRACT_DOC, f"Error code {code!r} missing from contract doc"

    for token in (
        WORK_ITEM_ID,
        "#842",
        "UAD-E11-WP19-T01-ST01",
        "#863",
        "UAD-E11-WP19-T01-ST02",
        "#864",
        PINNED_PLATFORM_MATRIX_STATUS,
        *PINNED_REFERENCES.values(),
    ):
        assert token in CONTRACT_DOC, token

    matrix = json.loads(PLATFORM_MATRIX_PATH.read_text(encoding="utf-8"))
    iot_row = next(p for p in matrix["platforms"] if p["platform"] == "IoT devices")
    assert iot_row["status"] == PINNED_PLATFORM_MATRIX_STATUS
    assert iot_row["evidence"] is None

    for section in ("user_data", "hardware_catalog", "software_catalog"):
        assert section in THREE_COLLECTIONS_DOC


def test_presigned_st01_fixture_verifies_without_resigning() -> None:
    case = CASES_BY_ID["st01-presigned-single-unit-export"]
    key = CASES_DOC["signing_keys"][case["signing_key_id"]].encode("utf-8")
    assert case["payload"]["signature"] == sign_export(case["payload"], key)


@pytest.mark.parametrize(
    "case",
    CASES_DOC["cases"],
    ids=[c["id"] for c in CASES_DOC["cases"]],
)
def test_st01_fixture_case_verified_against_collector(case: dict[str, Any]) -> None:
    assert case["synthetic"] is True
    payload = _build_signed_case_payload(case)
    snapshot = copy.deepcopy(payload)
    verify_key = CASES_DOC["signing_keys"][case["signing_key_id"]].encode("utf-8")

    result = import_iot_inventory(payload, signature_key=verify_key)
    assert payload == snapshot

    expected = EXPECTED_BY_ID[case["id"]]
    assert result["valid"] is expected["valid"], f"{case['id']}: {result['errors']}"
    assert result["status"] == expected["status"]
    assert result["passive_discovery_only"] is expected["passive_discovery_only"]
    assert result["compute_opt_in_granted"] is expected["compute_opt_in_granted"]
    assert [e["code"] for e in result["errors"]] == expected["error_codes"]
    assert result["excluded_devices"] == expected["excluded_devices"]
    assert result["unverified_fields"] == expected["unverified_fields"]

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

    actual_summary: list[dict[str, Any]] = []
    for obs in observations:
        _assert_observation_matches_v1_schema(obs)
        norm = obs["normalized_value"]
        assert norm["passive_only"] is True
        assert norm["compute_opt_in_granted"] is False

        # Independent sourcing invariant on every admitted observation:
        fw = norm["firmware"]
        cap_ref = norm["controller_capability_ref"]
        assert fw["independently_sourced"] is True
        assert fw["source_id"] != cap_ref["source_id"]
        assert fw["source_record_id"] != cap_ref["source_record_id"]

        actual_summary.append(
            {
                "device_id": obs["device_id"],
                "observation_id": obs["observation_id"],
                "source_record_id": obs["source_record_id"],
                "quality": obs["quality"],
                "unverified_fields": norm["unverified_fields"],
                "hardware": norm["hardware"],
                "firmware": fw,
            }
        )
    assert actual_summary == expected["observations_summary"]

    proj = result["catalog_projection"]
    assert proj == expected["catalog_projection"]
    assert _collect_dict_keys(proj).isdisjoint(UNIT_ONLY_KEYS)

    catalog_dump = json.dumps(proj, sort_keys=True)
    for forbidden_unit_token in expected["catalog_must_not_contain"]:
        assert forbidden_unit_token not in catalog_dump, forbidden_unit_token
    for boundary_token in NEGATIVES_DOC["catalog_boundary_controls"][
        "forbidden_unit_tokens"
    ]:
        assert boundary_token not in catalog_dump, boundary_token

    full_dump = json.dumps(result, sort_keys=True)
    for secret_token in expected["must_not_contain"]:
        assert secret_token not in full_dump, secret_token


@pytest.mark.parametrize(
    "control",
    NEGATIVES_DOC["cases"],
    ids=[c["id"] for c in NEGATIVES_DOC["cases"]],
)
def test_st01_negative_control_fails_closed(control: dict[str, Any]) -> None:
    assert control["synthetic"] is True
    payload = _build_negative_payload(control)
    snapshot = copy.deepcopy(payload)
    verify_key = CASES_DOC["signing_keys"][control["signing_key_id"]].encode("utf-8")

    result = import_iot_inventory(payload, signature_key=verify_key)
    assert payload == snapshot

    expect = control["expect"]
    assert result["valid"] is expect["valid"]
    assert result["status"] == expect["status"]
    assert result["passive_discovery_only"] is True
    assert result["compute_opt_in_granted"] is False
    assert [e["code"] for e in result["errors"]] == expect["error_codes"]
    assert len(result["observations"]) == expect["observation_count"]
    assert result["catalog_projection"] == {
        "hardware_catalog": [],
        "software_catalog": [],
    }

    if "excluded_device_ids" in expect:
        assert [d["device_id"] for d in result["excluded_devices"]] == expect[
            "excluded_device_ids"
        ]

    dumped = json.dumps(result, sort_keys=True)
    for forbidden_str in expect.get("must_not_contain", []):
        assert forbidden_str not in dumped, forbidden_str
    assert CASES_DOC["signing_keys"][control["signing_key_id"]] not in dumped


def test_independent_controller_capability_and_firmware_sourcing_invariant() -> None:
    key = b"synthetic-independent-sourcing-key"

    # 1. Matching source_id between controller_capability and firmware fails closed.
    same_src = _signed_baseline_single_device(key=key)
    same_src["devices"][0]["firmware"]["source_id"] = same_src["controller_capability"][
        "source_id"
    ]
    same_src["signature"] = sign_export(same_src, key)
    res_src = import_iot_inventory(same_src, signature_key=key)
    assert res_src["valid"] is False
    assert res_src["status"] == "rejected"
    assert [e["code"] for e in res_src["errors"]] == ["firmware_capability_conflated"]

    # 2. Matching source_record_id between controller_capability and firmware fails closed.
    same_rec = _signed_baseline_single_device(key=key)
    same_rec["devices"][0]["firmware"]["source_record_id"] = same_rec[
        "controller_capability"
    ]["source_record_id"]
    same_rec["signature"] = sign_export(same_rec, key)
    res_rec = import_iot_inventory(same_rec, signature_key=key)
    assert res_rec["valid"] is False
    assert res_rec["status"] == "rejected"
    assert [e["code"] for e in res_rec["errors"]] == ["firmware_capability_conflated"]

    # 3. Unknown firmware never inherits controller_version or SKU as firmware version.
    unk_case = _build_signed_case_payload(
        CASES_BY_ID["st01-unverified-firmware-and-capability"]
    )
    unk_key = CASES_DOC["signing_keys"]["synthetic-test-key-iot-01"].encode("utf-8")
    res_unk = import_iot_inventory(unk_case, signature_key=unk_key)
    assert res_unk["valid"] is True
    assert res_unk["status"] == "partial"
    obs0 = res_unk["observations"][0]["normalized_value"]
    assert obs0["firmware"]["version"] is None
    assert obs0["controller_capability_ref"]["controller_version"] == "2.1.0"
    assert obs0["hardware"]["sku"] == "SYNTH-IOT-RELAY-300"


@pytest.mark.parametrize("beacon_key", sorted(BEACON_UNSOLICITED_KEYS))
def test_no_beacon_tracking_or_unsolicited_discovery_keys(beacon_key: str) -> None:
    key = b"synthetic-beacon-key"
    payload = _signed_baseline_single_device(key=key)
    payload["devices"][0][beacon_key] = "synthetic-unsolicited-signal"
    payload["signature"] = sign_export(payload, key)

    result = import_iot_inventory(payload, signature_key=key)
    assert result["valid"] is False
    assert result["status"] == "rejected"
    assert [e["code"] for e in result["errors"]] == [
        "beacon_or_unsolicited_discovery_disallowed"
    ]
    assert result["observations"] == []


@pytest.mark.parametrize("bad_mode", sorted(DISALLOWED_EXPORT_MODES))
def test_no_disallowed_unsolicited_export_modes(bad_mode: str) -> None:
    key = b"synthetic-export-mode-key"
    payload = _signed_baseline_single_device(key=key)
    payload["export_mode"] = bad_mode
    payload["signature"] = sign_export(payload, key)

    result = import_iot_inventory(payload, signature_key=key)
    assert result["valid"] is False
    assert result["status"] == "rejected"
    assert [e["code"] for e in result["errors"]] == ["unsolicited_discovery_disallowed"]
    assert result["observations"] == []


@pytest.mark.parametrize("control_key", sorted(PASSIVE_VIOLATION_KEYS))
def test_zero_device_control_or_compute_keys_rejected_fail_closed(
    control_key: str,
) -> None:
    key = b"synthetic-passive-control-key"
    payload = _signed_baseline_single_device(key=key)
    payload["devices"][0][control_key] = True
    payload["signature"] = sign_export(payload, key)

    result = import_iot_inventory(payload, signature_key=key)
    assert result["valid"] is False
    assert result["status"] == "rejected"
    assert [e["code"] for e in result["errors"]] == ["passive_discovery_violation"]
    assert result["compute_opt_in_granted"] is False
    assert result["observations"] == []


@pytest.mark.parametrize("addr_key", sorted(RAW_ADDRESS_KEYS))
def test_no_raw_private_address_keys_stored_or_echoed(addr_key: str) -> None:
    key = b"synthetic-raw-addr-key"
    sentinel_addr = "192.168.99.42"
    payload = _signed_baseline_single_device(key=key)
    payload["devices"][0][addr_key] = sentinel_addr
    payload["signature"] = sign_export(payload, key)

    result = import_iot_inventory(payload, signature_key=key)
    assert result["valid"] is False
    assert result["status"] == "rejected"
    assert [e["code"] for e in result["errors"]] == ["raw_private_address_disallowed"]
    assert result["observations"] == []
    assert sentinel_addr not in json.dumps(result, sort_keys=True)


@pytest.mark.parametrize(
    "raw_literal",
    (
        "10.1.2.3",
        "172.16.8.9",
        "192.168.10.20",
        "100.64.2.3",
        "169.254.42.7",
        "127.0.0.1",
        "fd00:864::1",
        "fe80::1",
        "::1",
        "02:00:00:86:04:01",
        "02-00-00-86-04-02-00-01",
    ),
)
def test_no_raw_private_address_literals_stored_or_echoed(raw_literal: str) -> None:
    key = b"synthetic-raw-literal-key"
    payload = _signed_baseline_single_device(key=key)
    payload["devices"][0]["controller_unit_ref"] = f"unit-{raw_literal}-example-invalid"
    payload["signature"] = sign_export(payload, key)

    result = import_iot_inventory(payload, signature_key=key)
    assert result["valid"] is False
    assert result["status"] == "rejected"
    assert [e["code"] for e in result["errors"]] == ["raw_private_address_disallowed"]
    assert raw_literal not in json.dumps(result, sort_keys=True)


@pytest.mark.parametrize("secret_key", sorted(SECRET_KEYS))
def test_no_secrets_stored_or_echoed(secret_key: str) -> None:
    key = b"synthetic-secret-check-key"
    sentinel_secret = f"synthetic-nonprod-{secret_key}-sentinel-864"
    payload = _signed_baseline_single_device(key=key)
    payload["devices"][0][secret_key] = sentinel_secret
    payload["signature"] = sign_export(payload, key)

    result = import_iot_inventory(payload, signature_key=key)
    assert result["valid"] is False
    assert result["status"] == "rejected"
    assert [e["code"] for e in result["errors"]] == ["secret_present"]
    dumped = json.dumps(result, sort_keys=True)
    assert sentinel_secret not in dumped
    assert "synthetic-secret-check-key" not in dumped


def test_explicit_unknown_denied_and_malformed_separation() -> None:
    assert DENIED_ERROR_CODES.isdisjoint(UNKNOWN_ERROR_CODES)
    assert DENIED_ERROR_CODES.isdisjoint(MALFORMED_ERROR_CODES)
    assert UNKNOWN_ERROR_CODES.isdisjoint(MALFORMED_ERROR_CODES)

    # 1. Explicit unknown firmware (version=None) is admitted as partial/unknown, never denied.
    mixed_case = _build_signed_case_payload(
        CASES_BY_ID["st01-fleet-dup-sku-unknown-fw-consent-withdrawn"]
    )
    iot_key = CASES_DOC["signing_keys"]["synthetic-test-key-iot-01"].encode("utf-8")
    mixed_res = import_iot_inventory(mixed_case, signature_key=iot_key)
    assert mixed_res["valid"] is True
    assert mixed_res["status"] == "partial"
    obs_by_dev = {o["device_id"]: o for o in mixed_res["observations"]}
    unknown_fw_obs = obs_by_dev["d1119863-0000-4000-8000-000000000002"]
    assert unknown_fw_obs["quality"]["state"] == "partial"
    assert unknown_fw_obs["normalized_value"]["firmware"]["status"] == "unknown"
    assert unknown_fw_obs["normalized_value"]["firmware"]["version"] is None
    assert unknown_fw_obs["normalized_value"]["unverified_fields"] == ["firmware.version"]

    # 2. Export-level non-withdrawn pending consent denies with consent_not_granted.
    key = b"synthetic-separation-key"
    pending_not_withdrawn = _signed_baseline_single_device(key=key)
    pending_not_withdrawn["consent"]["status"] = "pending"
    pending_not_withdrawn["signature"] = sign_export(pending_not_withdrawn, key)
    res_pending = import_iot_inventory(pending_not_withdrawn, signature_key=key)
    assert res_pending["valid"] is False
    assert res_pending["status"] == "denied"
    assert [e["code"] for e in res_pending["errors"]] == ["consent_not_granted"]

    # 3. Combined denied + unknown + malformed export surfaces each class distinctly.
    combined = _signed_baseline_single_device(key=key)
    combined["unexpected_extension"] = "preserve-explicitly"
    combined["devices"][0]["firmware_flash"] = True
    combined["controller_capability"]["export_surface"] = "bad-surface"
    combined["signature"] = sign_export(combined, key)
    res_combined = import_iot_inventory(combined, signature_key=key)
    assert res_combined["valid"] is False
    assert res_combined["status"] == "rejected"
    codes = {e["code"] for e in res_combined["errors"]}
    assert "passive_discovery_violation" in codes
    assert "unknown_extension" in codes
    assert "invalid_value" in codes
    assert codes & DENIED_ERROR_CODES == {"passive_discovery_violation"}
    assert codes & UNKNOWN_ERROR_CODES == {"unknown_extension"}
    assert codes & MALFORMED_ERROR_CODES == {"invalid_value"}


def test_allowlist_and_supported_protocols_boundaries() -> None:
    key = b"synthetic-allowlist-boundary-key"
    payload = _signed_baseline_single_device(key=key)

    # Custom allowlists constrain both source_id and controller_id.
    denied_source = import_iot_inventory(
        payload,
        allowed_source_ids={"00000000-0000-4000-8000-000000000001"},
        signature_key=key,
    )
    assert denied_source["valid"] is False
    assert [e["code"] for e in denied_source["errors"]] == ["out_of_allowlist_source"]

    denied_ctrl = import_iot_inventory(
        payload,
        allowed_controller_ids={"other-approved-controller"},
        signature_key=key,
    )
    assert denied_ctrl["valid"] is False
    assert [e["code"] for e in denied_ctrl["errors"]] == [
        "out_of_allowlist_controller"
    ]

    # All documented protocols succeed when declared in controller_capability.
    for proto in sorted(ALLOWED_PROTOCOLS):
        proto_payload = _signed_baseline_single_device(key=key)
        proto_payload["controller_capability"]["supported_protocols"] = [proto]
        proto_payload["devices"][0]["protocol"] = proto
        proto_payload["signature"] = sign_export(proto_payload, key)
        res_proto = import_iot_inventory(proto_payload, signature_key=key)
        assert res_proto["valid"] is True, proto
        assert res_proto["observations"][0]["normalized_value"]["protocol"] == proto


def test_explicit_unexercised_capabilities_and_verification_report() -> None:
    report = build_contract_verification_report()

    assert report["issue"] == "UAD-E11-WP19-T01-ST02"
    assert report["issue_number"] == 864
    assert report["contract"] == CONTRACT_ID
    assert report["invariant"] == INVARIANT_STATEMENT
    assert report["positive_cases_verified"] == len(CASES_DOC["cases"]) == 6
    assert report["negative_controls_verified"] == len(NEGATIVES_DOC["cases"]) == 24
    assert report["zero_network_io"] is True
    assert report["zero_device_control_commands"] is True

    for summary in (*report["positive_summaries"], *report["negative_summaries"]):
        assert "unclassified" not in summary["error_classes"], summary

    unexercised = report["unexercised_capabilities"]
    assert len(unexercised) >= 5
    seen_ids: set[str] = set()
    for entry in unexercised:
        assert set(entry) == {
            "id",
            "capability",
            "scope",
            "reason",
            "status",
            "device_runtime_proven",
            "evidence_ref",
        }
        assert entry["id"] not in seen_ids
        seen_ids.add(entry["id"])
        assert entry["status"] == "unexercised_offline"
        assert entry["device_runtime_proven"] is False
        assert isinstance(entry["evidence_ref"], str) and entry["evidence_ref"]
        assert (ROOT / entry["evidence_ref"]).exists(), entry["evidence_ref"]
        assert not _LOCAL_HOME_RE.search(entry["reason"])
