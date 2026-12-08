"""Offline contract verification suite for UAD-E11-WP18-T01-ST02 (#862).

Verifies the owner-authorized read-only SNMPv3 MIB collector contract
(``docs/architecture/contracts/e11-18-network-snmp.md``) and parent T01
collector module (``collectors/network/snmp/e11_wp18_snmp_collector.py``, #841)
against all sibling ST01 synthetic fixtures and negative controls under
``tests/fixtures/uad/e11/network/snmp/`` (#861), as well as the parent fixture
bundle.

Package-specific invariant:
    Accept approved system and entity fields from configured devices;
    read-only scope, no sets/sweeps, no secret fields.

Enforces:
    - All ST01 fixture cases, ST01 expected outputs, ST01 negative controls,
      ST01 catalog boundary controls, and parent fixture cases/expected output
      against the real collector module.
    - Explicit separation of ``unknown`` (``unknown_oid``, ``unknown_object``,
      ``unknown_extension``, and explicit ``noSuchObject`` / ``noSuchInstance``
      / ``endOfMibView`` entries in ``unverified_objects`` without inference),
      ``denied`` / ``rejected`` / ``unauthorized`` (``unauthorized_endpoint``,
      ``unauthorized_oid``, ``insecure_transport``,
      ``insecure_security_level``, ``non_read_only_operation``,
      ``sweep_disallowed``, ``passive_discovery_violation``,
      ``secret_present``), ``timeout`` (``transport_timeout``), and
      ``malformed``.
    - Strict PostgreSQL three-collection isolation (``user_data``,
      ``hardware_catalog``, ``software_catalog``), v1 observation envelope
      conformance, SHA-256 raw payload lineage, and unit-identifier redaction.
    - Zero device-control commands and zero network I/O at runtime and via
      static AST inspection.
    - Explicit reporting of unexercised live-SNMPv3, physical hardware lab, and
      PostgreSQL persistence capabilities.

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
COLLECTOR_DIR = ROOT / "collectors" / "network" / "snmp"
MODULE_PATH = COLLECTOR_DIR / "e11_wp18_snmp_collector.py"
FIXTURES_DIR = ROOT / "tests" / "fixtures" / "uad" / "e11" / "network" / "snmp"

ST01_CASES_PATH = FIXTURES_DIR / "st01_cases.json"
ST01_EXPECTED_PATH = FIXTURES_DIR / "st01_expected_output.json"
ST01_NEGATIVES_PATH = FIXTURES_DIR / "st01_negative_controls.json"
PARENT_CASES_PATH = FIXTURES_DIR / "cases.json"
PARENT_EXPECTED_PATH = FIXTURES_DIR / "expected_baseline_output.json"

PARENT_TEST_PATH = (
    ROOT / "tests" / "contracts" / "test_e11_wp18_map_owner_authorized_read_only_s.py"
)
ST01_TEST_PATH = (
    ROOT / "tests" / "contracts" / "test_e11_wp18_st01_build_offline_fixtures_snmp_inte.py"
)

CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e11-18-network-snmp.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
OBS_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"
PLATFORM_MATRIX_PATH = ROOT / "project" / "platform-matrix.yaml"

COLLECTOR_MODULE_KEY = "uad_e11_wp18_st02_snmp_collector"

INVARIANT_STATEMENT = (
    "Accept approved system and entity fields from configured devices; "
    "read-only scope, no sets/sweeps, no secret fields."
)


def _load_module(module_key: str, path: Path) -> ModuleType:
    """Register per-WP sys.modules key BEFORE spec.loader.exec_module(mod)."""
    existing = sys.modules.get(module_key)
    if existing is not None and getattr(existing, "__file__", None) == str(path):
        return existing
    spec = importlib.util.spec_from_file_location(module_key, path)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot create module spec for {path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[module_key] = mod
    spec.loader.exec_module(mod)
    return mod


collector = _load_module(COLLECTOR_MODULE_KEY, MODULE_PATH)

COLLECTOR_VERSION = collector.COLLECTOR_VERSION
CONTRACT_ID = collector.CONTRACT_ID
DEFAULT_APPROVED_REQUEST_OIDS = collector.DEFAULT_APPROVED_REQUEST_OIDS
EXACT_APPROVED_OIDS = collector.EXACT_APPROVED_OIDS
FORBIDDEN_WRITE_OPERATIONS = collector.FORBIDDEN_WRITE_OPERATIONS
MAX_BOUNDED_OIDS_PER_REQUEST = collector.MAX_BOUNDED_OIDS_PER_REQUEST
MAX_BOUNDED_VARBINDS_PER_RESPONSE = collector.MAX_BOUNDED_VARBINDS_PER_RESPONSE
PASSIVE_CONTROL_KEYS = collector.PASSIVE_CONTROL_KEYS
PINNED_PLATFORM_MATRIX_STATUS = collector.PINNED_PLATFORM_MATRIX_STATUS
PREFIX_APPROVED_OIDS = collector.PREFIX_APPROVED_OIDS
READ_ONLY_OPERATIONS = collector.READ_ONLY_OPERATIONS
RFC_REFERENCES = collector.RFC_REFERENCES
SECRET_KEYS = collector.SECRET_KEYS
SNMP_EXCEPTION_VALUES = collector.SNMP_EXCEPTION_VALUES
SWEEP_AND_SCAN_KEYS = collector.SWEEP_AND_SCAN_KEYS
MockSnmpTransport = collector.MockSnmpTransport
SnmpContractError = collector.SnmpContractError
SnmpTimeoutError = collector.SnmpTimeoutError
classify_oid = collector.classify_oid
collect_snmp_observation = collector.collect_snmp_observation

COLLECTOR_SRC = MODULE_PATH.read_text(encoding="utf-8")
CONTRACT_DOC = CONTRACT_DOC_PATH.read_text(encoding="utf-8")
THREE_COLLECTIONS_DOC = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")

ST01_CASES_DOC: dict[str, Any] = json.loads(ST01_CASES_PATH.read_text(encoding="utf-8"))
ST01_EXPECTED_DOC: dict[str, Any] = json.loads(ST01_EXPECTED_PATH.read_text(encoding="utf-8"))
ST01_NEGATIVES_DOC: dict[str, Any] = json.loads(ST01_NEGATIVES_PATH.read_text(encoding="utf-8"))
PARENT_CASES_DOC: dict[str, Any] = json.loads(PARENT_CASES_PATH.read_text(encoding="utf-8"))
PARENT_EXPECTED_DOC: dict[str, Any] = json.loads(
    PARENT_EXPECTED_PATH.read_text(encoding="utf-8")
)
OBS_SCHEMA: dict[str, Any] = json.loads(OBS_SCHEMA_PATH.read_text(encoding="utf-8"))
PLATFORM_MATRIX_DOC: dict[str, Any] = json.loads(
    PLATFORM_MATRIX_PATH.read_text(encoding="utf-8")
)

# Disjoint error-code partition separating unknown vs denied vs timeout vs malformed.
DENIED_ERROR_CODES = frozenset(
    {
        "unauthorized_endpoint",
        "unauthorized_oid",
        "insecure_transport",
        "insecure_security_level",
        "non_read_only_operation",
        "sweep_disallowed",
        "passive_discovery_violation",
        "secret_present",
    }
)
UNKNOWN_ERROR_CODES = frozenset(
    {
        "unknown_oid",
        "unknown_object",
        "unknown_extension",
    }
)
TIMEOUT_ERROR_CODES = frozenset({"transport_timeout"})
MALFORMED_ERROR_CODES = frozenset(
    {
        "unsupported_schema_version",
        "invalid_type",
        "invalid_value",
        "invalid_uuid",
        "invalid_timestamp",
        "missing_field",
    }
)
ALL_COLLECTOR_ERROR_CODES = (
    DENIED_ERROR_CODES | UNKNOWN_ERROR_CODES | TIMEOUT_ERROR_CODES | MALFORMED_ERROR_CODES
)

ALLOWED_COLLECTOR_STDLIB_IMPORTS = frozenset(
    {
        "__future__",
        "dataclasses",
        "datetime",
        "hashlib",
        "json",
        "re",
        "typing",
        "uuid",
    }
)
FORBIDDEN_NETWORK_OR_CONTROL_MODULES = frozenset(
    {
        "aiohttp",
        "asyncio",
        "ctypes",
        "easysnmp",
        "http",
        "httpx",
        "netmiko",
        "os",
        "paramiko",
        "psycopg",
        "psycopg2",
        "pty",
        "pysnmp",
        "requests",
        "scapy",
        "shutil",
        "socket",
        "sqlite3",
        "ssl",
        "subprocess",
        "urllib",
    }
)
FORBIDDEN_CONTROL_OR_IO_CALLS = frozenset(
    {
        "Popen",
        "bind",
        "call",
        "check_call",
        "check_output",
        "connect",
        "create_connection",
        "eval",
        "exec",
        "listen",
        "popen",
        "run",
        "snmpset",
        "socket",
        "system",
        "urlopen",
    }
)
FORBIDDEN_CONTROL_TOKENS = (
    "pysnmp",
    "easysnmp",
    "netmiko",
    "paramiko",
    "scapy",
    "os.system",
    "http.client",
)

UNEXERCISED_CAPABILITIES: tuple[dict[str, Any], ...] = (
    {
        "id": "live-snmpv3-udp-transport-and-usm-crypto",
        "capability": "Live SNMPv3 UDP transport and USM authPriv (HMAC-SHA / AES) cryptographic exchange",
        "scope": "network_transport",
        "reason": (
            "Offline contract verification routes every query through an in-memory "
            "MockSnmpTransport with zero sockets, zero network I/O, and opaque credential_ref handles."
        ),
        "status": "unexercised_offline",
        "device_runtime_proven": False,
        "evidence_ref": "collectors/network/snmp/e11_wp18_snmp_collector.py",
    },
    {
        "id": "live-network-device-lab-hardware-evidence",
        "capability": "Physical switch/router SNMPv3 MIB response verification in isolated F3 lab",
        "scope": "platform_matrix_hardware",
        "reason": (
            "project/platform-matrix.yaml keeps Network devices at status not-yet-verified "
            "with evidence: null; synthetic RFC 5737 test-transport fixtures do not promote matrix status."
        ),
        "status": "unexercised_offline",
        "device_runtime_proven": False,
        "evidence_ref": "project/platform-matrix.yaml",
    },
    {
        "id": "live-postgres-three-collection-persistence",
        "capability": "Live PostgreSQL persistence and schema isolation across user_data, hardware_catalog, and software_catalog",
        "scope": "database_storage",
        "reason": (
            "Collector emits in-memory observation and catalog_projection dicts; "
            "SQL DDL, row-level security policies, and database writes are not executed offline."
        ),
        "status": "unexercised_offline",
        "device_runtime_proven": False,
        "evidence_ref": "docs/architecture/three-collections.md",
    },
    {
        "id": "downstream-catalog-matching-and-phase2-opt-in",
        "capability": "Downstream catalog_id / match_confidence resolution and separate Phase 2 compute opt-in",
        "scope": "downstream_enrichment",
        "reason": (
            "Passive read-only SNMPv3 collector always emits catalog_id=None, match_confidence=None, "
            "passive_only=True, read_only=True, and compute_opt_in_granted=False."
        ),
        "status": "unexercised_offline",
        "device_runtime_proven": False,
        "evidence_ref": "docs/architecture/contracts/e11-18-network-snmp.md",
    },
    {
        "id": "production-usm-credential-ref-vault-lifecycle",
        "capability": "KMS/vault resolution, scoping, and rotation of SNMPv3 authPriv credential_ref secrets",
        "scope": "key_management",
        "reason": (
            "Collector accepts only opaque credential_ref handles and rejects all raw secret keys; "
            "external USM secret storage and rotation are outside this collector boundary."
        ),
        "status": "unexercised_offline",
        "device_runtime_proven": False,
        "evidence_ref": "tests/fixtures/uad/e11/network/snmp/st01_cases.json",
    },
)

_UUID_RE = re.compile(r"^[\da-f]{8}-(?:[\da-f]{4}-){3}[\da-f]{12}$")
_UTC_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$")
_LOCAL_HOME_RE = re.compile(
    r"(?i)(?:/" + r"Users/[A-Za-z0-9._-]+/|/" + r"home/[A-Za-z0-9._-]+/|C:\\\\?" + r"Users\\\\?[A-Za-z0-9._-]+\\\\?)"
)
_PRIVATE_KEY_RE = re.compile(r"-----BEGIN " + r"[A-Z0-9 ]*PRIVATE KEY-----")


class _BuiltinTimeoutTransport:
    """Offline test transport raising stdlib TimeoutError to verify timeout handling."""

    def __init__(self) -> None:
        self.calls: list[dict[str, Any]] = []

    def fetch(self, request: dict[str, Any]) -> dict[str, Any]:
        self.calls.append(copy.deepcopy(request))
        raise TimeoutError(f"simulated stdlib timeout for {request.get('endpoint')}")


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


def _build_case_inputs(base_doc: dict[str, Any], case: dict[str, Any]) -> tuple[dict[str, Any], Any]:
    request = copy.deepcopy(base_doc["baseline_request"])
    for key, value in case.get("request_overrides", {}).items():
        request[key] = copy.deepcopy(value)
    for key, value in case.get("protocol_overrides", {}).items():
        request["protocol"][key] = copy.deepcopy(value)

    endpoint = request["endpoint"]
    mode = case["transport_mode"]
    if mode == "timeout_exception":
        transport: Any = MockSnmpTransport(
            canned_responses={},
            timeout_endpoints=frozenset({endpoint}),
        )
    elif mode == "builtin_timeout_exception":
        transport = _BuiltinTimeoutTransport()
    elif mode == "canned":
        if "transport_response" in case:
            canned = {endpoint: copy.deepcopy(case["transport_response"])}
        elif "baseline_transport_response" in base_doc:
            canned = {endpoint: copy.deepcopy(base_doc["baseline_transport_response"])}
        else:
            canned = {}
        transport = MockSnmpTransport(canned_responses=canned)
    else:
        raise AssertionError(f"unexpected transport_mode: {mode!r}")
    return request, transport


def _extract_error_codes_from_source(source: str) -> set[str]:
    tree = ast.parse(source)
    codes: set[str] = set()
    for node in ast.walk(tree):
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id == "_error"
            and node.args
            and isinstance(node.args[0], ast.Constant)
            and isinstance(node.args[0].value, str)
        ):
            codes.add(node.args[0].value)
    return codes


def _classify_error_code(code: str) -> str:
    if code in DENIED_ERROR_CODES:
        return "denied"
    if code in UNKNOWN_ERROR_CODES:
        return "unknown"
    if code in TIMEOUT_ERROR_CODES:
        return "timeout"
    if code in MALFORMED_ERROR_CODES:
        return "malformed"
    return "unclassified"


def _assert_observation_matches_v1_schema(obs: dict[str, Any], schema: dict[str, Any]) -> None:
    required = set(schema["required"])
    assert required <= set(obs), f"missing required v1 keys: {required - set(obs)}"
    assert set(obs) <= set(schema["properties"]), (
        f"unexpected v1 keys: {set(obs) - set(schema['properties'])}"
    )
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


def build_contract_verification_report() -> dict[str, Any]:
    """Execute all ST01 and parent fixture cases offline and produce a verification report."""
    case_summaries: list[dict[str, Any]] = []

    for case in ST01_CASES_DOC["cases"]:
        req, transport = _build_case_inputs(ST01_CASES_DOC, case)
        res = collect_snmp_observation(
            req,
            configured_devices=ST01_CASES_DOC["configured_devices"],
            transport=transport,
        )
        codes = [err["code"] for err in res["errors"]]
        case_summaries.append(
            {
                "bundle": "st01_cases",
                "id": case["id"],
                "category": case["category"],
                "valid": res["valid"],
                "status": res["status"],
                "transport_called": res["transport_called"],
                "error_codes": codes,
                "error_classes": [_classify_error_code(c) for c in codes],
                "unverified_count": len(res["unverified_objects"]),
            }
        )

    for case in ST01_NEGATIVES_DOC["cases"]:
        req, transport = _build_case_inputs(ST01_CASES_DOC, case)
        res = collect_snmp_observation(
            req,
            configured_devices=ST01_CASES_DOC["configured_devices"],
            transport=transport,
        )
        codes = [err["code"] for err in res["errors"]]
        case_summaries.append(
            {
                "bundle": "st01_negative_controls",
                "id": case["id"],
                "category": case["category"],
                "valid": res["valid"],
                "status": res["status"],
                "transport_called": res["transport_called"],
                "error_codes": codes,
                "error_classes": [_classify_error_code(c) for c in codes],
                "unverified_count": len(res["unverified_objects"]),
            }
        )

    for case in PARENT_CASES_DOC["cases"]:
        req, transport = _build_case_inputs(PARENT_CASES_DOC, case)
        res = collect_snmp_observation(
            req,
            configured_devices=PARENT_CASES_DOC["configured_devices"],
            transport=transport,
        )
        codes = [err["code"] for err in res["errors"]]
        case_summaries.append(
            {
                "bundle": "parent_cases",
                "id": case["name"],
                "category": case["category"],
                "valid": res["valid"],
                "status": res["status"],
                "transport_called": res["transport_called"],
                "error_codes": codes,
                "error_classes": [_classify_error_code(c) for c in codes],
                "unverified_count": len(res["unverified_objects"]),
            }
        )

    return {
        "issue": "UAD-E11-WP18-T01-ST02",
        "github_issue": 862,
        "contract": CONTRACT_ID,
        "invariant": INVARIANT_STATEMENT,
        "platform_matrix_status": PINNED_PLATFORM_MATRIX_STATUS,
        "cases_verified": len(case_summaries),
        "valid_cases": sum(1 for item in case_summaries if item["valid"]),
        "rejected_or_failed_cases": sum(1 for item in case_summaries if not item["valid"]),
        "catalog_boundary_controls_verified": len(
            ST01_NEGATIVES_DOC["catalog_boundary_controls"]
        ),
        "zero_network_io": True,
        "zero_device_control_commands": True,
        "error_class_partition": {
            "denied": sorted(DENIED_ERROR_CODES),
            "unknown": sorted(UNKNOWN_ERROR_CODES),
            "timeout": sorted(TIMEOUT_ERROR_CODES),
            "malformed": sorted(MALFORMED_ERROR_CODES),
        },
        "case_summaries": case_summaries,
        "unexercised_capabilities": list(UNEXERCISED_CAPABILITIES),
    }


def test_wp_specific_sys_modules_registration() -> None:
    assert COLLECTOR_MODULE_KEY in sys.modules
    assert sys.modules[COLLECTOR_MODULE_KEY] is collector
    assert collector.__name__ == COLLECTOR_MODULE_KEY
    assert getattr(collector, "__file__", None) == str(MODULE_PATH)


def test_deliverables_layout_and_synthetic_hygiene() -> None:
    for required in (
        MODULE_PATH,
        ST01_CASES_PATH,
        ST01_EXPECTED_PATH,
        ST01_NEGATIVES_PATH,
        PARENT_CASES_PATH,
        PARENT_EXPECTED_PATH,
        PARENT_TEST_PATH,
        ST01_TEST_PATH,
        CONTRACT_DOC_PATH,
        THREE_COLLECTIONS_PATH,
        OBS_SCHEMA_PATH,
        PLATFORM_MATRIX_PATH,
    ):
        assert required.exists(), f"missing required artifact: {required}"

    assert not (ROOT / "collectors" / "__init__.py").exists()
    assert not (ROOT / "collectors" / "network" / "__init__.py").exists()
    assert not (COLLECTOR_DIR / "__init__.py").exists()
    assert not (FIXTURES_DIR / "__init__.py").exists()
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (ROOT / "db").exists()

    for doc in (ST01_CASES_DOC, ST01_EXPECTED_DOC, ST01_NEGATIVES_DOC):
        assert doc["work_item"] == "UAD-E11-WP18-T01-ST01"
        assert doc["issue"] == 861
        assert doc["parent_work_item"] == "UAD-E11-WP18-T01"
        assert doc["parent_issue"] == 841
        assert doc["synthetic"] is True
        assert doc["contains_real_pii_or_serials"] is False

    assert PARENT_CASES_DOC["synthetic"] is True
    assert PARENT_EXPECTED_DOC["synthetic"] is True
    assert ST01_CASES_DOC["contract"] == CONTRACT_ID
    assert ST01_CASES_DOC["pinned_platform_matrix_status"] == PINNED_PLATFORM_MATRIX_STATUS

    st01_ids = [c["id"] for c in ST01_CASES_DOC["cases"]]
    neg_ids = [c["id"] for c in ST01_NEGATIVES_DOC["cases"]]
    cat_ids = [c["id"] for c in ST01_NEGATIVES_DOC["catalog_boundary_controls"]]
    assert len(st01_ids) == len(set(st01_ids))
    assert set(st01_ids) == set(ST01_EXPECTED_DOC["expected_by_case_id"])
    assert len(st01_ids + neg_ids + cat_ids) == len(set(st01_ids + neg_ids + cat_ids))

    parent_names = [c["name"] for c in PARENT_CASES_DOC["cases"]]
    assert len(parent_names) == len(set(parent_names))

    for path in (
        ST01_CASES_PATH,
        ST01_EXPECTED_PATH,
        ST01_NEGATIVES_PATH,
        PARENT_CASES_PATH,
        PARENT_EXPECTED_PATH,
        Path(__file__),
    ):
        text = path.read_text(encoding="utf-8")
        assert not _LOCAL_HOME_RE.search(text), str(path)
        assert not _PRIVATE_KEY_RE.search(text), str(path)
        assert not re.search(r"AKIA[0-9A-Z]{16}", text), str(path)
        assert not re.search(r"gh[pousr]_[A-Za-z0-9]{20,}", text), str(path)
        assert not re.search(r"AIza[0-9A-Za-z_-]{20,}", text), str(path)


def test_collector_ast_pure_stdlib_zero_network_and_zero_device_control() -> None:
    tree = ast.parse(COLLECTOR_SRC)
    imported_roots: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported_roots.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported_roots.add(node.module.split(".")[0])

    assert imported_roots <= ALLOWED_COLLECTOR_STDLIB_IMPORTS, (
        imported_roots - ALLOWED_COLLECTOR_STDLIB_IMPORTS
    )
    assert imported_roots.isdisjoint(FORBIDDEN_NETWORK_OR_CONTROL_MODULES), (
        imported_roots & FORBIDDEN_NETWORK_OR_CONTROL_MODULES
    )

    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name):
                assert node.func.id not in FORBIDDEN_CONTROL_OR_IO_CALLS, node.func.id
            elif isinstance(node.func, ast.Attribute):
                assert node.func.attr not in FORBIDDEN_CONTROL_OR_IO_CALLS, node.func.attr

    lowered = COLLECTOR_SRC.lower()
    for token in FORBIDDEN_CONTROL_TOKENS:
        assert token not in lowered, token


def test_contract_doc_rfc_oids_and_platform_matrix_alignment() -> None:
    assert "UAD-E11-WP18-T01-ST02" in CONTRACT_DOC
    assert PINNED_PLATFORM_MATRIX_STATUS in CONTRACT_DOC

    for url in RFC_REFERENCES.values():
        assert url in CONTRACT_DOC, url
    for oid in EXACT_APPROVED_OIDS:
        assert f"`{oid}`" in CONTRACT_DOC, oid
    for oid_prefix in PREFIX_APPROVED_OIDS:
        assert oid_prefix in CONTRACT_DOC, oid_prefix

    net_entry = next(
        p for p in PLATFORM_MATRIX_DOC["platforms"] if p["platform"] == "Network devices"
    )
    assert net_entry["status"] == "not-yet-verified"
    assert net_entry["evidence"] is None

    assert "user_data" in THREE_COLLECTIONS_DOC
    assert "hardware_catalog" in THREE_COLLECTIONS_DOC
    assert "software_catalog" in THREE_COLLECTIONS_DOC


@pytest.mark.parametrize(
    "case",
    ST01_CASES_DOC["cases"],
    ids=[c["id"] for c in ST01_CASES_DOC["cases"]],
)
def test_st01_cases_verified_against_collector_and_three_collections(
    case: dict[str, Any],
) -> None:
    assert case.get("synthetic") is True
    request, transport = _build_case_inputs(ST01_CASES_DOC, case)
    before_req = copy.deepcopy(request)
    result = collect_snmp_observation(
        request,
        configured_devices=ST01_CASES_DOC["configured_devices"],
        transport=transport,
    )
    assert request == before_req

    expect = case["expect"]
    assert result["valid"] is expect["valid"], f"{case['id']}: {result['errors']}"
    assert result["status"] == expect["status"], f"{case['id']}: {result}"
    assert result["contract"] == CONTRACT_ID
    assert result["schema_version"] == "1.0.0"
    assert result["collector_version"] == COLLECTOR_VERSION
    assert result["transport_called"] is expect["transport_called"]
    assert len(transport.calls) == (1 if expect["transport_called"] else 0)
    assert [err["code"] for err in result["errors"]] == expect["error_codes"]

    obs = result["observation"]
    proj = result["catalog_projection"]
    assert obs is not None and proj is not None
    _assert_observation_matches_v1_schema(obs, OBS_SCHEMA)

    assert obs["normalized_value"]["passive_only"] is True
    assert obs["normalized_value"]["read_only"] is True
    assert obs["normalized_value"]["compute_opt_in_granted"] is False
    assert obs["quality"]["state"] == expect["quality_state"]
    for reason in expect.get("reasons_must_include", []):
        assert reason in obs["quality"]["reasons"]
    if "unverified_oids" in expect:
        assert [u["oid"] for u in result["unverified_objects"]] == expect["unverified_oids"]

    expected_sha = hashlib.sha256(
        json.dumps(case["transport_response"], sort_keys=True, separators=(",", ":")).encode(
            "utf-8"
        )
    ).hexdigest()
    assert result["raw_lineage"]["raw_payload_sha256"] == expected_sha

    assert proj["hardware_catalog"]["admissible"] is expect["hardware_admissible"]
    assert proj["software_catalog"]["admissible"] is expect["software_admissible"]

    catalog_dump = json.dumps(
        {
            "hardware_catalog": proj["hardware_catalog"],
            "software_catalog": proj["software_catalog"],
        },
        sort_keys=True,
    )
    for sensitive in expect.get("catalog_must_not_contain", []):
        assert sensitive not in catalog_dump
    for req_id in (
        request["device_id"],
        request["source_id"],
        request["observation_id"],
        request["endpoint"],
    ):
        assert req_id not in catalog_dump


@pytest.mark.parametrize(
    "case_id",
    list(ST01_EXPECTED_DOC["expected_by_case_id"]),
)
def test_st01_expected_outputs_match_verbatim(case_id: str) -> None:
    cases_by_id = {c["id"]: c for c in ST01_CASES_DOC["cases"]}
    case = cases_by_id[case_id]
    request, transport = _build_case_inputs(ST01_CASES_DOC, case)
    result = collect_snmp_observation(
        request,
        configured_devices=ST01_CASES_DOC["configured_devices"],
        transport=transport,
    )
    assert result["valid"] is True
    actual = {
        "status": result["status"],
        "quality": result["observation"]["quality"],
        "normalized_value": result["observation"]["normalized_value"],
        "catalog_projection": result["catalog_projection"],
        "raw_lineage": result["raw_lineage"],
        "redacted_fields": result["redacted_fields"],
        "unverified_objects": result["unverified_objects"],
    }
    assert actual == ST01_EXPECTED_DOC["expected_by_case_id"][case_id]


@pytest.mark.parametrize(
    "case",
    ST01_NEGATIVES_DOC["cases"],
    ids=[c["id"] for c in ST01_NEGATIVES_DOC["cases"]],
)
def test_st01_negative_controls_fail_closed(case: dict[str, Any]) -> None:
    assert case.get("synthetic") is True
    request, transport = _build_case_inputs(ST01_CASES_DOC, case)
    before_req = copy.deepcopy(request)
    result = collect_snmp_observation(
        request,
        configured_devices=ST01_CASES_DOC["configured_devices"],
        transport=transport,
    )
    assert request == before_req

    expect = case["expect"]
    assert result["valid"] is expect["valid"], f"{case['id']}: {result}"
    assert result["status"] == expect["status"], f"{case['id']}: {result}"
    assert result["transport_called"] is expect["transport_called"]
    assert len(transport.calls) == (1 if expect["transport_called"] else 0)
    assert result["observation"] is None
    assert result["catalog_projection"] is None
    assert [err["code"] for err in result["errors"]] == expect["error_codes"], (
        f"{case['id']}: {result['errors']}"
    )

    dumped = json.dumps(result, sort_keys=True)
    for forbidden_val in expect.get("must_not_contain", []):
        assert forbidden_val not in dumped


@pytest.mark.parametrize(
    "control",
    ST01_NEGATIVES_DOC["catalog_boundary_controls"],
    ids=[c["id"] for c in ST01_NEGATIVES_DOC["catalog_boundary_controls"]],
)
def test_st01_catalog_boundary_controls_fail_closed(control: dict[str, Any]) -> None:
    assert control.get("synthetic") is True
    with pytest.raises(SnmpContractError):
        collector._assert_no_unit_identifiers(
            control["projection"],
            set(control["forbidden_values"]),
        )


@pytest.mark.parametrize(
    "case",
    PARENT_CASES_DOC["cases"],
    ids=[c["name"] for c in PARENT_CASES_DOC["cases"]],
)
def test_parent_fixture_cases_and_baseline_output_verified(case: dict[str, Any]) -> None:
    assert case.get("synthetic") is True
    request, transport = _build_case_inputs(PARENT_CASES_DOC, case)
    before_req = copy.deepcopy(request)
    res = collect_snmp_observation(
        request,
        configured_devices=PARENT_CASES_DOC["configured_devices"],
        transport=transport,
    )
    assert request == before_req

    expect = case["expect"]
    assert res["valid"] is expect["valid"], case["name"]
    assert res["status"] == expect["status"], case["name"]
    assert res["transport_called"] is expect["transport_called"], case["name"]
    assert len(transport.calls) == (1 if expect["transport_called"] else 0)
    assert [e["code"] for e in res["errors"]] == expect["error_codes"], case["name"]

    dumped = json.dumps(res, sort_keys=True)
    for forbidden_str in expect.get("must_not_contain", []):
        assert forbidden_str not in dumped

    if expect.get("check_baseline_expected_output"):
        assert res == PARENT_EXPECTED_DOC["expected_result"]


def test_package_invariant_accepts_approved_system_entity_and_defaults() -> None:
    request = copy.deepcopy(ST01_CASES_DOC["baseline_request"])
    del request["requested_oids"]
    transport = MockSnmpTransport(
        canned_responses={
            request["endpoint"]: copy.deepcopy(ST01_CASES_DOC["cases"][0]["transport_response"])
        }
    )
    res = collect_snmp_observation(
        request,
        configured_devices=ST01_CASES_DOC["configured_devices"],
        transport=transport,
    )
    assert res["valid"] is True
    assert transport.calls[0]["requested_oids"] == list(DEFAULT_APPROVED_REQUEST_OIDS)
    assert set(res["observation"]["normalized_value"]["system"]) == {
        "sys_descr",
        "sys_object_id",
        "sys_services",
    }
    assert "ent_physical_model_name" in res["observation"]["normalized_value"]["entity"]


@pytest.mark.parametrize("read_op", sorted(READ_ONLY_OPERATIONS))
def test_read_only_operations_accepted_with_zero_control_commands(read_op: str) -> None:
    request = copy.deepcopy(ST01_CASES_DOC["baseline_request"])
    request["protocol"]["operation"] = read_op
    transport = MockSnmpTransport(
        canned_responses={
            request["endpoint"]: copy.deepcopy(ST01_CASES_DOC["cases"][0]["transport_response"])
        }
    )
    res = collect_snmp_observation(
        request,
        configured_devices=ST01_CASES_DOC["configured_devices"],
        transport=transport,
    )
    assert res["valid"] is True
    assert res["observation"]["normalized_value"]["read_only"] is True
    assert res["observation"]["normalized_value"]["passive_only"] is True
    assert res["observation"]["normalized_value"]["compute_opt_in_granted"] is False
    assert res["observation"]["raw_value"]["protocol"]["operation"] == read_op


@pytest.mark.parametrize("write_op", sorted(FORBIDDEN_WRITE_OPERATIONS))
def test_zero_device_control_rejects_write_operations_before_transport(write_op: str) -> None:
    request = copy.deepcopy(ST01_CASES_DOC["baseline_request"])
    request["protocol"]["operation"] = write_op
    transport = MockSnmpTransport(canned_responses={})
    res = collect_snmp_observation(
        request,
        configured_devices=ST01_CASES_DOC["configured_devices"],
        transport=transport,
    )
    assert res["valid"] is False
    assert res["status"] == "rejected"
    assert res["transport_called"] is False
    assert [e["code"] for e in res["errors"]] == ["non_read_only_operation"]


@pytest.mark.parametrize("control_key", sorted(PASSIVE_CONTROL_KEYS))
def test_zero_device_control_rejects_passive_control_keys_before_transport(
    control_key: str,
) -> None:
    request = copy.deepcopy(ST01_CASES_DOC["baseline_request"])
    request[control_key] = True
    transport = MockSnmpTransport(canned_responses={})
    res = collect_snmp_observation(
        request,
        configured_devices=ST01_CASES_DOC["configured_devices"],
        transport=transport,
    )
    assert res["valid"] is False
    assert res["status"] == "rejected"
    assert res["transport_called"] is False
    assert any(e["code"] == "passive_discovery_violation" for e in res["errors"])


@pytest.mark.parametrize("sweep_key", sorted(SWEEP_AND_SCAN_KEYS))
def test_no_sweeps_rejects_all_scan_keys_and_oversized_batches(sweep_key: str) -> None:
    request = copy.deepcopy(ST01_CASES_DOC["baseline_request"])
    request[sweep_key] = ["198.51.100.0/24"]
    transport = MockSnmpTransport(canned_responses={})
    res = collect_snmp_observation(
        request,
        configured_devices=ST01_CASES_DOC["configured_devices"],
        transport=transport,
    )
    assert res["valid"] is False
    assert res["status"] == "rejected"
    assert res["transport_called"] is False
    assert any(e["code"] == "sweep_disallowed" for e in res["errors"])


@pytest.mark.parametrize(
    "bad_endpoint",
    [
        "198.51.100.0/24",
        "198.51.100.*",
        "198.51.100.1-198.51.100.254",
        "198.51.100.1,198.51.100.2",
        "*",
        "0.0.0.0",
        "255.255.255.255",
        "cidr-sweep.example.invalid:161",
    ],
)
def test_no_sweeps_rejects_sweep_endpoints_before_transport(bad_endpoint: str) -> None:
    request = copy.deepcopy(ST01_CASES_DOC["baseline_request"])
    request["endpoint"] = bad_endpoint
    transport = MockSnmpTransport(canned_responses={})
    res = collect_snmp_observation(
        request,
        configured_devices=ST01_CASES_DOC["configured_devices"],
        transport=transport,
    )
    assert res["valid"] is False
    assert res["status"] == "rejected"
    assert res["transport_called"] is False
    assert any(e["code"] == "sweep_disallowed" for e in res["errors"])


def test_bounded_oid_and_varbind_limits_prevent_sweeps() -> None:
    too_many_oids = copy.deepcopy(ST01_CASES_DOC["baseline_request"])
    too_many_oids["requested_oids"] = ["1.3.6.1.2.1.1.1.0"] * (MAX_BOUNDED_OIDS_PER_REQUEST + 1)
    res_oids = collect_snmp_observation(
        too_many_oids,
        configured_devices=ST01_CASES_DOC["configured_devices"],
        transport=MockSnmpTransport(canned_responses={}),
    )
    assert res_oids["valid"] is False
    assert res_oids["status"] == "rejected"
    assert res_oids["transport_called"] is False
    assert [e["code"] for e in res_oids["errors"]] == ["sweep_disallowed"]

    req = copy.deepcopy(ST01_CASES_DOC["baseline_request"])
    oversized_resp = {
        "status": "ok",
        "security_level": "authPriv",
        "varbinds": [
            {"oid": "1.3.6.1.2.1.1.1.0", "value": "x"}
            for _ in range(MAX_BOUNDED_VARBINDS_PER_RESPONSE + 1)
        ],
    }
    res_vb = collect_snmp_observation(
        req,
        configured_devices=ST01_CASES_DOC["configured_devices"],
        transport=MockSnmpTransport(canned_responses={req["endpoint"]: oversized_resp}),
    )
    assert res_vb["valid"] is False
    assert res_vb["status"] == "rejected"
    assert res_vb["transport_called"] is True
    assert [e["code"] for e in res_vb["errors"]] == ["sweep_disallowed"]


@pytest.mark.parametrize("secret_key", sorted(SECRET_KEYS))
def test_no_secret_fields_in_request_config_or_response(secret_key: str) -> None:
    sentinel = f"synthetic-example-test-st02-{secret_key}-marker"
    req = copy.deepcopy(ST01_CASES_DOC["baseline_request"])
    req["protocol"][secret_key] = sentinel
    res_req = collect_snmp_observation(
        req,
        configured_devices=ST01_CASES_DOC["configured_devices"],
        transport=MockSnmpTransport(canned_responses={}),
    )
    assert res_req["valid"] is False
    assert res_req["status"] == "rejected"
    assert res_req["transport_called"] is False
    assert any(e["code"] == "secret_present" for e in res_req["errors"])
    assert sentinel not in json.dumps(res_req, sort_keys=True)

    devices = copy.deepcopy(ST01_CASES_DOC["configured_devices"])
    devices[0][secret_key] = sentinel
    res_cfg = collect_snmp_observation(
        copy.deepcopy(ST01_CASES_DOC["baseline_request"]),
        configured_devices=devices,
        transport=MockSnmpTransport(canned_responses={}),
    )
    assert res_cfg["valid"] is False
    assert res_cfg["status"] == "rejected"
    assert res_cfg["transport_called"] is False
    assert any(e["code"] == "secret_present" for e in res_cfg["errors"])
    assert sentinel not in json.dumps(res_cfg, sort_keys=True)

    resp_req = copy.deepcopy(ST01_CASES_DOC["baseline_request"])
    bad_resp = {
        "status": "ok",
        "security_level": "authPriv",
        secret_key: sentinel,
        "varbinds": [{"oid": "1.3.6.1.2.1.1.1.0", "value": "Synthetic Switch"}],
    }
    res_resp = collect_snmp_observation(
        resp_req,
        configured_devices=ST01_CASES_DOC["configured_devices"],
        transport=MockSnmpTransport(canned_responses={resp_req["endpoint"]: bad_resp}),
    )
    assert res_resp["valid"] is False
    assert res_resp["status"] == "rejected"
    assert res_resp["transport_called"] is True
    assert any(e["code"] == "secret_present" for e in res_resp["errors"])
    assert sentinel not in json.dumps(res_resp, sort_keys=True)


def test_oid_prefix_dot_boundary_and_exception_vocabulary() -> None:
    assert classify_oid("1.3.6.1.2.1.25.3.2.1.3")["catalog_target"] == "hardware_catalog"
    assert classify_oid("1.3.6.1.2.1.25.6.3.1.2")["catalog_target"] == "software_catalog"
    assert classify_oid("1.3.6.1.2.1.47.31.1.1.1.11")["scope"] == "user_data_only"
    assert classify_oid("1.3.6.1.2.1.47.31.1.1.1.2")["catalog_target"] == "hardware_catalog"
    assert classify_oid("1.3.6.1.2.1.25.30") is None
    assert classify_oid("1.3.6.1.2.1.47.310.1") is None
    assert classify_oid("1.3.6.1.4.1.99999.862.1") is None
    assert SNMP_EXCEPTION_VALUES == frozenset({"noSuchObject", "noSuchInstance", "endOfMibView"})


def test_explicit_unknown_denied_timeout_and_malformed_separation() -> None:
    assert DENIED_ERROR_CODES.isdisjoint(UNKNOWN_ERROR_CODES)
    assert DENIED_ERROR_CODES.isdisjoint(TIMEOUT_ERROR_CODES)
    assert DENIED_ERROR_CODES.isdisjoint(MALFORMED_ERROR_CODES)
    assert UNKNOWN_ERROR_CODES.isdisjoint(TIMEOUT_ERROR_CODES)
    assert UNKNOWN_ERROR_CODES.isdisjoint(MALFORMED_ERROR_CODES)
    assert TIMEOUT_ERROR_CODES.isdisjoint(MALFORMED_ERROR_CODES)

    emitted = _extract_error_codes_from_source(COLLECTOR_SRC)
    assert emitted == ALL_COLLECTOR_ERROR_CODES

    # Combined negative input with both denied (insecure_transport + unauthorized_endpoint)
    # and unknown (unknown_oid + unknown_extension) conditions must surface all distinctly.
    combined = copy.deepcopy(ST01_CASES_DOC["baseline_request"])
    combined["protocol"]["version"] = 2
    combined["endpoint"] = "203.0.113.250:161"
    combined["requested_oids"] = ["1.3.6.1.2.1.1.1.0", "1.3.6.1.4.1.99999.862.0"]
    combined["unexpected_meta"] = "explicitly-rejected"
    res = collect_snmp_observation(
        combined,
        configured_devices=ST01_CASES_DOC["configured_devices"],
        transport=MockSnmpTransport(canned_responses={}),
    )
    assert res["valid"] is False
    assert res["transport_called"] is False
    codes = {err["code"] for err in res["errors"]}
    assert codes & DENIED_ERROR_CODES == {"insecure_transport", "unauthorized_endpoint"}
    assert codes & UNKNOWN_ERROR_CODES == {"unknown_oid", "unknown_extension"}

    # Partial SNMP exception response preserves unknown objects explicitly without fabrication.
    partial_case = next(
        c for c in ST01_CASES_DOC["cases"] if c["id"] == "st01-walk-partial-snmp-exceptions"
    )
    partial_req, partial_transport = _build_case_inputs(ST01_CASES_DOC, partial_case)
    partial_res = collect_snmp_observation(
        partial_req,
        configured_devices=ST01_CASES_DOC["configured_devices"],
        transport=partial_transport,
    )
    assert partial_res["valid"] is True
    assert partial_res["status"] == "partial"
    assert partial_res["observation"]["quality"]["state"] == "partial"
    assert "unknown_object_partial" in partial_res["observation"]["quality"]["reasons"]
    assert [u["reason"] for u in partial_res["unverified_objects"]] == [
        "noSuchObject",
        "noSuchInstance",
        "endOfMibView",
    ]
    assert "ent_physical_model_name" not in partial_res["observation"]["normalized_value"]["entity"]
    assert "ent_physical_firmware_rev" not in partial_res["observation"]["normalized_value"]["entity"]
    assert partial_res["observation"]["normalized_value"]["unit_identifiers"] == {}


def test_mock_transport_self_enforces_boundaries() -> None:
    transport = MockSnmpTransport(canned_responses={})
    assert (
        transport.fetch(
            {
                "endpoint": "198.51.100.10:161",
                "protocol": {"version": 3, "security_level": "authPriv", "operation": "set"},
            }
        )["error_code"]
        == "non_read_only_operation"
    )
    assert (
        transport.fetch(
            {
                "endpoint": "198.51.100.10:161",
                "protocol": {"version": 2, "security_level": "authPriv", "operation": "get"},
            }
        )["error_code"]
        == "insecure_transport"
    )
    assert (
        transport.fetch(
            {
                "endpoint": "198.51.100.99:161",
                "protocol": {"version": 3, "security_level": "authPriv", "operation": "get"},
            }
        )["error_code"]
        == "unauthorized_endpoint"
    )


def test_explicit_unexercised_capabilities_and_verification_report() -> None:
    report = build_contract_verification_report()

    assert report["issue"] == "UAD-E11-WP18-T01-ST02"
    assert report["github_issue"] == 862
    assert report["contract"] == CONTRACT_ID
    assert report["invariant"] == INVARIANT_STATEMENT
    assert report["platform_matrix_status"] == "not-yet-verified"
    assert report["zero_network_io"] is True
    assert report["zero_device_control_commands"] is True

    expected_total = (
        len(ST01_CASES_DOC["cases"])
        + len(ST01_NEGATIVES_DOC["cases"])
        + len(PARENT_CASES_DOC["cases"])
    )
    assert report["cases_verified"] == expected_total
    assert report["valid_cases"] == len(ST01_CASES_DOC["cases"]) + sum(
        1 for c in PARENT_CASES_DOC["cases"] if c["expect"]["valid"]
    )
    assert report["rejected_or_failed_cases"] == len(ST01_NEGATIVES_DOC["cases"]) + sum(
        1 for c in PARENT_CASES_DOC["cases"] if not c["expect"]["valid"]
    )
    assert report["catalog_boundary_controls_verified"] == len(
        ST01_NEGATIVES_DOC["catalog_boundary_controls"]
    )

    for summary in report["case_summaries"]:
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
        assert entry["status"] == "unexercised_offline"
        assert entry["device_runtime_proven"] is False
        assert entry["id"] not in seen_ids
        seen_ids.add(entry["id"])
        assert (ROOT / entry["evidence_ref"]).exists(), entry["evidence_ref"]
        assert not _LOCAL_HOME_RE.search(entry["reason"])
