"""Offline contract tests for UAD-E11-WP18-T01 (#841).

Verifies owner-authorized read-only SNMPv3 MIB observation mapping over an
offline test transport against:
- ``collectors/network/snmp/e11_wp18_snmp_collector.py``
- ``docs/architecture/contracts/e11-18-network-snmp.md``
- ``tests/fixtures/uad/e11/network/snmp/cases.json``
- ``tests/fixtures/uad/e11/network/snmp/expected_baseline_output.json``

Covers mocked transport success, partial/full unknown objects, timeout,
unauthorized endpoints, zero sweeps, zero SET/write operations, zero secret
fields, and PostgreSQL three-collection separation. Python 3.12+ stdlib +
pytest only; 100% offline.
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
COLLECTOR_DIR = ROOT / "collectors" / "network" / "snmp"
MODULE_PATH = COLLECTOR_DIR / "e11_wp18_snmp_collector.py"
FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e11" / "network" / "snmp"
CASES_PATH = FIXTURE_DIR / "cases.json"
EXPECTED_OUTPUT_PATH = FIXTURE_DIR / "expected_baseline_output.json"
CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e11-18-network-snmp.md"
OBS_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"
PLATFORM_MATRIX_PATH = ROOT / "project" / "platform-matrix.yaml"

_SPEC = importlib.util.spec_from_file_location("e11_wp18_snmp_collector", MODULE_PATH)
assert _SPEC is not None and _SPEC.loader is not None
_MOD = importlib.util.module_from_spec(_SPEC)
sys.modules[_SPEC.name] = _MOD
_SPEC.loader.exec_module(_MOD)

COLLECTOR_VERSION = _MOD.COLLECTOR_VERSION
CONTRACT_ID = _MOD.CONTRACT_ID
EXACT_APPROVED_OIDS = _MOD.EXACT_APPROVED_OIDS
FORBIDDEN_WRITE_OPERATIONS = _MOD.FORBIDDEN_WRITE_OPERATIONS
MAX_BOUNDED_OIDS_PER_REQUEST = _MOD.MAX_BOUNDED_OIDS_PER_REQUEST
MAX_BOUNDED_VARBINDS_PER_RESPONSE = _MOD.MAX_BOUNDED_VARBINDS_PER_RESPONSE
PASSIVE_CONTROL_KEYS = _MOD.PASSIVE_CONTROL_KEYS
PINNED_PLATFORM_MATRIX_STATUS = _MOD.PINNED_PLATFORM_MATRIX_STATUS
PREFIX_APPROVED_OIDS = _MOD.PREFIX_APPROVED_OIDS
READ_ONLY_OPERATIONS = _MOD.READ_ONLY_OPERATIONS
RFC_REFERENCES = _MOD.RFC_REFERENCES
SECRET_KEYS = _MOD.SECRET_KEYS
SWEEP_AND_SCAN_KEYS = _MOD.SWEEP_AND_SCAN_KEYS
MockSnmpTransport = _MOD.MockSnmpTransport
SnmpContractError = _MOD.SnmpContractError
SnmpTimeoutError = _MOD.SnmpTimeoutError
classify_oid = _MOD.classify_oid
collect_snmp_observation = _MOD.collect_snmp_observation

_UUID_RE = re.compile(r"^[\da-f]{8}-(?:[\da-f]{4}-){3}[\da-f]{12}$")


def _load_json(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


_CASES_DOC = _load_json(CASES_PATH)
_EXPECTED_DOC = _load_json(EXPECTED_OUTPUT_PATH)
_OBS_SCHEMA = _load_json(OBS_SCHEMA_PATH)


def _assert_observation_matches_v1_schema(obs: dict[str, Any], schema: dict[str, Any]) -> None:
    required = set(schema["required"])
    assert required <= set(obs)
    assert set(obs) <= set(schema["properties"])
    for uuid_field in ("source_id", "device_id", "observation_id"):
        assert isinstance(obs[uuid_field], str)
        assert _UUID_RE.fullmatch(obs[uuid_field]), uuid_field
    assert 1 <= len(obs["source_record_id"]) <= 256
    assert obs["schema_version"] == "1.0.0"
    assert isinstance(obs["collector_version"], str) and obs["collector_version"]
    assert obs["catalog_id"] is None
    assert obs["match_confidence"] is None
    quality = obs["quality"]
    assert set(quality) <= {"state", "reasons"}
    assert quality["state"] in ("observed", "partial", "unknown", "conflicting")
    assert isinstance(quality["reasons"], list)


def _build_case_inputs(case: dict[str, Any]) -> tuple[dict[str, Any], MockSnmpTransport]:
    request = copy.deepcopy(_CASES_DOC["baseline_request"])
    for key, value in case.get("request_overrides", {}).items():
        request[key] = copy.deepcopy(value)
    for key, value in case.get("protocol_overrides", {}).items():
        request["protocol"][key] = copy.deepcopy(value)

    endpoint = request["endpoint"]
    if case["transport_mode"] == "timeout_exception":
        transport = MockSnmpTransport(
            canned_responses={},
            timeout_endpoints=frozenset({endpoint}),
        )
    else:
        resp = copy.deepcopy(
            case.get("transport_response", _CASES_DOC["baseline_transport_response"])
        )
        transport = MockSnmpTransport(canned_responses={endpoint: resp})
    return request, transport


@pytest.fixture
def offline_guard(monkeypatch: pytest.MonkeyPatch) -> None:
    """Fail closed if any network socket or subprocess is invoked."""

    def _blocked(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError(f"forbidden network/subprocess call: {args!r}")

    monkeypatch.setattr(socket, "socket", _blocked)
    monkeypatch.setattr(socket, "create_connection", _blocked)
    for attr in ("run", "Popen", "call", "check_call", "check_output"):
        monkeypatch.setattr(subprocess, attr, _blocked)


def test_layout_no_init_py_and_zero_network_imports() -> None:
    assert MODULE_PATH.is_file()
    assert CASES_PATH.is_file()
    assert EXPECTED_OUTPUT_PATH.is_file()
    assert CONTRACT_DOC_PATH.is_file()

    assert not (ROOT / "collectors" / "__init__.py").exists()
    assert not (ROOT / "collectors" / "network" / "__init__.py").exists()
    assert not (COLLECTOR_DIR / "__init__.py").exists()
    assert not (FIXTURE_DIR / "__init__.py").exists()
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (ROOT / "db").exists()

    tree = ast.parse(MODULE_PATH.read_text(encoding="utf-8"))
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module.split(".")[0])

    forbidden = {"socket", "urllib", "http", "subprocess", "requests", "httpx", "ssl", "asyncio"}
    assert imported.isdisjoint(forbidden), imported & forbidden


def test_contract_doc_and_platform_matrix_align() -> None:
    doc_text = CONTRACT_DOC_PATH.read_text(encoding="utf-8")
    assert "UAD-E11-WP18-T01" in doc_text
    assert PINNED_PLATFORM_MATRIX_STATUS in doc_text
    for url in RFC_REFERENCES.values():
        assert url in doc_text, url
    for oid in EXACT_APPROVED_OIDS:
        assert f"`{oid}`" in doc_text, oid
    for oid_prefix in PREFIX_APPROVED_OIDS:
        assert oid_prefix in doc_text, oid_prefix

    matrix = _load_json(PLATFORM_MATRIX_PATH)
    net_entry = next(p for p in matrix["platforms"] if p["platform"] == "Network devices")
    assert net_entry["status"] == "not-yet-verified"
    assert net_entry["evidence"] is None


def test_fixture_bundle_metadata_and_categories() -> None:
    assert _CASES_DOC["synthetic"] is True
    assert _EXPECTED_DOC["synthetic"] is True
    assert _CASES_DOC["contract"] == CONTRACT_ID
    assert _CASES_DOC["work_item"] == "UAD-E11-WP18-T01-ST01"
    assert _CASES_DOC["parent_work_item"] == "UAD-E11-WP18-T01"

    categories = {case["category"] for case in _CASES_DOC["cases"]}
    assert {
        "mocked_transport_success",
        "timeout",
        "unknown_object",
        "unauthorized_endpoint",
        "read_only_and_sweep_controls",
        "secret_controls",
    } <= categories

    names = [case["name"] for case in _CASES_DOC["cases"]]
    assert len(names) == len(set(names)), "fixture case names must be unique"
    for case in _CASES_DOC["cases"]:
        assert case.get("synthetic") is True, case["name"]

    raw_fixtures = CASES_PATH.read_text(encoding="utf-8")
    assert "BEGIN " not in raw_fixtures
    assert not re.search(r"AKIA[0-9A-Z]{16}", raw_fixtures)
    assert not re.search(r"gh[pousr]_[A-Za-z0-9]{20,}", raw_fixtures)


def test_baseline_expected_output_and_three_collection_separation(
    offline_guard: None,
) -> None:
    request = copy.deepcopy(_CASES_DOC["baseline_request"])
    transport = MockSnmpTransport(
        canned_responses={
            request["endpoint"]: copy.deepcopy(_CASES_DOC["baseline_transport_response"])
        }
    )
    result = collect_snmp_observation(
        request,
        configured_devices=_CASES_DOC["configured_devices"],
        transport=transport,
    )
    assert result == _EXPECTED_DOC["expected_result"]
    assert result["collector_version"] == COLLECTOR_VERSION
    assert len(transport.calls or []) == 1

    obs = result["observation"]
    _assert_observation_matches_v1_schema(obs, _OBS_SCHEMA)
    assert obs["normalized_value"]["passive_only"] is True
    assert obs["normalized_value"]["read_only"] is True
    assert obs["normalized_value"]["compute_opt_in_granted"] is False

    proj = result["catalog_projection"]
    assert proj["hardware_catalog"]["admissible"] is True
    assert proj["software_catalog"]["admissible"] is True

    catalog_dump = json.dumps(
        {
            "hardware_catalog": proj["hardware_catalog"],
            "software_catalog": proj["software_catalog"],
        },
        sort_keys=True,
    )
    for sensitive in (
        "SYNTH-SN-EXAMPLE-84101",
        "02:00:00:00:08:41",
        "synth-edge-sw-01.example.invalid",
        request["endpoint"],
        request["device_id"],
        request["source_id"],
        request["observation_id"],
    ):
        assert sensitive not in catalog_dump


@pytest.mark.parametrize(
    "case",
    _CASES_DOC["cases"],
    ids=[case["name"] for case in _CASES_DOC["cases"]],
)
def test_fixture_case_matches_expected_outcome(
    case: dict[str, Any], offline_guard: None
) -> None:
    request, transport = _build_case_inputs(case)
    before_req = copy.deepcopy(request)
    result = collect_snmp_observation(
        request,
        configured_devices=_CASES_DOC["configured_devices"],
        transport=transport,
    )
    assert request == before_req

    expect = case["expect"]
    assert result["valid"] is expect["valid"], f"{case['name']}: {result['errors']}"
    assert result["status"] == expect["status"], f"{case['name']}: {result}"
    assert result["transport_called"] is expect["transport_called"]
    assert len(transport.calls or []) == (1 if expect["transport_called"] else 0)

    actual_codes = [err["code"] for err in result["errors"]]
    assert actual_codes == expect["error_codes"], f"{case['name']}: {result['errors']}"

    dumped = json.dumps(result, sort_keys=True)
    for forbidden_str in expect.get("must_not_contain", []):
        assert forbidden_str not in dumped

    if expect["valid"]:
        obs = result["observation"]
        assert obs is not None
        _assert_observation_matches_v1_schema(obs, _OBS_SCHEMA)
        assert obs["quality"]["state"] == expect["quality_state"]
        for reason in expect.get("reasons_must_include", []):
            assert reason in obs["quality"]["reasons"]
        if "unverified_oids" in expect:
            actual_unverified = [u["oid"] for u in result["unverified_objects"]]
            assert actual_unverified == expect["unverified_oids"]
        catalog_dump = json.dumps(
            {
                "hardware_catalog": result["catalog_projection"]["hardware_catalog"],
                "software_catalog": result["catalog_projection"]["software_catalog"],
            },
            sort_keys=True,
        )
        for sensitive in expect.get("catalog_must_not_contain", []):
            assert sensitive not in catalog_dump
    else:
        assert result["observation"] is None
        assert result["catalog_projection"] is None


@pytest.mark.parametrize("operation", sorted(READ_ONLY_OPERATIONS))
def test_all_read_only_operations_succeed_on_authorized_device(
    operation: str, offline_guard: None
) -> None:
    request = copy.deepcopy(_CASES_DOC["baseline_request"])
    request["protocol"]["operation"] = operation
    transport = MockSnmpTransport(
        canned_responses={
            request["endpoint"]: copy.deepcopy(_CASES_DOC["baseline_transport_response"])
        }
    )
    res = collect_snmp_observation(
        request,
        configured_devices=_CASES_DOC["configured_devices"],
        transport=transport,
    )
    assert res["valid"] is True
    assert res["observation"]["raw_value"]["protocol"]["operation"] == operation


@pytest.mark.parametrize("operation", sorted(FORBIDDEN_WRITE_OPERATIONS))
def test_all_write_operations_fail_closed_before_transport(
    operation: str, offline_guard: None
) -> None:
    request = copy.deepcopy(_CASES_DOC["baseline_request"])
    request["protocol"]["operation"] = operation
    transport = MockSnmpTransport(canned_responses={})
    res = collect_snmp_observation(
        request,
        configured_devices=_CASES_DOC["configured_devices"],
        transport=transport,
    )
    assert res["valid"] is False
    assert res["status"] == "rejected"
    assert res["transport_called"] is False
    assert res["errors"][0]["code"] == "non_read_only_operation"


@pytest.mark.parametrize(
    "bad_endpoint",
    [
        "192.0.2.0/24",
        "192.0.2.*",
        "192.0.2.1-192.0.2.20",
        "192.0.2.1,192.0.2.2",
        "*",
        "0.0.0.0",
        "255.255.255.255",
        "sweep-subnet.example.invalid:161",
    ],
)
def test_sweep_endpoints_fail_closed_before_transport(
    bad_endpoint: str, offline_guard: None
) -> None:
    request = copy.deepcopy(_CASES_DOC["baseline_request"])
    request["endpoint"] = bad_endpoint
    transport = MockSnmpTransport(canned_responses={})
    res = collect_snmp_observation(
        request,
        configured_devices=_CASES_DOC["configured_devices"],
        transport=transport,
    )
    assert res["valid"] is False
    assert res["transport_called"] is False
    assert any(e["code"] == "sweep_disallowed" for e in res["errors"])


@pytest.mark.parametrize("sweep_key", sorted(SWEEP_AND_SCAN_KEYS))
def test_sweep_keys_fail_closed_before_transport(
    sweep_key: str, offline_guard: None
) -> None:
    request = copy.deepcopy(_CASES_DOC["baseline_request"])
    request[sweep_key] = ["192.0.2.0/24"]
    transport = MockSnmpTransport(canned_responses={})
    res = collect_snmp_observation(
        request,
        configured_devices=_CASES_DOC["configured_devices"],
        transport=transport,
    )
    assert res["valid"] is False
    assert res["status"] == "rejected"
    assert res["transport_called"] is False
    assert any(e["code"] == "sweep_disallowed" for e in res["errors"])


@pytest.mark.parametrize("control_key", sorted(PASSIVE_CONTROL_KEYS))
def test_passive_control_keys_fail_closed_before_transport(
    control_key: str, offline_guard: None
) -> None:
    request = copy.deepcopy(_CASES_DOC["baseline_request"])
    request[control_key] = True
    transport = MockSnmpTransport(canned_responses={})
    res = collect_snmp_observation(
        request,
        configured_devices=_CASES_DOC["configured_devices"],
        transport=transport,
    )
    assert res["valid"] is False
    assert res["status"] == "rejected"
    assert res["transport_called"] is False
    assert any(e["code"] == "passive_discovery_violation" for e in res["errors"])


@pytest.mark.parametrize("secret_key", sorted(SECRET_KEYS))
def test_secret_keys_fail_closed_and_never_echoed_anywhere(
    secret_key: str, offline_guard: None
) -> None:
    secret_marker = "synthetic-example-test-secret-marker-999"
    request = copy.deepcopy(_CASES_DOC["baseline_request"])
    request["protocol"][secret_key] = secret_marker
    transport = MockSnmpTransport(canned_responses={})
    res = collect_snmp_observation(
        request,
        configured_devices=_CASES_DOC["configured_devices"],
        transport=transport,
    )
    assert res["valid"] is False
    assert res["status"] == "rejected"
    assert res["transport_called"] is False
    assert any(e["code"] == "secret_present" for e in res["errors"])
    assert secret_marker not in json.dumps(res, sort_keys=True)


def test_snmp_version_and_security_level_boundaries(offline_guard: None) -> None:
    for bad_version in (1, 2, "2c"):
        req = copy.deepcopy(_CASES_DOC["baseline_request"])
        req["protocol"]["version"] = bad_version
        res = collect_snmp_observation(
            req,
            configured_devices=_CASES_DOC["configured_devices"],
            transport=MockSnmpTransport(canned_responses={}),
        )
        assert res["valid"] is False
        assert res["transport_called"] is False
        assert any(e["code"] == "insecure_transport" for e in res["errors"])

    for bad_sec in ("noAuthNoPriv", "authNoPriv", "none"):
        req = copy.deepcopy(_CASES_DOC["baseline_request"])
        req["protocol"]["security_level"] = bad_sec
        res = collect_snmp_observation(
            req,
            configured_devices=_CASES_DOC["configured_devices"],
            transport=MockSnmpTransport(canned_responses={}),
        )
        assert res["valid"] is False
        assert res["transport_called"] is False
        assert any(e["code"] == "insecure_security_level" for e in res["errors"])

    # Transport security downgrade response fails closed.
    req = copy.deepcopy(_CASES_DOC["baseline_request"])
    downgraded = copy.deepcopy(_CASES_DOC["baseline_transport_response"])
    downgraded["security_level"] = "authNoPriv"
    res = collect_snmp_observation(
        req,
        configured_devices=_CASES_DOC["configured_devices"],
        transport=MockSnmpTransport(canned_responses={req["endpoint"]: downgraded}),
    )
    assert res["valid"] is False
    assert res["transport_called"] is True
    assert res["errors"][0]["code"] == "insecure_security_level"


def test_per_device_oid_allowlist_and_identity_binding(offline_guard: None) -> None:
    devices = copy.deepcopy(_CASES_DOC["configured_devices"])
    devices[0]["allowed_oids"] = ["1.3.6.1.2.1.1.1.0"]

    req = copy.deepcopy(_CASES_DOC["baseline_request"])
    req["requested_oids"] = ["1.3.6.1.2.1.1.1.0", "1.3.6.1.2.1.1.2.0"]
    res = collect_snmp_observation(
        req,
        configured_devices=devices,
        transport=MockSnmpTransport(canned_responses={}),
    )
    assert res["valid"] is False
    assert res["status"] == "unauthorized"
    assert res["transport_called"] is False
    assert res["errors"][0]["code"] == "unauthorized_oid"

    # Mismatched device_id fails authorization pre-transport.
    req_bad_dev = copy.deepcopy(_CASES_DOC["baseline_request"])
    req_bad_dev["device_id"] = "99999999-9999-4999-8999-999999999999"
    res_dev = collect_snmp_observation(
        req_bad_dev,
        configured_devices=_CASES_DOC["configured_devices"],
        transport=MockSnmpTransport(canned_responses={}),
    )
    assert res_dev["valid"] is False
    assert res_dev["status"] == "unauthorized"
    assert res_dev["transport_called"] is False


def test_oid_allowlist_classification_and_pii_redaction(offline_guard: None) -> None:
    assert classify_oid("1.3.6.1.2.1.1.1.0")["catalog_target"] == "hardware_catalog"
    assert classify_oid("1.3.6.1.2.1.1.4.0")["scope"] == "user_data_only"
    assert classify_oid("1.3.6.1.2.1.1.5.0")["scope"] == "user_data_only"
    assert classify_oid("1.3.6.1.2.1.1.6.0")["scope"] == "user_data_only"
    assert classify_oid("1.3.6.1.2.1.47.1.1.1.9.1")["catalog_target"] == "software_catalog"
    assert classify_oid("1.3.6.1.2.1.47.1.1.1.11.4")["scope"] == "user_data_only"
    assert classify_oid("1.3.6.1.2.1.47.1.1.1.14.1")["scope"] == "user_data_only"
    assert classify_oid("1.3.6.1.2.1.47.1.1.1.15.1")["scope"] == "user_data_only"
    assert classify_oid("1.3.6.1.2.1.47.31.1.1.1.11")["scope"] == "user_data_only"
    assert classify_oid("1.3.6.1.2.1.25.3.2.1.3")["catalog_target"] == "hardware_catalog"
    assert classify_oid("1.3.6.1.2.1.25.6.3.1.2")["catalog_target"] == "software_catalog"
    assert classify_oid("1.3.6.1.2.1.2.2.1.6.7")["scope"] == "user_data_only"
    assert classify_oid("1.3.6.1.4.1.99999.1.0") is None
    assert classify_oid("not-an-oid") is None


def test_mock_transport_self_enforces_boundaries(offline_guard: None) -> None:
    transport = MockSnmpTransport(canned_responses={})
    assert (
        transport.fetch(
            {
                "endpoint": "192.0.2.10:161",
                "protocol": {"version": 3, "security_level": "authPriv", "operation": "set"},
            }
        )["error_code"]
        == "non_read_only_operation"
    )
    assert (
        transport.fetch(
            {
                "endpoint": "192.0.2.10:161",
                "protocol": {"version": 2, "security_level": "authPriv", "operation": "get"},
            }
        )["error_code"]
        == "insecure_transport"
    )
    assert (
        transport.fetch(
            {
                "endpoint": "192.0.2.99:161",
                "protocol": {"version": 3, "security_level": "authPriv", "operation": "get"},
            }
        )["error_code"]
        == "unauthorized_endpoint"
    )


def test_malformed_envelopes_bounded_limits_and_leak_guard(offline_guard: None) -> None:
    transport = MockSnmpTransport(canned_responses={})
    assert collect_snmp_observation(
        ["bad"], configured_devices=_CASES_DOC["configured_devices"], transport=transport
    )["errors"][0]["code"] == "invalid_type"

    bad_ver = copy.deepcopy(_CASES_DOC["baseline_request"])
    bad_ver["schema_version"] = "2.0.0"
    assert collect_snmp_observation(
        bad_ver, configured_devices=_CASES_DOC["configured_devices"], transport=transport
    )["errors"][0]["code"] == "unsupported_schema_version"

    bad_ts = copy.deepcopy(_CASES_DOC["baseline_request"])
    bad_ts["ingested_at"] = "2026-12-07T17:59:00Z"
    assert collect_snmp_observation(
        bad_ts, configured_devices=_CASES_DOC["configured_devices"], transport=transport
    )["errors"][0]["code"] == "invalid_timestamp"

    too_many_oids = copy.deepcopy(_CASES_DOC["baseline_request"])
    too_many_oids["requested_oids"] = [
        "1.3.6.1.2.1.1.1.0"
    ] * (MAX_BOUNDED_OIDS_PER_REQUEST + 1)
    assert collect_snmp_observation(
        too_many_oids,
        configured_devices=_CASES_DOC["configured_devices"],
        transport=transport,
    )["errors"][0]["code"] == "sweep_disallowed"

    # Oversized varbind list fails closed.
    req = copy.deepcopy(_CASES_DOC["baseline_request"])
    oversized_resp = {
        "status": "ok",
        "security_level": "authPriv",
        "varbinds": [
            {"oid": "1.3.6.1.2.1.1.1.0", "value": "x"}
            for _ in range(MAX_BOUNDED_VARBINDS_PER_RESPONSE + 1)
        ],
    }
    res_over = collect_snmp_observation(
        req,
        configured_devices=_CASES_DOC["configured_devices"],
        transport=MockSnmpTransport(canned_responses={req["endpoint"]: oversized_resp}),
    )
    assert res_over["valid"] is False
    assert res_over["errors"][0]["code"] == "sweep_disallowed"

    # Unknown extension in request is never silently dropped.
    ext_req = copy.deepcopy(_CASES_DOC["baseline_request"])
    ext_req["extra_unknown_key"] = "unexpected"
    res_ext = collect_snmp_observation(
        ext_req,
        configured_devices=_CASES_DOC["configured_devices"],
        transport=transport,
    )
    assert res_ext["valid"] is False
    assert any(e["code"] == "unknown_extension" for e in res_ext["errors"])

    # Direct leak guard check.
    with pytest.raises(SnmpContractError):
        _MOD._assert_no_unit_identifiers(
            {"hardware_catalog": {"fields": [{"value": "SYNTH-LEAK-SERIAL"}]}, "software_catalog": {}},
            {"SYNTH-LEAK-SERIAL"},
        )
