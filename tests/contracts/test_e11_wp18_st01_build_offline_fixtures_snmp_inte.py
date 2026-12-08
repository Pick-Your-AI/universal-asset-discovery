"""Offline contract tests for UAD-E11-WP18-T01-ST01 (#861).

Loads the synthetic SNMPv3 offline fixture bundle under
``tests/fixtures/uad/e11/network/snmp/`` (``st01_cases.json``,
``st01_expected_output.json``, ``st01_negative_controls.json``, plus the
parent fixture bundle ``cases.json`` and ``expected_baseline_output.json``)
and exercises mocked transport success, timeout, unknown object, unauthorized
endpoint, read-only/sweep/secret negative controls, and PostgreSQL
three-collection isolation against ``collectors/network/snmp/e11_wp18_snmp_collector.py``.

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

CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e11-18-network-snmp.md"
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
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


_MOD = _load_module("uad_e11_wp18_st01_snmp_collector", MODULE_PATH)

COLLECTOR_VERSION = _MOD.COLLECTOR_VERSION
CONTRACT_ID = _MOD.CONTRACT_ID
MockSnmpTransport = _MOD.MockSnmpTransport
PINNED_PLATFORM_MATRIX_STATUS = _MOD.PINNED_PLATFORM_MATRIX_STATUS
SnmpContractError = _MOD.SnmpContractError
SnmpTimeoutError = _MOD.SnmpTimeoutError
collect_snmp_observation = _MOD.collect_snmp_observation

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


class _BuiltinTimeoutTransport:
    """Test transport that raises stdlib TimeoutError to verify exception handling."""

    def __init__(self) -> None:
        self.calls: list[dict[str, Any]] = []

    def fetch(self, request: dict[str, Any]) -> dict[str, Any]:
        self.calls.append(copy.deepcopy(request))
        raise TimeoutError(f"simulated stdlib timeout for {request.get('endpoint')}")


def _build_st01_inputs(
    base_doc: dict[str, Any], case: dict[str, Any]
) -> tuple[dict[str, Any], Any]:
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
        resp = copy.deepcopy(case.get("transport_response", {}))
        canned = {endpoint: resp} if resp else {}
        transport = MockSnmpTransport(canned_responses=canned)
    else:
        raise AssertionError(f"unexpected transport_mode: {mode!r}")
    return request, transport


def test_layout_no_init_py_and_zero_network_imports() -> None:
    assert MODULE_PATH.is_file()
    assert ST01_CASES_PATH.is_file()
    assert ST01_EXPECTED_PATH.is_file()
    assert ST01_NEGATIVES_PATH.is_file()
    assert PARENT_CASES_PATH.is_file()
    assert PARENT_EXPECTED_PATH.is_file()
    assert CONTRACT_DOC_PATH.is_file()

    assert not (ROOT / "collectors" / "__init__.py").exists()
    assert not (ROOT / "collectors" / "network" / "__init__.py").exists()
    assert not (COLLECTOR_DIR / "__init__.py").exists()
    assert not (FIXTURES_DIR / "__init__.py").exists()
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


def test_st01_bundle_metadata_synthetic_hygiene_and_doc_alignment() -> None:
    for doc in (_ST01_CASES_DOC, _ST01_EXPECTED_DOC, _ST01_NEGATIVES_DOC):
        assert doc["work_item"] == "UAD-E11-WP18-T01-ST01"
        assert doc["issue"] == 861
        assert doc["parent_work_item"] == "UAD-E11-WP18-T01"
        assert doc["parent_issue"] == 841
        assert doc["synthetic"] is True
        assert doc["contains_real_pii_or_serials"] is False

    assert _ST01_CASES_DOC["contract"] == CONTRACT_ID
    assert _ST01_CASES_DOC["pinned_platform_matrix_status"] == PINNED_PLATFORM_MATRIX_STATUS

    matrix = _load_json(PLATFORM_MATRIX_PATH)
    net_entry = next(p for p in matrix["platforms"] if p["platform"] == "Network devices")
    assert net_entry["status"] == "not-yet-verified"
    assert net_entry["evidence"] is None

    st01_case_ids = [c["id"] for c in _ST01_CASES_DOC["cases"]]
    assert len(st01_case_ids) == len(set(st01_case_ids))
    assert set(st01_case_ids) == set(_ST01_EXPECTED_DOC["expected_by_case_id"])

    neg_ids = [c["id"] for c in _ST01_NEGATIVES_DOC["cases"]]
    cat_ids = [c["id"] for c in _ST01_NEGATIVES_DOC["catalog_boundary_controls"]]
    all_ids = st01_case_ids + neg_ids + cat_ids
    assert len(all_ids) == len(set(all_ids))

    neg_categories = {c["category"] for c in _ST01_NEGATIVES_DOC["cases"]}
    assert {
        "timeout",
        "unknown_object",
        "unauthorized_endpoint",
        "read_only_and_sweep_controls",
        "secret_controls",
        "malformed_envelope",
    } <= neg_categories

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
def test_st01_authorized_fixture_cases_and_isolation(case: dict[str, Any]) -> None:
    assert case.get("synthetic") is True
    request, transport = _build_st01_inputs(_ST01_CASES_DOC, case)
    before_req = copy.deepcopy(request)
    result = collect_snmp_observation(
        request,
        configured_devices=_ST01_CASES_DOC["configured_devices"],
        transport=transport,
    )
    assert request == before_req

    expect = case["expect"]
    assert result["valid"] is expect["valid"], f"{case['id']}: {result['errors']}"
    assert result["status"] == expect["status"], f"{case['id']}: {result}"
    assert result["collector_version"] == COLLECTOR_VERSION
    assert result["transport_called"] is expect["transport_called"]
    assert len(transport.calls) == (1 if expect["transport_called"] else 0)
    assert [err["code"] for err in result["errors"]] == expect["error_codes"]

    obs = result["observation"]
    proj = result["catalog_projection"]
    assert obs is not None and proj is not None
    _assert_observation_matches_v1_schema(obs, _OBS_SCHEMA)

    assert obs["normalized_value"]["passive_only"] is True
    assert obs["normalized_value"]["read_only"] is True
    assert obs["normalized_value"]["compute_opt_in_granted"] is False
    assert obs["quality"]["state"] == expect["quality_state"]
    for reason in expect.get("reasons_must_include", []):
        assert reason in obs["quality"]["reasons"]
    if "unverified_oids" in expect:
        assert [u["oid"] for u in result["unverified_objects"]] == expect["unverified_oids"]

    expected_sha = hashlib.sha256(
        json.dumps(case["transport_response"], sort_keys=True, separators=(",", ":")).encode("utf-8")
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
    for req_id in (request["device_id"], request["source_id"], request["observation_id"], request["endpoint"]):
        assert req_id not in catalog_dump


@pytest.mark.parametrize(
    "case_id",
    list(_ST01_EXPECTED_DOC["expected_by_case_id"]),
)
def test_st01_expected_output_matches_case_explicitly(case_id: str) -> None:
    cases_by_id = {c["id"]: c for c in _ST01_CASES_DOC["cases"]}
    case = cases_by_id[case_id]
    request, transport = _build_st01_inputs(_ST01_CASES_DOC, case)
    result = collect_snmp_observation(
        request,
        configured_devices=_ST01_CASES_DOC["configured_devices"],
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
    assert actual == _ST01_EXPECTED_DOC["expected_by_case_id"][case_id]


@pytest.mark.parametrize(
    "case",
    _ST01_NEGATIVES_DOC["cases"],
    ids=[c["id"] for c in _ST01_NEGATIVES_DOC["cases"]],
)
def test_st01_negative_controls_fail_closed(case: dict[str, Any]) -> None:
    assert case.get("synthetic") is True
    request, transport = _build_st01_inputs(_ST01_CASES_DOC, case)
    before_req = copy.deepcopy(request)
    result = collect_snmp_observation(
        request,
        configured_devices=_ST01_CASES_DOC["configured_devices"],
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

    actual_codes = [err["code"] for err in result["errors"]]
    assert actual_codes == expect["error_codes"], f"{case['id']}: {result['errors']}"

    dumped = json.dumps(result, sort_keys=True)
    for forbidden_val in expect.get("must_not_contain", []):
        assert forbidden_val not in dumped


@pytest.mark.parametrize(
    "control",
    _ST01_NEGATIVES_DOC["catalog_boundary_controls"],
    ids=[c["id"] for c in _ST01_NEGATIVES_DOC["catalog_boundary_controls"]],
)
def test_st01_catalog_boundary_controls_reject_unit_leaks(control: dict[str, Any]) -> None:
    assert control.get("synthetic") is True
    with pytest.raises(SnmpContractError):
        _MOD._assert_no_unit_identifiers(
            control["projection"],
            set(control["forbidden_values"]),
        )


def test_parent_fixture_bundle_passes_st01_harness() -> None:
    for case in _PARENT_CASES_DOC["cases"]:
        assert case.get("synthetic") is True
        request = copy.deepcopy(_PARENT_CASES_DOC["baseline_request"])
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
                case.get("transport_response", _PARENT_CASES_DOC["baseline_transport_response"])
            )
            transport = MockSnmpTransport(canned_responses={endpoint: resp})

        res = collect_snmp_observation(
            request,
            configured_devices=_PARENT_CASES_DOC["configured_devices"],
            transport=transport,
        )
        expect = case["expect"]
        assert res["valid"] is expect["valid"], case["name"]
        assert res["status"] == expect["status"], case["name"]
        assert res["transport_called"] is expect["transport_called"], case["name"]
        assert [e["code"] for e in res["errors"]] == expect["error_codes"], case["name"]
        if expect.get("check_baseline_expected_output"):
            assert res == _PARENT_EXPECTED_DOC["expected_result"]
