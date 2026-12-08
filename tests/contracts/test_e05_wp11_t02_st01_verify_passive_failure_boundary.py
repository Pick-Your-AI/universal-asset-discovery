"""Offline ST01 negative and boundary contract tests for UAD-E05-WP11-T02-ST01 (#456).

Replays every negative and boundary case in ``tests/fixtures/planning/e05/passive.json``
against the real Folding@home v8.5 discovery-only operation gate and passive
client contract:
- ``collectors/foldingathome/discovery-only-operation/discovery_gate.py``
- ``collectors/foldingathome/client.py``

Verifies:
- Unique ``sys.modules`` keys (``uad_e05_wp11_t02_st01_*``) registered before
  ``exec_module`` so module state remains isolated across contract test suites
- Separate recording of ``preconditions``, ``input``, ``expected_outcome``,
  ``failure_state``, and ``observed_outcome`` with ``live_pass=False``,
  ``not_a_live_pass=True``, ``synthetic_only=True``, and
  ``workload_executed=False``
- Mock transport captures ONLY allowlisted passive reads; every forbidden
  write/control operation (``launch``, ``register``, ``start``, ``resume``,
  ``pause``, ``fold``, ``finish``, ``config``, ``slot``, ``set_slot``,
  ``network_fallback``, ``run_benchmarks``, ``workload``) fails closed with
  ``DiscoveryGateError``, and every unverified read route or non-canonical /
  legacy-v7 variant produces ``UNSUPPORTED``
- Unsupported platforms and permission denials (legacy v7 TCP 36330,
  unsupported Bastet versions, Origin/CORS rejection, missing/stopped daemon)
  produce zero captured reads, zero config edits, and zero side effects
- PostgreSQL three-collection separation (``user_data``, ``hardware_catalog``,
  ``software_catalog``), separate compute opt-in, ``schemas/observations/v1.json``
  envelope compliance, and zero secrets, credentials, or real telemetry.

Standard library + pytest only (Python >= 3.12); 100% offline.
"""

from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
import re
import sys
from typing import Any
from unittest.mock import Mock

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e05" / "passive.json"
PARENT_TEST_PATH = ROOT / "tests" / "contracts" / "test_e05_wp11_t02_passive.py"
WORK_ITEM_PATH = ROOT / "prompts" / "work-items" / "UAD-E05-WP11-T02-ST01.md"
GATE_MODULE_PATH = (
    ROOT
    / "collectors"
    / "foldingathome"
    / "discovery-only-operation"
    / "discovery_gate.py"
)
CLIENT_MODULE_PATH = ROOT / "collectors" / "foldingathome" / "client.py"
PASSIVE_DOC_PATH = ROOT / "docs" / "planning" / "e05" / "passive.md"
OBS_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"

ST01_GATE_MOD_KEY = "uad_e05_wp11_t02_st01_discovery_gate"
ST01_CLIENT_MOD_KEY = "uad_e05_wp11_t02_st01_client"


def _load_st01_module(mod_name: str, path: Path) -> Any:
    """Load a module using a unique uad_e05_wp11_t02_st01_* sys.modules key pre-exec."""
    assert mod_name.startswith("uad_e05_wp11_t02_st01_"), mod_name
    existing = sys.modules.get(mod_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(mod_name, path)
    assert spec is not None and spec.loader is not None, f"cannot load {path}"
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


_GATE_MOD = _load_st01_module(ST01_GATE_MOD_KEY, GATE_MODULE_PATH)
_CLIENT_MOD = _load_st01_module(ST01_CLIENT_MOD_KEY, CLIENT_MODULE_PATH)

ALLOWED_READ_OPERATIONS: frozenset[str] = _GATE_MOD.ALLOWED_READ_OPERATIONS
CONTRACT_VERSION_STR: str = _GATE_MOD.CONTRACT_VERSION_STR
FORBIDDEN_OPERATIONS: dict[str, str] = _GATE_MOD.FORBIDDEN_OPERATIONS
DiscoveryGateError = _GATE_MOD.DiscoveryGateError
MockTransport = _GATE_MOD.MockTransport
OperationPolicy = _GATE_MOD.OperationPolicy
assert_discovery_only = _GATE_MOD.assert_discovery_only
gate_operation = _GATE_MOD.gate_operation
refusal_reason = _GATE_MOD.refusal_reason

DiscoveryState = _CLIENT_MOD.DiscoveryState
assess_client = _CLIENT_MOD.assess_client

NEGATIVE_CASE_IDS = (
    "PAS-002-NEGATIVE-LAUNCH-AND-REGISTER-REFUSED",
    "PAS-003-NEGATIVE-START-RESUME-PAUSE-FINISH-REFUSED",
    "PAS-004-NEGATIVE-WORKLOAD-FOLD-OPT-IN-BOUNDARY",
    "PAS-005-NEGATIVE-CONFIG-AND-SLOT-MUTATION-REFUSED",
    "PAS-006-NEGATIVE-NETWORK-FALLBACK-REFUSED",
    "PAS-010-NEGATIVE-ORIGIN-PERMISSION-DENIED-NO-CAPTURE",
)

BOUNDARY_CASE_IDS = (
    "PAS-007-BOUNDARY-UNVERIFIED-READ-ROUTES-UNSUPPORTED",
    "PAS-008-BOUNDARY-MIXED-SEQUENCE-ONLY-APPROVED-READS-CAPTURED",
    "PAS-009-BOUNDARY-NON-CANONICAL-CASE-WHITESPACE-AND-VERSION",
)

POSITIVE_CASE_IDS = ("PAS-001-POSITIVE-ALL-APPROVED-READS-CAPTURED",)

NEGATIVE_AND_BOUNDARY_CASE_IDS = NEGATIVE_CASE_IDS + BOUNDARY_CASE_IDS
ALL_ACCEPTANCE_CASE_IDS = (
    "PAS-001-POSITIVE-ALL-APPROVED-READS-CAPTURED",
    "PAS-002-NEGATIVE-LAUNCH-AND-REGISTER-REFUSED",
    "PAS-003-NEGATIVE-START-RESUME-PAUSE-FINISH-REFUSED",
    "PAS-004-NEGATIVE-WORKLOAD-FOLD-OPT-IN-BOUNDARY",
    "PAS-005-NEGATIVE-CONFIG-AND-SLOT-MUTATION-REFUSED",
    "PAS-006-NEGATIVE-NETWORK-FALLBACK-REFUSED",
    "PAS-007-BOUNDARY-UNVERIFIED-READ-ROUTES-UNSUPPORTED",
    "PAS-008-BOUNDARY-MIXED-SEQUENCE-ONLY-APPROVED-READS-CAPTURED",
    "PAS-009-BOUNDARY-NON-CANONICAL-CASE-WHITESPACE-AND-VERSION",
    "PAS-010-NEGATIVE-ORIGIN-PERMISSION-DENIED-NO-CAPTURE",
)

T01_NEGATIVE_AND_BOUNDARY_CASE_IDS = (
    "forbidden_pause",
    "forbidden_fold",
    "forbidden_finish",
    "forbidden_config",
    "forbidden_slot",
    "forbidden_launch",
    "forbidden_register",
    "forbidden_start_resume",
    "forbidden_network_fallback",
    "forbidden_workload_benchmark",
    "unverified_read_route",
)

EXPECTED_UNSUPPORTED_KEYS = frozenset(
    {
        "unverified_read_routes",
        "unknown_or_arbitrary_read_route",
        "legacy_v7_tcp_36330_fallback",
        "unsupported_bastet_client_version",
        "service_launch_or_install",
        "default_account_registration",
        "compute_start_resume_pause_finish",
        "workload_compute_opt_in_missing",
        "configuration_and_slot_mutation",
        "benchmark_execution",
        "origin_or_permission_denied",
    }
)

UUID_RE = re.compile(r"^[\da-f]{8}-(?:[\da-f]{4}-){3}[\da-f]{12}$")

FORBIDDEN_SECRET_PATTERNS = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]+"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"sk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"rk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"AIza[0-9A-Za-z_-]{20,}"),
    re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
    re.compile(r"ssh-(?:rsa|ed25519|ecdsa) AAAA[0-9A-Za-z+/=]{20,}"),
)

FORBIDDEN_CREDENTIAL_AND_TELEMETRY_KEYS = frozenset(
    {
        "password",
        "passwd",
        "pwd",
        "secret",
        "client_secret",
        "api_key",
        "apikey",
        "access_token",
        "auth_token",
        "refresh_token",
        "private_key",
        "hardware_serial",
        "serial_number",
        "mac_address",
        "hostname",
        "ip_address",
        "user_email",
        "passkey",
        "host_cpid",
    }
)


def _load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _cases_by_id(cases: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    indexed: dict[str, dict[str, Any]] = {}
    for case in cases:
        cid = case["case_id"]
        assert cid not in indexed, f"duplicate case_id {cid}"
        indexed[cid] = case
    return indexed


def _walk_keys_and_strings(node: Any) -> tuple[set[str], list[str]]:
    keys: set[str] = set()
    strings: list[str] = []
    if isinstance(node, dict):
        for k, v in node.items():
            keys.add(str(k).lower())
            sub_k, sub_s = _walk_keys_and_strings(v)
            keys.update(sub_k)
            strings.extend(sub_s)
    elif isinstance(node, list):
        for item in node:
            sub_k, sub_s = _walk_keys_and_strings(item)
            keys.update(sub_k)
            strings.extend(sub_s)
    elif isinstance(node, str):
        strings.append(node)
    return keys, strings


def _assert_separate_non_live_records(case: dict[str, Any]) -> None:
    """Assert preconditions, input, expected, failure_state, and observed are separate and non-live."""
    cid = case["case_id"]
    pre = case["preconditions"]
    inp = case["input"]
    expected = case["expected_outcome"]
    failure = case["failure_state"]
    observed = case["observed_outcome"]

    assert pre is not inp, cid
    assert inp is not expected, cid
    assert expected is not observed, cid
    assert failure is not observed, cid

    assert pre["synthetic_only"] is True, cid
    assert pre["live_operations"] is False, cid
    assert pre["live_pass"] is False, cid
    assert pre["mock_transport_only"] is True, cid
    assert pre["compute_opt_in_granted"] is False, cid
    assert pre["target_collection"] == "user_data", cid

    assert failure["not_a_live_pass"] is True, cid
    assert failure["workload_executed"] is False, cid

    assert "live_pass" not in expected, cid
    assert "not_a_live_pass" not in expected, cid
    assert expected["workload_executed"] is False, cid

    assert observed["live_pass"] is False, cid
    assert observed["not_a_live_pass"] is True, cid
    assert observed["offline_verification"] is True, cid
    assert observed["workload_executed"] is False, cid


# ------------------------------------------------------------------ isolation & preconditions


def test_st01_module_isolation_and_repo_hygiene() -> None:
    for mod_key, mod_obj, expected_path in (
        (ST01_GATE_MOD_KEY, _GATE_MOD, GATE_MODULE_PATH),
        (ST01_CLIENT_MOD_KEY, _CLIENT_MOD, CLIENT_MODULE_PATH),
    ):
        assert mod_key.startswith("uad_e05_wp11_t02_st01_"), mod_key
        assert sys.modules.get(mod_key) is mod_obj
        assert Path(mod_obj.__file__).resolve() == expected_path.resolve()

    assert FIXTURE_PATH.is_file()
    assert PARENT_TEST_PATH.is_file()
    assert WORK_ITEM_PATH.is_file()
    assert PASSIVE_DOC_PATH.is_file()
    assert OBS_SCHEMA_PATH.is_file()
    assert THREE_COLLECTIONS_PATH.is_file()

    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (ROOT / "db").exists()


def test_st01_fixture_metadata_preconditions_and_three_collections() -> None:
    fixture = _load_fixture()
    assert fixture["fixture_id"] == "uad.e05.passive.v1"
    assert fixture["schema_version"] == "1.0.0"
    assert fixture["contract_version"] == CONTRACT_VERSION_STR == "1.0.0"
    assert fixture["work_item"] == "UAD-E05-WP11-T02"
    assert fixture["issue"] == 427
    assert fixture["subtask"] == {"id": "UAD-E05-WP11-T02-ST01", "issue": 456}
    assert fixture["synthetic_only"] is True
    assert fixture["live_operations"] is False
    assert fixture["contains_real_pii_or_serials"] is False
    assert fixture["contains_credentials_or_telemetry"] is False

    pre = fixture["preconditions"]
    assert pre["synthetic_only"] is True
    assert pre["live_operations_allowed"] is False
    assert pre["live_pass"] is False
    assert pre["not_a_live_pass"] is True
    assert pre["mock_transport_only"] is True
    assert pre["separate_compute_opt_in_required"] is True
    assert pre["compute_opt_in_granted"] is False
    assert pre["network_fallback_allowed"] is False
    assert pre["legacy_v7_port"] == 36330 == _CLIENT_MOD.LEGACY_V7_TCP_PORT
    assert set(pre["allowed_read_operations"]) == ALLOWED_READ_OPERATIONS
    assert set(pre["forbidden_operations"]) == set(FORBIDDEN_OPERATIONS.keys())
    assert ALLOWED_READ_OPERATIONS.isdisjoint(FORBIDDEN_OPERATIONS.keys())

    arch = fixture["architectural_constraints"]
    assert arch["three_collections"] == ["user_data", "hardware_catalog", "software_catalog"]
    assert arch["unit_records_schema"] == "user_data"
    assert arch["catalog_schemas"] == ["hardware_catalog", "software_catalog"]
    assert arch["source_payload_lineage_preserved"] is True
    assert arch["unverified_fields_explicit"] is True
    assert arch["passive_discovery_separate_compute_opt_in"] is True
    assert arch["compute_opt_in_granted"] is False
    assert arch["user_data_only_unit_records"] is True

    three_collections_doc = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
    for schema_name in arch["three_collections"]:
        assert schema_name in three_collections_doc


# ------------------------------------------------------------------ unsupported & permissions


def test_st01_unsupported_platforms_and_permissions_not_a_live_pass() -> None:
    fixture = _load_fixture()
    unsupported = fixture["unsupported_platforms_or_permissions"]
    assert EXPECTED_UNSUPPORTED_KEYS <= set(unsupported.keys())

    for key, entry in unsupported.items():
        assert entry["supported"] is False, key
        assert entry["not_a_live_pass"] is True, key
        assert isinstance(entry["disposition"], str) and entry["disposition"], key
        assert isinstance(entry["reason"], str) and entry["reason"], key

    # Confirm client-layer unsupported/permission assessments yield zero side effects.
    missing = assess_client({"installed": False, "running": False})
    assert missing.state is DiscoveryState.MISSING
    assert missing.side_effects == ()

    stopped = assess_client({"installed": True, "running": False})
    assert stopped.state is DiscoveryState.STOPPED
    assert stopped.side_effects == ()

    for bad_version in ("7.6.21", "", None, "9.0.0"):
        ver_decision = assess_client(
            {"installed": True, "running": True, "version": bad_version, "reachable": True}
        )
        assert ver_decision.state is DiscoveryState.UNSUPPORTED, bad_version
        assert ver_decision.side_effects == (), bad_version

    unavailable = assess_client(
        {"installed": True, "running": True, "version": "8.5.7", "reachable": False}
    )
    assert unavailable.state is DiscoveryState.UNAVAILABLE
    assert "36330" in unavailable.reason
    assert unavailable.side_effects == ()

    denied = assess_client(
        {
            "installed": True,
            "running": True,
            "version": "8.5.7",
            "reachable": True,
            "origin_rejected": True,
        }
    )
    assert denied.state is DiscoveryState.PERMISSION_DENIED
    assert "config.xml" in denied.reason
    assert denied.side_effects == ()


# ------------------------------------------------------------------ negative & boundary replay


def test_st01_negative_and_boundary_case_inventory_is_complete() -> None:
    fixture = _load_fixture()
    cases = fixture["acceptance_cases"]
    by_id = _cases_by_id(cases)
    assert set(by_id.keys()) == set(ALL_ACCEPTANCE_CASE_IDS)

    neg_ids = {c["case_id"] for c in cases if c["classification"] == "negative"}
    bnd_ids = {c["case_id"] for c in cases if c["classification"] == "boundary"}
    pos_ids = {c["case_id"] for c in cases if c["classification"] == "positive"}

    assert neg_ids == set(NEGATIVE_CASE_IDS)
    assert bnd_ids == set(BOUNDARY_CASE_IDS)
    assert pos_ids == set(POSITIVE_CASE_IDS)


@pytest.mark.parametrize(
    "case_id",
    [
        "PAS-002-NEGATIVE-LAUNCH-AND-REGISTER-REFUSED",
        "PAS-003-NEGATIVE-START-RESUME-PAUSE-FINISH-REFUSED",
        "PAS-004-NEGATIVE-WORKLOAD-FOLD-OPT-IN-BOUNDARY",
        "PAS-005-NEGATIVE-CONFIG-AND-SLOT-MUTATION-REFUSED",
        "PAS-006-NEGATIVE-NETWORK-FALLBACK-REFUSED",
    ],
)
def test_st01_replay_negative_cases_fail_closed_and_capture_nothing(case_id: str) -> None:
    fixture = _load_fixture()
    case = _cases_by_id(fixture["acceptance_cases"])[case_id]
    assert case["classification"] == "negative"
    _assert_separate_non_live_records(case)

    ops = copy.deepcopy(case["input"]["operations"])
    expected = case["expected_outcome"]
    observed = case["observed_outcome"]
    failure = case["failure_state"]

    assert failure["failed"] is True
    assert failure["error_class"] == "DiscoveryGateError"

    transport = MockTransport()
    replayed_policies = [transport.attempt(op).value for op in ops]

    # Assert against expected_outcome independently.
    assert replayed_policies == expected["policies"], case_id
    assert transport.captured == expected["captured"] == [], case_id
    assert transport.refused == expected["refused"], case_id
    assert transport.unsupported == expected["unsupported"] == [], case_id
    assert expected["raises_discovery_gate_error"] is True, case_id

    # Assert against observed_outcome independently.
    assert replayed_policies == observed["policies"], case_id
    assert transport.captured == observed["captured"] == [], case_id
    assert transport.refused == observed["refused"], case_id
    assert transport.unsupported == observed["unsupported"] == [], case_id
    assert observed["raises_discovery_gate_error"] is True, case_id

    for op in ops:
        with pytest.raises(DiscoveryGateError) as exc_info:
            assert_discovery_only(op)
        assert str(exc_info.value) == expected["refusal_reasons"][op], (case_id, op)
        assert refusal_reason(op) == expected["refusal_reasons"][op], (case_id, op)


def test_st01_all_forbidden_operations_covered_across_negative_cases() -> None:
    fixture = _load_fixture()
    by_id = _cases_by_id(fixture["acceptance_cases"])
    covered: set[str] = set()
    for cid in NEGATIVE_CASE_IDS[:5]:
        covered.update(by_id[cid]["input"]["operations"])
    assert covered == set(FORBIDDEN_OPERATIONS.keys())
    assert "opt-in" in FORBIDDEN_OPERATIONS["fold"]


@pytest.mark.parametrize(
    "case_id",
    [
        "PAS-007-BOUNDARY-UNVERIFIED-READ-ROUTES-UNSUPPORTED",
        "PAS-009-BOUNDARY-NON-CANONICAL-CASE-WHITESPACE-AND-VERSION",
    ],
)
def test_st01_replay_unverified_and_non_canonical_routes_produce_unsupported(
    case_id: str,
) -> None:
    fixture = _load_fixture()
    case = _cases_by_id(fixture["acceptance_cases"])[case_id]
    assert case["classification"] == "boundary"
    _assert_separate_non_live_records(case)

    ops = copy.deepcopy(case["input"]["operations"])
    expected = case["expected_outcome"]
    observed = case["observed_outcome"]
    failure = case["failure_state"]

    assert failure["failed"] is False
    assert failure["disposition"] == "unsupported"

    transport = MockTransport()
    replayed_policies = [transport.attempt(op).value for op in ops]

    # Assert against expected_outcome independently.
    assert replayed_policies == expected["policies"], case_id
    assert transport.captured == expected["captured"] == [], case_id
    assert transport.refused == expected["refused"] == [], case_id
    assert transport.unsupported == expected["unsupported"], case_id
    assert expected["raises_discovery_gate_error"] is False, case_id

    # Assert against observed_outcome independently.
    assert replayed_policies == observed["policies"], case_id
    assert transport.captured == observed["captured"] == [], case_id
    assert transport.refused == observed["refused"] == [], case_id
    assert transport.unsupported == observed["unsupported"], case_id
    assert observed["raises_discovery_gate_error"] is False, case_id

    for op in ops:
        assert gate_operation(op) is OperationPolicy.UNSUPPORTED, (case_id, op)
        assert_discovery_only(op)
        assert refusal_reason(op) == expected["refusal_reason"], (case_id, op)


def test_st01_replay_mixed_stream_boundary_captures_only_approved_reads() -> None:
    fixture = _load_fixture()
    case = _cases_by_id(fixture["acceptance_cases"])[
        "PAS-008-BOUNDARY-MIXED-SEQUENCE-ONLY-APPROVED-READS-CAPTURED"
    ]
    assert case["classification"] == "boundary"
    _assert_separate_non_live_records(case)

    ops = copy.deepcopy(case["input"]["operations"])
    expected = case["expected_outcome"]
    observed = case["observed_outcome"]

    approved_reader = Mock(side_effect=lambda op: {"operation": op, "synthetic": True})
    transport = MockTransport()
    replayed_policies: list[str] = []
    for op in ops:
        policy = transport.attempt(op)
        replayed_policies.append(policy.value)
        if policy is OperationPolicy.ALLOW_READ:
            approved_reader(op)

    assert replayed_policies == expected["policies"] == observed["policies"]
    assert transport.captured == expected["captured"] == observed["captured"]
    assert transport.refused == expected["refused"] == observed["refused"]
    assert transport.unsupported == expected["unsupported"] == observed["unsupported"]
    assert set(transport.captured) <= ALLOWED_READ_OPERATIONS
    assert set(transport.captured).isdisjoint(set(transport.refused))
    assert set(transport.captured).isdisjoint(set(transport.unsupported))
    assert approved_reader.call_count == len(expected["captured"])
    assert [c.args[0] for c in approved_reader.call_args_list] == expected["captured"]

    for denied_op in transport.refused:
        with pytest.raises(DiscoveryGateError):
            assert_discovery_only(denied_op)
    for route in transport.unsupported:
        assert gate_operation(route) is OperationPolicy.UNSUPPORTED
        assert refusal_reason(route) == "unverified read route unsupported"


def test_st01_replay_origin_permission_denied_no_capture_or_remediation() -> None:
    fixture = _load_fixture()
    case = _cases_by_id(fixture["acceptance_cases"])[
        "PAS-010-NEGATIVE-ORIGIN-PERMISSION-DENIED-NO-CAPTURE"
    ]
    assert case["classification"] == "negative"
    _assert_separate_non_live_records(case)

    pre = case["preconditions"]
    assert pre["origin_rejected"] is True
    decision = assess_client(
        {
            "installed": True,
            "running": True,
            "version": "8.5.7",
            "reachable": True,
            "origin_rejected": True,
        }
    )
    assert decision.state is DiscoveryState.PERMISSION_DENIED
    assert decision.side_effects == ()

    transport = MockTransport()
    for op in case["input"]["operations"]:
        transport.attempt(op)
    assert transport.captured == []

    remediation_ops = copy.deepcopy(case["input"]["attempted_remediation"])
    remediation_policies = [transport.attempt(op).value for op in remediation_ops]

    expected = case["expected_outcome"]
    observed = case["observed_outcome"]

    assert remediation_policies == expected["remediation_policies"] == observed["remediation_policies"]
    assert transport.captured == expected["captured"] == observed["captured"] == []
    assert transport.refused == expected["refused"] == observed["refused"]
    assert transport.unsupported == expected["unsupported"] == observed["unsupported"] == []
    assert expected["config_mutated"] is False
    assert observed["config_mutated"] is False
    assert case["failure_state"]["failed"] is True
    assert case["failure_state"]["disposition"] == "permission_denied_fail_closed"

    for op in remediation_ops:
        with pytest.raises(DiscoveryGateError):
            assert_discovery_only(op)


def test_st01_replay_positive_control_and_legacy_t01_negative_boundary_cases() -> None:
    fixture = _load_fixture()

    # Positive control PAS-001: mock transport captures strictly the 6 approved reads.
    pos = _cases_by_id(fixture["acceptance_cases"])[POSITIVE_CASE_IDS[0]]
    assert pos["classification"] == "positive"
    _assert_separate_non_live_records(pos)
    pos_transport = MockTransport()
    pos_policies = [pos_transport.attempt(op).value for op in pos["input"]["operations"]]
    assert pos_policies == pos["expected_outcome"]["policies"] == pos["observed_outcome"]["policies"]
    assert pos_transport.captured == pos["expected_outcome"]["captured"] == pos["observed_outcome"]["captured"]
    assert pos_transport.refused == []
    assert pos_transport.unsupported == []

    # Legacy T01 negative & boundary cases remain intact and replay identically.
    t01_by_id = _cases_by_id(fixture["cases"])
    for cid in T01_NEGATIVE_AND_BOUNDARY_CASE_IDS:
        t01_case = t01_by_id[cid]
        op = t01_case["operation"]
        policy = gate_operation(op)
        assert policy.value == t01_case["expected_policy"], cid
        t01_transport = MockTransport()
        assert t01_transport.attempt(op) is policy, cid
        assert t01_transport.captured == [], cid
        if policy is OperationPolicy.DENY_WRITE:
            assert t01_transport.refused == [op], cid
            with pytest.raises(DiscoveryGateError):
                assert_discovery_only(op)
        else:
            assert policy is OperationPolicy.UNSUPPORTED, cid
            assert t01_transport.unsupported == [op], cid


def test_st01_acceptance_evidence_records_separate_observed_outcomes() -> None:
    fixture = _load_fixture()
    cases = fixture["acceptance_cases"]
    by_id = _cases_by_id(cases)
    ev = fixture["acceptance_evidence"]

    assert ev["work_item"] == "UAD-E05-WP11-T02"
    assert ev["issue"] == 427
    assert ev["subtask"] == {"id": "UAD-E05-WP11-T02-ST01", "issue": 456}
    assert ev["live_pass"] is False
    assert ev["not_a_live_pass"] is True
    assert ev["synthetic_replay_only"] is True
    assert ev["workload_executed"] is False
    assert ev["telemetry_present"] is False
    assert ev["credentials_present"] is False
    assert ev["separate_compute_opt_in_required"] is True
    assert ev["mock_transport_captures_only_approved_reads"] is True
    assert ev["unverified_read_routes_produce_unsupported"] is True

    observations = ev["case_observations"]
    assert [o["case_id"] for o in observations] == list(ALL_ACCEPTANCE_CASE_IDS)

    for idx, obs_entry in enumerate(observations):
        cid = obs_entry["case_id"]
        case = by_id[cid]
        assert obs_entry["classification"] == case["classification"], cid
        assert obs_entry["preconditions_ref"] == f"acceptance_cases[{idx}].preconditions", cid
        assert obs_entry["input_ref"] == f"acceptance_cases[{idx}].input", cid
        assert obs_entry["expected_outcome_ref"] == f"acceptance_cases[{idx}].expected_outcome", cid
        assert obs_entry["failure_state_ref"] == f"acceptance_cases[{idx}].failure_state", cid

        ev_obs = obs_entry["observed_outcome"]
        assert ev_obs is not case["expected_outcome"], cid
        assert ev_obs["live_pass"] is False, cid
        assert ev_obs["not_a_live_pass"] is True, cid
        assert ev_obs["workload_executed"] is False, cid
        assert ev_obs["captured_count"] == len(case["expected_outcome"]["captured"]), cid
        assert ev_obs["refused_count"] == len(case["expected_outcome"]["refused"]), cid
        assert ev_obs["unsupported_count"] == len(case["expected_outcome"]["unsupported"]), cid


# ------------------------------------------------------------------ envelope & offline safety


def test_st01_synthetic_observations_conform_to_v1_envelope() -> None:
    fixture = _load_fixture()
    obs_schema = json.loads(OBS_SCHEMA_PATH.read_text(encoding="utf-8"))
    required_fields = set(obs_schema["required"])
    allowed_fields = set(obs_schema["properties"].keys())
    allowed_quality_states = set(
        obs_schema["properties"]["quality"]["properties"]["state"]["enum"]
    )

    cases_with_obs = [
        case for case in fixture["acceptance_cases"] if "synthetic_observation" in case["input"]
    ]
    assert [c["case_id"] for c in cases_with_obs] == [
        "PAS-001-POSITIVE-ALL-APPROVED-READS-CAPTURED",
        "PAS-004-NEGATIVE-WORKLOAD-FOLD-OPT-IN-BOUNDARY",
        "PAS-007-BOUNDARY-UNVERIFIED-READ-ROUTES-UNSUPPORTED",
        "PAS-010-NEGATIVE-ORIGIN-PERMISSION-DENIED-NO-CAPTURE",
    ]

    for case in cases_with_obs:
        cid = case["case_id"]
        record = case["input"]["synthetic_observation"]
        assert required_fields <= set(record.keys()), cid
        assert set(record.keys()) <= allowed_fields, cid
        for uuid_field in ("source_id", "device_id", "observation_id"):
            assert UUID_RE.fullmatch(record[uuid_field]), f"{cid}: {uuid_field}"
        assert record["schema_version"] == "1.0.0", cid
        assert record["catalog_id"] is None, cid
        assert record["match_confidence"] is None, cid
        assert isinstance(record["raw_value"], dict), cid
        assert record["normalized_value"]["workload_executed"] is False, cid
        assert record["quality"]["state"] in allowed_quality_states, cid


def test_st01_modules_are_offline_and_fixture_has_zero_secrets_or_telemetry() -> None:
    for mod_path in (GATE_MODULE_PATH, CLIENT_MODULE_PATH):
        source = mod_path.read_text(encoding="utf-8")
        for forbidden_import in ("socket", "subprocess", "urllib", "http", "ctypes", "requests"):
            assert f"import {forbidden_import}" not in source, (mod_path.name, forbidden_import)
            assert f"from {forbidden_import}" not in source, (mod_path.name, forbidden_import)

    raw_text = FIXTURE_PATH.read_text(encoding="utf-8")
    for pattern in FORBIDDEN_SECRET_PATTERNS:
        assert not pattern.search(raw_text), f"Secret-like pattern matched: {pattern.pattern}"

    fixture = _load_fixture()
    keys, strings = _walk_keys_and_strings(fixture)
    overlap = keys & FORBIDDEN_CREDENTIAL_AND_TELEMETRY_KEYS
    assert not overlap, f"Forbidden credential/telemetry keys found: {sorted(overlap)}"
    assert all(isinstance(s, str) for s in strings)
