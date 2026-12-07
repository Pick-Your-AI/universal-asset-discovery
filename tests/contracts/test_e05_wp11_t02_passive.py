"""Offline contract tests for UAD-E05-WP11-T02 (#427) and UAD-E05-WP11-T02-ST01 (#456).

Validates the synthetic acceptance evidence fixture at
``tests/fixtures/planning/e05/passive.json`` against the Folding@home
discovery-only operation gate contract
(``collectors/foldingathome/discovery-only-operation/discovery_gate.py``,
``docs/planning/e05/passive.md``, ``schemas/observations/v1.json``, and
``docs/architecture/three-collections.md``):
- Preserves all T01 top-level keys, ``allowed_read_operations``,
  ``forbidden_operations``, ``unverified_read_routes``, ``opt_in_boundary``,
  and all 13 original ``cases`` unchanged so parent T01 tests continue to pass
- Replays all 10 T02/ST01 acceptance cases (``PAS-001`` through ``PAS-010``)
  ensuring ``MockTransport`` captures ONLY approved reads, refuses all
  forbidden launch/register/start/resume/pause/fold/finish/config/slot/
  network_fallback/run_benchmarks/workload operations fail-closed via
  ``DiscoveryGateError``, and classifies every unverified read route or
  non-canonical/legacy-v7 variant as ``UNSUPPORTED``
- Verifies separated recording of ``preconditions``, ``input``,
  ``expected_outcome``, ``failure_state``, and ``observed_outcome`` with
  ``live_pass=False``, ``not_a_live_pass=True``, and ``workload_executed=False``
- Enforces PostgreSQL three-collection separation (``user_data`` vs
  ``hardware_catalog`` / ``software_catalog``), separate compute opt-in,
  ``schemas/observations/v1.json`` envelope compliance, and zero credentials,
  secrets, or real device/user telemetry.

Standard library only (Python >= 3.12); 100% offline.
"""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import re
import sys
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e05" / "passive.json"
GATE_MODULE_PATH = (
    ROOT
    / "collectors"
    / "foldingathome"
    / "discovery-only-operation"
    / "discovery_gate.py"
)
PASSIVE_DOC_PATH = ROOT / "docs" / "planning" / "e05" / "passive.md"
OBS_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"

_MOD_SPEC = importlib.util.spec_from_file_location(
    "uad_e05_wp11_t01_discovery_gate", GATE_MODULE_PATH
)
assert _MOD_SPEC is not None and _MOD_SPEC.loader is not None
_GATE_MOD = importlib.util.module_from_spec(_MOD_SPEC)
sys.modules[_MOD_SPEC.name] = _GATE_MOD
_MOD_SPEC.loader.exec_module(_GATE_MOD)

ALLOWED_READ_OPERATIONS: frozenset[str] = _GATE_MOD.ALLOWED_READ_OPERATIONS
CONTRACT_VERSION_STR: str = _GATE_MOD.CONTRACT_VERSION_STR
FORBIDDEN_OPERATIONS: dict[str, str] = _GATE_MOD.FORBIDDEN_OPERATIONS
DiscoveryGateError = _GATE_MOD.DiscoveryGateError
MockTransport = _GATE_MOD.MockTransport
OperationPolicy = _GATE_MOD.OperationPolicy
assert_discovery_only = _GATE_MOD.assert_discovery_only
gate_operation = _GATE_MOD.gate_operation
refusal_reason = _GATE_MOD.refusal_reason

EXPECTED_T01_CASE_IDS = (
    "approved_read_snapshot",
    "approved_read_info",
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

EXPECTED_ACCEPTANCE_CASE_IDS = (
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

ALLOWED_CLASSIFICATIONS = frozenset({"positive", "negative", "boundary"})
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


def _index_by_id(cases: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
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


def test_t01_keys_and_original_cases_preserved() -> None:
    fixture = _load_fixture()
    assert fixture["contract_version"] == CONTRACT_VERSION_STR == "1.0.0"
    assert fixture["source"] == "foldingathome"
    assert fixture["client_family"] == "bastet-v8.5"
    assert set(fixture["allowed_read_operations"]) == ALLOWED_READ_OPERATIONS
    assert fixture["forbidden_operations"] == FORBIDDEN_OPERATIONS
    assert fixture["unverified_read_routes"] == ["read_slot", "read_logs", "read_account"]
    assert (
        fixture["opt_in_boundary"]
        == "workload participation (fold) requires explicit opt-in outside discovery"
    )
    assert ALLOWED_READ_OPERATIONS.isdisjoint(FORBIDDEN_OPERATIONS.keys())

    t01_cases = fixture["cases"]
    assert tuple(c["case_id"] for c in t01_cases) == EXPECTED_T01_CASE_IDS
    for case in t01_cases:
        policy = gate_operation(case["operation"])
        assert policy.value == case["expected_policy"], case["case_id"]


def test_t02_metadata_preconditions_and_three_collections_contract() -> None:
    fixture = _load_fixture()
    assert fixture["fixture_id"] == "uad.e05.passive.v1"
    assert fixture["schema_version"] == "1.0.0"
    assert fixture["work_item"] == "UAD-E05-WP11-T02"
    assert fixture["issue"] == 427
    assert fixture["parent"] == {"id": "UAD-E05-WP11", "issue": 139, "impl_issue": 426}
    assert fixture["subtask"] == {"id": "UAD-E05-WP11-T02-ST01", "issue": 456}
    assert fixture["issue_refs"] == [
        "UAD-E05-WP11-T01",
        "UAD-E05-WP11-T02",
        "UAD-E05-WP11-T02-ST01",
    ]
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
    assert pre["legacy_v7_port"] == 36330
    assert set(pre["allowed_read_operations"]) == ALLOWED_READ_OPERATIONS
    assert set(pre["forbidden_operations"]) == set(FORBIDDEN_OPERATIONS.keys())

    arch = fixture["architectural_constraints"]
    assert arch["three_collections"] == ["user_data", "hardware_catalog", "software_catalog"]
    assert arch["unit_records_schema"] == "user_data"
    assert arch["catalog_schemas"] == ["hardware_catalog", "software_catalog"]
    assert arch["observation_envelope_schema_version"] == "1.0.0"
    assert arch["source_payload_lineage_preserved"] is True
    assert arch["unverified_fields_explicit"] is True
    assert arch["passive_discovery_separate_compute_opt_in"] is True
    assert arch["compute_opt_in_granted"] is False
    assert arch["user_data_only_unit_records"] is True

    three_collections_doc = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
    for schema_name in arch["three_collections"]:
        assert schema_name in three_collections_doc

    doc_text = PASSIVE_DOC_PATH.read_text(encoding="utf-8")
    assert "tests/fixtures/planning/e05/passive.json" in doc_text
    assert "ALLOW_READ" in doc_text
    assert "DENY_WRITE" in doc_text
    assert "UNSUPPORTED" in doc_text


def test_unsupported_platforms_and_permissions_explicit_and_not_live() -> None:
    fixture = _load_fixture()
    unsupported = fixture["unsupported_platforms_or_permissions"]
    required_keys = {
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
    assert required_keys <= set(unsupported.keys())
    for key, entry in unsupported.items():
        assert entry["supported"] is False, key
        assert entry["not_a_live_pass"] is True, key
        assert isinstance(entry["disposition"], str) and entry["disposition"], key
        assert isinstance(entry["reason"], str) and entry["reason"], key


def test_st01_acceptance_evidence_and_separated_case_records() -> None:
    fixture = _load_fixture()
    cases = fixture["acceptance_cases"]
    cases_by_id = _index_by_id(cases)
    assert tuple(cases_by_id.keys()) == EXPECTED_ACCEPTANCE_CASE_IDS
    assert {c["classification"] for c in cases} == ALLOWED_CLASSIFICATIONS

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
    assert [o["case_id"] for o in observations] == list(EXPECTED_ACCEPTANCE_CASE_IDS)

    for idx, obs in enumerate(observations):
        cid = obs["case_id"]
        case = cases_by_id[cid]
        assert obs["classification"] == case["classification"], cid
        assert obs["preconditions_ref"] == f"acceptance_cases[{idx}].preconditions"
        assert obs["input_ref"] == f"acceptance_cases[{idx}].input"
        assert obs["expected_outcome_ref"] == f"acceptance_cases[{idx}].expected_outcome"
        assert obs["failure_state_ref"] == f"acceptance_cases[{idx}].failure_state"

        for section in (
            "preconditions",
            "input",
            "expected_outcome",
            "failure_state",
            "observed_outcome",
        ):
            assert isinstance(case[section], dict) and case[section], f"{cid}: {section}"

        assert case["preconditions"]["synthetic_only"] is True, cid
        assert case["preconditions"]["live_operations"] is False, cid
        assert case["preconditions"]["live_pass"] is False, cid
        assert case["preconditions"]["mock_transport_only"] is True, cid
        assert case["preconditions"]["compute_opt_in_granted"] is False, cid
        assert case["preconditions"]["target_collection"] == "user_data", cid
        assert case["failure_state"]["not_a_live_pass"] is True, cid
        assert case["failure_state"]["workload_executed"] is False, cid
        assert case["observed_outcome"]["live_pass"] is False, cid
        assert case["observed_outcome"]["not_a_live_pass"] is True, cid
        assert case["observed_outcome"]["offline_verification"] is True, cid
        assert case["observed_outcome"]["workload_executed"] is False, cid
        assert obs["observed_outcome"]["live_pass"] is False, cid
        assert obs["observed_outcome"]["not_a_live_pass"] is True, cid
        assert obs["observed_outcome"]["workload_executed"] is False, cid
        assert obs["observed_outcome"]["captured_count"] == len(
            case["expected_outcome"]["captured"]
        ), cid
        assert obs["observed_outcome"]["refused_count"] == len(
            case["expected_outcome"]["refused"]
        ), cid
        assert obs["observed_outcome"]["unsupported_count"] == len(
            case["expected_outcome"]["unsupported"]
        ), cid


@pytest.mark.parametrize("case_id", EXPECTED_ACCEPTANCE_CASE_IDS[:9])
def test_replay_acceptance_cases_against_mock_transport(case_id: str) -> None:
    fixture = _load_fixture()
    case = _index_by_id(fixture["acceptance_cases"])[case_id]
    expected = case["expected_outcome"]
    observed = case["observed_outcome"]

    transport = MockTransport()
    policies = [transport.attempt(op).value for op in case["input"]["operations"]]

    assert policies == expected["policies"] == observed["policies"], case_id
    assert transport.captured == expected["captured"] == observed["captured"], case_id
    assert transport.refused == expected["refused"] == observed["refused"], case_id
    assert transport.unsupported == expected["unsupported"] == observed["unsupported"], case_id
    assert set(transport.captured) <= ALLOWED_READ_OPERATIONS, case_id

    if expected.get("raises_discovery_gate_error") is True:
        for op in case["input"]["operations"]:
            with pytest.raises(DiscoveryGateError) as exc_info:
                assert_discovery_only(op)
            assert str(exc_info.value) == expected["refusal_reasons"][op], (case_id, op)
    elif expected.get("raises_discovery_gate_error") is False:
        for op in case["input"]["operations"]:
            assert_discovery_only(op)
            if gate_operation(op) is OperationPolicy.UNSUPPORTED:
                assert refusal_reason(op) == expected["refusal_reason"], (case_id, op)


def test_all_forbidden_operations_covered_and_fail_closed() -> None:
    fixture = _load_fixture()
    cases = _index_by_id(fixture["acceptance_cases"])
    covered_forbidden: set[str] = set()
    for cid in (
        "PAS-002-NEGATIVE-LAUNCH-AND-REGISTER-REFUSED",
        "PAS-003-NEGATIVE-START-RESUME-PAUSE-FINISH-REFUSED",
        "PAS-004-NEGATIVE-WORKLOAD-FOLD-OPT-IN-BOUNDARY",
        "PAS-005-NEGATIVE-CONFIG-AND-SLOT-MUTATION-REFUSED",
        "PAS-006-NEGATIVE-NETWORK-FALLBACK-REFUSED",
    ):
        covered_forbidden.update(cases[cid]["input"]["operations"])

    assert covered_forbidden == set(FORBIDDEN_OPERATIONS.keys())
    assert "opt-in" in FORBIDDEN_OPERATIONS["fold"]


def test_origin_permission_denied_captures_nothing_and_refuses_remediation() -> None:
    fixture = _load_fixture()
    case = _index_by_id(fixture["acceptance_cases"])[
        "PAS-010-NEGATIVE-ORIGIN-PERMISSION-DENIED-NO-CAPTURE"
    ]
    transport = MockTransport()
    for op in case["input"]["operations"]:
        transport.attempt(op)
    assert transport.captured == []

    remediation_policies = [
        transport.attempt(op).value for op in case["input"]["attempted_remediation"]
    ]
    assert remediation_policies == case["expected_outcome"]["remediation_policies"]
    assert transport.captured == case["expected_outcome"]["captured"] == []
    assert transport.refused == case["expected_outcome"]["refused"]
    assert transport.unsupported == case["expected_outcome"]["unsupported"] == []
    assert case["expected_outcome"]["config_mutated"] is False


def test_discovery_gate_module_is_offline_without_network_or_subprocess_imports() -> None:
    source = GATE_MODULE_PATH.read_text(encoding="utf-8")
    for forbidden_import in ("socket", "subprocess", "urllib", "http", "ctypes", "requests"):
        assert f"import {forbidden_import}" not in source
        assert f"from {forbidden_import}" not in source


def test_synthetic_observations_conform_to_v1_envelope() -> None:
    fixture = _load_fixture()
    obs_schema = json.loads(OBS_SCHEMA_PATH.read_text(encoding="utf-8"))
    required_fields = set(obs_schema["required"])
    allowed_fields = set(obs_schema["properties"].keys())
    allowed_quality_states = set(
        obs_schema["properties"]["quality"]["properties"]["state"]["enum"]
    )

    cases_by_id = _index_by_id(fixture["acceptance_cases"])
    for cid in (
        "PAS-001-POSITIVE-ALL-APPROVED-READS-CAPTURED",
        "PAS-004-NEGATIVE-WORKLOAD-FOLD-OPT-IN-BOUNDARY",
        "PAS-007-BOUNDARY-UNVERIFIED-READ-ROUTES-UNSUPPORTED",
        "PAS-010-NEGATIVE-ORIGIN-PERMISSION-DENIED-NO-CAPTURE",
    ):
        case = cases_by_id[cid]
        record = case["input"]["synthetic_observation"]
        assert required_fields <= set(record.keys()), cid
        assert set(record.keys()) <= allowed_fields, cid
        for uuid_field in ("source_id", "device_id", "observation_id"):
            assert UUID_RE.fullmatch(record[uuid_field]), f"{cid}: {uuid_field}"
        assert record["schema_version"] == "1.0.0", cid
        assert record["catalog_id"] is None, cid
        assert record["match_confidence"] is None, cid
        assert record["raw_value"] is not None, cid
        assert record["quality"]["state"] in allowed_quality_states, cid


def test_fixture_contains_zero_secrets_credentials_or_real_telemetry() -> None:
    fixture = _load_fixture()
    raw_text = FIXTURE_PATH.read_text(encoding="utf-8")
    for pattern in FORBIDDEN_SECRET_PATTERNS:
        assert not pattern.search(raw_text), f"Secret-like pattern matched: {pattern.pattern}"

    keys, strings = _walk_keys_and_strings(fixture)
    overlap = keys & FORBIDDEN_CREDENTIAL_AND_TELEMETRY_KEYS
    assert not overlap, f"Forbidden credential/telemetry keys found: {sorted(overlap)}"
    assert all(isinstance(s, str) for s in strings)
