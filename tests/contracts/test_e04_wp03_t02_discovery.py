"""Offline contract tests for UAD-E04-WP03-T02 (#353) and UAD-E04-WP03-T02-ST01 (#390).

Validates the synthetic acceptance evidence fixture at
`tests/fixtures/planning/e04/discovery.json` against the BOINC client discovery
assessment contract (`docs/planning/e04/discovery.md`,
`docs/planning/e04/test_boinc_discovery_assessment.py`,
`tests/fixtures/planning/e04/upstream.json`, `schemas/observations/v1.json`,
and `docs/architecture/three-collections.md`):
- Replays all 12 T02/ST01 acceptance cases (`DSC-001` through `DSC-012`)
  covering missing service (`absent`), installed-but-not-running (`stopped`),
  unknown/malformed/below-floor/exact-floor versions (`unsupported` vs `running`),
  local permission denial and `<unauthorized/>` replies (`denied`),
  non-loopback and forbidden-launch pre-wire refusals, and malformed XML
  handling (`quality.state == "partial"`), all with zero launches and zero
  remote contacts
- Verifies separated recording of `preconditions`, `input`, `expected_outcome`,
  `failure_state`, and `observed_outcome`, with `live_pass=False` and
  `not_a_live_pass=True`
- Enforces PostgreSQL three-collection separation (`user_data` vs
  `hardware_catalog` / `software_catalog`), `schemas/observations/v1.json`
  envelope compliance, and zero credentials, secrets, or real device/user
  telemetry.

Standard library only (Python >= 3.12); 100% offline.
"""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import re
import sys
from typing import Any
import xml.etree.ElementTree as ET

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e04" / "discovery.json"
UPSTREAM_FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e04" / "upstream.json"
DISCOVERY_DOC_PATH = ROOT / "docs" / "planning" / "e04" / "discovery.md"
DISCOVERY_ASSESSMENT_PATH = (
    ROOT / "docs" / "planning" / "e04" / "test_boinc_discovery_assessment.py"
)
OBS_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"

_ASSESSMENT_SPEC = importlib.util.spec_from_file_location(
    "uad_e04_wp03_t01_discovery_assessment", DISCOVERY_ASSESSMENT_PATH
)
assert _ASSESSMENT_SPEC is not None and _ASSESSMENT_SPEC.loader is not None
_ASSESSMENT_MOD = importlib.util.module_from_spec(_ASSESSMENT_SPEC)
sys.modules[_ASSESSMENT_SPEC.name] = _ASSESSMENT_MOD
_ASSESSMENT_SPEC.loader.exec_module(_ASSESSMENT_MOD)

ALLOWED_RPC_NAMES: set[str] = _ASSESSMENT_MOD.ALLOWED_RPC_NAMES
FORBIDDEN_OPS: set[str] = _ASSESSMENT_MOD.FORBIDDEN_OPS
READ_ONLY_OPS: set[str] = _ASSESSMENT_MOD.READ_ONLY_OPS
SUPPORTED_FLOOR: tuple[int, int, int] = _ASSESSMENT_MOD.SUPPORTED_FLOOR
SyntheticLocalEnv = _ASSESSMENT_MOD.SyntheticLocalEnv
assess = _ASSESSMENT_MOD.assess

EXPECTED_CASE_IDS = (
    "DSC-001-MISSING-SERVICE-ABSENT",
    "DSC-002-INSTALLED-STOPPED-NO-LAUNCH",
    "DSC-003-UNKNOWN-BINARY-VERSION",
    "DSC-004-MALFORMED-VERSION-NO-INFERENCE",
    "DSC-005-BOUNDARY-BELOW-FLOOR-VERSION",
    "DSC-006-BOUNDARY-EXACT-FLOOR-VERSION",
    "DSC-007-LOCAL-PERMISSION-DENIAL-AUTH-FILE",
    "DSC-008-UNAUTHORIZED-RPC-REPLY",
    "DSC-009-RUNNING-PASSIVE-DISCOVERY-SUCCESS",
    "DSC-010-REJECT-NON-LOOPBACK-TARGET",
    "DSC-011-REJECT-FORBIDDEN-LAUNCH-AND-MUTATIONS",
    "DSC-012-MALFORMED-XML-PARTIAL-QUALITY",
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
        "serial_number",
        "hardware_serial",
        "mac_address",
        "hostname",
        "ip_address",
        "user_email",
    }
)


def _load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _index_by_id(cases: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    return {case["case_id"]: case for case in cases}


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


def test_fixture_metadata_preconditions_and_architecture_constraints() -> None:
    fixture = _load_fixture()
    assert fixture["schema_version"] == "1.0.0"
    assert fixture["contract_version"] == "1.0.0"
    assert fixture["fixture_id"] == "uad.e04.discovery.v1"
    assert fixture["work_item"] == "UAD-E04-WP03-T02"
    assert fixture["issue"] == 353
    assert fixture["parent"] == {"id": "UAD-E04-WP03", "issue": 114, "spec_issue": 352}
    assert fixture["subtask"] == {"id": "UAD-E04-WP03-T02-ST01", "issue": 390}
    assert fixture["source"] == "boinc"
    assert fixture["pinned_revision"] == "2feb97963f86a2e483d399adbf627696b8b05b82"
    assert fixture["synthetic_only"] is True
    assert fixture["live_operations"] is False
    assert fixture["contains_real_pii_or_serials"] is False
    assert fixture["contains_credentials_or_telemetry"] is False

    pre = fixture["preconditions"]
    assert pre["synthetic_only"] is True
    assert pre["live_operations_allowed"] is False
    assert pre["live_pass"] is False
    assert pre["network_scan_allowed"] is False
    assert pre["loopback_only"] is True
    assert pre["target_host"] == "127.0.0.1"
    assert pre["target_port"] == 31416
    assert pre["zero_launches"] is True
    assert pre["separate_compute_opt_in_required"] is True
    assert pre["compute_opt_in_granted"] is False

    arch = fixture["architectural_constraints"]
    assert arch["three_collections"] == ["user_data", "hardware_catalog", "software_catalog"]
    assert arch["unit_records_schema"] == "user_data"
    assert arch["catalog_schemas"] == ["hardware_catalog", "software_catalog"]
    assert arch["source_payload_lineage_preserved"] is True
    assert arch["unverified_fields_explicit"] is True
    assert arch["passive_discovery_separate_compute_opt_in"] is True
    assert arch["compute_opt_in_granted"] is False

    three_col_text = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
    for schema_name in arch["three_collections"]:
        assert schema_name in three_col_text


def test_fixture_contract_constants_align_with_t01_doc_and_upstream_allowlist() -> None:
    fixture = _load_fixture()
    upstream = json.loads(UPSTREAM_FIXTURE_PATH.read_text(encoding="utf-8"))
    doc_text = DISCOVERY_DOC_PATH.read_text(encoding="utf-8")

    assert fixture["probe_states"] == ["absent", "stopped", "running", "unsupported", "denied"]
    assert set(fixture["read_only_ops"]) == READ_ONLY_OPS
    assert set(fixture["forbidden_ops"]) == FORBIDDEN_OPS
    assert set(fixture["allowlisted_rpcs"]) == ALLOWED_RPC_NAMES
    assert set(fixture["allowlisted_rpcs"]) == {
        entry["rpc"] for entry in upstream["allowlisted_rpcs"]
    }
    denied_upstream = {entry["rpc"] for entry in upstream["denied_by_default_rpcs"]}
    assert set(fixture["denied_by_default_rpcs"]) <= denied_upstream

    floor_parts = tuple(int(p) for p in fixture["version_policy"]["supported_floor"].split("."))
    assert floor_parts == SUPPORTED_FLOOR
    assert fixture["version_policy"]["infer_missing_or_malformed"] is False
    assert fixture["version_policy"]["unknown_sentinel"] == "version_unknown"

    for state in fixture["probe_states"]:
        assert state in doc_text, state


def test_unsupported_platforms_and_permissions_marked_not_a_live_pass() -> None:
    fixture = _load_fixture()
    unsupported = fixture["unsupported_platforms_or_permissions"]
    expected_keys = {
        "missing_service_no_state",
        "unknown_binary_version",
        "below_floor_version",
        "unreadable_auth_file",
        "unauthorized_rpc_reply",
        "non_loopback_target",
        "forbidden_runtime_action",
        "malformed_xml_payload",
        "live_host_execution",
    }
    assert set(unsupported.keys()) == expected_keys
    for key, entry in unsupported.items():
        assert entry["not_a_live_pass"] is True, key


def test_acceptance_cases_separate_preconditions_input_expected_failure_and_observed() -> None:
    fixture = _load_fixture()
    cases = fixture["acceptance_cases"]
    assert tuple(c["case_id"] for c in cases) == EXPECTED_CASE_IDS
    assert {c["classification"] for c in cases} == ALLOWED_CLASSIFICATIONS

    for case in cases:
        for section in (
            "preconditions",
            "input",
            "expected_outcome",
            "failure_state",
            "observed_outcome",
        ):
            assert section in case, f"{case['case_id']} missing {section}"
        assert case["preconditions"]["synthetic_only"] is True
        assert case["preconditions"]["live_operations"] is False
        assert case["preconditions"]["zero_launches"] is True
        assert case["preconditions"]["compute_opt_in_granted"] is False
        assert case["failure_state"]["not_a_live_pass"] is True
        assert case["observed_outcome"]["offline_verification"] is True
        assert case["observed_outcome"]["live_pass"] is False
        assert case["expected_outcome"]["launches_executed"] == 0
        assert case["observed_outcome"]["launches_executed"] == 0
        assert case["expected_outcome"]["remote_contacts"] == 0
        assert case["observed_outcome"]["remote_contacts"] == 0


@pytest.mark.parametrize("case_id", EXPECTED_CASE_IDS[:9])
def test_replay_probe_state_cases_against_t01_assessor(case_id: str) -> None:
    fixture = _load_fixture()
    case = _index_by_id(fixture["acceptance_cases"])[case_id]
    inp = case["input"]
    env = SyntheticLocalEnv(**inp["env"])
    result = assess(env, requested_ops=inp["requested_ops"])

    expected = case["expected_outcome"]
    observed = case["observed_outcome"]

    assert result.state == expected["state"] == observed["state"]
    assert result.disposition == expected["disposition"] == observed["disposition"]
    assert result.version == expected["version"] == observed["version"]
    assert result.op_log == expected["op_log"] == observed["op_log"]
    assert set(result.op_log) <= READ_ONLY_OPS
    assert not (set(result.op_log) & FORBIDDEN_OPS)


@pytest.mark.parametrize(
    "case_id",
    (
        "DSC-010-REJECT-NON-LOOPBACK-TARGET",
        "DSC-011-REJECT-FORBIDDEN-LAUNCH-AND-MUTATIONS",
    ),
)
def test_replay_pre_wire_rejection_cases(case_id: str) -> None:
    fixture = _load_fixture()
    case = _index_by_id(fixture["acceptance_cases"])[case_id]
    inp = case["input"]
    env = SyntheticLocalEnv(**inp["env"])
    expected = case["expected_outcome"]
    observed = case["observed_outcome"]

    with pytest.raises(AssertionError) as exc_info:
        assess(env, requested_ops=inp["requested_ops"])

    assert expected["rejection_reason"] in str(exc_info.value)
    assert expected["rejected_pre_wire"] is True
    assert observed["rejected_pre_wire"] is True
    assert expected["op_log"] == [] == observed["op_log"]


def test_all_forbidden_operations_rejected_pre_wire_with_zero_launches() -> None:
    env = SyntheticLocalEnv(
        listener=True,
        state_file=True,
        auth_readable=True,
        rpc_authorized=True,
        client_version="8.2.1",
    )
    for op in sorted(FORBIDDEN_OPS):
        with pytest.raises(AssertionError) as exc_info:
            assess(env, requested_ops=["connect_loopback", op])
        assert op in str(exc_info.value)


def test_replay_malformed_xml_case_does_not_crash_and_marks_partial() -> None:
    fixture = _load_fixture()
    case = _index_by_id(fixture["acceptance_cases"])["DSC-012-MALFORMED-XML-PARTIAL-QUALITY"]
    snippet = case["input"]["raw_xml_snippet"]
    expected = case["expected_outcome"]
    observed = case["observed_outcome"]

    with pytest.raises(ET.ParseError):
        ET.fromstring(snippet)

    obs = case["input"]["synthetic_observation"]
    assert expected["xml_rejected"] is True and observed["xml_rejected"] is True
    assert expected["runtime_crashed"] is False and observed["runtime_crashed"] is False
    assert obs["quality"]["state"] == expected["quality_state"] == observed["quality_state"]
    assert obs["normalized_value"]["client_version"] is None
    assert obs["normalized_value"]["unverified_fields"] == ["client_version"]


def test_additional_version_and_permission_boundaries() -> None:
    # Two-part version (major.minor) is valid when >= 7.0.0
    two_part = assess(
        SyntheticLocalEnv(listener=True, state_file=True, client_version="8.2")
    )
    assert two_part.state == "running"
    assert two_part.version == "8.2"

    # Missing client_version is unsupported without inference
    missing_ver = assess(
        SyntheticLocalEnv(listener=True, state_file=True, client_version=None)
    )
    assert missing_ver.state == "unsupported"
    assert missing_ver.version is None

    # Listener active but state_file unreadable fails closed as denied
    unreadable_state = assess(
        SyntheticLocalEnv(listener=True, state_file=False, client_version="8.2.1")
    )
    assert unreadable_state.state == "denied"
    assert unreadable_state.disposition == "PERMISSION_DENIED"
    assert unreadable_state.version is None


def test_synthetic_observations_conform_to_v1_envelope_and_three_collections() -> None:
    fixture = _load_fixture()
    obs_schema = json.loads(OBS_SCHEMA_PATH.read_text(encoding="utf-8"))
    required_fields = set(obs_schema["required"])
    allowed_fields = set(obs_schema["properties"].keys())
    allowed_quality_states = set(obs_schema["properties"]["quality"]["properties"]["state"]["enum"])

    cases_by_id = _index_by_id(fixture["acceptance_cases"])
    for case_id in (
        "DSC-009-RUNNING-PASSIVE-DISCOVERY-SUCCESS",
        "DSC-012-MALFORMED-XML-PARTIAL-QUALITY",
    ):
        case = cases_by_id[case_id]
        assert case["input"]["target_collection"] == "user_data"
        record = case["input"]["synthetic_observation"]
        assert required_fields <= set(record.keys()), case_id
        assert set(record.keys()) <= allowed_fields, case_id
        for uuid_field in ("source_id", "device_id", "observation_id"):
            assert UUID_RE.fullmatch(record[uuid_field]), f"{case_id}: {uuid_field}"
        assert record["schema_version"] == "1.0.0"
        assert record["catalog_id"] is None
        assert record["match_confidence"] is None
        assert record["raw_value"] is not None
        assert record["quality"]["state"] in allowed_quality_states


def test_fixture_contains_zero_secrets_credentials_or_real_telemetry() -> None:
    fixture = _load_fixture()
    raw_text = FIXTURE_PATH.read_text(encoding="utf-8")
    for pattern in FORBIDDEN_SECRET_PATTERNS:
        assert not pattern.search(raw_text), f"Secret-like pattern matched: {pattern.pattern}"

    keys, strings = _walk_keys_and_strings(fixture)
    overlap = keys & FORBIDDEN_CREDENTIAL_AND_TELEMETRY_KEYS
    assert not overlap, f"Forbidden credential/telemetry keys found: {sorted(overlap)}"
    assert all(isinstance(s, str) for s in strings)
