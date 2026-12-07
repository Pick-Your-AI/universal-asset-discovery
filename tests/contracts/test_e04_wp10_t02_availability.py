"""Offline contract tests for UAD-E04-WP10-T02 (#367) and UAD-E04-WP10-T02-ST01 (#397).

Validates the synthetic acceptance evidence fixture at
`tests/fixtures/planning/e04/availability.json` against the BOINC passive
resource availability contract (`collectors/boinc/resource-availability/boinc_availability.py`,
`docs/planning/e04/availability.md`, `collectors/boinc/boinc-rpc-api-integration/boinc_rpc_client.py`,
`schemas/observations/v1.json`, and `docs/architecture/three-collections.md`):
- Preserves all T01 top-level keys (`contract_version`, `source`, `rpc`,
  `run_mode_labels`, `forbidden_rpcs`, `privacy_gated_fields`, `now`) and all
  5 original `cases` unchanged so zero T01 tests break
- Replays all 12 T02/ST01 acceptance cases (`AVL-001` through `AVL-012`)
  covering running (`none`), paused (`idle_throttle_or_quota`), battery (`1`,
  `16384`, `32768`), user-suspended (`4`), ambiguous/unparseable suspend reason,
  absent `<cc_status>` (`unknown`), unknown run modes & missing/invalid disk
  quota, scoped omission of project/task details and privacy-gated fields,
  missing `<host_info>` (`ValueError`), malformed XML (`ParseError`), and
  pre-wire refusal of forbidden transition/mutation RPCs (`set_run_mode`,
  `set_gpu_mode`, `set_network_mode`, `set_global_prefs_override`,
  `run_benchmarks`)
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

from dataclasses import fields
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

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e04" / "availability.json"
AVAILABILITY_MODULE_PATH = (
    ROOT / "collectors" / "boinc" / "resource-availability" / "boinc_availability.py"
)
AVAILABILITY_TEST_PATH = (
    ROOT / "collectors" / "boinc" / "resource-availability" / "test_boinc_availability.py"
)
AVAILABILITY_DOC_PATH = ROOT / "docs" / "planning" / "e04" / "availability.md"
RPC_CLIENT_PATH = (
    ROOT / "collectors" / "boinc" / "boinc-rpc-api-integration" / "boinc_rpc_client.py"
)
OBS_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"


def _load_module(mod_name: str, path: Path) -> Any:
    """Load a module from path with sys.modules registered pre-exec."""
    if mod_name in sys.modules:
        return sys.modules[mod_name]
    spec = importlib.util.spec_from_file_location(mod_name, path)
    assert spec is not None and spec.loader is not None, f"cannot load {path}"
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


avail_mod = _load_module("uad_e04_wp10_t01_boinc_availability", AVAILABILITY_MODULE_PATH)
rpc_client_mod = _load_module("uad_e04_wp11_t01_boinc_rpc_client", RPC_CLIENT_PATH)

ResourceAvailability = avail_mod.ResourceAvailability
collect_availability = avail_mod.collect_availability
classify_suspend = avail_mod.classify_suspend
RUN_MODE_LABELS: dict[str, str] = avail_mod.RUN_MODE_LABELS
FORBIDDEN_RPCS: frozenset[str] = avail_mod.FORBIDDEN_RPCS
PRIVACY_GATED_FIELDS: frozenset[str] = avail_mod.PRIVACY_GATED_FIELDS

BoincRpcClient = rpc_client_mod.BoincRpcClient
MUTATING_RPCS: frozenset[str] = rpc_client_mod.MUTATING_RPCS
RpcClientError = rpc_client_mod.RpcClientError

EXPECTED_T01_CASE_IDS = (
    "none_running",
    "paused_idle_throttle",
    "battery_state",
    "suspended_state",
    "ambiguous_state",
)

EXPECTED_ACCEPTANCE_CASE_IDS = (
    "AVL-001-POSITIVE-NONE-RUNNING",
    "AVL-002-POSITIVE-PAUSED-IDLE-THROTTLE",
    "AVL-003-POSITIVE-BATTERY-ON-BATTERIES",
    "AVL-004-BOUNDARY-BATTERY-CHARGING-OR-OVERHEATED",
    "AVL-005-POSITIVE-SUSPENDED-USER-REQUEST",
    "AVL-006-NEGATIVE-AMBIGUOUS-SUSPEND-REASON",
    "AVL-007-BOUNDARY-ABSENT-CC-STATUS-UNKNOWN",
    "AVL-008-BOUNDARY-UNKNOWN-MODES-AND-MISSING-DISK-QUOTA",
    "AVL-009-BOUNDARY-SCOPED-OMITS-PROJECTS-TASKS-AND-PRIVACY-FIELDS",
    "AVL-010-NEGATIVE-MISSING-HOST-INFO-REJECTED",
    "AVL-011-NEGATIVE-MALFORMED-XML-REJECTED",
    "AVL-012-NEGATIVE-FORBIDDEN-TRANSITION-REQUEST-REFUSED",
)

ALLOWED_CLASSIFICATIONS = frozenset({"positive", "negative", "boundary"})
PROJECT_TASK_DETAIL_FIELDS = frozenset(
    {"projects", "tasks", "project_name", "task_name", "workunit", "results"}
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
        "serial_number",
        "hardware_serial",
        "mac_address",
        "hostname",
        "ip_address",
        "user_email",
        "host_cpid",
        "gui_rpc_auth",
    }
)


class _RecordingLoopbackTransport:
    """In-memory stub transport that fails if any unexpected wire traffic occurs."""

    def __init__(self) -> None:
        self.connect_calls: list[tuple[str, int]] = []
        self.sent_frames: list[bytes] = []

    def connect(self, host: str, port: int) -> None:
        self.connect_calls.append((host, port))

    def send(self, frame: bytes) -> None:
        self.sent_frames.append(frame)

    def recv_frame(self, delimiter: bytes, max_bytes: int, timeout: float) -> bytes:
        del delimiter, max_bytes, timeout
        raise AssertionError("forbidden RPC must be rejected pre-wire")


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


def test_deliverable_paths_and_no_unwanted_init_files() -> None:
    for path in (
        FIXTURE_PATH,
        AVAILABILITY_MODULE_PATH,
        AVAILABILITY_TEST_PATH,
        AVAILABILITY_DOC_PATH,
        RPC_CLIENT_PATH,
        OBS_SCHEMA_PATH,
        THREE_COLLECTIONS_PATH,
    ):
        assert path.is_file(), f"missing deliverable/reference: {path}"

    for directory in (
        ROOT / "tests" / "contracts",
        ROOT / "tests" / "fixtures" / "planning" / "e04",
        ROOT / "docs",
        ROOT / "docs" / "planning" / "e04",
        ROOT / "schemas",
        ROOT / "collectors",
    ):
        assert not (directory / "__init__.py").exists(), f"unexpected __init__.py in {directory}"


def test_t01_keys_and_cases_preserved_intact() -> None:
    fixture = _load_fixture()
    assert fixture["contract_version"] == "1.0.0"
    assert fixture["source"] == "boinc"
    assert fixture["rpc"] == "get_cc_status"
    assert fixture["run_mode_labels"] == RUN_MODE_LABELS
    assert set(fixture["forbidden_rpcs"]) == FORBIDDEN_RPCS
    assert set(fixture["privacy_gated_fields"]) == PRIVACY_GATED_FIELDS
    assert fixture["now"] == 1735689600.0

    t01_cases = fixture["cases"]
    assert tuple(c["case_id"] for c in t01_cases) == EXPECTED_T01_CASE_IDS
    for case in t01_cases:
        result = collect_availability(case["host_info"], now=fixture["now"])
        expected = case["expected"]
        assert result.task_mode == expected["task_mode"], case["case_id"]
        assert result.gpu_mode == expected["gpu_mode"], case["case_id"]
        assert result.network_mode == expected["network_mode"], case["case_id"]
        assert result.suspend_state == expected["suspend_state"], case["case_id"]
        assert result.suspend_reason == expected["suspend_reason"], case["case_id"]
        assert result.disk_available_bytes == expected["disk_available_bytes"], case["case_id"]
        assert result.disk_total_bytes == expected["disk_total_bytes"], case["case_id"]
        assert result.transition_requested is expected["transition_requested"], case["case_id"]


def test_t02_metadata_preconditions_and_three_collections_constraints() -> None:
    fixture = _load_fixture()
    assert fixture["fixture_id"] == "uad.e04.availability.v1"
    assert fixture["work_item"] == "UAD-E04-WP10-T02"
    assert fixture["issue"] == 367
    assert fixture["parent"] == {"id": "UAD-E04-WP10", "issue": 122, "spec_issue": 366}
    assert fixture["subtask"] == {"id": "UAD-E04-WP10-T02-ST01", "issue": 397}
    assert fixture["pinned_revision"] == "2feb97963f86a2e483d399adbf627696b8b05b82"
    assert fixture["synthetic_only"] is True
    assert fixture["live_operations"] is False
    assert fixture["contains_real_pii_or_serials"] is False
    assert fixture["contains_credentials_or_telemetry"] is False

    pre = fixture["preconditions"]
    assert pre["synthetic_only"] is True
    assert pre["live_operations_allowed"] is False
    assert pre["live_pass"] is False
    assert pre["network_access"] == "disabled"
    assert pre["loopback_only"] is True
    assert pre["target_host"] == "127.0.0.1"
    assert pre["target_port"] == 31416
    assert pre["transition_requests_allowed"] is False
    assert pre["preference_mutation_allowed"] is False
    assert pre["execution_trigger_allowed"] is False
    assert pre["separate_compute_opt_in_required"] is True
    assert pre["compute_opt_in_granted"] is False
    assert pre["observed_at_reference"] == 1735689600.0

    arch = fixture["architectural_constraints"]
    assert arch["three_collections"] == ["user_data", "hardware_catalog", "software_catalog"]
    assert arch["unit_records_schema"] == "user_data"
    assert arch["catalog_schemas"] == ["hardware_catalog", "software_catalog"]
    assert arch["observation_envelope_schema_version"] == "1.0.0"
    assert arch["source_payload_lineage_preserved"] is True
    assert arch["unverified_fields_explicit"] is True
    assert arch["passive_discovery_separate_compute_opt_in"] is True
    assert arch["compute_opt_in_granted"] is False
    assert arch["availability_is_observation_not_authorization"] is True
    assert arch["availability_is_not_capacity_promise"] is True
    assert arch["project_and_task_details_omitted"] is True
    assert set(arch["privacy_gated_fields_excluded"]) == PRIVACY_GATED_FIELDS

    three_col_text = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
    for schema_name in arch["three_collections"]:
        assert schema_name in three_col_text

    doc_text = AVAILABILITY_DOC_PATH.read_text(encoding="utf-8")
    for state in ("none", "battery", "suspended", "paused", "ambiguous", "unknown"):
        assert state in doc_text, f"state '{state}' missing from availability.md"


def test_unsupported_platforms_and_permissions_marked_not_a_live_pass() -> None:
    fixture = _load_fixture()
    unsupported = fixture["unsupported_platforms_or_permissions"]
    expected_keys = {
        "missing_host_info_element",
        "malformed_xml_payload",
        "absent_cc_status_or_suspend_reason",
        "unparseable_suspend_reason",
        "unknown_run_mode_code",
        "missing_or_invalid_disk_quota",
        "forbidden_transition_rpc_request",
        "privacy_gated_or_project_task_elements_in_reply",
        "live_host_boinc_rpc_execution",
    }
    assert set(unsupported.keys()) == expected_keys
    for key, entry in unsupported.items():
        assert entry["not_a_live_pass"] is True, key
        assert entry["disposition"], key


def test_acceptance_cases_separate_preconditions_input_expected_failure_and_observed() -> None:
    fixture = _load_fixture()
    cases = fixture["acceptance_cases"]
    assert tuple(c["case_id"] for c in cases) == EXPECTED_ACCEPTANCE_CASE_IDS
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
        assert case["preconditions"]["transition_requests_allowed"] is False
        assert case["preconditions"]["compute_opt_in_granted"] is False
        assert case["failure_state"]["not_a_live_pass"] is True
        assert case["observed_outcome"]["offline_verification"] is True
        assert case["observed_outcome"]["live_pass"] is False
        assert case["expected_outcome"]["transition_requested"] is False
        assert case["observed_outcome"]["transition_requested"] is False
        assert case["expected_outcome"]["launches_executed"] == 0
        assert case["observed_outcome"]["launches_executed"] == 0


@pytest.mark.parametrize("case_id", EXPECTED_ACCEPTANCE_CASE_IDS[:9])
def test_replay_xml_availability_cases_against_contract(case_id: str) -> None:
    fixture = _load_fixture()
    case = _index_by_id(fixture["acceptance_cases"])[case_id]
    assert case["input"]["kind"] == "xml_reply"

    result = collect_availability(
        case["input"]["xml_payload"],
        now=case["preconditions"]["now"],
    )
    expected = case["expected_outcome"]
    observed = case["observed_outcome"]

    assert result.task_mode == expected["task_mode"] == observed["task_mode"]
    assert result.gpu_mode == expected["gpu_mode"] == observed["gpu_mode"]
    assert result.network_mode == expected["network_mode"] == observed["network_mode"]
    assert result.suspend_state == expected["suspend_state"] == observed["suspend_state"]
    assert result.suspend_reason == expected["suspend_reason"] == observed["suspend_reason"]
    assert (
        result.disk_available_bytes
        == expected["disk_available_bytes"]
        == observed["disk_available_bytes"]
    )
    assert (
        result.disk_total_bytes
        == expected["disk_total_bytes"]
        == observed["disk_total_bytes"]
    )
    assert result.observed_at == expected["observed_at"] == observed["observed_at"]
    assert list(result.unknown_fields) == expected["unknown_fields"] == observed["unknown_fields"]
    assert result.transition_requested is False
    assert result.unverified is True
    assert expected["unverified"] is True and observed["unverified"] is True

    result_field_names = {f.name for f in fields(ResourceAvailability)}
    assert result_field_names.isdisjoint(PROJECT_TASK_DETAIL_FIELDS)
    assert result_field_names.isdisjoint(PRIVACY_GATED_FIELDS)


def test_replay_missing_host_info_rejection_case() -> None:
    fixture = _load_fixture()
    case = _index_by_id(fixture["acceptance_cases"])["AVL-010-NEGATIVE-MISSING-HOST-INFO-REJECTED"]
    expected = case["expected_outcome"]
    observed = case["observed_outcome"]

    with pytest.raises(ValueError) as exc_info:
        collect_availability(case["input"]["xml_payload"], now=case["preconditions"]["now"])

    assert expected["error_substring"] in str(exc_info.value)
    assert observed["error_substring"] in str(exc_info.value)
    assert expected["record_fabricated"] is False
    assert observed["record_fabricated"] is False


def test_replay_malformed_xml_rejection_case() -> None:
    fixture = _load_fixture()
    case = _index_by_id(fixture["acceptance_cases"])["AVL-011-NEGATIVE-MALFORMED-XML-REJECTED"]
    expected = case["expected_outcome"]
    observed = case["observed_outcome"]

    with pytest.raises(ET.ParseError):
        collect_availability(case["input"]["xml_payload"], now=case["preconditions"]["now"])

    assert expected["raises"] == "ParseError" == observed["raises"]
    assert expected["record_fabricated"] is False
    assert observed["record_fabricated"] is False


def test_replay_forbidden_transition_requests_refused_pre_wire() -> None:
    fixture = _load_fixture()
    case = _index_by_id(fixture["acceptance_cases"])[
        "AVL-012-NEGATIVE-FORBIDDEN-TRANSITION-REQUEST-REFUSED"
    ]
    requested_rpcs = case["input"]["requested_rpcs"]
    assert set(requested_rpcs) == FORBIDDEN_RPCS
    assert FORBIDDEN_RPCS <= MUTATING_RPCS

    transport = _RecordingLoopbackTransport()
    client = BoincRpcClient(transport)
    for rpc_name in requested_rpcs:
        with pytest.raises(RpcClientError) as exc_info:
            client.rpc(rpc_name)
        assert exc_info.value.disposition == case["expected_outcome"]["disposition"]

    assert transport.connect_calls == []
    assert transport.sent_frames == []
    assert case["expected_outcome"]["wire_bytes_sent"] == 0
    assert case["observed_outcome"]["wire_bytes_sent"] == 0


def test_classify_suspend_and_run_mode_boundaries() -> None:
    assert classify_suspend("0") == ("none", "none")
    assert classify_suspend("1") == ("battery", "batteries")
    assert classify_suspend("16384") == ("battery", "battery_charging_or_overheated")
    assert classify_suspend("32768") == ("battery", "battery_charging_or_overheated")
    assert classify_suspend("4") == ("suspended", "user_request")
    assert classify_suspend("2") == ("paused", "idle_throttle_or_quota")
    assert classify_suspend("64") == ("paused", "idle_throttle_or_quota")
    assert classify_suspend("2048") == ("paused", "idle_throttle_or_quota")
    assert classify_suspend("not-a-number") == ("ambiguous", None)
    assert classify_suspend("   ") == ("ambiguous", None)
    assert classify_suspend(None) == ("unknown", None)
    assert RUN_MODE_LABELS == {"1": "always", "2": "auto", "3": "never"}


def test_synthetic_observations_conform_to_v1_envelope_and_user_data() -> None:
    fixture = _load_fixture()
    obs_schema = json.loads(OBS_SCHEMA_PATH.read_text(encoding="utf-8"))
    required_fields = set(obs_schema["required"])
    allowed_fields = set(obs_schema["properties"].keys())
    allowed_quality_states = set(
        obs_schema["properties"]["quality"]["properties"]["state"]["enum"]
    )

    cases_by_id = _index_by_id(fixture["acceptance_cases"])
    for case_id in (
        "AVL-001-POSITIVE-NONE-RUNNING",
        "AVL-006-NEGATIVE-AMBIGUOUS-SUSPEND-REASON",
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
