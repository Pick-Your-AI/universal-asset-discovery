"""Offline negative & boundary contract replay tests for UAD-E04-WP10-T02-ST01 (#397).

Replays every negative and boundary case in
``tests/fixtures/planning/e04/availability.json`` against the real BOINC passive
resource availability module
(``collectors/boinc/resource-availability/boinc_availability.py``), the
read-only GUI RPC client
(``collectors/boinc/boinc-rpc-api-integration/boinc_rpc_client.py``), and the
parent T02 contract suite
(``tests/contracts/test_e04_wp10_t02_availability.py``):
- Registers unique ``sys.modules`` keys (``uad_e04_wp10_t02_st01_*``) before
  ``exec_module`` and verifies no ``__init__.py`` exists in contract, fixture,
  doc, schema, or collector directories.
- Enforces separate recording of ``preconditions``, ``input``,
  ``expected_outcome``, ``failure_state``, and ``observed_outcome`` with
  ``synthetic_only=True``, ``live_operations=False``, ``live_pass=False``,
  ``not_a_live_pass=True``, and ``offline_verification=True``.
- Replays paused, battery, suspended, ambiguous, unknown, missing-quota,
  scoped-omission, missing-``<host_info>``, malformed-XML, and forbidden
  transition RPC cases under an offline guard blocking sockets and subprocesses,
  asserting zero transition requests (``transition_requested=False``) and zero
  launched executions (``launches_executed=0``).
- Verifies unsupported platform/permission dispositions, frozen immutability of
  ``ResourceAvailability``, non-leakage of project/task and privacy-gated
  fields, PostgreSQL three-collection separation (``user_data`` vs.
  ``hardware_catalog`` / ``software_catalog``), and
  ``schemas/observations/v1.json`` envelope compliance.

100% offline; Python 3.12+ standard library + pytest only; synthetic data only.
"""

from __future__ import annotations

import copy
from dataclasses import FrozenInstanceError, fields
import importlib.util
import json
from pathlib import Path
import re
import socket
import subprocess
import sys
from typing import Any
import unittest.mock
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
RPC_CLIENT_PATH = (
    ROOT / "collectors" / "boinc" / "boinc-rpc-api-integration" / "boinc_rpc_client.py"
)
PARENT_T02_PATH = ROOT / "tests" / "contracts" / "test_e04_wp10_t02_availability.py"
AVAILABILITY_DOC_PATH = ROOT / "docs" / "planning" / "e04" / "availability.md"
OBS_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
ST01_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E04-WP10-T02-ST01.md"

MODULE_KEY_PREFIX = "uad_e04_wp10_t02_st01_"
AVAIL_MODULE_KEY = f"{MODULE_KEY_PREFIX}boinc_availability"
RPC_MODULE_KEY = f"{MODULE_KEY_PREFIX}boinc_rpc_client"
PARENT_T02_MODULE_KEY = f"{MODULE_KEY_PREFIX}parent_t02_availability"

LEGACY_STATE_AND_BOUNDARY_CASE_IDS = (
    "none_running",
    "paused_idle_throttle",
    "battery_state",
    "suspended_state",
    "ambiguous_state",
)

ACCEPTANCE_BOUNDARY_CASE_IDS = (
    "AVL-004-BOUNDARY-BATTERY-CHARGING-OR-OVERHEATED",
    "AVL-007-BOUNDARY-ABSENT-CC-STATUS-UNKNOWN",
    "AVL-008-BOUNDARY-UNKNOWN-MODES-AND-MISSING-DISK-QUOTA",
    "AVL-009-BOUNDARY-SCOPED-OMITS-PROJECTS-TASKS-AND-PRIVACY-FIELDS",
)

ACCEPTANCE_NEGATIVE_CASE_IDS = (
    "AVL-006-NEGATIVE-AMBIGUOUS-SUSPEND-REASON",
    "AVL-010-NEGATIVE-MISSING-HOST-INFO-REJECTED",
    "AVL-011-NEGATIVE-MALFORMED-XML-REJECTED",
    "AVL-012-NEGATIVE-FORBIDDEN-TRANSITION-REQUEST-REFUSED",
)

ACCEPTANCE_NEGATIVE_AND_BOUNDARY_CASE_IDS = (
    "AVL-004-BOUNDARY-BATTERY-CHARGING-OR-OVERHEATED",
    "AVL-006-NEGATIVE-AMBIGUOUS-SUSPEND-REASON",
    "AVL-007-BOUNDARY-ABSENT-CC-STATUS-UNKNOWN",
    "AVL-008-BOUNDARY-UNKNOWN-MODES-AND-MISSING-DISK-QUOTA",
    "AVL-009-BOUNDARY-SCOPED-OMITS-PROJECTS-TASKS-AND-PRIVACY-FIELDS",
    "AVL-010-NEGATIVE-MISSING-HOST-INFO-REJECTED",
    "AVL-011-NEGATIVE-MALFORMED-XML-REJECTED",
    "AVL-012-NEGATIVE-FORBIDDEN-TRANSITION-REQUEST-REFUSED",
)

SIMULATED_STATE_CASE_IDS = (
    "AVL-002-POSITIVE-PAUSED-IDLE-THROTTLE",
    "AVL-003-POSITIVE-BATTERY-ON-BATTERIES",
    "AVL-004-BOUNDARY-BATTERY-CHARGING-OR-OVERHEATED",
    "AVL-005-POSITIVE-SUSPENDED-USER-REQUEST",
    "AVL-006-NEGATIVE-AMBIGUOUS-SUSPEND-REASON",
)

EXPECTED_UNSUPPORTED_KEYS = frozenset(
    {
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
)

PROJECT_TASK_DETAIL_FIELDS = frozenset(
    {"projects", "tasks", "project_name", "task_name", "workunit", "results"}
)
UUID_RE = re.compile(r"^[\da-f]{8}-(?:[\da-f]{4}-){3}[\da-f]{12}$")
ISO_DATETIME_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")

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


def _load_module(module_key: str, file_path: Path) -> Any:
    """Load a module via spec_from_file_location, registering sys.modules pre-exec."""
    assert module_key.startswith(MODULE_KEY_PREFIX), module_key
    existing = sys.modules.get(module_key)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(module_key, file_path)
    assert spec is not None and spec.loader is not None, f"cannot load {file_path}"
    mod = importlib.util.module_from_spec(spec)
    sys.modules[module_key] = mod
    spec.loader.exec_module(mod)
    return mod


AVAIL_MOD = _load_module(AVAIL_MODULE_KEY, AVAILABILITY_MODULE_PATH)
RPC_CLIENT_MOD = _load_module(RPC_MODULE_KEY, RPC_CLIENT_PATH)
PARENT_T02_MOD = _load_module(PARENT_T02_MODULE_KEY, PARENT_T02_PATH)


def _load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


FIXTURE: dict[str, Any] = _load_fixture()
ACCEPTANCE_CASES: list[dict[str, Any]] = FIXTURE["acceptance_cases"]
ACCEPTANCE_BY_ID: dict[str, dict[str, Any]] = {
    case["case_id"]: case for case in ACCEPTANCE_CASES
}
LEGACY_CASES_BY_ID: dict[str, dict[str, Any]] = {
    case["case_id"]: case for case in FIXTURE["cases"]
}


class _OfflineGuard:
    """Context manager blocking network connections and subprocess calls."""

    def __enter__(self) -> None:
        self._sock_patch = unittest.mock.patch.object(
            socket,
            "create_connection",
            side_effect=AssertionError("offline contract test: network access forbidden"),
        )
        self._subproc_patch = unittest.mock.patch.object(
            subprocess,
            "run",
            side_effect=AssertionError("offline contract test: subprocess forbidden"),
        )
        self._sock_patch.__enter__()
        self._subproc_patch.__enter__()

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self._subproc_patch.__exit__(exc_type, exc, tb)
        self._sock_patch.__exit__(exc_type, exc, tb)


class _StrictPreWireTransport:
    """Stub loopback transport that fails immediately if any wire I/O is attempted."""

    def __init__(self) -> None:
        self.connect_calls: list[tuple[str, int]] = []
        self.sent_frames: list[bytes] = []

    def connect(self, host: str, port: int) -> None:
        self.connect_calls.append((host, port))
        raise AssertionError(f"forbidden RPC attempted connect({host!r}, {port!r})")

    def send(self, frame: bytes) -> None:
        self.sent_frames.append(frame)
        raise AssertionError("forbidden RPC attempted send()")

    def recv_frame(self, delimiter: bytes, max_bytes: int, timeout: float) -> bytes:
        del delimiter, max_bytes, timeout
        raise AssertionError("forbidden RPC attempted recv_frame()")


def _replay_availability(xml_payload: str, *, now: float) -> Any:
    """Replay an XML availability payload offline under the socket/subprocess guard."""
    with _OfflineGuard():
        return AVAIL_MOD.collect_availability(xml_payload, now=now)


def _walk_keys_and_strings(node: Any) -> tuple[set[str], list[str]]:
    keys: set[str] = set()
    strings: list[str] = []
    if isinstance(node, dict):
        for key, value in node.items():
            keys.add(str(key).lower())
            sub_k, sub_s = _walk_keys_and_strings(value)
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


def _assert_availability_matches_outcome_block(
    result: Any,
    outcome: dict[str, Any],
    *,
    case_id: str,
) -> None:
    """Verify a ResourceAvailability instance against an expected or observed outcome dict."""
    assert isinstance(result, AVAIL_MOD.ResourceAvailability), case_id
    assert result.task_mode == outcome["task_mode"], case_id
    assert result.gpu_mode == outcome["gpu_mode"], case_id
    assert result.network_mode == outcome["network_mode"], case_id
    assert result.suspend_state == outcome["suspend_state"], case_id
    assert result.suspend_reason == outcome["suspend_reason"], case_id
    assert result.disk_available_bytes == outcome["disk_available_bytes"], case_id
    assert result.disk_total_bytes == outcome["disk_total_bytes"], case_id
    assert result.observed_at == outcome["observed_at"], case_id
    assert list(result.unknown_fields) == outcome["unknown_fields"], case_id
    assert result.transition_requested is outcome["transition_requested"] is False, case_id
    assert result.unverified is outcome["unverified"] is True, case_id
    assert outcome["project_task_details_omitted"] is True, case_id
    assert outcome["privacy_gated_fields_leaked"] == [], case_id
    assert outcome["launches_executed"] == 0, case_id


# ------------------------------------------------------------------ isolation & alignment


def test_unique_sys_modules_registration_and_no_forbidden_init_files() -> None:
    """Modules register under unique uad_e04_wp10_t02_st01_* keys without __init__.py."""
    for key, mod, path in (
        (AVAIL_MODULE_KEY, AVAIL_MOD, AVAILABILITY_MODULE_PATH),
        (RPC_MODULE_KEY, RPC_CLIENT_MOD, RPC_CLIENT_PATH),
        (PARENT_T02_MODULE_KEY, PARENT_T02_MOD, PARENT_T02_PATH),
    ):
        assert key.startswith(MODULE_KEY_PREFIX), key
        assert key in sys.modules, key
        assert sys.modules[key] is mod, key
        assert Path(mod.__file__).resolve() == path.resolve(), key

    assert AVAIL_MODULE_KEY != RPC_MODULE_KEY != PARENT_T02_MODULE_KEY
    assert PARENT_T02_MOD.avail_mod is not AVAIL_MOD
    assert PARENT_T02_MOD.rpc_client_mod is not RPC_CLIENT_MOD

    for attr in (
        "CONTRACT_VERSION_STR",
        "RUN_MODE_LABELS",
        "FORBIDDEN_RPCS",
        "PRIVACY_GATED_FIELDS",
        "ResourceAvailability",
        "classify_suspend",
        "collect_availability",
    ):
        assert hasattr(AVAIL_MOD, attr), f"missing availability module attr: {attr}"

    for directory in (
        ROOT / "tests" / "contracts",
        ROOT / "tests" / "fixtures" / "planning" / "e04",
        ROOT / "docs",
        ROOT / "docs" / "planning" / "e04",
        ROOT / "schemas",
        ROOT / "collectors",
    ):
        assert not (directory / "__init__.py").exists(), f"forbidden __init__.py in {directory}"


def test_supporting_artifacts_and_st01_prompt_alignment() -> None:
    """Work-item spec, parent docs, three-collections doc, and fixture stay aligned."""
    for path in (
        FIXTURE_PATH,
        AVAILABILITY_MODULE_PATH,
        AVAILABILITY_TEST_PATH,
        RPC_CLIENT_PATH,
        PARENT_T02_PATH,
        AVAILABILITY_DOC_PATH,
        OBS_SCHEMA_PATH,
        THREE_COLLECTIONS_PATH,
        ST01_PROMPT_PATH,
    ):
        assert path.is_file(), f"missing artifact: {path.name}"

    prompt_text = ST01_PROMPT_PATH.read_text(encoding="utf-8")
    for marker in (
        "UAD-E04-WP10-T02-ST01",
        "not a live pass",
        "paused/battery/suspended/ambiguous",
        "no transition requests",
        "tests/fixtures/planning/e04/availability.json",
        "user_data",
        "hardware_catalog",
        "software_catalog",
    ):
        assert marker in prompt_text, f"missing prompt marker: {marker}"

    three_col_text = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
    for schema_name in ("user_data", "hardware_catalog", "software_catalog"):
        assert schema_name in three_col_text

    doc_text = AVAILABILITY_DOC_PATH.read_text(encoding="utf-8")
    for marker in (
        "none",
        "battery",
        "suspended",
        "paused",
        "ambiguous",
        "unknown",
        "FORBIDDEN_RPCS",
        "transition_requested",
        "unverified",
    ):
        assert marker in doc_text, f"missing doc marker: {marker}"


# ------------------------------------------------------------------ metadata, hygiene & inventory


def test_fixture_synthetic_only_non_live_and_zero_secrets_or_home_paths() -> None:
    """Fixture enforces synthetic_only=True, live_pass=False, and zero secrets/local paths."""
    fixture = _load_fixture()
    assert fixture["contract_version"] == AVAIL_MOD.CONTRACT_VERSION_STR == "1.0.0"
    assert fixture["fixture_id"] == "uad.e04.availability.v1"
    assert fixture["work_item"] == "UAD-E04-WP10-T02"
    assert fixture["issue"] == 367
    assert fixture["parent"] == {"id": "UAD-E04-WP10", "issue": 122, "spec_issue": 366}
    assert fixture["subtask"] == {"id": "UAD-E04-WP10-T02-ST01", "issue": 397}
    assert fixture["source"] == "boinc"
    assert fixture["rpc"] == "get_cc_status"
    assert fixture["pinned_revision"] == RPC_CLIENT_MOD.PINNED_REVISION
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

    raw_text = FIXTURE_PATH.read_text(encoding="utf-8")
    for pattern in FORBIDDEN_SECRET_PATTERNS:
        assert not pattern.search(raw_text), pattern.pattern
    assert not re.search(r"(?i)(?:/Users/|/home/|C:\\\\?Users\\\\?)", raw_text)

    keys, strings = _walk_keys_and_strings(fixture)
    overlap = keys & FORBIDDEN_CREDENTIAL_AND_TELEMETRY_KEYS
    assert not overlap, f"unexpected credential/telemetry keys: {sorted(overlap)}"
    for text in strings:
        for pattern in FORBIDDEN_SECRET_PATTERNS:
            assert not pattern.search(text), text


def test_case_inventory_separate_outcomes_and_unsupported_matrix() -> None:
    """All cases separate input/expected/failure/observed and unsupported dispositions hold."""
    assert tuple(c["case_id"] for c in FIXTURE["cases"]) == LEGACY_STATE_AND_BOUNDARY_CASE_IDS

    acc_cases = FIXTURE["acceptance_cases"]
    assert len(acc_cases) == 12
    assert len({c["case_id"] for c in acc_cases}) == 12
    assert (
        tuple(c["case_id"] for c in acc_cases if c["classification"] == "boundary")
        == ACCEPTANCE_BOUNDARY_CASE_IDS
    )
    assert (
        tuple(c["case_id"] for c in acc_cases if c["classification"] == "negative")
        == ACCEPTANCE_NEGATIVE_CASE_IDS
    )
    assert (
        tuple(
            c["case_id"]
            for c in acc_cases
            if c["classification"] in {"negative", "boundary"}
        )
        == ACCEPTANCE_NEGATIVE_AND_BOUNDARY_CASE_IDS
    )

    for case in acc_cases:
        cid = case["case_id"]
        pre = case["preconditions"]
        raw_input = case["input"]
        expected = case["expected_outcome"]
        failure_state = case["failure_state"]
        observed = case["observed_outcome"]

        for block in (pre, raw_input, expected, failure_state, observed):
            assert isinstance(block, dict), cid
        assert expected is not observed, cid
        assert set(expected.keys()) != set(observed.keys()), cid
        assert "offline_verification" in observed and "offline_verification" not in expected, cid
        assert "live_pass" in observed and "live_pass" not in expected, cid

        synthetic_only = bool(FIXTURE["synthetic_only"] and pre["synthetic_only"])
        live_pass = bool(pre["live_operations"] is True and observed["live_pass"] is True)
        assert synthetic_only is True, cid
        assert live_pass is False, cid
        assert pre["live_operations"] is False, cid
        assert pre["transition_requests_allowed"] is False, cid
        assert pre["compute_opt_in_granted"] is False, cid
        assert raw_input["target_collection"] == "user_data", cid
        assert failure_state["not_a_live_pass"] is True, cid
        assert observed["offline_verification"] is True, cid
        assert observed["live_pass"] is False, cid
        assert expected["transition_requested"] is False, cid
        assert observed["transition_requested"] is False, cid
        assert expected["launches_executed"] == 0, cid
        assert observed["launches_executed"] == 0, cid

    unsupported = FIXTURE["unsupported_platforms_or_permissions"]
    assert set(unsupported.keys()) == EXPECTED_UNSUPPORTED_KEYS
    for key, entry in unsupported.items():
        assert entry["not_a_live_pass"] is True, key
        assert isinstance(entry["disposition"], str) and entry["disposition"], key
        assert isinstance(entry["note"], str) and entry["note"], key


# ------------------------------------------------------------------ replay legacy T01 & state simulation


@pytest.mark.parametrize("case_id", LEGACY_STATE_AND_BOUNDARY_CASE_IDS)
def test_replay_legacy_t01_cases_including_paused_battery_suspended_ambiguous(
    case_id: str,
) -> None:
    """Legacy T01 availability cases replay cleanly offline with zero transition requests."""
    case = copy.deepcopy(LEGACY_CASES_BY_ID[case_id])
    expected = case["expected"]

    result = _replay_availability(case["host_info"], now=FIXTURE["now"])

    assert case == LEGACY_CASES_BY_ID[case_id], case_id
    assert isinstance(result, AVAIL_MOD.ResourceAvailability), case_id
    assert result.task_mode == expected["task_mode"], case_id
    assert result.gpu_mode == expected["gpu_mode"], case_id
    assert result.network_mode == expected["network_mode"], case_id
    assert result.suspend_state == expected["suspend_state"], case_id
    assert result.suspend_reason == expected["suspend_reason"], case_id
    assert result.disk_available_bytes == expected["disk_available_bytes"], case_id
    assert result.disk_total_bytes == expected["disk_total_bytes"], case_id
    assert result.transition_requested is expected["transition_requested"] is False, case_id
    assert result.unverified is True, case_id


@pytest.mark.parametrize("case_id", SIMULATED_STATE_CASE_IDS)
def test_replay_simulated_paused_battery_suspended_ambiguous_states_no_transitions(
    case_id: str,
) -> None:
    """Simulated paused/battery/suspended/ambiguous acceptance cases match expected and observed."""
    case = ACCEPTANCE_BY_ID[case_id]
    input_copy = copy.deepcopy(case["input"])
    expected = case["expected_outcome"]
    observed = case["observed_outcome"]

    result = _replay_availability(
        input_copy["xml_payload"],
        now=case["preconditions"]["now"],
    )

    assert input_copy == case["input"], case_id
    _assert_availability_matches_outcome_block(result, expected, case_id=case_id)
    _assert_availability_matches_outcome_block(result, observed, case_id=case_id)
    assert case["failure_state"]["not_a_live_pass"] is True, case_id


# ------------------------------------------------------------------ replay negative & boundary cases


@pytest.mark.parametrize(
    "case_id",
    (
        "AVL-004-BOUNDARY-BATTERY-CHARGING-OR-OVERHEATED",
        "AVL-006-NEGATIVE-AMBIGUOUS-SUSPEND-REASON",
        "AVL-007-BOUNDARY-ABSENT-CC-STATUS-UNKNOWN",
        "AVL-008-BOUNDARY-UNKNOWN-MODES-AND-MISSING-DISK-QUOTA",
        "AVL-009-BOUNDARY-SCOPED-OMITS-PROJECTS-TASKS-AND-PRIVACY-FIELDS",
    ),
)
def test_replay_xml_negative_and_boundary_cases_expected_vs_observed(
    case_id: str,
) -> None:
    """Negative/boundary XML cases replay offline and match expected and observed separately."""
    case = ACCEPTANCE_BY_ID[case_id]
    input_copy = copy.deepcopy(case["input"])
    expected = case["expected_outcome"]
    failure_state = case["failure_state"]
    observed = case["observed_outcome"]

    assert input_copy["kind"] == "xml_reply", case_id
    result = _replay_availability(
        input_copy["xml_payload"],
        now=case["preconditions"]["now"],
    )

    assert input_copy == case["input"], case_id
    _assert_availability_matches_outcome_block(result, expected, case_id=case_id)
    _assert_availability_matches_outcome_block(result, observed, case_id=case_id)
    assert failure_state["not_a_live_pass"] is True, case_id

    result_field_names = {f.name for f in fields(AVAIL_MOD.ResourceAvailability)}
    assert result_field_names.isdisjoint(PROJECT_TASK_DETAIL_FIELDS), case_id
    assert result_field_names.isdisjoint(AVAIL_MOD.PRIVACY_GATED_FIELDS), case_id

    if case_id == "AVL-004-BOUNDARY-BATTERY-CHARGING-OR-OVERHEATED":
        assert failure_state["failure_mode"] == "battery_thermal_or_charge_boundary"
        assert failure_state["disposition"] == "OBSERVED_BATTERY_NO_TRANSITION"
        # Also verify the sibling 32768 battery_charging_or_overheated bitmask boundary.
        sibling = _replay_availability(
            "<host_info><d_total>1099511627776</d_total><d_free>549755813888</d_free>"
            "<cc_status><task_mode>2</task_mode><gpu_mode>3</gpu_mode>"
            "<network_mode>2</network_mode><task_suspend_reason>32768</task_suspend_reason>"
            "</cc_status></host_info>",
            now=case["preconditions"]["now"],
        )
        assert sibling.suspend_state == "battery"
        assert sibling.suspend_reason == "battery_charging_or_overheated"
        assert sibling.transition_requested is False

    elif case_id == "AVL-006-NEGATIVE-AMBIGUOUS-SUSPEND-REASON":
        assert failure_state["failure_mode"] == "ambiguous_suspend_reason"
        assert failure_state["disposition"] == "EXPLICIT_AMBIGUOUS_NO_INFERENCE"
        assert result.suspend_state == "ambiguous"
        assert result.suspend_reason is None
        assert result.unknown_fields == ("task_suspend_reason",)

    elif case_id == "AVL-007-BOUNDARY-ABSENT-CC-STATUS-UNKNOWN":
        assert failure_state["failure_mode"] == "missing_cc_status"
        assert failure_state["disposition"] == "EXPLICIT_UNKNOWN_NO_INFERENCE"
        assert result.task_mode is None
        assert result.gpu_mode is None
        assert result.network_mode is None
        assert result.suspend_state == "unknown"
        assert result.suspend_reason is None
        assert result.unknown_fields == (
            "task_mode",
            "gpu_mode",
            "network_mode",
            "task_suspend_reason",
        )

    elif case_id == "AVL-008-BOUNDARY-UNKNOWN-MODES-AND-MISSING-DISK-QUOTA":
        assert failure_state["failure_mode"] == "partial_modes_and_disk_quota_unknown"
        assert failure_state["disposition"] == "EXPLICIT_UNKNOWN_FIELDS"
        assert result.task_mode is None
        assert result.gpu_mode is None
        assert result.network_mode == "auto"
        assert result.suspend_state == "paused"
        assert result.suspend_reason == "idle_throttle_or_quota"
        assert result.disk_total_bytes is None
        assert result.disk_available_bytes is None
        assert result.unknown_fields == ("task_mode", "gpu_mode", "d_total", "d_free")

    elif case_id == "AVL-009-BOUNDARY-SCOPED-OMITS-PROJECTS-TASKS-AND-PRIVACY-FIELDS":
        assert failure_state["failure_mode"] == "none_privacy_and_scope_enforced"
        assert failure_state["disposition"] == "SCOPED_OMISSION_ENFORCED"
        serialized = repr(result)
        for leaked_marker in (
            "synthetic-cpid-example",
            "synthetic-host.example.invalid",
            "synthetic-device-example",
            "synthetic-serial-example",
            "synthetic-tenant-example",
            "synthetic-uuid-example",
            "synthetic-project-example",
            "synthetic-task-example",
            "synthetic-wu-example",
        ):
            assert leaked_marker not in serialized, leaked_marker


def test_replay_avl_010_missing_host_info_rejected_without_fabrication() -> None:
    """AVL-010 fails closed with ValueError and never fabricates an availability record."""
    case = ACCEPTANCE_BY_ID["AVL-010-NEGATIVE-MISSING-HOST-INFO-REJECTED"]
    input_copy = copy.deepcopy(case["input"])
    expected = case["expected_outcome"]
    failure_state = case["failure_state"]
    observed = case["observed_outcome"]

    assert case["classification"] == "negative"
    assert failure_state["not_a_live_pass"] is True
    assert failure_state["failure_mode"] == "missing_host_info_element"
    assert failure_state["disposition"] == "VALUE_ERROR_NO_HOST_INFO"

    with pytest.raises(ValueError) as exc_info:
        _replay_availability(input_copy["xml_payload"], now=case["preconditions"]["now"])

    assert input_copy == case["input"]
    assert expected["raises"] == "ValueError"
    assert observed["raises"] == "ValueError"
    assert expected["error_substring"] in str(exc_info.value)
    assert observed["error_substring"] in str(exc_info.value)
    assert expected["record_fabricated"] is False
    assert observed["record_fabricated"] is False
    assert expected["transition_requested"] is False
    assert observed["transition_requested"] is False
    assert expected["launches_executed"] == 0
    assert observed["launches_executed"] == 0


def test_replay_avl_011_malformed_xml_rejected_without_fabrication() -> None:
    """AVL-011 fails closed with ET.ParseError and never fabricates default availability."""
    case = ACCEPTANCE_BY_ID["AVL-011-NEGATIVE-MALFORMED-XML-REJECTED"]
    input_copy = copy.deepcopy(case["input"])
    expected = case["expected_outcome"]
    failure_state = case["failure_state"]
    observed = case["observed_outcome"]

    assert case["classification"] == "negative"
    assert failure_state["not_a_live_pass"] is True
    assert failure_state["failure_mode"] == "malformed_xml_payload"
    assert failure_state["disposition"] == "MALFORMED_XML_REJECTED"

    with pytest.raises(ET.ParseError):
        _replay_availability(input_copy["xml_payload"], now=case["preconditions"]["now"])

    assert input_copy == case["input"]
    assert expected["raises"] == "ParseError"
    assert observed["raises"] == "ParseError"
    assert expected["record_fabricated"] is False
    assert observed["record_fabricated"] is False
    assert expected["transition_requested"] is False
    assert observed["transition_requested"] is False
    assert expected["launches_executed"] == 0
    assert observed["launches_executed"] == 0


def test_replay_avl_012_forbidden_transition_requests_refused_pre_wire() -> None:
    """AVL-012 refuses all forbidden transition/mutation RPCs pre-wire with zero bytes sent."""
    case = ACCEPTANCE_BY_ID["AVL-012-NEGATIVE-FORBIDDEN-TRANSITION-REQUEST-REFUSED"]
    input_copy = copy.deepcopy(case["input"])
    expected = case["expected_outcome"]
    failure_state = case["failure_state"]
    observed = case["observed_outcome"]

    assert case["classification"] == "negative"
    assert input_copy["kind"] == "forbidden_transition_request"
    assert failure_state["not_a_live_pass"] is True
    assert failure_state["failure_mode"] == "forbidden_transition_rpc_request"
    assert failure_state["disposition"] == "REFUSED_PRE_WIRE_NO_TRANSITION"

    requested_rpcs = input_copy["requested_rpcs"]
    assert set(requested_rpcs) == AVAIL_MOD.FORBIDDEN_RPCS
    assert AVAIL_MOD.FORBIDDEN_RPCS <= RPC_CLIENT_MOD.MUTATING_RPCS
    assert AVAIL_MOD.FORBIDDEN_RPCS.isdisjoint(RPC_CLIENT_MOD.ALLOWED_RPC_OPS)

    transport = _StrictPreWireTransport()
    with _OfflineGuard():
        client = RPC_CLIENT_MOD.BoincRpcClient(transport)
        for rpc_name in requested_rpcs:
            with pytest.raises(RPC_CLIENT_MOD.RpcClientError) as exc_info:
                client.rpc(rpc_name)
            assert exc_info.value.disposition == expected["disposition"] == observed["disposition"]
            assert exc_info.value.http_status == 403

    assert input_copy == case["input"]
    assert transport.connect_calls == []
    assert transport.sent_frames == []
    assert expected["rejected_pre_wire"] is True
    assert observed["rejected_pre_wire"] is True
    assert expected["wire_bytes_sent"] == 0
    assert observed["wire_bytes_sent"] == 0
    assert expected["transition_requested"] is False
    assert observed["transition_requested"] is False
    assert expected["launches_executed"] == 0
    assert observed["launches_executed"] == 0


# ------------------------------------------------------------------ boundary edge & immutability checks


def test_classify_suspend_and_collector_edge_boundaries() -> None:
    """Suspend reason classifier and collector handle boundary inputs without inference."""
    assert AVAIL_MOD.classify_suspend("0") == ("none", "none")
    assert AVAIL_MOD.classify_suspend(" 0 ") == ("none", "none")
    assert AVAIL_MOD.classify_suspend("1") == ("battery", "batteries")
    assert AVAIL_MOD.classify_suspend("16384") == ("battery", "battery_charging_or_overheated")
    assert AVAIL_MOD.classify_suspend("32768") == ("battery", "battery_charging_or_overheated")
    assert AVAIL_MOD.classify_suspend("4") == ("suspended", "user_request")
    for pause_code in ("2", "8", "64", "128", "2048"):
        assert AVAIL_MOD.classify_suspend(pause_code) == ("paused", "idle_throttle_or_quota")
    for ambiguous_code in ("abc", "", "   ", "1.5", "NaN"):
        assert AVAIL_MOD.classify_suspend(ambiguous_code) == ("ambiguous", None)
    assert AVAIL_MOD.classify_suspend(None) == ("unknown", None)

    # Empty/whitespace-only or truncated payloads fail closed with ET.ParseError.
    for malformed in (
        "",
        "   \x03",
        "<host_info><cc_status>",
    ):
        with pytest.raises(ET.ParseError):
            _replay_availability(malformed, now=FIXTURE["now"])

    # Empty reply wrapper without <host_info> raises ValueError.
    for no_host in (
        "<boinc_gui_rpc_reply></boinc_gui_rpc_reply>\x03",
        "<boinc_gui_rpc_reply><error>unauthorized</error></boinc_gui_rpc_reply>\x03",
    ):
        with pytest.raises(ValueError, match="no <host_info>"):
            _replay_availability(no_host, now=FIXTURE["now"])

    # Returned ResourceAvailability is immutable (frozen dataclass).
    sample = _replay_availability(
        ACCEPTANCE_BY_ID["AVL-002-POSITIVE-PAUSED-IDLE-THROTTLE"]["input"]["xml_payload"],
        now=FIXTURE["now"],
    )
    with pytest.raises(FrozenInstanceError):
        sample.transition_requested = True
    with pytest.raises(FrozenInstanceError):
        sample.suspend_state = "none"

    # Non-loopback transport and unknown/mutating RPCs are refused pre-wire.
    transport = _StrictPreWireTransport()
    with _OfflineGuard():
        with pytest.raises(RPC_CLIENT_MOD.RpcClientError) as host_exc:
            RPC_CLIENT_MOD.BoincRpcClient(transport, host="192.0.2.10")
        assert host_exc.value.disposition == "unsupported_transport"
        assert host_exc.value.http_status == 400

        client = RPC_CLIENT_MOD.BoincRpcClient(transport, host="127.0.0.1")
        with pytest.raises(RPC_CLIENT_MOD.RpcClientError) as unknown_exc:
            client.rpc("unlisted_custom_rpc")
        assert unknown_exc.value.disposition == "forbidden_runtime_action"
        assert unknown_exc.value.http_status == 403
    assert transport.connect_calls == []
    assert transport.sent_frames == []


# ------------------------------------------------------------------ three-collections & observation schema


def test_three_collections_separation_and_v1_observation_envelopes() -> None:
    """Synthetic observations target user_data, omit catalogs, and satisfy v1.json."""
    obs_schema = json.loads(OBS_SCHEMA_PATH.read_text(encoding="utf-8"))
    required_fields = set(obs_schema["required"])
    allowed_fields = set(obs_schema["properties"].keys())
    allowed_quality = set(obs_schema["properties"]["quality"]["properties"]["state"]["enum"])

    arch = FIXTURE["architectural_constraints"]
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
    assert set(arch["privacy_gated_fields_excluded"]) == AVAIL_MOD.PRIVACY_GATED_FIELDS

    for case_id, expected_quality_state in (
        ("AVL-001-POSITIVE-NONE-RUNNING", "observed"),
        ("AVL-006-NEGATIVE-AMBIGUOUS-SUSPEND-REASON", "partial"),
    ):
        case = ACCEPTANCE_BY_ID[case_id]
        assert case["input"]["target_collection"] == "user_data", case_id
        record = case["input"]["synthetic_observation"]
        assert required_fields <= set(record.keys()), case_id
        assert set(record.keys()) <= allowed_fields, case_id
        for uuid_field in ("source_id", "device_id", "observation_id"):
            assert UUID_RE.fullmatch(record[uuid_field]), f"{case_id}: {uuid_field}"
        for dt_field in ("observed_at", "ingested_at"):
            assert ISO_DATETIME_RE.fullmatch(record[dt_field]), f"{case_id}: {dt_field}"
        assert record["schema_version"] == "1.0.0", case_id
        assert record["catalog_id"] is None, case_id
        assert record["match_confidence"] is None, case_id
        assert record["raw_value"] is not None, case_id
        assert record["normalized_value"]["transition_requested"] is False, case_id
        assert record["normalized_value"]["unverified"] is True, case_id
        assert record["quality"]["state"] == expected_quality_state, case_id
        assert record["quality"]["state"] in allowed_quality, case_id
