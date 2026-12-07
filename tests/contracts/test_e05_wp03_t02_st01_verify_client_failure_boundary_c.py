"""Offline negative and boundary contract replay for UAD-E05-WP03-T02-ST01 (#448).

Replays every negative and boundary case in ``tests/fixtures/planning/e05/client.json``
against the Folding@home v8.5 (Bastet) discovery contract
(``collectors/foldingathome/client.py``):
- Registers the loaded module under a unique ``uad_e05_wp03_t02_st01_*`` key in
  ``sys.modules`` prior to ``exec_module``.
- Replays all negative and boundary acceptance cases (``CLI-001`` through
  ``CLI-007``, ``CLI-009``, ``CLI-010``), all legacy non-ready ``cases``, and all
  ``malformed_snapshots`` with zero client side effects (``side_effects == ()``).
- Verifies separate ``input``, ``expected_outcome``, ``failure_state``, and
  ``observed_outcome`` records with ``synthetic_only=True``, ``live_pass=False``,
  and ``not_a_live_pass=True``.
- Confirms ``unsupported_platforms_or_permissions`` entries are never marked as
  a live pass and enforce ``api_reference_only`` licensing and zero credentials,
  telemetry, or local machine paths.

Standard library + pytest only (Python >= 3.12); 100% offline, synthetic data only.
"""

from __future__ import annotations

import copy
import importlib.util
import json
import re
import sys
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e05" / "client.json"
CLIENT_MOD_PATH = ROOT / "collectors" / "foldingathome" / "client.py"
ST01_MODULE_NAME = "uad_e05_wp03_t02_st01_fah_client"


def _load_module(mod_name: str, path: Path) -> Any:
    """Load a module from path with sys.modules registered before exec_module."""
    if mod_name in sys.modules:
        return sys.modules[mod_name]
    spec = importlib.util.spec_from_file_location(mod_name, path)
    assert spec is not None and spec.loader is not None, f"cannot load {path}"
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


client_mod = _load_module(ST01_MODULE_NAME, CLIENT_MOD_PATH)

FORBIDDEN_COMMANDS: frozenset[str] = client_mod.FORBIDDEN_COMMANDS
FORBIDDEN_STATE_ACTIONS: frozenset[str] = client_mod.FORBIDDEN_STATE_ACTIONS
LEGACY_V7_TCP_PORT: int = client_mod.LEGACY_V7_TCP_PORT
LICENSE_BOUNDARY: dict[str, Any] = client_mod.LICENSE_BOUNDARY
BoundaryError = client_mod.BoundaryError
DiscoveryState = client_mod.DiscoveryState
Policy = client_mod.Policy
assert_passive_frame = client_mod.assert_passive_frame
assess_client = client_mod.assess_client
classify_cmd = client_mod.classify_cmd
is_forbidden_state_action = client_mod.is_forbidden_state_action
validate_state_snapshot = client_mod.validate_state_snapshot

NEGATIVE_AND_BOUNDARY_CASE_IDS = (
    "CLI-001-MISSING-CLIENT-ZERO-SIDE-EFFECTS",
    "CLI-002-EMPTY-EVIDENCE-DEFAULTS-MISSING",
    "CLI-003-STOPPED-DAEMON-NEVER-STARTED",
    "CLI-004-UNSUPPORTED-LEGACY-V7-NO-FALLBACK",
    "CLI-005-UNSUPPORTED-VERSION-BOUNDARY-PROBES",
    "CLI-006-UNAVAILABLE-ENDPOINT-NO-V7-FALLBACK",
    "CLI-007-PERMISSION-DENIED-ORIGIN-CORS-NO-CONFIG-EDIT",
    "CLI-009-FORBIDDEN-COMMANDS-AND-STATE-ACTIONS-DENIED",
    "CLI-010-MALFORMED-SNAPSHOTS-FAIL-CLOSED",
)

LEGACY_NON_READY_CASE_IDS = (
    "client_missing",
    "client_stopped",
    "client_unsupported_legacy_v7",
    "client_unsupported_unknown_version",
    "client_unavailable",
    "client_permission_denied",
)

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
        "passkey",
        "account_token",
        "serial_number",
        "hardware_serial",
        "mac_address",
        "ip_address",
        "hostname",
        "user_email",
        "machine_id",
    }
)

UNDASHED_HEX_RE = re.compile(r"\b(?:[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64})\b")
LOCAL_HOME_PATH_RE = re.compile(
    r"(?i)(?:/Users/[A-Za-z0-9._-]+/|/home/[A-Za-z0-9._-]+/|C:\\\\?Users\\\\?[A-Za-z0-9._-]+\\\\?)"
)


def _load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _index_by_id(cases: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    return {case["case_id"]: case for case in cases}


def _walk_keys_and_strings(node: Any, path: str = "") -> tuple[set[str], list[tuple[str, str]]]:
    keys: set[str] = set()
    strings: list[tuple[str, str]] = []
    if isinstance(node, dict):
        for k, v in node.items():
            key_str = str(k)
            keys.add(key_str.lower())
            sub_path = f"{path}.{key_str}" if path else key_str
            sub_k, sub_s = _walk_keys_and_strings(v, sub_path)
            keys.update(sub_k)
            strings.extend(sub_s)
    elif isinstance(node, list):
        for idx, item in enumerate(node):
            sub_k, sub_s = _walk_keys_and_strings(item, f"{path}[{idx}]")
            keys.update(sub_k)
            strings.extend(sub_s)
    elif isinstance(node, str):
        strings.append((path, node))
    return keys, strings


def test_st01_module_registration_and_fixture_metadata() -> None:
    assert FIXTURE_PATH.is_file()
    assert CLIENT_MOD_PATH.is_file()
    assert ST01_MODULE_NAME.startswith("uad_e05_wp03_t02_st01_")
    assert sys.modules.get(ST01_MODULE_NAME) is client_mod

    fixture = _load_fixture()
    assert fixture["work_item"] == "UAD-E05-WP03-T02"
    assert fixture["issue"] == 411
    assert fixture["subtask"] == {"id": "UAD-E05-WP03-T02-ST01", "issue": 448}
    assert "UAD-E05-WP03-T02-ST01" in fixture["issue_refs"]
    assert fixture["synthetic_only"] is True
    assert fixture["live_operations"] is False
    assert fixture["contains_real_pii_or_serials"] is False
    assert fixture["contains_credentials_or_telemetry"] is False

    pre = fixture["preconditions"]
    assert pre["synthetic_only"] is True
    assert pre["live_operations_allowed"] is False
    assert pre["live_pass"] is False
    assert pre["legacy_v7_port_fallback_allowed"] is False
    assert pre["zero_client_side_effects"] is True
    assert pre["zero_command_frames_sent"] is True
    assert pre["config_xml_edit_allowed"] is False
    assert pre["separate_compute_opt_in_required"] is True
    assert pre["compute_opt_in_granted"] is False

    arch = fixture["architectural_constraints"]
    assert arch["three_collections"] == ["user_data", "hardware_catalog", "software_catalog"]
    assert arch["unit_records_schema"] == "user_data"
    assert arch["license_usage_mode"] == "api_reference_only"
    assert arch["link_or_vendor_upstream"] is False
    assert arch["compute_opt_in_granted"] is False


def test_st01_negative_and_boundary_cases_record_separate_outcomes() -> None:
    fixture = _load_fixture()
    neg_or_boundary = [
        case
        for case in fixture["acceptance_cases"]
        if case["classification"] in {"negative", "boundary"}
    ]
    by_id = _index_by_id(neg_or_boundary)
    assert tuple(by_id.keys()) == NEGATIVE_AND_BOUNDARY_CASE_IDS

    for cid, case in by_id.items():
        assert case["preconditions"]["synthetic_only"] is True, cid
        assert case["preconditions"]["live_operations"] is False, cid
        assert case["preconditions"]["compute_opt_in_granted"] is False, cid

        assert isinstance(case["input"], dict), cid
        assert isinstance(case["expected_outcome"], dict), cid
        assert isinstance(case["observed_outcome"], dict), cid
        assert case["expected_outcome"] is not case["observed_outcome"], cid

        assert isinstance(case["failure_state"], dict), cid
        assert case["failure_state"]["not_a_live_pass"] is True, cid
        assert case["observed_outcome"]["live_pass"] is False, cid
        assert case["observed_outcome"]["not_a_live_pass"] is True, cid


@pytest.mark.parametrize(
    ("case_id", "expected_state"),
    [
        ("CLI-001-MISSING-CLIENT-ZERO-SIDE-EFFECTS", DiscoveryState.MISSING),
        ("CLI-002-EMPTY-EVIDENCE-DEFAULTS-MISSING", DiscoveryState.MISSING),
        ("CLI-003-STOPPED-DAEMON-NEVER-STARTED", DiscoveryState.STOPPED),
        ("CLI-004-UNSUPPORTED-LEGACY-V7-NO-FALLBACK", DiscoveryState.UNSUPPORTED),
        ("CLI-006-UNAVAILABLE-ENDPOINT-NO-V7-FALLBACK", DiscoveryState.UNAVAILABLE),
        ("CLI-007-PERMISSION-DENIED-ORIGIN-CORS-NO-CONFIG-EDIT", DiscoveryState.PERMISSION_DENIED),
    ],
)
def test_st01_negative_and_boundary_state_machine_replay(
    case_id: str,
    expected_state: DiscoveryState,
) -> None:
    fixture = _load_fixture()
    case = _index_by_id(fixture["acceptance_cases"])[case_id]
    evidence = copy.deepcopy(case["input"]["evidence"])

    decision = assess_client(evidence)

    assert evidence == case["input"]["evidence"], case_id
    assert decision.state is expected_state, case_id
    assert decision.state.value == case["expected_outcome"]["state"], case_id
    assert decision.state.value == case["observed_outcome"]["state"], case_id
    assert decision.state.value == case["failure_state"]["status"], case_id
    assert decision.side_effects == (), case_id
    assert case["expected_outcome"]["side_effects"] == [], case_id
    assert case["observed_outcome"]["side_effects"] == [], case_id
    assert case["expected_outcome"]["commands_sent"] == 0, case_id
    assert case["failure_state"]["reason_contains"].lower() in decision.reason.lower(), case_id
    assert case["observed_outcome"]["live_pass"] is False, case_id
    assert case["observed_outcome"]["not_a_live_pass"] is True, case_id


def test_st01_version_boundary_probes_replay() -> None:
    fixture = _load_fixture()
    case = _index_by_id(fixture["acceptance_cases"])["CLI-005-UNSUPPORTED-VERSION-BOUNDARY-PROBES"]
    assert case["classification"] == "boundary"
    assert case["preconditions"]["synthetic_only"] is True

    observed_states: list[str] = []
    for probe in case["input"]["probes"]:
        probe_id = probe["probe_id"]
        evidence = copy.deepcopy(probe["evidence"])
        decision = assess_client(evidence)

        assert evidence == probe["evidence"], probe_id
        assert decision.state.value == probe["expected_state"], probe_id
        assert decision.side_effects == (), probe_id
        if probe["expected_state"] == DiscoveryState.UNSUPPORTED.value:
            assert case["failure_state"]["reason_contains"].lower() in decision.reason.lower(), probe_id
        observed_states.append(decision.state.value)

    assert observed_states == case["observed_outcome"]["probe_states"]
    assert observed_states[:-1] == case["expected_outcome"]["unsupported_probe_states"]
    assert observed_states[-1] == case["expected_outcome"]["verified_probe_state"]
    assert case["expected_outcome"]["side_effects"] == []
    assert case["observed_outcome"]["side_effects"] == []
    assert case["observed_outcome"]["live_pass"] is False
    assert case["observed_outcome"]["not_a_live_pass"] is True


def test_st01_forbidden_commands_and_passive_frames_replay() -> None:
    fixture = _load_fixture()
    case = _index_by_id(fixture["acceptance_cases"])["CLI-009-FORBIDDEN-COMMANDS-AND-STATE-ACTIONS-DENIED"]
    assert case["classification"] == "negative"
    assert case["preconditions"]["synthetic_only"] is True
    inp = case["input"]

    assert set(inp["forbidden_commands"]) == FORBIDDEN_COMMANDS
    assert set(inp["forbidden_state_actions"]) == FORBIDDEN_STATE_ACTIONS

    for cmd in inp["forbidden_commands"]:
        assert classify_cmd(cmd) is Policy.DENY_BY_DEFAULT, cmd
    for action in inp["forbidden_state_actions"]:
        assert is_forbidden_state_action(action) is True, action
        assert classify_cmd("state", action) is Policy.DENY_BY_DEFAULT, action
    for cmd in inp["unlisted_commands"]:
        assert classify_cmd(cmd) is Policy.DENY_BY_DEFAULT, cmd

    rejected = 0
    for frame in inp["command_frames"]:
        frame_copy = copy.deepcopy(frame)
        with pytest.raises(BoundaryError) as exc_info:
            assert_passive_frame(frame_copy)
        assert frame_copy == frame
        assert case["failure_state"]["reason_contains"] in str(exc_info.value)
        rejected += 1

    assert rejected == case["observed_outcome"]["rejected_frame_count"] == 9
    assert case["expected_outcome"]["policy"] == Policy.DENY_BY_DEFAULT.value
    assert case["observed_outcome"]["policy"] == Policy.DENY_BY_DEFAULT.value
    assert case["expected_outcome"]["all_frames_raise_boundary_error"] is True
    assert case["expected_outcome"]["commands_sent"] == 0
    assert case["observed_outcome"]["live_pass"] is False
    assert case["observed_outcome"]["not_a_live_pass"] is True


def test_st01_malformed_snapshots_fail_closed_replay() -> None:
    fixture = _load_fixture()
    case = _index_by_id(fixture["acceptance_cases"])["CLI-010-MALFORMED-SNAPSHOTS-FAIL-CLOSED"]
    assert case["classification"] == "boundary"
    assert case["preconditions"]["synthetic_only"] is True

    all_malformed = [*fixture["malformed_snapshots"], *case["input"]["extra_malformed_snapshots"]]
    rejected = 0
    for entry in all_malformed:
        snapshot_copy = copy.deepcopy(entry["snapshot"])
        with pytest.raises(BoundaryError):
            validate_state_snapshot(snapshot_copy)
        assert snapshot_copy == entry["snapshot"], entry["case_id"]
        rejected += 1

    assert rejected == case["observed_outcome"]["rejected_count"] == 7
    assert case["expected_outcome"]["error"] == "BoundaryError"
    assert case["expected_outcome"]["all_malformed_rejected"] is True
    assert case["expected_outcome"]["fields_emitted"] == 0
    assert case["failure_state"]["error"] == "BoundaryError"
    assert case["failure_state"]["fail_closed"] is True
    assert case["observed_outcome"]["live_pass"] is False
    assert case["observed_outcome"]["not_a_live_pass"] is True


def test_st01_legacy_non_ready_cases_replay() -> None:
    fixture = _load_fixture()
    legacy_cases = _index_by_id(fixture["cases"])
    non_ready = tuple(
        cid for cid, case in legacy_cases.items() if case["expected_state"] != DiscoveryState.READY.value
    )
    assert non_ready == LEGACY_NON_READY_CASE_IDS

    for cid in non_ready:
        case = legacy_cases[cid]
        evidence = copy.deepcopy(case["evidence"])
        decision = assess_client(evidence)

        assert evidence == case["evidence"], cid
        assert decision.state.value == case["expected_state"], cid
        assert decision.state is not DiscoveryState.READY, cid
        assert decision.side_effects == (), cid
        assert decision.reason, cid


def test_st01_unsupported_platforms_permissions_and_license_boundary() -> None:
    fixture = _load_fixture()
    assert fixture["license_boundary"] == LICENSE_BOUNDARY
    assert LICENSE_BOUNDARY["usage_mode"] == "api_reference_only"
    assert LICENSE_BOUNDARY["link_or_vendor"] is False

    records = fixture["unsupported_platforms_or_permissions"]
    expected_entries = {
        "missing_client",
        "stopped_daemon",
        "unsupported_legacy_or_unknown_version",
        "unavailable_websocket_endpoint",
        "origin_cors_rejected",
        "forbidden_command_or_state_action",
        "malformed_state_snapshot",
        "live_host_execution",
    }
    assert set(records.keys()) == expected_entries
    for name, entry in records.items():
        assert entry["not_a_live_pass"] is True, name
        if "side_effects" in entry:
            assert entry["side_effects"] == [], name

    assert records["unavailable_websocket_endpoint"]["legacy_v7_port"] == LEGACY_V7_TCP_PORT == 36330
    assert records["origin_cors_rejected"]["http_status"] == 403
    assert records["live_host_execution"]["disposition"] == "offline_synthetic_only"


def test_st01_fixture_contains_no_secrets_telemetry_or_local_paths() -> None:
    fixture = _load_fixture()
    keys, strings = _walk_keys_and_strings(fixture)

    leaked_keys = keys & FORBIDDEN_CREDENTIAL_AND_TELEMETRY_KEYS
    assert not leaked_keys, f"forbidden keys: {sorted(leaked_keys)}"

    for path, text in strings:
        assert not LOCAL_HOME_PATH_RE.search(text), f"local path leaked at {path}"
        for pattern in FORBIDDEN_SECRET_PATTERNS:
            assert not pattern.search(text), f"secret pattern matched at {path}"
        if UNDASHED_HEX_RE.search(text):
            assert path.startswith("pinned_revisions."), f"unexpected hex token at {path}: {text}"
