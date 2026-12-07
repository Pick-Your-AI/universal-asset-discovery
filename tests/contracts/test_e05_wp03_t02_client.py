"""Offline contract tests for UAD-E05-WP03-T02 (#411) and UAD-E05-WP03-T02-ST01 (#448).

Validates the synthetic acceptance evidence fixture at
``tests/fixtures/planning/e05/client.json`` against the Folding@home v8.5
(Bastet) client architecture contract (``collectors/foldingathome/client.py``,
``docs/planning/e05/client.md``, ``tests/fixtures/planning/e05/upstream.json``,
and ``docs/architecture/three-collections.md``):
- Preserves all T01 top-level keys, boundary constants, license boundary,
  7 T01 ``cases``, and 5 T01 ``malformed_snapshots`` unchanged and passing
- Replays all 11 positive, negative, and boundary acceptance cases
  (``CLI-001`` through ``CLI-011``) offline:
  * missing, empty-evidence, stopped, unsupported (legacy v7, null/empty/
    non-string/v9 version probes), unavailable (no legacy TCP 36330 fallback),
    and permission_denied (Origin/CORS rejected, no config.xml edit) all yield
    zero client side effects (``side_effects == ()``)
  * ready state validates the synthetic snapshot without inferring GPU/CUDA/
    OpenCL/HIP capabilities and sends zero commands
  * all 7 ``FORBIDDEN_COMMANDS``, 3 ``FORBIDDEN_STATE_ACTIONS``, unlisted
    commands, and client->backend ``{"cmd": ...}`` frames fail closed
  * all 7 malformed snapshots fail closed with ``BoundaryError`` before
    emitting fields
- Verifies separated ``preconditions``, ``input``, ``expected_outcome``,
  ``failure_state``, and ``observed_outcome`` with ``live_pass=False`` and
  ``not_a_live_pass=True``
- Enforces PostgreSQL three-collections separation (``user_data`` vs
  ``hardware_catalog`` / ``software_catalog``), ``api_reference_only`` license
  boundary, and zero credentials, secrets, or real device/user telemetry.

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
UPSTREAM_FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e05" / "upstream.json"
CLIENT_DOC_PATH = ROOT / "docs" / "planning" / "e05" / "client.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
CLIENT_MOD_PATH = ROOT / "collectors" / "foldingathome" / "client.py"
PARENT_TEST_PATH = ROOT / "collectors" / "foldingathome" / "test_fah_client_architecture.py"


def _load_module(mod_name: str, path: Path) -> Any:
    """Load a module from path with sys.modules registered prior to exec_module."""
    if mod_name in sys.modules:
        return sys.modules[mod_name]
    spec = importlib.util.spec_from_file_location(mod_name, path)
    assert spec is not None and spec.loader is not None, f"cannot load {path}"
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


client_mod = _load_module("uad_e05_wp03_t01_fah_client", CLIENT_MOD_PATH)

ALLOWED_READ_BRANCHES: frozenset[str] = client_mod.ALLOWED_READ_BRANCHES
BASTET_WEBSOCKET_ENDPOINT: str = client_mod.BASTET_WEBSOCKET_ENDPOINT
CONTRACT_VERSION_STR: str = client_mod.CONTRACT_VERSION_STR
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

EXPECTED_T01_CASE_IDS = (
    "client_missing",
    "client_stopped",
    "client_unsupported_legacy_v7",
    "client_unsupported_unknown_version",
    "client_unavailable",
    "client_permission_denied",
    "client_ready",
)

EXPECTED_T01_MALFORMED_IDS = (
    "snapshot_not_object",
    "snapshot_missing_info",
    "snapshot_info_not_object",
    "snapshot_missing_version",
    "snapshot_empty_version",
)

EXPECTED_ACCEPTANCE_CASE_IDS = (
    "CLI-001-MISSING-CLIENT-ZERO-SIDE-EFFECTS",
    "CLI-002-EMPTY-EVIDENCE-DEFAULTS-MISSING",
    "CLI-003-STOPPED-DAEMON-NEVER-STARTED",
    "CLI-004-UNSUPPORTED-LEGACY-V7-NO-FALLBACK",
    "CLI-005-UNSUPPORTED-VERSION-BOUNDARY-PROBES",
    "CLI-006-UNAVAILABLE-ENDPOINT-NO-V7-FALLBACK",
    "CLI-007-PERMISSION-DENIED-ORIGIN-CORS-NO-CONFIG-EDIT",
    "CLI-008-READY-PASSIVE-SNAPSHOT-ZERO-COMMANDS",
    "CLI-009-FORBIDDEN-COMMANDS-AND-STATE-ACTIONS-DENIED",
    "CLI-010-MALFORMED-SNAPSHOTS-FAIL-CLOSED",
    "CLI-011-LICENSE-BOUNDARY-AND-THREE-COLLECTIONS",
)

ALLOWED_CLASSIFICATIONS = frozenset({"positive", "negative", "boundary"})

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


def test_t01_keys_cases_and_malformed_snapshots_preserved() -> None:
    assert FIXTURE_PATH.is_file()
    assert PARENT_TEST_PATH.is_file()
    fixture = _load_fixture()

    assert fixture["contract_version"] == CONTRACT_VERSION_STR == "1.0.0"
    assert fixture["source"] == "foldingathome"
    assert fixture["client_family"] == "bastet-v8.5"
    assert fixture["endpoint"] == BASTET_WEBSOCKET_ENDPOINT == "ws://127.0.0.1:7396/api/websocket"
    assert fixture["legacy_v7_port"] == LEGACY_V7_TCP_PORT == 36330
    assert fixture["license_boundary"] == LICENSE_BOUNDARY
    assert set(fixture["forbidden_commands"]) == FORBIDDEN_COMMANDS
    assert set(fixture["forbidden_state_actions"]) == FORBIDDEN_STATE_ACTIONS
    assert set(fixture["allowed_read_branches"]) == ALLOWED_READ_BRANCHES

    t01_cases = _index_by_id(fixture["cases"])
    assert tuple(t01_cases.keys()) == EXPECTED_T01_CASE_IDS
    for case in fixture["cases"]:
        evidence_before = copy.deepcopy(case["evidence"])
        decision = assess_client(evidence_before)
        assert evidence_before == case["evidence"], case["case_id"]
        assert decision.state.value == case["expected_state"], case["case_id"]
        assert decision.side_effects == (), case["case_id"]
        assert decision.reason, case["case_id"]

    t01_malformed = _index_by_id(fixture["malformed_snapshots"])
    assert tuple(t01_malformed.keys()) == EXPECTED_T01_MALFORMED_IDS
    for case in fixture["malformed_snapshots"]:
        with pytest.raises(BoundaryError):
            validate_state_snapshot(case["snapshot"])

    validated = validate_state_snapshot(copy.deepcopy(fixture["synthetic_state_snapshot"]))
    assert validated["info"]["version"] == "8.5.7"
    assert validated["info"]["cpus"] == 16
    assert validated["info"]["gpus"] == {}


def test_t02_metadata_preconditions_and_three_collections_constraints() -> None:
    fixture = _load_fixture()
    upstream = json.loads(UPSTREAM_FIXTURE_PATH.read_text(encoding="utf-8"))

    assert fixture["schema_version"] == "1.0.0"
    assert fixture["fixture_id"] == "uad.e05.client.v1"
    assert fixture["work_item"] == "UAD-E05-WP03-T02"
    assert fixture["issue"] == 411
    assert fixture["parent"] == {"id": "UAD-E05-WP03", "issue": 131, "spec_issue": 384}
    assert fixture["subtask"] == {"id": "UAD-E05-WP03-T02-ST01", "issue": 448}
    assert fixture["issue_refs"] == ["UAD-E05-WP03-T01", "UAD-E05-WP03-T02", "UAD-E05-WP03-T02-ST01"]
    assert fixture["pinned_revisions"] == upstream["pinned_revisions"]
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
    assert pre["endpoint"] == upstream["documented_transport"]["endpoint"]
    assert pre["legacy_v7_port_fallback_allowed"] is False
    assert pre["zero_client_side_effects"] is True
    assert pre["zero_command_frames_sent"] is True
    assert pre["config_xml_edit_allowed"] is False
    assert pre["default_account_enrollment_allowed"] is False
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
    assert arch["license_usage_mode"] == "api_reference_only"
    assert arch["link_or_vendor_upstream"] is False

    three_collections_text = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
    for schema_name in arch["three_collections"]:
        assert schema_name in three_collections_text

    client_doc_text = CLIENT_DOC_PATH.read_text(encoding="utf-8")
    for state in DiscoveryState:
        assert f"`{state.value}`" in client_doc_text


def test_unsupported_platforms_and_permissions_marked_not_live_pass() -> None:
    fixture = _load_fixture()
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
    assert records["unavailable_websocket_endpoint"]["legacy_v7_port"] == LEGACY_V7_TCP_PORT
    assert records["origin_cors_rejected"]["http_status"] == 403


def test_acceptance_cases_structure_and_separated_outcomes() -> None:
    fixture = _load_fixture()
    cases = fixture["acceptance_cases"]
    by_id = _index_by_id(cases)
    assert tuple(by_id.keys()) == EXPECTED_ACCEPTANCE_CASE_IDS

    classifications = {case["classification"] for case in cases}
    assert classifications == ALLOWED_CLASSIFICATIONS

    for case in cases:
        cid = case["case_id"]
        assert case["classification"] in ALLOWED_CLASSIFICATIONS, cid
        assert case["preconditions"]["synthetic_only"] is True, cid
        assert case["preconditions"]["live_operations"] is False, cid
        assert case["preconditions"]["compute_opt_in_granted"] is False, cid
        assert "input" in case and isinstance(case["input"], dict), cid
        assert "expected_outcome" in case and isinstance(case["expected_outcome"], dict), cid
        assert "observed_outcome" in case and isinstance(case["observed_outcome"], dict), cid
        assert case["observed_outcome"]["live_pass"] is False, cid
        assert case["observed_outcome"]["not_a_live_pass"] is True, cid
        if case["classification"] in {"negative", "boundary"}:
            assert isinstance(case["failure_state"], dict), cid
            assert case["failure_state"]["not_a_live_pass"] is True, cid
        else:
            assert case["failure_state"] is None, cid


@pytest.mark.parametrize(
    ("case_id", "expected_state"),
    [
        ("CLI-001-MISSING-CLIENT-ZERO-SIDE-EFFECTS", DiscoveryState.MISSING),
        ("CLI-002-EMPTY-EVIDENCE-DEFAULTS-MISSING", DiscoveryState.MISSING),
        ("CLI-003-STOPPED-DAEMON-NEVER-STARTED", DiscoveryState.STOPPED),
        ("CLI-004-UNSUPPORTED-LEGACY-V7-NO-FALLBACK", DiscoveryState.UNSUPPORTED),
        ("CLI-006-UNAVAILABLE-ENDPOINT-NO-V7-FALLBACK", DiscoveryState.UNAVAILABLE),
        ("CLI-007-PERMISSION-DENIED-ORIGIN-CORS-NO-CONFIG-EDIT", DiscoveryState.PERMISSION_DENIED),
        ("CLI-008-READY-PASSIVE-SNAPSHOT-ZERO-COMMANDS", DiscoveryState.READY),
    ],
)
def test_acceptance_state_machine_cases_replay(case_id: str, expected_state: DiscoveryState) -> None:
    fixture = _load_fixture()
    case = _index_by_id(fixture["acceptance_cases"])[case_id]
    evidence = copy.deepcopy(case["input"]["evidence"])

    decision = assess_client(evidence)

    assert evidence == case["input"]["evidence"], case_id
    assert decision.state is expected_state, case_id
    assert decision.state.value == case["expected_outcome"]["state"], case_id
    assert decision.state.value == case["observed_outcome"]["state"], case_id
    assert decision.side_effects == (), case_id
    assert case["expected_outcome"]["side_effects"] == [], case_id
    assert case["observed_outcome"]["side_effects"] == [], case_id

    if case["failure_state"] is not None:
        assert decision.state.value == case["failure_state"]["status"], case_id
        assert case["failure_state"]["reason_contains"].lower() in decision.reason.lower(), case_id


def test_version_boundary_probes_replay() -> None:
    fixture = _load_fixture()
    case = _index_by_id(fixture["acceptance_cases"])["CLI-005-UNSUPPORTED-VERSION-BOUNDARY-PROBES"]
    observed_states: list[str] = []

    for probe in case["input"]["probes"]:
        decision = assess_client(copy.deepcopy(probe["evidence"]))
        assert decision.state.value == probe["expected_state"], probe["probe_id"]
        assert decision.side_effects == (), probe["probe_id"]
        observed_states.append(decision.state.value)

    assert observed_states == case["observed_outcome"]["probe_states"]
    assert observed_states[:-1] == case["expected_outcome"]["unsupported_probe_states"]
    assert observed_states[-1] == case["expected_outcome"]["verified_probe_state"]


def test_ready_snapshot_validation_and_no_inferred_gpus() -> None:
    fixture = _load_fixture()
    case = _index_by_id(fixture["acceptance_cases"])["CLI-008-READY-PASSIVE-SNAPSHOT-ZERO-COMMANDS"]
    snapshot = copy.deepcopy(fixture["synthetic_state_snapshot"])

    validated = validate_state_snapshot(snapshot)
    assert validated["info"]["version"] == case["expected_outcome"]["snapshot_version"]
    assert validated["info"]["cpus"] == case["expected_outcome"]["snapshot_cpus"]
    assert validated["info"]["gpus"] == {}
    assert case["expected_outcome"]["snapshot_gpus_inferred"] is False
    assert case["input"]["target_collection"] == case["expected_outcome"]["target_collection"] == "user_data"


def test_forbidden_commands_compute_actions_and_passive_frames_rejected() -> None:
    fixture = _load_fixture()
    case = _index_by_id(fixture["acceptance_cases"])["CLI-009-FORBIDDEN-COMMANDS-AND-STATE-ACTIONS-DENIED"]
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
        with pytest.raises(BoundaryError) as exc_info:
            assert_passive_frame(frame)
        assert case["failure_state"]["reason_contains"] in str(exc_info.value)
        rejected += 1
    assert rejected == case["observed_outcome"]["rejected_frame_count"]

    # Receive-only state snapshot (no "cmd" key) is permitted by assert_passive_frame.
    assert_passive_frame(fixture["synthetic_state_snapshot"])


def test_malformed_snapshots_fail_closed() -> None:
    fixture = _load_fixture()
    case = _index_by_id(fixture["acceptance_cases"])["CLI-010-MALFORMED-SNAPSHOTS-FAIL-CLOSED"]
    all_malformed = [*fixture["malformed_snapshots"], *case["input"]["extra_malformed_snapshots"]]

    rejected = 0
    for entry in all_malformed:
        with pytest.raises(BoundaryError):
            validate_state_snapshot(entry["snapshot"])
        rejected += 1

    assert rejected == case["observed_outcome"]["rejected_count"] == 7


def test_license_boundary_and_three_collections_case() -> None:
    fixture = _load_fixture()
    case = _index_by_id(fixture["acceptance_cases"])["CLI-011-LICENSE-BOUNDARY-AND-THREE-COLLECTIONS"]
    inp = case["input"]

    assert inp["license_boundary"] == LICENSE_BOUNDARY
    assert set(inp["allowed_read_branches"]) == ALLOWED_READ_BRANCHES
    assert inp["three_collections"] == fixture["architectural_constraints"]["three_collections"]
    assert case["expected_outcome"]["adapter_license"] == "MIT"
    assert case["expected_outcome"]["link_or_vendor"] is False
    assert case["expected_outcome"]["unit_records_schema"] == "user_data"
    assert case["expected_outcome"]["separate_compute_opt_in_required"] is True


def test_fixture_contains_zero_secrets_credentials_or_real_telemetry() -> None:
    fixture = _load_fixture()
    keys, strings = _walk_keys_and_strings(fixture)

    leaked_keys = keys & FORBIDDEN_CREDENTIAL_AND_TELEMETRY_KEYS
    assert not leaked_keys, f"forbidden credential/telemetry keys: {sorted(leaked_keys)}"

    for path, text in strings:
        for pattern in FORBIDDEN_SECRET_PATTERNS:
            assert not pattern.search(text), f"secret pattern matched at {path}"
        if UNDASHED_HEX_RE.search(text):
            assert path.startswith("pinned_revisions."), f"unexpected hex token at {path}: {text}"
