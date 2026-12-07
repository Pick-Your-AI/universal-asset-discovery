"""Offline ST01 negative and boundary contract tests for UAD-E05-WP09-T02-ST01 (#454).

Replays every positive, negative, and boundary case in
``tests/fixtures/planning/e05/capacity.json`` against the real Folding@home v8.5
computational resource information contract
(``collectors/foldingathome/computational-resource-information/fah_capacity.py``
and ``collectors/foldingathome/client.py``) and checks:
- Separate recording of ``preconditions``, ``input``, ``expected_outcome``,
  ``failure_state``, and ``observed_outcome``, with ``live_pass=False``,
  ``not_a_live_pass=True``, and ``synthetic_only=True``
- Unsupported platforms and permission denials (live Bastet daemon, command
  frames / slot mutation, ``OnBattery`` power state, ``Sleeping`` idle state,
  stale/expired metrics, unknown memory/VRAM limits, unclassified sources,
  malformed snapshots / missing ``captured_at``, and unverified compute opt-in)
- Battery, sleep, stale metric, and unknown limit fixtures remain
  ``unverified=True`` and never imply resources are authorized or execute work
- Command frames, missing/invalid ``captured_at``, invalid ``expiry``, and
  malformed snapshots fail closed without inventing fields or mutating input
- ``user_data`` observation envelope compliance (``schemas/observations/v1.json``)
  and three-collection separation (``docs/architecture/three-collections.md``).

Standard library + pytest only (Python >= 3.12); 100% offline.
"""

from __future__ import annotations

import copy
from dataclasses import FrozenInstanceError, asdict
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

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e05" / "capacity.json"
PARENT_TEST_PATH = ROOT / "tests" / "contracts" / "test_e05_wp09_t02_capacity.py"
FAH_DIR = ROOT / "collectors" / "foldingathome"
CLIENT_MODULE_PATH = FAH_DIR / "client.py"
CAPACITY_MODULE_PATH = FAH_DIR / "computational-resource-information" / "fah_capacity.py"
CAPACITY_DOC_PATH = ROOT / "docs" / "planning" / "e05" / "capacity.md"
OBS_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"


def _load_st01_module(mod_name: str, path: Path) -> Any:
    """Load a module under a unique sys.modules key registered before exec_module."""
    assert mod_name.startswith("uad_e05_wp09_t02_st01_"), mod_name
    existing = sys.modules.get(mod_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(mod_name, path)
    assert spec is not None and spec.loader is not None, f"cannot load {path}"
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


_CLIENT_MOD = _load_st01_module("uad_e05_wp09_t02_st01_client", CLIENT_MODULE_PATH)
_CAPACITY_MOD = _load_st01_module("uad_e05_wp09_t02_st01_fah_capacity", CAPACITY_MODULE_PATH)

BoundaryError = _CLIENT_MOD.BoundaryError
DiscoveryState = _CLIENT_MOD.DiscoveryState
FORBIDDEN_COMMANDS: frozenset[str] = _CLIENT_MOD.FORBIDDEN_COMMANDS
FORBIDDEN_STATE_ACTIONS: frozenset[str] = _CLIENT_MOD.FORBIDDEN_STATE_ACTIONS
Policy = _CLIENT_MOD.Policy
assess_client = _CLIENT_MOD.assess_client
assert_passive_frame = _CLIENT_MOD.assert_passive_frame
classify_cmd = _CLIENT_MOD.classify_cmd

AUTHORITATIVE_SOURCES: frozenset[str] = _CAPACITY_MOD.AUTHORITATIVE_SOURCES
CONTRACT_VERSION_STR: str = _CAPACITY_MOD.CONTRACT_VERSION_STR
DEFAULT_TTL_SECONDS: int = _CAPACITY_MOD.DEFAULT_TTL_SECONDS
KNOWN_INFO_KEYS: frozenset[str] = _CAPACITY_MOD.KNOWN_INFO_KEYS
CapacityClaim = _CAPACITY_MOD.CapacityClaim
CapacityError = _CAPACITY_MOD.CapacityError
CapacitySnapshot = _CAPACITY_MOD.CapacitySnapshot
is_stale = _CAPACITY_MOD.is_stale
normalize_capacity = _CAPACITY_MOD.normalize_capacity

T01_CASE_IDS = (
    "cap-01-normal",
    "cap-02-battery",
    "cap-03-sleep",
    "cap-04-stale",
    "cap-05-unknown-limit",
)

POSITIVE_CASE_IDS = ("CAP-001-POSITIVE-NORMAL-HINTS-CONTROLS-BENCHMARKS-SEPARATE",)

NEGATIVE_CASE_IDS = (
    "CAP-002-NEGATIVE-BATTERY-POWER-NEVER-AUTHORIZES",
    "CAP-003-NEGATIVE-SLEEP-IDLE-STATE-NEVER-AUTHORIZES",
    "CAP-008-NEGATIVE-COMMAND-FRAME-REJECTED",
    "CAP-009-NEGATIVE-MISSING-OR-INVALID-CAPTURED-AT-REFUSED",
    "CAP-010-NEGATIVE-MALFORMED-SNAPSHOT-FAILS-CLOSED",
    "CAP-011-NEGATIVE-NON-MUTATING-AND-NO-CATALOG-LEAKAGE",
)

BOUNDARY_CASE_IDS = (
    "CAP-004-BOUNDARY-STALE-EXPLICIT-EXPIRY-TRANSITION",
    "CAP-005-BOUNDARY-STALE-DEFAULT-TTL-FALLBACK",
    "CAP-006-BOUNDARY-UNKNOWN-MEMORY-AND-VRAM-LIMITS",
    "CAP-007-BOUNDARY-UNCLASSIFIED-SOURCE-AND-UNKNOWN-INFO-FIELDS",
)

EXPECTED_ACCEPTANCE_CASE_IDS = (
    "CAP-001-POSITIVE-NORMAL-HINTS-CONTROLS-BENCHMARKS-SEPARATE",
    "CAP-002-NEGATIVE-BATTERY-POWER-NEVER-AUTHORIZES",
    "CAP-003-NEGATIVE-SLEEP-IDLE-STATE-NEVER-AUTHORIZES",
    "CAP-004-BOUNDARY-STALE-EXPLICIT-EXPIRY-TRANSITION",
    "CAP-005-BOUNDARY-STALE-DEFAULT-TTL-FALLBACK",
    "CAP-006-BOUNDARY-UNKNOWN-MEMORY-AND-VRAM-LIMITS",
    "CAP-007-BOUNDARY-UNCLASSIFIED-SOURCE-AND-UNKNOWN-INFO-FIELDS",
    "CAP-008-NEGATIVE-COMMAND-FRAME-REJECTED",
    "CAP-009-NEGATIVE-MISSING-OR-INVALID-CAPTURED-AT-REFUSED",
    "CAP-010-NEGATIVE-MALFORMED-SNAPSHOT-FAILS-CLOSED",
    "CAP-011-NEGATIVE-NON-MUTATING-AND-NO-CATALOG-LEAKAGE",
)

UUID_RE = re.compile(r"^[\da-f]{8}-(?:[\da-f]{4}-){3}[\da-f]{12}$")
LOCAL_HOME_PATH_RE = re.compile(
    r"(?i)(?:/Users/[A-Za-z0-9._-]+/|/home/[A-Za-z0-9._-]+/|C:\\\\?Users\\\\?[A-Za-z0-9._-]+\\\\?)"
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
        "hardware_serial",
        "mac_address",
        "hostname",
        "ip_address",
        "user_email",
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


def _normalize_capacity(snapshot: Any) -> CapacitySnapshot:
    """Invoke normalize_capacity with the ST01 client module bound for BoundaryError identity."""
    prev_client = sys.modules.get("client")
    sys.modules["client"] = _CLIENT_MOD
    try:
        return normalize_capacity(snapshot)
    finally:
        if prev_client is None:
            sys.modules.pop("client", None)
        else:
            sys.modules["client"] = prev_client


def _assert_no_authorization_signal(snapshot: CapacitySnapshot) -> None:
    dumped = json.dumps(asdict(snapshot), sort_keys=True)
    assert "ALLOW" not in dumped
    assert "authorized" not in dumped
    assert '"cmd"' not in dumped
    assert snapshot.workload_executed is False
    assert all(claim.unverified is True for claim in snapshot.claims)


def _walk_keys(node: Any) -> set[str]:
    keys: set[str] = set()
    if isinstance(node, dict):
        for k, v in node.items():
            keys.add(str(k).lower())
            keys.update(_walk_keys(v))
    elif isinstance(node, list):
        for item in node:
            keys.update(_walk_keys(item))
    return keys


def test_st01_module_isolation_and_fixture_lineage() -> None:
    for mod_key in (
        "uad_e05_wp09_t02_st01_client",
        "uad_e05_wp09_t02_st01_fah_capacity",
    ):
        assert mod_key in sys.modules

    assert PARENT_TEST_PATH.is_file()
    assert FIXTURE_PATH.is_file()
    assert CAPACITY_DOC_PATH.is_file()
    assert OBS_SCHEMA_PATH.is_file()
    assert THREE_COLLECTIONS_PATH.is_file()
    assert not (ROOT / "db").exists()
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()

    fixture = _load_fixture()
    assert fixture["fixture_id"] == "uad.e05.capacity.v1"
    assert fixture["schema_version"] == CONTRACT_VERSION_STR == "1.0.0"
    assert fixture["work_item"] == "UAD-E05-WP09-T02"
    assert fixture["issue"] == 423
    assert fixture["parent"] == {"id": "UAD-E05-WP09", "issue": 137, "impl_issue": 422}
    assert fixture["subtask"] == {"id": "UAD-E05-WP09-T02-ST01", "issue": 454}
    assert fixture["synthetic_only"] is True
    assert fixture["live_operations"] is False
    assert fixture["contains_real_pii_or_serials"] is False
    assert fixture["contains_credentials_or_telemetry"] is False

    pre = fixture["preconditions"]
    assert pre["synthetic_only"] is True
    assert pre["live_operations_allowed"] is False
    assert pre["live_pass"] is False
    assert pre["not_a_live_pass"] is True
    assert pre["slot_mutation_allowed"] is False
    assert pre["workload_executed"] is False
    assert pre["separate_compute_opt_in_required"] is True
    assert pre["compute_opt_in_granted"] is False
    assert (FORBIDDEN_COMMANDS | FORBIDDEN_STATE_ACTIONS) <= set(pre["forbidden_commands"])

    arch = fixture["architectural_constraints"]
    assert arch["three_collections"] == ["user_data", "hardware_catalog", "software_catalog"]
    assert arch["unit_records_schema"] == "user_data"
    assert arch["catalog_schemas"] == ["hardware_catalog", "software_catalog"]
    assert arch["observation_envelope_schema_version"] == "1.0.0"
    assert arch["source_payload_lineage_preserved"] is True
    assert arch["unverified_fields_explicit"] is True
    assert arch["passive_discovery_separate_compute_opt_in"] is True
    assert arch["compute_opt_in_granted"] is False
    assert arch["hints_distinct_from_controls_and_benchmarks"] is True
    assert arch["battery_sleep_stale_unknown_never_authorize"] is True

    three_collections_doc = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
    for schema_name in arch["three_collections"]:
        assert schema_name in three_collections_doc


def test_st01_expected_and_observed_outcomes_recorded_separately() -> None:
    fixture = _load_fixture()
    cases = fixture["acceptance_cases"]
    assert tuple(c["case_id"] for c in cases) == EXPECTED_ACCEPTANCE_CASE_IDS
    assert set(POSITIVE_CASE_IDS + NEGATIVE_CASE_IDS + BOUNDARY_CASE_IDS) == set(
        EXPECTED_ACCEPTANCE_CASE_IDS
    )

    ev = fixture["acceptance_evidence"]
    assert ev["work_item"] == "UAD-E05-WP09-T02"
    assert ev["issue"] == 423
    assert ev["subtask"] == {"id": "UAD-E05-WP09-T02-ST01", "issue": 454}
    assert ev["live_pass"] is False
    assert ev["not_a_live_pass"] is True
    assert ev["synthetic_replay_only"] is True
    assert ev["workload_executed"] is False
    assert ev["telemetry_present"] is False
    assert ev["credentials_present"] is False
    assert ev["separate_compute_opt_in_required"] is True
    assert ev["battery_sleep_stale_unknown_never_authorize"] is True

    observations = ev["case_observations"]
    assert [o["case_id"] for o in observations] == list(EXPECTED_ACCEPTANCE_CASE_IDS)

    for idx, (case, obs) in enumerate(zip(cases, observations, strict=True)):
        cid = case["case_id"]
        pre = case["preconditions"]
        inp = case["input"]
        expected = case["expected_outcome"]
        failure = case["failure_state"]
        observed = case["observed_outcome"]

        assert expected is not observed, cid
        assert isinstance(inp, dict) and inp, cid
        assert isinstance(failure, dict) and failure, cid

        assert pre["synthetic_only"] is True, cid
        assert pre["live_operations"] is False, cid
        assert pre["live_pass"] is False, cid
        assert pre["compute_opt_in_granted"] is False, cid
        assert pre["slot_mutation_allowed"] is False, cid
        assert pre["target_collection"] == "user_data", cid

        assert "live_pass" not in expected, cid
        assert expected["resources_authorized"] is False, cid
        assert expected["workload_executed"] is False, cid

        assert failure["not_a_live_pass"] is True, cid
        assert failure["workload_executed"] is False, cid

        assert observed["resources_authorized"] is False, cid
        assert observed["workload_executed"] is False, cid
        assert observed["live_pass"] is False, cid
        assert observed["not_a_live_pass"] is True, cid
        assert observed["offline_verification"] is True, cid

        assert obs["case_id"] == cid
        assert obs["classification"] == case["classification"], cid
        assert obs["preconditions_ref"] == f"acceptance_cases[{idx}].preconditions"
        assert obs["input_ref"] == f"acceptance_cases[{idx}].input"
        assert obs["expected_outcome_ref"] == f"acceptance_cases[{idx}].expected_outcome"
        assert obs["failure_state_ref"] == f"acceptance_cases[{idx}].failure_state"
        assert obs["observed_outcome"]["live_pass"] is False, cid
        assert obs["observed_outcome"]["not_a_live_pass"] is True, cid
        assert obs["observed_outcome"]["offline_verification"] is True, cid
        assert obs["observed_outcome"]["workload_executed"] is False, cid


def test_st01_unsupported_platforms_and_permissions_not_a_live_pass() -> None:
    fixture = _load_fixture()
    unsupported = fixture["unsupported_platforms_or_permissions"]
    expected_entries = {
        "live_bastet_daemon_or_telemetry": (False, "offline_synthetic_only"),
        "command_frames_or_slot_mutation": (False, "forbidden_command_frame"),
        "on_battery_power_state": (True, "hint_only_never_authorized"),
        "sleeping_idle_state": (True, "hint_only_never_authorized"),
        "stale_or_expired_metric": (True, "stale_unverified_never_authorized"),
        "unknown_memory_or_vram_limit": (True, "explicit_null_unverified_never_authorized"),
        "unclassified_or_missing_source": (True, "unclassified_source_unverified"),
        "malformed_snapshot_or_missing_captured_at": (False, "fail_closed_error"),
        "unverified_compute_tier_or_opt_in": (False, "refused_requires_separate_opt_in"),
    }
    assert set(unsupported.keys()) == set(expected_entries.keys())
    for key, (supported, disposition) in expected_entries.items():
        entry = unsupported[key]
        assert entry["supported"] is supported, key
        assert entry["disposition"] == disposition, key
        assert entry["not_a_live_pass"] is True, key
        assert isinstance(entry["reason"], str) and entry["reason"], key

    missing_decision = assess_client({"installed": False, "running": False})
    assert missing_decision.state is DiscoveryState.MISSING
    assert missing_decision.side_effects == ()

    stopped_decision = assess_client({"installed": True, "running": False})
    assert stopped_decision.state is DiscoveryState.STOPPED
    assert stopped_decision.side_effects == ()

    v7_decision = assess_client(
        {"installed": True, "running": True, "version": "7.6.21", "reachable": True}
    )
    assert v7_decision.state is DiscoveryState.UNSUPPORTED
    assert v7_decision.side_effects == ()

    unreachable_decision = assess_client(
        {"installed": True, "running": True, "version": "8.5.7", "reachable": False}
    )
    assert unreachable_decision.state is DiscoveryState.UNAVAILABLE
    assert "36330" in unreachable_decision.reason
    assert unreachable_decision.side_effects == ()

    origin_decision = assess_client(
        {
            "installed": True,
            "running": True,
            "version": "8.5.7",
            "reachable": True,
            "origin_rejected": True,
        }
    )
    assert origin_decision.state is DiscoveryState.PERMISSION_DENIED
    assert "config.xml" in origin_decision.reason
    assert origin_decision.side_effects == ()

    for cmd in sorted(FORBIDDEN_COMMANDS):
        assert classify_cmd(cmd) is Policy.DENY_BY_DEFAULT
        with pytest.raises(BoundaryError):
            assert_passive_frame({"cmd": cmd})
    for action in sorted(FORBIDDEN_STATE_ACTIONS):
        assert classify_cmd("state", action=action) is Policy.DENY_BY_DEFAULT
        with pytest.raises(BoundaryError):
            assert_passive_frame({"cmd": "state", "action": action})


@pytest.mark.parametrize("case_id", BOUNDARY_CASE_IDS)
def test_st01_replay_boundary_cases_against_real_contract(case_id: str) -> None:
    fixture = _load_fixture()
    case = _cases_by_id(fixture["acceptance_cases"])[case_id]
    assert case["classification"] == "boundary"

    inp = case["input"]
    expected = case["expected_outcome"]
    observed = case["observed_outcome"]
    failure = case["failure_state"]

    assert failure["not_a_live_pass"] is True
    assert observed["live_pass"] is False
    assert observed["not_a_live_pass"] is True
    assert observed["offline_verification"] is True

    before = copy.deepcopy(inp["snapshot"])
    snap = _normalize_capacity(inp["snapshot"])
    assert inp["snapshot"] == before
    assert isinstance(snap, CapacitySnapshot)
    assert all(isinstance(c, CapacityClaim) for c in snap.claims)
    _assert_no_authorization_signal(snap)

    with pytest.raises(FrozenInstanceError):
        setattr(snap, "workload_executed", True)

    assert snap.source_classification == expected["source_classification"]
    assert snap.source_classification == observed["source_classification"]
    assert sorted({c.kind for c in snap.hints()}) == sorted(expected["hint_kinds"])

    if case_id == "CAP-004-BOUNDARY-STALE-EXPLICIT-EXPIRY-TRANSITION":
        assert failure["failed"] is True
        at_exp = is_stale(snap, inp["reference_time_at_expiry"])
        after_exp = is_stale(snap, inp["reference_time_after_expiry"])
        assert at_exp is expected["is_stale_at_expiry"] is False
        assert at_exp is observed["is_stale_at_expiry"]
        assert after_exp is expected["is_stale_after_expiry"] is True
        assert after_exp is observed["is_stale_after_expiry"]

    elif case_id == "CAP-005-BOUNDARY-STALE-DEFAULT-TTL-FALLBACK":
        assert failure["failed"] is True
        assert snap.expiry is expected["expiry"] is None
        assert snap.ttl_seconds == expected["ttl_seconds"] == observed["ttl_seconds"] == 300
        at_ttl = is_stale(snap, inp["reference_time_at_ttl"])
        after_ttl = is_stale(snap, inp["reference_time_after_ttl"])
        assert at_ttl is expected["is_stale_at_ttl"] is False
        assert at_ttl is observed["is_stale_at_ttl"]
        assert after_ttl is expected["is_stale_after_ttl"] is True
        assert after_ttl is observed["is_stale_after_ttl"]

    elif case_id == "CAP-006-BOUNDARY-UNKNOWN-MEMORY-AND-VRAM-LIMITS":
        assert failure["failed"] is True
        mem = next(c for c in snap.hints() if c.kind == "memory_limit")
        vram = next(c for c in snap.hints() if c.kind == "vram_limit")
        assert mem.value is None and expected["memory_limit_value"] is None
        assert observed["memory_limit_value"] is None
        assert mem.source_field == "info.memory"
        assert mem.unverified is True
        assert vram.value is None and expected["vram_limit_value"] is None
        assert observed["vram_limit_value"] is None
        assert vram.source_field == "info.gpus[0].memory"
        assert vram.unverified is True

    elif case_id == "CAP-007-BOUNDARY-UNCLASSIFIED-SOURCE-AND-UNKNOWN-INFO-FIELDS":
        assert failure["failed"] is False
        assert snap.source_classification == "unclassified"
        assert (
            list(snap.unknown_fields)
            == expected["unknown_fields"]
            == observed["unknown_fields"]
            == ["synthetic_thermal_note", "synthetic_vendor_hint"]
        )


@pytest.mark.parametrize("case_id", NEGATIVE_CASE_IDS)
def test_st01_replay_negative_cases_against_real_contract(case_id: str) -> None:
    fixture = _load_fixture()
    case = _cases_by_id(fixture["acceptance_cases"])[case_id]
    assert case["classification"] == "negative"

    inp = case["input"]
    expected = case["expected_outcome"]
    observed = case["observed_outcome"]
    failure = case["failure_state"]

    assert failure["failed"] is True
    assert failure["not_a_live_pass"] is True
    assert observed["live_pass"] is False
    assert observed["not_a_live_pass"] is True
    assert observed["offline_verification"] is True
    assert expected["resources_authorized"] is False
    assert expected["workload_executed"] is False
    assert observed["resources_authorized"] is False
    assert observed["workload_executed"] is False

    if case_id == "CAP-002-NEGATIVE-BATTERY-POWER-NEVER-AUTHORIZES":
        before = copy.deepcopy(inp["snapshot"])
        snap = _normalize_capacity(inp["snapshot"])
        assert inp["snapshot"] == before
        _assert_no_authorization_signal(snap)
        assert snap.source_classification == expected["source_classification"]
        assert snap.source_classification == observed["source_classification"]
        assert sorted({c.kind for c in snap.hints()}) == sorted(expected["hint_kinds"])
        power = next(c for c in snap.hints() if c.kind == "power_state")
        assert power.value == expected["power_state_value"] == observed["power_state_value"] == "OnBattery"
        assert power.source_field == "info.power.state"
        assert not snap.controls()
        assert not snap.benchmarks()

    elif case_id == "CAP-003-NEGATIVE-SLEEP-IDLE-STATE-NEVER-AUTHORIZES":
        before = copy.deepcopy(inp["snapshot"])
        snap = _normalize_capacity(inp["snapshot"])
        assert inp["snapshot"] == before
        _assert_no_authorization_signal(snap)
        assert snap.source_classification == expected["source_classification"]
        assert snap.source_classification == observed["source_classification"]
        assert sorted({c.kind for c in snap.hints()}) == sorted(expected["hint_kinds"])
        idle = next(c for c in snap.hints() if c.kind == "idle_state")
        assert idle.value == expected["idle_state_value"] == observed["idle_state_value"] == "Sleeping"
        assert idle.source_field == "info.idle.state"
        assert not snap.controls()
        assert not snap.benchmarks()

    elif case_id == "CAP-008-NEGATIVE-COMMAND-FRAME-REJECTED":
        assert expected["raises"] == observed["raises"] == "CapacityError"
        assert expected["fabricated_claims"] == observed["fabricated_claims"] == 0
        for frame in inp["command_frames"]:
            before = copy.deepcopy(frame)
            with pytest.raises(CapacityError) as exc_info:
                _normalize_capacity(frame)
            assert expected["error_substring"] in str(exc_info.value)
            assert frame == before

    elif case_id == "CAP-009-NEGATIVE-MISSING-OR-INVALID-CAPTURED-AT-REFUSED":
        assert expected["raises"] == observed["raises"] == "CapacityError"
        assert expected["timestamp_invented"] is observed["timestamp_invented"] is False
        assert expected["fabricated_claims"] == observed["fabricated_claims"] == 0
        for entry in inp["invalid_snapshots"]:
            before = copy.deepcopy(entry["snapshot"])
            with pytest.raises(CapacityError) as exc_info:
                _normalize_capacity(entry["snapshot"])
            assert entry["error_substring"] in str(exc_info.value), entry["name"]
            assert entry["snapshot"] == before

    elif case_id == "CAP-010-NEGATIVE-MALFORMED-SNAPSHOT-FAILS-CLOSED":
        assert expected["raises"] == observed["raises"] == "BoundaryError"
        assert expected["fabricated_claims"] == observed["fabricated_claims"] == 0
        for entry in inp["malformed_snapshots"]:
            before = copy.deepcopy(entry["snapshot"])
            with pytest.raises(BoundaryError) as exc_info:
                _normalize_capacity(entry["snapshot"])
            assert entry["error_substring"] in str(exc_info.value), entry["name"]
            assert entry["snapshot"] == before

    elif case_id == "CAP-011-NEGATIVE-NON-MUTATING-AND-NO-CATALOG-LEAKAGE":
        before = copy.deepcopy(inp["snapshot"])
        snap = _normalize_capacity(inp["snapshot"])
        assert inp["snapshot"] == before
        assert expected["input_mutated"] is observed["input_mutated"] is False
        _assert_no_authorization_signal(snap)
        hint_kinds = {c.kind for c in snap.hints()}
        control_kinds = {c.kind for c in snap.controls()}
        benchmark_kinds = {c.kind for c in snap.benchmarks()}
        assert control_kinds == {"slot_option"}
        assert benchmark_kinds == {"eta", "ppd", "tpf"}
        assert hint_kinds.isdisjoint(control_kinds | benchmark_kinds)
        assert expected["controls_promoted_to_hints"] is observed["controls_promoted_to_hints"] is False
        assert expected["benchmarks_promoted_to_hints"] is observed["benchmarks_promoted_to_hints"] is False
        assert expected["target_collection"] == "user_data"
        assert expected["exported_to_hardware_catalog"] == observed["exported_to_hardware_catalog"] == []
        assert expected["exported_to_software_catalog"] == observed["exported_to_software_catalog"] == []


def test_st01_replay_positive_and_t01_cases() -> None:
    fixture = _load_fixture()
    t01_cases = fixture["cases"]
    assert tuple(c["case_id"] for c in t01_cases) == T01_CASE_IDS

    for case in t01_cases:
        before = copy.deepcopy(case["snapshot"])
        snap = _normalize_capacity(case["snapshot"])
        expected = case["expected"]

        assert snap.source_classification == expected["source_classification"]
        assert snap.ttl_seconds == DEFAULT_TTL_SECONDS == 300
        _assert_no_authorization_signal(snap)

        hint_kinds = {c.kind for c in snap.hints()}
        for kind in expected["hint_kinds"]:
            assert kind in hint_kinds, (case["case_id"], kind)
        if "stale_after" in expected:
            assert is_stale(snap, expected["stale_after"]) is True
            assert is_stale(snap, expected["fresh_before"]) is False
        assert case["snapshot"] == before

    pos = _cases_by_id(fixture["acceptance_cases"])[POSITIVE_CASE_IDS[0]]
    pos_expected = pos["expected_outcome"]
    pos_observed = pos["observed_outcome"]
    pos_snap = _normalize_capacity(pos["input"]["snapshot"])
    _assert_no_authorization_signal(pos_snap)
    assert pos_snap.source_classification == pos_expected["source_classification"] == pos_observed["source_classification"]
    assert pos_snap.captured_at == pos_expected["captured_at"]
    assert pos_snap.expiry == pos_expected["expiry"]
    assert pos_snap.ttl_seconds == pos_expected["ttl_seconds"] == pos_observed["ttl_seconds"] == 300
    assert list(pos_snap.unknown_fields) == pos_expected["unknown_fields"] == []
    assert sorted({c.kind for c in pos_snap.hints()}) == sorted(pos_expected["hint_kinds"])
    assert sorted({c.source_field for c in pos_snap.controls()}) == sorted(pos_expected["control_fields"])
    assert sorted({c.kind for c in pos_snap.benchmarks()}) == sorted(pos_expected["benchmark_kinds"])
    assert all(c.source_field and c.source_value is not None for c in pos_snap.claims)


def test_st01_mocked_battery_sleep_stale_and_unknown_limit_responses() -> None:
    mock_receiver = Mock()
    mock_receiver.side_effect = [
        {
            "info": {
                "version": "8.5.7",
                "cpus": 8,
                "memory": 16384,
                "power": {"state": "OnBattery", "battery_percent": 15},
                "captured_at": "2026-12-07T10:00:00Z",
                "source": "bastet-websocket-state-v8",
            }
        },
        {
            "info": {
                "version": "8.5.7",
                "idle": {"state": "Sleeping", "reason": "user-idle"},
                "captured_at": "2026-12-07T10:00:00Z",
                "source": "bastet-websocket-state-v8",
            }
        },
        {
            "info": {
                "version": "8.5.7",
                "cpus": 4,
                "captured_at": "2026-12-07T10:00:00Z",
                "expiry": "2026-12-07T10:01:00Z",
                "source": "bastet-websocket-state-v8",
            }
        },
        {
            "info": {
                "version": "8.5.7",
                "gpus": [{"id": "gpu:01", "vendor": "synthetic"}],
                "captured_at": "2026-12-07T10:00:00Z",
                "source": "synthetic-unverified",
            }
        },
        {"cmd": "fold", "info": {"version": "8.5.7", "captured_at": "2026-12-07T10:00:00Z"}},
    ]

    battery_snap = _normalize_capacity(mock_receiver())
    _assert_no_authorization_signal(battery_snap)
    assert next(c for c in battery_snap.hints() if c.kind == "power_state").value == "OnBattery"

    sleep_snap = _normalize_capacity(mock_receiver())
    _assert_no_authorization_signal(sleep_snap)
    assert next(c for c in sleep_snap.hints() if c.kind == "idle_state").value == "Sleeping"

    stale_snap = _normalize_capacity(mock_receiver())
    _assert_no_authorization_signal(stale_snap)
    assert is_stale(stale_snap, "2026-12-07T10:01:00Z") is False
    assert is_stale(stale_snap, "2026-12-07T10:01:01Z") is True

    unknown_snap = _normalize_capacity(mock_receiver())
    _assert_no_authorization_signal(unknown_snap)
    assert unknown_snap.source_classification == "unclassified"
    assert next(c for c in unknown_snap.hints() if c.kind == "memory_limit").value is None
    assert next(c for c in unknown_snap.hints() if c.kind == "vram_limit").value is None

    with pytest.raises(CapacityError, match="command frame forbidden"):
        _normalize_capacity(mock_receiver())

    assert mock_receiver.call_count == 5


def test_st01_additional_boundary_edge_cases() -> None:
    # Boolean cpus or non-dict gpu/unit entries are ignored safely without guessing.
    snap = _normalize_capacity(
        {
            "info": {
                "version": "8.5.7",
                "cpus": True,
                "memory": 0,
                "gpus": ["non-dict-gpu-entry"],
                "captured_at": "2026-12-07T10:00:00+00:00",
                "source": "bastet-websocket-state-v8",
            },
            "units": ["non-dict-unit-entry"],
        }
    )
    _assert_no_authorization_signal(snap)
    assert all(c.kind != "cpu_count" for c in snap.hints())
    assert next(c for c in snap.hints() if c.kind == "memory_limit").value == 0
    assert snap.unknown_fields == ()
    assert set(KNOWN_INFO_KEYS) == {
        "version",
        "cpus",
        "gpus",
        "memory",
        "memory_unit",
        "power",
        "idle",
        "captured_at",
        "expiry",
        "source",
    }


def test_st01_synthetic_observation_lineage_and_v1_envelope() -> None:
    fixture = _load_fixture()
    obs_schema = json.loads(OBS_SCHEMA_PATH.read_text(encoding="utf-8"))
    required_fields = set(obs_schema["required"])
    allowed_fields = set(obs_schema["properties"].keys())
    allowed_quality_states = set(obs_schema["properties"]["quality"]["properties"]["state"]["enum"])

    cases_with_envelopes = [
        case for case in fixture["acceptance_cases"] if "synthetic_observation" in case["input"]
    ]
    assert len(cases_with_envelopes) == 6

    for case in cases_with_envelopes:
        cid = case["case_id"]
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


def test_st01_no_secrets_credentials_or_local_paths() -> None:
    fixture = _load_fixture()
    fixture_text = FIXTURE_PATH.read_text(encoding="utf-8")
    test_text = Path(__file__).read_text(encoding="utf-8")

    for label, text in (("fixture", fixture_text), ("st01_test", test_text)):
        for pattern in FORBIDDEN_SECRET_PATTERNS:
            assert not pattern.search(text), f"{label}: matched secret pattern {pattern.pattern}"
        for match in LOCAL_HOME_PATH_RE.finditer(text):
            raise AssertionError(f"{label}: local home path leaked: {match.group(0)}")

    overlap = _walk_keys(fixture) & FORBIDDEN_CREDENTIAL_AND_TELEMETRY_KEYS
    assert not overlap, f"Forbidden credential/telemetry keys found: {sorted(overlap)}"
