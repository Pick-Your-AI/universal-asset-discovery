"""Offline contract tests for UAD-E05-WP09-T02 (#423) and UAD-E05-WP09-T02-ST01 (#454).

Validates the synthetic acceptance evidence fixture at
``tests/fixtures/planning/e05/capacity.json`` against the Folding@home
computational resource information contract
(``collectors/foldingathome/computational-resource-information/fah_capacity.py``,
``collectors/foldingathome/client.py``, ``docs/planning/e05/capacity.md``,
``schemas/observations/v1.json``, and ``docs/architecture/three-collections.md``):
- Preserves all T01 top-level keys and 5 original ``cases`` unchanged so parent
  T01 tests continue to pass
- Replays all 11 T02/ST01 positive, negative, and boundary acceptance cases
  (``CAP-001`` through ``CAP-011``) offline:
  * normal snapshots separate ``hint`` claims from ``configured_control``
    (slot options) and ``benchmark_claim`` (ppd/tpf/eta) entries with provenance
  * battery (``OnBattery``), sleep (``Sleeping``), stale-metric (explicit expiry
    and default 300s TTL transitions), and unknown-limit (explicit ``None``
    memory/VRAM) fixtures remain unverified and never imply resources authorized
  * unclassified sources and unknown ``info`` keys stay explicit
  * command frames, missing/invalid ``captured_at``, invalid ``expiry``, and
    malformed snapshots fail closed without inventing fields or mutating input
- Verifies separated recording of ``preconditions``, ``input``,
  ``expected_outcome``, ``failure_state``, and ``observed_outcome`` with
  ``live_pass=False``, ``not_a_live_pass=True``, and ``workload_executed=False``
- Enforces PostgreSQL three-collection separation (``user_data`` vs
  ``hardware_catalog`` / ``software_catalog``), ``schemas/observations/v1.json``
  envelope compliance, and zero credentials, secrets, or real telemetry.

Standard library + pytest only (Python >= 3.12); 100% offline.
"""

from __future__ import annotations

import copy
from dataclasses import asdict
import importlib.util
import json
from pathlib import Path
import re
import sys
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e05" / "capacity.json"
CAPACITY_MODULE_PATH = (
    ROOT
    / "collectors"
    / "foldingathome"
    / "computational-resource-information"
    / "fah_capacity.py"
)
CLIENT_MODULE_PATH = ROOT / "collectors" / "foldingathome" / "client.py"
CAPACITY_DOC_PATH = ROOT / "docs" / "planning" / "e05" / "capacity.md"
OBS_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"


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


_CAPACITY_MOD = _load_module("uad_e05_wp09_t01_fah_capacity", CAPACITY_MODULE_PATH)

AUTHORITATIVE_SOURCES: frozenset[str] = _CAPACITY_MOD.AUTHORITATIVE_SOURCES
CONTRACT_VERSION_STR: str = _CAPACITY_MOD.CONTRACT_VERSION_STR
DEFAULT_TTL_SECONDS: int = _CAPACITY_MOD.DEFAULT_TTL_SECONDS
CapacityClaim = _CAPACITY_MOD.CapacityClaim
CapacityError = _CAPACITY_MOD.CapacityError
CapacitySnapshot = _CAPACITY_MOD.CapacitySnapshot
is_stale = _CAPACITY_MOD.is_stale
normalize_capacity = _CAPACITY_MOD.normalize_capacity

EXPECTED_T01_CASE_IDS = (
    "cap-01-normal",
    "cap-02-battery",
    "cap-03-sleep",
    "cap-04-stale",
    "cap-05-unknown-limit",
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
        "mac_address",
        "hostname",
        "ip_address",
        "user_email",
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


def _assert_no_authorization_signal(snapshot: CapacitySnapshot) -> None:
    dumped = json.dumps(asdict(snapshot), sort_keys=True)
    assert "ALLOW" not in dumped
    assert "authorized" not in dumped
    assert '"cmd"' not in dumped
    assert snapshot.workload_executed is False
    assert all(claim.unverified is True for claim in snapshot.claims)


def test_t01_keys_and_original_cases_preserved() -> None:
    fixture = _load_fixture()
    assert fixture["schema_version"] == CONTRACT_VERSION_STR == "1.0.0"
    assert "UAD-E05-WP09-T01" in fixture["description"]

    t01_cases = fixture["cases"]
    assert tuple(c["case_id"] for c in t01_cases) == EXPECTED_T01_CASE_IDS
    for case in t01_cases:
        before = copy.deepcopy(case["snapshot"])
        snapshot = normalize_capacity(case["snapshot"])
        expected = case["expected"]

        assert snapshot.source_classification == expected["source_classification"]
        assert snapshot.ttl_seconds == DEFAULT_TTL_SECONDS == 300
        _assert_no_authorization_signal(snapshot)

        hint_kinds = {claim.kind for claim in snapshot.hints()}
        for kind in expected["hint_kinds"]:
            assert kind in hint_kinds, (case["case_id"], kind)
        if "stale_after" in expected:
            assert is_stale(snapshot, expected["stale_after"]) is True
            assert is_stale(snapshot, expected["fresh_before"]) is False
        assert case["snapshot"] == before


def test_t02_metadata_preconditions_and_three_collections_contract() -> None:
    fixture = _load_fixture()
    assert fixture["fixture_id"] == "uad.e05.capacity.v1"
    assert fixture["schema_version"] == "1.0.0"
    assert fixture["work_item"] == "UAD-E05-WP09-T02"
    assert fixture["issue"] == 423
    assert fixture["parent"] == {"id": "UAD-E05-WP09", "issue": 137, "impl_issue": 422}
    assert fixture["subtask"] == {"id": "UAD-E05-WP09-T02-ST01", "issue": 454}
    assert fixture["issue_refs"] == [
        "UAD-E05-WP09-T01",
        "UAD-E05-WP09-T02",
        "UAD-E05-WP09-T02-ST01",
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
    assert pre["slot_mutation_allowed"] is False
    assert pre["workload_executed"] is False
    assert pre["separate_compute_opt_in_required"] is True
    assert pre["compute_opt_in_granted"] is False
    assert "fold" in pre["forbidden_commands"]
    assert "pause" in pre["forbidden_commands"]
    assert "finish" in pre["forbidden_commands"]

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

    doc_text = CAPACITY_DOC_PATH.read_text(encoding="utf-8")
    assert "tests/fixtures/planning/e05/capacity.json" in doc_text
    assert "CapacitySnapshot" in doc_text
    assert "is_stale" in doc_text


def test_unsupported_platforms_and_permissions_explicit_and_not_live() -> None:
    fixture = _load_fixture()
    unsupported = fixture["unsupported_platforms_or_permissions"]
    required_keys = {
        "live_bastet_daemon_or_telemetry",
        "command_frames_or_slot_mutation",
        "on_battery_power_state",
        "sleeping_idle_state",
        "stale_or_expired_metric",
        "unknown_memory_or_vram_limit",
        "unclassified_or_missing_source",
        "malformed_snapshot_or_missing_captured_at",
        "unverified_compute_tier_or_opt_in",
    }
    assert required_keys <= set(unsupported.keys())
    for key, entry in unsupported.items():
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
        assert case["preconditions"]["compute_opt_in_granted"] is False, cid
        assert case["preconditions"]["slot_mutation_allowed"] is False, cid
        assert case["preconditions"]["target_collection"] == "user_data", cid
        assert case["expected_outcome"]["resources_authorized"] is False, cid
        assert case["expected_outcome"]["workload_executed"] is False, cid
        assert case["failure_state"]["not_a_live_pass"] is True, cid
        assert case["failure_state"]["workload_executed"] is False, cid
        assert case["observed_outcome"]["resources_authorized"] is False, cid
        assert case["observed_outcome"]["workload_executed"] is False, cid
        assert case["observed_outcome"]["live_pass"] is False, cid
        assert case["observed_outcome"]["not_a_live_pass"] is True, cid
        assert case["observed_outcome"]["offline_verification"] is True, cid
        assert obs["observed_outcome"]["live_pass"] is False, cid
        assert obs["observed_outcome"]["not_a_live_pass"] is True, cid
        assert obs["observed_outcome"]["workload_executed"] is False, cid


def test_cap001_normal_separates_hints_controls_and_benchmarks() -> None:
    fixture = _load_fixture()
    case = _index_by_id(fixture["acceptance_cases"])[
        "CAP-001-POSITIVE-NORMAL-HINTS-CONTROLS-BENCHMARKS-SEPARATE"
    ]
    expected = case["expected_outcome"]
    observed = case["observed_outcome"]

    result = normalize_capacity(case["input"]["snapshot"])
    assert isinstance(result, CapacitySnapshot)
    assert all(isinstance(c, CapacityClaim) for c in result.claims)
    assert result.source_classification == expected["source_classification"] == observed["source_classification"]
    assert result.captured_at == expected["captured_at"]
    assert result.expiry == expected["expiry"]
    assert result.ttl_seconds == expected["ttl_seconds"] == observed["ttl_seconds"] == 300
    assert list(result.unknown_fields) == expected["unknown_fields"]
    _assert_no_authorization_signal(result)

    assert sorted({c.kind for c in result.hints()}) == sorted(expected["hint_kinds"])
    assert sorted({c.source_field for c in result.controls()}) == sorted(expected["control_fields"])
    assert sorted({c.kind for c in result.benchmarks()}) == sorted(expected["benchmark_kinds"])
    assert all(c.source_field and c.source_value is not None for c in result.claims)


def test_cap002_and_cap003_battery_and_sleep_never_authorize() -> None:
    fixture = _load_fixture()
    cases = _index_by_id(fixture["acceptance_cases"])

    battery_case = cases["CAP-002-NEGATIVE-BATTERY-POWER-NEVER-AUTHORIZES"]
    battery_snap = normalize_capacity(battery_case["input"]["snapshot"])
    assert battery_snap.source_classification == battery_case["expected_outcome"]["source_classification"]
    assert sorted({c.kind for c in battery_snap.hints()}) == sorted(
        battery_case["expected_outcome"]["hint_kinds"]
    )
    power_claim = next(c for c in battery_snap.hints() if c.kind == "power_state")
    assert power_claim.value == battery_case["expected_outcome"]["power_state_value"] == "OnBattery"
    assert power_claim.source_field == "info.power.state"
    assert not battery_snap.controls()
    assert not battery_snap.benchmarks()
    _assert_no_authorization_signal(battery_snap)

    sleep_case = cases["CAP-003-NEGATIVE-SLEEP-IDLE-STATE-NEVER-AUTHORIZES"]
    sleep_snap = normalize_capacity(sleep_case["input"]["snapshot"])
    assert sleep_snap.source_classification == sleep_case["expected_outcome"]["source_classification"]
    assert sorted({c.kind for c in sleep_snap.hints()}) == sorted(
        sleep_case["expected_outcome"]["hint_kinds"]
    )
    idle_claim = next(c for c in sleep_snap.hints() if c.kind == "idle_state")
    assert idle_claim.value == sleep_case["expected_outcome"]["idle_state_value"] == "Sleeping"
    assert idle_claim.source_field == "info.idle.state"
    assert not sleep_snap.controls()
    assert not sleep_snap.benchmarks()
    _assert_no_authorization_signal(sleep_snap)


def test_cap004_and_cap005_stale_expiry_and_default_ttl_boundaries() -> None:
    fixture = _load_fixture()
    cases = _index_by_id(fixture["acceptance_cases"])

    explicit_case = cases["CAP-004-BOUNDARY-STALE-EXPLICIT-EXPIRY-TRANSITION"]
    explicit_snap = normalize_capacity(explicit_case["input"]["snapshot"])
    assert (
        is_stale(explicit_snap, explicit_case["input"]["reference_time_at_expiry"])
        is explicit_case["expected_outcome"]["is_stale_at_expiry"]
        is False
    )
    assert (
        is_stale(explicit_snap, explicit_case["input"]["reference_time_after_expiry"])
        is explicit_case["expected_outcome"]["is_stale_after_expiry"]
        is True
    )
    _assert_no_authorization_signal(explicit_snap)

    ttl_case = cases["CAP-005-BOUNDARY-STALE-DEFAULT-TTL-FALLBACK"]
    ttl_snap = normalize_capacity(ttl_case["input"]["snapshot"])
    assert ttl_snap.expiry is None
    assert ttl_snap.ttl_seconds == ttl_case["expected_outcome"]["ttl_seconds"] == 300
    assert (
        is_stale(ttl_snap, ttl_case["input"]["reference_time_at_ttl"])
        is ttl_case["expected_outcome"]["is_stale_at_ttl"]
        is False
    )
    assert (
        is_stale(ttl_snap, ttl_case["input"]["reference_time_after_ttl"])
        is ttl_case["expected_outcome"]["is_stale_after_ttl"]
        is True
    )
    _assert_no_authorization_signal(ttl_snap)


def test_cap006_and_cap007_unknown_limits_and_unclassified_source_explicit() -> None:
    fixture = _load_fixture()
    cases = _index_by_id(fixture["acceptance_cases"])

    unknown_case = cases["CAP-006-BOUNDARY-UNKNOWN-MEMORY-AND-VRAM-LIMITS"]
    unknown_snap = normalize_capacity(unknown_case["input"]["snapshot"])
    assert sorted({c.kind for c in unknown_snap.hints()}) == sorted(
        unknown_case["expected_outcome"]["hint_kinds"]
    )
    mem = next(c for c in unknown_snap.hints() if c.kind == "memory_limit")
    vram = next(c for c in unknown_snap.hints() if c.kind == "vram_limit")
    assert mem.value is None and unknown_case["expected_outcome"]["memory_limit_value"] is None
    assert vram.value is None and unknown_case["expected_outcome"]["vram_limit_value"] is None
    _assert_no_authorization_signal(unknown_snap)

    unclassified_case = cases["CAP-007-BOUNDARY-UNCLASSIFIED-SOURCE-AND-UNKNOWN-INFO-FIELDS"]
    unclassified_snap = normalize_capacity(unclassified_case["input"]["snapshot"])
    assert (
        unclassified_snap.source_classification
        == unclassified_case["expected_outcome"]["source_classification"]
        == "unclassified"
    )
    assert (
        list(unclassified_snap.unknown_fields)
        == unclassified_case["expected_outcome"]["unknown_fields"]
        == ["synthetic_thermal_note", "synthetic_vendor_hint"]
    )
    _assert_no_authorization_signal(unclassified_snap)


def test_cap008_cap009_cap010_fail_closed_refusals() -> None:
    fixture = _load_fixture()
    cases = _index_by_id(fixture["acceptance_cases"])

    cmd_case = cases["CAP-008-NEGATIVE-COMMAND-FRAME-REJECTED"]
    for frame in cmd_case["input"]["command_frames"]:
        with pytest.raises(CapacityError) as exc_info:
            normalize_capacity(frame)
        assert cmd_case["expected_outcome"]["error_substring"] in str(exc_info.value)

    ts_case = cases["CAP-009-NEGATIVE-MISSING-OR-INVALID-CAPTURED-AT-REFUSED"]
    for entry in ts_case["input"]["invalid_snapshots"]:
        with pytest.raises(CapacityError) as exc_info:
            normalize_capacity(entry["snapshot"])
        assert entry["error_substring"] in str(exc_info.value), entry["name"]

    client_mod = _load_module("client", CLIENT_MODULE_PATH)
    boundary_error_cls = client_mod.BoundaryError

    malformed_case = cases["CAP-010-NEGATIVE-MALFORMED-SNAPSHOT-FAILS-CLOSED"]
    for entry in malformed_case["input"]["malformed_snapshots"]:
        with pytest.raises(boundary_error_cls) as exc_info:
            normalize_capacity(entry["snapshot"])
        assert entry["error_substring"] in str(exc_info.value), entry["name"]


def test_cap011_non_mutating_and_three_collections_isolation() -> None:
    fixture = _load_fixture()
    case = _index_by_id(fixture["acceptance_cases"])[
        "CAP-011-NEGATIVE-NON-MUTATING-AND-NO-CATALOG-LEAKAGE"
    ]
    snapshot_input = case["input"]["snapshot"]
    before = copy.deepcopy(snapshot_input)

    result = normalize_capacity(snapshot_input)
    assert snapshot_input == before
    _assert_no_authorization_signal(result)

    hint_kinds = {c.kind for c in result.hints()}
    control_kinds = {c.kind for c in result.controls()}
    benchmark_kinds = {c.kind for c in result.benchmarks()}
    assert control_kinds == {"slot_option"}
    assert benchmark_kinds == {"eta", "ppd", "tpf"}
    assert hint_kinds.isdisjoint(control_kinds | benchmark_kinds)

    assert case["expected_outcome"]["target_collection"] == "user_data"
    assert case["expected_outcome"]["exported_to_hardware_catalog"] == []
    assert case["expected_outcome"]["exported_to_software_catalog"] == []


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
        "CAP-001-POSITIVE-NORMAL-HINTS-CONTROLS-BENCHMARKS-SEPARATE",
        "CAP-002-NEGATIVE-BATTERY-POWER-NEVER-AUTHORIZES",
        "CAP-003-NEGATIVE-SLEEP-IDLE-STATE-NEVER-AUTHORIZES",
        "CAP-004-BOUNDARY-STALE-EXPLICIT-EXPIRY-TRANSITION",
        "CAP-006-BOUNDARY-UNKNOWN-MEMORY-AND-VRAM-LIMITS",
        "CAP-010-NEGATIVE-MALFORMED-SNAPSHOT-FAILS-CLOSED",
    ):
        record = cases_by_id[cid]["input"]["synthetic_observation"]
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
