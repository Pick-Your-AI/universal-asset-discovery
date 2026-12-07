"""Offline ST01 negative and boundary contract tests for UAD-E05-WP16-T02-ST01 (#461).

Replays every negative and boundary case (plus positive parity controls and
legacy T01 fixture cases) in ``tests/fixtures/planning/e05/sync.json`` and
``tests/fixtures/planning/e05/fah-sync.json`` against the real Folding@home
passive synchronization contract at
``collectors/foldingathome/synchronization/fah_sync.py``.

Verifies:
- Unique ``sys.modules`` key (``uad_e05_wp16_t02_st01_fah_sync``) registered
  before ``exec_module`` to keep module state isolated across test suites
- Separate recording and verification of ``input_preconditions``,
  ``expected_outcome``, ``failure_state``, and ``observed_outcome`` with
  ``live_pass=False``, ``not_a_live_pass=True``, ``synthetic_only=True``, and
  ``fah_work_server_contacted=False``
- Negative & boundary sync simulations required by UAD-E05-WP16-T02-ST01:
  * Retry after dropped ACK resolving idempotently as ``duplicate_ack``
    (``server_already_has_record``) with immutable ``envelope_id`` and one
    server record
  * Revoked, missing, expired, and unknown consent quarantined prior to
    transport send without touching ``MockSyncServer`` or advancing checkpoint
  * Out-of-order envelopes buffered until missing sequences arrive, then
    flushed in strict sequence order (including interrupted gap-fill retry)
  * Bounded exponential backoff and ``max_attempts_exceeded`` quarantine with
    zero server records and no post-quarantine retries
  * Fail-closed ``SyncError`` on malformed envelopes, non-``Envelope`` inputs,
    and malformed checkpoints without state mutation
- Unsupported platforms/permissions inventory, PostgreSQL three-collection
  separation (``user_data``, ``hardware_catalog``, ``software_catalog``),
  separate compute opt-in, ``schemas/observations/v1.json`` envelope
  compliance, offline-only imports, and zero secrets/credentials/telemetry.

Standard library + pytest only (Python >= 3.12); 100% offline.
"""

from __future__ import annotations

import copy
from dataclasses import FrozenInstanceError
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

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e05" / "sync.json"
LEGACY_FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e05" / "fah-sync.json"
PARENT_TEST_PATH = (
    ROOT / "tests" / "contracts" / "test_e05_wp16_t02_e05_wp16_t02_sync.py"
)
WORK_ITEM_PATH = ROOT / "prompts" / "work-items" / "UAD-E05-WP16-T02-ST01.md"
SYNC_MOD_PATH = ROOT / "collectors" / "foldingathome" / "synchronization" / "fah_sync.py"
SYNC_TEST_PATH = (
    ROOT / "collectors" / "foldingathome" / "synchronization" / "test_fah_sync.py"
)
SYNC_DOC_PATH = ROOT / "docs" / "planning" / "e05" / "sync.md"
OBS_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"

ST01_SYNC_MOD_KEY = "uad_e05_wp16_t02_st01_fah_sync"


def _load_st01_module(mod_name: str, path: Path) -> Any:
    """Load a module under a unique uad_e05_wp16_t02_st01_* sys.modules key."""
    assert mod_name.startswith("uad_e05_wp16_t02_st01_"), mod_name
    existing = sys.modules.get(mod_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(mod_name, path)
    assert spec is not None and spec.loader is not None, f"cannot load {path}"
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


_SYNC_MOD = _load_st01_module(ST01_SYNC_MOD_KEY, SYNC_MOD_PATH)

CONTRACT_VERSION_STR: str = _SYNC_MOD.CONTRACT_VERSION_STR
DEFAULT_BASE_SECONDS: float = _SYNC_MOD.DEFAULT_BASE_SECONDS
DEFAULT_MAX_ATTEMPTS: int = _SYNC_MOD.DEFAULT_MAX_ATTEMPTS
DEFAULT_MAX_BACKOFF_SECONDS: float = _SYNC_MOD.DEFAULT_MAX_BACKOFF_SECONDS
OUTCOMES: tuple[str, ...] = _SYNC_MOD.OUTCOMES
Envelope = _SYNC_MOD.Envelope
MockSyncServer = _SYNC_MOD.MockSyncServer
Outcome = _SYNC_MOD.Outcome
SyncCheckpoint = _SYNC_MOD.SyncCheckpoint
SyncEngine = _SYNC_MOD.SyncEngine
SyncError = _SYNC_MOD.SyncError
backoff_seconds = _SYNC_MOD.backoff_seconds

NEGATIVE_CASE_IDS = (
    "FAH-SYNC-003-REVOKED-MISSING-UNKNOWN-CONSENT-QUARANTINED",
    "FAH-SYNC-007-MALFORMED-INPUTS-AND-PASSIVE-BOUNDARY-REFUSED",
)

BOUNDARY_CASE_IDS = (
    "FAH-SYNC-002-DROPPED-ACK-RETRY-DUPLICATE-ACK",
    "FAH-SYNC-004-OUT-OF-ORDER-ENVELOPE-BUFFERED-AND-FLUSHED",
    "FAH-SYNC-006-TRANSIENT-BACKOFF-AND-MAX-ATTEMPTS-QUARANTINE",
)

POSITIVE_CASE_IDS = (
    "FAH-SYNC-001-HAPPY-PATH-ORDERED-DELIVERY",
    "FAH-SYNC-005-RECONNECT-CHECKPOINT-AND-DUPLICATE-REPLAY",
)

ALL_ACCEPTANCE_CASE_IDS = (
    "FAH-SYNC-001-HAPPY-PATH-ORDERED-DELIVERY",
    "FAH-SYNC-002-DROPPED-ACK-RETRY-DUPLICATE-ACK",
    "FAH-SYNC-003-REVOKED-MISSING-UNKNOWN-CONSENT-QUARANTINED",
    "FAH-SYNC-004-OUT-OF-ORDER-ENVELOPE-BUFFERED-AND-FLUSHED",
    "FAH-SYNC-005-RECONNECT-CHECKPOINT-AND-DUPLICATE-REPLAY",
    "FAH-SYNC-006-TRANSIENT-BACKOFF-AND-MAX-ATTEMPTS-QUARANTINE",
    "FAH-SYNC-007-MALFORMED-INPUTS-AND-PASSIVE-BOUNDARY-REFUSED",
)

LEGACY_T01_NEGATIVE_AND_BOUNDARY_CASE_IDS = (
    "sync-02-dropped-ack-retry",
    "sync-03-revoked-consent",
    "sync-04-out-of-order",
    "sync-06-transient-backoff",
    "sync-07-max-attempts-quarantine",
)

EXPECTED_UNSUPPORTED_KEYS = frozenset(
    {
        "live_fah_work_server_contact",
        "live_workload_submission",
        "live_device_or_user_telemetry",
        "revoked_or_missing_consent",
        "dropped_ack_transport_fault",
        "out_of_order_sequence_gap",
        "max_attempts_exceeded_transport_failure",
        "malformed_envelope_or_checkpoint",
        "compute_participation_without_opt_in",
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
        "user_email",
        "mac_address",
        "hardware_serial",
        "serial_number",
        "hostname",
        "ip_address",
        "passkey",
        "host_cpid",
    }
)


def _load_json(path: Path = FIXTURE_PATH) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def _cases_by_id(cases: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    indexed: dict[str, dict[str, Any]] = {}
    for case in cases:
        cid = case["case_id"]
        assert cid not in indexed, f"duplicate case_id {cid}"
        indexed[cid] = case
    return indexed


def _to_envelope(entry: dict[str, Any]) -> Any:
    return Envelope(
        sequence=entry["sequence"],
        envelope_id=entry["envelope_id"],
        consent_event_id=entry["consent_event_id"],
    )


def _resolve_ref(fixture: dict[str, Any], ref: str) -> Any:
    """Resolve a dotted/indexed ref such as 'acceptance_cases[0].input_preconditions'."""
    node: Any = fixture
    for part in ref.split("."):
        match = re.fullmatch(r"([A-Za-z0-9_]+)(?:\[(\d+)\])?", part)
        assert match is not None, f"invalid ref segment: {part}"
        node = node[match.group(1)]
        if match.group(2) is not None:
            node = node[int(match.group(2))]
    return node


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
    """Verify input_preconditions, expected_outcome, failure_state, and observed_outcome are distinct and non-live."""
    cid = case["case_id"]
    pre = case["input_preconditions"]
    exp = case["expected_outcome"]
    fail = case["failure_state"]
    obs = case["observed_outcome"]

    assert pre is not exp, cid
    assert exp is not obs, cid
    assert fail is not obs, cid
    assert pre is not fail, cid

    assert pre["synthetic_only"] is True, cid
    assert pre["live_operations"] is False, cid
    assert pre["compute_opt_in_granted"] is False, cid
    assert pre["target_schema"] == "user_data", cid

    assert "live_pass" not in exp, cid
    assert "not_a_live_pass" not in exp, cid

    assert obs["live_pass"] is False, cid
    assert obs["not_a_live_pass"] is True, cid
    assert obs["fah_work_server_contacted"] is False, cid
    assert obs["verified_by"] == "synthetic_replay", cid


# ------------------------------------------------------------------ isolation & hygiene


def test_st01_module_isolation_and_repo_hygiene() -> None:
    assert ST01_SYNC_MOD_KEY.startswith("uad_e05_wp16_t02_st01_")
    assert sys.modules.get(ST01_SYNC_MOD_KEY) is _SYNC_MOD
    assert Path(_SYNC_MOD.__file__).resolve() == SYNC_MOD_PATH.resolve()

    for required_file in (
        FIXTURE_PATH,
        LEGACY_FIXTURE_PATH,
        PARENT_TEST_PATH,
        WORK_ITEM_PATH,
        SYNC_MOD_PATH,
        SYNC_TEST_PATH,
        SYNC_DOC_PATH,
        OBS_SCHEMA_PATH,
        THREE_COLLECTIONS_PATH,
    ):
        assert required_file.is_file(), required_file

    for forbidden_init_dir in (
        ROOT / "tests" / "contracts",
        ROOT / "tests" / "fixtures" / "planning" / "e05",
        ROOT / "docs",
        ROOT / "docs" / "planning" / "e05",
        ROOT / "schemas",
        ROOT / "collectors",
    ):
        assert not (forbidden_init_dir / "__init__.py").exists(), forbidden_init_dir

    assert not (ROOT / "db").exists()


def test_st01_fixture_metadata_preconditions_and_three_collections() -> None:
    fixture = _load_json()
    assert fixture["fixture_id"] == "uad.e05.sync.v1"
    assert fixture["schema_version"] == "1.0.0"
    assert fixture["contract_version"] == CONTRACT_VERSION_STR == "1.0.0"
    assert fixture["work_item"] == "UAD-E05-WP16-T02"
    assert fixture["issue"] == 437
    assert fixture["parent"] == {"id": "UAD-E05-WP16", "issue": 144}
    assert fixture["subtask"] == {"id": "UAD-E05-WP16-T02-ST01", "issue": 461}
    assert fixture["source"] == "foldingathome"
    assert fixture["synthetic_only"] is True
    assert fixture["live_operations"] is False
    assert fixture["contains_real_pii_or_serials"] is False
    assert fixture["contains_credentials_or_telemetry"] is False

    pre = fixture["preconditions"]
    assert pre["synthetic_only"] is True
    assert pre["live_operations_allowed"] is False
    assert pre["live_pass"] is False
    assert pre["fah_work_server_contact_allowed"] is False
    assert pre["network_access"] == "disabled"
    assert pre["uad_service_only"] is True
    assert pre["immutable_envelope_ids"] is True
    assert pre["separate_compute_opt_in_required"] is True
    assert pre["compute_opt_in_granted"] is False
    assert pre["unverified_fields_explicit"] is True

    arch = fixture["architectural_constraints"]
    assert arch["three_collections"] == [
        "user_data",
        "hardware_catalog",
        "software_catalog",
    ]
    assert arch["unit_records_schema"] == "user_data"
    assert arch["catalog_schemas"] == ["hardware_catalog", "software_catalog"]
    assert arch["source_payload_lineage_preserved"] is True
    assert arch["unverified_fields_explicit"] is True
    assert arch["passive_discovery_separate_compute_opt_in"] is True
    assert arch["compute_opt_in_granted"] is False

    three_collections_doc = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
    for collection in arch["three_collections"]:
        assert collection in three_collections_doc

    assert DEFAULT_BASE_SECONDS == 1.0
    assert DEFAULT_MAX_BACKOFF_SECONDS == 60.0
    assert DEFAULT_MAX_ATTEMPTS == 5
    assert OUTCOMES == ("acked", "duplicate_ack", "quarantined", "buffered", "retry_wait")


def test_st01_unsupported_platforms_and_permissions_not_a_live_pass() -> None:
    fixture = _load_json()
    unsupported = fixture["unsupported_platforms_or_permissions"]
    assert set(unsupported.keys()) == EXPECTED_UNSUPPORTED_KEYS

    for key in (
        "live_fah_work_server_contact",
        "live_workload_submission",
        "live_device_or_user_telemetry",
    ):
        assert unsupported[key].startswith("unsupported_offline_"), key
    assert unsupported["live_fah_work_server_contact"].endswith("not_a_live_pass")
    assert unsupported["live_device_or_user_telemetry"].endswith("not_a_live_pass")

    assert unsupported["revoked_or_missing_consent"] == "quarantined_before_transport_send"
    assert (
        unsupported["dropped_ack_transport_fault"]
        == "retry_wait_then_duplicate_ack_idempotent"
    )
    assert (
        unsupported["out_of_order_sequence_gap"]
        == "buffered_until_missing_sequence_arrives"
    )
    assert (
        unsupported["max_attempts_exceeded_transport_failure"]
        == "quarantined_max_attempts_exceeded"
    )
    assert unsupported["malformed_envelope_or_checkpoint"] == "rejected_sync_error_fail_closed"
    assert (
        unsupported["compute_participation_without_opt_in"]
        == "refused_separate_opt_in_required"
    )


def test_st01_case_inventory_and_separate_observations() -> None:
    fixture = _load_json()
    cases = fixture["acceptance_cases"]
    by_id = _cases_by_id(cases)
    assert tuple(c["case_id"] for c in cases) == ALL_ACCEPTANCE_CASE_IDS

    neg_ids = {c["case_id"] for c in cases if c["classification"] == "negative"}
    bnd_ids = {c["case_id"] for c in cases if c["classification"] == "boundary"}
    pos_ids = {c["case_id"] for c in cases if c["classification"] == "positive"}
    assert neg_ids == set(NEGATIVE_CASE_IDS)
    assert bnd_ids == set(BOUNDARY_CASE_IDS)
    assert pos_ids == set(POSITIVE_CASE_IDS)

    evidence = fixture["acceptance_evidence"]
    assert evidence["work_item"] == "UAD-E05-WP16-T02"
    assert evidence["issue"] == 437
    assert evidence["subtask"] == {"id": "UAD-E05-WP16-T02-ST01", "issue": 461}
    assert evidence["live_pass"] is False
    assert evidence["not_a_live_pass"] is True
    assert evidence["synthetic_replay_only"] is True
    assert evidence["fah_work_server_contacted"] is False
    assert evidence["telemetry_present"] is False
    assert evidence["credentials_present"] is False
    assert evidence["separate_compute_opt_in_required"] is True
    assert evidence["three_collections_separation"] == [
        "user_data",
        "hardware_catalog",
        "software_catalog",
    ]

    observations = evidence["case_observations"]
    assert [o["case_id"] for o in observations] == list(ALL_ACCEPTANCE_CASE_IDS)

    for idx, (case, obs_entry) in enumerate(zip(cases, observations, strict=True)):
        cid = case["case_id"]
        _assert_separate_non_live_records(case)
        assert obs_entry["classification"] == case["classification"], cid
        assert obs_entry["input_preconditions_ref"] == f"acceptance_cases[{idx}].input_preconditions"
        assert obs_entry["expected_outcome_ref"] == f"acceptance_cases[{idx}].expected_outcome"
        assert obs_entry["failure_state_ref"] == f"acceptance_cases[{idx}].failure_state"
        assert _resolve_ref(fixture, obs_entry["input_preconditions_ref"]) == case["input_preconditions"]
        assert _resolve_ref(fixture, obs_entry["expected_outcome_ref"]) == case["expected_outcome"]
        assert _resolve_ref(fixture, obs_entry["failure_state_ref"]) == case["failure_state"]
        assert obs_entry["observed_outcome"] == case["observed_outcome"], cid
        assert obs_entry["observed_outcome"] is not case["expected_outcome"], cid


# ------------------------------------------------------------------ negative & boundary replays


def test_st01_replay_dropped_ack_retry_resolves_duplicate_ack() -> None:
    fixture = _load_json()
    case = _cases_by_id(fixture["acceptance_cases"])[
        "FAH-SYNC-002-DROPPED-ACK-RETRY-DUPLICATE-ACK"
    ]
    assert case["classification"] == "boundary"
    _assert_separate_non_live_records(case)

    pre = copy.deepcopy(case["input_preconditions"])
    pre_snapshot = copy.deepcopy(pre)
    exp = case["expected_outcome"]
    fail = case["failure_state"]
    obs = case["observed_outcome"]

    assert fail["expected_error"] is None
    assert fail["disposition"] == "dropped_ack_recovered_idempotently"
    assert fail["duplicate_server_record_created"] is False
    assert fail["envelope_id_mutated"] is False

    server = MockSyncServer()
    server.transient_failures_remaining = pre["server"]["transient_failures"]
    server.drop_next_ack = pre["server"]["drop_next_ack"]
    engine = SyncEngine(server, pre["consent"])

    env = _to_envelope(pre["envelopes"][0])
    with pytest.raises(FrozenInstanceError):
        env.envelope_id = "mutated-id"  # type: ignore[misc]

    first = engine.submit(env)
    # Assert against expected_outcome and observed_outcome independently.
    assert first.kind == exp["first_outcome"]
    assert first.kind == obs["first_outcome"]
    assert first.reason == exp["first_reason"]
    assert first.delay_seconds == exp["first_delay_seconds"]
    assert first.envelope_id == env.envelope_id
    assert engine.checkpoint() == exp["checkpoint_before_retry"]
    assert list(server.records.keys()) == exp["server_record_ids"]

    retries = engine.retry_pending()
    assert len(retries) == 1
    retry_outcome = retries[0]
    assert retry_outcome.kind == exp["retry_outcome"]
    assert retry_outcome.kind == obs["retry_outcome"]
    assert retry_outcome.reason == exp["retry_reason"]
    assert retry_outcome.delay_seconds == exp["retry_delay_seconds"]
    assert retry_outcome.envelope_id == env.envelope_id
    assert engine.checkpoint() == exp["checkpoint_after_retry"]
    assert engine.checkpoint()["last_acked_sequence"] == obs["checkpoint_last_acked_sequence"]
    assert len(server.records) == exp["server_record_count"] == obs["server_record_count"]
    assert server.records[env.envelope_id] is env

    replay = engine.submit(env)
    assert replay.kind == exp["replay_after_ack_outcome"]
    assert replay.reason == exp["replay_after_ack_reason"]
    assert len(server.records) == exp["server_record_count"] == obs["server_record_count"]
    assert engine.retry_pending() == []
    assert pre == pre_snapshot


def test_st01_replay_revoked_missing_expired_unknown_consent_quarantined() -> None:
    fixture = _load_json()
    case = _cases_by_id(fixture["acceptance_cases"])[
        "FAH-SYNC-003-REVOKED-MISSING-UNKNOWN-CONSENT-QUARANTINED"
    ]
    assert case["classification"] == "negative"
    _assert_separate_non_live_records(case)

    pre = copy.deepcopy(case["input_preconditions"])
    pre_snapshot = copy.deepcopy(pre)
    exp = case["expected_outcome"]
    fail = case["failure_state"]
    obs = case["observed_outcome"]

    assert fail["expected_error"] is None
    assert fail["disposition"] == "non_active_consent_quarantined_before_send"
    assert fail["quarantined_envelopes_sent_to_server"] is False

    server = MockSyncServer()
    send_spy = Mock(wraps=server.send)
    server.send = send_spy  # type: ignore[method-assign]
    engine = SyncEngine(server, pre["consent"])

    outcomes = [engine.submit(_to_envelope(e)) for e in pre["envelopes"]]

    assert [o.kind for o in outcomes] == exp["outcomes"]
    assert [o.reason for o in outcomes] == exp["reasons"]
    assert sum(1 for o in outcomes if o.kind == "acked") == obs["acked_count"]
    assert sum(1 for o in outcomes if o.kind == "quarantined") == obs["quarantined_count"]

    # Only the active-consent envelope ever touched MockSyncServer.send.
    assert send_spy.call_count == obs["acked_count"] == exp["server_record_count"]
    assert [c.args[0].envelope_id for c in send_spy.call_args_list] == exp["server_record_ids"]
    assert list(server.records.keys()) == exp["server_record_ids"]
    assert len(server.records) == exp["server_record_count"] == obs["server_record_count"]
    assert engine.checkpoint() == exp["checkpoint"]
    assert engine.retry_pending() == exp["pending_retries_after"]

    for q_id in fail["quarantined_envelope_ids"]:
        assert q_id not in server.records
    assert pre == pre_snapshot


def test_st01_replay_out_of_order_buffered_then_flushed_and_gap_fill_retry() -> None:
    fixture = _load_json()
    case = _cases_by_id(fixture["acceptance_cases"])[
        "FAH-SYNC-004-OUT-OF-ORDER-ENVELOPE-BUFFERED-AND-FLUSHED"
    ]
    assert case["classification"] == "boundary"
    _assert_separate_non_live_records(case)

    pre = copy.deepcopy(case["input_preconditions"])
    pre_snapshot = copy.deepcopy(pre)
    exp = case["expected_outcome"]
    fail = case["failure_state"]
    obs = case["observed_outcome"]

    assert fail["expected_error"] is None
    assert fail["disposition"] == "out_of_order_buffered_until_gap_filled"
    assert fail["out_of_order_sent_early"] is False

    server = MockSyncServer()
    engine = SyncEngine(server, pre["consent"])
    outcomes: list[Outcome] = []
    buffered_before_gap = 0
    for idx, entry in enumerate(pre["envelopes"]):
        outcome = engine.submit(_to_envelope(entry))
        outcomes.append(outcome)
        if idx < 2:
            assert outcome.kind == "buffered"
            assert len(server.records) == 0
            buffered_before_gap += 1

    assert buffered_before_gap == obs["buffered_before_gap_fill"]
    assert [o.kind for o in outcomes] == exp["outcomes"]
    assert [o.reason for o in outcomes] == exp["reasons"]
    assert engine.checkpoint() == exp["checkpoint"]
    assert engine.checkpoint()["last_acked_sequence"] == obs["checkpoint_last_acked_sequence"]
    assert list(server.records.keys()) == exp["server_record_ids_in_order"]
    assert engine.retry_pending() == []

    late_dup = engine.submit(_to_envelope(pre["envelopes"][3]))
    assert late_dup.kind == exp["late_duplicate_outcome"]
    assert late_dup.reason == exp["late_duplicate_reason"]

    # Boundary sub-scenario: transient failure on gap-filling seq 2 pauses flush until retry succeeds.
    gap_pre = pre["transient_gap_fill_scenario"]
    gap_exp = exp["transient_gap_fill"]
    gap_server = MockSyncServer()
    gap_engine = SyncEngine(gap_server, pre["consent"])

    gap_outcomes: list[Outcome] = []
    for entry in gap_pre["envelopes"]:
        if entry["sequence"] == 2:
            gap_server.transient_failures_remaining = gap_pre["transient_failures_before_seq_2"]
        gap_outcomes.append(gap_engine.submit(_to_envelope(entry)))

    assert [o.kind for o in gap_outcomes] == gap_exp["submit_outcomes"]
    assert gap_engine.checkpoint() == gap_exp["checkpoint_before_retry"]
    # Seq 3 remains buffered until seq 2 retry succeeds.
    assert list(gap_server.records.keys()) == [gap_exp["server_record_ids_in_order"][0]]

    retry_outcomes = gap_engine.retry_pending()
    assert [o.kind for o in retry_outcomes] == gap_exp["retry_outcomes"]
    assert gap_engine.checkpoint() == gap_exp["checkpoint_after_retry"]
    assert (
        gap_engine.checkpoint()["last_acked_sequence"]
        == obs["transient_gap_checkpoint_after_retry"]
    )
    assert list(gap_server.records.keys()) == gap_exp["server_record_ids_in_order"]
    assert gap_engine.retry_pending() == []
    assert pre == pre_snapshot


def test_st01_replay_transient_backoff_and_max_attempts_quarantine() -> None:
    fixture = _load_json()
    case = _cases_by_id(fixture["acceptance_cases"])[
        "FAH-SYNC-006-TRANSIENT-BACKOFF-AND-MAX-ATTEMPTS-QUARANTINE"
    ]
    assert case["classification"] == "boundary"
    _assert_separate_non_live_records(case)

    pre = copy.deepcopy(case["input_preconditions"])
    pre_snapshot = copy.deepcopy(pre)
    exp = case["expected_outcome"]
    fail = case["failure_state"]
    obs = case["observed_outcome"]

    assert fail["expected_error"] is None
    assert fail["disposition"] == "bounded_backoff_and_max_attempts_quarantined"

    probe = pre["backoff_schedule_probe"]
    delays = [
        backoff_seconds(n, base=probe["base_seconds"], cap=probe["cap_seconds"])
        for n in probe["attempts"]
    ]
    assert delays == exp["backoff_schedule_delays"]

    # Transient recovery sub-scenario
    tr_pre = pre["transient_recovery"]
    tr_exp = exp["transient_recovery"]
    tr_server = MockSyncServer()
    tr_server.transient_failures_remaining = tr_pre["server_transient_failures"]
    tr_engine = SyncEngine(tr_server, pre["consent"])

    o1 = tr_engine.submit(_to_envelope(tr_pre["envelope"]))
    assert o1.kind == tr_exp["first_outcome"]
    assert o1.delay_seconds == tr_exp["first_delay_seconds"]

    o2 = tr_engine.retry_pending()
    assert len(o2) == 1
    assert o2[0].kind == tr_exp["second_outcome"]
    assert o2[0].delay_seconds == tr_exp["second_delay_seconds"]

    o3 = tr_engine.retry_pending()
    assert len(o3) == 1
    assert o3[0].kind == tr_exp["third_outcome"]
    assert tr_engine.checkpoint() == tr_exp["checkpoint"]
    assert obs["transient_recovery_acked"] is (o3[0].kind == "acked")

    # Persistent failure hitting max_attempts_exceeded
    pf_pre = pre["persistent_failure"]
    pf_exp = exp["persistent_failure"]
    pf_server = MockSyncServer()
    pf_server.transient_failures_remaining = pf_pre["server_transient_failures"]
    pf_engine = SyncEngine(
        pf_server,
        pre["consent"],
        max_attempts=pf_pre["max_attempts"],
    )

    first = pf_engine.submit(_to_envelope(pf_pre["envelope"]))
    assert first.kind == pf_exp["first_outcome"]
    assert first.delay_seconds == pf_exp["first_delay_seconds"]

    retry_kinds: list[str] = []
    retry_delays: list[float] = []
    last_outcome = first
    for _ in range(pf_pre["max_attempts"] - 1):
        res = pf_engine.retry_pending()
        assert len(res) == 1
        last_outcome = res[0]
        retry_kinds.append(last_outcome.kind)
        retry_delays.append(last_outcome.delay_seconds)

    assert len(retry_kinds) + 1 == fail["quarantined_after_attempts"]
    assert retry_kinds == pf_exp["retry_outcomes"]
    assert retry_delays == pf_exp["retry_delays"]
    assert last_outcome.kind == "quarantined"
    assert last_outcome.reason == pf_exp["quarantine_reason"]
    assert obs["persistent_failure_quarantined"] is True
    assert pf_engine.checkpoint() == pf_exp["checkpoint"]
    assert (
        len(pf_server.records)
        == pf_exp["server_record_count"]
        == fail["server_records_on_quarantine"]
        == obs["server_record_count_on_quarantine"]
    )
    assert pf_engine.retry_pending() == pf_exp["post_quarantine_retry_pending"]
    assert pre == pre_snapshot


def test_st01_replay_malformed_inputs_and_passive_boundary_refused() -> None:
    fixture = _load_json()
    case = _cases_by_id(fixture["acceptance_cases"])[
        "FAH-SYNC-007-MALFORMED-INPUTS-AND-PASSIVE-BOUNDARY-REFUSED"
    ]
    assert case["classification"] == "negative"
    _assert_separate_non_live_records(case)

    pre = copy.deepcopy(case["input_preconditions"])
    pre_snapshot = copy.deepcopy(pre)
    exp = case["expected_outcome"]
    fail = case["failure_state"]
    obs = case["observed_outcome"]

    assert pre["target_schema"] == "user_data"
    assert pre["forbidden_catalog_targets"] == ["hardware_catalog", "software_catalog"]
    assert pre["compute_opt_in_granted"] is False
    assert exp["compute_participation_allowed"] is False
    assert exp["catalog_exports_emitted"] == 0
    assert fail["expected_error"] == exp["expected_error"] == "SyncError"
    assert fail["disposition"] == "fail_closed_malformed_input_rejected"
    assert fail["not_a_live_pass"] is True
    assert fail["state_mutated"] is False

    server = MockSyncServer()
    engine = SyncEngine(server, pre["consent"])
    rejected_count = 0

    for bad_env in pre["malformed_envelopes"]:
        with pytest.raises(SyncError, match=bad_env["expected_error_match"]):
            engine.submit(_to_envelope(bad_env))
        rejected_count += 1

    with pytest.raises(SyncError, match="envelope must be an Envelope"):
        engine.submit(pre["non_envelope_input"])
    rejected_count += 1

    for bad_cp in pre["malformed_checkpoints"]:
        with pytest.raises(SyncError, match="checkpoint must carry"):
            SyncEngine.reconnect(server, pre["consent"], bad_cp)
        rejected_count += 1

    assert rejected_count == obs["malformed_inputs_rejected_count"]
    assert engine.checkpoint() == exp["checkpoint_remains"]
    assert obs["checkpoint_mutated"] is False
    assert len(server.records) == exp["server_record_count"] == obs["server_record_count"]
    assert pre == pre_snapshot


# ------------------------------------------------------------------ positive controls & legacy T01


def test_st01_replay_positive_controls_and_observation_v1_schema() -> None:
    fixture = _load_json()
    by_id = _cases_by_id(fixture["acceptance_cases"])
    obs_schema = _load_json(OBS_SCHEMA_PATH)
    required_obs_fields = set(obs_schema["required"])
    allowed_obs_fields = set(obs_schema["properties"].keys())
    allowed_quality_states = set(
        obs_schema["properties"]["quality"]["properties"]["state"]["enum"]
    )

    # FAH-SYNC-001: happy path + observation envelope v1 compliance
    c1 = by_id["FAH-SYNC-001-HAPPY-PATH-ORDERED-DELIVERY"]
    assert c1["classification"] == "positive"
    _assert_separate_non_live_records(c1)
    c1_pre = c1["input_preconditions"]
    c1_exp = c1["expected_outcome"]
    c1_obs = c1["observed_outcome"]

    for entry in c1_pre["envelopes"]:
        assert entry["unverified"] is True
        record = entry["observation"]
        assert required_obs_fields <= set(record.keys())
        assert set(record.keys()) <= allowed_obs_fields
        for uuid_field in ("source_id", "device_id", "observation_id"):
            assert UUID_RE.fullmatch(record[uuid_field]), uuid_field
        assert record["schema_version"] == "1.0.0"
        assert record["catalog_id"] is None and record["match_confidence"] is None
        assert record["normalized_value"]["compute_opt_in"] is False
        assert record["quality"]["state"] in allowed_quality_states

    s1 = MockSyncServer()
    e1 = SyncEngine(s1, c1_pre["consent"])
    o1 = [e1.submit(_to_envelope(e)) for e in c1_pre["envelopes"]]
    assert [o.kind for o in o1] == c1_exp["outcomes"]
    assert sum(1 for o in o1 if o.kind == "acked") == c1_obs["acked_count"]
    assert e1.checkpoint() == c1_exp["checkpoint"]
    assert e1.checkpoint()["last_acked_sequence"] == c1_obs["checkpoint_last_acked_sequence"]
    assert list(s1.records.keys()) == c1_exp["server_record_ids"]
    assert len(s1.records) == c1_exp["server_record_count"] == c1_obs["server_record_count"]

    # FAH-SYNC-005: reconnect checkpoint & duplicate replay
    c5 = by_id["FAH-SYNC-005-RECONNECT-CHECKPOINT-AND-DUPLICATE-REPLAY"]
    assert c5["classification"] == "positive"
    _assert_separate_non_live_records(c5)
    c5_pre = c5["input_preconditions"]
    c5_exp = c5["expected_outcome"]
    c5_obs = c5["observed_outcome"]

    s5 = MockSyncServer()
    initial_engine = SyncEngine(s5, c5_pre["consent"])
    initial_outcomes = [initial_engine.submit(_to_envelope(e)) for e in c5_pre["initial_envelopes"]]
    assert [o.kind for o in initial_outcomes] == c5_exp["initial_outcomes"]
    cp_before = initial_engine.checkpoint()
    assert cp_before == c5_exp["checkpoint_before_reconnect"]
    assert cp_before["last_acked_sequence"] == c5_obs["checkpoint_before_reconnect"]

    resumed = SyncEngine.reconnect(s5, c5_pre["consent"], cp_before)
    rec_outcomes = [resumed.submit(_to_envelope(e)) for e in c5_pre["reconnect_envelopes"]]
    assert [o.kind for o in rec_outcomes] == c5_exp["reconnect_outcomes"]
    assert [o.reason for o in rec_outcomes] == c5_exp["reconnect_reasons"]
    assert resumed.checkpoint() == c5_exp["final_checkpoint"]
    assert resumed.checkpoint()["last_acked_sequence"] == c5_obs["final_checkpoint"]
    assert list(s5.records.keys()) == c5_exp["server_record_ids_in_order"]
    assert len(s5.records) == c5_obs["server_record_count"]


def test_st01_legacy_t01_negative_and_boundary_cases_replay() -> None:
    legacy = _load_json(LEGACY_FIXTURE_PATH)
    by_id = _cases_by_id(legacy["cases"])
    assert set(LEGACY_T01_NEGATIVE_AND_BOUNDARY_CASE_IDS) <= set(by_id.keys())

    # sync-02-dropped-ack-retry
    c2 = by_id["sync-02-dropped-ack-retry"]
    s2 = MockSyncServer()
    s2.drop_next_ack = True
    e2 = SyncEngine(s2, c2["consent"])
    first = e2.submit(_to_envelope(c2["envelopes"][0]))
    assert first.kind == c2["expected_first_outcome"]
    retries = e2.retry_pending()
    assert len(retries) == 1 and retries[0].kind == c2["expected_retry_outcome"]
    assert e2.checkpoint() == c2["expected_checkpoint"]
    assert len(s2.records) == c2["expected_server_records"]

    # sync-03-revoked-consent
    c3 = by_id["sync-03-revoked-consent"]
    s3 = MockSyncServer()
    e3 = SyncEngine(s3, c3["consent"])
    o3 = [e3.submit(_to_envelope(e)) for e in c3["envelopes"]]
    assert [o.kind for o in o3] == c3["expected_outcomes"]
    assert o3[1].reason == c3["expected_quarantine_reason"]
    assert e3.checkpoint() == c3["expected_checkpoint"]
    assert len(s3.records) == c3["expected_server_records"]

    # sync-04-out-of-order
    c4 = by_id["sync-04-out-of-order"]
    s4 = MockSyncServer()
    e4 = SyncEngine(s4, c4["consent"])
    o4 = [e4.submit(_to_envelope(e)) for e in c4["envelopes"]]
    assert [o.kind for o in o4] == c4["expected_outcomes"]
    assert o4[2].kind == c4["expected_flush_outcome"]
    assert e4.checkpoint() == c4["expected_checkpoint"]

    # sync-06-transient-backoff
    c6 = by_id["sync-06-transient-backoff"]
    s6 = MockSyncServer()
    s6.transient_failures_remaining = c6["server"]["transient_failures"]
    e6 = SyncEngine(s6, c6["consent"])
    o6_first = e6.submit(_to_envelope(c6["envelopes"][0]))
    assert o6_first.kind == c6["expected_first_outcome"]
    assert o6_first.delay_seconds == c6["expected_first_delay"]
    o6_retry = e6.retry_pending()[0]
    assert o6_retry.kind == c6["expected_retry_outcome"]
    assert o6_retry.delay_seconds == c6["expected_second_delay"]
    o6_final = e6.retry_pending()[0]
    assert o6_final.kind == c6["expected_final_outcome"]

    # sync-07-max-attempts-quarantine
    c7 = by_id["sync-07-max-attempts-quarantine"]
    s7 = MockSyncServer()
    s7.transient_failures_remaining = c7["server"]["transient_failures"]
    e7 = SyncEngine(s7, c7["consent"])
    assert e7.submit(_to_envelope(c7["envelopes"][0])).kind == "retry_wait"
    for _ in range(DEFAULT_MAX_ATTEMPTS - 2):
        assert e7.retry_pending()[0].kind == "retry_wait"
    last = e7.retry_pending()[0]
    assert last.kind == c7["expected_final_outcome"]
    assert last.reason == c7["expected_quarantine_reason"]
    assert len(s7.records) == c7["expected_server_records"]
    assert e7.retry_pending() == []


# ------------------------------------------------------------------ offline & secret safety


def test_st01_module_is_offline_and_fixtures_have_zero_secrets_or_telemetry() -> None:
    source = SYNC_MOD_PATH.read_text(encoding="utf-8")
    for forbidden_import in (
        "socket",
        "urllib",
        "requests",
        "aiohttp",
        "websocket",
        "http",
        "subprocess",
        "ctypes",
        "time",
    ):
        assert not re.search(
            rf"^\s*(?:import|from)\s+{re.escape(forbidden_import)}\b", source, re.M
        ), forbidden_import

    for path in (FIXTURE_PATH, LEGACY_FIXTURE_PATH):
        raw_text = path.read_text(encoding="utf-8")
        for pattern in FORBIDDEN_SECRET_PATTERNS:
            assert not pattern.search(raw_text), (path.name, pattern.pattern)
        data = _load_json(path)
        keys, strings = _walk_keys_and_strings(data)
        overlap = keys & FORBIDDEN_CREDENTIAL_AND_TELEMETRY_KEYS
        assert not overlap, (path.name, sorted(overlap))
        assert all(isinstance(s, str) for s in strings)
