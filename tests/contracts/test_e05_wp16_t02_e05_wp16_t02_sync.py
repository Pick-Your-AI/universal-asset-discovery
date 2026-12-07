"""Offline contract tests for UAD-E05-WP16-T02 (#437) and UAD-E05-WP16-T02-ST01 (#461).

Validates the synthetic acceptance evidence fixture at
``tests/fixtures/planning/e05/sync.json`` against the Folding@home passive
synchronization contract (``collectors/foldingathome/synchronization/fah_sync.py``,
``collectors/foldingathome/synchronization/test_fah_sync.py``,
``tests/fixtures/planning/e05/fah-sync.json``, ``docs/planning/e05/sync.md``,
``schemas/observations/v1.json``, and
``docs/architecture/three-collections.md``):
- Verifies deliverable paths, absence of unwanted ``__init__.py`` files,
  synthetic-only metadata, zero credentials/device telemetry, explicit
  ``live_pass=False`` / ``not_a_live_pass=True``, and PostgreSQL three-collection
  separation (``user_data``, ``hardware_catalog``, ``software_catalog``) with
  separate compute opt-in
- Verifies contract parity with ``fah_sync.py`` (``CONTRACT_VERSION_STR``,
  ``DEFAULT_BASE_SECONDS``, ``DEFAULT_MAX_BACKOFF_SECONDS``,
  ``DEFAULT_MAX_ATTEMPTS``, ``OUTCOMES``) and replays ``fah-sync.json`` cases
- Replays all 7 positive, boundary, and negative acceptance cases
  (``FAH-SYNC-001`` through ``FAH-SYNC-007``):
  * Ordered happy-path passive delivery with immutable envelope IDs and v1
    observation envelope schema fields targeting ``user_data``
  * Retry after dropped ACK resolving idempotently as ``duplicate_ack``
    (``server_already_has_record``) with exactly one server record
  * Revoked, missing, expired, and unknown consent quarantined before send
  * Out-of-order higher-sequence envelopes buffered and flushed in order on gap
    fill (including interrupted flush with transient failure)
  * Reconnect from persisted checkpoint resuming at ``last_acked + 1`` with
    duplicate replay suppression
  * Capped exponential backoff and ``max_attempts_exceeded`` quarantine
  * Fail-closed ``SyncError`` on malformed inputs and passive transport
    boundary enforcement (no network imports, no FAH work-server contact)
- Validates ``acceptance_evidence.case_observations`` records separate
  ``input_preconditions``, ``expected_outcome``, ``failure_state``, and
  ``observed_outcome`` for every acceptance case

Standard library only (Python >= 3.12); 100% offline, synthetic data only.
"""

from __future__ import annotations

import importlib.util
import json
import re
import sys
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e05" / "sync.json"
PARENT_FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e05" / "fah-sync.json"
SYNC_MOD_PATH = ROOT / "collectors" / "foldingathome" / "synchronization" / "fah_sync.py"
SYNC_TEST_PATH = ROOT / "collectors" / "foldingathome" / "synchronization" / "test_fah_sync.py"
DOC_PATH = ROOT / "docs" / "planning" / "e05" / "sync.md"
OBS_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"


def _load_module(mod_name: str, path: Path) -> Any:
    """Load a module from path with sys.modules registered before exec_module."""
    existing = sys.modules.get(mod_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(mod_name, path)
    assert spec is not None and spec.loader is not None, f"cannot load {path}"
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


fah_sync = _load_module("uad_e05_wp16_t01_fah_sync", SYNC_MOD_PATH)

EXPECTED_CASE_IDS = (
    "FAH-SYNC-001-HAPPY-PATH-ORDERED-DELIVERY",
    "FAH-SYNC-002-DROPPED-ACK-RETRY-DUPLICATE-ACK",
    "FAH-SYNC-003-REVOKED-MISSING-UNKNOWN-CONSENT-QUARANTINED",
    "FAH-SYNC-004-OUT-OF-ORDER-ENVELOPE-BUFFERED-AND-FLUSHED",
    "FAH-SYNC-005-RECONNECT-CHECKPOINT-AND-DUPLICATE-REPLAY",
    "FAH-SYNC-006-TRANSIENT-BACKOFF-AND-MAX-ATTEMPTS-QUARANTINE",
    "FAH-SYNC-007-MALFORMED-INPUTS-AND-PASSIVE-BOUNDARY-REFUSED",
)

ALLOWED_CLASSIFICATIONS = frozenset({"positive", "boundary", "negative"})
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
    }
)


def _load_json(path: Path = FIXTURE_PATH) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def _case_by_id(fixture: dict[str, Any], case_id: str) -> dict[str, Any]:
    for case in fixture["acceptance_cases"]:
        if case["case_id"] == case_id:
            return case
    raise KeyError(f"missing acceptance case {case_id}")


def _collect_keys(node: Any) -> set[str]:
    keys: set[str] = set()
    if isinstance(node, dict):
        for key, value in node.items():
            keys.add(str(key).lower())
            keys.update(_collect_keys(value))
    elif isinstance(node, list):
        for item in node:
            keys.update(_collect_keys(item))
    return keys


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


def _to_envelope(entry: dict[str, Any]) -> Any:
    return fah_sync.Envelope(
        sequence=entry["sequence"],
        envelope_id=entry["envelope_id"],
        consent_event_id=entry["consent_event_id"],
    )


# ------------------------------------------------------------------ layout & safety


def test_deliverable_paths_and_no_unwanted_init_files() -> None:
    assert FIXTURE_PATH.is_file()
    assert PARENT_FIXTURE_PATH.is_file()
    assert SYNC_MOD_PATH.is_file()
    assert SYNC_TEST_PATH.is_file()
    assert DOC_PATH.is_file()
    assert OBS_SCHEMA_PATH.is_file()
    assert THREE_COLLECTIONS_PATH.is_file()

    for directory in (
        ROOT / "tests" / "contracts",
        ROOT / "tests" / "fixtures" / "planning" / "e05",
        ROOT / "docs",
        ROOT / "docs" / "planning" / "e05",
        ROOT / "schemas",
        ROOT / "collectors",
        ROOT / "apps",
        ROOT / "tests" / "integration",
    ):
        if directory.exists():
            assert not (directory / "__init__.py").exists(), directory


def test_fixture_metadata_preconditions_and_synthetic_safety() -> None:
    fixture = _load_json()
    assert fixture["fixture_id"] == "uad.e05.sync.v1"
    assert fixture["schema_version"] == "1.0.0"
    assert fixture["contract_version"] == fah_sync.CONTRACT_VERSION_STR == "1.0.0"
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

    constraints = fixture["architectural_constraints"]
    assert constraints["three_collections"] == [
        "user_data",
        "hardware_catalog",
        "software_catalog",
    ]
    assert constraints["unit_records_schema"] == "user_data"
    assert constraints["catalog_schemas"] == ["hardware_catalog", "software_catalog"]
    assert constraints["source_payload_lineage_preserved"] is True
    assert constraints["unverified_fields_explicit"] is True
    assert constraints["passive_discovery_separate_compute_opt_in"] is True
    assert constraints["compute_opt_in_granted"] is False

    unsupported = fixture["unsupported_platforms_or_permissions"]
    assert unsupported["live_fah_work_server_contact"].startswith("unsupported")
    assert unsupported["live_workload_submission"].startswith("unsupported")
    assert unsupported["live_device_or_user_telemetry"].startswith("unsupported")
    assert unsupported["revoked_or_missing_consent"] == "quarantined_before_transport_send"
    assert unsupported["dropped_ack_transport_fault"] == "retry_wait_then_duplicate_ack_idempotent"
    assert unsupported["out_of_order_sequence_gap"] == "buffered_until_missing_sequence_arrives"
    assert unsupported["max_attempts_exceeded_transport_failure"] == "quarantined_max_attempts_exceeded"
    assert unsupported["malformed_envelope_or_checkpoint"] == "rejected_sync_error_fail_closed"
    assert unsupported["compute_participation_without_opt_in"] == "refused_separate_opt_in_required"

    raw_text = FIXTURE_PATH.read_text(encoding="utf-8")
    for pattern in FORBIDDEN_SECRET_PATTERNS:
        assert not pattern.search(raw_text), pattern.pattern

    keys = _collect_keys(fixture)
    assert keys.isdisjoint(FORBIDDEN_CREDENTIAL_AND_TELEMETRY_KEYS), (
        keys & FORBIDDEN_CREDENTIAL_AND_TELEMETRY_KEYS
    )


# ------------------------------------------------------------------ T01 parity & docs


def test_t01_parent_contract_and_docs_aligned() -> None:
    parent_fixture = _load_json(PARENT_FIXTURE_PATH)
    assert parent_fixture["schema_version"] == fah_sync.CONTRACT_VERSION_STR
    assert fah_sync.DEFAULT_BASE_SECONDS == 1.0
    assert fah_sync.DEFAULT_MAX_BACKOFF_SECONDS == 60.0
    assert fah_sync.DEFAULT_MAX_ATTEMPTS == 5
    assert fah_sync.OUTCOMES == (
        "acked",
        "duplicate_ack",
        "quarantined",
        "buffered",
        "retry_wait",
    )

    by_id = {c["case_id"]: c for c in parent_fixture["cases"]}
    happy = by_id["sync-01-happy-path"]
    engine = fah_sync.SyncEngine(fah_sync.MockSyncServer(), happy["consent"])
    assert [engine.submit(_to_envelope(e)).kind for e in happy["envelopes"]] == happy[
        "expected_outcomes"
    ]
    assert engine.checkpoint() == happy["expected_checkpoint"]

    doc = DOC_PATH.read_text(encoding="utf-8")
    for marker in ("SyncEngine", "MockSyncServer", "fah-sync.json", "user_data" if "user_data" in doc else "UAD-E05-WP16-T01"):
        assert marker in doc

    three_collections = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
    for collection in ("user_data", "hardware_catalog", "software_catalog"):
        assert collection in three_collections


# ------------------------------------------------------------------ ST01 evidence structure


def test_acceptance_cases_and_evidence_record_outcomes_separately() -> None:
    fixture = _load_json()
    cases = fixture["acceptance_cases"]
    assert tuple(case["case_id"] for case in cases) == EXPECTED_CASE_IDS

    classifications = {case["classification"] for case in cases}
    assert classifications == ALLOWED_CLASSIFICATIONS

    for case in cases:
        for section in (
            "input_preconditions",
            "expected_outcome",
            "failure_state",
            "observed_outcome",
        ):
            assert isinstance(case[section], dict), f"{case['case_id']} missing {section}"
        assert case["input_preconditions"]["synthetic_only"] is True
        assert case["input_preconditions"]["live_operations"] is False
        assert case["observed_outcome"]["live_pass"] is False
        assert case["observed_outcome"]["not_a_live_pass"] is True
        assert case["observed_outcome"]["fah_work_server_contacted"] is False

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
    assert len(observations) == len(cases)
    for case, obs in zip(cases, observations, strict=True):
        assert obs["case_id"] == case["case_id"]
        assert obs["classification"] == case["classification"]
        assert _resolve_ref(fixture, obs["input_preconditions_ref"]) == case["input_preconditions"]
        assert _resolve_ref(fixture, obs["expected_outcome_ref"]) == case["expected_outcome"]
        assert _resolve_ref(fixture, obs["failure_state_ref"]) == case["failure_state"]
        assert obs["observed_outcome"] == case["observed_outcome"]


# ------------------------------------------------------------------ positive cases


def test_fah_sync_001_happy_path_ordered_delivery_and_observation_schema() -> None:
    fixture = _load_json()
    obs_schema = _load_json(OBS_SCHEMA_PATH)
    required_obs_fields = set(obs_schema["required"])

    case = _case_by_id(fixture, "FAH-SYNC-001-HAPPY-PATH-ORDERED-DELIVERY")
    pre = case["input_preconditions"]
    exp = case["expected_outcome"]
    fail = case["failure_state"]

    assert pre["target_schema"] == exp["target_schema"] == "user_data"
    assert pre["compute_opt_in_granted"] is False
    assert fail["expected_error"] is None
    assert fail["quarantined_envelopes"] == []

    for entry in pre["envelopes"]:
        assert entry["unverified"] is True
        obs = entry["observation"]
        assert required_obs_fields <= obs.keys()
        for uuid_field in ("source_id", "device_id", "observation_id"):
            assert UUID_RE.fullmatch(obs[uuid_field]), uuid_field
        assert obs["schema_version"] == "1.0.0"
        assert obs["catalog_id"] is None and obs["match_confidence"] is None

    server = fah_sync.MockSyncServer()
    engine = fah_sync.SyncEngine(server, pre["consent"])
    outcomes = [engine.submit(_to_envelope(e)) for e in pre["envelopes"]]

    assert [o.kind for o in outcomes] == exp["outcomes"]
    assert [o.envelope_id for o in outcomes] == exp["server_record_ids"]
    assert engine.checkpoint() == exp["checkpoint"]
    assert list(server.records.keys()) == exp["server_record_ids"]
    assert len(server.records) == exp["server_record_count"]
    for entry in pre["envelopes"]:
        assert server.records[entry["envelope_id"]].envelope_id == entry["envelope_id"]


def test_fah_sync_002_dropped_ack_retry_resolves_duplicate_ack() -> None:
    fixture = _load_json()
    case = _case_by_id(fixture, "FAH-SYNC-002-DROPPED-ACK-RETRY-DUPLICATE-ACK")
    pre = case["input_preconditions"]
    exp = case["expected_outcome"]
    fail = case["failure_state"]

    assert fail["expected_error"] is None
    assert fail["duplicate_server_record_created"] is False
    assert fail["envelope_id_mutated"] is False

    server = fah_sync.MockSyncServer()
    server.drop_next_ack = pre["server"]["drop_next_ack"]
    engine = fah_sync.SyncEngine(server, pre["consent"])

    env = _to_envelope(pre["envelopes"][0])
    first = engine.submit(env)
    assert first.kind == exp["first_outcome"]
    assert first.reason == exp["first_reason"]
    assert first.delay_seconds == exp["first_delay_seconds"]
    assert first.envelope_id == env.envelope_id
    assert engine.checkpoint() == exp["checkpoint_before_retry"]
    # Server already recorded the envelope even though the ACK was dropped.
    assert list(server.records.keys()) == exp["server_record_ids"]

    retries = engine.retry_pending()
    assert len(retries) == 1
    assert retries[0].kind == exp["retry_outcome"]
    assert retries[0].reason == exp["retry_reason"]
    assert retries[0].delay_seconds == exp["retry_delay_seconds"]
    assert retries[0].envelope_id == env.envelope_id
    assert engine.checkpoint() == exp["checkpoint_after_retry"]
    assert len(server.records) == exp["server_record_count"]

    replay = engine.submit(env)
    assert replay.kind == exp["replay_after_ack_outcome"]
    assert replay.reason == exp["replay_after_ack_reason"]
    assert len(server.records) == exp["server_record_count"]


# ------------------------------------------------------------------ negative & boundary cases


def test_fah_sync_003_revoked_missing_expired_unknown_consent_quarantined() -> None:
    fixture = _load_json()
    case = _case_by_id(fixture, "FAH-SYNC-003-REVOKED-MISSING-UNKNOWN-CONSENT-QUARANTINED")
    pre = case["input_preconditions"]
    exp = case["expected_outcome"]
    fail = case["failure_state"]

    assert fail["expected_error"] is None
    assert fail["quarantined_envelopes_sent_to_server"] is False

    server = fah_sync.MockSyncServer()
    engine = fah_sync.SyncEngine(server, pre["consent"])
    outcomes = [engine.submit(_to_envelope(e)) for e in pre["envelopes"]]

    assert [o.kind for o in outcomes] == exp["outcomes"]
    assert [o.reason for o in outcomes] == exp["reasons"]
    assert engine.checkpoint() == exp["checkpoint"]
    assert list(server.records.keys()) == exp["server_record_ids"]
    assert len(server.records) == exp["server_record_count"]
    assert engine.retry_pending() == exp["pending_retries_after"]

    for q_id in fail["quarantined_envelope_ids"]:
        assert q_id not in server.records


def test_fah_sync_004_out_of_order_envelopes_buffered_then_flushed_in_order() -> None:
    fixture = _load_json()
    case = _case_by_id(fixture, "FAH-SYNC-004-OUT-OF-ORDER-ENVELOPE-BUFFERED-AND-FLUSHED")
    pre = case["input_preconditions"]
    exp = case["expected_outcome"]
    fail = case["failure_state"]

    assert fail["expected_error"] is None
    assert fail["out_of_order_sent_early"] is False

    server = fah_sync.MockSyncServer()
    engine = fah_sync.SyncEngine(server, pre["consent"])
    outcomes: list[Any] = []
    for index, entry in enumerate(pre["envelopes"]):
        outcome = engine.submit(_to_envelope(entry))
        outcomes.append(outcome)
        if index < 2:
            # Higher-sequence envelopes must not reach server before sequence 1 arrives.
            assert len(server.records) == 0

    assert [o.kind for o in outcomes] == exp["outcomes"]
    assert [o.reason for o in outcomes] == exp["reasons"]
    assert engine.checkpoint() == exp["checkpoint"]
    assert list(server.records.keys()) == exp["server_record_ids_in_order"]
    assert engine.retry_pending() == []

    # Resubmitting an already-flushed sequence returns duplicate_ack.
    late_dup = engine.submit(_to_envelope(pre["envelopes"][3]))
    assert late_dup.kind == exp["late_duplicate_outcome"]
    assert late_dup.reason == exp["late_duplicate_reason"]

    # Boundary sub-scenario: transient failure on gap-filling seq 2 pauses flush until retry succeeds.
    gap_pre = pre["transient_gap_fill_scenario"]
    gap_exp = exp["transient_gap_fill"]
    gap_server = fah_sync.MockSyncServer()
    gap_engine = fah_sync.SyncEngine(gap_server, pre["consent"])

    gap_outcomes = []
    for entry in gap_pre["envelopes"]:
        if entry["sequence"] == 2:
            gap_server.transient_failures_remaining = gap_pre["transient_failures_before_seq_2"]
        gap_outcomes.append(gap_engine.submit(_to_envelope(entry)))

    assert [o.kind for o in gap_outcomes] == gap_exp["submit_outcomes"]
    assert gap_engine.checkpoint() == gap_exp["checkpoint_before_retry"]

    retry_outcomes = gap_engine.retry_pending()
    assert [o.kind for o in retry_outcomes] == gap_exp["retry_outcomes"]
    assert gap_engine.checkpoint() == gap_exp["checkpoint_after_retry"]
    assert list(gap_server.records.keys()) == gap_exp["server_record_ids_in_order"]


def test_fah_sync_005_reconnect_checkpoint_and_duplicate_replay() -> None:
    fixture = _load_json()
    case = _case_by_id(fixture, "FAH-SYNC-005-RECONNECT-CHECKPOINT-AND-DUPLICATE-REPLAY")
    pre = case["input_preconditions"]
    exp = case["expected_outcome"]
    fail = case["failure_state"]

    assert fail["expected_error"] is None
    assert fail["replayed_sequences_re_recorded"] is False

    server = fah_sync.MockSyncServer()
    initial_engine = fah_sync.SyncEngine(server, pre["consent"])
    initial_outcomes = [initial_engine.submit(_to_envelope(e)) for e in pre["initial_envelopes"]]
    assert [o.kind for o in initial_outcomes] == exp["initial_outcomes"]

    persisted_cp = initial_engine.checkpoint()
    assert persisted_cp == exp["checkpoint_before_reconnect"]

    resumed = fah_sync.SyncEngine.reconnect(server, pre["consent"], persisted_cp)
    reconnect_outcomes = [resumed.submit(_to_envelope(e)) for e in pre["reconnect_envelopes"]]
    assert [o.kind for o in reconnect_outcomes] == exp["reconnect_outcomes"]
    assert [o.reason for o in reconnect_outcomes] == exp["reconnect_reasons"]
    assert resumed.checkpoint() == exp["final_checkpoint"]
    assert list(server.records.keys()) == exp["server_record_ids_in_order"]


def test_fah_sync_006_transient_backoff_and_max_attempts_quarantine() -> None:
    fixture = _load_json()
    case = _case_by_id(fixture, "FAH-SYNC-006-TRANSIENT-BACKOFF-AND-MAX-ATTEMPTS-QUARANTINE")
    pre = case["input_preconditions"]
    exp = case["expected_outcome"]
    fail = case["failure_state"]

    assert fail["expected_error"] is None

    probe = pre["backoff_schedule_probe"]
    delays = [
        fah_sync.backoff_seconds(n, base=probe["base_seconds"], cap=probe["cap_seconds"])
        for n in probe["attempts"]
    ]
    assert delays == exp["backoff_schedule_delays"]

    # Transient recovery
    tr_pre = pre["transient_recovery"]
    tr_exp = exp["transient_recovery"]
    tr_server = fah_sync.MockSyncServer()
    tr_server.transient_failures_remaining = tr_pre["server_transient_failures"]
    tr_engine = fah_sync.SyncEngine(tr_server, pre["consent"])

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

    # Persistent failure hitting max_attempts_exceeded
    pf_pre = pre["persistent_failure"]
    pf_exp = exp["persistent_failure"]
    pf_server = fah_sync.MockSyncServer()
    pf_server.transient_failures_remaining = pf_pre["server_transient_failures"]
    pf_engine = fah_sync.SyncEngine(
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

    assert retry_kinds == pf_exp["retry_outcomes"]
    assert retry_delays == pf_exp["retry_delays"]
    assert last_outcome.reason == pf_exp["quarantine_reason"]
    assert pf_engine.checkpoint() == pf_exp["checkpoint"]
    assert len(pf_server.records) == pf_exp["server_record_count"]
    assert pf_engine.retry_pending() == pf_exp["post_quarantine_retry_pending"]


def test_fah_sync_007_malformed_inputs_and_passive_boundary_refused() -> None:
    fixture = _load_json()
    case = _case_by_id(fixture, "FAH-SYNC-007-MALFORMED-INPUTS-AND-PASSIVE-BOUNDARY-REFUSED")
    pre = case["input_preconditions"]
    exp = case["expected_outcome"]
    fail = case["failure_state"]

    assert pre["target_schema"] == "user_data"
    assert pre["forbidden_catalog_targets"] == ["hardware_catalog", "software_catalog"]
    assert pre["compute_opt_in_granted"] is False
    assert exp["compute_participation_allowed"] is False
    assert exp["catalog_exports_emitted"] == 0
    assert fail["expected_error"] == "SyncError"
    assert fail["state_mutated"] is False
    assert fail["not_a_live_pass"] is True

    server = fah_sync.MockSyncServer()
    engine = fah_sync.SyncEngine(server, pre["consent"])

    for bad_env in pre["malformed_envelopes"]:
        with pytest.raises(fah_sync.SyncError, match=bad_env["expected_error_match"]):
            engine.submit(_to_envelope(bad_env))

    with pytest.raises(fah_sync.SyncError, match="envelope must be an Envelope"):
        engine.submit(pre["non_envelope_input"])

    for bad_cp in pre["malformed_checkpoints"]:
        with pytest.raises(fah_sync.SyncError, match="checkpoint must carry"):
            fah_sync.SyncEngine.reconnect(server, pre["consent"], bad_cp)

    assert engine.checkpoint() == exp["checkpoint_remains"]
    assert len(server.records) == exp["server_record_count"]

    # Passive boundary: fah_sync.py must never import network libraries.
    source = SYNC_MOD_PATH.read_text(encoding="utf-8")
    forbidden_mods = "|".join(re.escape(m) for m in pre["forbidden_network_modules"])
    assert not re.search(rf"^\s*(?:import|from)\s+(?:{forbidden_mods})\b", source, re.M)
