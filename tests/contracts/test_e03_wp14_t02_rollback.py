"""Offline contract tests for UAD-E03-WP14-T02 (#319) and UAD-E03-WP14-T02-ST01 (#341).

Validates the synthetic acceptance evidence fixture at
`tests/fixtures/planning/e03/rollback.json` against the agent rollback
contract (`packages/uad_agent_rollback/agent_rollback.py`,
`docs/planning/e03/rollback.md`, and `docs/architecture/three-collections.md`):
- Synthetic-only metadata, zero credentials/device telemetry, explicit
  `live_pass=False` and `not_a_live_pass=True`, and architectural constraints
  (`user_data`, `hardware_catalog`, `software_catalog`, raw payload lineage,
  explicit unverified fields, separate compute opt-in)
- Happy-path install -> enqueue -> commit -> drain acks all records once
- Crash after install and before commit recovers to the last known signed
  agent, quarantines incompatible records (never deleting them), preserves
  compatible queued records, and drains without duplicate sends
- Crash recovery when an already-acked record remains in the persisted queue
  skips re-sending with `duplicate_skipped` (`already_acked`)
- Quarantine preserves payload, source lineage, unverified fields, provenance,
  and consent event ID
- Post-rollback state refuses `enqueue`, allows re-installing a new signed
  candidate while preserving `sent_ids` and `quarantine`, and supports rollback
  from `committed`
- Fail-closed guards reject unknown/malformed versions, missing signed agent,
  same-version install, out-of-state transitions, invalid records, and
  malformed journals
- Semver compatibility boundary matrix and unsupported platform/permission
  boundaries (`not_a_live_pass`)
- Negative controls verifying weakened rollback invariants are caught

Standard library only (Python 3.12+); 100% offline, read-only, synthetic data.
"""

from __future__ import annotations

import importlib.util
import json
import re
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e03" / "rollback.json"
T01_FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e03" / "agent-rollback.json"
PARENT_MODULE_PATH = ROOT / "packages" / "uad_agent_rollback" / "agent_rollback.py"
PARENT_TEST_PATH = ROOT / "packages" / "uad_agent_rollback" / "tests" / "test_agent_rollback.py"
PLANNING_DOC_PATH = ROOT / "docs" / "planning" / "e03" / "rollback.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"

ALLOWED_CLASSIFICATIONS = frozenset({"positive", "negative", "boundary"})

FORBIDDEN_SECRET_PATTERNS = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]+"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"sk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"rk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"AIza[0-9A-Za-z_-]{20,}"),
)

FORBIDDEN_CREDENTIAL_AND_TELEMETRY_KEYS = frozenset(
    {
        "password",
        "passwd",
        "token",
        "access_token",
        "auth_token",
        "refresh_token",
        "client_secret",
        "api_key",
        "private_key",
        "user_email",
        "mac_address",
        "ip_address",
        "hardware_serial",
        "serial_number",
    }
)

UNDASHED_HEX_RE = re.compile(r"\b(?:[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64})\b")


def _load_parent_module() -> Any:
    """Load uad_agent_rollback.agent_rollback with sys.modules registered pre-exec."""
    mod_name = "uad_e03_wp14_t01_agent_rollback"
    if mod_name in sys.modules:
        return sys.modules[mod_name]
    spec = importlib.util.spec_from_file_location(mod_name, PARENT_MODULE_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


rb_mod = _load_parent_module()


def _load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _case_by_id(fixture: dict[str, Any], case_id: str) -> dict[str, Any]:
    for case in fixture["cases"]:
        if case["case_id"] == case_id:
            return case
    raise KeyError(f"missing case {case_id}")


def _to_queue_record(entry: dict[str, Any]) -> Any:
    return rb_mod.QueueRecord(
        record_id=entry["record_id"],
        produced_by=entry["produced_by"],
        payload=entry["payload"],
        provenance=tuple(entry.get("provenance", ())),
        consent_event_id=entry.get("consent_event_id"),
    )


def _walk_keys_and_strings(node: Any) -> tuple[set[str], list[str]]:
    keys: set[str] = set()
    strings: list[str] = []
    if isinstance(node, dict):
        for k, v in node.items():
            keys.add(str(k).lower())
            sub_keys, sub_strings = _walk_keys_and_strings(v)
            keys.update(sub_keys)
            strings.extend(sub_strings)
    elif isinstance(node, list):
        for item in node:
            sub_keys, sub_strings = _walk_keys_and_strings(item)
            keys.update(sub_keys)
            strings.extend(sub_strings)
    elif isinstance(node, str):
        strings.append(node)
    return keys, strings


def _assert_raises_rollback_error(fn: Any, match_substr: str | None = None) -> None:
    try:
        fn()
    except rb_mod.AgentRollbackError as exc:
        if match_substr is not None:
            assert match_substr in str(exc), f"expected {match_substr!r} in {str(exc)!r}"
        return
    raise AssertionError("expected AgentRollbackError, but call succeeded")


# ------------------------------------------------------------------ hygiene & schema


def test_deliverable_paths_and_no_unwanted_init_files() -> None:
    assert FIXTURE_PATH.is_file()
    assert T01_FIXTURE_PATH.is_file()
    assert PARENT_MODULE_PATH.is_file()
    assert PARENT_TEST_PATH.is_file()
    assert PLANNING_DOC_PATH.is_file()
    assert THREE_COLLECTIONS_PATH.is_file()
    for rel_dir in ("tests/contracts", "docs", "schemas", "collectors", "apps", "tests/integration"):
        assert not (ROOT / rel_dir / "__init__.py").exists(), f"unexpected __init__.py in {rel_dir}"


def test_fixture_hygiene_synthetic_only_and_zero_secrets() -> None:
    fixture = _load_fixture()
    assert fixture["work_item"] == "UAD-E03-WP14-T02"
    assert fixture["issue"] == 319
    assert fixture["parent"] == {"id": "UAD-E03-WP14", "issue": 108}
    assert fixture["subtask"] == {"id": "UAD-E03-WP14-T02-ST01", "issue": 341}
    assert fixture["collection"] == "user_data"
    assert fixture["synthetic"] is True
    assert fixture["synthetic_only"] is True
    assert fixture["live_operations"] is False
    assert fixture["contains_real_pii_or_serials"] is False
    assert fixture["contains_credentials_or_telemetry"] is False

    pre = fixture["preconditions"]
    assert pre["synthetic_only"] is True
    assert pre["live_operations_allowed"] is False
    assert pre["live_pass"] is False
    assert pre["network_access"] == "disabled"
    assert pre["telemetry_present"] is False
    assert pre["credentials_present"] is False
    assert pre["separate_compute_opt_in_required"] is True
    assert pre["compute_opt_in_granted"] is False

    keys, strings = _walk_keys_and_strings(fixture)
    forbidden_hits = keys & FORBIDDEN_CREDENTIAL_AND_TELEMETRY_KEYS
    assert not forbidden_hits, f"forbidden credential/telemetry keys: {sorted(forbidden_hits)}"
    for text in strings:
        for rx in FORBIDDEN_SECRET_PATTERNS:
            assert not rx.search(text), f"forbidden secret pattern matched in {text!r}"
        assert not UNDASHED_HEX_RE.search(text), f"unexpected undashed hex token in {text!r}"


def test_architectural_constraints_and_st01_case_structure() -> None:
    fixture = _load_fixture()
    arch = fixture["architectural_constraints"]
    assert arch["three_collections"] == ["user_data", "hardware_catalog", "software_catalog"]
    assert arch["unit_records_schema"] == "user_data"
    assert arch["catalog_schemas"] == ["hardware_catalog", "software_catalog"]
    assert arch["source_payload_lineage_preserved"] is True
    assert arch["unverified_fields_explicit"] is True
    assert arch["passive_discovery_separate_compute_opt_in"] is True
    assert arch["compute_opt_in_granted"] is False

    unsupported = fixture["unsupported_platforms_or_permissions"]
    assert len(unsupported) >= 4
    for value in unsupported.values():
        assert "not_a_live_pass" in value or "separate_opt_in" in value

    cases = fixture["cases"]
    assert len(cases) == 9
    seen_ids: set[str] = set()
    classifications_seen: set[str] = set()
    for case in cases:
        cid = case["case_id"]
        assert cid not in seen_ids, f"duplicate case_id {cid}"
        seen_ids.add(cid)
        assert case["classification"] in ALLOWED_CLASSIFICATIONS
        classifications_seen.add(case["classification"])
        assert {
            "case_id",
            "classification",
            "description",
            "input_preconditions",
            "expected_outcome",
            "failure_state",
            "observed_outcome",
        }.issubset(case)
        assert case["input_preconditions"]["synthetic_only"] is True
        assert case["input_preconditions"]["live_operations"] is False
        assert case["failure_state"]["not_a_live_pass"] is True
        assert case["observed_outcome"]["offline_verification"] is True
        assert case["observed_outcome"]["live_pass"] is False

    assert classifications_seen == ALLOWED_CLASSIFICATIONS


# ------------------------------------------------------------------ fixture case execution


def test_case_001_happy_path_commit_and_drain() -> None:
    case = _case_by_id(_load_fixture(), "RB-T02-001-HAPPY-PATH-COMMIT-AND-DRAIN")
    pre = case["input_preconditions"]
    transport = rb_mod.MockTransport()
    journal = rb_mod.RollbackJournal(
        state=pre["initial_state"],
        active_version=pre["active_version"],
    )
    manager = rb_mod.RollbackManager(transport, journal)
    manager.install(pre["candidate_version"])
    for raw_rec in pre["records"]:
        assert raw_rec["payload"]["collection"] == "user_data"
        assert raw_rec["payload"]["verification_status"] == "unverified"
        assert raw_rec["payload"]["unverified_fields"]
        assert raw_rec["payload"]["raw_lineage"]["source_id"].startswith("synthetic:")
        manager.enqueue(_to_queue_record(raw_rec))
    manager.commit()
    outcomes = manager.drain()

    for outcome in (case["expected_outcome"], case["observed_outcome"]):
        assert [o.kind for o in outcomes] == outcome["outcomes"]
        assert manager.journal().state == outcome["state"]
        assert manager.journal().active_version == outcome["active_version"]
        assert manager.journal().candidate_version == outcome["candidate_version"]
        assert transport.sent == outcome["sent"]
        assert sorted(manager.journal().sent_ids) == outcome["sent_ids"]
        assert [r.record_id for r in manager.journal().queued] == outcome["queued_ids"]
        assert [q.record.record_id for q in manager.journal().quarantine] == outcome["quarantined_ids"]


def test_case_002_crash_after_install_before_commit_no_duplicate_send() -> None:
    case = _case_by_id(
        _load_fixture(),
        "RB-T02-002-CRASH-AFTER-INSTALL-BEFORE-COMMIT-NO-DUPLICATE-SEND",
    )
    pre = case["input_preconditions"]
    pre_crash_transport = rb_mod.MockTransport()
    pre_crash_transport.transient_on = set(pre["transient_on"])
    journal = rb_mod.RollbackJournal(
        state=pre["initial_state"],
        active_version=pre["active_version"],
    )
    manager = rb_mod.RollbackManager(pre_crash_transport, journal)
    manager.install(pre["candidate_version"])
    for raw_rec in pre["records"]:
        manager.enqueue(_to_queue_record(raw_rec))

    pre_crash_outcomes = manager.drain()
    persisted_journal = manager.journal().to_dict()

    # Simulate process crash after install and before commit; recover on fresh transport.
    assert persisted_journal["state"] == "installing"
    resume_transport = rb_mod.MockTransport()
    recovered = rb_mod.RollbackManager.recover(resume_transport, persisted_journal)
    post_recover_queued_ids = [r.record_id for r in recovered.journal().queued]
    quarantined_ids = [q.record.record_id for q in recovered.journal().quarantine]
    quarantine_reasons = [q.reason for q in recovered.journal().quarantine]

    resume_outcomes = recovered.drain()
    combined_sent = pre_crash_transport.sent + resume_transport.sent
    total_conserved = (
        len(recovered.journal().sent_ids)
        + len(recovered.journal().queued)
        + len(recovered.journal().quarantine)
    )

    for outcome in (case["expected_outcome"], case["observed_outcome"]):
        assert persisted_journal["state"] == outcome["pre_crash_state"]
        assert [o.kind for o in pre_crash_outcomes] == outcome["pre_crash_outcomes"]
        assert pre_crash_transport.sent == outcome["pre_crash_sent"]
        assert recovered.journal().state == outcome["post_recover_state"]
        assert recovered.journal().active_version == outcome["post_recover_active_version"]
        assert recovered.journal().candidate_version == outcome["post_recover_candidate_version"]
        assert post_recover_queued_ids == outcome["post_recover_queued_ids"]
        assert quarantined_ids == outcome["quarantined_ids"]
        assert quarantine_reasons == outcome["quarantine_reasons"]
        assert [o.kind for o in resume_outcomes] == outcome["resume_outcomes"]
        assert resume_transport.sent == outcome["post_recover_sent"]
        assert combined_sent == outcome["combined_sent_ids"]
        assert len(combined_sent) - len(set(combined_sent)) == outcome["duplicate_sends"]
        assert total_conserved == outcome["conserved_record_count"]


def test_case_003_crash_with_acked_record_in_queue_duplicate_skipped() -> None:
    case = _case_by_id(
        _load_fixture(),
        "RB-T02-003-CRASH-WITH-ACKED-RECORD-IN-QUEUE-DUPLICATE-SKIPPED",
    )
    pre = case["input_preconditions"]
    fresh_transport = rb_mod.MockTransport()
    recovered = rb_mod.RollbackManager.recover(fresh_transport, pre["persisted_journal"])
    post_recover_queued_ids = [r.record_id for r in recovered.journal().queued]
    quarantined_ids = [q.record.record_id for q in recovered.journal().quarantine]
    quarantine_reasons = [q.reason for q in recovered.journal().quarantine]

    resume_outcomes = recovered.drain()
    rendered_outcomes = [
        {"record_id": o.record_id, "kind": o.kind, "reason": o.reason}
        for o in resume_outcomes
    ]

    for outcome in (case["expected_outcome"], case["observed_outcome"]):
        assert recovered.journal().state == outcome["post_recover_state"]
        assert recovered.journal().active_version == outcome["post_recover_active_version"]
        assert post_recover_queued_ids == outcome["post_recover_queued_ids"]
        assert quarantined_ids == outcome["quarantined_ids"]
        assert quarantine_reasons == outcome["quarantine_reasons"]
        assert rendered_outcomes == outcome["resume_outcomes"]
        assert fresh_transport.sent == outcome["fresh_transport_sent"]
        assert sorted(recovered.journal().sent_ids) == outcome["final_sent_ids"]
        assert [r.record_id for r in recovered.journal().queued] == outcome["final_queued_ids"]


def test_case_004_quarantine_preserves_lineage_provenance_and_consent() -> None:
    case = _case_by_id(
        _load_fixture(),
        "RB-T02-004-QUARANTINE-PRESERVES-LINEAGE-PROVENANCE-AND-CONSENT",
    )
    pre = case["input_preconditions"]
    transport = rb_mod.MockTransport()
    manager = rb_mod.RollbackManager(
        transport,
        rb_mod.RollbackJournal(state="stable", active_version=pre["active_version"]),
    )
    manager.install(pre["candidate_version"])
    source_records = [_to_queue_record(r) for r in pre["records"]]
    for rec in source_records:
        manager.enqueue(rec)
    manager.commit()
    drain_outcomes = manager.drain()
    rendered_outcomes = [
        {"record_id": o.record_id, "kind": o.kind, "reason": o.reason}
        for o in drain_outcomes
    ]
    quarantine = manager.journal().quarantine
    assert len(quarantine) == 1
    q_entry = quarantine[0]

    for outcome in (case["expected_outcome"], case["observed_outcome"]):
        assert rendered_outcomes == outcome["drain_outcomes"]
        assert [q.record.record_id for q in quarantine] == outcome["quarantined_ids"]
        assert q_entry.reason == outcome["quarantine_reason"]
        assert list(q_entry.record.provenance) == outcome["quarantine_provenance"]
        assert q_entry.record.consent_event_id == outcome["quarantine_consent"]
        assert q_entry.record.payload == source_records[0].payload
        assert q_entry.record.payload["raw_lineage"] == pre["records"][0]["payload"]["raw_lineage"]
        assert q_entry.record.payload["unverified_fields"] == pre["records"][0]["payload"]["unverified_fields"]
        assert [r.record_id for r in manager.journal().queued] == outcome["queued_ids"]
        assert transport.sent == outcome["sent"]
        assert outcome["conserved"] is True


def test_case_005_post_rollback_enqueue_refused_reinstall_allowed() -> None:
    case = _case_by_id(
        _load_fixture(),
        "RB-T02-005-POST-ROLLBACK-ENQUEUE-REFUSED-REINSTALL-ALLOWED",
    )
    pre = case["input_preconditions"]
    transport = rb_mod.MockTransport()
    manager = rb_mod.RollbackManager(
        transport,
        rb_mod.RollbackJournal(state="stable", active_version=pre["active_version"]),
    )
    manager.install(pre["failed_candidate_version"])
    manager.enqueue(_to_queue_record(pre["pre_crash_record"]))
    recovered = rb_mod.RollbackManager.recover(rb_mod.MockTransport(), manager.journal().to_dict())
    assert recovered.journal().state == "rolled_back"

    enqueue_rejected = False
    try:
        recovered.enqueue(_to_queue_record(pre["post_reinstall_record"]))
    except rb_mod.AgentRollbackError:
        enqueue_rejected = True

    recovered.install(pre["retry_candidate_version"])
    reinstall_state = recovered.journal().state
    recovered.enqueue(_to_queue_record(pre["post_reinstall_record"]))
    recovered.commit()
    final_committed_state = recovered.journal().state
    final_active_version = recovered.journal().active_version
    recovered.drain()
    final_sent = list(recovered._transport.sent)
    quarantine_preserved_ids = [q.record.record_id for q in recovered.journal().quarantine]

    # Committed state also supports an explicit rollback transition.
    recovered.rollback()
    post_commit_rollback_state = recovered.journal().state

    for outcome in (case["expected_outcome"], case["observed_outcome"]):
        assert enqueue_rejected is outcome["enqueue_in_rolled_back_rejected"]
        assert reinstall_state == outcome["reinstall_state"]
        assert final_committed_state == outcome["final_committed_state"]
        assert final_active_version == outcome["final_active_version"]
        assert final_sent == outcome["final_sent"]
        assert quarantine_preserved_ids == outcome["quarantine_preserved_ids"]
        assert post_commit_rollback_state == outcome["post_commit_rollback_state"]


def test_case_006_fail_closed_guards_and_malformed_journal() -> None:
    case = _case_by_id(_load_fixture(), "RB-T02-006-FAIL-CLOSED-GUARDS-AND-MALFORMED-JOURNAL")
    pre = case["input_preconditions"]

    for bad_ver in pre["invalid_versions"]:
        m = rb_mod.RollbackManager(
            rb_mod.MockTransport(),
            rb_mod.RollbackJournal(state="stable", active_version=pre["active_version"]),
        )
        _assert_raises_rollback_error(lambda v=bad_ver, mgr=m: mgr.install(v), "unknown")

    no_active = rb_mod.RollbackManager(rb_mod.MockTransport(), rb_mod.RollbackJournal(state="stable"))
    _assert_raises_rollback_error(
        lambda: no_active.install(pre["candidate_version"]),
        "no last known signed agent",
    )

    same_ver = rb_mod.RollbackManager(
        rb_mod.MockTransport(),
        rb_mod.RollbackJournal(state="stable", active_version=pre["active_version"]),
    )
    _assert_raises_rollback_error(
        lambda: same_ver.install(pre["active_version"]),
        "equals the active version",
    )

    _assert_raises_rollback_error(same_ver.commit, "cannot commit")
    _assert_raises_rollback_error(same_ver.rollback, "cannot roll back")
    _assert_raises_rollback_error(lambda: same_ver.enqueue("not-a-record"), "QueueRecord")

    same_ver.install(pre["candidate_version"])
    _assert_raises_rollback_error(
        lambda: same_ver.install(pre["candidate_version"]),
        "cannot install from state",
    )

    for bad_journal in pre["malformed_journals"]:
        _assert_raises_rollback_error(lambda j=bad_journal: rb_mod.RollbackJournal.from_dict(j))

    rejection_keys = (
        "invalid_versions_rejected",
        "missing_active_version_rejected",
        "same_version_install_rejected",
        "install_from_installing_rejected",
        "commit_from_stable_rejected",
        "rollback_from_stable_rejected",
        "invalid_record_enqueue_rejected",
        "malformed_journals_rejected",
    )
    for outcome in (case["expected_outcome"], case["observed_outcome"]):
        for key in rejection_keys:
            assert outcome[key] is True


def test_case_007_compatibility_semver_boundaries() -> None:
    case = _case_by_id(_load_fixture(), "RB-T02-007-COMPATIBILITY-SEMVER-BOUNDARIES")
    matrix = case["input_preconditions"]["matrix"]
    actual = [rb_mod.is_compatible(row["active"], row["produced_by"]) for row in matrix]
    expected_from_rows = [row["expected"] for row in matrix]
    assert actual == expected_from_rows
    for outcome in (case["expected_outcome"], case["observed_outcome"]):
        assert actual == outcome["results"]


def test_case_008_unsupported_platform_and_permissions_not_a_live_pass() -> None:
    fixture = _load_fixture()
    case = _case_by_id(fixture, "RB-T02-008-UNSUPPORTED-PLATFORM-AND-PERMISSIONS-NOT-A-LIVE-PASS")
    pre = case["input_preconditions"]
    assert pre["unsupported_platform"] in fixture["preconditions"]["unsupported_platforms"]
    assert pre["missing_permission"] in fixture["preconditions"]["permission_requirements"]
    assert pre["allowed_collection"] == "user_data"
    assert pre["forbidden_collections"] == ["hardware_catalog", "software_catalog"]
    assert pre["compute_opt_in_granted"] is False

    for outcome in (case["expected_outcome"], case["observed_outcome"]):
        assert outcome["rollback_admitted"] is False
        assert outcome["fallback_to_unsigned_agent_allowed"] is False
        assert outcome["catalog_write_admitted"] is False
        assert outcome["compute_participation_admitted"] is False
        assert outcome["live_pass"] is False
        assert outcome["reason"] == "unsupported_platform_and_missing_journal_rw_permission"
    assert case["failure_state"]["rejected"] is True
    assert case["failure_state"]["not_a_live_pass"] is True


def test_case_009_journal_round_trip_and_conservation() -> None:
    case = _case_by_id(_load_fixture(), "RB-T02-009-JOURNAL-ROUND-TRIP-AND-CONSERVATION")
    pre = case["input_preconditions"]
    original = rb_mod.RollbackJournal(
        state="installing",
        active_version=pre["active_version"],
        candidate_version=pre["candidate_version"],
        queued=[_to_queue_record(r) for r in pre["queued"]],
        sent_ids=set(pre["sent_ids"]),
        quarantine=[
            rb_mod.QuarantineEntry(_to_queue_record(q["record"]), q["reason"])
            for q in pre["quarantine"]
        ],
    )
    serialized = original.to_dict()
    rebuilt = rb_mod.RollbackJournal.from_dict(serialized)
    assert rebuilt.to_dict() == serialized

    for outcome in (case["expected_outcome"], case["observed_outcome"]):
        assert (rebuilt == original) is outcome["round_trip_equal"]
        assert rebuilt.state == outcome["state"]
        assert rebuilt.active_version == outcome["active_version"]
        assert rebuilt.candidate_version == outcome["candidate_version"]
        assert [r.record_id for r in rebuilt.queued] == outcome["queued_ids"]
        assert sorted(rebuilt.sent_ids) == outcome["sent_ids"]
        assert [q.record.record_id for q in rebuilt.quarantine] == outcome["quarantined_ids"]


# ------------------------------------------------------------------ doc & negative controls


def test_doc_contract_and_negative_controls_catch_weakened_invariants() -> None:
    doc = PLANNING_DOC_PATH.read_text(encoding="utf-8")
    for phrase in (
        "last known signed",
        "rolled_back",
        "quarantined",
        "never deleted",
        "no duplicate send",
        "AgentRollbackError",
    ):
        assert phrase in doc, phrase

    # Negative control 1: if recover() did not quarantine incompatible records,
    # RB-T02-002's crash recovery quarantine expectation would fail.
    case_002 = _case_by_id(
        _load_fixture(),
        "RB-T02-002-CRASH-AFTER-INSTALL-BEFORE-COMMIT-NO-DUPLICATE-SEND",
    )
    pre = case_002["input_preconditions"]
    t_pre = rb_mod.MockTransport()
    t_pre.transient_on = set(pre["transient_on"])
    mgr = rb_mod.RollbackManager(
        t_pre,
        rb_mod.RollbackJournal(state="stable", active_version=pre["active_version"]),
    )
    mgr.install(pre["candidate_version"])
    for raw_rec in pre["records"]:
        mgr.enqueue(_to_queue_record(raw_rec))
    mgr.drain()
    persisted = mgr.journal().to_dict()

    orig_quarantine_fn = rb_mod.RollbackManager._quarantine_incompatible
    rb_mod.RollbackManager._quarantine_incompatible = lambda self: []
    try:
        broken_recovered = rb_mod.RollbackManager.recover(rb_mod.MockTransport(), persisted)
        assert [q.record.record_id for q in broken_recovered.journal().quarantine] != (
            case_002["expected_outcome"]["quarantined_ids"]
        )
    finally:
        rb_mod.RollbackManager._quarantine_incompatible = orig_quarantine_fn

    # Negative control 2: if sent_ids were dropped during journal serialization,
    # RB-T02-003 would re-send an already-acked record instead of duplicate_skipped.
    case_003 = _case_by_id(
        _load_fixture(),
        "RB-T02-003-CRASH-WITH-ACKED-RECORD-IN-QUEUE-DUPLICATE-SKIPPED",
    )
    corrupted_journal = json.loads(json.dumps(case_003["input_preconditions"]["persisted_journal"]))
    corrupted_journal["sent_ids"] = []
    t_dup = rb_mod.MockTransport()
    broken_dup_mgr = rb_mod.RollbackManager.recover(t_dup, corrupted_journal)
    broken_dup_mgr.drain()
    assert t_dup.sent != case_003["expected_outcome"]["fresh_transport_sent"]
