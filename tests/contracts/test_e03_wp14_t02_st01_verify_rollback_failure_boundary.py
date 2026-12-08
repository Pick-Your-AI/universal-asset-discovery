"""Offline negative & boundary contract replay tests for UAD-E03-WP14-T02-ST01 (#341).

Replays every negative and boundary case (plus crash-after-install recovery
and positive parity checks) in ``tests/fixtures/planning/e03/rollback.json``
against the real agent rollback contract module
(``packages/uad_agent_rollback/agent_rollback.py``) and the parent T02
contract suite (``tests/contracts/test_e03_wp14_t02_rollback.py``):
- Registers unique ``sys.modules`` keys (``uad_e03_wp14_t02_st01_*``) before
  ``exec_module`` and verifies zero ``__init__.py`` files in contract/fixture dirs.
- Verifies separate recording of ``input_preconditions``, ``expected_outcome``,
  ``failure_state``, and ``observed_outcome`` with ``synthetic_only=True``,
  ``live_operations=False``, ``live_pass=False``, and ``not_a_live_pass=True``.
- Verifies explicit documentation of unsupported platforms and permissions plus
  three-collections architectural constraints (``user_data``, ``hardware_catalog``,
  ``software_catalog``, raw payload lineage, explicit unverified fields, and
  separate compute opt-in).
- Replays crash after install and before commit under an offline guard blocking
  network sockets and subprocesses, confirming recovery restores the last
  known signed agent, quarantines incompatible records without deleting them,
  and drains queued records without duplicate sends.
- Exercises version parsing boundaries, state-machine transition guards,
  ordered drain transient failure stopping, journal serialization guards, and
  negative controls verifying weakened invariants are caught.

100% offline; Python 3.12+ standard library + pytest only; synthetic data only.
"""

from __future__ import annotations

import copy
import importlib.util
import json
import re
import socket
import subprocess
import sys
import unittest.mock
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e03" / "rollback.json"
T01_FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e03" / "agent-rollback.json"
PARENT_MODULE_PATH = ROOT / "packages" / "uad_agent_rollback" / "agent_rollback.py"
PARENT_T01_TEST_PATH = (
    ROOT / "packages" / "uad_agent_rollback" / "tests" / "test_agent_rollback.py"
)
PARENT_T02_MODULE_PATH = ROOT / "tests" / "contracts" / "test_e03_wp14_t02_rollback.py"
PLANNING_DOC_PATH = ROOT / "docs" / "planning" / "e03" / "rollback.md"
THREE_COLLECTIONS_DOC_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
ST01_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E03-WP14-T02-ST01.md"

MODULE_KEY_PREFIX = "uad_e03_wp14_t02_st01_"
ROLLBACK_MODULE_KEY = f"{MODULE_KEY_PREFIX}agent_rollback"
PARENT_T02_MODULE_KEY = f"{MODULE_KEY_PREFIX}parent_t02_rollback"

POSITIVE_CASE_IDS = (
    "RB-T02-001-HAPPY-PATH-COMMIT-AND-DRAIN",
    "RB-T02-002-CRASH-AFTER-INSTALL-BEFORE-COMMIT-NO-DUPLICATE-SEND",
    "RB-T02-004-QUARANTINE-PRESERVES-LINEAGE-PROVENANCE-AND-CONSENT",
    "RB-T02-009-JOURNAL-ROUND-TRIP-AND-CONSERVATION",
)

NEGATIVE_CASE_IDS = (
    "RB-T02-006-FAIL-CLOSED-GUARDS-AND-MALFORMED-JOURNAL",
    "RB-T02-008-UNSUPPORTED-PLATFORM-AND-PERMISSIONS-NOT-A-LIVE-PASS",
)

BOUNDARY_CASE_IDS = (
    "RB-T02-003-CRASH-WITH-ACKED-RECORD-IN-QUEUE-DUPLICATE-SKIPPED",
    "RB-T02-005-POST-ROLLBACK-ENQUEUE-REFUSED-REINSTALL-ALLOWED",
    "RB-T02-007-COMPATIBILITY-SEMVER-BOUNDARIES",
)

NEGATIVE_AND_BOUNDARY_CASE_IDS = (*NEGATIVE_CASE_IDS, *BOUNDARY_CASE_IDS)

EXPECTED_UNSUPPORTED_KEYS = frozenset(
    {
        "live_agent_upgrade_or_daemon_restart",
        "live_device_or_user_telemetry",
        "unprivileged_agent_host_without_journal_rw",
        "unsigned_or_ephemeral_runtime_without_signed_baseline",
        "compute_participation_without_separate_opt_in",
    }
)

FORBIDDEN_SECRET_PATTERNS = (
    "BEGIN PRIVATE KEY",
    "ghp_",
    "github_pat_",
    "AKIA",
    "xoxb-",
    "sk_live_",
    "rk_live_",
    "AIza",
    "ssh-rsa ",
    "ssh-ed25519 ",
)

FORBIDDEN_CREDENTIAL_OR_TELEMETRY_KEYS = frozenset(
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


def _load_module(module_key: str, file_path: Path) -> Any:
    """Load a module via spec_from_file_location, registering sys.modules pre-exec."""
    assert module_key.startswith(MODULE_KEY_PREFIX), module_key
    existing = sys.modules.get(module_key)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(module_key, file_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load module spec for {file_path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[module_key] = mod
    spec.loader.exec_module(mod)
    return mod


ROLLBACK_MOD = _load_module(ROLLBACK_MODULE_KEY, PARENT_MODULE_PATH)
PARENT_T02 = _load_module(PARENT_T02_MODULE_KEY, PARENT_T02_MODULE_PATH)


def _load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


FIXTURE: dict[str, Any] = _load_fixture()


def _offline_guard() -> Any:
    """Block socket connections and subprocess calls during offline replay."""

    class _Guard:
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

    return _Guard()


def _cases_by_id(fixture: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {case["case_id"]: case for case in fixture["cases"]}


def _negative_and_boundary_cases() -> list[dict[str, Any]]:
    return [
        case
        for case in FIXTURE["cases"]
        if case["classification"] in {"negative", "boundary"}
    ]


def _to_queue_record(entry: dict[str, Any]) -> Any:
    return ROLLBACK_MOD.QueueRecord(
        record_id=entry["record_id"],
        produced_by=entry["produced_by"],
        payload=copy.deepcopy(entry["payload"]),
        provenance=tuple(entry.get("provenance", ())),
        consent_event_id=entry.get("consent_event_id"),
    )


def _walk_keys_and_strings(node: Any) -> tuple[set[str], list[str]]:
    keys: set[str] = set()
    strings: list[str] = []
    if isinstance(node, dict):
        for key, value in node.items():
            keys.add(str(key).lower())
            sub_keys, sub_strings = _walk_keys_and_strings(value)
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


def _raises_rollback_error(fn: Any, expected_substr: str | None = None) -> bool:
    try:
        fn()
    except ROLLBACK_MOD.AgentRollbackError as exc:
        if expected_substr is not None:
            assert expected_substr in str(exc), f"expected {expected_substr!r} in {str(exc)!r}"
        return True
    return False


# ------------------------------------------------------------------ layout & hygiene


def test_unique_sys_modules_keys_and_no_forbidden_init_files() -> None:
    assert ROLLBACK_MODULE_KEY in sys.modules
    assert sys.modules[ROLLBACK_MODULE_KEY] is ROLLBACK_MOD
    assert PARENT_T02_MODULE_KEY in sys.modules
    assert sys.modules[PARENT_T02_MODULE_KEY] is PARENT_T02
    assert PARENT_T02.rb_mod is not ROLLBACK_MOD

    for directory in (
        ROOT / "tests" / "contracts",
        ROOT / "tests" / "fixtures" / "planning" / "e03",
        ROOT / "docs" / "planning" / "e03",
        ROOT / "docs",
        ROOT / "schemas",
        ROOT / "collectors",
        ROOT / "apps",
        ROOT / "tests" / "integration",
    ):
        assert not (directory / "__init__.py").exists(), directory


def test_supporting_docs_and_parent_contract_align() -> None:
    for path in (
        FIXTURE_PATH,
        T01_FIXTURE_PATH,
        PARENT_MODULE_PATH,
        PARENT_T01_TEST_PATH,
        PARENT_T02_MODULE_PATH,
        PLANNING_DOC_PATH,
        THREE_COLLECTIONS_DOC_PATH,
        ST01_PROMPT_PATH,
    ):
        assert path.is_file(), f"missing required artifact: {path.name}"

    prompt_text = ST01_PROMPT_PATH.read_text(encoding="utf-8")
    assert "UAD-E03-WP14-T02-ST01" in prompt_text
    assert "Simulate crash after install and before commit; recover agent and queue without duplicate send." in prompt_text
    assert "tests/fixtures/planning/e03/rollback.json" in prompt_text

    doc_text = PLANNING_DOC_PATH.read_text(encoding="utf-8")
    for phrase in (
        "last known signed",
        "rolled_back",
        "quarantined",
        "never deleted",
        "no duplicate send",
        "AgentRollbackError",
    ):
        assert phrase in doc_text, phrase

    collections_text = THREE_COLLECTIONS_DOC_PATH.read_text(encoding="utf-8")
    for schema in ("user_data", "hardware_catalog", "software_catalog"):
        assert schema in collections_text


def test_fixture_synthetic_metadata_unsupported_boundaries_and_hygiene() -> None:
    raw_text = FIXTURE_PATH.read_text(encoding="utf-8")
    for pattern in FORBIDDEN_SECRET_PATTERNS:
        assert pattern not in raw_text, pattern
    assert not UNDASHED_HEX_RE.search(raw_text)

    fixture = _load_fixture()
    assert fixture["fixture_id"] == "uad.e03.rollback.v1"
    assert fixture["contract_version"] == ROLLBACK_MOD.CONTRACT_VERSION_STR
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

    arch = fixture["architectural_constraints"]
    assert arch["three_collections"] == ["user_data", "hardware_catalog", "software_catalog"]
    assert arch["unit_records_schema"] == "user_data"
    assert arch["catalog_schemas"] == ["hardware_catalog", "software_catalog"]
    assert arch["source_payload_lineage_preserved"] is True
    assert arch["unverified_fields_explicit"] is True
    assert arch["passive_discovery_separate_compute_opt_in"] is True
    assert arch["compute_opt_in_granted"] is False

    unsupported = fixture["unsupported_platforms_or_permissions"]
    assert set(unsupported) == EXPECTED_UNSUPPORTED_KEYS
    for key in (
        "live_agent_upgrade_or_daemon_restart",
        "live_device_or_user_telemetry",
        "unprivileged_agent_host_without_journal_rw",
        "unsigned_or_ephemeral_runtime_without_signed_baseline",
    ):
        assert isinstance(unsupported[key], str) and "not_a_live_pass" in unsupported[key], key
    assert "requires_separate_opt_in" in unsupported["compute_participation_without_separate_opt_in"]

    keys, strings = _walk_keys_and_strings(fixture)
    assert not (keys & FORBIDDEN_CREDENTIAL_OR_TELEMETRY_KEYS)
    for text in strings:
        lower = text.lower()
        assert "password" not in lower
        assert "private_key" not in lower


# ------------------------------------------------------------------ case inventory


def test_negative_and_boundary_case_inventory_and_separate_records() -> None:
    fixture = _load_fixture()
    cases = fixture["cases"]
    case_ids = [case["case_id"] for case in cases]
    assert len(case_ids) == len(set(case_ids)) == 9

    by_id = _cases_by_id(fixture)
    positive_ids = [c["case_id"] for c in cases if c["classification"] == "positive"]
    negative_ids = [c["case_id"] for c in cases if c["classification"] == "negative"]
    boundary_ids = [c["case_id"] for c in cases if c["classification"] == "boundary"]

    assert set(positive_ids) == set(POSITIVE_CASE_IDS)
    assert set(negative_ids) == set(NEGATIVE_CASE_IDS)
    assert set(boundary_ids) == set(BOUNDARY_CASE_IDS)
    assert len(negative_ids) + len(boundary_ids) == 5

    for case in cases:
        cid = case["case_id"]
        pre = case["input_preconditions"]
        expected = case["expected_outcome"]
        failure_state = case["failure_state"]
        observed = case["observed_outcome"]

        assert isinstance(pre, dict), cid
        assert isinstance(expected, dict), cid
        assert isinstance(failure_state, dict), cid
        assert isinstance(observed, dict), cid
        assert expected is not observed, cid
        assert set(expected) != set(observed), cid

        assert pre["synthetic_only"] is True, cid
        assert pre["live_operations"] is False, cid
        assert failure_state["not_a_live_pass"] is True, cid
        assert observed["offline_verification"] is True, cid
        assert observed["live_pass"] is False, cid

    for cid in NEGATIVE_AND_BOUNDARY_CASE_IDS:
        assert by_id[cid]["classification"] in {"negative", "boundary"}, cid


# ------------------------------------------------------------------ replay helpers


def _replay_case_to_observed(fixture: dict[str, Any], case: dict[str, Any]) -> dict[str, Any]:
    """Execute one fixture case against RollbackManager under _offline_guard()."""
    cid = case["case_id"]
    pre = copy.deepcopy(case["input_preconditions"])

    if cid == "RB-T02-001-HAPPY-PATH-COMMIT-AND-DRAIN":
        transport = ROLLBACK_MOD.MockTransport()
        journal = ROLLBACK_MOD.RollbackJournal(
            state=pre["initial_state"],
            active_version=pre["active_version"],
        )
        manager = ROLLBACK_MOD.RollbackManager(transport, journal)
        manager.install(pre["candidate_version"])
        for raw_rec in pre["records"]:
            assert raw_rec["payload"]["collection"] == "user_data"
            assert raw_rec["payload"]["verification_status"] == "unverified"
            assert raw_rec["payload"]["unverified_fields"]
            assert raw_rec["payload"]["raw_lineage"]["source_id"].startswith("synthetic:")
            manager.enqueue(_to_queue_record(raw_rec))
        manager.commit()
        outcomes = manager.drain()
        return {
            "outcomes": [o.kind for o in outcomes],
            "state": manager.journal().state,
            "active_version": manager.journal().active_version,
            "candidate_version": manager.journal().candidate_version,
            "sent": list(transport.sent),
            "sent_ids": sorted(manager.journal().sent_ids),
            "queued_ids": [r.record_id for r in manager.journal().queued],
            "quarantined_ids": [q.record.record_id for q in manager.journal().quarantine],
        }

    if cid == "RB-T02-002-CRASH-AFTER-INSTALL-BEFORE-COMMIT-NO-DUPLICATE-SEND":
        pre_crash_transport = ROLLBACK_MOD.MockTransport()
        pre_crash_transport.transient_on = set(pre["transient_on"])
        journal = ROLLBACK_MOD.RollbackJournal(
            state=pre["initial_state"],
            active_version=pre["active_version"],
        )
        manager = ROLLBACK_MOD.RollbackManager(pre_crash_transport, journal)
        manager.install(pre["candidate_version"])
        for raw_rec in pre["records"]:
            manager.enqueue(_to_queue_record(raw_rec))

        pre_crash_outcomes = manager.drain()
        persisted_journal = manager.journal().to_dict()

        resume_transport = ROLLBACK_MOD.MockTransport()
        recovered = ROLLBACK_MOD.RollbackManager.recover(resume_transport, persisted_journal)
        post_recover_state = recovered.journal().state
        post_recover_active_version = recovered.journal().active_version
        post_recover_candidate_version = recovered.journal().candidate_version
        post_recover_queued_ids = [r.record_id for r in recovered.journal().queued]
        quarantined_ids = [q.record.record_id for q in recovered.journal().quarantine]
        quarantine_reasons = [q.reason for q in recovered.journal().quarantine]

        resume_outcomes = recovered.drain()
        combined_sent = list(pre_crash_transport.sent) + list(resume_transport.sent)
        total_conserved = (
            len(recovered.journal().sent_ids)
            + len(recovered.journal().queued)
            + len(recovered.journal().quarantine)
        )
        return {
            "pre_crash_state": persisted_journal["state"],
            "pre_crash_outcomes": [o.kind for o in pre_crash_outcomes],
            "pre_crash_sent": list(pre_crash_transport.sent),
            "post_recover_state": post_recover_state,
            "post_recover_active_version": post_recover_active_version,
            "post_recover_candidate_version": post_recover_candidate_version,
            "post_recover_queued_ids": post_recover_queued_ids,
            "quarantined_ids": quarantined_ids,
            "quarantine_reasons": quarantine_reasons,
            "resume_outcomes": [o.kind for o in resume_outcomes],
            "post_recover_sent": list(resume_transport.sent),
            "combined_sent_ids": combined_sent,
            "duplicate_sends": len(combined_sent) - len(set(combined_sent)),
            "conserved_record_count": total_conserved,
        }

    if cid == "RB-T02-003-CRASH-WITH-ACKED-RECORD-IN-QUEUE-DUPLICATE-SKIPPED":
        fresh_transport = ROLLBACK_MOD.MockTransport()
        recovered = ROLLBACK_MOD.RollbackManager.recover(fresh_transport, pre["persisted_journal"])
        post_recover_state = recovered.journal().state
        post_recover_active_version = recovered.journal().active_version
        post_recover_queued_ids = [r.record_id for r in recovered.journal().queued]
        quarantined_ids = [q.record.record_id for q in recovered.journal().quarantine]
        quarantine_reasons = [q.reason for q in recovered.journal().quarantine]
        resume_outcomes = recovered.drain()
        return {
            "post_recover_state": post_recover_state,
            "post_recover_active_version": post_recover_active_version,
            "post_recover_queued_ids": post_recover_queued_ids,
            "quarantined_ids": quarantined_ids,
            "quarantine_reasons": quarantine_reasons,
            "resume_outcomes": [
                {"record_id": o.record_id, "kind": o.kind, "reason": o.reason}
                for o in resume_outcomes
            ],
            "fresh_transport_sent": list(fresh_transport.sent),
            "final_sent_ids": sorted(recovered.journal().sent_ids),
            "final_queued_ids": [r.record_id for r in recovered.journal().queued],
        }

    if cid == "RB-T02-004-QUARANTINE-PRESERVES-LINEAGE-PROVENANCE-AND-CONSENT":
        transport = ROLLBACK_MOD.MockTransport()
        manager = ROLLBACK_MOD.RollbackManager(
            transport,
            ROLLBACK_MOD.RollbackJournal(state="stable", active_version=pre["active_version"]),
        )
        manager.install(pre["candidate_version"])
        source_records = [_to_queue_record(r) for r in pre["records"]]
        for rec in source_records:
            manager.enqueue(rec)
        manager.commit()
        drain_outcomes = manager.drain()
        quarantine = manager.journal().quarantine
        assert len(quarantine) == 1
        q_entry = quarantine[0]
        assert q_entry.record.payload == source_records[0].payload
        assert q_entry.record.payload["raw_lineage"] == pre["records"][0]["payload"]["raw_lineage"]
        assert (
            q_entry.record.payload["unverified_fields"]
            == pre["records"][0]["payload"]["unverified_fields"]
        )
        conserved = (
            len(manager.journal().sent_ids)
            + len(manager.journal().queued)
            + len(quarantine)
        ) == len(source_records)
        return {
            "drain_outcomes": [
                {"record_id": o.record_id, "kind": o.kind, "reason": o.reason}
                for o in drain_outcomes
            ],
            "quarantined_ids": [q.record.record_id for q in quarantine],
            "quarantine_reason": q_entry.reason,
            "quarantine_provenance": list(q_entry.record.provenance),
            "quarantine_consent": q_entry.record.consent_event_id,
            "queued_ids": [r.record_id for r in manager.journal().queued],
            "sent": list(transport.sent),
            "conserved": conserved,
        }

    if cid == "RB-T02-005-POST-ROLLBACK-ENQUEUE-REFUSED-REINSTALL-ALLOWED":
        manager = ROLLBACK_MOD.RollbackManager(
            ROLLBACK_MOD.MockTransport(),
            ROLLBACK_MOD.RollbackJournal(state="stable", active_version=pre["active_version"]),
        )
        manager.install(pre["failed_candidate_version"])
        manager.enqueue(_to_queue_record(pre["pre_crash_record"]))
        recovered = ROLLBACK_MOD.RollbackManager.recover(
            ROLLBACK_MOD.MockTransport(),
            manager.journal().to_dict(),
        )
        assert recovered.journal().state == "rolled_back"

        enqueue_rejected = _raises_rollback_error(
            lambda: recovered.enqueue(_to_queue_record(pre["post_reinstall_record"])),
            "cannot enqueue in state",
        )
        recovered.install(pre["retry_candidate_version"])
        reinstall_state = recovered.journal().state
        recovered.enqueue(_to_queue_record(pre["post_reinstall_record"]))
        recovered.commit()
        final_committed_state = recovered.journal().state
        final_active_version = recovered.journal().active_version
        recovered.drain()
        final_sent = list(recovered._transport.sent)
        quarantine_preserved_ids = [q.record.record_id for q in recovered.journal().quarantine]
        recovered.rollback()
        post_commit_rollback_state = recovered.journal().state
        return {
            "enqueue_in_rolled_back_rejected": enqueue_rejected,
            "reinstall_state": reinstall_state,
            "final_committed_state": final_committed_state,
            "final_active_version": final_active_version,
            "final_sent": final_sent,
            "quarantine_preserved_ids": quarantine_preserved_ids,
            "post_commit_rollback_state": post_commit_rollback_state,
        }

    if cid == "RB-T02-006-FAIL-CLOSED-GUARDS-AND-MALFORMED-JOURNAL":
        invalid_versions_rejected = all(
            _raises_rollback_error(
                lambda v=bad_ver: ROLLBACK_MOD.RollbackManager(
                    ROLLBACK_MOD.MockTransport(),
                    ROLLBACK_MOD.RollbackJournal(
                        state="stable", active_version=pre["active_version"]
                    ),
                ).install(v),
                "unknown",
            )
            for bad_ver in pre["invalid_versions"]
        )

        missing_active_version_rejected = _raises_rollback_error(
            lambda: ROLLBACK_MOD.RollbackManager(
                ROLLBACK_MOD.MockTransport(),
                ROLLBACK_MOD.RollbackJournal(state="stable"),
            ).install(pre["candidate_version"]),
            "no last known signed agent",
        )

        same_ver = ROLLBACK_MOD.RollbackManager(
            ROLLBACK_MOD.MockTransport(),
            ROLLBACK_MOD.RollbackJournal(state="stable", active_version=pre["active_version"]),
        )
        same_version_install_rejected = _raises_rollback_error(
            lambda: same_ver.install(pre["active_version"]),
            "equals the active version",
        )
        commit_from_stable_rejected = _raises_rollback_error(same_ver.commit, "cannot commit")
        rollback_from_stable_rejected = _raises_rollback_error(
            same_ver.rollback,
            "cannot roll back",
        )
        invalid_record_enqueue_rejected = _raises_rollback_error(
            lambda: same_ver.enqueue("not-a-record"),
            "QueueRecord",
        )
        same_ver.install(pre["candidate_version"])
        install_from_installing_rejected = _raises_rollback_error(
            lambda: same_ver.install(pre["candidate_version"]),
            "cannot install from state",
        )
        malformed_journals_rejected = all(
            _raises_rollback_error(
                lambda j=bad_journal: ROLLBACK_MOD.RollbackJournal.from_dict(j)
            )
            for bad_journal in pre["malformed_journals"]
        )
        return {
            "invalid_versions_rejected": invalid_versions_rejected,
            "missing_active_version_rejected": missing_active_version_rejected,
            "same_version_install_rejected": same_version_install_rejected,
            "install_from_installing_rejected": install_from_installing_rejected,
            "commit_from_stable_rejected": commit_from_stable_rejected,
            "rollback_from_stable_rejected": rollback_from_stable_rejected,
            "invalid_record_enqueue_rejected": invalid_record_enqueue_rejected,
            "malformed_journals_rejected": malformed_journals_rejected,
        }

    if cid == "RB-T02-007-COMPATIBILITY-SEMVER-BOUNDARIES":
        matrix = pre["matrix"]
        results = [ROLLBACK_MOD.is_compatible(row["active"], row["produced_by"]) for row in matrix]
        assert results == [row["expected"] for row in matrix]
        return {"results": results}

    if cid == "RB-T02-008-UNSUPPORTED-PLATFORM-AND-PERMISSIONS-NOT-A-LIVE-PASS":
        assert pre["unsupported_platform"] in fixture["preconditions"]["unsupported_platforms"]
        assert pre["missing_permission"] in fixture["preconditions"]["permission_requirements"]
        assert pre["allowed_collection"] == "user_data"
        assert pre["forbidden_collections"] == ["hardware_catalog", "software_catalog"]

        unsigned_mgr = ROLLBACK_MOD.RollbackManager(
            ROLLBACK_MOD.MockTransport(),
            ROLLBACK_MOD.RollbackJournal(state="stable", active_version=None),
        )
        fallback_refused = _raises_rollback_error(
            lambda: unsigned_mgr.install("2.0.0"),
            "no last known signed agent",
        )
        return {
            "rollback_admitted": not fallback_refused,
            "fallback_to_unsigned_agent_allowed": not fallback_refused,
            "catalog_write_admitted": pre["allowed_collection"] in pre["forbidden_collections"],
            "compute_participation_admitted": bool(pre["compute_opt_in_granted"]),
            "live_pass": bool(fixture["preconditions"]["live_pass"]),
            "reason": "unsupported_platform_and_missing_journal_rw_permission",
        }

    if cid == "RB-T02-009-JOURNAL-ROUND-TRIP-AND-CONSERVATION":
        original = ROLLBACK_MOD.RollbackJournal(
            state="installing",
            active_version=pre["active_version"],
            candidate_version=pre["candidate_version"],
            queued=[_to_queue_record(r) for r in pre["queued"]],
            sent_ids=set(pre["sent_ids"]),
            quarantine=[
                ROLLBACK_MOD.QuarantineEntry(_to_queue_record(q["record"]), q["reason"])
                for q in pre["quarantine"]
            ],
        )
        serialized = original.to_dict()
        rebuilt = ROLLBACK_MOD.RollbackJournal.from_dict(serialized)
        assert rebuilt.to_dict() == serialized
        return {
            "round_trip_equal": rebuilt == original,
            "state": rebuilt.state,
            "active_version": rebuilt.active_version,
            "candidate_version": rebuilt.candidate_version,
            "queued_ids": [r.record_id for r in rebuilt.queued],
            "sent_ids": sorted(rebuilt.sent_ids),
            "quarantined_ids": [q.record.record_id for q in rebuilt.quarantine],
        }

    raise AssertionError(f"Unhandled case_id: {cid}")


# ------------------------------------------------------------------ parametrized ST01 replay


@pytest.mark.parametrize(
    "case",
    _negative_and_boundary_cases(),
    ids=[case["case_id"] for case in _negative_and_boundary_cases()],
)
def test_replay_negative_and_boundary_case_expected_vs_observed(
    case: dict[str, Any],
) -> None:
    cid = case["case_id"]
    pre = case["input_preconditions"]
    expected = case["expected_outcome"]
    failure_state = case["failure_state"]
    recorded_observed = case["observed_outcome"]

    assert pre["synthetic_only"] is True, cid
    assert pre["live_operations"] is False, cid
    assert failure_state["not_a_live_pass"] is True, cid
    assert recorded_observed["offline_verification"] is True, cid
    assert recorded_observed["live_pass"] is False, cid

    with _offline_guard():
        live_observed = _replay_case_to_observed(FIXTURE, case)

    assert live_observed == expected, cid
    for key, val in live_observed.items():
        assert recorded_observed[key] == val, (cid, key)


def test_crash_recovery_and_positive_cases_replay_cleanly() -> None:
    by_id = _cases_by_id(FIXTURE)
    for cid in POSITIVE_CASE_IDS:
        case = by_id[cid]
        expected = case["expected_outcome"]
        failure_state = case["failure_state"]
        recorded_observed = case["observed_outcome"]

        assert failure_state["not_a_live_pass"] is True, cid
        assert recorded_observed["offline_verification"] is True, cid
        assert recorded_observed["live_pass"] is False, cid

        with _offline_guard():
            live_observed = _replay_case_to_observed(FIXTURE, case)

        assert live_observed == expected, cid
        for key, val in live_observed.items():
            assert recorded_observed[key] == val, (cid, key)

    c002 = by_id["RB-T02-002-CRASH-AFTER-INSTALL-BEFORE-COMMIT-NO-DUPLICATE-SEND"]
    assert c002["failure_state"]["failed"] is True
    assert c002["failure_state"]["crash_window"] == "after_install_before_commit"
    assert c002["failure_state"]["recovered_state"] == "rolled_back"
    assert c002["failure_state"]["quarantined_incompatible"] is True


# ------------------------------------------------------------------ boundary & negative controls


@pytest.mark.parametrize(
    ("raw_version", "expected_str"),
    [
        ("0.0.0", "0.0.0"),
        ("1.5.0", "1.5.0"),
        (" 2.10.3 ", "2.10.3"),
        ("", None),
        ("   ", None),
        ("unknown", None),
        ("UNKNOWN", None),
        ("?", None),
        ("none", None),
        ("null", None),
        ("1.5", None),
        ("1.5.0.0", None),
        ("-1.0.0", None),
        ("1.-1.0", None),
        ("1.5.beta", None),
        (None, None),
        (150, None),
    ],
)
def test_agent_version_parse_boundaries(
    raw_version: Any,
    expected_str: str | None,
) -> None:
    parsed = ROLLBACK_MOD.AgentVersion.parse(raw_version)
    if expected_str is None:
        assert parsed is None
    else:
        assert parsed is not None
        assert str(parsed) == expected_str


def test_state_transition_guards_across_all_lifecycle_states() -> None:
    rec = ROLLBACK_MOD.QueueRecord("syn-guard-1", "1.5.0", {"collection": "user_data"})

    # stable: install and enqueue allowed; commit and rollback rejected
    mgr = ROLLBACK_MOD.RollbackManager(
        ROLLBACK_MOD.MockTransport(),
        ROLLBACK_MOD.RollbackJournal(state="stable", active_version="1.5.0"),
    )
    with pytest.raises(ROLLBACK_MOD.AgentRollbackError, match="cannot commit"):
        mgr.commit()
    with pytest.raises(ROLLBACK_MOD.AgentRollbackError, match="cannot roll back"):
        mgr.rollback()
    mgr.enqueue(rec)
    assert [r.record_id for r in mgr.journal().queued] == ["syn-guard-1"]

    # installing: install rejected; enqueue, commit, and rollback allowed
    mgr.install("2.0.0")
    with pytest.raises(ROLLBACK_MOD.AgentRollbackError, match="cannot install"):
        mgr.install("2.0.1")

    # committed: install and commit rejected; enqueue and rollback allowed
    mgr.commit()
    with pytest.raises(ROLLBACK_MOD.AgentRollbackError, match="cannot install"):
        mgr.install("2.0.1")
    with pytest.raises(ROLLBACK_MOD.AgentRollbackError, match="cannot commit"):
        mgr.commit()
    compat_rec = ROLLBACK_MOD.QueueRecord("syn-guard-compat", "2.0.0", {"collection": "user_data"})
    incompatible_rec = ROLLBACK_MOD.QueueRecord("syn-guard-2", "2.1.0", {"collection": "user_data"})
    mgr.enqueue(compat_rec)
    mgr.enqueue(incompatible_rec)

    # rollback from committed transitions to rolled_back and quarantines records incompatible with active 2.0.0
    quarantined = mgr.rollback()
    assert mgr.journal().state == "rolled_back"
    assert mgr.journal().candidate_version is None
    assert [q.record.record_id for q in quarantined] == ["syn-guard-1", "syn-guard-2"]
    assert [r.record_id for r in mgr.journal().queued] == ["syn-guard-compat"]

    # rolled_back: enqueue, commit, and rollback rejected; install new candidate allowed
    with pytest.raises(ROLLBACK_MOD.AgentRollbackError, match="cannot enqueue"):
        mgr.enqueue(rec)
    with pytest.raises(ROLLBACK_MOD.AgentRollbackError, match="cannot commit"):
        mgr.commit()
    with pytest.raises(ROLLBACK_MOD.AgentRollbackError, match="cannot roll back"):
        mgr.rollback()
    mgr.install("2.0.2")
    assert mgr.journal().state == "installing"
    assert mgr.journal().candidate_version == "2.0.2"


def test_ordered_drain_transient_failure_and_installing_window_boundaries() -> None:
    transport = ROLLBACK_MOD.MockTransport()
    transport.transient_on = {"syn-ord-2"}
    mgr = ROLLBACK_MOD.RollbackManager(
        transport,
        ROLLBACK_MOD.RollbackJournal(state="stable", active_version="1.5.0"),
    )
    mgr.install("2.0.0")
    for rid, prod in (("syn-ord-1", "2.0.0"), ("syn-ord-2", "2.0.0"), ("syn-ord-3", "1.5.0")):
        mgr.enqueue(ROLLBACK_MOD.QueueRecord(rid, prod, {"collection": "user_data"}))

    # During installing, drain sends against candidate_version without quarantining;
    # transient failure stops in place and preserves trailing queued records.
    first_outcomes = mgr.drain()
    assert [(o.record_id, o.kind) for o in first_outcomes] == [
        ("syn-ord-1", "acked"),
        ("syn-ord-2", "transient"),
    ]
    assert [r.record_id for r in mgr.journal().queued] == ["syn-ord-2", "syn-ord-3"]
    assert mgr.journal().quarantine == []
    assert mgr.journal().sent_ids == {"syn-ord-1"}

    # Subsequent drain in installing retries syn-ord-2 and sends syn-ord-3 without duplicating syn-ord-1.
    second_outcomes = mgr.drain()
    assert [(o.record_id, o.kind) for o in second_outcomes] == [
        ("syn-ord-2", "acked"),
        ("syn-ord-3", "acked"),
    ]
    assert transport.sent == ["syn-ord-1", "syn-ord-2", "syn-ord-3"]
    assert mgr.journal().queued == []


@pytest.mark.parametrize(
    "bad_journal",
    [
        None,
        [],
        "not-a-journal",
        {},
        {"state": ""},
        {"state": "unknown"},
        {"state": "crashed"},
    ],
)
def test_malformed_journal_inputs_fail_closed(bad_journal: Any) -> None:
    with pytest.raises(ROLLBACK_MOD.AgentRollbackError):
        ROLLBACK_MOD.RollbackJournal.from_dict(bad_journal)


def test_recover_from_committed_or_rolled_back_preserves_state_without_extra_rollback() -> None:
    committed_payload = {
        "state": "committed",
        "active_version": "2.0.0",
        "candidate_version": None,
        "queued": [
            {
                "record_id": "syn-com-1",
                "produced_by": "2.0.0",
                "payload": {"collection": "user_data"},
                "provenance": ["synthetic:bastet-v2.0.0"],
                "consent_event_id": "consent-synthetic-com-1",
            }
        ],
        "sent_ids": ["syn-com-0"],
        "quarantine": [],
    }
    with _offline_guard():
        mgr = ROLLBACK_MOD.RollbackManager.recover(ROLLBACK_MOD.MockTransport(), committed_payload)
        assert mgr.journal().state == "committed"
        assert mgr.journal().active_version == "2.0.0"
        outcomes = mgr.drain()
    assert [o.kind for o in outcomes] == ["acked"]
    assert mgr.journal().sent_ids == {"syn-com-0", "syn-com-1"}


def test_negative_controls_catch_weakened_invariants() -> None:
    by_id = _cases_by_id(FIXTURE)

    # 1. Skipping rollback in recover() when state == "installing" breaks RB-T02-002.
    case_002 = by_id["RB-T02-002-CRASH-AFTER-INSTALL-BEFORE-COMMIT-NO-DUPLICATE-SEND"]
    orig_recover = ROLLBACK_MOD.RollbackManager.recover

    @classmethod  # type: ignore[misc]
    def _no_rollback_recover(cls: Any, transport: Any, journal_dict: dict) -> Any:
        journal = ROLLBACK_MOD.RollbackJournal.from_dict(journal_dict)
        return cls(transport, journal)

    ROLLBACK_MOD.RollbackManager.recover = _no_rollback_recover  # type: ignore[assignment]
    try:
        assert _replay_case_to_observed(FIXTURE, case_002) != case_002["expected_outcome"]
    finally:
        ROLLBACK_MOD.RollbackManager.recover = orig_recover  # type: ignore[assignment]

    # 2. Disabling _quarantine_incompatible() breaks RB-T02-002 quarantine invariant.
    orig_quarantine = ROLLBACK_MOD.RollbackManager._quarantine_incompatible
    ROLLBACK_MOD.RollbackManager._quarantine_incompatible = lambda self: []
    try:
        assert _replay_case_to_observed(FIXTURE, case_002) != case_002["expected_outcome"]
    finally:
        ROLLBACK_MOD.RollbackManager._quarantine_incompatible = orig_quarantine

    # 3. Dropping sent_ids during recovery causes duplicate send in RB-T02-003.
    case_003 = by_id["RB-T02-003-CRASH-WITH-ACKED-RECORD-IN-QUEUE-DUPLICATE-SKIPPED"]
    corrupted_003 = copy.deepcopy(case_003)
    corrupted_003["input_preconditions"]["persisted_journal"]["sent_ids"] = []
    assert _replay_case_to_observed(FIXTURE, corrupted_003) != case_003["expected_outcome"]

    # 4. Weakening is_compatible() to always True breaks RB-T02-004 and RB-T02-007.
    case_004 = by_id["RB-T02-004-QUARANTINE-PRESERVES-LINEAGE-PROVENANCE-AND-CONSENT"]
    case_007 = by_id["RB-T02-007-COMPATIBILITY-SEMVER-BOUNDARIES"]
    orig_compat = ROLLBACK_MOD.is_compatible
    ROLLBACK_MOD.is_compatible = lambda active, produced_by: True
    try:
        with pytest.raises(AssertionError):
            _replay_case_to_observed(FIXTURE, case_004)
        with pytest.raises(AssertionError):
            _replay_case_to_observed(FIXTURE, case_007)
    finally:
        ROLLBACK_MOD.is_compatible = orig_compat

    # 5. Weakening rolled_back enqueue guard breaks RB-T02-005.
    case_005 = by_id["RB-T02-005-POST-ROLLBACK-ENQUEUE-REFUSED-REINSTALL-ALLOWED"]
    orig_enqueue = ROLLBACK_MOD.RollbackManager.enqueue

    def _permissive_enqueue(self: Any, record: Any) -> None:
        self._journal.queued.append(record)

    ROLLBACK_MOD.RollbackManager.enqueue = _permissive_enqueue
    try:
        assert _replay_case_to_observed(FIXTURE, case_005) != case_005["expected_outcome"]
    finally:
        ROLLBACK_MOD.RollbackManager.enqueue = orig_enqueue
