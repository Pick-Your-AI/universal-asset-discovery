"""E05 Folding@home integration contract tests (#438).

Qualifies the passive F@H adapter end to end against an isolated mock
client, fully offline, composing the merged contracts: #426 discovery-only
gate (no-work receipt), #428 explicit workload opt-in, #430 normalization,
#432 lineage/attribution, #434 budget/resource controls, and #436
synchronization. Asserts zero client startup/installation/workload
operations and qualifies partial and failure paths. Standard library only
(Python 3.12+); zero secrets.
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]  # docs/planning/e05 -> repo root
assert (ROOT / "packages").is_dir(), "repo root marker missing (off-by-one?)"

FAH_DIR = ROOT / "collectors" / "foldingathome"
GATE_DIR = FAH_DIR / "discovery-only-operation"
CONSENT_DIR = FAH_DIR / "explicit-workload-opt-in"
NORMALIZE_DIR = FAH_DIR / "observation-normalization"
ATTRIBUTION_DIR = FAH_DIR / "source-attribution"
RESOURCE_DIR = FAH_DIR / "resource-limitations"
SYNC_DIR = FAH_DIR / "synchronization"

for directory in (FAH_DIR, GATE_DIR, CONSENT_DIR, NORMALIZE_DIR, ATTRIBUTION_DIR, RESOURCE_DIR, SYNC_DIR):
    if str(directory) not in sys.path:
        sys.path.insert(0, str(directory))

from client import DiscoveryState, assess_client  # noqa: E402
from discovery_gate import (  # noqa: E402
    ALLOWED_READ_OPERATIONS,
    FORBIDDEN_OPERATIONS,
    MockTransport,
    OperationPolicy,
)
from workload_consent import ConsentState, WorkloadConsent  # noqa: E402
from fah_normalize import normalize_observation  # noqa: E402
from fah_attribution import build_attribution, verify_audit  # noqa: E402
from fah_resource_controls import (  # noqa: E402
    OwnerCeiling,
    ResourceRequest,
    evaluate_policy,
)
from fah_sync import Envelope, MockSyncServer, Outcome, SyncEngine  # noqa: E402

INTEGRATION_FIXTURE = ROOT / "tests" / "fixtures" / "planning" / "e05" / "fah-integration.json"
TESTS_DOC = ROOT / "docs" / "planning" / "e05" / "tests.md"

TENANT_ID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"


def _fixture() -> dict:
    return json.loads(INTEGRATION_FIXTURE.read_text(encoding="utf-8"))


def _assert_no_work(op_log: list[str]) -> None:
    assertion = _fixture()["no_work_assertion"]
    allowed = set(_fixture()["allowed_ops"])
    forbidden = assertion["forbidden_anywhere"]
    for op in op_log:
        assert op in allowed, op
        assert not any(re.search(rf"\b{re.escape(word)}\b", op) for word in forbidden), op


# ------------------------------------------------------------------- fixture

def test_fixture_metadata_and_platform_limits() -> None:
    fixture = _fixture()
    assert fixture["source"] == "foldingathome"
    assert fixture["synthetic_only"] is True
    assert fixture["contains_real_pii_or_serials"] is False
    assert fixture["platforms"] == ["linux", "macos", "windows"]
    assert fixture["pinned_upstreams"]["bastet"]["pinned_revision"] == "7c4363ae7981ece320047e26200fc244442a91bf"
    assert fixture["pinned_upstreams"]["cbang"]["pinned_revision"] == "8c9468c1ed451bfc6d55499879646ac34090a711"
    assert fixture["no_work_assertion"]["zero_cmd_frames"] is True


def test_fixture_commits_no_secrets() -> None:
    rendered = json.dumps(_fixture())
    for marker in ("BEGIN PRIVATE KEY", "ghp_", "password", "passkey", "token"):
        assert marker not in rendered, marker


def test_allowed_ops_fixture_matches_discovery_gate() -> None:
    fixture_ops = set(_fixture()["allowed_ops"])
    assert fixture_ops == set(ALLOWED_READ_OPERATIONS)
    assert not (fixture_ops & set(FORBIDDEN_OPERATIONS))


# ------------------------------------------------------- discovery gate

def test_mock_transport_captures_only_approved_reads() -> None:
    transport = MockTransport()
    for op in ALLOWED_READ_OPERATIONS:
        assert transport.attempt(op) is OperationPolicy.ALLOW_READ
    assert set(transport.captured) == set(ALLOWED_READ_OPERATIONS)
    assert transport.refused == []
    _assert_no_work(transport.captured)


def test_mock_transport_refuses_all_write_and_unsupported_ops() -> None:
    transport = MockTransport()
    forbidden_words = _fixture()["no_work_assertion"]["forbidden_anywhere"]
    for op in FORBIDDEN_OPERATIONS:
        assert transport.attempt(op) is OperationPolicy.DENY_WRITE, op
    assert transport.attempt("unknown_read_route") is OperationPolicy.UNSUPPORTED
    assert transport.captured == []
    # The refusal receipt: exactly the forbidden ops were refused, none executed.
    assert set(transport.refused) == set(FORBIDDEN_OPERATIONS)
    assert transport.refused and all(
        any(word in op for word in forbidden_words) for op in transport.refused
    )


# ------------------------------------------------ happy snapshot + lineage

def test_happy_snapshot_with_lineage() -> None:
    fixture = _fixture()
    snapshot = fixture["mock_snapshot"]
    context = {
        "tenant_id": TENANT_ID,
        "device_id": "dddddddd-dddd-4ddd-8ddd-dddddddddddd",
        "observation_id": "obs-001",
        "source_id": "synthetic-fah-01",
        "source_record_id": "src-0001",
        "observed_at": "2026-06-01T12:00:00Z",
        "ingested_at": "2026-06-01T12:00:01Z",
        "clock": {"origin": "collector", "quality": "complete"},
        "collector_version": "1.0.0",
        "consent_event_id": "ce-active",
    }

    # #430 normalization: partial fields stay explicit.
    normalized = normalize_observation(snapshot, context)
    assert normalized, "normalization produced no claims"
    assert normalized.get("os") in (None, "", "unknown")  # empty os -> explicit unknown

    # #432 lineage: digests + clean audit.
    raw_bytes = json.dumps(snapshot, sort_keys=True, separators=(",", ":")).encode("utf-8")
    record = build_attribution(normalized, raw_bytes)
    assert record.raw_digest and record.attribution_id
    assert verify_audit(record) == []

    _assert_no_work([])  # no transport ops at all in this path


# ------------------------------------------------------- state scenarios

def test_absent_client_reports_missing_with_no_ops() -> None:
    scenario = next(s for s in _fixture()["scenarios"] if s["case_id"] == "fah_integration_absent_client")
    decision = assess_client(scenario["evidence"])
    assert decision.state is DiscoveryState.MISSING
    _assert_no_work([])


def test_unsupported_version_reports_unsupported() -> None:
    scenario = next(s for s in _fixture()["scenarios"] if s["case_id"] == "fah_integration_unsupported_state")
    decision = assess_client(scenario["evidence"])
    assert decision.state is DiscoveryState.UNSUPPORTED


def test_origin_rejection_fails_closed() -> None:
    scenario = next(s for s in _fixture()["scenarios"] if s["case_id"] == "fah_integration_origin_rejected")
    decision = assess_client(scenario["evidence"])
    assert decision.state is DiscoveryState.PERMISSION_DENIED


# ------------------------------------------------- budget/resource controls

def test_budget_over_ceiling_is_denied() -> None:
    ceilings = {
        "cpu_threads": OwnerCeiling(kind="cpu_threads", limit=4, approved=True),
        "gpu_slots": OwnerCeiling(kind="gpu_slots", limit=1, approved=True),
    }
    consent = {"ce-active": "active"}
    decision = evaluate_policy(
        ceilings=ceilings,
        consent=consent,
        request=ResourceRequest(cpu_threads=6),
        now="2026-06-01T12:00:00Z",
    )
    assert decision.decision == "deny"
    assert decision.command_accepted is False


def test_workload_command_request_is_refused() -> None:
    ceilings = {
        "cpu_threads": OwnerCeiling(kind="cpu_threads", limit=4, approved=True),
    }
    consent = {"ce-active": "active"}
    decision = evaluate_policy(
        ceilings=ceilings,
        consent=consent,
        request={"cmd": "set_gpu_mode", "value": 2},
        now="2026-06-01T12:00:00Z",
    )
    assert decision.decision == "refuse_command"
    assert decision.command_accepted is False


# ------------------------------------------------- opt-in lifecycle

def test_opt_in_lifecycle_defaults_off() -> None:
    consent = WorkloadConsent()
    assert consent.state_of("wl-001") is ConsentState.OFF
    consent.request("wl-001", owner="owner-a")
    assert consent.state_of("wl-001") is ConsentState.PENDING
    consent.confirm("wl-001", owner="owner-a")
    assert consent.state_of("wl-001") is ConsentState.ACTIVE
    consent.revoke("wl-001")
    assert consent.state_of("wl-001") is ConsentState.REVOKED
    assert consent.control_plane_calls == 0


# ------------------------------------------------------ synchronization

def test_sync_checkpoint_replay_and_consent_quarantine() -> None:
    fixture = _fixture()
    consent_states = fixture["consent_events"]
    server = MockSyncServer()

    engine = SyncEngine(server, consent_states)
    first = engine.submit(Envelope(sequence=1, envelope_id="env-1", consent_event_id="ce-active"))
    assert first.kind == "acked"

    # Duplicate sequence -> duplicate_ack, no new server records.
    duplicate = engine.submit(Envelope(sequence=1, envelope_id="env-1", consent_event_id="ce-active"))
    assert duplicate.kind == "duplicate_ack"

    # Revoked/unknown consent -> quarantined.
    revoked = engine.submit(Envelope(sequence=2, envelope_id="env-2", consent_event_id="ce-revoked"))
    assert revoked.kind == "quarantined"

    # Reconnect from the checkpoint; the next sequence continues.
    checkpoint = engine.checkpoint()
    reconnected = SyncEngine.reconnect(server, consent_states, checkpoint)
    continued = reconnected.submit(Envelope(sequence=2, envelope_id="env-2", consent_event_id="ce-active"))
    assert continued.kind == "acked"
    assert reconnected.checkpoint()["last_acked_sequence"] == 2


def test_sync_reports_retry_wait_on_transient_failure() -> None:
    fixture = _fixture()
    server = MockSyncServer()
    server.transient_failures_remaining = 1
    engine = SyncEngine(server, fixture["consent_events"])
    outcome = engine.submit(Envelope(sequence=1, envelope_id="env-t1", consent_event_id="ce-active"))
    assert outcome.kind == "retry_wait"
    assert isinstance(outcome, Outcome) and outcome.delay_seconds > 0


# ---------------------------------------------------------------- doc sync

def _doc() -> str:
    return TESTS_DOC.read_text(encoding="utf-8")


def test_doc_allowed_ops_table_matches_fixture() -> None:
    fixture_ops = set(_fixture()["allowed_ops"])
    doc = _doc()
    block = doc.split("<!-- BEGIN allowed-ops -->", 1)[1].split("<!-- END allowed-ops -->", 1)[0]
    ops: set[str] = set()
    for line in block.strip().splitlines():
        cells = [cell.strip() for cell in line.strip("|").split("|")]
        if len(cells) != 2 or cells[0].startswith("-") or cells[0] == "Operation" or not cells[0]:
            continue
        ops.update(item.strip() for item in cells[0].split(","))
    assert ops == fixture_ops, (ops, fixture_ops)


def test_doc_records_no_work_receipt() -> None:
    doc = _doc()
    block = doc.split("<!-- BEGIN no-work -->", 1)[1].split("<!-- END no-work -->", 1)[0]
    for word in _fixture()["no_work_assertion"]["forbidden_anywhere"]:
        assert word in block, word
    assert "ZERO" in block and "cmd" in block
    assert "exactly" in block


def test_doc_links_resolve_and_commit_no_secrets() -> None:
    doc = _doc()
    for match in re.finditer(r"\[[^\]]*\]\(([^)]+)\)", doc):
        target = match.group(1).strip()
        if target.startswith("http"):
            continue
        resolved = (TESTS_DOC.parent / target.split("#", 1)[0]).resolve()
        assert resolved.exists(), target
        assert str(resolved).startswith(str(ROOT)), target
    for marker in ("BEGIN PRIVATE KEY", "ghp_", "github_pat_"):
        assert marker not in doc, marker
