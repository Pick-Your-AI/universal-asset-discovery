"""Dead-letter queue contract tests (#906).

Verifies tenant-scoped, role-gated review of quarantined metadata (reason
and digest), authorized requeue only after correction with a fresh attempt
record, fail-closed denial of access / replay-without-correction /
cross-tenant / over-bounded recovery, payload-free redacted audit events,
and interop with the #905 retry layer's DeadLetter shape. Standard
library only (Python 3.12+); zero secrets.
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[4]  # services/ingest/queue/dead-letter -> repo root
assert (ROOT / "packages").is_dir(), "repo root marker missing (off-by-one?)"
MODULE_DIR = Path(__file__).resolve().parent
if str(MODULE_DIR) not in sys.path:
    sys.path.insert(0, str(MODULE_DIR))

from dead_letter import (  # noqa: E402
    ACCESS_ROLES,
    MAX_PAYLOAD_BYTES,
    MAX_REQUEUE_ATTEMPTS,
    REDACTED,
    DeadLetterAccessError,
    DeadLetterError,
    DeadLetterStore,
    RequeueDenied,
    from_retry_dead_letter,
    synthetic_digest,
)

FIXTURE_PATH = ROOT / "services" / "ingest" / "queue" / "dead-letter" / "dead-letter-fixtures.json"
CONTRACT_DOC = ROOT / "docs" / "architecture" / "contracts" / "e12-14-queue-dead-letter.md"


def _fixture() -> dict:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _store(fixture: dict) -> DeadLetterStore:
    store = DeadLetterStore()
    for record in fixture["records"]:
        store.quarantine(record)
    return store


# ------------------------------------------------------------------- fixture

def test_fixture_metadata_and_bounds() -> None:
    fixture = _fixture()
    assert fixture["contract_version"] == "1.0.0"
    assert fixture["synthetic_only"] is True
    assert fixture["contains_real_pii_or_serials"] is False
    assert fixture["bounds"]["max_payload_bytes"] == MAX_PAYLOAD_BYTES
    assert fixture["bounds"]["max_requeue_attempts"] == MAX_REQUEUE_ATTEMPTS
    assert fixture["roles"] == {"tenant_admin": ["review", "requeue"], "operator": ["review"]}


def test_fixture_commits_no_secrets() -> None:
    rendered = json.dumps(_fixture())
    for marker in ("BEGIN PRIVATE KEY", "ghp_", "password", "<boinc_gui_rpc", "raw_payload"):
        assert marker not in rendered, marker


def test_fixture_records_are_quarantinable() -> None:
    fixture = _fixture()
    store = _store(fixture)
    for record in fixture["records"]:
        stored = store.records[record["record_id"]]
        assert stored.payload_digest == record["payload_digest"]
        assert stored.reason == record["reason"]


# ------------------------------------------------------------------- review

def test_review_is_tenant_scoped_with_reason_and_digest() -> None:
    fixture = _fixture()
    store = _store(fixture)
    tenant_a = fixture["tenants"]["tenant_a"]
    reviewed = store.review(tenant_a, role="tenant_admin")
    assert len(reviewed) == 2
    assert all(row["tenant_id"] == tenant_a for row in reviewed)
    for row in reviewed:
        assert row["reason"] and row["payload_digest"]
        assert row["payload"] == REDACTED  # raw payload never stored


def test_operator_can_review_but_not_requeue() -> None:
    fixture = _fixture()
    store = _store(fixture)
    reviewed = store.review(fixture["tenants"]["tenant_a"], role="operator")
    assert len(reviewed) == 2
    try:
        store.requeue(
            fixture["tenants"]["tenant_a"],
            "dl-a-001",
            role="operator",
            correction_digest="corrected",
            operator_id="op-1",
        )
    except DeadLetterAccessError:
        pass
    else:
        raise AssertionError("operator must not requeue")


def test_denied_access_fails_closed() -> None:
    fixture = _fixture()
    store = _store(fixture)
    for role in (None, "collector", "unknown_role"):
        try:
            store.review(fixture["tenants"]["tenant_a"], role=role)
        except DeadLetterAccessError as error:
            assert error.http_status == 403
        else:
            raise AssertionError(f"role {role!r} must be denied")


def test_review_counts_are_per_tenant() -> None:
    fixture = _fixture()
    store = _store(fixture)
    counts_a = store.review_counts(fixture["tenants"]["tenant_a"], role="tenant_admin")
    counts_b = store.review_counts(fixture["tenants"]["tenant_b"], role="tenant_admin")
    assert counts_a == {"quarantined": 2, "requeued": 0}
    assert counts_b == {"quarantined": 1, "requeued": 0}


# ------------------------------------------------------------------ requeue

def test_replay_without_correction_is_denied() -> None:
    fixture = _fixture()
    store = _store(fixture)
    record = fixture["records"][0]
    try:
        store.requeue(
            record["tenant_id"],
            record["record_id"],
            role="tenant_admin",
            correction_digest=record["payload_digest"],  # unchanged
            operator_id="op-1",
        )
    except RequeueDenied as error:
        assert error.reason == "replay_without_correction"
    else:
        raise AssertionError("replay without correction must be denied")
    # Item stays quarantined and unmodified.
    assert store.records[record["record_id"]].requeue_attempts == 0


def test_authorized_requeue_creates_new_attempt_record() -> None:
    fixture = _fixture()
    store = _store(fixture)
    record = fixture["records"][0]
    correction = "corrected-" + record["payload_digest"]
    result = store.requeue(
        record["tenant_id"],
        record["record_id"],
        role="tenant_admin",
        correction_digest=correction,
        operator_id="op-1",
        clock="2026-06-01T13:00:00Z",
    )
    assert result.attempt_number == 1
    assert result.attempt_id == f"{record['record_id']}-r1"
    assert result.correction_digest == correction
    stored = store.records[record["record_id"]]
    assert stored.requeue_attempts == 1
    assert stored.correction_digest == correction
    assert stored.requeued_by == "op-1"
    # The idempotency key is preserved across the replay.
    assert result.idempotency_key == (
        record["tenant_id"],
        record["device_id"],
        record["source_namespace"],
        record["source_id"],
        record["source_record_id"],
    )


def test_cross_tenant_requeue_denied_without_existence_leak() -> None:
    fixture = _fixture()
    store = _store(fixture)
    for target in ("dl-a-001", "does-not-exist"):
        try:
            store.requeue(
                fixture["tenants"]["tenant_b"],
                target,
                role="tenant_admin",
                correction_digest="corrected",
                operator_id="op-1",
            )
        except RequeueDenied as error:
            assert error.reason == "not_found_or_cross_tenant", target
        else:
            raise AssertionError(target)


def test_bounded_recovery_cap() -> None:
    fixture = _fixture()
    store = _store(fixture)
    record = fixture["records"][0]
    for attempt in range(1, MAX_REQUEUE_ATTEMPTS + 1):
        result = store.requeue(
            record["tenant_id"],
            record["record_id"],
            role="tenant_admin",
            correction_digest=f"corrected-{attempt}",
            operator_id="op-1",
        )
        assert result.attempt_number == attempt
    try:
        store.requeue(
            record["tenant_id"],
            record["record_id"],
            role="tenant_admin",
            correction_digest="corrected-4",
            operator_id="op-1",
        )
    except RequeueDenied as error:
        assert error.reason == "bounded_recovery_exceeded"
    else:
        raise AssertionError("recovery bound must be enforced")


# --------------------------------------------------------------------- audit

def test_audit_events_are_payload_free() -> None:
    fixture = _fixture()
    store = _store(fixture)
    store.requeue(
        fixture["tenants"]["tenant_a"],
        "dl-a-001",
        role="tenant_admin",
        correction_digest="corrected-1",
        operator_id="op-1",
    )
    events = store.audit()
    assert len(events) == 4  # 3 quarantines + 1 requeue
    for event in events:
        rendered = f"{event.record_id} {event.tenant_id} {event.action} {event.at} {event.detail}"
        assert "payload" not in rendered
        assert REDACTED not in rendered
        for marker in ("BEGIN PRIVATE KEY", "<boinc_gui_rpc", "nonce", "password"):
            assert marker not in rendered


def test_quarantine_rejects_missing_metadata() -> None:
    fixture = _fixture()
    store = _store(fixture)
    record = dict(fixture["records"][0])
    record["record_id"] = "dl-a-new"
    del record["payload_digest"]
    try:
        store.quarantine(record)
    except DeadLetterError as error:
        assert error.reason == "missing_metadata"
    else:
        raise AssertionError("missing digest must be rejected")


# ------------------------------------------------- interop with #905 retry

def test_from_retry_dead_letter_interop() -> None:
    retry_dir = ROOT / "services" / "ingest" / "queue" / "retry"
    if str(retry_dir) not in sys.path:
        sys.path.insert(0, str(retry_dir))
    from ingest_retry import (  # noqa: PLC0415
        DeadLetter,
        Failure,
    )

    dl = DeadLetter(
        message_id="msg-1",
        tenant_id="aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
        device_id="dddddddd-dddd-4ddd-8ddd-dddddddddddd",
        source_id="synthetic-fah-01",
        source_record_id="src-0001",
        reason="budget_exhausted",
        last_error=Failure(code="timeout", detail="synthetic", kind="retryable"),
        attempts_used=5,
        dead_lettered_at=1717200000.0,
    )
    record = from_retry_dead_letter(
        dl.to_dict(),
        record_id="dl-interop-1",
        source_namespace="foldingathome",
        payload_digest=synthetic_digest("msg-1"),
    )
    store = DeadLetterStore()
    stored = store.quarantine(record)
    assert stored.record_id == "dl-interop-1"
    assert stored.reason == "budget_exhausted"
    assert stored.last_error_code == "timeout"


# ---------------------------------------------------------------- doc sync

def _doc() -> str:
    return CONTRACT_DOC.read_text(encoding="utf-8")


def test_doc_access_table_matches_module() -> None:
    doc = _doc()
    block = doc.split("<!-- BEGIN access -->", 1)[1].split("<!-- END access -->", 1)[0]
    rows: dict[str, tuple[str, str]] = {}
    for line in block.strip().splitlines():
        cells = [cell.strip() for cell in line.strip("|").split("|")]
        if len(cells) != 3 or cells[0].startswith("-") or cells[0] == "Role" or not cells[0]:
            continue
        rows[cells[0].strip("()")] = (cells[1], cells[2])
    assert rows["tenant_admin"] == ("yes", "yes")
    assert rows["operator"] == ("yes", "no")
    assert rows["any other role"] == ("no", "no")


def test_doc_requeue_table_records_rules() -> None:
    doc = _doc()
    block = doc.split("<!-- BEGIN requeue -->", 1)[1].split("<!-- END requeue -->", 1)[0]
    for phrase in (
        "replay_without_correction",
        "bounded_recovery_exceeded",
        "idempotency",
        "operator-approved",
        "new attempt record",
        "not-found",
    ):
        assert phrase in block, phrase
    assert "`3`" in block
    assert "`262144`" in doc


def test_doc_links_resolve_and_commit_no_secrets() -> None:
    doc = _doc()
    for match in re.finditer(r"\[[^\]]*\]\(([^)]+)\)", doc):
        target = match.group(1).strip()
        if target.startswith("http"):
            continue
        resolved = (CONTRACT_DOC.parent / target.split("#", 1)[0]).resolve()
        assert resolved.exists(), target
        assert str(resolved).startswith(str(ROOT)), target
    for marker in ("BEGIN PRIVATE KEY", "ghp_", "github_pat_"):
        assert marker not in doc, marker
