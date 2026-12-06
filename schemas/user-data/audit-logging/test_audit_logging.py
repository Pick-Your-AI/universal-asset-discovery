"""Tests for the append-only, tamper-evident user_data audit logging contract (#525)."""

from __future__ import annotations

import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

from user_data_audit_logging import AuditLog, AuditEvent  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parents[3]
FIXTURE_PATH = REPO_ROOT / "tests" / "fixtures" / "uad" / "tenant-device" / "audit-logging.json"


def _load_fixture() -> dict:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _build_log(fixture: dict) -> AuditLog:
    log = AuditLog()
    for event in fixture["events"]:
        log.append(**event)
    return log


def test_fixture_metadata_matches_contract() -> None:
    fixture = _load_fixture()
    assert fixture["contract_version"] == "1.0.0"
    assert len(fixture["events"]) == 6


def test_records_all_actions_and_verifies_chain() -> None:
    fixture = _load_fixture()
    log = _build_log(fixture)

    assert len(log.events()) == 6
    assert {event.action for event in log.events()} == {
        "access", "export", "correction", "deletion", "association",
    }
    assert log.verify() is True
    # Digest chain is contiguous: each event binds its predecessor.
    for prev, current in zip(log.events(), log.events()[1:]):
        assert current.prev_digest == prev.digest


def test_tenant_scoped_read_guards() -> None:
    fixture = _load_fixture()
    log = _build_log(fixture)

    assert len(log.query("t1")) == 5
    assert len(log.query("t2")) == 1
    assert len(log.query("t3")) == 0  # cross-tenant reads are empty


def test_searchable_correlation() -> None:
    fixture = _load_fixture()
    log = _build_log(fixture)

    matches = log.query("t1", correlation_id="corr-3")
    assert len(matches) == 1
    assert matches[0].action == "correction"


def test_secret_field_redaction() -> None:
    log = AuditLog()
    event = log.append(
        tenant_id="t1", actor="user-a", action="access", reason="read",
        target_reference="device-1", event_time="2026-01-01T00:00:00Z",
        correlation_id="corr-1",
        detail={"api_key": "synthetic-secret-value", "device_name": "laptop"},
    )
    assert event.detail["api_key"] == {"redacted": True}
    assert event.detail["device_name"] == "laptop"
    assert "synthetic-secret-value" not in json.dumps(event.detail)
    assert log.verify() is True


def test_tamper_detection() -> None:
    fixture = _load_fixture()
    log = _build_log(fixture)
    assert log.verify() is True

    first = log.events()[0]
    tampered = AuditEvent(
        event_id=first.event_id, tenant_id=first.tenant_id, actor=first.actor,
        action=first.action, reason="tampered reason",
        target_reference=first.target_reference, event_time=first.event_time,
        correlation_id=first.correlation_id, prev_digest=first.prev_digest,
        digest=first.digest, detail=first.detail,
    )
    log._events[0] = tampered
    assert log.verify() is False


def test_unknown_action_rejected() -> None:
    log = AuditLog()
    try:
        log.append(tenant_id="t1", actor="a", action="bogus", reason="r",
                   target_reference="t", event_time="2026-01-01T00:00:00Z", correlation_id="c")
    except ValueError:
        pass
    else:
        raise AssertionError("unknown action must be rejected")
