"""Offline contract replay tests for UAD-E07-WP20-T01-ST01 (#557).

Replays the executable synthetic fixture at
``tests/fixtures/uad/tenant-device/audit-logging.json`` against
``schemas/user-data/audit-logging/user_data_audit_logging.py`` and verifies
every planned ST01 case, refusal/tamper invariant, tenant-scoped query guard,
searchable correlation behavior, and secret-field redaction rule:

- ``AUDIT-001-PERMITTED-ACTIONS-AND-DIGEST-CHAIN``: replays all permitted
  sensitive actions (``access``, ``export``, ``correction``, ``deletion``,
  ``association``) across tenants ``t1`` and ``t2`` and verifies the contiguous
  SHA-256 digest chain from ``GENESIS_DIGEST``.
- ``AUDIT-002-TENANT-SCOPED-QUERY-ISOLATION``: verifies tenant-scoped reads
  return only the caller's tenant events while cross-tenant/unknown tenant
  reads return empty tuples.
- ``AUDIT-003-SEARCHABLE-CORRELATION-AND-ACTION-FILTER``: verifies searchable
  ``correlation_id`` and ``action`` filters within tenant scope and fail-closed
  cross-tenant lookup isolation.
- ``AUDIT-004-SECRET-AND-RAW-PII-FIELD-REDACTION``: verifies recursive redaction
  of secret, credential, and raw-PII fields (exact keys, substring matches,
  nested dicts, and list-of-dict entries) while preserving safe metadata and
  chain integrity.
- ``AUDIT-005-DENIED-UNKNOWN-ACTIONS-REFUSED``: verifies denied/unknown actions
  fail closed with ``ValueError`` without mutating the log or breaking
  ``verify()``.
- ``AUDIT-006-APPEND-ONLY-AND-TAMPER-EVIDENT``: verifies a business user has no
  update/delete API surface, ``AuditEvent`` is frozen, ``events()`` returns an
  immutable tuple, and any post-hoc edit, deletion, or digest forgery fails
  ``verify()``.
- ``AUDIT-007-FAIL-SAFE-NON-DICT-DETAIL-AND-MISSING-CORRELATION``: verifies
  non-dict detail values sanitize to ``{}`` and mismatched action/correlation
  combinations return empty tuples.

Python >= 3.12 standard library + pytest only; 100% offline; synthetic data
only.
"""

from __future__ import annotations

import ast
import copy
from dataclasses import FrozenInstanceError
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import sys
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"
assert (ROOT / "schemas" / "user-data" / "audit-logging").is_dir(), (
    "schemas/user-data/audit-logging marker missing"
)

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "uad" / "tenant-device" / "audit-logging.json"
MODULE_PATH = ROOT / "schemas" / "user-data" / "audit-logging" / "user_data_audit_logging.py"
PARENT_TEST_PATH = ROOT / "schemas" / "user-data" / "audit-logging" / "test_audit_logging.py"
DOC_PATH = ROOT / "docs" / "planning" / "tenant-device" / "audit-logging.md"
PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E07-WP20-T01-ST01.md"

EXPECTED_CASE_IDS = (
    "AUDIT-001-PERMITTED-ACTIONS-AND-DIGEST-CHAIN",
    "AUDIT-002-TENANT-SCOPED-QUERY-ISOLATION",
    "AUDIT-003-SEARCHABLE-CORRELATION-AND-ACTION-FILTER",
    "AUDIT-004-SECRET-AND-RAW-PII-FIELD-REDACTION",
    "AUDIT-005-DENIED-UNKNOWN-ACTIONS-REFUSED",
    "AUDIT-006-APPEND-ONLY-AND-TAMPER-EVIDENT",
    "AUDIT-007-FAIL-SAFE-NON-DICT-DETAIL-AND-MISSING-CORRELATION",
)

FORBIDDEN_OFFLINE_IMPORTS = frozenset(
    {"socket", "urllib", "http", "requests", "httpx", "subprocess"}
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


_AUDIT_MOD = _load_module("uad_e07_wp20_t01_user_data_audit_logging", MODULE_PATH)

CONTRACT_VERSION: str = _AUDIT_MOD.CONTRACT_VERSION
GENESIS_DIGEST: str = _AUDIT_MOD.GENESIS_DIGEST
VALID_ACTIONS: frozenset[str] = _AUDIT_MOD.VALID_ACTIONS
FORBIDDEN_DETAIL_KEYS: frozenset[str] = _AUDIT_MOD.FORBIDDEN_DETAIL_KEYS
FORBIDDEN_DETAIL_SUBSTRINGS: tuple[str, ...] = _AUDIT_MOD.FORBIDDEN_DETAIL_SUBSTRINGS
AuditEvent = _AUDIT_MOD.AuditEvent
AuditLog = _AUDIT_MOD.AuditLog
redact_detail = _AUDIT_MOD.redact_detail

FIXTURE_BYTES: bytes = FIXTURE_PATH.read_bytes()
FIXTURE_DIGEST: str = hashlib.sha256(FIXTURE_BYTES).hexdigest()
FIXTURE_DATA: dict[str, Any] = json.loads(FIXTURE_BYTES.decode("utf-8"))
CASES: list[dict[str, Any]] = FIXTURE_DATA["cases"]
CASES_BY_ID: dict[str, dict[str, Any]] = {case["case_id"]: case for case in CASES}


def _seed_log(fixture: dict[str, Any] | None = None) -> Any:
    """Create a fresh AuditLog populated from the fixture's baseline events."""
    source = FIXTURE_DATA if fixture is None else fixture
    log = AuditLog()
    for event in source["events"]:
        log.append(**copy.deepcopy(event))
    return log


def _assert_no_forbidden_imports(path: Path) -> None:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module.split(".")[0])
    assert not (imported & FORBIDDEN_OFFLINE_IMPORTS), (
        f"forbidden network/subprocess import in {path}: {sorted(imported & FORBIDDEN_OFFLINE_IMPORTS)}"
    )


def _replay_case(case: dict[str, Any]) -> dict[str, Any]:
    """Replay one structured ST01 case against the audit logging module."""
    op = case["operation"]
    case_input = copy.deepcopy(case["input"])
    expected = case["expected"]

    if op == "replay_events":
        assert case_input["use_fixture_events"] is True
        log = _seed_log()
        events = log.events()
        assert len(events) == expected["event_count"]
        assert sorted({ev.action for ev in events}) == expected["actions_recorded"]
        assert events[0].prev_digest == expected["genesis_prev_digest"] == GENESIS_DIGEST
        if expected["contiguous_prev_digests"]:
            for prev, curr in zip(events, events[1:]):
                assert curr.prev_digest == prev.digest
        assert log.verify() is expected["chain_verified"]
        return {
            "case_id": case["case_id"],
            "disposition": "accepted",
            "event_count": len(events),
            "chain_verified": log.verify(),
        }

    if op == "tenant_query":
        log = _seed_log()
        counts: dict[str, int] = {}
        for query_spec in case_input["queries"]:
            tid = query_spec["tenant_id"]
            rows = log.query(tid)
            counts[tid] = len(rows)
            assert all(row.tenant_id == tid for row in rows)
        assert counts == expected["counts_by_tenant"]
        return {
            "case_id": case["case_id"],
            "disposition": "accepted",
            "counts": counts,
        }

    if op == "correlation_query":
        log = _seed_log()
        actual_actions: list[list[str]] = []
        for lookup in case_input["lookups"]:
            rows = log.query(
                lookup["tenant_id"],
                action=lookup.get("action"),
                correlation_id=lookup.get("correlation_id"),
            )
            assert all(row.tenant_id == lookup["tenant_id"] for row in rows)
            actual_actions.append([row.action for row in rows])
        assert actual_actions == expected["matched_actions"]
        return {
            "case_id": case["case_id"],
            "disposition": "accepted",
            "matched_actions": actual_actions,
        }

    if op == "append_with_redaction":
        log = _seed_log()
        event = log.append(**case_input)
        for key in expected["redacted_keys"]:
            assert event.detail[key] == {"redacted": True}
        for key, value in expected["preserved_safe_fields"].items():
            assert event.detail[key] == value
        assert event.detail["nested"][expected["nested_redacted_key"]] == {"redacted": True}
        for key, value in expected["nested_preserved"].items():
            assert event.detail["nested"][key] == value
        assert event.detail["items"][0][expected["list_item_redacted_key"]] == {"redacted": True}
        assert event.detail["items"][0]["role"] == "viewer"
        assert event.detail["items"][1] == expected["list_item_preserved"]

        serialized_detail = json.dumps(event.detail)
        for forbidden_plaintext in expected["forbidden_plaintext_absent"]:
            assert forbidden_plaintext not in serialized_detail
        assert log.verify() is expected["chain_verified"]
        return {
            "case_id": case["case_id"],
            "disposition": "accepted_redacted",
            "event_id": event.event_id,
            "chain_verified": log.verify(),
        }

    if op == "append_denied_actions":
        log = _seed_log()
        baseline_count = len(log.events())
        refused = 0
        for attempt in case_input["attempts"]:
            with pytest.raises(ValueError, match=expected["message_prefix"]):
                log.append(**attempt)
            refused += 1
        assert len(log.events()) - baseline_count == expected["event_count_delta"]
        assert log.verify() is expected["chain_verified"]
        return {
            "case_id": case["case_id"],
            "disposition": "refused",
            "refused_count": refused,
            "chain_verified": log.verify(),
        }

    if op == "append_only_and_tamper":
        log = _seed_log()
        for method_name in case_input["disallowed_methods"]:
            assert not hasattr(log, method_name), f"AuditLog must not expose {method_name}"

        events = log.events()
        assert isinstance(events, tuple) is expected["events_return_immutable_tuple"]
        with pytest.raises(FrozenInstanceError):
            events[0].reason = "business-user-edit"  # type: ignore[misc]

        for mutation in case_input["tamper_mutations"]:
            tamper_log = _seed_log()
            assert tamper_log.verify() is True
            kind = mutation["kind"]
            idx = mutation["index"]
            target = tamper_log._events[idx]
            if kind == "modify_reason":
                tamper_log._events[idx] = AuditEvent(
                    event_id=target.event_id,
                    tenant_id=target.tenant_id,
                    actor=target.actor,
                    action=target.action,
                    reason=mutation["new_reason"],
                    target_reference=target.target_reference,
                    event_time=target.event_time,
                    correlation_id=target.correlation_id,
                    prev_digest=target.prev_digest,
                    digest=target.digest,
                    detail=target.detail,
                )
            elif kind == "modify_actor":
                tamper_log._events[idx] = AuditEvent(
                    event_id=target.event_id,
                    tenant_id=target.tenant_id,
                    actor=mutation["new_actor"],
                    action=target.action,
                    reason=target.reason,
                    target_reference=target.target_reference,
                    event_time=target.event_time,
                    correlation_id=target.correlation_id,
                    prev_digest=target.prev_digest,
                    digest=target.digest,
                    detail=target.detail,
                )
            elif kind == "modify_tenant":
                tamper_log._events[idx] = AuditEvent(
                    event_id=target.event_id,
                    tenant_id=mutation["new_tenant_id"],
                    actor=target.actor,
                    action=target.action,
                    reason=target.reason,
                    target_reference=target.target_reference,
                    event_time=target.event_time,
                    correlation_id=target.correlation_id,
                    prev_digest=target.prev_digest,
                    digest=target.digest,
                    detail=target.detail,
                )
            elif kind == "delete_entry":
                del tamper_log._events[idx]
            elif kind == "forge_prev_digest":
                tamper_log._events[idx] = AuditEvent(
                    event_id=target.event_id,
                    tenant_id=target.tenant_id,
                    actor=target.actor,
                    action=target.action,
                    reason=target.reason,
                    target_reference=target.target_reference,
                    event_time=target.event_time,
                    correlation_id=target.correlation_id,
                    prev_digest=mutation["new_prev_digest"],
                    digest=target.digest,
                    detail=target.detail,
                )
            else:
                raise AssertionError(f"unexpected tamper mutation kind: {kind!r}")
            assert tamper_log.verify() is expected["verify_after_each_tamper"]

        return {
            "case_id": case["case_id"],
            "disposition": "refused_and_detected",
            "mutations_checked": len(case_input["tamper_mutations"]),
        }

    if op == "edge_inputs":
        for raw in case_input["non_dict_details"]:
            assert redact_detail(raw) == expected["sanitized_detail"]
        log = _seed_log()
        counts = [
            len(
                log.query(
                    q["tenant_id"],
                    action=q.get("action"),
                    correlation_id=q.get("correlation_id"),
                )
            )
            for q in case_input["empty_queries"]
        ]
        assert counts == expected["empty_query_counts"]
        return {
            "case_id": case["case_id"],
            "disposition": "accepted",
            "empty_query_counts": counts,
        }

    raise AssertionError(f"unsupported fixture operation: {op!r}")


# ------------------------------------------- fixture, doc & hygiene contracts


def test_fixture_and_contract_artifacts_present_and_consistent() -> None:
    for artifact in (FIXTURE_PATH, MODULE_PATH, PARENT_TEST_PATH, DOC_PATH, PROMPT_PATH):
        assert artifact.is_file(), f"missing expected artifact: {artifact}"

    assert FIXTURE_DATA["contract_version"] == CONTRACT_VERSION == "1.0.0"
    assert FIXTURE_DATA["synthetic"] is True
    assert FIXTURE_DATA["contains_real_pii_or_serials"] is False
    assert len(FIXTURE_DIGEST) == 64

    assert len(FIXTURE_DATA["events"]) == 6
    assert VALID_ACTIONS == frozenset({"access", "export", "correction", "deletion", "association"})
    assert {"api_key", "token", "password", "secret", "credential", "raw_value", "raw_payload", "serial_number"} <= FORBIDDEN_DETAIL_KEYS
    assert {"secret", "credential", "token", "password", "passwd", "serial"} <= set(FORBIDDEN_DETAIL_SUBSTRINGS)

    observed_ids = [case["case_id"] for case in CASES]
    assert len(observed_ids) == len(set(observed_ids)), "duplicate case_id in fixture"
    assert tuple(observed_ids) == EXPECTED_CASE_IDS

    doc_text = DOC_PATH.read_text(encoding="utf-8")
    assert "1.0.0" in doc_text
    assert "audit-logging.json" in doc_text

    prompt_text = PROMPT_PATH.read_text(encoding="utf-8")
    assert "audit-logging.json" in prompt_text


def test_offline_and_synthetic_hygiene() -> None:
    _assert_no_forbidden_imports(MODULE_PATH)
    _assert_no_forbidden_imports(Path(__file__))

    fixture_text = FIXTURE_PATH.read_text(encoding="utf-8")
    for pattern in FORBIDDEN_SECRET_PATTERNS:
        assert not pattern.search(fixture_text), (
            f"fixture matched forbidden secret pattern {pattern.pattern}"
        )


# ------------------------------------------- parameterized fixture replay


@pytest.mark.parametrize("case_id", EXPECTED_CASE_IDS)
def test_replay_planned_fixture_case(case_id: str) -> None:
    case = CASES_BY_ID[case_id]
    outcome = _replay_case(case)
    assert outcome["case_id"] == case_id
    assert outcome["disposition"] == case["expected_disposition"]


# ------------------------------------------- focused invariants & edge cases


def test_digest_chain_determinism_and_genesis_empty_log() -> None:
    empty_log = AuditLog()
    assert empty_log.events() == ()
    assert empty_log.query("t1") == ()
    assert empty_log.verify() is True

    log_a = _seed_log()
    log_b = _seed_log()
    assert log_a.events() == log_b.events()
    assert [ev.event_id for ev in log_a.events()] == [f"audit-{i}" for i in range(1, 7)]
    for ev in log_a.events():
        assert ev.digest.startswith("sha256:")
        assert len(ev.digest) == len("sha256:") + 64
        assert ev.prev_digest.startswith("sha256:")
        assert len(ev.prev_digest) == len("sha256:") + 64


def test_case_insensitive_and_nested_redaction_and_caller_isolation() -> None:
    caller_detail = {
        "api_key": "example-exact-key",
        "Secret_Note": "example-uppercase-secret",
        "Device_Serial": "TEST-SERIAL-UPPER",
        "Client_Credential": "fake-client-cred",
        "X_Token_Header": "placeholder-header-token",
        "PassWd_Hint": "dummy-passwd-hint",
        "safe_zone": "eu-synthetic",
        "safe_nested": {"env": "nonprod-synthetic"},
        "nested_list": [
            {"raw_payload": {"nested_secret": "example-nested"}, "status": "ok"},
            {"raw_value": "fake-raw-value", "count": 2},
        ],
    }
    snapshot = copy.deepcopy(caller_detail)

    log = AuditLog()
    event = log.append(
        tenant_id="t1",
        actor="user-a",
        action="access",
        reason="case-insensitive redaction check",
        target_reference="device-1",
        event_time="2026-01-01T00:01:00Z",
        correlation_id="corr-case-1",
        detail=caller_detail,
    )

    # Caller's dict was not mutated in place.
    assert caller_detail == snapshot

    for key in (
        "api_key",
        "Secret_Note",
        "Device_Serial",
        "Client_Credential",
        "X_Token_Header",
        "PassWd_Hint",
    ):
        assert event.detail[key] == {"redacted": True}
    assert event.detail["safe_zone"] == "eu-synthetic"
    assert event.detail["safe_nested"] == {"env": "nonprod-synthetic"}
    assert event.detail["nested_list"][0]["raw_payload"] == {"redacted": True}
    assert event.detail["nested_list"][0]["status"] == "ok"
    assert event.detail["nested_list"][1]["raw_value"] == {"redacted": True}
    assert event.detail["nested_list"][1]["count"] == 2

    # Mutating caller_detail (including nested dict) after append must not alter event or break verify().
    caller_detail["safe_zone"] = "mutated-after-append"
    caller_detail["safe_nested"]["env"] = "mutated-nested"
    assert event.detail["safe_zone"] == "eu-synthetic"
    assert event.detail["safe_nested"] == {"env": "nonprod-synthetic"}
    assert log.verify() is True


def test_tamper_detection_on_detail_swap_and_digest_forgery() -> None:
    log = _seed_log()
    log.append(
        tenant_id="t1",
        actor="user-a",
        action="correction",
        reason="update label",
        target_reference="device-1",
        event_time="2026-01-01T00:02:00Z",
        correlation_id="corr-extra-1",
        detail={"device_name": "synthetic-node-1"},
    )
    assert log.verify() is True

    # Mutating detail payload breaks verify().
    tampered_detail_log = copy.deepcopy(log)
    tampered_detail_log._events[-1].detail["device_name"] = "tampered-node"
    assert tampered_detail_log.verify() is False

    # Swapping two adjacent events breaks verify().
    swapped_log = copy.deepcopy(log)
    swapped_log._events[0], swapped_log._events[1] = (
        swapped_log._events[1],
        swapped_log._events[0],
    )
    assert swapped_log.verify() is False

    # Forging an event's digest directly breaks verify() on that event and successor.
    forged_log = copy.deepcopy(log)
    target = forged_log._events[0]
    forged_log._events[0] = AuditEvent(
        event_id=target.event_id,
        tenant_id=target.tenant_id,
        actor=target.actor,
        action=target.action,
        reason=target.reason,
        target_reference=target.target_reference,
        event_time=target.event_time,
        correlation_id=target.correlation_id,
        prev_digest=target.prev_digest,
        digest="sha256:" + ("f" * 64),
        detail=target.detail,
    )
    assert forged_log.verify() is False
