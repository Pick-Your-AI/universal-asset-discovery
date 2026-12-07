"""Offline contract tests for UAD-E12-WP14-T01-ST01 (#929).

Exercises every synthetic case and negative control at
``tests/fixtures/uad/e12/queue/dead-letter/`` against the parent T01 module
(``services/ingest/queue/dead-letter/dead_letter.py``) and verifies interop
with ``services/ingest/queue/retry/ingest_retry.py``. Python 3.12+ stdlib
only, 100% offline, synthetic data only.
"""
from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
import sys

import pytest

ROOT = Path(__file__).resolve().parents[2]
FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e12" / "queue" / "dead-letter"
CASES_PATH = FIXTURE_DIR / "cases.json"
CONTROLS_PATH = FIXTURE_DIR / "negative-controls.json"
README_PATH = FIXTURE_DIR / "README.md"
DEAD_LETTER_PATH = ROOT / "services" / "ingest" / "queue" / "dead-letter" / "dead_letter.py"
RETRY_PATH = ROOT / "services" / "ingest" / "queue" / "retry" / "ingest_retry.py"
CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e12-14-queue-dead-letter.md"


def _load_module(path: Path, name: str):
    """Load a module via spec_from_file_location with sys.modules registered first."""
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


dlq = _load_module(DEAD_LETTER_PATH, "e12_wp14_st01_dead_letter")
retry_mod = _load_module(RETRY_PATH, "e12_wp13_st01_ingest_retry")

CASES_DATA = json.loads(CASES_PATH.read_text(encoding="utf-8"))
CONTROLS_DATA = json.loads(CONTROLS_PATH.read_text(encoding="utf-8"))
BASELINE_RECORDS = CASES_DATA["baseline_records"]
CASES = CASES_DATA["cases"]
CONTROLS = CONTROLS_DATA["controls"]


def _build_baseline_store() -> dlq.DeadLetterStore:
    store = dlq.DeadLetterStore()
    for record in BASELINE_RECORDS:
        stored = store.quarantine(record)
        assert stored.payload_over_cap is record["expected_payload_over_cap"], record["record_id"]
    return store


def test_fixture_layout_and_synthetic_labeling() -> None:
    assert FIXTURE_DIR.is_dir()
    assert CASES_PATH.is_file()
    assert CONTROLS_PATH.is_file()
    assert README_PATH.is_file()
    assert CONTRACT_DOC_PATH.is_file()
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (FIXTURE_DIR / "__init__.py").exists()

    for data in (CASES_DATA, CONTROLS_DATA):
        assert data["issue"] == 929
        assert data["work_item"] == "UAD-E12-WP14-T01-ST01"
        assert data["parent_work_item"] == "UAD-E12-WP14-T01"
        assert data["synthetic"] is True
        assert data["synthetic_only"] is True
        assert data["contains_real_pii_or_serials"] is False

    assert CASES_DATA["bounds"]["max_payload_bytes"] == dlq.MAX_PAYLOAD_BYTES
    assert CASES_DATA["bounds"]["max_requeue_attempts"] == dlq.MAX_REQUEUE_ATTEMPTS
    assert CASES_DATA["bounds"]["redacted_marker"] == dlq.REDACTED

    required_categories = {
        "scoped_review",
        "denied_access",
        "replay_without_correction",
        "bounded_recovery",
        "redacted_logs",
        "retry_interop",
    }
    assert required_categories <= {case["category"] for case in CASES}
    assert all(case.get("synthetic") is True for case in CASES)
    assert all(ctrl.get("synthetic") is True for ctrl in CONTROLS)
    assert len({case["case_id"] for case in CASES}) == len(CASES)
    assert len({ctrl["control_id"] for ctrl in CONTROLS}) == len(CONTROLS)


def test_contract_doc_matches_module_bounds() -> None:
    doc = CONTRACT_DOC_PATH.read_text(encoding="utf-8")
    assert str(dlq.MAX_PAYLOAD_BYTES) in doc
    assert f"`{dlq.MAX_REQUEUE_ATTEMPTS}`" in doc
    assert dlq.REDACTED in doc


@pytest.mark.parametrize("case", CASES, ids=[c["case_id"] for c in CASES])
def test_dead_letter_fixture_cases(case: dict) -> None:
    store = _build_baseline_store()
    operation = case["operation"]
    expected = case["expected"]

    if operation == "review":
        if expected["outcome"] == "ok":
            reviewed = store.review(case["tenant_id"], role=case["role"])
            assert [row["record_id"] for row in reviewed] == expected["record_ids"]
            assert all(row["tenant_id"] == case["tenant_id"] for row in reviewed)
            assert all(row["payload"] == expected["payload_marker"] for row in reviewed)
            for row in reviewed:
                assert row["payload_over_cap"] is expected["over_cap_flags"][row["record_id"]]
            assert store.review_counts(case["tenant_id"], role=case["role"]) == expected["counts"]
        else:
            audit_before = len(store.audit())
            with pytest.raises(dlq.DeadLetterAccessError) as exc_info:
                store.review(case["tenant_id"], role=case["role"])
            assert exc_info.value.http_status == expected["http_status"]
            assert str(exc_info.value) == expected["message"]
            assert len(store.audit()) == audit_before + expected["audit_events_added"]

    elif operation == "requeue":
        audit_before = len(store.audit())
        if expected["outcome"] == "denied_access":
            with pytest.raises(dlq.DeadLetterAccessError) as exc_info:
                store.requeue(
                    case["tenant_id"],
                    case["record_id"],
                    role=case["role"],
                    correction_digest=case["correction_digest"],
                    operator_id=case["operator_id"],
                    clock=case["clock"],
                )
            assert exc_info.value.http_status == expected["http_status"]
            assert str(exc_info.value) == expected["message"]
        elif expected["outcome"] == "requeue_denied":
            with pytest.raises(dlq.RequeueDenied) as exc_info:
                store.requeue(
                    case["tenant_id"],
                    case["record_id"],
                    role=case["role"],
                    correction_digest=case["correction_digest"],
                    operator_id=case["operator_id"],
                    clock=case["clock"],
                )
            assert exc_info.value.reason == expected["reason"]
        else:
            pytest.fail(f"Unexpected outcome {expected['outcome']!r} for single requeue")

        if "requeue_attempts_after" in expected:
            assert store.records[case["record_id"]].requeue_attempts == expected["requeue_attempts_after"]
        assert len(store.audit()) == audit_before + expected["audit_events_added"]

    elif operation == "requeue_sequence":
        for step in case["steps"]:
            step_exp = step["expected"]
            if step_exp["outcome"] == "ok":
                result = store.requeue(
                    case["tenant_id"],
                    case["record_id"],
                    role=case["role"],
                    correction_digest=step["correction_digest"],
                    operator_id=case["operator_id"],
                    clock=step["clock"],
                )
                assert result.attempt_number == step_exp["attempt_number"]
                assert result.attempt_id == step_exp["attempt_id"]
                assert list(result.idempotency_key) == step_exp["idempotency_key"]
                assert result.correction_digest == step["correction_digest"]
            else:
                with pytest.raises(dlq.RequeueDenied) as exc_info:
                    store.requeue(
                        case["tenant_id"],
                        case["record_id"],
                        role=case["role"],
                        correction_digest=step["correction_digest"],
                        operator_id=case["operator_id"],
                        clock=step["clock"],
                    )
                assert exc_info.value.reason == step_exp["reason"]
                assert store.records[case["record_id"]].requeue_attempts == step_exp["requeue_attempts_after"]

        assert store.records[case["record_id"]].requeue_attempts == expected["final_requeue_attempts"]
        record_actions = [e.action for e in store.audit() if e.record_id == case["record_id"]]
        assert record_actions == expected["audit_actions_for_record"]

    elif operation == "audit_after_requeue":
        result = store.requeue(
            case["tenant_id"],
            case["record_id"],
            role=case["role"],
            correction_digest=case["correction_digest"],
            operator_id=case["operator_id"],
            clock=case["clock"],
        )
        assert result.attempt_number == 1
        alpha_events = store.audit(CASES_DATA["tenants"]["tenant_alpha"])
        beta_events = store.audit(CASES_DATA["tenants"]["tenant_beta"])
        assert len(alpha_events) == expected["tenant_alpha_event_count"]
        assert len(beta_events) == expected["tenant_beta_event_count"]
        for event in store.audit():
            assert event.action in expected["allowed_actions"]
            assert event.detail == ""
            rendered = f"{event.record_id} {event.tenant_id} {event.action} {event.at} {event.detail}"
            for forbidden in expected["forbidden_substrings_in_audit"]:
                assert forbidden not in rendered, f"{forbidden!r} leaked into audit event"

    elif operation == "from_retry_dead_letter":
        raw_dl = case["retry_dead_letter"]
        err = raw_dl["last_error"]
        retry_dl = retry_mod.DeadLetter(
            message_id=raw_dl["message_id"],
            tenant_id=raw_dl["tenant_id"],
            device_id=raw_dl["device_id"],
            source_id=raw_dl["source_id"],
            source_record_id=raw_dl["source_record_id"],
            reason=raw_dl["reason"],
            last_error=retry_mod.Failure(code=err["code"], detail=err["detail"], kind=err["kind"]),
            attempts_used=raw_dl["attempts_used"],
            dead_lettered_at=raw_dl["dead_lettered_at"],
        )
        adapted = dlq.from_retry_dead_letter(
            retry_dl.to_dict(),
            record_id=case["record_id"],
            source_namespace=case["source_namespace"],
            payload_digest=case["payload_digest"],
            payload_size=case["payload_size"],
        )
        fresh_store = dlq.DeadLetterStore()
        stored = fresh_store.quarantine(adapted)
        assert stored.record_id == expected["record_id"]
        assert stored.reason == expected["reason"]
        assert stored.last_error_code == expected["last_error_code"]
        assert stored.attempts_used == expected["attempts_used"]
        assert stored.payload_over_cap is expected["payload_over_cap"]
        reviewed = fresh_store.review(raw_dl["tenant_id"], role="tenant_admin")
        assert len(reviewed) == 1
        assert reviewed[0]["payload"] == expected["payload_marker"]

    else:
        pytest.fail(f"Unhandled case operation: {operation!r}")


@pytest.mark.parametrize("control", CONTROLS, ids=[c["control_id"] for c in CONTROLS])
def test_dead_letter_negative_controls(control: dict) -> None:
    store = _build_baseline_store()
    operation = control["operation"]
    expected = control["expected"]

    if operation == "access_matrix_denial":
        audit_before = len(store.audit())
        for role in control["roles"]:
            with pytest.raises(dlq.DeadLetterAccessError) as rev_err:
                store.review(control["tenant_id"], role=role)
            assert rev_err.value.http_status == expected["http_status"]
            assert str(rev_err.value) == expected["message"]

            with pytest.raises(dlq.DeadLetterAccessError) as req_err:
                store.requeue(
                    control["tenant_id"],
                    control["record_id"],
                    role=role,
                    correction_digest=control["correction_digest"],
                    operator_id="op-synthetic-denied",
                )
            assert req_err.value.http_status == expected["http_status"]
            assert str(req_err.value) == expected["message"]

        with pytest.raises(dlq.DeadLetterAccessError) as op_err:
            store.requeue(
                control["tenant_id"],
                control["record_id"],
                role=control["operator_only_requeue_role"],
                correction_digest=control["correction_digest"],
                operator_id="op-synthetic-denied",
            )
        assert op_err.value.http_status == expected["http_status"]
        assert len(store.audit()) == audit_before + expected["audit_events_added"]

    elif operation == "replay_without_correction":
        audit_before = len(store.audit())
        for bad_digest in control["bad_correction_digests"]:
            with pytest.raises(dlq.RequeueDenied) as exc_info:
                store.requeue(
                    control["tenant_id"],
                    control["record_id"],
                    role=control["role"],
                    correction_digest=bad_digest,
                    operator_id="op-synthetic-check",
                )
            assert exc_info.value.reason == expected["reason"]
        rec = store.records[control["record_id"]]
        assert rec.requeue_attempts == expected["requeue_attempts"]
        assert rec.correction_digest is expected["correction_digest"]
        assert len(store.audit()) == audit_before + expected["audit_events_added"]

    elif operation == "bounded_recovery_overflow":
        for idx, digest in enumerate(control["valid_correction_digests"], start=1):
            res = store.requeue(
                control["tenant_id"],
                control["record_id"],
                role=control["role"],
                correction_digest=digest,
                operator_id="op-synthetic-bound",
            )
            assert res.attempt_number == idx

        audit_before_overflow = len(store.audit())
        with pytest.raises(dlq.RequeueDenied) as exc_info:
            store.requeue(
                control["tenant_id"],
                control["record_id"],
                role=control["role"],
                correction_digest=control["overflow_correction_digest"],
                operator_id="op-synthetic-bound",
            )
        assert exc_info.value.reason == expected["reason"]
        assert store.records[control["record_id"]].requeue_attempts == expected["max_requeue_attempts"]
        assert len(store.audit()) == audit_before_overflow + expected["audit_events_added_on_overflow"]

    elif operation == "cross_tenant_indistinguishable":
        audit_before = len(store.audit())
        with pytest.raises(dlq.RequeueDenied) as cross_err:
            store.requeue(
                control["attacker_tenant_id"],
                control["victim_record_id"],
                role=control["role"],
                correction_digest=control["correction_digest"],
                operator_id="op-synthetic-cross",
            )
        with pytest.raises(dlq.RequeueDenied) as missing_err:
            store.requeue(
                control["attacker_tenant_id"],
                control["nonexistent_record_id"],
                role=control["role"],
                correction_digest=control["correction_digest"],
                operator_id="op-synthetic-cross",
            )
        assert cross_err.value.reason == missing_err.value.reason == expected["reason"]
        assert cross_err.value.audit_reason == missing_err.value.audit_reason == expected["audit_reason"]
        assert store.records[control["victim_record_id"]].requeue_attempts == 0
        assert len(store.audit()) == audit_before + expected["audit_events_added"]

    elif operation == "redacted_logs":
        fresh = dlq.DeadLetterStore()
        rec_input = copy.deepcopy(control["record"])
        fresh.quarantine(rec_input)
        fresh.requeue(
            rec_input["tenant_id"],
            rec_input["record_id"],
            role="tenant_admin",
            correction_digest=control["correction_digest"],
            operator_id=control["operator_id"],
        )
        reviewed = fresh.review(rec_input["tenant_id"], role="tenant_admin")
        assert len(reviewed) == 1
        assert reviewed[0]["payload"] == expected["review_payload"]
        review_blob = json.dumps(reviewed)
        for forbidden in expected["forbidden_review_substrings"]:
            assert forbidden not in review_blob

        for event in fresh.audit():
            rendered = f"{event.record_id} {event.tenant_id} {event.action} {event.at} {event.detail}"
            for forbidden in expected["forbidden_audit_substrings"]:
                assert forbidden not in rendered, f"{forbidden!r} leaked into audit event"

    elif operation == "quarantine_invalid":
        template = copy.deepcopy(BASELINE_RECORDS[0])
        for idx, omitted_key in enumerate(control["omit_keys"]):
            bad = copy.deepcopy(template)
            bad["record_id"] = f"dl-synthetic-invalid-{idx}"
            bad.pop(omitted_key)
            with pytest.raises(dlq.DeadLetterError) as exc_info:
                store.quarantine(bad)
            assert exc_info.value.reason == expected["reason"]

    elif operation == "quarantine_negative_size_and_duplicate":
        audit_before = len(store.audit())
        bad_size = copy.deepcopy(BASELINE_RECORDS[0])
        bad_size["record_id"] = "dl-synthetic-neg-size"
        bad_size["payload_size"] = control["negative_payload_size"]
        with pytest.raises(dlq.DeadLetterError) as size_err:
            store.quarantine(bad_size)
        assert size_err.value.reason == expected["negative_size_reason"]

        dup = copy.deepcopy(BASELINE_RECORDS[0])
        dup["record_id"] = control["duplicate_record_id"]
        with pytest.raises(dlq.DeadLetterError) as dup_err:
            store.quarantine(dup)
        assert dup_err.value.reason == expected["duplicate_reason"]
        assert len(store.audit()) == audit_before

    else:
        pytest.fail(f"Unhandled negative control operation: {operation!r}")
