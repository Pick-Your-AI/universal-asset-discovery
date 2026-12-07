"""Offline contract tests for UAD-E16-WP14-T01-ST01 (#1241).

Exercises the five-phase deletion state machine (request_authentication,
scope_verification, purge, retry, final_acknowledgement) defined in
docs/security/deletion.md and tests/fixtures/security/deletion.json against the
parent T01 module (docs/security/e16_wp14_specify_subject_deletion_across_storage_and_back.py)
using Python 3.12+ stdlib + pytest only, 100% offline, synthetic fixtures only.
"""

from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
import re
import sys
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
PARENT_MODULE_PATH = (
    ROOT / "docs" / "security" / "e16_wp14_specify_subject_deletion_across_storage_and_back.py"
)
FIXTURE_PATH = ROOT / "tests" / "fixtures" / "security" / "deletion.json"
DOC_PATH = ROOT / "docs" / "security" / "deletion.md"
SECURITY_TESTS_FIXTURE = ROOT / "tests" / "fixtures" / "security" / "security-tests.json"


def _load_parent_t01():
    module_name = "e16_wp14_specify_subject_deletion_across_storage_and_back"
    if module_name in sys.modules:
        return sys.modules[module_name]
    spec = importlib.util.spec_from_file_location(module_name, PARENT_MODULE_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


MOD = _load_parent_t01()

DeletionError = MOD.DeletionError
DeletionErrorCode = MOD.DeletionErrorCode
DeletionPrincipal = MOD.DeletionPrincipal
DeletionRequest = MOD.DeletionRequest
DeletionState = MOD.DeletionState
SubjectDeletionStore = MOD.SubjectDeletionStore
parse_state_machine_from_doc = MOD.parse_state_machine_from_doc
verify_receipt_digest = MOD.verify_receipt_digest
verify_receipt_redaction = MOD.verify_receipt_redaction

FIXTURE: dict[str, Any] = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
ST01_CONTRACT: dict[str, Any] = FIXTURE["state_machine_contract"]
CASES: list[dict[str, Any]] = ST01_CONTRACT["cases"]
IDEMPOTENCY_SEQUENCES: list[dict[str, Any]] = ST01_CONTRACT["idempotency_sequences"]
NEGATIVE_CONTROLS: list[dict[str, Any]] = ST01_CONTRACT["negative_controls"]


def _doc() -> str:
    return DOC_PATH.read_text(encoding="utf-8")


def _new_store() -> Any:
    return SubjectDeletionStore(
        FIXTURE["initial_dataset"],
        evidence_retention_days=FIXTURE["evidence_retention_days"],
        max_purge_retries=FIXTURE["max_purge_retries"],
    )


def _make_principal(data: dict[str, Any]) -> Any:
    return DeletionPrincipal(
        actor_id=data["actor_id"],
        role=data["role"],
        tenant_id=data["tenant_id"],
        subject_id=data.get("subject_id"),
        authenticated=data.get("authenticated", True),
        step_up_verified=data.get("step_up_verified", True),
        operator_opt_in_signed=data.get("operator_opt_in_signed", False),
    )


def _make_request(data: dict[str, Any]) -> Any:
    return DeletionRequest(
        tenant_id=data["tenant_id"],
        scope_kind=data["scope_kind"],
        target_id=data["target_id"],
        idempotency_key=data["idempotency_key"],
        requested_at=data["requested_at"],
    )


def _assert_subject_data_unchanged(before: dict[str, Any], after: dict[str, Any], label: str) -> None:
    for key in (
        "user_data",
        "derived_views",
        "async_copies",
        "hardware_catalog",
        "software_catalog",
        "tombstones",
        "fences",
    ):
        assert before[key] == after[key], f"{label}: unexpected mutation in {key}"


def _assert_catalogs_unchanged(before: dict[str, Any], after: dict[str, Any], label: str) -> None:
    assert before["hardware_catalog"] == after["hardware_catalog"], f"{label}: hardware_catalog mutated"
    assert before["software_catalog"] == after["software_catalog"], f"{label}: software_catalog mutated"


# ---------------------------------------------------------------------------
# 1. Fixture sanity, phase structure, and doc synchronization
# ---------------------------------------------------------------------------

def test_st01_fixture_is_synthetic_and_redaction_clean() -> None:
    assert FIXTURE["synthetic_only"] is True
    assert FIXTURE["contains_real_pii_or_serials"] is False
    assert ST01_CONTRACT["issue_ref"] == "UAD-E16-WP14-T01-ST01"
    assert ST01_CONTRACT["synthetic_only"] is True
    assert "UAD-E16-WP14-T01-ST01" in FIXTURE["issue_refs"]

    sec_tests = json.loads(SECURITY_TESTS_FIXTURE.read_text(encoding="utf-8"))
    forbidden_keys = {
        str(k).lower()
        for k in sec_tests["controls"]["secret_redaction"]["forbidden_key_names"]
    }

    found_keys: set[str] = set()

    def _walk(node: object) -> None:
        if isinstance(node, dict):
            for k, v in node.items():
                found_keys.add(str(k).lower())
                _walk(v)
        elif isinstance(node, list):
            for item in node:
                _walk(item)

    _walk(FIXTURE)
    assert not (forbidden_keys & found_keys)


def test_st01_five_phases_match_doc_and_phase_order() -> None:
    doc_text = _doc()
    parsed = parse_state_machine_from_doc(doc_text)
    assert parsed == FIXTURE["state_machine_phases"]
    assert [row["phase"] for row in parsed] == ST01_CONTRACT["phase_order"]

    # Non-mutating phases vs mutating phases
    mutates_by_phase = {row["phase"]: row["mutates_subject_data"] for row in parsed}
    assert mutates_by_phase == {
        "request_authentication": False,
        "scope_verification": False,
        "purge": True,
        "retry": True,
        "final_acknowledgement": False,
    }


def test_doc_st01_section_and_local_links_resolve() -> None:
    doc_text = _doc()
    for required_phrase in (
        "UAD-E16-WP14-T01-ST01",
        "#1241",
        "request_authentication",
        "scope_verification",
        "final_acknowledgement",
        "REJECTED_AUTH",
        "REJECTED_SCOPE",
        "IDEMPOTENT_REPLAY",
        "FAILED_RETRY_EXHAUSTED",
        "tests/contracts/test_e16_wp14_st01_define_deletion_state_machine.py",
    ):
        assert required_phrase in doc_text, f"missing phrase in deletion.md: {required_phrase}"

    for match in re.finditer(r"\[[^\]]*\]\(([^)]+)\)", doc_text):
        target = match.group(1).strip()
        if target.startswith("http"):
            continue
        resolved = (DOC_PATH.parent / target.split("#", 1)[0]).resolve()
        assert resolved.exists(), f"broken local link in deletion.md: {target}"
        assert str(resolved).startswith(str(ROOT)), f"link escapes repo root: {target}"


# ---------------------------------------------------------------------------
# 2. All fixture transition cases (auth, scope, purge, retry, acknowledgement)
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("case", CASES, ids=[c["case_id"] for c in CASES])
def test_st01_state_machine_cases(case: dict[str, Any]) -> None:
    store = _new_store()
    before = store.snapshot_state()
    principal = _make_principal(case["principal"])
    request = _make_request(case["request"])
    transient_failures = case.get("transient_failures")
    expected = case["expected"]

    result = store.execute_deletion(
        principal,
        request,
        transient_failures=transient_failures,
    )
    after = store.snapshot_state()

    assert result.final_state.value == expected["final_state"], case["case_id"]
    assert list(result.state_history) == expected["state_history"], case["case_id"]

    if expected["error_code"] is None:
        assert result.error is None, case["case_id"]
    else:
        assert result.error is not None, case["case_id"]
        assert result.error.code.value == expected["error_code"], case["case_id"]
        sanitized = result.error.to_sanitized_dict()
        assert sanitized["code"] == expected["error_code"]
        assert sanitized["details"] == {}

    if expected["has_receipt"]:
        assert result.receipt is not None, case["case_id"]
        assert result.receipt["receipt_version"] == FIXTURE["receipt_version"]
        verify_receipt_digest(result.receipt)
        verify_receipt_redaction(
            result.receipt,
            sensitive_identifiers=[
                *store.all_sensitive_identifiers(),
                principal.actor_id,
                request.tenant_id,
                request.target_id or "",
            ],
        )
        if "retry_attempts_used" in expected:
            assert result.receipt["retry_attempts_used"] == expected["retry_attempts_used"]
    else:
        assert result.receipt is None, case["case_id"]

    _assert_catalogs_unchanged(before, after, case["case_id"])

    if not expected["mutates_subject_data"]:
        _assert_subject_data_unchanged(before, after, case["case_id"])
    else:
        assert result.final_state in (
            DeletionState.ACKNOWLEDGED,
            DeletionState.FAILED_RETRY_EXHAUSTED,
        )
        assert len(after["fences"]) > len(before["fences"])
        assert len(after["tombstones"]) > len(before["tombstones"])

    if expected["final_state"] in ("REJECTED_AUTH", "REJECTED_SCOPE", "FAILED_RETRY_EXHAUSTED"):
        denied_events = [
            ev for ev in store.audit_logs if ev.get("event_type") == "deletion.denied"
        ]
        assert len(denied_events) == 1, case["case_id"]
        assert denied_events[0]["phase"] == case["phase"]
        assert denied_events[0]["reason"] == expected["error_code"]
        assert not any(ev.get("event_type") == "deletion.completed" for ev in store.audit_logs)


# ---------------------------------------------------------------------------
# 3. Duplicate idempotency key sequences & cross-tenant isolation
# ---------------------------------------------------------------------------

@pytest.mark.parametrize(
    "seq",
    IDEMPOTENCY_SEQUENCES,
    ids=[s["case_id"] for s in IDEMPOTENCY_SEQUENCES],
)
def test_st01_idempotency_sequences(seq: dict[str, Any]) -> None:
    store = _new_store()

    def _admin_for_tenant(tenant_id: str) -> Any:
        return DeletionPrincipal(
            actor_id=f"synth-test-admin-{tenant_id[:8]}",
            role="tenant_admin",
            tenant_id=tenant_id,
            authenticated=True,
            step_up_verified=True,
        )

    init_req = _make_request(seq["initial_request"])
    init_res = store.execute_deletion(_admin_for_tenant(init_req.tenant_id), init_req)
    assert init_res.final_state == DeletionState.ACKNOWLEDGED, seq["case_id"]
    assert init_res.receipt is not None
    after_init = store.snapshot_state()
    completed_count_after_init = sum(
        1 for ev in store.audit_logs if ev.get("event_type") == "deletion.completed"
    )

    followup_req = _make_request(seq["followup_request"])
    followup_res = store.execute_deletion(_admin_for_tenant(followup_req.tenant_id), followup_req)
    after_followup = store.snapshot_state()
    exp = seq["expected_followup"]

    assert followup_res.final_state.value == exp["final_state"], seq["case_id"]
    assert list(followup_res.state_history) == exp["state_history"], seq["case_id"]
    assert followup_res.idempotent_replay is exp["idempotent_replay"], seq["case_id"]

    if exp["error_code"] is None:
        assert followup_res.error is None, seq["case_id"]
        assert followup_res.receipt is not None, seq["case_id"]
        verify_receipt_digest(followup_res.receipt)
    else:
        assert followup_res.error is not None, seq["case_id"]
        assert followup_res.error.code.value == exp["error_code"], seq["case_id"]
        assert followup_res.receipt is None, seq["case_id"]

    if exp["receipt_matches_initial"]:
        assert followup_res.receipt == init_res.receipt, seq["case_id"]
    elif followup_res.receipt is not None:
        assert followup_res.receipt != init_res.receipt, seq["case_id"]

    if not exp["mutates_after_initial"]:
        _assert_subject_data_unchanged(after_init, after_followup, seq["case_id"])
        completed_count_after_followup = sum(
            1 for ev in store.audit_logs if ev.get("event_type") == "deletion.completed"
        )
        assert completed_count_after_followup == completed_count_after_init
    else:
        # Distinct tenant deletion mutated beta without touching alpha or catalogs.
        _assert_catalogs_unchanged(after_init, after_followup, seq["case_id"])
        assert len(after_followup["tombstones"]) > len(after_init["tombstones"])


# ---------------------------------------------------------------------------
# 4. Negative controls (ordering, zero-mutation guarantees, fail-closed ack)
# ---------------------------------------------------------------------------

def test_st01_negative_controls_all_present() -> None:
    expected_ids = {
        "nc_auth_precedes_scope_verification",
        "nc_rejected_requests_emit_zero_fences_tombstones_or_deletes",
        "nc_retry_exhaustion_does_not_cache_idempotency_or_ack",
        "nc_receipt_redaction_and_digest_gates_fail_closed",
    }
    assert {nc["control_id"] for nc in NEGATIVE_CONTROLS} == expected_ids


def test_nc_auth_precedes_scope_verification() -> None:
    store = _new_store()
    before = store.snapshot_state()

    # Deliberately invalid scope, fictional tenant, non-UTC timestamp, AND empty idempotency key,
    # paired with an unauthenticated principal: Phase 1 (request_authentication) must reject first.
    res = store.execute_deletion(
        DeletionPrincipal(
            actor_id="synth-test-unauth",
            role="collector_service",
            tenant_id=FIXTURE["tenants"]["fictional_gamma"],
            authenticated=False,
            step_up_verified=False,
        ),
        DeletionRequest(
            tenant_id=FIXTURE["tenants"]["alpha"],
            scope_kind="invalid_scope",
            target_id="invalid-target",
            idempotency_key="",
            requested_at="not-a-timestamp",
        ),
    )

    assert res.final_state == DeletionState.REJECTED_AUTH
    assert res.state_history == ("RECEIVED", "REJECTED_AUTH")
    assert res.error is not None and res.error.code == DeletionErrorCode.UNAUTHENTICATED
    assert res.receipt is None
    _assert_subject_data_unchanged(before, store.snapshot_state(), "nc_auth_precedes_scope")


def test_nc_rejected_requests_emit_zero_fences_tombstones_or_deletes() -> None:
    store = _new_store()
    before = store.snapshot_state()

    # Fictional tenant mismatch from parent scenarios block
    sc = FIXTURE["scenarios"]["fictional_tenant_mismatch"]
    res = store.execute_deletion(
        DeletionPrincipal(
            actor_id="synth-test-fictional-admin",
            role="tenant_admin",
            tenant_id=sc["principal_tenant_id"],
            authenticated=True,
            step_up_verified=True,
        ),
        DeletionRequest(
            tenant_id=sc["request_tenant_id"],
            scope_kind=sc["scope_kind"],
            target_id=sc["target_id"],
            idempotency_key=sc["idempotency_key"],
            requested_at=sc["requested_at"],
        ),
    )

    assert res.final_state == DeletionState.REJECTED_SCOPE
    assert res.error is not None and res.error.code.value == sc["expected_error"]
    assert res.receipt is None
    _assert_subject_data_unchanged(before, store.snapshot_state(), "nc_zero_fences_tombstones")
    assert store.fences == []
    assert store.tombstones == []


def test_nc_retry_exhaustion_does_not_cache_idempotency_or_ack() -> None:
    store = _new_store()
    principal = DeletionPrincipal(
        actor_id="synth-test-admin-alpha",
        role="tenant_admin",
        tenant_id=FIXTURE["tenants"]["alpha"],
        authenticated=True,
        step_up_verified=True,
    )
    req = DeletionRequest(
        tenant_id=FIXTURE["tenants"]["alpha"],
        scope_kind="device",
        target_id=FIXTURE["devices"]["alpha_dev_1"],
        idempotency_key="idem-test-st01-retry-recovery-01",
        requested_at="2026-06-01T12:20:00Z",
    )

    failed = store.execute_deletion(
        principal,
        req,
        transient_failures={"async_copies.export_staging": 4},
    )
    assert failed.final_state == DeletionState.FAILED_RETRY_EXHAUSTED
    assert failed.receipt is None
    assert failed.error is not None and failed.error.code == DeletionErrorCode.RETRY_EXHAUSTED
    assert not any(ev.get("event_type") == "deletion.completed" for ev in store.audit_logs)
    # export_staging still holds alpha_dev_1 because purge failed on that store
    assert len(store.async_copies["export_staging"]) == 1

    # Because FAILED_RETRY_EXHAUSTED did not populate idempotency cache, re-invoking with the
    # same key once the transient dependency recovers completes ACKNOWLEDGED (not IDEMPOTENT_REPLAY).
    recovered = store.execute_deletion(principal, req)
    assert recovered.final_state == DeletionState.ACKNOWLEDGED
    assert recovered.idempotent_replay is False
    assert recovered.receipt is not None
    assert store.async_copies["export_staging"] == []
    verify_receipt_digest(recovered.receipt)

    # Now a subsequent replay DOES return IDEMPOTENT_REPLAY with the cached receipt.
    replayed = store.execute_deletion(principal, req)
    assert replayed.final_state == DeletionState.IDEMPOTENT_REPLAY
    assert replayed.idempotent_replay is True
    assert replayed.receipt == recovered.receipt


def test_nc_receipt_redaction_and_digest_gates_fail_closed() -> None:
    store = _new_store()
    res = store.execute_deletion(
        DeletionPrincipal(
            actor_id="synth-test-admin-alpha",
            role="tenant_admin",
            tenant_id=FIXTURE["tenants"]["alpha"],
            authenticated=True,
            step_up_verified=True,
        ),
        DeletionRequest(
            tenant_id=FIXTURE["tenants"]["alpha"],
            scope_kind="device",
            target_id=FIXTURE["devices"]["alpha_dev_1"],
            idempotency_key="idem-test-st01-ack-gate-01",
            requested_at="2026-06-01T12:25:00Z",
        ),
    )
    assert res.final_state == DeletionState.ACKNOWLEDGED
    assert res.receipt is not None

    # 1) Adding a forbidden key must fail redaction check.
    with_forbidden_key = copy.deepcopy(res.receipt)
    with_forbidden_key["subject_id"] = FIXTURE["subjects"]["alpha_user_1"]
    with pytest.raises(DeletionError) as red_key_exc:
        verify_receipt_redaction(
            with_forbidden_key,
            sensitive_identifiers=[FIXTURE["subjects"]["alpha_user_1"]],
        )
    assert red_key_exc.value.code == DeletionErrorCode.RECEIPT_REDACTION_VIOLATION

    # 2) Embedding a raw identifier under a benign key must also fail redaction check.
    with_raw_ident = copy.deepcopy(res.receipt)
    with_raw_ident["opaque_note"] = f"leaked-{FIXTURE['devices']['alpha_dev_1']}"
    with pytest.raises(DeletionError) as red_val_exc:
        verify_receipt_redaction(
            with_raw_ident,
            sensitive_identifiers=[FIXTURE["devices"]["alpha_dev_1"]],
        )
    assert red_val_exc.value.code == DeletionErrorCode.RECEIPT_REDACTION_VIOLATION

    # 3) Tampering with any field invalidates receipt_digest.
    tampered = copy.deepcopy(res.receipt)
    tampered["tombstone_count"] = int(tampered["tombstone_count"]) + 1
    with pytest.raises(DeletionError) as digest_exc:
        verify_receipt_digest(tampered)
    assert digest_exc.value.code == DeletionErrorCode.RECEIPT_DIGEST_MISMATCH
