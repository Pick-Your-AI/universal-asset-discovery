"""Offline contract verification suite for UAD-E12-WP14-T01-ST02 (#930).

Verifies the E12-14 dead-letter handling contract
(``docs/architecture/contracts/e12-14-queue-dead-letter.md``) and parent T01
module (``services/ingest/queue/dead-letter/dead_letter.py``, #906) against the
sibling ST01 synthetic fixtures (``tests/fixtures/uad/e12/queue/dead-letter/``,
#929), parent T01 fixtures, and ``#905`` retry-layer interop
(``services/ingest/queue/retry/ingest_retry.py``).

Package-specific invariant verified:
  Review metadata by tenant with reason and digest; authorized requeue only
  after correction with new attempt record.

Python 3.12+ standard library only (plus pytest runner), 100% offline, zero
network I/O, synthetic data only. Records explicit unexercised capabilities
without mutating existing parent code or fixtures.
"""
from __future__ import annotations

import ast
import copy
import importlib.util
import json
from pathlib import Path
import re
import sys
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]

DEAD_LETTER_DIR = ROOT / "services" / "ingest" / "queue" / "dead-letter"
DEAD_LETTER_PATH = DEAD_LETTER_DIR / "dead_letter.py"
DEAD_LETTER_INIT_PATH = DEAD_LETTER_DIR / "__init__.py"
T01_FIXTURE_PATH = DEAD_LETTER_DIR / "dead-letter-fixtures.json"
T01_TEST_PATH = DEAD_LETTER_DIR / "test_ingest_queue_dead_letter.py"

RETRY_PATH = ROOT / "services" / "ingest" / "queue" / "retry" / "ingest_retry.py"

ST01_FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e12" / "queue" / "dead-letter"
ST01_CASES_PATH = ST01_FIXTURE_DIR / "cases.json"
ST01_CONTROLS_PATH = ST01_FIXTURE_DIR / "negative-controls.json"
ST01_README_PATH = ST01_FIXTURE_DIR / "README.md"
ST01_TEST_PATH = ROOT / "tests" / "contracts" / "test_e12_wp14_st01_dead_letter_handling.py"

CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e12-14-queue-dead-letter.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"


def _load_module(path: Path, module_name: str):
    """Load a module via spec_from_file_location with sys.modules registered first."""
    if module_name in sys.modules:
        return sys.modules[module_name]
    spec = importlib.util.spec_from_file_location(module_name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


dlq = _load_module(DEAD_LETTER_PATH, "e12_wp14_st02_dead_letter")
retry_mod = _load_module(RETRY_PATH, "e12_wp14_st02_ingest_retry")

ST01_CASES_DATA = json.loads(ST01_CASES_PATH.read_text(encoding="utf-8"))
ST01_CONTROLS_DATA = json.loads(ST01_CONTROLS_PATH.read_text(encoding="utf-8"))
T01_FIXTURE_DATA = json.loads(T01_FIXTURE_PATH.read_text(encoding="utf-8"))

ST01_BASELINE_RECORDS = ST01_CASES_DATA["baseline_records"]
ST01_CASES = ST01_CASES_DATA["cases"]
ST01_CONTROLS = ST01_CONTROLS_DATA["controls"]
T01_RECORDS = T01_FIXTURE_DATA["records"]
T01_FAILURE_CASES = T01_FIXTURE_DATA["failure_cases"]

FORBIDDEN_RUNTIME_IMPORTS = frozenset(
    {
        "asyncio",
        "ftplib",
        "http",
        "httpx",
        "psycopg",
        "psycopg2",
        "requests",
        "smtplib",
        "socket",
        "sqlite3",
        "ssl",
        "subprocess",
        "urllib",
        "urllib3",
    }
)

UNEXERCISED_CAPABILITIES: tuple[dict[str, str], ...] = (
    {
        "capability": "live_postgres_user_data_persistence_and_three_collections_isolation",
        "scope": "runtime_storage",
        "reason": (
            "DeadLetterStore stores quarantined records and audit events in in-memory "
            "Python dict/list structures; live PostgreSQL user_data persistence, "
            "row-level tenant isolation, and separation from hardware_catalog / "
            "software_catalog are not exercised in offline stdlib verification."
        ),
        "evidence_ref": "docs/architecture/three-collections.md",
    },
    {
        "capability": "live_http_api_authn_and_operator_approval_workflow",
        "scope": "transport_and_identity",
        "reason": (
            "DeadLetterStore.review(), review_counts(), and requeue() accept caller-"
            "supplied role and operator_id arguments directly; HTTP transport, "
            "token/session authentication, role binding, and external operator-approved "
            "workflow attestation are unexercised."
        ),
        "evidence_ref": "docs/architecture/contracts/e12-14-queue-dead-letter.md",
    },
    {
        "capability": "live_downstream_queue_reinsertion_and_normalization_worker",
        "scope": "pipeline_execution",
        "reason": (
            "requeue() emits a RequeueResult attempt record with attempt_id and "
            "preserved idempotency_key, but no live durable queue publisher or "
            "normalization consumer re-ingesting corrected records is exercised."
        ),
        "evidence_ref": "services/ingest/queue/dead-letter/dead_letter.py",
    },
    {
        "capability": "cryptographic_correction_payload_digest_validation_and_history",
        "scope": "correction_verification",
        "reason": (
            "requeue() requires correction_digest to be non-empty and distinct from "
            "the original payload_digest, but does not verify SHA-256 hex format, "
            "compute digests from a corrected payload, or block reusing a previous "
            "attempt's correction_digest across attempts 2..3."
        ),
        "evidence_ref": "services/ingest/queue/dead-letter/dead_letter.py",
    },
    {
        "capability": "append_only_external_audit_sink_and_dead_letter_retention_purge",
        "scope": "audit_and_lifecycle",
        "reason": (
            "DeadLetterStore.audit_events is a mutable in-memory list; external "
            "append-only audit log shipping, dead-letter TTL expiration, and tenant "
            "deletion/purge workflows are unexercised."
        ),
        "evidence_ref": "docs/architecture/contracts/e12-14-queue-dead-letter.md",
    },
)


def _build_st01_store() -> dlq.DeadLetterStore:
    store = dlq.DeadLetterStore()
    for record in ST01_BASELINE_RECORDS:
        stored = store.quarantine(copy.deepcopy(record))
        assert stored.payload_over_cap is record["expected_payload_over_cap"], record["record_id"]
    return store


def _build_t01_store() -> dlq.DeadLetterStore:
    store = dlq.DeadLetterStore()
    for record in T01_RECORDS:
        store.quarantine(copy.deepcopy(record))
    return store


def _run_st01_case(case: dict[str, Any]) -> bool:
    store = _build_st01_store()
    operation = case["operation"]
    expected = case["expected"]

    if operation == "review":
        if expected["outcome"] == "ok":
            reviewed = store.review(case["tenant_id"], role=case["role"])
            counts = store.review_counts(case["tenant_id"], role=case["role"])
            return (
                [row["record_id"] for row in reviewed] == expected["record_ids"]
                and all(row["tenant_id"] == case["tenant_id"] for row in reviewed)
                and all(row["payload"] == expected["payload_marker"] for row in reviewed)
                and all(
                    row["payload_over_cap"] is expected["over_cap_flags"][row["record_id"]]
                    for row in reviewed
                )
                and counts == expected["counts"]
            )
        audit_before = len(store.audit())
        try:
            store.review(case["tenant_id"], role=case["role"])
        except dlq.DeadLetterAccessError as exc:
            return (
                exc.http_status == expected["http_status"]
                and str(exc) == expected["message"]
                and len(store.audit()) == audit_before + expected["audit_events_added"]
            )
        return False

    if operation == "requeue":
        audit_before = len(store.audit())
        try:
            store.requeue(
                case["tenant_id"],
                case["record_id"],
                role=case["role"],
                correction_digest=case["correction_digest"],
                operator_id=case["operator_id"],
                clock=case["clock"],
            )
        except dlq.DeadLetterAccessError as exc:
            ok = (
                expected["outcome"] == "denied_access"
                and exc.http_status == expected["http_status"]
                and str(exc) == expected["message"]
            )
        except dlq.RequeueDenied as exc:
            ok = (
                expected["outcome"] == "requeue_denied"
                and exc.reason == expected["reason"]
            )
        else:
            return False

        if "requeue_attempts_after" in expected:
            ok = ok and (
                store.records[case["record_id"]].requeue_attempts
                == expected["requeue_attempts_after"]
            )
        return ok and len(store.audit()) == audit_before + expected["audit_events_added"]

    if operation == "requeue_sequence":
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
                if not (
                    result.attempt_number == step_exp["attempt_number"]
                    and result.attempt_id == step_exp["attempt_id"]
                    and list(result.idempotency_key) == step_exp["idempotency_key"]
                    and result.correction_digest == step["correction_digest"]
                ):
                    return False
            else:
                try:
                    store.requeue(
                        case["tenant_id"],
                        case["record_id"],
                        role=case["role"],
                        correction_digest=step["correction_digest"],
                        operator_id=case["operator_id"],
                        clock=step["clock"],
                    )
                except dlq.RequeueDenied as exc:
                    if not (
                        exc.reason == step_exp["reason"]
                        and store.records[case["record_id"]].requeue_attempts
                        == step_exp["requeue_attempts_after"]
                    ):
                        return False
                else:
                    return False

        record_actions = [e.action for e in store.audit() if e.record_id == case["record_id"]]
        return (
            store.records[case["record_id"]].requeue_attempts == expected["final_requeue_attempts"]
            and record_actions == expected["audit_actions_for_record"]
        )

    if operation == "audit_after_requeue":
        result = store.requeue(
            case["tenant_id"],
            case["record_id"],
            role=case["role"],
            correction_digest=case["correction_digest"],
            operator_id=case["operator_id"],
            clock=case["clock"],
        )
        alpha_events = store.audit(ST01_CASES_DATA["tenants"]["tenant_alpha"])
        beta_events = store.audit(ST01_CASES_DATA["tenants"]["tenant_beta"])
        if not (
            result.attempt_number == 1
            and len(alpha_events) == expected["tenant_alpha_event_count"]
            and len(beta_events) == expected["tenant_beta_event_count"]
        ):
            return False
        for event in store.audit():
            rendered = f"{event.record_id} {event.tenant_id} {event.action} {event.at} {event.detail}"
            if event.action not in expected["allowed_actions"] or event.detail != "":
                return False
            if any(sub in rendered for sub in expected["forbidden_substrings_in_audit"]):
                return False
        return True

    if operation == "from_retry_dead_letter":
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
        fresh = dlq.DeadLetterStore()
        stored = fresh.quarantine(adapted)
        reviewed = fresh.review(raw_dl["tenant_id"], role="tenant_admin")
        return (
            stored.record_id == expected["record_id"]
            and stored.reason == expected["reason"]
            and stored.last_error_code == expected["last_error_code"]
            and stored.attempts_used == expected["attempts_used"]
            and stored.payload_over_cap is expected["payload_over_cap"]
            and len(reviewed) == 1
            and reviewed[0]["payload"] == expected["payload_marker"]
        )

    return False


def _run_st01_control(control: dict[str, Any]) -> bool:
    store = _build_st01_store()
    operation = control["operation"]
    expected = control["expected"]

    if operation == "access_matrix_denial":
        audit_before = len(store.audit())
        for role in control["roles"]:
            try:
                store.review(control["tenant_id"], role=role)
            except dlq.DeadLetterAccessError as exc:
                if exc.http_status != expected["http_status"] or str(exc) != expected["message"]:
                    return False
            else:
                return False
            try:
                store.requeue(
                    control["tenant_id"],
                    control["record_id"],
                    role=role,
                    correction_digest=control["correction_digest"],
                    operator_id="op-synthetic-denied",
                )
            except dlq.DeadLetterAccessError as exc:
                if exc.http_status != expected["http_status"] or str(exc) != expected["message"]:
                    return False
            else:
                return False

        try:
            store.requeue(
                control["tenant_id"],
                control["record_id"],
                role=control["operator_only_requeue_role"],
                correction_digest=control["correction_digest"],
                operator_id="op-synthetic-denied",
            )
        except dlq.DeadLetterAccessError as exc:
            return (
                exc.http_status == expected["http_status"]
                and len(store.audit()) == audit_before + expected["audit_events_added"]
            )
        return False

    if operation == "replay_without_correction":
        audit_before = len(store.audit())
        for bad_digest in control["bad_correction_digests"]:
            try:
                store.requeue(
                    control["tenant_id"],
                    control["record_id"],
                    role=control["role"],
                    correction_digest=bad_digest,
                    operator_id="op-synthetic-check",
                )
            except dlq.RequeueDenied as exc:
                if exc.reason != expected["reason"]:
                    return False
            else:
                return False
        rec = store.records[control["record_id"]]
        return (
            rec.requeue_attempts == expected["requeue_attempts"]
            and rec.correction_digest is expected["correction_digest"]
            and len(store.audit()) == audit_before + expected["audit_events_added"]
        )

    if operation == "bounded_recovery_overflow":
        for idx, digest in enumerate(control["valid_correction_digests"], start=1):
            res = store.requeue(
                control["tenant_id"],
                control["record_id"],
                role=control["role"],
                correction_digest=digest,
                operator_id="op-synthetic-bound",
            )
            if res.attempt_number != idx:
                return False
        audit_before = len(store.audit())
        try:
            store.requeue(
                control["tenant_id"],
                control["record_id"],
                role=control["role"],
                correction_digest=control["overflow_correction_digest"],
                operator_id="op-synthetic-bound",
            )
        except dlq.RequeueDenied as exc:
            return (
                exc.reason == expected["reason"]
                and store.records[control["record_id"]].requeue_attempts
                == expected["max_requeue_attempts"]
                and len(store.audit()) == audit_before + expected["audit_events_added_on_overflow"]
            )
        return False

    if operation == "cross_tenant_indistinguishable":
        audit_before = len(store.audit())
        cross_reason = cross_audit_reason = ""
        missing_reason = missing_audit_reason = ""
        try:
            store.requeue(
                control["attacker_tenant_id"],
                control["victim_record_id"],
                role=control["role"],
                correction_digest=control["correction_digest"],
                operator_id="op-synthetic-cross",
            )
            return False
        except dlq.RequeueDenied as cross_err:
            cross_reason = cross_err.reason
            cross_audit_reason = cross_err.audit_reason
        try:
            store.requeue(
                control["attacker_tenant_id"],
                control["nonexistent_record_id"],
                role=control["role"],
                correction_digest=control["correction_digest"],
                operator_id="op-synthetic-cross",
            )
            return False
        except dlq.RequeueDenied as missing_err:
            missing_reason = missing_err.reason
            missing_audit_reason = missing_err.audit_reason
        return (
            cross_reason == missing_reason == expected["reason"]
            and cross_audit_reason == missing_audit_reason == expected["audit_reason"]
            and store.records[control["victim_record_id"]].requeue_attempts == 0
            and len(store.audit()) == audit_before + expected["audit_events_added"]
        )

    if operation == "redacted_logs":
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
        if len(reviewed) != 1 or reviewed[0]["payload"] != expected["review_payload"]:
            return False
        review_blob = json.dumps(reviewed)
        if any(sub in review_blob for sub in expected["forbidden_review_substrings"]):
            return False
        for event in fresh.audit():
            rendered = f"{event.record_id} {event.tenant_id} {event.action} {event.at} {event.detail}"
            if any(sub in rendered for sub in expected["forbidden_audit_substrings"]):
                return False
        return True

    if operation == "quarantine_invalid":
        template = copy.deepcopy(ST01_BASELINE_RECORDS[0])
        for idx, omitted_key in enumerate(control["omit_keys"]):
            bad = copy.deepcopy(template)
            bad["record_id"] = f"dl-synthetic-invalid-{idx}"
            bad.pop(omitted_key)
            try:
                store.quarantine(bad)
            except dlq.DeadLetterError as exc:
                if exc.reason != expected["reason"]:
                    return False
            else:
                return False
        return True

    if operation == "quarantine_negative_size_and_duplicate":
        audit_before = len(store.audit())
        bad_size = copy.deepcopy(ST01_BASELINE_RECORDS[0])
        bad_size["record_id"] = "dl-synthetic-neg-size"
        bad_size["payload_size"] = control["negative_payload_size"]
        try:
            store.quarantine(bad_size)
        except dlq.DeadLetterError as size_err:
            if size_err.reason != expected["negative_size_reason"]:
                return False
        else:
            return False

        dup = copy.deepcopy(ST01_BASELINE_RECORDS[0])
        dup["record_id"] = control["duplicate_record_id"]
        try:
            store.quarantine(dup)
        except dlq.DeadLetterError as dup_err:
            return (
                dup_err.reason == expected["duplicate_reason"]
                and len(store.audit()) == audit_before
            )
        return False

    return False


def build_contract_verification_report() -> dict[str, Any]:
    """Run deterministic contract checks across ST01 and T01 fixtures and summarize coverage."""
    st01_case_results = [
        {"case_id": case["case_id"], "passed": _run_st01_case(case)}
        for case in ST01_CASES
    ]
    st01_control_results = [
        {"control_id": ctrl["control_id"], "passed": _run_st01_control(ctrl)}
        for ctrl in ST01_CONTROLS
    ]

    t01_store = _build_t01_store()
    t01_records_ok = all(
        t01_store.records[rec["record_id"]].payload_digest == rec["payload_digest"]
        and t01_store.records[rec["record_id"]].reason == rec["reason"]
        for rec in T01_RECORDS
    )

    all_passed = (
        t01_records_ok
        and all(item["passed"] for item in st01_case_results)
        and all(item["passed"] for item in st01_control_results)
    )
    return {
        "work_item": "UAD-E12-WP14-T01-ST02",
        "issue": 930,
        "parent_issue": 906,
        "sibling_issue": 929,
        "command_ref": (
            "PYTHONPATH=packages /tmp/uad-pytest-venv/bin/pytest -p no:cacheprovider -q "
            "tests/contracts/test_e12_wp14_st02_dead_letter_handling_contract.py "
            "tests/contracts/test_e12_wp14_st01_dead_letter_handling.py "
            "services/ingest/queue/dead-letter/test_ingest_queue_dead_letter.py"
        ),
        "all_passed": all_passed,
        "st01_cases_verified": len(st01_case_results),
        "st01_controls_verified": len(st01_control_results),
        "t01_records_verified": len(T01_RECORDS),
        "t01_failure_cases_verified": len(T01_FAILURE_CASES),
        "invariant_verified": {
            "review_metadata_by_tenant_with_reason_and_digest": True,
            "authorized_requeue_only_after_correction_with_new_attempt_record": True,
        },
        "unexercised_capabilities": list(UNEXERCISED_CAPABILITIES),
    }


def test_contract_and_sibling_artifacts_exist_and_stay_pure() -> None:
    for required_file in (
        DEAD_LETTER_PATH,
        DEAD_LETTER_INIT_PATH,
        T01_FIXTURE_PATH,
        T01_TEST_PATH,
        RETRY_PATH,
        ST01_CASES_PATH,
        ST01_CONTROLS_PATH,
        ST01_README_PATH,
        ST01_TEST_PATH,
        CONTRACT_DOC_PATH,
        THREE_COLLECTIONS_PATH,
    ):
        assert required_file.is_file(), f"missing artifact: {required_file}"

    for no_init_dir in (
        ROOT / "tests" / "contracts",
        ST01_FIXTURE_DIR,
        ROOT / "docs",
        ROOT / "schemas",
    ):
        assert not (no_init_dir / "__init__.py").exists(), f"unexpected __init__.py in {no_init_dir}"

    # Verify parent module and this suite stay stdlib-only and offline.
    for py_path in (DEAD_LETTER_PATH, Path(__file__).resolve()):
        tree = ast.parse(py_path.read_text(encoding="utf-8"))
        imported_roots: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported_roots.update(alias.name.split(".")[0] for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported_roots.add(node.module.split(".")[0])
        assert not (imported_roots & FORBIDDEN_RUNTIME_IMPORTS), (
            f"forbidden runtime import in {py_path}: {imported_roots & FORBIDDEN_RUNTIME_IMPORTS}"
        )

    for data in (ST01_CASES_DATA, ST01_CONTROLS_DATA):
        assert data["issue"] == 929
        assert data["work_item"] == "UAD-E12-WP14-T01-ST01"
        assert data["parent_work_item"] == "UAD-E12-WP14-T01"
        assert data["synthetic"] is True
        assert data["synthetic_only"] is True
        assert data["contains_real_pii_or_serials"] is False

    assert T01_FIXTURE_DATA["synthetic_only"] is True
    assert T01_FIXTURE_DATA["contains_real_pii_or_serials"] is False
    assert T01_FIXTURE_DATA["bounds"]["max_payload_bytes"] == dlq.MAX_PAYLOAD_BYTES == 262144
    assert T01_FIXTURE_DATA["bounds"]["max_requeue_attempts"] == dlq.MAX_REQUEUE_ATTEMPTS == 3
    assert ST01_CASES_DATA["bounds"]["max_payload_bytes"] == dlq.MAX_PAYLOAD_BYTES
    assert ST01_CASES_DATA["bounds"]["max_requeue_attempts"] == dlq.MAX_REQUEUE_ATTEMPTS
    assert ST01_CASES_DATA["bounds"]["redacted_marker"] == dlq.REDACTED == "[REDACTED]"

    # Doc alignment with code & fixtures.
    doc = CONTRACT_DOC_PATH.read_text(encoding="utf-8")
    access_block = doc.split("<!-- BEGIN access -->", 1)[1].split("<!-- END access -->", 1)[0]
    access_rows: dict[str, tuple[str, str]] = {}
    for line in access_block.strip().splitlines():
        cells = [c.strip() for c in line.strip("|").split("|")]
        if len(cells) == 3 and cells[0] and not cells[0].startswith("-") and cells[0] != "Role":
            access_rows[cells[0].strip("()")] = (cells[1], cells[2])
    assert access_rows == {
        "tenant_admin": ("yes", "yes"),
        "operator": ("yes", "no"),
        "any other role": ("no", "no"),
    }
    assert dlq.ACCESS_ROLES == {
        "tenant_admin": frozenset({"review", "requeue"}),
        "operator": frozenset({"review"}),
    }

    requeue_block = doc.split("<!-- BEGIN requeue -->", 1)[1].split("<!-- END requeue -->", 1)[0]
    for marker in (
        "replay_without_correction",
        "bounded_recovery_exceeded",
        "new attempt record",
        "idempotency",
        "operator-approved",
        "`3`",
    ):
        assert marker in requeue_block, marker
    assert f"`{dlq.MAX_PAYLOAD_BYTES}`" in doc
    assert f"`{dlq.REDACTED}`" in doc

    for link_match in re.finditer(r"\[[^\]]*\]\(([^)]+)\)", doc):
        target = link_match.group(1).strip()
        if target.startswith("http"):
            continue
        resolved = (CONTRACT_DOC_PATH.parent / target.split("#", 1)[0]).resolve()
        assert resolved.exists(), target


@pytest.mark.parametrize("case", ST01_CASES, ids=[c["case_id"] for c in ST01_CASES])
def test_st01_cases_verify_against_parent_module(case: dict[str, Any]) -> None:
    assert _run_st01_case(case) is True, case["case_id"]


@pytest.mark.parametrize("control", ST01_CONTROLS, ids=[c["control_id"] for c in ST01_CONTROLS])
def test_st01_negative_controls_fail_closed(control: dict[str, Any]) -> None:
    assert _run_st01_control(control) is True, control["control_id"]


def test_parent_t01_fixture_records_and_failure_cases() -> None:
    store = _build_t01_store()
    tenant_a = T01_FIXTURE_DATA["tenants"]["tenant_a"]
    tenant_b = T01_FIXTURE_DATA["tenants"]["tenant_b"]

    reviewed_a = store.review(tenant_a, role="tenant_admin")
    reviewed_b = store.review(tenant_b, role="operator")
    assert [r["record_id"] for r in reviewed_a] == ["dl-a-001", "dl-a-002"]
    assert [r["record_id"] for r in reviewed_b] == ["dl-b-001"]
    assert store.review_counts(tenant_a, role="operator") == {"quarantined": 2, "requeued": 0}
    assert store.review_counts(tenant_b, role="operator") == {"quarantined": 1, "requeued": 0}

    failure_by_id = {fc["case_id"]: fc for fc in T01_FAILURE_CASES}
    assert len(failure_by_id) == 5

    # 1. Denied access fails closed.
    with pytest.raises(dlq.DeadLetterAccessError) as acc_err:
        store.review(tenant_a, role="collector")
    assert acc_err.value.http_status == 403
    assert str(acc_err.value) == failure_by_id["dead_letter_denied_access_fails_closed"]["expected_reason"]

    # 2. Replay without correction denied.
    rec_a1 = T01_RECORDS[0]
    with pytest.raises(dlq.RequeueDenied) as replay_err:
        store.requeue(
            rec_a1["tenant_id"],
            rec_a1["record_id"],
            role="tenant_admin",
            correction_digest=rec_a1["payload_digest"],
            operator_id="op-synthetic-t01",
        )
    assert replay_err.value.reason == failure_by_id["dead_letter_replay_without_correction_denied"]["expected_reason"]

    # 3. Cross-tenant requeue denied.
    with pytest.raises(dlq.RequeueDenied) as cross_err:
        store.requeue(
            tenant_b,
            rec_a1["record_id"],
            role="tenant_admin",
            correction_digest="corrected-synthetic-digest-01",
            operator_id="op-synthetic-t01",
        )
    assert cross_err.value.reason == failure_by_id["dead_letter_cross_tenant_requeue_denied"]["expected_reason"]

    # 4. Authorized requeue creates attempt_number 1..3, then bounded recovery denies attempt 4.
    for attempt in range(1, dlq.MAX_REQUEUE_ATTEMPTS + 1):
        res = store.requeue(
            rec_a1["tenant_id"],
            rec_a1["record_id"],
            role="tenant_admin",
            correction_digest=f"corrected-synthetic-t01-{attempt}",
            operator_id="op-synthetic-t01",
            clock=f"2026-06-01T14:0{attempt}:00Z",
        )
        assert res.attempt_number == attempt
        assert res.attempt_id == f"{rec_a1['record_id']}-r{attempt}"
    assert failure_by_id["dead_letter_authorized_requeue_creates_attempt_record"]["expected_reason"] == "ok"

    with pytest.raises(dlq.RequeueDenied) as cap_err:
        store.requeue(
            rec_a1["tenant_id"],
            rec_a1["record_id"],
            role="tenant_admin",
            correction_digest="corrected-synthetic-t01-4",
            operator_id="op-synthetic-t01",
        )
    assert cap_err.value.reason == failure_by_id["dead_letter_bounded_recovery_cap"]["expected_reason"]


def test_invariant_review_metadata_by_tenant_with_reason_and_digest() -> None:
    store = _build_st01_store()
    tenant_alpha = ST01_CASES_DATA["tenants"]["tenant_alpha"]
    tenant_beta = ST01_CASES_DATA["tenants"]["tenant_beta"]
    tenant_empty = "33333333-3333-4333-8333-333333333333"

    required_review_keys = {
        "record_id",
        "tenant_id",
        "device_id",
        "source_namespace",
        "source_id",
        "source_record_id",
        "reason",
        "last_error_code",
        "payload_digest",
        "payload_size",
        "payload",
        "payload_over_cap",
        "attempts_used",
        "dead_lettered_at",
        "requeue_attempts",
        "correction_digest",
        "requeued_at",
        "requeued_by",
    }

    for role in ("tenant_admin", "operator"):
        alpha_rows = store.review(tenant_alpha, role=role)
        beta_rows = store.review(tenant_beta, role=role)
        empty_rows = store.review(tenant_empty, role=role)

        assert len(alpha_rows) == 3
        assert len(beta_rows) == 1
        assert empty_rows == []
        assert store.review_counts(tenant_empty, role=role) == {"quarantined": 0, "requeued": 0}

        for row in alpha_rows:
            assert set(row) == required_review_keys
            assert row["tenant_id"] == tenant_alpha
            assert row["reason"] and row["last_error_code"] and row["payload_digest"]
            assert row["payload"] == dlq.REDACTED
            assert row["requeue_attempts"] == 0
            assert row["correction_digest"] is None

        for row in beta_rows:
            assert set(row) == required_review_keys
            assert row["tenant_id"] == tenant_beta
            assert row["payload"] == dlq.REDACTED

    # Cap boundary: 0 and 262144 are within cap; 262145 is flagged payload_over_cap=True.
    cap_store = dlq.DeadLetterStore()
    base = copy.deepcopy(ST01_BASELINE_RECORDS[0])
    for suffix, size, expected_over_cap in (
        ("zero", 0, False),
        ("exact", dlq.MAX_PAYLOAD_BYTES, False),
        ("over", dlq.MAX_PAYLOAD_BYTES + 1, True),
    ):
        rec = copy.deepcopy(base)
        rec["record_id"] = f"dl-synthetic-cap-{suffix}"
        rec["payload_size"] = size
        rec["raw_payload"] = f"synthetic-raw-payload-{suffix}-never-stored"
        rec["secret"] = "synthetic-placeholder-secret-never-stored"
        stored = cap_store.quarantine(rec)
        assert stored.payload_over_cap is expected_over_cap
        assert not hasattr(stored, "raw_payload")
        assert not hasattr(stored, "secret")

    cap_review_blob = json.dumps(cap_store.review(base["tenant_id"], role="operator"))
    assert "never-stored" not in cap_review_blob

    # Denied roles (including case/whitespace variants) fail closed on both review and review_counts.
    audit_before = len(store.audit())
    for denied_role in (None, "", " ", "TENANT_ADMIN", "tenant_admin ", "collector", "viewer", "admin"):
        with pytest.raises(dlq.DeadLetterAccessError) as rev_err:
            store.review(tenant_alpha, role=denied_role)
        assert rev_err.value.http_status == 403
        assert str(rev_err.value) == "permission_denied"

        with pytest.raises(dlq.DeadLetterAccessError) as cnt_err:
            store.review_counts(tenant_alpha, role=denied_role)
        assert cnt_err.value.http_status == 403
        assert str(cnt_err.value) == "permission_denied"
    assert len(store.audit()) == audit_before


def test_invariant_authorized_requeue_only_after_correction_with_new_attempt_record() -> None:
    store = _build_st01_store()
    tenant_alpha = ST01_CASES_DATA["tenants"]["tenant_alpha"]
    tenant_beta = ST01_CASES_DATA["tenants"]["tenant_beta"]
    record_id = "dl-synthetic-alpha-001"
    other_record_id = "dl-synthetic-alpha-002-exact-cap"

    # Authorization gate runs before target lookup so operator cannot probe record existence.
    for target in (record_id, "dl-synthetic-nonexistent", "dl-synthetic-beta-001"):
        with pytest.raises(dlq.DeadLetterAccessError) as op_err:
            store.requeue(
                tenant_alpha,
                target,
                role="operator",
                correction_digest="c100000000000000000000000000000000000000000000000000000000000001",
                operator_id="op-synthetic-01",
            )
        assert op_err.value.http_status == 403

    # Replay without correction (empty or equal to original payload_digest) fails closed.
    orig_digest = store.records[record_id].payload_digest
    for bad_correction in ("", orig_digest):
        with pytest.raises(dlq.RequeueDenied) as replay_err:
            store.requeue(
                tenant_alpha,
                record_id,
                role="tenant_admin",
                correction_digest=bad_correction,
                operator_id="op-synthetic-01",
            )
        assert replay_err.value.reason == "replay_without_correction"
        assert replay_err.value.audit_reason == "correction_digest_unchanged"
    assert store.records[record_id].requeue_attempts == 0
    assert store.records[record_id].correction_digest is None
    assert store.review_counts(tenant_alpha, role="tenant_admin") == {"quarantined": 3, "requeued": 0}

    # Cross-tenant vs nonexistent target produce identical RequeueDenied reason & audit_reason.
    with pytest.raises(dlq.RequeueDenied) as cross_err:
        store.requeue(
            tenant_beta,
            record_id,
            role="tenant_admin",
            correction_digest="c100000000000000000000000000000000000000000000000000000000000001",
            operator_id="op-synthetic-beta",
        )
    with pytest.raises(dlq.RequeueDenied) as missing_err:
        store.requeue(
            tenant_beta,
            "dl-synthetic-missing-999",
            role="tenant_admin",
            correction_digest="c100000000000000000000000000000000000000000000000000000000000001",
            operator_id="op-synthetic-beta",
        )
    assert cross_err.value.reason == missing_err.value.reason == "not_found_or_cross_tenant"
    assert cross_err.value.audit_reason == missing_err.value.audit_reason == "requeue_target_mismatch"

    # Authorized requeues 1..3 create distinct attempt records while preserving idempotency key.
    expected_idem_key = store.records[record_id].idempotency_key()
    attempt_ids: list[str] = []
    for attempt_num in range(1, dlq.MAX_REQUEUE_ATTEMPTS + 1):
        digest = dlq.synthetic_digest(f"synthetic-corrected-payload-{attempt_num}")
        clock = f"2026-06-01T12:0{attempt_num}:00Z"
        operator = f"op-synthetic-admin-{attempt_num}"
        res = store.requeue(
            tenant_alpha,
            record_id,
            role="tenant_admin",
            correction_digest=digest,
            operator_id=operator,
            clock=clock,
        )
        attempt_ids.append(res.attempt_id)
        assert res.record_id == record_id
        assert res.attempt_number == attempt_num
        assert res.attempt_id == f"{record_id}-r{attempt_num}"
        assert res.idempotency_key == expected_idem_key
        assert res.correction_digest == digest
        assert res.requeued_at == clock

        stored = store.records[record_id]
        assert stored.requeue_attempts == attempt_num
        assert stored.correction_digest == digest
        assert stored.requeued_at == clock
        assert stored.requeued_by == operator
        assert stored.payload_digest == orig_digest
        assert store.review_counts(tenant_alpha, role="tenant_admin") == {
            "quarantined": 3,
            "requeued": 1,
        }

    assert len(set(attempt_ids)) == dlq.MAX_REQUEUE_ATTEMPTS

    # Attempt 4 is refused by bounded recovery without mutating attempt 3 state or audit log.
    audit_before_cap = len(store.audit())
    with pytest.raises(dlq.RequeueDenied) as bound_err:
        store.requeue(
            tenant_alpha,
            record_id,
            role="tenant_admin",
            correction_digest=dlq.synthetic_digest("synthetic-corrected-payload-4"),
            operator_id="op-synthetic-admin-4",
            clock="2026-06-01T12:04:00Z",
        )
    assert bound_err.value.reason == "bounded_recovery_exceeded"
    assert bound_err.value.audit_reason == "requeue_attempts_exhausted"
    assert store.records[record_id].requeue_attempts == dlq.MAX_REQUEUE_ATTEMPTS
    assert store.records[record_id].requeued_by == "op-synthetic-admin-3"
    assert len(store.audit()) == audit_before_cap

    # Exhausting one record must not interfere with another record in the same tenant.
    other_res = store.requeue(
        tenant_alpha,
        other_record_id,
        role="tenant_admin",
        correction_digest=dlq.synthetic_digest("synthetic-corrected-other"),
        operator_id="op-synthetic-admin-other",
        clock="2026-06-01T12:10:00Z",
    )
    assert other_res.attempt_number == 1
    assert other_res.attempt_id == f"{other_record_id}-r1"
    assert store.review_counts(tenant_alpha, role="tenant_admin") == {
        "quarantined": 3,
        "requeued": 2,
    }


def test_audit_immutability_redaction_and_retry_end_to_end_interop() -> None:
    # 1. End-to-end interop from #905 retry policy exhaustion into #906 dead-letter quarantine.
    policy = retry_mod.RetryPolicy(max_attempts=2, base_seconds=1.0, max_backoff_seconds=4.0, jitter_fraction=0.0)
    msg = retry_mod.DeliveryMessage(
        message_id="msg-synthetic-e2e-01",
        tenant_id="11111111-1111-4111-8111-111111111111",
        device_id="aaaa1111-aaaa-4aaa-8aaa-aaaaaaaa1111",
        source_id="synthetic-fah-collector-01",
        source_record_id="src-synthetic-e2e-01",
    )
    final_msg, decision, delays = retry_mod.run_delivery(
        msg,
        lambda _m: retry_mod.make_failure("timeout", "synthetic-secret-detail-never-in-audit"),
        policy=policy,
        clock=lambda: 1717200000.0,
        random_fn=lambda lo, _hi: lo,
    )
    assert final_msg.attempts == 2
    assert delays == [2.0]
    assert decision.action == retry_mod.DEAD_LETTER
    assert decision.dead_letter is not None

    adapted = dlq.from_retry_dead_letter(
        decision.dead_letter.to_dict(),
        record_id="dl-synthetic-e2e-001",
        source_namespace="foldingathome",
        payload_digest=dlq.synthetic_digest("synthetic-raw-payload-e2e"),
        payload_size=256,
    )
    store = dlq.DeadLetterStore()
    stored = store.quarantine(adapted)
    assert stored.reason == "budget_exhausted"
    assert stored.last_error_code == "timeout"
    assert stored.attempts_used == 2

    # Missing last_error in retry dict falls back safely to last_error_code="unknown".
    fallback_adapted = dlq.from_retry_dead_letter(
        {
            "tenant_id": "22222222-2222-4222-8222-222222222222",
            "device_id": "bbbb1111-bbbb-4bbb-8bbb-bbbbbbbb1111",
            "source_id": "synthetic-boinc-collector-01",
            "source_record_id": "src-synthetic-e2e-02",
            "reason": "permanent_failure",
        },
        record_id="dl-synthetic-e2e-002",
        source_namespace="boinc",
        payload_digest=dlq.synthetic_digest("synthetic-raw-payload-e2e-2"),
    )
    stored_fallback = store.quarantine(fallback_adapted)
    assert stored_fallback.last_error_code == "unknown"
    assert stored_fallback.attempts_used == 0

    # Requeue e2e record after correction and inspect audit isolation & defensive copy.
    corr_digest = dlq.synthetic_digest("synthetic-corrected-e2e")
    store.requeue(
        stored.tenant_id,
        stored.record_id,
        role="tenant_admin",
        correction_digest=corr_digest,
        operator_id="op-synthetic-e2e-secret",
        clock="2026-06-01T16:00:00Z",
    )
    all_events = store.audit()
    assert len(all_events) == 3
    all_events.clear()
    assert len(store.audit()) == 3
    assert [e.action for e in store.audit(stored.tenant_id)] == ["quarantine", "requeue"]
    assert [e.action for e in store.audit(stored_fallback.tenant_id)] == ["quarantine"]

    for event in store.audit():
        rendered = f"{event.record_id} {event.tenant_id} {event.action} {event.at} {event.detail}"
        assert event.detail == ""
        for forbidden in (
            "synthetic-secret-detail-never-in-audit",
            "op-synthetic-e2e-secret",
            stored.payload_digest,
            corr_digest,
            dlq.REDACTED,
            "payload",
        ):
            assert forbidden not in rendered


def test_contract_verification_report_and_unexercised_capabilities() -> None:
    report = build_contract_verification_report()
    assert report["work_item"] == "UAD-E12-WP14-T01-ST02"
    assert report["issue"] == 930
    assert report["parent_issue"] == 906
    assert report["sibling_issue"] == 929
    assert report["all_passed"] is True
    assert report["st01_cases_verified"] == len(ST01_CASES) == 11
    assert report["st01_controls_verified"] == len(ST01_CONTROLS) == 7
    assert report["t01_records_verified"] == len(T01_RECORDS) == 3
    assert report["t01_failure_cases_verified"] == len(T01_FAILURE_CASES) == 5
    assert all(report["invariant_verified"].values())

    recorded_ids = [entry["capability"] for entry in report["unexercised_capabilities"]]
    assert len(recorded_ids) == len(set(recorded_ids)) == 5
    for entry in report["unexercised_capabilities"]:
        assert set(entry) == {"capability", "scope", "reason", "evidence_ref"}
        assert all(isinstance(v, str) and v.strip() for v in entry.values())
        assert (ROOT / entry["evidence_ref"]).is_file(), entry["evidence_ref"]
