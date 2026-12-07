"""Offline contract tests for UAD-E13-WP07-T01-ST01 (#985).

Exercises every synthetic case and negative control at
``tests/fixtures/uad/e13/enrollments/lifecycle/`` against the parent T01
module (``services/api/enrollments/lifecycle/enrollment_lifecycle_service.py``
and ``enrollment_lifecycle_models.py``), covering synthetic expired and racing
redemptions, double use, and explicit revoke. Python 3.12+ stdlib only,
100% offline, synthetic data only.
"""

from __future__ import annotations

from dataclasses import FrozenInstanceError
from datetime import datetime
import json
from pathlib import Path
import sys
import tempfile
import threading
from types import SimpleNamespace
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from services.api.architecture.contracts import (  # noqa: E402
    api_errors,
    pagination,
    request_context,
)
from services.api.auth.identity import (  # noqa: E402
    CollectorServicePrincipal,
    InteractiveUserPrincipal,
)
from services.api.enrollments.lifecycle import enrollment_lifecycle_models as models  # noqa: E402
from services.api.enrollments.lifecycle import enrollment_lifecycle_service as service  # noqa: E402
from services.api.isolation.tenant.tenant_scope import ScopeError  # noqa: E402
from services.api.organizations.membership.membership_service import MembershipStore  # noqa: E402

FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e13" / "enrollments" / "lifecycle"
CASES_PATH = FIXTURE_DIR / "cases.json"
CONTROLS_PATH = FIXTURE_DIR / "negative-controls.json"
README_PATH = FIXTURE_DIR / "README.md"
CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e13-07-enrollments-lifecycle.md"

SECRET = b"synthetic-e13-enrollment-cursor-secret-32"

CASES_DATA = service.load_fixture(CASES_PATH)
CONTROLS_DATA = json.loads(CONTROLS_PATH.read_text(encoding="utf-8"))
CASES = CASES_DATA["cases"]
CONTROLS = CONTROLS_DATA["controls"]


def _dt(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def _tenant(name: str) -> str:
    return CASES_DATA["tenants"][name]


def _principal(name: str | None) -> Any:
    if name is None:
        return None
    raw = CASES_DATA["principals"][name]
    if raw["kind"] == "collector":
        return CollectorServicePrincipal(
            principal_id=raw["principal_id"],
            collector_id=raw["collector_id"],
            device_id=raw["device_id"],
            tenant_id=_tenant(raw["tenant_id"]),
            credential_id=raw["credential_id"],
            collector_type=raw["collector_type"],
            scopes=frozenset(raw["scopes"]),
            issuer=raw["issuer"],
            audience=raw["audience"],
            issued_at=_dt(raw["issued_at"]),
            expires_at=_dt(raw["expires_at"]),
        )
    return InteractiveUserPrincipal(
        principal_id=raw["principal_id"],
        subject_id=raw["subject_id"],
        tenant_id=_tenant(raw["tenant_id"]),
        session_id=raw["session_id"],
        auth_method=raw["auth_method"],
        scopes=frozenset(raw["scopes"]),
        issuer=raw["issuer"],
        audience=raw["audience"],
        issued_at=_dt(raw["issued_at"]),
        expires_at=_dt(raw["expires_at"]),
    )


def _resolve(value: Any, tokens: dict[str, str]) -> Any:
    if isinstance(value, str):
        for name, token in tokens.items():
            value = value.replace("{" + name + "}", token)
        return value
    if isinstance(value, dict):
        return {key: _resolve(item, tokens) for key, item in value.items()}
    if isinstance(value, list):
        return [_resolve(item, tokens) for item in value]
    return value


def _store() -> service.EnrollmentLifecycleStore:
    tokens = CASES_DATA["seed_tokens"]
    records = []
    for raw in CASES_DATA["enrollments"]:
        record = dict(raw)
        ref = record.pop("token_ref")
        record["token_digest"] = service.token_digest(tokens[ref])
        records.append(record)
    issued = iter(
        [
            "uen_example_synthetic_issued_token_0001",
            "uen_example_synthetic_issued_token_0002",
            "uen_example_synthetic_issued_token_0003",
        ]
    )
    return service.EnrollmentLifecycleStore(
        records,
        MembershipStore(CASES_DATA["memberships"]),
        token_factory=lambda: next(issued),
    )


def _context(
    context_tenant: str | None,
    *,
    plane: request_context.Plane = request_context.Plane.PRIVATE_USER_DEVICE,
) -> request_context.RequestContext:
    return request_context.RequestContext(
        request_id=CASES_DATA["request_id"],
        plane=plane,
        tenant_id=_tenant(context_tenant) if context_tenant is not None else None,
    )


def _path(path_tenant: str, op: str, target: str | None = None) -> str:
    base = f"/api/v1/tenants/{_tenant(path_tenant)}/enrollments"
    if op == "redeem":
        return f"{base}/redeem"
    if op == "revoke":
        assert target is not None
        return f"{base}/{target}/revoke"
    if op == "get":
        assert target is not None
        return f"{base}/{target}"
    return base


def _assert_no_leaks(
    response: service.EnrollmentResponse,
    label: str,
    *,
    expect_token_shown: bool = False,
) -> None:
    serialized = json.dumps(response.document)
    for tenant_uuid in CASES_DATA["tenants"].values():
        assert tenant_uuid not in serialized, f"{label}: leaked tenant_id {tenant_uuid}"
    for seed_token in CASES_DATA["seed_tokens"].values():
        assert seed_token not in serialized, f"{label}: leaked seed token"
    assert "token_digest" not in serialized, f"{label}: leaked token_digest"
    if not expect_token_shown:
        assert "uen_" not in serialized, f"{label}: unexpected token material"


def _serve(
    store: service.EnrollmentLifecycleStore,
    *,
    method: str,
    path: str,
    context: request_context.RequestContext,
    principal: Any = None,
    query: Any = None,
    body: Any = None,
    now: int | None = None,
    expect_token_shown: bool = False,
) -> service.EnrollmentResponse:
    resolved_body = (
        _resolve(body, CASES_DATA["seed_tokens"]) if body is not None else None
    )
    response = service.serve(
        store,
        method=method,
        path=path,
        context=context,
        cursor_secret=SECRET,
        principal=principal,
        query=query,
        body=resolved_body,
        now=CASES_DATA["now"] if now is None else now,
    )
    _assert_no_leaks(
        response, f"{method} {path}", expect_token_shown=expect_token_shown
    )
    return response


def _assert_digest_only_store(store: service.EnrollmentLifecycleStore, extra_tokens: list[str] | None = None) -> None:
    snap = store.snapshot()
    serialized = json.dumps(snap)
    for token in list(CASES_DATA["seed_tokens"].values()) + list(extra_tokens or []):
        assert token not in serialized
    for record in snap["records"]:
        assert record["token_digest"].startswith("sha256:")
        assert set(record) >= {"enrollment_id", "token_digest"}


def test_fixture_layout_and_synthetic_labeling() -> None:
    assert FIXTURE_DIR.is_dir()
    assert CASES_PATH.is_file()
    assert CONTROLS_PATH.is_file()
    assert README_PATH.is_file()
    assert CONTRACT_DOC_PATH.is_file()
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (FIXTURE_DIR / "__init__.py").exists()

    assert CASES_DATA["synthetic"] is True
    assert "synthetic" in CASES_DATA["description"].lower()
    assert CONTROLS_DATA["issue"] == 985
    assert CONTROLS_DATA["work_item"] == "UAD-E13-WP07-T01-ST01"
    assert CONTROLS_DATA["parent_work_item"] == "UAD-E13-WP07-T01"
    assert CONTROLS_DATA["synthetic"] is True
    assert CONTROLS_DATA["synthetic_only"] is True
    assert CONTROLS_DATA["contains_real_pii_or_serials"] is False

    assert all(case.get("synthetic") is True for case in CASES)
    assert all(ctrl.get("synthetic") is True for ctrl in CONTROLS)
    assert len({case["id"] for case in CASES}) == len(CASES)
    assert len({ctrl["control_id"] for ctrl in CONTROLS}) == len(CONTROLS)

    required_categories = {
        "expired_redemption",
        "racing_redemption",
        "double_use",
        "explicit_revoke",
    }
    assert required_categories <= {case["category"] for case in CASES}
    assert required_categories <= {ctrl["category"] for ctrl in CONTROLS}
    assert models.ENROLLMENT_STATUSES == ("issued", "redeemed", "expired", "revoked")
    assert {
        "osquery",
        "fleet",
        "boinc",
        "foldingathome",
        "apple_mdm",
        "android",
    } == models.COLLECTOR_TYPES


@pytest.mark.parametrize("case", CASES, ids=[c["id"] for c in CASES])
def test_enrollment_lifecycle_fixture_cases(case: dict[str, Any]) -> None:
    store = _store()
    op = case["op"]
    expected = case["expected"]

    if op == "redeem":
        resp = _serve(
            store,
            method="POST",
            path=_path(case["path_tenant"], "redeem"),
            context=_context(case["context_tenant"]),
            body=case["body"],
        )
        assert resp.http_status == expected["http_status"]
        assert resp.document["code"] == expected["code"]
        audit = store.snapshot()["audit"][-1]
        assert audit["action"] == expected["audit_action"]
        assert audit["detail"] == expected["audit_detail"]
        _assert_digest_only_store(store)

    elif op == "redeem_and_detail":
        redeem_resp = _serve(
            store,
            method="POST",
            path=_path(case["path_tenant"], "redeem"),
            context=_context(case["context_tenant"]),
            body=case["body"],
        )
        assert redeem_resp.http_status == expected["redeem_http_status"]
        assert redeem_resp.document["code"] == expected["redeem_code"]
        assert store.snapshot()["audit"][-1]["detail"] == expected["audit_detail"]

        detail_resp = _serve(
            store,
            method="GET",
            path=_path(case["path_tenant"], "get", case["target"]),
            context=_context(case["context_tenant"]),
            principal=_principal(case["principal"]),
        )
        assert detail_resp.http_status == expected["detail_http_status"]
        assert detail_resp.document["status"] == expected["detail_status"]
        assert detail_resp.document["expired"] is expected["detail_expired"]
        assert detail_resp.document["token_storage"] == "digest_only"

    elif op == "issue_expire_reissue":
        issue_resp = _serve(
            store,
            method="POST",
            path=_path(case["path_tenant"], "issue"),
            context=_context(case["context_tenant"]),
            principal=_principal(case["principal"]),
            body=case["issue_body"],
            expect_token_shown=True,
        )
        assert issue_resp.http_status == expected["issue_http_status"]
        token = issue_resp.document["token"]
        assert service.TOKEN_PATTERN.fullmatch(token)

        later = CASES_DATA["now"] + case["advance_seconds"]
        redeem_resp = _serve(
            store,
            method="POST",
            path=_path(case["path_tenant"], "redeem"),
            context=_context(case["context_tenant"]),
            body={"token": token, "device_id": case["issue_body"]["device_id"]},
            now=later,
        )
        assert redeem_resp.http_status == expected["redeem_http_status"]
        assert redeem_resp.document["code"] == expected["redeem_code"]
        assert store.snapshot()["audit"][-1]["detail"] == expected["audit_detail"]

        reissue_resp = _serve(
            store,
            method="POST",
            path=_path(case["path_tenant"], "issue"),
            context=_context(case["context_tenant"]),
            principal=_principal(case["principal"]),
            body=case["issue_body"],
            now=later,
            expect_token_shown=True,
        )
        assert reissue_resp.http_status == expected["reissue_http_status"]
        new_token = reissue_resp.document["token"]
        assert new_token != token
        _assert_digest_only_store(store, [token, new_token])

    elif op == "race_store":
        token = _resolve(case["token"], CASES_DATA["seed_tokens"])
        tenant_id = _tenant(case["path_tenant"])
        barrier = threading.Barrier(case["threads"])
        outcomes: list[str] = []
        lock = threading.Lock()

        def worker() -> None:
            barrier.wait()
            try:
                store.redeem(
                    tenant_id=tenant_id,
                    token=token,
                    device_id=case["device_id"],
                    request_id=CASES_DATA["request_id"],
                    now=CASES_DATA["now"],
                )
                outcome = "won"
            except service.DEVICE_ENROLLMENT.EnrollmentDenied:
                outcome = "denied"
            with lock:
                outcomes.append(outcome)

        threads = [threading.Thread(target=worker) for _ in range(case["threads"])]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()

        assert outcomes.count("won") == expected["winners"]
        assert outcomes.count("denied") == expected["denials"]
        record = store.get(tenant_id, case["target"])
        assert record is not None
        assert record.version == expected["final_version"]
        audit = store.snapshot()["audit"]
        assert sum(1 for evt in audit if evt["action"] == "redeemed") == 1
        denied_events = [evt for evt in audit if evt["action"] == "denied"]
        assert len(denied_events) == expected["denials"]
        assert all(
            evt["detail"] == expected["denial_audit_detail"] for evt in denied_events
        )
        _assert_digest_only_store(store)

    elif op == "race_http":
        tenant_id = _tenant(case["path_tenant"])
        path = _path(case["path_tenant"], "redeem")
        ctx = _context(case["context_tenant"])
        barrier = threading.Barrier(case["threads"])
        responses: list[service.EnrollmentResponse] = []
        lock = threading.Lock()

        def worker() -> None:
            barrier.wait()
            resp = _serve(
                store,
                method="POST",
                path=path,
                context=ctx,
                body={"token": case["token"], "device_id": case["device_id"]},
            )
            with lock:
                responses.append(resp)

        threads = [threading.Thread(target=worker) for _ in range(case["threads"])]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()

        winners = [r for r in responses if r.http_status == expected["winner_http_status"]]
        denials = [r for r in responses if r.http_status == expected["denial_http_status"]]
        assert len(winners) == expected["winners"]
        assert len(denials) == expected["denials"]
        assert winners[0].document["enrollment"]["status"] == expected["winner_status"]
        assert all(r.document["code"] == expected["denial_code"] for r in denials)
        assert all(r.document == denials[0].document for r in denials[1:])
        record = store.get(tenant_id, case["target"])
        assert record is not None and record.version == 2
        _assert_digest_only_store(store)

    elif op == "redeem_double_use":
        first = _serve(
            store,
            method="POST",
            path=_path(case["path_tenant"], "redeem"),
            context=_context(case["context_tenant"]),
            body=case["body"],
        )
        assert first.http_status == expected["first_http_status"]
        assert first.document["enrollment"]["status"] == expected["first_status"]
        assert first.document["enrollment"]["version"] == expected["first_version"]
        assert first.document["device_binding"]["tenant_bound"] is expected["tenant_bound"]

        second = _serve(
            store,
            method="POST",
            path=_path(case["path_tenant"], "redeem"),
            context=_context(case["context_tenant"]),
            body=case["body"],
        )
        assert second.http_status == expected["second_http_status"]
        assert second.document["code"] == expected["second_code"]
        assert store.snapshot()["audit"][-1]["detail"] == expected["second_audit_detail"]
        record = store.get(_tenant(case["path_tenant"]), case["target"])
        assert record is not None and record.version == expected["first_version"]

    elif op == "revoke_then_redeem":
        revoke_resp = _serve(
            store,
            method="POST",
            path=_path(case["path_tenant"], "revoke", case["target"]),
            context=_context(case["context_tenant"]),
            principal=_principal(case["principal"]),
            body=case["revoke_body"],
        )
        assert revoke_resp.http_status == expected["revoke_http_status"]
        assert revoke_resp.document["enrollment"]["status"] == expected["revoke_status"]
        assert revoke_resp.document["enrollment"]["version"] == expected["revoke_version"]
        audit_ev = revoke_resp.document["audit_event"]
        assert (audit_ev is not None) is expected["audit_emitted"]
        assert audit_ev["from_status"] == expected["audit_from_status"]
        assert audit_ev["to_status"] == expected["audit_to_status"]

        redeem_resp = _serve(
            store,
            method="POST",
            path=_path(case["path_tenant"], "redeem"),
            context=_context(case["context_tenant"]),
            body=case["redeem_body"],
        )
        assert redeem_resp.http_status == expected["redeem_http_status"]
        assert redeem_resp.document["code"] == expected["redeem_code"]
        assert store.snapshot()["audit"][-1]["detail"] == expected["redeem_audit_detail"]

    elif op == "revoke":
        resp = _serve(
            store,
            method="POST",
            path=_path(case["path_tenant"], "revoke", case["target"]),
            context=_context(case["context_tenant"]),
            principal=_principal(case["principal"]),
            body=case["body"],
        )
        assert resp.http_status == expected["http_status"]
        assert resp.document["enrollment"]["status"] == expected["status"]
        assert resp.document["enrollment"]["version"] == expected["version"]
        has_audit = resp.document.get("audit_event") is not None
        assert has_audit is expected["audit"]
        if expected["audit"]:
            ev = resp.document["audit_event"]
            assert ev["from_status"] == expected["from_status"]
            assert ev["to_status"] == expected["to_status"]
            stored_ev = store._audit[-1]
            assert isinstance(stored_ev, models.EnrollmentAuditEvent)
            with pytest.raises(FrozenInstanceError):
                stored_ev.to_status = "issued"

    elif op == "issue":
        resp = _serve(
            store,
            method="POST",
            path=_path(case["path_tenant"], "issue"),
            context=_context(case["context_tenant"]),
            principal=_principal(case["principal"]),
            body=case["body"],
            expect_token_shown=True,
        )
        assert resp.http_status == expected["http_status"]
        assert ("token" in resp.document) is expected["token_shown"]
        assert resp.document["token_shown_once"] is expected["token_shown"]
        token = resp.document["token"]
        assert service.TOKEN_PATTERN.fullmatch(token)
        assert resp.document["enrollment"]["status"] == expected["status"]
        assert resp.document["enrollment"]["token_storage"] == expected["token_storage"]
        enrollment_id = resp.document["enrollment"]["enrollment_id"]

        detail = _serve(
            store,
            method="GET",
            path=_path(case["path_tenant"], "get", enrollment_id),
            context=_context(case["context_tenant"]),
            principal=_principal(case["principal"]),
        )
        assert detail.http_status == 200
        assert detail.document["token_storage"] == expected["token_storage"]
        assert token not in json.dumps(detail.document)
        _assert_digest_only_store(store, [token])

    elif op == "issue_redeem_replay":
        issue_resp = _serve(
            store,
            method="POST",
            path=_path(case["path_tenant"], "issue"),
            context=_context(case["context_tenant"]),
            principal=_principal(case["principal"]),
            body=case["body"],
            expect_token_shown=True,
        )
        assert issue_resp.http_status == expected["issue_http_status"]
        token = issue_resp.document["token"]
        enrollment_id = issue_resp.document["enrollment"]["enrollment_id"]

        redeem_resp = _serve(
            store,
            method="POST",
            path=_path(case["path_tenant"], "redeem"),
            context=_context(case["context_tenant"]),
            body={"token": token, "device_id": case["body"]["device_id"]},
        )
        assert redeem_resp.http_status == expected["redeem_http_status"]
        assert redeem_resp.document["enrollment"]["status"] == expected["redeem_status"]

        replay_resp = _serve(
            store,
            method="POST",
            path=_path(case["path_tenant"], "redeem"),
            context=_context(case["context_tenant"]),
            body={"token": token, "device_id": case["body"]["device_id"]},
        )
        assert replay_resp.http_status == expected["replay_http_status"]
        assert replay_resp.document["code"] == expected["replay_code"]

        detail_resp = _serve(
            store,
            method="GET",
            path=_path(case["path_tenant"], "get", enrollment_id),
            context=_context(case["context_tenant"]),
            principal=_principal(case["principal"]),
        )
        assert detail_resp.http_status == expected["detail_http_status"]
        assert detail_resp.document["status"] == expected["detail_status"]
        assert detail_resp.document["token_storage"] == "digest_only"
        _assert_digest_only_store(store, [token])

    elif op == "list":
        resp = _serve(
            store,
            method="GET",
            path=_path(case["path_tenant"], "list"),
            context=_context(case["context_tenant"]),
            principal=_principal(case["principal"]),
            query=case.get("query"),
        )
        assert resp.http_status == expected["http_status"]
        items = resp.document["items"]
        assert len(items) == expected["items"]
        assert all(item["token_storage"] == "digest_only" for item in items)
        if "enrollment_ids" in expected:
            assert [item["enrollment_id"] for item in items] == expected["enrollment_ids"]

    elif op == "pagination_check":
        page1 = _serve(
            store,
            method="GET",
            path=_path(case["path_tenant"], "list"),
            context=_context(case["context_tenant"]),
            principal=_principal(case["principal"]),
            query=case["query"],
        )
        assert page1.http_status == expected["http_status"]
        assert len(page1.document["items"]) == expected["page1_items"]
        assert [i["enrollment_id"] for i in page1.document["items"]] == expected["page1_ids"]
        cursor = page1.document["next_cursor"]
        assert bool(cursor) is expected["next_cursor"]

        page2 = _serve(
            store,
            method="GET",
            path=_path(case["path_tenant"], "list"),
            context=_context(case["context_tenant"]),
            principal=_principal(case["principal"]),
            query=f"{case['query']}&cursor={cursor}",
        )
        assert page2.http_status == expected["http_status"]
        assert len(page2.document["items"]) == expected["page2_items"]
        assert [i["enrollment_id"] for i in page2.document["items"]] == expected["page2_ids"]

    else:
        pytest.fail(f"Unsupported case op {op!r}")


@pytest.mark.parametrize("control", CONTROLS, ids=[c["control_id"] for c in CONTROLS])
def test_enrollment_lifecycle_negative_controls(control: dict[str, Any]) -> None:
    expected = control["expected"]
    assert expected["must_deny"] is True
    operation = control["operation"]

    if operation == "expired_redemption_matrix":
        store = _store()
        ctx = _context(control["context_tenant"])
        redeem_path = _path(control["path_tenant"], "redeem")
        denial_docs = []

        for key in ("pre_expired", "boundary_expired"):
            target = control[key]
            before = store.get(_tenant(control["path_tenant"]), target["enrollment_id"])
            assert before is not None
            resp = _serve(
                store,
                method="POST",
                path=redeem_path,
                context=ctx,
                body={"token": target["token"], "device_id": target["device_id"]},
            )
            assert resp.http_status == expected["http_status"]
            assert resp.document["code"] == expected["code"]
            assert store.snapshot()["audit"][-1]["detail"] == expected["audit_detail"]
            after = store.get(_tenant(control["path_tenant"]), target["enrollment_id"])
            assert after == before
            denial_docs.append(resp.document)

        issued = _serve(
            store,
            method="POST",
            path=_path(control["path_tenant"], "issue"),
            context=ctx,
            principal=_principal(control["principal"]),
            body=control["fresh_issue"],
            expect_token_shown=True,
        )
        assert issued.http_status == 201
        fresh_token = issued.document["token"]
        expired_resp = _serve(
            store,
            method="POST",
            path=redeem_path,
            context=ctx,
            body={"token": fresh_token, "device_id": control["fresh_issue"]["device_id"]},
            now=CASES_DATA["now"] + control["fresh_issue"]["ttl_seconds"],
        )
        assert expired_resp.http_status == expected["http_status"]
        assert expired_resp.document["code"] == expected["code"]
        assert store.snapshot()["audit"][-1]["detail"] == expected["audit_detail"]
        denial_docs.append(expired_resp.document)
        if expected["byte_identical_error_docs"]:
            assert all(doc == denial_docs[0] for doc in denial_docs[1:])
        _assert_digest_only_store(store, [fresh_token])

    elif operation == "double_use_matrix":
        store = _store()
        ctx = _context(control["context_tenant"])
        redeem_path = _path(control["path_tenant"], "redeem")
        active = control["active_target"]

        first = _serve(
            store,
            method="POST",
            path=redeem_path,
            context=ctx,
            body={"token": active["token"], "device_id": active["device_id"]},
        )
        assert first.http_status == expected["first_http_status"]
        snapshot_after_first = store.get(_tenant(control["path_tenant"]), active["enrollment_id"])
        assert snapshot_after_first is not None

        replay_active = _serve(
            store,
            method="POST",
            path=redeem_path,
            context=ctx,
            body={"token": active["token"], "device_id": active["device_id"]},
        )
        assert replay_active.http_status == expected["replay_http_status"]
        assert replay_active.document["code"] == expected["code"]
        assert store.snapshot()["audit"][-1]["detail"] == expected["audit_detail"]
        assert store.get(_tenant(control["path_tenant"]), active["enrollment_id"]) == snapshot_after_first

        pre = control["pre_redeemed_target"]
        pre_before = store.get(_tenant(control["path_tenant"]), pre["enrollment_id"])
        replay_pre = _serve(
            store,
            method="POST",
            path=redeem_path,
            context=ctx,
            body={"token": pre["token"], "device_id": pre["device_id"]},
        )
        assert replay_pre.http_status == expected["replay_http_status"]
        assert replay_pre.document["code"] == expected["code"]
        assert store.snapshot()["audit"][-1]["detail"] == expected["audit_detail"]
        assert store.get(_tenant(control["path_tenant"]), pre["enrollment_id"]) == pre_before

    elif operation == "racing_redemption_control":
        store = _store()
        ctx = _context(control["context_tenant"])
        redeem_path = _path(control["path_tenant"], "redeem")
        barrier = threading.Barrier(control["threads"])
        responses: list[service.EnrollmentResponse] = []
        lock = threading.Lock()

        def worker() -> None:
            barrier.wait()
            resp = _serve(
                store,
                method="POST",
                path=redeem_path,
                context=ctx,
                body={"token": control["token"], "device_id": control["device_id"]},
            )
            with lock:
                responses.append(resp)

        threads = [threading.Thread(target=worker) for _ in range(control["threads"])]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()

        winners = [r for r in responses if r.http_status == 200]
        denials = [r for r in responses if r.http_status == expected["denial_http_status"]]
        assert len(winners) == expected["winners"]
        assert len(denials) == expected["denials"]
        assert all(r.document["code"] == expected["denial_code"] for r in denials)
        if expected["byte_identical_denial_docs"]:
            assert all(r.document == denials[0].document for r in denials[1:])
        denied_audit = [e for e in store.snapshot()["audit"] if e["action"] == "denied"]
        assert len(denied_audit) == expected["denials"]
        assert all(e["detail"] == expected["denial_audit_detail"] for e in denied_audit)

    elif operation == "revoke_negative_matrix":
        store = _store()
        ctx = _context(control["context_tenant"])
        principal = _principal(control["principal"])
        redeem_path = _path(control["path_tenant"], "redeem")

        active = control["active_target"]
        revoke_resp = _serve(
            store,
            method="POST",
            path=_path(control["path_tenant"], "revoke", active["enrollment_id"]),
            context=ctx,
            principal=principal,
            body={"reason": "Synthetic negative control revocation"},
        )
        assert revoke_resp.http_status == 200

        for target in (active, control["pre_revoked_target"]):
            redeem_resp = _serve(
                store,
                method="POST",
                path=redeem_path,
                context=ctx,
                body={"token": target["token"], "device_id": target["device_id"]},
            )
            assert redeem_resp.http_status == expected["redeem_http_status"]
            assert redeem_resp.document["code"] == expected["redeem_code"]
            assert store.snapshot()["audit"][-1]["detail"] == expected["audit_detail"]

        foreign_resp = _serve(
            store,
            method="POST",
            path=_path(control["path_tenant"], "revoke", control["foreign_enrollment_id"]),
            context=ctx,
            principal=principal,
            body={"reason": "Synthetic cross-tenant revoke probe"},
        )
        unknown_resp = _serve(
            store,
            method="POST",
            path=_path(control["path_tenant"], "revoke", control["unknown_enrollment_id"]),
            context=ctx,
            principal=principal,
            body={"reason": "Synthetic unknown revoke probe"},
        )
        assert foreign_resp.http_status == expected["not_found_http_status"]
        assert unknown_resp.http_status == expected["not_found_http_status"]
        assert foreign_resp.document["code"] == expected["not_found_code"]
        if expected["byte_identical_not_found"]:
            assert foreign_resp.document == unknown_resp.document

    elif operation == "uniform_denial_matrix":
        store = _store()
        ctx = _context(control["context_tenant"])
        redeem_path = _path(control["path_tenant"], "redeem")
        docs = []
        for probe in control["probes"]:
            resp = _serve(
                store,
                method="POST",
                path=redeem_path,
                context=ctx,
                body=probe["body"],
            )
            assert resp.http_status == expected["http_status"]
            assert resp.document["code"] == expected["code"]
            assert store.snapshot()["audit"][-1]["detail"] == probe["expected_reason"]
            docs.append(resp.document)
        if expected["byte_identical_error_docs"]:
            assert all(doc == docs[0] for doc in docs[1:])

    elif operation == "rbac_and_auth_matrix":
        store = _store()
        ctx = _context(control["context_tenant"])
        audit_before = len(store.snapshot()["audit"])
        admin_calls = (
            ("POST", _path(control["path_tenant"], "issue"), control["issue_body"]),
            ("GET", _path(control["path_tenant"], "list"), None),
            ("GET", _path(control["path_tenant"], "get", control["target"]), None),
            ("POST", _path(control["path_tenant"], "revoke", control["target"]), control["revoke_body"]),
        )
        non_interactive = SimpleNamespace(tenant_id=_tenant(control["path_tenant"]))
        for bad_principal in (None, non_interactive):
            for method, path, body in admin_calls:
                resp = _serve(store, method=method, path=path, context=ctx, principal=bad_principal, body=body)
                assert resp.http_status == expected["unauthenticated_http_status"]
                assert resp.document["code"] == expected["unauthenticated_code"]

        with pytest.raises(ScopeError):
            _serve(
                store,
                method="GET",
                path=_path(control["path_tenant"], "list"),
                context=ctx,
                principal=object(),
            )

        for name in control["forbidden_principals"]:
            principal = _principal(name)
            for method, path, body in admin_calls:
                resp = _serve(store, method=method, path=path, context=ctx, principal=principal, body=body)
                assert resp.http_status == expected["forbidden_http_status"]
                assert resp.document["code"] == expected["forbidden_code"]
        assert len(store.snapshot()["audit"]) == audit_before + expected["audit_events_added"]

    elif operation == "tenant_isolation_matrix":
        store = _store()
        principal = _principal(control["principal"])
        home = control["home_tenant"]
        other = control["other_tenant"]

        mismatch_responses = [
            _serve(store, method="GET", path=_path(other, "list"), context=_context(home), principal=principal),
            _serve(store, method="GET", path=_path(home, "list"), context=_context(other), principal=principal),
            _serve(
                store,
                method="GET",
                path=_path(home, "list"),
                context=_context(None, plane=request_context.Plane.SHARED_CATALOG),
                principal=principal,
            ),
            *(
                _serve(
                    store,
                    method="GET",
                    path=_path(home, "list"),
                    context=_context(home),
                    principal=principal,
                    query=override_q,
                )
                for override_q in control["override_queries"]
            ),
        ]
        for resp in mismatch_responses:
            assert resp.http_status == expected["mismatch_http_status"]
            assert resp.document["code"] == expected["mismatch_code"]

        cross_detail = _serve(
            store,
            method="GET",
            path=_path(home, "get", control["cross_tenant_target"]),
            context=_context(home),
            principal=principal,
        )
        unknown_detail = _serve(
            store,
            method="GET",
            path=_path(home, "get", control["unknown_target"]),
            context=_context(home),
            principal=principal,
        )
        assert cross_detail.http_status == unknown_detail.http_status == expected["not_found_http_status"]
        assert cross_detail.document["code"] == expected["not_found_code"]
        assert cross_detail.document == unknown_detail.document

    elif operation == "validation_and_conflict_matrix":
        store = _store()
        ctx = _context(control["context_tenant"])
        principal = _principal(control["principal"])

        conflict = _serve(
            store,
            method="POST",
            path=_path(control["path_tenant"], "issue"),
            context=ctx,
            principal=principal,
            body=control["duplicate_issue_body"],
        )
        assert conflict.http_status == expected["conflict_http_status"]
        assert conflict.document["code"] == expected["conflict_code"]

        for bad_issue in control["invalid_issue_bodies"]:
            resp = _serve(
                store,
                method="POST",
                path=_path(control["path_tenant"], "issue"),
                context=ctx,
                principal=principal,
                body=bad_issue,
            )
            assert resp.http_status == expected["invalid_http_status"]
            assert resp.document["code"] == expected["invalid_code"]

        for bad_redeem in control["invalid_redeem_bodies"]:
            resp = _serve(
                store,
                method="POST",
                path=_path(control["path_tenant"], "redeem"),
                context=ctx,
                body=bad_redeem,
            )
            assert resp.http_status == expected["invalid_http_status"]
            assert resp.document["code"] == expected["invalid_code"]

        for bad_revoke in control["invalid_revoke_bodies"]:
            resp = _serve(
                store,
                method="POST",
                path=_path(control["path_tenant"], "revoke", control["active_target"]),
                context=ctx,
                principal=principal,
                body=bad_revoke,
            )
            assert resp.http_status == expected["invalid_http_status"]
            assert resp.document["code"] == expected["invalid_code"]

        for forbidden_q in control["forbidden_queries"]:
            resp = _serve(
                store,
                method="GET",
                path=_path(control["path_tenant"], "list"),
                context=ctx,
                principal=principal,
                query=forbidden_q,
            )
            assert resp.http_status == expected["forbidden_http_status"]
            assert resp.document["code"] == expected["forbidden_code"]

        for bad_q in control["invalid_queries"]:
            resp = _serve(
                store,
                method="GET",
                path=_path(control["path_tenant"], "list"),
                context=ctx,
                principal=principal,
                query=bad_q,
            )
            assert resp.http_status == expected["invalid_http_status"]
            assert resp.document["code"] == expected["invalid_code"]

    elif operation == "cursor_binding_matrix":
        store = _store()
        ctx = _context(control["context_tenant"])
        list_path = _path(control["path_tenant"], "list")
        owner = _principal(control["owner_principal"])
        admin = _principal(control["admin_principal"])

        page1 = _serve(
            store,
            method="GET",
            path=list_path,
            context=ctx,
            principal=owner,
            query="limit=1",
        )
        cursor = page1.document["next_cursor"]
        assert isinstance(cursor, str) and cursor

        bad_resp = _serve(
            store,
            method="GET",
            path=list_path,
            context=ctx,
            principal=owner,
            query=f"limit=1&cursor={control['malformed_cursor']}",
        )
        assert bad_resp.http_status == expected["invalid_cursor_http_status"]
        assert bad_resp.document["code"] == expected["invalid_cursor_code"]

        oversized = _serve(
            store,
            method="GET",
            path=list_path,
            context=ctx,
            principal=owner,
            query="limit=1&cursor=" + ("a" * (service.MAX_CURSOR_LENGTH + 1)),
        )
        assert oversized.http_status == expected["oversized_http_status"]
        assert oversized.document["code"] == expected["oversized_code"]

        # Replaying owner's cursor as a different viewer or with a changed filter fails closed
        cross_viewer = _serve(
            store,
            method="GET",
            path=list_path,
            context=ctx,
            principal=admin,
            query=f"limit=1&cursor={cursor}",
        )
        assert cross_viewer.http_status == expected["invalid_cursor_http_status"]
        assert cross_viewer.document["code"] == expected["invalid_cursor_code"]

        cross_filter = _serve(
            store,
            method="GET",
            path=list_path,
            context=ctx,
            principal=owner,
            query=f"limit=1&status=issued&cursor={cursor}",
        )
        assert cross_filter.http_status == expected["invalid_cursor_http_status"]
        assert cross_filter.document["code"] == expected["invalid_cursor_code"]

        tampered = cursor[:-1] + ("A" if cursor[-1] != "A" else "B")
        for token, resource, tenant_id in (
            (tampered, f"enrollments:viewer={owner.principal_id}", _tenant(control["path_tenant"])),
            (cursor, f"enrollments:viewer={owner.principal_id}", _tenant(control["other_tenant"])),
        ):
            with pytest.raises(api_errors.ContractValidationError) as exc_info:
                pagination.decode_cursor(
                    token,
                    SECRET,
                    resource=resource,
                    tenant_id=tenant_id,
                    now=CASES_DATA["now"],
                )
            assert exc_info.value.code == expected["invalid_cursor_code"]

    elif operation == "store_and_fixture_validation":
        base = dict(CASES_DATA["enrollments"][0])
        ref = base.pop("token_ref")
        base["token_digest"] = service.token_digest(CASES_DATA["seed_tokens"][ref])

        dup_digest = {**base, "enrollment_id": "e0000000-0000-4000-8000-000000000099"}
        bad_digest = {**base, "token_digest": "uen_example_synthetic_not_hashed_0001"}
        bad_collector = {**base, "collector_type": "invalid_collector"}
        bad_version = {**base, "version": 0}
        inverted_expiry = {**base, "expires_at": "2025-12-31T00:00:00Z"}

        for bad_records in (
            [base, base],
            [base, dup_digest],
            [bad_digest],
            [bad_collector],
            [bad_version],
            [inverted_expiry],
        ):
            with pytest.raises(service.EnrollmentContractError):
                service.EnrollmentLifecycleStore(
                    bad_records, MembershipStore(CASES_DATA["memberships"])
                )

        with tempfile.TemporaryDirectory() as tmpdir:
            non_synth = Path(tmpdir) / "non_synthetic.json"
            non_synth.write_text(json.dumps({"synthetic": False}), encoding="utf-8")
            with pytest.raises(service.EnrollmentContractError):
                service.load_fixture(non_synth)

            missing_key = {k: v for k, v in CASES_DATA.items() if k != "seed_tokens"}
            missing_path = Path(tmpdir) / "missing.json"
            missing_path.write_text(json.dumps(missing_key), encoding="utf-8")
            with pytest.raises(service.EnrollmentContractError):
                service.load_fixture(missing_path)

            dup_case = {**CASES_DATA, "cases": [CASES[0], CASES[0]]}
            dup_path = Path(tmpdir) / "dup_case.json"
            dup_path.write_text(json.dumps(dup_case), encoding="utf-8")
            with pytest.raises(service.EnrollmentContractError):
                service.load_fixture(dup_path)

    else:
        pytest.fail(f"Unsupported control operation {operation!r}")
