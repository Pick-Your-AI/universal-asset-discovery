"""Tests for the E13-07 enrollment lifecycle API.

Stdlib-only; runs under the repository's pytest command. Tokens are fake values
from a fake issuer; no real credential, device or tenant is used.
"""

from __future__ import annotations

from datetime import datetime
import json
from pathlib import Path
import sys
import tempfile
import threading

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from services.api.architecture.contracts import request_context  # noqa: E402
from services.api.auth.identity import InteractiveUserPrincipal  # noqa: E402
from services.api.enrollments.lifecycle import enrollment_lifecycle_service as service  # noqa: E402
from services.api.organizations.membership.membership_service import MembershipStore  # noqa: E402

FIXTURE_PATH = HERE / "enrollment-lifecycle-fixtures.json"
DOC_PATH = ROOT / "docs/architecture/contracts/e13-07-enrollments-lifecycle.md"
REQUEST_ID = "dddddddd-dddd-4ddd-8ddd-dddddddddddd"
CURSOR_SECRET = b"synthetic-enrollment-cursor-secret!"


def _fixture():
    return service.load_fixture(FIXTURE_PATH)


def _tenant(fixture, name):
    return fixture["tenants"][name]


def _dt(value):
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def _principal(fixture, name):
    if name is None:
        return None
    raw = fixture["principals"][name]
    return InteractiveUserPrincipal(
        principal_id=raw["principal_id"],
        subject_id=raw["subject_id"],
        tenant_id=_tenant(fixture, raw["tenant_id"]),
        session_id=raw["session_id"],
        auth_method=raw["auth_method"],
        scopes=frozenset(raw["scopes"]),
        issuer=raw["issuer"],
        audience=raw["audience"],
        issued_at=_dt(raw["issued_at"]),
        expires_at=_dt(raw["expires_at"]),
    )


def _store(fixture):
    tokens = fixture["seed_tokens"]
    records = []
    for raw in fixture["enrollments"]:
        record = dict(raw)
        reference = record.pop("token_ref")
        record["token_digest"] = service.token_digest(tokens[reference])
        records.append(record)
    issued = iter(
        ["uen_deterministic_issued_token_0001", "uen_deterministic_issued_token_0002"]
    )
    return service.EnrollmentLifecycleStore(
        records,
        MembershipStore(fixture["memberships"]),
        token_factory=lambda: next(issued),
    )


def _resolve(value, tokens):
    if isinstance(value, str):
        for name, token in tokens.items():
            value = value.replace("{" + name + "}", token)
        return value
    if isinstance(value, dict):
        return {key: _resolve(item, tokens) for key, item in value.items()}
    if isinstance(value, list):
        return [_resolve(item, tokens) for item in value]
    return value


def _execute(fixture, store, case, body):
    base = f"/api/v1/tenants/{_tenant(fixture, case['path_tenant'])}/enrollments"
    method = "GET" if case["op"] in {"list", "get"} else "POST"
    path = base
    if case["op"] == "redeem":
        path = base + "/redeem"
    elif case["op"] == "revoke":
        path = base + f"/{case['target']}/revoke"
    elif case["op"] == "get":
        path = base + f"/{case['target']}"
    return service.serve(
        store,
        method=method,
        path=path,
        context=request_context.RequestContext(
            request_id=REQUEST_ID,
            plane=request_context.Plane.PRIVATE_USER_DEVICE,
            tenant_id=_tenant(fixture, case["context_tenant"]),
        ),
        cursor_secret=CURSOR_SECRET,
        principal=_principal(fixture, case.get("principal")),
        query=case.get("query"),
        body=_resolve(body, fixture["seed_tokens"]) if body is not None else None,
        now=fixture["now"],
    )


def _race(fixture, store, case):
    token = _resolve(case["token"], fixture["seed_tokens"])
    tenant = _tenant(fixture, case["path_tenant"])
    barrier = threading.Barrier(case["threads"])
    outcomes = []
    lock = threading.Lock()

    def worker():
        barrier.wait()
        try:
            store.redeem(
                tenant_id=tenant,
                token=token,
                device_id=case["device_id"],
                request_id=REQUEST_ID,
                now=fixture["now"],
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
    return {"winners": outcomes.count("won"), "denials": outcomes.count("denied")}


def _run(case):
    fixture = _fixture()
    store = _store(fixture)
    if case["op"] == "race":
        return _race(fixture, store, case)
    response = _execute(fixture, store, case, case.get("body"))
    if case.get("repeat"):
        response = _execute(fixture, store, case, case.get("body"))
    return response


def _block(text, name):
    begin, end = f"<!-- BEGIN {name} -->", f"<!-- END {name} -->"
    assert text.count(begin) == 1 and text.count(end) == 1, name
    return text.split(begin, 1)[1].split(end, 1)[0].strip("\n")


def test_fixture_cases():
    fixture = _fixture()
    for case in fixture["cases"]:
        result = _run(case)
        expected = case["expected"]
        if isinstance(result, dict):
            for key, value in expected.items():
                assert result[key] == value, (case["id"], key)
            continue
        document = result.document
        assert result.http_status == expected["http_status"], case["id"]
        if expected.get("code"):
            assert document.get("code") == expected["code"], case["id"]
        enrollment = document.get("enrollment", {})
        if "status" in expected:
            assert enrollment.get("status") == expected["status"], case["id"]
        if "items" in expected:
            assert len(document["items"]) == expected["items"], case["id"]
        if "next_cursor" in expected:
            assert bool(document["next_cursor"]) is expected["next_cursor"], case["id"]
        if "token_shown" in expected:
            assert ("token" in document) is expected["token_shown"], case["id"]
            assert document.get("token_shown_once") is expected["token_shown"], case[
                "id"
            ]
        if "audit" in expected:
            assert (document.get("audit_event") is not None) is expected["audit"], case[
                "id"
            ]


def test_seed_tokens_are_never_stored():
    fixture = _fixture()
    store = _store(fixture)
    serialized = json.dumps(store.snapshot())
    for token in fixture["seed_tokens"].values():
        assert token not in serialized
    assert "sha256:" in serialized
    for record in store.snapshot()["records"]:
        assert record["token_digest"].startswith("sha256:")
        assert "token" not in {key for key in record if key != "token_digest"}


def test_issued_token_is_shown_once_and_never_stored():
    fixture = _fixture()
    store = _store(fixture)
    case = next(case for case in fixture["cases"] if case["id"] == "issue-by-admin")
    response = _execute(fixture, store, case, case["body"])
    assert response.http_status == 201
    token = response.document["token"]
    assert response.document["token_shown_once"] is True
    assert token not in json.dumps(store.snapshot())

    detail_id = response.document["enrollment"]["enrollment_id"]
    detail = _execute(
        fixture,
        store,
        {
            "op": "get",
            "path_tenant": "tenant_a",
            "context_tenant": "tenant_a",
            "principal": "admin_a",
            "target": detail_id,
        },
        None,
    )
    assert token not in json.dumps(detail.document)
    assert "token_digest" not in json.dumps(detail.document)
    assert detail.document["token_storage"] == "digest_only"


def test_redeem_denials_are_identical():
    fixture = _fixture()
    cases = {case["id"]: case for case in fixture["cases"]}
    wrong_tenant = _run(cases["redeem-wrong-tenant"])
    unknown = _run(cases["redeem-unknown-token"])
    expired = _run(cases["redeem-expired"])
    assert wrong_tenant.document == unknown.document == expired.document
    assert wrong_tenant.http_status == 401


def test_revocation_prevents_redemption():
    fixture = _fixture()
    store = _store(fixture)
    admin_revoke = {
        "op": "revoke",
        "path_tenant": "tenant_a",
        "context_tenant": "tenant_a",
        "principal": "admin_a",
        "target": "e0000000-0000-4000-8000-000000000001",
        "body": {"reason": "Lost device"},
    }
    assert (
        _execute(fixture, store, admin_revoke, admin_revoke["body"]).http_status == 200
    )
    redeem = {
        "op": "redeem",
        "path_tenant": "tenant_a",
        "context_tenant": "tenant_a",
        "body": {
            "token": fixture["seed_tokens"]["valid"],
            "device_id": fixture["devices"]["device_1"],
        },
    }
    response = _execute(fixture, store, redeem, redeem["body"])
    assert response.http_status == 401
    assert response.document["code"] == "UAD_AUTH_UNAUTHENTICATED"


def test_racing_redeem_has_exactly_one_winner():
    fixture = _fixture()
    case = next(case for case in fixture["cases"] if case["id"] == "redeem-racing")
    result = _race(fixture, _store(fixture), case)
    assert result == {"winners": 1, "denials": case["threads"] - 1}


def test_cross_tenant_reads_and_revokes_are_404():
    fixture = _fixture()
    cases = {case["id"]: case for case in fixture["cases"]}
    detail = _run(cases["detail-cross-tenant"])
    revoke = _run(cases["revoke-cross-tenant"])
    assert detail.http_status == revoke.http_status == 404
    assert detail.document["code"] == revoke.document["code"]
    for case in fixture["cases"]:
        if case["op"] == "race":
            continue
        serialized = json.dumps(_run(case).document)
        assert _tenant(fixture, "tenant_a") not in serialized, case["id"]
        assert _tenant(fixture, "tenant_b") not in serialized, case["id"]


def test_views_carry_no_token_material():
    fixture = _fixture()
    case = next(case for case in fixture["cases"] if case["id"] == "list-admin")
    document = _execute(fixture, _store(fixture), case, None).document
    for item in document["items"]:
        assert item["token_storage"] == "digest_only"
        assert "token" not in {key for key in item if key != "token_storage"}
        assert "token_digest" not in item


def test_store_rejects_duplicate_digest():
    fixture = _fixture()
    tokens = fixture["seed_tokens"]
    raw = dict(fixture["enrollments"][0])
    reference = raw.pop("token_ref")
    raw["token_digest"] = service.token_digest(tokens[reference])
    second = {**raw, "enrollment_id": "e0000000-0000-4000-8000-000000000099"}
    try:
        service.EnrollmentLifecycleStore(
            [raw, second], MembershipStore(fixture["memberships"])
        )
    except service.EnrollmentContractError:
        pass
    else:
        raise AssertionError("expected EnrollmentContractError for a duplicate digest")


def test_load_fixture_rejects_invalid():
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "fixture.json"
        path.write_text(json.dumps({"synthetic": False}), encoding="utf-8")
        try:
            service.load_fixture(path)
        except service.EnrollmentContractError:
            pass
        else:
            raise AssertionError(
                "expected EnrollmentContractError for a non-synthetic fixture"
            )


def test_document_matches_contract():
    fixture = _fixture()
    text = DOC_PATH.read_text(encoding="utf-8")
    assert _block(text, "RESOURCE TABLE") == service.render_resource_table()
    assert _block(text, "CASE TABLE") == service.render_case_table(fixture)
