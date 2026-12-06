"""Tests for the E13-04 self-profile API.

Stdlib-only; runs under the repository's pytest command. All users, tenants and
credentials are synthetic.
"""

from __future__ import annotations

from datetime import datetime
import json
from pathlib import Path
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from services.api.auth.identity import (  # noqa: E402
    CollectorServicePrincipal,
    InteractiveUserPrincipal,
)
from services.api.users.profile import user_profile_models as models  # noqa: E402
from services.api.users.profile import user_profile_service as service  # noqa: E402

FIXTURE_PATH = HERE / "fixtures.json"
DOC_PATH = ROOT / "docs/architecture/contracts/e13-04-users-profile.md"


def _fixture():
    return service.load_fixture(FIXTURE_PATH)


def _dt(value):
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def _tenant(fixture, name):
    return fixture["tenants"][name]


def _principal(fixture, name):
    if name is None:
        return None
    raw = fixture["principals"][name]
    if raw["kind"] == "collector":
        return CollectorServicePrincipal(
            principal_id=raw["principal_id"],
            collector_id=raw["collector_id"],
            device_id=raw["device_id"],
            tenant_id=_tenant(fixture, raw["tenant_id"]),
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
        tenant_id=_tenant(fixture, raw["tenant_id"]),
        session_id=raw["session_id"],
        auth_method=raw["auth_method"],
        scopes=frozenset(raw["scopes"]),
        issuer=raw["issuer"],
        audience=raw["audience"],
        issued_at=_dt(raw["issued_at"]),
        expires_at=_dt(raw["expires_at"]),
    )


def _path_id(fixture, case):
    if "path_principal_id" in case:
        return case["path_principal_id"]
    if "path_principal" in case:
        return fixture["principals"][case["path_principal"]]["principal_id"]
    return fixture["unknown_principal_id"]


def _path(fixture, case):
    path = f"/api/v1/users/{_path_id(fixture, case)}/profile"
    if case["op"] == "patch":
        path += "/preferences"
    if case.get("query"):
        path += "?" + case["query"]
    return path


def _request(fixture, store, case, body):
    principal = _principal(fixture, case.get("principal"))
    membership = None
    if case.get("membership"):
        raw = fixture["memberships"][case["membership"]]
        membership = {**raw, "tenant_id": _tenant(fixture, raw["tenant_id"])}
    return service.handle_request(
        store,
        method=case.get("method", "PATCH" if case["op"] == "patch" else "GET"),
        path=_path(fixture, case),
        principal=principal,
        membership=membership,
        request_id=fixture["request_id"],
        body=body,
        now=fixture["now"],
    )


def _run(case):
    fixture = _fixture()
    store = service.ProfileStore(fixture["profiles"])
    first = _request(fixture, store, case, case.get("body"))
    if case.get("replay"):
        return _request(fixture, store, case, case["body"])
    if case.get("replay_conflict"):
        return _request(fixture, store, case, case["replay_body"])
    return first


def _block(text, name):
    begin, end = f"<!-- BEGIN {name} -->", f"<!-- END {name} -->"
    assert text.count(begin) == 1 and text.count(end) == 1, name
    return text.split(begin, 1)[1].split(end, 1)[0].strip("\n")


def test_fixture_cases():
    fixture = _fixture()
    for case in fixture["cases"]:
        response = _run(case)
        expected = case["expected"]
        document = response.document
        assert response.http_status == expected["http_status"], case["id"]
        if expected.get("code"):
            assert document.get("code") == expected["code"], case["id"]
        if "version" in expected:
            assert document["version"] == expected["version"], case["id"]
        if "theme" in expected:
            assert document["preferences"]["theme"] == expected["theme"], case["id"]
        if "items_per_page" in expected:
            assert (
                document["preferences"]["items_per_page"] == expected["items_per_page"]
            ), case["id"]
        if "idempotent_replay" in expected:
            assert document.get("idempotent_replay") is expected["idempotent_replay"], (
                case["id"]
            )
        if "current_version" in expected:
            assert (
                document["details"]["current_version"] == expected["current_version"]
            ), case["id"]


def test_self_projection_is_minimal():
    response = _run(
        next(case for case in _fixture()["cases"] if case["id"] == "self-profile")
    )
    assert response.http_status == 200
    assert set(response.document) == {
        "principal_id",
        "display_name",
        "email",
        "preferences",
        "explicit_preferences",
        "version",
        "updated_at",
    }
    serialized = json.dumps(response.document)
    for forbidden in (
        "tenant_id",
        "memberships",
        "scopes",
        "credential_id",
        "role",
        "session_id",
    ):
        assert forbidden not in serialized


def test_cross_user_fetch_is_indistinguishable_from_missing():
    fixture = _fixture()
    cases = {case["id"]: case for case in fixture["cases"]}
    cross = _run(cases["cross-user-fetch"])
    unknown = _run(cases["unknown-principal-fetch"])
    assert cross.http_status == unknown.http_status == 404
    assert cross.document == unknown.document
    assert cross.document["code"] == "UAD_RESOURCE_NOT_FOUND"


def test_preference_allowlist():
    assert {spec.name for spec in models.PREFERENCES} == {
        "theme",
        "density",
        "items_per_page",
        "notifications_email",
        "timezone",
        "locale",
    }
    for spec in models.PREFERENCES:
        assert spec.validate(spec.default) is None, spec.name
    assert set(models.DEFAULT_PREFERENCES) == {spec.name for spec in models.PREFERENCES}


def test_version_is_optimistic_and_monotonic():
    fixture = _fixture()
    cases = {case["id"]: case for case in fixture["cases"]}
    updated = _run(cases["preference-update"])
    assert updated.document["version"] == 4
    stale = _run(cases["stale-version"])
    assert stale.http_status == 409
    assert stale.document["details"]["current_version"] == 3
    noop = _run(cases["no-op-update"])
    assert noop.document["version"] == 3
    replay = _run(cases["idempotent-replay"])
    assert replay.document["version"] == 4
    assert replay.document.get("idempotent_replay") is True


def test_idempotency_conflict():
    fixture = _fixture()
    case = next(
        case for case in fixture["cases"] if case["id"] == "idempotency-conflict"
    )
    store = service.ProfileStore(fixture["profiles"])
    first = _request(fixture, store, case, case["body"])
    assert first.http_status == 200
    second = _request(fixture, store, case, case["replay_body"])
    assert second.http_status == 409
    assert second.document["details"]["reason"] == "idempotency_key_reused"


def test_no_cross_user_or_tenant_leakage():
    fixture = _fixture()
    tenant_a, tenant_b = _tenant(fixture, "tenant_a"), _tenant(fixture, "tenant_b")
    for case in fixture["cases"]:
        response = _run(case)
        serialized = json.dumps(response.document)
        assert tenant_a not in serialized, case["id"]
        assert tenant_b not in serialized, case["id"]
        if case.get("principal") == "user_a":
            assert "Example User B" not in serialized, case["id"]
            assert "synthetic-user-b" not in serialized, case["id"]


def test_problem_documents_are_canonical():
    for case in _fixture()["cases"]:
        response = _run(case)
        if response.http_status == 200:
            continue
        service.api_errors.validate_problem_document(response.document)
        assert response.document["request_id"] == _fixture()["request_id"]
        assert response.headers["Content-Type"] == service.api_errors.PROBLEM_MEDIA_TYPE
        assert "data" not in response.document
        assert set(response.document.get("details", {})) <= {
            "current_version",
            "reason",
        }


def test_store_rejects_duplicate_and_invalid_profiles():
    fixture = _fixture()
    duplicate = [fixture["profiles"][0], fixture["profiles"][0]]
    try:
        service.ProfileStore(duplicate)
    except service.ProfileContractError:
        pass
    else:
        raise AssertionError("expected ProfileContractError for a duplicate principal")

    bad_preference = json.loads(json.dumps(fixture["profiles"]))
    bad_preference[0]["preferences"]["colour"] = "red"
    try:
        service.ProfileStore(bad_preference)
    except service.ProfileContractError:
        pass
    else:
        raise AssertionError(
            "expected ProfileContractError for an undocumented preference"
        )

    bad_version = json.loads(json.dumps(fixture["profiles"]))
    bad_version[0]["version"] = 0
    try:
        service.ProfileStore(bad_version)
    except service.ProfileContractError:
        pass
    else:
        raise AssertionError("expected ProfileContractError for version 0")


def test_load_fixture_rejects_invalid():
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "fixture.json"
        path.write_text(json.dumps({"synthetic": False}), encoding="utf-8")
        try:
            service.load_fixture(path)
        except service.ProfileContractError:
            pass
        else:
            raise AssertionError(
                "expected ProfileContractError for a non-synthetic fixture"
            )


def test_document_matches_contract():
    fixture = _fixture()
    text = DOC_PATH.read_text(encoding="utf-8")
    assert _block(text, "PREFERENCE TABLE") == service.render_preference_table()
    assert _block(text, "CASE TABLE") == service.render_case_table(fixture)
