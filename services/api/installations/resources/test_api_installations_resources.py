"""Tests for the E13-11 installation sighting reads.

Stdlib-only; runs under the repository's pytest command. All installations,
profiles, devices and tenants are synthetic.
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

from services.api.architecture.contracts import pagination, request_context  # noqa: E402
from services.api.auth.identity import (  # noqa: E402
    CollectorServicePrincipal,
    InteractiveUserPrincipal,
)
from services.api.installations.resources import (
    installation_resource_service as service,
)  # noqa: E402

FIXTURE_PATH = HERE / "installations-resources-fixtures.json"
DOC_PATH = ROOT / "docs/architecture/contracts/e13-11-installations-resources.md"
SECRET = b"synthetic-installations-cursor-key!!"
REQUEST_ID = "dddddddd-dddd-4ddd-8ddd-dddddddddddd"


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
    if raw["kind"] == "collector":
        return CollectorServicePrincipal(
            principal_id=raw["principal_id"],
            collector_id=raw["collector_id"],
            device_id=fixture["devices"][raw["device_id"]],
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


def _store(fixture):
    return service.InstallationStore(fixture["installations"])


def _path(fixture, case):
    base = f"/api/v1/tenants/{_tenant(fixture, case['path_tenant'])}/installations"
    if case["op"] == "get":
        return base + "/" + case["target"]
    return base


def _serve(case, *, store=None, fixture=None):
    fixture = fixture or _fixture()
    return service.serve(
        store or _store(fixture),
        method=case.get("method", "GET"),
        path=_path(fixture, case),
        context=request_context.RequestContext(
            request_id=REQUEST_ID,
            plane=request_context.Plane.PRIVATE_USER_DEVICE,
            tenant_id=_tenant(fixture, case["context_tenant"]),
        ),
        principal=_principal(fixture, case.get("principal")),
        scopes=set(case.get("scopes", ["tenant:read"])),
        cursor_secret=SECRET,
        query=case.get("query"),
        now=fixture["now"],
    )


def _block(text, name):
    begin, end = f"<!-- BEGIN {name} -->", f"<!-- END {name} -->"
    assert text.count(begin) == 1 and text.count(end) == 1, name
    return text.split(begin, 1)[1].split(end, 1)[0].strip("\n")


def test_fixture_cases():
    fixture = _fixture()
    for case in fixture["cases"]:
        response = _serve(case, fixture=fixture)
        expected = case["expected"]
        document = response.document
        assert response.http_status == expected["http_status"], case["id"]
        if expected.get("code"):
            assert document.get("code") == expected["code"], case["id"]
        if "items" in expected:
            assert len(document["items"]) == expected["items"], case["id"]
        if "next_cursor" in expected:
            assert bool(document["next_cursor"]) is expected["next_cursor"], case["id"]
        if "state" in expected:
            assert document["state"] == expected["state"], case["id"]
        if "removal_implied" in expected:
            assert (
                document["uncertainty"]["removal_implied"]
                is expected["removal_implied"]
            ), case["id"]
        if "current_version" in expected:
            assert document["version"]["current"] == expected["current_version"], case[
                "id"
            ]
        if "upgraded" in expected:
            assert document["version"]["upgraded"] is expected["upgraded"], case["id"]
        if "uncertainty_level" in expected:
            assert document["uncertainty"]["level"] == expected["uncertainty_level"], (
                case["id"]
            )


def test_cross_tenant_and_missing_are_identical():
    fixture = _fixture()
    cases = {case["id"]: case for case in fixture["cases"]}
    cross = _serve(cases["detail-cross-tenant"], fixture=fixture)
    missing = _serve(cases["detail-missing"], fixture=fixture)
    assert cross.http_status == missing.http_status == 404
    assert cross.document == missing.document


def test_partial_absence_is_not_removal():
    fixture = _fixture()
    case = next(
        case for case in fixture["cases"] if case["id"] == "detail-partial-absence"
    )
    document = _serve(case, fixture=fixture).document
    assert document["state"] == "unknown"
    assert document["uncertainty"]["removal_implied"] is False
    assert document["dates"]["removed_at"] is None
    assert "partial_snapshot_absence" in document["uncertainty"]["reasons"]
    assert "permission_denied" in document["uncertainty"]["reasons"]
    assert document["version"]["current"] is None
    assert document["dates"]["last_observed_at"] is not None


def test_upgrade_is_observed_not_removal():
    fixture = _fixture()
    case = next(case for case in fixture["cases"] if case["id"] == "detail-upgraded")
    document = _serve(case, fixture=fixture).document
    assert document["state"] == "observed"
    assert document["version"] == {
        "current": "2.0.0",
        "previous": ["1.0.0"],
        "upgraded": True,
        "version_state": "reported",
    }
    assert document["dates"]["removed_at"] is None


def test_complete_absence_is_removal():
    fixture = _fixture()
    case = next(case for case in fixture["cases"] if case["id"] == "detail-removed")
    document = _serve(case, fixture=fixture).document
    assert document["state"] == "removed"
    assert document["uncertainty"]["removal_implied"] is True
    assert document["uncertainty"]["coverage"] == "complete"
    assert document["dates"]["removed_at"] == "2026-01-01T00:00:00Z"
    assert document["version"]["current"] is None


def test_profile_separation():
    fixture = _fixture()
    listing = _serve(
        next(case for case in fixture["cases"] if case["id"] == "list-profile-user"),
        fixture=fixture,
    ).document
    assert len(listing["items"]) == 1
    item = listing["items"][0]
    assert item["profile"] == {"kind": "user", "profile_id": "502", "scoped": True}

    user_detail = _serve(
        {
            "op": "get",
            "path_tenant": "tenant_a",
            "context_tenant": "tenant_a",
            "principal": "user_a",
            "target": item["installation_id"],
        },
        fixture=fixture,
    ).document
    assert user_detail["profile"]["kind"] == "user"
    assert "system" not in json.dumps(user_detail["profile"])

    system_detail = _serve(
        {
            "op": "get",
            "path_tenant": "tenant_a",
            "context_tenant": "tenant_a",
            "principal": "user_a",
            "target": "10000000-0000-4000-8000-000000000009",
        },
        fixture=fixture,
    ).document
    assert system_detail["profile"]["kind"] == "system"
    assert system_detail["device_id"] == fixture["devices"]["device_2"]
    assert user_detail["installation_id"] != system_detail["installation_id"]


def test_stale_observation_is_uncertain():
    fixture = _fixture()
    case = next(case for case in fixture["cases"] if case["id"] == "detail-stale")
    document = _serve(case, fixture=fixture).document
    assert document["state"] == "observed"
    assert document["uncertainty"]["level"] == "high"
    assert "stale_observation" in document["uncertainty"]["reasons"]


def test_no_cross_tenant_leakage():
    fixture = _fixture()
    tenant_a, tenant_b = _tenant(fixture, "tenant_a"), _tenant(fixture, "tenant_b")
    device_b = fixture["devices"]["device_b1"]
    for case in fixture["cases"]:
        response = _serve(case, fixture=fixture)
        serialized = json.dumps(response.document)
        assert tenant_a not in serialized, case["id"]
        assert tenant_b not in serialized, case["id"]
        if response.http_status == 200:
            assert device_b not in serialized, case["id"]
            assert "Example App B" not in serialized, case["id"]


def test_pagination_is_bound_to_tenant_and_filters():
    fixture = _fixture()
    tenant_b = _tenant(fixture, "tenant_b")
    store = _store(fixture)
    first = _serve(
        {
            "op": "list",
            "path_tenant": "tenant_a",
            "context_tenant": "tenant_a",
            "principal": "user_a",
            "query": "limit=1",
        },
        store=store,
        fixture=fixture,
    )
    cursor = first.document["next_cursor"]
    assert cursor
    second = _serve(
        {
            "op": "list",
            "path_tenant": "tenant_a",
            "context_tenant": "tenant_a",
            "principal": "user_a",
            "query": f"limit=1&cursor={cursor}",
        },
        store=store,
        fixture=fixture,
    )
    assert second.http_status == 200
    assert (
        second.document["items"][0]["installation_id"]
        != first.document["items"][0]["installation_id"]
    )

    cross_filter = _serve(
        {
            "op": "list",
            "path_tenant": "tenant_a",
            "context_tenant": "tenant_a",
            "principal": "user_a",
            "query": f"state=unknown&cursor={cursor}",
        },
        store=store,
        fixture=fixture,
    )
    assert cross_filter.http_status == 400
    assert cross_filter.document["code"] == "UAD_REQ_INVALID_CURSOR"

    foreign = pagination.encode_cursor(
        pagination.CursorPosition(
            resource="installations:viewer=11111111-1111-4111-8111-111111111111",
            tenant_id=tenant_b,
            last_key=fixture["installations"][0]["installation_id"],
            direction="next",
            issued_at=fixture["now"],
        ),
        SECRET,
    )
    cross_tenant = _serve(
        {
            "op": "list",
            "path_tenant": "tenant_a",
            "context_tenant": "tenant_a",
            "principal": "user_a",
            "query": f"cursor={foreign}",
        },
        store=store,
        fixture=fixture,
    )
    assert cross_tenant.http_status == 400
    assert cross_tenant.document["code"] == "UAD_REQ_INVALID_CURSOR"


def test_store_rejects_invalid_records():
    fixture = _fixture()
    base = fixture["installations"][0]
    present = base["sightings"][0]
    invalid = (
        [base, base],
        [{**base, "sightings": [{**present, "version": None}]}],
        [{**base, "sightings": [{**present, "present": False}]}],
        [{**base, "sightings": [{**present, "coverage": "guess"}]}],
        [{**base, "profile_kind": "shared"}],
        [base, {**base, "installation_id": "10000000-0000-4000-8000-000000000099"}],
    )
    for records in invalid:
        try:
            service.InstallationStore(records)
        except service.InstallationContractError:
            continue
        raise AssertionError("expected InstallationContractError")


def test_load_fixture_rejects_invalid():
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "fixture.json"
        path.write_text(json.dumps({"synthetic": False}), encoding="utf-8")
        try:
            service.load_fixture(path)
        except service.InstallationContractError:
            pass
        else:
            raise AssertionError(
                "expected InstallationContractError for a non-synthetic fixture"
            )


def test_document_matches_contract():
    fixture = _fixture()
    text = DOC_PATH.read_text(encoding="utf-8")
    assert _block(text, "RESOURCE TABLE") == service.render_resource_table()
    assert _block(text, "CASE TABLE") == service.render_case_table(fixture)
