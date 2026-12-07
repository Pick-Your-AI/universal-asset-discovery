"""Offline contract tests for UAD-E13-WP11-T01-ST01 (#993).

Exercises every synthetic case and negative control at
``tests/fixtures/uad/e13/installations/resources/`` against the parent T01
module (``services/api/installations/resources/installation_resource_service.py``
and ``installation_resource_models.py``), covering synthetic package upgrades,
missing permission / partial snapshot handling, and profile separation.
Python 3.12+ stdlib only, 100% offline, synthetic data only.
"""

from __future__ import annotations

import copy
from datetime import datetime
import json
from pathlib import Path
import sys
import tempfile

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
from services.api.installations.resources import (  # noqa: E402
    installation_resource_models as models,
    installation_resource_service as service,
)

FIXTURE_DIR = (
    ROOT / "tests" / "fixtures" / "uad" / "e13" / "installations" / "resources"
)
CASES_PATH = FIXTURE_DIR / "cases.json"
CONTROLS_PATH = FIXTURE_DIR / "negative-controls.json"
README_PATH = FIXTURE_DIR / "README.md"
CONTRACT_DOC_PATH = (
    ROOT / "docs" / "architecture" / "contracts" / "e13-11-installations-resources.md"
)

SECRET = b"synthetic-e13-wp11-st01-cursor-secret!"

CASES_DATA = service.load_fixture(CASES_PATH)
CONTROLS_DATA = json.loads(CONTROLS_PATH.read_text(encoding="utf-8"))
CASES = CASES_DATA["cases"]
CONTROLS = CONTROLS_DATA["controls"]


def _dt(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def _tenant_uuid(name: str) -> str:
    return CASES_DATA["tenants"][name]


def _build_principal(name: str | None):
    if name is None:
        return None
    raw = CASES_DATA["principals"][name]
    common = {
        "principal_id": raw["principal_id"],
        "tenant_id": _tenant_uuid(raw["tenant_id"]),
        "scopes": frozenset(raw["scopes"]),
        "issuer": raw["issuer"],
        "audience": raw["audience"],
        "issued_at": _dt(raw["issued_at"]),
        "expires_at": _dt(raw["expires_at"]),
    }
    if raw["kind"] == "collector":
        return CollectorServicePrincipal(
            collector_id=raw["collector_id"],
            device_id=CASES_DATA["devices"][raw["device_id"]],
            credential_id=raw["credential_id"],
            collector_type=raw["collector_type"],
            **common,
        )
    return InteractiveUserPrincipal(
        subject_id=raw["subject_id"],
        session_id=raw["session_id"],
        auth_method=raw["auth_method"],
        **common,
    )


def _store() -> service.InstallationStore:
    return service.InstallationStore(CASES_DATA["installations"])


def _request_path(case: dict) -> str:
    base = f"/api/v1/tenants/{_tenant_uuid(case['path_tenant'])}/installations"
    if case["op"] == "get":
        return f"{base}/{case['target']}"
    return base


def _serve(
    store: service.InstallationStore,
    *,
    method: str = "GET",
    path: str,
    principal_name: str | None,
    context_tenant: str | None,
    scopes: list[str] | set[str] | None = None,
    query: str | None = None,
    plane: request_context.Plane = request_context.Plane.PRIVATE_USER_DEVICE,
) -> service.InstallationResponse:
    ctx = request_context.RequestContext(
        request_id=CASES_DATA["request_id"],
        plane=plane,
        tenant_id=_tenant_uuid(context_tenant) if context_tenant is not None else None,
    )
    resolved_scopes = (
        set(scopes)
        if scopes is not None
        else (
            set(CASES_DATA["principals"][principal_name]["scopes"])
            if principal_name is not None
            else {"tenant:read"}
        )
    )
    return service.serve(
        store,
        method=method,
        path=path,
        context=ctx,
        principal=_build_principal(principal_name),
        scopes=resolved_scopes,
        cursor_secret=SECRET,
        query=query,
        now=CASES_DATA["now"],
    )


def _control_by_id(control_id: str) -> dict:
    return next(ctrl for ctrl in CONTROLS if ctrl["control_id"] == control_id)


def test_fixture_layout_and_synthetic_labeling() -> None:
    assert FIXTURE_DIR.is_dir()
    assert README_PATH.is_file()
    assert CASES_PATH.is_file()
    assert CONTROLS_PATH.is_file()
    assert CONTRACT_DOC_PATH.is_file()
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (FIXTURE_DIR / "__init__.py").exists()

    assert CASES_DATA["synthetic"] is True
    assert "synthetic" in CASES_DATA["description"].lower()
    assert CONTROLS_DATA["issue"] == 993
    assert CONTROLS_DATA["work_item"] == "UAD-E13-WP11-T01-ST01"
    assert CONTROLS_DATA["parent_work_item"] == "UAD-E13-WP11-T01"
    assert CONTROLS_DATA["synthetic"] is True
    assert CONTROLS_DATA["synthetic_only"] is True
    assert CONTROLS_DATA["contains_real_pii_or_serials"] is False

    required_categories = {
        "synthetic_package_upgrade",
        "missing_permission",
        "profile_separation",
    }
    assert required_categories <= {case["category"] for case in CASES}
    assert all(case.get("synthetic") is True and case["id"] for case in CASES)
    assert all(ctrl.get("synthetic") is True and ctrl["control_id"] for ctrl in CONTROLS)
    assert len({case["id"] for case in CASES}) == len(CASES)
    assert len({ctrl["control_id"] for ctrl in CONTROLS}) == len(CONTROLS)

    rendered = service.render_case_table(CASES_DATA)
    for case in CASES:
        assert f"`{case['id']}`" in rendered
    assert "| installations |" in service.render_resource_table()


@pytest.mark.parametrize("case", CASES, ids=[c["id"] for c in CASES])
def test_installation_fixture_cases(case: dict) -> None:
    store = _store()
    response = _serve(
        store,
        method=case.get("method", "GET"),
        path=_request_path(case),
        principal_name=case.get("principal"),
        context_tenant=case["context_tenant"],
        scopes=case.get("scopes"),
        query=case.get("query"),
    )

    expected = case["expected"]
    document = response.document
    assert response.headers["X-Request-Id"] == CASES_DATA["request_id"]
    assert response.http_status == expected["http_status"], case["id"]

    if response.http_status == 200:
        assert response.headers["Content-Type"] == "application/json"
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
            assert document["version"]["current"] == expected["current_version"], (
                case["id"]
            )
        if "previous_versions" in expected:
            assert document["version"]["previous"] == expected["previous_versions"], (
                case["id"]
            )
        if "upgraded" in expected:
            assert document["version"]["upgraded"] is expected["upgraded"], case["id"]
        if "uncertainty_level" in expected:
            assert document["uncertainty"]["level"] == expected["uncertainty_level"], (
                case["id"]
            )
        if "uncertainty_reasons" in expected:
            assert (
                document["uncertainty"]["reasons"] == expected["uncertainty_reasons"]
            ), case["id"]
        if "coverage" in expected:
            assert document["uncertainty"]["coverage"] == expected["coverage"], (
                case["id"]
            )
        if "profile_kind" in expected:
            assert document["profile"]["kind"] == expected["profile_kind"], case["id"]
        if "profile_id" in expected:
            assert document["profile"]["profile_id"] == expected["profile_id"], (
                case["id"]
            )
    else:
        assert response.headers["Content-Type"] == api_errors.PROBLEM_MEDIA_TYPE
        api_errors.validate_problem_document(document)
        assert document["request_id"] == CASES_DATA["request_id"]
        assert document["code"] == expected["code"], case["id"]


def test_negative_control_partial_snapshot_not_removal() -> None:
    ctrl = _control_by_id("NC-INS-001-PARTIAL-SNAPSHOT-NOT-REMOVAL")
    store = _store()
    expected = ctrl["expected"]

    for target in ctrl["targets"]:
        resp = _serve(
            store,
            path=f"/api/v1/tenants/{_tenant_uuid('tenant_alpha')}/installations/{target['installation_id']}",
            principal_name="user_alpha",
            context_tenant="tenant_alpha",
        )
        assert resp.http_status == expected["http_status"]
        doc = resp.document
        assert doc["state"] == target["expected_state"]
        assert doc["uncertainty"]["removal_implied"] is expected["removal_implied"]
        assert doc["uncertainty"]["coverage"] == expected["coverage"]
        assert doc["uncertainty"]["level"] == target["expected_uncertainty_level"]
        assert doc["uncertainty"]["reasons"] == target["expected_reasons"]
        assert doc["dates"]["removed_at"] is expected["removed_at"]
        assert doc["version"]["current"] is expected["current_version"]
        assert doc["version"]["previous"] == target["expected_previous_versions"]


def test_negative_control_upgrade_not_removal() -> None:
    ctrl = _control_by_id("NC-INS-002-UPGRADE-NOT-REMOVAL")
    store = _store()
    expected = ctrl["expected"]

    for target in ctrl["targets"]:
        resp = _serve(
            store,
            path=f"/api/v1/tenants/{_tenant_uuid('tenant_alpha')}/installations/{target['installation_id']}",
            principal_name="user_alpha",
            context_tenant="tenant_alpha",
        )
        assert resp.http_status == expected["http_status"]
        doc = resp.document
        assert doc["state"] == expected["state"]
        assert doc["version"]["upgraded"] is expected["upgraded"]
        assert doc["version"]["current"] == target["expected_current_version"]
        assert doc["version"]["previous"] == target["expected_previous_versions"]
        assert doc["version"]["version_state"] == "reported"
        assert doc["uncertainty"]["removal_implied"] is expected["removal_implied"]
        assert doc["dates"]["removed_at"] is expected["removed_at"]


def test_negative_control_profile_separation_isolation() -> None:
    ctrl = _control_by_id("NC-INS-003-PROFILE-SEPARATION-ISOLATION")
    store = _store()
    device_uuid = CASES_DATA["devices"][ctrl["device_key"]]
    software = ctrl["software_bundle_id"]

    user_list = _serve(
        store,
        path=f"/api/v1/tenants/{_tenant_uuid('tenant_alpha')}/installations",
        principal_name="user_alpha",
        context_tenant="tenant_alpha",
        query=f"device_id={device_uuid}&profile_kind=user&software={software}",
    )
    assert user_list.http_status == 200
    assert len(user_list.document["items"]) == 2
    assert all(
        item["profile"]["kind"] == "user"
        and item["profile"]["kind"] != ctrl["expected"]["user_filter_excludes_profile_kind"]
        for item in user_list.document["items"]
    )
    assert {item["profile"]["profile_id"] for item in user_list.document["items"]} == {
        "501",
        "502",
    }

    system_list = _serve(
        store,
        path=f"/api/v1/tenants/{_tenant_uuid('tenant_alpha')}/installations",
        principal_name="user_alpha",
        context_tenant="tenant_alpha",
        query=f"device_id={device_uuid}&profile_kind=system&software={software}",
    )
    assert system_list.http_status == 200
    assert len(system_list.document["items"]) == 1
    assert (
        system_list.document["items"][0]["profile"]["kind"]
        != ctrl["expected"]["system_filter_excludes_profile_kind"]
    )

    seen_ids: set[str] = set()
    for profile in ctrl["profiles"]:
        detail = _serve(
            store,
            path=f"/api/v1/tenants/{_tenant_uuid('tenant_alpha')}/installations/{profile['installation_id']}",
            principal_name="user_alpha",
            context_tenant="tenant_alpha",
        )
        assert detail.http_status == 200
        doc = detail.document
        seen_ids.add(doc["installation_id"])
        assert doc["profile"] == {
            "kind": profile["profile_kind"],
            "profile_id": profile["profile_id"],
            "scoped": True,
        }
        assert doc["state"] == profile["expected_state"]
        assert doc["version"]["current"] == profile["expected_current_version"]
    assert len(seen_ids) == ctrl["expected"]["distinct_installation_ids"]


def test_negative_control_cross_tenant_indistinguishable() -> None:
    ctrl = _control_by_id("NC-INS-004-CROSS-TENANT-INDISTINGUISHABLE")
    store = _store()
    expected = ctrl["expected"]
    base = f"/api/v1/tenants/{_tenant_uuid(ctrl['caller_tenant'])}/installations"

    cross = _serve(
        store,
        path=f"{base}/{ctrl['cross_tenant_installation_id']}",
        principal_name=ctrl["caller_principal"],
        context_tenant=ctrl["caller_tenant"],
    )
    missing = _serve(
        store,
        path=f"{base}/{ctrl['missing_installation_id']}",
        principal_name=ctrl["caller_principal"],
        context_tenant=ctrl["caller_tenant"],
    )
    assert cross.http_status == missing.http_status == expected["http_status"]
    assert cross.document["code"] == expected["code"]
    assert cross.headers == missing.headers
    assert cross.document == missing.document
    api_errors.validate_problem_document(cross.document)

    for case in CASES:
        resp = _serve(
            store,
            method=case.get("method", "GET"),
            path=_request_path(case),
            principal_name=case.get("principal"),
            context_tenant=case["context_tenant"],
            scopes=case.get("scopes"),
            query=case.get("query"),
        )
        serialized = json.dumps(resp.document)
        for forbidden in expected["forbidden_substrings"]:
            assert forbidden not in serialized, (case["id"], forbidden)


def test_negative_control_missing_permission_and_auth_denial() -> None:
    ctrl = _control_by_id("NC-INS-005-MISSING-PERMISSION-AND-AUTH-DENIAL")
    store = _store()

    for probe in ctrl["probes"]:
        plane = (
            request_context.Plane.SHARED_CATALOG
            if probe["plane"] == "shared_catalog"
            else request_context.Plane.PRIVATE_USER_DEVICE
        )
        resp = _serve(
            store,
            method=probe["method"],
            path=f"/api/v1/tenants/{_tenant_uuid(probe['path_tenant'])}/installations",
            principal_name=probe["principal"],
            context_tenant=probe["context_tenant"],
            scopes=probe["scopes"],
            plane=plane,
        )
        assert resp.http_status == probe["http_status"], probe["name"]
        assert resp.document["code"] == probe["code"], probe["name"]
        assert resp.headers["Content-Type"] == api_errors.PROBLEM_MEDIA_TYPE
        api_errors.validate_problem_document(resp.document)


def test_negative_control_cursor_and_query_validation() -> None:
    ctrl = _control_by_id("NC-INS-006-CURSOR-AND-QUERY-VALIDATION")
    store = _store()
    tenant_alpha = _tenant_uuid("tenant_alpha")
    tenant_beta = _tenant_uuid("tenant_beta")
    list_path = f"/api/v1/tenants/{tenant_alpha}/installations"

    for probe in ctrl["invalid_list_queries"]:
        resp = _serve(
            store,
            path=list_path,
            principal_name="user_alpha",
            context_tenant="tenant_alpha",
            query=probe["query"],
        )
        assert resp.http_status == probe["http_status"], probe["query"]
        assert resp.document["code"] == probe["code"], probe["query"]
        api_errors.validate_problem_document(resp.document)

    # Item endpoint rejects any query parameter
    item_query = _serve(
        store,
        path=f"{list_path}/10000000-0000-4000-8000-000000000001",
        principal_name="user_alpha",
        context_tenant="tenant_alpha",
        query="limit=1",
    )
    assert item_query.http_status == 400
    assert item_query.document["code"] == "UAD_REQ_INVALID_FORMAT"

    # Path traversal rejected
    traversal = _serve(
        store,
        path=f"{list_path}/../secrets",
        principal_name="user_alpha",
        context_tenant="tenant_alpha",
    )
    assert traversal.http_status == 400
    assert traversal.document["code"] == "UAD_REQ_INVALID_FORMAT"

    # Cursor bound to tenant and filters
    page_one = _serve(
        store,
        path=list_path,
        principal_name="user_alpha",
        context_tenant="tenant_alpha",
        query="limit=2",
    )
    cursor = page_one.document["next_cursor"]
    assert cursor
    page_two = _serve(
        store,
        path=list_path,
        principal_name="user_alpha",
        context_tenant="tenant_alpha",
        query=f"limit=2&cursor={cursor}",
    )
    assert page_two.http_status == 200
    assert len(page_two.document["items"]) == 2
    assert {i["installation_id"] for i in page_one.document["items"]}.isdisjoint(
        {i["installation_id"] for i in page_two.document["items"]}
    )

    cross_filter = _serve(
        store,
        path=list_path,
        principal_name="user_alpha",
        context_tenant="tenant_alpha",
        query=f"state=observed&cursor={cursor}",
    )
    assert cross_filter.http_status == 400
    assert cross_filter.document["code"] == "UAD_REQ_INVALID_CURSOR"

    foreign_cursor = pagination.encode_cursor(
        pagination.CursorPosition(
            resource=f"installations:viewer={CASES_DATA['principals']['user_alpha']['principal_id']}",
            tenant_id=tenant_beta,
            last_key=CASES_DATA["installations"][0]["installation_id"],
            direction="next",
            issued_at=CASES_DATA["now"],
        ),
        SECRET,
    )
    cross_tenant_cursor = _serve(
        store,
        path=list_path,
        principal_name="user_alpha",
        context_tenant="tenant_alpha",
        query=f"cursor={foreign_cursor}",
    )
    assert cross_tenant_cursor.http_status == 400
    assert cross_tenant_cursor.document["code"] == "UAD_REQ_INVALID_CURSOR"


def test_negative_control_store_and_fixture_validation() -> None:
    _control_by_id("NC-INS-007-STORE-AND-FIXTURE-VALIDATION")
    base = copy.deepcopy(CASES_DATA["installations"][0])
    present = copy.deepcopy(base["sightings"][0])
    uninstall = {
        "kind": "uninstall",
        "at": "2026-01-01T00:00:00Z",
        "snapshot_id": None,
        "coverage": None,
        "present": None,
        "version": None,
        "reason": "synthetic uninstall",
    }

    invalid_stores = [
        [base, base],
        [{**base, "installation_id": "10000000-0000-4000-8000-000000000099"}, base],
        [{**base, "sightings": [{**present, "version": None}]}],
        [{**base, "sightings": [{**present, "present": False, "version": "1.0.0"}]}],
        [{**base, "sightings": [{**present, "reason": "permission_denied"}]}],
        [{**base, "sightings": [{**uninstall, "coverage": "complete"}]}],
        [{**base, "profile_kind": "shared"}],
        [{**base, "installation_id": "not-a-uuid"}],
    ]
    for records in invalid_stores:
        with pytest.raises(service.InstallationContractError):
            service.InstallationStore(records)

    assert set(models.STATES) == {"observed", "removed", "unknown"}
    assert set(models.PROFILE_KINDS) == {"user", "system"}

    with tempfile.TemporaryDirectory() as tmpdir:
        tmp = Path(tmpdir)
        non_synthetic = tmp / "non_synthetic.json"
        non_synthetic.write_text(json.dumps({"synthetic": False}), encoding="utf-8")
        with pytest.raises(service.InstallationContractError):
            service.load_fixture(non_synthetic)

        extra_key = copy.deepcopy(CASES_DATA)
        extra_key["unexpected"] = True
        extra_path = tmp / "extra_key.json"
        extra_path.write_text(json.dumps(extra_key), encoding="utf-8")
        with pytest.raises(service.InstallationContractError):
            service.load_fixture(extra_path)

        dup_case = copy.deepcopy(CASES_DATA)
        dup_case["cases"] = [CASES_DATA["cases"][0], CASES_DATA["cases"][0]]
        dup_path = tmp / "dup_cases.json"
        dup_path.write_text(json.dumps(dup_case), encoding="utf-8")
        with pytest.raises(service.InstallationContractError):
            service.load_fixture(dup_path)
