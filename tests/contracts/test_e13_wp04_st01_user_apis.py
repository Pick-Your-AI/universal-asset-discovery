"""Offline contract tests for UAD-E13-WP04-T01-ST01 (#947).

Exercises every synthetic case and negative control at
``tests/fixtures/uad/e13/users/profile/`` against the parent T01 module
(``services/api/users/profile/user_profile_service.py`` and
``services/api/users/profile/user_profile_models.py``).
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

from services.api.auth.identity import (  # noqa: E402
    CollectorServicePrincipal,
    InteractiveUserPrincipal,
)
from services.api.users.profile import user_profile_models as models  # noqa: E402
from services.api.users.profile import user_profile_service as service  # noqa: E402

FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e13" / "users" / "profile"
CASES_PATH = FIXTURE_DIR / "cases.json"
CONTROLS_PATH = FIXTURE_DIR / "negative-controls.json"
README_PATH = FIXTURE_DIR / "README.md"
CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e13-04-users-profile.md"

CASES_DATA = service.load_fixture(CASES_PATH)
CONTROLS_DATA = json.loads(CONTROLS_PATH.read_text(encoding="utf-8"))
CASES = CASES_DATA["cases"]
CONTROLS = CONTROLS_DATA["controls"]


def _dt(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def _tenant_uuid(fixture: dict, tenant_key: str) -> str:
    return fixture["tenants"][tenant_key]


def _build_principal(fixture: dict, name: str | None):
    if name is None:
        return None
    raw = fixture["principals"][name]
    common = {
        "principal_id": raw["principal_id"],
        "tenant_id": _tenant_uuid(fixture, raw["tenant_id"]),
        "scopes": frozenset(raw["scopes"]),
        "issuer": raw["issuer"],
        "audience": raw["audience"],
        "issued_at": _dt(raw["issued_at"]),
        "expires_at": _dt(raw["expires_at"]),
    }
    if raw["kind"] == "collector":
        return CollectorServicePrincipal(
            collector_id=raw["collector_id"],
            device_id=raw["device_id"],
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


def _build_membership(fixture: dict, name: str | None) -> dict | None:
    if name is None:
        return None
    raw = fixture["memberships"][name]
    return {**raw, "tenant_id": _tenant_uuid(fixture, raw["tenant_id"])}


def _path_principal_id(fixture: dict, case: dict) -> str:
    if "path_principal_id" in case:
        return case["path_principal_id"]
    if "path_principal" in case:
        return fixture["principals"][case["path_principal"]]["principal_id"]
    return fixture["unknown_principal_id"]


def _request_path(fixture: dict, case: dict) -> str:
    path = f"/api/v1/users/{_path_principal_id(fixture, case)}/profile"
    if case["op"] == "patch":
        path += "/preferences"
    if case.get("query"):
        path += "?" + case["query"]
    return path


def _dispatch(
    fixture: dict,
    store: service.ProfileStore,
    *,
    method: str,
    path: str,
    principal_name: str | None,
    membership_name: str | None,
    body=None,
) -> service.ProfileResponse:
    return service.handle_request(
        store,
        method=method,
        path=path,
        principal=_build_principal(fixture, principal_name),
        membership=_build_membership(fixture, membership_name),
        request_id=fixture["request_id"],
        body=body,
        now=fixture["now"],
    )


def _snapshot_store(fixture: dict, store: service.ProfileStore) -> dict[str, tuple]:
    snap: dict[str, tuple] = {}
    for profile in fixture["profiles"]:
        rec = store.get(profile["principal_id"])
        assert rec is not None
        snap[rec.principal_id] = (
            rec.version,
            rec.updated_at,
            copy.deepcopy(rec.preferences),
        )
    return snap


def test_fixture_layout_and_synthetic_labeling() -> None:
    assert FIXTURE_DIR.is_dir()
    assert README_PATH.is_file()
    assert CASES_PATH.is_file()
    assert CONTROLS_PATH.is_file()
    assert CONTRACT_DOC_PATH.is_file()
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (FIXTURE_DIR / "__init__.py").exists()

    for data in (CASES_DATA, CONTROLS_DATA):
        assert data["issue"] == 947
        assert data["work_item"] == "UAD-E13-WP04-T01-ST01"
        assert data["parent_work_item"] == "UAD-E13-WP04-T01"
        assert data["synthetic"] is True
        assert data["synthetic_only"] is True
        assert data["contains_real_pii_or_serials"] is False

    required_categories = {
        "synthetic_users",
        "stale_edit_version",
        "hidden_field_write",
        "forbidden_cross_user_fetch",
    }
    assert required_categories <= {case["category"] for case in CASES}
    assert all(case.get("synthetic") is True and case["id"] for case in CASES)
    assert all(ctrl.get("synthetic") is True and ctrl["control_id"] for ctrl in CONTROLS)
    assert len({case["id"] for case in CASES}) == len(CASES)
    assert len({ctrl["control_id"] for ctrl in CONTROLS}) == len(CONTROLS)

    rendered = service.render_case_table(CASES_DATA)
    for case in CASES:
        assert f"`{case['id']}`" in rendered


def test_contract_doc_preference_table_matches_models() -> None:
    doc = CONTRACT_DOC_PATH.read_text(encoding="utf-8")
    begin, end = "<!-- BEGIN PREFERENCE TABLE -->", "<!-- END PREFERENCE TABLE -->"
    assert doc.count(begin) == 1 and doc.count(end) == 1
    table_block = doc.split(begin, 1)[1].split(end, 1)[0].strip("\n")
    assert table_block == service.render_preference_table()
    assert set(models.DEFAULT_PREFERENCES) == {spec.name for spec in models.PREFERENCES}


@pytest.mark.parametrize("case", CASES, ids=[c["id"] for c in CASES])
def test_user_profile_fixture_cases(case: dict) -> None:
    store = service.ProfileStore(CASES_DATA["profiles"])
    before = _snapshot_store(CASES_DATA, store)

    method = case.get("method", "PATCH" if case["op"] == "patch" else "GET")
    path = _request_path(CASES_DATA, case)

    response = _dispatch(
        CASES_DATA,
        store,
        method=method,
        path=path,
        principal_name=case.get("principal"),
        membership_name=case.get("membership"),
        body=copy.deepcopy(case.get("body")),
    )
    if case.get("replay"):
        assert response.http_status == 200, case["id"]
        response = _dispatch(
            CASES_DATA,
            store,
            method=method,
            path=path,
            principal_name=case.get("principal"),
            membership_name=case.get("membership"),
            body=copy.deepcopy(case["body"]),
        )
    elif case.get("replay_conflict"):
        assert response.http_status == 200, case["id"]
        response = _dispatch(
            CASES_DATA,
            store,
            method=method,
            path=path,
            principal_name=case.get("principal"),
            membership_name=case.get("membership"),
            body=copy.deepcopy(case["replay_body"]),
        )

    expected = case["expected"]
    document = response.document
    assert response.headers["X-Request-Id"] == CASES_DATA["request_id"]
    assert response.http_status == expected["http_status"], case["id"]

    if response.http_status == 200:
        assert response.headers["Content-Type"] == "application/json"
        if "version" in expected:
            assert document["version"] == expected["version"]
        if "email" in expected:
            assert document["email"] == expected["email"]
        if "updated_at" in expected:
            assert document["updated_at"] == expected["updated_at"]
        if "explicit_preferences" in expected:
            assert document["explicit_preferences"] == expected["explicit_preferences"]
        if "preferences" in expected:
            assert document["preferences"] == expected["preferences"]
        if "idempotent_replay" in expected:
            assert document.get("idempotent_replay") is expected["idempotent_replay"]
    else:
        assert response.headers["Content-Type"] == service.api_errors.PROBLEM_MEDIA_TYPE
        service.api_errors.validate_problem_document(document)
        assert document["request_id"] == CASES_DATA["request_id"]
        assert document["code"] == expected["code"]
        if "current_version" in expected:
            assert document["details"]["current_version"] == expected["current_version"]
        if "reason" in expected:
            assert document["details"]["reason"] == expected["reason"]
        if expected.get("mutates_store") is False:
            assert _snapshot_store(CASES_DATA, store) == before


def _control_by_id(control_id: str) -> dict:
    return next(ctrl for ctrl in CONTROLS if ctrl["control_id"] == control_id)


def test_negative_control_cross_user_indistinguishable() -> None:
    ctrl = _control_by_id("NC-USR-001-CROSS-USER-INDISTINGUISHABLE")
    store = service.ProfileStore(CASES_DATA["profiles"])
    expected = ctrl["expected"]

    unknown_resp = _dispatch(
        CASES_DATA,
        store,
        method="GET",
        path=f"/api/v1/users/{ctrl['unknown_principal_id']}/profile",
        principal_name=ctrl["caller_principal"],
        membership_name=ctrl["caller_membership"],
    )
    assert unknown_resp.http_status == expected["http_status"]
    assert unknown_resp.document["code"] == expected["code"]
    assert unknown_resp.document["details"] == expected["details"]
    service.api_errors.validate_problem_document(unknown_resp.document)

    for target_name in ctrl["target_principals"]:
        target_id = CASES_DATA["principals"][target_name]["principal_id"]
        resp = _dispatch(
            CASES_DATA,
            store,
            method="GET",
            path=f"/api/v1/users/{target_id}/profile",
            principal_name=ctrl["caller_principal"],
            membership_name=ctrl["caller_membership"],
        )
        assert resp.http_status == expected["http_status"]
        assert resp.headers == unknown_resp.headers
        assert resp.document == unknown_resp.document
        serialized = json.dumps(resp.document)
        for forbidden in expected["forbidden_substrings"]:
            assert forbidden not in serialized


def test_negative_control_stale_version_zero_mutation() -> None:
    ctrl = _control_by_id("NC-USR-002-STALE-VERSION-ZERO-MUTATION")
    store = service.ProfileStore(CASES_DATA["profiles"])
    principal_id = CASES_DATA["principals"][ctrl["principal"]]["principal_id"]
    path = f"/api/v1/users/{principal_id}/profile/preferences"
    before = _snapshot_store(CASES_DATA, store)

    for probe in ctrl["probes"]:
        resp = _dispatch(
            CASES_DATA,
            store,
            method="PATCH",
            path=path,
            principal_name=ctrl["principal"],
            membership_name=ctrl["membership"],
            body={
                "expected_version": probe["expected_version"],
                "changes": {"theme": "light"},
            },
        )
        assert resp.http_status == probe["http_status"]
        assert resp.document["code"] == probe["code"]
        service.api_errors.validate_problem_document(resp.document)
        if "current_version" in probe:
            assert resp.document["details"]["current_version"] == probe["current_version"]
        assert _snapshot_store(CASES_DATA, store) == before

    rec = store.get(principal_id)
    assert rec is not None
    assert rec.version == ctrl["expected"]["preserved_version"]
    assert rec.updated_at == ctrl["expected"]["preserved_updated_at"]
    assert rec.preferences == ctrl["expected"]["preserved_preferences"]


def test_negative_control_hidden_field_write_refused() -> None:
    ctrl = _control_by_id("NC-USR-003-HIDDEN-FIELD-WRITE-REFUSED")
    store = service.ProfileStore(CASES_DATA["profiles"])
    principal_id = CASES_DATA["principals"][ctrl["principal"]]["principal_id"]
    path = f"/api/v1/users/{principal_id}/profile/preferences"
    before = _snapshot_store(CASES_DATA, store)
    expected = ctrl["expected"]

    for field, value in ctrl["nested_forbidden_changes"].items():
        resp = _dispatch(
            CASES_DATA,
            store,
            method="PATCH",
            path=path,
            principal_name=ctrl["principal"],
            membership_name=ctrl["membership"],
            body={"expected_version": 3, "changes": {field: value}},
        )
        assert resp.http_status == expected["http_status"], field
        assert resp.document["code"] == expected["code"], field
        service.api_errors.validate_problem_document(resp.document)
        assert _snapshot_store(CASES_DATA, store) == before

    for field, value in ctrl["top_level_forbidden_fields"].items():
        resp = _dispatch(
            CASES_DATA,
            store,
            method="PATCH",
            path=path,
            principal_name=ctrl["principal"],
            membership_name=ctrl["membership"],
            body={
                field: value,
                "expected_version": 3,
                "changes": {"theme": "light"},
            },
        )
        assert resp.http_status == expected["http_status"], field
        assert resp.document["code"] == expected["code"], field
        service.api_errors.validate_problem_document(resp.document)
        assert _snapshot_store(CASES_DATA, store) == before


def test_negative_control_no_tenant_or_credential_projection_leak() -> None:
    ctrl = _control_by_id("NC-USR-004-NO-TENANT-OR-CREDENTIAL-PROJECTION-LEAK")
    tenant_uuids = list(CASES_DATA["tenants"].values())

    for case in CASES:
        store = service.ProfileStore(CASES_DATA["profiles"])
        method = case.get("method", "PATCH" if case["op"] == "patch" else "GET")
        resp = _dispatch(
            CASES_DATA,
            store,
            method=method,
            path=_request_path(CASES_DATA, case),
            principal_name=case.get("principal"),
            membership_name=case.get("membership"),
            body=copy.deepcopy(case.get("body")),
        )
        serialized = json.dumps(resp.document)
        if resp.http_status == 200:
            assert set(resp.document) <= set(ctrl["expected"]["projection_keys"]) | {
                "idempotent_replay"
            }
        for key in ctrl["forbidden_keys"]:
            assert f'"{key}"' not in serialized, (case["id"], key)
        if ctrl["expected"]["must_not_contain_tenant_uuids"]:
            for tenant_uuid in tenant_uuids:
                assert tenant_uuid not in serialized, case["id"]


def test_negative_control_preference_boundary_and_type_safety() -> None:
    ctrl = _control_by_id("NC-USR-005-PREFERENCE-BOUNDARY-AND-TYPE-SAFETY")
    store = service.ProfileStore(CASES_DATA["profiles"])
    principal_id = CASES_DATA["principals"][ctrl["principal"]]["principal_id"]
    path = f"/api/v1/users/{principal_id}/profile/preferences"
    before = _snapshot_store(CASES_DATA, store)

    for body in ctrl["invalid_bodies"]:
        resp = _dispatch(
            CASES_DATA,
            store,
            method="PATCH",
            path=path,
            principal_name=ctrl["principal"],
            membership_name=ctrl["membership"],
            body=body,
        )
        assert resp.http_status == ctrl["expected"]["http_status"], body
        assert resp.document["code"] == ctrl["expected"]["code"], body
        service.api_errors.validate_problem_document(resp.document)
        assert _snapshot_store(CASES_DATA, store) == before


def test_negative_control_store_and_fixture_validation() -> None:
    _control_by_id("NC-USR-006-STORE-AND-FIXTURE-VALIDATION")

    # Duplicate principal
    with pytest.raises(service.ProfileContractError):
        service.ProfileStore([CASES_DATA["profiles"][0], CASES_DATA["profiles"][0]])

    # Boolean version
    bad_bool_ver = copy.deepcopy(CASES_DATA["profiles"])
    bad_bool_ver[0]["version"] = True
    with pytest.raises(service.ProfileContractError):
        service.ProfileStore(bad_bool_ver)

    # Version < 1
    bad_zero_ver = copy.deepcopy(CASES_DATA["profiles"])
    bad_zero_ver[0]["version"] = 0
    with pytest.raises(service.ProfileContractError):
        service.ProfileStore(bad_zero_ver)

    # Undocumented preference
    bad_pref = copy.deepcopy(CASES_DATA["profiles"])
    bad_pref[0]["preferences"]["unlisted_pref"] = "nope"
    with pytest.raises(service.ProfileContractError):
        service.ProfileStore(bad_pref)

    # Non-UUID principal
    bad_uuid = copy.deepcopy(CASES_DATA["profiles"])
    bad_uuid[0]["principal_id"] = "not-a-uuid"
    with pytest.raises(service.ProfileContractError):
        service.ProfileStore(bad_uuid)

    # Invalid fixture files
    with tempfile.TemporaryDirectory() as tmpdir:
        tmp = Path(tmpdir)
        non_synthetic = tmp / "non_synthetic.json"
        non_synthetic.write_text(json.dumps({"synthetic": False}), encoding="utf-8")
        with pytest.raises(service.ProfileContractError):
            service.load_fixture(non_synthetic)

        dup_case = copy.deepcopy(CASES_DATA)
        dup_case["cases"] = [CASES_DATA["cases"][0], CASES_DATA["cases"][0]]
        dup_path = tmp / "dup_cases.json"
        dup_path.write_text(json.dumps(dup_case), encoding="utf-8")
        with pytest.raises(service.ProfileContractError):
            service.load_fixture(dup_path)
