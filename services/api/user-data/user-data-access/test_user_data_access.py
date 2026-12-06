"""Pytest checks for the user_data access contract (#519 / UAD-E07-WP14-T01).

Python 3.12, standard library only; the sole test dependency is pytest. Runs every
named case in tests/fixtures/uad/tenant-device/user-data-access.json (the synthetic
role matrix for list and detail, cross-tenant object IDs, stale claims and changed
membership) and adds checks that list and detail agree, that a hidden record leaks
neither existence nor contents, that the database view contract matches the app
projection, and negative controls. Fixture tests verify contract mechanics only.
"""
from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
import re
import sys

import pytest

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]  # services/api/user-data/user-data-access -> repo root
MODULE = HERE / "user_data_access.py"
FIXTURE_PATH = ROOT / "tests/fixtures/uad/tenant-device/user-data-access.json"
SPEC_DOC = ROOT / "docs/planning/tenant-device/user-data-access.md"


def load_module(source=None, name="user_data_access_519"):
    spec = importlib.util.spec_from_file_location(name, MODULE)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module          # before exec_module
    if source is None:
        spec.loader.exec_module(module)
    else:
        module.__file__ = str(MODULE)
        exec(compile(source, str(MODULE), "exec"), module.__dict__)
    return module


uda = load_module()
FIXTURE = uda.load_fixture(FIXTURE_PATH)
CASES = {c["case_id"]: c for c in FIXTURE["cases"]}
DEVICES = {d["device_uuid"]: d for d in FIXTURE["devices"]}


def outcome(case, module=uda):
    status, body, service = module.run_case(case, FIXTURE)
    if status == 200:
        items = body["items"] if "items" in body else [body["item"]]
        return {"status": 200, "device_uuids": sorted(i["device_uuid"] for i in items), "fields": body["fields"]}, body, service
    return {"status": status, "code": body["error"]["code"], "audit_reason": service.audit[-1]["reason"]}, body, service


# --- fixture rules (ST01) ------------------------------------------------------------------------
def test_fixture_is_synthetic_and_every_case_has_an_expected_result():
    assert FIXTURE["synthetic_only"] is True and FIXTURE["contains_real_pii_or_serials"] is False
    assert len(CASES) == len(FIXTURE["cases"])
    for case in FIXTURE["cases"]:
        assert case["expected"]["status"] in (200, 401, 403, 404), case["case_id"]
    roles = {c["request"]["claim"]["role"] for c in FIXTURE["cases"] if c["case_id"].startswith("list_")}
    assert {"owner", "admin", "operator", "member"} <= roles
    for prefix in ("list_", "detail_", "detail_cross_tenant", "stale_claim", "fresh_claim_after", "removed_member"):
        assert any(c.startswith(prefix) for c in CASES), prefix


def test_fixture_holds_no_real_identifiers():
    text = FIXTURE_PATH.read_text()
    assert not re.search(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", text)
    assert all(d["ip_address"].startswith("192.0.2.") for d in FIXTURE["devices"])
    assert all(d["serial_number"].startswith("SYNTHETIC-") for d in FIXTURE["devices"])


# --- every named case ----------------------------------------------------------------------------
@pytest.mark.parametrize("case", FIXTURE["cases"], ids=lambda c: c["case_id"])
def test_case(case):
    got, body, _ = outcome(case)
    assert got == case["expected"]
    if got["status"] == 200:
        items = body["items"] if "items" in body else [body["item"]]
        for item in items:
            assert sorted(item) == body["fields"]
            assert all(item[f] == DEVICES[item["device_uuid"]][f] for f in item)
            assert "tenant_id" not in item


# --- acceptance: no existence or contents of a hidden record -------------------------------------
def _without_request_id(body):
    return {k: v for k, v in body.items() if k != "request_id"}


def test_cross_tenant_id_and_unknown_id_give_identical_responses():
    _, foreign, _ = outcome(CASES["detail_cross_tenant_id_is_not_found"])
    _, unknown, _ = outcome(CASES["detail_unknown_id_is_not_found"])
    _, unassociated, _ = outcome(CASES["detail_member_unassociated_device_is_not_found"])
    assert _without_request_id(foreign) == _without_request_id(unknown) == _without_request_id(unassociated)
    assert foreign["error"]["details"] == {}


def test_removed_member_gets_the_same_refusal_for_existing_and_unknown_ids():
    _, existing, _ = outcome(CASES["removed_member_detail_existing_id_forbidden"])
    _, unknown, _ = outcome(CASES["removed_member_detail_unknown_id_forbidden"])
    assert _without_request_id(existing) == _without_request_id(unknown)


def test_no_denial_contains_any_record_value_or_reason():
    secrets_of_records = {str(v) for d in FIXTURE["devices"] for k, v in d.items()}
    for case in FIXTURE["cases"]:
        got, body, service = outcome(case)
        if got["status"] == 200:
            continue
        text = json.dumps(_without_request_id(body))
        assert not any(value in text for value in secrets_of_records), case["case_id"]
        assert service.audit[-1]["reason"] not in text


def test_a_list_never_contains_another_tenants_record():
    for case in FIXTURE["cases"]:
        got, body, _ = outcome(case)
        if got["status"] == 200:
            tenant = case["request"]["claim"]["tenant_id"]
            assert all(DEVICES[u]["tenant_id"] == tenant for u in got["device_uuids"]), case["case_id"]


# --- list and detail apply identical checks -------------------------------------------------------
@pytest.mark.parametrize("case_id", [c for c in CASES if c.startswith("list_") and CASES[c]["expected"]["status"] == 200])
def test_detail_agrees_with_list_for_every_device(case_id):
    list_case = CASES[case_id]
    listed = set(list_case["expected"]["device_uuids"])
    for device_uuid in [*DEVICES, "d9999999-9999-4999-8999-999999999999"]:
        request = dict(list_case["request"], op="detail", device_uuid=device_uuid)
        got, body, _ = outcome({**list_case, "request": request, "case_id": f"{case_id}-{device_uuid}"})
        if device_uuid in listed:
            assert got["status"] == 200 and body["fields"] == list_case["expected"]["fields"]
        else:
            assert got["status"] == 404


# --- database view contract matches the app projection ---------------------------------------------
@pytest.mark.parametrize("role", sorted(uda.ROLE_RULES))
def test_view_contract_matches_app_projection(role):
    for purpose, rule in uda.PURPOSE_RULES.items():
        if role not in rule["roles"]:
            continue
        sql = uda.view_sql(role, purpose)
        columns = re.search(r"SELECT (.*?) FROM user_data\.devices d", sql).group(1)
        assert tuple(c.removeprefix("d.") for c in columns.split(", ")) == uda.projected_fields(role, purpose)
        assert "tenant_id" not in columns and "security_barrier" in sql
        assert ("user_device_associations" in sql) is uda.ROLE_RULES[role]["associated_only"]


def test_least_privilege_tables():
    assert "personal" not in uda.ROLE_RULES["admin"]["classes"] and "personal" not in uda.ROLE_RULES["operator"]["classes"]
    assert "unit_identifier" not in uda.ROLE_RULES["operator"]["classes"] + uda.ROLE_RULES["member"]["classes"]
    for purpose, rule in uda.PURPOSE_RULES.items():
        for role in rule["roles"]:
            assert set(rule["classes"]) - {"core"} <= set(uda.ROLE_RULES[role]["classes"]), (role, purpose)


# --- negative controls -------------------------------------------------------------------------------
MUTATIONS = [
    ('        rows = [d for d in self.devices if d["tenant_id"] == claim.tenant_id]\n',
     '        rows = list(self.devices)\n', ["list_owner_inventory_view", "detail_cross_tenant_id_is_not_found"]),
    ('        if claim.membership_version != current["version"]:\n', '        if False:\n', ["stale_claim_after_downgrade_list"]),
    ('        if claim.role != current["role"] or current["role"] not in ROLE_RULES:\n', '        if False:\n',
     ["claim_role_above_membership_refused"]),
    ('        if current is None or not current["active"]:\n', '        if current is None:\n', ["removed_member_list_forbidden"]),
    ('        if ROLE_RULES[role]["associated_only"]:\n            associated', '        if False:\n            associated',
     ["list_member_inventory_view", "detail_member_unassociated_device_is_not_found"]),
    ('    classes = set(ROLE_RULES[role]["classes"]) & set(PURPOSE_RULES[purpose]["classes"])\n',
     '    classes = set(ROLE_RULES[role]["classes"])\n', ["list_owner_inventory_view"]),
    ('        if role not in rule["roles"]:\n', '        if False:\n', ["list_operator_asset_audit"]),
    ('                          and (a["revoked_at"] is None or', '                          and (True or',
     ["detail_member_revoked_association_is_not_found"]),
]


@pytest.mark.parametrize("old, new, flipped", MUTATIONS, ids=[m[2][0] for m in MUTATIONS])
def test_negative_control(old, new, flipped):
    source = MODULE.read_text()
    assert source.count(old) == 1, old
    mutant = load_module(source.replace(old, new), name=f"user_data_access_519_mutant_{flipped[0]}")
    for case_id in flipped:
        got, _, _ = outcome(CASES[case_id], mutant)
        assert got != CASES[case_id]["expected"], case_id


# --- spec and layout -----------------------------------------------------------------------------------
def test_spec_names_every_case_and_the_contracts():
    doc = SPEC_DOC.read_text()
    for case_id in CASES:
        assert f"`{case_id}`" in doc, case_id
    for text in ("## 2. Input contract", "## 3. Output contract", "UAD_RESOURCE_NOT_FOUND", "stale_claim"):
        assert text in doc, text


def test_flat_layout_without_init_files_and_unique_basenames():
    assert not list((ROOT / "services/api/user-data").rglob("__init__.py"))
    for filename in ("user_data_access.py", "test_user_data_access.py", "user-data-access.json", "user-data-access.md"):
        found = [p for p in ROOT.rglob(filename) if ".git" not in p.parts]
        assert len(found) == 1, (filename, found)


def test_the_caller_cannot_choose_the_evaluation_time():
    import inspect
    for method in (uda.UserDataAccess.list_devices, uda.UserDataAccess.get_device):
        assert "at" not in inspect.signature(method).parameters
    # the member's revoked association stays hidden whatever the request carries
    case = CASES["detail_member_revoked_association_is_not_found"]
    service = uda.build_service(FIXTURE, clock=lambda: case["request"]["at"])
    status, _ = service.get_device(uda.Claim(**case["request"]["claim"]), "inventory_view", case["request"]["device_uuid"], "req-no-caller-time")
    assert status == 404
