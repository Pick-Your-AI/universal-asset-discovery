"""Offline contract tests for UAD-E07-WP14-T01-ST01 (#551).

Replays the synthetic tenant-device fixture at
``tests/fixtures/uad/tenant-device/user-data-access.json`` against
``services/api/user-data/user-data-access/user_data_access.py`` and validates
every planned positive, negative/refusal, and boundary/edge case:

- All 42 documented ST01 cases across the synthetic role x purpose matrix
  (``owner``, ``admin``, ``operator``, ``member`` x ``inventory_view``,
  ``troubleshooting``, ``asset_audit``, ``account_support``) for both ``list``
  and ``detail``
- Cross-tenant, unknown, unassociated, and revoked device IDs fail closed with
  identical E13-01 404 ``UAD_RESOURCE_NOT_FOUND`` envelopes (empty ``details``),
  while internal audit logs capture ``cross_tenant_id``, ``unknown_id``, and
  ``not_associated`` without leaking into responses
- Stale claims (lower or mismatched ``membership_version``), claimed-role
  mismatches, removed memberships, missing tenant memberships, and unknown
  purposes fail closed without revealing record existence or values
- Association time boundaries (before revocation vs exact revocation timestamp
  vs after revocation) evaluate strictly against the server clock
- App field projections and generated ``security_barrier`` database view SQL
  remain aligned with least-privilege rules and never project ``tenant_id``

Python >= 3.12 standard library only (plus pytest); 100% offline; synthetic data.
"""

from __future__ import annotations

import ast
import copy
import hashlib
import importlib.util
import inspect
import json
from pathlib import Path
import re
import sys
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"
assert (ROOT / "services" / "api" / "user-data").is_dir(), "services/api/user-data marker missing"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "uad" / "tenant-device" / "user-data-access.json"
MODULE_PATH = ROOT / "services" / "api" / "user-data" / "user-data-access" / "user_data_access.py"
PARENT_TEST_PATH = (
    ROOT / "services" / "api" / "user-data" / "user-data-access" / "test_user_data_access.py"
)
DOC_PATH = ROOT / "docs" / "planning" / "tenant-device" / "user-data-access.md"
PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E07-WP14-T01-ST01.md"

_SPEC = importlib.util.spec_from_file_location(
    "uad_e07_wp14_t01_user_data_access", MODULE_PATH
)
assert _SPEC is not None and _SPEC.loader is not None, f"cannot load {MODULE_PATH}"
_UDA_MOD = importlib.util.module_from_spec(_SPEC)
sys.modules[_SPEC.name] = _UDA_MOD
_SPEC.loader.exec_module(_UDA_MOD)

CONTRACT_VERSION: str = _UDA_MOD.CONTRACT_VERSION
FIELD_CLASSES: dict[str, tuple[str, ...]] = _UDA_MOD.FIELD_CLASSES
ROLE_RULES: dict[str, dict[str, Any]] = _UDA_MOD.ROLE_RULES
PURPOSE_RULES: dict[str, dict[str, Any]] = _UDA_MOD.PURPOSE_RULES
Claim = _UDA_MOD.Claim
UserDataAccess = _UDA_MOD.UserDataAccess
build_service = _UDA_MOD.build_service
load_fixture = _UDA_MOD.load_fixture
projected_fields = _UDA_MOD.projected_fields
run_case = _UDA_MOD.run_case
view_columns = _UDA_MOD.view_columns
view_sql = _UDA_MOD.view_sql

EXPECTED_CASE_IDS = (
    "list_owner_inventory_view",
    "list_owner_troubleshooting",
    "list_owner_asset_audit",
    "list_owner_account_support",
    "detail_owner_inventory_view_dA1",
    "list_admin_inventory_view",
    "list_admin_troubleshooting",
    "list_admin_asset_audit",
    "list_admin_account_support",
    "detail_admin_inventory_view_dA1",
    "list_operator_inventory_view",
    "list_operator_troubleshooting",
    "list_operator_asset_audit",
    "list_operator_account_support",
    "detail_operator_inventory_view_dA1",
    "list_member_inventory_view",
    "list_member_troubleshooting",
    "list_member_asset_audit",
    "list_member_account_support",
    "detail_member_inventory_view_dA1",
    "detail_member_troubleshooting_refused",
    "detail_cross_tenant_id_is_not_found",
    "detail_unknown_id_is_not_found",
    "detail_member_unassociated_device_is_not_found",
    "detail_member_revoked_association_is_not_found",
    "detail_member_at_exact_revocation_is_not_found",
    "detail_member_before_revocation_is_visible",
    "list_member_before_revocation",
    "list_other_tenant_owner_sees_only_own_tenant",
    "detail_other_tenant_owner_asks_tenant_a_id",
    "stale_claim_after_downgrade_list",
    "stale_claim_after_downgrade_detail",
    "fresh_claim_after_downgrade_sees_member_scope",
    "fresh_claim_after_downgrade_detail_not_found",
    "fresh_claim_after_upgrade_sees_operator_scope",
    "removed_member_list_forbidden",
    "removed_member_detail_existing_id_forbidden",
    "removed_member_detail_unknown_id_forbidden",
    "claim_role_above_membership_refused",
    "claim_for_tenant_without_membership",
    "claim_for_tenant_without_membership_detail",
    "unknown_purpose_refused",
)

UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")

FORBIDDEN_OFFLINE_IMPORTS = frozenset(
    {"socket", "urllib", "http", "requests", "httpx", "subprocess"}
)

FORBIDDEN_SECRET_PATTERNS = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]+"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"sk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"rk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"AIza[0-9A-Za-z_-]{20,}"),
    re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
    re.compile(r"ssh-(?:rsa|ed25519|ecdsa) AAAA[0-9A-Za-z+/=]{20,}"),
)

FIXTURE_DATA: dict[str, Any] = load_fixture(FIXTURE_PATH)
CASES: list[dict[str, Any]] = FIXTURE_DATA["cases"]
CASES_BY_ID: dict[str, dict[str, Any]] = {case["case_id"]: case for case in CASES}
DEVICES_BY_ID: dict[str, dict[str, Any]] = {d["device_uuid"]: d for d in FIXTURE_DATA["devices"]}

TENANT_A = "a1111111-1111-4111-8111-111111111111"
TENANT_B = "b2222222-2222-4222-8222-222222222222"
DEVICE_A1 = "d1a00001-1111-4111-8111-111111111111"
DEVICE_A2 = "d1a00002-1111-4111-8111-111111111111"
DEVICE_A3 = "d1a00003-1111-4111-8111-111111111111"
DEVICE_B1 = "d2b00001-2222-4222-8222-222222222222"
UNKNOWN_DEVICE = "d9999999-9999-4999-8999-999999999999"


def _without_request_id(body: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in body.items() if k != "request_id"}


def _assert_no_forbidden_imports(path: Path) -> None:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module.split(".")[0])
    bad = sorted(imported & FORBIDDEN_OFFLINE_IMPORTS)
    assert not bad, f"forbidden network/subprocess import in {path}: {bad}"


def test_fixture_structure_synthetic_markers_and_doc_alignment() -> None:
    assert FIXTURE_DATA["schema_version"] == CONTRACT_VERSION == "1.0.0"
    assert FIXTURE_DATA["issue_refs"] == ["#519", "#551"]
    assert FIXTURE_DATA["synthetic_only"] is True
    assert FIXTURE_DATA["contains_real_pii_or_serials"] is False
    assert "synthetic" in FIXTURE_DATA["note"].lower()
    assert set(FIXTURE_DATA["input_contract"].keys()) == {
        "claim",
        "op",
        "purpose",
        "device_uuid",
        "at",
    }
    assert set(FIXTURE_DATA["output_contract"].keys()) == {"200 list", "200 detail", "error"}

    for member in FIXTURE_DATA["memberships"]:
        assert UUID_RE.fullmatch(member["tenant_id"])
        assert UUID_RE.fullmatch(member["account_id"])
    for device in FIXTURE_DATA["devices"]:
        assert UUID_RE.fullmatch(device["device_uuid"])
        assert UUID_RE.fullmatch(device["tenant_id"])
        assert device["ip_address"].startswith("192.0.2.")
        assert device["hostname"].startswith("synthetic-")
        assert device["local_username"].startswith("synthetic-")
        assert device["serial_number"].startswith("SYNTHETIC-")

    case_ids = [case["case_id"] for case in CASES]
    assert len(case_ids) == len(set(case_ids)), "duplicate case_id in user-data-access.json"
    assert tuple(case_ids) == EXPECTED_CASE_IDS

    for case in CASES:
        req = case["request"]
        assert req["op"] in {"list", "detail"}
        assert set(req["claim"].keys()) == {
            "account_id",
            "tenant_id",
            "role",
            "membership_version",
        }
        assert isinstance(req["purpose"], str) and req["purpose"]
        assert isinstance(req["at"], str) and req["at"]
        if req["op"] == "detail":
            assert UUID_RE.fullmatch(req["device_uuid"])
        else:
            assert "device_uuid" not in req
        assert case["expected"]["status"] in {200, 401, 403, 404}

    prompt_text = PROMPT_PATH.read_text(encoding="utf-8")
    assert "user-data-access.json" in prompt_text
    doc_text = DOC_PATH.read_text(encoding="utf-8")
    assert "user-data-access.json" in doc_text
    for case_id in EXPECTED_CASE_IDS:
        assert f"`{case_id}`" in doc_text, f"{case_id} missing from {DOC_PATH}"
    assert PARENT_TEST_PATH.is_file()


def test_offline_stdlib_only_and_no_secrets_or_live_pii() -> None:
    _assert_no_forbidden_imports(MODULE_PATH)
    _assert_no_forbidden_imports(Path(__file__))
    fixture_text = FIXTURE_PATH.read_text(encoding="utf-8")
    assert not re.search(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", fixture_text)
    for path in (FIXTURE_PATH, DOC_PATH, PROMPT_PATH, MODULE_PATH):
        text = path.read_text(encoding="utf-8")
        for pattern in FORBIDDEN_SECRET_PATTERNS:
            assert not pattern.search(text), f"unexpected secret-like pattern in {path}"


@pytest.mark.parametrize("case", CASES, ids=[case["case_id"] for case in CASES])
def test_fixture_case_replay_against_module(case: dict[str, Any]) -> None:
    case_id = case["case_id"]
    req = case["request"]
    expected = case["expected"]
    status, body, service = run_case(copy.deepcopy(case), copy.deepcopy(FIXTURE_DATA))

    assert status == expected["status"], f"{case_id}: status mismatch"
    assert len(service.audit) == 1, f"{case_id}: expected single audit entry"
    audit_entry = service.audit[-1]

    if status == 200:
        assert body["contract_version"] == CONTRACT_VERSION
        assert body["purpose"] == req["purpose"]
        assert body["fields"] == expected["fields"]
        if req["op"] == "list":
            assert set(body.keys()) == {"contract_version", "purpose", "fields", "count", "items"}
            items = body["items"]
            assert body["count"] == len(items)
            assert [item["device_uuid"] for item in items] == sorted(expected["device_uuids"])
            assert audit_entry == {
                "event": "list",
                "account_id": req["claim"]["account_id"],
                "tenant_id": req["claim"]["tenant_id"],
                "purpose": req["purpose"],
                "count": len(items),
            }
        else:
            assert set(body.keys()) == {"contract_version", "purpose", "fields", "item"}
            items = [body["item"]]
            assert [body["item"]["device_uuid"]] == expected["device_uuids"]
            assert audit_entry == {
                "event": "detail",
                "account_id": req["claim"]["account_id"],
                "tenant_id": req["claim"]["tenant_id"],
                "purpose": req["purpose"],
                "device_uuid": req["device_uuid"],
            }

        for item in items:
            assert sorted(item.keys()) == expected["fields"]
            assert "tenant_id" not in item
            source_device = DEVICES_BY_ID[item["device_uuid"]]
            assert source_device["tenant_id"] == req["claim"]["tenant_id"]
            for field in expected["fields"]:
                assert item[field] == source_device[field]
    else:
        assert set(body.keys()) == {"schema_version", "request_id", "error"}
        assert body["request_id"] == f"req-{case_id}"
        error = body["error"]
        assert set(error.keys()) == {
            "code",
            "category",
            "http_status",
            "message",
            "retryable",
            "details",
        }
        assert error["http_status"] == status
        assert error["code"] == expected["code"]
        assert error["details"] == {}
        assert audit_entry == {
            "event": f"{req['op']}_denied",
            "account_id": req["claim"]["account_id"],
            "tenant_id": req["claim"]["tenant_id"],
            "code": expected["code"],
            "reason": expected["audit_reason"],
        }


def test_fixture_digest_and_replay_determinism() -> None:
    digest_1 = hashlib.sha256(FIXTURE_PATH.read_bytes()).hexdigest()
    digest_2 = hashlib.sha256(FIXTURE_PATH.read_bytes()).hexdigest()
    assert digest_1 == digest_2
    assert len(digest_1) == 64 and re.fullmatch(r"[0-9a-f]{64}", digest_1)

    first = [run_case(case, FIXTURE_DATA)[:2] for case in CASES]
    second = [run_case(case, FIXTURE_DATA)[:2] for case in CASES]
    assert first == second


def test_no_existence_or_content_leak_across_hidden_and_removed_cases() -> None:
    _, foreign, foreign_svc = run_case(CASES_BY_ID["detail_cross_tenant_id_is_not_found"], FIXTURE_DATA)
    _, unknown, unknown_svc = run_case(CASES_BY_ID["detail_unknown_id_is_not_found"], FIXTURE_DATA)
    _, unassoc, unassoc_svc = run_case(
        CASES_BY_ID["detail_member_unassociated_device_is_not_found"], FIXTURE_DATA
    )
    _, revoked, revoked_svc = run_case(
        CASES_BY_ID["detail_member_revoked_association_is_not_found"], FIXTURE_DATA
    )
    _, exact_rev, exact_rev_svc = run_case(
        CASES_BY_ID["detail_member_at_exact_revocation_is_not_found"], FIXTURE_DATA
    )

    assert (
        _without_request_id(foreign)
        == _without_request_id(unknown)
        == _without_request_id(unassoc)
        == _without_request_id(revoked)
        == _without_request_id(exact_rev)
    )
    assert foreign_svc.audit[-1]["reason"] == "cross_tenant_id"
    assert unknown_svc.audit[-1]["reason"] == "unknown_id"
    assert unassoc_svc.audit[-1]["reason"] == "not_associated"
    assert revoked_svc.audit[-1]["reason"] == "not_associated"
    assert exact_rev_svc.audit[-1]["reason"] == "not_associated"

    _, rem_existing, _ = run_case(
        CASES_BY_ID["removed_member_detail_existing_id_forbidden"], FIXTURE_DATA
    )
    _, rem_unknown, _ = run_case(
        CASES_BY_ID["removed_member_detail_unknown_id_forbidden"], FIXTURE_DATA
    )
    assert _without_request_id(rem_existing) == _without_request_id(rem_unknown)

    # Also verify removed member asking for a foreign-tenant ID gets identical 403.
    rem_foreign_case = copy.deepcopy(CASES_BY_ID["removed_member_detail_existing_id_forbidden"])
    rem_foreign_case["request"]["device_uuid"] = DEVICE_B1
    status_rf, rem_foreign, svc_rf = run_case(rem_foreign_case, FIXTURE_DATA)
    assert status_rf == 403
    assert _without_request_id(rem_foreign) == _without_request_id(rem_existing)
    assert svc_rf.audit[-1]["reason"] == "no_active_membership"

    sensitive_values = {
        str(val)
        for device in FIXTURE_DATA["devices"]
        for key, val in device.items()
        if key != "status"
    }
    for case in CASES:
        status, body, service = run_case(case, FIXTURE_DATA)
        if status == 200:
            continue
        serialized = json.dumps(_without_request_id(body))
        for secret_val in sensitive_values:
            assert secret_val not in serialized, f"{case['case_id']} leaked {secret_val!r}"
        assert service.audit[-1]["reason"] not in serialized


def test_complete_role_purpose_matrix_and_list_detail_equivalence() -> None:
    accounts_by_role = {
        m["role"]: Claim(
            account_id=m["account_id"],
            tenant_id=m["tenant_id"],
            role=m["role"],
            membership_version=m["version"],
        )
        for m in FIXTURE_DATA["memberships"]
        if m["tenant_id"] == TENANT_A
    }
    all_device_ids = [*DEVICES_BY_ID.keys(), UNKNOWN_DEVICE]
    service = build_service(FIXTURE_DATA, clock=lambda: "2026-03-01T00:00:00Z")

    for role, claim in accounts_by_role.items():
        for purpose, purpose_rule in PURPOSE_RULES.items():
            list_status, list_body = service.list_devices(claim, purpose, f"req-m-{role}-{purpose}")
            allowed = role in purpose_rule["roles"]
            if not allowed:
                assert list_status == 403
                assert list_body["error"]["code"] == "UAD_AUTH_FORBIDDEN"
                for dev_id in all_device_ids:
                    det_status, det_body = service.get_device(
                        claim, purpose, dev_id, f"req-d-{role}-{purpose}-{dev_id}"
                    )
                    assert det_status == 403
                    assert _without_request_id(det_body) == _without_request_id(list_body)
                continue

            assert list_status == 200
            expected_fields = list(projected_fields(role, purpose))
            assert list_body["fields"] == expected_fields
            assert tuple(expected_fields) == view_columns(role, purpose)
            assert "tenant_id" not in expected_fields

            visible_ids = {item["device_uuid"] for item in list_body["items"]}
            if role == "member":
                assert visible_ids == {DEVICE_A1}
            else:
                assert visible_ids == {DEVICE_A1, DEVICE_A2, DEVICE_A3}

            for dev_id in all_device_ids:
                det_status, det_body = service.get_device(
                    claim, purpose, dev_id, f"req-d-{role}-{purpose}-{dev_id}"
                )
                if dev_id in visible_ids:
                    assert det_status == 200
                    assert det_body["fields"] == expected_fields
                    assert det_body["item"]["device_uuid"] == dev_id
                else:
                    assert det_status == 404
                    assert det_body["error"]["code"] == "UAD_RESOURCE_NOT_FOUND"
                    assert det_body["error"]["details"] == {}


def test_view_sql_contract_and_least_privilege_boundaries() -> None:
    assert "core" in FIELD_CLASSES and "personal" in FIELD_CLASSES
    assert "personal" not in ROLE_RULES["admin"]["classes"]
    assert "personal" not in ROLE_RULES["operator"]["classes"]
    assert "unit_identifier" not in ROLE_RULES["operator"]["classes"]
    assert "unit_identifier" not in ROLE_RULES["member"]["classes"]

    for role in ROLE_RULES:
        for purpose, rule in PURPOSE_RULES.items():
            if role not in rule["roles"]:
                continue
            sql = view_sql(role, purpose)
            assert f"CREATE VIEW user_data.devices_{role}_{purpose} WITH (security_barrier = true) AS" in sql
            col_match = re.search(r"SELECT (.*?) FROM user_data\.devices d", sql)
            assert col_match is not None
            cols = tuple(c.removeprefix("d.") for c in col_match.group(1).split(", "))
            assert cols == projected_fields(role, purpose) == view_columns(role, purpose)
            assert "tenant_id" not in cols
            if ROLE_RULES[role]["associated_only"]:
                assert "user_data.user_device_associations" in sql
                assert "current_setting('uad.account_id', true)" in sql
                assert "revoked_at IS NULL" in sql
            else:
                assert "user_device_associations" not in sql


def test_edge_boundaries_stale_higher_version_clock_and_defensive_copy() -> None:
    # Caller cannot supply evaluation time to list_devices or get_device.
    for method in (UserDataAccess.list_devices, UserDataAccess.get_device):
        assert "at" not in inspect.signature(method).parameters

    # Before initial grant timestamp (2026-01-01T00:00:00Z), member sees zero devices.
    before_grant_service = build_service(FIXTURE_DATA, clock=lambda: "2025-12-31T23:59:59Z")
    member_claim = Claim(
        account_id="0a000004-0000-4000-8000-000000000004",
        tenant_id=TENANT_A,
        role="member",
        membership_version=1,
    )
    st_before, body_before = before_grant_service.list_devices(
        member_claim, "inventory_view", "req-before-grant"
    )
    assert st_before == 200
    assert body_before["count"] == 0 and body_before["items"] == []

    # Exact grant timestamp (2026-01-01T00:00:00Z) makes both dA1 and dA2 visible.
    at_grant_service = build_service(FIXTURE_DATA, clock=lambda: "2026-01-01T00:00:00Z")
    st_at_grant, body_at_grant = at_grant_service.list_devices(
        member_claim, "inventory_view", "req-at-grant"
    )
    assert st_at_grant == 200
    assert [i["device_uuid"] for i in body_at_grant["items"]] == [DEVICE_A1, DEVICE_A2]

    # Higher-than-current membership_version is also refused as stale_claim.
    service = build_service(FIXTURE_DATA, clock=lambda: "2026-03-01T00:00:00Z")
    future_version_claim = Claim(
        account_id="0a000002-0000-4000-8000-000000000002",
        tenant_id=TENANT_A,
        role="admin",
        membership_version=99,
    )
    st_fv, body_fv = service.list_devices(future_version_claim, "inventory_view", "req-future-ver")
    assert st_fv == 401
    assert body_fv["error"]["code"] == "UAD_AUTH_UNAUTHENTICATED"
    assert service.audit[-1]["reason"] == "stale_claim"

    # Claiming a lower role than actual membership is still refused as claim_role_mismatch.
    downgraded_claim = Claim(
        account_id="0a000001-0000-4000-8000-000000000001",
        tenant_id=TENANT_A,
        role="member",
        membership_version=1,
    )
    st_rm, body_rm = service.list_devices(downgraded_claim, "inventory_view", "req-role-mismatch")
    assert st_rm == 401
    assert body_rm["error"]["code"] == "UAD_AUTH_UNAUTHENTICATED"
    assert service.audit[-1]["reason"] == "claim_role_mismatch"

    # Returned device item dict is a defensive copy and does not mutate backing store.
    owner_claim = Claim(
        account_id="0a000001-0000-4000-8000-000000000001",
        tenant_id=TENANT_A,
        role="owner",
        membership_version=1,
    )
    st_det, body_det = service.get_device(owner_claim, "inventory_view", DEVICE_A1, "req-copy-check")
    assert st_det == 200
    body_det["item"]["cpu_model"] = "tampered-synthetic-cpu"
    _, body_det_2 = service.get_device(owner_claim, "inventory_view", DEVICE_A1, "req-copy-check-2")
    assert body_det_2["item"]["cpu_model"] == "Example CPU 1"
