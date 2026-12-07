"""Offline contract tests for UAD-E16-WP04-T01-ST01 (#1189).

Exercises the permission matrix in tests/fixtures/security/authorization.json
and docs/security/authorization.md against the parent T01 evaluator
(docs/security/test_security_authorization.py) using Python 3.12+ standard
library + pytest only, 100% offline, and synthetic fixtures only.
"""

from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
import sys
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
PARENT_MODULE_PATH = ROOT / "docs" / "security" / "test_security_authorization.py"
FIXTURE_PATH = ROOT / "tests" / "fixtures" / "security" / "authorization.json"
DOC_PATH = ROOT / "docs" / "security" / "authorization.md"


def _load_parent_t01():
    module_name = "e16_wp04_t01_security_authorization"
    if module_name in sys.modules:
        return sys.modules[module_name]
    spec = importlib.util.spec_from_file_location(module_name, PARENT_MODULE_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


PARENT_T01 = _load_parent_t01()
FIXTURE: dict[str, Any] = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
CASES: list[dict[str, Any]] = FIXTURE["cases"]

TENANT_A = FIXTURE["tenants"]["tenant_a"]
TENANT_B = FIXTURE["tenants"]["tenant_b"]
DEVICE_A = FIXTURE["devices"]["device_a"]

ALL_MATRIX_ROLES = list(FIXTURE["matrix"].keys())
ALL_ACTIONS = list(FIXTURE["actions"])
UNLISTED_ROLE_ACTION_PAIRS = [
    (role, action)
    for role in ALL_MATRIX_ROLES
    for action in ALL_ACTIONS
    if action not in set(FIXTURE["matrix"][role])
]

ADMIN_TENANT_BINDING_CASES = [
    ("own_tenant_allowed", TENANT_A, TENANT_A, "allowed", "ok"),
    ("own_tenant_b_allowed", TENANT_B, TENANT_B, "allowed", "ok"),
    ("cross_tenant_a_to_b_denied", TENANT_A, TENANT_B, "denied", "tenant_mismatch"),
    ("cross_tenant_b_to_a_denied", TENANT_B, TENANT_A, "denied", "tenant_mismatch"),
    ("missing_context_tenant_denied", None, TENANT_A, "denied", "tenant_mismatch"),
    ("empty_context_tenant_denied", "", TENANT_A, "denied", "tenant_mismatch"),
    ("unscoped_object_tenant_denied", TENANT_A, None, "denied", "tenant_mismatch"),
    ("both_tenants_missing_denied", None, None, "denied", "tenant_mismatch"),
]

READ_INTERCHANGEABILITY_CASES = [
    (
        "catalog_reader_allowed_catalog_read",
        "catalog_reader",
        "catalog:read",
        None,
        None,
        "allowed",
        "ok",
    ),
    (
        "catalog_reader_denied_inventory_read_with_tenant",
        "catalog_reader",
        "inventory:read",
        TENANT_A,
        TENANT_A,
        "denied",
        "default_deny",
    ),
    (
        "catalog_reader_denied_inventory_read_without_context",
        "catalog_reader",
        "inventory:read",
        None,
        TENANT_A,
        "denied",
        "default_deny",
    ),
    (
        "user_allowed_inventory_read_own_tenant",
        "user",
        "inventory:read",
        TENANT_A,
        TENANT_A,
        "allowed",
        "ok",
    ),
    (
        "user_denied_catalog_read",
        "user",
        "catalog:read",
        TENANT_A,
        None,
        "denied",
        "default_deny",
    ),
    (
        "tenant_admin_allowed_inventory_read_own_tenant",
        "tenant_admin",
        "inventory:read",
        TENANT_A,
        TENANT_A,
        "allowed",
        "ok",
    ),
    (
        "tenant_admin_denied_catalog_read",
        "tenant_admin",
        "catalog:read",
        TENANT_A,
        None,
        "denied",
        "default_deny",
    ),
    (
        "collector_service_denied_catalog_read",
        "collector_service",
        "catalog:read",
        TENANT_A,
        None,
        "denied",
        "default_deny",
    ),
    (
        "collector_service_denied_inventory_read",
        "collector_service",
        "inventory:read",
        TENANT_A,
        TENANT_A,
        "denied",
        "default_deny",
    ),
    (
        "operator_denied_catalog_read",
        "operator",
        "catalog:read",
        None,
        None,
        "denied",
        "default_deny",
    ),
    (
        "operator_denied_inventory_read",
        "operator",
        "inventory:read",
        TENANT_A,
        TENANT_A,
        "denied",
        "default_deny",
    ),
    (
        "catalog_maintainer_denied_catalog_read",
        "catalog_maintainer",
        "catalog:read",
        None,
        None,
        "denied",
        "default_deny",
    ),
    (
        "catalog_maintainer_denied_inventory_read",
        "catalog_maintainer",
        "inventory:read",
        TENANT_A,
        TENANT_A,
        "denied",
        "default_deny",
    ),
]


def test_layout_synthetic_markers_and_no_package_inits() -> None:
    assert FIXTURE_PATH.is_file()
    assert DOC_PATH.is_file()
    assert PARENT_MODULE_PATH.is_file()

    for directory in (
        ROOT / "tests" / "contracts",
        ROOT / "docs",
        ROOT / "schemas",
        ROOT / "collectors",
        ROOT / "apps",
        ROOT / "tests" / "integration",
    ):
        if directory.exists():
            assert not (directory / "__init__.py").exists(), directory

    assert FIXTURE["synthetic_only"] is True
    assert FIXTURE["contains_real_pii_or_serials"] is False
    assert "UAD-E16-WP04-T01" in FIXTURE["issue_refs"]
    assert "UAD-E16-WP04-T01-ST01" in FIXTURE["issue_refs"]
    assert len({case["case_id"] for case in CASES}) == len(CASES)


def test_each_role_has_distinct_allowed_actions_and_doc_sync() -> None:
    matrix = FIXTURE["matrix"]
    assert len(matrix) == 6
    action_sets = [frozenset(actions) for actions in matrix.values()]
    assert all(action_sets), "Every declared role must have at least one explicit action"
    assert len(set(action_sets)) == len(action_sets), "Each role must have distinct allowed actions"

    # Admin rights extend user rights strictly with tenant:admin and stay distinct from all other roles.
    assert set(matrix["user"]) < set(matrix["tenant_admin"])
    assert set(matrix["tenant_admin"]) - set(matrix["user"]) == {"tenant:admin"}
    assert "tenant:admin" in FIXTURE["scope_rules"]["tenant_scoped"]

    # Doc-sync and ST01 contract guarantees in docs/security/authorization.md.
    doc_matrix = PARENT_T01._doc_matrix()
    assert doc_matrix == matrix
    doc_text = DOC_PATH.read_text(encoding="utf-8")
    assert "UAD-E16-WP04-T01-ST01" in doc_text
    assert "#1189" in doc_text
    assert "distinct set of allowed actions" in doc_text
    assert "not interchangeable" in doc_text
    assert "bound to an explicit tenant" in doc_text


@pytest.mark.parametrize("case", CASES, ids=[c["case_id"] for c in CASES])
def test_all_fixture_cases_against_parent_evaluator(case: dict[str, Any]) -> None:
    snapshot = copy.deepcopy(case)
    ctx = case["context"]
    obj = case["object"]
    decision, reason = PARENT_T01.evaluate(
        FIXTURE,
        case["role"],
        case["action"],
        context_tenant=ctx["tenant_id"],
        context_device=ctx["device_id"],
        object_tenant=obj["tenant_id"],
        object_device=obj["device_id"],
        opt_in=case.get("opt_in"),
    )
    assert decision == case["expected"]["decision"], case["case_id"]
    assert reason == case["expected"]["reason"], case["case_id"]
    assert case == snapshot


@pytest.mark.parametrize(
    ("role", "action"),
    UNLISTED_ROLE_ACTION_PAIRS,
    ids=[f"{role}__{action}" for role, action in UNLISTED_ROLE_ACTION_PAIRS],
)
def test_parameterized_unlisted_role_action_defaults_denied(role: str, action: str) -> None:
    decision, reason = PARENT_T01.evaluate(
        FIXTURE,
        role,
        action,
        context_tenant=TENANT_A,
        context_device=DEVICE_A,
        object_tenant=TENANT_A,
        object_device=DEVICE_A,
        opt_in={"operator_maintenance": True},
    )
    assert (decision, reason) == ("denied", "default_deny")


@pytest.mark.parametrize(
    ("case_id", "context_tenant", "object_tenant", "expected_decision", "expected_reason"),
    ADMIN_TENANT_BINDING_CASES,
    ids=[row[0] for row in ADMIN_TENANT_BINDING_CASES],
)
def test_admin_rights_bound_to_explicit_tenant(
    case_id: str,
    context_tenant: str | None,
    object_tenant: str | None,
    expected_decision: str,
    expected_reason: str,
) -> None:
    for action in FIXTURE["matrix"]["tenant_admin"]:
        decision, reason = PARENT_T01.evaluate(
            FIXTURE,
            "tenant_admin",
            action,
            context_tenant=context_tenant,
            context_device=DEVICE_A,
            object_tenant=object_tenant,
            object_device=DEVICE_A,
        )
        assert (decision, reason) == (expected_decision, expected_reason), (case_id, action)


@pytest.mark.parametrize(
    (
        "case_id",
        "role",
        "action",
        "context_tenant",
        "object_tenant",
        "expected_decision",
        "expected_reason",
    ),
    READ_INTERCHANGEABILITY_CASES,
    ids=[row[0] for row in READ_INTERCHANGEABILITY_CASES],
)
def test_global_catalog_read_and_tenant_inventory_read_not_interchangeable(
    case_id: str,
    role: str,
    action: str,
    context_tenant: str | None,
    object_tenant: str | None,
    expected_decision: str,
    expected_reason: str,
) -> None:
    decision, reason = PARENT_T01.evaluate(
        FIXTURE,
        role,
        action,
        context_tenant=context_tenant,
        context_device=DEVICE_A,
        object_tenant=object_tenant,
        object_device=None,
        opt_in={"operator_maintenance": True},
    )
    assert (decision, reason) == (expected_decision, expected_reason), case_id


@pytest.mark.parametrize(
    ("role", "action"),
    [
        ("synthetic_ghost_role", "inventory:read"),
        ("synthetic_ghost_role", "catalog:read"),
        ("synthetic_ghost_role", "tenant:admin"),
        ("tenant_admin", "synthetic:unknown_action"),
        ("catalog_reader", "synthetic:unknown_action"),
    ],
    ids=[
        "unknown_role_inventory_read",
        "unknown_role_catalog_read",
        "unknown_role_tenant_admin",
        "admin_unknown_action",
        "catalog_reader_unknown_action",
    ],
)
def test_unknown_roles_and_actions_fail_closed(role: str, action: str) -> None:
    decision, reason = PARENT_T01.evaluate(
        FIXTURE,
        role,
        action,
        context_tenant=TENANT_A,
        context_device=DEVICE_A,
        object_tenant=TENANT_A,
        object_device=DEVICE_A,
    )
    assert (decision, reason) == ("denied", "default_deny")
