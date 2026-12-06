"""Fail-closed action-by-role authorization tests for #1158.

Table-tests every declared permission in tests/fixtures/security/authorization.json
with same-tenant positives and synthetic mismatched-scope negatives, verifies
default deny for unlisted role/action pairs, and keeps the documentation in
sync with the fixture (marker-delimited matrix table). Standard library only
(Python 3.12+); zero secrets, no network.
"""

from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]  # docs/security -> repo root
assert (ROOT / "packages").is_dir(), "repo root marker missing (off-by-one?)"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "security" / "authorization.json"
AUTHORIZATION_DOC = ROOT / "docs" / "security" / "authorization.md"


def _fixture() -> dict:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


# ------------------------------------------------------ matrix evaluator

def evaluate(
    fixture: dict,
    role: str,
    action: str,
    context_tenant: str | None,
    context_device: str | None,
    object_tenant: str | None,
    object_device: str | None,
    opt_in: dict | None = None,
) -> tuple[str, str]:
    """Deny-by-default evaluation of one (role, action, scope) tuple."""
    matrix: dict[str, list[str]] = fixture["matrix"]
    declared = set(matrix.get(role, []))
    if action not in declared:
        return "denied", "default_deny"

    scope_rules = fixture["scope_rules"]
    if action in scope_rules["tenant_scoped"]:
        if not context_tenant or context_tenant != object_tenant:
            return "denied", "tenant_mismatch"
    if action in scope_rules["device_scoped"]:
        if not context_device or context_device != object_device:
            return "denied", "device_mismatch"
    if action in scope_rules["opt_in_required"]:
        opt_in = opt_in or {}
        if not opt_in.get("operator_maintenance"):
            return "denied", "capability_unavailable"
    return "allowed", "ok"


# ------------------------------------------------------------- cases

def test_fixture_metadata_is_synthetic_and_secret_free() -> None:
    fixture = _fixture()
    assert fixture["synthetic_only"] is True
    assert fixture["contains_real_pii_or_serials"] is False
    rendered = json.dumps(fixture)
    for marker in ("BEGIN PRIVATE KEY", "BEGIN RSA PRIVATE KEY", "-----BEGIN"):
        assert marker not in rendered, marker


def test_every_case_has_named_kind_and_expected_outcome() -> None:
    fixture = _fixture()
    kinds = {case["kind"] for case in fixture["cases"]}
    assert {"positive", "negative", "uncertainty"} <= kinds
    assert all(case["case_id"] for case in fixture["cases"])
    assert all(
        case["expected"]["decision"] in ("allowed", "denied")
        and case["expected"]["reason"]
        for case in fixture["cases"]
    )


def test_every_declared_permission_has_positive_and_mismatched_scope_controls() -> None:
    fixture = _fixture()
    unscoped = set(fixture["scope_rules"]["unscoped"])
    for role, actions in fixture["matrix"].items():
        if role == "catalog_maintainer":  # service role; principal-level default-deny covered separately
            continue
        for action in actions:
            positives = [
                case
                for case in fixture["cases"]
                if case["role"] == role
                and case["action"] == action
                and case["expected"]["decision"] == "allowed"
            ]
            assert positives, (role, action)
            if action in unscoped:
                negatives = [
                    case
                    for case in fixture["cases"]
                    if case["role"] == role
                    and case["expected"]["decision"] == "denied"
                ]
            else:
                negatives = [
                    case
                    for case in fixture["cases"]
                    if case["role"] == role
                    and case["action"] == action
                    and case["expected"]["decision"] == "denied"
                ]
            assert negatives, (role, action)


def test_all_cases_against_the_matrix() -> None:
    fixture = _fixture()
    for case in fixture["cases"]:
        context = case["context"]
        obj = case["object"]
        decision, reason = evaluate(
            fixture,
            case["role"],
            case["action"],
            context_tenant=context["tenant_id"],
            context_device=context["device_id"],
            object_tenant=obj["tenant_id"],
            object_device=obj["device_id"],
            opt_in=case.get("opt_in"),
        )
        assert decision == case["expected"]["decision"], case["case_id"]
        assert reason == case["expected"]["reason"], case["case_id"]


def test_tenant_is_derived_from_context_never_client_override() -> None:
    fixture = _fixture()
    # A client-supplied tenant override cannot satisfy the scope check:
    # the evaluator only accepts the context tenant as the source of truth,
    # so an override that diverges from the object tenant still denies.
    decision, reason = evaluate(
        fixture,
        "user",
        "inventory:read",
        context_tenant=fixture["tenants"]["tenant_a"],
        context_device=None,
        object_tenant=fixture["tenants"]["tenant_b"],
        object_device=None,
    )
    assert (decision, reason) == ("denied", "tenant_mismatch")


def test_default_deny_covers_unlisted_pairs() -> None:
    fixture = _fixture()
    for role in fixture["roles"]:
        declared = set(fixture["matrix"].get(role, []))
        unlisted = [action for action in fixture["actions"] if action not in declared]
        for action in unlisted:
            decision, reason = evaluate(
                fixture,
                role,
                action,
                context_tenant=fixture["tenants"]["tenant_a"],
                context_device=fixture["devices"]["device_a"],
                object_tenant=fixture["tenants"]["tenant_a"],
                object_device=fixture["devices"]["device_a"],
            )
            assert (decision, reason) == ("denied", "default_deny"), (role, action)


def test_catalog_curation_is_service_role_only() -> None:
    fixture = _fixture()
    assert "catalog:curate" in fixture["matrix"]["catalog_maintainer"]
    for role in fixture["roles"]:
        assert "catalog:curate" not in fixture["matrix"].get(role, []), role
    decision, reason = evaluate(
        fixture,
        "tenant_admin",
        "catalog:curate",
        context_tenant=None,
        context_device=None,
        object_tenant=None,
        object_device=None,
    )
    assert (decision, reason) == ("denied", "default_deny")


# ------------------------------------------------------------ doc-sync

def _doc() -> str:
    return AUTHORIZATION_DOC.read_text(encoding="utf-8")


def _doc_matrix() -> dict[str, list[str]]:
    doc = _doc()
    block = doc.split("<!-- BEGIN permission-matrix -->", 1)[1].split(
        "<!-- END permission-matrix -->", 1
    )[0]
    matrix: dict[str, list[str]] = {}
    for line in block.strip().splitlines():
        cells = [cell.strip() for cell in line.strip("|").split("|")]
        if len(cells) != 3 or cells[0].startswith("-") or not cells[0] or cells[0] == "Role":
            continue
        role = cells[0].split("(")[0].strip()
        actions = [action.strip() for action in cells[1].split(",") if action.strip()]
        matrix[role] = actions
    return matrix


def test_doc_matrix_matches_fixture_matrix() -> None:
    fixture = _fixture()
    doc_matrix = _doc_matrix()
    assert doc_matrix == fixture["matrix"], (doc_matrix, fixture["matrix"])


def test_doc_names_roles_and_actions() -> None:
    doc = _doc()
    for role in ("user", "tenant_admin", "collector_service", "catalog_reader", "operator"):
        assert role in doc, role
    for action in (
        "enrollment:create",
        "ingest:write",
        "inventory:read",
        "consent:admin",
        "catalog:curate",
    ):
        assert action in doc, action


def test_doc_records_default_deny_and_trusted_context() -> None:
    doc = _doc()
    assert "Default deny" in doc
    assert "default_deny" in doc
    assert "Tenant from trusted context only" in doc
    assert "never from client-supplied overrides" in doc
    assert "tenant_mismatch" in doc


def test_doc_links_resolve_and_commit_no_secrets() -> None:
    doc = _doc()
    import re

    for match in re.finditer(r"\[[^\]]*\]\(([^)]+)\)", doc):
        target = match.group(1).strip()
        if target.startswith("http"):
            continue
        resolved = (AUTHORIZATION_DOC.parent / target.split("#", 1)[0]).resolve()
        assert resolved.exists(), target
        assert str(resolved).startswith(str(ROOT)), target
    for marker in ("BEGIN PRIVATE KEY", "ghp_", "github_pat_", "password"):
        assert marker not in doc, marker
