"""Offline contract tests for UAD-E07-WP03-T01-ST01 (#540).

Replays every planned synthetic case in
``tests/fixtures/uad/tenant-device/user-accounts.json`` against the real user
accounts module (``schemas/user-data/user-accounts/user_accounts.py``) and
verifies all positive, negative/refusal, and edge-case invariants:

- Invite and activate: invitee addresses are stored only as normalized SHA-256
  digests; verified activation grants ``query`` and ``enroll`` in-tenant.
- Duplicate invitation: a second pending invitation for the same normalized
  address in a tenant is refused; revocation deactivates the pending account
  and permits a subsequent invitation; expired invitations do not block reuse.
- External identity with missing verification: ``email_verified: false``,
  omitted ``email_verified``, and mismatched email refuse activation and link
  nothing while keeping the account ``invited``.
- Suspended accounts: ``suspended`` accounts cannot ``query`` or ``enroll``;
  reactivation restores access; missing reasons and invalid transitions fail
  closed; ``deactivated`` is terminal.
- Issuer change: signing in through a new issuer with the same verified email
  provisions a distinct principal with ``account_id=None`` and no access until
  an explicit admin ``link_identity`` with reason and evidence links it.
- Unrelated identities never merge: identical email and display name never
  reuse invitations, never merge accounts, and cannot be cross-linked.
- Credentials never accepted: password/token/secret/api_key fields on invite,
  activate, or sign_in fail closed with zero state mutation.
- Tenant policy guards: non-admins cannot perform admin actions, cross-tenant
  operations fail closed, and expired invitations (including boundary) fail.

Python >= 3.12 standard library + pytest only; 100% offline; synthetic only.
"""
from __future__ import annotations

import ast
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import sys
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "uad" / "tenant-device" / "user-accounts.json"
MODULE_PATH = ROOT / "schemas" / "user-data" / "user-accounts" / "user_accounts.py"
IDENTITY_MODULE_PATH = (
    ROOT / "schemas" / "user-data" / "user-identity-model" / "user_identity_model.py"
)
PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E07-WP03-T01-ST01.md"
DOC_PATH = ROOT / "docs" / "planning" / "tenant-device" / "user-accounts.md"


def _load_module(mod_name: str, path: Path) -> Any:
    """Load a module from path with sys.modules registered before exec_module."""
    existing = sys.modules.get(mod_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(mod_name, path)
    assert spec is not None and spec.loader is not None, f"cannot load {path}"
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


_UA_MOD = _load_module("uad_e07_wp03_t01_user_accounts", MODULE_PATH)

AccountError = _UA_MOD.AccountError
AccountService = _UA_MOD.AccountService
CREDENTIAL_FIELDS: tuple[str, ...] = _UA_MOD.CREDENTIAL_FIELDS
address_hash = _UA_MOD.address_hash
run_case = _UA_MOD.run_case
run_fixture = _UA_MOD.run_fixture

FIXTURE: dict[str, Any] = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
ROLES: list[dict[str, str]] = FIXTURE["roles"]
ROLE_MAP: dict[tuple[str, str], str] = {
    (r["tenant_id"], r["principal_id"]): r["role"] for r in ROLES
}
CASES: list[dict[str, Any]] = FIXTURE["cases"]
CASES_BY_NAME: dict[str, dict[str, Any]] = {case["name"]: case for case in CASES}

TENANT_A = "7d1f0c52-3e8a-4b6e-9f21-0a5c3b7e8d14"
ADMIN_A = "1a6e8f30-9b24-4c71-a5d3-7e0f2b84c169"
MEMBER_A = "c48d2e71-05fa-4b3c-9e86-2d17a9f0b453"
TENANT_B = "e2b94a17-6c03-4d58-8a7f-51c9d0e3b726"
ADMIN_B = "3e8c51a9-7f06-4d2b-a4e7-19b0c6d83f52"
OWNER_A = "9f4b2c81-12de-4a67-8c34-5e7a1d90b218"

ISS_ONE = "https://idp-one.example.invalid"
ISS_TWO = "https://idp-two.example.invalid"
ADDR_SYNTHETIC = "synthetic.person@example.invalid"

EXPECTED_CASE_NAMES = (
    "invite-and-activate",
    "duplicate-invitation",
    "external-identity-missing-verification",
    "suspended-account-cannot-query-or-enroll",
    "issuer-change-needs-explicit-link",
    "unrelated-identities-never-merge",
    "credentials-never-accepted",
    "tenant-policy-guards",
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

FORBIDDEN_OFFLINE_IMPORTS = frozenset(
    {"socket", "urllib", "http", "requests", "httpx", "subprocess"}
)


def _new_service(extra_roles: dict[tuple[str, str], str] | None = None) -> AccountService:
    roles = dict(ROLE_MAP)
    if extra_roles:
        roles.update(extra_roles)
    return AccountService(roles)


def _run_full_fixture_replay() -> dict[str, Any]:
    """Replay every case in user-accounts.json and retain digest and states."""
    fixture_digest = hashlib.sha256(FIXTURE_PATH.read_bytes()).hexdigest()
    case_results: list[dict[str, Any]] = []
    unexpected_outputs: list[str] = []

    for case in CASES:
        failures = run_case(case, ROLES)
        unexpected_outputs.extend(failures)
        has_refusal = any(step.get("expect_error") for step in case["steps"])
        has_pass = any(not step.get("expect_error") for step in case["steps"])
        case_results.append(
            {
                "case_id": case["name"],
                "disposition": case["disposition"],
                "has_pass_steps": has_pass,
                "has_refusal_steps": has_refusal,
                "passed": not failures,
            }
        )

    return {
        "fixture_path": str(FIXTURE_PATH.relative_to(ROOT)),
        "fixture_sha256": fixture_digest,
        "case_results": case_results,
        "unexpected_outputs": unexpected_outputs,
    }


def test_fixture_metadata_synthetic_boundaries_and_planned_cases() -> None:
    assert FIXTURE["contract"] == "uad.user-accounts"
    assert FIXTURE["contract_version"] == "1.0.0"
    assert FIXTURE["synthetic"] is True
    assert isinstance(FIXTURE["input_contract"], dict)
    assert isinstance(FIXTURE["output_shape"], dict)
    assert len(ROLES) >= 3

    raw_text = FIXTURE_PATH.read_text(encoding="utf-8")
    for pattern in FORBIDDEN_SECRET_PATTERNS:
        assert not pattern.search(raw_text), f"forbidden secret pattern matched: {pattern.pattern}"
    assert "example.invalid" in raw_text

    prompt_text = PROMPT_PATH.read_text(encoding="utf-8")
    assert "user-accounts.json" in prompt_text
    doc_text = DOC_PATH.read_text(encoding="utf-8")
    assert "8 cases" in doc_text
    for documented_case in (
        "suspended-account-cannot-query-or-enroll",
        "unrelated-identities-never-merge",
        "issuer-change-needs-explicit-link",
    ):
        assert documented_case in doc_text

    case_names = [case["name"] for case in CASES]
    assert len(case_names) == len(set(case_names)), "duplicate case names in user-accounts.json"
    assert tuple(case_names) == EXPECTED_CASE_NAMES

    for case in CASES:
        assert case["input"].strip()
        assert case["expected_output"].strip()
        assert case["disposition"].strip()
        assert isinstance(case["steps"], list) and case["steps"]


def test_contracts_dir_has_no_init_and_modules_are_offline_stdlib_only() -> None:
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()

    for mod_path in (MODULE_PATH, IDENTITY_MODULE_PATH):
        source = mod_path.read_text(encoding="utf-8")
        tree = ast.parse(source, filename=str(mod_path))
        imported: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    imported.add(alias.name.split(".")[0])
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module.split(".")[0])
        assert not (imported & FORBIDDEN_OFFLINE_IMPORTS), f"disallowed import in {mod_path}: {imported}"

    svc = _new_service()
    identity_mod = sys.modules["uad_user_identity_model_for_accounts"]
    assert Path(identity_mod.__file__).samefile(IDENTITY_MODULE_PATH)
    assert svc.directory is not None


def test_full_fixture_replay_retains_case_ids_digest_and_zero_unexpected_outputs() -> None:
    report_a = _run_full_fixture_replay()
    report_b = _run_full_fixture_replay()

    assert re.fullmatch(r"[0-9a-f]{64}", report_a["fixture_sha256"])
    assert report_a == report_b
    assert report_a["unexpected_outputs"] == []
    assert run_fixture(FIXTURE_PATH) == []
    assert [entry["case_id"] for entry in report_a["case_results"]] == list(EXPECTED_CASE_NAMES)
    assert all(entry["passed"] for entry in report_a["case_results"])
    assert any(entry["has_refusal_steps"] for entry in report_a["case_results"])


@pytest.mark.parametrize("case_name", EXPECTED_CASE_NAMES)
def test_planned_fixture_case_replay(case_name: str) -> None:
    failures = run_case(CASES_BY_NAME[case_name], ROLES)
    assert failures == []


def test_invite_and_activate_hashes_address_and_authorizes_only_known_actions() -> None:
    svc = _new_service()
    invited = svc.invite(
        TENANT_A,
        "inv-synth-1",
        "  Synthetic.Person@Example.INVALID ",
        ADMIN_A,
        "synthetic onboarding",
        "2026-06-08T00:00:00+00:00",
        "2026-06-01T00:00:00+00:00",
    )
    assert invited == {"account_id": "acct-1", "state": "invited"}
    expected_digest = address_hash(ADDR_SYNTHETIC)
    assert expected_digest.startswith("sha256:")
    assert svc.invitations["inv-synth-1"]["address_hash"] == expected_digest

    activated = svc.activate(
        TENANT_A,
        "inv-synth-1",
        {
            "iss": ISS_ONE,
            "sub": "subject-a",
            "email": ADDR_SYNTHETIC,
            "email_verified": True,
        },
        "2026-06-02T00:00:00+00:00",
    )
    assert activated["account_id"] == "acct-1"
    assert activated["state"] == "active"
    principal_id = activated["principal_id"]

    assert svc.authorize(TENANT_A, principal_id, "query") is True
    assert svc.authorize(TENANT_A, principal_id, "enroll") is True
    assert svc.authorize(TENANT_A, principal_id, "admin_override") is False

    stored = json.dumps([svc.accounts, svc.invitations, svc.audit]).lower()
    assert ADDR_SYNTHETIC not in stored
    assert svc.accounts["acct-1"]["history"] == [
        {
            "from": "invited",
            "to": "active",
            "actor": principal_id,
            "reason": "invitation accepted",
            "at": "2026-06-02T00:00:00+00:00",
        }
    ]
    assert [entry["event"] for entry in svc.audit] == ["invited", "active"]


def test_duplicate_invitation_refusal_revocation_and_expiry_reuse() -> None:
    svc = _new_service()
    first = svc.invite(
        TENANT_A,
        "inv-1",
        ADDR_SYNTHETIC,
        ADMIN_A,
        "synthetic onboarding",
        "2026-06-08T00:00:00+00:00",
        "2026-06-01T00:00:00+00:00",
    )
    with pytest.raises(AccountError, match="duplicate invitation"):
        svc.invite(
            TENANT_A,
            "inv-2",
            "  SYNTHETIC.PERSON@EXAMPLE.INVALID ",
            ADMIN_A,
            "duplicate attempt",
            "2026-06-08T00:00:00+00:00",
            "2026-06-02T00:00:00+00:00",
        )
    assert "inv-2" not in svc.invitations

    # Same address in another tenant is independent and permitted.
    other_tenant = svc.invite(
        TENANT_B,
        "inv-b-1",
        ADDR_SYNTHETIC,
        ADMIN_B,
        "tenant b onboarding",
        "2026-06-08T00:00:00+00:00",
        "2026-06-02T00:00:00+00:00",
    )
    assert other_tenant["state"] == "invited"

    svc.revoke_invitation(
        TENANT_A,
        "inv-1",
        ADMIN_A,
        "sent to wrong team",
        "2026-06-02T01:00:00+00:00",
    )
    assert svc.invitations["inv-1"]["state"] == "revoked"
    assert svc.accounts[first["account_id"]]["state"] == "deactivated"

    # Re-inviting after revocation succeeds; expired invitation also does not block.
    second = svc.invite(
        TENANT_A,
        "inv-3",
        ADDR_SYNTHETIC,
        ADMIN_A,
        "re-invite after revoke",
        "2026-06-05T00:00:00+00:00",
        "2026-06-02T02:00:00+00:00",
    )
    assert second["state"] == "invited"
    third = svc.invite(
        TENANT_A,
        "inv-4",
        ADDR_SYNTHETIC,
        ADMIN_A,
        "re-invite after expiry",
        "2026-06-12T00:00:00+00:00",
        "2026-06-05T00:00:00+00:00",
    )
    assert third["state"] == "invited"


def test_external_identity_missing_or_mismatched_verification_links_nothing() -> None:
    svc = _new_service()
    acct = svc.invite(
        TENANT_A,
        "inv-1",
        ADDR_SYNTHETIC,
        ADMIN_A,
        "synthetic onboarding",
        "2026-06-08T00:00:00+00:00",
        "2026-06-01T00:00:00+00:00",
    )["account_id"]

    bad_claims_list = [
        {"iss": ISS_ONE, "sub": "subject-a", "email": ADDR_SYNTHETIC, "email_verified": False},
        {"iss": ISS_ONE, "sub": "subject-a", "email": ADDR_SYNTHETIC},
        {"iss": ISS_ONE, "sub": "subject-a", "email": ADDR_SYNTHETIC, "email_verified": "true"},
        {"iss": ISS_ONE, "sub": "subject-a", "email": "other.synthetic@example.invalid", "email_verified": True},
        {"iss": ISS_ONE, "sub": "subject-a", "email_verified": True},
    ]
    for bad_claims in bad_claims_list:
        with pytest.raises(AccountError):
            svc.activate(TENANT_A, "inv-1", bad_claims, "2026-06-02T00:00:00+00:00")
        assert svc.accounts[acct]["state"] == "invited"
        assert svc.accounts[acct]["federated_links"] == []
        assert svc.invitations["inv-1"]["state"] == "pending"

    res = svc.activate(
        TENANT_A,
        "inv-1",
        {"iss": ISS_ONE, "sub": "subject-a", "email": ADDR_SYNTHETIC, "email_verified": True},
        "2026-06-02T01:00:00+00:00",
    )
    assert res["state"] == "active"
    assert len(svc.accounts[acct]["federated_links"]) == 1


def test_suspended_and_deactivated_account_state_machine_and_authorization() -> None:
    svc = _new_service()
    acct = svc.invite(
        TENANT_A,
        "inv-1",
        ADDR_SYNTHETIC,
        ADMIN_A,
        "synthetic onboarding",
        "2026-06-08T00:00:00+00:00",
        "2026-06-01T00:00:00+00:00",
    )["account_id"]
    p1 = svc.activate(
        TENANT_A,
        "inv-1",
        {"iss": ISS_ONE, "sub": "subject-a", "email": ADDR_SYNTHETIC, "email_verified": True},
        "2026-06-02T00:00:00+00:00",
    )["principal_id"]

    svc.set_state(TENANT_A, acct, "suspended", ADMIN_A, "policy review", "2026-06-03T00:00:00+00:00")
    assert svc.authorize(TENANT_A, p1, "query") is False
    assert svc.authorize(TENANT_A, p1, "enroll") is False

    with pytest.raises(AccountError, match="reason is required"):
        svc.set_state(TENANT_A, acct, "active", ADMIN_A, "", "2026-06-03T01:00:00+00:00")

    svc.set_state(TENANT_A, acct, "active", ADMIN_A, "review complete", "2026-06-04T00:00:00+00:00")
    assert svc.authorize(TENANT_A, p1, "query") is True
    assert svc.authorize(TENANT_A, p1, "enroll") is True

    svc.set_state(TENANT_A, acct, "deactivated", ADMIN_A, "offboarding", "2026-06-05T00:00:00+00:00")
    assert svc.authorize(TENANT_A, p1, "query") is False
    assert svc.authorize(TENANT_A, p1, "enroll") is False

    for target_state in ("active", "suspended", "deactivated"):
        with pytest.raises(AccountError, match="cannot move from deactivated"):
            svc.set_state(TENANT_A, acct, target_state, ADMIN_A, "attempted reopen", "2026-06-06T00:00:00+00:00")


def test_issuer_change_and_unrelated_identities_never_auto_merge() -> None:
    svc = _new_service()
    acct1 = svc.invite(
        TENANT_A,
        "inv-1",
        ADDR_SYNTHETIC,
        ADMIN_A,
        "synthetic onboarding",
        "2026-06-08T00:00:00+00:00",
        "2026-06-01T00:00:00+00:00",
    )["account_id"]
    p1 = svc.activate(
        TENANT_A,
        "inv-1",
        {
            "iss": ISS_ONE,
            "sub": "subject-a",
            "email": ADDR_SYNTHETIC,
            "display_name": "Synthetic Person",
            "email_verified": True,
        },
        "2026-06-02T00:00:00+00:00",
    )["principal_id"]

    # New issuer with identical verified email -> new principal, no account, no access.
    sign_in_new_iss = svc.sign_in(
        TENANT_A,
        {
            "iss": ISS_TWO,
            "sub": "subject-a-migrated",
            "email": ADDR_SYNTHETIC,
            "display_name": "Synthetic Person",
            "email_verified": True,
        },
        "2026-06-03T00:00:00+00:00",
    )
    p2 = sign_in_new_iss["principal_id"]
    assert p2 != p1
    assert sign_in_new_iss["account_id"] is None
    assert svc.authorize(TENANT_A, p2, "query") is False
    assert svc.authorize(TENANT_A, p2, "enroll") is False

    # Link refuses missing reason or missing evidence, and refuses non-admin actor.
    with pytest.raises(AccountError, match="reason and evidence"):
        svc.link_identity(TENANT_A, acct1, p2, ISS_TWO, ADMIN_A, "", ["synthetic-ticket-9"], "2026-06-04T00:00:00+00:00")
    with pytest.raises(AccountError, match="reason and evidence"):
        svc.link_identity(TENANT_A, acct1, p2, ISS_TWO, ADMIN_A, "provider migration", [], "2026-06-04T00:00:00+00:00")
    with pytest.raises(AccountError, match="owner or admin"):
        svc.link_identity(TENANT_A, acct1, p2, ISS_TWO, MEMBER_A, "provider migration", ["synthetic-ticket-9"], "2026-06-04T00:00:00+00:00")

    svc.link_identity(
        TENANT_A,
        acct1,
        p2,
        ISS_TWO,
        ADMIN_A,
        "provider migration",
        [{"source": "synthetic-ticket-9"}],
        "2026-06-04T01:00:00+00:00",
    )
    assert svc.authorize(TENANT_A, p2, "query") is True
    assert svc.authorize(TENANT_A, p2, "enroll") is True
    assert svc.sign_in(TENANT_A, {"iss": ISS_TWO, "sub": "subject-a-migrated"}, "2026-06-04T02:00:00+00:00")["account_id"] == acct1

    # Distinct subject with same email/display_name gets separate account and cannot link across accounts.
    svc.invite(
        TENANT_A,
        "inv-2",
        ADDR_SYNTHETIC,
        ADMIN_A,
        "second person onboarding",
        "2026-06-10T00:00:00+00:00",
        "2026-06-05T00:00:00+00:00",
    )
    res2 = svc.activate(
        TENANT_A,
        "inv-2",
        {
            "iss": ISS_ONE,
            "sub": "subject-b",
            "email": ADDR_SYNTHETIC,
            "display_name": "Synthetic Person",
            "email_verified": True,
        },
        "2026-06-05T01:00:00+00:00",
    )
    assert res2["account_id"] != acct1
    with pytest.raises(AccountError, match="belongs to another account"):
        svc.link_identity(
            TENANT_A,
            acct1,
            res2["principal_id"],
            ISS_ONE,
            ADMIN_A,
            "wrong merge attempt",
            ["synthetic-ticket-10"],
            "2026-06-05T02:00:00+00:00",
        )

    # An already-linked identity cannot activate a third invitation in the same tenant.
    svc.invite(
        TENANT_A,
        "inv-3",
        "other.synthetic@example.invalid",
        ADMIN_A,
        "third invite",
        "2026-06-12T00:00:00+00:00",
        "2026-06-06T00:00:00+00:00",
    )
    with pytest.raises(AccountError, match="already has an account"):
        svc.activate(
            TENANT_A,
            "inv-3",
            {"iss": ISS_ONE, "sub": "subject-a", "email": "other.synthetic@example.invalid", "email_verified": True},
            "2026-06-06T01:00:00+00:00",
        )


@pytest.mark.parametrize("cred_field", (*CREDENTIAL_FIELDS, "Password", "ID_Token"))
def test_credentials_are_never_accepted_on_invite_activate_or_sign_in(cred_field: str) -> None:
    svc = _new_service()
    with pytest.raises(AccountError, match="credentials are never accepted"):
        svc.invite(
            TENANT_A,
            "inv-cred",
            ADDR_SYNTHETIC,
            ADMIN_A,
            "synthetic onboarding",
            "2026-06-08T00:00:00+00:00",
            "2026-06-01T00:00:00+00:00",
            **{cred_field: "fake-credential-placeholder"},
        )
    assert svc.accounts == {}
    assert svc.invitations == {}

    acct = svc.invite(
        TENANT_A,
        "inv-ok",
        ADDR_SYNTHETIC,
        ADMIN_A,
        "synthetic onboarding",
        "2026-06-08T00:00:00+00:00",
        "2026-06-01T00:00:00+00:00",
    )["account_id"]

    with pytest.raises(AccountError, match="credentials are never accepted"):
        svc.activate(
            TENANT_A,
            "inv-ok",
            {
                "iss": ISS_ONE,
                "sub": "subject-a",
                "email": ADDR_SYNTHETIC,
                "email_verified": True,
                cred_field: "fake-credential-placeholder",
            },
            "2026-06-02T00:00:00+00:00",
        )
    assert svc.accounts[acct]["state"] == "invited"

    with pytest.raises(AccountError, match="credentials are never accepted"):
        svc.sign_in(
            TENANT_A,
            {
                "iss": ISS_ONE,
                "sub": "subject-a",
                cred_field: "fake-credential-placeholder",
            },
            "2026-06-02T00:00:00+00:00",
        )


def test_tenant_isolation_role_enforcement_and_expiration_boundary() -> None:
    svc = _new_service({(TENANT_A, OWNER_A): "owner"})

    # Plain member cannot invite or mutate state.
    with pytest.raises(AccountError, match="owner or admin"):
        svc.invite(
            TENANT_A,
            "inv-member",
            ADDR_SYNTHETIC,
            MEMBER_A,
            "synthetic onboarding",
            "2026-06-08T00:00:00+00:00",
            "2026-06-01T00:00:00+00:00",
        )

    # Owner role is permitted.
    acct = svc.invite(
        TENANT_A,
        "inv-owner",
        ADDR_SYNTHETIC,
        OWNER_A,
        "owner onboarding",
        "2026-06-08T00:00:00+00:00",
        "2026-06-01T00:00:00+00:00",
    )["account_id"]

    # Cross-tenant admin cannot revoke, activate, or mutate tenant A's records.
    with pytest.raises(AccountError, match="no pending invitation"):
        svc.revoke_invitation(TENANT_B, "inv-owner", ADMIN_B, "cross tenant", "2026-06-02T00:00:00+00:00")
    with pytest.raises(AccountError, match="account not found in tenant"):
        svc.set_state(TENANT_B, acct, "suspended", ADMIN_B, "cross tenant", "2026-06-02T00:00:00+00:00")
    with pytest.raises(AccountError, match="invitation not found in tenant"):
        svc.activate(
            TENANT_B,
            "inv-owner",
            {"iss": ISS_ONE, "sub": "subject-a", "email": ADDR_SYNTHETIC, "email_verified": True},
            "2026-06-02T00:00:00+00:00",
        )

    # Exact expiry timestamp fails closed (at >= expires_at).
    with pytest.raises(AccountError, match="invitation expired"):
        svc.activate(
            TENANT_A,
            "inv-owner",
            {"iss": ISS_ONE, "sub": "subject-a", "email": ADDR_SYNTHETIC, "email_verified": True},
            "2026-06-08T00:00:00+00:00",
        )
    assert svc.accounts[acct]["state"] == "invited"


def test_negative_controls_detect_weakened_invariants(monkeypatch: pytest.MonkeyPatch) -> None:
    # 1. Ignoring suspension must fail the suspended-account fixture case.
    monkeypatch.setattr(
        AccountService,
        "authorize",
        lambda self, tenant_id, principal_id, action: self.account_for(tenant_id, principal_id) is not None,
    )
    assert run_case(CASES_BY_NAME["suspended-account-cannot-query-or-enroll"], ROLES)
    monkeypatch.undo()

    # 2. Skipping email_verified check must fail the missing-verification fixture case.
    orig_activate = AccountService.activate
    monkeypatch.setattr(
        AccountService,
        "activate",
        lambda self, tenant_id, invitation_id, claims, at: orig_activate(
            self, tenant_id, invitation_id, dict(claims, email_verified=True), at
        ),
    )
    assert run_case(CASES_BY_NAME["external-identity-missing-verification"], ROLES)
    monkeypatch.undo()

    # 3. Auto-linking by email on sign_in must fail the issuer-change fixture case.
    orig_sign_in = AccountService.sign_in

    def auto_link_by_email(self: AccountService, tenant_id: str, claims: dict[str, Any], at: str) -> dict[str, Any]:
        res = orig_sign_in(self, tenant_id, claims, at)
        if res["account_id"] is None and claims.get("email"):
            for inv in self.invitations.values():
                if inv["address_hash"] == address_hash(claims["email"]) and inv["state"] == "used":
                    self.accounts[inv["account_id"]]["federated_links"].append(
                        {"principal_id": res["principal_id"], "issuer": claims["iss"], "ended_at": None}
                    )
                    res["account_id"] = inv["account_id"]
        return res

    monkeypatch.setattr(AccountService, "sign_in", auto_link_by_email)
    assert run_case(CASES_BY_NAME["issuer-change-needs-explicit-link"], ROLES)
