"""Offline contract tests for UAD-E13-WP03-T01-ST01 (#945).

Exercises every synthetic table-test case and negative control at
``tests/fixtures/uad/e13/auth/policy/`` against the parent T01 authorization
policy module (``services/api/auth/policy/``) and E13-02 identity resolution
(``services/api/auth/identity/``). Python 3.12+ stdlib only, 100% offline,
synthetic data only.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import secrets
import sys

import pytest

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from services.api.architecture.contracts.api_errors import validate_error_envelope  # noqa: E402
from services.api.auth.identity import (  # noqa: E402
    IdentityRecord,
    PrincipalResolver,
    PrincipalType,
    SigningKeyRecord,
    StubIdentityStore,
    sign_identity_token,
)
from services.api.auth.policy import (  # noqa: E402
    AuthorizationPolicyEngine,
    EnrollmentRecord,
    MembershipRecord,
    ObjectRecord,
    PolicyDenied,
    StubEnrollmentStore,
    StubMembershipStore,
    StubObjectStore,
)

FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e13" / "auth" / "policy"
CASES_PATH = FIXTURE_DIR / "cases.json"
CONTROLS_PATH = FIXTURE_DIR / "negative-controls.json"
README_PATH = FIXTURE_DIR / "README.md"
POLICY_DIR = ROOT / "services" / "api" / "auth" / "policy"
CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e13-03-auth-policy.md"

CASES_DATA = json.loads(CASES_PATH.read_text(encoding="utf-8"))
CONTROLS_DATA = json.loads(CONTROLS_PATH.read_text(encoding="utf-8"))

BASE_TIME = datetime.fromisoformat(CASES_DATA["base_time"])
REQUEST_ID = CASES_DATA["request_id"]
RUNTIME_KEY = secrets.token_bytes(32)

ROLE_CASES = CASES_DATA["role_derivation_cases"]
ENDPOINT_CASES = CASES_DATA["endpoint_cases"]
OBJECT_CASES = CASES_DATA["object_cases"]
NEGATIVE_CONTROLS = CONTROLS_DATA["controls"]


def _parse_optional_dt(value: str | None) -> datetime | None:
    if value is None:
        return None
    return datetime.fromisoformat(value).astimezone(timezone.utc)


class SyntheticPolicyHarness:
    """Builds isolated identity and policy stores from the E13 ST01 fixtures."""

    def __init__(self) -> None:
        self.now = BASE_TIME.astimezone(timezone.utc)
        self.identities_by_actor = {
            name: next(
                item
                for item in CASES_DATA["identities"]
                if item["credential_id"] == cred_id
            )
            for name, cred_id in CASES_DATA["credentials"].items()
        }

        identity_records: dict[str, IdentityRecord] = {}
        for item in CASES_DATA["identities"]:
            ptype = PrincipalType(item["principal_type"])
            identity_records[item["credential_id"]] = IdentityRecord(
                credential_id=item["credential_id"],
                principal_type=ptype,
                tenant_id=item["tenant_id"],
                subject_id=item.get("subject_id"),
                device_id=item.get("device_id"),
            )

        self.keyring = {
            "kid-synthetic-test-01": SigningKeyRecord(
                kid="kid-synthetic-test-01",
                secret=RUNTIME_KEY,
                not_before=self.now - timedelta(hours=1),
                expires_at=self.now + timedelta(hours=24),
            )
        }
        self.resolver = PrincipalResolver(
            expected_issuer=CASES_DATA["issuer"],
            expected_audience=CASES_DATA["audience"],
            keyring=self.keyring,
            identity_store=StubIdentityStore(identity_records),
        )

        self.object_store = StubObjectStore()
        for record in CASES_DATA["object_records"]:
            self.object_store.register(
                ObjectRecord(
                    object_id=record["object_id"],
                    object_type=record["object_type"],
                    tenant_id=record["tenant_id"],
                    owner_subject_id=record.get("owner_subject_id"),
                    device_id=record.get("device_id"),
                )
            )

        self.membership_store = StubMembershipStore()
        for record in CASES_DATA["memberships"]:
            self.membership_store.register(
                MembershipRecord(
                    subject_id=record["subject_id"],
                    tenant_id=record["tenant_id"],
                    role=record["role"],
                    revoked=record.get("revoked", False),
                    expires_at=_parse_optional_dt(record.get("expires_at")),
                )
            )

        self.enrollment_store = StubEnrollmentStore()
        for record in CASES_DATA["enrollments"]:
            self.enrollment_store.register(
                EnrollmentRecord(
                    credential_id=record["credential_id"],
                    collector_id=record["collector_id"],
                    tenant_id=record["tenant_id"],
                    device_id=record["device_id"],
                    enrolled=record.get("enrolled", True),
                    expires_at=_parse_optional_dt(record.get("expires_at")),
                )
            )

        self.engine = AuthorizationPolicyEngine(
            object_store=self.object_store,
            membership_store=self.membership_store,
            enrollment_store=self.enrollment_store,
            now=self.now,
        )

    def resolve_actor(self, actor: str, scopes_override: list[str] | None = None):
        spec = self.identities_by_actor[actor]
        scopes = scopes_override if scopes_override is not None else spec["default_scopes"]
        claims: dict = {
            "iss": CASES_DATA["issuer"],
            "aud": CASES_DATA["audience"],
            "iat": int(self.now.timestamp()),
            "exp": int((self.now + timedelta(hours=1)).timestamp()),
            "principal_type": spec["principal_type"],
            "tenant_id": spec["tenant_id"],
            "scopes": scopes,
        }
        if spec["principal_type"] == "interactive_user":
            claims["sub"] = spec["subject_id"]
            claims["session_id"] = spec["credential_id"]
            claims["auth_method"] = "oidc"
        else:
            claims["collector_id"] = spec["collector_id"]
            claims["device_id"] = spec["device_id"]
            claims["credential_id"] = spec["credential_id"]
            claims["collector_type"] = spec["collector_type"]

        token = sign_identity_token(
            claims,
            kid="kid-synthetic-test-01",
            secret=RUNTIME_KEY,
        )
        return self.resolver.resolve(token, now=self.now)

    def rebuild_engine(self) -> None:
        self.engine = AuthorizationPolicyEngine(
            object_store=self.object_store,
            membership_store=self.membership_store,
            enrollment_store=self.enrollment_store,
            now=self.now,
        )


def _assert_problem_document(denial: PolicyDenied) -> dict:
    document = denial.to_problem(REQUEST_ID)
    validate_error_envelope(document)
    assert document["status"] == denial.http_status
    assert document["code"] == denial.code
    assert document["details"] == {}
    assert document["request_id"] == REQUEST_ID
    assert denial.audit_reason not in json.dumps(document)
    return document


def test_fixture_layout_and_synthetic_labeling() -> None:
    assert FIXTURE_DIR.is_dir()
    assert CASES_PATH.is_file()
    assert CONTROLS_PATH.is_file()
    assert README_PATH.is_file()
    assert CONTRACT_DOC_PATH.is_file()
    assert (POLICY_DIR / "policy_models.py").is_file()
    assert (POLICY_DIR / "policy_engine.py").is_file()
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (FIXTURE_DIR / "__init__.py").exists()

    for data in (CASES_DATA, CONTROLS_DATA):
        assert data["issue"] == 945
        assert data["work_item"] == "UAD-E13-WP03-T01-ST01"
        assert data["parent_work_item"] == "UAD-E13-WP03-T01"
        assert data["synthetic"] is True
        assert data["synthetic_only"] is True
        assert data["contains_real_pii_or_serials"] is False

    for group in (ROLE_CASES, ENDPOINT_CASES, OBJECT_CASES):
        assert all(case.get("synthetic") is True for case in group)
        assert len({case["case_id"] for case in group}) == len(group)

    assert all(ctrl.get("synthetic") is True for ctrl in NEGATIVE_CONTROLS)
    assert len({ctrl["control_id"] for ctrl in NEGATIVE_CONTROLS}) == len(NEGATIVE_CONTROLS)


@pytest.mark.parametrize("case", ROLE_CASES, ids=[c["case_id"] for c in ROLE_CASES])
def test_role_derivation_cases(case: dict) -> None:
    harness = SyntheticPolicyHarness()
    if case["membership_override"] is not None:
        m = case["membership_override"]
        harness.membership_store.register(
            MembershipRecord(
                subject_id=m["subject_id"],
                tenant_id=m["tenant_id"],
                role=m["role"],
                revoked=m.get("revoked", False),
                expires_at=_parse_optional_dt(m.get("expires_at")),
            )
        )
    principal = harness.resolve_actor(case["actor"], scopes_override=case["scopes_override"])
    role = harness.engine.derive_role(principal)
    assert role.value == case["expected"]["role"]


@pytest.mark.parametrize("case", ENDPOINT_CASES, ids=[c["case_id"] for c in ENDPOINT_CASES])
def test_endpoint_authorization_cases(case: dict) -> None:
    harness = SyntheticPolicyHarness()
    principal = harness.resolve_actor(case["actor"])
    expected = case["expected"]

    if expected["outcome"] == "allowed":
        harness.engine.authorize_endpoint(
            principal=principal,
            method=case["method"],
            path=case["path"],
            context_tenant_id=case["context_tenant_id"],
            target_device_id=case["target_device_id"],
        )
        return

    with pytest.raises(PolicyDenied) as caught:
        harness.engine.authorize_endpoint(
            principal=principal,
            method=case["method"],
            path=case["path"],
            context_tenant_id=case["context_tenant_id"],
            target_device_id=case["target_device_id"],
        )
    denial = caught.value
    assert denial.http_status == expected["http_status"]
    assert denial.code == expected["code"]
    assert denial.audit_reason == expected["audit_reason"]
    _assert_problem_document(denial)


@pytest.mark.parametrize("case", OBJECT_CASES, ids=[c["case_id"] for c in OBJECT_CASES])
def test_object_authorization_cases(case: dict) -> None:
    harness = SyntheticPolicyHarness()
    principal = harness.resolve_actor(case["actor"])
    expected = case["expected"]

    if expected["outcome"] == "allowed":
        record = harness.engine.authorize_object(
            principal=principal,
            object_id=case["object_id"],
            action=case["action"],
            request_hints=case["request_hints"],
        )
        assert record.tenant_id == expected["tenant_id"]
        assert record.object_type == expected["object_type"]
        return

    with pytest.raises(PolicyDenied) as caught:
        harness.engine.authorize_object(
            principal=principal,
            object_id=case["object_id"],
            action=case["action"],
            request_hints=case["request_hints"],
        )
    denial = caught.value
    assert denial.http_status == expected["http_status"]
    assert denial.code == expected["code"]
    assert denial.audit_reason == expected["audit_reason"]
    _assert_problem_document(denial)


@pytest.mark.parametrize("control", NEGATIVE_CONTROLS, ids=[c["control_id"] for c in NEGATIVE_CONTROLS])
def test_authorization_negative_controls(control: dict) -> None:
    harness = SyntheticPolicyHarness()
    op = control["operation"]
    expected = control.get("expected", {})

    if op == "cross_tenant_object_uuid":
        for actor in control["actors"]:
            principal = harness.resolve_actor(actor)
            for action in control["actions"]:
                with pytest.raises(PolicyDenied) as foreign_exc:
                    harness.engine.authorize_object(
                        principal=principal,
                        object_id=control["foreign_object_id"],
                        action=action,
                    )
                with pytest.raises(PolicyDenied) as missing_exc:
                    harness.engine.authorize_object(
                        principal=principal,
                        object_id=control["missing_object_id"],
                        action=action,
                    )
                foreign_denial = foreign_exc.value
                missing_denial = missing_exc.value
                assert foreign_denial.http_status == expected["http_status"]
                assert foreign_denial.code == expected["code"]
                assert foreign_denial.audit_reason == expected["foreign_audit_reason"]
                assert missing_denial.audit_reason == expected["missing_audit_reason"]
                foreign_doc = _assert_problem_document(foreign_denial)
                missing_doc = _assert_problem_document(missing_denial)
                if expected["identical_problem_document"]:
                    assert foreign_doc == missing_doc

    elif op == "stale_membership":
        principal = harness.resolve_actor(control["actor"])
        m = control["membership_mutation"]
        expires_at = (
            harness.now + timedelta(seconds=m["expires_at_offset_seconds"])
            if m["expires_at_offset_seconds"] is not None
            else None
        )
        harness.membership_store.register(
            MembershipRecord(
                subject_id=m["subject_id"],
                tenant_id=m["tenant_id"],
                role=m["role"],
                revoked=m["revoked"],
                expires_at=expires_at,
            )
        )
        ep = control["endpoint"]
        for call in (
            lambda: harness.engine.authorize_endpoint(
                principal=principal,
                method=ep["method"],
                path=ep["path"],
                context_tenant_id=ep["context_tenant_id"],
            ),
            lambda: harness.engine.authorize_object(
                principal=principal,
                object_id=control["object_id"],
                action=control["action"],
            ),
        ):
            with pytest.raises(PolicyDenied) as caught:
                call()
            assert caught.value.http_status == expected["http_status"]
            assert caught.value.code == expected["code"]
            assert caught.value.audit_reason == expected["audit_reason"]
            _assert_problem_document(caught.value)

    elif op == "stale_membership_offsets":
        principal = harness.resolve_actor(control["actor"])
        base = control["membership_base"]
        ep = control["endpoint"]
        for offset in control["expires_at_offsets_seconds"]:
            harness.membership_store.register(
                MembershipRecord(
                    subject_id=base["subject_id"],
                    tenant_id=base["tenant_id"],
                    role=base["role"],
                    revoked=base["revoked"],
                    expires_at=harness.now + timedelta(seconds=offset),
                )
            )
            for call in (
                lambda: harness.engine.authorize_endpoint(
                    principal=principal,
                    method=ep["method"],
                    path=ep["path"],
                    context_tenant_id=ep["context_tenant_id"],
                ),
                lambda: harness.engine.authorize_object(
                    principal=principal,
                    object_id=control["object_id"],
                    action=control["action"],
                ),
            ):
                with pytest.raises(PolicyDenied) as caught:
                    call()
                assert caught.value.http_status == expected["http_status"]
                assert caught.value.code == expected["code"]
                assert caught.value.audit_reason == expected["audit_reason"]
                _assert_problem_document(caught.value)

    elif op == "missing_and_mismatched_membership":
        principal = harness.resolve_actor(control["actor"])
        ep = control["endpoint"]

        # Missing record
        harness.membership_store = StubMembershipStore()
        harness.rebuild_engine()
        with pytest.raises(PolicyDenied) as missing_exc:
            harness.engine.authorize_endpoint(
                principal=principal,
                method=ep["method"],
                path=ep["path"],
                context_tenant_id=ep["context_tenant_id"],
            )
        assert missing_exc.value.http_status == expected["http_status"]
        assert missing_exc.value.code == expected["code"]
        assert missing_exc.value.audit_reason == expected["missing_audit_reason"]
        _assert_problem_document(missing_exc.value)

        # Tenant mismatch
        harness.membership_store.register(
            MembershipRecord(
                subject_id=principal.subject_id,
                tenant_id=control["mismatched_tenant_id"],
                role="member",
            )
        )
        with pytest.raises(PolicyDenied) as mismatch_exc:
            harness.engine.authorize_object(
                principal=principal,
                object_id=control["object_id"],
                action=control["action"],
            )
        assert mismatch_exc.value.http_status == expected["http_status"]
        assert mismatch_exc.value.code == expected["code"]
        assert mismatch_exc.value.audit_reason == expected["mismatch_audit_reason"]
        _assert_problem_document(mismatch_exc.value)

    elif op == "stale_enrollment_variants":
        principal = harness.resolve_actor(control["actor"])
        ep = control["endpoint"]
        for variant in control["variants"]:
            if variant["mode"] == "empty_store":
                harness.enrollment_store = StubEnrollmentStore()
                harness.rebuild_engine()
            else:
                expires_at = (
                    harness.now + timedelta(seconds=variant["expires_at_offset_seconds"])
                    if variant["expires_at_offset_seconds"] is not None
                    else None
                )
                harness.enrollment_store.register(
                    EnrollmentRecord(
                        credential_id=principal.credential_id,
                        collector_id=principal.collector_id,
                        tenant_id=variant["tenant_id"],
                        device_id=variant["device_id"],
                        enrolled=variant["enrolled"],
                        expires_at=expires_at,
                    )
                )
            for call in (
                lambda: harness.engine.authorize_endpoint(
                    principal=principal,
                    method=ep["method"],
                    path=ep["path"],
                    context_tenant_id=ep["context_tenant_id"],
                    target_device_id=ep["target_device_id"],
                ),
                lambda: harness.engine.authorize_object(
                    principal=principal,
                    object_id=control["object_id"],
                    action=control["action"],
                ),
            ):
                with pytest.raises(PolicyDenied) as caught:
                    call()
                assert caught.value.http_status == expected["http_status"]
                assert caught.value.code == expected["code"]
                assert caught.value.audit_reason == variant["expected_audit_reason"]
                _assert_problem_document(caught.value)

    elif op == "untrusted_hints":
        for attempt in control["attempts"]:
            principal = harness.resolve_actor(attempt["actor"])
            with pytest.raises(PolicyDenied) as caught:
                harness.engine.authorize_object(
                    principal=principal,
                    object_id=attempt["object_id"],
                    action=attempt["action"],
                    request_hints=attempt["request_hints"],
                )
            assert caught.value.http_status == attempt["expected_http_status"]
            assert caught.value.code == attempt["expected_code"]
            assert caught.value.audit_reason == attempt["expected_audit_reason"]
            _assert_problem_document(caught.value)

    elif op == "store_failures":
        for item in control["cases"]:
            local = SyntheticPolicyHarness()
            principal = local.resolve_actor(item["actor"])
            if item["store"] == "membership":
                local.membership_store.fail = True
            elif item["store"] == "enrollment":
                local.enrollment_store.fail = True
            elif item["store"] == "object":
                local.object_store.fail = True
            else:
                pytest.fail(f"Unknown store: {item['store']}")

            with pytest.raises(PolicyDenied) as caught:
                if item["call"] == "endpoint":
                    local.engine.authorize_endpoint(
                        principal=principal,
                        method=item["method"],
                        path=item["path"],
                        context_tenant_id=item["context_tenant_id"],
                        target_device_id=item.get("target_device_id"),
                    )
                else:
                    local.engine.authorize_object(
                        principal=principal,
                        object_id=item["object_id"],
                        action=item["action"],
                    )
            assert caught.value.http_status == expected["http_status"]
            assert caught.value.code == expected["code"]
            assert caught.value.audit_reason == item["expected_audit_reason"]
            _assert_problem_document(caught.value)

    elif op == "shared_catalog_tenant_context":
        principal = harness.resolve_actor(control["actor"])
        for path in control["paths"]:
            with pytest.raises(PolicyDenied) as caught:
                harness.engine.authorize_endpoint(
                    principal=principal,
                    method="GET",
                    path=path,
                    context_tenant_id=control["context_tenant_id"],
                )
            assert caught.value.http_status == expected["http_status"]
            assert caught.value.code == expected["code"]
            assert caught.value.audit_reason == expected["audit_reason"]
            _assert_problem_document(caught.value)

    elif op == "problem_document_non_leakage":
        denials: list[PolicyDenied] = []
        member_a = harness.resolve_actor("member_a_01")
        collector_a = harness.resolve_actor("collector_a_01")

        # Cross-tenant object denial
        with pytest.raises(PolicyDenied) as caught:
            harness.engine.authorize_object(
                principal=member_a,
                object_id=CASES_DATA["objects"]["dev_b_01"],
                action="read",
            )
        denials.append(caught.value)

        # Stale membership denial
        harness.membership_store.register(
            MembershipRecord(
                subject_id=CASES_DATA["subjects"]["member_a_01"],
                tenant_id=CASES_DATA["tenants"]["tenant_a"],
                role="member",
                revoked=True,
            )
        )
        with pytest.raises(PolicyDenied) as caught:
            harness.engine.authorize_endpoint(
                principal=member_a,
                method="GET",
                path=f"/api/v1/tenants/{CASES_DATA['tenants']['tenant_a']}/devices",
                context_tenant_id=CASES_DATA["tenants"]["tenant_a"],
            )
        denials.append(caught.value)

        # Stale enrollment denial
        harness.enrollment_store.register(
            EnrollmentRecord(
                credential_id=CASES_DATA["credentials"]["collector_a_01"],
                collector_id=CASES_DATA["subjects"]["collector_a_01"],
                tenant_id=CASES_DATA["tenants"]["tenant_a"],
                device_id=CASES_DATA["devices"]["device_a_01"],
                enrolled=False,
            )
        )
        with pytest.raises(PolicyDenied) as caught:
            harness.engine.authorize_endpoint(
                principal=collector_a,
                method="POST",
                path=f"/api/v1/tenants/{CASES_DATA['tenants']['tenant_a']}/observations",
                context_tenant_id=CASES_DATA["tenants"]["tenant_a"],
                target_device_id=CASES_DATA["devices"]["device_a_01"],
            )
        denials.append(caught.value)

        # Store failure denial
        harness.object_store.fail = True
        with pytest.raises(PolicyDenied) as caught:
            harness.engine.authorize_object(
                principal=collector_a,
                object_id=CASES_DATA["objects"]["obs_a_01"],
                action="write",
            )
        denials.append(caught.value)

        for denial in denials:
            doc = _assert_problem_document(denial)
            assert doc["details"] == expected["details"]
            rendered = json.dumps(doc)
            for forbidden in control["forbidden_substrings"]:
                assert forbidden not in rendered

    else:
        pytest.fail(f"Unhandled negative control operation: {op!r}")
