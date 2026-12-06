"""Table-driven tests for the centralized deny-by-default policy (E13-03).

Covers role/action decisions for member, admin and enrolled collector;
cross-tenant object UUIDs; stale membership and enrollment; store
fail-closed behavior; non-leaking problem documents; and the rule that
object ownership is never inferred from untrusted request hints.

Every credential is resolved end-to-end through the E13-02 identity
package (HMAC-signed synthetic tokens against a stub identity store).
Python 3.11+ stdlib plus pytest.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[4]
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
    PolicyRole,
    StubEnrollmentStore,
    StubMembershipStore,
    StubObjectStore,
)

FIXTURES_PATH = Path(__file__).resolve().with_name("fixtures.json")
REQ_ID = "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee"
SIGNING_SECRET = b"synthetic-policy-signing-key-32b"


def _load_fixtures() -> dict:
    return json.loads(FIXTURES_PATH.read_text(encoding="utf-8"))


class TestAuthPolicy(unittest.TestCase):
    """Role/action matrix, tenant isolation, freshness and non-leakage."""

    def setUp(self) -> None:
        fixtures = _load_fixtures()
        self.fx = fixtures
        self.tenant_a = fixtures["tenants"]["tenant_a"]
        self.tenant_b = fixtures["tenants"]["tenant_b"]
        self.device_a = fixtures["devices"]["device_a"]
        self.device_b = fixtures["devices"]["device_b"]
        self.subject_member = fixtures["subjects"]["member_01"]
        self.subject_admin = fixtures["subjects"]["admin_01"]
        self.subject_member_b = fixtures["subjects"]["member_b_01"]
        self.subject_other_a = fixtures["subjects"]["other_a_01"]
        self.collector = fixtures["subjects"]["collector_01"]
        self.object_ids = fixtures["objects"]

        self.now = datetime(2026, 6, 1, 12, 0, 0, tzinfo=timezone.utc)
        self.issuer = "https://auth.uad.invalid"
        self.audience = "uad-api"

        self.keyring = {
            "kid-active": SigningKeyRecord(
                kid="kid-active",
                secret=SIGNING_SECRET,
                not_before=self.now - timedelta(hours=1),
                expires_at=self.now + timedelta(hours=24),
            )
        }
        self.identity_store = StubIdentityStore(
            {
                "sess-member-01": IdentityRecord(
                    credential_id="sess-member-01",
                    principal_type=PrincipalType.INTERACTIVE_USER,
                    tenant_id=self.tenant_a,
                    subject_id=self.subject_member,
                ),
                "sess-admin-01": IdentityRecord(
                    credential_id="sess-admin-01",
                    principal_type=PrincipalType.INTERACTIVE_USER,
                    tenant_id=self.tenant_a,
                    subject_id=self.subject_admin,
                ),
                "sess-member-b-01": IdentityRecord(
                    credential_id="sess-member-b-01",
                    principal_type=PrincipalType.INTERACTIVE_USER,
                    tenant_id=self.tenant_b,
                    subject_id=self.subject_member_b,
                ),
                "sess-other-a-01": IdentityRecord(
                    credential_id="sess-other-a-01",
                    principal_type=PrincipalType.INTERACTIVE_USER,
                    tenant_id=self.tenant_a,
                    subject_id=self.subject_other_a,
                ),
                "cred-synthetic-boinc-01": IdentityRecord(
                    credential_id="cred-synthetic-boinc-01",
                    principal_type=PrincipalType.COLLECTOR_SERVICE,
                    tenant_id=self.tenant_a,
                    device_id=self.device_a,
                ),
            }
        )
        self.resolver = PrincipalResolver(
            expected_issuer=self.issuer,
            expected_audience=self.audience,
            keyring=self.keyring,
            identity_store=self.identity_store,
        )

        self.object_store = StubObjectStore()
        for record in fixtures["object_records"]:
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
        for record in fixtures["memberships"]:
            self.membership_store.register(
                MembershipRecord(
                    subject_id=record["subject_id"],
                    tenant_id=record["tenant_id"],
                    role=record["role"],
                )
            )
        self.enrollment_store = StubEnrollmentStore()
        for record in fixtures["enrollments"]:
            self.enrollment_store.register(
                EnrollmentRecord(
                    credential_id=record["credential_id"],
                    collector_id=record["collector_id"],
                    tenant_id=record["tenant_id"],
                    device_id=record["device_id"],
                    enrolled=record["enrolled"],
                )
            )

        self.engine = AuthorizationPolicyEngine(
            object_store=self.object_store,
            membership_store=self.membership_store,
            enrollment_store=self.enrollment_store,
            now=self.now,
        )

    # ------------------------------------------------------------ helpers

    def _claims(self, role: str, *, tenant: str | None = None, **overrides) -> dict:
        specs = self.fx["roles"][role]
        tenant_id = tenant or self.tenant_a
        if specs["principal_type"] == "interactive_user":
            subject = {
                "member": self.subject_member,
                "admin": self.subject_admin,
            }[role]
            session = {
                "member": "sess-member-01",
                "admin": "sess-admin-01",
            }[role]
            claims = {
                "iss": self.issuer,
                "aud": self.audience,
                "iat": self.now.timestamp(),
                "exp": (self.now + timedelta(hours=1)).timestamp(),
                "principal_type": "interactive_user",
                "tenant_id": tenant_id,
                "sub": subject,
                "session_id": session,
                "auth_method": "oidc",
                "scopes": specs["scopes"],
            }
        else:
            claims = {
                "iss": self.issuer,
                "aud": self.audience,
                "iat": self.now.timestamp(),
                "exp": (self.now + timedelta(hours=1)).timestamp(),
                "principal_type": "collector_service",
                "tenant_id": tenant_id,
                "collector_id": self.collector,
                "device_id": self.device_a,
                "credential_id": "cred-synthetic-boinc-01",
                "collector_type": "boinc",
                "scopes": specs["scopes"],
            }
        claims.update(overrides)
        return claims

    def _principal(self, role: str, *, tenant: str | None = None, **overrides):
        token = sign_identity_token(
            self._claims(role, tenant=tenant, **overrides), kid="kid-active", secret=SIGNING_SECRET
        )
        return self.resolver.resolve(token, now=self.now)

    def _denied(self, func, expected_code: str) -> PolicyDenied:
        with self.assertRaises(PolicyDenied) as caught:
            func()
        denial = caught.exception
        self.assertEqual(denial.code, expected_code)
        return denial

    # ------------------------------------------------------- endpoint table

    def test_endpoint_role_action_table(self):
        devices_a = f"/api/v1/tenants/{self.tenant_a}/devices"
        obs_a = f"/api/v1/tenants/{self.tenant_a}/observations"
        consents_a = f"/api/v1/tenants/{self.tenant_a}/consents"
        devices_b = f"/api/v1/tenants/{self.tenant_b}/devices"
        rows = [
            # (name, role, method, path, kwargs, expected_code or None)
            ("member reads tenant devices", "member", "GET", devices_a,
             {"context_tenant_id": self.tenant_a}, None),
            ("member reads tenant observations", "member", "GET", obs_a,
             {"context_tenant_id": self.tenant_a}, None),
            ("member lacks tenant:write", "member", "POST", devices_a,
             {"context_tenant_id": self.tenant_a}, "UAD_AUTH_FORBIDDEN"),
            ("member lacks catalog:read", "member", "GET", "/api/v1/hardware/catalog", {}, "UAD_AUTH_FORBIDDEN"),
            ("admin reads tenant devices", "admin", "GET", devices_a,
             {"context_tenant_id": self.tenant_a}, None),
            ("admin reads shared catalog", "admin", "GET", "/api/v1/hardware/catalog", {}, None),
            ("admin with tenant context on shared plane", "admin", "GET", "/api/v1/hardware/catalog",
             {"context_tenant_id": self.tenant_a}, "UAD_AUTH_TENANT_MISMATCH"),
            ("collector ingests observations", "enrolled_collector", "POST", obs_a,
             {"context_tenant_id": self.tenant_a, "target_device_id": self.device_a}, None),
            ("collector wrong target device", "enrolled_collector", "POST", obs_a,
             {"context_tenant_id": self.tenant_a, "target_device_id": self.device_b}, "UAD_AUTH_FORBIDDEN"),
            ("collector cannot reach consents", "enrolled_collector", "GET", consents_a,
             {"context_tenant_id": self.tenant_a}, "UAD_AUTH_FORBIDDEN"),
            ("member cross-tenant path denied", "member", "GET", devices_b,
             {"context_tenant_id": self.tenant_b}, "UAD_AUTH_TENANT_MISMATCH"),
            ("unknown route denies by default", "member", "GET", f"/api/v1/tenants/{self.tenant_a}/nothing",
             {"context_tenant_id": self.tenant_a}, "UAD_RESOURCE_NOT_FOUND"),
            ("unlisted method denies by default", "member", "DELETE", devices_a,
             {"context_tenant_id": self.tenant_a}, "UAD_AUTH_FORBIDDEN"),
        ]
        for name, role, method, path, kwargs, expected_code in rows:
            with self.subTest(name=name):
                principal = self._principal(role)
                func = lambda: self.engine.authorize_endpoint(
                    principal=principal, method=method, path=path, **kwargs
                )
                if expected_code is None:
                    func()
                else:
                    self._denied(func, expected_code)

    def test_stale_membership_and_enrollment_fail_closed(self):
        member = self._principal("member")
        admin = self._principal("admin")
        collector = self._principal("enrolled_collector")
        devices_a = f"/api/v1/tenants/{self.tenant_a}/devices"
        obs_a = f"/api/v1/tenants/{self.tenant_a}/observations"

        revoked = MembershipRecord(
            subject_id=self.subject_member, tenant_id=self.tenant_a, role="member", revoked=True
        )
        self.membership_store.register(revoked)
        self._denied(
            lambda: self.engine.authorize_endpoint(
                principal=member, method="GET", path=devices_a),
            "UAD_AUTH_FORBIDDEN",
        )

        expired = MembershipRecord(
            subject_id=self.subject_member, tenant_id=self.tenant_a, role="member",
            expires_at=self.now - timedelta(seconds=1),
        )
        self.membership_store.register(expired)
        self._denied(
            lambda: self.engine.authorize_endpoint(
                principal=member, method="GET", path=devices_a),
            "UAD_AUTH_FORBIDDEN",
        )

        demoted = MembershipRecord(
            subject_id=self.subject_admin, tenant_id=self.tenant_a, role="member"
        )
        self.membership_store.register(demoted)
        self.assertEqual(self.engine.derive_role(admin), PolicyRole.MEMBER)

        unenrolled = EnrollmentRecord(
            credential_id="cred-synthetic-boinc-01",
            collector_id=self.collector,
            tenant_id=self.tenant_a,
            device_id=self.device_a,
            enrolled=False,
        )
        self.enrollment_store.register(unenrolled)
        self._denied(
            lambda: self.engine.authorize_endpoint(
                principal=collector, method="POST", path=obs_a, target_device_id=self.device_a),
            "UAD_AUTH_FORBIDDEN",
        )

    def test_missing_membership_and_enrollment_fail_closed(self):
        self.membership_store = StubMembershipStore()
        self.enrollment_store = StubEnrollmentStore()
        self.engine = AuthorizationPolicyEngine(
            object_store=self.object_store,
            membership_store=self.membership_store,
            enrollment_store=self.enrollment_store,
            now=self.now,
        )
        member = self._principal("member")
        collector = self._principal("enrolled_collector")
        devices_a = f"/api/v1/tenants/{self.tenant_a}/devices"
        obs_a = f"/api/v1/tenants/{self.tenant_a}/observations"
        self._denied(
            lambda: self.engine.authorize_endpoint(principal=member, method="GET", path=devices_a),
            "UAD_AUTH_FORBIDDEN",
        )
        self._denied(
            lambda: self.engine.authorize_endpoint(
                principal=collector, method="POST", path=obs_a, target_device_id=self.device_a),
            "UAD_AUTH_FORBIDDEN",
        )

    def test_store_failures_fail_closed(self):
        member = self._principal("member")
        collector = self._principal("enrolled_collector")
        devices_a = f"/api/v1/tenants/{self.tenant_a}/devices"
        obs_a = f"/api/v1/tenants/{self.tenant_a}/observations"

        self.membership_store.fail = True
        self._denied(
            lambda: self.engine.authorize_endpoint(principal=member, method="GET", path=devices_a),
            "UAD_DEPENDENCY_UNAVAILABLE",
        )
        self.membership_store.fail = False

        self.enrollment_store.fail = True
        self._denied(
            lambda: self.engine.authorize_endpoint(
                principal=collector, method="POST", path=obs_a, target_device_id=self.device_a),
            "UAD_DEPENDENCY_UNAVAILABLE",
        )
        self.enrollment_store.fail = False

        self.object_store.fail = True
        self._denied(
            lambda: self.engine.authorize_object(
                principal=member, object_id=self.object_ids["device_a"], action="read"),
            "UAD_DEPENDENCY_UNAVAILABLE",
        )

    # -------------------------------------------------------- object table

    def test_object_role_action_table(self):
        device_a = self.object_ids["device_a"]
        device_b = self.object_ids["device_b"]
        obs_a_01 = self.object_ids["obs_a_01"]
        obs_a_02 = self.object_ids["obs_a_02"]
        missing_id = "cafebabe-0000-4000-8000-00000000dead"
        rows = [
            # (name, role, object_id, action, hints, expected_code or None)
            ("member reads own device object", "member", device_a, "read", {}, None),
            ("member writes own device object", "member", device_a, "write", {}, None),
            ("member never deletes", "member", device_a, "delete", {}, "UAD_AUTH_FORBIDDEN"),
            ("member cannot read other owner in tenant", "member", obs_a_02, "read", {}, "UAD_AUTH_FORBIDDEN"),
            ("admin reads any object in tenant", "admin", obs_a_02, "read", {}, None),
            ("admin deletes any object in tenant", "admin", obs_a_02, "delete", {}, None),
            ("collector reads own-device object", "enrolled_collector", obs_a_01, "read", {}, None),
            ("collector writes own-device object", "enrolled_collector", obs_a_01, "write", {}, None),
            ("collector never deletes", "enrolled_collector", obs_a_01, "delete", {}, "UAD_AUTH_FORBIDDEN"),
            ("collector cannot read other device in tenant", "enrolled_collector", obs_a_02, "read", {}, "UAD_AUTH_FORBIDDEN"),
            ("member cross-tenant object is 404", "member", device_b, "read", {}, "UAD_RESOURCE_NOT_FOUND"),
            ("admin cross-tenant object is 404", "admin", device_b, "delete", {}, "UAD_RESOURCE_NOT_FOUND"),
            ("missing object is 404", "member", missing_id, "read", {}, "UAD_RESOURCE_NOT_FOUND"),
            ("unknown action denied", "member", device_a, "execute", {}, "UAD_AUTH_FORBIDDEN"),
        ]
        for name, role, object_id, action, hints, expected_code in rows:
            with self.subTest(name=name):
                principal = self._principal(role)
                func = lambda: self.engine.authorize_object(
                    principal=principal, object_id=object_id, action=action, request_hints=hints
                )
                if expected_code is None:
                    func()
                else:
                    self._denied(func, expected_code)

    def test_object_ownership_never_inferred_from_untrusted_hints(self):
        member_a = self._principal("member")
        member_b = self._principal(
            "member",
            tenant=self.tenant_b,
            sub=self.subject_member_b,
            session_id="sess-member-b-01",
        )
        device_a = self.object_ids["device_a"]
        device_b = self.object_ids["device_b"]

        # A hint claiming tenant B / a foreign owner must NOT grant or block
        # anything: the decision uses only the verified principal and the store.
        record = self.engine.authorize_object(
            principal=member_a,
            object_id=device_a,
            action="read",
            request_hints={
                "claimed_tenant_id": self.tenant_b,
                "claimed_owner_subject_id": "synthetic-attacker-subject",
            },
        )
        self.assertEqual(record.tenant_id, self.tenant_a)

        # A hint claiming tenant A must NOT unlock tenant B's object.
        self._denied(
            lambda: self.engine.authorize_object(
                principal=member_b,
                object_id=device_a,
                action="read",
                request_hints={"claimed_tenant_id": self.tenant_a},
            ),
            "UAD_RESOURCE_NOT_FOUND",
        )

    def test_cross_tenant_404_envelope_is_indistinguishable(self):
        member_a = self._principal("member")
        missing_id = "cafebabe-0000-4000-8000-00000000dead"
        foreign = self._denied(
            lambda: self.engine.authorize_object(
                principal=member_a, object_id=self.object_ids["device_b"], action="read"),
            "UAD_RESOURCE_NOT_FOUND",
        )
        absent = self._denied(
            lambda: self.engine.authorize_object(
                principal=member_a, object_id=missing_id, action="read"),
            "UAD_RESOURCE_NOT_FOUND",
        )
        self.assertEqual(foreign.to_problem(REQ_ID), absent.to_problem(REQ_ID))

    # ------------------------------------------------------------ envelopes

    def test_denials_render_non_leaking_problem_documents(self):
        member = self._principal("member")
        denials: list[PolicyDenied] = []

        self.membership_store.register(
            MembershipRecord(
                subject_id=self.subject_member, tenant_id=self.tenant_a, role="member", revoked=True
            )
        )
        with self.assertRaises(PolicyDenied) as caught:
            self.engine.authorize_endpoint(
                principal=member, method="GET", path=f"/api/v1/tenants/{self.tenant_a}/devices"
            )
        denials.append(caught.exception)

        self.object_store.fail = True
        with self.assertRaises(PolicyDenied) as caught:
            self.engine.authorize_object(
                principal=member, object_id=self.object_ids["device_a"], action="read"
            )
        denials.append(caught.exception)
        self.object_store.fail = False

        with self.assertRaises(PolicyDenied) as caught:
            self.engine.authorize_object(
                principal=member, object_id=self.object_ids["device_b"], action="read"
            )
        denials.append(caught.exception)

        for denial in denials:
            with self.subTest(code=denial.code):
                document = denial.to_problem(REQ_ID)
                validate_error_envelope(document)
                self.assertEqual(document["details"], {})
                self.assertEqual(document["request_id"], REQ_ID)
                rendered = json.dumps(document)
                for forbidden in (
                    denial.audit_reason,
                    self.object_ids["device_b"],
                    self.subject_member,
                    self.tenant_b,
                ):
                    self.assertNotIn(forbidden, rendered)

    # ------------------------------------------------------------ fixtures

    def test_fixture_metadata_is_synthetic_and_pinned_to_matrix(self):
        fixtures = _load_fixtures()
        self.assertTrue(fixtures["synthetic_only"])
        self.assertFalse(fixtures["contains_real_pii_or_serials"])
        matrix = fixtures["action_matrix"]
        self.assertEqual(matrix["member"]["delete"], "never")
        self.assertEqual(matrix["admin"]["delete"], "any in tenant")
        self.assertEqual(matrix["enrolled_collector"]["read"], "own device objects only")
        self.assertEqual(
            fixtures["deny_by_default"]["cross_tenant_object"],
            fixtures["deny_by_default"]["missing_object"],
        )
