"""Defensive security acceptance tests (E16-21 / #1223).

Deterministic, non-adversarial verification of the merged security
controls: permissions, tenant isolation, consent, deletion/retention,
transport, and secret redaction. All identities are inert mock principals,
all records are fabricated, and no exploit or live probe is executed.

Every control has named positive, negative, and uncertainty cases in
tests/fixtures/security/security-tests.json, each traceable to the
artifact paths it verifies. Standard library only (Python 3.12+).
"""

from __future__ import annotations

from datetime import datetime, timezone
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]  # docs/security -> repo root
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "security" / "security-tests.json"
REQ_ID = "ffffffff-ffff-4fff-8fff-ffffffffffff"

#: Directories whose JSON fixtures participate in the redaction scan. The
#: broad services/api tree is excluded: contracts fixtures legitimately use
#: opaque-cursor keys like "token".
SCAN_ROOTS = (
    ROOT / "tests" / "fixtures" / "security",
    ROOT / "services" / "api" / "auth",
)


def _fixture() -> dict:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _import_policy_modules():
    from services.api.auth.identity import (  # noqa: PLC0415
        CollectorServicePrincipal,
        InteractiveUserPrincipal,
    )
    from services.api.auth.policy import (  # noqa: PLC0415
        AuthorizationPolicyEngine,
        EnrollmentRecord,
        MembershipRecord,
        ObjectRecord,
        PolicyDenied,
        StubEnrollmentStore,
        StubMembershipStore,
        StubObjectStore,
    )

    return (
        CollectorServicePrincipal,
        InteractiveUserPrincipal,
        AuthorizationPolicyEngine,
        EnrollmentRecord,
        MembershipRecord,
        ObjectRecord,
        PolicyDenied,
        StubEnrollmentStore,
        StubMembershipStore,
        StubObjectStore,
    )


# ------------------------------------------------------------- fixture shape

def test_fixture_metadata_is_synthetic_and_non_adversarial() -> None:
    fixture = _fixture()
    assert fixture["synthetic_only"] is True
    assert fixture["contains_real_pii_or_serials"] is False
    assert fixture["no_adversarial_payloads"] is True


def test_every_control_has_named_positive_negative_and_uncertainty_cases() -> None:
    fixture = _fixture()
    for control_name, control in fixture["controls"].items():
        kinds = {case["kind"] for case in control["cases"]}
        assert {"positive", "negative", "uncertainty"} <= kinds, control_name
        for case in control["cases"]:
            assert case["case_id"], control_name


def test_every_control_artifact_exists() -> None:
    fixture = _fixture()
    for control in fixture["controls"].values():
        for artifact in control["artifacts"]:
            assert (ROOT / artifact).exists(), artifact


# ------------------------------------------------------------- permissions

def test_control_authz_permissions() -> None:
    (
        CollectorServicePrincipal,
        InteractiveUserPrincipal,
        AuthorizationPolicyEngine,
        EnrollmentRecord,
        MembershipRecord,
        ObjectRecord,
        PolicyDenied,
        StubEnrollmentStore,
        StubMembershipStore,
        StubObjectStore,
    ) = _import_policy_modules()
    fixture = _fixture()
    tenants = fixture["tenants"]
    subjects = fixture["subjects"]
    devices = fixture["devices"]
    now = datetime(2026, 6, 1, 12, 0, 0, tzinfo=timezone.utc)

    object_store = StubObjectStore()
    for record in fixture["object_records"]:
        object_store.register(
            ObjectRecord(
                object_id=record["object_id"],
                object_type=record["object_type"],
                tenant_id=record["tenant_id"],
                owner_subject_id=record.get("owner_subject_id"),
                device_id=record.get("device_id"),
            )
        )
    membership_store = StubMembershipStore()
    for record in fixture["memberships"]:
        membership_store.register(
            MembershipRecord(
                subject_id=record["subject_id"],
                tenant_id=record["tenant_id"],
                role=record["role"],
            )
        )
    enrollment_store = StubEnrollmentStore()
    for record in fixture["enrollments"]:
        enrollment_store.register(
            EnrollmentRecord(
                credential_id=record["credential_id"],
                collector_id=record["collector_id"],
                tenant_id=record["tenant_id"],
                device_id=record["device_id"],
                enrolled=record["enrolled"],
            )
        )

    engine = AuthorizationPolicyEngine(
        object_store=object_store,
        membership_store=membership_store,
        enrollment_store=enrollment_store,
        now=now,
    )

    def principal_for(role: str):
        if role == "enrolled_collector":
            return CollectorServicePrincipal(
                principal_id="collector:synthetic",
                collector_id=subjects["collector_01"],
                device_id=devices["device_a"],
                tenant_id=tenants["tenant_a"],
                credential_id="cred-synthetic-boinc-01",
                collector_type="boinc",
                scopes=frozenset({"ingest:write"}),
                issuer="https://auth.uad.invalid",
                audience="uad-api",
                issued_at=now,
                expires_at=now,
            )
        if role == "admin":
            subject = subjects["admin_01"]
            scopes = frozenset({"tenant:read", "tenant:admin"})
        else:
            subject = subjects["member_01"]
            scopes = frozenset({"tenant:read"})
        return InteractiveUserPrincipal(
            principal_id=f"user:{subject}",
            subject_id=subject,
            tenant_id=tenants["tenant_a"],
            session_id=f"sess-{subject}",
            auth_method="oidc",
            scopes=scopes,
            issuer="https://auth.uad.invalid",
            audience="uad-api",
            issued_at=now,
            expires_at=now,
        )

    for case in fixture["controls"]["authz_permissions"]["cases"]:
        object_store.fail = case.get("store_failure") == "object_store"
        principal = principal_for(case["role"])
        object_id = fixture["object_ids"][case["object_id"]]
        try:
            engine.authorize_object(principal=principal, object_id=object_id, action=case["action"])
            outcome = "allowed"
        except PolicyDenied as denial:
            outcome = denial.code if case.get("store_failure") else "denied"
        assert outcome == case["expected"], (case["case_id"], outcome)


# ---------------------------------------------------------- tenant isolation

def test_control_tenant_isolation() -> None:
    (
        CollectorServicePrincipal,
        InteractiveUserPrincipal,
        AuthorizationPolicyEngine,
        EnrollmentRecord,
        MembershipRecord,
        ObjectRecord,
        PolicyDenied,
        StubEnrollmentStore,
        StubMembershipStore,
        StubObjectStore,
    ) = _import_policy_modules()
    fixture = _fixture()
    now = datetime(2026, 6, 1, 12, 0, 0, tzinfo=timezone.utc)

    object_store = StubObjectStore()
    for record in fixture["object_records"]:
        object_store.register(
            ObjectRecord(
                object_id=record["object_id"],
                object_type=record["object_type"],
                tenant_id=record["tenant_id"],
                owner_subject_id=record.get("owner_subject_id"),
                device_id=record.get("device_id"),
            )
        )
    membership_store = StubMembershipStore()
    for record in fixture["memberships"]:
        membership_store.register(
            MembershipRecord(
                subject_id=record["subject_id"],
                tenant_id=record["tenant_id"],
                role=record["role"],
            )
        )
    engine = AuthorizationPolicyEngine(
        object_store=object_store,
        membership_store=membership_store,
        enrollment_store=StubEnrollmentStore(),
        now=now,
    )

    def principal_for(role: str) -> InteractiveUserPrincipal:
        subject = fixture["subjects"]["admin_01" if role == "admin" else "member_01"]
        scopes = frozenset({"tenant:read", "tenant:admin"}) if role == "admin" else frozenset({"tenant:read"})
        return InteractiveUserPrincipal(
            principal_id=f"user:{subject}",
            subject_id=subject,
            tenant_id=fixture["tenants"]["tenant_a"],
            session_id=f"sess-{subject}",
            auth_method="oidc",
            scopes=scopes,
            issuer="https://auth.uad.invalid",
            audience="uad-api",
            issued_at=now,
            expires_at=now,
        )

    foreign_document = None
    for case in fixture["controls"]["tenant_isolation"]["cases"]:
        principal = principal_for(case["role"])
        if case["expected"] == "identical_404_envelopes":
            try:
                engine.authorize_object(
                    principal=principal,
                    object_id=fixture["object_ids"]["device_b"],
                    action="read",
                )
                raise AssertionError("expected 404")
            except PolicyDenied as foreign:
                assert foreign.code == "UAD_RESOURCE_NOT_FOUND"
                foreign_doc = foreign.to_problem(REQ_ID)
            missing_id = "cafebabe-0000-4000-8000-00000000dead"
            try:
                engine.authorize_object(principal=principal, object_id=missing_id, action="read")
                raise AssertionError("expected 404")
            except PolicyDenied as absent:
                assert absent.code == "UAD_RESOURCE_NOT_FOUND"
                absent_doc = absent.to_problem(REQ_ID)
            assert foreign_doc == absent_doc
            continue
        object_id = fixture["object_ids"][case["object_id"]]
        try:
            engine.authorize_object(principal=principal, object_id=object_id, action=case["action"])
            outcome = "allowed"
        except PolicyDenied as denial:
            outcome = denial.code
        assert outcome == case["expected"], (case["case_id"], outcome)


# ------------------------------------------------------------------ consent

def test_control_consent() -> None:
    consent_dir = ROOT / "services" / "api" / "user-data" / "consent-management"
    if str(consent_dir) not in sys.path:
        sys.path.insert(0, str(consent_dir))
    from consent_management import (  # noqa: PLC0415
        ConsentRegistry,
        EvaluationRequest,
        grant_from_dict,
    )

    fixture = _fixture()
    control = fixture["controls"]["consent"]
    registry = ConsentRegistry([grant_from_dict(g) for g in control["grants"]])
    for case in control["cases"]:
        evaluation = registry.evaluate(EvaluationRequest(**case["request"]))
        expected = case["expected"]
        passed = (
            evaluation.decision == expected["decision"]
            and evaluation.reason == expected["reason"]
        )
        for forbidden in case.get("evidence_constraint", {}).get("forbidden_grant_ids", []):
            if forbidden in evaluation.evidence["matching_grant_ids"]:
                passed = False
        assert passed, (case["case_id"], evaluation.decision, evaluation.reason)


# ------------------------------------------------------- deletion / retention

def test_control_deletion_retention() -> None:
    consent_dir = ROOT / "services" / "api" / "user-data" / "consent-management"
    if str(consent_dir) not in sys.path:
        sys.path.insert(0, str(consent_dir))
    from consent_management import ConsentRegistry, grant_from_dict  # noqa: PLC0415

    fixture = _fixture()
    control = fixture["controls"]["deletion_retention"]
    registry = ConsentRegistry(
        [grant_from_dict(g) for g in fixture["controls"]["consent"]["grants"]]
    )

    # Negative: the registry exposes no hard-delete path (tombstone-only).
    assert not hasattr(registry, "delete")
    assert not hasattr(registry, "remove")

    # Positive: withdrawal retains the historical record with withdrawn_at.
    grant_id = "g-inventory-a"
    registry.withdraw(grant_id, "2026-06-02T00:00:00Z")
    record = registry.history(grant_id)
    assert record is not None
    assert record.withdrawn_at == "2026-06-02T00:00:00Z"
    assert record.grant_id == grant_id

    # Uncertainty: the tombstone stays visible after withdrawal.
    assert registry.history(grant_id).withdrawn_at is not None


# ---------------------------------------------------------------- transport

def test_control_transport() -> None:
    sys.path.insert(0, str(ROOT / "packages"))
    from uad_transport.transport import (  # noqa: PLC0415
        TransportError,
        TransportErrorCode,
        TransportProfile,
        validate_profile,
    )

    fixture = _fixture()
    for case in fixture["controls"]["transport"]["cases"]:
        profile = TransportProfile(**case["profile"])
        try:
            validate_profile(profile)
            outcome = "ok"
        except TransportError as error:
            assert error.code is TransportErrorCode.INSECURE_CONFIGURATION, case["case_id"]
            outcome = "insecure_configuration"
        assert outcome == case["expected"], (case["case_id"], outcome)


# ---------------------------------------------------------- secret redaction

def _iter_fixture_files() -> list[Path]:
    files: list[Path] = []
    for scan_root in SCAN_ROOTS:
        if not scan_root.exists():
            continue
        for path in sorted(scan_root.rglob("*.json")):
            files.append(path)
    return files


def _collect_key_names(payload, found: set) -> None:
    if isinstance(payload, dict):
        for key, value in payload.items():
            found.add(str(key).lower())
            _collect_key_names(value, found)
    elif isinstance(payload, list):
        for item in payload:
            _collect_key_names(item, found)


def test_control_secret_redaction_positive_fixtures() -> None:
    fixture = _fixture()
    forbidden = {
        str(name).lower()
        for name in fixture["controls"]["secret_redaction"]["forbidden_key_names"]
    }
    for path in _iter_fixture_files():
        payload = json.loads(path.read_text(encoding="utf-8"))
        keys: set = set()
        _collect_key_names(payload, keys)
        leaked = sorted(forbidden & keys)
        assert not leaked, f"{path} carries forbidden key names: {leaked}"


def test_control_secret_redaction_negative_envelopes_never_leak() -> None:
    modules = _import_policy_modules()
    PolicyDenied = modules[6]
    from services.api.architecture.contracts.api_errors import validate_error_envelope  # noqa: PLC0415

    denial = PolicyDenied("UAD_AUTH_FORBIDDEN", "synthetic-audit-reason")
    document = denial.to_problem(REQ_ID)
    validate_error_envelope(document)
    assert document["details"] == {}
    rendered = json.dumps(document)
    assert "synthetic-audit-reason" not in rendered


def test_control_secret_redaction_uncertainty_no_key_material_in_tree() -> None:
    offenders: list[Path] = []
    for path in ROOT.rglob("*"):
        if ".git" in path.parts:
            continue
        if not path.is_file():
            continue
        lowered = path.name.lower()
        if lowered == ".gitleaksignore" or lowered.endswith((".pem", ".key", ".pfx", ".p12")):
            offenders.append(path)
    assert not offenders, [str(p) for p in offenders]
