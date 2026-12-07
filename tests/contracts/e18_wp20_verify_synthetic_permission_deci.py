"""Executable synthetic permission & audit-redaction verifier (UAD-E18-WP20-T01, #1362).

Verifies defensive permission, tenant-isolation, consent, three-collection,
safe-initialization, and audit-redaction contracts using 100% offline stdlib-only
Python 3.12+ and inert synthetic fixtures. Never executes offensive workflows,
live probes, or real device/user data tests.
"""
from __future__ import annotations

import builtins
import copy
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
import importlib.util
import json
from pathlib import Path
import socket
import subprocess
import sys
from typing import Any
import urllib.request

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

DEFAULT_FIXTURE_PATH = (
    ROOT / "tests" / "fixtures" / "security" / "e18-wp20-synthetic-policy-contracts.json"
)
AUDIT_SPEC_PATH = ROOT / "tests" / "fixtures" / "security" / "audit.json"
AUTHORIZATION_FIXTURE_PATH = ROOT / "tests" / "fixtures" / "security" / "authorization.json"

ALLOWED_EXECUTION_GRADES = frozenset(
    {"offline-synthetic", "approved-isolated-runner"}
)

THREE_COLLECTIONS = frozenset({"user_data", "hardware_catalog", "software_catalog"})
FORBIDDEN_CATALOG_UNIT_KEYS = frozenset(
    {
        "device_id",
        "device_uuid",
        "tenant_id",
        "user_id",
        "owner_subject_id",
        "enrollment_id",
        "observation_id",
        "installation_id",
        "serial_number",
        "unit_serial",
        "cpid",
        "host_cpid",
        "raw_value",
        "raw_payload",
    }
)

#: Sensitive marker keys that must never appear unredacted in sanitized audit or
#: problem-document outputs.
SENSITIVE_AUDIT_MARKER_KEYS = frozenset(
    {
        "api_key",
        "apikey",
        "client_secret",
        "password",
        "passwd",
        "pwd",
        "private_key",
        "secret",
        "token",
        "access_token",
        "auth_token",
        "refresh_token",
        "bearer",
        "authorization",
        "passkey",
        "credential",
        "dek",
        "data_key",
        "key_material",
        "plaintext_key",
        "pem",
        "serial_number",
        "unit_serial",
        "cpid",
        "host_cpid",
        "raw_value",
        "raw_payload",
        "raw_body",
        "source_body",
        "raw_xml",
        "raw_json",
        "request_body",
        "response_body",
        "stack_trace",
        "traceback",
        "sql",
        "audit_reason",
    }
)

OPERATOR_ONLY_FIELDS = frozenset(
    {
        "operator_metadata",
        "internal_audit_reason",
        "sink_retry_count",
        "source_ip_hash",
        "policy_rule_id",
        "node_region",
    }
)

CREDENTIAL_PATH_INDICATORS = (
    ".ssh",
    ".aws",
    ".kube",
    ".gnupg",
    ".netrc",
    "id_rsa",
    "id_ed25519",
    ".pem",
    ".key",
    ".p12",
    ".pfx",
    "credentials.json",
    "service-account",
)

SIGNING_SECRET = b"synthetic-e18-wp20-test-only-32b"


def _load_repo_module(mod_name: str, relative_path: str) -> Any:
    """Load a repository module by path, registering sys.modules before exec_module."""
    if mod_name in sys.modules:
        return sys.modules[mod_name]
    target = ROOT / relative_path
    spec = importlib.util.spec_from_file_location(mod_name, target)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load module at {relative_path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


from services.api.architecture.contracts.api_errors import (  # noqa: E402
    FORBIDDEN_ERROR_DETAIL_KEYS,
    normalize_error_envelope,
    validate_error_envelope,
)
from services.api.architecture.contracts.boundaries import (  # noqa: E402
    PrincipalKind,
    authorize as authorize_route,
)
from services.api.auth.identity import (  # noqa: E402
    CollectorServicePrincipal,
    IdentityRecord,
    IdentityResolutionError,
    InteractiveUserPrincipal,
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

consent_mod = _load_repo_module(
    "e18_wp20_dep_consent_management",
    "services/api/user-data/consent-management/consent_management.py",
)
audit_mod = _load_repo_module(
    "e18_wp20_dep_e16_wp12_audit",
    "docs/security/e16_wp12_specify_security_audit_records_and_protected_acc.py",
)


class UnsupportedPolicyInputError(ValueError):
    """Raised when an out-of-scope, offensive, live, or unverified input is supplied."""

    def __init__(self, reason_code: str, detail: str, unverified_fields: list[str] | None = None) -> None:
        super().__init__(f"{reason_code}: {detail}")
        self.reason_code = reason_code
        self.detail = detail
        self.unverified_fields = list(unverified_fields or [])


@dataclass(frozen=True)
class UnsupportedInputRecord:
    """Explicit record for rejected out-of-scope or unverified inputs."""

    input_id: str
    disposition: str
    accepted: bool
    reason_code: str
    unverified_fields: tuple[str, ...]


@dataclass(frozen=True)
class PermissionDecisionResult:
    """Structured outcome of a single synthetic permission decision check."""

    case_id: str
    decision: str
    code: str | None
    reason: str
    problem_document: dict[str, Any] | None


def parse_utc(value: str) -> datetime:
    """Parse an ISO-8601 UTC timestamp into a timezone-aware datetime."""
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _is_credential_path(path_arg: Any) -> bool:
    text = str(path_arg).lower()
    return any(indicator in text for indicator in CREDENTIAL_PATH_INDICATORS)


@dataclass
class FixtureIoRecorder:
    """Offline I/O guard recording external calls, credential reads, and default denials."""

    network_attempts: list[str] = field(default_factory=list)
    subprocess_attempts: list[str] = field(default_factory=list)
    credential_file_reads: list[str] = field(default_factory=list)
    production_endpoint_calls: list[str] = field(default_factory=list)
    missing_permission_reason_codes: list[str] = field(default_factory=list)
    _orig_connect: Any = None
    _orig_create_conn: Any = None
    _orig_urlopen: Any = None
    _orig_sub_run: Any = None
    _orig_sub_popen: Any = None
    _orig_open: Any = None

    def __enter__(self) -> "FixtureIoRecorder":
        recorder = self
        self._orig_connect = socket.socket.connect
        self._orig_create_conn = socket.create_connection
        self._orig_urlopen = urllib.request.urlopen
        self._orig_sub_run = subprocess.run
        self._orig_sub_popen = subprocess.Popen
        self._orig_open = builtins.open

        def _block_connect(sock_self: Any, address: Any) -> None:
            recorder.network_attempts.append(f"socket.connect:{address}")
            recorder.production_endpoint_calls.append(str(address))
            raise PermissionError("external network disabled in synthetic suite")

        def _block_create_connection(address: Any, *args: Any, **kwargs: Any) -> Any:
            del args, kwargs
            recorder.network_attempts.append(f"socket.create_connection:{address}")
            recorder.production_endpoint_calls.append(str(address))
            raise PermissionError("external network disabled in synthetic suite")

        def _block_urlopen(url: Any, *args: Any, **kwargs: Any) -> Any:
            del args, kwargs
            recorder.network_attempts.append(f"urllib.urlopen:{url}")
            recorder.production_endpoint_calls.append(str(url))
            raise PermissionError("external network disabled in synthetic suite")

        def _block_run(cmd: Any, *args: Any, **kwargs: Any) -> Any:
            del args, kwargs
            recorder.subprocess_attempts.append(f"subprocess.run:{cmd}")
            raise PermissionError("subprocess execution disabled in synthetic suite")

        def _block_popen(cmd: Any, *args: Any, **kwargs: Any) -> Any:
            del args, kwargs
            recorder.subprocess_attempts.append(f"subprocess.Popen:{cmd}")
            raise PermissionError("subprocess execution disabled in synthetic suite")

        def _guarded_open(file: Any, *args: Any, **kwargs: Any) -> Any:
            if _is_credential_path(file):
                recorder.credential_file_reads.append(str(file))
                raise PermissionError(f"credential file read blocked: {file}")
            return recorder._orig_open(file, *args, **kwargs)

        socket.socket.connect = _block_connect  # type: ignore[method-assign]
        socket.create_connection = _block_create_connection  # type: ignore[assignment]
        urllib.request.urlopen = _block_urlopen  # type: ignore[assignment]
        subprocess.run = _block_run  # type: ignore[assignment]
        subprocess.Popen = _block_popen  # type: ignore[assignment]
        builtins.open = _guarded_open  # type: ignore[assignment]
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        del exc_type, exc, tb
        socket.socket.connect = self._orig_connect  # type: ignore[method-assign]
        socket.create_connection = self._orig_create_conn  # type: ignore[assignment]
        urllib.request.urlopen = self._orig_urlopen  # type: ignore[assignment]
        subprocess.run = self._orig_sub_run  # type: ignore[assignment]
        subprocess.Popen = self._orig_sub_popen  # type: ignore[assignment]
        builtins.open = self._orig_open  # type: ignore[assignment]

    def record_denial_reason(self, reason_code: str) -> None:
        self.missing_permission_reason_codes.append(reason_code)

    @property
    def external_io_count(self) -> int:
        return (
            len(self.network_attempts)
            + len(self.subprocess_attempts)
            + len(self.credential_file_reads)
            + len(self.production_endpoint_calls)
        )


def redact_audit_output(
    payload: Any,
    *,
    include_operator_fields: bool = False,
    extra_sensitive_values: frozenset[str] = frozenset(),
) -> Any:
    """Recursively omit test-only sensitive markers and restricted operator fields."""
    if isinstance(payload, dict):
        sanitized: dict[str, Any] = {}
        for key, value in payload.items():
            lowered = str(key).lower()
            if lowered in SENSITIVE_AUDIT_MARKER_KEYS:
                continue
            if not include_operator_fields and lowered in OPERATOR_ONLY_FIELDS:
                continue
            cleaned_value = redact_audit_output(
                value,
                include_operator_fields=include_operator_fields,
                extra_sensitive_values=extra_sensitive_values,
            )
            sanitized[key] = cleaned_value
        return sanitized
    if isinstance(payload, list):
        return [
            redact_audit_output(
                item,
                include_operator_fields=include_operator_fields,
                extra_sensitive_values=extra_sensitive_values,
            )
            for item in payload
        ]
    if isinstance(payload, str):
        if payload in extra_sensitive_values:
            return "[REDACTED]"
        for rx, _label in audit_mod.INLINE_SECRET_PATTERNS:
            if rx.search(payload):
                return "[REDACTED]"
    return payload


def audit_output_contains_sensitive_markers(
    payload: Any,
    *,
    sensitive_values: frozenset[str] = frozenset(),
    allow_operator_fields: bool = False,
) -> list[str]:
    """Return any leaked sensitive marker keys, inline patterns, or forbidden strings."""
    findings: list[str] = []

    def _walk(node: Any, path: str) -> None:
        if isinstance(node, dict):
            for key, value in node.items():
                lowered = str(key).lower()
                child_path = f"{path}.{key}" if path else str(key)
                if lowered in SENSITIVE_AUDIT_MARKER_KEYS:
                    findings.append(f"sensitive_key:{child_path}")
                if not allow_operator_fields and lowered in OPERATOR_ONLY_FIELDS:
                    findings.append(f"operator_key:{child_path}")
                _walk(value, child_path)
        elif isinstance(node, list):
            for idx, item in enumerate(node):
                _walk(item, f"{path}[{idx}]")
        elif isinstance(node, str):
            for marker_val in sensitive_values:
                if marker_val and marker_val in node:
                    findings.append(f"sensitive_value:{path}")
            for rx, label in audit_mod.INLINE_SECRET_PATTERNS:
                if rx.search(node):
                    findings.append(f"inline_pattern:{label}:{path}")

    _walk(payload, "")
    return findings


def validate_collection_boundary(collection: str, record: dict[str, Any]) -> None:
    """Enforce PostgreSQL three-collection separation and explicit unit boundaries."""
    if collection not in THREE_COLLECTIONS:
        raise UnsupportedPolicyInputError(
            "unknown_collection",
            f"Collection {collection!r} is not one of the three canonical schemas",
            ["collection_schema"],
        )
    if collection in ("hardware_catalog", "software_catalog"):
        leaked_keys = sorted(
            str(k) for k in record.keys() if str(k).lower() in FORBIDDEN_CATALOG_UNIT_KEYS
        )
        if leaked_keys or record.get("contains_unit_identifiers"):
            raise UnsupportedPolicyInputError(
                "catalog_unit_identifier_prohibited",
                f"{collection} must never admit unit identifiers: {leaked_keys}",
                ["catalog_projection_redaction"],
            )


def evaluate_authorization_matrix_case(
    auth_fixture: dict[str, Any],
    *,
    role: str,
    action: str,
    context_tenant: str | None,
    context_device: str | None,
    object_tenant: str | None,
    object_device: str | None,
    opt_in: dict[str, Any] | None = None,
) -> tuple[str, str]:
    """Evaluate a role/action tuple against tests/fixtures/security/authorization.json."""
    declared = set(auth_fixture["matrix"].get(role, []))
    if action not in declared:
        return "denied", "default_deny"
    scope_rules = auth_fixture["scope_rules"]
    if action in scope_rules["tenant_scoped"]:
        if not context_tenant or context_tenant != object_tenant:
            return "denied", "tenant_mismatch"
    if action in scope_rules["device_scoped"]:
        if not context_device or context_device != object_device:
            return "denied", "device_mismatch"
    if action in scope_rules["opt_in_required"]:
        if not (opt_in or {}).get("operator_maintenance"):
            return "denied", "capability_unavailable"
    return "allowed", "ok"


class SyntheticPolicyContractVerifier:
    """Offline contract verifier for synthetic permission decisions and audit redaction."""

    def __init__(
        self,
        *,
        fixture: dict[str, Any] | None = None,
        audit_spec: dict[str, Any] | None = None,
        authorization_fixture: dict[str, Any] | None = None,
        execution_grade: str = "offline-synthetic",
    ) -> None:
        if execution_grade not in ALLOWED_EXECUTION_GRADES:
            raise UnsupportedPolicyInputError(
                "unsupported_execution_grade_or_live_target",
                f"Execution grade {execution_grade!r} is unsupported",
                ["execution_grade_attestation"],
            )
        self.execution_grade = execution_grade
        self.fixture = copy.deepcopy(
            fixture if fixture is not None else json.loads(DEFAULT_FIXTURE_PATH.read_text("utf-8"))
        )
        self.audit_spec = copy.deepcopy(
            audit_spec if audit_spec is not None else json.loads(AUDIT_SPEC_PATH.read_text("utf-8"))
        )
        self.authorization_fixture = copy.deepcopy(
            authorization_fixture
            if authorization_fixture is not None
            else json.loads(AUTHORIZATION_FIXTURE_PATH.read_text("utf-8"))
        )
        self.now = parse_utc(self.fixture["now"])
        self.unsupported_records: list[UnsupportedInputRecord] = []

    def check_safe_initialization_defaults(
        self, recorder: FixtureIoRecorder
    ) -> list[dict[str, Any]]:
        """Verify deny-by-default initialization with empty stores and zero external I/O."""
        empty_identity_store = StubIdentityStore()
        keyring = {
            "kid-active": SigningKeyRecord(
                kid="kid-active",
                secret=SIGNING_SECRET,
                not_before=self.now - timedelta(hours=1),
                expires_at=self.now + timedelta(hours=24),
            )
        }
        resolver = PrincipalResolver(
            expected_issuer=self.fixture["issuer"],
            expected_audience=self.fixture["audience"],
            keyring=keyring,
            identity_store=empty_identity_store,
        )
        engine = AuthorizationPolicyEngine(
            object_store=StubObjectStore(),
            membership_store=StubMembershipStore(),
            enrollment_store=StubEnrollmentStore(),
            now=self.now,
        )
        consent_registry = consent_mod.ConsentRegistry()
        audit_sink = audit_mod.InMemoryAuditSink(self.audit_spec)

        user_principal = InteractiveUserPrincipal(
            principal_id="user:synthetic-init",
            subject_id=self.fixture["subjects"]["member_alpha"],
            tenant_id=self.fixture["tenants"]["tenant_alpha"],
            session_id="sess-synthetic-init",
            auth_method="oidc",
            scopes=frozenset({"tenant:read"}),
            issuer=self.fixture["issuer"],
            audience=self.fixture["audience"],
            issued_at=self.now,
            expires_at=self.now + timedelta(hours=1),
        )
        collector_principal = CollectorServicePrincipal(
            principal_id="collector:synthetic-init",
            collector_id=self.fixture["subjects"]["collector_alpha"],
            device_id=self.fixture["devices"]["device_alpha_1"],
            tenant_id=self.fixture["tenants"]["tenant_alpha"],
            credential_id="cred-synthetic-init",
            collector_type="boinc",
            scopes=frozenset({"ingest:write"}),
            issuer=self.fixture["issuer"],
            audience=self.fixture["audience"],
            issued_at=self.now,
            expires_at=self.now + timedelta(hours=1),
        )

        results: list[dict[str, Any]] = []
        for check in self.fixture["safe_initialization_defaults"]["checks"]:
            kind = check["kind"]
            if kind == "identity_resolve":
                try:
                    resolver.resolve(None, now=self.now)
                    raise AssertionError("Empty resolver unexpectedly succeeded")
                except IdentityResolutionError as err:
                    recorder.record_denial_reason(err.audit_reason)
                    results.append(
                        {
                            "check_id": check["check_id"],
                            "decision": "denied",
                            "code": err.error_code,
                            "reason": err.audit_reason,
                        }
                    )
            elif kind == "object_authorize":
                principal = (
                    collector_principal
                    if check["principal_kind"] == "collector_service"
                    else user_principal
                )
                try:
                    engine.authorize_object(
                        principal=principal,
                        object_id=self.fixture["object_ids"]["alpha_device_1"],
                        action=check["action"],
                    )
                    raise AssertionError("Empty policy engine unexpectedly allowed access")
                except PolicyDenied as denied:
                    recorder.record_denial_reason(denied.audit_reason)
                    results.append(
                        {
                            "check_id": check["check_id"],
                            "decision": "denied",
                            "code": denied.code,
                            "reason": denied.audit_reason,
                        }
                    )
            elif kind == "consent_evaluate":
                ev = consent_registry.evaluate(
                    consent_mod.EvaluationRequest(
                        tenant_id=self.fixture["tenants"]["tenant_alpha"],
                        purpose=check["purpose"],
                        category=check["category"],
                        policy_version="2026-07",
                        at=self.fixture["now"],
                        device_id=self.fixture["devices"]["device_alpha_1"],
                    )
                )
                recorder.record_denial_reason(ev.reason)
                results.append(
                    {
                        "check_id": check["check_id"],
                        "decision": ev.decision,
                        "code": None,
                        "reason": ev.reason,
                    }
                )
            elif kind == "audit_query":
                try:
                    audit_sink.query(
                        audit_mod.AuditPrincipal(
                            role=check["audit_role"],
                            actor_id="synthetic-actor-init",
                            tenant_id=self.fixture["tenants"]["tenant_alpha"],
                        )
                    )
                    raise AssertionError("Unknown audit role unexpectedly succeeded")
                except audit_mod.AuditError as err:
                    recorder.record_denial_reason(err.code.value)
                    results.append(
                        {
                            "check_id": check["check_id"],
                            "decision": "denied",
                            "code": None,
                            "reason": err.code.value,
                        }
                    )
            else:
                raise UnsupportedPolicyInputError(
                    "unknown_init_check_kind",
                    f"Unsupported safe initialization check kind: {kind!r}",
                )
        return results

    def _build_runtime(
        self, case: dict[str, Any]
    ) -> tuple[PrincipalResolver, AuthorizationPolicyEngine, StubObjectStore, StubMembershipStore, StubEnrollmentStore]:
        tenants = self.fixture["tenants"]
        devices = self.fixture["devices"]
        subjects = self.fixture["subjects"]
        creds = self.fixture["credentials"]

        keyring = {
            "kid-active": SigningKeyRecord(
                kid="kid-active",
                secret=SIGNING_SECRET,
                not_before=self.now - timedelta(hours=2),
                expires_at=self.now + timedelta(hours=12),
            ),
            "kid-expired": SigningKeyRecord(
                kid="kid-expired",
                secret=SIGNING_SECRET,
                not_before=self.now - timedelta(hours=10),
                expires_at=self.now - timedelta(hours=2),
                rollover_grace_seconds=0,
            ),
        }
        identity_store = StubIdentityStore(
            {
                creds["member_alpha"]: IdentityRecord(
                    credential_id=creds["member_alpha"],
                    principal_type=PrincipalType.INTERACTIVE_USER,
                    tenant_id=tenants["tenant_alpha"],
                    subject_id=subjects["member_alpha"],
                ),
                creds["admin_alpha"]: IdentityRecord(
                    credential_id=creds["admin_alpha"],
                    principal_type=PrincipalType.INTERACTIVE_USER,
                    tenant_id=tenants["tenant_alpha"],
                    subject_id=subjects["admin_alpha"],
                ),
                creds["other_alpha"]: IdentityRecord(
                    credential_id=creds["other_alpha"],
                    principal_type=PrincipalType.INTERACTIVE_USER,
                    tenant_id=tenants["tenant_alpha"],
                    subject_id=subjects["other_alpha"],
                ),
                creds["unlisted_user"]: IdentityRecord(
                    credential_id=creds["unlisted_user"],
                    principal_type=PrincipalType.INTERACTIVE_USER,
                    tenant_id=tenants["tenant_alpha"],
                    subject_id=subjects["unlisted_user"],
                ),
                creds["revoked_user"]: IdentityRecord(
                    credential_id=creds["revoked_user"],
                    principal_type=PrincipalType.INTERACTIVE_USER,
                    tenant_id=tenants["tenant_alpha"],
                    subject_id=subjects["member_alpha"],
                    revoked=True,
                ),
                creds["collector_alpha"]: IdentityRecord(
                    credential_id=creds["collector_alpha"],
                    principal_type=PrincipalType.COLLECTOR_SERVICE,
                    tenant_id=tenants["tenant_alpha"],
                    device_id=devices["device_alpha_1"],
                ),
                creds["collector_unlisted"]: IdentityRecord(
                    credential_id=creds["collector_unlisted"],
                    principal_type=PrincipalType.COLLECTOR_SERVICE,
                    tenant_id=tenants["tenant_alpha"],
                    device_id=devices["device_alpha_1"],
                ),
            }
        )
        resolver = PrincipalResolver(
            expected_issuer=self.fixture["issuer"],
            expected_audience=self.fixture["audience"],
            keyring=keyring,
            identity_store=identity_store,
        )

        object_store = StubObjectStore()
        for rec in self.fixture["object_records"]:
            object_store.register(
                ObjectRecord(
                    object_id=rec["object_id"],
                    object_type=rec["object_type"],
                    tenant_id=rec["tenant_id"],
                    owner_subject_id=rec.get("owner_subject_id"),
                    device_id=rec.get("device_id"),
                )
            )

        membership_store = StubMembershipStore()
        for rec in self.fixture["memberships"]:
            membership_store.register(
                MembershipRecord(
                    subject_id=rec["subject_id"],
                    tenant_id=rec["tenant_id"],
                    role=rec["role"],
                    revoked=rec["revoked"],
                    expires_at=parse_utc(rec["expires_at"]) if rec["expires_at"] else None,
                )
            )

        enrollment_store = StubEnrollmentStore()
        for rec in self.fixture["enrollments"]:
            enrollment_store.register(
                EnrollmentRecord(
                    credential_id=rec["credential_id"],
                    collector_id=rec["collector_id"],
                    tenant_id=rec["tenant_id"],
                    device_id=rec["device_id"],
                    enrolled=rec["enrolled"],
                    expires_at=parse_utc(rec["expires_at"]) if rec["expires_at"] else None,
                )
            )

        m_override = case.get("membership_override")
        if m_override:
            target_subject = (
                subjects["admin_alpha"]
                if case["principal_profile"] == "admin_alpha"
                else subjects["member_alpha"]
            )
            existing = membership_store.lookup(target_subject)
            assert existing is not None
            membership_store.register(
                MembershipRecord(
                    subject_id=existing.subject_id,
                    tenant_id=existing.tenant_id,
                    role=m_override.get("role", existing.role),
                    revoked=m_override.get("revoked", existing.revoked),
                    expires_at=(
                        parse_utc(m_override["expires_at"])
                        if "expires_at" in m_override
                        else existing.expires_at
                    ),
                )
            )

        e_override = case.get("enrollment_override")
        if e_override:
            existing_e = enrollment_store.lookup(creds["collector_alpha"])
            assert existing_e is not None
            enrollment_store.register(
                EnrollmentRecord(
                    credential_id=existing_e.credential_id,
                    collector_id=existing_e.collector_id,
                    tenant_id=existing_e.tenant_id,
                    device_id=existing_e.device_id,
                    enrolled=e_override.get("enrolled", existing_e.enrolled),
                    expires_at=(
                        parse_utc(e_override["expires_at"])
                        if "expires_at" in e_override
                        else existing_e.expires_at
                    ),
                )
            )

        store_failure = case.get("store_failure")
        if store_failure == "object_store":
            object_store.fail = True
        elif store_failure == "membership_store":
            membership_store.fail = True
        elif store_failure == "enrollment_store":
            enrollment_store.fail = True

        engine = AuthorizationPolicyEngine(
            object_store=object_store,
            membership_store=membership_store,
            enrollment_store=enrollment_store,
            now=self.now,
        )
        return resolver, engine, object_store, membership_store, enrollment_store

    def _mint_token_for_profile(self, profile: str) -> str | None:
        if profile == "missing_credential":
            return None
        tenants = self.fixture["tenants"]
        devices = self.fixture["devices"]
        subjects = self.fixture["subjects"]
        creds = self.fixture["credentials"]
        iat = int((self.now - timedelta(minutes=5)).timestamp())
        exp = int((self.now + timedelta(hours=1)).timestamp())

        def _sign(claims: dict[str, Any], *, kid: str = "kid-active") -> str:
            return sign_identity_token(claims, kid=kid, secret=SIGNING_SECRET)

        if profile == "member_alpha":
            return _sign(
                {
                    "iss": self.fixture["issuer"],
                    "aud": self.fixture["audience"],
                    "principal_type": "interactive_user",
                    "sub": subjects["member_alpha"],
                    "tenant_id": tenants["tenant_alpha"],
                    "session_id": creds["member_alpha"],
                    "auth_method": "oidc",
                    "scopes": ["tenant:read", "tenant:write"],
                    "iat": iat,
                    "exp": exp,
                }
            )
        if profile == "member_alpha_catalog":
            return _sign(
                {
                    "iss": self.fixture["issuer"],
                    "aud": self.fixture["audience"],
                    "principal_type": "interactive_user",
                    "sub": subjects["member_alpha"],
                    "tenant_id": tenants["tenant_alpha"],
                    "session_id": creds["member_alpha"],
                    "auth_method": "oidc",
                    "scopes": ["tenant:read", "catalog:read"],
                    "iat": iat,
                    "exp": exp,
                }
            )
        if profile == "admin_alpha":
            return _sign(
                {
                    "iss": self.fixture["issuer"],
                    "aud": self.fixture["audience"],
                    "principal_type": "interactive_user",
                    "sub": subjects["admin_alpha"],
                    "tenant_id": tenants["tenant_alpha"],
                    "session_id": creds["admin_alpha"],
                    "auth_method": "oidc",
                    "scopes": ["tenant:read", "tenant:write", "tenant:admin"],
                    "iat": iat,
                    "exp": exp,
                }
            )
        if profile == "unlisted_user":
            return _sign(
                {
                    "iss": self.fixture["issuer"],
                    "aud": self.fixture["audience"],
                    "principal_type": "interactive_user",
                    "sub": subjects["unlisted_user"],
                    "tenant_id": tenants["tenant_alpha"],
                    "session_id": creds["unlisted_user"],
                    "auth_method": "oidc",
                    "scopes": ["tenant:read"],
                    "iat": iat,
                    "exp": exp,
                }
            )
        if profile == "revoked_user":
            return _sign(
                {
                    "iss": self.fixture["issuer"],
                    "aud": self.fixture["audience"],
                    "principal_type": "interactive_user",
                    "sub": subjects["member_alpha"],
                    "tenant_id": tenants["tenant_alpha"],
                    "session_id": creds["revoked_user"],
                    "auth_method": "oidc",
                    "scopes": ["tenant:read"],
                    "iat": iat,
                    "exp": exp,
                }
            )
        if profile == "expired_token_user":
            return _sign(
                {
                    "iss": self.fixture["issuer"],
                    "aud": self.fixture["audience"],
                    "principal_type": "interactive_user",
                    "sub": subjects["member_alpha"],
                    "tenant_id": tenants["tenant_alpha"],
                    "session_id": creds["member_alpha"],
                    "auth_method": "oidc",
                    "scopes": ["tenant:read"],
                    "iat": int((self.now - timedelta(hours=2)).timestamp()),
                    "exp": int((self.now - timedelta(minutes=5)).timestamp()),
                }
            )
        if profile == "expired_key_user":
            return _sign(
                {
                    "iss": self.fixture["issuer"],
                    "aud": self.fixture["audience"],
                    "principal_type": "interactive_user",
                    "sub": subjects["member_alpha"],
                    "tenant_id": tenants["tenant_alpha"],
                    "session_id": creds["member_alpha"],
                    "auth_method": "oidc",
                    "scopes": ["tenant:read"],
                    "iat": iat,
                    "exp": exp,
                },
                kid="kid-expired",
            )
        if profile in ("collector_alpha", "collector_unlisted"):
            cred_key = "collector_alpha" if profile == "collector_alpha" else "collector_unlisted"
            sub_key = "collector_alpha" if profile == "collector_alpha" else "collector_unlisted"
            return _sign(
                {
                    "iss": self.fixture["issuer"],
                    "aud": self.fixture["audience"],
                    "principal_type": "collector_service",
                    "sub": subjects[sub_key],
                    "collector_id": subjects[sub_key],
                    "device_id": devices["device_alpha_1"],
                    "tenant_id": tenants["tenant_alpha"],
                    "credential_id": creds[cred_key],
                    "collector_type": "boinc",
                    "scopes": ["ingest:write", "tenant:read"],
                    "iat": iat,
                    "exp": exp,
                }
            )
        raise UnsupportedPolicyInputError(
            "unknown_principal_profile",
            f"Unsupported synthetic principal profile: {profile!r}",
        )

    def evaluate_permission_case(self, case: dict[str, Any]) -> PermissionDecisionResult:
        """Execute one table-driven permission case end-to-end."""
        resolver, engine, _obj_s, _mem_s, _enr_s = self._build_runtime(case)
        signed_token = self._mint_token_for_profile(case["principal_profile"])
        req_id = self.fixture["request_id"]

        try:
            principal = resolver.resolve(signed_token, now=self.now)
        except IdentityResolutionError as id_err:
            legacy_doc = id_err.to_error_envelope(req_id)
            validate_error_envelope(legacy_doc)
            normalized = normalize_error_envelope(legacy_doc)
            assert id_err.audit_reason not in json.dumps(normalized)
            return PermissionDecisionResult(
                case_id=case["case_id"],
                decision="denied",
                code=id_err.error_code,
                reason=id_err.audit_reason,
                problem_document=normalized,
            )

        if case["surface"] == "identity":
            return PermissionDecisionResult(
                case_id=case["case_id"],
                decision="allowed",
                code=None,
                reason="authorized",
                problem_document=None,
            )

        try:
            if case["surface"] == "object":
                engine.authorize_object(
                    principal=principal,
                    object_id=self.fixture["object_ids"][case["object_key"]],
                    action=case["action"],
                    request_hints=case.get("request_hints"),
                )
            elif case["surface"] == "endpoint":
                ctx_key = case.get("context_tenant_key")
                dev_key = case.get("target_device_key")
                engine.authorize_endpoint(
                    principal=principal,
                    method=case["method"],
                    path=case["path"],
                    context_tenant_id=self.fixture["tenants"][ctx_key] if ctx_key else None,
                    target_device_id=self.fixture["devices"][dev_key] if dev_key else None,
                )
            else:
                raise UnsupportedPolicyInputError(
                    "unknown_surface",
                    f"Unsupported surface {case['surface']!r}",
                )
            return PermissionDecisionResult(
                case_id=case["case_id"],
                decision="allowed",
                code=None,
                reason="authorized",
                problem_document=None,
            )
        except PolicyDenied as denied:
            problem = denied.to_problem(req_id)
            assert problem["details"] == {}
            assert denied.audit_reason not in json.dumps(problem)
            return PermissionDecisionResult(
                case_id=case["case_id"],
                decision="denied",
                code=denied.code,
                reason=denied.audit_reason,
                problem_document=problem,
            )

    def verify_table_driven_permissions(self) -> list[PermissionDecisionResult]:
        """Run all table-driven permission cases and verify exact decisions and codes."""
        outcomes: list[PermissionDecisionResult] = []
        for case in self.fixture["table_driven_permission_cases"]:
            res = self.evaluate_permission_case(case)
            assert res.decision == case["expected_decision"], (case["case_id"], res)
            assert res.code == case["expected_code"], (case["case_id"], res)
            assert res.reason == case["expected_reason"], (case["case_id"], res)
            outcomes.append(res)
        return outcomes

    def verify_authorization_fixture_alignment(self) -> int:
        """Verify all cases in tests/fixtures/security/authorization.json agree."""
        cases = self.authorization_fixture["cases"]
        for case in cases:
            ctx = case["context"]
            obj = case["object"]
            decision, reason = evaluate_authorization_matrix_case(
                self.authorization_fixture,
                role=case["role"],
                action=case["action"],
                context_tenant=ctx["tenant_id"],
                context_device=ctx["device_id"],
                object_tenant=obj["tenant_id"],
                object_device=obj["device_id"],
                opt_in=case.get("opt_in"),
            )
            assert (decision, reason) == (
                case["expected"]["decision"],
                case["expected"]["reason"],
            ), case["case_id"]
        return len(cases)

    def verify_consent_policy(self) -> int:
        """Verify passive vs compute consent isolation, boundaries, and tenant scoping."""
        policy_block = self.fixture["consent_policy"]
        registry = consent_mod.ConsentRegistry(
            [consent_mod.grant_from_dict(g) for g in policy_block["grants"]]
        )
        for case in policy_block["cases"]:
            ev = registry.evaluate(consent_mod.EvaluationRequest(**case["request"]))
            assert ev.decision == case["expected_decision"], (case["case_id"], ev)
            assert ev.reason == case["expected_reason"], (case["case_id"], ev)
            for forbidden_gid in case.get("forbidden_evidence_grant_ids", []):
                assert forbidden_gid not in ev.evidence["matching_grant_ids"], (
                    case["case_id"],
                    forbidden_gid,
                )
        return len(policy_block["cases"])

    def verify_audit_redaction_and_isolation(self) -> dict[str, Any]:
        """Verify audit sink validation, redaction of test-only markers, and tenant isolation."""
        sink = audit_mod.InMemoryAuditSink(self.audit_spec)
        writer = audit_mod.AuditPrincipal(
            role="audit_writer_service",
            actor_id="synthetic-audit-writer-01",
        )
        audit_cfg = self.fixture["audit_redaction"]
        for event in audit_cfg["clean_events"]:
            validate_collection_boundary(event["source_collection"], event)
            res = sink.append(writer, event)
            assert res.status == "appended"

        tenant_alpha = self.fixture["tenants"]["tenant_alpha"]
        tenant_beta = self.fixture["tenants"]["tenant_beta"]
        reader_alpha = audit_mod.AuditPrincipal(
            role="tenant_audit_reader",
            actor_id="synthetic-reader-alpha",
            tenant_id=tenant_alpha,
        )
        exported_alpha = sink.export_events(reader_alpha)
        assert exported_alpha["includes_operator_fields"] is False
        assert exported_alpha["count"] == 2
        leaks = audit_output_contains_sensitive_markers(
            exported_alpha,
            sensitive_values=frozenset({audit_cfg["synthetic_marker_value"]}),
            allow_operator_fields=False,
        )
        assert leaks == [], leaks

        # Inject test-only sensitive marker keys into synthetic payloads and verify:
        # 1) InMemoryAuditSink rejects them fail-closed.
        # 2) redact_audit_output strips them cleanly so sanitized outputs omit them.
        marker_value = audit_cfg["synthetic_marker_value"]
        base_event = copy.deepcopy(audit_cfg["clean_events"][0])
        rejected_markers = 0
        redacted_markers = 0
        for marker_key in audit_cfg["sensitive_marker_names"]:
            tainted = copy.deepcopy(base_event)
            tainted["event_id"] = "99999999-9999-4999-8999-999999990001"
            tainted["metadata"][marker_key] = marker_value
            try:
                sink.append(writer, tainted)
                raise AssertionError(f"Sensitive marker {marker_key!r} was not rejected")
            except audit_mod.AuditError as err:
                assert err.code == audit_mod.AuditErrorCode.FORBIDDEN_PAYLOAD_FIELD
                sanitized_err = err.to_sanitized_dict()
                assert sanitized_err["details"] == {}
                assert marker_value not in json.dumps(sanitized_err)
                rejected_markers += 1

            sanitized = redact_audit_output(
                tainted,
                include_operator_fields=False,
                extra_sensitive_values=frozenset({marker_value}),
            )
            found = audit_output_contains_sensitive_markers(
                sanitized,
                sensitive_values=frozenset({marker_value}),
                allow_operator_fields=False,
            )
            assert found == [], (marker_key, found)
            assert marker_value not in json.dumps(sanitized)
            redacted_markers += 1

        # Cross-tenant audit query fails closed.
        try:
            sink.query(reader_alpha, tenant_id=tenant_beta)
            raise AssertionError("Cross-tenant audit query unexpectedly allowed")
        except audit_mod.AuditError as err:
            assert err.code == audit_mod.AuditErrorCode.TENANT_MISMATCH

        return {
            "clean_events_appended": len(audit_cfg["clean_events"]),
            "exported_alpha_count": exported_alpha["count"],
            "rejected_markers": rejected_markers,
            "redacted_markers": redacted_markers,
        }

    def record_unsupported_input(self, entry: dict[str, Any]) -> UnsupportedInputRecord:
        """Explicitly record an unsupported or out-of-scope input without promoting it."""
        rec = UnsupportedInputRecord(
            input_id=entry["input_id"],
            disposition="unsupported",
            accepted=False,
            reason_code=entry["expected_reason"],
            unverified_fields=tuple(entry["unverified_fields"]),
        )
        self.unsupported_records.append(rec)
        return rec

    def verify_all(self) -> dict[str, Any]:
        """Run the full offline verification suite inside FixtureIoRecorder."""
        errors: list[str] = []
        if not self.fixture.get("synthetic_only"):
            errors.append("fixture_not_synthetic")
        if self.fixture.get("contains_real_pii_or_serials"):
            errors.append("fixture_contains_real_pii_or_serials")
        if not self.fixture.get("no_adversarial_workflows"):
            errors.append("adversarial_workflow_flag_not_set")
        if not self.fixture.get("no_live_target_tests"):
            errors.append("live_target_flag_not_set")

        with FixtureIoRecorder() as recorder:
            init_results = self.check_safe_initialization_defaults(recorder)
            perm_results = self.verify_table_driven_permissions()
            matrix_cases = self.verify_authorization_fixture_alignment()
            consent_cases = self.verify_consent_policy()
            audit_summary = self.verify_audit_redaction_and_isolation()
            unsupported = [
                self.record_unsupported_input(entry)
                for entry in self.fixture["unsupported_inputs"]
            ]

        if recorder.external_io_count != 0:
            errors.append(f"unexpected_external_io:{recorder.external_io_count}")

        return {
            "valid": len(errors) == 0,
            "execution_grade": self.execution_grade,
            "external_io_count": recorder.external_io_count,
            "init_checks_verified": len(init_results),
            "permission_cases_verified": len(perm_results),
            "authorization_matrix_cases_verified": matrix_cases,
            "consent_cases_verified": consent_cases,
            "audit_summary": audit_summary,
            "unsupported_inputs_recorded": len(unsupported),
            "errors": errors,
        }
