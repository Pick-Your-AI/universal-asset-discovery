"""Single-use enrollment lifecycle API (E13-07).

Stdlib only (Python 3.12+). Creates, redeems and revokes single-use enrollment
evidence over the #498/#499 device-enrollment exchange:

- only the SHA-256 digest of a token is stored; the token value is returned
  once, never logged and never re-served;
- a grant is bound to one tenant, one intended device and an expiry of at most
  900 seconds;
- redemption is atomic under a lock: exactly one racing redemption wins, and a
  replay, expiry, revocation, wrong tenant or wrong device is denied with the
  same external answer as an unknown token (the reason is audit-only);
- revocation is terminal and prevents later redemption or authentication;
- admin operations are limited to active tenant owners/admins (E13-03/E13-05
  membership), and every response is tenant-scoped with canonical E13
  problem documents and opaque cursors.
"""

from __future__ import annotations

from collections.abc import Mapping, Callable
from dataclasses import replace
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import secrets
import threading
import uuid
from typing import Any
from urllib.parse import parse_qsl

from services.api.architecture.contracts import (
    api_errors,
    pagination,
    request_context,
)
from services.api.auth.identity import (
    CollectorServicePrincipal,
    InteractiveUserPrincipal,
)
from services.api.isolation.tenant.tenant_scope import (
    ScopeError,
    TenantScope,
    assert_client_tenant_matches,
)
from services.api.organizations.membership.membership_service import MembershipStore

from .enrollment_lifecycle_models import (
    COLLECTOR_TYPES,
    EnrollmentAuditEvent,
    EnrollmentRecord,
    EnrollmentResponse,
)

ROOT = Path(__file__).resolve().parents[4]


def _load(name: str, path: Path):
    import importlib.util

    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot load {name} from {path}")
    module = importlib.util.module_from_spec(spec)
    import sys

    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


DEVICE_ENROLLMENT = _load(
    "uad_e07_device_enrollment",
    ROOT / "schemas/user-data/device-enrollment/device_enrollment.py",
)

API_VERSION = "1.0.0"
BASE_TEMPLATE = "/api/v1/tenants/{tenant_id}/enrollments"
DEFAULT_PAGE_LIMIT = 50
MAX_PAGE_LIMIT = 200
MAX_CURSOR_LENGTH = 1024
MIN_TOKEN_TTL_SECONDS = 60
MAX_TOKEN_TTL_SECONDS = DEVICE_ENROLLMENT.MAX_MARKER_TTL_SECONDS
ADMIN_ROLES = frozenset(DEVICE_ENROLLMENT.ADMIN_ROLES)
TOKEN_PREFIX = "uen_"
TOKEN_PATTERN = re.compile(r"^uen_[A-Za-z0-9_-]{16,128}$")
ENROLLMENT_NAMESPACE = uuid.UUID("8d1c2f4a-6b3e-4d5a-9f70-1a2b3c4d5e6f")

RESOURCE_COLLECTION = "enrollments"
RESOURCE_ITEM = "enrollment"

_UUID = re.compile(r"^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$")
_TIMESTAMP = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$")
_TENANT_QUERY_KEYS = frozenset({"tenantid", "tenant", "tenantuuid"})
_FORBIDDEN_QUERY_TOKENS = ("serial", "mac", "udid", "hostname", "raw")


class EnrollmentContractError(ValueError):
    """Raised when an enrollment record, request or fixture violates the contract."""


class EnrollmentConflict(EnrollmentContractError):
    """Raised when a lifecycle transition conflicts with the current state."""


def _headers(request_id: str, content_type: str) -> dict[str, str]:
    return {"X-Request-Id": request_id, "Content-Type": content_type}


def _problem(
    request_id: str, code: str, details: Mapping[str, Any] | None = None
) -> EnrollmentResponse:
    spec = api_errors.ERROR_CATALOG[code]
    return EnrollmentResponse(
        http_status=spec.http_status,
        headers=_headers(request_id, api_errors.PROBLEM_MEDIA_TYPE),
        document=api_errors.build_problem_document(
            request_id=request_id, code=code, details=dict(details or {})
        ),
    )


def _ok(
    request_id: str, document: Mapping[str, Any], *, status: int = 200
) -> EnrollmentResponse:
    return EnrollmentResponse(
        http_status=status,
        headers=_headers(request_id, "application/json"),
        document=dict(document),
    )


def _timestamp(now: int) -> str:
    return datetime.fromtimestamp(now, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _epoch(value: str) -> int:
    return int(datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp())


def token_digest(token: str) -> str:
    """Return the stored digest; the token value itself is never retained."""
    if not isinstance(token, str) or not TOKEN_PATTERN.fullmatch(token):
        raise EnrollmentContractError("token format is invalid")
    return DEVICE_ENROLLMENT.marker_hash(token)


def _status(record: EnrollmentRecord, now: int) -> str:
    if record.revoked_at is not None:
        return "revoked"
    if record.redeemed_at is not None:
        return "redeemed"
    if now >= _epoch(record.expires_at):
        return "expired"
    return "issued"


def _record(raw: Any) -> EnrollmentRecord:
    required = {
        "enrollment_id",
        "tenant_id",
        "device_id",
        "collector_type",
        "token_digest",
        "issued_by",
        "issued_at",
        "expires_at",
        "redeemed_at",
        "redeemed_device_id",
        "revoked_at",
        "revoke_reason",
        "version",
    }
    if not isinstance(raw, Mapping) or set(raw) != required:
        raise EnrollmentContractError(
            f"enrollment must have exactly {sorted(required)}"
        )
    for name in ("enrollment_id", "tenant_id", "device_id", "issued_by"):
        if not isinstance(raw[name], str) or not _UUID.fullmatch(raw[name]):
            raise EnrollmentContractError(f"{name} must be a lowercase UUID")
    if raw["collector_type"] not in COLLECTOR_TYPES:
        raise EnrollmentContractError("collector_type is not supported")
    if not isinstance(raw["token_digest"], str) or not raw["token_digest"].startswith(
        "sha256:"
    ):
        raise EnrollmentContractError("token_digest must be a stored digest")
    for name in ("issued_at", "expires_at"):
        if not isinstance(raw[name], str) or not _TIMESTAMP.fullmatch(raw[name]):
            raise EnrollmentContractError(f"{name} must be an ISO-8601 UTC timestamp")
    for name in ("redeemed_at", "revoked_at"):
        if raw[name] is not None and (
            not isinstance(raw[name], str) or not _TIMESTAMP.fullmatch(raw[name])
        ):
            raise EnrollmentContractError(f"{name} must be null or a timestamp")
    for name in ("redeemed_device_id", "revoke_reason"):
        if raw[name] is not None and (not isinstance(raw[name], str) or not raw[name]):
            raise EnrollmentContractError(f"{name} must be null or non-empty")
    if (
        isinstance(raw["version"], bool)
        or not isinstance(raw["version"], int)
        or raw["version"] < 1
    ):
        raise EnrollmentContractError("version must be an integer >= 1")
    if _epoch(raw["expires_at"]) <= _epoch(raw["issued_at"]):
        raise EnrollmentContractError("expires_at must be after issued_at")
    return EnrollmentRecord(**dict(raw))


def _view(record: EnrollmentRecord, now: int) -> dict[str, Any]:
    status = _status(record, now)
    return {
        "enrollment_id": record.enrollment_id,
        "device_id": record.device_id,
        "collector_type": record.collector_type,
        "status": status,
        "version": record.version,
        "issued_by": record.issued_by,
        "issued_at": record.issued_at,
        "expires_at": record.expires_at,
        "redeemed_at": record.redeemed_at,
        "redeemed_device_id": record.redeemed_device_id,
        "revoked_at": record.revoked_at,
        "revoke_reason": record.revoke_reason,
        "token_storage": "digest_only",
        "expired": status == "expired",
    }


def _audit_view(event: EnrollmentAuditEvent) -> dict[str, Any]:
    return {
        "event_id": event.event_id,
        "request_id": event.request_id,
        "actor": event.actor,
        "action": event.action,
        "enrollment_id": event.enrollment_id,
        "from_status": event.from_status,
        "to_status": event.to_status,
        "at": event.at,
        "detail": event.detail,
    }


class EnrollmentLifecycleStore:
    """In-memory enrollment evidence with atomic single-use redemption."""

    def __init__(
        self,
        enrollments: list[Any],
        memberships: MembershipStore,
        *,
        token_factory: Callable[[], str] | None = None,
    ) -> None:
        self._records: dict[str, EnrollmentRecord] = {}
        self._by_digest: dict[str, str] = {}
        for raw in enrollments:
            record = _record(raw)
            if record.enrollment_id in self._records:
                raise EnrollmentContractError(
                    f"duplicate enrollment {record.enrollment_id}"
                )
            if record.token_digest in self._by_digest:
                raise EnrollmentContractError("duplicate token digest")
            self._records[record.enrollment_id] = record
            self._by_digest[record.token_digest] = record.enrollment_id
        self._memberships = memberships
        self._audit: list[EnrollmentAuditEvent] = []
        self._lock = threading.Lock()
        self._token_factory = token_factory or (
            lambda: TOKEN_PREFIX + secrets.token_urlsafe(24)
        )

    def membership(self, tenant_id: str, principal_id: str):
        return self._memberships.get(tenant_id, principal_id)

    def get(self, tenant_id: str, enrollment_id: str) -> EnrollmentRecord | None:
        record = self._records.get(enrollment_id)
        if record is None or record.tenant_id != tenant_id:
            return None
        return record

    def list(self, tenant_id: str) -> list[EnrollmentRecord]:
        return sorted(
            (
                record
                for record in self._records.values()
                if record.tenant_id == tenant_id
            ),
            key=lambda record: record.enrollment_id,
        )

    def _log(
        self,
        *,
        request_id: str,
        actor: str,
        action: str,
        record: EnrollmentRecord,
        before: str,
        after: str,
        now: int,
        detail: str | None = None,
    ) -> EnrollmentAuditEvent:
        event = EnrollmentAuditEvent(
            event_id=str(uuid.uuid4()),
            request_id=request_id,
            tenant_id=record.tenant_id,
            actor=actor,
            action=action,
            enrollment_id=record.enrollment_id,
            from_status=before,
            to_status=after,
            at=_timestamp(now),
            detail=detail,
        )
        self._audit.append(event)
        return event

    def issue(
        self,
        *,
        tenant_id: str,
        device_id: str,
        collector_type: str,
        issued_by: str,
        request_id: str,
        ttl_seconds: int,
        now: int,
    ) -> tuple[EnrollmentRecord, str]:
        if not _UUID.fullmatch(device_id):
            raise EnrollmentContractError("device_id must be a lowercase UUID")
        if collector_type not in COLLECTOR_TYPES:
            raise EnrollmentContractError("collector_type is not supported")
        if (
            isinstance(ttl_seconds, bool)
            or not isinstance(ttl_seconds, int)
            or not MIN_TOKEN_TTL_SECONDS <= ttl_seconds <= MAX_TOKEN_TTL_SECONDS
        ):
            raise EnrollmentContractError(
                f"ttl_seconds must be {MIN_TOKEN_TTL_SECONDS}..{MAX_TOKEN_TTL_SECONDS}"
            )
        with self._lock:
            for record in self._records.values():
                if (
                    record.tenant_id == tenant_id
                    and record.device_id == device_id
                    and _status(record, now) == "issued"
                ):
                    raise EnrollmentConflict(
                        "an active enrollment already exists for this device"
                    )
            token = self._token_factory()
            digest = token_digest(token)
            if digest in self._by_digest:
                raise EnrollmentConflict("token collision")
            enrollment_id = str(
                uuid.uuid5(ENROLLMENT_NAMESPACE, f"{tenant_id}:{device_id}:{digest}")
            )
            record = EnrollmentRecord(
                enrollment_id=enrollment_id,
                tenant_id=tenant_id,
                device_id=device_id,
                collector_type=collector_type,
                token_digest=digest,
                issued_by=issued_by,
                issued_at=_timestamp(now),
                expires_at=_timestamp(now + ttl_seconds),
                redeemed_at=None,
                redeemed_device_id=None,
                revoked_at=None,
                revoke_reason=None,
                version=1,
            )
            self._records[enrollment_id] = record
            self._by_digest[digest] = enrollment_id
            self._log(
                request_id=request_id,
                actor=issued_by,
                action="issued",
                record=record,
                before="none",
                after="issued",
                now=now,
            )
            return record, token

    def redeem(
        self, *, tenant_id: str, token: str, device_id: str, request_id: str, now: int
    ) -> EnrollmentRecord:
        digest = None
        try:
            digest = token_digest(token)
        except EnrollmentContractError:
            digest = None
        with self._lock:
            enrollment_id = self._by_digest.get(digest) if digest else None
            record = self._records.get(enrollment_id) if enrollment_id else None
            reason = None
            if record is None:
                reason = "unknown_token"
            elif record.tenant_id != tenant_id:
                reason = "wrong_tenant"
            elif record.revoked_at is not None:
                reason = "revoked"
            elif now >= _epoch(record.expires_at):
                reason = "expired"
            elif record.redeemed_at is not None:
                reason = "replayed"
            elif record.device_id != device_id:
                reason = "device_mismatch"
            if reason is not None:
                self._audit.append(
                    EnrollmentAuditEvent(
                        event_id=str(uuid.uuid4()),
                        request_id=request_id,
                        tenant_id=tenant_id,
                        actor=device_id,
                        action="denied",
                        enrollment_id=enrollment_id or "unknown",
                        from_status="unknown"
                        if record is None
                        else _status(record, now),
                        to_status="denied",
                        at=_timestamp(now),
                        detail=reason,
                    )
                )
                raise DEVICE_ENROLLMENT.EnrollmentDenied(reason)
            updated = replace(
                record,
                redeemed_at=_timestamp(now),
                redeemed_device_id=device_id,
                version=record.version + 1,
            )
            self._records[record.enrollment_id] = updated
            self._log(
                request_id=request_id,
                actor=device_id,
                action="redeemed",
                record=updated,
                before="issued",
                after="redeemed",
                now=now,
            )
            return updated

    def revoke(
        self,
        *,
        tenant_id: str,
        enrollment_id: str,
        actor: str,
        reason: str,
        request_id: str,
        now: int,
    ) -> tuple[EnrollmentRecord, EnrollmentAuditEvent | None]:
        with self._lock:
            record = self._records.get(enrollment_id)
            if record is None or record.tenant_id != tenant_id:
                raise KeyError(enrollment_id)
            if record.revoked_at is not None:
                return record, None
            before = _status(record, now)
            updated = replace(
                record,
                revoked_at=_timestamp(now),
                revoke_reason=reason,
                version=record.version + 1,
            )
            self._records[enrollment_id] = updated
            event = self._log(
                request_id=request_id,
                actor=actor,
                action="revoked",
                record=updated,
                before=before,
                after="revoked",
                now=now,
                detail=reason,
            )
            return updated, event

    def snapshot(self) -> dict[str, Any]:
        """Serializable internal state for the digest-only tests."""
        return {
            "records": [record.__dict__ for record in self._records.values()],
            "audit": [event.__dict__ for event in self._audit],
        }


def _parse_query(query: Any) -> dict[str, str]:
    if query is None:
        return {}
    if isinstance(query, Mapping):
        pairs = list(query.items())
    elif isinstance(query, str):
        text = query[1:] if query.startswith("?") else query
        pairs = parse_qsl(text, keep_blank_values=True, strict_parsing=False)
    else:
        raise EnrollmentContractError("query must be a string")
    params: dict[str, str] = {}
    for key, value in pairs:
        if key in params:
            raise EnrollmentContractError(f"duplicate query parameter {key!r}")
        params[key] = value
    return params


def _normalize_path(path: str) -> str:
    if (
        not isinstance(path, str)
        or not path.startswith("/")
        or "://" in path
        or "#" in path
        or any(char.isspace() for char in path)
    ):
        raise EnrollmentContractError("path must be absolute without whitespace")
    path = path.split("?", 1)[0]
    if any(segment in {".", ".."} for segment in path.split("/")):
        raise EnrollmentContractError("path traversal is not allowed")
    return path.rstrip("/") or "/"


def _authorize_admin(
    store: EnrollmentLifecycleStore,
    *,
    principal: Any,
    request_id: str,
) -> EnrollmentResponse | None:
    if principal is None:
        return _problem(request_id, "UAD_AUTH_UNAUTHENTICATED")
    if isinstance(principal, CollectorServicePrincipal):
        return _problem(request_id, "UAD_AUTH_FORBIDDEN")
    if not isinstance(principal, InteractiveUserPrincipal):
        return _problem(request_id, "UAD_AUTH_UNAUTHENTICATED")
    membership = store.membership(principal.tenant_id, principal.principal_id)
    if (
        membership is None
        or membership.status != "active"
        or membership.role not in ADMIN_ROLES
    ):
        return _problem(request_id, "UAD_AUTH_FORBIDDEN")
    return None


def serve(
    store: EnrollmentLifecycleStore,
    *,
    method: str,
    path: str,
    context: request_context.RequestContext,
    cursor_secret: bytes,
    principal: Any = None,
    query: Any = None,
    body: Any = None,
    now: int = 0,
) -> EnrollmentResponse:
    """Serve one enrollment lifecycle request."""
    if not isinstance(store, EnrollmentLifecycleStore):
        raise EnrollmentContractError("store must be an EnrollmentLifecycleStore")
    if not isinstance(context, request_context.RequestContext):
        raise EnrollmentContractError("context must be a RequestContext")
    request_id = context.request_id
    if (
        not isinstance(cursor_secret, bytes)
        or len(cursor_secret) < pagination.MIN_CURSOR_SECRET_BYTES
    ):
        raise EnrollmentContractError("cursor_secret must be at least 32 bytes")
    if (
        context.plane is not request_context.Plane.PRIVATE_USER_DEVICE
        or context.tenant_id is None
    ):
        return _problem(request_id, "UAD_AUTH_TENANT_MISMATCH")
    try:
        path_only = _normalize_path(path)
    except EnrollmentContractError:
        return _problem(request_id, "UAD_REQ_INVALID_FORMAT")
    segments = [segment for segment in path_only.split("/") if segment]
    if (
        len(segments) < 5
        or segments[:3] != ["api", "v1", "tenants"]
        or segments[4] != "enrollments"
    ):
        return _problem(request_id, "UAD_RESOURCE_NOT_FOUND")
    tenant_id = segments[3]
    if not _UUID.fullmatch(tenant_id):
        return _problem(request_id, "UAD_REQ_INVALID_FORMAT")
    if principal is not None:
        scope = TenantScope.from_principal(principal)
        try:
            assert_client_tenant_matches(scope, tenant_id)
            assert_client_tenant_matches(scope, context.tenant_id)
        except ScopeError:
            return _problem(request_id, "UAD_AUTH_TENANT_MISMATCH")
    rest = segments[5:]

    if method == "POST" and rest == ["redeem"]:
        return _redeem(store, tenant_id, body, request_id, now)
    authorized = _authorize_admin(store, principal=principal, request_id=request_id)
    if authorized is not None:
        return authorized
    if rest == [] and method == "GET":
        return _list(store, tenant_id, query, request_id, now, principal, cursor_secret)
    if rest == [] and method == "POST":
        return _issue(store, tenant_id, body, request_id, now, principal)
    if len(rest) == 1 and _UUID.fullmatch(rest[0]) and method == "GET":
        record = store.get(tenant_id, rest[0])
        if record is None:
            return _problem(request_id, "UAD_RESOURCE_NOT_FOUND")
        return _ok(request_id, _view(record, now))
    if (
        len(rest) == 2
        and _UUID.fullmatch(rest[0])
        and rest[1] == "revoke"
        and method == "POST"
    ):
        return _revoke(store, tenant_id, rest[0], body, request_id, now, principal)
    return _problem(request_id, "UAD_RESOURCE_NOT_FOUND")


def _issue(
    store: EnrollmentLifecycleStore,
    tenant_id: str,
    body: Any,
    request_id: str,
    now: int,
    principal: InteractiveUserPrincipal,
) -> EnrollmentResponse:
    if not isinstance(body, Mapping) or set(body) != {
        "device_id",
        "collector_type",
        "ttl_seconds",
    }:
        return _problem(request_id, "UAD_REQ_INVALID_FORMAT")
    try:
        record, token = store.issue(
            tenant_id=tenant_id,
            device_id=body["device_id"],
            collector_type=body["collector_type"],
            issued_by=principal.principal_id,
            request_id=request_id,
            ttl_seconds=body["ttl_seconds"],
            now=now,
        )
    except EnrollmentConflict:
        return _problem(request_id, "UAD_CONFLICT")
    except EnrollmentContractError:
        return _problem(request_id, "UAD_REQ_INVALID_FORMAT")
    return _ok(
        request_id,
        {"enrollment": _view(record, now), "token": token, "token_shown_once": True},
        status=201,
    )


def _redeem(
    store: EnrollmentLifecycleStore,
    tenant_id: str,
    body: Any,
    request_id: str,
    now: int,
) -> EnrollmentResponse:
    if not isinstance(body, Mapping) or set(body) != {"token", "device_id"}:
        return _problem(request_id, "UAD_REQ_INVALID_FORMAT")
    device_id = body["device_id"]
    if not isinstance(device_id, str) or not _UUID.fullmatch(device_id):
        return _problem(request_id, "UAD_REQ_INVALID_FORMAT")
    try:
        record = store.redeem(
            tenant_id=tenant_id,
            token=body["token"],
            device_id=device_id,
            request_id=request_id,
            now=now,
        )
    except DEVICE_ENROLLMENT.EnrollmentDenied:
        # Every denial is externally identical: unknown, wrong tenant, expired,
        # replayed, revoked or wrong device. The reason stays in the audit log.
        return _problem(request_id, "UAD_AUTH_UNAUTHENTICATED")
    return _ok(
        request_id,
        {
            "enrollment": _view(record, now),
            "device_binding": {"device_id": record.device_id, "tenant_bound": True},
        },
    )


def _revoke(
    store: EnrollmentLifecycleStore,
    tenant_id: str,
    enrollment_id: str,
    body: Any,
    request_id: str,
    now: int,
    principal: InteractiveUserPrincipal,
) -> EnrollmentResponse:
    if not isinstance(body, Mapping) or set(body) != {"reason"}:
        return _problem(request_id, "UAD_REQ_INVALID_FORMAT")
    reason = body["reason"]
    if not isinstance(reason, str) or not 3 <= len(reason) <= 200:
        return _problem(request_id, "UAD_REQ_INVALID_FORMAT")
    try:
        record, event = store.revoke(
            tenant_id=tenant_id,
            enrollment_id=enrollment_id,
            actor=principal.principal_id,
            reason=reason,
            request_id=request_id,
            now=now,
        )
    except KeyError:
        return _problem(request_id, "UAD_RESOURCE_NOT_FOUND")
    return _ok(
        request_id,
        {
            "enrollment": _view(record, now),
            "audit_event": _audit_view(event) if event is not None else None,
        },
    )


def _list(
    store: EnrollmentLifecycleStore,
    tenant_id: str,
    query: Any,
    request_id: str,
    now: int,
    principal: InteractiveUserPrincipal,
    cursor_secret: bytes,
) -> EnrollmentResponse:
    try:
        params = _parse_query(query)
    except EnrollmentContractError:
        return _problem(request_id, "UAD_REQ_INVALID_FORMAT")
    allowed = frozenset({"status", "device_id", "limit", "cursor"})
    for key, value in params.items():
        normalized = re.sub(r"[^a-z0-9]", "", key.lower())
        if normalized in _TENANT_QUERY_KEYS:
            return _problem(request_id, "UAD_AUTH_TENANT_MISMATCH")
        if any(token in normalized for token in _FORBIDDEN_QUERY_TOKENS):
            return _problem(request_id, "UAD_AUTH_FORBIDDEN")
        if key not in allowed:
            return _problem(request_id, "UAD_REQ_INVALID_FORMAT")
        if not value:
            return _problem(request_id, "UAD_REQ_INVALID_FORMAT")
    if "device_id" in params and not _UUID.fullmatch(params["device_id"]):
        return _problem(request_id, "UAD_REQ_INVALID_FORMAT")
    if "status" in params and params["status"] not in {
        "issued",
        "redeemed",
        "expired",
        "revoked",
    }:
        return _problem(request_id, "UAD_REQ_INVALID_FORMAT")
    limit = DEFAULT_PAGE_LIMIT
    if "limit" in params:
        if (
            not params["limit"].isdigit()
            or not 1 <= int(params["limit"]) <= MAX_PAGE_LIMIT
        ):
            return _problem(request_id, "UAD_REQ_INVALID_FORMAT")
        limit = int(params["limit"])
    if "cursor" in params and len(params["cursor"]) > MAX_CURSOR_LENGTH:
        return _problem(request_id, "UAD_REQ_INVALID_FORMAT")

    records = [
        record
        for record in store.list(tenant_id)
        if ("device_id" not in params or record.device_id == params["device_id"])
        and ("status" not in params or _status(record, now) == params["status"])
    ]
    items = [_view(record, now) for record in records]
    binding = "enrollments:viewer=" + principal.principal_id
    if "device_id" in params:
        binding += f":device_id={params['device_id']}"
    if "status" in params:
        binding += f":status={params['status']}"
    try:
        document = _collection(
            items,
            binding=binding,
            cursor=params.get("cursor"),
            limit=limit,
            tenant_id=tenant_id,
            now=now,
            secret=cursor_secret,
        )
    except api_errors.ContractValidationError:
        return _problem(request_id, "UAD_REQ_INVALID_CURSOR")
    return _ok(request_id, document)


def _collection(
    items: list[dict[str, Any]],
    *,
    binding: str,
    cursor: str | None,
    limit: int,
    tenant_id: str,
    now: int,
    secret: bytes,
) -> dict[str, Any]:
    start = 0
    if cursor is not None:
        position = pagination.decode_cursor(
            cursor,
            secret,
            resource=binding,
            tenant_id=tenant_id,
            now=now,
        )
        ids = [item["enrollment_id"] for item in items]
        if position.last_key not in ids:
            raise api_errors.ContractValidationError(
                "UAD_REQ_INVALID_CURSOR", "cursor position is no longer present"
            )
        start = ids.index(position.last_key) + 1
    page = items[start : start + limit]
    next_cursor = None
    if page and start + limit < len(items):
        next_cursor = pagination.encode_cursor(
            pagination.CursorPosition(
                resource=binding,
                tenant_id=tenant_id,
                last_key=page[-1]["enrollment_id"],
                direction="next",
                issued_at=now,
            ),
            secret,
        )
    return pagination.Page(
        cursor=cursor, next_cursor=next_cursor, items=tuple(page)
    ).to_dict()


def load_fixture(path: str | Path) -> dict[str, Any]:
    """Read and lightly validate the synthetic enrollment fixture."""
    source = Path(path)
    try:
        document = json.loads(source.read_text(encoding="utf-8"))
    except OSError as exc:
        raise EnrollmentContractError(f"{source}: cannot read fixture: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise EnrollmentContractError(f"{source}: invalid JSON: {exc}") from exc
    if not isinstance(document, dict) or document.get("synthetic") is not True:
        raise EnrollmentContractError("fixture must be a synthetic object")
    for name in (
        "request_id",
        "now",
        "tenants",
        "principals",
        "memberships",
        "seed_tokens",
        "enrollments",
        "cases",
    ):
        if name not in document:
            raise EnrollmentContractError(f"fixture is missing {name!r}")
    ids = [case.get("id") for case in document["cases"]]
    if (
        not ids
        or len(set(ids)) != len(ids)
        or not all(isinstance(value, str) for value in ids)
    ):
        raise EnrollmentContractError(
            "fixture case ids must be unique non-empty strings"
        )
    return document


def render_resource_table() -> str:
    """Render the lifecycle resources as Markdown."""
    return "\n".join(
        [
            "| resource | method | path | principal |",
            "|---|---|---|---|",
            "| issue | `POST` | `/api/v1/tenants/{tenant_id}/enrollments` | active owner/admin |",
            "| list | `GET` | `/api/v1/tenants/{tenant_id}/enrollments` | active owner/admin |",
            "| detail | `GET` | `/api/v1/tenants/{tenant_id}/enrollments/{enrollment_id}` | active owner/admin |",
            "| redeem | `POST` | `/api/v1/tenants/{tenant_id}/enrollments/redeem` | single-use token (body) |",
            "| revoke | `POST` | `/api/v1/tenants/{tenant_id}/enrollments/{enrollment_id}/revoke` | active owner/admin |",
        ]
    )


def render_case_table(fixture: Mapping[str, Any]) -> str:
    """Render the fixture cases as Markdown."""
    lines = ["| case | op | expected |", "|---|---|---|"]
    for case in fixture["cases"]:
        expected = case["expected"]
        outcome = str(expected.get("http_status", "-"))
        for key in ("code", "status", "items", "token_shown", "winners", "denials"):
            if key in expected:
                outcome += f" {key}={expected[key]}"
        lines.append(f"| `{case['id']}` | {case['op']} | {outcome} |")
    return "\n".join(lines)
