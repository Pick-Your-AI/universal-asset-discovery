"""Organization membership and role management API (E13-05).

Stdlib only (Python 3.12+). Scoped visibility over one tenant:

- ordinary members see only their own membership; a filter or detail naming a
  peer returns the same 404 as a missing member;
- owners and admins see the tenant roster, admins cannot touch owners or grant
  owner;
- the last active owner can never be demoted (409 conflict);
- every role change appends an immutable audit event carrying the request ID,
  actor, target, before/after roles and reason;
- role changes require an optimistic ``expected_version``;
- tenant scope comes from the verified principal and is compared with the
  path/context tenant; records from another tenant are indistinguishable from
  missing ones;
- all failures are canonical E13 problem documents and nothing is cached
  across tenants.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, replace
from datetime import datetime, timezone
import json
from pathlib import Path
import re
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

from .membership_models import (
    AuditEvent,
    MEMBERSHIP_STATUSES,
    MembershipRecord,
    MembershipResponse,
    ROLES,
    ROLE_RANK,
)

API_VERSION = "1.0.0"
BASE_TEMPLATE = "/api/v1/tenants/{tenant_id}/memberships"
DEFAULT_PAGE_LIMIT = 50
MAX_PAGE_LIMIT = 200
MAX_CURSOR_LENGTH = 1024
MAX_FILTER_LENGTH = 200
AUDIT_NAMESPACE = uuid.UUID("6f2a1d3c-7b4e-4a8f-9c1d-2e3f4a5b6c7d")

RESOURCE_COLLECTION = "memberships"
RESOURCE_ITEM = "membership"

TENANT_QUERY_KEYS = frozenset({"tenantid", "tenant", "tenantuuid"})
FORBIDDEN_QUERY_TOKENS = (
    "serial",
    "device",
    "token",
    "password",
    "secret",
    "credential",
)

MEMBERSHIP_FIELDS = frozenset(
    {
        "tenant_id",
        "member_id",
        "organization_id",
        "role",
        "status",
        "display_name",
        "version",
        "effective_from",
        "effective_to",
        "updated_at",
    }
)
FIXTURE_FIELDS = frozenset(
    {
        "synthetic",
        "description",
        "request_id",
        "now",
        "tenants",
        "principals",
        "memberships",
        "cases",
    }
)

_UUID = re.compile(r"^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$")
_TIMESTAMP = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$")


class MembershipContractError(ValueError):
    """Raised when a membership record, request or fixture violates the contract."""


class TenantOverrideError(MembershipContractError):
    """Raised when a client tries to override the trusted tenant scope."""


class ForbiddenFilterError(MembershipContractError):
    """Raised when a caller filters on data outside its visibility."""


def _headers(request_id: str, content_type: str) -> dict[str, str]:
    return {"X-Request-Id": request_id, "Content-Type": content_type}


def _problem(
    request_id: str, code: str, details: Mapping[str, Any] | None = None
) -> MembershipResponse:
    spec = api_errors.ERROR_CATALOG[code]
    return MembershipResponse(
        http_status=spec.http_status,
        headers=_headers(request_id, api_errors.PROBLEM_MEDIA_TYPE),
        document=api_errors.build_problem_document(
            request_id=request_id, code=code, details=dict(details or {})
        ),
    )


def _ok(request_id: str, document: Mapping[str, Any]) -> MembershipResponse:
    return MembershipResponse(
        http_status=200,
        headers=_headers(request_id, "application/json"),
        document=dict(document),
    )


def _timestamp(now: int) -> str:
    return datetime.fromtimestamp(now, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _record(raw: Any) -> MembershipRecord:
    if not isinstance(raw, Mapping) or set(raw) != MEMBERSHIP_FIELDS:
        raise MembershipContractError(
            f"membership must have exactly {sorted(MEMBERSHIP_FIELDS)}"
        )
    for name in ("tenant_id", "member_id"):
        if not isinstance(raw[name], str) or not _UUID.fullmatch(raw[name]):
            raise MembershipContractError(f"{name} must be a lowercase UUID")
    if raw["organization_id"] is not None and (
        not isinstance(raw["organization_id"], str)
        or not _UUID.fullmatch(raw["organization_id"])
    ):
        raise MembershipContractError("organization_id must be null or a UUID")
    if raw["role"] not in ROLES:
        raise MembershipContractError("role is not a membership role")
    if raw["status"] not in MEMBERSHIP_STATUSES:
        raise MembershipContractError("status is not a membership status")
    if not isinstance(raw["display_name"], str) or not raw["display_name"].strip():
        raise MembershipContractError("display_name must be non-empty")
    if (
        isinstance(raw["version"], bool)
        or not isinstance(raw["version"], int)
        or raw["version"] < 1
    ):
        raise MembershipContractError("version must be an integer >= 1")
    for name in ("effective_from", "updated_at"):
        if not isinstance(raw[name], str) or not _TIMESTAMP.fullmatch(raw[name]):
            raise MembershipContractError(f"{name} must be an ISO-8601 UTC timestamp")
    if raw["effective_to"] is not None:
        if not isinstance(raw["effective_to"], str) or not _TIMESTAMP.fullmatch(
            raw["effective_to"]
        ):
            raise MembershipContractError("effective_to must be null or a timestamp")
        if raw["effective_to"] <= raw["effective_from"]:
            raise MembershipContractError("effective_to must be after effective_from")
    return MembershipRecord(
        tenant_id=raw["tenant_id"],
        member_id=raw["member_id"],
        organization_id=raw["organization_id"],
        role=raw["role"],
        status=raw["status"],
        display_name=raw["display_name"],
        version=raw["version"],
        effective_from=raw["effective_from"],
        effective_to=raw["effective_to"],
        updated_at=raw["updated_at"],
    )


def _membership_view(record: MembershipRecord, *, visibility: str) -> dict[str, Any]:
    return {
        "membership": {
            "member_id": record.member_id,
            "display_name": record.display_name,
            "role": record.role,
            "status": record.status,
            "organization_id": record.organization_id,
            "version": record.version,
            "effective_from": record.effective_from,
            "effective_to": record.effective_to,
            "updated_at": record.updated_at,
        },
        "visibility": visibility,
    }


def _audit_view(event: AuditEvent) -> dict[str, Any]:
    return {
        "event_id": event.event_id,
        "request_id": event.request_id,
        "actor": {"member_id": event.actor_member_id, "role": event.actor_role},
        "target": {
            "member_id": event.target_member_id,
            "before_role": event.before_role,
            "after_role": event.after_role,
        },
        "reason": event.reason,
        "occurred_at": event.occurred_at,
    }


class MembershipStore:
    """Validated membership rows plus an append-only audit log."""

    def __init__(self, memberships: list[Any]) -> None:
        self._records: dict[tuple[str, str], MembershipRecord] = {}
        for raw in memberships:
            record = _record(raw)
            key = (record.tenant_id, record.member_id)
            if key in self._records:
                raise MembershipContractError(f"duplicate membership {key}")
            self._records[key] = record
        self._audit: list[AuditEvent] = []

    def get(self, tenant_id: str, member_id: str) -> MembershipRecord | None:
        return self._records.get((tenant_id, member_id))

    def list(self, tenant_id: str) -> list[MembershipRecord]:
        return sorted(
            (
                record
                for (tenant, _), record in self._records.items()
                if tenant == tenant_id
            ),
            key=lambda record: record.member_id,
        )

    def put(self, record: MembershipRecord) -> None:
        self._records[(record.tenant_id, record.member_id)] = record

    def append_audit(self, event: AuditEvent) -> None:
        self._audit.append(event)

    @property
    def audit_events(self) -> tuple[AuditEvent, ...]:
        return tuple(self._audit)


@dataclass(frozen=True)
class MembershipRoute:
    tenant_id: str
    member_id: str | None


METHOD_NOT_ALLOWED = "method_not_allowed"


def _normalize_path(path: str) -> str:
    if (
        not isinstance(path, str)
        or not path.startswith("/")
        or "://" in path
        or "#" in path
        or any(char.isspace() for char in path)
    ):
        raise MembershipContractError("path must be absolute without whitespace")
    path = path.split("?", 1)[0]
    if any(segment in {".", ".."} for segment in path.split("/")):
        raise MembershipContractError("path traversal is not allowed")
    return path.rstrip("/") or "/"


def _route(method: str, path: str) -> MembershipRoute | str | None:
    segments = [segment for segment in _normalize_path(path).split("/") if segment]
    if len(segments) < 5 or segments[:3] != ["api", "v1", "tenants"]:
        return None
    tenant_id = segments[3]
    if not _UUID.fullmatch(tenant_id):
        raise MembershipContractError("tenant id must be a lowercase UUID")
    if segments[4] != "memberships":
        return None
    rest = segments[5:]
    if not rest:
        if method != "GET":
            return METHOD_NOT_ALLOWED
        return MembershipRoute(tenant_id, None)
    if len(rest) == 1:
        if not _UUID.fullmatch(rest[0]):
            raise MembershipContractError("member id must be a lowercase UUID")
        if method not in {"GET", "PATCH"}:
            return METHOD_NOT_ALLOWED
        return MembershipRoute(tenant_id, rest[0])
    return None


def _parse_query(query: Any) -> dict[str, str]:
    if query is None:
        return {}
    if isinstance(query, Mapping):
        pairs = list(query.items())
    elif isinstance(query, str):
        text = query[1:] if query.startswith("?") else query
        pairs = parse_qsl(text, keep_blank_values=True, strict_parsing=False)
    else:
        raise MembershipContractError("query must be a string")
    params: dict[str, str] = {}
    for key, value in pairs:
        if not isinstance(key, str) or not isinstance(value, str):
            raise MembershipContractError("query must contain strings")
        if key in params:
            raise MembershipContractError(f"duplicate query parameter {key!r}")
        params[key] = value
    return params


def _validate_query(params: Mapping[str, str], *, item: bool) -> dict[str, Any]:
    allowed = (
        frozenset()
        if item
        else frozenset(
            {"member_id", "role", "status", "organization_id", "limit", "cursor"}
        )
    )
    validated: dict[str, Any] = {}
    for key, value in params.items():
        normalized = re.sub(r"[^a-z0-9]", "", key.lower())
        if normalized in TENANT_QUERY_KEYS:
            raise TenantOverrideError("tenant context is never taken from the query")
        if any(token in normalized for token in FORBIDDEN_QUERY_TOKENS):
            raise MembershipContractError(f"unit parameter {key!r} is not accepted")
        if key not in allowed:
            raise MembershipContractError(f"unknown query parameter {key!r}")
        if not value or len(value) > MAX_FILTER_LENGTH:
            raise MembershipContractError(
                f"{key} must be 1..{MAX_FILTER_LENGTH} characters"
            )
        if key in {"member_id", "organization_id"} and not _UUID.fullmatch(value):
            raise MembershipContractError(f"{key} must be a lowercase UUID")
        if key == "role" and value not in ROLES:
            raise MembershipContractError("role is not a membership role")
        if key == "status" and value not in MEMBERSHIP_STATUSES:
            raise MembershipContractError("status is not a membership status")
        if key == "limit":
            if not value.isdigit():
                raise MembershipContractError("limit must be an integer")
            limit = int(value)
            if not 1 <= limit <= MAX_PAGE_LIMIT:
                raise MembershipContractError(f"limit must be 1..{MAX_PAGE_LIMIT}")
            validated["limit"] = limit
            continue
        if key == "cursor" and len(value) > MAX_CURSOR_LENGTH:
            raise MembershipContractError("cursor is too long")
        validated[key] = value
    return validated


def _collection(
    items: list[dict[str, Any]],
    *,
    binding: str,
    cursor: str | None,
    limit: int,
    secret: bytes,
    tenant_id: str,
    now: int,
) -> dict[str, Any]:
    start = 0
    if cursor is not None:
        position = pagination.decode_cursor(
            cursor, secret, resource=binding, tenant_id=tenant_id, now=now
        )
        keys = [item["membership"]["member_id"] for item in items]
        if position.last_key not in keys:
            raise api_errors.ContractValidationError(
                "UAD_REQ_INVALID_CURSOR", "cursor position is no longer present"
            )
        start = keys.index(position.last_key) + 1
    page = items[start : start + limit]
    next_cursor = None
    if page and start + limit < len(items):
        next_cursor = pagination.encode_cursor(
            pagination.CursorPosition(
                resource=binding,
                tenant_id=tenant_id,
                last_key=page[-1]["membership"]["member_id"],
                direction="next",
                issued_at=now,
            ),
            secret,
        )
    return pagination.Page(
        cursor=cursor, next_cursor=next_cursor, items=tuple(page)
    ).to_dict()


def _filter_binding(filters: Mapping[str, Any], viewer: MembershipRecord) -> str:
    base = "memberships:viewer=" + viewer.member_id + ":role=" + viewer.role
    if not filters:
        return base
    return base + ":" + "&".join(f"{key}={filters[key]}" for key in sorted(filters))


def _may_change_role(actor_role: str, target_role: str, new_role: str) -> bool:
    del target_role, new_role
    return actor_role == "owner"


def _authenticate(principal: Any, request_id: str) -> MembershipResponse | None:
    if principal is None:
        return _problem(request_id, "UAD_AUTH_UNAUTHENTICATED")
    if isinstance(principal, CollectorServicePrincipal):
        return _problem(request_id, "UAD_AUTH_FORBIDDEN")
    if not isinstance(principal, InteractiveUserPrincipal):
        return _problem(request_id, "UAD_AUTH_UNAUTHENTICATED")
    return None


def serve(
    store: MembershipStore,
    *,
    method: str,
    path: str,
    context: request_context.RequestContext,
    principal: Any,
    secret: bytes,
    query: Any = None,
    body: Any = None,
    now: int = 0,
) -> MembershipResponse:
    """Serve one scoped membership read or role change."""
    if not isinstance(store, MembershipStore):
        raise MembershipContractError("store must be a MembershipStore")
    if not isinstance(context, request_context.RequestContext):
        raise MembershipContractError("context must be a RequestContext")
    request_id = context.request_id
    if (
        context.plane is not request_context.Plane.PRIVATE_USER_DEVICE
        or context.tenant_id is None
    ):
        return _problem(request_id, "UAD_AUTH_TENANT_MISMATCH")
    unauthenticated = _authenticate(principal, request_id)
    if unauthenticated is not None:
        return unauthenticated

    try:
        route = _route(method, path)
    except MembershipContractError:
        return _problem(request_id, "UAD_REQ_INVALID_FORMAT")
    if route is None:
        return _problem(request_id, "UAD_RESOURCE_NOT_FOUND")
    if route == METHOD_NOT_ALLOWED:
        return _problem(request_id, "UAD_AUTH_FORBIDDEN")

    scope = TenantScope.from_principal(principal)
    try:
        assert_client_tenant_matches(scope, route.tenant_id)
        assert_client_tenant_matches(scope, context.tenant_id)
    except ScopeError:
        return _problem(request_id, "UAD_AUTH_TENANT_MISMATCH")

    caller = store.get(route.tenant_id, principal.principal_id)
    if caller is None or caller.status != "active":
        return _problem(request_id, "UAD_AUTH_FORBIDDEN")

    try:
        params = _validate_query(_parse_query(query), item=route.member_id is not None)
    except TenantOverrideError:
        return _problem(request_id, "UAD_AUTH_TENANT_MISMATCH")
    except MembershipContractError:
        return _problem(request_id, "UAD_REQ_INVALID_FORMAT")

    try:
        if route.member_id is None:
            return _ok(
                request_id,
                _list_memberships(
                    store,
                    caller,
                    params=params,
                    secret=secret,
                    now=now,
                ),
            )
        if method == "PATCH":
            return _change_role(
                store,
                caller,
                target_id=route.member_id,
                body=body,
                request_id=request_id,
                now=now,
            )
        record = store.get(route.tenant_id, route.member_id)
        if record is None:
            raise KeyError(route.member_id)
        if caller.role == "member" and record.member_id != caller.member_id:
            raise KeyError(route.member_id)
        visibility = "self" if record.member_id == caller.member_id else "tenant_admin"
        return _ok(request_id, _membership_view(record, visibility=visibility))
    except KeyError:
        return _problem(request_id, "UAD_RESOURCE_NOT_FOUND")
    except ForbiddenFilterError:
        return _problem(request_id, "UAD_AUTH_FORBIDDEN")
    except api_errors.ContractValidationError:
        return _problem(request_id, "UAD_REQ_INVALID_CURSOR")


def _list_memberships(
    store: MembershipStore,
    caller: MembershipRecord,
    *,
    params: Mapping[str, Any],
    secret: bytes,
    now: int,
) -> dict[str, Any]:
    filters: dict[str, Any] = {}
    if caller.role == "member":
        requested = params.get("member_id")
        if requested is not None and requested != caller.member_id:
            raise KeyError(requested)
        for key in ("role", "status", "organization_id"):
            if key in params:
                raise ForbiddenFilterError("members cannot filter the tenant roster")
        records = [caller]
    else:
        filters = {
            key: params[key]
            for key in ("member_id", "role", "status", "organization_id")
            if key in params
        }
        records = [
            record
            for record in store.list(caller.tenant_id)
            if all(getattr(record, key) == value for key, value in filters.items())
        ]
    items = [
        _membership_view(
            record,
            visibility="self"
            if record.member_id == caller.member_id
            else "tenant_admin",
        )
        for record in records
    ]
    return _collection(
        items,
        binding=_filter_binding(filters, caller),
        cursor=params.get("cursor"),
        limit=params.get("limit", DEFAULT_PAGE_LIMIT),
        secret=secret,
        tenant_id=caller.tenant_id,
        now=now,
    )


def _change_role(
    store: MembershipStore,
    caller: MembershipRecord,
    *,
    target_id: str,
    body: Any,
    request_id: str,
    now: int,
) -> MembershipResponse:
    target = store.get(caller.tenant_id, target_id)
    if target is None:
        raise KeyError(target_id)
    if not isinstance(body, Mapping):
        return _problem(request_id, "UAD_REQ_INVALID_FORMAT")
    allowed = {"expected_version", "role", "reason"}
    for key in body:
        if key not in allowed:
            return _problem(request_id, "UAD_REQ_INVALID_FORMAT")
    if set(body) != allowed:
        return _problem(request_id, "UAD_REQ_INVALID_FORMAT")
    expected_version, new_role, reason = (
        body["expected_version"],
        body["role"],
        body["reason"],
    )
    if (
        isinstance(expected_version, bool)
        or not isinstance(expected_version, int)
        or expected_version < 1
    ):
        return _problem(request_id, "UAD_REQ_INVALID_FORMAT")
    if new_role not in ROLES:
        return _problem(request_id, "UAD_REQ_INVALID_FORMAT")
    if not isinstance(reason, str) or not 3 <= len(reason) <= 200:
        return _problem(request_id, "UAD_REQ_INVALID_FORMAT")
    if target.member_id == caller.member_id:
        if caller.role != "owner" or new_role == "owner":
            return _problem(request_id, "UAD_AUTH_FORBIDDEN")
    elif not _may_change_role(caller.role, target.role, new_role):
        return _problem(request_id, "UAD_AUTH_FORBIDDEN")
    if expected_version != target.version:
        return _problem(request_id, "UAD_CONFLICT", {"current_version": target.version})
    if target.role == "owner" and new_role != "owner":
        owners = [
            record
            for record in store.list(target.tenant_id)
            if record.role == "owner" and record.status == "active"
        ]
        if len(owners) <= 1:
            return _problem(request_id, "UAD_CONFLICT", {"reason": "last_owner"})
    if new_role == target.role:
        return _ok(
            request_id,
            {
                **_membership_view(target, visibility="tenant_admin"),
                "audit_event": None,
            },
        )
    updated = replace(
        target, role=new_role, version=target.version + 1, updated_at=_timestamp(now)
    )
    store.put(updated)
    event = AuditEvent(
        event_id=str(
            uuid.uuid5(
                AUDIT_NAMESPACE, f"{request_id}:{target.member_id}:{updated.version}"
            )
        ),
        request_id=request_id,
        tenant_id=target.tenant_id,
        actor_member_id=caller.member_id,
        actor_role=caller.role,
        target_member_id=target.member_id,
        before_role=target.role,
        after_role=new_role,
        reason=reason,
        occurred_at=_timestamp(now),
    )
    store.append_audit(event)
    return _ok(
        request_id,
        {
            **_membership_view(updated, visibility="tenant_admin"),
            "audit_event": _audit_view(event),
        },
    )


def load_fixture(path: str | Path) -> dict[str, Any]:
    """Read and lightly validate the synthetic membership fixture."""
    source = Path(path)
    try:
        document = json.loads(source.read_text(encoding="utf-8"))
    except OSError as exc:
        raise MembershipContractError(f"{source}: cannot read fixture: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise MembershipContractError(f"{source}: invalid JSON: {exc}") from exc
    if not isinstance(document, dict) or document.get("synthetic") is not True:
        raise MembershipContractError("fixture must be a synthetic object")
    if set(document) != FIXTURE_FIELDS:
        raise MembershipContractError(
            f"fixture must have exactly {sorted(FIXTURE_FIELDS)}"
        )
    ids = [case.get("id") for case in document["cases"]]
    if (
        not ids
        or len(set(ids)) != len(ids)
        or not all(isinstance(value, str) for value in ids)
    ):
        raise MembershipContractError(
            "fixture case ids must be unique non-empty strings"
        )
    return document


def render_role_table() -> str:
    """Render the role capability matrix as Markdown."""
    return "\n".join(
        [
            "| role | rank | tenant visibility | role changes |",
            "|---|---|---|---|",
            "| `owner` | 3 | full roster | any role, subject to last-owner protection |",
            "| `admin` | 2 | full roster | none (read-only roster) |",
            "| `member` | 1 | self only | none |",
        ]
    )


def render_case_table(fixture: Mapping[str, Any]) -> str:
    """Render the fixture cases as Markdown."""
    lines = ["| case | expected |", "|---|---|"]
    for case in fixture["cases"]:
        expected = case["expected"]
        outcome = str(expected.get("http_status", "-"))
        for key in (
            "code",
            "items",
            "role",
            "version",
            "audit",
            "reason",
            "current_version",
        ):
            if key in expected:
                outcome += f" {key}={expected[key]}"
        lines.append(f"| `{case['id']}` | {outcome} |")
    return "\n".join(lines)
