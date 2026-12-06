"""Self-profile API service (E13-04).

Stdlib only (Python 3.12+). Serves the authenticated principal's own minimal
profile and applies allowlisted preference updates with optimistic versioning
and idempotency.

Rules:
- self-only: the path principal ID must equal the verified principal; any
  other ID (existing or not) gets the same 404 document, so cross-user
  existence cannot be probed;
- the projection excludes tenant memberships, roles, scopes, credential IDs and
  every other tenant's data;
- only documented preferences are writable; role, tenant, credential, email or
  principal fields are refused as privilege escalation;
- a stale ``expected_version`` is a 409 conflict carrying only the caller's own
  current version;
- failures render canonical E13-01 problem documents with no internal detail.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, replace
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
from typing import Any
from urllib.parse import parse_qsl

from services.api.architecture.contracts import api_errors
from services.api.auth.identity import (
    CollectorServicePrincipal,
    InteractiveUserPrincipal,
)

from .user_profile_models import (
    DEFAULT_PREFERENCES,
    PREFERENCE_BY_NAME,
    PREFERENCES,
    ProfileRecord,
    ProfileResponse,
)

API_VERSION = "1.0.0"
USERS_PATH = "/api/v1/users"
PROFILE_SUFFIX = "/profile"
PREFERENCES_SUFFIX = "/preferences"
MAX_IDEMPOTENCY_ENTRIES = 32

UUID_PATTERN = re.compile(r"^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$")
IDEMPOTENCY_KEY_PATTERN = re.compile(r"^[A-Za-z0-9._:-]{8,128}$")
TIMESTAMP_PATTERN = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$")

ESCALATION_FIELDS = frozenset(
    {
        "role",
        "roles",
        "tenantid",
        "tenants",
        "scope",
        "scopes",
        "permission",
        "permissions",
        "isadmin",
        "admin",
        "password",
        "token",
        "accesstoken",
        "refreshtoken",
        "credential",
        "credentialid",
        "principaltype",
        "deviceid",
        "subjectid",
        "userid",
        "principalid",
        "email",
        "membership",
        "memberships",
        "issuer",
        "audience",
    }
)
TENANT_QUERY_FIELDS = frozenset({"tenantid", "tenant", "tenantuuid"})
PRIVATE_QUERY_TOKENS = (
    "serial",
    "device",
    "token",
    "secret",
    "password",
    "credential",
    "userid",
    "subjectid",
    "principalid",
)

RESOURCE_PROFILE = "profile"
RESOURCE_PREFERENCES = "preferences"


class ProfileContractError(ValueError):
    """Raised when a profile payload or fixture violates the contract."""


@dataclass(frozen=True)
class RouteMatch:
    principal_id: str
    resource: str


def _normalize(name: object) -> str:
    return re.sub(r"[^a-z0-9]", "", str(name).lower())


def _headers(request_id: str, content_type: str) -> dict[str, str]:
    return {"X-Request-Id": request_id, "Content-Type": content_type}


def _problem(
    request_id: str, code: str, details: Mapping[str, Any] | None = None
) -> ProfileResponse:
    spec = api_errors.ERROR_CATALOG[code]
    return ProfileResponse(
        http_status=spec.http_status,
        headers=_headers(request_id, api_errors.PROBLEM_MEDIA_TYPE),
        document=api_errors.build_problem_document(
            request_id=request_id, code=code, details=dict(details or {})
        ),
    )


def _ok(request_id: str, document: Mapping[str, Any]) -> ProfileResponse:
    return ProfileResponse(
        http_status=200,
        headers=_headers(request_id, "application/json"),
        document=dict(document),
    )


def _timestamp(now: int) -> str:
    return datetime.fromtimestamp(now, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class ProfileStore:
    """In-memory profile rows plus bounded idempotency records."""

    def __init__(self, records: list[Mapping[str, Any]]) -> None:
        self._records: dict[str, ProfileRecord] = {}
        for raw in records:
            record = _record(raw)
            if record.principal_id in self._records:
                raise ProfileContractError(f"duplicate principal {record.principal_id}")
            self._records[record.principal_id] = record
        self._idempotency: dict[str, dict[str, tuple[str, int]]] = {}

    def get(self, principal_id: str) -> ProfileRecord | None:
        return self._records.get(principal_id)

    def put(self, record: ProfileRecord) -> None:
        self._records[record.principal_id] = record

    def idempotency(self, principal_id: str, key: str) -> tuple[str, int] | None:
        return self._idempotency.get(principal_id, {}).get(key)

    def remember(self, principal_id: str, key: str, digest: str, version: int) -> None:
        bucket = self._idempotency.setdefault(principal_id, {})
        bucket.pop(key, None)
        bucket[key] = (digest, version)
        while len(bucket) > MAX_IDEMPOTENCY_ENTRIES:
            bucket.pop(next(iter(bucket)))


def _record(raw: Mapping[str, Any]) -> ProfileRecord:
    if not isinstance(raw, Mapping):
        raise ProfileContractError("profile record must be an object")
    required = {
        "principal_id",
        "tenant_id",
        "display_name",
        "email",
        "preferences",
        "version",
        "updated_at",
    }
    if set(raw) != required:
        raise ProfileContractError(
            f"profile record must have exactly {sorted(required)}"
        )
    for name in ("principal_id", "tenant_id"):
        if not isinstance(raw[name], str) or not UUID_PATTERN.fullmatch(raw[name]):
            raise ProfileContractError(f"{name} must be a lowercase UUID")
    if not isinstance(raw["display_name"], str) or not raw["display_name"].strip():
        raise ProfileContractError("display_name must be non-empty")
    if raw["email"] is not None and not isinstance(raw["email"], str):
        raise ProfileContractError("email must be null or a string")
    if (
        isinstance(raw["version"], bool)
        or not isinstance(raw["version"], int)
        or raw["version"] < 1
    ):
        raise ProfileContractError("version must be an integer >= 1")
    if not isinstance(raw["updated_at"], str) or not TIMESTAMP_PATTERN.fullmatch(
        raw["updated_at"]
    ):
        raise ProfileContractError("updated_at must be an ISO-8601 UTC timestamp")
    preferences = raw["preferences"]
    if not isinstance(preferences, Mapping):
        raise ProfileContractError("preferences must be an object")
    for name, value in preferences.items():
        spec = PREFERENCE_BY_NAME.get(name)
        if spec is None:
            raise ProfileContractError(f"preference {name!r} is not documented")
        if spec.validate(value) is not None:
            raise ProfileContractError(f"preference {name!r} has an invalid value")
    return ProfileRecord(
        principal_id=raw["principal_id"],
        tenant_id=raw["tenant_id"],
        display_name=raw["display_name"],
        email=raw["email"],
        preferences=dict(preferences),
        version=raw["version"],
        updated_at=raw["updated_at"],
    )


def _projection(record: ProfileRecord) -> dict[str, Any]:
    """Minimal self-projection: no tenant, membership, role, scope or credential data."""
    return {
        "principal_id": record.principal_id,
        "display_name": record.display_name,
        "email": record.email,
        "preferences": {
            spec.name: record.preferences.get(spec.name, spec.default)
            for spec in PREFERENCES
        },
        "explicit_preferences": sorted(record.preferences),
        "version": record.version,
        "updated_at": record.updated_at,
    }


def _authenticate(
    principal: Any, membership: Any, request_id: str
) -> ProfileResponse | None:
    if principal is None:
        return _problem(request_id, "UAD_AUTH_UNAUTHENTICATED")
    if isinstance(principal, CollectorServicePrincipal):
        return _problem(request_id, "UAD_AUTH_FORBIDDEN")
    if not isinstance(principal, InteractiveUserPrincipal):
        return _problem(request_id, "UAD_AUTH_UNAUTHENTICATED")
    if not isinstance(membership, Mapping):
        return _problem(request_id, "UAD_AUTH_FORBIDDEN")
    if (
        membership.get("status") != "active"
        or membership.get("tenant_id") != principal.tenant_id
    ):
        return _problem(request_id, "UAD_AUTH_FORBIDDEN")
    return None


def _split_path(path: str) -> tuple[str, str]:
    if (
        not isinstance(path, str)
        or not path.startswith("/")
        or "://" in path
        or "#" in path
        or any(char.isspace() for char in path)
    ):
        raise ProfileContractError("path must be an absolute path without whitespace")
    base, _, query = path.partition("?")
    if any(segment in {".", ".."} for segment in base.split("/")):
        raise ProfileContractError("path traversal is not allowed")
    return base.rstrip("/") or "/", query


def _query_problem(query: str, request_id: str) -> ProfileResponse | None:
    if not query:
        return None
    for key, _ in parse_qsl(query, keep_blank_values=True):
        normalized = _normalize(key)
        if normalized in TENANT_QUERY_FIELDS:
            return _problem(request_id, "UAD_AUTH_TENANT_MISMATCH")
        if normalized in ESCALATION_FIELDS or any(
            token in normalized for token in PRIVATE_QUERY_TOKENS
        ):
            return _problem(request_id, "UAD_AUTH_FORBIDDEN")
        return _problem(request_id, "UAD_REQ_INVALID_FORMAT")
    return None


def _match(method: str, path: str) -> RouteMatch | str | None:
    segments = [segment for segment in path.split("/") if segment]
    if len(segments) < 5 or segments[:3] != ["api", "v1", "users"]:
        return None
    principal_id = segments[3]
    if not UUID_PATTERN.fullmatch(principal_id):
        return "bad_id"
    remainder = segments[4:]
    if remainder == ["profile"]:
        return (
            RouteMatch(principal_id, RESOURCE_PROFILE) if method == "GET" else "method"
        )
    if remainder == ["profile", "preferences"]:
        return (
            RouteMatch(principal_id, RESOURCE_PREFERENCES)
            if method == "PATCH"
            else "method"
        )
    return None


def handle_request(
    store: ProfileStore,
    *,
    method: str,
    path: str,
    principal: Any,
    membership: Any,
    request_id: str,
    body: Any = None,
    now: int = 0,
) -> ProfileResponse:
    """Serve one self-profile request."""
    api_errors.validate_request_id(request_id)
    if not isinstance(store, ProfileStore):
        raise ProfileContractError("store must be a ProfileStore")
    if not isinstance(method, str) or method.upper() not in {"GET", "PATCH"}:
        method = str(method).upper()
    path_only, query = _split_path(path)
    query_problem = _query_problem(query, request_id)
    if query_problem is not None:
        return query_problem
    auth_problem = _authenticate(principal, membership, request_id)
    if auth_problem is not None:
        return auth_problem

    match = _match(method, path_only)
    if match is None:
        return _problem(request_id, "UAD_RESOURCE_NOT_FOUND")
    if match == "bad_id":
        return _problem(request_id, "UAD_REQ_INVALID_FORMAT")
    if match == "method":
        return _problem(request_id, "UAD_AUTH_FORBIDDEN")
    if match.principal_id != principal.principal_id:
        # Same document as an unknown principal: no cross-user existence leak.
        return _problem(request_id, "UAD_RESOURCE_NOT_FOUND")
    record = store.get(match.principal_id)
    if record is None or record.tenant_id != principal.tenant_id:
        return _problem(request_id, "UAD_RESOURCE_NOT_FOUND")
    if match.resource == RESOURCE_PROFILE:
        if body is not None:
            return _problem(request_id, "UAD_REQ_INVALID_FORMAT")
        return _ok(request_id, _projection(record))
    return _update_preferences(store, record, body, request_id, now)


def _update_preferences(
    store: ProfileStore,
    record: ProfileRecord,
    body: Any,
    request_id: str,
    now: int,
) -> ProfileResponse:
    if not isinstance(body, Mapping):
        return _problem(request_id, "UAD_REQ_INVALID_FORMAT")
    allowed = {"expected_version", "changes", "idempotency_key"}
    for key in body:
        if key in allowed:
            continue
        if _normalize(key) in ESCALATION_FIELDS:
            return _problem(request_id, "UAD_AUTH_FORBIDDEN")
        return _problem(request_id, "UAD_REQ_INVALID_FORMAT")
    if "expected_version" not in body or "changes" not in body:
        return _problem(request_id, "UAD_REQ_INVALID_FORMAT")
    expected_version = body["expected_version"]
    if (
        isinstance(expected_version, bool)
        or not isinstance(expected_version, int)
        or expected_version < 1
    ):
        return _problem(request_id, "UAD_REQ_INVALID_FORMAT")
    changes = body["changes"]
    if not isinstance(changes, Mapping) or not changes:
        return _problem(request_id, "UAD_REQ_INVALID_FORMAT")
    validated: dict[str, Any] = {}
    for key, value in changes.items():
        if _normalize(key) in ESCALATION_FIELDS:
            return _problem(request_id, "UAD_AUTH_FORBIDDEN")
        spec = PREFERENCE_BY_NAME.get(key)
        if spec is None:
            return _problem(request_id, "UAD_REQ_INVALID_FORMAT")
        if spec.validate(value) is not None:
            return _problem(request_id, "UAD_REQ_INVALID_FORMAT")
        validated[key] = value
    idempotency_key = body.get("idempotency_key")
    if idempotency_key is not None and (
        not isinstance(idempotency_key, str)
        or not IDEMPOTENCY_KEY_PATTERN.fullmatch(idempotency_key)
    ):
        return _problem(request_id, "UAD_REQ_INVALID_FORMAT")

    digest = hashlib.sha256(
        json.dumps(
            {"expected_version": expected_version, "changes": validated},
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
    ).hexdigest()
    if idempotency_key is not None:
        previous = store.idempotency(record.principal_id, idempotency_key)
        if previous is not None:
            if previous[0] != digest:
                return _problem(
                    request_id, "UAD_CONFLICT", {"reason": "idempotency_key_reused"}
                )
            document = _projection(record)
            document["idempotent_replay"] = True
            return _ok(request_id, document)

    if expected_version != record.version:
        return _problem(request_id, "UAD_CONFLICT", {"current_version": record.version})

    merged = {**record.preferences, **validated}
    if merged == record.preferences:
        return _ok(request_id, _projection(record))
    updated = replace(
        record,
        preferences=merged,
        version=record.version + 1,
        updated_at=_timestamp(now),
    )
    store.put(updated)
    if idempotency_key is not None:
        store.remember(record.principal_id, idempotency_key, digest, updated.version)
    return _ok(request_id, _projection(updated))


def load_fixture(path: str | Path) -> dict[str, Any]:
    """Read and lightly validate the synthetic self-profile fixture."""
    source = Path(path)
    try:
        document = json.loads(source.read_text(encoding="utf-8"))
    except OSError as exc:
        raise ProfileContractError(f"{source}: cannot read fixture: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise ProfileContractError(f"{source}: invalid JSON: {exc}") from exc
    if not isinstance(document, dict) or document.get("synthetic") is not True:
        raise ProfileContractError("fixture must be a synthetic object")
    for name in (
        "request_id",
        "tenants",
        "principals",
        "memberships",
        "profiles",
        "cases",
    ):
        if name not in document:
            raise ProfileContractError(f"fixture is missing {name!r}")
    ids = [case.get("id") for case in document["cases"]]
    if (
        not ids
        or len(set(ids)) != len(ids)
        or not all(isinstance(value, str) for value in ids)
    ):
        raise ProfileContractError("fixture case ids must be unique non-empty strings")
    return document


def render_preference_table() -> str:
    """Render the documented preferences as Markdown."""
    lines = ["| preference | kind | default | allowed |", "|---|---|---|---|"]
    for spec in PREFERENCES:
        if spec.values:
            allowed = ", ".join(f"`{value}`" for value in spec.values)
        elif spec.kind == "int":
            allowed = f"integer {spec.minimum}..{spec.maximum}"
        elif spec.kind == "bool":
            allowed = "boolean"
        else:
            allowed = f"string matching `{spec.pattern}`"
        lines.append(f"| `{spec.name}` | {spec.kind} | `{spec.default}` | {allowed} |")
    return "\n".join(lines)


def render_case_table(fixture: Mapping[str, Any]) -> str:
    """Render the fixture cases as Markdown."""
    lines = ["| case | op | expected |", "|---|---|---|"]
    for case in fixture["cases"]:
        expected = case["expected"]
        outcome = str(expected.get("http_status", "-"))
        if expected.get("code"):
            outcome += f" {expected['code']}"
        if "version" in expected:
            outcome += f" version={expected['version']}"
        lines.append(f"| `{case['id']}` | {case['op']} | {outcome} |")
    return "\n".join(lines)
