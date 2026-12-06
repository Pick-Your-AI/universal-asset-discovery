"""Tenant/device-scoped installation sighting reads (E13-11).

Stdlib only (Python 3.12+). Derives ``observed`` / ``removed`` / ``unknown``
from recorded snapshots and uninstall events:

- a complete snapshot that no longer lists an installation removes it;
- **absence from a partial snapshot is never removal** - the state stays
  ``unknown`` with the permission/coverage reason recorded;
- an upgrade is a later present snapshot with a new version: observed, with
  the previous versions kept and never merged into the current one;
- user and system profiles are separate installation identities;
- cross-tenant records are indistinguishable from missing ones;
- lists use tenant-bound opaque E13 cursors and all failures are canonical
  problem documents.

No collector is executed: the service only reads stored sightings.
"""

from __future__ import annotations

from collections.abc import Mapping
from datetime import datetime, timezone
import json
from pathlib import Path
import re
from typing import Any
from urllib.parse import parse_qsl

from services.api.architecture.contracts import (
    api_errors,
    boundaries,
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

from .installation_resource_models import (
    InstallationRecord,
    InstallationResponse,
    InstallationState,
    PROFILE_KINDS,
    SIGHTING_KINDS,
    SNAPSHOT_COVERAGES,
    Sighting,
    UNCERTAINTY_CONFLICT,
    UNCERTAINTY_NEVER,
    UNCERTAINTY_PARTIAL_SNAPSHOT,
    UNCERTAINTY_STALE,
    UNCERTAINTY_STALE_REMOVAL,
)

API_VERSION = "1.0.0"
BASE_TEMPLATE = "/api/v1/tenants/{tenant_id}/installations"
DEFAULT_PAGE_LIMIT = 50
MAX_PAGE_LIMIT = 200
MAX_CURSOR_LENGTH = 1024
MAX_FILTER_LENGTH = 200
STALE_AFTER_SECONDS = 7 * 24 * 3600

_UUID = re.compile(r"^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$")
_TIMESTAMP = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$")
_TENANT_QUERY_KEYS = frozenset({"tenantid", "tenant", "tenantuuid"})
_UNIT_QUERY_TOKENS = ("serial", "mac", "udid", "hostname", "raw", "token", "credential")

FIXTURE_FIELDS = frozenset(
    {
        "synthetic",
        "description",
        "request_id",
        "now",
        "tenants",
        "devices",
        "principals",
        "installations",
        "cases",
    }
)


class InstallationContractError(ValueError):
    """Raised when a sighting record, request or fixture violates the contract."""


class TenantOverrideError(InstallationContractError):
    """Raised when a client tries to override the trusted tenant scope."""


def _headers(request_id: str, content_type: str) -> dict[str, str]:
    return {"X-Request-Id": request_id, "Content-Type": content_type}


def _problem(request_id: str, code: str) -> InstallationResponse:
    spec = api_errors.ERROR_CATALOG[code]
    return InstallationResponse(
        http_status=spec.http_status,
        headers=_headers(request_id, api_errors.PROBLEM_MEDIA_TYPE),
        document=api_errors.build_problem_document(request_id=request_id, code=code),
    )


def _ok(request_id: str, document: Mapping[str, Any]) -> InstallationResponse:
    return InstallationResponse(
        http_status=200,
        headers=_headers(request_id, "application/json"),
        document=dict(document),
    )


def _epoch(value: str) -> int:
    return int(datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp())


def _sighting(raw: Any) -> Sighting:
    required = {"kind", "at", "snapshot_id", "coverage", "present", "version", "reason"}
    if not isinstance(raw, Mapping) or set(raw) != required:
        raise InstallationContractError(
            f"sighting must have exactly {sorted(required)}"
        )
    kind = raw["kind"]
    if kind not in SIGHTING_KINDS:
        raise InstallationContractError("sighting kind is unsupported")
    if not isinstance(raw["at"], str) or not _TIMESTAMP.fullmatch(raw["at"]):
        raise InstallationContractError("sighting at must be an ISO-8601 UTC timestamp")
    if kind == "uninstall":
        for name in ("snapshot_id", "coverage", "present", "version"):
            if raw[name] is not None:
                raise InstallationContractError(f"uninstall {name} must be null")
        if raw["reason"] is not None and not isinstance(raw["reason"], str):
            raise InstallationContractError("uninstall reason must be null or a string")
        return Sighting(kind, raw["at"], None, None, None, None, raw["reason"])
    if not isinstance(raw["snapshot_id"], str) or not _UUID.fullmatch(
        raw["snapshot_id"]
    ):
        raise InstallationContractError("snapshot_id must be a UUID")
    if raw["coverage"] not in SNAPSHOT_COVERAGES:
        raise InstallationContractError("snapshot coverage is unsupported")
    if not isinstance(raw["present"], bool):
        raise InstallationContractError("snapshot present must be a boolean")
    version = raw["version"]
    if raw["present"]:
        if not isinstance(version, str) or not version.strip():
            raise InstallationContractError("a present snapshot needs a version")
    elif version is not None:
        raise InstallationContractError("an absent snapshot must have a null version")
    reason = raw["reason"]
    if reason is not None:
        if not isinstance(reason, str) or not reason.strip():
            raise InstallationContractError("reason must be null or non-empty")
        if raw["coverage"] == "complete":
            raise InstallationContractError(
                "a complete snapshot cannot carry a limitation reason"
            )
    return Sighting(
        kind,
        raw["at"],
        raw["snapshot_id"],
        raw["coverage"],
        raw["present"],
        version,
        reason,
    )


def _record(raw: Any) -> InstallationRecord:
    required = {
        "installation_id",
        "tenant_id",
        "device_id",
        "profile_kind",
        "profile_id",
        "software_name",
        "software_publisher",
        "software_bundle_id",
        "software_purl",
        "package_manager",
        "source_id",
        "source_namespace",
        "collector_version",
        "sightings",
    }
    if not isinstance(raw, Mapping) or set(raw) != required:
        raise InstallationContractError(
            f"installation must have exactly {sorted(required)}"
        )
    for name in ("installation_id", "tenant_id", "device_id", "source_id"):
        if not isinstance(raw[name], str) or not _UUID.fullmatch(raw[name]):
            raise InstallationContractError(f"{name} must be a lowercase UUID")
    if raw["profile_kind"] not in PROFILE_KINDS:
        raise InstallationContractError("profile_kind is unsupported")
    if not isinstance(raw["profile_id"], str) or not raw["profile_id"].strip():
        raise InstallationContractError("profile_id must be non-empty")
    if not isinstance(raw["software_name"], str) or not raw["software_name"].strip():
        raise InstallationContractError("software_name must be non-empty")
    for name in (
        "software_publisher",
        "software_bundle_id",
        "software_purl",
        "package_manager",
        "source_namespace",
        "collector_version",
    ):
        if raw[name] is not None and (not isinstance(raw[name], str) or not raw[name]):
            raise InstallationContractError(f"{name} must be null or non-empty")
    if not isinstance(raw["sightings"], list) or not raw["sightings"]:
        raise InstallationContractError("sightings must be a non-empty list")
    sightings = tuple(_sighting(item) for item in raw["sightings"])
    return InstallationRecord(
        installation_id=raw["installation_id"],
        tenant_id=raw["tenant_id"],
        device_id=raw["device_id"],
        profile_kind=raw["profile_kind"],
        profile_id=raw["profile_id"],
        software_name=raw["software_name"],
        software_publisher=raw["software_publisher"],
        software_bundle_id=raw["software_bundle_id"],
        software_purl=raw["software_purl"],
        package_manager=raw["package_manager"],
        source_id=raw["source_id"],
        source_namespace=raw["source_namespace"],
        collector_version=raw["collector_version"],
        sightings=sightings,
    )


def _identity_key(record: InstallationRecord) -> tuple:
    software = record.software_bundle_id or record.software_purl or record.software_name
    return (
        record.tenant_id,
        record.device_id,
        record.profile_kind,
        record.profile_id,
        software,
    )


def derive_state(
    record: InstallationRecord,
    *,
    now: int,
    stale_after_seconds: int = STALE_AFTER_SECONDS,
) -> InstallationState:
    """Derive presence, dates and uncertainty from recorded sightings."""
    snapshots = [s for s in record.sightings if s.kind == "snapshot"]
    uninstalls = [s for s in record.sightings if s.kind == "uninstall"]
    present = [s for s in snapshots if s.present]
    first_observed = min((s.at for s in present), default=None)
    last_observed = max((s.at for s in present), default=None)
    latest = max(snapshots, key=lambda s: s.at) if snapshots else None
    last_snapshot_at = latest.at if latest else None
    coverage = latest.coverage if latest else "none"
    versions = sorted({s.version for s in present if s.version})

    def state(
        name: str,
        *,
        level: str,
        reasons: tuple[str, ...],
        removal: bool,
        removed_at: str | None = None,
        current: str | None = None,
    ) -> InstallationState:
        previous = tuple(version for version in versions if version != current)
        return InstallationState(
            state=name,
            first_observed_at=first_observed,
            last_observed_at=last_observed,
            removed_at=removed_at,
            last_snapshot_at=last_snapshot_at,
            current_version=current,
            previous_versions=previous,
            upgraded=current is not None and bool(previous),
            uncertainty_level=level,
            uncertainty_reasons=reasons,
            removal_implied=removal,
            coverage=coverage,
        )

    if latest is not None:
        same_time = [s for s in snapshots if s.at == latest.at]
        if len({s.present for s in same_time}) > 1:
            return state(
                "unknown", level="high", reasons=(UNCERTAINTY_CONFLICT,), removal=False
            )
    if uninstalls and (
        last_observed is None or max(s.at for s in uninstalls) >= last_observed
    ):
        removed_at = max(s.at for s in uninstalls)
        level = "low" if now - _epoch(removed_at) <= stale_after_seconds else "medium"
        reasons = () if level == "low" else (UNCERTAINTY_STALE_REMOVAL,)
        return state(
            "removed", level=level, reasons=reasons, removal=True, removed_at=removed_at
        )
    if latest is not None and latest.present:
        reasons: list[str] = []
        level = "low"
        if latest.coverage == "partial":
            level = "medium"
            reasons.append("partial_snapshot")
        if latest.reason:
            reasons.append(latest.reason)
        if now - _epoch(last_observed) > stale_after_seconds:
            level = "high"
            reasons.append(UNCERTAINTY_STALE)
        return state(
            "observed",
            level=level,
            reasons=tuple(reasons),
            removal=False,
            current=latest.version,
        )
    if not present:
        reasons = (UNCERTAINTY_NEVER,)
        if latest is not None and latest.reason:
            reasons += (latest.reason,)
        return state("unknown", level="high", reasons=reasons, removal=False)
    if latest is not None and latest.coverage == "partial":
        reasons = (UNCERTAINTY_PARTIAL_SNAPSHOT,)
        if latest.reason:
            reasons += (latest.reason,)
        return state("unknown", level="medium", reasons=reasons, removal=False)
    if latest is not None:
        level = "low" if now - _epoch(latest.at) <= stale_after_seconds else "medium"
        reasons = () if level == "low" else (UNCERTAINTY_STALE_REMOVAL,)
        return state(
            "removed", level=level, reasons=reasons, removal=True, removed_at=latest.at
        )
    return state("unknown", level="high", reasons=(UNCERTAINTY_NEVER,), removal=False)


def _view(record: InstallationRecord, derived: InstallationState) -> dict[str, Any]:
    return {
        "record_kind": "installation_sighting",
        "installation_id": record.installation_id,
        "device_id": record.device_id,
        "profile": {
            "kind": record.profile_kind,
            "profile_id": record.profile_id,
            "scoped": True,
        },
        "software": {
            "name": record.software_name,
            "publisher": record.software_publisher,
            "bundle_id": record.software_bundle_id,
            "purl": record.software_purl,
            "package_manager": record.package_manager,
        },
        "state": derived.state,
        "dates": {
            "first_observed_at": derived.first_observed_at,
            "last_observed_at": derived.last_observed_at,
            "removed_at": derived.removed_at,
            "last_snapshot_at": derived.last_snapshot_at,
        },
        "version": {
            "current": derived.current_version,
            "previous": list(derived.previous_versions),
            "upgraded": derived.upgraded,
            "version_state": "reported" if derived.current_version else "unknown",
        },
        "uncertainty": {
            "level": derived.uncertainty_level,
            "reasons": list(derived.uncertainty_reasons),
            "removal_implied": derived.removal_implied,
            "coverage": derived.coverage,
        },
        "source": {
            "source_id": record.source_id,
            "source_namespace": record.source_namespace,
            "collector_version": record.collector_version,
        },
        "evidence": [
            {
                "kind": sighting.kind,
                "at": sighting.at,
                "snapshot_id": sighting.snapshot_id,
                "coverage": sighting.coverage,
                "present": sighting.present,
                "version": sighting.version,
                "reason": sighting.reason,
            }
            for sighting in sorted(record.sightings, key=lambda s: (s.at, s.kind))
        ],
    }


class InstallationStore:
    """Validated, read-only in-memory installation store."""

    def __init__(self, installations: list[Any]) -> None:
        self._records: dict[str, InstallationRecord] = {}
        identities: set[tuple] = set()
        for raw in installations:
            record = _record(raw)
            if record.installation_id in self._records:
                raise InstallationContractError(
                    f"duplicate installation {record.installation_id}"
                )
            key = _identity_key(record)
            if key in identities:
                raise InstallationContractError("duplicate installation identity")
            identities.add(key)
            self._records[record.installation_id] = record

    def get(self, installation_id: str) -> InstallationRecord | None:
        return self._records.get(installation_id)

    def list(self) -> list[InstallationRecord]:
        return [self._records[key] for key in sorted(self._records)]


def _normalize_path(path: str) -> str:
    if (
        not isinstance(path, str)
        or not path.startswith("/")
        or "://" in path
        or "#" in path
        or any(char.isspace() for char in path)
    ):
        raise InstallationContractError("path must be absolute without whitespace")
    path = path.split("?", 1)[0]
    if any(segment in {".", ".."} for segment in path.split("/")):
        raise InstallationContractError("path traversal is not allowed")
    return path.rstrip("/") or "/"


def _parse_query(query: Any) -> dict[str, str]:
    if query is None:
        return {}
    if isinstance(query, Mapping):
        pairs = list(query.items())
    elif isinstance(query, str):
        text = query[1:] if query.startswith("?") else query
        pairs = parse_qsl(text, keep_blank_values=True, strict_parsing=False)
    else:
        raise InstallationContractError("query must be a string")
    params: dict[str, str] = {}
    for key, value in pairs:
        if key in params:
            raise InstallationContractError(f"duplicate query parameter {key!r}")
        params[key] = value
    return params


def _validate_query(params: Mapping[str, str], *, item: bool) -> dict[str, Any]:
    allowed = (
        frozenset()
        if item
        else frozenset(
            {"device_id", "profile_kind", "state", "software", "limit", "cursor"}
        )
    )
    validated: dict[str, Any] = {}
    for key, value in params.items():
        normalized = re.sub(r"[^a-z0-9]", "", key.lower())
        if normalized in _TENANT_QUERY_KEYS:
            raise TenantOverrideError("tenant context is never taken from the query")
        if any(token in normalized for token in _UNIT_QUERY_TOKENS):
            raise InstallationContractError(f"unit parameter {key!r} is not accepted")
        if key not in allowed:
            raise InstallationContractError(f"unknown query parameter {key!r}")
        value_limit = MAX_CURSOR_LENGTH if key == "cursor" else MAX_FILTER_LENGTH
        if not value or len(value) > value_limit:
            raise InstallationContractError(
                f"{key} must be 1..{value_limit} characters"
            )
        if key == "device_id" and not _UUID.fullmatch(value):
            raise InstallationContractError("device_id must be a lowercase UUID")
        if key == "profile_kind" and value not in PROFILE_KINDS:
            raise InstallationContractError("profile_kind is unsupported")
        if key == "state" and value not in {"observed", "removed", "unknown"}:
            raise InstallationContractError("state is unsupported")
        if key == "limit":
            if not value.isdigit() or not 1 <= int(value) <= MAX_PAGE_LIMIT:
                raise InstallationContractError(f"limit must be 1..{MAX_PAGE_LIMIT}")
            validated["limit"] = int(value)
            continue
        if key == "cursor" and len(value) > MAX_CURSOR_LENGTH:
            raise InstallationContractError("cursor is too long")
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
        ids = [item["installation_id"] for item in items]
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
                last_key=page[-1]["installation_id"],
                direction="next",
                issued_at=now,
            ),
            secret,
        )
    return pagination.Page(
        cursor=cursor, next_cursor=next_cursor, items=tuple(page)
    ).to_dict()


def _filter_binding(filters: Mapping[str, Any], viewer: str) -> str:
    base = "installations:viewer=" + viewer
    if not filters:
        return base
    return base + ":" + "&".join(f"{key}={filters[key]}" for key in sorted(filters))


def serve(
    store: InstallationStore,
    *,
    method: str,
    path: str,
    context: request_context.RequestContext,
    principal: Any,
    scopes: frozenset[str] | set[str],
    cursor_secret: bytes,
    query: Any = None,
    now: int = 0,
    stale_after_seconds: int = STALE_AFTER_SECONDS,
) -> InstallationResponse:
    """Serve one authorized installation read."""
    if not isinstance(store, InstallationStore):
        raise InstallationContractError("store must be an InstallationStore")
    if not isinstance(context, request_context.RequestContext):
        raise InstallationContractError("context must be a RequestContext")
    if (
        not isinstance(cursor_secret, bytes)
        or len(cursor_secret) < pagination.MIN_CURSOR_SECRET_BYTES
    ):
        raise InstallationContractError("cursor_secret must be at least 32 bytes")
    request_id = context.request_id
    if (
        context.plane is not request_context.Plane.PRIVATE_USER_DEVICE
        or context.tenant_id is None
    ):
        return _problem(request_id, "UAD_AUTH_TENANT_MISMATCH")
    if principal is None:
        return _problem(request_id, "UAD_AUTH_UNAUTHENTICATED")
    if not isinstance(principal, (InteractiveUserPrincipal, CollectorServicePrincipal)):
        return _problem(request_id, "UAD_AUTH_UNAUTHENTICATED")

    try:
        normalized = _normalize_path(path)
    except InstallationContractError:
        return _problem(request_id, "UAD_REQ_INVALID_FORMAT")
    segments = [segment for segment in normalized.split("/") if segment]
    if (
        len(segments) < 5
        or segments[:3] != ["api", "v1", "tenants"]
        or segments[4] != "installations"
    ):
        return _problem(request_id, "UAD_RESOURCE_NOT_FOUND")
    tenant_id = segments[3]
    if not _UUID.fullmatch(tenant_id):
        return _problem(request_id, "UAD_REQ_INVALID_FORMAT")
    rest = segments[5:]
    if len(rest) > 1 or (rest and not _UUID.fullmatch(rest[0])):
        return (
            _problem(request_id, "UAD_REQ_INVALID_FORMAT")
            if rest
            else _problem(request_id, "UAD_RESOURCE_NOT_FOUND")
        )
    resource_id = rest[0] if rest else None
    if method != "GET":
        return _problem(request_id, "UAD_AUTH_FORBIDDEN")

    scope = TenantScope.from_principal(principal)
    try:
        assert_client_tenant_matches(scope, tenant_id)
        assert_client_tenant_matches(scope, context.tenant_id)
    except ScopeError:
        return _problem(request_id, "UAD_AUTH_TENANT_MISMATCH")
    decision = boundaries.authorize(
        principal_kind=boundaries.PrincipalKind(principal.principal_type.value),
        scopes=scopes,
        method="GET",
        path=BASE_TEMPLATE.format(tenant_id=tenant_id),
        principal_tenant_id=principal.tenant_id,
        context_tenant_id=context.tenant_id,
        device_id=getattr(principal, "device_id", None),
    )
    if not decision.allowed:
        return _problem(request_id, decision.code or "UAD_AUTH_FORBIDDEN")

    try:
        params = _validate_query(_parse_query(query), item=resource_id is not None)
    except TenantOverrideError:
        return _problem(request_id, "UAD_AUTH_TENANT_MISMATCH")
    except InstallationContractError:
        return _problem(request_id, "UAD_REQ_INVALID_FORMAT")

    if resource_id is not None:
        record = store.get(resource_id)
        if record is None or record.tenant_id != tenant_id:
            return _problem(request_id, "UAD_RESOURCE_NOT_FOUND")
        return _ok(
            request_id,
            _view(
                record,
                derive_state(record, now=now, stale_after_seconds=stale_after_seconds),
            ),
        )

    filtered = []
    for record in store.list():
        if record.tenant_id != tenant_id:
            continue
        if "device_id" in params and record.device_id != params["device_id"]:
            continue
        if "profile_kind" in params and record.profile_kind != params["profile_kind"]:
            continue
        if "software" in params and params["software"] not in {
            record.software_name,
            record.software_bundle_id,
            record.software_purl,
        }:
            continue
        derived = derive_state(record, now=now, stale_after_seconds=stale_after_seconds)
        if "state" in params and derived.state != params["state"]:
            continue
        filtered.append(_view(record, derived))
    filters = {
        key: params[key]
        for key in ("device_id", "profile_kind", "state", "software")
        if key in params
    }
    try:
        document = _collection(
            filtered,
            binding=_filter_binding(filters, principal.principal_id),
            cursor=params.get("cursor"),
            limit=params.get("limit", DEFAULT_PAGE_LIMIT),
            secret=cursor_secret,
            tenant_id=tenant_id,
            now=now,
        )
    except api_errors.ContractValidationError:
        return _problem(request_id, "UAD_REQ_INVALID_CURSOR")
    return _ok(request_id, document)


def load_fixture(path: str | Path) -> dict[str, Any]:
    """Read and lightly validate the synthetic installation fixture."""
    source = Path(path)
    try:
        document = json.loads(source.read_text(encoding="utf-8"))
    except OSError as exc:
        raise InstallationContractError(
            f"{source}: cannot read fixture: {exc}"
        ) from exc
    except json.JSONDecodeError as exc:
        raise InstallationContractError(f"{source}: invalid JSON: {exc}") from exc
    if not isinstance(document, dict) or document.get("synthetic") is not True:
        raise InstallationContractError("fixture must be a synthetic object")
    if set(document) != FIXTURE_FIELDS:
        raise InstallationContractError(
            f"fixture must have exactly {sorted(FIXTURE_FIELDS)}"
        )
    ids = [case.get("id") for case in document["cases"]]
    if (
        not ids
        or len(set(ids)) != len(ids)
        or not all(isinstance(value, str) for value in ids)
    ):
        raise InstallationContractError(
            "fixture case ids must be unique non-empty strings"
        )
    return document


def render_resource_table() -> str:
    """Render the installation read resources as Markdown."""
    return "\n".join(
        [
            "| resource | path | scope |",
            "|---|---|---|",
            "| installations | `GET /api/v1/tenants/{tenant_id}/installations` | tenant, optional device/profile/state/software filters |",
            "| installation | `GET /api/v1/tenants/{tenant_id}/installations/{installation_id}` | tenant; cross-tenant is 404 |",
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
            "state",
            "removal_implied",
            "current_version",
            "upgraded",
        ):
            if key in expected:
                outcome += f" {key}={expected[key]}"
        lines.append(f"| `{case['id']}` | {outcome} |")
    return "\n".join(lines)
