"""Accessible scoped search interface view model (E15-13, UAD-E15-WP13-T01, #1146).

Stdlib only (Python 3.12+). Flat module (no ``__init__.py``) inside
``apps/dashboard/search/interface/`` so full-repo pytest runs never collide.

Models the accessible, tenant-fenced dashboard search interface across the
three UAD collections (``user_data``, ``hardware_catalog``, ``software_catalog``):

- query type / scope selects the authorized dataset (``inventory``, ``devices``,
  ``installations`` on ``private_user_device``; ``catalog``, ``hardware_catalog``,
  ``software_catalog`` on ``shared_catalog``) via E13-01 / E13-12 boundaries;
- shared catalog searches never carry tenant context and never touch
  ``user_data``; private inventory searches require active tenant membership and
  ``tenant:read``, and collectors never read ``installation`` records;
- monotonic ``tenant_epoch`` and ``request_seq`` fences guarantee that delayed
  responses from a prior tenant, prior scope, or superseded request cannot render;
- deterministic debounce mock (``DEFAULT_DEBOUNCE_MS = 250``), slow-loading
  threshold (``SLOW_THRESHOLD_MS = 1500``), URL-safe back-button history stack
  (no tenant/device UUIDs or cursors in URLs; prior-tenant history cannot
  resurrect prior-tenant data), and WAI-ARIA 1.2 combobox/listbox keyboard
  selection (``ArrowDown``, ``ArrowUp``, ``Home``, ``End``, ``Enter``, ``Space``,
  ``Escape``, ``Tab``/``Shift+Tab``);
- passive-only boundary (``read_only: true``, ``passive_only: true``,
  ``raw_export_allowed: false``, ``actions: []``) and WCAG 2.2 AA semantics.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, replace
import hashlib
import json
from pathlib import Path
import re
import sys
from typing import Any
from urllib.parse import parse_qsl, quote, urlencode

ROOT = Path(__file__).resolve().parents[4]
_PACKAGES_DIR = ROOT / "packages"
for _path in (str(ROOT), str(_PACKAGES_DIR)):
    if _path not in sys.path:
        sys.path.insert(0, _path)

from services.api.architecture.contracts import (  # noqa: E402
    ERROR_CATALOG,
    Plane,
    PrincipalKind,
    RequestContext,
    boundaries,
    validate_tenant_id,
)
from services.api.search.query import search_query  # noqa: E402
from apps.dashboard.architecture.shell import dashboard_a11y as shell_a11y  # noqa: E402
from apps.dashboard.architecture.shell import dashboard_security as shell_security  # noqa: E402
from apps.dashboard.devices.details import device_details_access as device_access  # noqa: E402

CONTRACT_VERSION = "1.0.0"
PAGE_TITLE = "Scoped search"
PAGE_HEADING_ID = "search-interface-heading"
MAIN_LANDMARK = "main-content"
INPUT_ID = "search-input"
LISTBOX_ID = "search-results-listbox"
SEARCH_PATH = "/search"

DEFAULT_SCOPE = "catalog"
DEFAULT_LIMIT = search_query.DEFAULT_LIMIT
MIN_LIMIT = 1
MAX_LIMIT = search_query.MAX_LIMIT
DEFAULT_DEBOUNCE_MS = 250
SLOW_THRESHOLD_MS = 1500
MAX_QUERY_VALUE_LENGTH = search_query.MAX_QUERY_LENGTH

ALLOWED_QUERY_KEYS = frozenset({"scope", "q", "limit"})
URL_OMITTED_FIELDS = frozenset({"cursor", "selected_handle", "tenant_id"})

STATUS_IDLE = "idle"
STATUS_DEBOUNCING = "debouncing"
STATUS_LOADING = "loading"
STATUS_SLOW = "slow"
STATUS_READY = "ready"
STATUS_EMPTY = "empty"
STATUS_DENIED = "denied"
STATUS_ERROR = "error"
STATUSES = frozenset(
    {
        STATUS_IDLE,
        STATUS_DEBOUNCING,
        STATUS_LOADING,
        STATUS_SLOW,
        STATUS_READY,
        STATUS_EMPTY,
        STATUS_DENIED,
        STATUS_ERROR,
    }
)
BUSY_STATUSES = frozenset({STATUS_LOADING, STATUS_SLOW})
DENIED_HTTP_STATUSES = frozenset({401, 402, 403})

DEFAULT_STATUS_CODE = {
    400: "UAD_REQ_INVALID_FORMAT",
    401: "UAD_AUTH_UNAUTHENTICATED",
    403: "UAD_AUTH_FORBIDDEN",
    404: "UAD_RESOURCE_NOT_FOUND",
    429: "UAD_RATE_LIMITED",
    500: "UAD_INTERNAL",
    503: "UAD_DEPENDENCY_UNAVAILABLE",
}
STATUS_FALLBACK_MESSAGE = {
    402: "This feature is not available for this edition.",
    422: "The request could not be processed.",
}
GENERIC_MESSAGE = "The request could not be completed."

KEYBOARD = (
    "Tab",
    "Shift+Tab",
    "ArrowDown",
    "ArrowUp",
    "Home",
    "End",
    "Enter",
    "Space",
    "Escape",
)

_PRIVATE_QUERY_TOKENS = (
    "tenant",
    "device",
    "serial",
    "udid",
    "hostname",
    "enrollment",
    "email",
    "token",
    "secret",
    "credential",
    "cursor",
    "selectedhandle",
    "rawpayload",
    "rawvalue",
    "rawexcerpt",
)
_PRIVATE_VALUE_ASSIGN = re.compile(
    r"(?i)(serial|tenant|device|udid|enrollment|email|token|secret|mac)\s*[:=]"
)


class SearchInterfaceError(ValueError):
    """Raised when a search route, fixture, or state violates the E15-13 contract."""


class SearchSecurityError(SearchInterfaceError):
    """Raised when a URL, history state, cache, or payload crosses a tenant/privacy fence."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message


@dataclass(frozen=True)
class SearchScopeSpec:
    """Dataset and authorization definition for one search query type."""

    scope: str
    label: str
    plane: Plane
    collections: tuple[str, ...]
    allowed_types: tuple[str, ...]
    required_scope: str

    @property
    def plane_badge(self) -> str:
        if self.plane is Plane.PRIVATE_USER_DEVICE:
            return "Private Tenant Inventory"
        return "Shared Public Catalog"


SCOPE_SPECS: tuple[SearchScopeSpec, ...] = (
    SearchScopeSpec(
        scope="inventory",
        label="Private inventory",
        plane=Plane.PRIVATE_USER_DEVICE,
        collections=("user_data",),
        allowed_types=("device", "installation"),
        required_scope="tenant:read",
    ),
    SearchScopeSpec(
        scope="devices",
        label="Devices",
        plane=Plane.PRIVATE_USER_DEVICE,
        collections=("user_data",),
        allowed_types=("device",),
        required_scope="tenant:read",
    ),
    SearchScopeSpec(
        scope="installations",
        label="Installed software",
        plane=Plane.PRIVATE_USER_DEVICE,
        collections=("user_data",),
        allowed_types=("installation",),
        required_scope="tenant:read",
    ),
    SearchScopeSpec(
        scope="catalog",
        label="Shared catalog",
        plane=Plane.SHARED_CATALOG,
        collections=("hardware_catalog", "software_catalog"),
        allowed_types=(
            "hardware_product",
            "hardware_vendor",
            "software_product",
            "software_package",
        ),
        required_scope="catalog:read",
    ),
    SearchScopeSpec(
        scope="hardware_catalog",
        label="Hardware catalog",
        plane=Plane.SHARED_CATALOG,
        collections=("hardware_catalog",),
        allowed_types=("hardware_product", "hardware_vendor"),
        required_scope="catalog:read",
    ),
    SearchScopeSpec(
        scope="software_catalog",
        label="Software catalog",
        plane=Plane.SHARED_CATALOG,
        collections=("software_catalog",),
        allowed_types=("software_product", "software_package"),
        required_scope="catalog:read",
    ),
)
SCOPE_BY_NAME: dict[str, SearchScopeSpec] = {spec.scope: spec for spec in SCOPE_SPECS}


@dataclass(frozen=True)
class ResultTypeSpec:
    """Non-color-only typed display and route projection for one search result type."""

    result_type: str
    label: str
    icon: str
    plane: Plane
    collection: str
    handle_prefix: str
    handle_hex_len: int
    route_template: str

    @property
    def plane_badge(self) -> str:
        if self.plane is Plane.PRIVATE_USER_DEVICE:
            return "Private Tenant Inventory"
        return "Shared Public Catalog"


RESULT_TYPE_SPECS: tuple[ResultTypeSpec, ...] = (
    ResultTypeSpec(
        result_type="device",
        label="Device",
        icon="device",
        plane=Plane.PRIVATE_USER_DEVICE,
        collection="user_data",
        handle_prefix="dev_",
        handle_hex_len=32,
        route_template="/devices/{handle}",
    ),
    ResultTypeSpec(
        result_type="installation",
        label="Installation",
        icon="package-check",
        plane=Plane.PRIVATE_USER_DEVICE,
        collection="user_data",
        handle_prefix="inst_",
        handle_hex_len=32,
        route_template="/devices/{handle}/installations",
    ),
    ResultTypeSpec(
        result_type="hardware_product",
        label="Hardware product",
        icon="cpu",
        plane=Plane.SHARED_CATALOG,
        collection="hardware_catalog",
        handle_prefix="prd_",
        handle_hex_len=16,
        route_template="/catalog/hardware/products/{handle}",
    ),
    ResultTypeSpec(
        result_type="hardware_vendor",
        label="Hardware vendor",
        icon="building",
        plane=Plane.SHARED_CATALOG,
        collection="hardware_catalog",
        handle_prefix="ven_",
        handle_hex_len=16,
        route_template="/catalog/hardware?filter=vendor:{handle}",
    ),
    ResultTypeSpec(
        result_type="software_product",
        label="Software product",
        icon="app",
        plane=Plane.SHARED_CATALOG,
        collection="software_catalog",
        handle_prefix="swp_",
        handle_hex_len=16,
        route_template="/catalog/software/products/{handle}",
    ),
    ResultTypeSpec(
        result_type="software_package",
        label="Software package",
        icon="archive",
        plane=Plane.SHARED_CATALOG,
        collection="software_catalog",
        handle_prefix="pkg_",
        handle_hex_len=16,
        route_template="/catalog/software/packages/{handle}",
    ),
)
RESULT_TYPE_BY_NAME: dict[str, ResultTypeSpec] = {
    spec.result_type: spec for spec in RESULT_TYPE_SPECS
}


def opaque_result_handle(result_type: str, record_id: str) -> str:
    """Derive a stable opaque handle without exposing raw unit UUIDs in URLs."""
    spec = RESULT_TYPE_BY_NAME.get(result_type)
    if spec is None:
        raise SearchInterfaceError(f"unsupported result type {result_type!r}")
    if not isinstance(record_id, str) or not record_id:
        raise SearchInterfaceError("record_id must be a non-empty string")
    digest = hashlib.sha256(f"{result_type}:{record_id}".encode("utf-8")).hexdigest()
    return spec.handle_prefix + digest[: spec.handle_hex_len]


@dataclass(frozen=True)
class SearchQueryState:
    """URL-safe search view state (tenant_id, cursors, and handles stay out of URLs)."""

    scope: str = DEFAULT_SCOPE
    q: str = ""
    limit: int = DEFAULT_LIMIT

    def to_query(self) -> str:
        pairs: list[tuple[str, str]] = [("scope", self.scope)]
        if self.q:
            pairs.append(("q", self.q))
        if self.limit != DEFAULT_LIMIT:
            pairs.append(("limit", str(self.limit)))
        return urlencode(pairs, quote_via=quote)

    def to_url(self) -> str:
        query = self.to_query()
        return f"{SEARCH_PATH}?{query}" if query else SEARCH_PATH


def _assert_url_safe_text(key: str, value: str) -> str:
    if len(value) > search_query.RAW_LENGTH_CAP:
        raise SearchSecurityError(
            "query_too_long", f"{key} exceeds {search_query.RAW_LENGTH_CAP} characters"
        )
    if any(ord(char) < 0x20 or ord(char) == 0x7F for char in value):
        raise SearchSecurityError(
            "control_character", f"{key} contains a control character"
        )
    kind = shell_security.private_value_kind(value)
    if kind is not None:
        raise SearchSecurityError(
            "private_value_in_url", f"{key} looks like a private {kind}"
        )
    if _PRIVATE_VALUE_ASSIGN.search(value):
        raise SearchSecurityError(
            "private_value_in_url", f"{key} names a private identifier"
        )
    return value


def parse_search_route(path: str) -> SearchQueryState:
    """Parse ``/search?...`` and reject private identifiers, traversal, or unknown keys."""
    if (
        not isinstance(path, str)
        or not path.startswith("/")
        or "://" in path
        or "#" in path
        or any(char in "\r\n\t" for char in path)
    ):
        raise SearchInterfaceError("route must be an absolute path without control whitespace")
    base, _, query = path.partition("?")
    if any(segment in {".", ".."} for segment in base.split("/")):
        raise SearchInterfaceError("path traversal is not allowed")
    normalized_base = base.rstrip("/") or "/"
    if normalized_base != SEARCH_PATH:
        raise SearchInterfaceError(f"expected route {SEARCH_PATH}")

    scope = DEFAULT_SCOPE
    q = ""
    limit = DEFAULT_LIMIT
    if query:
        seen: set[str] = set()
        for key, value in parse_qsl(query, keep_blank_values=True, strict_parsing=False):
            if key in seen:
                raise SearchInterfaceError(f"duplicate query key {key!r}")
            seen.add(key)
            normalized_key = shell_security.normalize_key(key)
            if (
                normalized_key in shell_security.FORBIDDEN_PRIVATE_KEYS
                or any(tok in normalized_key for tok in _PRIVATE_QUERY_TOKENS)
            ):
                raise SearchSecurityError(
                    "private_value_in_url",
                    f"{key!r} is forbidden in search URLs",
                )
            if key not in ALLOWED_QUERY_KEYS:
                raise SearchInterfaceError(f"unsupported query key {key!r}")
            if key == "scope":
                if value not in SCOPE_BY_NAME:
                    raise SearchInterfaceError(f"unsupported search scope {value!r}")
                scope = value
            elif key == "q":
                q = _assert_url_safe_text("q", value)
            elif key == "limit":
                if not value.isdigit():
                    raise SearchInterfaceError("limit must be an integer")
                parsed_limit = int(value)
                if not MIN_LIMIT <= parsed_limit <= MAX_LIMIT:
                    raise SearchInterfaceError(
                        f"limit must be between {MIN_LIMIT} and {MAX_LIMIT}"
                    )
                limit = parsed_limit
    return SearchQueryState(scope=scope, q=q, limit=limit)


@dataclass(frozen=True)
class ScopeAuthorization:
    """Dataset authorization outcome for a selected search query type."""

    allowed: bool
    scope: str
    plane: Plane
    collections: tuple[str, ...]
    authorized_types: tuple[str, ...]
    excluded_types: tuple[str, ...]
    request_tenant_id: str | None
    denial_code: str | None
    denial_reason: str | None
    aria: dict[str, str]


def _denied_aria(code: str, message: str) -> dict[str, str]:
    base = shell_a11y.announce(STATUS_DENIED, code)
    return {
        **base,
        "aria_atomic": "true",
        "message": message,
    }


def _safe_error(
    *,
    http_status: int | None,
    code: str | None = None,
    reason: str | None = None,
) -> dict[str, Any]:
    if code is not None:
        spec = ERROR_CATALOG.get(code)
        if spec is None:
            raise SearchSecurityError("unknown_error_code", f"{code!r} is not canonical")
        if http_status is not None and spec.http_status != http_status:
            raise SearchSecurityError(
                "ambiguous_error_mapping",
                f"{code} requires {spec.http_status}, got {http_status}",
            )
        return {
            "code": spec.code,
            "http_status": spec.http_status,
            "message": spec.default_message,
            "reason": reason,
            "retryable": spec.retryable,
        }
    default_code = DEFAULT_STATUS_CODE.get(http_status) if http_status is not None else None
    if default_code is not None:
        spec = ERROR_CATALOG[default_code]
        return {
            "code": spec.code,
            "http_status": spec.http_status,
            "message": spec.default_message,
            "reason": reason,
            "retryable": spec.retryable,
        }
    return {
        "code": None,
        "http_status": http_status,
        "message": STATUS_FALLBACK_MESSAGE.get(http_status, GENERIC_MESSAGE),
        "reason": reason,
        "retryable": False,
    }


def _announce_for(status: str, code: str | None = None, message: str | None = None) -> dict[str, str]:
    if status == STATUS_IDLE:
        return {
            "aria_live": "polite",
            "role": "status",
            "message": message or "Enter a search query.",
            "focus": INPUT_ID,
        }
    if status == STATUS_DEBOUNCING:
        return {
            "aria_live": "polite",
            "role": "status",
            "message": message or "Preparing search.",
            "focus": INPUT_ID,
        }
    if status == STATUS_LOADING:
        return {
            "aria_live": "polite",
            "role": "status",
            "message": message or "Searching authorized records.",
            "focus": "status-region",
        }
    if status == STATUS_SLOW:
        return {
            "aria_live": "polite",
            "role": "status",
            "message": message or "Still searching.",
            "focus": "status-region",
        }
    base = shell_a11y.announce(status, code)
    if message:
        return {**base, "message": message}
    return base


def authorize_search_scope(
    *,
    scope: str,
    current_tenant_id: str | None,
    membership: Mapping[str, Any] | None,
    principal_kind: PrincipalKind,
    scopes: frozenset[str] | set[str],
) -> ScopeAuthorization:
    """Authorize a query type and bind it strictly to its permitted plane & collections."""
    spec = SCOPE_BY_NAME.get(scope)
    if spec is None:
        raise SearchInterfaceError(f"unsupported search scope {scope!r}")
    if not isinstance(principal_kind, PrincipalKind):
        raise SearchInterfaceError("principal_kind must be a PrincipalKind")
    effective_scopes = frozenset(scopes)

    def deny(code: str, reason: str) -> ScopeAuthorization:
        msg = ERROR_CATALOG[code].default_message
        return ScopeAuthorization(
            allowed=False,
            scope=scope,
            plane=spec.plane,
            collections=(),
            authorized_types=(),
            excluded_types=spec.allowed_types,
            request_tenant_id=None,
            denial_code=code,
            denial_reason=reason,
            aria=_denied_aria(code, msg),
        )

    if spec.plane is Plane.PRIVATE_USER_DEVICE:
        if current_tenant_id is None:
            return deny("UAD_AUTH_FORBIDDEN", "tenant_context_missing")
        try:
            validated_tenant = validate_tenant_id(current_tenant_id)
        except Exception:
            return deny("UAD_AUTH_TENANT_MISMATCH", "tenant_context_invalid")

        if not isinstance(membership, Mapping):
            return deny("UAD_AUTH_FORBIDDEN", device_access.DENIAL_MISSING)
        status = membership.get("status", "missing")
        if status not in device_access.MEMBERSHIP_STATUSES:
            raise SearchInterfaceError(f"unsupported membership status {status!r}")
        if status == "revoked":
            return deny("UAD_AUTH_FORBIDDEN", device_access.DENIAL_REVOKED)
        if status == "expired":
            return deny("UAD_AUTH_FORBIDDEN", device_access.DENIAL_EXPIRED)
        if status == "missing":
            return deny("UAD_AUTH_FORBIDDEN", device_access.DENIAL_MISSING)
        if membership.get("tenant_id") != validated_tenant:
            return deny("UAD_AUTH_TENANT_MISMATCH", device_access.DENIAL_TENANT)
        if "scopes" in membership:
            member_scopes = membership.get("scopes")
            if not isinstance(member_scopes, (list, set, frozenset)):
                return deny("UAD_AUTH_FORBIDDEN", "missing_scope")
            effective_scopes = effective_scopes & frozenset(member_scopes)

        authorized_types: list[str] = []
        excluded_types: list[str] = []
        first_denial: tuple[str, str] | None = None
        for rtype in spec.allowed_types:
            decision = boundaries.authorize(
                principal_kind=principal_kind,
                scopes=effective_scopes,
                method="GET",
                path=search_query.TYPE_ROUTE[rtype].format(tenant_id=validated_tenant),
                principal_tenant_id=validated_tenant,
                context_tenant_id=validated_tenant,
            )
            if decision.allowed:
                authorized_types.append(rtype)
            else:
                excluded_types.append(rtype)
                if first_denial is None:
                    first_denial = (
                        decision.code or "UAD_AUTH_FORBIDDEN",
                        decision.reason,
                    )

        if not authorized_types:
            code, reason = first_denial or ("UAD_AUTH_FORBIDDEN", "missing_required_scope")
            return deny(code, reason)
        return ScopeAuthorization(
            allowed=True,
            scope=scope,
            plane=spec.plane,
            collections=spec.collections,
            authorized_types=tuple(authorized_types),
            excluded_types=tuple(excluded_types),
            request_tenant_id=validated_tenant,
            denial_code=None,
            denial_reason=None,
            aria=_announce_for(STATUS_READY),
        )

    # Shared catalog plane: tenant context is strictly omitted/None on the backend boundary.
    authorized_types = []
    excluded_types = []
    first_denial = None
    for rtype in spec.allowed_types:
        decision = boundaries.authorize(
            principal_kind=principal_kind,
            scopes=effective_scopes,
            method="GET",
            path=search_query.TYPE_ROUTE[rtype],
            principal_tenant_id=None,
            context_tenant_id=None,
        )
        if decision.allowed:
            authorized_types.append(rtype)
        else:
            excluded_types.append(rtype)
            if first_denial is None:
                first_denial = (
                    decision.code or "UAD_AUTH_FORBIDDEN",
                    decision.reason,
                )

    if not authorized_types:
        code, reason = first_denial or ("UAD_AUTH_FORBIDDEN", "missing_required_scope")
        return deny(code, reason)

    return ScopeAuthorization(
        allowed=True,
        scope=scope,
        plane=spec.plane,
        collections=spec.collections,
        authorized_types=tuple(authorized_types),
        excluded_types=tuple(excluded_types),
        request_tenant_id=None,
        denial_code=None,
        denial_reason=None,
        aria=_announce_for(STATUS_READY),
    )


def project_typed_result(
    raw_hit: Mapping[str, Any],
    *,
    metadata: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Convert an E13-12 search hit into a safe, non-color-only typed UI result."""
    rtype = str(raw_hit["type"])
    spec = RESULT_TYPE_BY_NAME.get(rtype)
    if spec is None:
        raise SearchInterfaceError(f"unsupported result type {rtype!r}")
    if raw_hit.get("plane") != spec.plane.value:
        raise SearchSecurityError(
            "plane_mismatch",
            f"result {rtype!r} does not belong to plane {raw_hit.get('plane')!r}",
        )

    record_id = str(raw_hit["id"])
    meta = dict(metadata) if isinstance(metadata, Mapping) else {}
    selection_handle = meta.get("selection_key") or opaque_result_handle(rtype, record_id)
    route_handle = meta.get("device_selection_key") or selection_handle
    target_route = spec.route_template.format(handle=route_handle)

    confidence_tier = meta.get("confidence_tier", "unknown")
    verification_state = meta.get("verification_state", "unknown")
    if verification_state not in {"verified", "unverified", "unknown"}:
        raise SearchInterfaceError(
            f"unsupported verification_state {verification_state!r}"
        )

    projected = {
        "result_type": rtype,
        "type_label": spec.label,
        "type_icon": spec.icon,
        "plane": spec.plane.value,
        "plane_badge": spec.plane_badge,
        "collection": spec.collection,
        "selection_handle": selection_handle,
        "target_route": target_route,
        "display_name": str(raw_hit["display_name"]),
        "matched_fields": list(raw_hit.get("matched_fields", ())),
        "match": str(raw_hit.get("match", "contains")),
        "score": int(raw_hit.get("score", 0)),
        "confidence_tier": confidence_tier,
        "verification_state": verification_state,
        "unverified": verification_state != "verified",
        "source_label": meta.get("source_label", "Recorded index"),
        "raw_returned": False,
    }
    shell_security.assert_no_private_keys(projected, f"projected_result[{rtype}]")
    return projected


def execute_scoped_search(
    index: search_query.SearchIndex,
    *,
    auth: ScopeAuthorization,
    query: str,
    limit: int = DEFAULT_LIMIT,
    request_id: str,
    metadata_by_id: Mapping[str, Mapping[str, Any]] | None = None,
) -> dict[str, Any]:
    """Execute one authorized scoped search against ``SearchIndex``."""
    if not auth.allowed:
        code = auth.denial_code or "UAD_AUTH_FORBIDDEN"
        return {
            "http_status": ERROR_CATALOG[code].http_status,
            "code": code,
            "reason": auth.denial_reason,
            "results": [],
            "total": 0,
            "truncated": False,
            "ambiguous": False,
            "top_candidates": [],
            "types_searched": [],
            "collections_searched": [],
        }

    # Build RequestContext strictly from the authorized plane (catalog plane -> tenant_id=None).
    context = RequestContext(
        request_id=request_id,
        plane=auth.plane,
        tenant_id=auth.request_tenant_id,
    )

    if isinstance(limit, bool) or not isinstance(limit, int) or not MIN_LIMIT <= limit <= MAX_LIMIT:
        return {
            "http_status": 400,
            "code": "UAD_REQ_INVALID_FORMAT",
            "reason": "invalid_limit",
            "results": [],
            "total": 0,
            "truncated": False,
            "ambiguous": False,
            "top_candidates": [],
            "types_searched": [],
            "collections_searched": [],
        }

    try:
        terms = search_query.parse_query(query, auth.plane)
    except search_query.QueryRejected as exc:
        return {
            "http_status": 400,
            "code": "UAD_REQ_INVALID_FORMAT",
            "reason": exc.reason,
            "results": [],
            "total": 0,
            "truncated": False,
            "ambiguous": False,
            "top_candidates": [],
            "types_searched": [],
            "collections_searched": [],
        }

    scope_spec = SCOPE_BY_NAME[auth.scope]
    asked_types = {t.text for t in terms if t.qualifier == "type"}
    if asked_types - set(scope_spec.allowed_types):
        return {
            "http_status": 400,
            "code": "UAD_REQ_INVALID_FORMAT",
            "reason": "type_not_in_scope",
            "results": [],
            "total": 0,
            "truncated": False,
            "ambiguous": False,
            "top_candidates": [],
            "types_searched": [],
            "collections_searched": [],
        }
    if asked_types - set(auth.authorized_types):
        return {
            "http_status": 403,
            "code": "UAD_AUTH_FORBIDDEN",
            "reason": "type_not_authorized",
            "results": [],
            "total": 0,
            "truncated": False,
            "ambiguous": False,
            "top_candidates": [],
            "types_searched": [],
            "collections_searched": [],
        }

    raw_body = search_query.run_search(
        index,
        auth.plane,
        terms,
        context.tenant_id,
        limit,
        types=auth.authorized_types,
    )

    meta_map = metadata_by_id or {}
    projected_results = [
        project_typed_result(hit, metadata=meta_map.get(hit["id"]))
        for hit in raw_body["results"]
    ]
    handle_by_id = {
        hit["id"]: proj["selection_handle"]
        for hit, proj in zip(raw_body["results"], projected_results)
    }
    type_by_id = {rec["id"]: rec["type"] for rec in index.records[auth.plane]}
    top_candidates = [
        handle_by_id.get(
            cid,
            opaque_result_handle(type_by_id.get(cid, auth.authorized_types[0]), cid),
        )
        for cid in raw_body["top_candidates"]
    ]

    return {
        "http_status": 200,
        "code": None,
        "reason": None,
        "results": projected_results,
        "total": raw_body["total"],
        "truncated": raw_body["truncated"],
        "ambiguous": raw_body["ambiguous"],
        "top_candidates": top_candidates,
        "types_searched": list(auth.authorized_types),
        "collections_searched": list(auth.collections),
    }


@dataclass(frozen=True)
class PendingDebounce:
    """One debounced search waiting for its timer deadline."""

    query_text: str
    scope: str
    limit: int
    scheduled_at_ms: int
    due_at_ms: int


@dataclass
class InFlightRequest:
    """Metadata for an in-flight search request stamped with tenant epoch & sequence."""

    request_seq: int
    tenant_epoch: int
    session_tenant_id: str
    request_tenant_id: str | None
    scope: str
    query_text: str
    limit: int
    started_at_ms: int
    cancelled: bool = False
    cancel_reason: str | None = None
    completed: bool = False


@dataclass(frozen=True)
class HistoryEntry:
    """URL-safe browser history entry (never contains tenant_id or private cursors)."""

    url: str
    scope: str
    q: str
    limit: int
    tenant_epoch: int
    selected_handle: str | None = None


class SearchInterfaceSession:
    """Stateful accessible scoped search controller with tenant-epoch fencing."""

    def __init__(
        self,
        *,
        tenant_id: str,
        membership: Mapping[str, Any] | None,
        principal_kind: PrincipalKind = PrincipalKind.INTERACTIVE_USER,
        scopes: frozenset[str] | set[str] = frozenset({"tenant:read", "catalog:read"}),
        initial_scope: str = DEFAULT_SCOPE,
        debounce_ms: int = DEFAULT_DEBOUNCE_MS,
        slow_threshold_ms: int = SLOW_THRESHOLD_MS,
        limit: int = DEFAULT_LIMIT,
        tenant_directory: Mapping[str, Mapping[str, Any]] | None = None,
    ) -> None:
        if initial_scope not in SCOPE_BY_NAME:
            raise SearchInterfaceError(f"unsupported initial_scope {initial_scope!r}")
        if isinstance(debounce_ms, bool) or not isinstance(debounce_ms, int) or debounce_ms < 0:
            raise SearchInterfaceError("debounce_ms must be an integer >= 0")
        if (
            isinstance(slow_threshold_ms, bool)
            or not isinstance(slow_threshold_ms, int)
            or slow_threshold_ms <= 0
        ):
            raise SearchInterfaceError("slow_threshold_ms must be an integer > 0")
        if isinstance(limit, bool) or not isinstance(limit, int) or not MIN_LIMIT <= limit <= MAX_LIMIT:
            raise SearchInterfaceError(f"limit must be {MIN_LIMIT}..{MAX_LIMIT}")

        self.tenant_id = validate_tenant_id(tenant_id)
        self.membership = dict(membership) if isinstance(membership, Mapping) else None
        self.principal_kind = principal_kind
        self.scopes = frozenset(scopes)
        self.tenant_directory: dict[str, dict[str, Any]] = (
            {k: dict(v) for k, v in tenant_directory.items()}
            if isinstance(tenant_directory, Mapping)
            else {}
        )
        self.scope = initial_scope
        self.query_text = ""
        self.limit = limit
        self.debounce_ms = debounce_ms
        self.slow_threshold_ms = slow_threshold_ms

        self.tenant_epoch = 1
        self.request_seq = 0
        self.status = STATUS_IDLE
        self.error: dict[str, Any] | None = None
        self.pending_debounce: PendingDebounce | None = None
        self.in_flight: dict[int, InFlightRequest] = {}

        self.results: tuple[dict[str, Any], ...] = ()
        self.total = 0
        self.truncated = False
        self.ambiguous = False
        self.top_candidates: tuple[str, ...] = ()
        self.types_searched: tuple[str, ...] = ()
        self.collections_searched: tuple[str, ...] = ()
        self.active_index: int | None = None
        self.selected_result: dict[str, Any] | None = None
        self.popup_open = False

        self._private_cache: dict[str, dict[tuple[str, str, int], dict[str, Any]]] = {}
        self._shared_cache: dict[tuple[str, str, int], dict[str, Any]] = {}

        initial_state = SearchQueryState(scope=self.scope, q="", limit=self.limit)
        self.history: list[HistoryEntry] = [
            HistoryEntry(
                url=initial_state.to_url(),
                scope=self.scope,
                q="",
                limit=self.limit,
                tenant_epoch=self.tenant_epoch,
            )
        ]
        self.history_index = 0
        self.dispatched_requests: list[dict[str, Any]] = []
        self.discarded_responses: list[dict[str, Any]] = []
        self.last_navigation: dict[str, Any] | None = None

        self._sync_initial_auth()

    def _current_auth(self, scope: str | None = None) -> ScopeAuthorization:
        return authorize_search_scope(
            scope=scope or self.scope,
            current_tenant_id=self.tenant_id,
            membership=self.membership,
            principal_kind=self.principal_kind,
            scopes=self.scopes,
        )

    def _sync_initial_auth(self) -> None:
        auth = self._current_auth()
        if not auth.allowed:
            self.status = STATUS_DENIED
            self.error = _safe_error(
                http_status=403,
                code=auth.denial_code or "UAD_AUTH_FORBIDDEN",
                reason=auth.denial_reason,
            )
        else:
            self.status = STATUS_IDLE
            self.error = None

    def _cancel_in_flight(self, reason: str) -> None:
        for req in self.in_flight.values():
            if not req.completed and not req.cancelled:
                req.cancelled = True
                req.cancel_reason = reason

    def _clear_results(self) -> None:
        self.results = ()
        self.total = 0
        self.truncated = False
        self.ambiguous = False
        self.top_candidates = ()
        self.types_searched = ()
        self.collections_searched = ()
        self.active_index = None
        self.selected_result = None
        self.popup_open = False

    def _push_history(self, *, scope: str, q: str, limit: int) -> None:
        state = SearchQueryState(scope=scope, q=q, limit=limit)
        entry = HistoryEntry(
            url=state.to_url(),
            scope=scope,
            q=q,
            limit=limit,
            tenant_epoch=self.tenant_epoch,
        )
        current = self.history[self.history_index]
        if (
            current.url == entry.url
            and current.scope == entry.scope
            and current.q == entry.q
            and current.limit == entry.limit
            and current.tenant_epoch == entry.tenant_epoch
        ):
            return
        del self.history[self.history_index + 1 :]
        self.history.append(entry)
        self.history_index = len(self.history) - 1

    def _dispatch_search(self, *, now_ms: int, push_history: bool = True) -> dict[str, Any] | None:
        auth = self._current_auth()
        self.request_seq += 1
        self._cancel_in_flight("superseded_by_new_request")
        self._clear_results()

        if not auth.allowed:
            self.status = STATUS_DENIED
            self.error = _safe_error(
                http_status=403,
                code=auth.denial_code or "UAD_AUTH_FORBIDDEN",
                reason=auth.denial_reason,
            )
            return None

        try:
            _assert_url_safe_text("q", self.query_text)
        except SearchSecurityError as exc:
            self.status = STATUS_ERROR
            self.error = _safe_error(
                http_status=400,
                code="UAD_REQ_INVALID_FORMAT",
                reason=exc.code,
            )
            return None

        try:
            terms = search_query.parse_query(self.query_text, auth.plane)
        except search_query.QueryRejected as exc:
            self.status = STATUS_ERROR
            self.error = _safe_error(
                http_status=400,
                code="UAD_REQ_INVALID_FORMAT",
                reason=exc.reason,
            )
            return None

        spec = SCOPE_BY_NAME[self.scope]
        asked_types = {t.text for t in terms if t.qualifier == "type"}
        if asked_types - set(spec.allowed_types):
            self.status = STATUS_ERROR
            self.error = _safe_error(
                http_status=400,
                code="UAD_REQ_INVALID_FORMAT",
                reason="type_not_in_scope",
            )
            return None
        if asked_types - set(auth.authorized_types):
            self.status = STATUS_DENIED
            self.error = _safe_error(
                http_status=403,
                code="UAD_AUTH_FORBIDDEN",
                reason="type_not_authorized",
            )
            return None

        if push_history:
            self._push_history(scope=self.scope, q=self.query_text, limit=self.limit)

        req = InFlightRequest(
            request_seq=self.request_seq,
            tenant_epoch=self.tenant_epoch,
            session_tenant_id=self.tenant_id,
            request_tenant_id=auth.request_tenant_id,
            scope=self.scope,
            query_text=self.query_text,
            limit=self.limit,
            started_at_ms=now_ms,
        )
        self.in_flight[req.request_seq] = req
        dispatched = {
            "request_seq": req.request_seq,
            "tenant_epoch": req.tenant_epoch,
            "request_tenant_id": req.request_tenant_id,
            "plane": auth.plane.value,
            "collections": list(auth.collections),
            "authorized_types": list(auth.authorized_types),
            "scope": req.scope,
            "query": req.query_text,
            "limit": req.limit,
            "started_at_ms": now_ms,
        }
        self.dispatched_requests.append(dispatched)
        self.status = STATUS_LOADING
        self.error = None
        return dispatched

    def on_input(self, text: str, *, now_ms: int) -> dict[str, Any]:
        """Handle search input typing with deterministic debounce scheduling."""
        if not isinstance(text, str):
            raise SearchInterfaceError("input text must be a string")
        self.query_text = text
        self.last_navigation = None

        auth = self._current_auth()
        if not auth.allowed:
            self.pending_debounce = None
            self._cancel_in_flight("unauthorized_scope")
            self._clear_results()
            self.status = STATUS_DENIED
            self.error = _safe_error(
                http_status=403,
                code=auth.denial_code or "UAD_AUTH_FORBIDDEN",
                reason=auth.denial_reason,
            )
            return self.document()

        if not text.strip():
            self.pending_debounce = None
            self.request_seq += 1
            self._cancel_in_flight("cleared_input")
            self._clear_results()
            self.error = None
            self.status = STATUS_IDLE
            return self.document()

        self.pending_debounce = PendingDebounce(
            query_text=text,
            scope=self.scope,
            limit=self.limit,
            scheduled_at_ms=now_ms,
            due_at_ms=now_ms + self.debounce_ms,
        )
        self.error = None
        self.status = STATUS_DEBOUNCING
        return self.document()

    def tick(self, now_ms: int) -> dict[str, Any]:
        """Advance debounce and slow-loading timers to ``now_ms``."""
        if self.pending_debounce is not None and now_ms >= self.pending_debounce.due_at_ms:
            pending = self.pending_debounce
            self.pending_debounce = None
            self.query_text = pending.query_text
            self.scope = pending.scope
            self.limit = pending.limit
            self._dispatch_search(now_ms=now_ms, push_history=True)
            return self.document()

        if self.status == STATUS_LOADING:
            active_req = self.in_flight.get(self.request_seq)
            if active_req is not None and not active_req.cancelled and not active_req.completed:
                if now_ms - active_req.started_at_ms >= self.slow_threshold_ms:
                    self.status = STATUS_SLOW
        return self.document()

    def submit(self, *, now_ms: int) -> dict[str, Any]:
        """Submit the current query immediately, cancelling any pending debounce."""
        self.pending_debounce = None
        self.last_navigation = None
        self._dispatch_search(now_ms=now_ms, push_history=True)
        return self.document()

    def set_scope(
        self,
        new_scope: str,
        *,
        now_ms: int,
        auto_search: bool = False,
        push_history: bool = True,
    ) -> dict[str, Any]:
        """Switch the search query type / dataset scope, cancelling prior requests."""
        if new_scope not in SCOPE_BY_NAME:
            raise SearchInterfaceError(f"unsupported search scope {new_scope!r}")
        self.pending_debounce = None
        self.request_seq += 1
        self._cancel_in_flight("scope_changed")
        self._clear_results()
        self.scope = new_scope
        self.last_navigation = {"action": "scope_change", "scope": new_scope}

        auth = self._current_auth()
        if not auth.allowed:
            self.status = STATUS_DENIED
            self.error = _safe_error(
                http_status=403,
                code=auth.denial_code or "UAD_AUTH_FORBIDDEN",
                reason=auth.denial_reason,
            )
            return self.document()

        if auto_search and self.query_text.strip():
            self._dispatch_search(now_ms=now_ms, push_history=push_history)
            return self.document()

        if push_history:
            self._push_history(scope=self.scope, q=self.query_text, limit=self.limit)
        self.status = STATUS_IDLE
        self.error = None
        return self.document()

    def navigate_url(self, path: str, *, now_ms: int = 0) -> dict[str, Any]:
        """Navigate to a URL-safe ``/search?...`` route."""
        state = parse_search_route(path)
        self.query_text = state.q
        self.limit = state.limit
        return self.set_scope(
            state.scope,
            now_ms=now_ms,
            auto_search=bool(state.q.strip()),
            push_history=True,
        )

    def receive_response(
        self,
        response: Mapping[str, Any],
        *,
        now_ms: int = 0,
    ) -> dict[str, Any]:
        """Apply an asynchronous search response only if tenant, epoch, and seq match."""
        resp_seq = response.get("request_seq")
        resp_epoch = response.get("tenant_epoch")
        resp_tenant = response.get("request_tenant_id")
        resp_scope = response.get("scope")

        def record_discard(disposition: str, reason: str) -> dict[str, Any]:
            self.discarded_responses.append(
                {
                    "request_seq": resp_seq,
                    "tenant_epoch": resp_epoch,
                    "scope": resp_scope,
                    "disposition": disposition,
                    "reason": reason,
                    "received_at_ms": now_ms,
                }
            )
            return self.document()

        # 1. Tenant / epoch fence: delayed responses from a prior tenant can NEVER render.
        if resp_epoch != self.tenant_epoch:
            return record_discard("discarded_prior_tenant", "tenant_epoch_mismatch")
        scope_spec = SCOPE_BY_NAME.get(str(resp_scope))
        if scope_spec is None:
            return record_discard("discarded_invalid_scope", "unknown_scope")
        if scope_spec.plane is Plane.PRIVATE_USER_DEVICE and resp_tenant != self.tenant_id:
            return record_discard("discarded_prior_tenant", "tenant_id_mismatch")

        # 2. Monotonic request sequence & scope fence.
        req = self.in_flight.get(resp_seq) if isinstance(resp_seq, int) else None
        if (
            req is None
            or req.cancelled
            or resp_seq != self.request_seq
            or resp_scope != self.scope
        ):
            return record_discard("discarded_stale_request", "superseded_or_cancelled")

        req.completed = True

        # 3. Re-check live authorization at render time (fail closed).
        auth = self._current_auth()
        if not auth.allowed:
            self._clear_results()
            self.status = STATUS_DENIED
            self.error = _safe_error(
                http_status=403,
                code=auth.denial_code or "UAD_AUTH_FORBIDDEN",
                reason=auth.denial_reason,
            )
            return self.document()

        http_status = int(response.get("http_status", 500))
        code = response.get("code")
        reason = response.get("reason")
        if http_status != 200:
            self._clear_results()
            self.status = STATUS_DENIED if http_status in DENIED_HTTP_STATUSES else STATUS_ERROR
            self.error = _safe_error(http_status=http_status, code=code, reason=reason)
            return self.document()

        # 4. Validate dataset & plane integrity of every returned item before rendering.
        raw_results = response.get("results", [])
        if not isinstance(raw_results, list):
            self._clear_results()
            self.status = STATUS_ERROR
            self.error = _safe_error(http_status=500, code="UAD_INTERNAL", reason="malformed_results")
            return self.document()

        validated_results: list[dict[str, Any]] = []
        for item in raw_results:
            if not isinstance(item, Mapping):
                self._clear_results()
                self.status = STATUS_ERROR
                self.error = _safe_error(http_status=500, code="UAD_INTERNAL", reason="malformed_item")
                return self.document()
            if (
                item.get("plane") != auth.plane.value
                or item.get("collection") not in auth.collections
                or item.get("result_type") not in auth.authorized_types
            ):
                self._clear_results()
                self.status = STATUS_DENIED
                self.error = _safe_error(
                    http_status=403,
                    code="UAD_AUTH_FORBIDDEN",
                    reason="dataset_boundary_violation",
                )
                return self.document()
            if "tenant_id" in item and item["tenant_id"] != self.tenant_id:
                self._clear_results()
                self.status = STATUS_DENIED
                self.error = _safe_error(
                    http_status=403,
                    code="UAD_AUTH_TENANT_MISMATCH",
                    reason="cross_tenant_payload_rejected",
                )
                return self.document()
            clean_item = dict(item)
            shell_security.assert_no_private_keys(clean_item, "search_result")
            validated_results.append(clean_item)

        self.results = tuple(validated_results)
        self.total = int(response.get("total", len(validated_results)))
        self.truncated = bool(response.get("truncated", False))
        self.ambiguous = bool(response.get("ambiguous", False))
        self.top_candidates = tuple(response.get("top_candidates", ()))
        self.types_searched = tuple(response.get("types_searched", auth.authorized_types))
        self.collections_searched = tuple(response.get("collections_searched", auth.collections))
        self.active_index = None
        self.selected_result = None
        self.popup_open = bool(self.results)
        self.error = None
        self.status = STATUS_READY if self.results else STATUS_EMPTY

        cache_payload = {
            "results": list(self.results),
            "total": self.total,
            "truncated": self.truncated,
            "ambiguous": self.ambiguous,
            "top_candidates": list(self.top_candidates),
            "types_searched": list(self.types_searched),
            "collections_searched": list(self.collections_searched),
        }
        cache_key = (self.scope, self.query_text, self.limit)
        if auth.plane is Plane.PRIVATE_USER_DEVICE:
            self._private_cache.setdefault(self.tenant_id, {})[cache_key] = cache_payload
        else:
            shell_security.assert_no_private_keys(cache_payload, "shared_search_cache")
            self._shared_cache[cache_key] = cache_payload

        return self.document()

    def swap_tenant(
        self,
        new_tenant_id: str,
        *,
        membership: Mapping[str, Any] | None = None,
        scopes: frozenset[str] | set[str] | None = None,
        principal_kind: PrincipalKind | None = None,
        now_ms: int = 0,
        requery: bool = False,
    ) -> dict[str, Any]:
        """Switch active tenant, purging private cache and fencing all prior-tenant requests."""
        validated_tenant = validate_tenant_id(new_tenant_id)
        self.tenant_epoch += 1
        self.request_seq += 1
        self.pending_debounce = None
        self._cancel_in_flight("tenant_changed")
        self._private_cache.clear()
        self._clear_results()

        self.tenant_id = validated_tenant
        if membership is not None:
            self.membership = dict(membership)
        elif validated_tenant in self.tenant_directory:
            entry = self.tenant_directory[validated_tenant]
            self.membership = dict(entry.get("membership", {})) if entry.get("membership") is not None else None
            if scopes is None and "scopes" in entry:
                scopes = frozenset(entry["scopes"])
            if principal_kind is None and "principal_kind" in entry:
                principal_kind = entry["principal_kind"]
        if scopes is not None:
            self.scopes = frozenset(scopes)
        if principal_kind is not None:
            self.principal_kind = principal_kind

        self.last_navigation = {
            "action": "tenant_change",
            "tenant_epoch": self.tenant_epoch,
        }

        auth = self._current_auth()
        if not auth.allowed:
            self.status = STATUS_DENIED
            self.error = _safe_error(
                http_status=403,
                code=auth.denial_code or "UAD_AUTH_FORBIDDEN",
                reason=auth.denial_reason,
            )
            return self.document()

        if requery and self.query_text.strip():
            self._dispatch_search(now_ms=now_ms, push_history=True)
            return self.document()

        self.status = STATUS_IDLE
        self.error = None
        return self.document()

    def go_back(self, *, now_ms: int = 0) -> dict[str, Any]:
        """Restore the previous URL-safe history entry without leaking prior-tenant data."""
        if self.history_index <= 0:
            self.last_navigation = {
                "action": "back",
                "moved": False,
                "reason": "history_at_start",
            }
            return self.document()

        self.history_index -= 1
        entry = self.history[self.history_index]
        self.pending_debounce = None
        self.request_seq += 1
        self._cancel_in_flight("history_back")
        self._clear_results()

        self.scope = entry.scope
        self.query_text = entry.q
        self.limit = entry.limit

        spec = SCOPE_BY_NAME[entry.scope]
        prior_tenant_history = (
            entry.tenant_epoch != self.tenant_epoch
            and spec.plane is Plane.PRIVATE_USER_DEVICE
        )
        self.last_navigation = {
            "action": "back",
            "moved": True,
            "url": entry.url,
            "prior_tenant_history_rebound": prior_tenant_history,
        }

        auth = self._current_auth()
        if not auth.allowed:
            self.status = STATUS_DENIED
            self.error = _safe_error(
                http_status=403,
                code=auth.denial_code or "UAD_AUTH_FORBIDDEN",
                reason=auth.denial_reason,
            )
            return self.document()

        if not entry.q.strip():
            self.status = STATUS_IDLE
            self.error = None
            return self.document()

        cache_key = (entry.scope, entry.q, entry.limit)
        cached = (
            self._private_cache.get(self.tenant_id, {}).get(cache_key)
            if not prior_tenant_history and spec.plane is Plane.PRIVATE_USER_DEVICE
            else self._shared_cache.get(cache_key)
            if spec.plane is Plane.SHARED_CATALOG
            else None
        )
        if cached is not None:
            self.results = tuple(dict(item) for item in cached["results"])
            self.total = int(cached["total"])
            self.truncated = bool(cached["truncated"])
            self.ambiguous = bool(cached["ambiguous"])
            self.top_candidates = tuple(cached["top_candidates"])
            self.types_searched = tuple(cached["types_searched"])
            self.collections_searched = tuple(cached["collections_searched"])
            self.popup_open = bool(self.results)
            self.error = None
            self.status = STATUS_READY if self.results else STATUS_EMPTY
            if entry.selected_handle:
                for idx, item in enumerate(self.results):
                    if item["selection_handle"] == entry.selected_handle:
                        self.active_index = idx
                        break
            return self.document()

        # No valid cache entry (e.g., private cache purged on tenant change):
        # re-query under the CURRENT tenant_epoch & request_seq.
        self._dispatch_search(now_ms=now_ms, push_history=False)
        return self.document()

    def _activate_option(self, idx: int) -> None:
        chosen = self.results[idx]
        self.selected_result = {
            "selection_handle": chosen["selection_handle"],
            "target_route": chosen["target_route"],
            "result_type": chosen["result_type"],
            "type_label": chosen["type_label"],
            "plane": chosen["plane"],
            "collection": chosen["collection"],
            "display_name": chosen["display_name"],
        }
        self.history[self.history_index] = replace(
            self.history[self.history_index],
            selected_handle=chosen["selection_handle"],
        )
        self.popup_open = False
        self.last_navigation = {
            "action": "select_result",
            "selection_handle": chosen["selection_handle"],
            "target_route": chosen["target_route"],
            "result_type": chosen["result_type"],
        }

    def handle_key(self, key: str, *, now_ms: int = 0) -> dict[str, Any]:
        """Handle WAI-ARIA 1.2 combobox/listbox keyboard navigation and selection."""
        if key not in KEYBOARD:
            raise SearchInterfaceError(f"unsupported keyboard key {key!r}")
        count = len(self.results)

        if key == "ArrowDown":
            if count > 0:
                self.popup_open = True
                self.active_index = 0 if self.active_index is None else min(self.active_index + 1, count - 1)
        elif key == "ArrowUp":
            if count > 0 and self.active_index is not None:
                self.active_index = None if self.active_index == 0 else self.active_index - 1
        elif key == "Home":
            if count > 0:
                self.popup_open = True
                self.active_index = 0
        elif key == "End":
            if count > 0:
                self.popup_open = True
                self.active_index = count - 1
        elif key == "Enter":
            if self.active_index is not None and 0 <= self.active_index < count:
                self._activate_option(self.active_index)
            else:
                return self.submit(now_ms=now_ms)
        elif key == "Space":
            if self.active_index is not None and 0 <= self.active_index < count:
                self._activate_option(self.active_index)
        elif key == "Escape":
            self.pending_debounce = None
            self.active_index = None
            self.popup_open = False
            if self.status == STATUS_DEBOUNCING:
                self.status = STATUS_READY if self.results else STATUS_IDLE
        elif key in {"Tab", "Shift+Tab"}:
            self.active_index = None
            self.popup_open = False

        return self.document()

    def _announcement(self) -> dict[str, str]:
        if self.selected_result is not None and self.last_navigation and self.last_navigation.get("action") == "select_result":
            return _announce_for(
                STATUS_READY,
                message=(
                    f"Selected {self.selected_result['type_label']}: "
                    f"{self.selected_result['display_name']}."
                ),
            )
        if self.status == STATUS_READY:
            suffix = " Results are ambiguous across multiple matches." if self.ambiguous else ""
            return _announce_for(
                STATUS_READY,
                message=f"{len(self.results)} typed results available.{suffix}",
            )
        if self.status == STATUS_EMPTY:
            return _announce_for(STATUS_EMPTY, message="No matching records found.")
        code = self.error["code"] if self.error else None
        return _announce_for(self.status, code)

    def document(self) -> dict[str, Any]:
        """Render the complete accessible search interface document."""
        auth = self._current_auth()
        spec = SCOPE_BY_NAME[self.scope]
        query_state = SearchQueryState(scope=self.scope, q=self.query_text, limit=self.limit)
        announcement = self._announcement()
        aria_busy = self.status in BUSY_STATUSES
        active_descendant = (
            f"search-result-option-{self.active_index}"
            if self.active_index is not None and 0 <= self.active_index < len(self.results)
            else None
        )
        expanded = bool(self.popup_open and self.results and self.status == STATUS_READY)

        scope_options = []
        for s in SCOPE_SPECS:
            s_auth = self._current_auth(s.scope)
            scope_options.append(
                {
                    "scope": s.scope,
                    "label": s.label,
                    "plane": s.plane.value,
                    "plane_badge": s.plane_badge,
                    "collections": list(s.collections),
                    "authorized": s_auth.allowed,
                    "selected": s.scope == self.scope,
                    "aria_checked": s.scope == self.scope,
                }
            )

        listbox_options = [
            {
                "id": f"search-result-option-{idx}",
                "role": "option",
                "index": idx,
                "aria_selected": idx == self.active_index,
                "aria_posinset": idx + 1,
                "aria_setsize": len(self.results),
                **item,
            }
            for idx, item in enumerate(self.results)
        ]

        content = {
            "state": self.status,
            "scope": self.scope,
            "scope_label": spec.label,
            "plane": spec.plane.value,
            "plane_badge": spec.plane_badge,
            "collections_searched": list(self.collections_searched) if auth.allowed else [],
            "types_searched": list(self.types_searched) if auth.allowed else [],
            "results": list(self.results) if auth.allowed else [],
            "total": self.total if auth.allowed else 0,
            "truncated": self.truncated if auth.allowed else False,
            "ambiguous": self.ambiguous if auth.allowed else False,
            "top_candidates": list(self.top_candidates) if auth.allowed else [],
            "selected": self.selected_result,
            "history": {
                "can_go_back": self.history_index > 0,
                "can_go_forward": self.history_index < len(self.history) - 1,
                "depth": len(self.history),
                "current_url": self.history[self.history_index].url,
            },
            "error": self.error,
        }
        shell_security.assert_no_private_keys(content, "search_interface_content")

        return {
            "contract_version": CONTRACT_VERSION,
            "session_state": {
                "tenant_epoch": self.tenant_epoch,
                "request_seq": self.request_seq,
                "pending_debounce": self.pending_debounce is not None,
                "private_cache_tenants": sorted(self._private_cache),
                "shared_cache_count": len(self._shared_cache),
            },
            "route": {
                "path": SEARCH_PATH,
                "query": query_state.to_query(),
                "url": query_state.to_url(),
                "url_safe": True,
            },
            "access": {
                "status": device_access.ACCESS_AUTHORIZED if auth.allowed else device_access.ACCESS_DENIED,
                "code": auth.denial_code,
                "reason": auth.denial_reason,
                "authorized_types": list(auth.authorized_types),
                "excluded_types": list(auth.excluded_types),
                "aria": auth.aria,
            },
            "page": {
                "title": PAGE_TITLE,
                "heading": {"level": 1, "id": PAGE_HEADING_ID, "text": PAGE_TITLE},
                "main_landmark": MAIN_LANDMARK,
                "landmarks": [dict(landmark) for landmark in shell_a11y.LANDMARKS],
                "skip_link": dict(shell_a11y.SKIP_LINK),
            },
            "capabilities": {
                "read_only": True,
                "passive_only": True,
                "compute_opt_in_required": True,
                "raw_export_allowed": False,
                "actions": [],
            },
            "live_regions": [dict(region) for region in shell_a11y.LIVE_REGIONS],
            "boundary": {
                "status": self.status,
                "code": self.error["code"] if self.error else None,
                "retryable": self.error["retryable"] if self.error else False,
                "aria_busy": aria_busy,
                "aria": {**announcement, "aria_atomic": True},
            },
            "search_controls": {
                "scope_selector": {
                    "role": "radiogroup",
                    "aria_label": "Search dataset scope",
                    "options": scope_options,
                },
                "combobox": {
                    "id": INPUT_ID,
                    "role": "combobox",
                    "aria_label": "Search assets and catalogs",
                    "aria_controls": LISTBOX_ID,
                    "aria_autocomplete": "list",
                    "aria_expanded": expanded,
                    "aria_activedescendant": active_descendant,
                    "aria_busy": aria_busy,
                    "value": self.query_text,
                    "debounce_ms": self.debounce_ms,
                },
                "listbox": {
                    "id": LISTBOX_ID,
                    "role": "listbox",
                    "aria_label": "Typed search results",
                    "options": listbox_options if auth.allowed else [],
                },
            },
            "content": content,
            "headings": [
                {"level": 1, "id": PAGE_HEADING_ID, "text": PAGE_TITLE},
                {"level": 2, "id": "search-scope-heading", "text": "Query scope"},
                {"level": 2, "id": "search-results-heading", "text": "Typed results"},
            ],
            "wcag": {
                "heading_levels": [1, 2],
                "combobox_role": "combobox",
                "listbox_role": "listbox",
                "option_role": "option",
                "regions_labeled": True,
                "live_regions_present": True,
                "status_text_not_color_only": True,
                "focus_trapped": False,
                "keyboard": list(KEYBOARD),
                "target_size_px": shell_a11y.TARGET_SIZE_PX,
                "breakpoints_px": dict(shell_a11y.BREAKPOINTS_PX),
                "criteria": list(shell_a11y.WCAG_CRITERIA),
            },
        }


def load_fixture(path: str | Path) -> dict[str, Any]:
    """Read and validate the synthetic E15-13 search interface fixture."""
    source = Path(path)
    try:
        document = json.loads(source.read_text(encoding="utf-8"))
    except OSError as exc:
        raise SearchInterfaceError(f"{source}: cannot read fixture: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise SearchInterfaceError(f"{source}: invalid JSON: {exc}") from exc
    if not isinstance(document, dict) or document.get("synthetic") is not True:
        raise SearchInterfaceError("fixture must be a synthetic object")
    for required in (
        "tenants",
        "catalog_records",
        "inventory_records",
        "metadata_by_id",
        "scope_cases",
        "delayed_tenant_cases",
        "debounce_cases",
        "back_button_cases",
        "keyboard_cases",
        "boundary_cases",
        "url_cases",
    ):
        if required not in document:
            raise SearchInterfaceError(f"fixture is missing {required!r}")
    for group in (
        "scope_cases",
        "delayed_tenant_cases",
        "debounce_cases",
        "back_button_cases",
        "keyboard_cases",
        "boundary_cases",
        "url_cases",
    ):
        entries = document[group]
        if not isinstance(entries, list) or not entries:
            raise SearchInterfaceError(f"fixture.{group} must be a non-empty list")
        ids = [item.get("id") for item in entries]
        if len(set(ids)) != len(ids) or not all(isinstance(i, str) and i for i in ids):
            raise SearchInterfaceError(f"fixture.{group} ids must be unique non-empty strings")
    return document


def render_scope_table() -> str:
    """Render the query-type scope-to-dataset matrix as Markdown."""
    lines = [
        "| scope | plane | collections | allowed types | required scope |",
        "|---|---|---|---|---|",
    ]
    for spec in SCOPE_SPECS:
        cols = ", ".join(f"`{c}`" for c in spec.collections)
        types = ", ".join(f"`{t}`" for t in spec.allowed_types)
        lines.append(
            f"| `{spec.scope}` | {spec.plane.value} | {cols} | {types} | `{spec.required_scope}` |"
        )
    return "\n".join(lines)


def render_result_type_table() -> str:
    """Render the typed result projections as Markdown."""
    lines = [
        "| result type | label | plane | collection | target route |",
        "|---|---|---|---|---|",
    ]
    for spec in RESULT_TYPE_SPECS:
        lines.append(
            f"| `{spec.result_type}` | {spec.label} | {spec.plane.value} | `{spec.collection}` | `{spec.route_template}` |"
        )
    return "\n".join(lines)


def render_boundary_table() -> str:
    """Render the search interface pending/error boundary states as Markdown."""
    rows = [
        ("idle", "blank input / initial load", "idle", "polite", False),
        ("debouncing", "typing within 250 ms window", "debouncing", "polite", False),
        ("loading", "dispatched, elapsed_ms=300", "loading", "polite", True),
        ("slow", "dispatched, elapsed_ms=1500", "slow", "polite", True),
        ("ready", "http_status=200, result_count=2", "ready", "polite", False),
        ("empty", "http_status=200, result_count=0", "empty", "polite", False),
        ("denied-403", "http_status=403, code=UAD_AUTH_FORBIDDEN", "denied", "assertive", False),
        ("error-400", "http_status=400, code=UAD_REQ_INVALID_FORMAT", "error", "assertive", False),
        ("error-503", "http_status=503, code=UAD_DEPENDENCY_UNAVAILABLE", "error", "assertive", False),
    ]
    lines = [
        "| state | trigger | boundary | politeness | aria_busy |",
        "|---|---|---|---|---|",
    ]
    for name, trigger, boundary, politeness, busy in rows:
        lines.append(f"| `{name}` | {trigger} | {boundary} | {politeness} | {busy} |")
    return "\n".join(lines)


def render_case_table(fixture: Mapping[str, Any]) -> str:
    """Render a summary table of all synthetic fixture cases as Markdown."""
    lines = ["| group | case | expected outcome |", "|---|---|---|"]
    for group in (
        "scope_cases",
        "delayed_tenant_cases",
        "debounce_cases",
        "back_button_cases",
        "keyboard_cases",
        "boundary_cases",
        "url_cases",
    ):
        for case in fixture[group]:
            lines.append(
                f"| `{group}` | `{case['id']}` | {case.get('highlights', '-')} |"
            )
    return "\n".join(lines)
