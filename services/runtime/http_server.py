"""Unified stdlib HTTP router and runtime API server for Universal Asset Discovery.

Provides:
- Pure testable ``ApiRuntimeApp.dispatch(method, path, headers, body) -> HttpResponse``
- ``ThreadingHTTPServer`` wrapper (``serve_api`` / ``ApiHttpHandler``)
- Operational probes: ``GET /healthz``, ``GET /readyz``, ``GET /api/v1/meta``
- All 8 ``ROUTE_RULES`` templates + OpenAPI catalog subpaths:
  - ``/api/v1/hardware/catalog`` + ``/products``, ``/products/{id}``,
    ``/revisions``, ``/revisions/{id}``, ``/identifiers``
  - ``/api/v1/software/catalog`` + ``/products``, ``/products/{id}``,
    ``/releases``, ``/releases/{id}``, ``/packages``, ``/licenses``
  - ``/api/v1/tenants/{tenant_id}/{devices,observations,installations,consents,exports,deletions}``
- ``POST /v1/observations:batch`` delegated to ``ObservationsEndpoint``

Enforces ``RequestContext.from_headers``, ``OidcJwtVerifier``,
``AuthorizationPolicyEngine``, ``BudgetLimiter``, ``TenantScope``, and RFC 9457
``application/problem+json`` ``ProblemDocument`` error responses.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import math
import os
from pathlib import Path
import secrets
from typing import Any, Protocol
from urllib.parse import parse_qsl
import uuid

from services.api.architecture.contracts import (
    ERROR_CATALOG,
    PROBLEM_MEDIA_TYPE,
    ROUTE_RULES,
    ContractValidationError,
    CursorPosition,
    Page,
    Plane,
    PrincipalKind,
    RequestContext,
    build_problem_document,
    decode_cursor,
    encode_cursor,
    match_route,
    new_request_id,
    validate_correlation_id,
    validate_problem_document,
    validate_request_id,
    validate_tenant_id,
    validate_traceparent,
)
from services.api.auth.identity.models import (
    ApiPrincipal,
    CollectorServicePrincipal,
    IdentityResolutionError,
)
from services.api.auth.policy import (
    AuthorizationPolicyEngine,
    PolicyDenied,
)
from services.api.catalog.hardware import hardware_catalog_api as hw_catalog
from services.api.catalog.software import software_catalog_api as sw_catalog
from services.api.isolation.tenant.tenant_scope import (
    ScopeError,
    TenantScope,
    assert_client_tenant_matches,
)
from services.api.limits.budgets import limits_budgets
from services.ingest.http.observations import observations_endpoint as obs_http

from .oidc_jwks import OidcJwtVerifier

ROOT = Path(__file__).resolve().parents[2]
_HTTP_METHODS = frozenset({"GET", "POST", "PUT", "PATCH", "DELETE"})
_TENANT_HEADER = "x-tenant-id"
_DEVICE_HEADER = "x-device-id"
_TENANT_QUERY_KEYS = frozenset({"tenant_id", "tenant", "tenant_uuid"})
_DEFAULT_LIMIT = 50
_MAX_LIMIT = 200
_MIN_JSON_LIMIT_BYTES = 1_048_576
_REQUEST_TIMEOUT_ENV = "UAD_API_REQUEST_TIMEOUT_SECONDS"
DEFAULT_REQUEST_TIMEOUT_SECONDS = 30.0


@dataclass(frozen=True)
class HttpResponse:
    """In-process HTTP response tuple returned by ``dispatch``."""

    status: int
    headers: dict[str, str]
    body: bytes

    def json(self) -> Any:
        return json.loads(self.body.decode("utf-8"))


class TenantResourceBackend(Protocol):
    """Pluggable tenant-plane backend (in-memory contract store or pg repo)."""

    def list_resource(
        self,
        *,
        resource: str,
        tenant_id: str,
        cursor: str | None,
        limit: int,
        cursor_secret: bytes,
        now_ts: int,
    ) -> dict[str, Any]: ...

    def create_resource(
        self,
        *,
        resource: str,
        tenant_id: str,
        principal: ApiPrincipal,
        payload: dict[str, Any],
        now_iso: str,
    ) -> tuple[int, dict[str, Any]]: ...


class InMemoryTenantStore:
    """Deterministic in-memory private-plane store with signed cursor pagination."""

    _RESOURCES = frozenset(
        {"devices", "observations", "installations", "consents", "exports", "deletions"}
    )

    def __init__(self) -> None:
        self._records: dict[str, dict[str, list[dict[str, Any]]]] = {
            res: {} for res in self._RESOURCES
        }

    def seed(self, resource: str, tenant_id: str, record: Mapping[str, Any]) -> None:
        if resource not in self._RESOURCES:
            raise ValueError(f"unsupported resource {resource!r}")
        item = dict(record)
        item["tenant_id"] = tenant_id
        self._records[resource].setdefault(tenant_id, []).append(item)

    def list_resource(
        self,
        *,
        resource: str,
        tenant_id: str,
        cursor: str | None,
        limit: int,
        cursor_secret: bytes,
        now_ts: int,
    ) -> dict[str, Any]:
        if resource not in self._RESOURCES:
            raise KeyError(resource)
        all_items = [
            dict(item)
            for item in self._records[resource].get(tenant_id, [])
            if item.get("tenant_id") == tenant_id
        ]
        all_items.sort(key=lambda item: str(item.get("id", "")))

        start = 0
        if cursor is not None:
            pos = decode_cursor(
                cursor,
                cursor_secret,
                resource=resource,
                tenant_id=tenant_id,
                now=now_ts,
            )
            ids = [str(item.get("id", "")) for item in all_items]
            if pos.last_key not in ids:
                raise ContractValidationError(
                    "UAD_REQ_INVALID_CURSOR", "cursor position no longer exists."
                )
            start = ids.index(pos.last_key) + 1

        page_items = all_items[start : start + limit]
        next_cursor = None
        if page_items and start + limit < len(all_items):
            next_cursor = encode_cursor(
                CursorPosition(
                    resource=resource,
                    tenant_id=tenant_id,
                    last_key=str(page_items[-1]["id"]),
                    direction="next",
                    issued_at=now_ts,
                ),
                cursor_secret,
            )
        return Page(
            cursor=cursor,
            next_cursor=next_cursor,
            items=tuple(page_items),
        ).to_dict()

    def create_resource(
        self,
        *,
        resource: str,
        tenant_id: str,
        principal: ApiPrincipal,
        payload: dict[str, Any],
        now_iso: str,
    ) -> tuple[int, dict[str, Any]]:
        if resource not in self._RESOURCES:
            raise KeyError(resource)
        record = dict(payload)
        record["tenant_id"] = tenant_id
        record.setdefault("id", str(uuid.uuid4()))
        record.setdefault("created_at", now_iso)
        record.setdefault("created_by", principal.principal_id)
        if resource in {"observations", "installations"} and isinstance(
            principal, CollectorServicePrincipal
        ):
            record["device_id"] = principal.device_id
        if resource == "consents":
            purpose = record.get("purpose")
            if purpose not in {"passive_discovery", "compute_participation"}:
                raise ContractValidationError(
                    "UAD_REQ_INVALID_FORMAT",
                    "consent purpose must be passive_discovery or compute_participation.",
                )
            if record.get("bundled") is True:
                raise ContractValidationError(
                    "UAD_PASSIVE_POLICY_VIOLATION",
                    "bundled consent grants are forbidden.",
                )
        self._records[resource].setdefault(tenant_id, []).append(record)
        return 201, record


class InMemoryObservationSink:
    """In-memory sink matching ``ObservationsEndpoint`` sink protocol."""

    def __init__(self) -> None:
        self.rows: list[tuple[Any, ...]] = []
        self._digests: dict[str, str] = {}

    def stored_digests(self, keys: set[str]) -> dict[str, str]:
        return {k: self._digests[k] for k in keys if k in self._digests}

    def persist(self, rows: list[tuple[Any, ...]]) -> None:
        for row in rows:
            self.rows.append(row)
            # idempotency_key is index 4, content_digest is index 5
            self._digests[str(row[4])] = str(row[5])

    def count(self) -> int:
        return len(self.rows)


def _load_default_hw_store() -> hw_catalog.HardwareCatalogStore:
    fixture_path = ROOT / "services/api/catalog/hardware/fixtures.json"
    if fixture_path.is_file():
        data = json.loads(fixture_path.read_text(encoding="utf-8"))
        return hw_catalog.HardwareCatalogStore(data["catalog"])
    return hw_catalog.HardwareCatalogStore(
        {"vendors": [], "products": [], "revisions": [], "identifiers": [], "aliases": [], "specifications": []}
    )


def _load_default_sw_store() -> sw_catalog.SoftwareCatalogStore:
    fixture_path = ROOT / "services/api/catalog/software/fixtures.json"
    if fixture_path.is_file():
        data = json.loads(fixture_path.read_text(encoding="utf-8"))
        return sw_catalog.SoftwareCatalogStore(data["catalog"])
    return sw_catalog.SoftwareCatalogStore(
        {
            "publishers": [],
            "products": [],
            "editions": [],
            "releases": [],
            "packages": [],
            "license_claims": [],
        }
    )


def _normalize_headers(headers: Mapping[str, str] | None) -> dict[str, str]:
    if not headers:
        return {}
    return {str(k).lower(): str(v) for k, v in headers.items()}


def _normalize_path(path: str) -> tuple[str, str]:
    if not isinstance(path, str) or not path.startswith("/"):
        raise ContractValidationError(
            "UAD_REQ_INVALID_FORMAT", "path must be an absolute path."
        )
    if "://" in path or "#" in path or any(ch.isspace() for ch in path):
        raise ContractValidationError("UAD_REQ_INVALID_FORMAT", "path is malformed.")
    raw_path, _, query = path.partition("?")
    if any(seg in {".", ".."} for seg in raw_path.split("/")):
        raise ContractValidationError(
            "UAD_REQ_INVALID_FORMAT", "path traversal is not allowed."
        )
    return (raw_path.rstrip("/") or "/"), query


class ApiRuntimeApp:
    """Unified pure-Python API router enforcing auth, policy, tenant scope, and budgets."""

    def __init__(
        self,
        *,
        verifier: OidcJwtVerifier,
        policy_engine: AuthorizationPolicyEngine,
        budget_limiter: limits_budgets.BudgetLimiter | None = None,
        tenant_backend: TenantResourceBackend | None = None,
        hardware_catalog_store: hw_catalog.HardwareCatalogStore | None = None,
        software_catalog_store: sw_catalog.SoftwareCatalogStore | None = None,
        observations_endpoint: obs_http.ObservationsEndpoint | None = None,
        cursor_secret: bytes | None = None,
        clock: Callable[[], datetime] | None = None,
        readiness_check: Callable[[], bool] | None = None,
    ) -> None:
        self.verifier = verifier
        self.policy_engine = policy_engine
        self.budget_limiter = budget_limiter or limits_budgets.BudgetLimiter()
        self.tenant_backend: TenantResourceBackend = (
            tenant_backend if tenant_backend is not None else InMemoryTenantStore()
        )
        self.hardware_catalog_store = (
            hardware_catalog_store
            if hardware_catalog_store is not None
            else _load_default_hw_store()
        )
        self.software_catalog_store = (
            software_catalog_store
            if software_catalog_store is not None
            else _load_default_sw_store()
        )
        self.clock = clock or (lambda: datetime.now(timezone.utc))
        self.cursor_secret = cursor_secret or secrets.token_bytes(32)
        self.readiness_check = readiness_check or (lambda: True)
        self.observations_endpoint = observations_endpoint or obs_http.ObservationsEndpoint(
            resolver=self.verifier,
            sink=InMemoryObservationSink(),
            clock=self.clock,
        )

    def dispatch(
        self,
        method: str,
        path: str,
        headers: Mapping[str, str] | None = None,
        body: bytes = b"",
    ) -> HttpResponse:
        """Dispatch an HTTP request in-process without sockets."""
        norm_headers = _normalize_headers(headers)
        upper_method = (method or "").upper()

        # Operational routes (/healthz, /readyz, /api/v1/meta)
        try:
            norm_path, query = _normalize_path(path)
        except ContractValidationError as exc:
            req_id = self._safe_request_id_or_fallback(norm_headers)
            return self._problem(req_id, exc.code, instance=None)

        if norm_path in {"/healthz", "/readyz", "/api/v1/meta"}:
            return self._handle_operational(upper_method, norm_path, norm_headers)

        # Validate X-Request-Id (and optional correlation/trace headers)
        req_id, ctx_err = self._extract_request_headers(norm_headers)
        if ctx_err is not None:
            return self._problem(req_id, ctx_err, instance=norm_path)

        # POST /v1/observations:batch
        if norm_path == obs_http.ROUTE:
            return self._handle_observations_batch(
                upper_method, norm_headers, body, req_id, norm_path
            )

        # Shared catalog plane routes (including OpenAPI subpaths)
        if norm_path == hw_catalog.BASE_PATH or norm_path.startswith(
            hw_catalog.BASE_PATH + "/"
        ):
            return self._handle_catalog(
                "hardware", upper_method, norm_path, query, norm_headers, req_id
            )
        if norm_path == sw_catalog.BASE_PATH or norm_path.startswith(
            sw_catalog.BASE_PATH + "/"
        ):
            return self._handle_catalog(
                "software", upper_method, norm_path, query, norm_headers, req_id
            )

        # Standard ROUTE_RULES (private tenant routes & any unknown routes)
        return self._handle_route_rule(
            upper_method, norm_path, query, norm_headers, body, req_id
        )

    def invalid_framing(self, headers: Mapping[str, str] | None) -> HttpResponse:
        """400 for a request whose HTTP framing cannot be read (for example a bad Content-Length)."""
        norm_headers = _normalize_headers(headers)
        req_id = self._safe_request_id_or_fallback(norm_headers)
        return self._problem(req_id, "UAD_REQ_INVALID_FORMAT", norm_headers=norm_headers)

    def _safe_request_id_or_fallback(self, norm_headers: Mapping[str, str]) -> str:
        raw = norm_headers.get("x-request-id")
        try:
            return validate_request_id(raw)
        except ContractValidationError:
            return new_request_id()

    def _extract_request_headers(
        self, norm_headers: Mapping[str, str]
    ) -> tuple[str, str | None]:
        raw_id = norm_headers.get("x-request-id")
        try:
            req_id = validate_request_id(raw_id)
        except ContractValidationError as exc:
            return new_request_id(), exc.code

        corr = norm_headers.get("x-correlation-id")
        if corr is not None:
            try:
                validate_correlation_id(corr)
            except ContractValidationError as exc:
                return req_id, exc.code

        tp = norm_headers.get("traceparent")
        if tp is not None:
            try:
                validate_traceparent(tp)
            except ContractValidationError as exc:
                return req_id, exc.code

        return req_id, None

    def _echo_headers(
        self, req_id: str, norm_headers: Mapping[str, str], content_type: str
    ) -> dict[str, str]:
        out = {
            "X-Request-Id": req_id,
            "Content-Type": content_type,
            "Cache-Control": "no-store",
        }
        corr = norm_headers.get("x-correlation-id")
        if corr:
            out["X-Correlation-Id"] = corr
        return out

    def _json(
        self,
        status: int,
        payload: Mapping[str, Any],
        req_id: str,
        norm_headers: Mapping[str, str],
        extra_headers: Mapping[str, str] | None = None,
    ) -> HttpResponse:
        raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        headers = self._echo_headers(req_id, norm_headers, "application/json")
        headers["Content-Length"] = str(len(raw))
        if extra_headers:
            headers.update(extra_headers)
        return HttpResponse(status=status, headers=headers, body=raw)

    def _problem(
        self,
        req_id: str,
        code: str,
        *,
        instance: str | None = None,
        details: dict[str, Any] | None = None,
        norm_headers: Mapping[str, str] | None = None,
        extra_headers: Mapping[str, str] | None = None,
    ) -> HttpResponse:
        doc = validate_problem_document(
            build_problem_document(
                request_id=req_id,
                code=code,
                details=details or {},
                instance=instance,
            )
        ).to_dict()
        raw = json.dumps(doc, sort_keys=True, separators=(",", ":")).encode("utf-8")
        headers = self._echo_headers(req_id, norm_headers or {}, PROBLEM_MEDIA_TYPE)
        headers["Content-Length"] = str(len(raw))
        if extra_headers:
            headers.update(extra_headers)
        return HttpResponse(status=doc["status"], headers=headers, body=raw)

    def _handle_operational(
        self, method: str, norm_path: str, norm_headers: Mapping[str, str]
    ) -> HttpResponse:
        raw_id = norm_headers.get("x-request-id")
        if raw_id is not None:
            try:
                req_id = validate_request_id(raw_id)
            except ContractValidationError as exc:
                return self._problem(
                    new_request_id(),
                    exc.code,
                    instance=norm_path,
                    norm_headers=norm_headers,
                )
        else:
            req_id = new_request_id()

        if method != "GET":
            return self._problem(
                req_id,
                "UAD_AUTH_FORBIDDEN",
                instance=norm_path,
                norm_headers=norm_headers,
            )
        if norm_path == "/healthz":
            return self._json(200, {"status": "ok"}, req_id, norm_headers)
        if norm_path == "/readyz":
            try:
                ready = bool(self.readiness_check())
            except Exception:
                ready = False
            if not ready:
                return self._problem(
                    req_id,
                    "UAD_DEPENDENCY_UNAVAILABLE",
                    instance=norm_path,
                    norm_headers=norm_headers,
                )
            return self._json(200, {"status": "ready"}, req_id, norm_headers)
        return self._json(
            200,
            {
                "service": "uad-api",
                "api_version": "1.0.0",
                "planes": [p.value for p in Plane],
                "routes": [rule.template for rule in ROUTE_RULES] + [obs_http.ROUTE],
            },
            req_id,
            norm_headers,
        )

    def _authenticate(
        self, norm_headers: Mapping[str, str], now: datetime
    ) -> ApiPrincipal:
        auth = norm_headers.get("authorization", "")
        token = auth[7:] if auth.startswith("Bearer ") else None
        return self.verifier.resolve(token, now=now)

    def _check_budget(
        self,
        *,
        principal: ApiPrincipal,
        tenant: str,
        method: str,
        plane: Plane,
        is_ingest: bool,
        now_ts: float,
        norm_headers: Mapping[str, str],
    ) -> dict[str, Any]:
        if plane is Plane.SHARED_CATALOG:
            op_class = "catalog_read"
        elif is_ingest:
            op_class = "ingestion"
        else:
            op_class = "catalog_read" if method == "GET" else "ingestion"
        return self.budget_limiter.check(
            principal=principal.principal_id,
            tenant=tenant,
            operation_class=op_class,
            now=now_ts,
            headers=dict(norm_headers),
        )

    def _rate_limited_response(
        self,
        req_id: str,
        norm_path: str,
        norm_headers: Mapping[str, str],
        budget: Mapping[str, Any],
    ) -> HttpResponse:
        retry_after = float(budget.get("retry_after_seconds") or 1.0)
        retry_header = str(max(1, math.ceil(retry_after)))
        return self._problem(
            req_id,
            "UAD_RATE_LIMITED",
            instance=norm_path,
            details={"retry_after_seconds": round(retry_after, 3)},
            norm_headers=norm_headers,
            extra_headers={"Retry-After": retry_header},
        )

    def _handle_catalog(
        self,
        kind: str,
        method: str,
        norm_path: str,
        query: str,
        norm_headers: Mapping[str, str],
        req_id: str,
    ) -> HttpResponse:
        now = self.clock()
        base_path = hw_catalog.BASE_PATH if kind == "hardware" else sw_catalog.BASE_PATH

        # Reject any tenant context on the shared catalog plane (headers or query)
        if _TENANT_HEADER in norm_headers:
            return self._problem(
                req_id,
                "UAD_AUTH_TENANT_MISMATCH",
                instance=norm_path,
                norm_headers=norm_headers,
            )
        for qkey, _ in parse_qsl(query, keep_blank_values=True):
            if qkey.lower() in _TENANT_QUERY_KEYS:
                return self._problem(
                    req_id,
                    "UAD_AUTH_TENANT_MISMATCH",
                    instance=norm_path,
                    norm_headers=norm_headers,
                )

        if method not in _HTTP_METHODS:
            return self._problem(
                req_id,
                "UAD_REQ_INVALID_FORMAT",
                instance=norm_path,
                norm_headers=norm_headers,
            )

        try:
            ctx = RequestContext.from_headers(
                norm_headers, plane=Plane.SHARED_CATALOG, tenant_id=None
            )
        except ContractValidationError as exc:
            return self._problem(
                req_id, exc.code, instance=norm_path, norm_headers=norm_headers
            )

        try:
            principal = self._authenticate(norm_headers, now)
        except IdentityResolutionError as exc:
            return self._problem(
                req_id, exc.error_code, instance=norm_path, norm_headers=norm_headers
            )

        try:
            self.policy_engine.authorize_endpoint(
                principal=principal,
                method=method,
                path=base_path,
                context_tenant_id=None,
            )
        except PolicyDenied as exc:
            return self._problem(
                req_id, exc.code, instance=norm_path, norm_headers=norm_headers
            )

        budget = self._check_budget(
            principal=principal,
            tenant=principal.tenant_id,
            method=method,
            plane=Plane.SHARED_CATALOG,
            is_ingest=False,
            now_ts=now.timestamp(),
            norm_headers=norm_headers,
        )
        if not budget["allowed"]:
            return self._rate_limited_response(req_id, norm_path, norm_headers, budget)

        principal_kind = PrincipalKind(principal.principal_type.value)
        if kind == "hardware":
            cat_resp = hw_catalog.serve(
                self.hardware_catalog_store,
                method=method,
                path=norm_path,
                context=ctx,
                principal_kind=principal_kind,
                scopes=principal.scopes,
                secret=self.cursor_secret,
                query=query,
                now=int(now.timestamp()),
                principal_tenant_id=principal.tenant_id,
            )
        else:
            cat_resp = sw_catalog.serve(
                self.software_catalog_store,
                method=method,
                path=norm_path,
                context=ctx,
                principal_kind=principal_kind,
                scopes=principal.scopes,
                secret=self.cursor_secret,
                query=query,
                now=int(now.timestamp()),
                principal_tenant_id=principal.tenant_id,
            )

        if cat_resp.http_status >= 400:
            code = str(cat_resp.document.get("code") or "UAD_INTERNAL")
            if code not in ERROR_CATALOG:
                code = "UAD_INTERNAL"
            return self._problem(
                req_id, code, instance=norm_path, norm_headers=norm_headers
            )
        return self._json(
            cat_resp.http_status, cat_resp.document, req_id, norm_headers
        )

    def _handle_observations_batch(
        self,
        method: str,
        norm_headers: Mapping[str, str],
        body: bytes,
        req_id: str,
        norm_path: str,
    ) -> HttpResponse:
        now = self.clock()
        if method != "POST":
            return self._problem(
                req_id,
                "UAD_AUTH_FORBIDDEN",
                instance=norm_path,
                norm_headers=norm_headers,
            )

        try:
            principal = self._authenticate(norm_headers, now)
        except IdentityResolutionError as exc:
            return self._problem(
                req_id, exc.error_code, instance=norm_path, norm_headers=norm_headers
            )

        try:
            scope = TenantScope.from_principal(principal)
            assert_client_tenant_matches(scope, norm_headers.get(_TENANT_HEADER))
        except ScopeError as exc:
            return self._problem(
                req_id, exc.code, instance=norm_path, norm_headers=norm_headers
            )

        try:
            RequestContext.from_headers(
                norm_headers, plane=Plane.PRIVATE_USER_DEVICE, tenant_id=scope.tenant_id
            )
        except ContractValidationError as exc:
            return self._problem(
                req_id, exc.code, instance=norm_path, norm_headers=norm_headers
            )

        principal_device_id = (
            principal.device_id
            if isinstance(principal, CollectorServicePrincipal)
            else None
        )
        try:
            self.policy_engine.authorize_endpoint(
                principal=principal,
                method="POST",
                path=f"/api/v1/tenants/{scope.tenant_id}/observations",
                context_tenant_id=scope.tenant_id,
                target_device_id=principal_device_id,
            )
        except PolicyDenied as exc:
            return self._problem(
                req_id, exc.code, instance=norm_path, norm_headers=norm_headers
            )

        budget = self._check_budget(
            principal=principal,
            tenant=scope.tenant_id,
            method="POST",
            plane=Plane.PRIVATE_USER_DEVICE,
            is_ingest=True,
            now_ts=now.timestamp(),
            norm_headers=norm_headers,
        )
        if not budget["allowed"]:
            return self._rate_limited_response(req_id, norm_path, norm_headers, budget)

        resp = self.observations_endpoint.handle(method, dict(norm_headers), body)
        if resp.status == 202:
            return self._json(202, resp.body, req_id, norm_headers)

        err_info = resp.body.get("error", {}) if isinstance(resp.body, dict) else {}
        err_code = err_info.get("code", "")
        if resp.status == 403:
            mapped = (
                "UAD_AUTH_TENANT_MISMATCH"
                if err_code == "mixed_tenant"
                else "UAD_AUTH_FORBIDDEN"
            )
            return self._problem(
                req_id, mapped, instance=norm_path, norm_headers=norm_headers
            )
        if resp.status == 401:
            return self._problem(
                req_id,
                "UAD_AUTH_UNAUTHENTICATED",
                instance=norm_path,
                norm_headers=norm_headers,
            )
        if resp.status == 400:
            return self._problem(
                req_id,
                "UAD_REQ_INVALID_FORMAT",
                instance=norm_path,
                norm_headers=norm_headers,
            )
        # Preserve 413 / 415 protocol responses with echoed X-Request-Id
        raw = json.dumps(resp.body, sort_keys=True, separators=(",", ":")).encode("utf-8")
        headers = self._echo_headers(req_id, norm_headers, "application/json")
        headers["Content-Length"] = str(len(raw))
        return HttpResponse(status=resp.status, headers=headers, body=raw)

    def _handle_route_rule(
        self,
        method: str,
        norm_path: str,
        query: str,
        norm_headers: Mapping[str, str],
        body: bytes,
        req_id: str,
    ) -> HttpResponse:
        now = self.clock()
        if method not in _HTTP_METHODS:
            return self._problem(
                req_id,
                "UAD_REQ_INVALID_FORMAT",
                instance=norm_path,
                norm_headers=norm_headers,
            )

        try:
            principal = self._authenticate(norm_headers, now)
        except IdentityResolutionError as exc:
            return self._problem(
                req_id, exc.error_code, instance=norm_path, norm_headers=norm_headers
            )

        try:
            route_match = match_route(method, norm_path)
        except ContractValidationError as exc:
            return self._problem(
                req_id, exc.code, instance=norm_path, norm_headers=norm_headers
            )

        if route_match is None:
            # Unknown route -> authorize_endpoint fails closed with 404
            try:
                self.policy_engine.authorize_endpoint(
                    principal=principal,
                    method=method,
                    path=norm_path,
                    context_tenant_id=None,
                )
            except PolicyDenied as exc:
                return self._problem(
                    req_id, exc.code, instance=norm_path, norm_headers=norm_headers
                )
            return self._problem(
                req_id, "UAD_RESOURCE_NOT_FOUND", instance=norm_path, norm_headers=norm_headers
            )

        # Private user/device plane
        path_tenant_id = route_match.params["tenant_id"]
        try:
            validate_tenant_id(path_tenant_id)
        except ContractValidationError as exc:
            return self._problem(
                req_id, exc.code, instance=norm_path, norm_headers=norm_headers
            )

        try:
            scope = TenantScope.from_principal(principal)
            assert_client_tenant_matches(scope, norm_headers.get(_TENANT_HEADER))
            assert_client_tenant_matches(scope, path_tenant_id)
        except ScopeError as exc:
            return self._problem(
                req_id, exc.code, instance=norm_path, norm_headers=norm_headers
            )

        try:
            RequestContext.from_headers(
                norm_headers, plane=Plane.PRIVATE_USER_DEVICE, tenant_id=scope.tenant_id
            )
        except ContractValidationError as exc:
            return self._problem(
                req_id, exc.code, instance=norm_path, norm_headers=norm_headers
            )

        payload: dict[str, Any] = {}
        if method in {"POST", "PUT", "PATCH"}:
            if len(body) > _MIN_JSON_LIMIT_BYTES:
                return self._problem(
                    req_id,
                    "UAD_REQ_INVALID_FORMAT",
                    instance=norm_path,
                    norm_headers=norm_headers,
                )
            if body:
                try:
                    parsed = json.loads(body.decode("utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError, RecursionError):
                    return self._problem(
                        req_id,
                        "UAD_REQ_INVALID_FORMAT",
                        instance=norm_path,
                        norm_headers=norm_headers,
                    )
                if not isinstance(parsed, dict) or obs_http.exceeds_json_depth(parsed):
                    return self._problem(
                        req_id,
                        "UAD_REQ_INVALID_FORMAT",
                        instance=norm_path,
                        norm_headers=norm_headers,
                    )
                payload = parsed
            try:
                assert_client_tenant_matches(scope, payload.get("tenant_id"))
            except ScopeError as exc:
                return self._problem(
                    req_id, exc.code, instance=norm_path, norm_headers=norm_headers
                )

        target_device_id: str | None = None
        if route_match.access is not None and route_match.access.device_bound:
            target_device_id = (
                payload.get("device_id")
                if isinstance(payload.get("device_id"), str)
                else norm_headers.get(_DEVICE_HEADER)
            )

        try:
            self.policy_engine.authorize_endpoint(
                principal=principal,
                method=method,
                path=norm_path,
                context_tenant_id=scope.tenant_id,
                target_device_id=target_device_id,
            )
        except PolicyDenied as exc:
            return self._problem(
                req_id, exc.code, instance=norm_path, norm_headers=norm_headers
            )

        resource_name = norm_path.rsplit("/", 1)[-1]
        is_ingest = method == "POST" and resource_name in {"observations", "installations"}
        budget = self._check_budget(
            principal=principal,
            tenant=scope.tenant_id,
            method=method,
            plane=Plane.PRIVATE_USER_DEVICE,
            is_ingest=is_ingest,
            now_ts=now.timestamp(),
            norm_headers=norm_headers,
        )
        if not budget["allowed"]:
            return self._rate_limited_response(req_id, norm_path, norm_headers, budget)

        if method == "GET":
            params = dict(parse_qsl(query, keep_blank_values=True))
            if any(k.lower() in _TENANT_QUERY_KEYS for k in params):
                try:
                    for k, v in params.items():
                        if k.lower() in _TENANT_QUERY_KEYS:
                            assert_client_tenant_matches(scope, v)
                except ScopeError as exc:
                    return self._problem(
                        req_id, exc.code, instance=norm_path, norm_headers=norm_headers
                    )
            raw_limit = params.get("limit", str(_DEFAULT_LIMIT))
            if not raw_limit.isdigit() or not (1 <= int(raw_limit) <= _MAX_LIMIT):
                return self._problem(
                    req_id,
                    "UAD_REQ_INVALID_FORMAT",
                    instance=norm_path,
                    norm_headers=norm_headers,
                )
            cursor = params.get("cursor")
            try:
                page = self.tenant_backend.list_resource(
                    resource=resource_name,
                    tenant_id=scope.tenant_id,
                    cursor=cursor,
                    limit=int(raw_limit),
                    cursor_secret=self.cursor_secret,
                    now_ts=int(now.timestamp()),
                )
            except ContractValidationError as exc:
                return self._problem(
                    req_id, exc.code, instance=norm_path, norm_headers=norm_headers
                )
            return self._json(200, page, req_id, norm_headers)

        try:
            status, created = self.tenant_backend.create_resource(
                resource=resource_name,
                tenant_id=scope.tenant_id,
                principal=principal,
                payload=payload,
                now_iso=now.isoformat(),
            )
        except ContractValidationError as exc:
            return self._problem(
                req_id, exc.code, instance=norm_path, norm_headers=norm_headers
            )
        return self._json(status, created, req_id, norm_headers)


class ApiHttpHandler(BaseHTTPRequestHandler):
    """Stdlib HTTP request handler delegating to ``ApiRuntimeApp``.

    ``timeout`` bounds each socket read and write. A client that stops sending
    (for example after a short body) is disconnected instead of holding a
    server thread forever.
    """

    app: ApiRuntimeApp
    timeout: float | None = DEFAULT_REQUEST_TIMEOUT_SECONDS

    def do_GET(self) -> None:
        self._handle("GET")

    def do_POST(self) -> None:
        self._handle("POST")

    def do_PUT(self) -> None:
        self._handle("PUT")

    def do_PATCH(self) -> None:
        self._handle("PATCH")

    def do_DELETE(self) -> None:
        self._handle("DELETE")

    def _handle(self, method: str) -> None:
        declared = (self.headers.get("Content-Length", "0") or "0").strip()
        if not (declared.isascii() and declared.isdigit()):
            self.close_connection = True
            self._send(self.app.invalid_framing(dict(self.headers.items())))
            return
        length = int(declared)
        body = self.rfile.read(min(length, _MIN_JSON_LIMIT_BYTES + 1)) if length > 0 else b""
        resp = self.app.dispatch(
            method, self.path, dict(self.headers.items()), body
        )
        self._send(resp)

    def _send(self, resp: HttpResponse) -> None:
        self.send_response(resp.status)
        for key, value in resp.headers.items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(resp.body)

    def log_message(self, format: str, *args: Any) -> None:
        return


def _request_timeout_from_env() -> float:
    raw = os.environ.get(_REQUEST_TIMEOUT_ENV, "").strip()
    if not raw:
        return DEFAULT_REQUEST_TIMEOUT_SECONDS
    try:
        value = float(raw)
    except ValueError:
        raise ValueError(f"{_REQUEST_TIMEOUT_ENV} must be a number of seconds") from None
    if not math.isfinite(value) or value <= 0:
        raise ValueError(f"{_REQUEST_TIMEOUT_ENV} must be a positive number of seconds")
    return value


def serve_api(
    app: ApiRuntimeApp,
    host: str = "127.0.0.1",
    port: int = 0,
    *,
    request_timeout: float | None = None,
) -> ThreadingHTTPServer:
    """Create a ``ThreadingHTTPServer`` bound to ``app``.

    ``request_timeout`` is the socket timeout in seconds for each read and
    write. When it is ``None``, ``UAD_API_REQUEST_TIMEOUT_SECONDS`` is used, or
    ``DEFAULT_REQUEST_TIMEOUT_SECONDS`` when that is not set.
    """
    if request_timeout is None:
        request_timeout = _request_timeout_from_env()
    elif not math.isfinite(request_timeout) or request_timeout <= 0:
        raise ValueError("request_timeout must be a positive number of seconds")

    class _BoundApiHandler(ApiHttpHandler):
        pass

    _BoundApiHandler.app = app
    _BoundApiHandler.timeout = request_timeout
    return ThreadingHTTPServer((host, port), _BoundApiHandler)
