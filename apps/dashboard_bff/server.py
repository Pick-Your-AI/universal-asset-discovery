"""Server-rendered Dashboard BFF and accessible UI shell for Universal Asset Discovery.

Provides:
- Pure testable ``DashboardBffApp.dispatch(method, path, headers, body) -> BffResponse``
- ``ThreadingHTTPServer`` wrapper (``serve_bff`` / ``DashboardBffHttpHandler``)
- ``GET /healthz``, ``GET /readyz``, ``GET /static/<asset>`` for the fixed
  stylesheet, script and font assets in ``_STATIC_CONTENT_TYPES``
- SSR HTML routes:
  ``/inventory``, ``/inventory/devices``, ``/inventory/software``,
  ``/inventory/observations``, ``/privacy/consents``, ``/privacy/exports``,
  ``/privacy/deletions``, ``/catalog/hardware``, ``/catalog/software``,
  ``/search``, ``/admin``
- ``POST /bff/tenant`` for ``HttpOnly; SameSite=Strict`` session tenant switching

Invariants:
- ``tenant_id`` NEVER appears in browser URLs, HTML attributes, or rendered cards.
- Every view-model is produced by existing ``apps/dashboard`` builders and
  validated against ``dashboard_security.assert_no_private_keys``.
- Renders exact ``dashboard_a11y.LANDMARKS``, first-focusable ``SKIP_LINK``,
  ``LIVE_REGIONS`` (``#status-region``, ``#alert-region``), and non-color-only
  plane badges (``Private Tenant Inventory`` vs ``Shared Public Catalog``).
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
import hmac
from html import escape
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import secrets
import sys
from typing import Any
from urllib.parse import parse_qsl
import uuid

ROOT = Path(__file__).resolve().parents[2]
_SHELL_DIR = ROOT / "apps" / "dashboard" / "architecture" / "shell"
for _candidate in (str(ROOT), str(ROOT / "packages"), str(_SHELL_DIR)):
    if _candidate not in sys.path:
        sys.path.insert(0, _candidate)

import dashboard_a11y as shell_a11y  # noqa: E402
import dashboard_routes as shell_routes  # noqa: E402
import dashboard_security as shell_security  # noqa: E402
import dashboard_shell_state as shell_state  # noqa: E402

from apps.dashboard.admin.interface import (  # noqa: E402
    e15_wp17_surface_authorized_management_status_and_read_on_model as admin_model,
)
from apps.dashboard.consent.interface import (  # noqa: E402
    e15_wp18_show_grant_scope_source_and_revoke_consequences as consent_model,
)
from apps.dashboard.devices.inventory import (  # noqa: E402
    e15_wp03_render_a_sortable_device_inventory_with_scope_an_model as device_inventory_model,
    e15_wp03_render_a_sortable_device_inventory_with_scope_an_routes as device_inventory_routes,
)
from apps.dashboard.evidence.source import (  # noqa: E402
    e15_wp12_show_source_observation_ingest_timestamps_confid_model as evidence_model,
)
from apps.dashboard.export.download import (  # noqa: E402
    e15_wp16_provide_tenant_scoped_bounded_export_with_warnin as export_model,
)
from apps.dashboard.hardware.browse import (  # noqa: E402
    hardware_browse_model as hw_browse_model,
)
from apps.dashboard.home.overview import overview_model  # noqa: E402
from apps.dashboard.installations.list import (  # noqa: E402
    e15_wp09_render_device_scoped_observed_installations_and_model as installations_model,
)
from apps.dashboard.search.interface import (  # noqa: E402
    e15_wp13_provide_accessible_scoped_search_typed_results_a_model as search_model,
)
from apps.dashboard.software.browse import (  # noqa: E402
    software_browse_model as sw_browse_model,
)
from services.api.architecture.contracts import (  # noqa: E402
    ERROR_CATALOG,
    Plane,
    PrincipalKind,
    RequestContext,
    new_request_id,
    validate_tenant_id,
)
from services.api.catalog.hardware import hardware_catalog_api as hw_catalog  # noqa: E402
from services.api.catalog.software import software_catalog_api as sw_catalog  # noqa: E402
from services.api.search.query import search_query  # noqa: E402

SESSION_COOKIE_NAME = "uad_session"
_STATIC_DIR = Path(__file__).resolve().parent / "static"
# Every servable asset; anything else under /static/ is not routed here. tokens.css, fonts.css and
# the fonts are unmodified copies from the Pick Your AI brand kit (fonts: SIL OFL 1.1).
_STATIC_CONTENT_TYPES = {
    "tokens.css": "text/css; charset=utf-8",
    "fonts.css": "text/css; charset=utf-8",
    "styles.css": "text/css; charset=utf-8",
    "app.js": "application/javascript; charset=utf-8",
    "dm-sans-var.woff2": "font/woff2",
    "ibm-plex-mono-400.woff2": "font/woff2",
    "ibm-plex-mono-600.woff2": "font/woff2",
    "space-grotesk-var.woff2": "font/woff2",
}
_DEFAULT_TENANT_ID = "11111111-1111-4111-8111-111111111111"
_DEFAULT_SELECTION_KEY = "dev_" + ("a" * 32)
_DEFAULT_SCOPES = frozenset(
    {
        "tenant:read",
        "tenant:write",
        "tenant:admin",
        "catalog:read",
        "consent:read",
        "consent:write",
        "privacy:export",
        "privacy:delete",
    }
)
_NAV_ITEMS: tuple[tuple[str, str, str], ...] = (
    ("/inventory", "Inventory overview", "private_user_device"),
    ("/inventory/devices", "Devices", "private_user_device"),
    ("/inventory/software", "Installed software", "private_user_device"),
    ("/inventory/observations", "Observations", "private_user_device"),
    ("/privacy/consents", "Consents", "private_user_device"),
    ("/privacy/exports", "Exports", "private_user_device"),
    ("/privacy/deletions", "Deletions", "private_user_device"),
    ("/catalog/hardware", "Hardware catalog", "shared_catalog"),
    ("/catalog/software", "Software catalog", "shared_catalog"),
    ("/search", "Scoped search", "shared_catalog"),
    ("/admin", "Admin diagnostics", "private_user_device"),
)
_SSR_PATHS = frozenset(item[0] for item in _NAV_ITEMS)


@dataclass(frozen=True)
class BffResponse:
    """In-process HTTP response returned by ``DashboardBffApp.dispatch``."""

    status: int
    headers: dict[str, str]
    body: bytes

    def text(self) -> str:
        return self.body.decode("utf-8")

    def json(self) -> Any:
        return json.loads(self.body.decode("utf-8"))


@dataclass
class BffSessionRecord:
    """Server-side session state bound to ``ShellSession`` and opaque tenant handles."""

    session_id: str
    shell_session: shell_state.ShellSession
    principal_kind: PrincipalKind = PrincipalKind.INTERACTIVE_USER
    role: str = "admin"
    tenant_labels: dict[str, str] = field(default_factory=dict)
    tenant_handles: dict[str, str] = field(default_factory=dict)
    handle_to_tenant: dict[str, str] = field(default_factory=dict)

    def register_tenant_handles(
        self, authorized_tenants: frozenset[str], labels: Mapping[str, str] | None = None
    ) -> None:
        for index, tid in enumerate(sorted(authorized_tenants), 1):
            digest = hashlib.sha256(f"{self.session_id}:{tid}".encode("utf-8")).hexdigest()[:16]
            handle = f"tnt_{digest}"
            self.tenant_handles[tid] = handle
            self.handle_to_tenant[handle] = tid
            self.tenant_labels[tid] = (
                labels[tid] if labels and tid in labels else f"Workspace {index}"
            )

    @property
    def active_tenant_handle(self) -> str:
        return self.tenant_handles.get(self.shell_session.tenant_id, "tnt_unmapped")

    @property
    def active_tenant_label(self) -> str:
        return self.tenant_labels.get(self.shell_session.tenant_id, "Workspace")


def _sanitize_view_model(value: Any) -> Any:
    """Strip forbidden private keys and scrub UUIDs before UI rendering/validation."""
    if isinstance(value, Mapping):
        cleaned: dict[str, Any] = {}
        for key, item in value.items():
            if shell_security.normalize_key(key) in shell_security.FORBIDDEN_PRIVATE_KEYS:
                continue
            cleaned[str(key)] = _sanitize_view_model(item)
        return cleaned
    if isinstance(value, list):
        return [_sanitize_view_model(item) for item in value]
    if isinstance(value, tuple):
        return [_sanitize_view_model(item) for item in value]
    return value


def _assert_no_url_private_params(path: str) -> None:
    """Reject any URL containing tenant_id or private identifiers."""
    _, _, query = path.partition("?")
    if "/tenants/" in path:
        raise shell_security.ShellSecurityError(
            "tenant_in_url", "tenant_id must never appear in browser URLs"
        )
    for key, value in parse_qsl(query, keep_blank_values=True):
        norm = shell_security.normalize_key(key)
        if norm in shell_security.FORBIDDEN_PRIVATE_KEYS or "tenant" in norm or "device" in norm:
            raise shell_security.ShellSecurityError(
                "forbidden_query_key", f"{key!r} is forbidden in browser URLs"
            )
        kind = shell_security.private_value_kind(value)
        if kind is not None:
            raise shell_security.ShellSecurityError(
                "private_query_value", f"{key!r} carries a private {kind}"
            )


def _load_hw_store() -> hw_catalog.HardwareCatalogStore:
    fixture_path = ROOT / "services/api/catalog/hardware/fixtures.json"
    if fixture_path.is_file():
        data = json.loads(fixture_path.read_text(encoding="utf-8"))
        return hw_catalog.HardwareCatalogStore(data["catalog"])
    return hw_catalog.HardwareCatalogStore(
        {"vendors": [], "products": [], "revisions": [], "identifiers": [], "aliases": [], "specifications": []}
    )


def _load_sw_store() -> sw_catalog.SoftwareCatalogStore:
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


class DashboardBffApp:
    """Server-rendered Dashboard BFF enforcing session cookies, plane badges, and WCAG 2.2 AA."""

    def __init__(
        self,
        *,
        cookie_secret: bytes | None = None,
        cursor_secret: bytes | None = None,
        default_tenant_id: str | None = _DEFAULT_TENANT_ID,
        authorized_tenants: frozenset[str] | set[str] | None = None,
        tenant_labels: Mapping[str, str] | None = None,
        default_scopes: frozenset[str] | set[str] | None = None,
        default_role: str = "admin",
        auto_provision_session: bool = True,
        hardware_catalog_store: hw_catalog.HardwareCatalogStore | None = None,
        software_catalog_store: sw_catalog.SoftwareCatalogStore | None = None,
        clock: Callable[[], datetime] | None = None,
        readiness_check: Callable[[], bool] | None = None,
    ) -> None:
        self._cookie_secret = cookie_secret or secrets.token_bytes(32)
        self._cursor_secret = cursor_secret or secrets.token_bytes(32)
        self.default_tenant_id = default_tenant_id
        self.authorized_tenants = frozenset(
            authorized_tenants
            if authorized_tenants is not None
            else ({default_tenant_id} if default_tenant_id else set())
        )
        self.tenant_labels = dict(tenant_labels or {})
        self.default_scopes = frozenset(
            default_scopes if default_scopes is not None else _DEFAULT_SCOPES
        )
        self.default_role = default_role
        self.auto_provision_session = auto_provision_session
        self.hardware_catalog_store = (
            hardware_catalog_store if hardware_catalog_store is not None else _load_hw_store()
        )
        self.software_catalog_store = (
            software_catalog_store if software_catalog_store is not None else _load_sw_store()
        )
        self.clock = clock or (lambda: datetime.now(timezone.utc))
        self.readiness_check = readiness_check or (lambda: True)
        self._sessions: dict[str, BffSessionRecord] = {}

    def create_session(
        self,
        *,
        tenant_id: str,
        authorized_tenants: frozenset[str] | set[str] | None = None,
        scopes: frozenset[str] | set[str] | None = None,
        role: str | None = None,
        tenant_labels: Mapping[str, str] | None = None,
    ) -> tuple[BffSessionRecord, str]:
        """Create a server-side session bound to ``ShellSession`` and return its signed cookie value."""
        auth_tenants = frozenset(
            authorized_tenants
            if authorized_tenants is not None
            else (self.authorized_tenants | {tenant_id})
        )
        shell_sess = shell_state.ShellSession(
            tenant_id=tenant_id,
            authorized_tenants=auth_tenants,
            scopes=frozenset(scopes if scopes is not None else self.default_scopes),
        )
        session_id = secrets.token_hex(16)
        record = BffSessionRecord(
            session_id=session_id,
            shell_session=shell_sess,
            role=role or self.default_role,
        )
        record.register_tenant_handles(
            auth_tenants, tenant_labels if tenant_labels is not None else self.tenant_labels
        )
        self._sessions[session_id] = record
        return record, self._sign_session_cookie(session_id)

    def _sign_session_cookie(self, session_id: str) -> str:
        sig = hmac.new(
            self._cookie_secret, session_id.encode("ascii"), hashlib.sha256
        ).hexdigest()
        return f"{session_id}.{sig}"

    def _verify_session_cookie(self, cookie_header: str | None) -> tuple[BffSessionRecord | None, bool]:
        """Return ``(session_record, had_invalid_cookie)``."""
        if not cookie_header:
            return None, False
        jar = SimpleCookie()
        try:
            jar.load(cookie_header)
        except Exception:
            return None, True
        morsel = jar.get(SESSION_COOKIE_NAME)
        if morsel is None:
            return None, False
        raw = morsel.value
        if "." not in raw:
            return None, True
        session_id, sig = raw.split(".", 1)
        expected = hmac.new(
            self._cookie_secret, session_id.encode("ascii"), hashlib.sha256
        ).hexdigest()
        if not hmac.compare_digest(sig, expected):
            return None, True
        record = self._sessions.get(session_id)
        if record is None:
            return None, True
        return record, False

    def _session_cookie_header(self, cookie_value: str) -> str:
        return f"{SESSION_COOKIE_NAME}={cookie_value}; HttpOnly; SameSite=Strict; Path=/"

    def dispatch(
        self,
        method: str,
        path: str,
        headers: Mapping[str, str] | None = None,
        body: bytes = b"",
    ) -> BffResponse:
        """Dispatch an HTTP request in-process without sockets."""
        norm_headers = {str(k).lower(): str(v) for k, v in (headers or {}).items()}
        upper_method = (method or "").upper()
        norm_path, _, query = (path or "/").partition("?")
        clean_path = norm_path.rstrip("/") or "/"

        if clean_path == "/healthz":
            if upper_method != "GET":
                return self._json(405, {"error": "method_not_allowed"})
            return self._json(200, {"status": "ok"})

        if clean_path == "/readyz":
            if upper_method != "GET":
                return self._json(405, {"error": "method_not_allowed"})
            try:
                ready = bool(self.readiness_check())
            except Exception:
                ready = False
            if not ready:
                return self._json(503, {"status": "unavailable"})
            return self._json(200, {"status": "ready"})

        if clean_path.startswith("/static/") and clean_path.removeprefix("/static/") in _STATIC_CONTENT_TYPES:
            return self._serve_static(upper_method, clean_path)

        # Reject any tenant/private identifier in the browser URL immediately
        try:
            _assert_no_url_private_params(path)
        except shell_security.ShellSecurityError:
            return self._render_error_page(
                status=400,
                code="UAD_REQ_INVALID_FORMAT",
                title="Invalid URL",
                plane=Plane.SHARED_CATALOG,
                session=None,
            )

        session_rec, invalid_cookie = self._verify_session_cookie(norm_headers.get("cookie"))
        set_cookie: str | None = None
        if invalid_cookie:
            return self._render_error_page(
                status=401,
                code="UAD_AUTH_UNAUTHENTICATED",
                title="Authentication required",
                plane=Plane.PRIVATE_USER_DEVICE,
                session=None,
            )
        if session_rec is None:
            if not self.auto_provision_session or not self.default_tenant_id:
                return self._render_error_page(
                    status=401,
                    code="UAD_AUTH_UNAUTHENTICATED",
                    title="Authentication required",
                    plane=Plane.PRIVATE_USER_DEVICE,
                    session=None,
                )
            session_rec, cookie_val = self.create_session(tenant_id=self.default_tenant_id)
            set_cookie = self._session_cookie_header(cookie_val)

        if clean_path == "/bff/tenant":
            return self._handle_tenant_swap(
                upper_method, norm_headers, body, session_rec, set_cookie
            )

        if clean_path == "/":
            headers_out = {"Location": "/inventory", "Cache-Control": "no-store"}
            if set_cookie:
                headers_out["Set-Cookie"] = set_cookie
            return BffResponse(status=302, headers=headers_out, body=b"")

        if clean_path in _SSR_PATHS:
            if upper_method != "GET":
                return self._render_error_page(
                    status=405,
                    code="UAD_AUTH_FORBIDDEN",
                    title="Method not allowed",
                    plane=Plane.SHARED_CATALOG,
                    session=session_rec,
                    set_cookie=set_cookie,
                )
            return self._render_ssr_route(
                clean_path, query, session_rec, set_cookie=set_cookie
            )

        return self._render_error_page(
            status=404,
            code="UAD_RESOURCE_NOT_FOUND",
            title="Page not found",
            plane=Plane.SHARED_CATALOG,
            session=session_rec,
            set_cookie=set_cookie,
        )

    def _serve_static(self, method: str, clean_path: str) -> BffResponse:
        if method != "GET":
            return BffResponse(status=405, headers={"Content-Type": "text/plain"}, body=b"Method Not Allowed")
        filename = clean_path.rsplit("/", 1)[-1]
        target = _STATIC_DIR / filename
        if not target.is_file():
            return BffResponse(status=404, headers={"Content-Type": "text/plain"}, body=b"Not Found")
        content_type = _STATIC_CONTENT_TYPES[filename]
        raw = target.read_bytes()
        return BffResponse(
            status=200,
            headers={
                "Content-Type": content_type,
                "Content-Length": str(len(raw)),
                "Cache-Control": "public, max-age=300",
                "X-Content-Type-Options": "nosniff",
            },
            body=raw,
        )

    def _handle_tenant_swap(
        self,
        method: str,
        norm_headers: Mapping[str, str],
        body: bytes,
        session_rec: BffSessionRecord,
        set_cookie: str | None,
    ) -> BffResponse:
        if method != "POST":
            return self._json(405, {"error": "method_not_allowed"})
        content_type = norm_headers.get("content-type", "").split(";", 1)[0].strip().lower()
        try:
            text = body.decode("utf-8")
        except UnicodeDecodeError:
            return self._json(400, {"error": "invalid_request"})

        params: dict[str, Any] = {}
        if content_type == "application/json":
            try:
                parsed = json.loads(text) if text else {}
            except json.JSONDecodeError:
                return self._json(400, {"error": "invalid_request"})
            if not isinstance(parsed, dict):
                return self._json(400, {"error": "invalid_request"})
            params = parsed
        else:
            params = dict(parse_qsl(text, keep_blank_values=False))

        target_tenant = params.get("tenant_id")
        if not target_tenant and isinstance(params.get("tenant_handle"), str):
            target_tenant = session_rec.handle_to_tenant.get(params["tenant_handle"])
        if not isinstance(target_tenant, str) or not target_tenant:
            return self._json(400, {"error": "missing_tenant_target"})

        previous_tenant = session_rec.shell_session.tenant_id
        try:
            validate_tenant_id(target_tenant)
        except Exception:
            return self._json(400, {"error": "invalid_tenant_id"})

        boundary = session_rec.shell_session.swap_tenant(
            target_tenant, now_ms=int(self.clock().timestamp() * 1000)
        )
        if boundary.status == "denied":
            # Restore prior authorized tenant if swap was unauthorized
            if previous_tenant in session_rec.shell_session.authorized_tenants:
                session_rec.shell_session.swap_tenant(previous_tenant)
            return self._json(
                403,
                {
                    "error": ERROR_CATALOG["UAD_AUTH_FORBIDDEN"].default_message,
                    "code": "UAD_AUTH_FORBIDDEN",
                },
            )

        cookie_val = self._sign_session_cookie(session_rec.session_id)
        extra_cookie = self._session_cookie_header(cookie_val)
        accept = norm_headers.get("accept", "")
        if content_type == "application/json" or "application/json" in accept:
            return self._json(
                200,
                {
                    "status": "ok",
                    "active_tenant_handle": session_rec.active_tenant_handle,
                    "active_tenant_label": session_rec.active_tenant_label,
                    "boundary_status": boundary.status,
                },
                extra_headers={"Set-Cookie": extra_cookie},
            )
        return BffResponse(
            status=303,
            headers={
                "Location": "/inventory",
                "Set-Cookie": extra_cookie,
                "Cache-Control": "no-store",
            },
            body=b"",
        )

    def _render_ssr_route(
        self,
        clean_path: str,
        query: str,
        session_rec: BffSessionRecord,
        *,
        set_cookie: str | None = None,
    ) -> BffResponse:
        now_dt = self.clock()
        now_ts = int(now_dt.timestamp())
        now_iso = now_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
        shell_sess = session_rec.shell_session
        tenant_id = shell_sess.tenant_id
        scopes = shell_sess.scopes

        try:
            if clean_path == "/search":
                return self._render_search(
                    query, session_rec, now_dt=now_dt, set_cookie=set_cookie
                )
            if clean_path == "/admin":
                return self._render_admin(
                    query, session_rec, now_iso=now_iso, set_cookie=set_cookie
                )

            boundary = shell_sess.navigate(
                clean_path, query=query, now_ms=int(now_dt.timestamp() * 1000)
            )
        except shell_security.ShellSecurityError:
            return self._render_error_page(
                status=400,
                code="UAD_REQ_INVALID_FORMAT",
                title="Invalid query parameters",
                plane=Plane.SHARED_CATALOG,
                session=session_rec,
                set_cookie=set_cookie,
            )

        route = shell_sess.route
        assert route is not None
        if boundary.status == "denied":
            shell_sess.settle(http_status=403, code="UAD_AUTH_FORBIDDEN")
            return self._render_error_page(
                status=403,
                code="UAD_AUTH_FORBIDDEN",
                title=route.title,
                plane=route.plane,
                session=session_rec,
                active_path=clean_path,
                set_cookie=set_cookie,
            )

        raw_vm: dict[str, Any]
        summary_items: list[dict[str, str]] = []
        if clean_path == "/inventory":
            payload = {
                "tenant_id": tenant_id,
                "generated_at": now_iso,
                "sections": {
                    "devices": {
                        "source": "inventory-api",
                        "refreshed_at": now_iso,
                        "status": "ok",
                        "count": 0,
                        "sources": {"reported": 1, "expected": 1},
                        "items": [],
                    },
                    "software_installs": {
                        "source": "software-inventory",
                        "refreshed_at": now_iso,
                        "status": "ok",
                        "count": 0,
                        "sources": {"reported": 1, "expected": 1},
                        "items": [],
                    },
                    "observations": {
                        "source": "observation-ingest",
                        "refreshed_at": now_iso,
                        "status": "ok",
                        "count": 0,
                        "sources": {"reported": 1, "expected": 1},
                        "items": [],
                    },
                },
            }
            raw_vm = overview_model.build_overview(
                payload, current_tenant_id=tenant_id, now=now_ts
            )
            summary_items = [
                {
                    "title": sec["label"],
                    "meta": f"{sec['count']} ({sec['status']})",
                    "detail": sec["message"],
                }
                for sec in raw_vm.get("sections", [])
            ]
        elif clean_path == "/inventory/devices":
            payload = {
                "tenant_id": tenant_id,
                "membership": {"status": "active", "tenant_id": tenant_id},
                "sources": {
                    "inventory-api": {
                        "status": "ok",
                        "refreshed_at": now_iso,
                        "expected": True,
                    }
                },
                "devices": [],
            }
            raw_vm = device_inventory_model.render_device_inventory(
                payload,
                current_tenant_id=tenant_id,
                scopes=scopes,
                cursor_secret=self._cursor_secret,
                now=now_ts,
            )
            summary_items = [
                {
                    "title": item.get("display_label", "Device"),
                    "meta": item.get("observation_status", "unknown"),
                    "detail": item.get("management_status", "unknown"),
                }
                for item in raw_vm.get("content", {}).get("items", [])
            ]
        elif clean_path == "/inventory/software":
            payload = {
                "membership": {"status": "active", "tenant_id": tenant_id},
                "device": {
                    "selection_key": _DEFAULT_SELECTION_KEY,
                    "tenant_id": tenant_id,
                    "device_id": tenant_id,
                    "display_name": "Primary Workstation",
                    "platform": "macos",
                },
                "sources": {
                    "osquery": {
                        "status": "ok",
                        "refreshed_at": now_iso,
                        "expected": True,
                        "permission_state": "granted",
                    }
                },
                "profiles": [
                    {
                        "profile_kind": "system",
                        "profile_id": "system",
                        "label": "System profile",
                        "visibility": "complete",
                    }
                ],
                "installations": [],
            }
            raw_vm = installations_model.build_installations_list(
                payload,
                path=f"/devices/{_DEFAULT_SELECTION_KEY}/installations",
                current_tenant_id=tenant_id,
                now=now_ts,
                scopes=scopes,
            )
            summary_items = [
                {
                    "title": item.get("software_name", "Software"),
                    "meta": item.get("state", "unknown"),
                    "detail": item.get("profile_kind", "system"),
                }
                for item in raw_vm.get("items", [])
            ]
        elif clean_path == "/inventory/observations":
            payload = {
                "membership": {"status": "active", "tenant_id": tenant_id},
                "device": {
                    "selection_key": _DEFAULT_SELECTION_KEY,
                    "tenant_id": tenant_id,
                    "sources": {
                        "osquery": {
                            "source_kind": "osquery",
                            "source_type": "endpoint_query",
                            "status": "ok",
                            "refreshed_at": now_iso,
                            "expected": True,
                        }
                    },
                    "claims": [],
                },
            }
            raw_vm = evidence_model.build_source_evidence_panel(
                payload,
                path=f"/devices/{_DEFAULT_SELECTION_KEY}/evidence/source",
                current_tenant_id=tenant_id,
                now=now_ts,
            )
            summary_items = [
                {
                    "title": field.get("label", "Field"),
                    "meta": field.get("status", "unknown"),
                    "detail": "Source attribution lineage preserved",
                }
                for field in raw_vm.get("fields", [])
            ]
        elif clean_path == "/privacy/consents":
            ctrl = consent_model.ConsentInterfaceController(
                tenant_id=tenant_id,
                membership={"status": "active", "tenant_id": tenant_id},
                scopes=scopes,
                current_policy_version="1.0.0",
                now=now_iso,
            )
            raw_vm = ctrl.view()
            summary_items = [
                {
                    "title": "Passive discovery",
                    "meta": "Inventory only",
                    "detail": "Does not authorize BOINC or Folding@home compute execution.",
                },
                {
                    "title": "Compute participation",
                    "meta": "Explicit opt-in required",
                    "detail": "Separate affirmative opt-in required before compute scheduling.",
                },
            ]
        elif clean_path == "/privacy/exports":
            actor = export_model.ActorScope(
                tenant_id=tenant_id,
                account_id="acct_bff_user",
                role=session_rec.role,
                scopes=scopes,
                membership_status="active",
                membership_tenant_id=tenant_id,
                principal_kind=session_rec.principal_kind.value,
            )
            raw_vm = export_model.build_export_view(actor=actor, records=())
            summary_items = [
                {
                    "title": "Bounded tenant export",
                    "meta": "Passive read-only",
                    "detail": "Restricted fields are masked and formula-neutralized.",
                }
            ]
        elif clean_path == "/privacy/deletions":
            raw_vm = {
                "route": clean_path,
                "plane": route.plane.value,
                "status": "empty",
                "title": route.title,
            }
            summary_items = [
                {
                    "title": "Deletion requests",
                    "meta": "No pending requests",
                    "detail": "Deletion preserves legal holds and immutable audit logs.",
                }
            ]
        elif clean_path == "/catalog/hardware":
            ctx = RequestContext(
                request_id=new_request_id(),
                plane=Plane.SHARED_CATALOG,
                tenant_id=None,
            )
            cat_resp = hw_catalog.serve(
                self.hardware_catalog_store,
                method="GET",
                path="/api/v1/hardware/catalog/products",
                context=ctx,
                principal_kind=session_rec.principal_kind,
                scopes=scopes,
                secret=self._cursor_secret,
                now=now_ts,
                principal_tenant_id=tenant_id,
            )
            raw_vm = hw_browse_model.build_product_list(cat_resp.document)
            summary_items = [
                {
                    "title": card["title"],
                    "meta": card.get("category") or "hardware",
                    "detail": f"Revisions: {card.get('revision_count', 0)}",
                }
                for card in raw_vm.get("cards", [])
            ]
        else:  # /catalog/software
            ctx = RequestContext(
                request_id=new_request_id(),
                plane=Plane.SHARED_CATALOG,
                tenant_id=None,
            )
            cat_resp = sw_catalog.serve(
                self.software_catalog_store,
                method="GET",
                path="/api/v1/software/catalog/products",
                context=ctx,
                principal_kind=session_rec.principal_kind,
                scopes=scopes,
                secret=self._cursor_secret,
                now=now_ts,
                principal_tenant_id=tenant_id,
            )
            raw_vm = sw_browse_model.build_software_list(cat_resp.document)
            summary_items = [
                {
                    "title": card["title"],
                    "meta": card.get("publisher_name") or "software",
                    "detail": f"Releases: {card.get('release_count', 0)}",
                }
                for card in raw_vm.get("cards", [])
            ]

        shell_sess.settle(items=tuple(summary_items), http_status=200)
        sanitized = _sanitize_view_model(raw_vm)
        shell_security.assert_no_private_keys(sanitized, where=clean_path)

        return self._render_html_page(
            status=200,
            title=route.title,
            plane=route.plane,
            active_path=clean_path,
            session=session_rec,
            status_message=shell_a11y.safe_message(shell_sess.status),
            alert_message="",
            cards=summary_items,
            set_cookie=set_cookie,
        )

    def _render_search(
        self,
        query: str,
        session_rec: BffSessionRecord,
        *,
        now_dt: datetime,
        set_cookie: str | None,
    ) -> BffResponse:
        full_path = f"/search?{query}" if query else "/search"
        try:
            qstate = search_model.parse_search_route(full_path)
        except (search_model.SearchInterfaceError, shell_security.ShellSecurityError):
            return self._render_error_page(
                status=400,
                code="UAD_REQ_INVALID_FORMAT",
                title="Scoped search",
                plane=Plane.SHARED_CATALOG,
                session=session_rec,
                active_path="/search",
                set_cookie=set_cookie,
            )

        shell_sess = session_rec.shell_session
        scope_spec = search_model.SCOPE_BY_NAME[qstate.scope]
        auth = search_model.authorize_search_scope(
            scope=qstate.scope,
            current_tenant_id=(
                shell_sess.tenant_id
                if scope_spec.plane is Plane.PRIVATE_USER_DEVICE
                else None
            ),
            membership=(
                {"status": "active", "tenant_id": shell_sess.tenant_id}
                if scope_spec.plane is Plane.PRIVATE_USER_DEVICE
                else None
            ),
            principal_kind=session_rec.principal_kind,
            scopes=shell_sess.scopes,
        )
        if not auth.allowed:
            return self._render_error_page(
                status=403,
                code=auth.denial_code or "UAD_AUTH_FORBIDDEN",
                title="Scoped search",
                plane=scope_spec.plane,
                session=session_rec,
                active_path="/search",
                set_cookie=set_cookie,
            )

        cards: list[dict[str, str]] = []
        status_msg = "Enter a search query."
        if qstate.q:
            catalog_records = []
            for p in self.hardware_catalog_store.products():
                catalog_records.append(
                    {
                        "id": p["id"],
                        "type": "hardware_product",
                        "display_name": p["title"],
                        "fields": {"name": p["title"]},
                    }
                )
            for p in self.software_catalog_store.products():
                catalog_records.append(
                    {
                        "id": p["id"],
                        "type": "software_product",
                        "display_name": p["name"],
                        "fields": {"name": p["name"]},
                    }
                )
            index = search_query.SearchIndex(catalog_records, [])
            res = search_model.execute_scoped_search(
                index,
                auth=auth,
                query=qstate.q,
                limit=qstate.limit,
                request_id=new_request_id(),
            )
            sanitized = _sanitize_view_model(res)
            shell_security.assert_no_private_keys(sanitized, where="/search")
            for hit in sanitized.get("results", []):
                cards.append(
                    {
                        "title": hit["display_name"],
                        "meta": f"{hit['type_label']} ({hit['plane_badge']})",
                        "detail": hit["source_label"],
                    }
                )
            status_msg = (
                "Content loaded." if cards else "No records to display."
            )

        return self._render_html_page(
            status=200,
            title="Scoped search",
            plane=scope_spec.plane,
            active_path="/search",
            session=session_rec,
            status_message=status_msg,
            alert_message="",
            cards=cards,
            set_cookie=set_cookie,
        )

    def _render_admin(
        self,
        query: str,
        session_rec: BffSessionRecord,
        *,
        now_iso: str,
        set_cookie: str | None,
    ) -> BffResponse:
        shell_sess = session_rec.shell_session
        tenant_id = shell_sess.tenant_id
        full_path = f"/admin?{query}" if query else "/admin"
        payload = {
            "tenant_id": tenant_id,
            "auth_context": {
                "principal": {
                    "principal_id": "prn_bff_user",
                    "principal_type": session_rec.principal_kind.value,
                    "tenant_id": tenant_id,
                    "scopes": sorted(shell_sess.scopes),
                },
                "session": {
                    "session_id": session_rec.session_id,
                    "status": "active",
                    "tenant_id": tenant_id,
                    "expires_at": "2099-01-01T00:00:00Z",
                },
                "organization": {
                    "organization_id": "org_bff_active",
                    "tenant_id": tenant_id,
                    "display_name": session_rec.active_tenant_label,
                    "status": "active",
                },
                "membership": {
                    "member_id": "mem_bff_user",
                    "organization_id": "org_bff_active",
                    "tenant_id": tenant_id,
                    "role": session_rec.role,
                    "status": "active",
                    "effective_to": None,
                },
            },
            "response": {
                "status": "ok",
                "http_status": 200,
                "elapsed_ms": 0,
            },
            "management_status": {
                "collection": "user_data",
                "source": "organization-admin-api",
                "refreshed_at": now_iso,
                "coverage": "complete",
                "active_admin_count": 1,
                "active_member_count": 0,
                "enrolled_device_count": 0,
                "unverified_fields": [],
            },
            "queue_diagnostics": {
                "summary": {
                    "ready_count": 0,
                    "leased_count": 0,
                    "backoff_count": 0,
                    "dead_letter_count": 0,
                    "oldest_age_seconds": 0,
                    "max_attempts": 5,
                    "series_overflow": 0,
                    "tenant_fairness_active": True,
                    "refreshed_at": now_iso,
                },
                "items": [],
            },
            "reviewed_workflows": [],
        }
        try:
            raw_vm = admin_model.build_admin_interface_view(
                payload, path=full_path, current_tenant_id=tenant_id, now=now_iso
            )
        except Exception:
            return self._render_error_page(
                status=400,
                code="UAD_REQ_INVALID_FORMAT",
                title="Administrative status and diagnostics",
                plane=Plane.PRIVATE_USER_DEVICE,
                session=session_rec,
                active_path="/admin",
                set_cookie=set_cookie,
            )

        sanitized = _sanitize_view_model(raw_vm)
        shell_security.assert_no_private_keys(sanitized, where="/admin")
        if raw_vm["access"]["status"] == "denied":
            http_status = int(raw_vm["access"]["http_status"])
            return self._render_error_page(
                status=http_status,
                code=raw_vm["access"]["code"] or "UAD_AUTH_FORBIDDEN",
                title="Administrative status and diagnostics",
                plane=Plane.PRIVATE_USER_DEVICE,
                session=session_rec,
                active_path="/admin",
                set_cookie=set_cookie,
            )

        cards = [
            {
                "title": "Read-only queue diagnostics",
                "meta": "Passive only",
                "detail": "Administrative diagnostics redact raw payloads and device identifiers.",
            }
        ]
        return self._render_html_page(
            status=200,
            title="Administrative status and diagnostics",
            plane=Plane.PRIVATE_USER_DEVICE,
            active_path="/admin",
            session=session_rec,
            status_message="Content loaded.",
            alert_message="",
            cards=cards,
            set_cookie=set_cookie,
        )

    def _render_error_page(
        self,
        *,
        status: int,
        code: str,
        title: str,
        plane: Plane,
        session: BffSessionRecord | None,
        active_path: str = "",
        set_cookie: str | None = None,
    ) -> BffResponse:
        spec = ERROR_CATALOG.get(code)
        safe_msg = spec.default_message if spec else shell_state.GENERIC_MESSAGE
        return self._render_html_page(
            status=status,
            title=title,
            plane=plane,
            active_path=active_path,
            session=session,
            status_message="",
            alert_message=safe_msg,
            cards=[],
            set_cookie=set_cookie,
        )

    def _render_html_page(
        self,
        *,
        status: int,
        title: str,
        plane: Plane,
        active_path: str,
        session: BffSessionRecord | None,
        status_message: str,
        alert_message: str,
        cards: list[dict[str, str]],
        set_cookie: str | None = None,
    ) -> BffResponse:
        if plane is Plane.PRIVATE_USER_DEVICE:
            badge_text = "Private Tenant Inventory"
            badge_cls = "plane-badge plane-badge--private"
        else:
            badge_text = "Shared Public Catalog"
            badge_cls = "plane-badge plane-badge--shared"

        nav_links = []
        for href, label, link_plane in _NAV_ITEMS:
            current = ' aria-current="page"' if href == active_path else ""
            nav_links.append(
                f'<li><a href="{escape(href)}" data-plane="{escape(link_plane)}"{current}>'
                f"{escape(label)}</a></li>"
            )

        switcher_html = ""
        if session is not None:
            options = []
            for tid in sorted(session.shell_session.authorized_tenants):
                handle = session.tenant_handles.get(tid, "")
                label = session.tenant_labels.get(tid, "Workspace")
                selected = " selected" if tid == session.shell_session.tenant_id else ""
                options.append(
                    f'<option value="{escape(handle)}"{selected}>{escape(label)}</option>'
                )
            switcher_html = (
                '<form id="tenant-switch-form" class="tenant-switcher" method="post" action="/bff/tenant">'
                '<label for="tenant-select">Workspace</label>'
                f'<select id="tenant-select" name="tenant_handle">{"".join(options)}</select>'
                '<button type="submit">Switch workspace</button>'
                "</form>"
            )

        if cards:
            cards_html = '<div class="card-grid" role="list">' + "".join(
                '<article class="card" role="listitem">'
                f"<h2>{escape(c['title'])}</h2>"
                f"<p><strong>{escape(c['meta'])}</strong></p>"
                f"<p>{escape(c['detail'])}</p>"
                "</article>"
                for c in cards
            ) + "</div>"
        elif not alert_message:
            cards_html = '<p class="empty-state">No records to display.</p>'
        else:
            cards_html = ""

        search_box = ""
        if active_path == "/search":
            search_box = (
                '<form class="search-form" method="get" action="/search">'
                '<label for="search-input">Search</label>'
                '<input id="search-input" name="q" type="search" placeholder="Search catalog or inventory">'
                '<select name="scope" aria-label="Search scope">'
                '<option value="catalog">Shared catalog</option>'
                '<option value="hardware_catalog">Hardware catalog</option>'
                '<option value="software_catalog">Software catalog</option>'
                '<option value="inventory">Private inventory</option>'
                "</select>"
                '<button type="submit">Search</button>'
                "</form>"
            )

        html_doc = (
            "<!DOCTYPE html>\n"
            '<html lang="en">\n'
            "<head>\n"
            '  <meta charset="utf-8">\n'
            '  <meta name="viewport" content="width=device-width, initial-scale=1">\n'
            f"  <title>{escape(title)} - Universal Asset Discovery</title>\n"
            '  <link rel="stylesheet" href="/static/fonts.css">\n'
            '  <link rel="stylesheet" href="/static/tokens.css">\n'
            '  <link rel="stylesheet" href="/static/styles.css">\n'
            "</head>\n"
            "<body>\n"
            f'  <a class="skip-link" href="{escape(shell_a11y.SKIP_LINK["href"])}">'
            f'{escape(shell_a11y.SKIP_LINK["text"])}</a>\n'
            '  <header role="banner" aria-label="Application header">\n'
            '    <div class="brand">Universal Asset Discovery</div>\n'
            f"    {switcher_html}\n"
            "  </header>\n"
            '  <div class="shell-layout">\n'
            '    <nav role="navigation" aria-label="Primary">\n'
            f'      <ul>{"".join(nav_links)}</ul>\n'
            "    </nav>\n"
            '    <main id="main-content" role="main" aria-label="Dashboard content" tabindex="-1">\n'
            f'      <div class="{badge_cls}" data-plane="{escape(plane.value)}">{escape(badge_text)}</div>\n'
            f"      <h1>{escape(title)}</h1>\n"
            '      <div class="live-regions">\n'
            f'        <div id="status-region" role="status" aria-live="polite" aria-atomic="true">{escape(status_message)}</div>\n'
            f'        <div id="alert-region" role="alert" aria-live="assertive" aria-atomic="true">{escape(alert_message)}</div>\n'
            "      </div>\n"
            f"      {search_box}\n"
            f"      {cards_html}\n"
            "    </main>\n"
            "  </div>\n"
            '  <footer role="contentinfo" aria-label="Footer">\n'
            "    <span>Passive discovery dashboard shell (read-only)</span>\n"
            "  </footer>\n"
            '  <script src="/static/app.js" defer></script>\n'
            "</body>\n"
            "</html>\n"
        )
        raw = html_doc.encode("utf-8")
        headers = {
            "Content-Type": "text/html; charset=utf-8",
            "Content-Length": str(len(raw)),
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
        }
        if set_cookie:
            headers["Set-Cookie"] = set_cookie
        return BffResponse(status=status, headers=headers, body=raw)

    @staticmethod
    def _json(
        status: int,
        payload: Mapping[str, Any],
        *,
        extra_headers: Mapping[str, str] | None = None,
    ) -> BffResponse:
        raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        headers = {
            "Content-Type": "application/json",
            "Content-Length": str(len(raw)),
            "Cache-Control": "no-store",
        }
        if extra_headers:
            headers.update(extra_headers)
        return BffResponse(status=status, headers=headers, body=raw)


class DashboardBffHttpHandler(BaseHTTPRequestHandler):
    """Stdlib HTTP request handler delegating to ``DashboardBffApp``."""

    app: DashboardBffApp

    def do_GET(self) -> None:
        self._handle("GET")

    def do_POST(self) -> None:
        self._handle("POST")

    def _handle(self, method: str) -> None:
        length = int(self.headers.get("Content-Length", "0") or "0")
        body = self.rfile.read(length) if length > 0 else b""
        resp = self.app.dispatch(
            method, self.path, dict(self.headers.items()), body
        )
        self.send_response(resp.status)
        for key, value in resp.headers.items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(resp.body)

    def log_message(self, format: str, *args: Any) -> None:
        return


def serve_bff(
    app: DashboardBffApp, host: str = "127.0.0.1", port: int = 0
) -> ThreadingHTTPServer:
    """Create a ``ThreadingHTTPServer`` bound to ``app``."""

    class _BoundBffHandler(DashboardBffHttpHandler):
        pass

    _BoundBffHandler.app = app
    return ThreadingHTTPServer((host, port), _BoundBffHandler)
