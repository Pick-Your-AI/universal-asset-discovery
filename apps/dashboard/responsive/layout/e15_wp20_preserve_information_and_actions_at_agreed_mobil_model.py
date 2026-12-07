"""Responsive layout contract model across mobile, tablet, and desktop widths (E15-20, UAD-E15-WP20-T01, #1153).

Stdlib only (Python 3.12+). Flat module (no ``__init__.py``) inside
``apps/dashboard/responsive/layout/`` so full-repo pytest runs never collide.

Models and verifies responsive information and action preservation across UAD's
dashboard planes and three independent collections (``user_data``,
``hardware_catalog``, ``software_catalog``):

- **Agreed widths & zoom reflow**: validates mobile (``320..639 px``), tablet
  (``640..1023 px``), and desktop (``>= 1024 px``) viewports plus text zoom
  (``100%..400%``), collapsing multi-column layouts cleanly without horizontal
  page overflow or text clipping (WCAG 2.2 1.4.4, 1.4.10, 1.4.12);
- **No critical action hidden or unscrollable**: verifies every critical action
  remains visible or reachable through an explicit, keyboard- and touch-accessible
  disclosure trigger (``>= 44x44 px``, ``>= 8 px`` spacing, unobscured,
  scrollable into view, never hover-only);
- **Information & provenance preservation**: keeps explicit status, source
  lineage, passive-only markers, and ``unverified`` / ``conflicting`` /
  ``unknown`` badges intact at all widths without color-only encoding;
- **Long labels**: enforces wrapping or keyboard/touch-accessible full-text
  disclosure without clipping, horizontal overflow, or hover-only tooltips;
- **Wide comparisons offer accessible alternatives**: requires ``hardware-compare``
  and ``software-compare`` to offer ``stacked_cards``, ``column_switcher``, or
  a keyboard-focusable ``scoped_scroll_region`` (with sticky row headers and
  single-pointer scroll controls; zoomed narrow widths require ``stacked_cards``
  or ``column_switcher``) without dropping columns or unverified/disputed states;
- **Touch & keyboard parity + three-collections isolation**: enforces
  fail-closed tenant isolation on ``user_data``, rejects tenant/unit records on
  shared catalogs, strips/rejects private identifiers, and keeps discovery
  strictly passive (ADR 0002).
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, replace
import json
from pathlib import Path
import re
import sys
from typing import Any

ROOT = Path(__file__).resolve().parents[4]
_PACKAGES_DIR = ROOT / "packages"
for _path in (str(ROOT), str(_PACKAGES_DIR)):
    if _path not in sys.path:
        sys.path.insert(0, _path)

from services.api.architecture.contracts import (  # noqa: E402
    ERROR_CATALOG,
    Plane,
    validate_tenant_id,
)
from apps.dashboard.architecture.shell import dashboard_a11y as shell_a11y  # noqa: E402
from apps.dashboard.architecture.shell import dashboard_security as shell_security  # noqa: E402

CONTRACT_VERSION = "1.0.0"
PAGE_TITLE = "Responsive dashboard layout"
PAGE_HEADING_ID = "responsive-layout-heading"
MAIN_LANDMARK = "main-content"
SLOW_THRESHOLD_MS = 1500

MIN_VIEWPORT_WIDTH_PX = 320
MIN_VIEWPORT_HEIGHT_PX = 256
MOBILE_BREAKPOINT_PX = shell_a11y.BREAKPOINTS_PX["mobile"]  # 640
TABLET_BREAKPOINT_PX = shell_a11y.BREAKPOINTS_PX["tablet"]  # 1024

MIN_TEXT_ZOOM_PCT = 100
MAX_TEXT_ZOOM_PCT = 400
REFLOW_ZOOM_THRESHOLD_PCT = 200

MIN_TARGET_SIZE_PX = shell_a11y.TARGET_SIZE_PX  # 44
MIN_TARGET_SPACING_PX = 8
MIN_FOCUS_OUTLINE_PX = 2
MIN_FOCUS_CONTRAST_RATIO = 3.0
MIN_TEXT_CONTRAST_RATIO = 4.5
MIN_LINE_HEIGHT_RATIO = 1.2

AGREED_VIEWPORTS: tuple[tuple[str, int, int, str], ...] = (
    ("mobile-min", 320, 568, "mobile"),
    ("mobile-standard", 375, 667, "mobile"),
    ("tablet-min", 640, 900, "tablet"),
    ("tablet-standard", 768, 1024, "tablet"),
    ("desktop-min", 1024, 768, "desktop"),
    ("desktop-standard", 1280, 800, "desktop"),
    ("desktop-wide", 1440, 900, "desktop"),
)

PASSIVE_CAPABILITIES: dict[str, Any] = {
    "read_only": True,
    "passive_only": True,
    "compute_opt_in_required": True,
    "raw_export_allowed": False,
    "actions": [],
}

MEMBERSHIP_STATUSES = frozenset({"active", "revoked", "expired", "missing"})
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
GENERIC_ERROR_MESSAGE = "The request could not be completed."

PROVENANCE_STATES = frozenset({"verified", "unverified", "conflicting", "unknown"})
UNIT_FIELDS = frozenset(
    {
        "tenant_id",
        "device_id",
        "serial",
        "serial_number",
        "unit_serial",
        "udid",
        "enrollment_id",
        "mac_address",
        "raw_payload",
        "raw_value",
        "raw_excerpt",
    }
)
PRIVATE_HANDLE_RE = re.compile(
    r"\b(?:dev|tnt|unit|usr|enr|inst|obs|gnt)_[0-9a-f]{8,}\b",
    re.IGNORECASE,
)
PRIVATE_PREFIX_RE = re.compile(
    r"(?i)\b(?:serial(?:_number)?|tenant(?:_id)?|device(?:_id)?|unit(?:_serial)?|"
    r"udid|enrollment(?:_id)?|mac(?:_address)?|email|token|secret|password|api_key|"
    r"raw_payload|raw_value|raw_excerpt)\s*[:=]"
)

LONG_LABEL_POLICIES = frozenset(
    {"wrap", "ellipsis_with_full_disclosure", "clip", "overflow_hidden"}
)
WIDE_COMPARISON_MODES = frozenset(
    {"table", "stacked_cards", "scoped_scroll_region", "column_switcher"}
)
ACCESSIBLE_NARROW_ALTERNATIVES = frozenset(
    {"stacked_cards", "scoped_scroll_region", "column_switcher"}
)
ZOOM_STACKED_ALTERNATIVES = frozenset({"stacked_cards", "column_switcher"})
COMPARISON_STATUSES = frozenset(
    {"equivalent", "different", "unknown", "unit_mismatch", "unverified", "disputed"}
)

SUPPORTED_KEYS = frozenset(
    {
        "Tab",
        "Shift+Tab",
        "Enter",
        "Space",
        "Escape",
        "ArrowDown",
        "ArrowUp",
        "ArrowLeft",
        "ArrowRight",
        "Home",
        "End",
    }
)
SUPPORTED_TOUCH_GESTURES = frozenset({"tap", "scroll_into_view", "swipe_region"})


class ResponsiveLayoutError(ValueError):
    """Fail-closed responsive layout, accessibility, boundary, or isolation error."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message


@dataclass(frozen=True)
class ResponsiveViewSpec:
    """Contract specification for one dashboard view across mobile/tablet/desktop."""

    view_id: str
    route: str
    plane: Plane
    collection: str
    required_scope: str
    wide_comparison: bool
    critical_actions: tuple[str, ...]
    required_info_fields: tuple[str, ...]
    narrow_comparison_modes: tuple[str, ...]
    title: str


VIEW_SPECS: dict[str, ResponsiveViewSpec] = {
    "device-inventory": ResponsiveViewSpec(
        view_id="device-inventory",
        route="/inventory/devices",
        plane=Plane.PRIVATE_USER_DEVICE,
        collection="user_data",
        required_scope="tenant:read",
        wide_comparison=False,
        critical_actions=(
            "inspect_device",
            "sort_inventory",
            "filter_inventory",
            "clear_filters",
            "switch_tenant",
        ),
        required_info_fields=(
            "display_name",
            "observation_status",
            "management_status",
            "provenance_status",
            "source_lineage",
            "passive_only_marker",
        ),
        narrow_comparison_modes=(),
        title="Device inventory",
    ),
    "device-details-evidence": ResponsiveViewSpec(
        view_id="device-details-evidence",
        route="/devices/selection/evidence/source",
        plane=Plane.PRIVATE_USER_DEVICE,
        collection="user_data",
        required_scope="tenant:read",
        wide_comparison=False,
        critical_actions=(
            "toggle_source_evidence",
            "inspect_lineage",
            "back_to_inventory",
        ),
        required_info_fields=(
            "device_label",
            "provenance_status",
            "source_lineage",
            "unverified_caveat",
            "passive_only_marker",
        ),
        narrow_comparison_modes=(),
        title="Device details and source evidence",
    ),
    "installations-list": ResponsiveViewSpec(
        view_id="installations-list",
        route="/inventory/software",
        plane=Plane.PRIVATE_USER_DEVICE,
        collection="user_data",
        required_scope="tenant:read",
        wide_comparison=False,
        critical_actions=(
            "inspect_installation",
            "filter_installations",
            "sort_installations",
        ),
        required_info_fields=(
            "product_title",
            "raw_version",
            "provenance_status",
            "source_lineage",
            "passive_only_marker",
        ),
        narrow_comparison_modes=(),
        title="Observed software installations",
    ),
    "consent-interface": ResponsiveViewSpec(
        view_id="consent-interface",
        route="/privacy/consents",
        plane=Plane.PRIVATE_USER_DEVICE,
        collection="user_data",
        required_scope="consent:read",
        wide_comparison=False,
        critical_actions=(
            "grant_passive_discovery",
            "opt_in_compute",
            "revoke_grant",
            "review_consequences",
        ),
        required_info_fields=(
            "purpose_separation",
            "grant_scope",
            "source_lineage",
            "revoke_consequences",
            "compute_opt_in_unchecked_default",
        ),
        narrow_comparison_modes=(),
        title="Consent and compute opt-in",
    ),
    "export-download": ResponsiveViewSpec(
        view_id="export-download",
        route="/privacy/exports",
        plane=Plane.PRIVATE_USER_DEVICE,
        collection="user_data",
        required_scope="privacy:export",
        wide_comparison=False,
        critical_actions=(
            "select_fields",
            "request_export",
            "download_export",
        ),
        required_info_fields=(
            "dataset_scope",
            "masked_field_warning",
            "bounds_summary",
            "receipt_provenance",
        ),
        narrow_comparison_modes=(),
        title="Bounded tenant export",
    ),
    "hardware-compare": ResponsiveViewSpec(
        view_id="hardware-compare",
        route="/catalog/hardware/compare",
        plane=Plane.SHARED_CATALOG,
        collection="hardware_catalog",
        required_scope="catalog:read",
        wide_comparison=True,
        critical_actions=(
            "swap_revisions",
            "filter_differences",
            "inspect_revision_evidence",
            "switch_compare_presentation",
        ),
        required_info_fields=(
            "left_revision_identity",
            "right_revision_identity",
            "specification_value_and_unit",
            "verification_status",
            "disputed_claims",
            "source_lineage",
        ),
        narrow_comparison_modes=(
            "stacked_cards",
            "column_switcher",
            "scoped_scroll_region",
        ),
        title="Compare hardware revisions",
    ),
    "software-compare": ResponsiveViewSpec(
        view_id="software-compare",
        route="/catalog/software/compare",
        plane=Plane.SHARED_CATALOG,
        collection="software_catalog",
        required_scope="catalog:read",
        wide_comparison=True,
        critical_actions=(
            "swap_releases",
            "filter_platform",
            "inspect_evidence_rights",
            "switch_compare_presentation",
        ),
        required_info_fields=(
            "left_release_version_raw",
            "right_release_version_raw",
            "track_separation",
            "license_status",
            "verification_status",
            "source_lineage",
        ),
        narrow_comparison_modes=(
            "stacked_cards",
            "column_switcher",
            "scoped_scroll_region",
        ),
        title="Compare software releases",
    ),
}


def get_view_spec(view_id: str) -> ResponsiveViewSpec:
    """Return the ResponsiveViewSpec for ``view_id`` or fail closed."""
    if view_id not in VIEW_SPECS:
        raise ResponsiveLayoutError("unknown_view", f"unknown responsive view {view_id!r}")
    return VIEW_SPECS[view_id]


PURL_TOKEN_RE = re.compile(r"\bpkg:[a-z0-9.+-]+/[^\s]+", re.IGNORECASE)


def assert_non_private_text(text: str, where: str = "label") -> None:
    """Reject rendered text, action labels, or announcements carrying private data."""
    if not isinstance(text, str):
        raise ResponsiveLayoutError("invalid_text", f"{where} must be a string")
    # Canonical software catalog PURLs (pkg:type/ns/name@version) are public catalog identifiers.
    scrubbed = PURL_TOKEN_RE.sub("", text)
    kind = shell_security.private_value_kind(scrubbed)
    if kind is not None:
        raise ResponsiveLayoutError(
            "private_value_in_layout",
            f"{where} contains private {kind} pattern",
        )
    if PRIVATE_HANDLE_RE.search(text):
        raise ResponsiveLayoutError(
            "private_handle_in_layout",
            f"{where} contains opaque private handle",
        )
    if PRIVATE_PREFIX_RE.search(text):
        raise ResponsiveLayoutError(
            "private_token_in_layout",
            f"{where} contains private key/value token",
        )


def assert_shared_catalog_safe(value: object, where: str = "record") -> None:
    """Fail closed if a shared catalog record contains unit-specific or private keys."""
    if isinstance(value, Mapping):
        unit_keys = sorted(set(value) & UNIT_FIELDS)
        if unit_keys:
            raise ResponsiveLayoutError(
                "unit_record_in_shared_catalog",
                f"{where} contains unit-specific keys {unit_keys}",
            )
    try:
        shell_security.assert_no_private_keys(value, where=where)
    except shell_security.ShellSecurityError as exc:
        raise ResponsiveLayoutError(exc.code, exc.message) from exc


def assert_sanitized_payload(payload: object, where: str = "payload") -> None:
    """Fail closed if any nested payload carries credential/raw/unit private keys."""
    try:
        shell_security.assert_no_private_keys(payload, where=where)
    except shell_security.ShellSecurityError as exc:
        raise ResponsiveLayoutError(exc.code, exc.message) from exc


def authorize_view_access(
    view_id: str,
    *,
    current_tenant_id: str | None = None,
    membership: Mapping[str, Any] | None = None,
    scopes: Sequence[str] | set[str] | frozenset[str] | None = None,
    shared_record: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Enforce E15-01 / three-collections plane and tenant isolation fail-closed."""
    spec = get_view_spec(view_id)
    scope_set = set(scopes) if scopes is not None else set()

    if spec.plane is Plane.SHARED_CATALOG:
        if current_tenant_id is not None or membership is not None:
            raise ResponsiveLayoutError(
                "tenant_context_on_shared_catalog",
                f"{view_id} is on shared_catalog and forbids tenant context",
            )
        if shared_record is not None:
            assert_shared_catalog_safe(shared_record, where="shared_record")
        if scopes is not None and spec.required_scope not in scope_set:
            return {
                "allowed": False,
                "status": "denied",
                "code": "missing_scope",
                "http_status": 403,
                "error_code": "UAD_AUTH_FORBIDDEN",
                "plane": spec.plane.value,
                "collection": spec.collection,
            }
        return {
            "allowed": True,
            "status": "authorized",
            "code": None,
            "http_status": 200,
            "error_code": None,
            "plane": spec.plane.value,
            "collection": spec.collection,
        }

    # Private user/device plane (user_data)
    if not current_tenant_id:
        return {
            "allowed": False,
            "status": "denied",
            "code": "tenant_context_required",
            "http_status": 401,
            "error_code": "UAD_AUTH_UNAUTHENTICATED",
            "plane": spec.plane.value,
            "collection": spec.collection,
        }
    try:
        validate_tenant_id(current_tenant_id)
    except Exception as exc:
        raise ResponsiveLayoutError("invalid_tenant_id", "invalid session tenant_id") from exc

    if not isinstance(membership, Mapping):
        return _denied_result(spec, "membership_missing")

    m_status = membership.get("status")
    if m_status not in MEMBERSHIP_STATUSES:
        raise ResponsiveLayoutError("invalid_membership_status", f"unknown status {m_status!r}")
    if m_status in {"revoked", "expired", "missing"}:
        return _denied_result(spec, f"membership_{m_status}")
    if membership.get("tenant_id") != current_tenant_id:
        return _denied_result(spec, "tenant_mismatch")
    if scopes is not None and spec.required_scope not in scope_set:
        return _denied_result(spec, "missing_scope")

    return {
        "allowed": True,
        "status": "authorized",
        "code": None,
        "http_status": 200,
        "error_code": None,
        "plane": spec.plane.value,
        "collection": spec.collection,
    }


def _denied_result(spec: ResponsiveViewSpec, code: str) -> dict[str, Any]:
    return {
        "allowed": False,
        "status": "denied",
        "code": code,
        "http_status": 403,
        "error_code": "UAD_AUTH_FORBIDDEN",
        "plane": spec.plane.value,
        "collection": spec.collection,
    }


def _validate_int_range(value: Any, *, field: str, code: str, min_val: int, max_val: int | None = None) -> int:
    if not isinstance(value, int) or isinstance(value, bool):
        raise ResponsiveLayoutError(code, f"{field} must be an integer")
    if value < min_val or (max_val is not None and value > max_val):
        bound = f"{min_val}..{max_val}" if max_val is not None else f">= {min_val}"
        raise ResponsiveLayoutError(code, f"{field} must be {bound}, got {value}")
    return value


def classify_breakpoint(
    width_px: int,
    height_px: int = 720,
    text_zoom_pct: int = 100,
) -> dict[str, Any]:
    """Classify viewport width and text zoom into agreed mobile/tablet/desktop bands."""
    _validate_int_range(
        width_px,
        field="width_px",
        code="unsupported_viewport_width",
        min_val=MIN_VIEWPORT_WIDTH_PX,
    )
    _validate_int_range(
        height_px,
        field="height_px",
        code="unsupported_viewport_height",
        min_val=MIN_VIEWPORT_HEIGHT_PX,
    )
    _validate_int_range(
        text_zoom_pct,
        field="text_zoom_pct",
        code="unsupported_text_zoom",
        min_val=MIN_TEXT_ZOOM_PCT,
        max_val=MAX_TEXT_ZOOM_PCT,
    )

    if width_px < MOBILE_BREAKPOINT_PX:
        base_breakpoint = "mobile"
    elif width_px < TABLET_BREAKPOINT_PX:
        base_breakpoint = "tablet"
    else:
        base_breakpoint = "desktop"

    effective_css_width_px = max(1, (width_px * 100) // text_zoom_pct)
    if base_breakpoint == "mobile" or effective_css_width_px < MOBILE_BREAKPOINT_PX:
        effective_breakpoint = "mobile"
    elif base_breakpoint == "tablet" or effective_css_width_px < TABLET_BREAKPOINT_PX:
        effective_breakpoint = "tablet"
    else:
        effective_breakpoint = "desktop"

    reflow_required = (
        base_breakpoint == "mobile" or text_zoom_pct >= REFLOW_ZOOM_THRESHOLD_PCT
    )
    return {
        "width_px": width_px,
        "height_px": height_px,
        "text_zoom_pct": text_zoom_pct,
        "base_breakpoint": base_breakpoint,
        "effective_breakpoint": effective_breakpoint,
        "effective_css_width_px": effective_css_width_px,
        "reflow_required": reflow_required,
    }


def _validate_shell_landmarks(layout_snapshot: Mapping[str, Any]) -> set[str]:
    """Verify shell landmarks, skip link, and live regions remain intact across widths."""
    issues: set[str] = set()
    shell_contract = layout_snapshot.get("shell_a11y")
    if shell_contract is None:
        shell_contract = shell_a11y.a11y_contract()
    shell_issues = shell_a11y.validate_a11y_contract(shell_contract)
    for code in shell_issues:
        issues.add(f"shell_{code}")
    return issues


def _validate_action_entry(
    action_id: str,
    entry: Mapping[str, Any],
    action_map: Mapping[str, Any],
) -> set[str]:
    """Check one critical action entry for visibility, scrollability, size, and parity."""
    issues: set[str] = set()
    label = entry.get("label")
    if not isinstance(label, str) or not label.strip():
        issues.add("critical_action_missing_label")
    else:
        assert_non_private_text(label, where=f"action.{action_id}.label")

    if (
        entry.get("hidden") is True
        or entry.get("display_none") is True
        or entry.get("aria_hidden") is True
    ):
        issues.add("critical_action_hidden")

    if entry.get("scrollable_into_view") is not True or entry.get("clipped") is True:
        issues.add("critical_action_unscrollable")

    if entry.get("obscured") is True:
        issues.add("critical_action_obscured")

    w = entry.get("width_px", 0)
    h = entry.get("height_px", 0)
    if (
        not isinstance(w, (int, float))
        or not isinstance(h, (int, float))
        or isinstance(w, bool)
        or isinstance(h, bool)
        or w < MIN_TARGET_SIZE_PX
        or h < MIN_TARGET_SIZE_PX
    ):
        issues.add("touch_target_too_small")

    spacing = entry.get("spacing_px", MIN_TARGET_SPACING_PX)
    if (
        not isinstance(spacing, (int, float))
        or isinstance(spacing, bool)
        or spacing < MIN_TARGET_SPACING_PX
    ):
        issues.add("touch_target_spacing_insufficient")

    if entry.get("hover_only") is True:
        issues.add("hover_only_action_forbidden")
    if entry.get("keyboard_reachable") is not True:
        issues.add("critical_action_not_keyboard_reachable")
    if entry.get("touch_reachable") is not True:
        issues.add("critical_action_not_touch_reachable")

    if entry.get("placement") == "overflow_menu":
        trigger_id = entry.get("menu_trigger_id")
        trigger = action_map.get(trigger_id) if isinstance(trigger_id, str) else None
        if not isinstance(trigger, Mapping):
            issues.add("overflow_menu_trigger_missing")
        else:
            if (
                trigger.get("hidden") is True
                or trigger.get("scrollable_into_view") is not True
                or trigger.get("keyboard_reachable") is not True
                or trigger.get("touch_reachable") is not True
                or trigger.get("aria_expanded_supported") is not True
                or trigger.get("width_px", 0) < MIN_TARGET_SIZE_PX
                or trigger.get("height_px", 0) < MIN_TARGET_SIZE_PX
            ):
                issues.add("overflow_menu_trigger_inaccessible")

    return issues


def evaluate_responsive_layout(
    view_id: str,
    layout_snapshot: Mapping[str, Any],
    *,
    current_tenant_id: str | None = None,
    membership: Mapping[str, Any] | None = None,
    scopes: Sequence[str] | set[str] | frozenset[str] | None = None,
    shared_record: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Evaluate a responsive layout snapshot at a viewport width and zoom level."""
    spec = get_view_spec(view_id)
    access = authorize_view_access(
        view_id,
        current_tenant_id=current_tenant_id,
        membership=membership,
        scopes=scopes,
        shared_record=shared_record,
    )
    if not access["allowed"]:
        return {
            "passed": False,
            "authorized": False,
            "status": "denied",
            "code": access["code"],
            "http_status": access["http_status"],
            "error_code": access["error_code"],
            "plane": spec.plane.value,
            "collection": spec.collection,
            "violations": (access["code"],),
            "actions_rendered": 0,
            "capabilities": dict(PASSIVE_CAPABILITIES),
        }

    if not isinstance(layout_snapshot, Mapping):
        raise ResponsiveLayoutError("invalid_layout", "layout_snapshot must be a mapping")

    # Reject private keys embedded in snapshot metadata on shared catalog or layout output.
    if spec.plane is Plane.SHARED_CATALOG:
        assert_shared_catalog_safe(layout_snapshot, where="layout_snapshot")

    viewport = classify_breakpoint(
        layout_snapshot.get("width_px"),
        layout_snapshot.get("height_px", 720),
        layout_snapshot.get("text_zoom_pct", 100),
    )

    issues = _validate_shell_landmarks(layout_snapshot)

    if layout_snapshot.get("page_horizontal_overflow") is True:
        issues.add("page_horizontal_overflow")
    if layout_snapshot.get("text_clipped") is True:
        issues.add("text_clipped")
    if layout_snapshot.get("overlap_detected") is True:
        issues.add("layout_overlap_detected")

    # Tenant isolation check for private view rows if supplied.
    rows = layout_snapshot.get("rows")
    if rows is not None:
        if not isinstance(rows, Sequence) or isinstance(rows, (str, bytes)):
            raise ResponsiveLayoutError("invalid_rows", "rows must be a sequence")
        for idx, row in enumerate(rows):
            if not isinstance(row, Mapping):
                raise ResponsiveLayoutError("invalid_row", f"row[{idx}] must be a mapping")
            if spec.plane is Plane.PRIVATE_USER_DEVICE:
                if row.get("tenant_id") != current_tenant_id:
                    raise ResponsiveLayoutError(
                        "cross_tenant_record",
                        f"row[{idx}] belongs to another tenant",
                    )
            else:
                assert_shared_catalog_safe(row, where=f"row[{idx}]")

    raw_actions = layout_snapshot.get("actions")
    if not isinstance(raw_actions, Mapping):
        issues.add("actions_missing")
        raw_actions = {}

    preserved_actions: list[str] = []
    for action_id in spec.critical_actions:
        entry = raw_actions.get(action_id)
        if not isinstance(entry, Mapping):
            issues.add("critical_action_missing")
            continue
        action_issues = _validate_action_entry(action_id, entry, raw_actions)
        issues.update(action_issues)
        if not action_issues:
            preserved_actions.append(action_id)

    raw_info = layout_snapshot.get("preserved_info")
    if not isinstance(raw_info, Mapping):
        issues.add("preserved_info_missing")
        raw_info = {}

    preserved_info: list[str] = []
    for field_name in spec.required_info_fields:
        info_entry = raw_info.get(field_name)
        if not isinstance(info_entry, Mapping):
            issues.add("information_field_dropped")
            continue
        if info_entry.get("visible_at_breakpoint") is not True:
            issues.add("information_field_hidden")
        if info_entry.get("clipped") is True:
            issues.add("information_field_clipped")
        text_val = info_entry.get("text")
        if isinstance(text_val, str) and text_val:
            assert_non_private_text(text_val, where=f"preserved_info.{field_name}.text")
        prov = info_entry.get("provenance_status")
        if prov is not None:
            if prov not in PROVENANCE_STATES:
                raise ResponsiveLayoutError(
                    "invalid_provenance_status", f"unknown provenance status {prov!r}"
                )
            if prov in {"unverified", "conflicting", "unknown"}:
                if info_entry.get("visible_at_breakpoint") is not True:
                    issues.add("unverified_provenance_hidden")
                if info_entry.get("non_color_only") is not True:
                    issues.add("color_only_provenance")
        if info_entry.get("visible_at_breakpoint") is True and info_entry.get("clipped") is not True:
            preserved_info.append(field_name)

    if spec.view_id == "consent-interface":
        opt_in_default = raw_info.get("compute_opt_in_unchecked_default", {})
        if isinstance(opt_in_default, Mapping) and opt_in_default.get("checked") is True:
            issues.add("compute_opt_in_prechecked_forbidden")

    comparison_result: dict[str, Any] | None = None
    if spec.wide_comparison:
        comp_spec = layout_snapshot.get("wide_comparison")
        if not isinstance(comp_spec, Mapping):
            issues.add("wide_comparison_spec_missing")
        else:
            comparison_result = evaluate_wide_comparison(
                view_id,
                {
                    **comp_spec,
                    "width_px": viewport["width_px"],
                    "height_px": viewport["height_px"],
                    "text_zoom_pct": viewport["text_zoom_pct"],
                },
                scopes=scopes,
                shared_record=shared_record,
            )
            issues.update(comparison_result["violations"])

    sorted_violations = tuple(sorted(issues))
    return {
        "passed": len(sorted_violations) == 0,
        "authorized": True,
        "status": "passed" if not sorted_violations else "failed",
        "view_id": spec.view_id,
        "route": spec.route,
        "plane": spec.plane.value,
        "collection": spec.collection,
        "viewport": viewport,
        "critical_actions_required": list(spec.critical_actions),
        "critical_actions_preserved": preserved_actions,
        "information_fields_required": list(spec.required_info_fields),
        "information_fields_preserved": preserved_info,
        "wide_comparison": comparison_result,
        "violations": sorted_violations,
        "capabilities": dict(PASSIVE_CAPABILITIES),
    }


def evaluate_long_label(label_spec: Mapping[str, Any]) -> dict[str, Any]:
    """Verify long labels wrap or expose full text cleanly without clipping or overflow."""
    if not isinstance(label_spec, Mapping):
        raise ResponsiveLayoutError("invalid_label_spec", "label_spec must be a mapping")

    text = label_spec.get("text")
    if not isinstance(text, str) or not text.strip():
        raise ResponsiveLayoutError("empty_label", "label text must be a non-empty string")
    assert_non_private_text(text, where="long_label.text")

    viewport = classify_breakpoint(
        label_spec.get("width_px", 320),
        label_spec.get("height_px", 568),
        label_spec.get("text_zoom_pct", 100),
    )

    wrap_policy = label_spec.get("wrap_policy")
    if wrap_policy not in LONG_LABEL_POLICIES:
        raise ResponsiveLayoutError(
            "invalid_wrap_policy", f"unknown wrap_policy {wrap_policy!r}"
        )

    issues: set[str] = set()
    if wrap_policy in {"clip", "overflow_hidden"}:
        issues.add("label_clipped_or_hidden")

    if label_spec.get("clipped") is True:
        issues.add("label_clipped_or_hidden")
    if label_spec.get("horizontal_overflow") is True:
        issues.add("label_horizontal_overflow")
    if label_spec.get("overlaps_adjacent") is True:
        issues.add("label_overlaps_adjacent")

    line_height = label_spec.get("line_height_ratio", 1.4)
    if (
        not isinstance(line_height, (int, float))
        or isinstance(line_height, bool)
        or line_height < MIN_LINE_HEIGHT_RATIO
    ):
        issues.add("line_height_too_tight")

    if wrap_policy == "ellipsis_with_full_disclosure":
        if label_spec.get("hover_only_disclosure") is True:
            issues.add("hover_only_disclosure_forbidden")
        if label_spec.get("full_text_accessible") is not True:
            issues.add("long_label_loses_information")
        if label_spec.get("disclosure_keyboard_and_touch") is not True:
            issues.add("long_label_disclosure_inaccessible")

    if label_spec.get("contains_provenance_badge") is True:
        if label_spec.get("badge_truncated") is True:
            issues.add("provenance_badge_truncated")
        if label_spec.get("non_color_only") is not True:
            issues.add("color_only_provenance")

    violations = tuple(sorted(issues))
    return {
        "passed": len(violations) == 0,
        "char_length": len(text),
        "wrap_policy": wrap_policy,
        "viewport": viewport,
        "violations": violations,
    }


def evaluate_wide_comparison(
    view_id: str,
    comparison_spec: Mapping[str, Any],
    *,
    scopes: Sequence[str] | set[str] | frozenset[str] | None = None,
    shared_record: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Verify wide multi-column comparisons offer accessible alternatives on narrow/zoomed widths."""
    spec = get_view_spec(view_id)
    if not spec.wide_comparison:
        raise ResponsiveLayoutError(
            "not_a_wide_comparison_view",
            f"{view_id} is not configured as a wide comparison view",
        )

    access = authorize_view_access(
        view_id,
        scopes=scopes,
        shared_record=shared_record,
    )
    if not access["allowed"]:
        return {
            "passed": False,
            "authorized": False,
            "code": access["code"],
            "violations": (access["code"],),
        }

    if not isinstance(comparison_spec, Mapping):
        raise ResponsiveLayoutError(
            "invalid_comparison_spec", "comparison_spec must be a mapping"
        )
    assert_shared_catalog_safe(comparison_spec, where="comparison_spec")

    viewport = classify_breakpoint(
        comparison_spec.get("width_px", 375),
        comparison_spec.get("height_px", 667),
        comparison_spec.get("text_zoom_pct", 100),
    )

    column_count = comparison_spec.get("column_count", 3)
    _validate_int_range(
        column_count,
        field="column_count",
        code="invalid_column_count",
        min_val=2,
    )

    active_mode = comparison_spec.get("active_mode")
    if active_mode not in WIDE_COMPARISON_MODES:
        raise ResponsiveLayoutError(
            "unknown_comparison_mode", f"unknown wide comparison mode {active_mode!r}"
        )

    alternatives_raw = comparison_spec.get("available_alternatives", ())
    if not isinstance(alternatives_raw, Sequence) or isinstance(alternatives_raw, (str, bytes)):
        raise ResponsiveLayoutError(
            "invalid_alternatives", "available_alternatives must be a sequence"
        )
    available_alternatives = tuple(alternatives_raw)
    for mode in available_alternatives:
        if mode not in WIDE_COMPARISON_MODES:
            raise ResponsiveLayoutError(
                "unknown_comparison_mode", f"unknown alternative mode {mode!r}"
            )

    issues: set[str] = set()
    if comparison_spec.get("page_horizontal_overflow") is True:
        issues.add("page_horizontal_overflow")

    dropped_columns = comparison_spec.get("dropped_columns", ())
    if dropped_columns:
        issues.add("comparison_columns_dropped")

    dropped_statuses = comparison_spec.get("dropped_statuses", ())
    if dropped_statuses:
        issues.add("comparison_statuses_dropped")

    if comparison_spec.get("inferred_differences", 0) != 0:
        issues.add("comparison_difference_inferred")

    narrow_or_zoomed = (
        viewport["effective_breakpoint"] in {"mobile", "tablet"}
        or viewport["text_zoom_pct"] >= REFLOW_ZOOM_THRESHOLD_PCT
        or comparison_spec.get("table_overflows_viewport") is True
    )

    if not (set(available_alternatives) & ACCESSIBLE_NARROW_ALTERNATIVES):
        issues.add("no_accessible_narrow_alternative_declared")

    if narrow_or_zoomed and active_mode == "table":
        issues.add("wide_comparison_lacks_accessible_alternative")

    if (
        viewport["effective_breakpoint"] == "mobile"
        and viewport["text_zoom_pct"] >= REFLOW_ZOOM_THRESHOLD_PCT
        and active_mode == "scoped_scroll_region"
    ):
        issues.add("zoomed_mobile_requires_stacked_or_switcher")

    if active_mode == "table":
        if comparison_spec.get("table_role") != "table":
            issues.add("comparison_table_role_missing")
        if comparison_spec.get("has_caption") is not True:
            issues.add("comparison_table_caption_missing")
        if comparison_spec.get("has_col_scope") is not True or comparison_spec.get("has_row_scope") is not True:
            issues.add("comparison_table_header_scope_missing")

    elif active_mode == "scoped_scroll_region":
        if comparison_spec.get("region_role") != "region":
            issues.add("scroll_region_role_missing")
        aria_label = comparison_spec.get("region_aria_label")
        if not isinstance(aria_label, str) or not aria_label.strip():
            issues.add("scroll_region_aria_label_missing")
        else:
            assert_non_private_text(aria_label, where="comparison.region_aria_label")
        if comparison_spec.get("region_focusable") is not True:
            issues.add("scroll_region_not_focusable")
        if comparison_spec.get("sticky_row_header") is not True:
            issues.add("scroll_region_missing_sticky_row_header")
        if comparison_spec.get("keyboard_scrollable") is not True:
            issues.add("scroll_region_not_keyboard_scrollable")
        if comparison_spec.get("scroll_buttons_available") is not True:
            issues.add("scroll_region_missing_button_controls")

    elif active_mode == "stacked_cards":
        if comparison_spec.get("preserves_side_headings") is not True:
            issues.add("stacked_cards_missing_side_headings")
        if comparison_spec.get("preserves_units_and_provenance") is not True:
            issues.add("stacked_cards_lost_units_or_provenance")

    elif active_mode == "column_switcher":
        if comparison_spec.get("switcher_keyboard_accessible") is not True:
            issues.add("column_switcher_not_keyboard_accessible")
        if comparison_spec.get("switcher_touch_target_px", 0) < MIN_TARGET_SIZE_PX:
            issues.add("column_switcher_target_too_small")
        if comparison_spec.get("exposes_all_columns") is not True:
            issues.add("column_switcher_hides_columns")

    # Validate individual comparison rows if provided.
    rows = comparison_spec.get("rows", ())
    if not isinstance(rows, Sequence) or isinstance(rows, (str, bytes)):
        raise ResponsiveLayoutError("invalid_comparison_rows", "rows must be a sequence")
    for idx, row in enumerate(rows):
        if not isinstance(row, Mapping):
            raise ResponsiveLayoutError("invalid_comparison_row", f"row[{idx}] must be a mapping")
        assert_shared_catalog_safe(row, where=f"comparison.rows[{idx}]")
        status = row.get("comparison_status")
        if status is not None and status not in COMPARISON_STATUSES:
            raise ResponsiveLayoutError(
                "invalid_comparison_status", f"unknown comparison_status {status!r}"
            )
        label = row.get("attribute_label")
        if isinstance(label, str) and label:
            assert_non_private_text(label, where=f"comparison.rows[{idx}].attribute_label")

    violations = tuple(sorted(issues))
    return {
        "passed": len(violations) == 0,
        "authorized": True,
        "view_id": spec.view_id,
        "collection": spec.collection,
        "viewport": viewport,
        "active_mode": active_mode,
        "available_alternatives": list(available_alternatives),
        "narrow_or_zoomed": narrow_or_zoomed,
        "violations": violations,
    }


class ResponsiveInteractionSession:
    """Deterministic touch and keyboard interaction state machine for responsive views."""

    def __init__(
        self,
        *,
        view_id: str,
        width_px: int,
        height_px: int = 720,
        text_zoom_pct: int = 100,
        controls: Sequence[Mapping[str, Any]],
        comparison_mode: str = "stacked_cards",
        available_comparison_modes: Sequence[str] = ("stacked_cards", "column_switcher"),
        max_scroll_px: int = 320,
        current_tenant_id: str | None = None,
        membership: Mapping[str, Any] | None = None,
        scopes: Sequence[str] | set[str] | frozenset[str] | None = None,
    ) -> None:
        self.spec = get_view_spec(view_id)
        access = authorize_view_access(
            view_id,
            current_tenant_id=current_tenant_id,
            membership=membership,
            scopes=scopes,
        )
        if not access["allowed"]:
            raise ResponsiveLayoutError(access["code"], "view access denied")

        self.tenant_id = current_tenant_id
        self.scopes = frozenset(scopes) if scopes is not None else frozenset()
        self.viewport = classify_breakpoint(width_px, height_px, text_zoom_pct)
        self.controls: list[dict[str, Any]] = []
        self.control_by_id: dict[str, dict[str, Any]] = {}
        self.cached_items: list[dict[str, Any]] = [{"cached_view": view_id}]

        for item in controls:
            cid = item.get("id")
            label = item.get("label", "")
            if not isinstance(cid, str) or not cid:
                raise ResponsiveLayoutError("invalid_control", "control id must be non-empty")
            if not isinstance(label, str) or not label.strip():
                raise ResponsiveLayoutError("invalid_control", f"control {cid} label missing")
            assert_non_private_text(label, where=f"control.{cid}.label")
            entry = dict(item)
            self.controls.append(entry)
            self.control_by_id[cid] = entry

        if not self.controls:
            raise ResponsiveLayoutError("empty_controls", "at least one control is required")
        if self.controls[0]["id"] != "skip-to-main-content":
            raise ResponsiveLayoutError(
                "skip_link_not_first",
                "first focusable control must be skip-to-main-content",
            )

        self.active_index = 0
        self.drawer_open = False
        self.overflow_menu_open = False
        self.drawer_trigger_id = next(
            (c["id"] for c in self.controls if c.get("kind") == "drawer_trigger"), None
        )
        self.overflow_trigger_id = next(
            (c["id"] for c in self.controls if c.get("kind") == "overflow_trigger"), None
        )
        self.comparison_mode = comparison_mode
        self.available_comparison_modes = tuple(available_comparison_modes)
        self.active_column_index = 0
        self.scroll_offset_px = 0
        self.max_scroll_px = max(0, int(max_scroll_px))
        self.focus_trapped = False
        self.last_action_activated: str | None = None
        self.last_announcement = (
            f"Loaded {self.spec.title} at {self.viewport['effective_breakpoint']} layout."
        )
        self.politeness = "polite"

    def _visible_indices(self) -> list[int]:
        indices: list[int] = []
        for idx, ctrl in enumerate(self.controls):
            if ctrl.get("hidden") is True:
                continue
            if ctrl.get("in_drawer") is True and not self.drawer_open:
                continue
            if ctrl.get("in_overflow_menu") is True and not self.overflow_menu_open:
                continue
            indices.append(idx)
        return indices

    def press_key(self, key: str) -> dict[str, Any]:
        """Simulate one keyboard interaction and return updated focus/layout state."""
        if key not in SUPPORTED_KEYS:
            raise ResponsiveLayoutError("unsupported_key", f"unsupported key {key!r}")

        visible = self._visible_indices()
        current_ctrl = self.controls[self.active_index]

        if key == "Tab":
            pos = visible.index(self.active_index) if self.active_index in visible else -1
            if pos + 1 < len(visible):
                self.active_index = visible[pos + 1]
                self.focus_trapped = False
                self._announce(f"Focused {self.controls[self.active_index]['label']}.")
            else:
                self.focus_trapped = False
                self._announce(f"Exited {self.spec.title} focus order cleanly.")
        elif key == "Shift+Tab":
            pos = visible.index(self.active_index) if self.active_index in visible else 0
            if pos > 0:
                self.active_index = visible[pos - 1]
                self.focus_trapped = False
                self._announce(f"Focused {self.controls[self.active_index]['label']}.")
            else:
                self.focus_trapped = False
                self._announce("Reached first focusable control.")
        elif key == "Escape":
            if self.overflow_menu_open:
                self.overflow_menu_open = False
                if self.overflow_trigger_id and self.overflow_trigger_id in self.control_by_id:
                    self.active_index = self._index_of(self.overflow_trigger_id)
                self._announce("Closed action menu; focus returned to trigger.")
            elif self.drawer_open:
                self.drawer_open = False
                if self.drawer_trigger_id and self.drawer_trigger_id in self.control_by_id:
                    self.active_index = self._index_of(self.drawer_trigger_id)
                self._announce("Closed navigation drawer; focus returned to trigger.")
            else:
                self.active_index = 0
                self._announce("Cleared active control focus cleanly.")
        elif key in {"Enter", "Space"}:
            self._activate_control(current_ctrl)
        elif key in {"ArrowRight", "ArrowLeft"}:
            self._handle_horizontal_arrow(current_ctrl, key)
        elif key in {"ArrowDown", "ArrowUp"}:
            pos = visible.index(self.active_index) if self.active_index in visible else 0
            step = 1 if key == "ArrowDown" else -1
            next_pos = max(0, min(len(visible) - 1, pos + step))
            self.active_index = visible[next_pos]
            self._announce(f"Moved to {self.controls[self.active_index]['label']}.")
        elif key == "Home":
            self.active_index = visible[0]
            self._announce(f"Moved to {self.controls[self.active_index]['label']}.")
        elif key == "End":
            self.active_index = visible[-1]
            self._announce(f"Moved to {self.controls[self.active_index]['label']}.")

        return self.snapshot()

    def touch_interact(self, gesture: str, target_id: str) -> dict[str, Any]:
        """Simulate a touch interaction (tap, scroll_into_view, swipe_region) fail-closed."""
        if gesture not in SUPPORTED_TOUCH_GESTURES:
            raise ResponsiveLayoutError(
                "unsupported_touch_gesture", f"unsupported touch gesture {gesture!r}"
            )
        if target_id not in self.control_by_id:
            raise ResponsiveLayoutError(
                "unknown_touch_target", f"unknown control {target_id!r}"
            )
        ctrl = self.control_by_id[target_id]
        if ctrl.get("hidden") is True:
            raise ResponsiveLayoutError("touch_target_hidden", f"{target_id} is hidden")
        if ctrl.get("hover_only") is True:
            raise ResponsiveLayoutError(
                "hover_only_action_forbidden", f"{target_id} requires hover"
            )
        if gesture == "tap":
            if ctrl.get("width_px", 0) < MIN_TARGET_SIZE_PX or ctrl.get("height_px", 0) < MIN_TARGET_SIZE_PX:
                raise ResponsiveLayoutError(
                    "touch_target_too_small",
                    f"{target_id} target size is below {MIN_TARGET_SIZE_PX} px",
                )
            if ctrl.get("spacing_px", MIN_TARGET_SPACING_PX) < MIN_TARGET_SPACING_PX:
                raise ResponsiveLayoutError(
                    "touch_target_spacing_insufficient",
                    f"{target_id} spacing is below {MIN_TARGET_SPACING_PX} px",
                )
            self.active_index = self._index_of(target_id)
            self._activate_control(ctrl)
        elif gesture == "scroll_into_view":
            if ctrl.get("scrollable_into_view") is not True or ctrl.get("clipped") is True:
                raise ResponsiveLayoutError(
                    "critical_action_unscrollable",
                    f"{target_id} cannot scroll into view",
                )
            self.active_index = self._index_of(target_id)
            self._announce(f"Scrolled {ctrl['label']} into view.")
        elif gesture == "swipe_region":
            if ctrl.get("kind") != "scroll_region":
                raise ResponsiveLayoutError(
                    "not_a_scroll_region", f"{target_id} is not a comparison scroll region"
                )
            if ctrl.get("has_button_or_keyboard_fallback") is not True:
                raise ResponsiveLayoutError(
                    "swipe_without_single_pointer_alternative",
                    "horizontal swipe requires button/keyboard alternative (WCAG 2.5.1)",
                )
            self.active_index = self._index_of(target_id)
            self.scroll_offset_px = min(self.max_scroll_px, self.scroll_offset_px + 120)
            self._announce(
                f"Scrolled comparison region to {self.scroll_offset_px} of {self.max_scroll_px} px."
            )
        return self.snapshot()

    def switch_tenant(
        self,
        new_tenant_id: str,
        *,
        membership: Mapping[str, Any] | None,
        scopes: Sequence[str] | set[str] | frozenset[str] | None,
    ) -> dict[str, Any]:
        """Purge cached private state on tenant switch and re-authorize fail-closed."""
        if self.spec.plane is Plane.SHARED_CATALOG:
            raise ResponsiveLayoutError(
                "tenant_context_on_shared_catalog",
                "shared catalog view cannot switch tenant",
            )
        self.cached_items = []
        self.drawer_open = False
        self.overflow_menu_open = False
        self.active_index = 0
        self.last_action_activated = None
        decision = authorize_view_access(
            self.spec.view_id,
            current_tenant_id=new_tenant_id,
            membership=membership,
            scopes=scopes,
        )
        if not decision["allowed"]:
            self.tenant_id = None
            self.politeness = "assertive"
            self.last_announcement = shell_a11y.safe_message("denied", decision["error_code"])
            return {
                "allowed": False,
                "status": "denied",
                "code": decision["code"],
                "cached_items_cleared": True,
                "announcement": self.last_announcement,
                "politeness": self.politeness,
            }
        self.tenant_id = new_tenant_id
        self.scopes = frozenset(scopes or ())
        self._announce(f"Switched organization context for {self.spec.title}.")
        return {
            "allowed": True,
            "status": "authorized",
            "cached_items_cleared": True,
            "announcement": self.last_announcement,
            "politeness": self.politeness,
        }

    def _index_of(self, control_id: str) -> int:
        for idx, ctrl in enumerate(self.controls):
            if ctrl["id"] == control_id:
                return idx
        raise ResponsiveLayoutError("unknown_control", f"missing control {control_id!r}")

    def _activate_control(self, ctrl: Mapping[str, Any]) -> None:
        kind = ctrl.get("kind", "action")
        cid = ctrl["id"]
        if cid == "skip-to-main-content":
            self.active_index = self._index_of(cid)
            self._announce("Skipped to main content.")
            return
        if kind == "drawer_trigger":
            self.drawer_open = not self.drawer_open
            self._announce(
                "Opened navigation drawer." if self.drawer_open else "Closed navigation drawer."
            )
            return
        if kind == "overflow_trigger":
            self.overflow_menu_open = not self.overflow_menu_open
            self._announce(
                "Opened action menu." if self.overflow_menu_open else "Closed action menu."
            )
            return
        if kind == "compare_mode_switcher":
            if self.available_comparison_modes:
                idx = (
                    self.available_comparison_modes.index(self.comparison_mode) + 1
                    if self.comparison_mode in self.available_comparison_modes
                    else 0
                ) % len(self.available_comparison_modes)
                self.comparison_mode = self.available_comparison_modes[idx]
            self.last_action_activated = cid
            self._announce(f"Switched comparison view to {self.comparison_mode}.")
            return
        if kind == "scroll_button_next":
            self.scroll_offset_px = min(self.max_scroll_px, self.scroll_offset_px + 120)
            self.last_action_activated = cid
            self._announce(
                f"Scrolled comparison forward to {self.scroll_offset_px} of {self.max_scroll_px} px."
            )
            return
        if kind == "scroll_button_prev":
            self.scroll_offset_px = max(0, self.scroll_offset_px - 120)
            self.last_action_activated = cid
            self._announce(
                f"Scrolled comparison back to {self.scroll_offset_px} of {self.max_scroll_px} px."
            )
            return
        self.last_action_activated = cid
        self._announce(f"Activated {ctrl['label']}.")

    def _handle_horizontal_arrow(self, ctrl: Mapping[str, Any], key: str) -> None:
        kind = ctrl.get("kind")
        if kind == "scroll_region":
            delta = 120 if key == "ArrowRight" else -120
            self.scroll_offset_px = max(0, min(self.max_scroll_px, self.scroll_offset_px + delta))
            self._announce(
                f"Scrolled comparison region to {self.scroll_offset_px} of {self.max_scroll_px} px."
            )
        elif kind == "column_switcher":
            step = 1 if key == "ArrowRight" else -1
            self.active_column_index = max(0, min(1, self.active_column_index + step))
            side = "Left item" if self.active_column_index == 0 else "Right item"
            self._announce(f"Selected {side} in column switcher.")

    def _announce(self, message: str) -> None:
        assert_non_private_text(message, where="interaction.announcement")
        self.politeness = "polite"
        self.last_announcement = message

    def snapshot(self) -> dict[str, Any]:
        """Return the current interaction and accessibility state snapshot."""
        active_ctrl = self.controls[self.active_index]
        return {
            "view_id": self.spec.view_id,
            "viewport": dict(self.viewport),
            "active_control_id": active_ctrl["id"],
            "active_control_label": active_ctrl["label"],
            "drawer_open": self.drawer_open,
            "overflow_menu_open": self.overflow_menu_open,
            "comparison_mode": self.comparison_mode,
            "active_column_index": self.active_column_index,
            "scroll_offset_px": self.scroll_offset_px,
            "focus_trapped": self.focus_trapped,
            "last_action_activated": self.last_action_activated,
            "last_announcement": self.last_announcement,
            "politeness": self.politeness,
            "cached_items_count": len(self.cached_items),
        }


def evaluate_boundary_state(
    *,
    loading: bool = False,
    elapsed_ms: int = 0,
    http_status: int | None = None,
    code: str | None = None,
    item_count: int = 0,
    width_px: int = 320,
    text_zoom_pct: int = 100,
    recovery_action_visible: bool = True,
) -> dict[str, Any]:
    """Evaluate responsive boundary state (loading, slow, ready, empty, denied, error)."""
    viewport = classify_breakpoint(width_px, 568, text_zoom_pct)

    if loading:
        boundary = "slow" if elapsed_ms >= SLOW_THRESHOLD_MS else "loading"
        ann = shell_a11y.announce(boundary)
        return {
            "boundary": boundary,
            "aria_busy": True,
            "aria_live": ann["aria_live"],
            "role": ann["role"],
            "focus_target": ann["focus"],
            "message": ann["message"],
            "retryable": False,
            "recovery_action_accessible": True,
            "viewport": viewport,
        }

    if http_status in DENIED_HTTP_STATUSES:
        resolved_code = code or DEFAULT_STATUS_CODE.get(http_status)
        ann = shell_a11y.announce("denied", resolved_code)
        return {
            "boundary": "denied",
            "code": resolved_code,
            "aria_busy": False,
            "aria_live": ann["aria_live"],
            "role": ann["role"],
            "focus_target": ann["focus"],
            "message": ann["message"],
            "retryable": False,
            "recovery_action_accessible": bool(recovery_action_visible),
            "viewport": viewport,
        }

    if http_status is not None and http_status >= 400:
        resolved_code = code or DEFAULT_STATUS_CODE.get(http_status)
        if resolved_code is not None and resolved_code in ERROR_CATALOG:
            spec = ERROR_CATALOG[resolved_code]
            if spec.http_status != http_status:
                raise ResponsiveLayoutError(
                    "ambiguous_error_mapping",
                    f"{resolved_code} requires {spec.http_status}, got {http_status}",
                )
            retryable = spec.retryable
            message = spec.default_message
        else:
            retryable = False
            message = STATUS_FALLBACK_MESSAGE.get(http_status, GENERIC_ERROR_MESSAGE)
        ann = shell_a11y.announce("error", resolved_code)
        return {
            "boundary": "error",
            "code": resolved_code,
            "aria_busy": False,
            "aria_live": ann["aria_live"],
            "role": ann["role"],
            "focus_target": ann["focus"],
            "message": message,
            "retryable": retryable,
            "recovery_action_accessible": bool(recovery_action_visible),
            "viewport": viewport,
        }

    boundary = "empty" if item_count == 0 else "ready"
    ann = shell_a11y.announce(boundary)
    return {
        "boundary": boundary,
        "aria_busy": False,
        "aria_live": ann["aria_live"],
        "role": ann["role"],
        "focus_target": ann["focus"],
        "message": ann["message"],
        "retryable": False,
        "recovery_action_accessible": bool(recovery_action_visible),
        "viewport": viewport,
    }


def render_breakpoint_table() -> str:
    """Render the canonical Markdown table of agreed viewport widths."""
    lines = [
        "| preset | width_px | height_px | band |",
        "|---|---|---|---|",
    ]
    for preset, width, height, band in AGREED_VIEWPORTS:
        lines.append(f"| `{preset}` | {width} | {height} | `{band}` |")
    return "\n".join(lines)


def render_view_table() -> str:
    """Render the canonical Markdown table of responsive views and critical actions."""
    lines = [
        "| view_id | route | plane | collection | wide_comparison | critical_actions |",
        "|---|---|---|---|---|---|",
    ]
    for view_id, spec in VIEW_SPECS.items():
        actions = ", ".join(f"`{a}`" for a in spec.critical_actions)
        lines.append(
            f"| `{view_id}` | `{spec.route}` | `{spec.plane.value}` | `{spec.collection}` "
            f"| `{spec.wide_comparison}` | {actions} |"
        )
    return "\n".join(lines)


def load_fixture(path: Path | None = None) -> dict[str, Any]:
    """Load the synthetic responsive layout fixture and verify its synthetic marker."""
    fixture_path = path or (Path(__file__).resolve().parent / "fixtures.json")
    data = json.loads(fixture_path.read_text(encoding="utf-8"))
    if data.get("synthetic") is not True:
        raise ResponsiveLayoutError(
            "non_synthetic_fixture", "responsive layout fixture must set synthetic=true"
        )
    return data
