"""Keyboard, semantics, and manual assistive-device verification model (E15-19, UAD-E15-WP19-T01, #1152).

Stdlib only (Python 3.12+). Flat module (no ``__init__.py``) inside
``apps/dashboard/a11y/verification/`` so full-repo pytest runs never collide.

Models and verifies accessibility acceptance across UAD's dashboard planes and
three independent collections (``user_data``, ``hardware_catalog``,
``software_catalog``):

- **key task paths**: tenant-scoped private workflows (device inventory table,
  device detail & on-demand evidence disclosure, observed installations list,
  scoped search, resource query filters) and tenant-agnostic shared-catalog
  workflows (hardware compare, software compare, catalog search/filters);
- **keyboard & visible focus**: deterministic Tab/Shift+Tab order starting at
  the skip link (``#main-content``), zero keyboard traps, visible unobscured
  focus indicators (WCAG 2.2 2.4.7 & 2.4.11), 44x44 px targets, and predictable
  focused-row navigation and focus recovery on sort/filter/removal;
- **screen-reader announcements & clear status**: polite ``status-region`` vs
  assertive ``alert-region`` live announcements, ``aria-busy`` boundaries,
  non-color-only status/provenance clarity (``unverified``, ``conflicting``,
  ``unknown``, ``passive_only``), and zero private identifier leakage;
- **automated + manual device evidence**: offline deterministic Axe-compatible
  structural verification paired with manual assistive-device checklists
  (focused row changes and screen-reader announcements); automated results
  **never** substitute for manual device evidence.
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
AXE_SPEC_VERSION = "4.10.0-offline-model"
PAGE_TITLE = "Accessibility verification"
PAGE_HEADING_ID = "a11y-verification-heading"
MAIN_LANDMARK = "main-content"
SLOW_THRESHOLD_MS = 1500

MIN_FOCUS_OUTLINE_PX = 2
MIN_FOCUS_CONTRAST_RATIO = 3.0
MIN_TEXT_CONTRAST_RATIO = 4.5
MIN_TARGET_SIZE_PX = shell_a11y.TARGET_SIZE_PX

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

PRIVATE_VALUE_HANDLE_RE = re.compile(
    r"\b(?:dev|tnt|unit|usr|enr|inst|obs)_[0-9a-f]{8,}\b", re.IGNORECASE
)
PRIVATE_PREFIX_RE = re.compile(
    r"(?i)\b(?:serial(?:_number)?|tenant(?:_id)?|device(?:_id)?|unit(?:_serial)?|"
    r"udid|enrollment(?:_id)?|mac(?:_address)?|email|token|secret|password|api_key|"
    r"raw_payload|raw_value|raw_excerpt)\s*[:=]"
)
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
        "raw_excerpt",
    }
)

PASSIVE_CAPABILITIES: dict[str, Any] = {
    "read_only": True,
    "passive_only": True,
    "compute_opt_in_required": True,
    "raw_export_allowed": False,
    "actions": [],
}

ROW_NAV_KEYS = frozenset(
    {
        "ArrowDown",
        "ArrowUp",
        "Home",
        "End",
        "PageDown",
        "PageUp",
        "Enter",
        "Space",
        "Escape",
        "Tab",
        "Shift+Tab",
    }
)

ASSISTIVE_DEVICE_PROFILES: dict[str, dict[str, str]] = {
    "nvda_firefox_windows": {
        "screen_reader": "NVDA",
        "browser": "Firefox",
        "os": "Windows",
        "input_mode": "keyboard+screen_reader",
    },
    "jaws_edge_windows": {
        "screen_reader": "JAWS",
        "browser": "Edge",
        "os": "Windows",
        "input_mode": "keyboard+screen_reader",
    },
    "voiceover_safari_macos": {
        "screen_reader": "VoiceOver",
        "browser": "Safari",
        "os": "macOS",
        "input_mode": "keyboard+screen_reader",
    },
    "voiceover_ios": {
        "screen_reader": "VoiceOver",
        "browser": "Safari",
        "os": "iOS",
        "input_mode": "touch+screen_reader",
    },
    "talkback_chrome_android": {
        "screen_reader": "TalkBack",
        "browser": "Chrome",
        "os": "Android",
        "input_mode": "touch+screen_reader",
    },
    "orca_firefox_linux": {
        "screen_reader": "Orca",
        "browser": "Firefox",
        "os": "Linux",
        "input_mode": "keyboard+screen_reader",
    },
    "keyboard_only_desktop": {
        "screen_reader": "none",
        "browser": "Desktop",
        "os": "Cross-platform",
        "input_mode": "keyboard_only",
    },
}

MANUAL_CHECK_STATUSES = frozenset({"passed", "failed", "not_run", "blocked"})


class A11yVerificationError(ValueError):
    """Fail-closed accessibility verification, boundary, or privacy error."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message


@dataclass(frozen=True)
class TaskPathSpec:
    """One key dashboard task path governed by E15-19 verification."""

    task_id: str
    route: str
    plane: Plane
    collection: str
    required_scope: str
    primary_role: str
    keyboard_keys: tuple[str, ...]
    focus_target: str
    announcement_region: str
    row_navigation_required: bool
    title: str


TASK_PATH_SPECS: dict[str, TaskPathSpec] = {
    "inventory-devices-table": TaskPathSpec(
        task_id="inventory-devices-table",
        route="/inventory/devices",
        plane=Plane.PRIVATE_USER_DEVICE,
        collection="user_data",
        required_scope="tenant:read",
        primary_role="table",
        keyboard_keys=(
            "Tab",
            "Shift+Tab",
            "ArrowDown",
            "ArrowUp",
            "Home",
            "End",
            "Enter",
            "Space",
            "Escape",
        ),
        focus_target="device-inventory-table",
        announcement_region="status-region",
        row_navigation_required=True,
        title="Device inventory table navigation",
    ),
    "device-details-evidence": TaskPathSpec(
        task_id="device-details-evidence",
        route="/devices/selection/evidence/source",
        plane=Plane.PRIVATE_USER_DEVICE,
        collection="user_data",
        required_scope="tenant:read",
        primary_role="region",
        keyboard_keys=("Tab", "Shift+Tab", "Enter", "Space", "Escape"),
        focus_target="source-evidence-toggle",
        announcement_region="status-region",
        row_navigation_required=False,
        title="Device details and on-demand source evidence",
    ),
    "installations-list": TaskPathSpec(
        task_id="installations-list",
        route="/inventory/software",
        plane=Plane.PRIVATE_USER_DEVICE,
        collection="user_data",
        required_scope="tenant:read",
        primary_role="table",
        keyboard_keys=(
            "Tab",
            "Shift+Tab",
            "ArrowDown",
            "ArrowUp",
            "Home",
            "End",
            "Enter",
            "Escape",
        ),
        focus_target="installations-table",
        announcement_region="status-region",
        row_navigation_required=True,
        title="Observed software installations list",
    ),
    "scoped-search": TaskPathSpec(
        task_id="scoped-search",
        route="/search",
        plane=Plane.PRIVATE_USER_DEVICE,
        collection="user_data",
        required_scope="tenant:read",
        primary_role="combobox",
        keyboard_keys=(
            "Tab",
            "Shift+Tab",
            "ArrowDown",
            "ArrowUp",
            "Home",
            "End",
            "Enter",
            "Space",
            "Escape",
        ),
        focus_target="search-input",
        announcement_region="status-region",
        row_navigation_required=True,
        title="Scoped search combobox and results",
    ),
    "query-filters": TaskPathSpec(
        task_id="query-filters",
        route="/inventory/devices",
        plane=Plane.PRIVATE_USER_DEVICE,
        collection="user_data",
        required_scope="tenant:read",
        primary_role="search",
        keyboard_keys=("Tab", "Shift+Tab", "Enter", "Space", "Escape"),
        focus_target="resource-filter-bar",
        announcement_region="status-region",
        row_navigation_required=False,
        title="Resource query filters and chip removal",
    ),
    "hardware-catalog-compare": TaskPathSpec(
        task_id="hardware-catalog-compare",
        route="/catalog/hardware",
        plane=Plane.SHARED_CATALOG,
        collection="hardware_catalog",
        required_scope="catalog:read",
        primary_role="table",
        keyboard_keys=(
            "Tab",
            "Shift+Tab",
            "ArrowDown",
            "ArrowUp",
            "Home",
            "End",
            "Enter",
        ),
        focus_target="hardware-compare-table",
        announcement_region="status-region",
        row_navigation_required=True,
        title="Shared hardware catalog comparison",
    ),
    "software-catalog-compare": TaskPathSpec(
        task_id="software-catalog-compare",
        route="/catalog/software",
        plane=Plane.SHARED_CATALOG,
        collection="software_catalog",
        required_scope="catalog:read",
        primary_role="table",
        keyboard_keys=(
            "Tab",
            "Shift+Tab",
            "ArrowDown",
            "ArrowUp",
            "Home",
            "End",
            "Enter",
        ),
        focus_target="software-compare-table",
        announcement_region="status-region",
        row_navigation_required=True,
        title="Shared software catalog comparison",
    ),
}


@dataclass(frozen=True)
class ChecklistItemSpec:
    """One mandatory manual assistive-device verification check."""

    check_id: str
    category: str
    wcag_criteria: tuple[str, ...]
    required: bool
    summary: str


MANUAL_CHECKLIST_ITEMS: tuple[ChecklistItemSpec, ...] = (
    ChecklistItemSpec(
        check_id="CHK-KB-01",
        category="keyboard_navigation",
        wcag_criteria=("2.4.1", "2.4.3"),
        required=True,
        summary="Skip link to #main-content is first Tab stop and moves focus visibly.",
    ),
    ChecklistItemSpec(
        check_id="CHK-KB-02",
        category="keyboard_navigation",
        wcag_criteria=("2.1.1", "2.1.2"),
        required=True,
        summary="All key task-path controls operate via keyboard with zero focus traps.",
    ),
    ChecklistItemSpec(
        check_id="CHK-KB-03",
        category="visible_focus",
        wcag_criteria=("2.4.7", "2.4.11", "2.5.8"),
        required=True,
        summary="Focus ring (>= 2px, >= 3:1) stays visible and unobscured; >= 44px targets.",
    ),
    ChecklistItemSpec(
        check_id="CHK-ROW-01",
        category="focused_row_changes",
        wcag_criteria=("1.3.1", "2.1.1", "2.4.3", "4.1.2"),
        required=True,
        summary="Focused row changes (ArrowDown/Up/Home/End) update active row and tabindex cleanly.",
    ),
    ChecklistItemSpec(
        check_id="CHK-ROW-02",
        category="focused_row_changes",
        wcag_criteria=("2.4.3", "2.4.7", "4.1.3"),
        required=True,
        summary="Sort, filter, pagination, or row removal preserves or recovers row focus predictably.",
    ),
    ChecklistItemSpec(
        check_id="CHK-SR-01",
        category="screen_reader_announcements",
        wcag_criteria=("1.3.1", "1.4.1", "4.1.3"),
        required=True,
        summary="Screen reader announces row position, status, and unverified/conflicting provenance without raw IDs.",
    ),
    ChecklistItemSpec(
        check_id="CHK-SR-02",
        category="screen_reader_announcements",
        wcag_criteria=("4.1.3",),
        required=True,
        summary="Polite status-region announces loading/slow/ready/empty; assertive alert-region announces denied/error.",
    ),
    ChecklistItemSpec(
        check_id="CHK-SR-03",
        category="screen_reader_announcements",
        wcag_criteria=("1.3.1", "4.1.2", "4.1.3"),
        required=True,
        summary="Disclosure aria-expanded, chip removal labels, and table caption/scope announce accurately.",
    ),
)
REQUIRED_CHECK_IDS = frozenset(item.check_id for item in MANUAL_CHECKLIST_ITEMS if item.required)

BOUNDARY_SPECS: tuple[tuple[str, str, str, str, bool], ...] = (
    ("loading", "loading=True, elapsed_ms=400", "loading", "polite", True),
    ("slow", "loading=True, elapsed_ms=1500", "slow", "polite", True),
    ("ready", "http_status=200, item_count=2", "ready", "polite", False),
    ("empty", "http_status=200, item_count=0", "empty", "polite", False),
    ("denied-403", "http_status=403, code=UAD_AUTH_FORBIDDEN", "denied", "assertive", False),
    ("denied-401", "http_status=401, code=UAD_AUTH_UNAUTHENTICATED", "denied", "assertive", False),
    ("error-503", "http_status=503, code=UAD_DEPENDENCY_UNAVAILABLE", "error", "assertive", False),
    ("error-400", "http_status=400, code=UAD_REQ_INVALID_FORMAT", "error", "assertive", False),
    ("error-429", "http_status=429, code=UAD_RATE_LIMITED", "error", "assertive", False),
)


def get_task_path_spec(task_id: str) -> TaskPathSpec:
    """Return the TaskPathSpec for ``task_id`` or fail closed."""
    if task_id not in TASK_PATH_SPECS:
        raise A11yVerificationError("unknown_task_path", f"unknown task path {task_id!r}")
    return TASK_PATH_SPECS[task_id]


def assert_non_private_text(text: str, where: str = "announcement") -> None:
    """Reject announcements or labels containing private IDs, UUIDs, or tokens."""
    if not isinstance(text, str):
        raise A11yVerificationError("invalid_text", f"{where} must be a string")
    kind = shell_security.private_value_kind(text)
    if kind is not None:
        raise A11yVerificationError(
            "private_value_in_a11y_output",
            f"{where} contains private {kind} pattern",
        )
    if PRIVATE_VALUE_HANDLE_RE.search(text):
        raise A11yVerificationError(
            "private_handle_in_a11y_output",
            f"{where} contains opaque private handle",
        )
    if PRIVATE_PREFIX_RE.search(text):
        raise A11yVerificationError(
            "private_token_in_a11y_output",
            f"{where} contains private key/value token",
        )


def assert_sanitized_payload(payload: object, where: str = "payload") -> None:
    """Fail closed if any nested structure carries raw/unit/credential keys."""
    try:
        shell_security.assert_no_private_keys(payload, where=where)
    except shell_security.ShellSecurityError as exc:
        raise A11yVerificationError(exc.code, exc.message) from exc


def evaluate_task_path_access(
    task_id: str,
    *,
    current_tenant_id: str | None = None,
    membership: Mapping[str, Any] | None = None,
    scopes: Sequence[str] | set[str] | frozenset[str] | None = None,
    shared_record: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Enforce E15-01 / three-collections plane and tenant isolation fail-closed."""
    spec = get_task_path_spec(task_id)
    scope_set = set(scopes) if scopes is not None else set()

    if spec.plane is Plane.SHARED_CATALOG:
        if current_tenant_id is not None or membership is not None:
            raise A11yVerificationError(
                "tenant_context_on_shared_catalog",
                f"{task_id} is on shared_catalog and forbids tenant context",
            )
        if shared_record is not None:
            forbidden = sorted(set(shared_record) & UNIT_FIELDS)
            if forbidden:
                raise A11yVerificationError(
                    "unit_record_in_shared_catalog",
                    f"shared catalog record contains unit fields {forbidden}",
                )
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
        raise A11yVerificationError("invalid_tenant_id", "invalid session tenant_id") from exc

    if not isinstance(membership, Mapping):
        return {
            "allowed": False,
            "status": "denied",
            "code": "membership_missing",
            "http_status": 403,
            "error_code": "UAD_AUTH_FORBIDDEN",
            "plane": spec.plane.value,
            "collection": spec.collection,
        }
    m_status = membership.get("status")
    if m_status not in MEMBERSHIP_STATUSES:
        raise A11yVerificationError("invalid_membership_status", f"unknown status {m_status!r}")
    if m_status == "revoked":
        return {
            "allowed": False,
            "status": "denied",
            "code": "membership_revoked",
            "http_status": 403,
            "error_code": "UAD_AUTH_FORBIDDEN",
            "plane": spec.plane.value,
            "collection": spec.collection,
        }
    if m_status == "expired":
        return {
            "allowed": False,
            "status": "denied",
            "code": "membership_expired",
            "http_status": 403,
            "error_code": "UAD_AUTH_FORBIDDEN",
            "plane": spec.plane.value,
            "collection": spec.collection,
        }
    if m_status == "missing":
        return {
            "allowed": False,
            "status": "denied",
            "code": "membership_missing",
            "http_status": 403,
            "error_code": "UAD_AUTH_FORBIDDEN",
            "plane": spec.plane.value,
            "collection": spec.collection,
        }
    if membership.get("tenant_id") != current_tenant_id:
        return {
            "allowed": False,
            "status": "denied",
            "code": "tenant_mismatch",
            "http_status": 403,
            "error_code": "UAD_AUTH_FORBIDDEN",
            "plane": spec.plane.value,
            "collection": spec.collection,
        }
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


@dataclass(frozen=True)
class FocusIndicator:
    """Visible, unobscured focus indicator properties for an interactive element."""

    element_id: str
    visible: bool = True
    outline_px: int = 2
    contrast_ratio: float = 4.5
    obscured: bool = False
    target_size_px: int = 44
    focus_trapped: bool = False
    non_color_only: bool = True


def validate_focus_indicator(indicator: FocusIndicator) -> tuple[str, ...]:
    """Validate WCAG 2.2 focus-visible, focus-not-obscured, and target-size rules."""
    issues: set[str] = set()
    if not indicator.visible or indicator.outline_px < MIN_FOCUS_OUTLINE_PX:
        issues.add("focus_invisible")
    if indicator.contrast_ratio < MIN_FOCUS_CONTRAST_RATIO:
        issues.add("focus_contrast")
    if indicator.obscured:
        issues.add("focus_obscured")
    if indicator.target_size_px < MIN_TARGET_SIZE_PX:
        issues.add("target_size")
    if indicator.focus_trapped:
        issues.add("focus_trapped")
    if not indicator.non_color_only:
        issues.add("color_only")
    return tuple(sorted(issues))


def validate_announcement(announcement: Mapping[str, Any]) -> dict[str, Any]:
    """Validate a screen-reader live-region announcement payload fail-closed."""
    status = announcement.get("status")
    politeness = announcement.get("aria_live")
    role = announcement.get("role")
    message = announcement.get("message")
    aria_atomic = announcement.get("aria_atomic")
    aria_busy = announcement.get("aria_busy")
    non_color_only = announcement.get("non_color_only")

    issues: list[str] = []
    if not isinstance(message, str) or not message.strip():
        issues.append("empty_announcement")
    else:
        assert_non_private_text(message, where="announcement.message")

    if status in {"denied", "error"}:
        if politeness != "assertive" or role != "alert":
            issues.append("assertive_alert_required")
    elif status in {"loading", "slow", "ready", "empty", "row_focus_change", "row_mutation", "disclosure_toggle"}:
        if politeness != "polite" or role != "status":
            issues.append("polite_status_required")
    else:
        issues.append("unknown_announcement_status")

    if aria_atomic is not True:
        issues.append("aria_atomic_required")

    expected_busy = status in {"loading", "slow"}
    if aria_busy is not expected_busy:
        issues.append("aria_busy_mismatch")

    if non_color_only is not True:
        issues.append("color_only_status")

    return {
        "valid": len(issues) == 0,
        "issues": tuple(sorted(set(issues))),
    }


def _provenance_label(row: Mapping[str, Any]) -> str:
    provenance = str(row.get("provenance") or "unknown").lower()
    mapping = {
        "verified": "Verified",
        "unverified": "Unverified",
        "conflicting": "Conflicting sources",
        "partial": "Partial provenance",
        "unknown": "Unknown provenance",
    }
    return mapping.get(provenance, "Unknown provenance")


def _status_label(row: Mapping[str, Any]) -> str:
    status = str(row.get("status") or "unknown").lower()
    mapping = {
        "online": "Online",
        "offline": "Offline (stale)",
        "unobserved": "Unobserved",
        "observed": "Observed",
        "removed": "Removed",
        "evidenced": "Evidenced",
        "unresolved": "Unresolved",
        "unknown": "Unknown status",
    }
    return mapping.get(status, status.replace("_", " ").capitalize())


def format_row_announcement(
    row: Mapping[str, Any],
    *,
    position: int,
    total: int,
    prefix: str | None = None,
) -> dict[str, Any]:
    """Build a safe, non-private screen-reader announcement for a focused row."""
    label = str(row.get("label") or "").strip()
    if not label:
        raise A11yVerificationError("missing_row_label", "row must have a non-empty display label")
    assert_non_private_text(label, where="row.label")

    status_text = _status_label(row)
    prov_text = _provenance_label(row)
    passive_text = "Passive only" if row.get("passive_only", True) else "Compute opted in"
    parts = [f"Row {position} of {total}: {label}", status_text, prov_text, passive_text]
    body = ", ".join(parts) + "."
    message = f"{prefix} {body}" if prefix else body
    assert_non_private_text(message, where="row.announcement")

    return {
        "status": "row_focus_change",
        "role": "status",
        "aria_live": "polite",
        "aria_atomic": True,
        "aria_busy": False,
        "non_color_only": True,
        "message": message,
    }


class FocusedRowNavigator:
    """Deterministic keyboard + screen-reader state machine for focused row changes."""

    def __init__(
        self,
        *,
        task_id: str,
        rows: Sequence[Mapping[str, Any]],
        tenant_id: str | None = None,
        membership: Mapping[str, Any] | None = None,
        scopes: Sequence[str] | set[str] | frozenset[str] | None = None,
        page_jump: int = 5,
    ) -> None:
        self.spec = get_task_path_spec(task_id)
        self.tenant_id = tenant_id
        self.membership = dict(membership) if membership is not None else None
        self.scopes = set(scopes) if scopes is not None else None
        self.page_jump = max(1, int(page_jump))
        self.focus_trapped = False
        self.focus_target: str = self.spec.focus_target
        self.active_index: int | None = None
        self.selected_row_key: str | None = None
        self.focus_indicator = FocusIndicator(element_id=self.spec.focus_target)
        self.rows: list[dict[str, Any]] = []
        self.last_announcement: dict[str, Any] = {
            "status": "empty",
            "role": "status",
            "aria_live": "polite",
            "aria_atomic": True,
            "aria_busy": False,
            "non_color_only": True,
            "message": "No records to display.",
        }
        self._authorize_and_load(rows)

    def _authorize_and_load(self, rows: Sequence[Mapping[str, Any]]) -> None:
        access = evaluate_task_path_access(
            self.spec.task_id,
            current_tenant_id=self.tenant_id,
            membership=self.membership,
            scopes=self.scopes,
        )
        if not access["allowed"]:
            self.rows = []
            self.active_index = None
            self.selected_row_key = None
            self.focus_target = "alert-region"
            self.focus_indicator = FocusIndicator(element_id="alert-region")
            self.last_announcement = {
                "status": "denied",
                "role": "alert",
                "aria_live": "assertive",
                "aria_atomic": True,
                "aria_busy": False,
                "non_color_only": True,
                "message": shell_a11y.safe_message("denied", access["error_code"]),
            }
            return

        sanitized_rows: list[dict[str, Any]] = []
        seen_keys: set[str] = set()
        for raw in rows:
            if self.spec.plane is Plane.PRIVATE_USER_DEVICE:
                row_tenant = raw.get("tenant_id")
                if row_tenant is not None and row_tenant != self.tenant_id:
                    raise A11yVerificationError(
                        "cross_tenant_record",
                        "foreign tenant row rejected fail-closed",
                    )
            else:
                forbidden = sorted(set(raw) & UNIT_FIELDS)
                if forbidden:
                    raise A11yVerificationError(
                        "unit_record_in_shared_catalog",
                        f"shared catalog row contains unit fields {forbidden}",
                    )
            row_key = str(raw.get("row_key") or "").strip()
            if not row_key or row_key in seen_keys:
                raise A11yVerificationError("invalid_row_key", f"duplicate or empty row_key {row_key!r}")
            seen_keys.add(row_key)
            label = str(raw.get("label") or "").strip()
            assert_non_private_text(label, where="row.label")
            item = {
                "row_key": row_key,
                "dom_id": f"row-{len(sanitized_rows)}",
                "label": label,
                "status": str(raw.get("status") or "unknown"),
                "provenance": str(raw.get("provenance") or "unknown"),
                "passive_only": bool(raw.get("passive_only", True)),
            }
            sanitized_rows.append(item)

        self.rows = sanitized_rows
        if self.rows:
            self.active_index = 0
            self.focus_target = self.rows[0]["dom_id"]
            self.focus_indicator = FocusIndicator(element_id=self.focus_target)
            self.last_announcement = format_row_announcement(
                self.rows[0], position=1, total=len(self.rows)
            )
        else:
            self.active_index = None
            self.focus_target = MAIN_LANDMARK
            self.focus_indicator = FocusIndicator(element_id=MAIN_LANDMARK)
            self.last_announcement = {
                "status": "empty",
                "role": "status",
                "aria_live": "polite",
                "aria_atomic": True,
                "aria_busy": False,
                "non_color_only": True,
                "message": "No records to display.",
            }

    @property
    def active_row(self) -> dict[str, Any] | None:
        if self.active_index is None or not (0 <= self.active_index < len(self.rows)):
            return None
        return self.rows[self.active_index]

    def roving_tabindex(self) -> dict[str, int]:
        """Return roving tabindex map: 0 for focused row, -1 for others."""
        return {
            row["row_key"]: (0 if idx == self.active_index else -1)
            for idx, row in enumerate(self.rows)
        }

    def snapshot(self) -> dict[str, Any]:
        row = self.active_row
        return {
            "task_id": self.spec.task_id,
            "plane": self.spec.plane.value,
            "collection": self.spec.collection,
            "row_count": len(self.rows),
            "active_index": self.active_index,
            "active_row_key": row["row_key"] if row else None,
            "aria_activedescendant": row["dom_id"] if row else None,
            "selected_row_key": self.selected_row_key,
            "focus_target": self.focus_target,
            "focus_trapped": self.focus_trapped,
            "focus_issues": list(validate_focus_indicator(self.focus_indicator)),
            "roving_tabindex": self.roving_tabindex(),
            "announcement": dict(self.last_announcement),
        }

    def press_key(self, key: str) -> dict[str, Any]:
        """Process one keyboard navigation or activation event."""
        if key not in ROW_NAV_KEYS:
            raise A11yVerificationError("unsupported_key", f"unsupported key {key!r}")
        if self.focus_target == "alert-region":
            return self.snapshot()

        if key in {"Tab", "Shift+Tab"}:
            self.focus_trapped = False
            self.focus_target = "next-landmark" if key == "Tab" else "previous-landmark"
            self.focus_indicator = FocusIndicator(element_id=self.focus_target)
            self.last_announcement = {
                "status": "row_focus_change",
                "role": "status",
                "aria_live": "polite",
                "aria_atomic": True,
                "aria_busy": False,
                "non_color_only": True,
                "message": "Moved keyboard focus out of table.",
            }
            return self.snapshot()

        if not self.rows:
            self.active_index = None
            self.focus_target = MAIN_LANDMARK
            self.focus_indicator = FocusIndicator(element_id=MAIN_LANDMARK)
            return self.snapshot()

        if self.active_index is None:
            self.active_index = 0

        total = len(self.rows)
        if key == "ArrowDown":
            self.active_index = min(total - 1, self.active_index + 1)
        elif key == "ArrowUp":
            self.active_index = max(0, self.active_index - 1)
        elif key == "Home":
            self.active_index = 0
        elif key == "End":
            self.active_index = total - 1
        elif key == "PageDown":
            self.active_index = min(total - 1, self.active_index + self.page_jump)
        elif key == "PageUp":
            self.active_index = max(0, self.active_index - self.page_jump)
        elif key in {"Enter", "Space"}:
            row = self.rows[self.active_index]
            self.selected_row_key = row["row_key"]
            self.focus_target = row["dom_id"]
            self.focus_indicator = FocusIndicator(element_id=self.focus_target)
            self.last_announcement = format_row_announcement(
                row,
                position=self.active_index + 1,
                total=total,
                prefix="Selected",
            )
            return self.snapshot()
        elif key == "Escape":
            self.selected_row_key = None
            self.focus_trapped = False
            self.focus_target = self.spec.focus_target
            self.focus_indicator = FocusIndicator(element_id=self.focus_target)
            self.last_announcement = {
                "status": "row_focus_change",
                "role": "status",
                "aria_live": "polite",
                "aria_atomic": True,
                "aria_busy": False,
                "non_color_only": True,
                "message": "Selection cleared; focus on table container.",
            }
            return self.snapshot()

        row = self.rows[self.active_index]
        self.focus_target = row["dom_id"]
        self.focus_indicator = FocusIndicator(element_id=self.focus_target)
        self.last_announcement = format_row_announcement(
            row, position=self.active_index + 1, total=total
        )
        return self.snapshot()

    def apply_row_mutation(
        self,
        new_rows: Sequence[Mapping[str, Any]],
        *,
        reason: str = "filter_or_sort",
    ) -> dict[str, Any]:
        """Update rows (sort/filter/pagination/removal) and recover focus deterministically."""
        previous_key = self.active_row["row_key"] if self.active_row else None
        previous_idx = self.active_index if self.active_index is not None else 0
        self._authorize_and_load(new_rows)
        if self.focus_target == "alert-region":
            return self.snapshot()

        if not self.rows:
            self.selected_row_key = None
            self.focus_target = MAIN_LANDMARK
            self.focus_indicator = FocusIndicator(element_id=MAIN_LANDMARK)
            self.last_announcement = {
                "status": "empty",
                "role": "status",
                "aria_live": "polite",
                "aria_atomic": True,
                "aria_busy": False,
                "non_color_only": True,
                "message": "No matching rows after update. Focus moved to main content.",
            }
            return self.snapshot()

        if previous_key is not None:
            for idx, row in enumerate(self.rows):
                if row["row_key"] == previous_key:
                    self.active_index = idx
                    self.focus_target = row["dom_id"]
                    self.focus_indicator = FocusIndicator(element_id=self.focus_target)
                    self.last_announcement = format_row_announcement(
                        row,
                        position=idx + 1,
                        total=len(self.rows),
                        prefix=f"Focus preserved after {reason}.",
                    )
                    return self.snapshot()

        recovered_idx = min(previous_idx, len(self.rows) - 1)
        self.active_index = recovered_idx
        if self.selected_row_key not in {r["row_key"] for r in self.rows}:
            self.selected_row_key = None
        recovered_row = self.rows[recovered_idx]
        self.focus_target = recovered_row["dom_id"]
        self.focus_indicator = FocusIndicator(element_id=self.focus_target)
        self.last_announcement = format_row_announcement(
            recovered_row,
            position=recovered_idx + 1,
            total=len(self.rows),
            prefix=f"Focused row removed after {reason}; focus moved.",
        )
        return self.snapshot()

    def swap_tenant(
        self,
        new_tenant_id: str,
        *,
        membership: Mapping[str, Any] | None = None,
        scopes: Sequence[str] | set[str] | frozenset[str] | None = None,
        rows: Sequence[Mapping[str, Any]] = (),
    ) -> dict[str, Any]:
        """Purge prior-tenant focus/selection and re-authorize on tenant switch."""
        if self.spec.plane is Plane.SHARED_CATALOG:
            raise A11yVerificationError(
                "tenant_context_on_shared_catalog",
                "shared catalog task paths cannot bind to a tenant",
            )
        self.rows = []
        self.active_index = None
        self.selected_row_key = None
        self.tenant_id = new_tenant_id
        self.membership = dict(membership) if membership is not None else None
        if scopes is not None:
            self.scopes = set(scopes)
        self._authorize_and_load(rows)
        return self.snapshot()


def evaluate_axe_fixture(fixture: Mapping[str, Any]) -> dict[str, Any]:
    """Run deterministic offline Axe-compatible WCAG 2.2 AA structural checks."""
    if not isinstance(fixture, Mapping):
        raise A11yVerificationError("invalid_axe_fixture", "axe fixture must be a mapping")
    assert_sanitized_payload(fixture, where="axe_fixture")

    task_id = str(fixture.get("task_id") or "")
    spec = get_task_path_spec(task_id)
    if fixture.get("synthetic") is not True:
        raise A11yVerificationError("non_synthetic_fixture", "axe fixture must set synthetic=true")

    violations: list[dict[str, str]] = []
    passes: list[str] = []

    a11y_contract = fixture.get("a11y_contract")
    if not isinstance(a11y_contract, Mapping):
        violations.append({"rule": "shell-contract", "code": "contract", "impact": "serious"})
    else:
        shell_issues = shell_a11y.validate_a11y_contract(dict(a11y_contract))
        if shell_issues:
            for code in shell_issues:
                rule_map = {
                    "missing_landmark": "landmark-one-main",
                    "main_target": "landmark-one-main",
                    "skip_link": "bypass",
                    "live_region": "status-messages",
                    "status_semantics": "status-messages",
                    "focus_target": "focus-order-semantics",
                    "keyboard": "keyboard-operable",
                    "target_size": "target-size",
                    "breakpoints": "reflow-breakpoints",
                    "color_only": "use-of-color",
                    "wcag_criteria": "wcag-criteria",
                }
                violations.append(
                    {"rule": rule_map.get(code, code), "code": code, "impact": "serious"}
                )
        else:
            passes.extend(["landmark-one-main", "bypass", "status-messages", "use-of-color"])

    # Check primary semantic widget / table / combobox requirements
    semantics = fixture.get("semantics") or {}
    if spec.primary_role == "table":
        if semantics.get("role") != "table":
            violations.append({"rule": "aria-roles", "code": "missing_table_role", "impact": "serious"})
        if not semantics.get("has_caption"):
            violations.append({"rule": "table-duplicate-name", "code": "missing_table_caption", "impact": "moderate"})
        if not semantics.get("has_column_headers") or not semantics.get("has_row_headers"):
            violations.append({"rule": "th-has-data-cells", "code": "missing_table_scope_headers", "impact": "serious"})
        if not any(v["code"].startswith("missing_table") for v in violations):
            passes.append("table-semantics")
    elif spec.primary_role == "combobox":
        if semantics.get("role") != "combobox":
            violations.append({"rule": "aria-roles", "code": "missing_combobox_role", "impact": "serious"})
        if not semantics.get("aria_controls") or semantics.get("aria_expanded") is None:
            violations.append({"rule": "aria-required-attr", "code": "missing_combobox_attrs", "impact": "critical"})
        else:
            passes.append("aria-required-attr")

    # Check interactive nodes: accessible name, focus visibility/obscured, target size, contrast
    nodes = fixture.get("nodes")
    if not isinstance(nodes, list) or not nodes:
        violations.append({"rule": "region", "code": "empty_axe_nodes", "impact": "serious"})
        nodes = []

    for idx, node in enumerate(nodes):
        node_id = str(node.get("id") or f"node-{idx}")
        if not str(node.get("accessible_name") or "").strip():
            violations.append({"rule": "button-name", "code": f"missing_accessible_name:{node_id}", "impact": "serious"})
        else:
            assert_non_private_text(str(node["accessible_name"]), where=f"node.{node_id}.accessible_name")
        indicator = FocusIndicator(
            element_id=node_id,
            visible=bool(node.get("focus_visible", True)),
            outline_px=int(node.get("focus_outline_px", MIN_FOCUS_OUTLINE_PX)),
            contrast_ratio=float(node.get("focus_contrast_ratio", 4.5)),
            obscured=bool(node.get("focus_obscured", False)),
            target_size_px=int(node.get("target_size_px", MIN_TARGET_SIZE_PX)),
            focus_trapped=bool(node.get("focus_trapped", False)),
            non_color_only=bool(node.get("non_color_only", True)),
        )
        for issue in validate_focus_indicator(indicator):
            violations.append({"rule": issue.replace("_", "-"), "code": issue, "impact": "serious"})

        text_contrast = float(node.get("text_contrast_ratio", MIN_TEXT_CONTRAST_RATIO))
        if text_contrast < MIN_TEXT_CONTRAST_RATIO:
            violations.append({"rule": "color-contrast", "code": "text_contrast", "impact": "serious"})

    # Check live-region announcement samples included in the fixture
    announcements = fixture.get("announcements") or []
    for ann in announcements:
        res = validate_announcement(ann)
        if not res["valid"]:
            for issue in res["issues"]:
                violations.append({"rule": "status-messages", "code": issue, "impact": "serious"})

    if not violations:
        passes.extend(["button-name", "color-contrast", "focus-not-obscured", "target-size"])

    automated_status = "passed" if not violations else "failed"
    return {
        "axe_version": AXE_SPEC_VERSION,
        "standard": "wcag22aa",
        "task_id": task_id,
        "plane": spec.plane.value,
        "collection": spec.collection,
        "automated_status": automated_status,
        "violation_count": len(violations),
        "violations": violations,
        "passes": sorted(set(passes)),
        "can_substitute_for_device_evidence": False,
    }


def evaluate_manual_checklist(evidence: Mapping[str, Any] | None) -> dict[str, Any]:
    """Validate manual assistive-device checklist evidence for focused rows & SR announcements."""
    if evidence is None:
        return {
            "present": False,
            "status": "missing",
            "completed_required": 0,
            "total_required": len(REQUIRED_CHECK_IDS),
            "missing_checks": sorted(REQUIRED_CHECK_IDS),
            "failed_checks": [],
            "unexercised_checks": sorted(REQUIRED_CHECK_IDS),
            "device_profiles": [],
            "acceptance_met": False,
        }

    if not isinstance(evidence, Mapping):
        raise A11yVerificationError("invalid_manual_evidence", "manual evidence must be a mapping")
    assert_sanitized_payload(evidence, where="manual_evidence")

    if evidence.get("synthetic") is not True:
        raise A11yVerificationError(
            "non_synthetic_fixture",
            "manual evidence in repository fixtures must set synthetic=true",
        )

    profiles = evidence.get("device_profiles")
    if not isinstance(profiles, list) or not profiles:
        raise A11yVerificationError(
            "missing_device_profile",
            "manual evidence must list at least one assistive-device profile",
        )
    for profile in profiles:
        if profile not in ASSISTIVE_DEVICE_PROFILES:
            raise A11yVerificationError(
                "unknown_device_profile",
                f"unknown assistive-device profile {profile!r}",
            )
    has_screen_reader = any(
        ASSISTIVE_DEVICE_PROFILES[p]["screen_reader"] != "none" for p in profiles
    )
    if not has_screen_reader:
        raise A11yVerificationError(
            "missing_screen_reader_profile",
            "manual assistive-device sign-off requires at least one screen-reader profile",
        )

    raw_checks = evidence.get("checks")
    if not isinstance(raw_checks, Mapping):
        raise A11yVerificationError("invalid_manual_checks", "checks must be a mapping by check_id")

    failed_checks: list[str] = []
    unexercised_checks: list[str] = []
    passed_checks: list[str] = []

    for check_id in sorted(REQUIRED_CHECK_IDS):
        entry = raw_checks.get(check_id)
        if not isinstance(entry, Mapping):
            unexercised_checks.append(check_id)
            continue
        status = entry.get("status")
        if status not in MANUAL_CHECK_STATUSES:
            raise A11yVerificationError(
                "invalid_check_status",
                f"check {check_id} has invalid status {status!r}",
            )
        notes = str(entry.get("notes") or "").strip()
        if notes:
            assert_non_private_text(notes, where=f"manual_evidence.{check_id}.notes")
        if status == "passed":
            if not notes:
                raise A11yVerificationError(
                    "missing_check_evidence_notes",
                    f"passed check {check_id} requires recorded observation notes",
                )
            passed_checks.append(check_id)
        elif status == "failed":
            failed_checks.append(check_id)
        else:
            unexercised_checks.append(check_id)

    acceptance_met = not failed_checks and not unexercised_checks
    overall_status = (
        "passed" if acceptance_met else ("failed" if failed_checks else "incomplete")
    )
    return {
        "present": True,
        "status": overall_status,
        "completed_required": len(passed_checks),
        "total_required": len(REQUIRED_CHECK_IDS),
        "missing_checks": [cid for cid in sorted(REQUIRED_CHECK_IDS) if cid not in raw_checks],
        "failed_checks": sorted(failed_checks),
        "unexercised_checks": sorted(unexercised_checks),
        "device_profiles": list(profiles),
        "acceptance_met": acceptance_met,
    }


def verify_accessibility_acceptance(
    *,
    task_id: str,
    axe_fixture: Mapping[str, Any],
    manual_evidence: Mapping[str, Any] | None = None,
    substitute_automated_for_manual: bool = False,
    current_tenant_id: str | None = None,
    membership: Mapping[str, Any] | None = None,
    scopes: Sequence[str] | set[str] | frozenset[str] | None = None,
) -> dict[str, Any]:
    """Evaluate complete E15-19 acceptance: authorization + Axe + manual device evidence."""
    if substitute_automated_for_manual:
        raise A11yVerificationError(
            "automated_cannot_substitute_for_device_evidence",
            "automated Axe results cannot substitute for manual assistive-device evidence",
        )

    access = evaluate_task_path_access(
        task_id,
        current_tenant_id=current_tenant_id,
        membership=membership,
        scopes=scopes,
    )
    if not access["allowed"]:
        return {
            "task_id": task_id,
            "access": access,
            "automated": None,
            "manual": None,
            "acceptance_ready": False,
            "acceptance_status": "denied",
            "blocking_reason": access["code"],
            "capabilities": dict(PASSIVE_CAPABILITIES),
        }

    if str(axe_fixture.get("task_id") or "") != task_id:
        raise A11yVerificationError(
            "task_id_mismatch",
            f"axe fixture task_id {axe_fixture.get('task_id')!r} != {task_id!r}",
        )

    axe_report = evaluate_axe_fixture(axe_fixture)
    manual_report = evaluate_manual_checklist(manual_evidence)

    if axe_report["automated_status"] != "passed":
        acceptance_status = "failed_automated_axe"
        blocking_reason = "axe_violations_present"
        acceptance_ready = False
    elif not manual_report["present"]:
        acceptance_status = "incomplete_device_evidence"
        blocking_reason = "manual_assistive_device_evidence_required"
        acceptance_ready = False
    elif manual_report["status"] == "failed":
        acceptance_status = "failed_manual_device_evidence"
        blocking_reason = "manual_device_check_failed"
        acceptance_ready = False
    elif not manual_report["acceptance_met"]:
        acceptance_status = "incomplete_device_evidence"
        blocking_reason = "manual_device_checks_incomplete"
        acceptance_ready = False
    else:
        acceptance_status = "accepted"
        blocking_reason = None
        acceptance_ready = True

    return {
        "task_id": task_id,
        "access": access,
        "automated": axe_report,
        "manual": manual_report,
        "acceptance_ready": acceptance_ready,
        "acceptance_status": acceptance_status,
        "blocking_reason": blocking_reason,
        "can_substitute_for_device_evidence": False,
        "capabilities": dict(PASSIVE_CAPABILITIES),
    }


def resolve_boundary(
    *,
    access: Mapping[str, Any],
    loading: bool = False,
    elapsed_ms: int = 0,
    http_status: int = 200,
    error_code: str | None = None,
    item_count: int = 0,
) -> dict[str, Any]:
    """Resolve loading/slow/ready/empty/denied/error boundary with WCAG 2.2 semantics."""
    if not access.get("allowed"):
        code = access.get("error_code") or "UAD_AUTH_FORBIDDEN"
        ann = shell_a11y.announce("denied", code)
        return {
            "status": "denied",
            "http_status": access.get("http_status", 403),
            "code": code,
            "aria_busy": False,
            "focus": ann["focus"],
            "announcement": {
                **ann,
                "status": "denied",
                "aria_atomic": True,
                "aria_busy": False,
                "non_color_only": True,
            },
        }

    if loading:
        status = "slow" if elapsed_ms >= SLOW_THRESHOLD_MS else "loading"
        ann = shell_a11y.announce(status)
        return {
            "status": status,
            "http_status": http_status,
            "code": None,
            "aria_busy": True,
            "focus": ann["focus"],
            "announcement": {
                **ann,
                "status": status,
                "aria_atomic": True,
                "aria_busy": True,
                "non_color_only": True,
            },
        }

    if http_status == 200:
        status = "ready" if item_count > 0 else "empty"
        ann = shell_a11y.announce(status)
        return {
            "status": status,
            "http_status": 200,
            "code": None,
            "aria_busy": False,
            "focus": ann["focus"],
            "announcement": {
                **ann,
                "status": status,
                "aria_atomic": True,
                "aria_busy": False,
                "non_color_only": True,
            },
        }

    if error_code is not None and error_code in ERROR_CATALOG:
        entry = ERROR_CATALOG[error_code]
        if entry.http_status != http_status:
            raise A11yVerificationError(
                "ambiguous_error_mapping",
                f"error_code {error_code} expects {entry.http_status}, got {http_status}",
            )
    resolved_code = error_code or DEFAULT_STATUS_CODE.get(http_status)
    status = "denied" if http_status in DENIED_HTTP_STATUSES else "error"
    ann = shell_a11y.announce(status, resolved_code)
    if resolved_code is None and http_status in STATUS_FALLBACK_MESSAGE:
        ann = {**ann, "message": STATUS_FALLBACK_MESSAGE[http_status]}
    elif resolved_code is None:
        ann = {**ann, "message": GENERIC_ERROR_MESSAGE}

    return {
        "status": status,
        "http_status": http_status,
        "code": resolved_code,
        "aria_busy": False,
        "focus": ann["focus"],
        "announcement": {
            **ann,
            "status": status,
            "aria_atomic": True,
            "aria_busy": False,
            "non_color_only": True,
        },
    }


def build_verification_view(
    *,
    task_id: str,
    axe_fixture: Mapping[str, Any],
    manual_evidence: Mapping[str, Any] | None = None,
    current_tenant_id: str | None = None,
    membership: Mapping[str, Any] | None = None,
    scopes: Sequence[str] | set[str] | frozenset[str] | None = None,
    loading: bool = False,
    elapsed_ms: int = 0,
    http_status: int = 200,
    error_code: str | None = None,
) -> dict[str, Any]:
    """Build the complete passive-only accessibility verification view."""
    spec = get_task_path_spec(task_id)
    access = evaluate_task_path_access(
        task_id,
        current_tenant_id=current_tenant_id,
        membership=membership,
        scopes=scopes,
    )
    a11y = shell_a11y.a11y_contract()
    if not access["allowed"] or loading or http_status != 200:
        boundary = resolve_boundary(
            access=access,
            loading=loading,
            elapsed_ms=elapsed_ms,
            http_status=http_status,
            error_code=error_code,
            item_count=0,
        )
        return {
            "page_title": PAGE_TITLE,
            "heading_id": PAGE_HEADING_ID,
            "task_id": spec.task_id,
            "plane": spec.plane.value,
            "collection": spec.collection,
            "access": access,
            "boundary": boundary,
            "report": None,
            "a11y": a11y,
            "capabilities": dict(PASSIVE_CAPABILITIES),
        }

    report = verify_accessibility_acceptance(
        task_id=task_id,
        axe_fixture=axe_fixture,
        manual_evidence=manual_evidence,
        current_tenant_id=current_tenant_id,
        membership=membership,
        scopes=scopes,
    )
    item_count = 1 if report["acceptance_ready"] else 0
    boundary = resolve_boundary(
        access=access,
        loading=False,
        elapsed_ms=elapsed_ms,
        http_status=200,
        item_count=item_count,
    )
    return {
        "page_title": PAGE_TITLE,
        "heading_id": PAGE_HEADING_ID,
        "task_id": spec.task_id,
        "plane": spec.plane.value,
        "collection": spec.collection,
        "access": access,
        "boundary": boundary,
        "report": report,
        "a11y": a11y,
        "capabilities": dict(PASSIVE_CAPABILITIES),
    }


def load_fixture(path: Path) -> dict[str, Any]:
    """Load and validate the synthetic E15-19 fixture file."""
    data = json.loads(path.read_text(encoding="utf-8"))
    if data.get("synthetic") is not True:
        raise A11yVerificationError("non_synthetic_fixture", "fixture must declare synthetic=true")
    return data


def render_task_path_table() -> str:
    """Render the Markdown task-path table for doc-code sync."""
    lines = [
        "| task_id | route | plane | collection | primary_role | row_nav |",
        "|---|---|---|---|---|---|",
    ]
    for spec in TASK_PATH_SPECS.values():
        lines.append(
            f"| `{spec.task_id}` | `{spec.route}` | {spec.plane.value} | "
            f"`{spec.collection}` | `{spec.primary_role}` | `{spec.row_navigation_required}` |"
        )
    return "\n".join(lines)


def render_checklist_table() -> str:
    """Render the Markdown manual assistive-device checklist table for doc-code sync."""
    lines = [
        "| check_id | category | wcag | required | summary |",
        "|---|---|---|---|---|",
    ]
    for item in MANUAL_CHECKLIST_ITEMS:
        wcag = ", ".join(item.wcag_criteria)
        lines.append(
            f"| `{item.check_id}` | `{item.category}` | {wcag} | "
            f"`{item.required}` | {item.summary} |"
        )
    return "\n".join(lines)


def render_boundary_table() -> str:
    """Render the Markdown boundary state table for doc-code sync."""
    lines = [
        "| state | input | boundary | politeness | aria_busy |",
        "|---|---|---|---|---|",
    ]
    for state, trigger, boundary, politeness, busy in BOUNDARY_SPECS:
        lines.append(
            f"| `{state}` | {trigger} | {boundary} | {politeness} | {busy} |"
        )
    return "\n".join(lines)
