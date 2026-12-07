"""Offline keyboard navigation, modal return-focus & announced dashboard verifier (UAD-E18-WP21-T01 #1407, ST01 #1428).

Exercises dashboard inventory filters, consent controls, modal focus/return-focus,
keyboard-only tab order, programmatic accessible names, polite/assertive live-region
announcements, nonvisual missingness/provenance/freshness labels, automated local
WCAG 2.2 AA structural scanning, and explicit manual screen-reader gap recording.

100% offline, Python 3.12+ stdlib only, synthetic fixtures only. Composes the
repository's real E13/E15 dashboard shell, inventory, query filter, consent
interface, and accessibility verification modules.
"""
from __future__ import annotations

import builtins
from collections.abc import Mapping, Sequence
import copy
from dataclasses import dataclass, field
from datetime import datetime, timezone
import importlib.util
import json
from pathlib import Path
import re
import socket
import subprocess
import sys
from typing import Any
import urllib.request

ROOT = Path(__file__).resolve().parents[2]
PACKAGES_DIR = ROOT / "packages"
for _path in (str(ROOT), str(PACKAGES_DIR)):
    if _path not in sys.path:
        sys.path.insert(0, _path)

DEFAULT_FIXTURE_PATH = (
    ROOT / "tests" / "fixtures" / "uad" / "e18" / "e18-wp21-keyboard-navigation-a11y.json"
)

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
        "raw_payload",
        "raw_value",
        "raw_excerpt",
    }
)
SUPPORTED_KEYBOARD_KEYS = frozenset(
    {
        "Tab",
        "Shift+Tab",
        "Enter",
        "Space",
        "Escape",
        "ArrowDown",
        "ArrowUp",
        "Home",
        "End",
        "PageDown",
        "PageUp",
    }
)
GENERIC_INACCESSIBLE_NAMES = frozenset(
    {"button", "click", "click here", "link", "submit", "toggle", "icon", "control"}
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
ISO_UTC_RE = re.compile(
    r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(?::\d{2}(?:\.\d{1,6})?)?(?:Z|[+-]\d{2}:\d{2})"
)
CURSOR_SECRET = b"synthetic-e18-wp21-cursor-secret-32b"


def _load_repo_module(mod_name: str, relative_path: str) -> Any:
    """Load a repository module by path, registering sys.modules prior to exec."""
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


from services.api.architecture.contracts import (  # noqa: E402
    ERROR_CATALOG,
    Plane,
    validate_tenant_id,
)
from apps.dashboard.architecture.shell import dashboard_a11y as shell_a11y  # noqa: E402
from apps.dashboard.architecture.shell import dashboard_security as shell_security  # noqa: E402

inv_routes = _load_repo_module(
    "e18_wp21_dep_inv_routes",
    "apps/dashboard/devices/inventory/e15_wp03_render_a_sortable_device_inventory_with_scope_an_routes.py",
)
inv_model = _load_repo_module(
    "e18_wp21_dep_inv_model",
    "apps/dashboard/devices/inventory/e15_wp03_render_a_sortable_device_inventory_with_scope_an_model.py",
)
filter_model = _load_repo_module(
    "e18_wp21_dep_filter_model",
    "apps/dashboard/query/filters/e15_wp14_expose_validated_resource_filters_with_url_safe.py",
)
consent_model = _load_repo_module(
    "e18_wp21_dep_consent_model",
    "apps/dashboard/consent/interface/e15_wp18_show_grant_scope_source_and_revoke_consequences.py",
)
a11y_model = _load_repo_module(
    "e18_wp21_dep_a11y_model",
    "apps/dashboard/a11y/verification/e15_wp19_keyboard_semantics_and_manual_assistive_device_a_model.py",
)


class AccessibilityVerificationError(ValueError):
    """Fail-closed error for keyboard, announcement, privacy, or boundary failures."""

    def __init__(
        self,
        code: str,
        detail: str,
        *,
        unverified_fields: Sequence[str] = (),
    ) -> None:
        super().__init__(f"{code}: {detail}")
        self.code = code
        self.detail = detail
        self.unverified_fields = tuple(unverified_fields)


class UnsupportedAccessibilityInputError(AccessibilityVerificationError):
    """Raised when an execution grade, filter, key, or badge input is unsupported."""


@dataclass(frozen=True)
class UnsupportedInputRecord:
    """Explicit disposition record for rejected or unsupported inputs."""

    input_id: str
    kind: str
    disposition: str
    accepted: bool
    reason_code: str
    unverified_fields: tuple[str, ...]
    source_lineage: str


@dataclass
class LocalBrowserIoGuard:
    """Offline I/O guard blocking live network, subprocess, and credential reads."""

    network_attempts: list[str] = field(default_factory=list)
    subprocess_attempts: list[str] = field(default_factory=list)
    credential_file_reads: list[str] = field(default_factory=list)
    _orig_connect: Any = None
    _orig_create_conn: Any = None
    _orig_urlopen: Any = None
    _orig_sub_run: Any = None
    _orig_sub_popen: Any = None
    _orig_open: Any = None

    def __enter__(self) -> "LocalBrowserIoGuard":
        guard = self
        self._orig_connect = socket.socket.connect
        self._orig_create_conn = socket.create_connection
        self._orig_urlopen = urllib.request.urlopen
        self._orig_sub_run = subprocess.run
        self._orig_sub_popen = subprocess.Popen
        self._orig_open = builtins.open

        def _deny_connect(_sock: Any, address: Any) -> None:
            guard.network_attempts.append(f"socket.connect:{address}")
            raise PermissionError("live network disabled in offline local browser harness")

        def _deny_create_conn(address: Any, *args: Any, **kwargs: Any) -> Any:
            del args, kwargs
            guard.network_attempts.append(f"socket.create_connection:{address}")
            raise PermissionError("live network disabled in offline local browser harness")

        def _deny_urlopen(url: Any, *args: Any, **kwargs: Any) -> Any:
            del args, kwargs
            guard.network_attempts.append(f"urllib.urlopen:{url}")
            raise PermissionError("live network disabled in offline local browser harness")

        def _deny_run(cmd: Any, *args: Any, **kwargs: Any) -> Any:
            del args, kwargs
            guard.subprocess_attempts.append(f"subprocess.run:{cmd}")
            raise PermissionError("subprocess execution disabled in offline local browser harness")

        def _deny_popen(cmd: Any, *args: Any, **kwargs: Any) -> Any:
            del args, kwargs
            guard.subprocess_attempts.append(f"subprocess.Popen:{cmd}")
            raise PermissionError("subprocess execution disabled in offline local browser harness")

        def _guarded_open(file: Any, *args: Any, **kwargs: Any) -> Any:
            lowered = str(file).lower()
            if any(ind in lowered for ind in CREDENTIAL_PATH_INDICATORS):
                guard.credential_file_reads.append(str(file))
                raise PermissionError(f"credential file read blocked: {file}")
            return guard._orig_open(file, *args, **kwargs)

        socket.socket.connect = _deny_connect  # type: ignore[method-assign]
        socket.create_connection = _deny_create_conn  # type: ignore[assignment]
        urllib.request.urlopen = _deny_urlopen  # type: ignore[assignment]
        subprocess.run = _deny_run  # type: ignore[assignment]
        subprocess.Popen = _deny_popen  # type: ignore[assignment]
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

    @property
    def external_io_count(self) -> int:
        return (
            len(self.network_attempts)
            + len(self.subprocess_attempts)
            + len(self.credential_file_reads)
        )


@dataclass(frozen=True)
class DomNode:
    """Simulated DOM + accessibility-tree node rendered by the local browser harness."""

    node_id: str
    tag: str
    role: str
    accessible_name: str
    visible_label: str
    focusable: bool = True
    tabindex: int = 0
    disabled: bool = False
    inert: bool = False
    region: str = "main-content"
    href: str | None = None
    aria_controls: str | None = None
    aria_expanded: bool | None = None
    aria_checked: bool | None = None
    aria_sort: str | None = None
    aria_modal: bool | None = None
    aria_labelledby: str | None = None
    aria_describedby: str | None = None
    target_size_px: int = 44
    focus_visible: bool = True
    focus_outline_px: int = 2
    focus_contrast_ratio: float = 4.5
    focus_obscured: bool = False
    text_contrast_ratio: float = 7.0
    non_color_only: bool = True
    color_token: str | None = None
    icon_or_pattern: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_ax_node(self) -> dict[str, Any]:
        return {
            "node_id": self.node_id,
            "role": self.role,
            "ax_name": self.accessible_name,
            "visible_label": self.visible_label,
            "focusable": self.focusable and not self.disabled and not self.inert,
            "tabindex": self.tabindex,
            "disabled": self.disabled,
            "inert": self.inert,
            "region": self.region,
            "aria_controls": self.aria_controls,
            "aria_expanded": self.aria_expanded,
            "aria_checked": self.aria_checked,
            "aria_sort": self.aria_sort,
            "aria_modal": self.aria_modal,
            "non_color_only": self.non_color_only,
        }


def assert_non_private_a11y_text(text: str, *, where: str) -> None:
    """Reject any UI label, accessible name, or announcement leaking private values."""
    if not isinstance(text, str):
        raise AccessibilityVerificationError("invalid_text", f"{where} must be a string")
    try:
        a11y_model.assert_non_private_text(text, where=where)
    except a11y_model.A11yVerificationError as exc:
        raise AccessibilityVerificationError(exc.code, exc.message) from exc


def validate_collection_boundary(collection: str, record: Mapping[str, Any]) -> None:
    """Enforce PostgreSQL three-collection separation fail-closed."""
    if collection not in THREE_COLLECTIONS:
        raise UnsupportedAccessibilityInputError(
            "unknown_collection",
            f"Collection {collection!r} is outside {sorted(THREE_COLLECTIONS)}",
            unverified_fields=("collection",),
        )
    if collection in ("hardware_catalog", "software_catalog"):
        leaked = sorted(
            str(k) for k in record.keys() if str(k).lower() in FORBIDDEN_CATALOG_UNIT_KEYS
        )
        if leaked:
            raise UnsupportedAccessibilityInputError(
                "catalog_unit_identifier_prohibited",
                f"{collection} must not contain unit-specific keys: {leaked}",
                unverified_fields=("catalog_projection_redaction",),
            )


def _parse_utc(value: str) -> datetime:
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def evaluate_nonvisual_badge(badge: Mapping[str, Any]) -> dict[str, Any]:
    """Verify ST01 (#1428) nonvisual missingness, provenance, and freshness badge rules.

    Asserts:
      1. No status relies on color alone (non_color_only=True + non-empty icon & text).
      2. Visible label and AXTree label match cleanly and contain zero private IDs.
      3. Every data freshness badge carries a readable ISO-8601 UTC timestamp OR an
         explicit 'unknown' label when observed_at is absent.
    """
    issues: list[str] = []
    status_kind = str(badge.get("status_kind") or "")
    status_value = str(badge.get("status_value") or "").lower()
    visible_label = str(badge.get("visible_label") or "")
    ax_name = str(badge.get("ax_name") or "")
    observed_at = badge.get("observed_at")
    non_color_only = badge.get("non_color_only")
    icon_or_pattern = str(badge.get("icon_or_pattern") or "").strip()

    if non_color_only is not True or not icon_or_pattern or not visible_label.strip():
        issues.append("color_only_status")

    if not ax_name.strip():
        issues.append("missing_ax_name")
    else:
        try:
            assert_non_private_a11y_text(ax_name, where="badge.ax_name")
        except AccessibilityVerificationError as exc:
            issues.append(exc.code)

    if visible_label.strip():
        try:
            assert_non_private_a11y_text(visible_label, where="badge.visible_label")
        except AccessibilityVerificationError as exc:
            if exc.code not in issues:
                issues.append(exc.code)

    if visible_label != ax_name:
        issues.append("visible_ax_label_mismatch")

    if status_kind == "freshness":
        if status_value in {"fresh", "stale"}:
            if not isinstance(observed_at, str) or not observed_at.strip():
                issues.append("missing_timestamp_for_non_unknown_freshness")
            else:
                try:
                    _parse_utc(observed_at)
                except ValueError:
                    issues.append("invalid_freshness_timestamp")
                if not ISO_UTC_RE.search(visible_label) or not ISO_UTC_RE.search(ax_name):
                    issues.append("freshness_label_missing_readable_timestamp")
        elif status_value == "unknown":
            if "unknown" not in visible_label.lower() or "unknown" not in ax_name.lower():
                issues.append("missing_explicit_unknown_timestamp_label")
        else:
            issues.append("unsupported_freshness_status")
    elif status_kind == "source_access":
        if status_value in {"denied", "unsupported"}:
            has_ts = isinstance(observed_at, str) and bool(observed_at.strip())
            if not has_ts and (
                "unknown" not in visible_label.lower() or "unknown" not in ax_name.lower()
            ):
                issues.append("missing_explicit_unknown_timestamp_label")
    elif status_kind == "provenance":
        if status_value in {"unverified", "conflicting", "unknown"}:
            if status_value not in visible_label.lower() or status_value not in ax_name.lower():
                issues.append("missing_explicit_provenance_label")

    return {
        "case_id": badge.get("case_id"),
        "valid": len(issues) == 0,
        "issues": sorted(set(issues)),
        "visible_label": visible_label,
        "ax_name": ax_name,
        "status_kind": status_kind,
        "status_value": status_value,
        "non_color_only": bool(non_color_only),
    }


def _inventory_row_freshness_badge(row: Mapping[str, Any]) -> dict[str, Any]:
    """Derive a nonvisual-verified freshness badge from an E15-03 inventory row."""
    obs_status = str(row.get("observation_status") or "unknown")
    provenance = str(row.get("provenance_status") or "unknown")
    last_seen_val = row.get("last_seen_at")
    source_summaries = row.get("provenance_hint", {}).get("source_summaries", [])
    stale = any(s.get("freshness") == "stale" for s in source_summaries)

    if obs_status in {"unobserved", "unknown"} or not isinstance(last_seen_val, str) or not last_seen_val.strip():
        label = f"Unknown — observation {obs_status}; timestamp unknown"
        return {
            "case_id": f"row-{row.get('selection_key', 'unknown')}",
            "status_kind": "freshness",
            "status_value": "unknown",
            "observed_at": None,
            "visible_label": label,
            "ax_name": label,
            "color_token": "status-gray",
            "icon_or_pattern": "question-mark",
            "non_color_only": True,
            "verification_state": provenance,
        }

    if stale:
        label = f"Stale ({provenance}) — last observed {last_seen_val}"
        return {
            "case_id": f"row-{row.get('selection_key', 'unknown')}",
            "status_kind": "freshness",
            "status_value": "stale",
            "observed_at": last_seen_val,
            "visible_label": label,
            "ax_name": label,
            "color_token": "status-amber",
            "icon_or_pattern": "clock-warning",
            "non_color_only": True,
            "verification_state": provenance,
        }

    label = f"Fresh ({provenance}) — observed {last_seen_val}"
    return {
        "case_id": f"row-{row.get('selection_key', 'unknown')}",
        "status_kind": "freshness",
        "status_value": "fresh",
        "observed_at": last_seen_val,
        "visible_label": label,
        "ax_name": label,
        "color_token": "status-green",
        "icon_or_pattern": "check-circle",
        "non_color_only": True,
        "verification_state": provenance,
    }


def _source_summary_badge(src: Mapping[str, Any]) -> dict[str, Any]:
    """Derive a nonvisual-verified badge for an E15-03 source status/freshness summary."""
    source_name = str(src.get("source") or "source")
    status = str(src.get("status") or "unknown")
    freshness = str(src.get("freshness") or "unknown")
    refreshed_at = src.get("refreshed_at")

    if status in {"denied", "unsupported"}:
        label = f"{source_name}: {status} — timestamp unknown"
        return {
            "case_id": f"source-{source_name}",
            "status_kind": "source_access",
            "status_value": status,
            "observed_at": refreshed_at if isinstance(refreshed_at, str) else None,
            "visible_label": label,
            "ax_name": label,
            "color_token": "status-red" if status == "denied" else "status-slate",
            "icon_or_pattern": "slash-ban" if status == "denied" else "minus-circle",
            "non_color_only": True,
        }

    if freshness == "unknown" or not isinstance(refreshed_at, str) or not refreshed_at.strip():
        label = f"{source_name}: unknown freshness — timestamp unknown"
        return {
            "case_id": f"source-{source_name}",
            "status_kind": "freshness",
            "status_value": "unknown",
            "observed_at": None,
            "visible_label": label,
            "ax_name": label,
            "color_token": "status-gray",
            "icon_or_pattern": "question-mark",
            "non_color_only": True,
        }

    prefix = "Stale" if freshness == "stale" else "Fresh"
    label = f"{source_name}: {prefix} — observed {refreshed_at}"
    return {
        "case_id": f"source-{source_name}",
        "status_kind": "freshness",
        "status_value": freshness,
        "observed_at": refreshed_at,
        "visible_label": label,
        "ax_name": label,
        "color_token": "status-amber" if freshness == "stale" else "status-green",
        "icon_or_pattern": "clock-warning" if freshness == "stale" else "check-circle",
        "non_color_only": True,
    }


def run_wcag_local_scan(
    *,
    dom_nodes: Sequence[DomNode],
    announcements: Sequence[Mapping[str, Any]],
    badges: Sequence[Mapping[str, Any]],
    a11y_contract: Mapping[str, Any],
    modal_open: bool = False,
) -> dict[str, Any]:
    """Run an automated WCAG 2.2 AA local structural & accessible-name scan."""
    violations: list[dict[str, str]] = []
    passes: list[str] = []

    shell_issues = shell_a11y.validate_a11y_contract(dict(a11y_contract))
    if shell_issues:
        for issue in shell_issues:
            violations.append({"rule": "shell-a11y", "code": issue, "target": "shell"})
    else:
        passes.extend(["landmark-one-main", "bypass", "status-messages"])

    skip_nodes = [n for n in dom_nodes if n.node_id == "skip-to-main"]
    if not skip_nodes or skip_nodes[0].href != "#main-content" or skip_nodes[0].tabindex != 0:
        violations.append({"rule": "bypass", "code": "skip_link_not_first", "target": "skip-to-main"})

    interactive_roles = {
        "link",
        "button",
        "searchbox",
        "combobox",
        "checkbox",
        "switch",
        "row",
    }
    focusable_ids: list[str] = []
    for node in dom_nodes:
        if node.role in interactive_roles or node.focusable:
            name = node.accessible_name.strip()
            if not name:
                violations.append(
                    {"rule": "button-name", "code": "missing_accessible_name", "target": node.node_id}
                )
            elif name.lower() in GENERIC_INACCESSIBLE_NAMES:
                violations.append(
                    {"rule": "button-name", "code": "generic_accessible_name", "target": node.node_id}
                )
            else:
                try:
                    assert_non_private_a11y_text(name, where=f"node.{node.node_id}.ax_name")
                except AccessibilityVerificationError as exc:
                    violations.append(
                        {"rule": "privacy-a11y", "code": exc.code, "target": node.node_id}
                    )

            if node.target_size_px < shell_a11y.TARGET_SIZE_PX:
                violations.append(
                    {"rule": "target-size", "code": "target_too_small", "target": node.node_id}
                )
            if not node.focus_visible or node.focus_outline_px < 2:
                violations.append(
                    {"rule": "focus-visible", "code": "focus_invisible", "target": node.node_id}
                )
            if node.focus_contrast_ratio < 3.0:
                violations.append(
                    {"rule": "focus-appearance", "code": "focus_contrast_low", "target": node.node_id}
                )
            if node.focus_obscured:
                violations.append(
                    {"rule": "focus-not-obscured", "code": "focus_obscured", "target": node.node_id}
                )
            if node.text_contrast_ratio < 4.5:
                violations.append(
                    {"rule": "color-contrast", "code": "text_contrast_low", "target": node.node_id}
                )
            if node.non_color_only is not True:
                violations.append(
                    {"rule": "use-of-color", "code": "color_only_control", "target": node.node_id}
                )
            if node.focusable and not node.disabled and not node.inert and node.tabindex >= 0:
                focusable_ids.append(node.node_id)

    if modal_open:
        dialogs = [n for n in dom_nodes if n.role == "dialog"]
        if not dialogs:
            violations.append(
                {"rule": "aria-dialog-name", "code": "missing_modal_dialog", "target": "modal"}
            )
        for dlg in dialogs:
            if not dlg.aria_modal or not dlg.accessible_name.strip():
                violations.append(
                    {"rule": "aria-dialog-name", "code": "invalid_modal_attrs", "target": dlg.node_id}
                )
        non_modal_focusables = [
            n.node_id
            for n in dom_nodes
            if n.region != "modal-dialog" and n.focusable and not n.disabled and not n.inert and n.tabindex >= 0
        ]
        if non_modal_focusables:
            violations.append(
                {
                    "rule": "focus-order-semantics",
                    "code": "background_not_inert_during_modal",
                    "target": ",".join(non_modal_focusables),
                }
            )

    for ann in announcements:
        res = a11y_model.validate_announcement(ann)
        if not res["valid"]:
            for issue in res["issues"]:
                violations.append(
                    {"rule": "status-messages", "code": issue, "target": str(ann.get("role", "live"))}
                )

    for badge in badges:
        badge_res = evaluate_nonvisual_badge(badge)
        if not badge_res["valid"]:
            for issue in badge_res["issues"]:
                violations.append(
                    {"rule": "use-of-color", "code": issue, "target": str(badge.get("case_id", "badge"))}
                )

    if not violations:
        passes.extend(
            [
                "button-name",
                "color-contrast",
                "focus-visible",
                "focus-not-obscured",
                "target-size",
                "use-of-color",
                "freshness-timestamp-or-unknown",
            ]
        )

    return {
        "standard": "wcag22aa",
        "scan_engine": "local-wcag-structural-scanner-v1",
        "automated_status": "passed" if not violations else "failed",
        "violation_count": len(violations),
        "violations": violations,
        "passes": sorted(set(passes)),
        "focusable_count": len(focusable_ids),
        "badges_checked": len(badges),
        "announcements_checked": len(announcements),
        "can_substitute_for_manual_screen_reader": False,
    }


def build_manual_screen_reader_gap_report(
    gaps: Sequence[Mapping[str, Any]],
) -> dict[str, Any]:
    """Compile explicit manual screen-reader verification gaps from fixture definitions."""
    recorded: list[dict[str, Any]] = []
    for entry in gaps:
        summary = str(entry.get("gap_summary") or "").strip()
        if not summary:
            raise AccessibilityVerificationError(
                "missing_gap_summary", "manual screen-reader gap requires non-empty summary"
            )
        assert_non_private_a11y_text(summary, where=f"gap.{entry.get('gap_id')}")
        recorded.append(
            {
                "gap_id": str(entry["gap_id"]),
                "profile": str(entry["profile"]),
                "screen_reader": str(entry["screen_reader"]),
                "browser": str(entry["browser"]),
                "os": str(entry["os"]),
                "area": str(entry["area"]),
                "automated_covered": bool(entry.get("automated_covered", False)),
                "gap_summary": summary,
            }
        )
    return {
        "manual_screen_reader_required": True,
        "can_substitute_for_manual_screen_reader": False,
        "gap_count": len(recorded),
        "profiles_with_gaps": sorted({g["profile"] for g in recorded}),
        "gaps": recorded,
    }


class LocalDashboardAccessibilityHarness:
    """Interactive offline browser DOM + AXTree + keyboard/modal focus harness.

    Integrates UAD's real E15-03 inventory renderer, E15-14 filter parser,
    E15-18 consent controller, and E15-19 focused-row navigator with a
    keyboard-only Tab/Shift+Tab/Enter/Space/Escape dispatcher and modal
    return-focus manager.
    """

    def __init__(
        self,
        *,
        fixture: Mapping[str, Any],
        tenant_id: str | None,
        membership: Mapping[str, Any] | None,
        scopes: Sequence[str] | set[str] | frozenset[str],
        execution_grade: str = "offline-synthetic",
        consent_records: Sequence[Mapping[str, Any]] | None = None,
    ) -> None:
        if execution_grade not in ALLOWED_EXECUTION_GRADES:
            raise UnsupportedAccessibilityInputError(
                "unsupported_execution_grade_or_live_target",
                f"Execution grade {execution_grade!r} is unsupported for local browser tests",
                unverified_fields=("execution_grade_attestation",),
            )
        if fixture.get("synthetic") is not True:
            raise UnsupportedAccessibilityInputError(
                "non_synthetic_fixture",
                "Local browser accessibility harness accepts synthetic fixtures only",
                unverified_fields=("synthetic_attestation",),
            )
        self.fixture = copy.deepcopy(dict(fixture))
        self.execution_grade = execution_grade
        self.tenant_id = tenant_id
        self.membership = dict(membership) if membership is not None else None
        self.scopes = frozenset(scopes)
        self.now_iso = str(self.fixture["now"])
        self.now_epoch = int(self.fixture["now_epoch"])
        self.policy_version = str(self.fixture["current_policy_version"])
        self.filter_controller = filter_model.FilterSessionController(
            resource="inventory_devices",
            tenant_id=tenant_id,
            membership=self.membership,
            scopes=self.scopes,
        )
        initial_consents = (
            consent_records
            if consent_records is not None
            else self.fixture.get("consent_records", [])
        )
        self.consent_controller = consent_model.ConsentInterfaceController(
            tenant_id=tenant_id,
            membership=self.membership,
            scopes=self.scopes,
            current_policy_version=self.policy_version,
            now=self.now_iso,
            records=initial_consents,
        )
        self.inventory_query_state = inv_routes.InventoryQueryState()
        self.inventory_doc: dict[str, Any] = {}
        self.consent_doc: dict[str, Any] = {}
        self.row_navigator: Any = None
        self.dom_nodes: list[DomNode] = []
        self.active_focus_id: str = "skip-to-main"
        self.modal_state: dict[str, Any] | None = None
        self.boundary_state: dict[str, Any] = {}
        self.announcements: list[dict[str, Any]] = []
        self.pending_compute_opt_in: dict[str, bool] = {}
        self.unsupported_records: list[UnsupportedInputRecord] = []
        self.refresh_views()

    def _active_inventory_payload(self) -> dict[str, Any]:
        payloads = self.fixture["inventory_payloads"]
        if self.tenant_id == self.fixture["tenants"]["tenant_b"]:
            base = copy.deepcopy(payloads["tenant_b"])
        else:
            base = copy.deepcopy(payloads["tenant_a"])
        if self.membership is not None:
            base["membership"] = dict(self.membership)
        if self.tenant_id is not None:
            base["tenant_id"] = self.tenant_id
        return base

    def _sync_inventory_query_from_filters(self) -> None:
        clauses = tuple(
            inv_routes.FilterClause(
                field=f.name,
                value=str(f.value),
            )
            for f in self.filter_controller.filter_state.filters
            if f.name in inv_routes.FILTER_FIELDS and f.operator in {"eq", "in"}
        )
        self.inventory_query_state = inv_routes.InventoryQueryState(
            filters=clauses,
            sort=self.inventory_query_state.sort,
            order=self.inventory_query_state.order,
            page_size=self.inventory_query_state.page_size,
        )

    def _emit_announcement(self, announcement: Mapping[str, Any]) -> dict[str, Any]:
        payload = dict(announcement)
        if "non_color_only" not in payload:
            payload["non_color_only"] = True
        if "aria_atomic" not in payload:
            payload["aria_atomic"] = True
        if "aria_busy" not in payload:
            payload["aria_busy"] = payload.get("status") in {"loading", "slow"}
        res = a11y_model.validate_announcement(payload)
        if not res["valid"]:
            raise AccessibilityVerificationError(
                "invalid_live_announcement",
                f"announcement validation failed: {res['issues']}",
            )
        self.announcements.append(payload)
        return payload

    def refresh_views(
        self,
        *,
        loading: bool = False,
        elapsed_ms: int = 0,
        http_status: int = 200,
        error_code: str | None = None,
        force_empty: bool = False,
    ) -> None:
        """Re-render inventory, filter, and consent DOM + AXTree state."""
        self._sync_inventory_query_from_filters()
        payload = self._active_inventory_payload()
        if force_empty:
            payload["devices"] = []
            for src in payload["sources"].values():
                if src["status"] == "ok":
                    src["refreshed_at"] = self.now_iso

        if self.tenant_id is not None:
            try:
                validate_tenant_id(self.tenant_id)
                self.inventory_doc = inv_model.render_device_inventory(
                    payload,
                    current_tenant_id=self.tenant_id,
                    scopes=self.scopes,
                    query_state=self.inventory_query_state,
                    cursor_secret=CURSOR_SECRET,
                    now=self.now_epoch,
                )
            except Exception:
                self.inventory_doc = {
                    "access": {"status": "denied", "code": "UAD_AUTH_UNAUTHENTICATED"},
                    "content": {"state": "denied", "items": [], "sources": [], "caveats": []},
                }
        else:
            self.inventory_doc = {
                "access": {"status": "denied", "code": "UAD_AUTH_UNAUTHENTICATED"},
                "content": {"state": "denied", "items": [], "sources": [], "caveats": []},
            }

        if force_empty:
            empty_ctrl = consent_model.ConsentInterfaceController(
                tenant_id=self.tenant_id,
                membership=self.membership,
                scopes=self.scopes,
                current_policy_version=self.policy_version,
                now=self.now_iso,
                records=(),
            )
            self.consent_doc = empty_ctrl.view(
                loading=loading,
                elapsed_ms=elapsed_ms,
                http_status=http_status,
                error_code=error_code,
            )
        else:
            self.consent_doc = self.consent_controller.view(
                loading=loading,
                elapsed_ms=elapsed_ms,
                http_status=http_status,
                error_code=error_code,
            )
        self.boundary_state = copy.deepcopy(self.consent_doc["boundary"])

        inv_allowed = self.inventory_doc.get("access", {}).get("status") == "authorized"
        if loading or http_status >= 400 or not inv_allowed or not self.consent_doc["access"]["allowed"]:
            nav_rows: list[dict[str, Any]] = []
        else:
            nav_rows = [
                {
                    "row_key": item["selection_key"],
                    "tenant_id": self.tenant_id,
                    "label": item.get("display_label") or item.get("display_name") or "Unnamed synthetic device",
                    "status": item.get("observation_status", "unknown"),
                    "provenance": item.get("provenance_status", "unknown"),
                    "passive_only": item.get("scope_hint", {}).get("compute_opt_in") != "opted_in",
                }
                for item in self.inventory_doc["content"]["items"]
            ]

        if inv_allowed and not loading and http_status < 400:
            self.row_navigator = a11y_model.FocusedRowNavigator(
                task_id="inventory-devices-table",
                rows=nav_rows,
                tenant_id=self.tenant_id,
                membership=self.membership,
                scopes=self.scopes,
            )
        else:
            self.row_navigator = None

        self._rebuild_dom()

        if loading or http_status >= 400 or not self.consent_doc["access"]["allowed"]:
            ann = dict(self.boundary_state["announcement"])
            ann["status"] = self.boundary_state["status"]
            ann["aria_busy"] = self.boundary_state["aria_busy"]
            self._emit_announcement(ann)

    def _rebuild_dom(self) -> None:
        modal_open = self.modal_state is not None
        bg_inert = modal_open
        nodes: list[DomNode] = [
            DomNode(
                node_id="skip-to-main",
                tag="a",
                role="link",
                accessible_name="Skip to main content",
                visible_label="Skip to main content",
                region="header",
                href="#main-content",
                inert=bg_inert,
            ),
            DomNode(
                node_id="nav-inventory",
                tag="a",
                role="link",
                accessible_name="Device inventory",
                visible_label="Device inventory",
                region="navigation",
                href="/inventory/devices",
                inert=bg_inert,
            ),
            DomNode(
                node_id="nav-consent",
                tag="a",
                role="link",
                accessible_name="Privacy and consent",
                visible_label="Privacy and consent",
                region="navigation",
                href="/privacy/consents",
                inert=bg_inert,
            ),
        ]

        inv_allowed = self.inventory_doc.get("access", {}).get("status") == "authorized"
        consent_allowed = bool(self.consent_doc.get("access", {}).get("allowed"))
        is_busy = bool(self.boundary_state.get("aria_busy"))

        if inv_allowed and consent_allowed and not is_busy and self.boundary_state.get("status") not in {"denied", "error"}:
            nodes.extend(
                [
                    DomNode(
                        node_id="filter-platform-select",
                        tag="select",
                        role="combobox",
                        accessible_name="Filter by platform",
                        visible_label="Platform",
                        region="main-content",
                        aria_controls="inventory-table",
                        aria_expanded=False,
                        inert=bg_inert,
                    ),
                    DomNode(
                        node_id="filter-management-select",
                        tag="select",
                        role="combobox",
                        accessible_name="Filter by management status",
                        visible_label="Management status",
                        region="main-content",
                        aria_controls="inventory-table",
                        aria_expanded=False,
                        inert=bg_inert,
                    ),
                    DomNode(
                        node_id="filter-apply-btn",
                        tag="button",
                        role="button",
                        accessible_name="Apply inventory filters",
                        visible_label="Apply filters",
                        region="main-content",
                        inert=bg_inert,
                    ),
                    DomNode(
                        node_id="filter-reset-btn",
                        tag="button",
                        role="button",
                        accessible_name="Reset inventory filters",
                        visible_label="Reset filters",
                        region="main-content",
                        inert=bg_inert,
                    ),
                ]
            )
            for chip in self.filter_controller.filter_state.chips():
                chip_dict = chip.to_dict()
                nodes.append(
                    DomNode(
                        node_id=f"chip-remove-{chip_dict['chip_id']}",
                        tag="button",
                        role="button",
                        accessible_name=chip_dict["remove_aria_label"],
                        visible_label=f"Remove {chip_dict['display_text']}",
                        region="main-content",
                        inert=bg_inert,
                        metadata={"chip_id": chip_dict["chip_id"]},
                    )
                )

            roving = self.row_navigator.roving_tabindex() if self.row_navigator else {}
            for idx, item in enumerate(self.inventory_doc["content"]["items"]):
                sel_key = item["selection_key"]
                name = item.get("display_label") or item.get("display_name") or "Unnamed synthetic device"
                status = item.get("observation_status", "unknown")
                prov = item.get("provenance_status", "unknown")
                row_tab = roving.get(sel_key, 0 if idx == 0 else -1)
                row_label = f"{name}, status {status}, provenance {prov}"
                nodes.append(
                    DomNode(
                        node_id=f"inv-row-{sel_key}",
                        tag="tr",
                        role="row",
                        accessible_name=row_label,
                        visible_label=row_label,
                        tabindex=row_tab,
                        region="main-content",
                        inert=bg_inert,
                        metadata={"selection_key": sel_key},
                    )
                )
                nodes.append(
                    DomNode(
                        node_id=f"inv-inspect-{sel_key}",
                        tag="button",
                        role="button",
                        accessible_name=f"Inspect provenance and details for {name}",
                        visible_label="Inspect provenance",
                        region="main-content",
                        aria_controls="provenance-modal",
                        aria_expanded=(
                            modal_open
                            and self.modal_state is not None
                            and self.modal_state.get("return_focus_id") == f"inv-inspect-{sel_key}"
                        ),
                        inert=bg_inert,
                        metadata={"selection_key": sel_key, "modal_kind": "provenance"},
                    )
                )

            for item in self.consent_doc.get("items", []):
                gid = item["grant_id"]
                purpose = item["purpose"]
                status = item["status"]
                if purpose == consent_model.PURPOSE_COMPUTE_PARTICIPATION:
                    checked = bool(
                        self.pending_compute_opt_in.get(gid, status == "active")
                    )
                    nodes.append(
                        DomNode(
                            node_id=f"consent-compute-optin-{gid}",
                            tag="input",
                            role="checkbox",
                            accessible_name=f"Explicit compute participation opt-in for {item.get('device_label') or 'device'}",
                            visible_label="Opt in to BOINC or Folding@home compute workloads",
                            region="main-content",
                            aria_checked=checked,
                            inert=bg_inert,
                            metadata={"grant_id": gid, "purpose": purpose},
                        )
                    )
                if status in {"active", "stale"}:
                    nodes.append(
                        DomNode(
                            node_id=f"consent-revoke-{gid}",
                            tag="button",
                            role="button",
                            accessible_name=f"Revoke {purpose.replace('_', ' ')} consent",
                            visible_label="Revoke consent",
                            region="main-content",
                            aria_controls="consent-confirm-modal",
                            aria_expanded=(
                                modal_open
                                and self.modal_state is not None
                                and self.modal_state.get("return_focus_id") == f"consent-revoke-{gid}"
                            ),
                            inert=bg_inert,
                            metadata={"grant_id": gid, "modal_kind": "consent_revoke"},
                        )
                    )
                else:
                    nodes.append(
                        DomNode(
                            node_id=f"consent-grant-{gid}",
                            tag="button",
                            role="button",
                            accessible_name=f"Grant {purpose.replace('_', ' ')} consent",
                            visible_label="Grant consent",
                            region="main-content",
                            aria_controls="consent-confirm-modal",
                            aria_expanded=(
                                modal_open
                                and self.modal_state is not None
                                and self.modal_state.get("return_focus_id") == f"consent-grant-{gid}"
                            ),
                            inert=bg_inert,
                            metadata={"grant_id": gid, "modal_kind": "consent_grant"},
                        )
                    )

        if self.modal_state is not None:
            m_id = self.modal_state["modal_id"]
            m_title = self.modal_state["title"]
            nodes.extend(
                [
                    DomNode(
                        node_id=m_id,
                        tag="div",
                        role="dialog",
                        accessible_name=m_title,
                        visible_label=m_title,
                        focusable=False,
                        tabindex=-1,
                        region="modal-dialog",
                        aria_modal=True,
                        aria_labelledby=f"{m_id}-title",
                        aria_describedby=f"{m_id}-desc",
                    ),
                    DomNode(
                        node_id=f"{m_id}-confirm",
                        tag="button",
                        role="button",
                        accessible_name=self.modal_state["confirm_label"],
                        visible_label=self.modal_state["confirm_label"],
                        region="modal-dialog",
                    ),
                    DomNode(
                        node_id=f"{m_id}-close",
                        tag="button",
                        role="button",
                        accessible_name=self.modal_state["close_label"],
                        visible_label=self.modal_state["close_label"],
                        region="modal-dialog",
                    ),
                ]
            )

        self.dom_nodes = nodes
        if self.active_focus_id not in {n.node_id for n in nodes if n.focusable and not n.inert and n.tabindex >= 0}:
            focusable = self.tab_order()
            if focusable:
                self.active_focus_id = focusable[0]
            else:
                self.active_focus_id = self.boundary_state.get("focus", "main-content")

    def tab_order(self) -> list[str]:
        """Return the ordered list of reachable Tab stops in the current DOM state."""
        return [
            n.node_id
            for n in self.dom_nodes
            if n.focusable and not n.disabled and not n.inert and n.tabindex >= 0
        ]

    def ax_tree(self) -> list[dict[str, Any]]:
        """Return the accessibility tree representation for all rendered nodes."""
        return [n.to_ax_node() for n in self.dom_nodes]

    def _node(self, node_id: str) -> DomNode | None:
        return next((n for n in self.dom_nodes if n.node_id == node_id), None)

    def focus_element(self, node_id: str) -> str:
        """Move keyboard focus explicitly to a reachable focusable node."""
        order = self.tab_order()
        if node_id not in order:
            raise AccessibilityVerificationError(
                "unfocusable_element",
                f"element {node_id!r} is not reachable in current tab order {order}",
            )
        self.active_focus_id = node_id
        return node_id

    def apply_inventory_filter(self, query: str) -> dict[str, Any]:
        """Apply a filter query through E15-14 and update DOM + polite live status."""
        try:
            outcome = self.filter_controller.apply_filters(query)
        except filter_model.ResourceFilterContractError as exc:
            self.record_unsupported_input(
                input_id=f"filter:{query}",
                kind="filter_query",
                reason_code="unsupported_filter_field_or_operator",
                unverified_fields=("filter_field",),
                source_lineage="dashboard_filter_bar",
            )
            self._emit_announcement(
                {
                    "status": "error",
                    "role": "alert",
                    "aria_live": "assertive",
                    "aria_atomic": True,
                    "aria_busy": False,
                    "non_color_only": True,
                    "message": ERROR_CATALOG["UAD_REQ_INVALID_FORMAT"].default_message,
                }
            )
            raise UnsupportedAccessibilityInputError(
                "unsupported_filter_field_or_operator",
                str(exc),
                unverified_fields=("filter_field",),
            ) from exc

        self.refresh_views()
        if not outcome.access.allowed:
            return {"status": "denied", "announcement": self.announcements[-1]}

        count = len(self.inventory_doc["content"]["items"])
        status_kind = "empty" if count == 0 else "ready"
        ann = self._emit_announcement(
            {
                "status": status_kind,
                "role": "status",
                "aria_live": "polite",
                "aria_atomic": True,
                "aria_busy": False,
                "non_color_only": True,
                "message": f"{outcome.announcement['message']} Showing {count} device(s).",
            }
        )
        return {"status": status_kind, "count": count, "announcement": ann}

    def remove_filter_chip(self, chip_id: str) -> dict[str, Any]:
        """Remove one filter chip and recover focus deterministically."""
        outcome = self.filter_controller.remove_chip(chip_id)
        self.refresh_views()
        remaining = len(self.filter_controller.filter_state.chips())
        if remaining == 0:
            self.active_focus_id = "filter-reset-btn" if "filter-reset-btn" in self.tab_order() else self.tab_order()[0]
        count = len(self.inventory_doc["content"]["items"])
        ann = self._emit_announcement(
            {
                "status": "ready" if count > 0 else "empty",
                "role": "status",
                "aria_live": "polite",
                "aria_atomic": True,
                "aria_busy": False,
                "non_color_only": True,
                "message": f"{outcome.announcement['message']} Showing {count} device(s).",
            }
        )
        return {"focus": self.active_focus_id, "count": count, "announcement": ann}

    def open_modal_from_focused_trigger(self) -> dict[str, Any]:
        """Open the modal associated with the currently focused trigger control."""
        trigger = self._node(self.active_focus_id)
        if trigger is None or "modal_kind" not in trigger.metadata:
            raise AccessibilityVerificationError(
                "not_a_modal_trigger",
                f"focused element {self.active_focus_id!r} does not open a modal",
            )
        kind = trigger.metadata["modal_kind"]
        if kind == "provenance":
            sel_key = trigger.metadata["selection_key"]
            self.modal_state = {
                "modal_id": "provenance-modal",
                "kind": "provenance",
                "return_focus_id": trigger.node_id,
                "selection_key": sel_key,
                "title": "Source provenance and freshness details",
                "confirm_label": "Acknowledge provenance",
                "close_label": "Close provenance dialog",
            }
        else:
            gid = trigger.metadata["grant_id"]
            self.modal_state = {
                "modal_id": "consent-confirm-modal",
                "kind": kind,
                "return_focus_id": trigger.node_id,
                "grant_id": gid,
                "title": "Confirm consent action and consequences",
                "confirm_label": "Confirm consent change",
                "close_label": "Cancel consent change",
            }
        self._rebuild_dom()
        self.active_focus_id = f"{self.modal_state['modal_id']}-confirm"
        ann = self._emit_announcement(
            {
                "status": "disclosure_toggle",
                "role": "status",
                "aria_live": "polite",
                "aria_atomic": True,
                "aria_busy": False,
                "non_color_only": True,
                "message": f"Opened dialog: {self.modal_state['title']}.",
            }
        )
        return {
            "modal_id": self.modal_state["modal_id"],
            "focus": self.active_focus_id,
            "return_focus_id": self.modal_state["return_focus_id"],
            "announcement": ann,
        }

    def close_modal(self, *, confirmed: bool = False) -> dict[str, Any]:
        """Close the active modal and restore focus deterministically to its trigger."""
        if self.modal_state is None:
            raise AccessibilityVerificationError("no_modal_open", "no active modal to close")
        closed = dict(self.modal_state)
        return_id = closed["return_focus_id"]
        action_result: dict[str, Any] | None = None

        if confirmed and closed["kind"] == "consent_revoke":
            action_result = self.consent_controller.revoke_consent(
                closed["grant_id"], confirmed=True
            )
            self.consent_controller.dispatch_sink.assert_no_dispatch()
        elif confirmed and closed["kind"] == "consent_grant":
            gid = closed["grant_id"]
            item = next(i for i in self.consent_doc["items"] if i["grant_id"] == gid)
            if item["purpose"] == consent_model.PURPOSE_COMPUTE_PARTICIPATION:
                explicit_opt_in = bool(self.pending_compute_opt_in.get(gid, False))
                action_result = self.consent_controller.grant_consent(
                    grant_id=f"{gid}-regranted",
                    purpose=item["purpose"],
                    scope_type=item["scope"]["scope_type"],
                    source={
                        "origin_channel": "dashboard_ui",
                        "actor_role": "tenant_admin",
                        "actor_label": "Synthetic Org Admin",
                        "source_id": "src_synthetic_dashboard",
                        "source_record_id": "rec-synthetic-regrant",
                        "collector_version": "ui-synthetic-1.0.0",
                        "schema_version": "1.0.0",
                        "verification_state": "verified",
                        "confidence_tier": "verified",
                    },
                    selection_key=item["scope"].get("selection_key"),
                    device_label=item.get("device_label"),
                    confirmed=True,
                    explicit_compute_opt_in=explicit_opt_in,
                )

        self.modal_state = None
        self.refresh_views()
        reachable = self.tab_order()
        if return_id in reachable:
            self.active_focus_id = return_id
            recovered = False
        else:
            recovered = True
            self.active_focus_id = (
                "filter-reset-btn"
                if "filter-reset-btn" in reachable
                else (reachable[0] if reachable else "main-content")
            )

        msg = (
            f"Closed dialog; focus returned to trigger control."
            if not recovered
            else f"Closed dialog; original trigger removed, focus recovered safely."
        )
        ann = self._emit_announcement(
            {
                "status": "row_mutation" if recovered else "disclosure_toggle",
                "role": "status",
                "aria_live": "polite",
                "aria_atomic": True,
                "aria_busy": False,
                "non_color_only": True,
                "message": msg,
            }
        )
        return {
            "closed_modal_id": closed["modal_id"],
            "confirmed": confirmed,
            "focus": self.active_focus_id,
            "intended_return_focus_id": return_id,
            "focus_recovered": recovered,
            "action_result": action_result,
            "workload_dispatch_count": self.consent_controller.dispatch_sink.count,
            "announcement": ann,
        }

    def press_key(self, key: str) -> dict[str, Any]:
        """Dispatch a keyboard-only event across tabs, checkboxes, rows, and modals."""
        if key not in SUPPORTED_KEYBOARD_KEYS:
            self.record_unsupported_input(
                input_id=f"key:{key}",
                kind="keyboard_key",
                reason_code="unsupported_key",
                unverified_fields=("keyboard_binding",),
                source_lineage="local_browser_keyboard_handler",
            )
            raise UnsupportedAccessibilityInputError(
                "unsupported_key",
                f"Key {key!r} is not supported",
                unverified_fields=("keyboard_binding",),
            )

        if key == "Escape" and self.modal_state is not None:
            return self.close_modal(confirmed=False)

        order = self.tab_order()
        if key in {"Tab", "Shift+Tab"}:
            if not order:
                return {"focus": self.active_focus_id, "tab_order": order}
            if self.active_focus_id not in order:
                self.active_focus_id = order[0]
            else:
                idx = order.index(self.active_focus_id)
                step = 1 if key == "Tab" else -1
                self.active_focus_id = order[(idx + step) % len(order)]
            return {"focus": self.active_focus_id, "tab_order": order}

        focused = self._node(self.active_focus_id)
        if focused is not None and focused.role == "row" and self.row_navigator is not None:
            snap = self.row_navigator.press_key(key)
            self._rebuild_dom()
            if snap["active_row_key"] is not None:
                self.active_focus_id = f"inv-row-{snap['active_row_key']}"
            self._emit_announcement(snap["announcement"])
            return {"focus": self.active_focus_id, "row_snapshot": snap}

        if key in {"Enter", "Space"} and focused is not None:
            if self.modal_state is not None:
                if focused.node_id.endswith("-close"):
                    return self.close_modal(confirmed=False)
                if focused.node_id.endswith("-confirm"):
                    return self.close_modal(confirmed=True)
            if "modal_kind" in focused.metadata:
                return self.open_modal_from_focused_trigger()
            if focused.role == "checkbox" and "grant_id" in focused.metadata:
                gid = focused.metadata["grant_id"]
                new_val = not bool(self.pending_compute_opt_in.get(gid, False))
                self.pending_compute_opt_in[gid] = new_val
                self._rebuild_dom()
                ann = self._emit_announcement(
                    {
                        "status": "ready",
                        "role": "status",
                        "aria_live": "polite",
                        "aria_atomic": True,
                        "aria_busy": False,
                        "non_color_only": True,
                        "message": (
                            "Compute workload opt-in checked; separate confirmation still required before any workload runs."
                            if new_val
                            else "Compute workload opt-in unchecked; passive discovery only."
                        ),
                    }
                )
                return {
                    "focus": self.active_focus_id,
                    "aria_checked": new_val,
                    "workload_dispatch_count": self.consent_controller.dispatch_sink.count,
                    "announcement": ann,
                }
            if focused.node_id.startswith("chip-remove-"):
                return self.remove_filter_chip(focused.metadata["chip_id"])
            if focused.node_id == "filter-reset-btn":
                self.filter_controller.reset_filters(to_empty=True)
                self.refresh_views()
                ann = self._emit_announcement(
                    {
                        "status": "ready",
                        "role": "status",
                        "aria_live": "polite",
                        "aria_atomic": True,
                        "aria_busy": False,
                        "non_color_only": True,
                        "message": "All inventory filters cleared.",
                    }
                )
                return {"focus": self.active_focus_id, "announcement": ann}

        return {"focus": self.active_focus_id}

    def swap_tenant(
        self,
        new_tenant_id: str | None,
        *,
        membership: Mapping[str, Any] | None,
        scopes: Sequence[str] | set[str] | frozenset[str],
    ) -> dict[str, Any]:
        """Switch tenant, close any stale modal, purge private state, and re-authorize."""
        self.modal_state = None
        self.pending_compute_opt_in.clear()
        self.tenant_id = new_tenant_id
        self.membership = dict(membership) if membership is not None else None
        self.scopes = frozenset(scopes)
        self.filter_controller.swap_tenant(
            new_tenant_id,
            membership=self.membership,
            scopes=self.scopes,
        )
        new_records = [
            rec
            for rec in self.fixture.get("consent_records", [])
            if rec.get("tenant_id") == new_tenant_id
        ]
        self.consent_controller.swap_tenant(
            new_tenant_id,
            membership=self.membership,
            scopes=self.scopes,
            records=new_records,
        )
        self.refresh_views()
        return {
            "tenant_id": self.tenant_id,
            "focus": self.active_focus_id,
            "inventory_count": len(self.inventory_doc["content"]["items"]),
            "boundary": self.boundary_state,
        }

    def collect_nonvisual_badges(self) -> list[dict[str, Any]]:
        """Collect all rendered row freshness badges and source status badges."""
        badges: list[dict[str, Any]] = []
        for item in self.inventory_doc.get("content", {}).get("items", []):
            badges.append(_inventory_row_freshness_badge(item))
        for src in self.inventory_doc.get("content", {}).get("sources", []):
            badges.append(_source_summary_badge(src))
        return badges

    def run_wcag_scan(self) -> dict[str, Any]:
        """Run the automated WCAG 2.2 AA local scan against live harness state."""
        return run_wcag_local_scan(
            dom_nodes=self.dom_nodes,
            announcements=self.announcements,
            badges=self.collect_nonvisual_badges(),
            a11y_contract=self.consent_doc.get("a11y") or shell_a11y.a11y_contract(),
            modal_open=self.modal_state is not None,
        )

    def record_unsupported_input(
        self,
        *,
        input_id: str,
        kind: str,
        reason_code: str,
        unverified_fields: Sequence[str],
        source_lineage: str,
    ) -> UnsupportedInputRecord:
        record = UnsupportedInputRecord(
            input_id=input_id,
            kind=kind,
            disposition="unsupported",
            accepted=False,
            reason_code=reason_code,
            unverified_fields=tuple(unverified_fields),
            source_lineage=source_lineage,
        )
        self.unsupported_records.append(record)
        return record


class KeyboardAccessibilityContractVerifier:
    """Top-level verifier orchestrating all E18-WP21-T01 and ST01 checks."""

    def __init__(
        self,
        *,
        fixture: Mapping[str, Any] | None = None,
        execution_grade: str = "offline-synthetic",
    ) -> None:
        if execution_grade not in ALLOWED_EXECUTION_GRADES:
            raise UnsupportedAccessibilityInputError(
                "unsupported_execution_grade_or_live_target",
                f"Execution grade {execution_grade!r} is unsupported",
                unverified_fields=("execution_grade_attestation",),
            )
        self.execution_grade = execution_grade
        self.fixture = copy.deepcopy(
            dict(fixture)
            if fixture is not None
            else json.loads(DEFAULT_FIXTURE_PATH.read_text(encoding="utf-8"))
        )
        self.unsupported_records: list[UnsupportedInputRecord] = []

    def new_harness(
        self,
        *,
        tenant_key: str = "tenant_a",
        membership_key: str = "tenant_a_active",
        scopes: Sequence[str] = ("tenant:read", "consent:read", "consent:write"),
    ) -> LocalDashboardAccessibilityHarness:
        tenant_id = self.fixture["tenants"][tenant_key] if tenant_key else None
        membership = (
            self.fixture["memberships"][membership_key] if membership_key else None
        )
        return LocalDashboardAccessibilityHarness(
            fixture=self.fixture,
            tenant_id=tenant_id,
            membership=membership,
            scopes=scopes,
            execution_grade=self.execution_grade,
        )

    def verify_catalog_three_collection_isolation(self) -> int:
        """Verify hardware_catalog and software_catalog remain unit-free and tenant-free."""
        checked = 0
        for collection in ("hardware_catalog", "software_catalog"):
            for rec in self.fixture["catalog_datasets"][collection]:
                validate_collection_boundary(collection, rec)
                checked += 1
        return checked

    def verify_nonvisual_missingness_and_provenance(self) -> dict[str, Any]:
        """Verify positive and negative ST01 (#1428) nonvisual label & timestamp checks."""
        pos_results = [
            evaluate_nonvisual_badge(case)
            for case in self.fixture["nonvisual_missingness_cases"]
        ]
        neg_results = [
            evaluate_nonvisual_badge(case)
            for case in self.fixture["negative_nonvisual_cases"]
        ]
        return {
            "positive_passed": all(r["valid"] for r in pos_results),
            "positive_count": len(pos_results),
            "negative_caught": all(not r["valid"] for r in neg_results),
            "negative_count": len(neg_results),
            "positive_results": pos_results,
            "negative_results": neg_results,
        }

    def record_unsupported_entry(self, entry: Mapping[str, Any]) -> UnsupportedInputRecord:
        kind = str(entry["kind"])
        value = entry["value"]
        reason = "unsupported_input"
        unverified = tuple(entry.get("unverified_fields", ()))

        if kind == "execution_grade":
            try:
                KeyboardAccessibilityContractVerifier(
                    fixture=self.fixture, execution_grade=str(value)
                )
            except UnsupportedAccessibilityInputError as exc:
                reason = exc.code
                unverified = exc.unverified_fields
        elif kind == "filter_query":
            harness = self.new_harness()
            try:
                harness.apply_inventory_filter(str(value))
            except UnsupportedAccessibilityInputError as exc:
                reason = exc.code
                unverified = exc.unverified_fields
        elif kind == "consent_action":
            harness = self.new_harness()
            try:
                harness.consent_controller.grant_consent(
                    grant_id="grant-synthetic-bundled-attempt",
                    purpose="passive_discovery",
                    scope_type="tenant",
                    source={
                        "origin_channel": "dashboard_ui",
                        "actor_role": "tenant_admin",
                        "actor_label": "Synthetic Admin",
                        "source_id": "src_synthetic_dashboard",
                        "source_record_id": "rec-synthetic-bundle",
                        "collector_version": "ui-synthetic-1.0.0",
                        "schema_version": "1.0.0",
                        "verification_state": "verified",
                        "confidence_tier": "verified",
                    },
                    bundle_with_compute=True,
                )
            except consent_model.ConsentInterfaceSecurityError as exc:
                reason = exc.code
        elif kind == "keyboard_key":
            harness = self.new_harness()
            try:
                harness.press_key(str(value))
            except UnsupportedAccessibilityInputError as exc:
                reason = exc.code
                unverified = exc.unverified_fields
        elif kind == "freshness_badge":
            res = evaluate_nonvisual_badge(
                {
                    "case_id": entry["input_id"],
                    "status_kind": "freshness",
                    "status_value": "fresh",
                    "observed_at": None,
                    "visible_label": "Fresh",
                    "ax_name": "Fresh",
                    "color_token": "status-green",
                    "icon_or_pattern": "check-circle",
                    "non_color_only": True,
                }
            )
            reason = res["issues"][0] if res["issues"] else "unknown"

        rec = UnsupportedInputRecord(
            input_id=str(entry["input_id"]),
            kind=kind,
            disposition="unsupported",
            accepted=False,
            reason_code=reason,
            unverified_fields=unverified,
            source_lineage="e18-wp21-fixture",
        )
        self.unsupported_records.append(rec)
        return rec

    def verify_all(self) -> dict[str, Any]:
        """Run the full offline verification suite under LocalBrowserIoGuard."""
        with LocalBrowserIoGuard() as io_guard:
            harness = self.new_harness()
            initial_tab_order = harness.tab_order()
            assert initial_tab_order[0] == "skip-to-main"

            # Filter -> chip removal -> modal open -> Escape return focus
            filter_res = harness.apply_inventory_filter("platform=macos")
            assert filter_res["count"] == 2
            chip_id = harness.filter_controller.filter_state.chips()[0].to_dict()["chip_id"]
            harness.focus_element(f"inv-inspect-{self.fixture['selection_keys']['device_alpha']}")
            open_res = harness.open_modal_from_focused_trigger()
            modal_scan = harness.run_wcag_scan()
            close_res = harness.press_key("Escape")
            assert close_res["focus"] == open_res["return_focus_id"]

            harness.remove_filter_chip(chip_id)
            wcag_scan = harness.run_wcag_scan()
            nonvisual = self.verify_nonvisual_missingness_and_provenance()
            catalog_checked = self.verify_catalog_three_collection_isolation()
            gap_report = build_manual_screen_reader_gap_report(
                self.fixture["manual_screen_reader_gaps"]
            )
            unsupported = [
                self.record_unsupported_entry(entry)
                for entry in self.fixture["unsupported_inputs"]
            ]

        return {
            "valid": (
                wcag_scan["automated_status"] == "passed"
                and modal_scan["automated_status"] == "passed"
                and nonvisual["positive_passed"]
                and nonvisual["negative_caught"]
                and io_guard.external_io_count == 0
                and harness.consent_controller.dispatch_sink.count == 0
            ),
            "execution_grade": self.execution_grade,
            "external_io_count": io_guard.external_io_count,
            "workload_dispatch_count": harness.consent_controller.dispatch_sink.count,
            "initial_tab_stops": len(initial_tab_order),
            "wcag_scan": wcag_scan,
            "modal_wcag_scan": modal_scan,
            "nonvisual_summary": {
                "positive_count": nonvisual["positive_count"],
                "negative_count": nonvisual["negative_count"],
                "positive_passed": nonvisual["positive_passed"],
                "negative_caught": nonvisual["negative_caught"],
            },
            "catalog_records_checked": catalog_checked,
            "manual_screen_reader_gaps": gap_report,
            "unsupported_inputs_recorded": len(unsupported),
        }
