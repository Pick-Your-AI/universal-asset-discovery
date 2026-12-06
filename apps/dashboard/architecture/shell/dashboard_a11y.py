"""WCAG 2.2 AA landmark and live-region semantics for the dashboard shell.

Stdlib only (Python 3.12+). The module models the shell's accessibility
contract - landmarks, skip link, live regions, focus targets and status
politeness - and validates a contract object. It does not render HTML.

References: WCAG 2.2 (https://www.w3.org/TR/WCAG22/), WAI-ARIA 1.2
(https://www.w3.org/TR/wai-aria-1.2/).
"""

from __future__ import annotations

from services.api.architecture.contracts import ERROR_CATALOG

LANDMARKS = (
    {"role": "banner", "label": "Application header"},
    {"role": "navigation", "label": "Primary"},
    {"role": "main", "id": "main-content", "label": "Dashboard content"},
    {"role": "contentinfo", "label": "Footer"},
)
SKIP_LINK = {
    "href": "#main-content",
    "text": "Skip to main content",
    "first_focusable": True,
}
LIVE_REGIONS = (
    {"id": "status-region", "role": "status", "aria_live": "polite"},
    {"id": "alert-region", "role": "alert", "aria_live": "assertive"},
)
STATUS_POLITENESS = {
    "loading": "polite",
    "slow": "polite",
    "ready": "polite",
    "empty": "polite",
    "denied": "assertive",
    "error": "assertive",
}
FOCUS_TARGETS = {
    "loading": "status-region",
    "slow": "status-region",
    "ready": "main-content",
    "empty": "main-content",
    "denied": "alert-region",
    "error": "alert-region",
}
KEYBOARD = ("Tab", "Shift+Tab", "Enter", "Space", "Escape")
TARGET_SIZE_PX = 44
BREAKPOINTS_PX = {"mobile": 640, "tablet": 1024}
WCAG_CRITERIA = (
    "1.3.1",
    "1.4.3",
    "2.1.1",
    "2.1.2",
    "2.4.1",
    "2.4.3",
    "2.4.7",
    "2.4.11",
    "2.5.8",
    "3.3.7",
    "4.1.3",
)


def safe_message(status: str, code: str | None = None) -> str:
    """Return a safe announcement: catalog text only, never raw server detail."""
    if code is not None and code in ERROR_CATALOG:
        return ERROR_CATALOG[code].default_message
    return {
        "loading": "Loading content.",
        "slow": "Still loading.",
        "ready": "Content loaded.",
        "empty": "No records to display.",
        "denied": "Access denied.",
        "error": "The request could not be completed.",
    }[status]


def announce(status: str, code: str | None = None) -> dict[str, str]:
    """Return the live-region semantics for a shell status."""
    if status not in STATUS_POLITENESS:
        raise ValueError(f"unknown shell status {status!r}")
    politeness = STATUS_POLITENESS[status]
    return {
        "aria_live": politeness,
        "role": "alert" if politeness == "assertive" else "status",
        "message": safe_message(status, code),
        "focus": FOCUS_TARGETS[status],
    }


def focus_target(status: str) -> str:
    """Return the element that receives focus for a shell status."""
    if status not in FOCUS_TARGETS:
        raise ValueError(f"unknown shell status {status!r}")
    return FOCUS_TARGETS[status]


def a11y_contract() -> dict:
    """Return the default accessibility contract."""
    return {
        "landmarks": [dict(landmark) for landmark in LANDMARKS],
        "skip_link": dict(SKIP_LINK),
        "live_regions": [dict(region) for region in LIVE_REGIONS],
        "status_politeness": dict(STATUS_POLITENESS),
        "focus_targets": dict(FOCUS_TARGETS),
        "keyboard": list(KEYBOARD),
        "target_size_px": TARGET_SIZE_PX,
        "breakpoints_px": dict(BREAKPOINTS_PX),
        "non_color_only": True,
        "wcag_criteria": list(WCAG_CRITERIA),
    }


def validate_a11y_contract(contract: object) -> tuple[str, ...]:
    """Return the sorted issue codes for a contract; empty means valid."""
    if not isinstance(contract, dict):
        return ("contract",)
    issues: set[str] = set()
    landmarks = contract.get("landmarks")
    if not isinstance(landmarks, list) or not all(
        isinstance(item, dict) for item in landmarks
    ):
        issues.add("missing_landmark")
        landmarks = []
    roles = {item.get("role") for item in landmarks}
    for required in ("banner", "navigation", "main", "contentinfo"):
        if required not in roles:
            issues.add("missing_landmark")
    main = next((item for item in landmarks if item.get("role") == "main"), None)
    if main is None or main.get("id") != "main-content":
        issues.add("main_target")
    skip = contract.get("skip_link")
    if (
        not isinstance(skip, dict)
        or skip.get("href") != "#main-content"
        or skip.get("first_focusable") is not True
    ):
        issues.add("skip_link")
    regions = contract.get("live_regions")
    if not isinstance(regions, list) or not all(
        isinstance(item, dict) for item in regions
    ):
        issues.add("live_region")
        regions = []
    pairs = {(item.get("aria_live"), item.get("role")) for item in regions}
    if ("polite", "status") not in pairs or ("assertive", "alert") not in pairs:
        issues.add("live_region")
    if contract.get("status_politeness") != STATUS_POLITENESS:
        issues.add("status_semantics")
    targets = contract.get("focus_targets")
    valid_targets = {"main-content"} | {item.get("id") for item in regions}
    if (
        not isinstance(targets, dict)
        or set(targets) != set(STATUS_POLITENESS)
        or any(target not in valid_targets for target in targets.values())
    ):
        issues.add("focus_target")
    keyboard = contract.get("keyboard")
    if not isinstance(keyboard, list) or not set(KEYBOARD) <= set(keyboard):
        issues.add("keyboard")
    size = contract.get("target_size_px")
    if not isinstance(size, int) or isinstance(size, bool) or size < TARGET_SIZE_PX:
        issues.add("target_size")
    breakpoints = contract.get("breakpoints_px")
    if (
        not isinstance(breakpoints, dict)
        or not isinstance(breakpoints.get("mobile"), int)
        or not isinstance(breakpoints.get("tablet"), int)
        or breakpoints["mobile"] >= breakpoints["tablet"]
    ):
        issues.add("breakpoints")
    if contract.get("non_color_only") is not True:
        issues.add("color_only")
    criteria = contract.get("wcag_criteria")
    if not isinstance(criteria, list) or not set(WCAG_CRITERIA) <= set(criteria):
        issues.add("wcag_criteria")
    return tuple(sorted(issues))
