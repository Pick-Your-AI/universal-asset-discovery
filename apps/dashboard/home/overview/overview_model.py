"""Home overview view model: tenant-scoped device, software install and observation summaries.

Stdlib only (Python 3.12+). Builds the rendered overview from one tenant-scoped
API payload, classifies each section's coverage (empty vs unknown vs stale vs
partial), rejects cross-tenant records, and produces WCAG 2.2 AA semantics
(heading levels, labelled regions, polite/assertive live regions) while reusing
the dashboard shell's accessibility contract.

No device, serial, tenant or raw observation identifier is rendered in a card
or announced: items are projected onto display fields only, and the active
tenant is carried once as an explicit scope.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
import json
from pathlib import Path
import re
from typing import Any

from apps.dashboard.architecture.shell import dashboard_a11y as shell_a11y
from apps.dashboard.architecture.shell import dashboard_security as shell_security

from apps.dashboard.home.overview import overview_coverage as coverage

PAGE_TITLE = "Home overview"
PAGE_HEADING_ID = "overview-heading"
MAIN_LANDMARK = "main-content"
TENANT_PLANE = "private_user_device"
MAX_CLOCK_SKEW_SECONDS = 60


@dataclass(frozen=True)
class SectionSpec:
    """One overview section and its display vocabulary."""

    key: str
    label: str
    singular: str
    plural: str
    default_source: str


OVERVIEW_SECTIONS: tuple[SectionSpec, ...] = (
    SectionSpec("devices", "Devices", "device", "devices", "inventory-api"),
    SectionSpec(
        "software_installs",
        "Software installs",
        "software install",
        "software installs",
        "software-inventory",
    ),
    SectionSpec(
        "observations",
        "Observations",
        "observation",
        "observations",
        "observation-ingest",
    ),
)
SECTION_BY_KEY = {spec.key: spec for spec in OVERVIEW_SECTIONS}

ITEM_FIELDS = {
    "devices": ("display_name", "platform", "last_seen_at"),
    "software_installs": ("software_name", "version", "installed_at"),
    "observations": ("collector", "observed_at", "record_count"),
}
REQUIRED_ITEM_FIELD = {
    "devices": "display_name",
    "software_installs": "software_name",
    "observations": "collector",
}
TIMESTAMP_ITEM_FIELDS = frozenset({"last_seen_at", "installed_at", "observed_at"})

PAYLOAD_FIELDS = frozenset({"tenant_id", "generated_at", "sections"})
SECTION_FIELDS = frozenset(
    {"source", "refreshed_at", "status", "count", "sources", "items"}
)
SOURCES_FIELDS = frozenset({"reported", "expected"})

SHELL_STATUS = {
    coverage.STATUS_LOADING: "loading",
    coverage.STATUS_DENIED: "denied",
    coverage.STATUS_ERROR: "error",
    coverage.STATUS_EMPTY: "empty",
    coverage.STATUS_READY: "ready",
    coverage.STATUS_PARTIAL: "ready",
    coverage.STATUS_STALE: "ready",
    coverage.STATUS_UNKNOWN: "ready",
}

_UUID = re.compile(r"^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$")


class OverviewContractError(ValueError):
    """Raised when an overview payload violates the contract."""


class OverviewSecurityError(OverviewContractError):
    """Raised when overview data crosses the active tenant boundary."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message


def _uuid(value: Any, name: str) -> str:
    if not isinstance(value, str) or not _UUID.fullmatch(value):
        raise OverviewContractError(f"{name} must be a lowercase UUID")
    return value


def _mapping(value: Any, where: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise OverviewContractError(f"{where} must be an object")
    return value


def _exact_keys(value: Mapping[str, Any], expected: frozenset[str], where: str) -> None:
    if set(value) != expected:
        raise OverviewContractError(f"{where} must have exactly {sorted(expected)}")


def assert_tenant_scope(items: Any, tenant_id: str) -> None:
    """Raise if any item is outside the active tenant; never echo the foreign value."""
    if not isinstance(items, list):
        raise OverviewContractError("items must be a list")
    for index, item in enumerate(items):
        if not isinstance(item, Mapping):
            raise OverviewContractError(f"items[{index}] must be an object")
        if item.get("tenant_id") != tenant_id:
            raise OverviewSecurityError(
                "cross_tenant_record", f"items[{index}] is outside the active tenant"
            )


def _project_item(section: str, item: Mapping[str, Any], index: int) -> dict[str, Any]:
    projected = {name: item.get(name) for name in ITEM_FIELDS[section]}
    required = REQUIRED_ITEM_FIELD[section]
    if not isinstance(projected[required], str) or not projected[required].strip():
        raise OverviewContractError(
            f"items[{index}].{required} must be a non-empty string"
        )
    for name in TIMESTAMP_ITEM_FIELDS & set(projected):
        if projected[name] is not None:
            try:
                coverage.parse_timestamp(projected[name])
            except ValueError as exc:
                raise OverviewContractError(f"items[{index}].{name}: {exc}") from exc
    if section == "observations":
        count = projected["record_count"]
        if count is not None and (
            isinstance(count, bool) or not isinstance(count, int) or count < 0
        ):
            raise OverviewContractError(
                f"items[{index}].record_count must be an integer >= 0"
            )
    return projected


def _assert_safe_message(message: str, tenant_id: str) -> None:
    if tenant_id in message:
        raise OverviewSecurityError(
            "identifier_in_message", "message contains the tenant id"
        )
    kind = shell_security.private_value_kind(message)
    if kind is not None:
        raise OverviewSecurityError(
            "private_value_in_message", f"message looks like a private {kind}"
        )


def _noun(spec: SectionSpec, count: int) -> str:
    return spec.singular if count == 1 else spec.plural


def _refresh_clause(classified: coverage.Coverage) -> str:
    if classified.refresh_age_seconds is None:
        return ""
    return f" Last refreshed {classified.refresh_age_seconds} seconds ago."


def _message(
    spec: SectionSpec,
    classified: coverage.Coverage,
    *,
    source: str,
    reported: int,
    expected: int,
) -> str:
    noun = _noun(spec, classified.count)
    if classified.status == coverage.STATUS_LOADING:
        return f"Loading {spec.label.lower()} summary."
    if classified.status == coverage.STATUS_DENIED:
        return f"{spec.label} summary is unavailable: access denied."
    if classified.status == coverage.STATUS_ERROR:
        return f"{spec.label} summary could not be loaded."
    if classified.status == coverage.STATUS_EMPTY:
        return f"No {spec.plural} reported by {source}; all expected sources responded."
    if classified.status == coverage.STATUS_STALE:
        return (
            f"At least {classified.count} {noun} last reported by {source}; "
            f"data is stale ({classified.refresh_age_seconds} seconds old)."
        )
    if classified.status == coverage.STATUS_UNKNOWN:
        if classified.count == 0:
            return f"{spec.label} coverage is unknown: {reported} of {expected} sources responded."
        return (
            f"At least {classified.count} {noun} reported by {source}; coverage is unknown "
            f"({reported} of {expected} sources).{_refresh_clause(classified)}"
        )
    if classified.coverage == coverage.COVERAGE_COMPLETE:
        return (
            f"{classified.count} {noun} reported by {source}; coverage is complete."
            f"{_refresh_clause(classified)}"
        )
    return (
        f"At least {classified.count} {noun} reported by {source}; coverage is partial "
        f"({reported} of {expected} sources).{_refresh_clause(classified)}"
    )


def _aria(
    spec: SectionSpec, classified: coverage.Coverage, message: str, tenant_id: str
) -> dict:
    _assert_safe_message(message, tenant_id)
    base = shell_a11y.announce(SHELL_STATUS[classified.status])
    return {
        "role": base["role"],
        "aria_live": base["aria_live"],
        "aria_atomic": True,
        "aria_label": f"{spec.label} summary",
        "message": message,
        "focus": base["focus"],
    }


def _section_view(
    spec: SectionSpec,
    *,
    tenant_id: str,
    source: str,
    section: Mapping[str, Any],
    now: int,
    stale_after_seconds: int,
) -> dict[str, Any]:
    items = section["items"]
    sources = section["sources"]
    reported, expected = sources["reported"], sources["expected"]
    try:
        assert_tenant_scope(items, tenant_id)
    except OverviewSecurityError:
        classified = coverage.Coverage(
            status=coverage.STATUS_DENIED,
            coverage=coverage.COVERAGE_UNKNOWN,
            freshness=coverage.FRESHNESS_UNKNOWN,
            count=0,
            count_is_lower_bound=False,
            refresh_age_seconds=None,
            reason="cross_tenant_record",
        )
        projected: list[dict[str, Any]] = []
    else:
        try:
            classified = coverage.classify(
                raw_status=section["status"],
                count=section["count"],
                refreshed_at=section["refreshed_at"],
                now=now,
                sources_reported=reported,
                sources_expected=expected,
                stale_after_seconds=stale_after_seconds,
            )
        except ValueError as exc:
            raise OverviewContractError(f"{spec.key}: {exc}") from exc
        if section["count"] < len(items):
            raise OverviewContractError(
                f"{spec.key}: count is smaller than the item list"
            )
        projected = [
            _project_item(spec.key, item, index) for index, item in enumerate(items)
        ]

    message = _message(
        spec, classified, source=source, reported=reported, expected=expected
    )
    return {
        "section": spec.key,
        "label": spec.label,
        "heading": {"level": 2, "id": f"{spec.key}-heading", "text": spec.label},
        "landmark": {"role": "region", "aria_labelledby": f"{spec.key}-heading"},
        "tenant_scope": tenant_id,
        "source": source,
        "sources": {"reported": reported, "expected": expected},
        "refreshed_at": section["refreshed_at"],
        "refresh_age_seconds": classified.refresh_age_seconds,
        "status": classified.status,
        "coverage": classified.coverage,
        "freshness": classified.freshness,
        "count": classified.count,
        "count_is_lower_bound": classified.count_is_lower_bound,
        "reason": classified.reason,
        "message": message,
        "items": projected,
        "aria": _aria(spec, classified, message, tenant_id),
    }


def _page_status(statuses: list[str]) -> str:
    values = set(statuses)
    if "denied" in values:
        return "denied" if values <= {"denied", "loading"} else "partial"
    if "error" in values:
        return "error" if values <= {"error", "loading"} else "partial"
    if "loading" in values:
        return "loading" if values == {"loading"} else "partial"
    if values & {"partial", "stale", "unknown"}:
        return "partial"
    if values == {"empty"}:
        return "empty"
    return "ready"


def build_overview(
    payload: Any,
    *,
    current_tenant_id: str,
    now: int,
    stale_after_seconds: int = coverage.STALE_AFTER_SECONDS,
) -> dict[str, Any]:
    """Build the home overview for the active tenant."""
    tenant_id = _uuid(current_tenant_id, "current_tenant_id")
    document = _mapping(payload, "payload")
    _exact_keys(document, PAYLOAD_FIELDS, "payload")
    payload_tenant = _uuid(document["tenant_id"], "payload.tenant_id")
    if payload_tenant != tenant_id:
        raise OverviewSecurityError(
            "tenant_scope_mismatch", "payload belongs to another tenant"
        )
    try:
        coverage.parse_timestamp(document["generated_at"])
    except ValueError as exc:
        raise OverviewContractError(f"generated_at: {exc}") from exc

    sections = _mapping(document["sections"], "payload.sections")
    if set(sections) != set(SECTION_BY_KEY):
        raise OverviewContractError(
            f"payload.sections must have exactly {sorted(SECTION_BY_KEY)}"
        )

    views = []
    for spec in OVERVIEW_SECTIONS:
        section = _mapping(sections[spec.key], f"sections.{spec.key}")
        _exact_keys(section, SECTION_FIELDS, f"sections.{spec.key}")
        source = section["source"]
        if not isinstance(source, str) or not source.strip():
            raise OverviewContractError(f"sections.{spec.key}.source must be non-empty")
        if not isinstance(section["items"], list):
            raise OverviewContractError(f"sections.{spec.key}.items must be a list")
        sources = _mapping(section["sources"], f"sections.{spec.key}.sources")
        _exact_keys(sources, SOURCES_FIELDS, f"sections.{spec.key}.sources")
        views.append(
            _section_view(
                spec,
                tenant_id=tenant_id,
                source=source,
                section=section,
                now=now,
                stale_after_seconds=stale_after_seconds,
            )
        )

    statuses = [view["status"] for view in views]
    return {
        "page": {
            "title": PAGE_TITLE,
            "heading": {"level": 1, "id": PAGE_HEADING_ID, "text": PAGE_TITLE},
            "main_landmark": MAIN_LANDMARK,
        },
        "scope": {"tenant_id": tenant_id, "plane": TENANT_PLANE},
        "generated_at": document["generated_at"],
        "status": _page_status(statuses),
        "sections": views,
        "coverage_summary": {
            "complete_sections": sum(
                1
                for view in views
                if view["coverage"] == coverage.COVERAGE_COMPLETE
                and view["freshness"] == coverage.FRESHNESS_FRESH
            ),
            "partial_sections": sum(
                1 for view in views if view["coverage"] == coverage.COVERAGE_PARTIAL
            ),
            "unknown_sections": sum(
                1
                for view in views
                if view["coverage"] == coverage.COVERAGE_UNKNOWN
                or view["freshness"] == coverage.FRESHNESS_UNKNOWN
            ),
            "denied_sections": sum(
                1 for view in views if view["status"] == coverage.STATUS_DENIED
            ),
            "implied_full_inventory": False,
        },
        "live_regions": [
            {"id": "status-region", "role": "status", "aria_live": "polite"},
            {"id": "alert-region", "role": "alert", "aria_live": "assertive"},
        ],
        "wcag": {
            "heading_levels": [1, 2],
            "regions_labelled": True,
            "live_regions_present": True,
            "status_text_not_color_only": True,
        },
    }


DELETE = "__delete__"


def apply_patch(document: Any, patch: list[list[Any]]) -> Any:
    """Apply fixture patches: ``[path..., value]``; the ``__delete__`` value removes a key."""
    result = json.loads(json.dumps(document))
    for step in patch:
        *path, value = step
        target = result
        for segment in path[:-1]:
            target = target[segment]
        if value == DELETE:
            del target[path[-1]]
        else:
            target[path[-1]] = value
    return result


def load_fixture(path: str | Path) -> dict[str, Any]:
    """Read and validate the synthetic overview fixture."""
    source = Path(path)
    try:
        document = json.loads(source.read_text(encoding="utf-8"))
    except OSError as exc:
        raise OverviewContractError(f"{source}: cannot read fixture: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise OverviewContractError(f"{source}: invalid JSON: {exc}") from exc
    if not isinstance(document, dict) or document.get("synthetic") is not True:
        raise OverviewContractError("fixture must be a synthetic object")
    for name in ("tenants", "base_payload", "cases"):
        if name not in document:
            raise OverviewContractError(f"fixture is missing {name!r}")
    ids = [case.get("id") for case in document["cases"]]
    if (
        not ids
        or len(set(ids)) != len(ids)
        or not all(isinstance(case_id, str) for case_id in ids)
    ):
        raise OverviewContractError("fixture case ids must be unique non-empty strings")
    for case in document["cases"]:
        if not isinstance(case.get("patch"), list):
            raise OverviewContractError(f"case {case['id']!r} needs a patch list")
        if not isinstance(case.get("expected"), dict):
            raise OverviewContractError(f"case {case['id']!r} needs an expected object")
    return document


def render_section_table() -> str:
    """Render the overview sections as Markdown."""
    lines = [
        "| section | label | heading | item fields | default source | tenant scope |",
        "|---|---|---|---|---|---|",
    ]
    for spec in OVERVIEW_SECTIONS:
        fields = ", ".join(f"`{name}`" for name in ITEM_FIELDS[spec.key])
        lines.append(
            f"| `{spec.key}` | {spec.label} | h2 `#{spec.key}-heading` | {fields} | "
            f"{spec.default_source} | active tenant only |"
        )
    return "\n".join(lines)


def render_case_table(fixture: Mapping[str, Any]) -> str:
    """Render the fixture cases as Markdown."""
    lines = [
        "| case | page | devices | software installs | observations |",
        "|---|---|---|---|---|",
    ]
    for case in fixture["cases"]:
        expected = case["expected"]
        if "security_error" in expected:
            lines.append(f"| `{case['id']}` | security error | - | - | - |")
            continue
        sections = expected.get("sections", {})
        cells = [
            sections.get(key, {}).get("status", "-")
            for key in ("devices", "software_installs", "observations")
        ]
        lines.append(
            f"| `{case['id']}` | {expected.get('page_status', '-')} | "
            + " | ".join(cells)
            + " |"
        )
    return "\n".join(lines)
