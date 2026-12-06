"""Device details view model: selected facts, source-by-field provenance and caveats.

Stdlib only (Python 3.12+). Builds one tenant-scoped device detail from a
recorded payload:

- access is evaluated first; a revoked, expired or missing membership, a
  device outside the active tenant or a selection mismatch yields a denial with
  a safe alert and **no device content at all** (stale details cannot render);
- each selected fact keeps every source value with its source, observation time
  and status; disagreeing sources become ``conflicting`` with a null display
  value (never coerced to the first or the newest value);
- missing, unverified and unsupported fields are explicit, with a caveat;
- hardware revision status is explicit (``unresolved`` keeps a null label);
- source freshness distinguishes fresh, stale and unknown refresh times.

URL state is the opaque selection handle only; tenant, device and serial
identifiers never appear in the route or in the rendered document.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
import json
from pathlib import Path
from typing import Any

from apps.dashboard.devices.details import device_details_access as access
from apps.dashboard.home.overview import overview_coverage as coverage

PAGE_TITLE = "Device details"
PAGE_HEADING_ID = "device-details-heading"
MAIN_LANDMARK = "main-content"
TENANT_PLANE = "private_user_device"

FACT_FIELDS = (
    "display_name",
    "platform",
    "os_version",
    "model",
    "cpu_brand",
    "memory_bytes",
    "disk_bytes",
    "last_seen_at",
)
FACT_LABELS = {
    "display_name": "Display name",
    "platform": "Platform",
    "os_version": "OS version",
    "model": "Model",
    "cpu_brand": "CPU",
    "memory_bytes": "Memory",
    "disk_bytes": "Disk",
    "last_seen_at": "Last seen",
}
FACT_STATUSES = frozenset(
    {"verified", "unverified", "unknown", "conflicting", "unsupported"}
)
VALUE_STATUSES = frozenset({"verified", "unverified", "unsupported"})
SOURCE_STATUSES = frozenset(
    {"ok", "partial", "denied", "error", "loading", "unsupported"}
)
REVISION_STATUSES = frozenset({"evidenced", "unresolved", "unknown"})

MAX_SOURCES = 10
MAX_VALUES_PER_FIELD = 10

PAYLOAD_FIELDS = frozenset({"membership", "device"})
DEVICE_FIELDS = frozenset(
    {"selection_key", "tenant_id", "revision", "facts", "sources"}
)
REVISION_FIELDS = frozenset({"status", "label", "product_id"})
SOURCE_FIELDS = frozenset({"status", "refreshed_at", "expected"})
VALUE_REQUIRED_FIELDS = frozenset({"source", "value", "observed_at", "status"})
VALUE_OPTIONAL_FIELDS = frozenset({"reason"})

CAVEAT_MISSING_REVISION = "missing_revision"
CAVEAT_UNKNOWN_REVISION = "unknown_revision"


class DeviceDetailsModelError(access.DeviceDetailsContractError):
    """Raised when a device details payload violates the contract."""


@dataclass(frozen=True)
class SourceValue:
    """One source's value for one fact."""

    source: str
    value: Any
    observed_at: str | None
    status: str
    reason: str | None

    def to_dict(self) -> dict[str, Any]:
        return {
            "source": self.source,
            "value": self.value,
            "observed_at": self.observed_at,
            "status": self.status,
            "reason": self.reason,
        }


@dataclass(frozen=True)
class Fact:
    """One selected device fact with all attributed source values."""

    field: str
    label: str
    status: str
    display_value: Any
    values: tuple[SourceValue, ...]
    caveat: str | None

    def to_dict(self) -> dict[str, Any]:
        return {
            "field": self.field,
            "label": self.label,
            "status": self.status,
            "display_value": self.display_value,
            "values": [value.to_dict() for value in self.values],
            "caveat": self.caveat,
        }


def _mapping(value: Any, where: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise DeviceDetailsModelError(f"{where} must be an object")
    return value


def _exact_keys(value: Mapping[str, Any], expected: frozenset[str], where: str) -> None:
    if set(value) != expected:
        raise DeviceDetailsModelError(f"{where} must have exactly {sorted(expected)}")


def _scalar(value: Any, where: str) -> Any:
    if value is not None and not isinstance(value, (str, int, float, bool)):
        raise DeviceDetailsModelError(f"{where} must be a scalar or null")
    return value


def _revision(raw: Any) -> dict[str, Any]:
    if raw is None:
        return {
            "status": "unknown",
            "label": None,
            "product_id": None,
            "resolved": False,
            "caveat": "No revision evidence is available; revision-specific specifications are unknown.",
        }
    revision = _mapping(raw, "device.revision")
    _exact_keys(revision, REVISION_FIELDS, "device.revision")
    status = revision["status"]
    if status not in REVISION_STATUSES:
        raise DeviceDetailsModelError(f"unsupported revision status {status!r}")
    label = revision["label"]
    if status == "evidenced":
        if not isinstance(label, str) or not label.strip():
            raise DeviceDetailsModelError("an evidenced revision needs a label")
        caveat = None
    else:
        if label is not None:
            raise DeviceDetailsModelError(
                "an unresolved revision must have a null label"
            )
        caveat = (
            "Hardware revision is unresolved; revision-specific specifications are unknown."
            if status == "unresolved"
            else "No revision evidence is available; revision-specific specifications are unknown."
        )
    product_id = revision["product_id"]
    if product_id is not None and (not isinstance(product_id, str) or not product_id):
        raise DeviceDetailsModelError("product_id must be null or a non-empty string")
    return {
        "status": status,
        "label": label,
        "product_id": product_id,
        "resolved": status == "evidenced",
        "caveat": caveat,
    }


def _fact(field: str, entries: Any, sources: Mapping[str, Any]) -> Fact:
    label = FACT_LABELS[field]
    if entries is None:
        entries = []
    if not isinstance(entries, list):
        raise DeviceDetailsModelError(f"facts.{field} must be a list")
    if len(entries) > MAX_VALUES_PER_FIELD:
        raise DeviceDetailsModelError(
            f"facts.{field} exceeds {MAX_VALUES_PER_FIELD} values"
        )
    values = []
    for index, raw in enumerate(entries):
        where = f"facts.{field}[{index}]"
        entry = _mapping(raw, where)
        keys = set(entry)
        if VALUE_REQUIRED_FIELDS - keys:
            raise DeviceDetailsModelError(
                f"{where} is missing {sorted(VALUE_REQUIRED_FIELDS - keys)}"
            )
        if keys - VALUE_REQUIRED_FIELDS - VALUE_OPTIONAL_FIELDS:
            raise DeviceDetailsModelError(f"{where} has unknown fields")
        source = entry["source"]
        if source not in sources:
            raise DeviceDetailsModelError(f"{where}.source is not a declared source")
        value = _scalar(entry["value"], f"{where}.value")
        observed_at = entry["observed_at"]
        if observed_at is not None:
            try:
                coverage.parse_timestamp(observed_at)
            except ValueError as exc:
                raise DeviceDetailsModelError(f"{where}.observed_at: {exc}") from exc
        status = entry["status"]
        if status not in VALUE_STATUSES:
            raise DeviceDetailsModelError(f"{where}.status is unsupported")
        if status == "unsupported" and value is not None:
            raise DeviceDetailsModelError(f"{where}: an unsupported value must be null")
        reason = entry.get("reason")
        if reason is not None and (not isinstance(reason, str) or not reason.strip()):
            raise DeviceDetailsModelError(f"{where}.reason must be null or non-empty")
        values.append(SourceValue(source, value, observed_at, status, reason))

    distinct: dict[str, SourceValue] = {}
    for value in values:
        if value.value is not None:
            distinct.setdefault(json.dumps(value.value, sort_keys=True), value)

    if len(distinct) > 1:
        status = "conflicting"
        display: Any = None
        caveat = f"Sources disagree on {label.lower()}; no value is chosen."
    elif len(distinct) == 1:
        chosen = next(iter(distinct.values()))
        if any(value.status == "unverified" for value in values):
            status = "unverified"
            display = chosen.value
            caveat = (
                f"{label} comes from an unverified source and is shown as unverified."
            )
        else:
            status = "verified"
            display = chosen.value
            caveat = None
    elif values and any(value.status == "unsupported" for value in values):
        status = "unsupported"
        display = None
        caveat = f"{label} is not available from the reporting source on this platform."
    elif values:
        status = "unknown"
        display = None
        caveat = f"The reporting source returned an unknown {label.lower()}."
    else:
        status = "unknown"
        display = None
        caveat = f"No source reported {label.lower()}."
    return Fact(field, label, status, display, tuple(values), caveat)


def _source_summary(
    name: str, record: Mapping[str, Any], *, now: int, stale_after_seconds: int
) -> dict[str, Any]:
    _exact_keys(record, SOURCE_FIELDS, f"sources.{name}")
    status = record["status"]
    if status not in SOURCE_STATUSES:
        raise DeviceDetailsModelError(f"sources.{name}.status is unsupported")
    expected = record["expected"]
    if not isinstance(expected, bool):
        raise DeviceDetailsModelError(f"sources.{name}.expected must be a boolean")
    refreshed_at = record["refreshed_at"]
    age = None
    if refreshed_at is not None:
        try:
            age = max(0, now - coverage.parse_timestamp(refreshed_at))
        except ValueError as exc:
            raise DeviceDetailsModelError(
                f"sources.{name}.refreshed_at: {exc}"
            ) from exc
        freshness = "stale" if age > stale_after_seconds else "fresh"
    else:
        freshness = "unknown"
    caveat = {
        "partial": "The source reported partial coverage.",
        "denied": "The source was denied; its fields are unavailable.",
        "error": "The source failed; its fields are unavailable.",
        "loading": "The source is still loading.",
        "unsupported": "The source does not support this platform.",
    }.get(status)
    return {
        "source": name,
        "status": status,
        "expected": expected,
        "refreshed_at": refreshed_at,
        "freshness": freshness,
        "age_seconds": age,
        "caveat": caveat,
    }


def _caveats(
    revision: Mapping[str, Any] | None,
    facts: list[Fact],
    sources: list[dict[str, Any]],
) -> list[dict[str, str]]:
    items: list[dict[str, str]] = []
    if revision is not None:
        if revision["status"] == "unresolved":
            items.append(
                {"code": CAVEAT_MISSING_REVISION, "message": revision["caveat"]}
            )
        elif revision["status"] == "unknown":
            items.append(
                {"code": CAVEAT_UNKNOWN_REVISION, "message": revision["caveat"]}
            )
    for fact in facts:
        if fact.status == "conflicting":
            items.append(
                {"code": f"conflicting_sources:{fact.field}", "message": fact.caveat}
            )
        elif fact.status == "unverified":
            items.append(
                {"code": f"unverified_field:{fact.field}", "message": fact.caveat}
            )
        elif fact.status == "unsupported":
            items.append(
                {"code": f"unsupported_field:{fact.field}", "message": fact.caveat}
            )
        elif fact.status == "unknown":
            items.append(
                {"code": f"unknown_field:{fact.field}", "message": fact.caveat}
            )
    for source in sources:
        name = source["source"]
        if source["freshness"] == "stale":
            items.append(
                {
                    "code": f"stale_source:{name}",
                    "message": f"The {name} source is stale; its values may be outdated.",
                }
            )
        elif source["freshness"] == "unknown":
            items.append(
                {
                    "code": f"unknown_refresh:{name}",
                    "message": f"The {name} source has no refresh time; freshness is unknown.",
                }
            )
        if source["status"] == "partial":
            items.append(
                {"code": f"partial_source:{name}", "message": source["caveat"]}
            )
        elif source["status"] in {"denied", "error"}:
            items.append({"code": f"denied_source:{name}", "message": source["caveat"]})
    return items


def _summary(facts: list[Fact]) -> dict[str, Any]:
    counts = {status: 0 for status in FACT_STATUSES}
    for fact in facts:
        counts[fact.status] += 1
    return {
        "fact_count": len(facts),
        "verified": counts["verified"],
        "unverified": counts["unverified"],
        "unknown": counts["unknown"],
        "conflicting": counts["conflicting"],
        "unsupported": counts["unsupported"],
        "implied_full_inventory": False,
    }


def build_device_details(
    payload: Any,
    *,
    path: str,
    current_tenant_id: str,
    now: int,
    stale_after_seconds: int = coverage.STALE_AFTER_SECONDS,
) -> dict[str, Any]:
    """Build the device details view, denying before rendering any detail."""
    selection_key = access.parse_selection_path(path)
    document = _mapping(payload, "payload")
    _exact_keys(document, PAYLOAD_FIELDS, "payload")
    membership = document["membership"]
    device = document["device"]
    device_tenant = device.get("tenant_id") if isinstance(device, Mapping) else None
    state = access.evaluate_access(
        current_tenant_id=current_tenant_id,
        membership=membership,
        device_tenant_id=device_tenant,
    )
    if state.allowed and (
        not isinstance(device, Mapping) or device.get("selection_key") != selection_key
    ):
        state = access.deny_selection()

    page = {
        "title": PAGE_TITLE,
        "heading": {"level": 1, "id": PAGE_HEADING_ID, "text": PAGE_TITLE},
        "main_landmark": MAIN_LANDMARK,
    }
    base = {
        "route": {
            "path": f"/devices/{selection_key}",
            "selection_key": selection_key,
            "url_safe": True,
        },
        "access": {
            "status": "authorized" if state.allowed else "denied",
            "code": state.code,
            "message": state.message,
            "aria": state.aria,
        },
        "page": page,
        "capabilities": {"read_only": True, "actions": []},
        "live_regions": [
            {"id": "status-region", "role": "status", "aria_live": "polite"},
            {"id": "alert-region", "role": "alert", "aria_live": "assertive"},
        ],
        "wcag": {
            "heading_levels": [1, 2],
            "regions_labeled": True,
            "live_regions_present": True,
            "status_text_not_color_only": True,
        },
    }
    if not state.allowed:
        base["content"] = {
            "state": "denied",
            "device": None,
            "caveats": [{"code": state.code, "message": state.message}],
        }
        base["headings"] = [{"level": 1, "id": PAGE_HEADING_ID, "text": PAGE_TITLE}]
        return base

    device = _mapping(device, "device")
    _exact_keys(device, DEVICE_FIELDS, "device")
    sources_raw = _mapping(device["sources"], "device.sources")
    if not sources_raw or len(sources_raw) > MAX_SOURCES:
        raise DeviceDetailsModelError(
            f"device.sources must have 1..{MAX_SOURCES} entries"
        )
    facts_raw = _mapping(device["facts"], "device.facts")
    unknown = set(facts_raw) - set(FACT_FIELDS)
    if unknown:
        raise DeviceDetailsModelError(
            f"device.facts has unsupported fields: {sorted(unknown)}"
        )

    revision = _revision(device["revision"])
    sources = [
        _source_summary(name, record, now=now, stale_after_seconds=stale_after_seconds)
        for name, record in sorted(sources_raw.items())
    ]
    facts = [
        _fact(field, facts_raw.get(field, []), sources_raw) for field in FACT_FIELDS
    ]
    caveats = _caveats(revision, facts, sources)
    base["content"] = {
        "state": "device",
        "device": {
            "display_name": next(
                (fact.display_value for fact in facts if fact.field == "display_name"),
                None,
            ),
            "revision": revision,
            "facts": [fact.to_dict() for fact in facts],
            "sources": sources,
            "summary": _summary(facts),
        },
        "caveats": caveats,
    }
    base["headings"] = [
        {"level": 1, "id": PAGE_HEADING_ID, "text": PAGE_TITLE},
        {"level": 2, "id": "facts-heading", "text": "Facts"},
        {"level": 2, "id": "sources-heading", "text": "Sources"},
        {"level": 2, "id": "caveats-heading", "text": "Caveats"},
        {"level": 2, "id": "revision-heading", "text": "Revision"},
    ]
    return base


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
    """Read and lightly validate the synthetic device details fixture."""
    source = Path(path)
    try:
        document = json.loads(source.read_text(encoding="utf-8"))
    except OSError as exc:
        raise DeviceDetailsModelError(f"{source}: cannot read fixture: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise DeviceDetailsModelError(f"{source}: invalid JSON: {exc}") from exc
    if not isinstance(document, dict) or document.get("synthetic") is not True:
        raise DeviceDetailsModelError("fixture must be a synthetic object")
    for name in ("tenants", "now", "selection_key", "base", "cases"):
        if name not in document:
            raise DeviceDetailsModelError(f"fixture is missing {name!r}")
    ids = [case.get("id") for case in document["cases"]]
    if (
        not ids
        or len(set(ids)) != len(ids)
        or not all(isinstance(value, str) for value in ids)
    ):
        raise DeviceDetailsModelError(
            "fixture case ids must be unique non-empty strings"
        )
    for case in document["cases"]:
        if not isinstance(case.get("patch"), list) or not isinstance(
            case.get("expected"), dict
        ):
            raise DeviceDetailsModelError(
                f"case {case['id']!r} needs a patch list and expected object"
            )
    return document


def render_fact_table() -> str:
    """Render the selected fact fields as Markdown."""
    lines = ["| field | label | missing / unknown rule |", "|---|---|---|"]
    for field in FACT_FIELDS:
        lines.append(
            f"| `{field}` | {FACT_LABELS[field]} | explicit `unknown`, never omitted or guessed |"
        )
    return "\n".join(lines)


def render_case_table(fixture: Mapping[str, Any]) -> str:
    """Render the fixture cases as Markdown."""
    lines = ["| case | access | rendered | caveats |", "|---|---|---|---|"]
    for case in fixture["cases"]:
        expected = case["expected"]
        rendered = "yes" if expected.get("device_rendered") else "no"
        caveats = ", ".join(expected.get("caveats", [])) or "-"
        lines.append(
            f"| `{case['id']}` | {expected.get('access', '-')} | {rendered} | {caveats} |"
        )
    return "\n".join(lines)
