"""View model and session controller for the sortable device inventory (UAD-E15-WP03-T01).

Stdlib only (Python 3.12+). Renders a tenant-scoped, sortable device inventory
with scope and provenance hints:

- private user/device plane (``user_data``): active tenant comes from the
  authenticated shell session, membership and ``tenant:read`` scope are verified
  before rendering, and cross-tenant records or tenant switches purge private
  state, cursor and selection;
- two-source provenance: every row preserves source attribution per field,
  flags unverified or conflicting values without coercing to first/newest, and
  reports per-source freshness;
- explicit status: ``unmanaged``, ``unknown`` management, ``unobserved``,
  ``offline`` and ``unknown`` observation/revision states are always explicit;
- search/filter/sort preserve keyset cursor invariants (cursor bound to
  tenant + sort + order + filter + search + page_size, reset on query change,
  fail-closed on stale/tampered/cross-tenant cursor with zero leaked rows) and
  preserve opaque selection when the selected device stays in scope;
- passive discovery only: ``compute_opt_in`` stays explicit and separate from
  passive observation, with ``capabilities: {"read_only": True, "actions": []}``.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
import json
from pathlib import Path
import re
from typing import Any

from services.api.architecture.contracts import (
    ContractValidationError,
    DEFAULT_CURSOR_TTL_SECONDS,
    Plane,
    pagination,
    validate_tenant_id,
)

from apps.dashboard.architecture.shell import dashboard_a11y as shell_a11y
from apps.dashboard.architecture.shell import dashboard_security as shell_security
from apps.dashboard.devices.inventory import (
    e15_wp03_render_a_sortable_device_inventory_with_scope_an_routes as routes,
)
from apps.dashboard.home.overview import overview_coverage as coverage

PAGE_TITLE = "Device inventory"
PAGE_HEADING_ID = "device-inventory-heading"
MAIN_LANDMARK = "main-content"
CURSOR_RESOURCE_PREFIX = "inventory_devices"

FACT_FIELDS = ("display_name", "platform", "os_version", "model", "vendor", "last_seen_at")
FACT_LABELS = {
    "display_name": "Display name",
    "platform": "Platform",
    "os_version": "OS version",
    "model": "Model",
    "vendor": "Vendor",
    "last_seen_at": "Last seen",
}
VALUE_STATUSES = frozenset({"verified", "unverified", "unsupported"})
SOURCE_STATUSES = frozenset({"ok", "partial", "denied", "error", "loading", "unsupported"})
MANAGEMENT_STATUSES = frozenset({"managed", "unmanaged", "unknown"})
OBSERVATION_STATUSES = frozenset({"online", "offline", "unobserved", "unknown"})
COMPUTE_OPT_IN_STATUSES = frozenset({"not_opted_in", "opted_in", "unknown"})
REVISION_STATUSES = frozenset({"evidenced", "unresolved", "unknown"})
MEMBERSHIP_STATUSES = frozenset({"active", "revoked", "expired", "missing"})

MANAGEMENT_BADGES = {
    "managed": "Managed",
    "unmanaged": "Unmanaged",
    "unknown": "Unknown management",
}
OBSERVATION_BADGES = {
    "online": "Online",
    "offline": "Offline (stale)",
    "unobserved": "Unobserved",
    "unknown": "Unknown status",
}
PROVENANCE_BADGES = {
    "verified": "Verified",
    "unverified": "Unverified",
    "conflicting": "Conflicting sources",
    "partial": "Partial provenance",
    "unknown": "Unknown provenance",
}
COMPUTE_BADGES = {
    "not_opted_in": "Passive only (opt-in required)",
    "opted_in": "Compute opted in",
    "unknown": "Compute opt-in unknown",
}

DENIAL_MESSAGES = {
    "membership_revoked": "Access to this tenant inventory was revoked.",
    "membership_expired": "Access to this tenant inventory has expired.",
    "membership_missing": "Device inventory is unavailable for this session.",
    "tenant_mismatch": "Device inventory is unavailable for this session.",
    "missing_scope": "Device inventory requires tenant read scope.",
}

MAX_SOURCES = 10
MAX_VALUES_PER_FIELD = 10
DELETE = "__delete__"

PAYLOAD_FIELDS = frozenset({"tenant_id", "membership", "sources", "devices"})
SOURCE_FIELDS = frozenset({"status", "refreshed_at", "expected"})
DEVICE_FIELDS = frozenset(
    {
        "device_id",
        "tenant_id",
        "selection_key",
        "management_status",
        "observation_status",
        "compute_opt_in",
        "revision",
        "facts",
    }
)
REVISION_FIELDS = frozenset({"status", "label", "product_id"})
VALUE_REQUIRED_FIELDS = frozenset({"source", "value", "observed_at", "status"})
VALUE_OPTIONAL_FIELDS = frozenset({"reason", "match_confidence"})

FORBIDDEN_ACTION_KEYS = frozenset(
    {
        "mdm_command",
        "command",
        "execute",
        "install",
        "remove",
        "lock",
        "wipe",
        "dispatch_compute",
    }
)
_UUID_RE = re.compile(r"^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$")


class DeviceInventoryModelError(routes.DeviceInventoryContractError):
    """Raised when an inventory payload or fixture violates the contract."""


@dataclass(frozen=True)
class AccessDecision:
    allowed: bool
    code: str | None
    message: str
    aria: dict[str, Any]


def _mapping(value: Any, where: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise DeviceInventoryModelError("invalid_payload", f"{where} must be an object")
    return value


def _exact_keys(value: Mapping[str, Any], expected: frozenset[str], where: str) -> None:
    if set(value) != expected:
        raise DeviceInventoryModelError(
            "invalid_payload", f"{where} must have exactly {sorted(expected)}"
        )


def _uuid(value: Any, where: str) -> str:
    if not isinstance(value, str) or not _UUID_RE.fullmatch(value):
        raise DeviceInventoryModelError("invalid_uuid", f"{where} must be a lowercase UUID")
    return value


def _scalar(value: Any, where: str) -> Any:
    if value is not None and not isinstance(value, (str, int, float, bool)):
        raise DeviceInventoryModelError(
            "invalid_value", f"{where} must be a scalar or null"
        )
    return value


def _aria(status: str, message: str) -> dict[str, Any]:
    if shell_security.private_value_kind(message) is not None:
        raise routes.DeviceInventorySecurityError(
            "private_value_in_message", "announcement would expose an identifier"
        )
    base = shell_a11y.announce(status)
    return {
        "role": base["role"],
        "aria_live": base["aria_live"],
        "aria_atomic": True,
        "message": message,
        "focus": base["focus"],
    }


def evaluate_access(
    *,
    current_tenant_id: str,
    membership: Mapping[str, Any] | None,
    payload_tenant_id: str | None,
    scopes: frozenset[str] | set[str],
) -> AccessDecision:
    """Evaluate tenant membership, tenant binding and scope before rendering."""
    try:
        active_tenant = validate_tenant_id(current_tenant_id)
    except ContractValidationError as exc:
        raise routes.DeviceInventorySecurityError(
            "tenant_context_invalid", exc.message
        ) from exc

    def deny(code: str) -> AccessDecision:
        message = DENIAL_MESSAGES[code]
        return AccessDecision(False, code, message, _aria("denied", message))

    if routes.REQUIRED_SCOPE not in scopes:
        return deny("missing_scope")
    if not isinstance(membership, Mapping):
        return deny("membership_missing")
    status = membership.get("status", "missing")
    if status not in MEMBERSHIP_STATUSES:
        raise DeviceInventoryModelError(
            "invalid_membership", f"unsupported membership status {status!r}"
        )
    if status == "revoked":
        return deny("membership_revoked")
    if status == "expired":
        return deny("membership_expired")
    if status == "missing":
        return deny("membership_missing")
    if membership.get("tenant_id") != active_tenant:
        return deny("tenant_mismatch")
    if payload_tenant_id != active_tenant:
        return deny("tenant_mismatch")
    message = "Device inventory loaded."
    return AccessDecision(True, None, message, _aria("ready", message))


def _source_summary(
    name: str, record: Mapping[str, Any], *, now: int, stale_after_seconds: int
) -> dict[str, Any]:
    _exact_keys(record, SOURCE_FIELDS, f"sources.{name}")
    status = record["status"]
    if status not in SOURCE_STATUSES:
        raise DeviceInventoryModelError(
            "invalid_source", f"sources.{name}.status is unsupported"
        )
    expected = record["expected"]
    if not isinstance(expected, bool):
        raise DeviceInventoryModelError(
            "invalid_source", f"sources.{name}.expected must be boolean"
        )
    refreshed_at = record["refreshed_at"]
    age: int | None = None
    if refreshed_at is not None:
        try:
            stamp = coverage.parse_timestamp(refreshed_at)
        except ValueError as exc:
            raise DeviceInventoryModelError(
                "invalid_timestamp", f"sources.{name}.refreshed_at: {exc}"
            ) from exc
        age = max(0, now - stamp)
        freshness = "stale" if age > stale_after_seconds else "fresh"
    else:
        freshness = "unknown"
    return {
        "source": name,
        "status": status,
        "expected": expected,
        "refreshed_at": refreshed_at,
        "freshness": freshness,
        "age_seconds": age,
    }


def _revision(raw: Any) -> dict[str, Any]:
    if raw is None:
        return {
            "status": "unknown",
            "label": None,
            "product_id": None,
            "resolved": False,
        }
    rev = _mapping(raw, "device.revision")
    _exact_keys(rev, REVISION_FIELDS, "device.revision")
    status = rev["status"]
    if status not in REVISION_STATUSES:
        raise DeviceInventoryModelError(
            "invalid_revision", f"unsupported revision status {status!r}"
        )
    label = rev["label"]
    if status == "evidenced":
        if not isinstance(label, str) or not label.strip():
            raise DeviceInventoryModelError(
                "invalid_revision", "evidenced revision requires a non-empty label"
            )
    elif label is not None:
        raise DeviceInventoryModelError(
            "invalid_revision", "unresolved/unknown revision must have null label"
        )
    product_id = rev["product_id"]
    if product_id is not None and (not isinstance(product_id, str) or not product_id):
        raise DeviceInventoryModelError(
            "invalid_revision", "product_id must be null or a non-empty string"
        )
    return {
        "status": status,
        "label": label,
        "product_id": product_id,
        "resolved": status == "evidenced",
    }


def _fact_entry(
    field: str, raw_entries: Any, declared_sources: Mapping[str, Any]
) -> dict[str, Any]:
    label = FACT_LABELS[field]
    entries = [] if raw_entries is None else raw_entries
    if not isinstance(entries, list):
        raise DeviceInventoryModelError(
            "invalid_facts", f"facts.{field} must be a list"
        )
    if len(entries) > MAX_VALUES_PER_FIELD:
        raise DeviceInventoryModelError(
            "invalid_facts", f"facts.{field} exceeds {MAX_VALUES_PER_FIELD} values"
        )
    values: list[dict[str, Any]] = []
    for index, raw in enumerate(entries):
        where = f"facts.{field}[{index}]"
        entry = _mapping(raw, where)
        keys = set(entry)
        if VALUE_REQUIRED_FIELDS - keys:
            raise DeviceInventoryModelError(
                "invalid_facts",
                f"{where} missing {sorted(VALUE_REQUIRED_FIELDS - keys)}",
            )
        if keys - VALUE_REQUIRED_FIELDS - VALUE_OPTIONAL_FIELDS:
            raise DeviceInventoryModelError(
                "invalid_facts", f"{where} has unknown fields"
            )
        source = entry["source"]
        if source not in declared_sources:
            raise DeviceInventoryModelError(
                "undeclared_source", f"{where}.source {source!r} is not declared"
            )
        value = _scalar(entry["value"], f"{where}.value")
        observed_at = entry["observed_at"]
        if observed_at is not None:
            try:
                coverage.parse_timestamp(observed_at)
            except ValueError as exc:
                raise DeviceInventoryModelError(
                    "invalid_timestamp", f"{where}.observed_at: {exc}"
                ) from exc
        status = entry["status"]
        if status not in VALUE_STATUSES:
            raise DeviceInventoryModelError(
                "invalid_facts", f"{where}.status {status!r} is unsupported"
            )
        if status == "unsupported" and value is not None:
            raise DeviceInventoryModelError(
                "invalid_facts", f"{where}: unsupported value must be null"
            )
        confidence = entry.get("match_confidence")
        if confidence is not None:
            if (
                isinstance(confidence, bool)
                or not isinstance(confidence, (int, float))
                or not 0.0 <= float(confidence) <= 1.0
            ):
                raise DeviceInventoryModelError(
                    "invalid_facts", f"{where}.match_confidence must be in [0, 1]"
                )
        reason = entry.get("reason")
        if reason is not None and (not isinstance(reason, str) or not reason.strip()):
            raise DeviceInventoryModelError(
                "invalid_facts", f"{where}.reason must be null or non-empty"
            )
        values.append(
            {
                "source": source,
                "value": value,
                "observed_at": observed_at,
                "status": status,
                "reason": reason,
                "match_confidence": float(confidence) if confidence is not None else None,
            }
        )

    distinct: dict[str, dict[str, Any]] = {}
    for item in values:
        if item["value"] is not None:
            distinct.setdefault(json.dumps(item["value"], sort_keys=True), item)

    if len(distinct) > 1:
        status = "conflicting"
        display_value: Any = None
        caveat: str | None = f"Sources disagree on {label.lower()}; no value is coerced."
    elif len(distinct) == 1:
        chosen = next(iter(distinct.values()))
        if any(item["status"] == "unverified" for item in values):
            status = "unverified"
            display_value = chosen["value"]
            caveat = f"{label} comes from an unverified source."
        else:
            status = "verified"
            display_value = chosen["value"]
            caveat = None
    elif values and any(item["status"] == "unsupported" for item in values):
        status = "unsupported"
        display_value = None
        caveat = f"{label} is unsupported by the reporting source."
    else:
        status = "unknown"
        display_value = None
        caveat = f"{label} is unknown."

    return {
        "field": field,
        "label": label,
        "status": status,
        "display_value": display_value,
        "values": values,
        "caveat": caveat,
    }


def _build_row(
    raw_device: Any,
    *,
    active_tenant_id: str,
    source_summaries: Mapping[str, dict[str, Any]],
) -> dict[str, Any]:
    device = _mapping(raw_device, "device")
    _exact_keys(device, DEVICE_FIELDS, "device")
    _uuid(device["device_id"], "device.device_id")
    device_tenant = _uuid(device["tenant_id"], "device.tenant_id")
    if device_tenant != active_tenant_id:
        raise routes.DeviceInventorySecurityError(
            "cross_tenant_record",
            "device record belongs to a different tenant and cannot be rendered",
        )
    selection_key = routes.validate_selection_key(device["selection_key"])
    management_status = device["management_status"]
    if management_status not in MANAGEMENT_STATUSES:
        raise DeviceInventoryModelError(
            "invalid_management_status",
            f"unsupported management_status {management_status!r}",
        )
    observation_status = device["observation_status"]
    if observation_status not in OBSERVATION_STATUSES:
        raise DeviceInventoryModelError(
            "invalid_observation_status",
            f"unsupported observation_status {observation_status!r}",
        )
    compute_opt_in = device["compute_opt_in"]
    if compute_opt_in not in COMPUTE_OPT_IN_STATUSES:
        raise DeviceInventoryModelError(
            "invalid_compute_opt_in",
            f"unsupported compute_opt_in {compute_opt_in!r}",
        )
    revision = _revision(device["revision"])
    facts_raw = _mapping(device["facts"], "device.facts")
    unknown_fact_keys = set(facts_raw) - set(FACT_FIELDS)
    if unknown_fact_keys:
        raise DeviceInventoryModelError(
            "invalid_facts", f"unsupported fact fields: {sorted(unknown_fact_keys)}"
        )

    facts = {
        field: _fact_entry(field, facts_raw.get(field, []), source_summaries)
        for field in FACT_FIELDS
    }

    reporting_sources = sorted(
        {
            entry["source"]
            for fact in facts.values()
            for entry in fact["values"]
        }
    )
    unverified_fields = [
        field for field in FACT_FIELDS if facts[field]["status"] == "unverified"
    ]
    conflicting_fields = [
        field for field in FACT_FIELDS if facts[field]["status"] == "conflicting"
    ]
    unknown_fields = [
        field
        for field in FACT_FIELDS
        if facts[field]["status"] in {"unknown", "unsupported"}
    ]

    stale_sources = [
        name
        for name in reporting_sources
        if source_summaries[name]["freshness"] == "stale"
    ]
    degraded_sources = [
        name
        for name in reporting_sources
        if source_summaries[name]["status"] in {"partial", "denied", "error"}
        or source_summaries[name]["freshness"] == "unknown"
    ]

    if conflicting_fields:
        provenance_status = "conflicting"
    elif unverified_fields:
        provenance_status = "unverified"
    elif not reporting_sources or all(
        facts[field]["status"] == "unknown" for field in FACT_FIELDS
    ):
        provenance_status = "unknown"
    elif unknown_fields or stale_sources or degraded_sources:
        provenance_status = "partial"
    else:
        provenance_status = "verified"

    row_caveats: list[dict[str, str]] = []
    if management_status == "unmanaged":
        row_caveats.append(
            {
                "code": "unmanaged_device",
                "message": "Device is unmanaged; enrollment/management controls are absent.",
            }
        )
    elif management_status == "unknown":
        row_caveats.append(
            {
                "code": "unknown_management_status",
                "message": "Management scope is unknown.",
            }
        )
    if observation_status == "unobserved":
        row_caveats.append(
            {
                "code": "unobserved_device",
                "message": "Device is enrolled or listed with no observation yet.",
            }
        )
    elif observation_status == "unknown":
        row_caveats.append(
            {
                "code": "unknown_device_status",
                "message": "Device observation status is unknown.",
            }
        )
    elif observation_status == "offline":
        row_caveats.append(
            {
                "code": "offline_device",
                "message": "Last device observation exceeds freshness window.",
            }
        )
    if revision["status"] == "unresolved":
        row_caveats.append(
            {
                "code": "missing_revision",
                "message": "Hardware revision is unresolved.",
            }
        )
    elif revision["status"] == "unknown":
        row_caveats.append(
            {
                "code": "unknown_revision",
                "message": "Hardware revision is unknown.",
            }
        )
    for field in conflicting_fields:
        row_caveats.append(
            {
                "code": f"conflicting_sources:{field}",
                "message": facts[field]["caveat"],
            }
        )
    for field in unverified_fields:
        row_caveats.append(
            {
                "code": f"unverified_field:{field}",
                "message": facts[field]["caveat"],
            }
        )
    for src in stale_sources:
        row_caveats.append(
            {
                "code": f"stale_source:{src}",
                "message": f"Source {src} is stale.",
            }
        )

    display_name = facts["display_name"]["display_value"]
    return {
        "selection_key": selection_key,
        "detail_path": routes.DEVICE_DETAIL_PREFIX + selection_key,
        "display_name": display_name,
        "display_label": display_name if display_name is not None else "Unknown device",
        "platform": facts["platform"]["display_value"],
        "os_version": facts["os_version"]["display_value"],
        "model": facts["model"]["display_value"],
        "vendor": facts["vendor"]["display_value"],
        "last_seen_at": facts["last_seen_at"]["display_value"],
        "management_status": management_status,
        "observation_status": observation_status,
        "provenance_status": provenance_status,
        "revision": revision,
        "scope_hint": {
            "plane": Plane.PRIVATE_USER_DEVICE.value,
            "collection": "user_data",
            "tenant_scoped": True,
            "management_status": management_status,
            "management_badge": MANAGEMENT_BADGES[management_status],
            "observation_status": observation_status,
            "observation_badge": OBSERVATION_BADGES[observation_status],
            "passive_only": True,
            "compute_opt_in": compute_opt_in,
            "compute_badge": COMPUTE_BADGES[compute_opt_in],
            "compute_opt_in_required": True,
        },
        "provenance_hint": {
            "status": provenance_status,
            "badge": PROVENANCE_BADGES[provenance_status],
            "sources": reporting_sources,
            "source_count": len(reporting_sources),
            "multi_source": len(reporting_sources) >= 2,
            "source_summaries": [source_summaries[s] for s in reporting_sources],
            "unverified_fields": unverified_fields,
            "conflicting_fields": conflicting_fields,
            "unknown_fields": unknown_fields,
            "lineage_preserved": True,
        },
        "facts": facts,
        "caveats": row_caveats,
    }


def _matches_clause(row: Mapping[str, Any], clause: routes.FilterClause) -> bool:
    field, expected = clause.field, clause.value
    if field == "management":
        return row["management_status"].lower() == expected
    if field == "status":
        return row["observation_status"].lower() == expected
    if field == "provenance":
        return row["provenance_status"].lower() == expected
    if field == "source":
        return expected in {s.lower() for s in row["provenance_hint"]["sources"]}
    raw = row.get(field)
    actual = "unknown" if raw is None else str(raw).lower()
    return actual == expected


def _matches_search(row: Mapping[str, Any], q: str | None) -> bool:
    if q is None:
        return True
    needle = q.lower()
    haystack = [
        row["display_label"],
        row["platform"] or "unknown",
        row["os_version"] or "unknown",
        row["model"] or "unknown",
        row["vendor"] or "unknown",
        row["management_status"],
        row["observation_status"],
        row["provenance_status"],
        *row["provenance_hint"]["sources"],
    ]
    return any(needle in str(item).lower() for item in haystack)


def _sort_value(row: Mapping[str, Any], sort_field: str) -> tuple[bool, str]:
    raw = row.get(sort_field)
    if raw is None:
        return (True, "")
    if sort_field == "last_seen_at":
        stamp = coverage.parse_timestamp(raw)
        return (False, f"{stamp:012d}")
    return (False, str(raw).lower())


def _sort_rows(
    rows: list[dict[str, Any]], *, sort_field: str, order: str
) -> list[dict[str, Any]]:
    present: list[dict[str, Any]] = []
    missing: list[dict[str, Any]] = []
    for row in rows:
        is_missing, _ = _sort_value(row, sort_field)
        if is_missing:
            missing.append(row)
        else:
            present.append(row)
    present.sort(key=lambda r: r["selection_key"])
    present.sort(
        key=lambda r: _sort_value(r, sort_field)[1],
        reverse=(order == "desc"),
    )
    missing.sort(key=lambda r: r["selection_key"])
    return present + missing


def _row_comes_after(
    row: Mapping[str, Any],
    last_key: list[Any],
    *,
    sort_field: str,
    order: str,
) -> bool:
    last_missing, last_val, last_sel = last_key
    is_missing, val = _sort_value(row, sort_field)
    sel = row["selection_key"]
    if is_missing != last_missing:
        return bool(is_missing and not last_missing)
    if val != last_val:
        if is_missing:
            return False
        return val < last_val if order == "desc" else val > last_val
    return sel > last_sel


def _cursor_resource(query_state: routes.InventoryQueryState) -> str:
    return (
        f"{CURSOR_RESOURCE_PREFIX}:"
        f"sort={query_state.sort}:"
        f"order={query_state.order}:"
        f"filter={query_state.filter_string or ''}:"
        f"q={query_state.q or ''}:"
        f"page_size={query_state.page_size}"
    )


def _classify_cursor_error(exc: ContractValidationError) -> tuple[str, bool, str]:
    text = exc.message.lower()
    if "expired" in text:
        return (
            "stale_cursor",
            True,
            "The inventory page cursor expired; reset to the first page to continue.",
        )
    if "tenant" in text:
        return (
            "cross_tenant_cursor",
            False,
            "The page cursor does not belong to the active tenant.",
        )
    if "resource" in text:
        return (
            "query_mismatch_cursor",
            True,
            "The page cursor no longer matches the active search, filter or sort.",
        )
    return (
        "invalid_cursor",
        True,
        "The page cursor is invalid; reset to the first page to continue.",
    )


def _resolve_selection(
    *,
    selected_key: str | None,
    filtered_rows: list[dict[str, Any]],
    page_rows: list[dict[str, Any]],
    selection_cleared_reason: str | None,
) -> dict[str, Any]:
    if selection_cleared_reason is not None:
        return {
            "selection_key": None,
            "previous_selection_key": None,
            "status": selection_cleared_reason,
            "visible_on_page": False,
            "detail_path": None,
        }
    if selected_key is None:
        return {
            "selection_key": None,
            "previous_selection_key": None,
            "status": "none",
            "visible_on_page": False,
            "detail_path": None,
        }
    page_keys = {row["selection_key"] for row in page_rows}
    if selected_key in page_keys:
        return {
            "selection_key": selected_key,
            "previous_selection_key": None,
            "status": "preserved",
            "visible_on_page": True,
            "detail_path": routes.DEVICE_DETAIL_PREFIX + selected_key,
        }
    filtered_keys = {row["selection_key"] for row in filtered_rows}
    if selected_key in filtered_keys:
        return {
            "selection_key": selected_key,
            "previous_selection_key": None,
            "status": "preserved_off_page",
            "visible_on_page": False,
            "detail_path": routes.DEVICE_DETAIL_PREFIX + selected_key,
        }
    return {
        "selection_key": None,
        "previous_selection_key": selected_key,
        "status": "filtered_out",
        "visible_on_page": False,
        "detail_path": None,
    }


def _assert_output_safe(document: Any) -> None:
    leaked = shell_security.find_private_keys(document)
    if leaked:
        raise routes.DeviceInventorySecurityError(
            "private_key_in_output", f"rendered output leaks private keys {leaked}"
        )

    def walk_keys(node: Any) -> set[str]:
        found: set[str] = set()
        if isinstance(node, dict):
            for key, item in node.items():
                found.add(key)
                found.update(walk_keys(item))
        elif isinstance(node, list):
            for item in node:
                found.update(walk_keys(item))
        return found

    forbidden = walk_keys(document) & FORBIDDEN_ACTION_KEYS
    if forbidden:
        raise routes.DeviceInventorySecurityError(
            "forbidden_action_key",
            f"passive inventory must not emit action keys {sorted(forbidden)}",
        )


def _columns_a11y(query_state: routes.InventoryQueryState) -> list[dict[str, str]]:
    active_aria = "ascending" if query_state.order == "asc" else "descending"
    return [
        {
            "field": field,
            "label": routes.SORT_LABELS[field],
            "sortable": "true",
            "aria_sort": active_aria if query_state.sort == field else "none",
        }
        for field in routes.CANONICAL_SORT_FIELDS
    ]


def _base_document(
    *,
    query_state: routes.InventoryQueryState,
    decision: AccessDecision,
    route_path: str,
) -> dict[str, Any]:
    return {
        "route": {
            "path": route_path,
            "query": query_state.to_query(),
            "plane": Plane.PRIVATE_USER_DEVICE.value,
            "collection": "user_data",
            "url_safe": True,
        },
        "access": {
            "status": "authorized" if decision.allowed else "denied",
            "code": decision.code,
            "message": decision.message,
            "aria": decision.aria,
        },
        "page": {
            "title": PAGE_TITLE,
            "heading": {"level": 1, "id": PAGE_HEADING_ID, "text": PAGE_TITLE},
            "main_landmark": MAIN_LANDMARK,
        },
        "capabilities": {
            "read_only": True,
            "passive_discovery": True,
            "compute_opt_in_required": True,
            "actions": [],
        },
        "live_regions": [dict(region) for region in shell_a11y.LIVE_REGIONS],
        "wcag": {
            "heading_levels": [1, 2],
            "landmarks": [dict(lm) for lm in shell_a11y.LANDMARKS],
            "skip_link": dict(shell_a11y.SKIP_LINK),
            "keyboard": list(shell_a11y.KEYBOARD),
            "target_size_px": shell_a11y.TARGET_SIZE_PX,
            "breakpoints_px": dict(shell_a11y.BREAKPOINTS_PX),
            "table_semantics": {"role": "table", "sortable_aria_sort": True},
            "status_text_not_color_only": True,
        },
    }


def render_device_inventory(
    payload: Any,
    *,
    current_tenant_id: str,
    scopes: frozenset[str] | set[str],
    query_state: routes.InventoryQueryState | None = None,
    route_path: str = routes.INVENTORY_PATH,
    cursor: str | None = None,
    cursor_secret: bytes,
    now: int,
    cursor_ttl_seconds: int = DEFAULT_CURSOR_TTL_SECONDS,
    stale_after_seconds: int = coverage.STALE_AFTER_SECONDS,
    selection_cleared_reason: str | None = None,
) -> dict[str, Any]:
    """Render the sortable device inventory with scope, provenance and cursor state."""
    validated_path = routes.validate_inventory_path(route_path)
    state = query_state or routes.InventoryQueryState()
    if not isinstance(now, int) or isinstance(now, bool) or now < 0:
        raise DeviceInventoryModelError("invalid_now", "now must be an integer >= 0")

    document = _mapping(payload, "payload")
    _exact_keys(document, PAYLOAD_FIELDS, "payload")
    decision = evaluate_access(
        current_tenant_id=current_tenant_id,
        membership=document["membership"],
        payload_tenant_id=document["tenant_id"],
        scopes=scopes,
    )
    base = _base_document(
        query_state=state,
        decision=decision,
        route_path=validated_path,
    )
    if not decision.allowed:
        base["headings"] = [{"level": 1, "id": PAGE_HEADING_ID, "text": PAGE_TITLE}]
        base["content"] = {
            "state": "denied",
            "items": [],
            "sources": [],
            "query": state.to_public_dict(),
            "pagination": {
                "cursor_present": False,
                "next_cursor": None,
                "in_url": False,
                "page_size": state.page_size,
                "has_more": False,
            },
            "selection": _resolve_selection(
                selected_key=None,
                filtered_rows=[],
                page_rows=[],
                selection_cleared_reason=selection_cleared_reason or "denied",
            ),
            "summary": {
                "total_matching": 0,
                "page_count": 0,
                "implied_full_inventory": False,
            },
            "caveats": [{"code": decision.code, "message": decision.message}],
        }
        _assert_output_safe(base)
        return base

    sources_raw = _mapping(document["sources"], "payload.sources")
    if not sources_raw or len(sources_raw) > MAX_SOURCES:
        raise DeviceInventoryModelError(
            "invalid_sources", f"payload.sources must have 1..{MAX_SOURCES} entries"
        )
    source_summaries = {
        name: _source_summary(
            name, record, now=now, stale_after_seconds=stale_after_seconds
        )
        for name, record in sorted(sources_raw.items())
    }

    devices_raw = document["devices"]
    if not isinstance(devices_raw, list):
        raise DeviceInventoryModelError("invalid_devices", "payload.devices must be a list")

    active_tenant = validate_tenant_id(current_tenant_id)
    all_rows = [
        _build_row(
            item,
            active_tenant_id=active_tenant,
            source_summaries=source_summaries,
        )
        for item in devices_raw
    ]

    resource = _cursor_resource(state)
    active_cursor = cursor if cursor is not None else state.cursor
    position = None
    if active_cursor is not None:
        try:
            position = pagination.decode_cursor(
                active_cursor,
                cursor_secret,
                resource=resource,
                tenant_id=active_tenant,
                now=now,
                ttl_seconds=cursor_ttl_seconds,
            )
        except ContractValidationError as exc:
            err_code, recoverable, err_msg = _classify_cursor_error(exc)
            base["headings"] = [
                {"level": 1, "id": PAGE_HEADING_ID, "text": PAGE_TITLE},
                {"level": 2, "id": "controls-heading", "text": "Search, filter and sort"},
                {"level": 2, "id": "caveats-heading", "text": "Inventory caveats"},
            ]
            base["content"] = {
                "state": "error",
                "items": [],
                "sources": list(source_summaries.values()),
                "query": state.to_public_dict(),
                "pagination": {
                    "cursor_present": True,
                    "next_cursor": None,
                    "in_url": False,
                    "page_size": state.page_size,
                    "has_more": False,
                },
                "cursor_error": {
                    "code": err_code,
                    "api_code": exc.code,
                    "recoverable": recoverable,
                    "reset_to_first_page": recoverable,
                    "message": err_msg,
                    "aria": _aria("error", err_msg),
                },
                "selection": _resolve_selection(
                    selected_key=state.selected_key if recoverable else None,
                    filtered_rows=all_rows if recoverable else [],
                    page_rows=[],
                    selection_cleared_reason=(
                        None if recoverable else "cleared_invalid_cursor"
                    ),
                ),
                "summary": {
                    "total_matching": 0,
                    "page_count": 0,
                    "implied_full_inventory": False,
                },
                "caveats": [{"code": err_code, "message": err_msg}],
            }
            _assert_output_safe(base)
            return base

    filtered_rows = [
        row
        for row in all_rows
        if all(_matches_clause(row, clause) for clause in state.filters)
        and _matches_search(row, state.q)
    ]
    sorted_rows = _sort_rows(
        filtered_rows, sort_field=state.sort, order=state.order
    )

    if position is not None:
        last_key = json.loads(position.last_key)
        remaining = [
            row
            for row in sorted_rows
            if _row_comes_after(
                row, last_key, sort_field=state.sort, order=state.order
            )
        ]
    else:
        remaining = sorted_rows

    page_rows = remaining[: state.page_size]
    next_cursor = None
    if len(remaining) > state.page_size and page_rows:
        last_row = page_rows[-1]
        is_missing, val = _sort_value(last_row, state.sort)
        next_cursor = pagination.encode_cursor(
            pagination.CursorPosition(
                resource=resource,
                tenant_id=active_tenant,
                last_key=json.dumps([is_missing, val, last_row["selection_key"]]),
                direction="next",
                issued_at=now,
            ),
            cursor_secret,
        )

    all_sources_ok = all(
        src["status"] == "ok" and src["freshness"] == "fresh"
        for src in source_summaries.values()
        if src["expected"]
    )
    if page_rows:
        view_state = "ready"
        empty_reason = None
        state_message = f"Showing {len(page_rows)} of {len(sorted_rows)} matching devices."
    elif state.filters_active:
        view_state = "empty"
        empty_reason = "no_matching_devices"
        state_message = "No devices match the active search or filters."
    elif all_sources_ok:
        view_state = "empty"
        empty_reason = "empty_tenant"
        state_message = "No devices are enrolled for this tenant."
    else:
        view_state = "unknown"
        empty_reason = "coverage_unknown"
        state_message = (
            "Device coverage is unknown because one or more expected sources did not report."
        )

    caveats: list[dict[str, str]] = []
    for src in source_summaries.values():
        if src["freshness"] == "stale":
            caveats.append(
                {
                    "code": f"stale_source:{src['source']}",
                    "message": f"Source {src['source']} is stale.",
                }
            )
        elif src["freshness"] == "unknown":
            caveats.append(
                {
                    "code": f"unknown_refresh:{src['source']}",
                    "message": f"Source {src['source']} refresh time is unknown.",
                }
            )
        if src["status"] in {"partial", "denied", "error"}:
            caveats.append(
                {
                    "code": f"degraded_source:{src['source']}",
                    "message": f"Source {src['source']} reported status {src['status']}.",
                }
            )

    if any(r["management_status"] == "unmanaged" for r in page_rows):
        caveats.append(
            {
                "code": "contains_unmanaged_devices",
                "message": "One or more displayed devices are unmanaged.",
            }
        )
    if any(r["management_status"] == "unknown" for r in page_rows):
        caveats.append(
            {
                "code": "contains_unknown_management",
                "message": "One or more displayed devices have unknown management status.",
            }
        )
    if any(r["observation_status"] in {"unknown", "unobserved"} for r in page_rows):
        caveats.append(
            {
                "code": "contains_unknown_or_unobserved_devices",
                "message": "One or more displayed devices have unobserved or unknown status.",
            }
        )
    if any(r["provenance_status"] in {"conflicting", "unverified", "unknown"} for r in page_rows):
        caveats.append(
            {
                "code": "contains_unverified_or_conflicting_provenance",
                "message": "Some device facts come from unverified, conflicting or unknown sources.",
            }
        )

    selection = _resolve_selection(
        selected_key=state.selected_key,
        filtered_rows=sorted_rows,
        page_rows=page_rows,
        selection_cleared_reason=selection_cleared_reason,
    )

    base["headings"] = [
        {"level": 1, "id": PAGE_HEADING_ID, "text": PAGE_TITLE},
        {"level": 2, "id": "scope-provenance-heading", "text": "Scope and provenance"},
        {"level": 2, "id": "controls-heading", "text": "Search, filter and sort"},
        {"level": 2, "id": "inventory-table-heading", "text": "Devices"},
        {"level": 2, "id": "caveats-heading", "text": "Inventory caveats"},
    ]
    base["content"] = {
        "state": view_state,
        "empty_reason": empty_reason,
        "can_clear_filters": bool(state.filters_active and not page_rows),
        "state_aria": _aria("empty" if view_state in {"empty", "unknown"} else "ready", state_message),
        "scope": {
            "plane": Plane.PRIVATE_USER_DEVICE.value,
            "collection": "user_data",
            "tenant_scoped": True,
            "passive_discovery": True,
            "compute_opt_in_required": True,
        },
        "sources": list(source_summaries.values()),
        "query": state.to_public_dict(),
        "columns": _columns_a11y(state),
        "items": page_rows,
        "pagination": {
            "cursor_present": active_cursor is not None,
            "next_cursor": next_cursor,
            "in_url": False,
            "page_size": state.page_size,
            "has_more": next_cursor is not None,
        },
        "selection": selection,
        "summary": {
            "total_enrolled_or_listed": len(all_rows),
            "total_matching": len(sorted_rows),
            "page_count": len(page_rows),
            "managed_count": sum(
                1 for r in sorted_rows if r["management_status"] == "managed"
            ),
            "unmanaged_count": sum(
                1 for r in sorted_rows if r["management_status"] == "unmanaged"
            ),
            "unknown_management_count": sum(
                1 for r in sorted_rows if r["management_status"] == "unknown"
            ),
            "multi_source_count": sum(
                1 for r in sorted_rows if r["provenance_hint"]["multi_source"]
            ),
            "implied_full_inventory": False,
        },
        "caveats": caveats,
    }
    _assert_output_safe(base)
    return base


class InventorySession:
    """Tenant-aware session controller keeping private cache, cursor and selection isolated."""

    def __init__(
        self,
        *,
        tenant_id: str,
        authorized_tenants: frozenset[str] | set[str],
        scopes: frozenset[str] | set[str],
        cursor_secret: bytes,
        cursor_ttl_seconds: int = DEFAULT_CURSOR_TTL_SECONDS,
    ) -> None:
        self.tenant_id = validate_tenant_id(tenant_id)
        self.authorized_tenants = frozenset(authorized_tenants)
        self.scopes = frozenset(scopes)
        self.cursor_secret = cursor_secret
        self.cursor_ttl_seconds = cursor_ttl_seconds
        self.query_state = routes.InventoryQueryState()
        self._private_cache: dict[str, dict[str, Any]] = {}
        self.last_document: dict[str, Any] | None = None
        self._selection_cleared_reason: str | None = None

    def _effective_scopes(self) -> frozenset[str]:
        if self.tenant_id not in self.authorized_tenants:
            return frozenset()
        return self.scopes

    def render(self, payload: Any, *, now: int) -> dict[str, Any]:
        doc = render_device_inventory(
            payload,
            current_tenant_id=self.tenant_id,
            scopes=self._effective_scopes(),
            query_state=self.query_state,
            cursor_secret=self.cursor_secret,
            now=now,
            cursor_ttl_seconds=self.cursor_ttl_seconds,
            selection_cleared_reason=self._selection_cleared_reason,
        )
        self._selection_cleared_reason = None
        self.last_document = doc
        if doc["access"]["status"] == "authorized" and doc["content"]["state"] != "error":
            self._private_cache[self.tenant_id] = {
                "query": doc["content"]["query"],
                "page_keys": [row["selection_key"] for row in doc["content"]["items"]],
            }
        return doc

    def select_device(
        self, selection_key: str, payload: Any, *, now: int
    ) -> dict[str, Any]:
        key = routes.validate_selection_key(selection_key)
        self.query_state = self.query_state.with_changes(selected_key=key)
        return self.render(payload, now=now)

    def update_query(
        self, payload: Any, *, now: int, **changes: object
    ) -> dict[str, Any]:
        self.query_state = self.query_state.with_changes(**changes)
        return self.render(payload, now=now)

    def clear_filters(self, payload: Any, *, now: int) -> dict[str, Any]:
        self.query_state = self.query_state.clear_filters()
        return self.render(payload, now=now)

    def next_page(self, payload: Any, *, now: int) -> dict[str, Any]:
        if self.last_document is None:
            raise DeviceInventoryModelError(
                "no_active_page", "cannot advance page before rendering initial view"
            )
        next_cursor = self.last_document["content"]["pagination"]["next_cursor"]
        if next_cursor is None:
            raise DeviceInventoryModelError("no_next_page", "already at the final page")
        self.query_state = self.query_state.with_changes(cursor=next_cursor)
        return self.render(payload, now=now)

    def reset_stale_cursor(self, payload: Any, *, now: int) -> dict[str, Any]:
        self.query_state = self.query_state.with_changes(cursor=None)
        return self.render(payload, now=now)

    def switch_tenant(
        self, new_tenant_id: str, new_payload: Any, *, now: int
    ) -> dict[str, Any]:
        """Switch active tenant, purging private cache, cursor and selection."""
        validated = validate_tenant_id(new_tenant_id)
        self._private_cache.clear()
        self.last_document = None
        self.tenant_id = validated
        self.query_state = self.query_state.with_changes(
            cursor=None, selected_key=None
        )
        self._selection_cleared_reason = "cleared_tenant_switch"
        return self.render(new_payload, now=now)

    @property
    def private_cache_tenants(self) -> tuple[str, ...]:
        return tuple(sorted(self._private_cache))


def apply_patch(document: Any, patch: list[list[Any]]) -> Any:
    """Apply fixture patches: ``[path..., value]``; ``__delete__`` removes a key."""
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
    """Read and validate the synthetic device inventory fixture."""
    source = Path(path)
    try:
        document = json.loads(source.read_text(encoding="utf-8"))
    except OSError as exc:
        raise DeviceInventoryModelError(
            "invalid_fixture", f"{source}: cannot read fixture: {exc}"
        ) from exc
    except json.JSONDecodeError as exc:
        raise DeviceInventoryModelError(
            "invalid_fixture", f"{source}: invalid JSON: {exc}"
        ) from exc
    if not isinstance(document, dict) or document.get("synthetic") is not True:
        raise DeviceInventoryModelError(
            "invalid_fixture", "fixture must be a synthetic object"
        )
    for key in ("tenants", "now", "payloads", "route_cases", "cases"):
        if key not in document:
            raise DeviceInventoryModelError(
                "invalid_fixture", f"fixture is missing {key!r}"
            )
    for group in ("route_cases", "cases"):
        ids = [case.get("id") for case in document[group]]
        if not ids or len(set(ids)) != len(ids) or not all(isinstance(v, str) for v in ids):
            raise DeviceInventoryModelError(
                "invalid_fixture", f"{group} case ids must be unique strings"
            )
    return document


def render_case_table(fixture: Mapping[str, Any]) -> str:
    """Render the fixture replay cases as Markdown."""
    lines = ["| case | focus | expected |", "|---|---|---|"]
    for case in fixture["cases"]:
        expected = case["expected"]
        summary = ", ".join(f"{k}={v}" for k, v in expected.items())
        lines.append(f"| `{case['id']}` | {case['focus']} | {summary} |")
    return "\n".join(lines)
