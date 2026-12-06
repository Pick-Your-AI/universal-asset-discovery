"""Card view model for shared-plane hardware catalog browsing.

Stdlib only (Python 3.12+). Turns E13-09 hardware catalog API documents into
browse cards:

- product facts and revision facts stay in separate structures; a revision
  specification is never merged into the product (and vice versa);
- every card shows catalog evidence and explicit unknown specifications
  (``present: false``), never an inferred value;
- an unresolved revision stays explicit with a null label and a caveat;
- unit, tenant, device, host and serial data are rejected before rendering;
- WCAG 2.2 AA semantics (headings, labelled regions, list roles, live regions,
  keyboard order) come from the E15-01 shell contract.

No MDM or device connection exists here: the module is a pure view model.
"""

from __future__ import annotations

from collections.abc import Mapping
import json
from pathlib import Path
from typing import Any

from services.api.architecture.contracts import ERROR_CATALOG
from services.api.catalog.hardware import hardware_catalog_api as catalog_api

from apps.dashboard.architecture.shell import dashboard_a11y as shell_a11y
from apps.dashboard.architecture.shell import dashboard_security as shell_security
from apps.dashboard.hardware.browse import hardware_browse_routes as routes

SLOW_THRESHOLD_MS = 1500

STATUS_LOADING = "loading"
STATUS_SLOW = "slow"
STATUS_READY = "ready"
STATUS_EMPTY = "empty"
STATUS_DENIED = "denied"
STATUS_ERROR = "error"
STATUSES = frozenset(
    {
        STATUS_LOADING,
        STATUS_SLOW,
        STATUS_READY,
        STATUS_EMPTY,
        STATUS_DENIED,
        STATUS_ERROR,
    }
)
DENIED_HTTP_STATUSES = frozenset({401, 402, 403})

PAGE_HEADING = {"level": 1, "id": "hardware-browse-heading", "text": "Hardware catalog"}
PRODUCT_HEADING_LEVEL = 2
REVISION_HEADING_LEVEL = 3
MAX_APP_CARDS = 500

FIXTURE_GROUPS = ("routes", "query_states", "states", "cards")
FIXTURE_FIELDS = frozenset(
    {
        "synthetic",
        "description",
        "api_fixture",
        "product_id",
        "revision_id",
        "unresolved_revision_id",
        *FIXTURE_GROUPS,
    }
)


class HardwareBrowseModelError(ValueError):
    """Raised when an API document cannot be rendered as a browse card."""


def _edges(evidence: Any) -> list[dict[str, Any]]:
    if not isinstance(evidence, list) or not evidence:
        raise HardwareBrowseModelError("catalog records must carry evidence")
    edges = []
    for item in evidence:
        if not isinstance(item, Mapping):
            raise HardwareBrowseModelError("evidence items must be objects")
        edges.append(
            {
                "kind": item.get("kind"),
                "source": item.get("source"),
                "rights": item.get("rights"),
                "terms": item.get("terms"),
                "retrieved_at": item.get("retrieved_at"),
            }
        )
    return edges


def _specification(spec: Mapping[str, Any]) -> dict[str, Any]:
    if not isinstance(spec, Mapping) or "name" not in spec:
        raise HardwareBrowseModelError("specification must be an object with a name")
    present = spec.get("present") is True
    value = spec.get("value")
    unit = spec.get("unit")
    return {
        "name": spec["name"],
        "unit": unit,
        "value_status": spec.get("value_status"),
        "value": value,
        "present": present,
        "display": f"{value} {unit}" if value is not None else "unknown",
        "evidence": _edges(spec.get("evidence")) if present else [],
    }


def _identifier(identifier: Mapping[str, Any]) -> dict[str, Any]:
    return {
        "namespace": identifier.get("namespace"),
        "value": identifier.get("value"),
        "evidence": _edges(identifier.get("evidence")),
    }


def _revision_card(revision: Mapping[str, Any]) -> dict[str, Any]:
    if not isinstance(revision, Mapping) or "id" not in revision:
        raise HardwareBrowseModelError("revision must be an object with an id")
    handle = routes.revision_handle(revision["id"])
    specifications = [
        _specification(spec) for spec in revision.get("specifications", [])
    ]
    unknown = [spec["name"] for spec in specifications if not spec["present"]]
    resolved = revision.get("revision_status") == "evidenced"
    label = revision.get("revision_label")
    if resolved and not label:
        raise HardwareBrowseModelError("an evidenced revision needs a label")
    if not resolved and label is not None:
        raise HardwareBrowseModelError("an unresolved revision must have a null label")
    return {
        "card_kind": "hardware_revision",
        "handle": handle,
        "path": routes.REVISION_PREFIX + handle,
        "revision_id": revision["id"],
        "product_id": revision.get("product_id"),
        "label": label,
        "status": revision.get("revision_status"),
        "resolved": resolved,
        "title": f"Revision {label}" if label else "Revision unresolved",
        "heading": {
            "level": REVISION_HEADING_LEVEL,
            "id": f"revision-{handle}",
            "text": f"Revision {label}" if label else "Revision unresolved",
        },
        "identifiers": [_identifier(item) for item in revision.get("identifiers", [])],
        "specifications": specifications,
        "unknown_specifications": unknown,
        "evidence": _edges(revision.get("evidence")),
        "caveat": None
        if resolved
        else "The evidence does not settle this revision; revision-dependent specifications stay unknown.",
    }


def _tab_order(revisions: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [
        {
            "position": index,
            "handle": revision["handle"],
            "path": revision["path"],
            "label": revision["title"],
        }
        for index, revision in enumerate(revisions)
    ]


def build_product_card(detail: Mapping[str, Any]) -> dict[str, Any]:
    """Build one product card with separate product and revision facts."""
    if not isinstance(detail, Mapping):
        raise HardwareBrowseModelError("product detail must be an object")
    for key in ("product", "revisions", "specifications"):
        if key not in detail:
            raise HardwareBrowseModelError(f"product detail is missing {key!r}")
    catalog_api.assert_no_unit_data(dict(detail))
    product = detail["product"]
    handle = routes.product_handle(product["id"])
    revisions = [_revision_card(revision) for revision in detail["revisions"]]
    specifications = [_specification(spec) for spec in detail["specifications"]]
    unresolved = sum(1 for revision in revisions if not revision["resolved"])
    card = {
        "card_kind": "hardware_product",
        "collection": "hardware_catalog",
        "unit_data": "excluded",
        "personal_device": False,
        "handle": handle,
        "path": routes.PRODUCT_PREFIX + handle,
        "product": {
            "id": product["id"],
            "title": product["title"],
            "vendor_id": product.get("vendor_id"),
            "vendor_name": product.get("vendor_name"),
            "category": product.get("category"),
            "aliases": [alias["alias"] for alias in detail.get("aliases", [])],
            "identifiers": [
                _identifier(item) for item in detail.get("identifiers", [])
            ],
            "specifications": specifications,
            "unknown_specifications": [
                spec["name"] for spec in specifications if not spec["present"]
            ],
            "evidence": _edges(product.get("evidence")),
        },
        "revisions": revisions,
        "revision_summary": {
            "total": len(revisions),
            "evidenced": len(revisions) - unresolved,
            "unresolved": unresolved,
            "ambiguous": unresolved > 0,
        },
        "tab_order": _tab_order(revisions),
        "a11y": {
            "region": {"role": "region", "aria_labelledby": "product-heading"},
            "heading": {
                "level": PRODUCT_HEADING_LEVEL,
                "id": "product-heading",
                "text": product["title"],
            },
            "revision_list": {
                "role": "list",
                "item_role": "listitem",
                "item_count": len(revisions),
            },
        },
    }
    _assert_card_safe(card)
    return card


def build_revision_card(document: Mapping[str, Any]) -> dict[str, Any]:
    """Build one standalone revision card from the E13-09 revision document."""
    if not isinstance(document, Mapping) or "revision" not in document:
        raise HardwareBrowseModelError("revision document must contain 'revision'")
    catalog_api.assert_no_unit_data(dict(document))
    card = _revision_card(document["revision"])
    card = {**card, "product": document.get("product", {})}
    _assert_card_safe(card)
    return card


def build_product_list(
    page: Mapping[str, Any], *, category: str | None = None
) -> dict[str, Any]:
    """Build the product list view; the pagination cursor is not URL state."""
    if not isinstance(page, Mapping) or not isinstance(page.get("items"), list):
        raise HardwareBrowseModelError("product list must be a page with items")
    catalog_api.assert_no_unit_data(dict(page))
    cards = []
    for item in page["items"]:
        handle = routes.product_handle(item["id"])
        cards.append(
            {
                "title": item["title"],
                "vendor_name": item.get("vendor_name"),
                "category": item.get("category"),
                "handle": handle,
                "path": routes.PRODUCT_PREFIX + handle,
                "revision_count": item.get("revision_count"),
                "unresolved_revision": item.get("unresolved_revision"),
                "identifier_count": item.get("identifier_count"),
            }
        )
    state = STATUS_READY if cards else STATUS_EMPTY
    view = {
        "state": state,
        "collection": "hardware_catalog",
        "unit_data": "excluded",
        "category": category,
        "cards": cards,
        "pagination": {
            "cursor": page.get("cursor"),
            "next_cursor": page.get("next_cursor"),
            "in_url": False,
        },
        "a11y": {
            "page_heading": dict(PAGE_HEADING),
            "list": {"role": "list", "item_role": "listitem", "item_count": len(cards)},
            "tab_order": [card["handle"] for card in cards],
        },
    }
    _assert_card_safe(view)
    return view


def _assert_card_safe(card: Any) -> None:
    """Fail closed if a card would carry unit, tenant, device or serial data."""
    catalog_api.assert_no_unit_data(card)
    leaked = shell_security.find_private_keys(card)
    if leaked:
        raise shell_security.ShellSecurityError(
            "private_key_in_card", f"card contains private keys {leaked}"
        )
    text = json.dumps(card)
    if shell_security.private_value_kind(text) is not None:
        raise shell_security.ShellSecurityError(
            "private_value_in_card", "card contains a private identifier value"
        )


def browse_state(
    *,
    http_status: int | None = None,
    document: Mapping[str, Any] | None = None,
    elapsed_ms: int = 0,
) -> dict[str, Any]:
    """Map a loading timer or an E13-09 response to the shell boundary state."""
    if http_status is None:
        status = STATUS_LOADING if elapsed_ms < SLOW_THRESHOLD_MS else STATUS_SLOW
        message = (
            "Loading hardware catalog."
            if status == STATUS_LOADING
            else "Still loading hardware catalog."
        )
        return _state(status, message, aria_busy=True)
    if not isinstance(http_status, int) or isinstance(http_status, bool):
        raise HardwareBrowseModelError("http_status must be an integer")
    if http_status == 200:
        items = document.get("items") if isinstance(document, Mapping) else None
        if isinstance(items, list) and not items:
            return _state(STATUS_EMPTY, "No catalog records to display.")
        return _state(STATUS_READY, "Hardware catalog loaded.")
    code = document.get("code") if isinstance(document, Mapping) else None
    spec = ERROR_CATALOG.get(code) if isinstance(code, str) else None
    message = (
        spec.default_message if spec else "The hardware catalog request failed safely."
    )
    retryable = (
        spec.retryable if spec else (http_status == 429 or 500 <= http_status <= 599)
    )
    status = STATUS_DENIED if http_status in DENIED_HTTP_STATUSES else STATUS_ERROR
    return _state(status, message, retryable=retryable, code=code)


def _state(
    status: str,
    message: str,
    *,
    aria_busy: bool = False,
    retryable: bool = False,
    code: str | None = None,
) -> dict[str, Any]:
    if status not in STATUSES:
        raise HardwareBrowseModelError(f"unknown status {status!r}")
    if shell_security.private_value_kind(message) is not None:
        raise shell_security.ShellSecurityError(
            "private_value_in_message", "announcement would expose an identifier"
        )
    base = shell_a11y.announce(status)
    return {
        "status": status,
        "code": code,
        "message": message,
        "retryable": retryable,
        "aria_busy": aria_busy,
        "aria": {
            "role": base["role"],
            "aria_live": base["aria_live"],
            "aria_atomic": True,
            "message": message,
            "focus": base["focus"],
        },
    }


def a11y_contract() -> dict[str, Any]:
    """The browse accessibility contract, built on the E15-01 shell values."""
    return {
        "page_heading": dict(PAGE_HEADING),
        "landmarks": [dict(landmark) for landmark in shell_a11y.LANDMARKS],
        "skip_link": dict(shell_a11y.SKIP_LINK),
        "live_regions": [dict(region) for region in shell_a11y.LIVE_REGIONS],
        "product_heading_level": PRODUCT_HEADING_LEVEL,
        "revision_heading_level": REVISION_HEADING_LEVEL,
        "list_semantics": {"role": "list", "item_role": "listitem"},
        "keyboard": list(shell_a11y.KEYBOARD),
        "target_size_px": shell_a11y.TARGET_SIZE_PX,
        "breakpoints_px": dict(shell_a11y.BREAKPOINTS_PX),
        "non_color_only": True,
        "wcag_criteria": list(shell_a11y.WCAG_CRITERIA),
    }


def load_fixture(path: str | Path) -> dict[str, Any]:
    """Read and validate the synthetic browse fixture."""
    source = Path(path)
    try:
        document = json.loads(source.read_text(encoding="utf-8"))
    except OSError as exc:
        raise HardwareBrowseModelError(f"{source}: cannot read fixture: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise HardwareBrowseModelError(f"{source}: invalid JSON: {exc}") from exc
    if not isinstance(document, dict) or document.get("synthetic") is not True:
        raise HardwareBrowseModelError("fixture must be a synthetic object")
    if set(document) != FIXTURE_FIELDS:
        raise HardwareBrowseModelError(
            f"fixture must have exactly {sorted(FIXTURE_FIELDS)}"
        )
    if not str(document["api_fixture"]).startswith("services/api/catalog/hardware/"):
        raise HardwareBrowseModelError("api_fixture must reference the E13-09 fixture")
    for group in FIXTURE_GROUPS:
        cases = document[group]
        if not isinstance(cases, list) or not cases:
            raise HardwareBrowseModelError(f"{group} must be a non-empty list")
        ids = [case.get("id") for case in cases]
        if len(set(ids)) != len(ids) or not all(
            isinstance(value, str) for value in ids
        ):
            raise HardwareBrowseModelError(f"{group} case ids must be unique strings")
    return document


def render_case_table(fixture: Mapping[str, Any]) -> str:
    """Render every fixture group as one Markdown table."""
    lines = ["| case | group | expected |", "|---|---|---|"]
    for group in FIXTURE_GROUPS:
        for case in fixture[group]:
            expected = case.get("expected", {})
            outcome = (
                ", ".join(f"{key}={value}" for key, value in expected.items()) or "-"
            )
            lines.append(f"| `{case['id']}` | {group} | {outcome} |")
    return "\n".join(lines)
