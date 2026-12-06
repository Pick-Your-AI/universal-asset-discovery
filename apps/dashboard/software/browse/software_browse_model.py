"""Card view model for shared-plane software catalog browsing.

Stdlib only (Python 3.12+). Turns E13-10 software catalog API documents into
browse cards:

- editions (channels), releases, package ecosystems, architectures and license
  flags stay distinct structures and are never collapsed into one another;
- versions keep their raw syntax and per-ecosystem state; no coercion;
- unverified or missing licenses stay explicit (`NOASSERTION`/null preserved,
  unknown and incompatible flags shown);
- no installation counts are exposed: catalog counts are labelled and the
  unit-data guard rejects installation, tenant, device and serial fields;
- WCAG 2.2 AA semantics come from the E15-01 shell contract.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Mapping
import json
from pathlib import Path
from typing import Any

from services.api.architecture.contracts import ERROR_CATALOG
from services.api.catalog.software import software_catalog_api as catalog_api

from apps.dashboard.architecture.shell import dashboard_a11y as shell_a11y
from apps.dashboard.architecture.shell import dashboard_security as shell_security
from apps.dashboard.software.browse import software_browse_routes as routes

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

PAGE_HEADING = {"level": 1, "id": "software-browse-heading", "text": "Software catalog"}
PRODUCT_HEADING_LEVEL = 2
DETAIL_HEADING_LEVEL = 3
FORBIDDEN_COUNT_KEYS = frozenset(
    {
        "hosts_count",
        "host_count",
        "installed_count",
        "installation_count",
        "install_count",
        "device_count",
    }
)

FIXTURE_GROUPS = ("routes", "query_states", "states", "cards", "dataset_cases")
FIXTURE_FIELDS = frozenset(
    {
        "synthetic",
        "description",
        "api_fixture",
        "product_id",
        "release_id",
        "package_purl",
        *FIXTURE_GROUPS,
    }
)


class SoftwareBrowseModelError(ValueError):
    """Raised when an API document cannot be rendered as a browse card."""


def _edges(evidence: Any) -> list[dict[str, Any]]:
    if not isinstance(evidence, list) or not evidence:
        raise SoftwareBrowseModelError("catalog records must carry evidence")
    edges = []
    for item in evidence:
        if not isinstance(item, Mapping):
            raise SoftwareBrowseModelError("evidence items must be objects")
        edges.append(
            {
                "kind": item.get("kind"),
                "source": item.get("source"),
                "locator": item.get("locator"),
                "terms": item.get("terms"),
                "rights": item.get("rights", "unknown"),
                "rights_verified": item.get("rights_verified") is True,
                "retrieved_at": item.get("retrieved_at"),
            }
        )
    return edges


def _release_date_status(effective_from: Any) -> str:
    return "known" if isinstance(effective_from, str) and effective_from else "unknown"


def _release_summary(release: Mapping[str, Any]) -> dict[str, Any]:
    handle = routes.release_handle(release["id"])
    return {
        "id": release["id"],
        "handle": handle,
        "path": routes.RELEASE_PREFIX + handle,
        "edition_id": release.get("edition_id"),
        "version_raw": release.get("version_raw"),
        "version_scheme": release.get("version_scheme"),
        "version_state": release.get("version_state"),
        "effective_from": release.get("effective_from"),
        "release_date_status": _release_date_status(release.get("effective_from")),
        "package_count": release.get("package_count"),
        "license_claim_count": release.get("license_claim_count"),
    }


def build_product_card(detail: Mapping[str, Any]) -> dict[str, Any]:
    """Build one product card with editions, releases and publisher identity."""
    if not isinstance(detail, Mapping) or "product" not in detail:
        raise SoftwareBrowseModelError("product detail must contain 'product'")
    catalog_api.assert_no_unit_data(dict(detail))
    product = detail["product"]
    handle = routes.product_handle(product["id"])
    editions = [
        {"id": edition["id"], "name": edition["name"]}
        for edition in detail.get("editions", [])
    ]
    releases = [_release_summary(release) for release in detail.get("releases", [])]
    versions: dict[str, set[str | None]] = {}
    for release in releases:
        versions.setdefault(release["version_raw"], set()).add(release["edition_id"])
    card = {
        "card_kind": "software_product",
        "collection": "software_catalog",
        "unit_data": "excluded",
        "counts": "catalog_only",
        "handle": handle,
        "path": routes.PRODUCT_PREFIX + handle,
        "product": {
            "id": product["id"],
            "name": product["name"],
            "publisher_id": product.get("publisher_id"),
            "publisher_name": product.get("publisher_name"),
            "evidence": _edges(product.get("evidence")),
        },
        "publishers": [
            {"id": product.get("publisher_id"), "name": product.get("publisher_name")}
        ],
        "editions": editions,
        "releases": releases,
        "channel_summary": {
            "edition_count": len(editions),
            "release_count": len(releases),
            "distinct_version_strings": len(versions),
            "same_version_in_multiple_editions": any(
                len(editions_for_version) > 1
                for editions_for_version in versions.values()
            ),
        },
        "a11y": {
            "region": {"role": "region", "aria_labelledby": "product-heading"},
            "heading": {
                "level": PRODUCT_HEADING_LEVEL,
                "id": "product-heading",
                "text": product["name"],
            },
            "edition_list": {
                "role": "list",
                "item_role": "listitem",
                "item_count": len(editions),
            },
            "release_list": {
                "role": "list",
                "item_role": "listitem",
                "item_count": len(releases),
            },
        },
    }
    assert_card_safe(card)
    return card


def _license_view(claim: Mapping[str, Any]) -> dict[str, Any]:
    status = claim.get("status")
    redistribution = claim.get("redistribution")
    unknown = status != "resolved"
    incompatible = status == "conflicting" or redistribution == "blocked_until_reviewed"
    flags = claim.get("flags") or {}
    if (
        flags.get("license_unknown") is not unknown
        or flags.get("license_incompatible") is not incompatible
    ):
        raise SoftwareBrowseModelError("license flags disagree with the claim")
    expression = claim.get("spdx_expression")
    if unknown and expression not in (None, "NOASSERTION"):
        raise SoftwareBrowseModelError(
            "an unknown license must not carry an expression"
        )
    if not unknown and (not isinstance(expression, str) or not expression):
        raise SoftwareBrowseModelError("a resolved license needs an SPDX expression")
    return {
        "id": claim["id"],
        "subject_id": claim.get("subject_id"),
        "status": status,
        "spdx_expression": expression,
        "redistribution": redistribution,
        "effective_from": claim.get("effective_from"),
        "supersedes": claim.get("supersedes"),
        "current": claim.get("current") is True,
        "flags": {
            "license_unknown": unknown,
            "license_incompatible": incompatible,
            "redistribution_blocked": redistribution == "blocked_until_reviewed",
        },
        "evidence": _edges(claim.get("evidence")),
    }


def _platform_compatible(package_os: Any, requested: str | None) -> bool | None:
    if requested is None:
        return None
    if package_os == "any":
        return True
    return package_os == requested


def _platform_ecosystem_mismatch(package: Mapping[str, Any]) -> bool:
    purl = package.get("purl") or {}
    package_type = purl.get("type")
    package_os = package.get("os")
    if package_type in {"deb", "rpm"} and package_os not in {"linux", "any"}:
        return True
    return False


def _package_view(
    package: Mapping[str, Any], requested_platform: str | None
) -> dict[str, Any]:
    purl = package.get("purl") or {}
    handle = routes.package_handle(package["id"])
    return {
        "id": package["id"],
        "handle": handle,
        "path": routes.PACKAGE_PREFIX + handle,
        "release_id": package.get("release_id"),
        "purl": {
            "canonical": purl.get("canonical") or package["id"],
            "type": purl.get("type"),
            "namespace": purl.get("namespace"),
            "name": purl.get("name"),
            "version": purl.get("version"),
            "qualifiers": purl.get("qualifiers"),
            "subpath": purl.get("subpath"),
        },
        "ecosystem": package.get("ecosystem"),
        "os": package.get("os"),
        "arch": package.get("arch"),
        "version_raw": package.get("version_raw"),
        "version_state_observed": package.get("version_state_observed"),
        "version_state_declared": package.get("version_state_declared"),
        "version_state_conflict": package.get("version_state_conflict"),
        "platform_compatible": _platform_compatible(
            package.get("os"), requested_platform
        ),
        "platform_ecosystem_mismatch": _platform_ecosystem_mismatch(package),
        "evidence": _edges(package.get("evidence")),
    }


def build_release_card(
    detail: Mapping[str, Any],
    *,
    platform: str | None = None,
    package_type: str | None = None,
) -> dict[str, Any]:
    """Build one release card separating edition, packages, platforms and licenses."""
    if not isinstance(detail, Mapping) or "release" not in detail:
        raise SoftwareBrowseModelError("release detail must contain 'release'")
    catalog_api.assert_no_unit_data(dict(detail))
    release = detail["release"]
    handle = routes.release_handle(release["id"])
    all_packages = [
        _package_view(package, platform) for package in detail.get("packages", [])
    ]
    packages = [
        package
        for package in all_packages
        if package_type is None or package["purl"]["type"] == package_type
    ]
    ecosystem_counts = Counter(
        (package["ecosystem"], package["purl"]["type"]) for package in packages
    )
    architecture_counts = Counter(
        (package["os"], package["arch"]) for package in packages
    )
    compatible = sum(
        1 for package in packages if package["platform_compatible"] is True
    )
    incompatible = sum(
        1 for package in packages if package["platform_compatible"] is False
    )
    claims = [_license_view(claim) for claim in detail.get("license_claims", [])]
    unknown = (not claims) or any(claim["flags"]["license_unknown"] for claim in claims)
    incompatible_license = any(
        claim["flags"]["license_incompatible"] for claim in claims
    )
    if not claims:
        license_state = "unknown"
    elif incompatible_license:
        license_state = "incompatible"
    elif unknown:
        license_state = "unknown"
    else:
        license_state = "resolved"
    card = {
        "card_kind": "software_release",
        "collection": "software_catalog",
        "unit_data": "excluded",
        "counts": "catalog_only",
        "handle": handle,
        "path": routes.RELEASE_PREFIX + handle,
        "release": {
            "id": release["id"],
            "product_id": release.get("product_id"),
            "edition_id": release.get("edition_id"),
            "version": {
                "raw": release.get("version_raw"),
                "scheme": release.get("version_scheme"),
                "state": release.get("version_state"),
                "coerced": False,
            },
            "effective_from": release.get("effective_from"),
            "release_date_status": _release_date_status(release.get("effective_from")),
            "evidence": _edges(release.get("evidence")),
        },
        "edition": None,
        "product": detail.get("product", {}),
        "platform_filter": platform,
        "package_type_filter": package_type,
        "packages": packages,
        "filtered_out_packages": len(all_packages) - len(packages),
        "package_ecosystems": [
            {"ecosystem": ecosystem, "package_type": package_type_value, "count": count}
            for (ecosystem, package_type_value), count in sorted(
                ecosystem_counts.items()
            )
        ],
        "architectures": [
            {"os": os_name, "arch": arch, "package_count": count}
            for (os_name, arch), count in sorted(architecture_counts.items())
        ],
        "platform_summary": {
            "requested": platform,
            "compatible": compatible,
            "incompatible": incompatible,
            "unknown": len(packages) - compatible - incompatible,
        },
        "license_claims": claims,
        "license_summary": {
            "state": license_state,
            "current_claim_id": (detail.get("license_summary") or {}).get(
                "current_claim_id"
            ),
            "ambiguous": (detail.get("license_summary") or {}).get("ambiguous") is True,
            "unknown": unknown,
            "incompatible": incompatible_license,
            "counts": "catalog_only",
            "caveat": None
            if claims
            else "No license claim was recorded; the license is unknown.",
        },
        "a11y": {
            "region": {"role": "region", "aria_labelledby": "release-heading"},
            "heading": {
                "level": DETAIL_HEADING_LEVEL,
                "id": "release-heading",
                "text": f"Release {release.get('version_raw')}",
            },
            "package_list": {
                "role": "list",
                "item_role": "listitem",
                "item_count": len(packages),
            },
            "license_list": {
                "role": "list",
                "item_role": "listitem",
                "item_count": len(claims),
            },
        },
    }
    assert_card_safe(card)
    return card


def build_package_card(document: Mapping[str, Any]) -> dict[str, Any]:
    """Build one package identity card from the E13-10 package document."""
    if (
        not isinstance(document, Mapping)
        or "id" not in document
        or "purl" not in document
    ):
        raise SoftwareBrowseModelError("package document must contain id and purl")
    catalog_api.assert_no_unit_data(dict(document))
    handle = routes.package_handle(document["id"])
    purl = document["purl"]
    card = {
        "card_kind": "software_package",
        "collection": "software_catalog",
        "unit_data": "excluded",
        "counts": "catalog_only",
        "handle": handle,
        "path": routes.PACKAGE_PREFIX + handle,
        "package": {
            "id": document["id"],
            "release_id": document.get("release_id"),
            "purl": {
                "canonical": purl.get("canonical") or document["id"],
                "type": purl.get("type"),
                "namespace": purl.get("namespace"),
                "name": purl.get("name"),
                "version": purl.get("version"),
                "qualifiers": purl.get("qualifiers"),
                "subpath": purl.get("subpath"),
            },
            "ecosystem": document.get("ecosystem"),
            "os": document.get("os"),
            "arch": document.get("arch"),
            "version_raw": document.get("version_raw"),
            "version_state_observed": document.get("version_state_observed"),
            "version_state_declared": document.get("version_state_declared"),
            "version_state_conflict": document.get("version_state_conflict"),
            "evidence": _edges(document.get("evidence")),
        },
        "platform_ecosystem_mismatch": _platform_ecosystem_mismatch(document),
        "a11y": {
            "region": {"role": "region", "aria_labelledby": "package-heading"},
            "heading": {
                "level": DETAIL_HEADING_LEVEL,
                "id": "package-heading",
                "text": f"Package {purl.get('name')}",
            },
        },
    }
    assert_card_safe(card)
    return card


def build_software_list(page: Mapping[str, Any]) -> dict[str, Any]:
    """Build the product list view; the pagination cursor is not URL state."""
    if not isinstance(page, Mapping) or not isinstance(page.get("items"), list):
        raise SoftwareBrowseModelError("product list must be a page with items")
    catalog_api.assert_no_unit_data(dict(page))
    cards = []
    for item in page["items"]:
        handle = routes.product_handle(item["id"])
        cards.append(
            {
                "title": item["name"],
                "publisher_name": item.get("publisher_name"),
                "handle": handle,
                "path": routes.PRODUCT_PREFIX + handle,
                "release_count": item.get("release_count"),
                "package_count": item.get("package_count"),
                "license_unknown_count": item.get("license_unknown_count"),
            }
        )
    view = {
        "state": STATUS_READY if cards else STATUS_EMPTY,
        "collection": "software_catalog",
        "unit_data": "excluded",
        "counts": "catalog_only",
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
    assert_card_safe(view)
    return view


def _walk_keys(value: Any):
    if isinstance(value, Mapping):
        for key, item in value.items():
            yield str(key)
            yield from _walk_keys(item)
    elif isinstance(value, (list, tuple)):
        for item in value:
            yield from _walk_keys(item)


def _walk_strings(value: Any):
    if isinstance(value, str):
        yield value
    elif isinstance(value, Mapping):
        for item in value.values():
            yield from _walk_strings(item)
    elif isinstance(value, (list, tuple)):
        for item in value:
            yield from _walk_strings(item)


def assert_card_safe(card: Any) -> None:
    """Fail closed on unit data, private keys or installation counts."""
    catalog_api.assert_no_unit_data(card)
    leaked = shell_security.find_private_keys(card)
    if leaked:
        raise shell_security.ShellSecurityError(
            "private_key_in_card", f"card contains private keys {leaked}"
        )
    counts = set(_walk_keys(card)) & FORBIDDEN_COUNT_KEYS
    if counts:
        raise shell_security.ShellSecurityError(
            "installation_count_exposed", f"card contains {sorted(counts)}"
        )
    for text in _walk_strings(card):
        if text.startswith("pkg:"):
            # Canonical PURLs are validated catalog identities, not unit data.
            continue
        if shell_security.private_value_kind(text) is not None:
            raise shell_security.ShellSecurityError(
                "private_value_in_card", "card contains a private identifier value"
            )


def software_browse_state(
    *,
    http_status: int | None = None,
    document: Mapping[str, Any] | None = None,
    elapsed_ms: int = 0,
) -> dict[str, Any]:
    """Map a loading timer or an E13-10 response to the shell boundary state."""
    if http_status is None:
        status = STATUS_LOADING if elapsed_ms < SLOW_THRESHOLD_MS else STATUS_SLOW
        message = (
            "Loading software catalog."
            if status == STATUS_LOADING
            else "Still loading software catalog."
        )
        return _state(status, message, aria_busy=True)
    if not isinstance(http_status, int) or isinstance(http_status, bool):
        raise SoftwareBrowseModelError("http_status must be an integer")
    if http_status == 200:
        items = document.get("items") if isinstance(document, Mapping) else None
        if isinstance(items, list) and not items:
            return _state(STATUS_EMPTY, "No catalog records to display.")
        return _state(STATUS_READY, "Software catalog loaded.")
    code = document.get("code") if isinstance(document, Mapping) else None
    spec = ERROR_CATALOG.get(code) if isinstance(code, str) else None
    message = (
        spec.default_message if spec else "The software catalog request failed safely."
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
        raise SoftwareBrowseModelError(f"unknown status {status!r}")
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
        "detail_heading_level": DETAIL_HEADING_LEVEL,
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
        raise SoftwareBrowseModelError(f"{source}: cannot read fixture: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise SoftwareBrowseModelError(f"{source}: invalid JSON: {exc}") from exc
    if not isinstance(document, dict) or document.get("synthetic") is not True:
        raise SoftwareBrowseModelError("fixture must be a synthetic object")
    if set(document) != FIXTURE_FIELDS:
        raise SoftwareBrowseModelError(
            f"fixture must have exactly {sorted(FIXTURE_FIELDS)}"
        )
    if not str(document["api_fixture"]).startswith("services/api/catalog/software/"):
        raise SoftwareBrowseModelError("api_fixture must reference the E13-10 fixture")
    for group in FIXTURE_GROUPS:
        cases = document[group]
        if not isinstance(cases, list) or not cases:
            raise SoftwareBrowseModelError(f"{group} must be a non-empty list")
        ids = [case.get("id") for case in cases]
        if len(set(ids)) != len(ids) or not all(
            isinstance(value, str) for value in ids
        ):
            raise SoftwareBrowseModelError(f"{group} case ids must be unique strings")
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
