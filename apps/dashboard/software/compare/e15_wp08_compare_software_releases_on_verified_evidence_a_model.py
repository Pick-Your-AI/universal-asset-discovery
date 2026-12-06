"""View model for shared-plane software release comparison (E15-08).

Stdlib only (Python 3.12+). Compares two E13-10 software release documents on
verified evidence, native version semantics, track/edition identity, platform
compatibility, feature records and license claims:

- native version syntax is always preserved (``coerced: false``) and ordering
  delegates strictly to the catalog's ecosystem-aware comparator
  (``schemas/software-catalog/package-identifiers/versions.py`` via E13-10);
- cross-scheme comparisons, opaque schemes and unparseable versions remain
  explicitly ``incomparable`` / ``opaque`` / ``unparseable`` (never coerced);
- tracks/editions (and unassigned tracks) stay distinct so the same version
  across two tracks is never collapsed;
- missing or unverified features, licenses and evidence rights stay explicit
  with ``unknown`` / ``unverified`` statuses and caveats;
- no installation counts or unit/device/tenant/serial data are ever exposed;
- WCAG 2.2 AA landmarks, live regions, headings and keyboard order come from
  the E15-01 shell contract.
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
from apps.dashboard.software.compare import (
    e15_wp08_compare_software_releases_on_verified_evidence_a_routes as routes,
)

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

PAGE_HEADING = {
    "level": 1,
    "id": "software-compare-heading",
    "text": "Compare software releases",
}
SECTION_HEADING_LEVEL = 2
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
PUBLISHABLE_RIGHTS = frozenset({"cleared", "synthetic"})
ALLOWED_RIGHTS = PUBLISHABLE_RIGHTS | frozenset({"unknown"})
FEATURE_STATUSES = frozenset({"verified", "unverified", "unknown", "conflicting"})

FIXTURE_GROUPS = ("routes", "query_states", "states", "comparisons", "negative_cases")
FIXTURE_FIELDS = frozenset(
    {
        "synthetic",
        "description",
        "api_fixture",
        "left_release_id",
        "right_release_id",
        *FIXTURE_GROUPS,
    }
)


class SoftwareCompareModelError(ValueError):
    """Raised when release documents or fixtures violate the compare contract."""


def _edges(evidence: Any) -> list[dict[str, Any]]:
    if not isinstance(evidence, list) or not evidence:
        raise SoftwareCompareModelError("catalog records must carry evidence")
    edges = []
    for item in evidence:
        if not isinstance(item, Mapping):
            raise SoftwareCompareModelError("evidence items must be objects")
        rights = item.get("rights", "unknown")
        if rights not in ALLOWED_RIGHTS:
            raise SoftwareCompareModelError(
                f"evidence rights are not publishable: {rights!r}"
            )
        edges.append(
            {
                "kind": item.get("kind"),
                "source": item.get("source"),
                "locator": item.get("locator"),
                "terms": item.get("terms"),
                "rights": rights,
                "rights_verified": rights in PUBLISHABLE_RIGHTS,
                "retrieved_at": item.get("retrieved_at"),
            }
        )
    return edges


def _release_date_status(effective_from: Any) -> str:
    return "known" if isinstance(effective_from, str) and effective_from else "unknown"


def _is_prerelease(scheme: str | None, version_raw: str | None) -> bool:
    if not isinstance(scheme, str) or not isinstance(version_raw, str):
        return False
    versions = catalog_api.VERSIONS
    if scheme == "semver":
        try:
            return versions._semver_parse(version_raw)[3] is not None
        except ValueError:
            return False
    if scheme == "pep440":
        try:
            _, _, pre, _, dev, _ = versions._pep440_parse(version_raw)
            return pre is not None or dev is not None
        except ValueError:
            return False
    if scheme in {"deb", "rpm"}:
        return "~" in version_raw
    return False


def _is_post_release(scheme: str | None, version_raw: str | None) -> bool:
    if not isinstance(scheme, str) or not isinstance(version_raw, str):
        return False
    versions = catalog_api.VERSIONS
    if scheme == "pep440":
        try:
            return versions._pep440_parse(version_raw)[3] is not None
        except ValueError:
            return False
    if scheme == "rpm":
        return "^" in version_raw
    return False


def compare_native_versions(
    left_release: Mapping[str, Any], right_release: Mapping[str, Any]
) -> dict[str, Any]:
    """Compare two releases using native ecosystem semantics without coercion."""
    versions = catalog_api.VERSIONS
    left_raw = left_release.get("version_raw")
    right_raw = right_release.get("version_raw")
    left_scheme = left_release.get("version_scheme")
    right_scheme = right_release.get("version_scheme")
    left_declared = left_release.get("version_state")
    right_declared = right_release.get("version_state")

    if not isinstance(left_raw, str) or not left_raw:
        raise SoftwareCompareModelError("left release must carry version_raw")
    if not isinstance(right_raw, str) or not right_raw:
        raise SoftwareCompareModelError("right release must carry version_raw")

    base = {
        "left": {
            "raw": left_raw,
            "scheme": left_scheme,
            "declared_state": left_declared,
            "prerelease": _is_prerelease(left_scheme, left_raw),
            "post_release": _is_post_release(left_scheme, left_raw),
        },
        "right": {
            "raw": right_raw,
            "scheme": right_scheme,
            "declared_state": right_declared,
            "prerelease": _is_prerelease(right_scheme, right_raw),
            "post_release": _is_post_release(right_scheme, right_raw),
        },
        "coerced": False,
        "raw_differs": left_raw != right_raw,
        "prerelease_involved": _is_prerelease(left_scheme, left_raw)
        or _is_prerelease(right_scheme, right_raw),
        "post_release_involved": _is_post_release(left_scheme, left_raw)
        or _is_post_release(right_scheme, right_raw),
    }

    if left_scheme != right_scheme:
        return {
            **base,
            "scheme": None,
            "comparison_state": "incomparable",
            "comparable": False,
            "ordering": None,
            "outcome": "incomparable",
            "reason": "scheme_mismatch",
            "caveat": (
                f"Cannot compare {left_scheme!r} against {right_scheme!r} "
                "without cross-scheme coercion."
            ),
        }

    scheme = str(left_scheme or "").strip().lower()
    if (
        scheme == "opaque"
        or scheme in versions.OPAQUE_ECOSYSTEMS
        or left_declared == "opaque"
        or right_declared == "opaque"
    ):
        equal = left_raw == right_raw
        return {
            **base,
            "scheme": scheme or "opaque",
            "comparison_state": "opaque",
            "comparable": False,
            "ordering": 0 if equal else None,
            "outcome": "equal_raw" if equal else "incomparable",
            "reason": "opaque_version_scheme",
            "caveat": (
                "Opaque version strings support raw equality only; ordering is unknown."
            ),
        }

    if scheme not in versions.VALID_ECOSYSTEMS:
        return {
            **base,
            "scheme": scheme or None,
            "comparison_state": "incomparable",
            "comparable": False,
            "ordering": None,
            "outcome": "incomparable",
            "reason": "unknown_version_scheme",
            "caveat": f"Version scheme {scheme!r} has no native comparator.",
        }

    if left_declared == "unparseable" or right_declared == "unparseable":
        return {
            **base,
            "scheme": scheme,
            "comparison_state": "unparseable",
            "comparable": False,
            "ordering": None,
            "outcome": "incomparable",
            "reason": "unparseable_version",
            "caveat": "At least one release declares an unparseable version string.",
        }

    outcome = versions.compare_versions(scheme, left_raw, right_raw)
    if outcome["state"] != "comparable" or outcome["result"] is None:
        return {
            **base,
            "scheme": scheme,
            "comparison_state": outcome["state"],
            "comparable": False,
            "ordering": None,
            "outcome": "incomparable",
            "reason": outcome.get("error") or "unparseable_version",
            "caveat": f"Native {scheme} parser could not compare the release versions.",
        }

    ordering = outcome["result"]
    label = {-1: "older", 0: "equivalent", 1: "newer"}[ordering]
    return {
        **base,
        "scheme": scheme,
        "comparison_state": "comparable",
        "comparable": True,
        "ordering": ordering,
        "outcome": label,
        "reason": "native_scheme_ordered",
        "epoch_involved": scheme == "deb" and (":" in left_raw or ":" in right_raw),
        "caveat": None,
    }


def _track_label(detail: Mapping[str, Any], release: Mapping[str, Any]) -> str:
    edition = detail.get("edition")
    if isinstance(edition, Mapping) and isinstance(edition.get("name"), str) and edition["name"]:
        return edition["name"]
    for key in ("track", "edition_name", "edition_id"):
        value = release.get(key)
        if isinstance(value, str) and value:
            return value
    return "unassigned"


def compare_tracks(
    left_detail: Mapping[str, Any], right_detail: Mapping[str, Any]
) -> dict[str, Any]:
    """Compare product and track/edition identity without collapsing tracks."""
    left_release = left_detail["release"]
    right_release = right_detail["release"]
    left_product_id = left_release.get("product_id")
    right_product_id = right_release.get("product_id")
    left_edition_id = left_release.get("edition_id")
    right_edition_id = right_release.get("edition_id")
    left_track = _track_label(left_detail, left_release)
    right_track = _track_label(right_detail, right_release)
    same_product = left_product_id == right_product_id and left_product_id is not None

    if not same_product:
        track_status = "different_products"
        same_track = False
        cross_track = True
        caveat = "Releases belong to different products."
    elif left_edition_id is None and right_edition_id is None:
        if left_track != "unassigned" and right_track != "unassigned" and left_track == right_track:
            track_status = "same_track"
            same_track = True
            cross_track = False
            caveat = None
        elif left_track != right_track:
            track_status = "different_tracks"
            same_track = False
            cross_track = True
            caveat = "Releases belong to different tracks."
        else:
            track_status = "unassigned"
            same_track = False
            cross_track = False
            caveat = "Track/edition is unassigned; releases are not merged into one track."
    elif left_edition_id != right_edition_id:
        track_status = "different_tracks"
        same_track = False
        cross_track = True
        caveat = (
            "Releases belong to different editions/tracks; native version ordering "
            "does not imply upgrade compatibility across tracks."
        )
    else:
        track_status = "same_track"
        same_track = True
        cross_track = False
        caveat = None

    return {
        "same_product": same_product,
        "same_track": same_track,
        "cross_track": cross_track,
        "track_status": track_status,
        "left": {
            "product_id": left_product_id,
            "edition_id": left_edition_id,
            "track": left_track,
        },
        "right": {
            "product_id": right_product_id,
            "edition_id": right_edition_id,
            "track": right_track,
        },
        "caveat": caveat,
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
    return {
        "id": package["id"],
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


def _side_packages(
    detail: Mapping[str, Any],
    *,
    platform: str | None,
    package_type: str | None,
) -> dict[str, Any]:
    all_packages = [
        _package_view(package, platform) for package in detail.get("packages", [])
    ]
    filtered = [
        package
        for package in all_packages
        if package_type is None or package["purl"]["type"] == package_type
    ]
    compatible = sum(1 for pkg in filtered if pkg["platform_compatible"] is True)
    incompatible = sum(1 for pkg in filtered if pkg["platform_compatible"] is False)
    ecosystem_counts = Counter(
        (pkg["ecosystem"], pkg["purl"]["type"]) for pkg in filtered
    )
    arch_counts = Counter((pkg["os"], pkg["arch"]) for pkg in filtered)
    return {
        "packages": filtered,
        "filtered_out_packages": len(all_packages) - len(filtered),
        "ecosystems": [
            {"ecosystem": eco, "package_type": pkg_type, "count": count}
            for (eco, pkg_type), count in sorted(ecosystem_counts.items())
        ],
        "architectures": [
            {"os": os_name, "arch": arch, "package_count": count}
            for (os_name, arch), count in sorted(arch_counts.items())
        ],
        "platform_summary": {
            "requested": platform,
            "compatible": compatible,
            "incompatible": incompatible,
            "unknown": len(filtered) - compatible - incompatible,
        },
        "mismatch_count": sum(
            1 for pkg in filtered if pkg["platform_ecosystem_mismatch"]
        ),
    }


def _compare_package_surfaces(
    left_side: Mapping[str, Any],
    right_side: Mapping[str, Any],
    *,
    platform: str | None,
    package_type: str | None,
) -> dict[str, Any]:
    left_pkgs = left_side["packages"]
    right_pkgs = right_side["packages"]
    left_ecos = {
        (pkg["ecosystem"], pkg["purl"]["type"])
        for pkg in left_pkgs
        if pkg["ecosystem"] is not None
    }
    right_ecos = {
        (pkg["ecosystem"], pkg["purl"]["type"])
        for pkg in right_pkgs
        if pkg["ecosystem"] is not None
    }
    shared_ecos = sorted(left_ecos & right_ecos)
    ecosystem_comparisons = []
    for ecosystem, pkg_type in shared_ecos:
        left_group = [
            pkg
            for pkg in left_pkgs
            if pkg["ecosystem"] == ecosystem and pkg["purl"]["type"] == pkg_type
        ]
        right_group = [
            pkg
            for pkg in right_pkgs
            if pkg["ecosystem"] == ecosystem and pkg["purl"]["type"] == pkg_type
        ]
        left_ver = left_group[0]["version_raw"] if len(left_group) == 1 else None
        right_ver = right_group[0]["version_raw"] if len(right_group) == 1 else None
        if left_ver is None or right_ver is None:
            ecosystem_comparisons.append(
                {
                    "ecosystem": ecosystem,
                    "package_type": pkg_type,
                    "comparison_state": "incomparable",
                    "ordering": None,
                    "reason": "ambiguous_package_set",
                }
            )
            continue
        if ecosystem == "opaque" or ecosystem in catalog_api.VERSIONS.OPAQUE_ECOSYSTEMS:
            ecosystem_comparisons.append(
                {
                    "ecosystem": ecosystem,
                    "package_type": pkg_type,
                    "left_version_raw": left_ver,
                    "right_version_raw": right_ver,
                    "comparison_state": "opaque",
                    "ordering": 0 if left_ver == right_ver else None,
                    "reason": "opaque_version_scheme",
                }
            )
        else:
            res = catalog_api.VERSIONS.compare_versions(ecosystem, left_ver, right_ver)
            ecosystem_comparisons.append(
                {
                    "ecosystem": ecosystem,
                    "package_type": pkg_type,
                    "left_version_raw": left_ver,
                    "right_version_raw": right_ver,
                    "comparison_state": res["state"],
                    "ordering": res["result"],
                    "reason": "native_package_ordered"
                    if res["state"] == "comparable"
                    else (res.get("error") or "unparseable_version"),
                }
            )

    left_targets = {(pkg["os"], pkg["arch"]) for pkg in left_pkgs}
    right_targets = {(pkg["os"], pkg["arch"]) for pkg in right_pkgs}
    return {
        "platform_filter": platform,
        "package_type_filter": package_type,
        "left": left_side,
        "right": right_side,
        "shared_ecosystems": [
            {"ecosystem": eco, "package_type": pkg_type}
            for eco, pkg_type in shared_ecos
        ],
        "left_only_ecosystems": [
            {"ecosystem": eco, "package_type": pkg_type}
            for eco, pkg_type in sorted(left_ecos - right_ecos)
        ],
        "right_only_ecosystems": [
            {"ecosystem": eco, "package_type": pkg_type}
            for eco, pkg_type in sorted(right_ecos - left_ecos)
        ],
        "shared_targets": [
            {"os": os_name, "arch": arch}
            for os_name, arch in sorted(left_targets & right_targets)
        ],
        "left_only_targets": [
            {"os": os_name, "arch": arch}
            for os_name, arch in sorted(left_targets - right_targets)
        ],
        "right_only_targets": [
            {"os": os_name, "arch": arch}
            for os_name, arch in sorted(right_targets - left_targets)
        ],
        "ecosystem_version_comparisons": ecosystem_comparisons,
    }


def _normalize_features(detail: Mapping[str, Any]) -> dict[str, dict[str, Any]]:
    raw = detail.get("features")
    if raw is None:
        raw = detail.get("release", {}).get("features")
    if raw is None:
        return {}
    entries: list[tuple[str, Mapping[str, Any]]] = []
    if isinstance(raw, Mapping):
        for name, item in raw.items():
            if not isinstance(name, str) or not name or not isinstance(item, Mapping):
                raise SoftwareCompareModelError("features map entries must be objects")
            entries.append((name, item))
    elif isinstance(raw, list):
        for item in raw:
            if not isinstance(item, Mapping) or not isinstance(item.get("name"), str) or not item["name"]:
                raise SoftwareCompareModelError("feature list entries must carry name")
            entries.append((item["name"], item))
    else:
        raise SoftwareCompareModelError("features must be a mapping or list")

    normalized: dict[str, dict[str, Any]] = {}
    for name, item in entries:
        if name in normalized:
            raise SoftwareCompareModelError(f"duplicate feature {name!r}")
        status = item.get("status", "unknown")
        if status not in FEATURE_STATUSES:
            raise SoftwareCompareModelError(f"invalid feature status {status!r}")
        value = item.get("value")
        evidence_raw = item.get("evidence")
        if status == "verified":
            if value is None:
                raise SoftwareCompareModelError(
                    f"verified feature {name!r} must have a non-null value"
                )
            edges = _edges(evidence_raw)
            if not all(edge["rights_verified"] for edge in edges):
                raise SoftwareCompareModelError(
                    f"verified feature {name!r} requires verified evidence rights"
                )
        elif status == "unknown":
            if value is not None:
                raise SoftwareCompareModelError(
                    f"unknown feature {name!r} must have value null"
                )
            edges = _edges(evidence_raw) if evidence_raw else []
        else:
            edges = _edges(evidence_raw) if evidence_raw else []
        normalized[name] = {
            "name": name,
            "present": True,
            "value": value,
            "status": status,
            "evidence": edges,
        }
    return normalized


def compare_features(
    left_detail: Mapping[str, Any], right_detail: Mapping[str, Any]
) -> dict[str, Any]:
    """Compare feature records without inferring missing or unknown values."""
    left_map = _normalize_features(left_detail)
    right_map = _normalize_features(right_detail)
    names = sorted(set(left_map) | set(right_map))
    rows: list[dict[str, Any]] = []
    unknown_features: list[str] = []
    counts = Counter()

    for name in names:
        left_entry = left_map.get(
            name,
            {
                "name": name,
                "present": False,
                "value": None,
                "status": "unknown",
                "evidence": [],
            },
        )
        right_entry = right_map.get(
            name,
            {
                "name": name,
                "present": False,
                "value": None,
                "status": "unknown",
                "evidence": [],
            },
        )
        l_status = left_entry["status"]
        r_status = right_entry["status"]
        if (
            not left_entry["present"]
            or not right_entry["present"]
            or l_status == "unknown"
            or r_status == "unknown"
        ):
            outcome = "unknown"
            unknown_features.append(name)
        elif l_status == "verified" and r_status == "verified":
            outcome = (
                "same"
                if left_entry["value"] == right_entry["value"]
                else "different"
            )
        else:
            outcome = "unverified"
        counts[outcome] += 1
        rows.append(
            {
                "name": name,
                "left": left_entry,
                "right": right_entry,
                "outcome": outcome,
            }
        )

    total = len(rows)
    if total == 0 or (counts["unknown"] == total):
        state = "unknown"
    elif counts["unknown"] > 0 or counts["unverified"] > 0:
        state = "partial" if (counts["same"] + counts["different"]) > 0 else "unverified"
    else:
        state = "verified"

    if total == 0:
        caveat = "No feature metadata was recorded; feature differences are unknown."
    elif unknown_features:
        caveat = (
            "One or more features are unknown or absent on one release and were "
            "not inferred."
        )
    elif counts["unverified"] > 0:
        caveat = "One or more features rely on unverified or conflicting claims."
    else:
        caveat = None

    return {
        "rows": rows,
        "summary": {
            "state": state,
            "total_features": total,
            "same": counts["same"],
            "different": counts["different"],
            "unverified": counts["unverified"],
            "unknown": counts["unknown"],
            "unknown_features": unknown_features,
            "caveat": caveat,
        },
    }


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
        raise SoftwareCompareModelError("license flags disagree with the claim")
    expression = claim.get("spdx_expression")
    if unknown and expression not in (None, "NOASSERTION"):
        raise SoftwareCompareModelError(
            "an unknown license must not carry an expression"
        )
    if not unknown and (not isinstance(expression, str) or not expression):
        raise SoftwareCompareModelError("a resolved license needs an SPDX expression")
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


def _summarize_licenses(detail: Mapping[str, Any]) -> dict[str, Any]:
    claims = [_license_view(claim) for claim in detail.get("license_claims", [])]
    unknown = (not claims) or any(claim["flags"]["license_unknown"] for claim in claims)
    incompatible = any(claim["flags"]["license_incompatible"] for claim in claims)
    if not claims:
        state = "unknown"
    elif incompatible:
        state = "incompatible"
    elif unknown:
        state = "unknown"
    else:
        state = "resolved"
    raw_summary = detail.get("license_summary") or {}
    current_id = raw_summary.get("current_claim_id")
    current_claim = next((c for c in claims if c["id"] == current_id), None)
    if current_claim is None:
        current_claims = [c for c in claims if c["current"]]
        current_claim = current_claims[0] if len(current_claims) == 1 else None
    return {
        "claims": claims,
        "summary": {
            "state": state,
            "current_claim_id": current_id,
            "current_spdx": current_claim["spdx_expression"] if current_claim else None,
            "ambiguous": raw_summary.get("ambiguous") is True,
            "unknown": unknown,
            "incompatible": incompatible,
            "counts": "catalog_only",
            "caveat": None
            if claims
            else "No license claim was recorded; the license is unknown.",
        },
    }


def compare_licenses(
    left_detail: Mapping[str, Any], right_detail: Mapping[str, Any]
) -> dict[str, Any]:
    """Compare license claims while keeping unknown and incompatible states explicit."""
    left_lic = _summarize_licenses(left_detail)
    right_lic = _summarize_licenses(right_detail)
    l_sum = left_lic["summary"]
    r_sum = right_lic["summary"]

    any_incompatible = l_sum["incompatible"] or r_sum["incompatible"]
    any_unknown = l_sum["unknown"] or r_sum["unknown"]
    l_spdx = l_sum["current_spdx"]
    r_spdx = r_sum["current_spdx"]

    if any_incompatible:
        outcome = "incompatible"
        caveat = "At least one release carries conflicting or redistribution-blocked license metadata."
    elif any_unknown:
        outcome = "unknown"
        caveat = "At least one release has an unresolved, NOASSERTION or missing license claim."
    elif l_spdx == r_spdx and isinstance(l_spdx, str) and l_spdx:
        outcome = "matched"
        caveat = None
    elif isinstance(l_spdx, str) and isinstance(r_spdx, str):
        outcome = "changed"
        caveat = None
    else:
        outcome = "unknown"
        caveat = "Current license expression could not be resolved for both releases."

    return {
        "left": left_lic,
        "right": right_lic,
        "outcome": outcome,
        "license_unknown": any_unknown,
        "license_incompatible": any_incompatible,
        "caveat": caveat,
    }


def _collect_evidence_stats(
    release_edges: list[dict[str, Any]],
    packages: list[dict[str, Any]],
    claims: list[dict[str, Any]],
    feature_entries: list[dict[str, Any]],
) -> dict[str, Any]:
    all_edges: list[dict[str, Any]] = list(release_edges)
    for pkg in packages:
        all_edges.extend(pkg["evidence"])
    for claim in claims:
        all_edges.extend(claim["evidence"])
    for feat in feature_entries:
        all_edges.extend(feat["evidence"])
    verified = sum(1 for edge in all_edges if edge["rights_verified"])
    unverified = len(all_edges) - verified
    return {
        "release_evidence": release_edges,
        "total_edges": len(all_edges),
        "verified_edges": verified,
        "unverified_edges": unverified,
        "all_verified": unverified == 0 and verified > 0,
    }


def _release_side_summary(
    detail: Mapping[str, Any], release_edges: list[dict[str, Any]]
) -> dict[str, Any]:
    release = detail["release"]
    handle = routes.release_handle(release["id"])
    return {
        "id": release["id"],
        "handle": handle,
        "path": f"/catalog/software/releases/{handle}",
        "product_id": release.get("product_id"),
        "edition_id": release.get("edition_id"),
        "product": detail.get("product") or release.get("product") or {},
        "version": {
            "raw": release.get("version_raw"),
            "scheme": release.get("version_scheme"),
            "state": release.get("version_state"),
            "coerced": False,
        },
        "effective_from": release.get("effective_from"),
        "release_date_status": _release_date_status(release.get("effective_from")),
        "evidence": release_edges,
    }


def build_release_comparison(
    left_detail: Mapping[str, Any],
    right_detail: Mapping[str, Any],
    *,
    platform: str | None = None,
    package_type: str | None = None,
) -> dict[str, Any]:
    """Compare two E13-10 release documents on evidence, version, track and platform."""
    if not isinstance(left_detail, Mapping) or "release" not in left_detail:
        raise SoftwareCompareModelError("left_detail must contain 'release'")
    if not isinstance(right_detail, Mapping) or "release" not in right_detail:
        raise SoftwareCompareModelError("right_detail must contain 'release'")
    if platform is not None and platform not in routes.PLATFORM_VALUES:
        raise SoftwareCompareModelError(f"unsupported platform {platform!r}")
    if package_type is not None and package_type not in routes.PACKAGE_TYPES:
        raise SoftwareCompareModelError(f"unsupported package_type {package_type!r}")

    catalog_api.assert_no_unit_data(dict(left_detail))
    catalog_api.assert_no_unit_data(dict(right_detail))

    left_release = left_detail["release"]
    right_release = right_detail["release"]
    left_handle = routes.release_handle(left_release["id"])
    right_handle = routes.release_handle(right_release["id"])

    left_edges = _edges(left_release.get("evidence"))
    right_edges = _edges(right_release.get("evidence"))

    version_comparison = compare_native_versions(left_release, right_release)
    track_comparison = compare_tracks(left_detail, right_detail)
    left_side_pkgs = _side_packages(
        left_detail, platform=platform, package_type=package_type
    )
    right_side_pkgs = _side_packages(
        right_detail, platform=platform, package_type=package_type
    )
    platform_comparison = _compare_package_surfaces(
        left_side_pkgs,
        right_side_pkgs,
        platform=platform,
        package_type=package_type,
    )
    feature_comparison = compare_features(left_detail, right_detail)
    license_comparison = compare_licenses(left_detail, right_detail)

    left_ev_stats = _collect_evidence_stats(
        left_edges,
        left_side_pkgs["packages"],
        license_comparison["left"]["claims"],
        [row["left"] for row in feature_comparison["rows"]],
    )
    right_ev_stats = _collect_evidence_stats(
        right_edges,
        right_side_pkgs["packages"],
        license_comparison["right"]["claims"],
        [row["right"] for row in feature_comparison["rows"]],
    )
    total_verified = left_ev_stats["verified_edges"] + right_ev_stats["verified_edges"]
    total_unverified = (
        left_ev_stats["unverified_edges"] + right_ev_stats["unverified_edges"]
    )
    if total_unverified == 0 and total_verified > 0:
        ev_status = "verified"
        ev_caveat = None
    elif total_verified == 0:
        ev_status = "unverified"
        ev_caveat = "No evidence edge carries verified rights ('cleared' or 'synthetic')."
    else:
        ev_status = "partial"
        ev_caveat = "Some evidence edges have unverified rights ('unknown')."

    incomparable_reasons: list[str] = []
    if not version_comparison["comparable"]:
        incomparable_reasons.append(str(version_comparison["reason"]))
    if track_comparison["cross_track"]:
        incomparable_reasons.append(str(track_comparison["track_status"]))
    if feature_comparison["summary"]["unknown"] > 0 or feature_comparison["summary"]["total_features"] == 0:
        incomparable_reasons.append("unknown_features")
    if license_comparison["license_unknown"]:
        incomparable_reasons.append("unknown_license")
    if license_comparison["license_incompatible"]:
        incomparable_reasons.append("incompatible_license")

    card = {
        "card_kind": "software_release_comparison",
        "collection": "software_catalog",
        "unit_data": "excluded",
        "counts": "catalog_only",
        "path": f"{routes.PAIR_PREFIX}{left_handle}/{right_handle}",
        "same_release_id": left_release["id"] == right_release["id"],
        "left": _release_side_summary(left_detail, left_edges),
        "right": _release_side_summary(right_detail, right_edges),
        "version_comparison": version_comparison,
        "track_comparison": track_comparison,
        "platform_comparison": platform_comparison,
        "feature_comparison": feature_comparison,
        "license_comparison": license_comparison,
        "evidence_comparison": {
            "status": ev_status,
            "all_verified": ev_status == "verified",
            "left": left_ev_stats,
            "right": right_ev_stats,
            "caveat": ev_caveat,
        },
        "incomparable_reasons": incomparable_reasons,
        "a11y": {
            "page_heading": dict(PAGE_HEADING),
            "region": {"role": "region", "aria_labelledby": "compare-summary-heading"},
            "heading": {
                "level": SECTION_HEADING_LEVEL,
                "id": "compare-summary-heading",
                "text": "Release comparison summary",
            },
            "comparison_table": {
                "role": "table",
                "row_count": 5 + len(feature_comparison["rows"]),
            },
            "feature_list": {
                "role": "list",
                "item_role": "listitem",
                "item_count": len(feature_comparison["rows"]),
            },
            "tab_order": [
                left_handle,
                right_handle,
                *[row["name"] for row in feature_comparison["rows"]],
            ],
        },
    }
    assert_compare_safe(card)
    return card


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


def assert_compare_safe(payload: Any) -> None:
    """Fail closed on unit data, private keys or installation counts."""
    catalog_api.assert_no_unit_data(payload)
    leaked = shell_security.find_private_keys(payload)
    if leaked:
        raise shell_security.ShellSecurityError(
            "private_key_in_card", f"comparison contains private keys {leaked}"
        )
    counts = set(_walk_keys(payload)) & FORBIDDEN_COUNT_KEYS
    if counts:
        raise shell_security.ShellSecurityError(
            "installation_count_exposed", f"comparison contains {sorted(counts)}"
        )
    for text in _walk_strings(payload):
        if text.startswith("pkg:"):
            continue
        if shell_security.private_value_kind(text) is not None:
            raise shell_security.ShellSecurityError(
                "private_value_in_card",
                "comparison contains a private identifier value",
            )


def software_compare_state(
    *,
    http_status: int | None = None,
    document: Mapping[str, Any] | None = None,
    elapsed_ms: int = 0,
) -> dict[str, Any]:
    """Map a loading timer or an E13-10 response to the shell boundary state."""
    if http_status is None:
        status = STATUS_LOADING if elapsed_ms < SLOW_THRESHOLD_MS else STATUS_SLOW
        message = (
            "Loading software release comparison."
            if status == STATUS_LOADING
            else "Still loading software release comparison."
        )
        return _state(status, message, aria_busy=True)
    if not isinstance(http_status, int) or isinstance(http_status, bool):
        raise SoftwareCompareModelError("http_status must be an integer")
    if http_status == 200:
        if isinstance(document, Mapping) and document.get("selection") == "empty":
            return _state(STATUS_EMPTY, "Select two releases to compare.")
        items = document.get("items") if isinstance(document, Mapping) else None
        if isinstance(items, list) and not items:
            return _state(STATUS_EMPTY, "No release records to compare.")
        return _state(STATUS_READY, "Software release comparison loaded.")
    code = document.get("code") if isinstance(document, Mapping) else None
    spec = ERROR_CATALOG.get(code) if isinstance(code, str) else None
    message = (
        spec.default_message
        if spec
        else "The software comparison request failed safely."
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
        raise SoftwareCompareModelError(f"unknown status {status!r}")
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
    """The compare accessibility contract, built on the E15-01 shell values."""
    return {
        "page_heading": dict(PAGE_HEADING),
        "landmarks": [dict(landmark) for landmark in shell_a11y.LANDMARKS],
        "skip_link": dict(shell_a11y.SKIP_LINK),
        "live_regions": [dict(region) for region in shell_a11y.LIVE_REGIONS],
        "section_heading_level": SECTION_HEADING_LEVEL,
        "detail_heading_level": DETAIL_HEADING_LEVEL,
        "list_semantics": {"role": "list", "item_role": "listitem"},
        "table_semantics": {"role": "table"},
        "keyboard": list(shell_a11y.KEYBOARD),
        "target_size_px": shell_a11y.TARGET_SIZE_PX,
        "breakpoints_px": dict(shell_a11y.BREAKPOINTS_PX),
        "non_color_only": True,
        "wcag_criteria": list(shell_a11y.WCAG_CRITERIA),
    }


def load_fixture(path: str | Path) -> dict[str, Any]:
    """Read and validate the synthetic software compare fixture."""
    source = Path(path)
    try:
        document = json.loads(source.read_text(encoding="utf-8"))
    except OSError as exc:
        raise SoftwareCompareModelError(f"{source}: cannot read fixture: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise SoftwareCompareModelError(f"{source}: invalid JSON: {exc}") from exc
    if not isinstance(document, dict) or document.get("synthetic") is not True:
        raise SoftwareCompareModelError("fixture must be a synthetic object")
    if set(document) != FIXTURE_FIELDS:
        raise SoftwareCompareModelError(
            f"fixture must have exactly {sorted(FIXTURE_FIELDS)}"
        )
    if not str(document["api_fixture"]).startswith("services/api/catalog/software/"):
        raise SoftwareCompareModelError("api_fixture must reference the E13-10 fixture")
    for group in FIXTURE_GROUPS:
        cases = document[group]
        if not isinstance(cases, list) or not cases:
            raise SoftwareCompareModelError(f"{group} must be a non-empty list")
        ids = [case.get("id") for case in cases]
        if len(set(ids)) != len(ids) or not all(
            isinstance(value, str) for value in ids
        ):
            raise SoftwareCompareModelError(f"{group} case ids must be unique strings")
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
