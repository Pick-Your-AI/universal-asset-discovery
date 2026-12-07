"""View model for device-scoped observed installations and visibility limits.

Stdlib only (Python 3.12+). Builds the tenant- and device-scoped observed
installations view from a recorded payload:

- access is evaluated first (membership, active tenant, ``tenant:read`` scope,
  and opaque ``dev_`` selection handle); denied views render zero stale
  installations, zero profile facts and zero device/tenant identifiers;
- installation state (``observed``, ``removed``, ``unknown``) is strictly
  derived from recorded sightings and uninstall events, never guessed;
- partial visibility (limited work profile, partial snapshot, stale/denied
  source, or observation permission loss) is explicitly marked at device,
  profile and installation level, and absence under partial visibility or
  permission loss stays ``unknown`` with ``removal_implied=False``;
- source conflicts (presence disagreement or concurrent version disagreement)
  are preserved with all attributed source claims and never coerced;
- ``removed`` appears only with explicit uninstall evidence or complete-coverage
  absence on a complete-visibility profile with granted/ok source;
- synthetic package upgrades preserve ``previous`` versions and never imply
  removal;
- unit-private identifiers never reach the rendered document or live-region
  announcements, and capabilities are passive-only (read-only, no actions).
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
import json
from pathlib import Path
import re
from typing import Any

from services.api.architecture.contracts import ERROR_CATALOG

from apps.dashboard.architecture.shell import dashboard_a11y as shell_a11y
from apps.dashboard.architecture.shell import dashboard_security as shell_security
from apps.dashboard.home.overview import overview_coverage as coverage
from apps.dashboard.installations.list import (
    e15_wp09_render_device_scoped_observed_installations_and_access as access,
)

PAGE_TITLE = "Observed installations"
PAGE_HEADING_ID = "installations-list-heading"
MAIN_LANDMARK = "main-content"
TENANT_PLANE = "private_user_device"

STALE_AFTER_SECONDS = 7 * 24 * 3600
SLOW_THRESHOLD_MS = 1500
DEFAULT_PAGE_SIZE = 50
MAX_SOURCES = 10
MAX_PROFILES = 20
MAX_INSTALLATIONS = 500
MAX_SIGHTINGS_PER_INSTALLATION = 100

STATES = ("observed", "removed", "unknown")
PROFILE_KINDS = ("user", "work", "system")
PROFILE_VISIBILITIES = ("complete", "partial", "denied", "unknown")
SOURCE_STATUSES = ("ok", "partial", "denied", "error", "loading", "unsupported")
PERMISSION_STATES = ("granted", "limited", "revoked", "denied", "unknown")
SIGHTING_KINDS = ("snapshot", "uninstall")
SNAPSHOT_COVERAGES = ("complete", "partial")
CATALOG_MATCH_STATUSES = ("matched", "unverified", "unmatched")

UNCERTAINTY_PARTIAL_SNAPSHOT = "partial_snapshot_absence"
UNCERTAINTY_PARTIAL_PRESENT = "partial_snapshot"
UNCERTAINTY_PERMISSION_DENIED = "permission_denied"
UNCERTAINTY_PERMISSION_LOST = "observation_permission_lost"
UNCERTAINTY_LIMITED_WORK_PROFILE = "limited_work_profile"
UNCERTAINTY_STALE = "stale_observation"
UNCERTAINTY_STALE_REMOVAL = "stale_removal"
UNCERTAINTY_CONFLICT_PRESENCE = "conflicting_evidence"
UNCERTAINTY_CONFLICT_VERSION = "conflicting_version"
UNCERTAINTY_NEVER_OBSERVED = "never_observed"
UNCERTAINTY_EXPLICIT_UNINSTALL = "explicit_uninstall"

_UUID = re.compile(r"^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$")
_TIMESTAMP = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$")

PAYLOAD_REQUIRED_FIELDS = frozenset(
    {"membership", "device", "sources", "profiles", "installations"}
)
PAYLOAD_OPTIONAL_FIELDS = frozenset({"request_state"})
DEVICE_FIELDS = frozenset(
    {"selection_key", "tenant_id", "device_id", "display_name", "platform"}
)
SOURCE_REQUIRED_FIELDS = frozenset(
    {"status", "refreshed_at", "expected", "permission_state"}
)
SOURCE_OPTIONAL_FIELDS = frozenset({"reason"})
PROFILE_REQUIRED_FIELDS = frozenset(
    {"profile_kind", "profile_id", "label", "visibility"}
)
PROFILE_OPTIONAL_FIELDS = frozenset({"visibility_limit"})
INSTALLATION_REQUIRED_FIELDS = frozenset(
    {
        "installation_id",
        "tenant_id",
        "device_id",
        "profile_kind",
        "profile_id",
        "software",
        "sightings",
    }
)
INSTALLATION_OPTIONAL_FIELDS = frozenset({"catalog_match"})
SOFTWARE_FIELDS = frozenset(
    {"name", "publisher", "bundle_id", "purl", "package_manager"}
)
CATALOG_MATCH_FIELDS = frozenset({"status", "catalog_id", "match_confidence"})
SIGHTING_FIELDS = frozenset(
    {
        "kind",
        "at",
        "source",
        "source_namespace",
        "collector_version",
        "snapshot_id",
        "coverage",
        "present",
        "version",
        "reason",
    }
)
REQUEST_STATE_REQUIRED_FIELDS = frozenset({"status"})
REQUEST_STATE_OPTIONAL_FIELDS = frozenset({"elapsed_ms", "error_code"})

STATE_RULES = (
    (
        "observed",
        "Present snapshot (newest sighting has present=true)",
        "no",
        "Yes; keeps version.previous on upgrades and flags version_conflict if concurrent sources disagree",
    ),
    (
        "removed",
        "Explicit uninstall event >= last observed, OR complete-coverage absent snapshot on complete profile with granted/ok source",
        "yes",
        "Requires explicit removal evidence; never inferred from partial snapshots or permission loss",
    ),
    (
        "unknown",
        "Absent under partial visibility / limited work profile / permission loss, never observed, or source presence conflict",
        "no",
        "Preserves last_observed_at and records uncertainty reasons; removed_at remains null",
    ),
)

DELETE = "__delete__"


class InstallationsListModelError(access.InstallationsListContractError):
    """Raised when an installations list payload or fixture violates the contract."""


@dataclass(frozen=True)
class Sighting:
    """One recorded snapshot or explicit uninstall event from a single source."""

    kind: str
    at: str
    source: str
    source_namespace: str | None
    collector_version: str | None
    snapshot_id: str | None
    coverage: str | None
    present: bool | None
    version: str | None
    reason: str | None


@dataclass(frozen=True)
class ProfileDecl:
    """One declared profile and its visibility limit on the device."""

    profile_kind: str
    profile_id: str
    label: str
    visibility: str
    visibility_limit: str | None


@dataclass(frozen=True)
class InstallationInput:
    """One validated device-scoped installation record from user_data."""

    installation_id: str
    tenant_id: str
    device_id: str
    profile_kind: str
    profile_id: str
    software_name: str
    software_publisher: str | None
    software_bundle_id: str | None
    software_purl: str | None
    package_manager: str | None
    catalog_status: str
    catalog_id: str | None
    match_confidence: float | None
    sightings: tuple[Sighting, ...]


def _mapping(value: Any, where: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise InstallationsListModelError(f"{where} must be an object")
    return value


def _check_keys(
    value: Mapping[str, Any],
    required: frozenset[str],
    optional: frozenset[str],
    where: str,
) -> None:
    keys = set(value)
    missing = required - keys
    if missing:
        raise InstallationsListModelError(f"{where} is missing {sorted(missing)}")
    unknown = keys - required - optional
    if unknown:
        raise InstallationsListModelError(
            f"{where} has unknown fields: {sorted(unknown)}"
        )


def _uuid(value: Any, where: str) -> str:
    if not isinstance(value, str) or not _UUID.fullmatch(value):
        raise InstallationsListModelError(f"{where} must be a lowercase UUID")
    return value


def _non_empty_str(value: Any, where: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise InstallationsListModelError(f"{where} must be a non-empty string")
    return value


def _optional_str(value: Any, where: str) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str) or not value.strip():
        raise InstallationsListModelError(
            f"{where} must be null or a non-empty string"
        )
    return value


def _epoch(timestamp: str) -> int:
    if not isinstance(timestamp, str) or not _TIMESTAMP.fullmatch(timestamp):
        raise InstallationsListModelError(
            f"invalid ISO-8601 UTC timestamp {timestamp!r}"
        )
    parsed = coverage.parse_timestamp(timestamp)
    assert parsed is not None
    return parsed


def _parse_sources(
    raw_sources: Any, *, now: int, stale_after_seconds: int
) -> tuple[dict[str, dict[str, Any]], list[dict[str, Any]]]:
    sources_map = _mapping(raw_sources, "sources")
    if not sources_map or len(sources_map) > MAX_SOURCES:
        raise InstallationsListModelError(
            f"sources must have 1..{MAX_SOURCES} entries"
        )
    parsed_by_name: dict[str, dict[str, Any]] = {}
    summaries: list[dict[str, Any]] = []
    for name in sorted(sources_map):
        where = f"sources.{name}"
        rec = _mapping(sources_map[name], where)
        _check_keys(rec, SOURCE_REQUIRED_FIELDS, SOURCE_OPTIONAL_FIELDS, where)
        status = rec["status"]
        if status not in SOURCE_STATUSES:
            raise InstallationsListModelError(f"{where}.status is unsupported")
        expected = rec["expected"]
        if not isinstance(expected, bool):
            raise InstallationsListModelError(f"{where}.expected must be a boolean")
        perm = rec["permission_state"]
        if perm not in PERMISSION_STATES:
            raise InstallationsListModelError(
                f"{where}.permission_state is unsupported"
            )
        reason = _optional_str(rec.get("reason"), f"{where}.reason")
        refreshed_at = rec["refreshed_at"]
        age: int | None = None
        if refreshed_at is not None:
            stamp = _epoch(refreshed_at)
            raw_age = now - stamp
            if raw_age < -coverage.MAX_CLOCK_SKEW_SECONDS:
                raise InstallationsListModelError(
                    f"{where}.refreshed_at is in the future"
                )
            age = max(0, raw_age)
            freshness = "stale" if age > stale_after_seconds else "fresh"
        else:
            freshness = "unknown"

        permission_lost = perm in {"revoked", "denied"} or status == "denied"
        caveat: str | None = None
        if permission_lost:
            caveat = (
                f"Observation permission for {name} was lost or denied; "
                "missing software cannot be interpreted as removed."
            )
        elif status == "partial" or perm == "limited":
            caveat = f"The {name} source reported partial coverage."
        elif status == "error":
            caveat = f"The {name} source failed; its observations are unavailable."
        elif status == "loading":
            caveat = f"The {name} source is still loading."
        elif status == "unsupported":
            caveat = f"The {name} source does not support this platform."

        summary = {
            "source": name,
            "status": status,
            "expected": expected,
            "permission_state": perm,
            "permission_lost": permission_lost,
            "refreshed_at": refreshed_at,
            "freshness": freshness,
            "age_seconds": age,
            "reason": reason,
            "caveat": caveat,
        }
        parsed_by_name[name] = summary
        summaries.append(summary)
    return parsed_by_name, summaries


def _parse_profiles(raw_profiles: Any) -> dict[tuple[str, str], ProfileDecl]:
    if not isinstance(raw_profiles, list) or not raw_profiles:
        raise InstallationsListModelError("profiles must be a non-empty list")
    if len(raw_profiles) > MAX_PROFILES:
        raise InstallationsListModelError(
            f"profiles exceeds maximum of {MAX_PROFILES}"
        )
    declared: dict[tuple[str, str], ProfileDecl] = {}
    for idx, raw in enumerate(raw_profiles):
        where = f"profiles[{idx}]"
        obj = _mapping(raw, where)
        _check_keys(obj, PROFILE_REQUIRED_FIELDS, PROFILE_OPTIONAL_FIELDS, where)
        kind = obj["profile_kind"]
        if kind not in PROFILE_KINDS:
            raise InstallationsListModelError(f"{where}.profile_kind is unsupported")
        profile_id = _non_empty_str(obj["profile_id"], f"{where}.profile_id")
        label = _non_empty_str(obj["label"], f"{where}.label")
        visibility = obj["visibility"]
        if visibility not in PROFILE_VISIBILITIES:
            raise InstallationsListModelError(f"{where}.visibility is unsupported")
        limit = _optional_str(obj.get("visibility_limit"), f"{where}.visibility_limit")
        if visibility == "complete" and limit is not None:
            raise InstallationsListModelError(
                f"{where}: a complete profile cannot carry a visibility_limit"
            )
        key = (kind, profile_id)
        if key in declared:
            raise InstallationsListModelError(f"duplicate profile declaration {key}")
        declared[key] = ProfileDecl(kind, profile_id, label, visibility, limit)
    return declared


def _parse_sighting(
    raw: Any, sources: Mapping[str, Mapping[str, Any]], where: str
) -> Sighting:
    obj = _mapping(raw, where)
    _check_keys(obj, SIGHTING_FIELDS, frozenset(), where)
    kind = obj["kind"]
    if kind not in SIGHTING_KINDS:
        raise InstallationsListModelError(f"{where}.kind is unsupported")
    at = obj["at"]
    _epoch(at)
    source = _non_empty_str(obj["source"], f"{where}.source")
    if source not in sources:
        raise InstallationsListModelError(
            f"{where}.source {source!r} is not a declared source"
        )
    namespace = _optional_str(obj["source_namespace"], f"{where}.source_namespace")
    collector_version = _optional_str(
        obj["collector_version"], f"{where}.collector_version"
    )
    reason = _optional_str(obj["reason"], f"{where}.reason")
    if kind == "uninstall":
        for field in ("snapshot_id", "coverage", "present", "version"):
            if obj[field] is not None:
                raise InstallationsListModelError(
                    f"{where}: uninstall {field} must be null"
                )
        return Sighting(
            kind=kind,
            at=at,
            source=source,
            source_namespace=namespace,
            collector_version=collector_version,
            snapshot_id=None,
            coverage=None,
            present=None,
            version=None,
            reason=reason,
        )

    snapshot_id = _uuid(obj["snapshot_id"], f"{where}.snapshot_id")
    cov = obj["coverage"]
    if cov not in SNAPSHOT_COVERAGES:
        raise InstallationsListModelError(f"{where}.coverage is unsupported")
    present = obj["present"]
    if not isinstance(present, bool):
        raise InstallationsListModelError(f"{where}.present must be a boolean")
    version = obj["version"]
    if present:
        version = _non_empty_str(version, f"{where}.version")
    elif version is not None:
        raise InstallationsListModelError(
            f"{where}: an absent snapshot must have a null version"
        )
    if cov == "complete" and reason is not None:
        raise InstallationsListModelError(
            f"{where}: a complete snapshot cannot carry a limitation reason"
        )
    return Sighting(
        kind=kind,
        at=at,
        source=source,
        source_namespace=namespace,
        collector_version=collector_version,
        snapshot_id=snapshot_id,
        coverage=cov,
        present=present,
        version=version,
        reason=reason,
    )


def _identity_key(rec: InstallationInput) -> tuple[str, str, str, str, str]:
    software = rec.software_bundle_id or rec.software_purl or rec.software_name
    return (
        rec.tenant_id,
        rec.device_id,
        rec.profile_kind,
        rec.profile_id,
        software,
    )


def _parse_installations(
    raw_installations: Any,
    *,
    sources: Mapping[str, Mapping[str, Any]],
    profiles: Mapping[tuple[str, str], ProfileDecl],
    current_tenant_id: str,
    device_id: str,
) -> list[InstallationInput]:
    if not isinstance(raw_installations, list):
        raise InstallationsListModelError("installations must be a list")
    if len(raw_installations) > MAX_INSTALLATIONS:
        raise InstallationsListModelError(
            f"installations exceeds maximum of {MAX_INSTALLATIONS}"
        )
    seen_ids: set[str] = set()
    seen_identities: set[tuple[str, str, str, str, str]] = set()
    records: list[InstallationInput] = []

    for idx, raw in enumerate(raw_installations):
        where = f"installations[{idx}]"
        obj = _mapping(raw, where)
        _check_keys(
            obj,
            INSTALLATION_REQUIRED_FIELDS,
            INSTALLATION_OPTIONAL_FIELDS,
            where,
        )
        inst_id = _uuid(obj["installation_id"], f"{where}.installation_id")
        tenant_id = _uuid(obj["tenant_id"], f"{where}.tenant_id")
        inst_device_id = _uuid(obj["device_id"], f"{where}.device_id")

        if tenant_id != current_tenant_id:
            raise access.InstallationsListSecurityError(
                "cross_tenant_record",
                "installation record belongs to another tenant",
            )
        if inst_device_id != device_id:
            raise access.InstallationsListSecurityError(
                "cross_device_record",
                "installation record belongs to another device",
            )

        profile_kind = obj["profile_kind"]
        if profile_kind not in PROFILE_KINDS:
            raise InstallationsListModelError(f"{where}.profile_kind is unsupported")
        profile_id = _non_empty_str(obj["profile_id"], f"{where}.profile_id")
        if (profile_kind, profile_id) not in profiles:
            raise InstallationsListModelError(
                f"{where}: profile {(profile_kind, profile_id)!r} is not declared"
            )

        sw = _mapping(obj["software"], f"{where}.software")
        _check_keys(sw, SOFTWARE_FIELDS, frozenset(), f"{where}.software")
        sw_name = _non_empty_str(sw["name"], f"{where}.software.name")
        sw_publisher = _optional_str(sw["publisher"], f"{where}.software.publisher")
        sw_bundle = _optional_str(sw["bundle_id"], f"{where}.software.bundle_id")
        sw_purl = _optional_str(sw["purl"], f"{where}.software.purl")
        sw_pm = _optional_str(
            sw["package_manager"], f"{where}.software.package_manager"
        )

        cat_raw = obj.get("catalog_match")
        if cat_raw is None:
            cat_status = "unmatched"
            cat_id: str | None = None
            match_conf: float | None = None
        else:
            cat = _mapping(cat_raw, f"{where}.catalog_match")
            _check_keys(cat, CATALOG_MATCH_FIELDS, frozenset(), f"{where}.catalog_match")
            cat_status = cat["status"]
            if cat_status not in CATALOG_MATCH_STATUSES:
                raise InstallationsListModelError(
                    f"{where}.catalog_match.status is unsupported"
                )
            cat_id = _optional_str(
                cat["catalog_id"], f"{where}.catalog_match.catalog_id"
            )
            conf = cat["match_confidence"]
            if conf is not None:
                if isinstance(conf, bool) or not isinstance(conf, (int, float)):
                    raise InstallationsListModelError(
                        f"{where}.catalog_match.match_confidence must be a number or null"
                    )
                if not 0.0 <= float(conf) <= 1.0:
                    raise InstallationsListModelError(
                        f"{where}.catalog_match.match_confidence must be in 0..1"
                    )
                match_conf = float(conf)
            else:
                match_conf = None
            if cat_status == "matched" and cat_id is None:
                raise InstallationsListModelError(
                    f"{where}.catalog_match: matched status requires catalog_id"
                )
            if cat_status == "unmatched" and (cat_id is not None or match_conf is not None):
                raise InstallationsListModelError(
                    f"{where}.catalog_match: unmatched status cannot carry catalog_id or confidence"
                )

        raw_sightings = obj["sightings"]
        if (
            not isinstance(raw_sightings, list)
            or not raw_sightings
            or len(raw_sightings) > MAX_SIGHTINGS_PER_INSTALLATION
        ):
            raise InstallationsListModelError(
                f"{where}.sightings must have 1..{MAX_SIGHTINGS_PER_INSTALLATION} entries"
            )
        sightings = tuple(
            _parse_sighting(item, sources, f"{where}.sightings[{s_idx}]")
            for s_idx, item in enumerate(raw_sightings)
        )

        if inst_id in seen_ids:
            raise InstallationsListModelError(
                f"duplicate installation_id {inst_id!r}"
            )
        seen_ids.add(inst_id)

        rec = InstallationInput(
            installation_id=inst_id,
            tenant_id=tenant_id,
            device_id=inst_device_id,
            profile_kind=profile_kind,
            profile_id=profile_id,
            software_name=sw_name,
            software_publisher=sw_publisher,
            software_bundle_id=sw_bundle,
            software_purl=sw_purl,
            package_manager=sw_pm,
            catalog_status=cat_status,
            catalog_id=cat_id,
            match_confidence=match_conf,
            sightings=sightings,
        )
        ident = _identity_key(rec)
        if ident in seen_identities:
            raise InstallationsListModelError(
                "duplicate installation identity on device profile"
            )
        seen_identities.add(ident)
        records.append(rec)
    return records


def _dedup_ordered(items: list[str]) -> list[str]:
    seen: set[str] = set()
    ordered: list[str] = []
    for item in items:
        if item and item not in seen:
            seen.add(item)
            ordered.append(item)
    return ordered


def _source_claims(record: InstallationInput) -> list[dict[str, Any]]:
    latest_by_source: dict[str, Sighting] = {}
    for sighting in sorted(record.sightings, key=lambda s: (s.at, s.kind)):
        latest_by_source[sighting.source] = sighting
    claims: list[dict[str, Any]] = []
    for source_name in sorted(latest_by_source):
        sighting = latest_by_source[source_name]
        claims.append(
            {
                "source": source_name,
                "source_namespace": sighting.source_namespace,
                "collector_version": sighting.collector_version,
                "latest_at": sighting.at,
                "coverage": sighting.coverage or "none",
                "present": sighting.present,
                "version": sighting.version,
                "reason": sighting.reason,
            }
        )
    return claims


def _derive_installation(
    record: InstallationInput,
    *,
    profile: ProfileDecl,
    sources: Mapping[str, Mapping[str, Any]],
    now: int,
    stale_after_seconds: int,
) -> dict[str, Any]:
    ordered_sightings = sorted(record.sightings, key=lambda s: (s.at, s.kind))
    snapshots = [s for s in ordered_sightings if s.kind == "snapshot"]
    uninstalls = [s for s in ordered_sightings if s.kind == "uninstall"]
    present_snapshots = [s for s in snapshots if s.present]

    first_observed_at = min((s.at for s in present_snapshots), default=None)
    last_observed_at = max((s.at for s in present_snapshots), default=None)
    latest_snapshot = max(snapshots, key=lambda s: s.at) if snapshots else None
    last_snapshot_at = latest_snapshot.at if latest_snapshot else None
    latest_group = (
        [s for s in snapshots if s.at == latest_snapshot.at]
        if latest_snapshot is not None
        else []
    )
    latest_uninstall = max(uninstalls, key=lambda s: s.at) if uninstalls else None

    # Chronological distinct versions seen while present.
    ordered_versions = _dedup_ordered(
        [s.version for s in present_snapshots if s.version]
    )

    profile_partial = profile.visibility != "complete"
    involved_sources = {s.source for s in ordered_sightings}
    source_limited = any(
        sources[name]["status"] in {"partial", "denied", "error"}
        or sources[name]["permission_state"] in {"limited", "revoked", "denied"}
        for name in involved_sources
    )
    latest_partial_coverage = any(s.coverage == "partial" for s in latest_group)
    partial_visibility = profile_partial or source_limited or latest_partial_coverage

    coverage_label = "none"
    if latest_group:
        coverage_label = (
            "partial"
            if any(s.coverage == "partial" for s in latest_group)
            else "complete"
        )

    def build_result(
        *,
        state: str,
        state_label: str,
        removed_at: str | None,
        removal_implied: bool,
        uncertainty_level: str,
        reasons: list[str],
        has_conflict: bool = False,
        conflict_kind: str | None = None,
        current_version: str | None = None,
        version_conflict: bool = False,
        reported_versions: list[dict[str, Any]] | None = None,
        inst_partial: bool = partial_visibility,
    ) -> dict[str, Any]:
        previous_versions = [
            v for v in ordered_versions if v != current_version
        ] if current_version is not None else (
            list(ordered_versions) if version_conflict else []
        )
        upgraded = current_version is not None and bool(previous_versions)
        if version_conflict:
            version_state = "conflicting"
        elif current_version is not None:
            version_state = "reported"
        else:
            version_state = "unknown"

        return {
            "installation_key": access.opaque_handle("inst", record.installation_id),
            "profile_key": access.opaque_handle(
                "prof", f"{profile.profile_kind}:{profile.profile_id}"
            ),
            "profile_kind": profile.profile_kind,
            "profile_label": profile.label,
            "software": {
                "name": record.software_name,
                "publisher": record.software_publisher,
                "bundle_id": record.software_bundle_id,
                "purl": record.software_purl,
                "package_manager": record.package_manager,
                "catalog_status": record.catalog_status,
                "catalog_id": record.catalog_id,
                "match_confidence": record.match_confidence,
            },
            "state": state,
            "state_label": state_label,
            "partial_visibility": inst_partial,
            "has_source_conflict": has_conflict,
            "conflict_kind": conflict_kind,
            "version": {
                "current": current_version,
                "previous": previous_versions,
                "upgraded": upgraded,
                "conflict": version_conflict,
                "reported": reported_versions or [],
                "version_state": version_state,
            },
            "dates": {
                "first_observed_at": first_observed_at,
                "last_observed_at": last_observed_at,
                "removed_at": removed_at,
                "last_snapshot_at": last_snapshot_at,
            },
            "uncertainty": {
                "level": uncertainty_level,
                "reasons": _dedup_ordered(reasons),
                "removal_implied": removal_implied,
                "coverage": coverage_label,
            },
            "sources": _source_claims(record),
            "evidence": [
                {
                    "kind": s.kind,
                    "at": s.at,
                    "source": s.source,
                    "coverage": s.coverage,
                    "present": s.present,
                    "version": s.version,
                    "reason": s.reason,
                }
                for s in ordered_sightings
            ],
        }

    # 1. Presence conflict at the latest snapshot timestamp across sources.
    if latest_group and len({s.present for s in latest_group}) > 1:
        reasons = [UNCERTAINTY_CONFLICT_PRESENCE]
        for s in latest_group:
            if s.reason:
                reasons.append(s.reason)
        if profile.visibility_limit:
            reasons.append(profile.visibility_limit)
        return build_result(
            state="unknown",
            state_label="Unknown (source conflict)",
            removed_at=None,
            removal_implied=False,
            uncertainty_level="high",
            reasons=reasons,
            has_conflict=True,
            conflict_kind="presence_conflict",
        )

    # 2. Explicit uninstall event at or after the latest present observation
    # (and not superseded by a later snapshot).
    if latest_uninstall is not None and (
        last_observed_at is None or latest_uninstall.at >= last_observed_at
    ):
        superseded_by_later_snapshot = (
            latest_snapshot is not None and latest_snapshot.at > latest_uninstall.at
        )
        if not superseded_by_later_snapshot:
            stale_rem = now - _epoch(latest_uninstall.at) > stale_after_seconds
            reasons = [UNCERTAINTY_EXPLICIT_UNINSTALL]
            if stale_rem:
                reasons.append(UNCERTAINTY_STALE_REMOVAL)
            return build_result(
                state="removed",
                state_label="Removed (explicit uninstall)",
                removed_at=latest_uninstall.at,
                removal_implied=True,
                uncertainty_level="medium" if stale_rem else "low",
                reasons=reasons,
                inst_partial=False,
            )

    # 3. Latest snapshot(s) indicate present=True.
    if latest_group and all(s.present is True for s in latest_group):
        reported = [
            {"source": s.source, "version": s.version, "observed_at": s.at}
            for s in sorted(latest_group, key=lambda x: x.source)
        ]
        distinct_latest_versions = _dedup_ordered(
            [s.version for s in latest_group if s.version]
        )
        version_conflict = len(distinct_latest_versions) > 1
        reasons: list[str] = []
        level = "low"
        if version_conflict:
            level = "medium"
            reasons.append(UNCERTAINTY_CONFLICT_VERSION)
        if latest_partial_coverage:
            level = "medium"
            reasons.append(UNCERTAINTY_PARTIAL_PRESENT)
        if profile_partial and profile.visibility_limit:
            level = "medium"
            reasons.append(profile.visibility_limit)
        for s in latest_group:
            if s.reason:
                reasons.append(s.reason)
            src = sources[s.source]
            if src["permission_lost"]:
                level = "high"
                reasons.append(UNCERTAINTY_PERMISSION_LOST)
        if last_observed_at is not None and (
            now - _epoch(last_observed_at) > stale_after_seconds
        ):
            level = "high"
            reasons.append(UNCERTAINTY_STALE)

        if version_conflict:
            label = "Observed (version conflict)"
        elif partial_visibility:
            label = "Observed (partial visibility)"
        else:
            label = "Observed"

        return build_result(
            state="observed",
            state_label=label,
            removed_at=None,
            removal_implied=False,
            uncertainty_level=level,
            reasons=reasons,
            has_conflict=version_conflict,
            conflict_kind="version_conflict" if version_conflict else None,
            current_version=None if version_conflict else distinct_latest_versions[0],
            version_conflict=version_conflict,
            reported_versions=reported,
        )

    # 4. Never observed present (only absent/partial snapshots, no uninstall).
    if not present_snapshots:
        reasons = [UNCERTAINTY_NEVER_OBSERVED]
        for s in ordered_sightings:
            if s.reason:
                reasons.append(s.reason)
            if sources[s.source]["permission_lost"]:
                reasons.append(UNCERTAINTY_PERMISSION_LOST)
        if profile.visibility_limit:
            reasons.append(profile.visibility_limit)
        return build_result(
            state="unknown",
            state_label="Unknown (never observed; limited visibility)",
            removed_at=None,
            removal_implied=False,
            uncertainty_level="high",
            reasons=reasons,
            inst_partial=True,
        )

    # 5. Latest snapshot is absent (present=False) after earlier observation(s).
    # Removal is permitted ONLY when latest coverage is complete, profile
    # visibility is complete, and every reporting source at latest.at is
    # ok + granted.
    latest_sources_clear = all(
        sources[s.source]["status"] == "ok"
        and sources[s.source]["permission_state"] == "granted"
        for s in latest_group
    )
    can_infer_removal = (
        latest_snapshot is not None
        and not latest_partial_coverage
        and not profile_partial
        and latest_sources_clear
    )
    if can_infer_removal and latest_snapshot is not None:
        stale_rem = now - _epoch(latest_snapshot.at) > stale_after_seconds
        reasons = []
        if stale_rem:
            reasons.append(UNCERTAINTY_STALE_REMOVAL)
        return build_result(
            state="removed",
            state_label="Removed (complete snapshot absence)",
            removed_at=latest_snapshot.at,
            removal_implied=True,
            uncertainty_level="medium" if stale_rem else "low",
            reasons=reasons,
            inst_partial=False,
        )

    # Absence under partial visibility, limited work profile, or permission loss.
    reasons = [UNCERTAINTY_PARTIAL_SNAPSHOT]
    if profile.visibility_limit:
        reasons.append(profile.visibility_limit)
    permission_lost_here = False
    for s in latest_group:
        if s.reason:
            reasons.append(s.reason)
        src = sources[s.source]
        if src["permission_lost"]:
            permission_lost_here = True
            reasons.append(UNCERTAINTY_PERMISSION_LOST)
    if profile.visibility == "denied":
        permission_lost_here = True
        reasons.append(UNCERTAINTY_PERMISSION_DENIED)

    label = (
        "Unknown (observation permission lost)"
        if permission_lost_here
        else "Unknown (partial visibility)"
    )
    return build_result(
        state="unknown",
        state_label=label,
        removed_at=None,
        removal_implied=False,
        uncertainty_level="high" if permission_lost_here else "medium",
        reasons=reasons,
        inst_partial=True,
    )


def _profile_summary(
    profile: ProfileDecl, items: list[dict[str, Any]]
) -> dict[str, Any]:
    prof_items = [
        item
        for item in items
        if item["profile_kind"] == profile.profile_kind
        and item["profile_key"]
        == access.opaque_handle("prof", f"{profile.profile_kind}:{profile.profile_id}")
    ]
    partial = profile.visibility != "complete" or any(
        item["partial_visibility"] for item in prof_items
    )
    if profile.visibility == "denied":
        explanation = (
            f"{profile.label} observation permission is denied; software presence "
            "cannot be confirmed."
        )
    elif profile.visibility_limit == UNCERTAINTY_LIMITED_WORK_PROFILE:
        explanation = (
            f"{profile.label} has limited work-profile visibility; missing packages "
            "stay unknown and are not marked removed."
        )
    elif profile.visibility != "complete":
        explanation = (
            f"{profile.label} has {profile.visibility} visibility; counts are a "
            "lower bound."
        )
    elif partial:
        explanation = (
            f"{profile.label} includes observations from partial or limited sources."
        )
    else:
        explanation = f"{profile.label} has complete source visibility."
    return {
        "profile_key": access.opaque_handle(
            "prof", f"{profile.profile_kind}:{profile.profile_id}"
        ),
        "profile_kind": profile.profile_kind,
        "label": profile.label,
        "visibility": profile.visibility,
        "visibility_limit": profile.visibility_limit,
        "explanation": explanation,
        "installation_count": len(prof_items),
        "count_is_lower_bound": partial,
    }


def _caveats(
    *,
    sources: list[dict[str, Any]],
    profiles: list[dict[str, Any]],
    items: list[dict[str, Any]],
) -> list[dict[str, str]]:
    caveats: list[dict[str, str]] = []
    seen_codes: set[str] = set()

    def add(code: str, message: str) -> None:
        if code not in seen_codes:
            seen_codes.add(code)
            caveats.append({"code": code, "message": message})

    for source in sources:
        name = source["source"]
        if source["permission_lost"]:
            add(
                f"permission_lost:{name}",
                source["caveat"]
                or f"Observation permission for {name} was lost.",
            )
        elif source["status"] == "partial" or source["permission_state"] == "limited":
            add(
                f"partial_source:{name}",
                source["caveat"] or f"Source {name} reported partial coverage.",
            )
        elif source["status"] == "error":
            add(
                f"error_source:{name}",
                source["caveat"] or f"Source {name} failed.",
            )
        if source["freshness"] == "stale":
            add(
                f"stale_source:{name}",
                f"The {name} source is stale; observed installations may be outdated.",
            )
        elif source["freshness"] == "unknown":
            add(
                f"unknown_refresh:{name}",
                f"The {name} source has no refresh time; freshness is unknown.",
            )

    for prof in profiles:
        if prof["visibility_limit"] == UNCERTAINTY_LIMITED_WORK_PROFILE:
            add("limited_work_profile", prof["explanation"])
        elif prof["visibility"] != "complete":
            add(f"partial_profile:{prof['profile_kind']}", prof["explanation"])

    if any(item["conflict_kind"] == "presence_conflict" for item in items):
        add(
            "source_conflict:presence",
            "Sources disagree on whether one or more packages are present; state stays unknown.",
        )
    if any(item["conflict_kind"] == "version_conflict" for item in items):
        add(
            "source_conflict:version",
            "Sources disagree on the installed version; all reported versions are kept.",
        )
    if any(item["software"]["catalog_status"] == "unverified" for item in items):
        add(
            "unverified_catalog_match",
            "One or more installations have unverified software catalog matches.",
        )
    return caveats


def _filter_and_sort(
    items: list[dict[str, Any]], query: access.InstallationsQuery
) -> list[dict[str, Any]]:
    filtered = items
    if query.profile_kind is not None:
        filtered = [
            item for item in filtered if item["profile_kind"] == query.profile_kind
        ]
    if query.state is not None:
        filtered = [item for item in filtered if item["state"] == query.state]
    if query.q is not None:
        needle = query.q.lower()
        filtered = [
            item
            for item in filtered
            if needle in item["software"]["name"].lower()
            or (
                item["software"]["publisher"]
                and needle in item["software"]["publisher"].lower()
            )
            or (
                item["software"]["bundle_id"]
                and needle in item["software"]["bundle_id"].lower()
            )
        ]

    sort_key = query.sort or "name"
    reverse = query.order == "desc"

    def key_fn(item: dict[str, Any]) -> tuple[str, str, str]:
        if sort_key == "state":
            primary = item["state"]
        elif sort_key == "last_observed":
            primary = item["dates"]["last_observed_at"] or ""
        else:
            primary = item["software"]["name"].lower()
        return (primary, item["profile_kind"], item["installation_key"])

    return sorted(filtered, key=key_fn, reverse=reverse)


def _summary(items: list[dict[str, Any]]) -> dict[str, Any]:
    return {
        "total": len(items),
        "observed": sum(1 for item in items if item["state"] == "observed"),
        "removed": sum(1 for item in items if item["state"] == "removed"),
        "unknown": sum(1 for item in items if item["state"] == "unknown"),
        "upgraded": sum(1 for item in items if item["version"]["upgraded"]),
        "partial_visibility": sum(1 for item in items if item["partial_visibility"]),
        "conflicting": sum(1 for item in items if item["has_source_conflict"]),
        "implied_full_inventory": False,
    }


def _aria_for_boundary(
    *,
    content_state: str,
    permission_lost: bool,
    error_code: str | None = None,
) -> dict[str, Any]:
    if content_state in {"loading", "slow"}:
        ann = shell_a11y.announce(content_state)
        return {**ann, "aria_atomic": True, "aria_busy": True}
    if content_state == "error":
        code = error_code if error_code in ERROR_CATALOG else None
        ann = shell_a11y.announce("error", code)
        return {**ann, "aria_atomic": True, "aria_busy": False}
    if content_state == "denied" or permission_lost:
        msg = (
            "Observation permission was lost; visibility of installed software is restricted."
            if permission_lost and content_state != "denied"
            else shell_a11y.safe_message("denied", error_code)
        )
        base = shell_a11y.announce("denied", error_code)
        return {
            "role": base["role"],
            "aria_live": base["aria_live"],
            "aria_atomic": True,
            "aria_busy": False,
            "message": msg,
            "focus": base["focus"],
        }
    if content_state == "empty":
        ann = shell_a11y.announce("empty")
        return {**ann, "aria_atomic": True, "aria_busy": False}
    if content_state == "partial":
        base = shell_a11y.announce("ready")
        return {
            **base,
            "aria_atomic": True,
            "aria_busy": False,
            "message": "Observed installations loaded with partial visibility.",
        }
    ann = shell_a11y.announce("ready")
    return {
        **ann,
        "aria_atomic": True,
        "aria_busy": False,
        "message": "Observed installations loaded.",
    }


def build_installations_list(
    payload: Any,
    *,
    path: str,
    current_tenant_id: str,
    now: int,
    scopes: frozenset[str] | set[str] | None = None,
    stale_after_seconds: int = STALE_AFTER_SECONDS,
) -> dict[str, Any]:
    """Build the device-scoped observed installations view model."""
    selection_key, query = access.parse_installations_path(path)
    document = _mapping(payload, "payload")
    _check_keys(
        document, PAYLOAD_REQUIRED_FIELDS, PAYLOAD_OPTIONAL_FIELDS, "payload"
    )

    membership = document["membership"]
    device_raw = document["device"]
    device_tenant = (
        device_raw.get("tenant_id") if isinstance(device_raw, Mapping) else None
    )
    access_state = access.evaluate_access(
        current_tenant_id=current_tenant_id,
        membership=membership,
        device_tenant_id=device_tenant,
        scopes=scopes,
    )
    if access_state.allowed and (
        not isinstance(device_raw, Mapping)
        or device_raw.get("selection_key") != selection_key
    ):
        access_state = access.deny_selection()

    canonical_query = query.to_query()
    route_path = f"/devices/{selection_key}/installations" + (
        f"?{canonical_query}" if canonical_query else ""
    )
    page = {
        "title": PAGE_TITLE,
        "heading": {"level": 1, "id": PAGE_HEADING_ID, "text": PAGE_TITLE},
        "main_landmark": MAIN_LANDMARK,
        "plane": TENANT_PLANE,
    }
    base: dict[str, Any] = {
        "route": {
            "path": route_path,
            "selection_key": selection_key,
            "query": canonical_query,
            "url_safe": True,
        },
        "access": {
            "status": "authorized" if access_state.allowed else "denied",
            "code": access_state.code,
            "message": access_state.message,
            "aria": access_state.aria,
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
            "list_semantics": True,
            "keyboard": list(shell_a11y.KEYBOARD),
            "target_size_px": shell_a11y.TARGET_SIZE_PX,
            "breakpoints_px": dict(shell_a11y.BREAKPOINTS_PX),
        },
    }

    if not access_state.allowed:
        base["headings"] = [
            {"level": 1, "id": PAGE_HEADING_ID, "text": PAGE_TITLE}
        ]
        base["content"] = {
            "state": "denied",
            "device": None,
            "visibility": None,
            "profiles": [],
            "installations": [],
            "filtered_out_count": 0,
            "pagination": {
                "page_size": query.page_size or DEFAULT_PAGE_SIZE,
                "total_matching": 0,
                "has_next": False,
                "next_cursor_in_memory": None,
                "cursor_in_url": False,
            },
            "summary": None,
            "caveats": [{"code": access_state.code, "message": access_state.message}],
        }
        return base

    device = _mapping(device_raw, "device")
    _check_keys(device, DEVICE_FIELDS, frozenset(), "device")
    _uuid(device["tenant_id"], "device.tenant_id")
    device_id = _uuid(device["device_id"], "device.device_id")
    display_name = _non_empty_str(device["display_name"], "device.display_name")
    platform = _non_empty_str(device["platform"], "device.platform")

    req_raw = document.get("request_state")
    req_status = "ok"
    elapsed_ms = 0
    error_code: str | None = None
    if req_raw is not None:
        req = _mapping(req_raw, "request_state")
        _check_keys(
            req,
            REQUEST_STATE_REQUIRED_FIELDS,
            REQUEST_STATE_OPTIONAL_FIELDS,
            "request_state",
        )
        req_status = req["status"]
        if req_status not in {"ok", "loading", "error"}:
            raise InstallationsListModelError(
                f"unsupported request_state.status {req_status!r}"
            )
        elapsed_ms = req.get("elapsed_ms", 0)
        if isinstance(elapsed_ms, bool) or not isinstance(elapsed_ms, int) or elapsed_ms < 0:
            raise InstallationsListModelError(
                "request_state.elapsed_ms must be an integer >= 0"
            )
        error_code = req.get("error_code")

    sources_by_name, source_summaries = _parse_sources(
        document["sources"], now=now, stale_after_seconds=stale_after_seconds
    )
    profiles_decl = _parse_profiles(document["profiles"])
    installation_records = _parse_installations(
        document["installations"],
        sources=sources_by_name,
        profiles=profiles_decl,
        current_tenant_id=current_tenant_id,
        device_id=device_id,
    )

    all_items = [
        _derive_installation(
            rec,
            profile=profiles_decl[(rec.profile_kind, rec.profile_id)],
            sources=sources_by_name,
            now=now,
            stale_after_seconds=stale_after_seconds,
        )
        for rec in installation_records
    ]

    profile_summaries = [
        _profile_summary(profiles_decl[key], all_items)
        for key in sorted(profiles_decl)
    ]

    permission_lost = any(src["permission_lost"] for src in source_summaries) or any(
        prof["visibility"] == "denied" for prof in profile_summaries
    )
    all_sources_denied = all(
        src["status"] == "denied" or src["permission_state"] in {"revoked", "denied"}
        for src in source_summaries
    )
    any_partial_source = any(
        src["status"] in {"partial", "denied", "error", "loading"}
        or src["permission_state"] in {"limited", "revoked", "denied"}
        or src["freshness"] in {"stale", "unknown"}
        for src in source_summaries
    )
    any_partial_profile = any(
        prof["visibility"] != "complete" for prof in profile_summaries
    )
    has_conflicts = any(item["has_source_conflict"] for item in all_items)
    partial_visibility = (
        any_partial_source
        or any_partial_profile
        or any(item["partial_visibility"] for item in all_items)
    )

    caveats = _caveats(
        sources=source_summaries, profiles=profile_summaries, items=all_items
    )

    if req_status == "loading":
        content_state = "slow" if elapsed_ms >= SLOW_THRESHOLD_MS else "loading"
        filtered_items: list[dict[str, Any]] = []
        paged_items: list[dict[str, Any]] = []
        summary_data = None
        visibility_status = "unknown"
        aria = _aria_for_boundary(
            content_state=content_state, permission_lost=False
        )
    elif req_status == "error":
        content_state = "error"
        filtered_items = []
        paged_items = []
        summary_data = None
        visibility_status = "unknown"
        aria = _aria_for_boundary(
            content_state="error",
            permission_lost=False,
            error_code=error_code,
        )
        spec = ERROR_CATALOG.get(error_code or "")
        caveats.append(
            {
                "code": error_code or "UAD_UNKNOWN",
                "message": (
                    spec.default_message
                    if spec is not None
                    else "The request could not be completed."
                ),
            }
        )
    else:
        if not all_items:
            if all_sources_denied or permission_lost:
                content_state = "denied"
                visibility_status = "denied"
            elif partial_visibility:
                content_state = "partial"
                visibility_status = "partial"
            else:
                content_state = "empty"
                visibility_status = "complete"
        else:
            content_state = (
                "partial"
                if (partial_visibility or permission_lost or has_conflicts)
                else "ready"
            )
            visibility_status = (
                "denied"
                if all_sources_denied
                else ("partial" if (partial_visibility or permission_lost) else "complete")
            )

        filtered_items = _filter_and_sort(all_items, query)
        page_size = query.page_size or DEFAULT_PAGE_SIZE
        paged_items = filtered_items[:page_size]
        summary_data = _summary(all_items)
        aria = _aria_for_boundary(
            content_state=content_state, permission_lost=permission_lost
        )

    visibility_reasons = _dedup_ordered(
        [c["code"] for c in caveats]
    )

    base["access"]["aria"] = aria
    base["headings"] = [
        {"level": 1, "id": PAGE_HEADING_ID, "text": PAGE_TITLE},
        {"level": 2, "id": "visibility-heading", "text": "Visibility and sources"},
        {"level": 2, "id": "profiles-heading", "text": "Profiles"},
        {"level": 2, "id": "installations-heading", "text": "Installations"},
        {"level": 2, "id": "caveats-heading", "text": "Caveats"},
    ]
    page_size = query.page_size or DEFAULT_PAGE_SIZE
    has_next = len(filtered_items) > len(paged_items)
    next_cursor = (
        access.opaque_handle("cur", paged_items[-1]["installation_key"])
        if has_next and paged_items
        else None
    )
    base["content"] = {
        "state": content_state,
        "device": {"display_name": display_name, "platform": platform},
        "visibility": {
            "status": visibility_status,
            "implied_full_inventory": False,
            "partial_visibility": partial_visibility,
            "permission_lost": permission_lost,
            "has_conflicts": has_conflicts,
            "sources": source_summaries,
            "reasons": visibility_reasons,
        },
        "profiles": profile_summaries,
        "installations": paged_items,
        "filtered_out_count": (
            len(all_items) - len(filtered_items) if req_status == "ok" else 0
        ),
        "pagination": {
            "page_size": page_size,
            "total_matching": len(filtered_items),
            "has_next": has_next,
            "next_cursor_in_memory": next_cursor,
            "cursor_in_url": False,
        },
        "summary": summary_data,
        "caveats": caveats,
    }

    shell_security.assert_no_private_keys(base["route"], "route")
    shell_security.assert_no_private_keys(base["content"], "content")
    return base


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
    """Read and validate the synthetic E15-09 installations list fixture."""
    source = Path(path)
    try:
        document = json.loads(source.read_text(encoding="utf-8"))
    except OSError as exc:
        raise InstallationsListModelError(
            f"{source}: cannot read fixture: {exc}"
        ) from exc
    except json.JSONDecodeError as exc:
        raise InstallationsListModelError(f"{source}: invalid JSON: {exc}") from exc
    if not isinstance(document, dict) or document.get("synthetic") is not True:
        raise InstallationsListModelError("fixture must be a synthetic object")
    for name in ("tenants", "devices", "now", "selection_key", "base", "cases"):
        if name not in document:
            raise InstallationsListModelError(f"fixture is missing {name!r}")
    ids = [case.get("id") for case in document["cases"]]
    if (
        not ids
        or len(set(ids)) != len(ids)
        or not all(isinstance(value, str) and value for value in ids)
    ):
        raise InstallationsListModelError(
            "fixture case ids must be unique non-empty strings"
        )
    for case in document["cases"]:
        if not isinstance(case.get("patch"), list) or not isinstance(
            case.get("expected"), dict
        ):
            raise InstallationsListModelError(
                f"case {case['id']!r} needs a patch list and expected object"
            )
    return document


def render_state_table() -> str:
    """Render the derived installation state rules as Markdown."""
    lines = [
        "| state | evidence condition | removal implied | notes |",
        "|---|---|---|---|",
    ]
    for state, condition, removal, notes in STATE_RULES:
        lines.append(f"| `{state}` | {condition} | {removal} | {notes} |")
    return "\n".join(lines)


def render_case_table(fixture: Mapping[str, Any]) -> str:
    """Render the fixture cases as Markdown."""
    lines = [
        "| case | access | content state | partial visibility | conflicts | caveats |",
        "|---|---|---|---|---|---|",
    ]
    for case in fixture["cases"]:
        expected = case["expected"]
        acc = expected.get("access", "-")
        cstate = expected.get("content_state", "-")
        partial = (
            "yes"
            if expected.get("partial_visibility") is True
            else ("no" if expected.get("partial_visibility") is False else "-")
        )
        conflicts = (
            "yes"
            if expected.get("has_conflicts") is True
            else ("no" if expected.get("has_conflicts") is False else "-")
        )
        caveats = ", ".join(expected.get("caveats", [])) or "-"
        lines.append(
            f"| `{case['id']}` | {acc} | {cstate} | {partial} | {conflicts} | {caveats} |"
        )
    return "\n".join(lines)
