"""Software install sighting and change history view model (E15-11, UAD-E15-WP11-T01, #1096).

Stdlib only (Python 3.12+). Presents tenant-scoped, device-scoped software
installation sighting and change history without assuming continuous state:

- access is evaluated before any history data is constructed (tenant + active
  membership + optional ``tenant:read`` scope + opaque ``dev_`` selection
  handle); denials emit an assertive alert with zero stale identifiers;
- sightings are ordered deterministically by ``observed_at ASC NULLS LAST``,
  ``ingested_at ASC``, ``source ASC``, ``source_record_id ASC``,
  ``profile_kind ASC``, ``profile_id ASC``, ``software_key ASC``,
  ``revision ASC``, ``history_id ASC``;
- unknown ``observed_at`` values remain ``null`` and are placed last, never
  synthesized from ``ingested_at``;
- late arrivals are labeled explicitly with non-color-only text and reasons
  (``out_of_order_ingestion``, ``delayed_ingestion``, ``ingested_after_as_of``);
- observed changes distinguish confirmed removals (explicit ``uninstall`` event
  or verified complete-coverage absence on a complete-visibility profile with
  an ok/granted source) from ``coverage_unknown`` (partial snapshot gaps,
  limited work profiles, permission loss, unverified claims, or same-time
  presence conflicts);
- synthetic reinstalls (present -> confirmed removal -> present) increment
  ``install_episode`` and preserve the prior removal event, whereas re-sighting
  after an unconfirmed partial snapshot gap is labeled ``reobserved_after_gap``
  rather than inventing an uninstall/reinstall cycle;
- duplicate source sightings and same-time cross-source claims are preserved in
  deterministic order without silently dropping records or inflating distinct
  source counts, and disagreements are never coerced;
- expired evidence withholds ``raw_ref_id`` while preserving lineage metadata;
- unit-private identifiers (``tenant_id``, ``device_id``, ``installation_id``,
  ``profile_id``, ``snapshot_id``) never appear in rendered views or URLs, and
  capabilities remain strictly passive (read-only, no actions).
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import sys
from typing import Any
from urllib.parse import parse_qsl, quote, urlencode

ROOT = Path(__file__).resolve().parents[4]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from services.api.architecture.contracts import ERROR_CATALOG  # noqa: E402
from apps.dashboard.architecture.shell import dashboard_a11y as shell_a11y  # noqa: E402
from apps.dashboard.architecture.shell import dashboard_security as shell_security  # noqa: E402
from apps.dashboard.installations.list import (  # noqa: E402
    e15_wp09_render_device_scoped_observed_installations_and_access as inst_access,
)

CONTRACT_VERSION = "1.0.0"
PAGE_TITLE = "Software observation history"
PAGE_HEADING_ID = "software-history-heading"
MAIN_LANDMARK = "main-content"
TENANT_PLANE = "private_user_device"
SLOW_THRESHOLD_MS = 1500
DEFAULT_LATE_THRESHOLD_SECONDS = 3600

MIN_INSTANT = datetime(1970, 1, 1, tzinfo=timezone.utc)
MAX_INSTANT = datetime(9999, 12, 31, 23, 59, 59, tzinfo=timezone.utc)
_EXPLICIT_INSTANT_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(:\d{2}(\.\d{1,6})?)?(Z|[+-]\d{2}:\d{2})$"
)
_UUID_RE = re.compile(r"^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$")

ALLOWED_QUERY_KEYS = frozenset({"profile_kind", "removal_status", "late_only"})
PROFILE_KINDS = frozenset({"user", "work", "system"})
PROFILE_VISIBILITIES = frozenset({"complete", "partial", "denied", "unknown"})
REMOVAL_STATUS_FILTERS = frozenset({"confirmed", "coverage_unknown", "not_removed"})

SIGHTING_KINDS = frozenset({"snapshot", "uninstall"})
SNAPSHOT_COVERAGES = frozenset({"complete", "partial"})
RECORD_STATUSES = frozenset({"verified", "unverified", "unsupported"})
CONFIDENCE_TIERS = frozenset(
    {"exact", "high", "medium", "low", "unverified", "unknown"}
)
CATALOG_MATCH_STATUSES = frozenset(
    {"matched", "unresolved", "unverified", "unmatched"}
)
SOURCE_STATUSES = frozenset(
    {"ok", "partial", "denied", "error", "loading", "unsupported"}
)
PERMISSION_STATES = frozenset({"granted", "limited", "revoked", "denied", "unknown"})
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

MAX_SOURCES = 10
MAX_PROFILES = 20
MAX_RECORDS = 500
MAX_CANDIDATES = 20

PAYLOAD_FIELDS = frozenset({"membership", "device"})
DEVICE_FIELDS = frozenset(
    {"selection_key", "tenant_id", "device_id", "sources", "profiles", "records"}
)
SOURCE_REQUIRED_FIELDS = frozenset(
    {"status", "refreshed_at", "expected", "permission_state"}
)
SOURCE_OPTIONAL_FIELDS = frozenset({"reason"})
PROFILE_REQUIRED_FIELDS = frozenset(
    {"profile_kind", "profile_id", "label", "visibility"}
)
PROFILE_OPTIONAL_FIELDS = frozenset({"visibility_limit"})
RECORD_REQUIRED_FIELDS = frozenset(
    {
        "history_id",
        "installation_id",
        "tenant_id",
        "device_id",
        "profile_kind",
        "profile_id",
        "software",
        "sighting_kind",
        "coverage",
        "present",
        "version",
        "snapshot_id",
        "source",
        "source_record_id",
        "revision",
        "supersedes_history_id",
        "observed_at",
        "ingested_at",
        "status",
        "confidence_tier",
        "catalog_match",
        "evidence",
    }
)
RECORD_OPTIONAL_FIELDS = frozenset({"reason"})
SOFTWARE_FIELDS = frozenset(
    {"name", "publisher", "bundle_id", "purl", "package_manager"}
)
CATALOG_MATCH_REQUIRED_FIELDS = frozenset(
    {"status", "catalog_id", "match_confidence", "candidates"}
)
CATALOG_MATCH_OPTIONAL_FIELDS = frozenset({"reason"})
CANDIDATE_FIELDS = frozenset({"catalog_id", "software_name", "version"})
EVIDENCE_REQUIRED_FIELDS = frozenset(
    {"raw_ref_id", "expires_at", "collector_version", "schema_version"}
)
EVIDENCE_OPTIONAL_FIELDS = frozenset({"checksum"})

CHANGE_RULE_ROWS: tuple[tuple[str, str, str, str], ...] = (
    (
        "initial_observed",
        "First present snapshot (`present=true`) for `(profile, software)`",
        "not_removed (`removal_confirmed=false`)",
        "Starts `install_episode=1`; never assumes prior continuous state before `observed_at`",
    ),
    (
        "version_changed",
        "Present snapshot with a new version without intervening confirmed removal",
        "not_removed (`removal_confirmed=false`)",
        "Preserves `previous_version`; upgrades/downgrades are never treated as removals",
    ),
    (
        "removed_confirmed",
        "Verified `uninstall` event, OR verified `complete` absent snapshot on `complete` profile with `ok`/`granted` source",
        "confirmed (`removal_confirmed=true`)",
        "Requires explicit verified removal evidence; retained permanently in ordered history",
    ),
    (
        "partial_snapshot_gap",
        "Absent snapshot with `partial` coverage, limited profile visibility, lost permission, or unverified claim",
        "coverage_unknown (`removal_confirmed=false`)",
        "Never infers removal from missing data; emits explicit `coverage_unknown` caveat",
    ),
    (
        "reinstalled",
        "Present snapshot observed after a prior `removed_confirmed` event",
        "not_removed (`removal_confirmed=false`)",
        "Increments `install_episode` while preserving the earlier confirmed removal",
    ),
    (
        "reobserved_after_gap",
        "Present snapshot observed after a `partial_snapshot_gap` (no confirmed removal)",
        "not_removed (`removal_confirmed=false`)",
        "Keeps same `install_episode` with `prior_gap_unconfirmed=true` instead of inventing an uninstall",
    ),
    (
        "duplicate_source_sighting",
        "Same `source` submits matching claim at the same `observed_at`",
        "mirrors claim (`removal_confirmed` unchanged)",
        "Preserved in deterministic order with `duplicate_source` caveat; distinct source count stays 1",
    ),
    (
        "same_time_conflict",
        "Concurrent sightings at the same UTC `observed_at` disagree on `present` or `version`",
        "coverage_unknown on presence conflict (`removal_confirmed=false`)",
        "All attributed claims retained without coercion; emits `same_time_conflict` caveat",
    ),
)

DELETE = "__delete__"


class SoftwareHistoryContractError(ValueError):
    """Raised when a route, query, or payload violates the software history contract."""


class SoftwareHistorySecurityError(SoftwareHistoryContractError):
    """Raised when a URL, record, or output would violate tenant or privacy boundaries."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message


@dataclass(frozen=True)
class SoftwareHistoryRoute:
    """Validated route selection key and public non-private query filters."""

    selection_key: str
    path: str
    profile_kind: str | None = None
    removal_status: str | None = None
    late_only: bool = False

    def canonical_query(self) -> str:
        pairs: list[tuple[str, str]] = []
        if self.late_only:
            pairs.append(("late_only", "true"))
        if self.profile_kind is not None:
            pairs.append(("profile_kind", self.profile_kind))
        if self.removal_status is not None:
            pairs.append(("removal_status", self.removal_status))
        pairs.sort(key=lambda pair: pair[0])
        return urlencode(pairs, quote_via=quote)


def parse_instant(value: Any, name: str) -> datetime:
    """Parse an explicit-offset ISO-8601 instant and normalize to UTC."""
    if not isinstance(value, str) or not _EXPLICIT_INSTANT_RE.fullmatch(value):
        raise SoftwareHistoryContractError(
            f"{name} must be an ISO-8601 timestamp with explicit UTC offset"
        )
    try:
        moment = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise SoftwareHistoryContractError(f"{name} is not a valid timestamp") from exc
    try:
        moment = moment.astimezone(timezone.utc)
    except OverflowError as exc:
        raise SoftwareHistoryContractError(f"{name} is out of range") from exc
    if not MIN_INSTANT <= moment <= MAX_INSTANT:
        raise SoftwareHistoryContractError(f"{name} is out of range")
    return moment


def format_utc(moment: datetime | None) -> str | None:
    """Format a UTC datetime as an ISO-8601 ``Z`` string."""
    if moment is None:
        return None
    text = (
        moment.astimezone(timezone.utc)
        .isoformat(timespec="microseconds")
        .replace("+00:00", "Z")
    )
    return text.replace(".000000Z", "Z")


def parse_history_route(path: str) -> SoftwareHistoryRoute:
    """Validate ``/devices/{selection_key}/history/software`` and public query state."""
    if (
        not isinstance(path, str)
        or not path.startswith("/")
        or "://" in path
        or "#" in path
        or any(char.isspace() for char in path)
    ):
        raise SoftwareHistoryContractError(
            "route must be an absolute path without whitespace"
        )
    base, _, query = path.partition("?")
    if any(segment in {".", ".."} for segment in base.split("/")):
        raise SoftwareHistoryContractError("path traversal is not allowed")

    segments = [segment for segment in base.split("/") if segment]
    if (
        len(segments) != 4
        or segments[0] != "devices"
        or segments[2] != "history"
        or segments[3] != "software"
    ):
        raise SoftwareHistoryContractError(
            "expected route /devices/{selection_key}/history/software"
        )
    selection_key = segments[1]
    if shell_security.private_value_kind(selection_key) is not None:
        raise SoftwareHistorySecurityError(
            "private_value_in_url",
            "the selection key looks like a private identifier",
        )
    if not inst_access.SELECTION_KEY_PATTERN.fullmatch(selection_key):
        raise SoftwareHistoryContractError(
            "selection key must be an opaque dev_ handle"
        )

    profile_kind: str | None = None
    removal_status: str | None = None
    late_only = False
    if query:
        seen_keys: set[str] = set()
        for key, value in parse_qsl(query, keep_blank_values=True, strict_parsing=False):
            if key in seen_keys:
                raise SoftwareHistoryContractError(f"duplicate query key {key!r}")
            seen_keys.add(key)
            normalized = shell_security.normalize_key(key)
            if (
                normalized in shell_security.FORBIDDEN_PRIVATE_KEYS
                or any(
                    tok in normalized
                    for tok in ("tenant", "device", "installation", "serial", "udid")
                )
                or shell_security.private_value_kind(value) is not None
            ):
                raise SoftwareHistorySecurityError(
                    "private_value_in_url",
                    "tenant, device, installation, serial, and private identifiers are forbidden in URLs",
                )
            if key not in ALLOWED_QUERY_KEYS:
                raise SoftwareHistoryContractError(f"unsupported query key {key!r}")
            if key == "profile_kind":
                if value not in PROFILE_KINDS:
                    raise SoftwareHistoryContractError(
                        f"unsupported profile_kind filter {value!r}"
                    )
                profile_kind = value
            elif key == "removal_status":
                if value not in REMOVAL_STATUS_FILTERS:
                    raise SoftwareHistoryContractError(
                        f"unsupported removal_status filter {value!r}"
                    )
                removal_status = value
            elif key == "late_only":
                if value not in {"true", "false"}:
                    raise SoftwareHistoryContractError(
                        "late_only query parameter must be 'true' or 'false'"
                    )
                late_only = value == "true"

    canonical_path = f"/devices/{selection_key}/history/software"
    return SoftwareHistoryRoute(
        selection_key=selection_key,
        path=canonical_path,
        profile_kind=profile_kind,
        removal_status=removal_status,
        late_only=late_only,
    )


def _mapping(value: Any, where: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise SoftwareHistoryContractError(f"{where} must be an object")
    return value


def _exact_keys(
    value: Mapping[str, Any], expected: frozenset[str], where: str
) -> None:
    if set(value) != expected:
        raise SoftwareHistoryContractError(
            f"{where} must have exactly {sorted(expected)}"
        )


def _check_keys(
    value: Mapping[str, Any],
    required: frozenset[str],
    optional: frozenset[str],
    where: str,
) -> None:
    keys = set(value)
    missing = required - keys
    if missing:
        raise SoftwareHistoryContractError(f"{where} is missing {sorted(missing)}")
    extra = keys - required - optional
    if extra:
        raise SoftwareHistoryContractError(
            f"{where} has unknown fields {sorted(extra)}"
        )


def _non_empty_str(value: Any, where: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise SoftwareHistoryContractError(f"{where} must be a non-empty string")
    return value


def _optional_str(value: Any, where: str) -> str | None:
    if value is None:
        return None
    return _non_empty_str(value, where)


def _uuid(value: Any, where: str) -> str:
    if not isinstance(value, str) or not _UUID_RE.fullmatch(value):
        raise SoftwareHistoryContractError(f"{where} must be a lowercase UUID")
    return value


def _validate_source(name: str, raw: Any, now_dt: datetime) -> dict[str, Any]:
    rec = _mapping(raw, f"device.sources.{name}")
    _check_keys(rec, SOURCE_REQUIRED_FIELDS, SOURCE_OPTIONAL_FIELDS, f"device.sources.{name}")
    status = rec["status"]
    if status not in SOURCE_STATUSES:
        raise SoftwareHistoryContractError(f"sources.{name}.status is unsupported")
    expected = rec["expected"]
    if not isinstance(expected, bool):
        raise SoftwareHistoryContractError(f"sources.{name}.expected must be a boolean")
    perm = rec["permission_state"]
    if perm not in PERMISSION_STATES:
        raise SoftwareHistoryContractError(
            f"sources.{name}.permission_state is unsupported"
        )
    reason = _optional_str(rec.get("reason"), f"sources.{name}.reason")
    refreshed_at = rec["refreshed_at"]
    refreshed_utc: str | None = None
    age_seconds: int | None = None
    if refreshed_at is not None:
        refreshed_dt = parse_instant(refreshed_at, f"sources.{name}.refreshed_at")
        refreshed_utc = format_utc(refreshed_dt)
        age_seconds = max(0, int((now_dt - refreshed_dt).total_seconds()))
    permission_lost = perm in {"revoked", "denied"} or status == "denied"
    return {
        "source": name,
        "status": status,
        "expected": expected,
        "permission_state": perm,
        "permission_lost": permission_lost,
        "refreshed_at": refreshed_utc,
        "age_seconds": age_seconds,
        "reason": reason,
    }


def _validate_profiles(raw_profiles: Any) -> dict[tuple[str, str], dict[str, Any]]:
    if not isinstance(raw_profiles, list) or not raw_profiles:
        raise SoftwareHistoryContractError("device.profiles must be a non-empty list")
    if len(raw_profiles) > MAX_PROFILES:
        raise SoftwareHistoryContractError(
            f"device.profiles exceeds maximum of {MAX_PROFILES}"
        )
    profiles: dict[tuple[str, str], dict[str, Any]] = {}
    for idx, raw in enumerate(raw_profiles):
        where = f"device.profiles[{idx}]"
        obj = _mapping(raw, where)
        _check_keys(obj, PROFILE_REQUIRED_FIELDS, PROFILE_OPTIONAL_FIELDS, where)
        kind = obj["profile_kind"]
        if kind not in PROFILE_KINDS:
            raise SoftwareHistoryContractError(f"{where}.profile_kind is unsupported")
        profile_id = _non_empty_str(obj["profile_id"], f"{where}.profile_id")
        label = _non_empty_str(obj["label"], f"{where}.label")
        visibility = obj["visibility"]
        if visibility not in PROFILE_VISIBILITIES:
            raise SoftwareHistoryContractError(f"{where}.visibility is unsupported")
        limit = _optional_str(obj.get("visibility_limit"), f"{where}.visibility_limit")
        if visibility == "complete" and limit is not None:
            raise SoftwareHistoryContractError(
                f"{where}: complete profile cannot carry a visibility_limit"
            )
        key = (kind, profile_id)
        if key in profiles:
            raise SoftwareHistoryContractError(f"duplicate profile declaration {key}")
        profiles[key] = {
            "profile_key": inst_access.opaque_handle("prof", f"{kind}:{profile_id}"),
            "profile_kind": kind,
            "profile_id": profile_id,
            "label": label,
            "visibility": visibility,
            "visibility_limit": limit,
        }
    return profiles


def _validate_catalog_match(raw: Any, where: str) -> dict[str, Any]:
    cm = _mapping(raw, where)
    _check_keys(cm, CATALOG_MATCH_REQUIRED_FIELDS, CATALOG_MATCH_OPTIONAL_FIELDS, where)
    status = cm["status"]
    if status not in CATALOG_MATCH_STATUSES:
        raise SoftwareHistoryContractError(
            f"{where}.status must be one of {sorted(CATALOG_MATCH_STATUSES)}"
        )
    catalog_id = _optional_str(cm["catalog_id"], f"{where}.catalog_id")
    conf_raw = cm["match_confidence"]
    if conf_raw is not None:
        if isinstance(conf_raw, bool) or not isinstance(conf_raw, (int, float)):
            raise SoftwareHistoryContractError(
                f"{where}.match_confidence must be a number or null"
            )
        if not 0.0 <= float(conf_raw) <= 1.0:
            raise SoftwareHistoryContractError(
                f"{where}.match_confidence must be in 0..1"
            )
        match_confidence: float | None = float(conf_raw)
    else:
        match_confidence = None

    if status == "matched" and catalog_id is None:
        raise SoftwareHistoryContractError(
            f"{where}: matched catalog_match requires catalog_id"
        )
    if status == "unmatched" and (catalog_id is not None or match_confidence is not None):
        raise SoftwareHistoryContractError(
            f"{where}: unmatched catalog_match must have null catalog_id and match_confidence"
        )
    if status == "unresolved" and catalog_id is not None:
        raise SoftwareHistoryContractError(
            f"{where}: unresolved catalog_match must keep catalog_id null"
        )

    raw_candidates = cm["candidates"]
    if not isinstance(raw_candidates, list) or len(raw_candidates) > MAX_CANDIDATES:
        raise SoftwareHistoryContractError(
            f"{where}.candidates must be a list of at most {MAX_CANDIDATES} entries"
        )
    candidates: list[dict[str, Any]] = []
    for idx, cand in enumerate(raw_candidates):
        cand_map = _mapping(cand, f"{where}.candidates[{idx}]")
        _exact_keys(cand_map, CANDIDATE_FIELDS, f"{where}.candidates[{idx}]")
        candidates.append(
            {
                "catalog_id": _non_empty_str(
                    cand_map["catalog_id"], f"{where}.candidates[{idx}].catalog_id"
                ),
                "software_name": _non_empty_str(
                    cand_map["software_name"], f"{where}.candidates[{idx}].software_name"
                ),
                "version": _optional_str(
                    cand_map["version"], f"{where}.candidates[{idx}].version"
                ),
            }
        )
    if status == "unresolved" and not candidates:
        raise SoftwareHistoryContractError(
            f"{where}: unresolved catalog_match requires distinct candidates"
        )

    reason = _optional_str(cm.get("reason"), f"{where}.reason")
    distinct_labels = {
        "matched": "Matched software catalog entry",
        "unresolved": "Unresolved catalog match (kept distinct)",
        "unverified": "Unverified catalog match",
        "unmatched": "Unmatched software observation",
    }
    return {
        "status": status,
        "catalog_id": catalog_id,
        "match_confidence": match_confidence,
        "resolved": status == "matched",
        "merged": False,
        "candidate_count": len(candidates),
        "candidates": candidates,
        "distinct_label": distinct_labels[status],
        "reason": reason,
    }


def _validate_evidence(raw: Any, where: str, now_dt: datetime) -> dict[str, Any]:
    ev = _mapping(raw, where)
    _check_keys(ev, EVIDENCE_REQUIRED_FIELDS, EVIDENCE_OPTIONAL_FIELDS, where)
    raw_ref_id = _optional_str(ev["raw_ref_id"], f"{where}.raw_ref_id")
    expires_at_raw = ev["expires_at"]
    expires_dt = (
        parse_instant(expires_at_raw, f"{where}.expires_at")
        if expires_at_raw is not None
        else None
    )
    collector_version = _non_empty_str(
        ev["collector_version"], f"{where}.collector_version"
    )
    schema_version = _non_empty_str(ev["schema_version"], f"{where}.schema_version")
    checksum = _optional_str(ev.get("checksum"), f"{where}.checksum")

    if raw_ref_id is None:
        raw_ref_status = "none"
        exposed_ref = None
    elif expires_dt is not None and expires_dt <= now_dt:
        raw_ref_status = "expired"
        exposed_ref = None
    else:
        raw_ref_status = "available"
        exposed_ref = raw_ref_id

    return {
        "raw_ref_status": raw_ref_status,
        "raw_ref_id": exposed_ref,
        "expires_at": format_utc(expires_dt),
        "expired": raw_ref_status == "expired",
        "collector_version": collector_version,
        "schema_version": schema_version,
        "checksum": checksum,
        "lineage_preserved": True,
    }


def _validate_records(
    raw_records: Any,
    *,
    sources: Mapping[str, Mapping[str, Any]],
    profiles: Mapping[tuple[str, str], Mapping[str, Any]],
    current_tenant_id: str,
    device_id: str,
    now_dt: datetime,
) -> list[dict[str, Any]]:
    if not isinstance(raw_records, list):
        raise SoftwareHistoryContractError("device.records must be a list")
    if len(raw_records) > MAX_RECORDS:
        raise SoftwareHistoryContractError(
            f"device.records exceeds maximum of {MAX_RECORDS}"
        )

    validated: list[dict[str, Any]] = []
    by_id: dict[str, dict[str, Any]] = {}
    revision_keys: set[tuple[str, str, str, str, str, int]] = set()

    for idx, raw in enumerate(raw_records):
        where = f"device.records[{idx}]"
        rec = _mapping(raw, where)
        _check_keys(rec, RECORD_REQUIRED_FIELDS, RECORD_OPTIONAL_FIELDS, where)

        history_id = _non_empty_str(rec["history_id"], f"{where}.history_id")
        if history_id in by_id:
            raise SoftwareHistoryContractError(f"duplicate history_id {history_id!r}")

        installation_id = _uuid(rec["installation_id"], f"{where}.installation_id")
        rec_tenant_id = _uuid(rec["tenant_id"], f"{where}.tenant_id")
        rec_device_id = _uuid(rec["device_id"], f"{where}.device_id")
        if rec_tenant_id != current_tenant_id:
            raise SoftwareHistorySecurityError(
                "cross_tenant_record",
                "software history record belongs to another tenant",
            )
        if rec_device_id != device_id:
            raise SoftwareHistorySecurityError(
                "cross_device_record",
                "software history record belongs to another device",
            )

        profile_kind = rec["profile_kind"]
        if profile_kind not in PROFILE_KINDS:
            raise SoftwareHistoryContractError(f"{where}.profile_kind is unsupported")
        profile_id = _non_empty_str(rec["profile_id"], f"{where}.profile_id")
        profile_decl = profiles.get((profile_kind, profile_id))
        if profile_decl is None:
            raise SoftwareHistoryContractError(
                f"{where}: profile {(profile_kind, profile_id)!r} is not declared"
            )

        sw = _mapping(rec["software"], f"{where}.software")
        _exact_keys(sw, SOFTWARE_FIELDS, f"{where}.software")
        sw_name = _non_empty_str(sw["name"], f"{where}.software.name")
        sw_publisher = _optional_str(sw["publisher"], f"{where}.software.publisher")
        sw_bundle = _optional_str(sw["bundle_id"], f"{where}.software.bundle_id")
        sw_purl = _optional_str(sw["purl"], f"{where}.software.purl")
        sw_pm = _optional_str(sw["package_manager"], f"{where}.software.package_manager")
        software_key = sw_bundle or sw_purl or sw_name

        sighting_kind = rec["sighting_kind"]
        if sighting_kind not in SIGHTING_KINDS:
            raise SoftwareHistoryContractError(f"{where}.sighting_kind is unsupported")

        source = _non_empty_str(rec["source"], f"{where}.source")
        if source not in sources:
            raise SoftwareHistoryContractError(
                f"{where}.source {source!r} is not a declared source"
            )
        source_record_id = _non_empty_str(
            rec["source_record_id"], f"{where}.source_record_id"
        )
        revision = rec["revision"]
        if isinstance(revision, bool) or not isinstance(revision, int) or revision < 1:
            raise SoftwareHistoryContractError(
                f"{where}.revision must be an integer >= 1"
            )
        rev_key = (
            source,
            source_record_id,
            profile_kind,
            profile_id,
            software_key,
            revision,
        )
        if rev_key in revision_keys:
            raise SoftwareHistoryContractError(f"{where}: duplicate revision {rev_key}")
        revision_keys.add(rev_key)

        supersedes = rec["supersedes_history_id"]
        if revision == 1 and supersedes is not None:
            raise SoftwareHistoryContractError(
                f"{where}: revision 1 cannot supersede another history record"
            )
        if revision > 1 and (not isinstance(supersedes, str) or not supersedes.strip()):
            raise SoftwareHistoryContractError(
                f"{where}: revision > 1 must name supersedes_history_id"
            )

        status = rec["status"]
        if status not in RECORD_STATUSES:
            raise SoftwareHistoryContractError(f"{where}.status is unsupported")
        confidence_tier = rec["confidence_tier"]
        if confidence_tier not in CONFIDENCE_TIERS:
            raise SoftwareHistoryContractError(
                f"{where}.confidence_tier is unsupported"
            )
        reason = _optional_str(rec.get("reason"), f"{where}.reason")

        coverage = rec["coverage"]
        present = rec["present"]
        version = rec["version"]
        snapshot_id = rec["snapshot_id"]

        if sighting_kind == "uninstall":
            if (
                coverage is not None
                or present is not None
                or version is not None
                or snapshot_id is not None
            ):
                raise SoftwareHistoryContractError(
                    f"{where}: uninstall sighting must keep coverage, present, version, and snapshot_id null"
                )
            snapshot_key = None
        else:
            if coverage not in SNAPSHOT_COVERAGES:
                raise SoftwareHistoryContractError(
                    f"{where}.coverage must be 'complete' or 'partial' for snapshots"
                )
            if snapshot_id is None:
                raise SoftwareHistoryContractError(
                    f"{where}.snapshot_id is required for snapshots"
                )
            snapshot_key = inst_access.opaque_handle(
                "snap", _uuid(snapshot_id, f"{where}.snapshot_id")
            )
            if status == "unsupported":
                if present is not None or version is not None:
                    raise SoftwareHistoryContractError(
                        f"{where}: unsupported snapshot must have null present and version"
                    )
            else:
                if not isinstance(present, bool):
                    raise SoftwareHistoryContractError(
                        f"{where}.present must be a boolean for snapshots"
                    )
                if present:
                    version = _non_empty_str(version, f"{where}.version")
                elif version is not None:
                    raise SoftwareHistoryContractError(
                        f"{where}: absent snapshot must have null version"
                    )

        observed_dt = (
            parse_instant(rec["observed_at"], f"{where}.observed_at")
            if rec["observed_at"] is not None
            else None
        )
        ingested_dt = parse_instant(rec["ingested_at"], f"{where}.ingested_at")
        catalog_match = _validate_catalog_match(
            rec["catalog_match"], f"{where}.catalog_match"
        )
        evidence = _validate_evidence(rec["evidence"], f"{where}.evidence", now_dt)

        item = {
            "history_id": history_id,
            "installation_key": inst_access.opaque_handle("inst", installation_id),
            "profile_key": profile_decl["profile_key"],
            "profile_kind": profile_kind,
            "profile_id": profile_id,
            "profile_label": profile_decl["label"],
            "profile_visibility": profile_decl["visibility"],
            "profile_visibility_limit": profile_decl["visibility_limit"],
            "software": {
                "name": sw_name,
                "publisher": sw_publisher,
                "bundle_id": sw_bundle,
                "purl": sw_purl,
                "package_manager": sw_pm,
                "software_key": software_key,
            },
            "software_key": software_key,
            "track_key": (profile_kind, profile_id, software_key),
            "sighting_kind": sighting_kind,
            "coverage": coverage,
            "present": present,
            "version": version,
            "snapshot_key": snapshot_key,
            "source": source,
            "source_record_id": source_record_id,
            "revision": revision,
            "supersedes_history_id": supersedes,
            "observed_at": format_utc(observed_dt),
            "observed_dt": observed_dt,
            "observed_time_status": "known" if observed_dt is not None else "unknown",
            "ingested_at": format_utc(ingested_dt),
            "ingested_dt": ingested_dt,
            "status": status,
            "confidence_tier": confidence_tier,
            "reason": reason,
            "catalog_match": catalog_match,
            "evidence": evidence,
        }
        validated.append(item)
        by_id[history_id] = item

    for item in validated:
        sup = item["supersedes_history_id"]
        if sup is not None:
            prior = by_id.get(sup)
            if prior is None:
                raise SoftwareHistoryContractError(
                    f"{item['history_id']}: supersedes unknown history_id {sup!r}"
                )
            if (
                prior["source"] != item["source"]
                or prior["source_record_id"] != item["source_record_id"]
                or prior["track_key"] != item["track_key"]
            ):
                raise SoftwareHistoryContractError(
                    f"{item['history_id']}: supersession must target same source, record, profile, and software"
                )
            if item["revision"] != prior["revision"] + 1:
                raise SoftwareHistoryContractError(
                    f"{item['history_id']}: revision must increment prior revision by 1"
                )
            if item["ingested_dt"] < prior["ingested_dt"]:
                raise SoftwareHistoryContractError(
                    f"{item['history_id']}: correction cannot be ingested before superseded record"
                )

    return validated


def _sort_key(item: Mapping[str, Any]) -> tuple[Any, ...]:
    observed_dt = item["observed_dt"]
    return (
        observed_dt is None,
        observed_dt or MAX_INSTANT,
        item["ingested_dt"],
        item["source"],
        item["source_record_id"],
        item["profile_kind"],
        item["profile_id"],
        item["software_key"],
        item["revision"],
        item["history_id"],
    )


def _annotate_late_arrival(
    records: list[dict[str, Any]],
    *,
    late_threshold_seconds: int,
    as_of_dt: datetime | None,
) -> None:
    for item in records:
        observed_dt: datetime | None = item["observed_dt"]
        ingested_dt: datetime = item["ingested_dt"]
        if observed_dt is None:
            item["late_arrival"] = {
                "is_late": False,
                "label": "Observed time unknown",
                "reasons": [],
                "delay_seconds": None,
                "arrived_after_observed_times": [],
            }
            continue

        delay_seconds = int((ingested_dt - observed_dt).total_seconds())
        reasons: list[str] = []
        later_observed_ingested_earlier = sorted(
            {
                other["observed_at"]
                for other in records
                if other["observed_dt"] is not None
                and other["observed_dt"] > observed_dt
                and other["ingested_dt"] < ingested_dt
            }
        )
        if later_observed_ingested_earlier:
            reasons.append("out_of_order_ingestion")
        if delay_seconds > late_threshold_seconds:
            reasons.append("delayed_ingestion")
        if as_of_dt is not None and ingested_dt > as_of_dt:
            reasons.append("ingested_after_as_of")

        is_late = bool(reasons)
        item["late_arrival"] = {
            "is_late": is_late,
            "label": "Late arrival" if is_late else "On time",
            "reasons": reasons,
            "delay_seconds": delay_seconds,
            "arrived_after_observed_times": later_observed_ingested_earlier,
        }


def _claim_signature(item: Mapping[str, Any]) -> tuple[Any, ...]:
    return (item["sighting_kind"], item["present"], item["version"])


def _evaluate_removal_coverage(
    item: Mapping[str, Any],
    *,
    sources: Mapping[str, Mapping[str, Any]],
    has_presence_conflict: bool,
) -> dict[str, Any]:
    if item["observed_dt"] is None:
        return {
            "removal_status": "coverage_unknown",
            "removal_confirmed": False,
            "removal_implied": False,
            "coverage_status": "unknown",
            "basis": "unknown_observed_time",
            "label": "Coverage unknown (observed time unknown)",
        }

    if has_presence_conflict:
        return {
            "removal_status": "coverage_unknown",
            "removal_confirmed": False,
            "removal_implied": False,
            "coverage_status": "unknown",
            "basis": "same_time_presence_conflict",
            "label": "Coverage unknown (same-time presence conflict)",
        }

    if item["status"] == "unsupported":
        return {
            "removal_status": "coverage_unknown",
            "removal_confirmed": False,
            "removal_implied": False,
            "coverage_status": "unknown",
            "basis": "unsupported_observation",
            "label": "Coverage unknown (unsupported observation)",
        }

    if item["sighting_kind"] == "snapshot" and item["present"] is True:
        return {
            "removal_status": "not_removed",
            "removal_confirmed": False,
            "removal_implied": False,
            "coverage_status": "confirmed" if item["coverage"] == "complete" else "partial",
            "basis": "present_sighting",
            "label": "Present (not removed)",
        }

    # Uninstall or absent snapshot: confirmation requires verified status and complete coverage.
    if item["status"] != "verified":
        return {
            "removal_status": "coverage_unknown",
            "removal_confirmed": False,
            "removal_implied": False,
            "coverage_status": "unknown",
            "basis": "unverified_removal_claim",
            "label": "Coverage unknown (unverified removal claim)",
        }

    if item["sighting_kind"] == "uninstall":
        return {
            "removal_status": "confirmed",
            "removal_confirmed": True,
            "removal_implied": True,
            "coverage_status": "confirmed",
            "basis": "explicit_uninstall",
            "label": "Removal confirmed (explicit uninstall)",
        }

    # Absent snapshot (present is False)
    src = sources[item["source"]]
    profile_vis = item["profile_visibility"]
    if src["permission_lost"] or profile_vis == "denied":
        return {
            "removal_status": "coverage_unknown",
            "removal_confirmed": False,
            "removal_implied": False,
            "coverage_status": "unknown",
            "basis": "permission_lost",
            "label": "Coverage unknown (observation permission lost)",
        }
    if profile_vis != "complete":
        return {
            "removal_status": "coverage_unknown",
            "removal_confirmed": False,
            "removal_implied": False,
            "coverage_status": "unknown",
            "basis": item["profile_visibility_limit"] or "limited_profile_visibility",
            "label": "Coverage unknown (limited profile visibility)",
        }
    if item["coverage"] == "partial" or src["status"] != "ok" or src["permission_state"] != "granted":
        return {
            "removal_status": "coverage_unknown",
            "removal_confirmed": False,
            "removal_implied": False,
            "coverage_status": "unknown",
            "basis": "partial_snapshot_gap",
            "label": "Coverage unknown (partial snapshot gap)",
        }
    return {
        "removal_status": "confirmed",
        "removal_confirmed": True,
        "removal_implied": True,
        "coverage_status": "confirmed",
        "basis": "complete_snapshot_absence",
        "label": "Removal confirmed (complete snapshot absence)",
    }


def _annotate_same_time_duplicates_and_changes(
    records: list[dict[str, Any]],
    *,
    sources: Mapping[str, Mapping[str, Any]],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    superseded_by: dict[str, str] = {}
    for item in records:
        sup = item["supersedes_history_id"]
        if sup is not None:
            superseded_by[sup] = item["history_id"]
    for item in records:
        item["superseded_by"] = superseded_by.get(item["history_id"])
        item["is_current_revision"] = item["history_id"] not in superseded_by

    by_track_instant: dict[tuple[tuple[str, str, str], str], list[dict[str, Any]]] = {}
    for item in records:
        if item["observed_at"] is not None:
            by_track_instant.setdefault((item["track_key"], item["observed_at"]), []).append(
                item
            )

    # Track same-time peers and duplicate-source occurrences per (track_key, observed_at).
    presence_conflict_ids: set[str] = set()
    version_conflict_ids: set[str] = set()
    for item in records:
        obs = item["observed_at"]
        if obs is None:
            item["same_time"] = {
                "is_same_time": False,
                "peer_count": 1,
                "peer_history_ids": [],
                "agreement": "single",
                "distinct_sources": [item["source"]],
            }
            item["duplicate_source"] = {
                "is_duplicate_source": False,
                "duplicate_role": "primary",
                "duplicate_kind": None,
                "peer_history_ids": [],
                "distinct_source_count": 1,
                "agreement": "single",
                "label": "Single source claim",
            }
            continue

        peers = by_track_instant[(item["track_key"], obs)]
        active_peers = [p for p in peers if p["is_current_revision"]]
        distinct_sources = sorted({p["source"] for p in active_peers or peers})

        same_source_peers = [
            p
            for p in peers
            if p["source"] == item["source"] and p["is_current_revision"]
        ]
        if len(same_source_peers) > 1 and item["is_current_revision"]:
            same_source_sigs = {_claim_signature(p) for p in same_source_peers}
            dup_agreement = "agreed" if len(same_source_sigs) == 1 else "disagreed"
            is_primary = same_source_peers[0]["history_id"] == item["history_id"]
            item["duplicate_source"] = {
                "is_duplicate_source": True,
                "duplicate_role": "primary" if is_primary else "duplicate",
                "duplicate_kind": "same_source_same_instant",
                "peer_history_ids": [
                    p["history_id"]
                    for p in same_source_peers
                    if p["history_id"] != item["history_id"]
                ],
                "distinct_source_count": len(distinct_sources),
                "agreement": dup_agreement,
                "label": (
                    "Duplicate source sighting (primary)"
                    if is_primary
                    else "Duplicate source sighting"
                ),
            }
        else:
            item["duplicate_source"] = {
                "is_duplicate_source": False,
                "duplicate_role": "primary",
                "duplicate_kind": None,
                "peer_history_ids": [],
                "distinct_source_count": len(distinct_sources),
                "agreement": "single",
                "label": "Unique source at instant",
            }

        if len(peers) == 1:
            item["same_time"] = {
                "is_same_time": False,
                "peer_count": 1,
                "peer_history_ids": [],
                "agreement": "single",
                "distinct_sources": [item["source"]],
            }
            continue

        if len(active_peers) > 1:
            present_claims = {
                (p["sighting_kind"] == "snapshot" and p["present"] is True)
                for p in active_peers
                if p["status"] != "unsupported"
            }
            versions = {
                p["version"]
                for p in active_peers
                if p["sighting_kind"] == "snapshot" and p["present"] is True
            }
            if len(present_claims) > 1:
                agreement = "disagreed"
                presence_conflict_ids.add(item["history_id"])
            elif len(versions) > 1:
                agreement = "disagreed"
                version_conflict_ids.add(item["history_id"])
            else:
                agreement = "agreed"
        else:
            agreement = "superseded_revision"

        item["same_time"] = {
            "is_same_time": True,
            "peer_count": len(peers),
            "peer_history_ids": [
                p["history_id"] for p in peers if p["history_id"] != item["history_id"]
            ],
            "agreement": agreement,
            "distinct_sources": distinct_sources,
        }

    # Walk records in chronological order per (profile_kind, profile_id, software_key).
    by_id = {item["history_id"]: item for item in records}
    track_state: dict[tuple[str, str, str], dict[str, Any]] = {}
    observed_changes: list[dict[str, Any]] = []

    _change_labels = {
        "initial_observed": "Initial sighting",
        "version_changed": "Version changed",
        "repeated_sighting": "Repeated sighting",
        "corroborated_sighting": "Corroborated sighting",
        "duplicate_source_sighting": "Duplicate source sighting",
        "removed_confirmed": "Removal confirmed",
        "partial_snapshot_gap": "Partial snapshot gap (coverage unknown)",
        "absent_never_observed": "Observed absent (never observed installed)",
        "reinstalled": "Reinstalled",
        "reobserved_after_gap": "Re-observed after coverage gap",
        "corrected": "Corrected",
        "retracted": "Retracted",
        "same_time_conflict": "Same-time conflict",
        "unscheduled_observed_time": "Observed time unknown",
    }

    for item in records:
        item["continuous_state_assumed"] = False
        has_presence_conflict = item["history_id"] in presence_conflict_ids
        has_version_conflict = item["history_id"] in version_conflict_ids
        removal_cov = _evaluate_removal_coverage(
            item, sources=sources, has_presence_conflict=has_presence_conflict
        )
        item["removal_coverage"] = removal_cov

        track_key = item["track_key"]
        st = track_state.setdefault(
            track_key,
            {
                "last_item": None,
                "last_present": None,
                "last_confirmed_removal": None,
                "has_ever_been_present": False,
                "unconfirmed_gap_since_present": False,
                "install_episode": 0,
                "last_episode_version": None,
                "saw_prior_records": [],
            },
        )

        if item["observed_dt"] is None:
            item["install_episode"] = None
            item["change"] = {
                "change_kind": "unscheduled_observed_time",
                "label": _change_labels["unscheduled_observed_time"],
                "previous_history_id": None,
                "previous_sighting_kind": None,
                "previous_version": None,
                "previous_observed_at": None,
                "prior_gap_unconfirmed": False,
                "summary": (
                    f"{item['software']['name']} ({item['profile_label']}) observed time is unknown; "
                    "placed last without inferring continuous state."
                ),
            }
            continue

        prev = st["last_item"]
        prior_gap = False

        if item["supersedes_history_id"] is not None:
            sup = by_id[item["supersedes_history_id"]]
            if item["status"] == "unsupported" or (
                item["sighting_kind"] == "snapshot" and item["present"] is None
            ):
                change_kind = "retracted"
                summary = (
                    f"{item['software']['name']} sighting retracted by revision {item['revision']}."
                )
            else:
                change_kind = "corrected"
                summary = (
                    f"{item['software']['name']} sighting corrected by revision {item['revision']} "
                    f"(version {sup['version']!r} -> {item['version']!r})."
                )
            item["install_episode"] = st["install_episode"] or None
            item["change"] = {
                "change_kind": change_kind,
                "label": _change_labels[change_kind],
                "previous_history_id": sup["history_id"],
                "previous_sighting_kind": sup["sighting_kind"],
                "previous_version": sup["version"],
                "previous_observed_at": sup["observed_at"],
                "prior_gap_unconfirmed": False,
                "summary": summary,
            }
        elif has_presence_conflict or has_version_conflict:
            change_kind = "same_time_conflict"
            if item["sighting_kind"] == "snapshot" and item["present"] is True and st["install_episode"] == 0:
                st["install_episode"] = 1
            item["install_episode"] = st["install_episode"] or None
            item["change"] = {
                "change_kind": change_kind,
                "label": _change_labels[change_kind],
                "previous_history_id": prev["history_id"] if prev else None,
                "previous_sighting_kind": prev["sighting_kind"] if prev else None,
                "previous_version": prev["version"] if prev else None,
                "previous_observed_at": prev["observed_at"] if prev else None,
                "prior_gap_unconfirmed": False,
                "summary": (
                    f"Same-time disagreement for {item['software']['name']} at {item['observed_at']} "
                    "(claims preserved without coercion)."
                ),
            }
        elif (
            item["duplicate_source"]["is_duplicate_source"]
            and item["duplicate_source"]["duplicate_role"] == "duplicate"
            and item["duplicate_source"]["agreement"] == "agreed"
        ):
            change_kind = "duplicate_source_sighting"
            item["install_episode"] = st["install_episode"] or None
            item["change"] = {
                "change_kind": change_kind,
                "label": _change_labels[change_kind],
                "previous_history_id": prev["history_id"] if prev else None,
                "previous_sighting_kind": prev["sighting_kind"] if prev else None,
                "previous_version": prev["version"] if prev else None,
                "previous_observed_at": prev["observed_at"] if prev else None,
                "prior_gap_unconfirmed": False,
                "summary": (
                    f"Duplicate {item['source']} sighting for {item['software']['name']} at "
                    f"{item['observed_at']} (distinct source count stays {item['duplicate_source']['distinct_source_count']})."
                ),
            }
        elif prev is not None and prev["observed_at"] == item["observed_at"] and item["same_time"]["agreement"] == "agreed":
            change_kind = "corroborated_sighting"
            item["install_episode"] = st["install_episode"] or None
            item["change"] = {
                "change_kind": change_kind,
                "label": _change_labels[change_kind],
                "previous_history_id": prev["history_id"],
                "previous_sighting_kind": prev["sighting_kind"],
                "previous_version": prev["version"],
                "previous_observed_at": prev["observed_at"],
                "prior_gap_unconfirmed": False,
                "summary": (
                    f"{item['source']} corroborated {item['software']['name']} at {item['observed_at']}."
                ),
            }
        elif item["sighting_kind"] == "snapshot" and item["present"] is True:
            was_confirmed_removed = (
                st["last_confirmed_removal"] is not None
                and (
                    st["last_present"] is None
                    or st["last_confirmed_removal"]["observed_dt"]
                    >= st["last_present"]["observed_dt"]
                )
            )
            if not st["has_ever_been_present"]:
                st["install_episode"] = 1
                change_kind = "initial_observed"
                summary = (
                    f"Initial sighting of {item['software']['name']} v{item['version']} "
                    f"in {item['profile_label']}."
                )
            elif was_confirmed_removed:
                st["install_episode"] += 1
                change_kind = "reinstalled"
                summary = (
                    f"{item['software']['name']} v{item['version']} reinstalled "
                    f"(episode {st['install_episode']}) after confirmed removal at "
                    f"{st['last_confirmed_removal']['observed_at']}."
                )
            elif st["unconfirmed_gap_since_present"]:
                prior_gap = True
                change_kind = "reobserved_after_gap"
                summary = (
                    f"{item['software']['name']} v{item['version']} re-observed after an "
                    "unconfirmed partial snapshot gap (no removal confirmed)."
                )
            elif st["last_episode_version"] != item["version"]:
                change_kind = "version_changed"
                summary = (
                    f"{item['software']['name']} changed version from "
                    f"{st['last_episode_version']!r} to {item['version']!r}."
                )
            else:
                change_kind = "repeated_sighting"
                summary = (
                    f"{item['software']['name']} v{item['version']} observed again at "
                    f"{item['observed_at']}."
                )

            item["install_episode"] = st["install_episode"]
            item["change"] = {
                "change_kind": change_kind,
                "label": _change_labels[change_kind],
                "previous_history_id": prev["history_id"] if prev else None,
                "previous_sighting_kind": prev["sighting_kind"] if prev else None,
                "previous_version": st["last_episode_version"] if prev else None,
                "previous_observed_at": prev["observed_at"] if prev else None,
                "prior_gap_unconfirmed": prior_gap,
                "summary": summary,
            }
            if item["is_current_revision"]:
                st["has_ever_been_present"] = True
                st["last_present"] = item
                st["unconfirmed_gap_since_present"] = False
                st["last_episode_version"] = item["version"]
        elif removal_cov["removal_confirmed"]:
            change_kind = "removed_confirmed"
            item["install_episode"] = st["install_episode"] or None
            item["change"] = {
                "change_kind": change_kind,
                "label": _change_labels[change_kind],
                "previous_history_id": prev["history_id"] if prev else None,
                "previous_sighting_kind": prev["sighting_kind"] if prev else None,
                "previous_version": st["last_episode_version"],
                "previous_observed_at": prev["observed_at"] if prev else None,
                "prior_gap_unconfirmed": False,
                "summary": (
                    f"Confirmed removal of {item['software']['name']} via {removal_cov['basis']} "
                    f"at {item['observed_at']}."
                ),
            }
            if item["is_current_revision"]:
                st["last_confirmed_removal"] = item
                st["unconfirmed_gap_since_present"] = False
        elif (
            not st["has_ever_been_present"]
            and removal_cov["coverage_status"] == "confirmed"
        ):
            change_kind = "absent_never_observed"
            item["install_episode"] = None
            item["removal_coverage"] = {
                "removal_status": "not_removed",
                "removal_confirmed": False,
                "removal_implied": False,
                "coverage_status": "confirmed",
                "basis": "complete_snapshot_never_observed",
                "label": "Absent (never observed installed)",
            }
            item["change"] = {
                "change_kind": change_kind,
                "label": _change_labels[change_kind],
                "previous_history_id": prev["history_id"] if prev else None,
                "previous_sighting_kind": prev["sighting_kind"] if prev else None,
                "previous_version": None,
                "previous_observed_at": prev["observed_at"] if prev else None,
                "prior_gap_unconfirmed": False,
                "summary": (
                    f"{item['software']['name']} confirmed absent in complete snapshot "
                    "(never observed installed)."
                ),
            }
        else:
            change_kind = "partial_snapshot_gap"
            item["install_episode"] = st["install_episode"] or None
            item["change"] = {
                "change_kind": change_kind,
                "label": _change_labels[change_kind],
                "previous_history_id": prev["history_id"] if prev else None,
                "previous_sighting_kind": prev["sighting_kind"] if prev else None,
                "previous_version": st["last_episode_version"],
                "previous_observed_at": prev["observed_at"] if prev else None,
                "prior_gap_unconfirmed": False,
                "summary": (
                    f"{item['software']['name']} absent during {removal_cov['basis']}; "
                    "removal not confirmed (coverage unknown)."
                ),
            }
            if item["is_current_revision"] and st["has_ever_been_present"]:
                st["unconfirmed_gap_since_present"] = True

        if item["is_current_revision"]:
            st["last_item"] = item
        st["saw_prior_records"].append(item)

        if item["change"]["change_kind"] not in {"repeated_sighting"}:
            observed_changes.append(
                {
                    "history_id": item["history_id"],
                    "installation_key": item["installation_key"],
                    "profile_key": item["profile_key"],
                    "profile_kind": item["profile_kind"],
                    "software_name": item["software"]["name"],
                    "software_key": item["software_key"],
                    "observed_at": item["observed_at"],
                    "ingested_at": item["ingested_at"],
                    "source": item["source"],
                    "change_kind": item["change"]["change_kind"],
                    "label": item["change"]["label"],
                    "install_episode": item["install_episode"],
                    "previous_version": item["change"]["previous_version"],
                    "current_version": item["version"],
                    "removal_status": item["removal_coverage"]["removal_status"],
                    "removal_confirmed": item["removal_coverage"]["removal_confirmed"],
                    "coverage_status": item["removal_coverage"]["coverage_status"],
                    "prior_gap_unconfirmed": item["change"]["prior_gap_unconfirmed"],
                    "summary": item["change"]["summary"],
                }
            )

    # Build per-(profile, software) removal & coverage summary using latest active record.
    removal_assessments: list[dict[str, Any]] = []
    grouped: dict[tuple[str, str, str], list[dict[str, Any]]] = {}
    for item in records:
        grouped.setdefault(item["track_key"], []).append(item)
    for track_key in sorted(grouped):
        track_items = grouped[track_key]
        scheduled_active = [
            x for x in track_items if x["observed_dt"] is not None and x["is_current_revision"]
        ]
        latest = scheduled_active[-1] if scheduled_active else track_items[-1]
        distinct_sources = sorted({x["source"] for x in track_items})
        max_episode = max(
            (x["install_episode"] for x in track_items if x["install_episode"] is not None),
            default=0,
        )
        uncertainty_reasons = sorted(
            {
                x["removal_coverage"]["basis"]
                for x in track_items
                if x["removal_coverage"]["removal_status"] == "coverage_unknown"
            }
        )
        removal_assessments.append(
            {
                "installation_key": latest["installation_key"],
                "profile_key": latest["profile_key"],
                "profile_kind": latest["profile_kind"],
                "profile_label": latest["profile_label"],
                "software_name": latest["software"]["name"],
                "software_key": latest["software_key"],
                "latest_history_id": latest["history_id"],
                "latest_observed_at": latest["observed_at"],
                "removal_status": latest["removal_coverage"]["removal_status"],
                "removal_confirmed": latest["removal_coverage"]["removal_confirmed"],
                "coverage_status": latest["removal_coverage"]["coverage_status"],
                "basis": latest["removal_coverage"]["basis"],
                "label": latest["removal_coverage"]["label"],
                "install_episodes": max_episode,
                "has_partial_gap": any(
                    x["change"]["change_kind"] == "partial_snapshot_gap" for x in track_items
                ),
                "has_duplicate_source": any(
                    x["duplicate_source"]["is_duplicate_source"] for x in track_items
                ),
                "distinct_sources": distinct_sources,
                "uncertainty_reasons": uncertainty_reasons,
            }
        )

    return observed_changes, removal_assessments


def _catalog_matches_summary(records: list[dict[str, Any]]) -> dict[str, Any]:
    matched: dict[str, dict[str, Any]] = {}
    unresolved: list[dict[str, Any]] = []
    unverified: list[dict[str, Any]] = []
    unmatched: list[dict[str, Any]] = []

    for item in records:
        cm = item["catalog_match"]
        if cm["status"] == "matched":
            entry = matched.setdefault(
                cm["catalog_id"],
                {
                    "catalog_id": cm["catalog_id"],
                    "software_name": item["software"]["name"],
                    "history_ids": [],
                },
            )
            entry["history_ids"].append(item["history_id"])
        elif cm["status"] == "unresolved":
            unresolved.append(
                {
                    "history_id": item["history_id"],
                    "software_name": item["software"]["name"],
                    "merged": False,
                    "candidates": cm["candidates"],
                    "reason": cm["reason"],
                }
            )
        elif cm["status"] == "unverified":
            unverified.append(
                {
                    "history_id": item["history_id"],
                    "software_name": item["software"]["name"],
                    "catalog_id": cm["catalog_id"],
                    "match_confidence": cm["match_confidence"],
                    "reason": cm["reason"],
                }
            )
        else:
            unmatched.append(
                {
                    "history_id": item["history_id"],
                    "software_name": item["software"]["name"],
                    "reason": cm["reason"],
                }
            )

    return {
        "matched": list(matched.values()),
        "unresolved": unresolved,
        "unverified": unverified,
        "unmatched": unmatched,
        "unresolved_kept_distinct": True,
    }


def _collect_caveats(records: list[dict[str, Any]]) -> list[dict[str, str]]:
    caveats: list[dict[str, str]] = []
    for item in records:
        hid = item["history_id"]
        if item["late_arrival"]["is_late"]:
            caveats.append(
                {
                    "code": f"late_arrival:{hid}",
                    "message": (
                        f"Sighting {hid} ({item['software']['name']}) arrived late "
                        f"({', '.join(item['late_arrival']['reasons'])})."
                    ),
                }
            )
        if item["observed_time_status"] == "unknown":
            caveats.append(
                {
                    "code": f"unknown_observed_time:{hid}",
                    "message": (
                        f"Sighting {hid} ({item['software']['name']}) has no observed_at timestamp "
                        "and is placed last."
                    ),
                }
            )
        if (
            item["duplicate_source"]["is_duplicate_source"]
            and item["duplicate_source"]["duplicate_role"] == "duplicate"
        ):
            caveats.append(
                {
                    "code": f"duplicate_source:{hid}",
                    "message": (
                        f"Sighting {hid} duplicates {item['source']} claim at "
                        f"{item['observed_at']}; preserved without inflating distinct sources."
                    ),
                }
            )
        if item["same_time"]["agreement"] == "disagreed":
            caveats.append(
                {
                    "code": f"same_time_conflict:{hid}",
                    "message": (
                        f"Sighting {hid} ({item['software']['name']}) disagrees with another "
                        f"claim at {item['observed_at']}."
                    ),
                }
            )
        if item["removal_coverage"]["removal_status"] == "coverage_unknown":
            caveats.append(
                {
                    "code": f"coverage_unknown:{hid}",
                    "message": (
                        f"Sighting {hid} ({item['software']['name']}) has unknown coverage "
                        f"({item['removal_coverage']['basis']}); removal is not confirmed."
                    ),
                }
            )
        if item["status"] == "unverified":
            caveats.append(
                {
                    "code": f"unverified_observation:{hid}",
                    "message": (
                        f"Sighting {hid} ({item['software']['name']}) from {item['source']} "
                        "is unverified."
                    ),
                }
            )
        if item["evidence"]["expired"]:
            caveats.append(
                {
                    "code": f"expired_evidence:{hid}",
                    "message": (
                        f"Raw evidence for sighting {hid} expired at "
                        f"{item['evidence']['expires_at']} and is withheld."
                    ),
                }
            )
        if item["catalog_match"]["status"] == "unresolved":
            caveats.append(
                {
                    "code": f"unresolved_catalog_match:{hid}",
                    "message": (
                        f"Catalog match for sighting {hid} is unresolved "
                        "and kept distinct from matched entries."
                    ),
                }
            )
    return caveats


def _public_record(item: Mapping[str, Any]) -> dict[str, Any]:
    return {
        "history_id": item["history_id"],
        "installation_key": item["installation_key"],
        "profile_key": item["profile_key"],
        "profile_kind": item["profile_kind"],
        "profile_label": item["profile_label"],
        "software": dict(item["software"]),
        "sighting_kind": item["sighting_kind"],
        "coverage": item["coverage"],
        "present": item["present"],
        "version": item["version"],
        "snapshot_key": item["snapshot_key"],
        "source": item["source"],
        "source_record_id": item["source_record_id"],
        "revision": item["revision"],
        "supersedes_history_id": item["supersedes_history_id"],
        "superseded_by": item["superseded_by"],
        "is_current_revision": item["is_current_revision"],
        "observed_at": item["observed_at"],
        "observed_time_status": item["observed_time_status"],
        "ingested_at": item["ingested_at"],
        "status": item["status"],
        "confidence_tier": item["confidence_tier"],
        "reason": item["reason"],
        "continuous_state_assumed": item["continuous_state_assumed"],
        "install_episode": item["install_episode"],
        "late_arrival": dict(item["late_arrival"]),
        "duplicate_source": dict(item["duplicate_source"]),
        "same_time": dict(item["same_time"]),
        "removal_coverage": dict(item["removal_coverage"]),
        "change": dict(item["change"]),
        "catalog_match": dict(item["catalog_match"]),
        "evidence": dict(item["evidence"]),
    }


def classify_boundary_state(
    *,
    http_status: int | None = None,
    code: str | None = None,
    elapsed_ms: int = 0,
    loading: bool = False,
    item_count: int | None = None,
) -> dict[str, Any]:
    """Classify loading/slow/ready/empty/denied/error boundary states safely."""
    if loading:
        status = "slow" if elapsed_ms >= SLOW_THRESHOLD_MS else "loading"
        aria = shell_a11y.announce(status)
        return {
            "status": status,
            "code": None,
            "retryable": False,
            "aria_busy": True,
            "aria": {**aria, "aria_atomic": True},
        }
    if http_status is not None and http_status != 200:
        if code is not None:
            spec = ERROR_CATALOG.get(code)
            resolved_code = spec.code if spec else code
        else:
            default_code = DEFAULT_STATUS_CODE.get(http_status)
            spec = ERROR_CATALOG.get(default_code) if default_code else None
            resolved_code = spec.code if spec else "UAD_UNKNOWN"
        retryable = spec.retryable if spec else False
        status = "denied" if http_status in DENIED_HTTP_STATUSES else "error"
        aria = shell_a11y.announce(status, spec.code if spec else None)
        return {
            "status": status,
            "code": resolved_code,
            "retryable": retryable,
            "aria_busy": False,
            "aria": {**aria, "aria_atomic": True},
        }
    status = "empty" if (item_count is not None and item_count == 0) else "ready"
    aria = shell_a11y.announce(status)
    return {
        "status": status,
        "code": None,
        "retryable": False,
        "aria_busy": False,
        "aria": {**aria, "aria_atomic": True},
    }


def build_software_history(
    payload: Any,
    *,
    path: str,
    current_tenant_id: str,
    now: int | str,
    scopes: frozenset[str] | set[str] | None = None,
    late_threshold_seconds: int = DEFAULT_LATE_THRESHOLD_SECONDS,
    as_of: str | None = None,
) -> dict[str, Any]:
    """Build the tenant-scoped software install sighting/change history view."""
    route = parse_history_route(path)
    document = _mapping(payload, "payload")
    _exact_keys(document, PAYLOAD_FIELDS, "payload")
    membership = document["membership"]
    device = document["device"]
    device_tenant = device.get("tenant_id") if isinstance(device, Mapping) else None

    state = inst_access.evaluate_access(
        current_tenant_id=current_tenant_id,
        membership=membership,
        device_tenant_id=device_tenant,
        scopes=scopes,
    )
    if state.allowed and (
        not isinstance(device, Mapping)
        or device.get("selection_key") != route.selection_key
    ):
        state = inst_access.deny_selection()

    now_dt = (
        datetime.fromtimestamp(now, tz=timezone.utc)
        if isinstance(now, int) and not isinstance(now, bool)
        else parse_instant(now, "now")
    )
    as_of_dt = parse_instant(as_of, "as_of") if as_of is not None else None
    if (
        isinstance(late_threshold_seconds, bool)
        or not isinstance(late_threshold_seconds, int)
        or late_threshold_seconds < 0
    ):
        raise SoftwareHistoryContractError(
            "late_threshold_seconds must be an integer >= 0"
        )

    base: dict[str, Any] = {
        "contract_version": CONTRACT_VERSION,
        "plane": TENANT_PLANE,
        "route": {
            "path": route.path,
            "selection_key": route.selection_key,
            "query": route.canonical_query(),
            "url_safe": True,
        },
        "access": {
            "status": "authorized" if state.allowed else "denied",
            "code": state.code,
            "message": state.message,
            "aria": state.aria,
        },
        "page": {
            "title": PAGE_TITLE,
            "heading": {"level": 1, "id": PAGE_HEADING_ID, "text": PAGE_TITLE},
            "main_landmark": MAIN_LANDMARK,
            "landmarks": [dict(landmark) for landmark in shell_a11y.LANDMARKS],
            "skip_link": dict(shell_a11y.SKIP_LINK),
        },
        "capabilities": {
            "read_only": True,
            "passive_only": True,
            "compute_opt_in_required": True,
            "actions": [],
        },
        "live_regions": [dict(region) for region in shell_a11y.LIVE_REGIONS],
        "wcag": {
            "heading_levels": [1, 2],
            "list_role": "list",
            "listitem_role": "listitem",
            "regions_labeled": True,
            "live_regions_present": True,
            "status_text_not_color_only": True,
            "keyboard": list(shell_a11y.KEYBOARD),
            "target_size_px": shell_a11y.TARGET_SIZE_PX,
            "breakpoints_px": dict(shell_a11y.BREAKPOINTS_PX),
            "criteria": list(shell_a11y.WCAG_CRITERIA),
        },
    }

    if not state.allowed:
        base["boundary"] = classify_boundary_state(http_status=403, code="UAD_AUTH_FORBIDDEN")
        base["content"] = {
            "state": "denied",
            "timeline": None,
            "caveats": [{"code": state.code, "message": state.message}],
        }
        base["headings"] = [{"level": 1, "id": PAGE_HEADING_ID, "text": PAGE_TITLE}]
        return base

    device_map = _mapping(device, "device")
    _exact_keys(device_map, DEVICE_FIELDS, "device")
    device_id = _uuid(device_map["device_id"], "device.device_id")

    sources_raw = _mapping(device_map["sources"], "device.sources")
    if not sources_raw or len(sources_raw) > MAX_SOURCES:
        raise SoftwareHistoryContractError(
            f"device.sources must have 1..{MAX_SOURCES} entries"
        )
    sources = [
        _validate_source(name, raw, now_dt)
        for name, raw in sorted(sources_raw.items())
    ]
    sources_by_name = {s["source"]: s for s in sources}

    profiles_by_key = _validate_profiles(device_map["profiles"])
    profiles_summary = [
        {
            "profile_key": prof["profile_key"],
            "profile_kind": prof["profile_kind"],
            "label": prof["label"],
            "visibility": prof["visibility"],
            "visibility_limit": prof["visibility_limit"],
        }
        for _, prof in sorted(profiles_by_key.items())
    ]

    records = _validate_records(
        device_map["records"],
        sources=sources_by_name,
        profiles=profiles_by_key,
        current_tenant_id=current_tenant_id,
        device_id=device_id,
        now_dt=now_dt,
    )
    records.sort(key=_sort_key)

    _annotate_late_arrival(
        records,
        late_threshold_seconds=late_threshold_seconds,
        as_of_dt=as_of_dt,
    )
    observed_changes, removal_assessments = _annotate_same_time_duplicates_and_changes(
        records, sources=sources_by_name
    )

    filtered = records
    if route.profile_kind is not None:
        filtered = [r for r in filtered if r["profile_kind"] == route.profile_kind]
    if route.removal_status is not None:
        filtered = [
            r
            for r in filtered
            if r["removal_coverage"]["removal_status"] == route.removal_status
        ]
    if route.late_only:
        filtered = [r for r in filtered if r["late_arrival"]["is_late"]]

    visible_ids = {r["history_id"] for r in filtered}
    visible_changes = [c for c in observed_changes if c["history_id"] in visible_ids]
    public_entries = [_public_record(item) for item in filtered]
    catalog_matches = _catalog_matches_summary(filtered)
    caveats = _collect_caveats(filtered)

    boundary = classify_boundary_state(item_count=len(public_entries))
    summary = {
        "total_records": len(records),
        "visible_records": len(public_entries),
        "observed_change_count": len(visible_changes),
        "confirmed_removal_count": sum(
            1 for item in filtered if item["removal_coverage"]["removal_confirmed"]
        ),
        "coverage_unknown_count": sum(
            1
            for item in filtered
            if item["removal_coverage"]["removal_status"] == "coverage_unknown"
        ),
        "reinstall_count": sum(
            1 for item in filtered if item["change"]["change_kind"] == "reinstalled"
        ),
        "duplicate_source_count": sum(
            1
            for item in filtered
            if item["duplicate_source"]["is_duplicate_source"]
            and item["duplicate_source"]["duplicate_role"] == "duplicate"
        ),
        "partial_gap_count": sum(
            1
            for item in filtered
            if item["change"]["change_kind"] == "partial_snapshot_gap"
        ),
        "late_arrival_count": sum(
            1 for item in filtered if item["late_arrival"]["is_late"]
        ),
        "same_time_count": sum(
            1 for item in filtered if item["same_time"]["is_same_time"]
        ),
        "unknown_observed_time_count": sum(
            1 for item in filtered if item["observed_time_status"] == "unknown"
        ),
        "expired_evidence_count": sum(
            1 for item in filtered if item["evidence"]["expired"]
        ),
        "unverified_count": sum(
            1 for item in filtered if item["status"] == "unverified"
        ),
        "unresolved_catalog_match_count": len(catalog_matches["unresolved"]),
    }

    timeline_doc = {
        "ordering": (
            "observed_at ASC NULLS LAST, ingested_at ASC, source ASC, source_record_id ASC, "
            "profile_kind ASC, profile_id ASC, software_key ASC, revision ASC, history_id ASC"
        ),
        "continuous_state_assumed": False,
        "entries": public_entries,
        "observed_changes": visible_changes,
        "removal_assessments": removal_assessments,
        "catalog_matches": catalog_matches,
        "sources": sources,
        "profiles": profiles_summary,
        "summary": summary,
    }
    shell_security.assert_no_private_keys(timeline_doc, "timeline")

    base["boundary"] = boundary
    base["content"] = {
        "state": boundary["status"],
        "timeline": timeline_doc,
        "caveats": caveats,
    }
    base["headings"] = [
        {"level": 1, "id": PAGE_HEADING_ID, "text": PAGE_TITLE},
        {"level": 2, "id": "timeline-heading", "text": "Sighting timeline"},
        {"level": 2, "id": "changes-heading", "text": "Observed changes"},
        {
            "level": 2,
            "id": "removal-coverage-heading",
            "text": "Removal and coverage status",
        },
        {"level": 2, "id": "catalog-matches-heading", "text": "Catalog matches"},
        {"level": 2, "id": "sources-heading", "text": "Sources"},
        {"level": 2, "id": "caveats-heading", "text": "Caveats"},
    ]
    return base


def apply_patch(document: Any, patch: list[list[Any]]) -> Any:
    """Apply fixture patches: ``[path..., value]``; ``__delete__`` removes a key."""
    result = json.loads(json.dumps(document))
    for step in patch:
        *path, value = step
        target = result
        for segment in path[:-1]:
            target = target[segment]
        key = path[-1]
        if value == DELETE:
            del target[key]
        elif isinstance(target, list) and key == len(target):
            target.append(value)
        else:
            target[key] = value
    return result


def load_fixture(path: str | Path) -> dict[str, Any]:
    """Read and validate the synthetic software history fixture."""
    source = Path(path)
    try:
        document = json.loads(source.read_text(encoding="utf-8"))
    except OSError as exc:
        raise SoftwareHistoryContractError(
            f"{source}: cannot read fixture: {exc}"
        ) from exc
    except json.JSONDecodeError as exc:
        raise SoftwareHistoryContractError(f"{source}: invalid JSON: {exc}") from exc
    if not isinstance(document, dict) or document.get("synthetic") is not True:
        raise SoftwareHistoryContractError("fixture must be a synthetic object")
    for field in ("tenants", "now", "selection_key", "base", "cases", "routes", "states"):
        if field not in document:
            raise SoftwareHistoryContractError(f"fixture is missing {field!r}")
    for group in ("cases", "routes", "states"):
        entries = document[group]
        if not isinstance(entries, list) or not entries:
            raise SoftwareHistoryContractError(f"fixture.{group} must be a non-empty list")
        ids = [item.get("id") for item in entries]
        if len(set(ids)) != len(ids) or not all(
            isinstance(item_id, str) and item_id for item_id in ids
        ):
            raise SoftwareHistoryContractError(
                f"fixture.{group} ids must be unique non-empty strings"
            )
    return document


def render_change_rule_table() -> str:
    """Render the observed software change & removal/coverage rules as Markdown."""
    lines = [
        "| change_kind | sighting condition | removal_status | state continuity rule |",
        "|---|---|---|---|",
    ]
    for kind, cond, rem, rule in CHANGE_RULE_ROWS:
        lines.append(f"| `{kind}` | {cond} | {rem} | {rule} |")
    return "\n".join(lines)


def render_boundary_table() -> str:
    """Render the shell boundary expectations as Markdown."""
    rows = [
        ("loading", "loading=True, elapsed_ms=400", "loading", "polite", True),
        ("slow", "loading=True, elapsed_ms=1500", "slow", "polite", True),
        ("ready", "http_status=200, item_count=2", "ready", "polite", False),
        ("empty", "http_status=200, item_count=0", "empty", "polite", False),
        ("denied-403", "http_status=403, code=UAD_AUTH_FORBIDDEN", "denied", "assertive", False),
        ("error-503", "http_status=503, code=UAD_DEPENDENCY_UNAVAILABLE", "error", "assertive", False),
        ("error-404", "http_status=404, code=UAD_RESOURCE_NOT_FOUND", "error", "assertive", False),
    ]
    lines = ["| state | input | boundary | politeness | aria_busy |", "|---|---|---|---|---|"]
    for name, cond, status, politeness, busy in rows:
        lines.append(f"| `{name}` | {cond} | {status} | {politeness} | {busy} |")
    return "\n".join(lines)


def render_case_table(fixture: Mapping[str, Any]) -> str:
    """Render the fixture software history cases as Markdown."""
    lines = ["| case | access | state | expected highlights |", "|---|---|---|---|"]
    for case in fixture["cases"]:
        exp = case["expected"]
        highlights = exp.get("highlights", "-")
        lines.append(
            f"| `{case['id']}` | {exp['access']} | {exp['state']} | {highlights} |"
        )
    return "\n".join(lines)
