"""Hardware observation fact timeline view model (E15-10, UAD-E15-WP10-T01, #1095).

Stdlib only (Python 3.12+). Presents a tenant-scoped device hardware fact
timeline ordered by ``observed_at`` with explicit late-arrival labels,
attributed facts and differences, expired-evidence protection, and unresolved
product matches kept distinct:

- access is evaluated first (tenant + membership + opaque ``dev_`` selection
  handle); a denial renders zero stale timeline data;
- observations are ordered deterministically by ``observed_at ASC NULLS LAST``,
  ``ingested_at ASC``, ``source ASC``, ``source_record_id ASC``,
  ``attribute ASC``, ``revision ASC``, ``history_id ASC``;
- unknown ``observed_at`` values remain ``null`` and are placed last, never
  synthesized from ``ingested_at``;
- late arrivals are labeled explicitly with non-color-only text and reasons
  (``out_of_order_ingestion``, ``delayed_ingestion``, ``ingested_after_as_of``);
- same-time observations keep every attributed record and mark same-instant
  disagreements without coercing to a single winner;
- expired evidence reports ``raw_ref_status = "expired"``, withholds the raw
  reference token, and adds an explicit caveat;
- unresolved product matches and unknown revisions remain distinct and never
  merge into resolved product/revision matches;
- no private unit/device/tenant identifiers appear in routes or rendered views,
  and capabilities remain strictly passive (read-only, no actions).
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
from apps.dashboard.devices.details import device_details_access as access  # noqa: E402

CONTRACT_VERSION = "1.0.0"
PAGE_TITLE = "Hardware observation history"
PAGE_HEADING_ID = "hardware-history-heading"
MAIN_LANDMARK = "main-content"
TENANT_PLANE = "private_user_device"
SLOW_THRESHOLD_MS = 1500
DEFAULT_LATE_THRESHOLD_SECONDS = 3600

MIN_INSTANT = datetime(1970, 1, 1, tzinfo=timezone.utc)
MAX_INSTANT = datetime(9999, 12, 31, 23, 59, 59, tzinfo=timezone.utc)
_EXPLICIT_INSTANT_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(:\d{2}(\.\d{1,6})?)?(Z|[+-]\d{2}:\d{2})$"
)

HARDWARE_ATTRIBUTES: tuple[tuple[str, str], ...] = (
    ("board.model", "Board model"),
    ("board.revision", "Board revision"),
    ("cpu.brand", "CPU brand"),
    ("cpu.cores", "CPU cores"),
    ("disk.bytes", "Disk capacity"),
    ("gpu.model", "GPU model"),
    ("memory.bytes", "Memory capacity"),
)
ATTRIBUTE_LABELS = dict(HARDWARE_ATTRIBUTES)
ALLOWED_ATTRIBUTES = frozenset(ATTRIBUTE_LABELS)
ALLOWED_QUERY_KEYS = frozenset({"attribute", "late_only"})

RECORD_STATUSES = frozenset({"verified", "unverified", "unsupported"})
CONFIDENCE_TIERS = frozenset(
    {"exact", "high", "medium", "low", "unverified", "unknown"}
)
PRODUCT_MATCH_STATUSES = frozenset({"resolved", "unresolved", "unmatched"})
REVISION_STATUSES = frozenset({"evidenced", "unresolved", "unknown"})
SOURCE_STATUSES = frozenset(
    {"ok", "partial", "denied", "error", "loading", "unsupported"}
)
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
MAX_RECORDS = 500
MAX_CANDIDATES = 20

PAYLOAD_FIELDS = frozenset({"membership", "device"})
DEVICE_FIELDS = frozenset(
    {"selection_key", "tenant_id", "sources", "records"}
)
SOURCE_FIELDS = frozenset({"status", "refreshed_at", "expected"})
RECORD_REQUIRED_FIELDS = frozenset(
    {
        "history_id",
        "attribute",
        "value",
        "source",
        "source_record_id",
        "revision",
        "supersedes_history_id",
        "observed_at",
        "ingested_at",
        "status",
        "confidence_tier",
        "product_match",
        "evidence",
    }
)
RECORD_OPTIONAL_FIELDS = frozenset({"reason"})
PRODUCT_MATCH_REQUIRED_FIELDS = frozenset(
    {
        "status",
        "product_id",
        "revision_id",
        "revision_status",
        "revision_label",
        "candidates",
    }
)
PRODUCT_MATCH_OPTIONAL_FIELDS = frozenset({"reason"})
CANDIDATE_FIELDS = frozenset({"product_id", "revision_id", "revision_label"})
EVIDENCE_REQUIRED_FIELDS = frozenset(
    {
        "raw_ref_id",
        "expires_at",
        "collector_version",
        "schema_version",
    }
)
EVIDENCE_OPTIONAL_FIELDS = frozenset({"checksum"})

DELETE = "__delete__"


class HardwareHistoryContractError(ValueError):
    """Raised when a route, query, or payload violates the hardware history contract."""


class HardwareHistorySecurityError(HardwareHistoryContractError):
    """Raised when a URL or output would leak private identifiers or raw refs."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message


@dataclass(frozen=True)
class HistoryRoute:
    """Validated route selection key and public query filters."""

    selection_key: str
    path: str
    attribute: str | None = None
    late_only: bool = False

    def canonical_query(self) -> str:
        pairs: list[tuple[str, str]] = []
        if self.attribute is not None:
            pairs.append(("attribute", self.attribute))
        if self.late_only:
            pairs.append(("late_only", "true"))
        return urlencode(pairs, quote_via=quote)


def parse_instant(value: Any, name: str) -> datetime:
    """Parse an explicit-offset ISO-8601 instant and return UTC datetime."""
    if not isinstance(value, str) or not _EXPLICIT_INSTANT_RE.fullmatch(value):
        raise HardwareHistoryContractError(
            f"{name} must be an ISO-8601 timestamp with explicit UTC offset"
        )
    try:
        moment = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise HardwareHistoryContractError(f"{name} is not a valid timestamp") from exc
    try:
        moment = moment.astimezone(timezone.utc)
    except OverflowError as exc:
        raise HardwareHistoryContractError(f"{name} is out of range") from exc
    if not MIN_INSTANT <= moment <= MAX_INSTANT:
        raise HardwareHistoryContractError(f"{name} is out of range")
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


def parse_history_route(path: str) -> HistoryRoute:
    """Validate ``/devices/{selection_key}/history/hardware`` and public query state."""
    if (
        not isinstance(path, str)
        or not path.startswith("/")
        or "://" in path
        or "#" in path
        or any(char.isspace() for char in path)
    ):
        raise HardwareHistoryContractError(
            "route must be an absolute path without whitespace"
        )
    base, _, query = path.partition("?")
    if any(segment in {".", ".."} for segment in base.split("/")):
        raise HardwareHistoryContractError("path traversal is not allowed")

    segments = [segment for segment in base.split("/") if segment]
    if (
        len(segments) != 4
        or segments[0] != "devices"
        or segments[2] != "history"
        or segments[3] != "hardware"
    ):
        raise HardwareHistoryContractError(
            "expected route /devices/{selection_key}/history/hardware"
        )
    selection_key = segments[1]
    if shell_security.private_value_kind(selection_key) is not None:
        raise HardwareHistorySecurityError(
            "private_value_in_url",
            "the selection key looks like a private identifier",
        )
    if not access.SELECTION_KEY_PATTERN.fullmatch(selection_key):
        raise HardwareHistoryContractError(
            "selection key must be an opaque dev_ handle"
        )

    attribute: str | None = None
    late_only = False
    if query:
        seen_keys: set[str] = set()
        for key, value in parse_qsl(query, keep_blank_values=True, strict_parsing=False):
            if key in seen_keys:
                raise HardwareHistoryContractError(f"duplicate query key {key!r}")
            seen_keys.add(key)
            if (
                shell_security.normalize_key(key)
                in shell_security.FORBIDDEN_PRIVATE_KEYS
                or shell_security.private_value_kind(value) is not None
            ):
                raise HardwareHistorySecurityError(
                    "private_value_in_url",
                    "tenant, device, serial, and private identifiers are forbidden in URLs",
                )
            if key not in ALLOWED_QUERY_KEYS:
                raise HardwareHistoryContractError(f"unsupported query key {key!r}")
            if key == "attribute":
                if value not in ALLOWED_ATTRIBUTES:
                    raise HardwareHistoryContractError(
                        f"unsupported hardware attribute filter {value!r}"
                    )
                attribute = value
            elif key == "late_only":
                if value not in {"true", "false"}:
                    raise HardwareHistoryContractError(
                        "late_only query parameter must be 'true' or 'false'"
                    )
                late_only = value == "true"

    canonical_path = f"/devices/{selection_key}/history/hardware"
    return HistoryRoute(
        selection_key=selection_key,
        path=canonical_path,
        attribute=attribute,
        late_only=late_only,
    )


def _mapping(value: Any, where: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise HardwareHistoryContractError(f"{where} must be an object")
    return value


def _exact_keys(
    value: Mapping[str, Any], expected: frozenset[str], where: str
) -> None:
    if set(value) != expected:
        raise HardwareHistoryContractError(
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
        raise HardwareHistoryContractError(f"{where} is missing {sorted(missing)}")
    extra = keys - required - optional
    if extra:
        raise HardwareHistoryContractError(
            f"{where} has unknown fields {sorted(extra)}"
        )


def _non_empty_str(value: Any, where: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise HardwareHistoryContractError(f"{where} must be a non-empty string")
    return value


def _scalar_or_none(value: Any, where: str) -> Any:
    if value is not None and not isinstance(value, (str, int, float, bool)):
        raise HardwareHistoryContractError(f"{where} must be a scalar or null")
    return value


def _validate_source(name: str, raw: Any, now_dt: datetime) -> dict[str, Any]:
    record = _mapping(raw, f"device.sources.{name}")
    _exact_keys(record, SOURCE_FIELDS, f"device.sources.{name}")
    status = record["status"]
    if status not in SOURCE_STATUSES:
        raise HardwareHistoryContractError(f"sources.{name}.status is unsupported")
    expected = record["expected"]
    if not isinstance(expected, bool):
        raise HardwareHistoryContractError(f"sources.{name}.expected must be a boolean")
    refreshed_at = record["refreshed_at"]
    refreshed_utc: str | None = None
    age_seconds: int | None = None
    if refreshed_at is not None:
        refreshed_dt = parse_instant(refreshed_at, f"sources.{name}.refreshed_at")
        refreshed_utc = format_utc(refreshed_dt)
        age_seconds = max(0, int((now_dt - refreshed_dt).total_seconds()))
    return {
        "source": name,
        "status": status,
        "expected": expected,
        "refreshed_at": refreshed_utc,
        "age_seconds": age_seconds,
    }


def _validate_product_match(raw: Any, where: str) -> dict[str, Any]:
    pm = _mapping(raw, where)
    _check_keys(pm, PRODUCT_MATCH_REQUIRED_FIELDS, PRODUCT_MATCH_OPTIONAL_FIELDS, where)
    status = pm["status"]
    if status not in PRODUCT_MATCH_STATUSES:
        raise HardwareHistoryContractError(
            f"{where}.status must be one of {sorted(PRODUCT_MATCH_STATUSES)}"
        )
    rev_status = pm["revision_status"]
    if rev_status not in REVISION_STATUSES:
        raise HardwareHistoryContractError(
            f"{where}.revision_status must be one of {sorted(REVISION_STATUSES)}"
        )
    product_id = pm["product_id"]
    revision_id = pm["revision_id"]
    revision_label = pm["revision_label"]

    if product_id is not None:
        _non_empty_str(product_id, f"{where}.product_id")
    if revision_id is not None:
        _non_empty_str(revision_id, f"{where}.revision_id")
    if revision_label is not None:
        _non_empty_str(revision_label, f"{where}.revision_label")

    if status == "unmatched":
        if product_id is not None or revision_id is not None:
            raise HardwareHistoryContractError(
                f"{where}: unmatched product_match must have null product_id and revision_id"
            )
        if rev_status == "evidenced":
            raise HardwareHistoryContractError(
                f"{where}: unmatched product_match cannot have an evidenced revision"
            )
    if rev_status == "evidenced":
        if status != "resolved":
            raise HardwareHistoryContractError(
                f"{where}: evidenced revision requires product_match.status == 'resolved'"
            )
        if not product_id or not revision_id or not revision_label:
            raise HardwareHistoryContractError(
                f"{where}: evidenced revision requires product_id, revision_id, and revision_label"
            )
    else:
        if revision_label is not None or revision_id is not None:
            raise HardwareHistoryContractError(
                f"{where}: {rev_status} revision must keep revision_id and revision_label null"
            )

    raw_candidates = pm["candidates"]
    if not isinstance(raw_candidates, list) or len(raw_candidates) > MAX_CANDIDATES:
        raise HardwareHistoryContractError(
            f"{where}.candidates must be a list of at most {MAX_CANDIDATES} entries"
        )
    candidates: list[dict[str, Any]] = []
    for idx, cand in enumerate(raw_candidates):
        cand_map = _mapping(cand, f"{where}.candidates[{idx}]")
        _exact_keys(cand_map, CANDIDATE_FIELDS, f"{where}.candidates[{idx}]")
        c_prod = _non_empty_str(
            cand_map["product_id"], f"{where}.candidates[{idx}].product_id"
        )
        c_rev = cand_map["revision_id"]
        if c_rev is not None:
            _non_empty_str(c_rev, f"{where}.candidates[{idx}].revision_id")
        c_lbl = cand_map["revision_label"]
        if c_lbl is not None:
            _non_empty_str(c_lbl, f"{where}.candidates[{idx}].revision_label")
        candidates.append(
            {
                "product_id": c_prod,
                "revision_id": c_rev,
                "revision_label": c_lbl,
            }
        )

    if status == "unresolved" and not candidates and product_id is None:
        raise HardwareHistoryContractError(
            f"{where}: unresolved product match needs product_id or candidate list"
        )

    reason = pm.get("reason")
    if reason is not None:
        _non_empty_str(reason, f"{where}.reason")

    if status == "resolved" and rev_status == "evidenced":
        distinct_label = "Resolved product and revision"
    elif status == "resolved" and rev_status == "unknown":
        distinct_label = "Product matched; hardware revision unknown"
    elif status == "unresolved":
        distinct_label = "Unresolved product match (kept distinct)"
    elif rev_status == "unknown":
        distinct_label = "Unmatched product; hardware revision unknown"
    else:
        distinct_label = "Unmatched product"

    return {
        "status": status,
        "product_id": product_id,
        "revision_id": revision_id,
        "revision_status": rev_status,
        "revision_label": revision_label,
        "resolved": status == "resolved" and rev_status == "evidenced",
        "merged": False,
        "candidate_count": len(candidates),
        "candidates": candidates,
        "distinct_label": distinct_label,
        "reason": reason,
    }


def _validate_evidence(
    raw: Any, where: str, now_dt: datetime
) -> dict[str, Any]:
    ev = _mapping(raw, where)
    _check_keys(ev, EVIDENCE_REQUIRED_FIELDS, EVIDENCE_OPTIONAL_FIELDS, where)
    raw_ref_id = ev["raw_ref_id"]
    if raw_ref_id is not None:
        _non_empty_str(raw_ref_id, f"{where}.raw_ref_id")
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
    checksum = ev.get("checksum")
    if checksum is not None:
        _non_empty_str(checksum, f"{where}.checksum")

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
    sources: Mapping[str, Any],
    now_dt: datetime,
) -> list[dict[str, Any]]:
    if not isinstance(raw_records, list):
        raise HardwareHistoryContractError("device.records must be a list")
    if len(raw_records) > MAX_RECORDS:
        raise HardwareHistoryContractError(
            f"device.records exceeds maximum of {MAX_RECORDS}"
        )

    validated: list[dict[str, Any]] = []
    by_id: dict[str, dict[str, Any]] = {}
    revision_keys: set[tuple[str, str, str, int]] = set()

    for idx, raw in enumerate(raw_records):
        where = f"device.records[{idx}]"
        rec = _mapping(raw, where)
        _check_keys(rec, RECORD_REQUIRED_FIELDS, RECORD_OPTIONAL_FIELDS, where)

        history_id = _non_empty_str(rec["history_id"], f"{where}.history_id")
        if history_id in by_id:
            raise HardwareHistoryContractError(
                f"duplicate history_id {history_id!r}"
            )
        attribute = rec["attribute"]
        if attribute not in ALLOWED_ATTRIBUTES:
            raise HardwareHistoryContractError(
                f"{where}.attribute {attribute!r} is unsupported"
            )
        source = _non_empty_str(rec["source"], f"{where}.source")
        if source not in sources:
            raise HardwareHistoryContractError(
                f"{where}.source {source!r} is not a declared source"
            )
        source_record_id = _non_empty_str(
            rec["source_record_id"], f"{where}.source_record_id"
        )
        revision = rec["revision"]
        if isinstance(revision, bool) or not isinstance(revision, int) or revision < 1:
            raise HardwareHistoryContractError(
                f"{where}.revision must be an integer >= 1"
            )
        rev_key = (source, source_record_id, attribute, revision)
        if rev_key in revision_keys:
            raise HardwareHistoryContractError(
                f"{where}: duplicate revision {rev_key}"
            )
        revision_keys.add(rev_key)

        supersedes = rec["supersedes_history_id"]
        if revision == 1 and supersedes is not None:
            raise HardwareHistoryContractError(
                f"{where}: revision 1 cannot supersede another history record"
            )
        if revision > 1 and (not isinstance(supersedes, str) or not supersedes.strip()):
            raise HardwareHistoryContractError(
                f"{where}: revision > 1 must name supersedes_history_id"
            )

        value = _scalar_or_none(rec["value"], f"{where}.value")
        status = rec["status"]
        if status not in RECORD_STATUSES:
            raise HardwareHistoryContractError(f"{where}.status is unsupported")
        if status == "unsupported" and value is not None:
            raise HardwareHistoryContractError(
                f"{where}: unsupported observation must have null value"
            )
        confidence_tier = rec["confidence_tier"]
        if confidence_tier not in CONFIDENCE_TIERS:
            raise HardwareHistoryContractError(
                f"{where}.confidence_tier is unsupported"
            )
        reason = rec.get("reason")
        if reason is not None:
            _non_empty_str(reason, f"{where}.reason")

        observed_dt = (
            parse_instant(rec["observed_at"], f"{where}.observed_at")
            if rec["observed_at"] is not None
            else None
        )
        ingested_dt = parse_instant(rec["ingested_at"], f"{where}.ingested_at")

        product_match = _validate_product_match(
            rec["product_match"], f"{where}.product_match"
        )
        evidence = _validate_evidence(rec["evidence"], f"{where}.evidence", now_dt)

        item = {
            "history_id": history_id,
            "attribute": attribute,
            "label": ATTRIBUTE_LABELS[attribute],
            "value": value,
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
            "product_match": product_match,
            "evidence": evidence,
        }
        validated.append(item)
        by_id[history_id] = item

    for item in validated:
        sup = item["supersedes_history_id"]
        if sup is not None:
            prior = by_id.get(sup)
            if prior is None:
                raise HardwareHistoryContractError(
                    f"{item['history_id']}: supersedes unknown history_id {sup!r}"
                )
            if (
                prior["source"] != item["source"]
                or prior["source_record_id"] != item["source_record_id"]
                or prior["attribute"] != item["attribute"]
            ):
                raise HardwareHistoryContractError(
                    f"{item['history_id']}: supersession must target same source, record, and attribute"
                )
            if item["revision"] != prior["revision"] + 1:
                raise HardwareHistoryContractError(
                    f"{item['history_id']}: revision must increment prior revision by 1"
                )
            if item["ingested_dt"] < prior["ingested_dt"]:
                raise HardwareHistoryContractError(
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
        item["attribute"],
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


def _annotate_same_time_and_diffs(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    superseded_by: dict[str, str] = {}
    for item in records:
        sup = item["supersedes_history_id"]
        if sup is not None:
            superseded_by[sup] = item["history_id"]
    for item in records:
        item["superseded_by"] = superseded_by.get(item["history_id"])
        item["is_current_revision"] = item["history_id"] not in superseded_by

    by_instant: dict[str, list[dict[str, Any]]] = {}
    for item in records:
        if item["observed_at"] is not None:
            by_instant.setdefault(item["observed_at"], []).append(item)

    for item in records:
        obs = item["observed_at"]
        if obs is None or len(by_instant[obs]) == 1:
            item["same_time"] = {
                "is_same_time": False,
                "peer_count": 1,
                "peer_history_ids": [],
                "agreement": "single",
            }
            continue
        peers = by_instant[obs]
        active_same_attr = [
            p
            for p in peers
            if p["attribute"] == item["attribute"] and p["is_current_revision"]
        ]
        if len(active_same_attr) > 1:
            distinct_vals = {
                json.dumps(p["value"], sort_keys=True) for p in active_same_attr
            }
            agreement = "disagreed" if len(distinct_vals) > 1 else "agreed"
        elif any(
            p["attribute"] == item["attribute"] and p["history_id"] != item["history_id"]
            for p in peers
        ):
            agreement = "superseded_revision"
        else:
            agreement = "multi_attribute"
        item["same_time"] = {
            "is_same_time": True,
            "peer_count": len(peers),
            "peer_history_ids": [
                p["history_id"] for p in peers if p["history_id"] != item["history_id"]
            ],
            "agreement": agreement,
        }

    # Compute chronological differences per attribute (skipping unknown observed_at).
    last_by_attr: dict[str, dict[str, Any]] = {}
    differences: list[dict[str, Any]] = []
    by_id = {item["history_id"]: item for item in records}

    for item in records:
        attr = item["attribute"]
        if item["observed_dt"] is None:
            item["diff"] = {
                "diff_kind": "unscheduled_observed_time",
                "previous_history_id": None,
                "previous_value": None,
                "previous_observed_at": None,
                "summary": f"{item['label']} observed time is unknown; excluded from chronological diff.",
            }
            continue

        prev = last_by_attr.get(attr)
        same_time_conflict = (
            item["same_time"]["is_same_time"]
            and item["same_time"]["agreement"] == "disagreed"
        )
        if item["supersedes_history_id"] is not None:
            sup = by_id[item["supersedes_history_id"]]
            if item["value"] is None and sup["value"] is not None:
                diff_kind = "retracted"
                summary = (
                    f"{item['label']} retracted by revision {item['revision']} "
                    f"(was {sup['value']!r})."
                )
            else:
                diff_kind = "corrected"
                summary = (
                    f"{item['label']} corrected by revision {item['revision']} "
                    f"from {sup['value']!r} to {item['value']!r}."
                )
            diff = {
                "diff_kind": diff_kind,
                "previous_history_id": sup["history_id"],
                "previous_value": sup["value"],
                "previous_observed_at": sup["observed_at"],
                "summary": summary,
            }
        elif prev is None:
            diff_kind = "initial"
            diff = {
                "diff_kind": diff_kind,
                "previous_history_id": None,
                "previous_value": None,
                "previous_observed_at": None,
                "summary": f"Initial observed {item['label'].lower()}: {item['value']!r}.",
            }
        elif prev["observed_at"] == item["observed_at"] and same_time_conflict:
            diff_kind = "same_time_conflict"
            diff = {
                "diff_kind": diff_kind,
                "previous_history_id": prev["history_id"],
                "previous_value": prev["value"],
                "previous_observed_at": prev["observed_at"],
                "summary": (
                    f"Same-time disagreement for {item['label'].lower()} at {item['observed_at']}: "
                    f"{prev['source']}={prev['value']!r} vs {item['source']}={item['value']!r}."
                ),
            }
        elif item["value"] is None and prev["value"] is not None:
            diff_kind = "retracted"
            diff = {
                "diff_kind": diff_kind,
                "previous_history_id": prev["history_id"],
                "previous_value": prev["value"],
                "previous_observed_at": prev["observed_at"],
                "summary": f"{item['label']} became unknown/unsupported (was {prev['value']!r}).",
            }
        elif json.dumps(item["value"], sort_keys=True) != json.dumps(
            prev["value"], sort_keys=True
        ):
            diff_kind = "changed"
            diff = {
                "diff_kind": diff_kind,
                "previous_history_id": prev["history_id"],
                "previous_value": prev["value"],
                "previous_observed_at": prev["observed_at"],
                "summary": f"{item['label']} changed from {prev['value']!r} to {item['value']!r}.",
            }
        else:
            diff_kind = "unchanged"
            diff = {
                "diff_kind": diff_kind,
                "previous_history_id": prev["history_id"],
                "previous_value": prev["value"],
                "previous_observed_at": prev["observed_at"],
                "summary": f"{item['label']} unchanged ({item['value']!r}).",
            }

        item["diff"] = diff
        last_by_attr[attr] = item
        if diff_kind not in {"initial", "unchanged"}:
            differences.append(
                {
                    "history_id": item["history_id"],
                    "attribute": attr,
                    "label": item["label"],
                    "observed_at": item["observed_at"],
                    "ingested_at": item["ingested_at"],
                    "source": item["source"],
                    "diff_kind": diff_kind,
                    "previous_value": diff["previous_value"],
                    "current_value": item["value"],
                    "summary": diff["summary"],
                }
            )
    return differences


def _product_matches_summary(records: list[dict[str, Any]]) -> dict[str, Any]:
    resolved: dict[tuple[str, str], dict[str, Any]] = {}
    unresolved: list[dict[str, Any]] = []
    unknown_revisions: list[dict[str, Any]] = []
    unmatched: list[dict[str, Any]] = []

    for item in records:
        pm = item["product_match"]
        if pm["resolved"]:
            key = (pm["product_id"], pm["revision_id"])
            entry = resolved.setdefault(
                key,
                {
                    "product_id": pm["product_id"],
                    "revision_id": pm["revision_id"],
                    "revision_label": pm["revision_label"],
                    "history_ids": [],
                },
            )
            entry["history_ids"].append(item["history_id"])
        elif pm["status"] == "unresolved":
            unresolved.append(
                {
                    "history_id": item["history_id"],
                    "attribute": item["attribute"],
                    "product_id": pm["product_id"],
                    "revision_status": pm["revision_status"],
                    "revision_label": None,
                    "merged": False,
                    "candidates": pm["candidates"],
                    "reason": pm["reason"],
                }
            )
        elif pm["revision_status"] == "unknown":
            unknown_revisions.append(
                {
                    "history_id": item["history_id"],
                    "attribute": item["attribute"],
                    "product_id": pm["product_id"],
                    "revision_status": "unknown",
                    "revision_label": None,
                    "reason": pm["reason"],
                }
            )
        else:
            unmatched.append(
                {
                    "history_id": item["history_id"],
                    "attribute": item["attribute"],
                    "status": pm["status"],
                    "revision_status": pm["revision_status"],
                    "reason": pm["reason"],
                }
            )

    return {
        "resolved": list(resolved.values()),
        "unresolved": unresolved,
        "unknown_revisions": unknown_revisions,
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
                        f"Observation {hid} ({item['label']}) arrived late "
                        f"({', '.join(item['late_arrival']['reasons'])})."
                    ),
                }
            )
        if item["observed_time_status"] == "unknown":
            caveats.append(
                {
                    "code": f"unknown_observed_time:{hid}",
                    "message": (
                        f"Observation {hid} ({item['label']}) has no observed_at timestamp "
                        "and is placed at the end of the timeline."
                    ),
                }
            )
        if item["same_time"]["agreement"] == "disagreed":
            caveats.append(
                {
                    "code": f"same_time_conflict:{hid}",
                    "message": (
                        f"Observation {hid} ({item['label']}) disagrees with another "
                        f"observation at {item['observed_at']}."
                    ),
                }
            )
        if item["status"] == "unverified":
            caveats.append(
                {
                    "code": f"unverified_observation:{hid}",
                    "message": (
                        f"Observation {hid} ({item['label']}) from {item['source']} "
                        "is unverified."
                    ),
                }
            )
        if item["evidence"]["expired"]:
            caveats.append(
                {
                    "code": f"expired_evidence:{hid}",
                    "message": (
                        f"Raw evidence for observation {hid} expired at "
                        f"{item['evidence']['expires_at']} and is withheld."
                    ),
                }
            )
        pm = item["product_match"]
        if pm["revision_status"] == "unknown":
            caveats.append(
                {
                    "code": f"unknown_revision:{hid}",
                    "message": (
                        f"Hardware revision for observation {hid} is unknown "
                        "(never guessed)."
                    ),
                }
            )
        if pm["status"] == "unresolved":
            caveats.append(
                {
                    "code": f"unresolved_product_match:{hid}",
                    "message": (
                        f"Product match for observation {hid} is unresolved "
                        "and kept distinct from resolved matches."
                    ),
                }
            )
    return caveats


def _public_record(item: Mapping[str, Any]) -> dict[str, Any]:
    return {
        "history_id": item["history_id"],
        "attribute": item["attribute"],
        "label": item["label"],
        "value": item["value"],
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
        "late_arrival": dict(item["late_arrival"]),
        "same_time": dict(item["same_time"]),
        "diff": dict(item["diff"]),
        "product_match": dict(item["product_match"]),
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


def build_hardware_timeline(
    payload: Any,
    *,
    path: str,
    current_tenant_id: str,
    now: int | str,
    late_threshold_seconds: int = DEFAULT_LATE_THRESHOLD_SECONDS,
    as_of: str | None = None,
) -> dict[str, Any]:
    """Build the tenant-scoped hardware observation history timeline view."""
    route = parse_history_route(path)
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
        not isinstance(device, Mapping)
        or device.get("selection_key") != route.selection_key
    ):
        state = access.deny_selection()

    now_dt = (
        datetime.fromtimestamp(now, tz=timezone.utc)
        if isinstance(now, int) and not isinstance(now, bool)
        else parse_instant(now, "now")
    )
    as_of_dt = parse_instant(as_of, "as_of") if as_of is not None else None
    if isinstance(late_threshold_seconds, bool) or not isinstance(
        late_threshold_seconds, int
    ) or late_threshold_seconds < 0:
        raise HardwareHistoryContractError(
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
            "status": access.ACCESS_AUTHORIZED if state.allowed else access.ACCESS_DENIED,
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

    sources_raw = _mapping(device_map["sources"], "device.sources")
    if not sources_raw or len(sources_raw) > MAX_SOURCES:
        raise HardwareHistoryContractError(
            f"device.sources must have 1..{MAX_SOURCES} entries"
        )
    sources = [
        _validate_source(name, raw, now_dt)
        for name, raw in sorted(sources_raw.items())
    ]

    records = _validate_records(device_map["records"], sources_raw, now_dt)
    records.sort(key=_sort_key)

    _annotate_late_arrival(
        records,
        late_threshold_seconds=late_threshold_seconds,
        as_of_dt=as_of_dt,
    )
    differences = _annotate_same_time_and_diffs(records)

    filtered = records
    if route.attribute is not None:
        filtered = [r for r in filtered if r["attribute"] == route.attribute]
    if route.late_only:
        filtered = [r for r in filtered if r["late_arrival"]["is_late"]]

    public_entries = [_public_record(item) for item in filtered]
    product_matches = _product_matches_summary(filtered)
    caveats = _collect_caveats(filtered)

    boundary = classify_boundary_state(item_count=len(public_entries))
    summary = {
        "total_records": len(records),
        "visible_records": len(public_entries),
        "late_arrival_count": sum(
            1 for item in filtered if item["late_arrival"]["is_late"]
        ),
        "same_time_count": sum(
            1 for item in filtered if item["same_time"]["is_same_time"]
        ),
        "unknown_observed_time_count": sum(
            1 for item in filtered if item["observed_time_status"] == "unknown"
        ),
        "unknown_revision_count": len(product_matches["unknown_revisions"]),
        "unresolved_product_match_count": len(product_matches["unresolved"]),
        "expired_evidence_count": sum(
            1 for item in filtered if item["evidence"]["expired"]
        ),
        "difference_count": len(differences),
    }

    timeline_doc = {
        "ordering": "observed_at ASC NULLS LAST, ingested_at ASC, source ASC, source_record_id ASC, attribute ASC, revision ASC",
        "entries": public_entries,
        "differences": differences,
        "product_matches": product_matches,
        "sources": sources,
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
        {"level": 2, "id": "timeline-heading", "text": "Observation timeline"},
        {"level": 2, "id": "differences-heading", "text": "Observed differences"},
        {"level": 2, "id": "product-matches-heading", "text": "Product matches"},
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
    """Read and validate the synthetic hardware history fixture."""
    source = Path(path)
    try:
        document = json.loads(source.read_text(encoding="utf-8"))
    except OSError as exc:
        raise HardwareHistoryContractError(
            f"{source}: cannot read fixture: {exc}"
        ) from exc
    except json.JSONDecodeError as exc:
        raise HardwareHistoryContractError(f"{source}: invalid JSON: {exc}") from exc
    if not isinstance(document, dict) or document.get("synthetic") is not True:
        raise HardwareHistoryContractError("fixture must be a synthetic object")
    for field in ("tenants", "now", "selection_key", "base", "cases", "routes", "states"):
        if field not in document:
            raise HardwareHistoryContractError(f"fixture is missing {field!r}")
    for group in ("cases", "routes", "states"):
        entries = document[group]
        if not isinstance(entries, list) or not entries:
            raise HardwareHistoryContractError(f"fixture.{group} must be a non-empty list")
        ids = [item.get("id") for item in entries]
        if len(set(ids)) != len(ids) or not all(
            isinstance(item_id, str) and item_id for item_id in ids
        ):
            raise HardwareHistoryContractError(
                f"fixture.{group} ids must be unique non-empty strings"
            )
    return document


def render_attribute_table() -> str:
    """Render the supported hardware timeline attributes as Markdown."""
    lines = ["| attribute | label | unknown observed_at rule |", "|---|---|---|"]
    for attr, label in HARDWARE_ATTRIBUTES:
        lines.append(
            f"| `{attr}` | {label} | placed last (`NULLS LAST`), never filled from `ingested_at` |"
        )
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
    """Render the fixture timeline cases as Markdown."""
    lines = ["| case | access | state | expected highlights |", "|---|---|---|---|"]
    for case in fixture["cases"]:
        exp = case["expected"]
        highlights = exp.get("highlights", "-")
        lines.append(
            f"| `{case['id']}` | {exp['access']} | {exp['state']} | {highlights} |"
        )
    return "\n".join(lines)
