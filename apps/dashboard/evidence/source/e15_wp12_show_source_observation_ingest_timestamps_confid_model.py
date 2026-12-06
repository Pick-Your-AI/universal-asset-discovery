"""On-demand source attribution & evidence panel view model (E15-12, UAD-E15-WP12-T01, #1145).

Stdlib only (Python 3.12+). Flat module (no ``__init__.py``) inside
``apps/dashboard/evidence/source/`` so full-repo pytest runs never collide.

Models the authorized on-demand source evidence panel on the private
user/device plane:

- access is evaluated fail-closed first (active tenant membership, ``tenant:read``
  scope when scopes are provided, and opaque ``dev_`` selection handle); a denial
  renders zero device, source, claim, or tombstone data;
- shows source provenance, ``observed_at``, ``ingested_at``, and ``recorded_at``
  timestamps (explicit-offset ISO-8601 normalized to UTC ``Z``; ``observed_at:
  null`` remains ``unknown`` and is never synthesized from ``ingested_at``);
- retains all confidence tiers (``unknown``, ``evidence_backed``,
  ``public_spec``, ``verified``), verification states, and explicit non-color-only
  uncertainty labels even when authorized;
- preserves multi-source claims and conflicts without silent coercion (advisory
  ``policy_decision`` from ``uad_conflict_resolution`` is kept alongside all
  competing claims while ``display_value`` stays ``null`` on disagreement);
- never returns restricted raw payloads or raw excerpts (strips forbidden raw
  and identity fields into ``withheld_fields`` and reports ``raw_returned: false``);
- handles expired raw references and inaccessible retention tombstones
  (``expired_ttl`` / ``expired_consent``) while keeping lineage intact;
- enforces passive-only boundaries (read-only, no actions) and WCAG 2.2 AA
  disclosure, landmark, and live-region semantics.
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
_PACKAGES_DIR = ROOT / "packages"
for _path in (str(ROOT), str(_PACKAGES_DIR)):
    if _path not in sys.path:
        sys.path.insert(0, _path)

from services.api.architecture.contracts import ERROR_CATALOG  # noqa: E402
from apps.dashboard.architecture.shell import dashboard_a11y as shell_a11y  # noqa: E402
from apps.dashboard.architecture.shell import dashboard_security as shell_security  # noqa: E402
from apps.dashboard.devices.details import device_details_access as access  # noqa: E402
from uad_confidence.confidence_model import (  # noqa: E402
    CALIBRATION_OWNER_BY_TIER,
    TIERS as CONFIDENCE_TIERS,
    VERIFICATION_STATE_BY_TIER,
)
from uad_conflict_resolution.conflict_resolution import (  # noqa: E402
    POLICY as CONFLICT_POLICY,
    arbitrate,
)

CONTRACT_VERSION = "1.0.0"
PAGE_TITLE = "Source attribution and evidence"
PAGE_HEADING_ID = "source-evidence-heading"
PANEL_ID = "source-evidence-panel"
MAIN_LANDMARK = "main-content"
TENANT_PLANE = "private_user_device"
REQUIRED_SCOPE = "tenant:read"
SLOW_THRESHOLD_MS = 1500
DEFAULT_LATE_THRESHOLD_SECONDS = 3600
DEFAULT_STALE_AFTER_SECONDS = 86400

MIN_INSTANT = datetime(1970, 1, 1, tzinfo=timezone.utc)
MAX_INSTANT = datetime(9999, 12, 31, 23, 59, 59, tzinfo=timezone.utc)
_EXPLICIT_INSTANT_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(:\d{2}(\.\d{1,6})?)?(Z|[+-]\d{2}:\d{2})$"
)

ALLOWED_FIELDS: tuple[tuple[str, str], ...] = (
    ("display_name", "Display name"),
    ("platform", "Platform"),
    ("os_version", "OS version"),
    ("model", "Model"),
    ("board.model", "Board model"),
    ("board.revision", "Board revision"),
    ("cpu.brand", "CPU brand"),
    ("cpu.cores", "CPU cores"),
    ("memory.bytes", "Memory capacity"),
    ("disk.bytes", "Disk capacity"),
    ("gpu.model", "GPU model"),
    ("last_seen_at", "Last seen"),
)
FIELD_LABELS = dict(ALLOWED_FIELDS)
ALLOWED_FIELD_SET = frozenset(FIELD_LABELS)

ALLOWED_QUERY_KEYS = frozenset({"field", "panel", "conflicts_only"})
PANEL_STATES = frozenset({"open", "closed"})

PRECISION_VALUES = frozenset({"exact", "rounded", "unknown"})
CONFIDENCE_TIER_SET = frozenset(CONFIDENCE_TIERS)
SOURCE_STATUSES = frozenset(
    {"ok", "partial", "denied", "error", "loading", "unsupported"}
)
TOMBSTONE_RECORD_CLASSES = frozenset(
    {"raw_data", "projected_history", "platform_backups"}
)
TOMBSTONE_REASONS = frozenset({"expired_ttl", "expired_consent"})
CATALOG_MATCH_STATUSES = frozenset({"resolved", "unresolved", "unmatched"})
REVISION_STATUSES = frozenset({"evidenced", "unresolved", "unknown"})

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

FORBIDDEN_CLAIM_AND_RAW_FIELDS = frozenset(
    {
        "serial_number",
        "unit_serial",
        "serial",
        "uuid",
        "gpu_uuid",
        "device_uuid",
        "device_id",
        "tenant_id",
        "account_id",
        "username",
        "hostname",
        "ip_addr",
        "mac_addr",
        "mac_address",
        "email",
        "udid",
        "enrollment_id",
        "raw_value",
        "raw_payload",
        "raw_excerpt",
        "raw_blob",
        "raw_body",
        "raw_bytes",
        "payload_bytes",
        "ciphertext",
        "token",
        "secret",
        "credential",
        "authorization",
        "api_key",
        "password",
        "private_key",
    }
)

_PRIVATE_QUERY_TOKENS = (
    "tenant",
    "device",
    "serial",
    "udid",
    "hostname",
    "enrollment",
    "email",
    "token",
    "secret",
    "credential",
    "cursor",
    "rawpayload",
    "rawvalue",
    "rawexcerpt",
    "includeraw",
    "decrypt",
    "execute",
)

UNCERTAINTY_CATALOG: tuple[tuple[str, str], ...] = (
    ("unverified_claim", "Claim lacks independent specification and confirmation"),
    ("unknown_confidence", "No confidence evidence is recorded"),
    ("unknown_observed_time", "Observation time is null and never synthesized from ingest time"),
    ("imprecise_value", "Reported value precision is rounded or unknown"),
    ("source_conflict", "Multiple sources disagree; values kept without silent coercion"),
    ("policy_tie", "Deterministic conflict policy ended in a tie across sources"),
    ("inaccessible_tombstone", "Retention tombstone blocks access while preserving lineage"),
    ("expired_raw_evidence", "Raw reference expired and its identifier is withheld"),
    ("unresolved_catalog_match", "Catalog match is unresolved or unmatched"),
    ("unknown_revision", "Hardware revision is unknown and never guessed"),
    ("degraded_source", "Reporting source is stale, partial, denied, or in error"),
    ("unsupported_attribute", "Reporting source marks this attribute as unsupported"),
)
UNCERTAINTY_MESSAGES = dict(UNCERTAINTY_CATALOG)

MAX_SOURCES = 10
MAX_CLAIMS = 200

PAYLOAD_FIELDS = frozenset({"membership", "device"})
DEVICE_FIELDS = frozenset({"selection_key", "tenant_id", "sources", "claims"})
SOURCE_FIELDS = frozenset(
    {"source_kind", "source_type", "status", "refreshed_at", "expected"}
)
CLAIM_REQUIRED_FIELDS = frozenset(
    {
        "claim_id",
        "field",
        "value",
        "source_id",
        "source_record_id",
        "observed_at",
        "ingested_at",
        "confidence_tier",
        "precision",
        "evidence",
    }
)
CLAIM_OPTIONAL_FIELDS = frozenset(
    {"recorded_at", "unsupported", "catalog_match", "retention_tombstone", "reason"}
)
EVIDENCE_REQUIRED_FIELDS = frozenset(
    {"raw_ref_id", "expires_at", "collector_version", "schema_version"}
)
EVIDENCE_OPTIONAL_FIELDS = frozenset(
    {"payload_sha256", "checksum", "raw_present", "raw_excerpt", "raw_payload", "raw_value"}
)
TOMBSTONE_FIELDS = frozenset(
    {"tombstone_id", "record_class", "reason", "effective_at", "accessible"}
)
CATALOG_MATCH_REQUIRED_FIELDS = frozenset(
    {"status", "catalog_id", "match_confidence", "revision_status", "revision_label"}
)
CATALOG_MATCH_OPTIONAL_FIELDS = frozenset({"reason"})

DELETE = "__delete__"


class EvidenceContractError(ValueError):
    """Raised when a route, query, or payload violates the E15-12 contract."""


class EvidenceSecurityError(EvidenceContractError):
    """Raised when a URL, query, or payload crosses a privacy or raw-data boundary."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message


@dataclass(frozen=True)
class EvidenceRoute:
    """Validated route handle and public on-demand query state."""

    selection_key: str
    path: str
    field: str | None = None
    panel: str = "closed"
    conflicts_only: bool = False

    def canonical_query(self) -> str:
        pairs: list[tuple[str, str]] = []
        if self.conflicts_only:
            pairs.append(("conflicts_only", "true"))
        if self.field is not None:
            pairs.append(("field", self.field))
        if self.panel != "closed":
            pairs.append(("panel", self.panel))
        return urlencode(pairs, quote_via=quote)


def parse_instant(value: Any, name: str) -> datetime:
    """Parse an explicit-offset ISO-8601 instant and return UTC datetime."""
    if not isinstance(value, str) or not _EXPLICIT_INSTANT_RE.fullmatch(value):
        raise EvidenceContractError(
            f"{name} must be an ISO-8601 timestamp with explicit UTC offset"
        )
    try:
        moment = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise EvidenceContractError(f"{name} is not a valid timestamp") from exc
    try:
        moment = moment.astimezone(timezone.utc)
    except OverflowError as exc:
        raise EvidenceContractError(f"{name} is out of range") from exc
    if not MIN_INSTANT <= moment <= MAX_INSTANT:
        raise EvidenceContractError(f"{name} is out of range")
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


def parse_evidence_route(path: str) -> EvidenceRoute:
    """Validate ``/devices/{selection_key}/evidence/source`` and public query state."""
    if (
        not isinstance(path, str)
        or not path.startswith("/")
        or "://" in path
        or "#" in path
        or any(char.isspace() for char in path)
    ):
        raise EvidenceContractError("route must be an absolute path without whitespace")
    base, _, query = path.partition("?")
    if any(segment in {".", ".."} for segment in base.split("/")):
        raise EvidenceContractError("path traversal is not allowed")

    segments = [segment for segment in base.split("/") if segment]
    if (
        len(segments) != 4
        or segments[0] != "devices"
        or segments[2] != "evidence"
        or segments[3] != "source"
    ):
        raise EvidenceContractError(
            "expected route /devices/{selection_key}/evidence/source"
        )

    selection_key = segments[1]
    if shell_security.private_value_kind(selection_key) is not None:
        raise EvidenceSecurityError(
            "private_value_in_url",
            "the selection key looks like a private identifier",
        )
    if not access.SELECTION_KEY_PATTERN.fullmatch(selection_key):
        raise EvidenceContractError("selection key must be an opaque dev_ handle")

    field_filter: str | None = None
    panel_state = "closed"
    conflicts_only = False

    if query:
        seen_keys: set[str] = set()
        for key, value in parse_qsl(query, keep_blank_values=True, strict_parsing=False):
            if key in seen_keys:
                raise EvidenceContractError(f"duplicate query key {key!r}")
            seen_keys.add(key)

            normalized = shell_security.normalize_key(key)
            if (
                normalized in shell_security.FORBIDDEN_PRIVATE_KEYS
                or any(tok in normalized for tok in _PRIVATE_QUERY_TOKENS)
                or shell_security.private_value_kind(value) is not None
            ):
                raise EvidenceSecurityError(
                    "private_value_in_url",
                    "tenant, device, raw payload, and private tokens are forbidden in URLs",
                )
            if key not in ALLOWED_QUERY_KEYS:
                raise EvidenceContractError(f"unsupported query key {key!r}")
            if key == "field":
                if value not in ALLOWED_FIELD_SET:
                    raise EvidenceContractError(f"unsupported field filter {value!r}")
                field_filter = value
            elif key == "panel":
                if value not in PANEL_STATES:
                    raise EvidenceContractError(
                        "panel query parameter must be 'open' or 'closed'"
                    )
                panel_state = value
            elif key == "conflicts_only":
                if value not in {"true", "false"}:
                    raise EvidenceContractError(
                        "conflicts_only query parameter must be 'true' or 'false'"
                    )
                conflicts_only = value == "true"

    return EvidenceRoute(
        selection_key=selection_key,
        path=f"/devices/{selection_key}/evidence/source",
        field=field_filter,
        panel=panel_state,
        conflicts_only=conflicts_only,
    )


def _mapping(value: Any, where: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise EvidenceContractError(f"{where} must be an object")
    return value


def _exact_keys(value: Mapping[str, Any], expected: frozenset[str], where: str) -> None:
    if set(value) != expected:
        raise EvidenceContractError(f"{where} must have exactly {sorted(expected)}")


def _non_empty_str(value: Any, where: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise EvidenceContractError(f"{where} must be a non-empty string")
    return value


def _scalar_or_none(value: Any, where: str) -> Any:
    if value is not None and not isinstance(value, (str, int, float, bool)):
        raise EvidenceContractError(f"{where} must be a scalar or null")
    return value


def _is_forbidden_key(key: str) -> bool:
    lowered = str(key).lower()
    if lowered in FORBIDDEN_CLAIM_AND_RAW_FIELDS:
        return True
    return shell_security.normalize_key(key) in shell_security.FORBIDDEN_PRIVATE_KEYS


def _evaluate_access(
    *,
    current_tenant_id: str,
    membership: Any,
    device: Any,
    selection_key: str,
) -> access.AccessState:
    device_tenant = device.get("tenant_id") if isinstance(device, Mapping) else None
    state = access.evaluate_access(
        current_tenant_id=current_tenant_id,
        membership=membership,
        device_tenant_id=device_tenant,
    )
    if state.allowed and isinstance(membership, Mapping) and "scopes" in membership:
        scopes = membership.get("scopes")
        if not isinstance(scopes, list) or REQUIRED_SCOPE not in scopes:
            message = "You do not have permission to view source evidence."
            aria = shell_a11y.announce("denied", "UAD_AUTH_FORBIDDEN")
            return access.AccessState(
                False,
                "missing_scope",
                message,
                {**aria, "aria_atomic": True, "message": message},
            )
    if state.allowed and (
        not isinstance(device, Mapping) or device.get("selection_key") != selection_key
    ):
        return access.deny_selection()
    return state


def _validate_source(
    source_id: str,
    raw: Any,
    now_dt: datetime,
    stale_after_seconds: int,
) -> dict[str, Any]:
    record = _mapping(raw, f"device.sources.{source_id}")
    _exact_keys(record, SOURCE_FIELDS, f"device.sources.{source_id}")
    source_kind = _non_empty_str(
        record["source_kind"], f"sources.{source_id}.source_kind"
    )
    source_type = _non_empty_str(
        record["source_type"], f"sources.{source_id}.source_type"
    )
    status = record["status"]
    if status not in SOURCE_STATUSES:
        raise EvidenceContractError(f"sources.{source_id}.status is unsupported")
    expected = record["expected"]
    if not isinstance(expected, bool):
        raise EvidenceContractError(f"sources.{source_id}.expected must be a boolean")

    refreshed_at = record["refreshed_at"]
    refreshed_utc: str | None = None
    age_seconds: int | None = None
    freshness = "unknown"
    if refreshed_at is not None:
        refreshed_dt = parse_instant(refreshed_at, f"sources.{source_id}.refreshed_at")
        refreshed_utc = format_utc(refreshed_dt)
        age_seconds = max(0, int((now_dt - refreshed_dt).total_seconds()))
        freshness = "stale" if age_seconds > stale_after_seconds else "fresh"

    return {
        "source_id": source_id,
        "source_kind": source_kind,
        "source_type": source_type,
        "status": status,
        "expected": expected,
        "refreshed_at": refreshed_utc,
        "age_seconds": age_seconds,
        "freshness": freshness,
    }


def _validate_tombstone(raw: Any, where: str) -> dict[str, Any] | None:
    if raw is None:
        return None
    tomb = _mapping(raw, where)
    _exact_keys(tomb, TOMBSTONE_FIELDS, where)
    tombstone_id = _non_empty_str(tomb["tombstone_id"], f"{where}.tombstone_id")
    record_class = tomb["record_class"]
    if record_class not in TOMBSTONE_RECORD_CLASSES:
        raise EvidenceContractError(
            f"{where}.record_class must be one of {sorted(TOMBSTONE_RECORD_CLASSES)}"
        )
    reason = tomb["reason"]
    if reason not in TOMBSTONE_REASONS:
        raise EvidenceContractError(
            f"{where}.reason must be one of {sorted(TOMBSTONE_REASONS)}"
        )
    effective_dt = parse_instant(tomb["effective_at"], f"{where}.effective_at")
    accessible = tomb["accessible"]
    if not isinstance(accessible, bool) or accessible is not False:
        raise EvidenceContractError(
            f"{where}.accessible must be false for a retention tombstone"
        )
    return {
        "present": True,
        "tombstone_id": tombstone_id,
        "record_class": record_class,
        "reason": reason,
        "effective_at": format_utc(effective_dt),
        "accessible": False,
        "status_label": "Inaccessible (retention tombstone)",
    }


def _validate_catalog_match(raw: Any, where: str) -> dict[str, Any] | None:
    if raw is None:
        return None
    cm = _mapping(raw, where)
    keys = set(cm)
    missing = CATALOG_MATCH_REQUIRED_FIELDS - keys
    if missing:
        raise EvidenceContractError(f"{where} is missing {sorted(missing)}")
    extra = keys - CATALOG_MATCH_REQUIRED_FIELDS - CATALOG_MATCH_OPTIONAL_FIELDS
    if extra:
        raise EvidenceContractError(f"{where} has unknown fields {sorted(extra)}")
    status = cm["status"]
    if status not in CATALOG_MATCH_STATUSES:
        raise EvidenceContractError(f"{where}.status is unsupported")
    catalog_id = cm["catalog_id"]
    if catalog_id is not None:
        _non_empty_str(catalog_id, f"{where}.catalog_id")
    match_confidence = cm["match_confidence"]
    if match_confidence is not None and match_confidence not in CONFIDENCE_TIER_SET:
        raise EvidenceContractError(f"{where}.match_confidence is unsupported")
    revision_status = cm["revision_status"]
    if revision_status not in REVISION_STATUSES:
        raise EvidenceContractError(f"{where}.revision_status is unsupported")
    revision_label = cm["revision_label"]
    if revision_label is not None:
        _non_empty_str(revision_label, f"{where}.revision_label")

    if status == "unmatched" and catalog_id is not None:
        raise EvidenceContractError(
            f"{where}: unmatched catalog_match must have null catalog_id"
        )
    if revision_status == "evidenced":
        if status != "resolved" or not revision_label:
            raise EvidenceContractError(
                f"{where}: evidenced revision requires resolved catalog match and label"
            )
    elif revision_label is not None:
        raise EvidenceContractError(
            f"{where}: {revision_status} revision must keep revision_label null"
        )

    reason = cm.get("reason")
    if reason is not None:
        _non_empty_str(reason, f"{where}.reason")

    return {
        "status": status,
        "catalog_id": catalog_id,
        "match_confidence": match_confidence,
        "revision_status": revision_status,
        "revision_label": revision_label,
        "resolved": status == "resolved" and revision_status == "evidenced",
        "reason": reason,
    }


def _validate_evidence(
    raw: Any,
    where: str,
    now_dt: datetime,
    tombstone: dict[str, Any] | None,
) -> tuple[dict[str, Any], list[str]]:
    ev = _mapping(raw, where)
    keys = set(ev)
    missing = EVIDENCE_REQUIRED_FIELDS - keys
    if missing:
        raise EvidenceContractError(f"{where} is missing {sorted(missing)}")

    withheld: list[str] = []
    allowed_non_forbidden = EVIDENCE_REQUIRED_FIELDS | EVIDENCE_OPTIONAL_FIELDS
    extra = keys - allowed_non_forbidden
    if extra:
        non_forbidden_extra = [k for k in extra if not _is_forbidden_key(k)]
        if non_forbidden_extra:
            raise EvidenceContractError(
                f"{where} has unknown fields {sorted(non_forbidden_extra)}"
            )

    for key in sorted(keys):
        if _is_forbidden_key(key) and ev[key] is not None:
            withheld.append(key)

    raw_ref_id = ev["raw_ref_id"]
    if raw_ref_id is not None:
        _non_empty_str(raw_ref_id, f"{where}.raw_ref_id")
    expires_raw = ev["expires_at"]
    expires_dt = (
        parse_instant(expires_raw, f"{where}.expires_at")
        if expires_raw is not None
        else None
    )
    collector_version = _non_empty_str(
        ev["collector_version"], f"{where}.collector_version"
    )
    schema_version = _non_empty_str(ev["schema_version"], f"{where}.schema_version")
    checksum = ev.get("payload_sha256") or ev.get("checksum")
    if checksum is not None:
        _non_empty_str(checksum, f"{where}.checksum")

    raw_present = bool(
        ev.get("raw_present")
        or raw_ref_id is not None
        or any(k in ev and ev[k] is not None for k in ("raw_excerpt", "raw_payload", "raw_value"))
    )

    if tombstone is not None:
        raw_ref_status = "tombstoned"
        exposed_ref = None
        disposition = "tombstoned"
        inaccessible = True
    elif raw_ref_id is None and not raw_present:
        raw_ref_status = "none"
        exposed_ref = None
        disposition = "absent"
        inaccessible = False
    elif expires_dt is not None and expires_dt <= now_dt:
        raw_ref_status = "expired"
        exposed_ref = None
        disposition = "expired"
        inaccessible = True
    else:
        raw_ref_status = "available" if raw_ref_id is not None else "restricted"
        exposed_ref = raw_ref_id
        disposition = "redacted"
        inaccessible = False

    evidence_summary = {
        "disposition": disposition,
        "raw_present": raw_present,
        "raw_returned": False,
        "raw_excerpt_hidden": True,
        "raw_ref_status": raw_ref_status,
        "raw_ref_id": exposed_ref,
        "expires_at": format_utc(expires_dt),
        "expired": raw_ref_status == "expired",
        "inaccessible": inaccessible,
        "collector_version": collector_version,
        "schema_version": schema_version,
        "payload_sha256": checksum,
        "lineage_preserved": True,
        "tombstone": tombstone
        or {
            "present": False,
            "tombstone_id": None,
            "record_class": None,
            "reason": None,
            "effective_at": None,
            "accessible": True,
            "status_label": None,
        },
    }
    return evidence_summary, sorted(set(withheld))


def _claim_uncertainty(
    *,
    confidence_tier: str,
    precision: str,
    observed_dt: datetime | None,
    unsupported: bool,
    source_meta: Mapping[str, Any],
    evidence: Mapping[str, Any],
    catalog_match: Mapping[str, Any] | None,
    has_field_conflict: bool,
    policy_tie: bool,
) -> dict[str, Any]:
    labels: list[str] = []
    if confidence_tier == "unknown":
        labels.append("unknown_confidence")
    elif VERIFICATION_STATE_BY_TIER[confidence_tier] != "verified":
        labels.append("unverified_claim")
    if observed_dt is None:
        labels.append("unknown_observed_time")
    if precision in {"rounded", "unknown"}:
        labels.append("imprecise_value")
    if has_field_conflict:
        labels.append("source_conflict")
    if policy_tie:
        labels.append("policy_tie")
    if evidence["tombstone"]["present"]:
        labels.append("inaccessible_tombstone")
    if evidence["expired"]:
        labels.append("expired_raw_evidence")
    if catalog_match is not None:
        if catalog_match["status"] != "resolved":
            labels.append("unresolved_catalog_match")
        if catalog_match["revision_status"] == "unknown":
            labels.append("unknown_revision")
    if source_meta["status"] != "ok" or source_meta["freshness"] == "stale":
        labels.append("degraded_source")
    if unsupported:
        labels.append("unsupported_attribute")

    if not labels:
        summary_text = "Verified by public specification and independent confirmation."
    else:
        summary_text = "; ".join(UNCERTAINTY_MESSAGES[lbl] for lbl in labels) + "."

    return {
        "is_uncertain": bool(labels),
        "labels": labels,
        "summary_text": summary_text,
    }


def _validate_claims(
    raw_claims: Any,
    sources: Mapping[str, dict[str, Any]],
    current_tenant_id: str,
    now_dt: datetime,
    late_threshold_seconds: int,
) -> list[dict[str, Any]]:
    if not isinstance(raw_claims, list):
        raise EvidenceContractError("device.claims must be a list")
    if len(raw_claims) > MAX_CLAIMS:
        raise EvidenceContractError(f"device.claims exceeds maximum of {MAX_CLAIMS}")

    validated: list[dict[str, Any]] = []
    seen_ids: set[str] = set()

    for idx, raw in enumerate(raw_claims):
        where = f"device.claims[{idx}]"
        claim = _mapping(raw, where)
        keys = set(claim)
        missing = CLAIM_REQUIRED_FIELDS - keys
        if missing:
            raise EvidenceContractError(f"{where} is missing {sorted(missing)}")

        if "tenant_id" in claim and claim["tenant_id"] is not None:
            if claim["tenant_id"] != current_tenant_id:
                raise EvidenceSecurityError(
                    "cross_tenant_claim",
                    "claim tenant_id does not match the active session tenant",
                )

        allowed_non_forbidden = CLAIM_REQUIRED_FIELDS | CLAIM_OPTIONAL_FIELDS
        unknown_non_forbidden = [
            k for k in (keys - allowed_non_forbidden) if not _is_forbidden_key(k)
        ]
        if unknown_non_forbidden:
            raise EvidenceContractError(
                f"{where} has unknown fields {sorted(unknown_non_forbidden)}"
            )

        claim_withheld = [
            k for k in sorted(keys) if _is_forbidden_key(k) and claim[k] is not None
        ]

        claim_id = _non_empty_str(claim["claim_id"], f"{where}.claim_id")
        if claim_id in seen_ids:
            raise EvidenceContractError(f"duplicate claim_id {claim_id!r}")
        seen_ids.add(claim_id)

        field = claim["field"]
        if field not in ALLOWED_FIELD_SET:
            raise EvidenceContractError(f"{where}.field {field!r} is unsupported")

        source_id = _non_empty_str(claim["source_id"], f"{where}.source_id")
        if source_id not in sources:
            raise EvidenceContractError(
                f"{where}.source_id {source_id!r} is not a declared source"
            )
        source_meta = sources[source_id]
        source_record_id = _non_empty_str(
            claim["source_record_id"], f"{where}.source_record_id"
        )

        observed_dt = (
            parse_instant(claim["observed_at"], f"{where}.observed_at")
            if claim["observed_at"] is not None
            else None
        )
        ingested_dt = parse_instant(claim["ingested_at"], f"{where}.ingested_at")
        recorded_dt = (
            parse_instant(claim["recorded_at"], f"{where}.recorded_at")
            if claim.get("recorded_at") is not None
            else None
        )

        confidence_tier = claim["confidence_tier"]
        if confidence_tier not in CONFIDENCE_TIER_SET:
            raise EvidenceContractError(
                f"{where}.confidence_tier {confidence_tier!r} is unsupported"
            )
        precision = claim["precision"]
        if precision not in PRECISION_VALUES:
            raise EvidenceContractError(
                f"{where}.precision {precision!r} is unsupported"
            )

        unsupported = bool(claim.get("unsupported", False))
        value = _scalar_or_none(claim["value"], f"{where}.value")
        if unsupported and value is not None:
            raise EvidenceContractError(
                f"{where}: unsupported claim must have null value"
            )

        tombstone = _validate_tombstone(
            claim.get("retention_tombstone"), f"{where}.retention_tombstone"
        )
        catalog_match = _validate_catalog_match(
            claim.get("catalog_match"), f"{where}.catalog_match"
        )
        evidence, ev_withheld = _validate_evidence(
            claim["evidence"], f"{where}.evidence", now_dt, tombstone
        )

        all_withheld = sorted(set(claim_withheld) | set(ev_withheld))
        if all_withheld and not evidence["raw_present"]:
            evidence["raw_present"] = True
            if evidence["disposition"] == "absent":
                evidence["disposition"] = "redacted"

        projected_inaccessible = (
            tombstone is not None and tombstone["record_class"] == "projected_history"
        )
        exposed_value = None if projected_inaccessible else value

        ingest_lag_seconds = (
            max(0, int((ingested_dt - observed_dt).total_seconds()))
            if observed_dt is not None
            else None
        )
        late_arrival = (
            ingest_lag_seconds is not None
            and ingest_lag_seconds > late_threshold_seconds
        )

        reason = claim.get("reason")
        if reason is not None:
            _non_empty_str(reason, f"{where}.reason")

        validated.append(
            {
                "claim_id": claim_id,
                "field": field,
                "value": exposed_value,
                "value_accessible": not projected_inaccessible,
                "unsupported": unsupported,
                "source_id": source_id,
                "source_kind": source_meta["source_kind"],
                "source_type": source_meta["source_type"],
                "source_record_id": source_record_id,
                "observed_at": format_utc(observed_dt),
                "_observed_dt": observed_dt,
                "observed_time_status": "known" if observed_dt is not None else "unknown",
                "ingested_at": format_utc(ingested_dt),
                "_ingested_dt": ingested_dt,
                "recorded_at": format_utc(recorded_dt),
                "ingest_lag_seconds": ingest_lag_seconds,
                "late_arrival": late_arrival,
                "confidence_tier": confidence_tier,
                "verification_state": VERIFICATION_STATE_BY_TIER[confidence_tier],
                "calibration_owner": CALIBRATION_OWNER_BY_TIER[confidence_tier],
                "precision": precision,
                "catalog_match": catalog_match,
                "evidence": evidence,
                "withheld_fields": all_withheld,
                "reason": reason,
            }
        )

    return validated


def _claim_sort_key(claim: Mapping[str, Any]) -> tuple[Any, ...]:
    obs = claim["_observed_dt"]
    ing = claim["_ingested_dt"]
    return (
        obs is None,
        obs or MAX_INSTANT,
        ing,
        claim["source_id"],
        claim["source_record_id"],
        claim["claim_id"],
    )


def _distinct_values(claims: list[dict[str, Any]]) -> list[dict[str, Any]]:
    grouped: dict[str, dict[str, Any]] = {}
    for claim in claims:
        if not claim["value_accessible"] or claim["unsupported"] or claim["value"] is None:
            continue
        encoded = json.dumps(claim["value"], sort_keys=True)
        entry = grouped.setdefault(
            encoded,
            {"value": claim["value"], "claim_ids": [], "source_ids": []},
        )
        entry["claim_ids"].append(claim["claim_id"])
        if claim["source_id"] not in entry["source_ids"]:
            entry["source_ids"].append(claim["source_id"])
    return list(grouped.values())


def _build_field_attribution(
    field: str,
    raw_claims: list[dict[str, Any]],
    sources: Mapping[str, dict[str, Any]],
) -> dict[str, Any]:
    ordered = sorted(raw_claims, key=_claim_sort_key)
    distinct = _distinct_values(ordered)
    accessible_non_null = [
        c for c in ordered if c["value_accessible"] and not c["unsupported"] and c["value"] is not None
    ]

    all_tombstoned_projected = bool(ordered) and all(not c["value_accessible"] for c in ordered)
    all_unsupported = bool(ordered) and all(c["unsupported"] for c in ordered)

    has_conflict = len(distinct) > 1
    if all_tombstoned_projected:
        conflict_status = "inaccessible"
        display_value = None
    elif has_conflict:
        conflict_status = "conflicting"
        display_value = None
    elif len(distinct) == 1:
        conflict_status = "agreed" if len(accessible_non_null) > 1 else "single_source"
        display_value = distinct[0]["value"]
    elif all_unsupported:
        conflict_status = "unsupported"
        display_value = None
    else:
        conflict_status = "unknown"
        display_value = None

    arbitration_pool = accessible_non_null or ordered
    policy_choice = arbitrate(arbitration_pool)
    preferred = next(
        c for c in arbitration_pool if c["claim_id"] == policy_choice["claim_id"]
    )
    policy_tie = bool(policy_choice["tie"])

    annotated_claims: list[dict[str, Any]] = []
    combined_uncertainty_labels: list[str] = []
    combined_withheld: set[str] = set()

    for claim in ordered:
        uncertainty = _claim_uncertainty(
            confidence_tier=claim["confidence_tier"],
            precision=claim["precision"],
            observed_dt=claim["_observed_dt"],
            unsupported=claim["unsupported"],
            source_meta=sources[claim["source_id"]],
            evidence=claim["evidence"],
            catalog_match=claim["catalog_match"],
            has_field_conflict=has_conflict,
            policy_tie=policy_tie,
        )
        for lbl in uncertainty["labels"]:
            if lbl not in combined_uncertainty_labels:
                combined_uncertainty_labels.append(lbl)
        combined_withheld.update(claim["withheld_fields"])

        annotated_claims.append(
            {
                "claim_id": claim["claim_id"],
                "source_id": claim["source_id"],
                "source_kind": claim["source_kind"],
                "source_type": claim["source_type"],
                "source_record_id": claim["source_record_id"],
                "value": claim["value"],
                "value_accessible": claim["value_accessible"],
                "unsupported": claim["unsupported"],
                "timestamps": {
                    "observed_at": claim["observed_at"],
                    "observed_time_status": claim["observed_time_status"],
                    "ingested_at": claim["ingested_at"],
                    "recorded_at": claim["recorded_at"],
                    "ingest_lag_seconds": claim["ingest_lag_seconds"],
                    "late_arrival": claim["late_arrival"],
                },
                "confidence": {
                    "tier": claim["confidence_tier"],
                    "verification_state": claim["verification_state"],
                    "calibration_owner": claim["calibration_owner"],
                    "precision": claim["precision"],
                },
                "uncertainty": uncertainty,
                "catalog_match": claim["catalog_match"],
                "evidence": claim["evidence"],
                "withheld_fields": claim["withheld_fields"],
                "reason": claim["reason"],
            }
        )

    field_uncertainty_labels = list(combined_uncertainty_labels)

    field_uncertainty = {
        "is_uncertain": bool(field_uncertainty_labels),
        "labels": field_uncertainty_labels,
        "retained_when_authorized": True,
        "summary_text": (
            "; ".join(UNCERTAINTY_MESSAGES[lbl] for lbl in field_uncertainty_labels) + "."
            if field_uncertainty_labels
            else "Verified by public specification and independent confirmation."
        ),
    }

    return {
        "field": field,
        "label": FIELD_LABELS[field],
        "display_value": display_value,
        "source_count": len({c["source_id"] for c in ordered}),
        "claim_count": len(ordered),
        "confidence": {
            "tier": preferred["confidence_tier"],
            "verification_state": (
                "conflicting" if has_conflict else preferred["verification_state"]
            ),
            "calibration_owner": preferred["calibration_owner"],
            "precision": preferred["precision"],
        },
        "uncertainty": field_uncertainty,
        "conflict": {
            "has_conflict": has_conflict,
            "status": conflict_status,
            "coerced": False,
            "distinct_values": distinct,
        },
        "policy_decision": {
            "policy_id": CONFLICT_POLICY["id"],
            "preferred_claim_id": policy_choice["claim_id"],
            "decided_by": policy_choice["decided_by"],
            "tie": policy_tie,
            "trace": policy_choice["trace"],
            "advisory_only_when_conflicting": has_conflict,
        },
        "timestamps": {
            "preferred_observed_at": preferred["observed_at"],
            "preferred_observed_time_status": preferred["observed_time_status"],
            "preferred_ingested_at": preferred["ingested_at"],
            "preferred_recorded_at": preferred["recorded_at"],
        },
        "withheld_fields": sorted(combined_withheld),
        "claims": annotated_claims,
    }


def _collect_caveats(
    fields: list[dict[str, Any]],
    sources: list[dict[str, Any]],
) -> list[dict[str, str]]:
    caveats: list[dict[str, str]] = []
    for src in sources:
        sid = src["source_id"]
        if src["status"] in {"partial", "denied", "error"}:
            caveats.append(
                {
                    "code": f"{src['status']}_source:{sid}",
                    "message": f"Source {sid} reported status {src['status']}.",
                }
            )
        if src["freshness"] == "stale":
            caveats.append(
                {
                    "code": f"stale_source:{sid}",
                    "message": f"Source {sid} refresh timestamp is stale.",
                }
            )

    for item in fields:
        fname = item["field"]
        if item["conflict"]["has_conflict"]:
            caveats.append(
                {
                    "code": f"source_conflict:{fname}",
                    "message": (
                        f"Field {item['label']} has conflicting values across sources; "
                        "all claims are retained without silent coercion."
                    ),
                }
            )
        if item["policy_decision"]["tie"]:
            caveats.append(
                {
                    "code": f"policy_tie:{fname}",
                    "message": (
                        f"Arbitration across sources for {item['label']} resulted in a tie."
                    ),
                }
            )
        for claim in item["claims"]:
            cid = claim["claim_id"]
            if claim["confidence"]["verification_state"] == "unverified":
                caveats.append(
                    {
                        "code": f"unverified_claim:{cid}",
                        "message": (
                            f"Claim {cid} ({item['label']}) has tier "
                            f"{claim['confidence']['tier']} and remains unverified."
                        ),
                    }
                )
            if claim["confidence"]["tier"] == "unknown":
                caveats.append(
                    {
                        "code": f"unknown_confidence:{cid}",
                        "message": f"Claim {cid} ({item['label']}) has unknown confidence.",
                    }
                )
            if claim["timestamps"]["observed_time_status"] == "unknown":
                caveats.append(
                    {
                        "code": f"unknown_observed_time:{cid}",
                        "message": (
                            f"Claim {cid} ({item['label']}) has null observed_at "
                            "(never synthesized from ingested_at)."
                        ),
                    }
                )
            if claim["withheld_fields"]:
                caveats.append(
                    {
                        "code": f"raw_payload_withheld:{cid}",
                        "message": (
                            f"Restricted raw or private fields ({', '.join(claim['withheld_fields'])}) "
                            f"for claim {cid} were withheld."
                        ),
                    }
                )
            ev = claim["evidence"]
            if ev["tombstone"]["present"]:
                tomb = ev["tombstone"]
                caveats.append(
                    {
                        "code": f"retention_tombstone:{cid}",
                        "message": (
                            f"Evidence for claim {cid} is behind an inaccessible retention "
                            f"tombstone ({tomb['reason']}, effective {tomb['effective_at']})."
                        ),
                    }
                )
            elif ev["expired"]:
                caveats.append(
                    {
                        "code": f"expired_evidence:{cid}",
                        "message": (
                            f"Raw reference for claim {cid} expired at {ev['expires_at']} "
                            "and is withheld."
                        ),
                    }
                )
    return caveats


def _field_header(item: Mapping[str, Any]) -> dict[str, Any]:
    return {
        "field": item["field"],
        "label": item["label"],
        "display_value": item["display_value"],
        "source_count": item["source_count"],
        "claim_count": item["claim_count"],
        "confidence": dict(item["confidence"]),
        "uncertainty": dict(item["uncertainty"]),
        "conflict": {
            "has_conflict": item["conflict"]["has_conflict"],
            "status": item["conflict"]["status"],
            "coerced": False,
        },
        "withheld_field_count": len(item["withheld_fields"]),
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


def build_source_evidence_panel(
    payload: Any,
    *,
    path: str,
    current_tenant_id: str,
    now: int | str,
    on_demand: bool | None = None,
    stale_after_seconds: int = DEFAULT_STALE_AFTER_SECONDS,
    late_threshold_seconds: int = DEFAULT_LATE_THRESHOLD_SECONDS,
) -> dict[str, Any]:
    """Build the tenant-scoped on-demand source attribution & evidence view."""
    route = parse_evidence_route(path)
    document = _mapping(payload, "payload")
    _exact_keys(document, PAYLOAD_FIELDS, "payload")
    membership = document["membership"]
    device = document["device"]

    state = _evaluate_access(
        current_tenant_id=current_tenant_id,
        membership=membership,
        device=device,
        selection_key=route.selection_key,
    )

    now_dt = (
        datetime.fromtimestamp(now, tz=timezone.utc)
        if isinstance(now, int) and not isinstance(now, bool)
        else parse_instant(now, "now")
    )
    if (
        isinstance(stale_after_seconds, bool)
        or not isinstance(stale_after_seconds, int)
        or stale_after_seconds < 0
    ):
        raise EvidenceContractError("stale_after_seconds must be an integer >= 0")
    if (
        isinstance(late_threshold_seconds, bool)
        or not isinstance(late_threshold_seconds, int)
        or late_threshold_seconds < 0
    ):
        raise EvidenceContractError("late_threshold_seconds must be an integer >= 0")

    expanded = on_demand if on_demand is not None else (route.panel == "open")
    if not isinstance(expanded, bool):
        raise EvidenceContractError("on_demand must be a boolean or None")

    base: dict[str, Any] = {
        "contract_version": CONTRACT_VERSION,
        "plane": TENANT_PLANE,
        "collection_boundary": {
            "unit_records_collection": "user_data",
            "catalog_references_read_only": True,
            "raw_copied_to_catalog": False,
        },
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
            "raw_export_allowed": False,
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
            "disclosure_control": True,
            "keyboard": list(shell_a11y.KEYBOARD),
            "target_size_px": shell_a11y.TARGET_SIZE_PX,
            "breakpoints_px": dict(shell_a11y.BREAKPOINTS_PX),
            "criteria": list(shell_a11y.WCAG_CRITERIA),
        },
    }

    if not state.allowed:
        base["boundary"] = classify_boundary_state(
            http_status=403, code="UAD_AUTH_FORBIDDEN"
        )
        base["content"] = {
            "state": "denied",
            "panel": None,
            "fields": [],
            "sources": [],
            "caveats": [{"code": state.code, "message": state.message}],
        }
        base["headings"] = [{"level": 1, "id": PAGE_HEADING_ID, "text": PAGE_TITLE}]
        return base

    device_map = _mapping(device, "device")
    _exact_keys(device_map, DEVICE_FIELDS, "device")

    sources_raw = _mapping(device_map["sources"], "device.sources")
    if not sources_raw or len(sources_raw) > MAX_SOURCES:
        raise EvidenceContractError(f"device.sources must have 1..{MAX_SOURCES} entries")

    sources_by_id = {
        sid: _validate_source(sid, raw, now_dt, stale_after_seconds)
        for sid, raw in sorted(sources_raw.items())
    }
    sources = list(sources_by_id.values())

    claims = _validate_claims(
        device_map["claims"],
        sources_by_id,
        current_tenant_id,
        now_dt,
        late_threshold_seconds,
    )

    claims_by_field: dict[str, list[dict[str, Any]]] = {}
    for claim in claims:
        claims_by_field.setdefault(claim["field"], []).append(claim)

    ordered_fields = [
        _build_field_attribution(fname, claims_by_field[fname], sources_by_id)
        for fname, _ in ALLOWED_FIELDS
        if fname in claims_by_field
    ]

    filtered_fields = ordered_fields
    if route.field is not None:
        filtered_fields = [f for f in filtered_fields if f["field"] == route.field]
    if route.conflicts_only:
        filtered_fields = [f for f in filtered_fields if f["conflict"]["has_conflict"]]

    caveats = _collect_caveats(filtered_fields, sources)
    headers = [_field_header(f) for f in filtered_fields]
    boundary = classify_boundary_state(item_count=len(filtered_fields))

    summary = {
        "total_fields": len(ordered_fields),
        "visible_fields": len(filtered_fields),
        "total_claims": sum(f["claim_count"] for f in filtered_fields),
        "conflicting_field_count": sum(
            1 for f in filtered_fields if f["conflict"]["has_conflict"]
        ),
        "uncertain_field_count": sum(
            1 for f in filtered_fields if f["uncertainty"]["is_uncertain"]
        ),
        "withheld_claim_count": sum(
            1 for f in filtered_fields for c in f["claims"] if c["withheld_fields"]
        ),
        "tombstoned_claim_count": sum(
            1
            for f in filtered_fields
            for c in f["claims"]
            if c["evidence"]["tombstone"]["present"]
        ),
        "expired_claim_count": sum(
            1 for f in filtered_fields for c in f["claims"] if c["evidence"]["expired"]
        ),
        "raw_payload_returned": False,
    }

    panel_doc: dict[str, Any] = {
        "id": PANEL_ID,
        "expanded": expanded,
        "rendered_on_demand": expanded,
        "trigger": {
            "control": "button",
            "aria_expanded": expanded,
            "aria_controls": PANEL_ID,
            "label": "Inspect source evidence",
        },
        "raw_evidence_policy": {
            "raw_payload_returned": False,
            "synchronous_raw_access": False,
            "export_surface": "asynchronous_authorized_export_only",
        },
        "summary": summary,
        "details": (
            {
                "fields": filtered_fields,
                "sources": sources,
            }
            if expanded
            else None
        ),
    }

    content_doc = {
        "state": boundary["status"],
        "panel": panel_doc,
        "fields": headers,
        "sources": sources,
        "caveats": caveats,
    }
    shell_security.assert_no_private_keys(content_doc, "evidence_source_content")

    base["boundary"] = boundary
    base["content"] = content_doc
    base["headings"] = [
        {"level": 1, "id": PAGE_HEADING_ID, "text": PAGE_TITLE},
        {"level": 2, "id": "on-demand-panel-heading", "text": "On-demand evidence panel"},
        {"level": 2, "id": "field-attribution-heading", "text": "Field attribution and conflicts"},
        {"level": 2, "id": "sources-timestamps-heading", "text": "Sources and timestamps"},
        {"level": 2, "id": "raw-retention-heading", "text": "Raw evidence and retention"},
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
    """Read and validate the synthetic E15-12 evidence source fixture."""
    source = Path(path)
    try:
        document = json.loads(source.read_text(encoding="utf-8"))
    except OSError as exc:
        raise EvidenceContractError(f"{source}: cannot read fixture: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise EvidenceContractError(f"{source}: invalid JSON: {exc}") from exc
    if not isinstance(document, dict) or document.get("synthetic") is not True:
        raise EvidenceContractError("fixture must be a synthetic object")
    for field in ("tenants", "now", "selection_key", "base", "cases", "routes", "states"):
        if field not in document:
            raise EvidenceContractError(f"fixture is missing {field!r}")
    for group in ("cases", "routes", "states"):
        entries = document[group]
        if not isinstance(entries, list) or not entries:
            raise EvidenceContractError(f"fixture.{group} must be a non-empty list")
        ids = [item.get("id") for item in entries]
        if len(set(ids)) != len(ids) or not all(
            isinstance(item_id, str) and item_id for item_id in ids
        ):
            raise EvidenceContractError(
                f"fixture.{group} ids must be unique non-empty strings"
            )
    return document


def render_field_table() -> str:
    """Render the supported evidence attribution fields as Markdown."""
    lines = ["| field | label | conflict and raw rule |", "|---|---|---|"]
    for fname, label in ALLOWED_FIELDS:
        lines.append(
            f"| `{fname}` | {label} | keeps all claims without coercion; raw payloads withheld |"
        )
    return "\n".join(lines)


def render_uncertainty_table() -> str:
    """Render the explicit uncertainty labels as Markdown."""
    lines = ["| uncertainty label | meaning |", "|---|---|"]
    for code, message in UNCERTAINTY_CATALOG:
        lines.append(f"| `{code}` | {message} |")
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
    """Render the fixture evidence cases as Markdown."""
    lines = ["| case | access | state | expected highlights |", "|---|---|---|---|"]
    for case in fixture["cases"]:
        exp = case["expected"]
        highlights = exp.get("highlights", "-")
        lines.append(
            f"| `{case['id']}` | {exp['access']} | {exp['state']} | {highlights} |"
        )
    return "\n".join(lines)
