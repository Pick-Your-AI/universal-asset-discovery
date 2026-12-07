"""Fleet/osquery query result normalization collector & offline replay harness (UAD-E09-WP15-T01).

Stdlib only (Python 3.12+). Phase 2 passive inventory normalizer operating
strictly after the Phase 1 passive inventory gate. Replays only synthetic mock
Fleet REST responses (``fleet-v4.62.0``) and recorded osquery evidence
(``5.14.1``) — zero live network calls, zero host scans, zero elevated
privileges, and zero subprocess or SQL execution.

Core guarantees:
- Maps versioned Fleet/osquery result columns to canonical v2 observation
  envelopes (``schemas/observations/observation-envelope/envelope.schema.json``),
  preserving ``source_id``, stable ``source_record_id``, original ``observed_at``
  and ``ingested_at`` timestamps, and allowlisted ``raw_value`` fields.
- Retains platform, version, and unit semantics; preserves 64-bit integers
  without float precision loss; never invents missing timestamps.
- Detects duplicate fields in raw JSON and ordered column pairs; routes invalid
  JSON, type/unit/time errors, 64-bit precision loss/overflow, stale-beyond-window
  results, and unresolved device bindings to ``quarantine`` with explicit reason.
- Enforces three-collection separation: normalized envelopes and quarantine
  records stay strictly inside ``user_data`` with ``catalog_id: None`` and
  ``match_confidence: None`` and zero writes to ``hardware_catalog`` or
  ``software_catalog``.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import sys
from typing import Any, Protocol
from urllib.parse import urlencode
import uuid


def _load_sibling(module_name: str, path: Path):
    existing = sys.modules.get(module_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(module_name, path)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot load {path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


_HERE = Path(__file__).resolve().parent
_ROOT = _HERE.parents[2]
policy = _load_sibling(
    "e09_wp15_query_result_normalization_policy",
    _HERE / "e09_wp15_query_result_normalization_policy.py",
)
envelope_contract = _load_sibling(
    "uad_e02_wp10_observation_envelope",
    _ROOT / "schemas/observations/observation-envelope/observation_envelope.py",
)

SCHEMA_VERSION = policy.SCHEMA_VERSION
_CASE_ID_RE = re.compile(r"^[a-z][a-z0-9]*(?:-[a-z0-9]+)*$")

TOP_LEVEL_FIELDS = frozenset(
    {
        "schema_version",
        "synthetic",
        "description",
        "pins",
        "license",
        "capabilities",
        "cases",
    }
)
CASE_REQUIRED_FIELDS = frozenset(
    {"id", "kind", "config", "device_binding", "request", "recorded", "expected", "tags"}
)
CASE_OPTIONAL_FIELDS = frozenset({"notes"})
EXPECTED_FIELDS = frozenset(
    {
        "disposition",
        "envelope_count",
        "quarantine_count",
        "quarantine_reasons",
        "dropped_fields",
        "duplicate_fields",
        "history_order",
        "unordered_records",
        "creates_catalog_writes",
    }
)


class QueryNormalizationFixtureError(ValueError):
    """Raised when the normalization fixture or contract violates its schema."""


class _DuplicateFieldConflictError(ValueError):
    def __init__(self, field_name: str) -> None:
        super().__init__(f"conflicting duplicate field {field_name!r}")
        self.field_name = field_name


class _InvalidJsonPayloadError(ValueError):
    pass


class RestTransport(Protocol):
    """Injected offline mock REST transport; never opens sockets."""

    def request(
        self,
        method: str,
        url: str,
        headers: Mapping[str, str],
        timeout: float,
    ) -> Mapping[str, Any]:
        ...


class MockRestTransport:
    """Deterministic FIFO mock REST transport backed by synthetic fixture queues."""

    def __init__(self, responses: Mapping[str, Sequence[Mapping[str, Any]]]) -> None:
        self._queues: dict[str, list[dict[str, Any]]] = {
            str(key): [dict(item) for item in items] for key, items in responses.items()
        }
        self.requests: list[str] = []

    def request(
        self,
        method: str,
        url: str,
        headers: Mapping[str, str],
        timeout: float,
    ) -> Mapping[str, Any]:
        del headers, timeout
        key = f"{method.upper()} {url}"
        self.requests.append(key)
        queue = self._queues.get(key)
        if not queue:
            return {"status": 404, "body": {"message": f"no mock response for {key}"}}
        return queue.pop(0)


@dataclass(frozen=True)
class NormalizationResult:
    case_id: str
    kind: str
    disposition: str
    envelopes: tuple[dict[str, Any], ...]
    quarantine_records: tuple[dict[str, Any], ...]
    dropped_fields: tuple[str, ...]
    duplicate_fields: tuple[str, ...]
    history_order: tuple[str, ...]
    unordered_records: tuple[str, ...]
    requests_made: tuple[str, ...]
    hardware_catalog_writes: tuple[dict[str, Any], ...]
    software_catalog_writes: tuple[dict[str, Any], ...]
    creates_catalog_writes: bool
    detail: str


@dataclass(frozen=True)
class ReplayReport:
    fixture_path: str
    fixture_sha256: str
    case_count: int
    passed_count: int
    failed_count: int
    case_outcomes: tuple[dict[str, Any], ...]
    all_passed: bool


def _deterministic_uuid(namespace_tag: str, seed_text: str) -> str:
    ns = uuid.uuid5(uuid.NAMESPACE_URL, f"https://uad.example.internal/{namespace_tag}")
    return str(uuid.uuid5(ns, seed_text))


def _sha256_canonical(obj: Any) -> str:
    raw = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _redact_secrets(text: str, config: Mapping[str, Any] | None = None) -> str:
    out = text
    if config:
        token = config.get("token")
        if isinstance(token, str) and token:
            out = out.replace(token, "[REDACTED]")
    return out


def _parse_json_with_duplicate_tracking(
    raw_json: str,
) -> tuple[Any, list[str]]:
    """Parse RFC 8259 JSON, rejecting NaN/Infinity and tracking duplicate keys.

    Identical duplicate keys are recorded and deduplicated; conflicting duplicate
    keys raise ``_DuplicateFieldConflictError``.
    """
    identical_dups: list[str] = []

    def _reject_constant(token: str) -> Any:
        raise _InvalidJsonPayloadError(f"non-RFC8259 JSON constant {token!r}")

    def _pairs_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        obj: dict[str, Any] = {}
        for key, value in pairs:
            if key in obj:
                if obj[key] == value:
                    if key not in identical_dups:
                        identical_dups.append(key)
                else:
                    raise _DuplicateFieldConflictError(key)
            else:
                obj[key] = value
        return obj

    try:
        parsed = json.loads(
            raw_json,
            parse_constant=_reject_constant,
            object_pairs_hook=_pairs_hook,
        )
    except _DuplicateFieldConflictError:
        raise
    except (json.JSONDecodeError, TypeError, ValueError) as exc:
        raise _InvalidJsonPayloadError(str(exc)) from exc
    return parsed, identical_dups


def _dedup_column_pairs(pairs: Sequence[Sequence[Any]]) -> tuple[dict[str, Any], list[str]]:
    """Collapse identical duplicate column pairs or raise on conflicting duplicates."""
    row: dict[str, Any] = {}
    identical_dups: list[str] = []
    for item in pairs:
        if not isinstance(item, Sequence) or isinstance(item, (str, bytes)) or len(item) != 2:
            raise _InvalidJsonPayloadError("column_pairs entries must be [name, value] pairs")
        key, val = item[0], item[1]
        if not isinstance(key, str) or not key:
            raise _InvalidJsonPayloadError("column_pairs key must be a non-empty string")
        if key in row:
            if row[key] == val:
                if key not in identical_dups:
                    identical_dups.append(key)
            else:
                raise _DuplicateFieldConflictError(key)
        else:
            row[key] = val
    return row, identical_dups


def _build_quarantine_record(
    *,
    case_id: str,
    row_index: int,
    config: Mapping[str, Any],
    device_id: str | None,
    source_record_id: str,
    observed_at: str | None,
    ingested_at: str,
    reason: str,
    field: str | None,
    detail: str,
    raw_digest: str,
) -> dict[str, Any]:
    return {
        "quarantine_id": _deterministic_uuid(
            "quarantine", f"{case_id}:{row_index}:{source_record_id}:{reason}"
        ),
        "collection_target": policy.COLLECTION_TARGET,
        "tenant_id": config["tenant_id"],
        "source_id": config["source_id"],
        "source_record_id": source_record_id,
        "device_id": device_id,
        "observed_at": observed_at,
        "ingested_at": ingested_at,
        "reason": reason,
        "field": field,
        "detail": _redact_secrets(detail, config),
        "raw_digest": raw_digest,
    }


def _derive_source_record_id(
    *,
    scope: str,
    table: str,
    contract_version: str,
    row: Mapping[str, Any],
    contract: policy.ResultContract,
    row_index: int,
) -> str:
    explicit = row.get("source_record_id")
    if isinstance(explicit, str) and 1 <= len(explicit) <= policy.MAX_SOURCE_RECORD_ID_LEN:
        return explicit
    key_parts = []
    for col in contract.row_key_columns:
        val = row.get(col)
        if val is not None and not policy.is_restricted_column(col):
            key_parts.append(f"{col}={val}")
    if key_parts:
        suffix = "|".join(key_parts)
    else:
        suffix = f"row-{row_index}-{_sha256_canonical(row)[:16]}"
    candidate = f"fleet-osquery:{scope}:{table}@{contract_version}:{suffix}"
    if len(candidate) > policy.MAX_SOURCE_RECORD_ID_LEN:
        digest = hashlib.sha256(candidate.encode("utf-8")).hexdigest()[:24]
        candidate = f"fleet-osquery:{scope}:{table}@{contract_version}:{digest}"
    return candidate


def _extract_row_timestamp(
    row: Mapping[str, Any],
    batch_observed_at: Any,
    row_clock: Mapping[str, Any] | None,
    ingested_dt: datetime,
) -> tuple[str | None, datetime | None, dict[str, Any], list[str], str | None]:
    """Resolve observed_at and clock metadata without ever inventing missing times."""
    raw_time = None
    origin = "none"
    if "observed_at" in row:
        raw_time = row.get("observed_at")
        origin = "source_record"
    elif "unixTime" in row:
        raw_time = row.get("unixTime")
        origin = "source_record"
    elif "calendarTime" in row:
        raw_time = row.get("calendarTime")
        origin = "source_record"
    elif batch_observed_at is not None:
        raw_time = batch_observed_at
        origin = "source_record"

    if raw_time is None:
        clock = {"origin": "none", "quality": "missing", "skew_ms": None}
        return None, None, clock, ["missing_observed_at"], None

    observed_dt, err = policy.parse_timestamp(raw_time)
    if err is not None or observed_dt is None:
        return None, None, {"origin": "none", "quality": "missing", "skew_ms": None}, [], policy.REASON_INVALID_TIMESTAMP

    clock_quality = "unknown"
    skew_ms: int | None = None
    if isinstance(row_clock, Mapping):
        if isinstance(row_clock.get("origin"), str) and row_clock["origin"] in {"device", "collector", "source_record"}:
            origin = row_clock["origin"]
        if isinstance(row_clock.get("quality"), str) and row_clock["quality"] in {"synchronized", "unsynchronized", "unknown"}:
            clock_quality = row_clock["quality"]
        if isinstance(row_clock.get("skew_ms"), int) and not isinstance(row_clock.get("skew_ms"), bool):
            skew_ms = row_clock["skew_ms"]

    if observed_dt > ingested_dt and clock_quality == "synchronized":
        return None, None, {"origin": origin, "quality": clock_quality, "skew_ms": skew_ms}, [], policy.REASON_INVALID_CLOCK_COHERENCE

    reasons: list[str] = []
    if observed_dt > ingested_dt and clock_quality == "unsynchronized":
        reasons.append("unsynchronized_device_clock")

    return (
        policy.format_utc_iso(observed_dt),
        observed_dt,
        {"origin": origin, "quality": clock_quality, "skew_ms": skew_ms},
        reasons,
        None,
    )


def _normalize_column_value(
    spec: policy.ColumnSpec,
    raw_val: Any,
) -> tuple[Any, Any, str | None]:
    """Normalize a single column value against its ColumnSpec.

    Returns ``(normalized_entry, raw_allowlisted_val, quarantine_reason)``.
    """
    explicit_unit: str | None = None
    scalar_val = raw_val
    if isinstance(raw_val, Mapping) and set(raw_val.keys()) <= {"value", "unit"} and "value" in raw_val:
        scalar_val = raw_val["value"]
        explicit_unit = raw_val.get("unit")
        if explicit_unit is not None:
            if not isinstance(explicit_unit, str) or spec.unit is None or explicit_unit != spec.unit:
                return None, None, policy.REASON_INVALID_UNIT

    if scalar_val is None:
        return None, None, None

    if spec.data_type in ("uint64", "int64"):
        parsed_int, err = policy.parse_exact_64bit_int(
            scalar_val,
            signed=(spec.data_type == "int64"),
            min_value=spec.min_value,
            max_value=spec.max_value,
        )
        if err is not None or parsed_int is None:
            return None, None, err or policy.REASON_INVALID_TYPE

        if spec.preserve_exact_int64:
            norm_entry: Any = {
                "value": parsed_int,
                "exact_str": str(parsed_int),
                "unit": spec.unit,
            }
        elif spec.unit is not None:
            norm_entry = {"value": parsed_int, "unit": spec.unit}
        else:
            norm_entry = parsed_int
        return norm_entry, raw_val, None

    if spec.data_type == "platform_token":
        if not isinstance(scalar_val, str) or not scalar_val.strip():
            return None, None, policy.REASON_INVALID_TYPE
        os_name, token = policy.canonical_os(scalar_val)
        return (
            {
                "raw_platform": token,
                "os": os_name,
                "verified_platform": os_name is not None,
            },
            scalar_val,
            None,
        )

    if spec.data_type == "string":
        if not isinstance(scalar_val, str):
            return None, None, policy.REASON_INVALID_TYPE
        return scalar_val, scalar_val, None

    return None, None, policy.REASON_INVALID_TYPE


def _normalize_row(
    *,
    case_id: str,
    row_index: int,
    raw_row: Mapping[str, Any],
    contract: policy.ResultContract,
    config: Mapping[str, Any],
    device_id: str | None,
    binding_verified: bool,
    ingested_at: str,
    ingested_dt: datetime,
    batch_observed_at: Any,
    row_clock: Mapping[str, Any] | None,
    identical_dups: Sequence[str],
    prior_watermarks: Mapping[str, str],
) -> tuple[dict[str, Any] | None, dict[str, Any] | None, list[str]]:
    """Normalize one recorded row into a v2 observation envelope or a quarantine record."""
    scope = str(config.get("fleet_instance_id") or config.get("org_id") or "synthetic-fleet")
    source_record_id = _derive_source_record_id(
        scope=scope,
        table=contract.table,
        contract_version=contract.version,
        row=raw_row,
        contract=contract,
        row_index=row_index,
    )
    raw_digest = f"sha256:{_sha256_canonical(raw_row)}"

    # Device binding check (never synthesize device_id from hostname/serial)
    if not binding_verified or not policy.is_valid_uuid(device_id):
        q = _build_quarantine_record(
            case_id=case_id,
            row_index=row_index,
            config=config,
            device_id=None,
            source_record_id=source_record_id,
            observed_at=None,
            ingested_at=ingested_at,
            reason=policy.REASON_UNRESOLVED_DEVICE_BINDING,
            field="device_id",
            detail="missing or unverified tenant-local device_id binding",
            raw_digest=raw_digest,
        )
        return None, q, []

    # Timestamp & clock resolution
    observed_at, observed_dt, clock, time_reasons, time_err = _extract_row_timestamp(
        raw_row, batch_observed_at, row_clock, ingested_dt
    )
    if time_err is not None:
        q = _build_quarantine_record(
            case_id=case_id,
            row_index=row_index,
            config=config,
            device_id=device_id,
            source_record_id=source_record_id,
            observed_at=None,
            ingested_at=ingested_at,
            reason=time_err,
            field="observed_at",
            detail=f"timestamp validation failed: {time_err}",
            raw_digest=raw_digest,
        )
        return None, q, []

    # Stale / out-of-order check
    quality_reasons = list(time_reasons)
    if identical_dups:
        quality_reasons.append("duplicate_field_deduplicated")

    out_of_order = False
    stale = False
    max_staleness = config.get("max_staleness_seconds", policy.DEFAULT_MAX_STALENESS_SECONDS)
    reject_stale = config.get("reject_stale_beyond_window", True)
    if observed_dt is not None:
        age_seconds = (ingested_dt - observed_dt).total_seconds()
        if max_staleness is not None and age_seconds > max_staleness:
            if reject_stale:
                q = _build_quarantine_record(
                    case_id=case_id,
                    row_index=row_index,
                    config=config,
                    device_id=device_id,
                    source_record_id=source_record_id,
                    observed_at=observed_at,
                    ingested_at=ingested_at,
                    reason=policy.REASON_STALE_RESULT,
                    field="observed_at",
                    detail=f"observation age {int(age_seconds)}s exceeds max_staleness_seconds={max_staleness}s",
                    raw_digest=raw_digest,
                )
                return None, q, []
            stale = True
            quality_reasons.append("stale_result")

        wm_key = f"{contract.table}@{contract.version}"
        prior_raw = prior_watermarks.get(wm_key) or prior_watermarks.get(source_record_id)
        if prior_raw is not None:
            prior_dt, prior_err = policy.parse_timestamp(prior_raw)
            if prior_err is None and prior_dt is not None and observed_dt < prior_dt:
                out_of_order = True
                quality_reasons.append("out_of_order_arrival")

    # Separate allowlisted columns from restricted / non-allowlisted columns
    dropped_fields: list[str] = []
    allowlisted_raw: dict[str, Any] = {}
    normalized_fields: dict[str, Any] = {}
    missing_fields: list[str] = []

    meta_keys = {"source_record_id", "observed_at", "unixTime", "calendarTime", "clock"}
    for key in sorted(raw_row.keys()):
        if key in meta_keys:
            continue
        if policy.is_restricted_column(key) or key not in contract.columns:
            dropped_fields.append(key)
            continue
        spec = contract.columns[key]
        norm_val, raw_allow_val, col_err = _normalize_column_value(spec, raw_row[key])
        if col_err is not None:
            q = _build_quarantine_record(
                case_id=case_id,
                row_index=row_index,
                config=config,
                device_id=device_id,
                source_record_id=source_record_id,
                observed_at=observed_at,
                ingested_at=ingested_at,
                reason=col_err,
                field=key,
                detail=f"column {key!r} failed validation: {col_err}",
                raw_digest=raw_digest,
            )
            return None, q, dropped_fields

        if norm_val is None:
            missing_fields.append(key)
        else:
            normalized_fields[spec.canonical_field] = norm_val
        if spec.allowlisted_raw:
            allowlisted_raw[key] = raw_allow_val

    if not allowlisted_raw:
        q = _build_quarantine_record(
            case_id=case_id,
            row_index=row_index,
            config=config,
            device_id=device_id,
            source_record_id=source_record_id,
            observed_at=observed_at,
            ingested_at=ingested_at,
            reason=policy.REASON_EMPTY_ALLOWLIST_PROJECTION,
            field=None,
            detail="no allowlisted columns remained after dropping restricted/unknown fields",
            raw_digest=raw_digest,
        )
        return None, q, dropped_fields

    raw_bytes = len(json.dumps(allowlisted_raw, separators=(",", ":")).encode("utf-8"))
    if raw_bytes > policy.MAX_INLINE_RAW_BYTES:
        q = _build_quarantine_record(
            case_id=case_id,
            row_index=row_index,
            config=config,
            device_id=device_id,
            source_record_id=source_record_id,
            observed_at=observed_at,
            ingested_at=ingested_at,
            reason=policy.REASON_RAW_INLINE_TOO_LARGE,
            field="raw_value",
            detail=f"inline raw_value size {raw_bytes} exceeds limit {policy.MAX_INLINE_RAW_BYTES}",
            raw_digest=raw_digest,
        )
        return None, q, dropped_fields

    if dropped_fields:
        quality_reasons.append("non_allowlisted_fields_dropped")
    if missing_fields:
        quality_reasons.append("missing_optional_columns")

    quality_state = "partial" if quality_reasons else "observed"
    collector_ver = (
        f"{policy.COLLECTOR_VERSION} ({policy.FLEET_PIN};osquery-{policy.OSQUERY_PIN})"
    )
    tenant_id = config["tenant_id"]
    source_id = config["source_id"]
    idem_key = envelope_contract.idempotency_key(tenant_id, source_id, source_record_id)
    obs_id = _deterministic_uuid(
        "observation", f"{tenant_id}:{source_id}:{source_record_id}:{ingested_at}:{row_index}"
    )

    envelope: dict[str, Any] = {
        "tenant_id": tenant_id,
        "device_id": device_id,
        "observation_id": obs_id,
        "idempotency_key": idem_key,
        "source_id": source_id,
        "source_record_id": source_record_id,
        "observed_at": observed_at,
        "ingested_at": ingested_at,
        "clock": clock,
        "collector_version": collector_ver,
        "schema_version": policy.ENVELOPE_SCHEMA_VERSION,
        "consent": {
            "purpose": config["consent_purpose"],
            "consent_event_id": config["consent_event_id"],
        },
        "payload_schema": {
            "id": contract.payload_schema_id,
            "version": contract.version,
        },
        "raw_value": allowlisted_raw,
        "normalized_value": {
            "collection_target": policy.COLLECTION_TARGET,
            "source_table": contract.table,
            "contract_version": contract.version,
            "host_os": config["host_os"],
            "fleet_version": policy.FLEET_PIN,
            "osquery_version": policy.OSQUERY_PIN,
            "fields": normalized_fields,
            "missing_fields": missing_fields,
            "out_of_order": out_of_order,
            "stale": stale,
        },
        "catalog_id": None,
        "match_confidence": None,
        "quality": {
            "state": quality_state,
            "reasons": sorted(set(quality_reasons)),
        },
    }

    errors = envelope_contract.validate(envelope)
    if errors:
        raise QueryNormalizationFixtureError(
            f"emitted envelope failed v2 contract validation for {case_id}: {errors}"
        )

    return envelope, None, dropped_fields


def _check_pre_replay_gates(
    case: Mapping[str, Any],
) -> tuple[str | None, policy.ResultContract | None, str]:
    config = case["config"]
    request = case["request"]
    kind = case["kind"]

    if not config.get("phase1_gate_passed", False):
        return policy.REJECTED_GATE_NOT_MET, None, "phase 1 passive inventory gate not passed"
    if not config.get("tenant_approved", False):
        return policy.REJECTED_NOT_APPROVED, None, "tenant approval missing"
    if config.get("consent_purpose") != "passive_discovery":
        return policy.REJECTED_NOT_APPROVED, None, "consent purpose must be passive_discovery"

    table = str(request.get("table", ""))
    contract_version = str(request.get("contract_version", "1.0.0"))
    contract = policy.get_contract(table, contract_version)

    if kind == "recorded-osquery":
        if config.get("osquery_version") != policy.OSQUERY_PIN:
            return policy.NOT_YET_VERIFIED, None, f"unverified osquery_version {config.get('osquery_version')!r}"
        host_os = str(config.get("host_os", "")).strip().lower()
        if host_os in policy.UNSUPPORTED_MOBILE_OSES:
            return policy.UNSUPPORTED_FOR_OS, None, f"mobile OS {host_os!r} unsupported"
        if host_os not in policy.KNOWN_RUNTIME_OSES:
            return policy.NOT_YET_VERIFIED, None, f"unverified host_os {host_os!r}"
        if table in policy.VERSION_GATED_TABLES:
            return policy.VERSION_GATED, None, f"table {table!r} version gated at {policy.VERSION_GATED_TABLES[table]}"
        if table in policy.DEFERRED_PRIVILEGED_TABLES or config.get("permission_scope") == "privileged":
            return policy.OS_PERMISSION_LIMITED, None, f"table/scope {table!r} requires privilege"
        if "query" in request:
            sql_status, sql_detail = policy.evaluate_osquery_sql(
                str(request["query"]), host_os, str(config.get("osquery_version", ""))
            )
            if sql_status != policy.ACCEPTED:
                return sql_status, None, sql_detail
        if contract is None:
            return policy.NOT_YET_VERIFIED, None, f"unverified contract {table}@{contract_version}"
        if host_os not in contract.platforms:
            return policy.UNSUPPORTED_FOR_OS, None, f"table {table!r} unsupported on {host_os!r}"
        return None, contract, "ok"

    # mock-fleet-rest
    fleet_ver = str(config.get("fleet_version", ""))
    fleet_edition = str(config.get("fleet_edition", ""))
    ep_status, ep_detail = policy.evaluate_fleet_endpoint(
        str(request.get("method", "GET")),
        str(request.get("path", "")),
        request.get("query"),
        fleet_version=fleet_ver,
        fleet_edition=fleet_edition,
    )
    if ep_status != policy.ACCEPTED:
        return ep_status, None, ep_detail

    host_os = str(config.get("host_os", "")).strip().lower()
    if host_os in policy.UNSUPPORTED_MOBILE_OSES:
        return policy.UNSUPPORTED_FOR_OS, None, f"mobile OS {host_os!r} unsupported"
    if host_os not in policy.KNOWN_RUNTIME_OSES:
        return policy.NOT_YET_VERIFIED, None, f"unverified host_os {host_os!r}"
    if contract is None:
        return policy.NOT_YET_VERIFIED, None, f"unverified contract {table}@{contract_version}"
    if host_os not in contract.platforms:
        return policy.UNSUPPORTED_FOR_OS, None, f"table {table!r} unsupported on {host_os!r}"
    return None, contract, "ok"


def _fetch_mock_fleet_rows(
    case: Mapping[str, Any],
    transport: RestTransport,
) -> tuple[str | None, list[Any], Any, str]:
    """Execute read-only mock REST handshake and query/host fetch."""
    config = case["config"]
    request = case["request"]

    ver_resp = transport.request("GET", "/api/v1/fleet/version", {}, 5.0)
    if int(ver_resp.get("status", 0)) != 200:
        return policy.REJECTED_AUTH, [], None, "version handshake failed"
    ver_body = ver_resp.get("body") or {}
    if ver_body.get("version") != policy.FLEET_VERSION:
        return policy.NOT_YET_VERIFIED, [], None, f"mock server version {ver_body.get('version')!r} unverified"

    me_resp = transport.request("GET", "/api/v1/fleet/me", {}, 5.0)
    me_status = int(me_resp.get("status", 0))
    if me_status == 401:
        return policy.REJECTED_AUTH, [], None, "unauthorized /me"
    if me_status == 403:
        return policy.REJECTED_PERMISSION, [], None, "forbidden /me"
    me_body = me_resp.get("body") or {}
    if me_body.get("tenant_id") != config["tenant_id"]:
        return policy.REJECTED_TENANT_MISMATCH, [], None, "tenant_id mismatch on /me"
    if me_body.get("org_id") != config["org_id"]:
        return policy.REJECTED_ORG_SCOPE, [], None, "org_id mismatch on /me"
    user = me_body.get("user") or {}
    if user.get("api_only") is not True:
        return policy.REJECTED_NON_READONLY_IDENTITY, [], None, "api_only must be true"
    roles = {user.get("global_role")} | {
        t.get("role") for t in (user.get("teams") or []) if isinstance(t, Mapping)
    }
    roles.discard(None)
    if not roles or not roles <= policy.ALLOWED_READ_ONLY_ROLES:
        return policy.REJECTED_NON_READONLY_IDENTITY, [], None, "non-readonly Fleet user role"

    path = str(request["path"])
    query = request.get("query") or {}
    url = f"{path}?{urlencode(sorted(query.items()))}" if query else path
    data_resp = transport.request("GET", url, {}, 5.0)
    status = int(data_resp.get("status", 0))
    if status in policy.REDIRECT_STATUS_CODES:
        return policy.REJECTED_REDIRECT, [], None, f"HTTP redirect {status} rejected"
    if status == 401:
        return policy.REJECTED_AUTH, [], None, "HTTP 401"
    if status == 402:
        return policy.REJECTED_EDITION_GATED, [], None, "HTTP 402 edition gated"
    if status == 403:
        return policy.REJECTED_PERMISSION, [], None, "HTTP 403"
    if status == 429:
        return policy.RETRYABLE_RATE_LIMITED, [], None, "HTTP 429"
    if status >= 500:
        return policy.RETRYABLE_UPSTREAM_ERROR, [], None, f"HTTP {status}"

    body = data_resp.get("body")
    if isinstance(body, str):
        return None, [body], None, "ok"
    if not isinstance(body, Mapping):
        return policy.QUARANTINED, [{"__invalid_body__": body}], None, "unexpected non-object REST body"

    batch_obs_at = body.get("observed_at")
    if "rows" in body and isinstance(body["rows"], list):
        return None, list(body["rows"]), batch_obs_at, "ok"
    if "results" in body and isinstance(body["results"], list):
        return None, list(body["results"]), batch_obs_at, "ok"
    if "host" in body and isinstance(body["host"], Mapping):
        return None, [body["host"]], batch_obs_at, "ok"
    return None, [], batch_obs_at, "ok"


def _extract_recorded_rows(
    recorded: Mapping[str, Any],
) -> tuple[list[tuple[Any, list[str]]], Any, str | None, str]:
    """Extract row entries + duplicate key metadata from recorded osquery inputs."""
    if "raw_json" in recorded:
        raw_text = recorded["raw_json"]
        if not isinstance(raw_text, str):
            return [], None, policy.REASON_INVALID_JSON, "raw_json must be a string"
        try:
            parsed, identical_dups = _parse_json_with_duplicate_tracking(raw_text)
        except _DuplicateFieldConflictError as exc:
            return [({"__duplicate_conflict__": exc.field_name, "raw_json_excerpt": exc.field_name}, [])], None, None, "duplicate conflict"
        except _InvalidJsonPayloadError as exc:
            return [({"__invalid_json__": str(exc)}, [])], None, None, "invalid json"

        if isinstance(parsed, Mapping):
            batch_obs = parsed.get("observed_at")
            if "rows" in parsed and isinstance(parsed["rows"], list):
                return [(row, identical_dups) for row in parsed["rows"]], batch_obs, None, "ok"
            if "columns" in parsed and isinstance(parsed["columns"], Mapping):
                merged = dict(parsed["columns"])
                for meta in ("observed_at", "unixTime", "calendarTime", "clock", "source_record_id"):
                    if meta in parsed and meta not in merged:
                        merged[meta] = parsed[meta]
                return [(merged, identical_dups)], batch_obs, None, "ok"
            return [(parsed, identical_dups)], batch_obs, None, "ok"
        if isinstance(parsed, list):
            return [(row, identical_dups) for row in parsed], None, None, "ok"
        return [({"__invalid_json__": "root JSON value must be object or array"}, [])], None, None, "invalid json root"

    if "column_pairs" in recorded:
        try:
            row, identical_dups = _dedup_column_pairs(recorded["column_pairs"])
        except _DuplicateFieldConflictError as exc:
            return [({"__duplicate_conflict__": exc.field_name}, [])], recorded.get("observed_at"), None, "duplicate conflict"
        except _InvalidJsonPayloadError as exc:
            return [({"__invalid_json__": str(exc)}, [])], recorded.get("observed_at"), None, "invalid column_pairs"
        return [(row, identical_dups)], recorded.get("observed_at"), None, "ok"

    rows = recorded.get("rows")
    if rows is None:
        return [], recorded.get("observed_at"), None, "empty"
    if not isinstance(rows, list):
        return [({"__invalid_json__": "rows must be a list"}, [])], recorded.get("observed_at"), None, "invalid rows"
    return [(row, []) for row in rows], recorded.get("observed_at"), None, "ok"


def normalize(
    case: Mapping[str, Any],
    *,
    transport: RestTransport | None = None,
) -> NormalizationResult:
    """Normalize a single recorded or mock Fleet REST case into v2 envelopes or quarantine."""
    case_id = str(case["id"])
    kind = str(case["kind"])
    config = case["config"]
    binding = case["device_binding"]
    ingested_dt, ing_err = policy.parse_timestamp(config.get("ingested_at"))
    if ing_err is not None or ingested_dt is None:
        raise QueryNormalizationFixtureError(f"{case_id}: invalid config.ingested_at")
    ingested_at = policy.format_utc_iso(ingested_dt)

    gate_disp, contract, gate_detail = _check_pre_replay_gates(case)
    if gate_disp is not None or contract is None:
        return NormalizationResult(
            case_id=case_id,
            kind=kind,
            disposition=gate_disp or policy.NOT_YET_VERIFIED,
            envelopes=(),
            quarantine_records=(),
            dropped_fields=(),
            duplicate_fields=(),
            history_order=(),
            unordered_records=(),
            requests_made=(),
            hardware_catalog_writes=(),
            software_catalog_writes=(),
            creates_catalog_writes=False,
            detail=_redact_secrets(gate_detail, config),
        )

    requests_made: list[str] = []
    if kind == "mock-fleet-rest":
        mock_transport = transport or MockRestTransport(case["recorded"].get("responses", {}))
        err_disp, raw_items, batch_obs_at, rest_detail = _fetch_mock_fleet_rows(case, mock_transport)
        if isinstance(mock_transport, MockRestTransport):
            requests_made.extend(mock_transport.requests)
        if err_disp is not None and err_disp != policy.QUARANTINED:
            return NormalizationResult(
                case_id=case_id,
                kind=kind,
                disposition=err_disp,
                envelopes=(),
                quarantine_records=(),
                dropped_fields=(),
                duplicate_fields=(),
                history_order=(),
                unordered_records=(),
                requests_made=tuple(requests_made),
                hardware_catalog_writes=(),
                software_catalog_writes=(),
                creates_catalog_writes=False,
                detail=_redact_secrets(rest_detail, config),
            )
        row_entries: list[tuple[Any, list[str]]] = []
        for item in raw_items:
            if isinstance(item, str):
                sub_entries, _, _, _ = _extract_recorded_rows({"raw_json": item})
                row_entries.extend(sub_entries)
            else:
                row_entries.append((item, []))
    else:
        recorded = case["recorded"]
        if int(recorded.get("status", 0)) != 0:
            return NormalizationResult(
                case_id=case_id,
                kind=kind,
                disposition=policy.OS_PERMISSION_LIMITED,
                envelopes=(),
                quarantine_records=(),
                dropped_fields=(),
                duplicate_fields=(),
                history_order=(),
                unordered_records=(),
                requests_made=(),
                hardware_catalog_writes=(),
                software_catalog_writes=(),
                creates_catalog_writes=False,
                detail=_redact_secrets(str(recorded.get("message", "non-zero osquery status")), config),
            )
        row_entries, batch_obs_at, pre_err, pre_detail = _extract_recorded_rows(recorded)
        if pre_err is not None:
            q = _build_quarantine_record(
                case_id=case_id,
                row_index=0,
                config=config,
                device_id=binding.get("device_id") if binding.get("verified") else None,
                source_record_id=f"fleet-osquery:quarantine:{case_id}:0",
                observed_at=None,
                ingested_at=ingested_at,
                reason=pre_err,
                field=None,
                detail=pre_detail,
                raw_digest=f"sha256:{_sha256_canonical(recorded)}",
            )
            return NormalizationResult(
                case_id=case_id,
                kind=kind,
                disposition=policy.QUARANTINED,
                envelopes=(),
                quarantine_records=(q,),
                dropped_fields=(),
                duplicate_fields=(),
                history_order=(),
                unordered_records=(),
                requests_made=(),
                hardware_catalog_writes=(),
                software_catalog_writes=(),
                creates_catalog_writes=False,
                detail=pre_detail,
            )

    if not row_entries:
        return NormalizationResult(
            case_id=case_id,
            kind=kind,
            disposition=policy.ACCEPTED_EMPTY,
            envelopes=(),
            quarantine_records=(),
            dropped_fields=(),
            duplicate_fields=(),
            history_order=(),
            unordered_records=(),
            requests_made=tuple(requests_made),
            hardware_catalog_writes=(),
            software_catalog_writes=(),
            creates_catalog_writes=False,
            detail="empty query result; no records emitted",
        )

    envelopes: list[dict[str, Any]] = []
    quarantines: list[dict[str, Any]] = []
    dropped_set: set[str] = set()
    dup_set: set[str] = set()
    prior_watermarks = config.get("prior_watermarks") or {}
    device_id = binding.get("device_id")
    binding_verified = bool(binding.get("verified", False))

    for idx, (entry, entry_dups) in enumerate(row_entries):
        dup_set.update(entry_dups)
        if not isinstance(entry, Mapping):
            q = _build_quarantine_record(
                case_id=case_id,
                row_index=idx,
                config=config,
                device_id=device_id if binding_verified and policy.is_valid_uuid(device_id) else None,
                source_record_id=f"fleet-osquery:quarantine:{case_id}:{idx}",
                observed_at=None,
                ingested_at=ingested_at,
                reason=policy.REASON_INVALID_JSON,
                field=None,
                detail="row entry must be a JSON object",
                raw_digest=f"sha256:{_sha256_canonical(entry)}",
            )
            quarantines.append(q)
            continue

        if "__duplicate_conflict__" in entry:
            conflict_field = str(entry["__duplicate_conflict__"])
            dup_set.add(conflict_field)
            q = _build_quarantine_record(
                case_id=case_id,
                row_index=idx,
                config=config,
                device_id=device_id if binding_verified and policy.is_valid_uuid(device_id) else None,
                source_record_id=f"fleet-osquery:quarantine:{case_id}:{idx}",
                observed_at=None,
                ingested_at=ingested_at,
                reason=policy.REASON_DUPLICATE_FIELD_CONFLICT,
                field=conflict_field,
                detail=f"conflicting duplicate field {conflict_field!r}",
                raw_digest=f"sha256:{_sha256_canonical(entry)}",
            )
            quarantines.append(q)
            continue

        if "__invalid_json__" in entry or "__invalid_body__" in entry:
            q = _build_quarantine_record(
                case_id=case_id,
                row_index=idx,
                config=config,
                device_id=device_id if binding_verified and policy.is_valid_uuid(device_id) else None,
                source_record_id=f"fleet-osquery:quarantine:{case_id}:{idx}",
                observed_at=None,
                ingested_at=ingested_at,
                reason=policy.REASON_INVALID_JSON,
                field=None,
                detail=str(entry.get("__invalid_json__") or "malformed JSON"),
                raw_digest=f"sha256:{_sha256_canonical(entry)}",
            )
            quarantines.append(q)
            continue

        env, q_rec, row_dropped = _normalize_row(
            case_id=case_id,
            row_index=idx,
            raw_row=entry,
            contract=contract,
            config=config,
            device_id=device_id,
            binding_verified=binding_verified,
            ingested_at=ingested_at,
            ingested_dt=ingested_dt,
            batch_observed_at=batch_obs_at,
            row_clock=entry.get("clock") if isinstance(entry.get("clock"), Mapping) else None,
            identical_dups=entry_dups,
            prior_watermarks=prior_watermarks,
        )
        dropped_set.update(row_dropped)
        if env is not None:
            envelopes.append(env)
        if q_rec is not None:
            quarantines.append(q_rec)

    ordered_obs_ids, unordered_obs_ids = envelope_contract.order_for_history(envelopes)
    id_to_srid = {env["observation_id"]: env["source_record_id"] for env in envelopes}
    history_order = tuple(id_to_srid[oid] for oid in ordered_obs_ids)
    unordered_records = tuple(id_to_srid[oid] for oid in unordered_obs_ids)

    if envelopes and not quarantines:
        has_partial = any(env["quality"]["state"] == "partial" for env in envelopes)
        disposition = policy.ACCEPTED_PARTIAL if (has_partial or dropped_set) else policy.ACCEPTED
    elif envelopes and quarantines:
        disposition = policy.ACCEPTED_PARTIAL
    else:
        disposition = policy.QUARANTINED

    return NormalizationResult(
        case_id=case_id,
        kind=kind,
        disposition=disposition,
        envelopes=tuple(envelopes),
        quarantine_records=tuple(quarantines),
        dropped_fields=tuple(sorted(dropped_set)),
        duplicate_fields=tuple(sorted(dup_set)),
        history_order=history_order,
        unordered_records=unordered_records,
        requests_made=tuple(requests_made),
        hardware_catalog_writes=(),
        software_catalog_writes=(),
        creates_catalog_writes=False,
        detail=f"normalized={len(envelopes)} quarantined={len(quarantines)}",
    )


def validate_fixture(document: Mapping[str, Any]) -> dict[str, Any]:
    """Fail-closed validation of ``query-result-normalization.json``."""
    if not isinstance(document, Mapping):
        raise QueryNormalizationFixtureError("fixture root must be a JSON object")
    missing_top = TOP_LEVEL_FIELDS - set(document.keys())
    extra_top = set(document.keys()) - TOP_LEVEL_FIELDS
    if missing_top or extra_top:
        raise QueryNormalizationFixtureError(
            f"fixture top-level keys mismatch: missing={sorted(missing_top)} extra={sorted(extra_top)}"
        )
    if document["schema_version"] != policy.SCHEMA_VERSION:
        raise QueryNormalizationFixtureError("schema_version must equal 1.0.0")
    if document["synthetic"] is not True:
        raise QueryNormalizationFixtureError("synthetic must be true")
    if not isinstance(document["description"], str) or not document["description"].strip():
        raise QueryNormalizationFixtureError("description must be non-empty")

    expected_pins = {"fleet": policy.FLEET_PIN, "osquery": policy.OSQUERY_PIN}
    if document["pins"] != expected_pins:
        raise QueryNormalizationFixtureError(f"pins must equal {expected_pins}")

    expected_license = {
        "expression": policy.UPSTREAM_LICENSE_EXPRESSION,
        "selected_route": None,
        "vendored_upstream_source": False,
    }
    if document["license"] != expected_license:
        raise QueryNormalizationFixtureError("license separation metadata mismatch")

    if document["capabilities"] != policy.capabilities():
        raise QueryNormalizationFixtureError("capabilities mismatch with policy")

    cases = document["cases"]
    if not isinstance(cases, list) or not cases:
        raise QueryNormalizationFixtureError("cases must be a non-empty list")

    seen_ids: set[str] = set()
    seen_tags: set[str] = set()
    for case in cases:
        if not isinstance(case, Mapping):
            raise QueryNormalizationFixtureError("each case must be an object")
        keys = set(case.keys())
        if not (CASE_REQUIRED_FIELDS <= keys) or not (keys <= CASE_REQUIRED_FIELDS | CASE_OPTIONAL_FIELDS):
            raise QueryNormalizationFixtureError(f"case {case.get('id')!r} has invalid fields")
        cid = case["id"]
        if not isinstance(cid, str) or not _CASE_ID_RE.fullmatch(cid) or cid in seen_ids:
            raise QueryNormalizationFixtureError(f"invalid or duplicate case id {cid!r}")
        seen_ids.add(cid)

        if case["kind"] not in policy.SOURCE_KINDS:
            raise QueryNormalizationFixtureError(f"{cid}: unknown kind {case['kind']!r}")

        config = case["config"]
        if not isinstance(config, Mapping):
            raise QueryNormalizationFixtureError(f"{cid}: config must be an object")
        for uuid_field in ("tenant_id", "source_id", "consent_event_id"):
            if not policy.is_valid_uuid(config.get(uuid_field)):
                raise QueryNormalizationFixtureError(f"{cid}: config.{uuid_field} must be a lowercase UUID")

        exp = case["expected"]
        if not isinstance(exp, Mapping) or set(exp.keys()) != EXPECTED_FIELDS:
            raise QueryNormalizationFixtureError(f"{cid}: expected must have exact fields {sorted(EXPECTED_FIELDS)}")
        if exp["disposition"] not in policy.DISPOSITIONS:
            raise QueryNormalizationFixtureError(f"{cid}: invalid expected disposition {exp['disposition']!r}")
        if exp["creates_catalog_writes"] is not False:
            raise QueryNormalizationFixtureError(f"{cid}: creates_catalog_writes must be false")
        for reason in exp["quarantine_reasons"]:
            if reason not in policy.QUARANTINE_REASONS:
                raise QueryNormalizationFixtureError(f"{cid}: unknown quarantine reason {reason!r}")

        tags = case["tags"]
        if not isinstance(tags, list) or not tags or not all(isinstance(t, str) and t for t in tags):
            raise QueryNormalizationFixtureError(f"{cid}: tags must be a non-empty list of strings")
        seen_tags.update(tags)

    missing_tags = policy.REQUIRED_TAGS - seen_tags
    if missing_tags:
        raise QueryNormalizationFixtureError(f"fixture missing required coverage tags: {sorted(missing_tags)}")

    return dict(document)


def load_fixture(path: Path | str) -> dict[str, Any]:
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    return validate_fixture(raw)


def replay(fixture: Mapping[str, Any]) -> list[NormalizationResult]:
    return [normalize(case) for case in fixture["cases"]]


def replay_report(fixture_path: Path | str) -> ReplayReport:
    path = Path(fixture_path)
    raw_bytes = path.read_bytes()
    digest = hashlib.sha256(raw_bytes).hexdigest()
    fixture = validate_fixture(json.loads(raw_bytes.decode("utf-8")))
    outcomes: list[dict[str, Any]] = []
    passed = 0
    failed = 0

    for case in fixture["cases"]:
        res = normalize(case)
        exp = case["expected"]
        mismatches: list[str] = []
        if res.disposition != exp["disposition"]:
            mismatches.append(f"disposition {res.disposition!r} != {exp['disposition']!r}")
        if len(res.envelopes) != exp["envelope_count"]:
            mismatches.append(f"envelope_count {len(res.envelopes)} != {exp['envelope_count']}")
        if len(res.quarantine_records) != exp["quarantine_count"]:
            mismatches.append(f"quarantine_count {len(res.quarantine_records)} != {exp['quarantine_count']}")
        actual_reasons = [q["reason"] for q in res.quarantine_records]
        if actual_reasons != exp["quarantine_reasons"]:
            mismatches.append(f"quarantine_reasons {actual_reasons!r} != {exp['quarantine_reasons']!r}")
        if list(res.dropped_fields) != exp["dropped_fields"]:
            mismatches.append(f"dropped_fields {list(res.dropped_fields)!r} != {exp['dropped_fields']!r}")
        if list(res.duplicate_fields) != exp["duplicate_fields"]:
            mismatches.append(f"duplicate_fields {list(res.duplicate_fields)!r} != {exp['duplicate_fields']!r}")
        if list(res.history_order) != exp["history_order"]:
            mismatches.append(f"history_order {list(res.history_order)!r} != {exp['history_order']!r}")
        if list(res.unordered_records) != exp["unordered_records"]:
            mismatches.append(f"unordered_records {list(res.unordered_records)!r} != {exp['unordered_records']!r}")
        if res.creates_catalog_writes is not exp["creates_catalog_writes"]:
            mismatches.append("creates_catalog_writes mismatch")

        ok = not mismatches
        if ok:
            passed += 1
        else:
            failed += 1
        outcomes.append(
            {
                "case_id": res.case_id,
                "passed": ok,
                "disposition": res.disposition,
                "envelope_count": len(res.envelopes),
                "quarantine_count": len(res.quarantine_records),
                "unexpected_outputs": mismatches,
            }
        )

    return ReplayReport(
        fixture_path=str(path),
        fixture_sha256=digest,
        case_count=len(fixture["cases"]),
        passed_count=passed,
        failed_count=failed,
        case_outcomes=tuple(outcomes),
        all_passed=failed == 0,
    )


def render_case_table(fixture: Mapping[str, Any]) -> str:
    lines = [
        "| case | kind | OS | disposition | envelopes | quarantined | quarantine reasons | dropped fields |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for case in fixture["cases"]:
        exp = case["expected"]
        reasons = ", ".join(f"`{r}`" for r in exp["quarantine_reasons"]) if exp["quarantine_reasons"] else "none"
        dropped = ", ".join(f"`{d}`" for d in exp["dropped_fields"]) if exp["dropped_fields"] else "none"
        lines.append(
            f"| `{case['id']}` | {case['kind']} | {case['config']['host_os']} | "
            f"`{exp['disposition']}` | {exp['envelope_count']} | {exp['quarantine_count']} | "
            f"{reasons} | {dropped} |"
        )
    return "\n".join(lines)
