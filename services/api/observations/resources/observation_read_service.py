"""Authorized observation and receipt reads (E13-08).

Stdlib only (Python 3.12+). Serves tenant- and device-scoped reads of
normalized observation facts and ingest receipts, separately from raw
evidence:

- tenant scope comes from the verified principal (#979 ``TenantScope``) and the
  E13-03 policy route matrix; a client tenant value is only compared, never
  trusted;
- ``observed_at`` is nullable and preserved exactly, never copied from
  ``ingested_at``; lists order by ``ingested_at``;
- source provenance, quality state and catalog-match status are explicit;
  conflicting observations keep their recorded value but expose a null display
  value (no coercion);
- raw payloads are redacted in this synchronous API and are available only
  through the asynchronous authorized export surface;
- cross-tenant records are indistinguishable from missing ones (identical 404);
- pagination uses the opaque E13 signed cursor bound to the tenant and filters.

No collector is executed synchronously: the service only reads stored records.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Mapping
from dataclasses import dataclass
import json
from pathlib import Path
import re
from typing import Any
from urllib.parse import parse_qsl

from services.api.architecture.contracts import (
    api_errors,
    boundaries,
    pagination,
    request_context,
)
from services.api.auth.identity import (
    CollectorServicePrincipal,
    InteractiveUserPrincipal,
)
from services.api.isolation.tenant.tenant_scope import (
    ScopeError,
    TenantScope,
    assert_client_tenant_matches,
)

from .observation_read_models import (
    OBSERVATION_SCHEMA_VERSION,
    QUALITY_STATES,
    RECEIPT_COUNT_KEYS,
    RECEIPT_RECORD_STATUSES,
    ObservationRecord,
    ReadResponse,
    ReceiptRecord,
)

API_VERSION = "1.0.0"
BASE_TEMPLATE = "/api/v1/tenants/{tenant_id}/observations"
DEFAULT_PAGE_LIMIT = 50
MAX_PAGE_LIMIT = 200
MAX_CURSOR_LENGTH = 1024
MAX_FILTER_LENGTH = 200

RESOURCE_OBSERVATIONS = "observations"
RESOURCE_OBSERVATION = "observation"
RESOURCE_RECEIPTS = "receipts"
RESOURCE_RECEIPT = "receipt"

ALLOWED_QUERY_KEYS = {
    RESOURCE_OBSERVATIONS: frozenset(
        {"device_id", "source", "quality_state", "limit", "cursor"}
    ),
    RESOURCE_RECEIPTS: frozenset({"device_id", "limit", "cursor"}),
    RESOURCE_OBSERVATION: frozenset(),
    RESOURCE_RECEIPT: frozenset(),
}
TENANT_QUERY_KEYS = frozenset({"tenantid", "tenant", "tenantuuid"})
RAW_QUERY_KEYS = frozenset({"raw", "includeraw", "rawvalue", "rawpayload"})
EXECUTION_QUERY_KEYS = frozenset(
    {"refresh", "execute", "run", "collect", "query", "scan"}
)
UNIT_QUERY_TOKENS = (
    "serial",
    "install",
    "hostname",
    "macaddress",
    "udid",
    "enrollment",
)

CAPABILITIES = {
    "read_only": True,
    "synchronous_collector_execution": False,
    "raw_evidence": "asynchronous_export_only",
    "actions": [],
}

_UUID = re.compile(r"^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$")
_TIMESTAMP = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$")
_SOURCE = re.compile(r"^[a-z][a-z0-9_-]{0,63}$")

OBSERVATION_FIELDS = frozenset(
    {
        "observation_id",
        "tenant_id",
        "device_id",
        "source_id",
        "source_record_id",
        "source_namespace",
        "collector_version",
        "schema_version",
        "observed_at",
        "ingested_at",
        "normalized_value",
        "raw_value",
        "catalog_id",
        "match_confidence",
        "quality_state",
        "quality_reasons",
    }
)
RECEIPT_FIELDS = frozenset(
    {
        "receipt_id",
        "tenant_id",
        "device_id",
        "batch_id",
        "batch_version",
        "received_at",
        "counts",
        "records",
    }
)
RECEIPT_RECORD_FIELDS = frozenset(
    {"index", "status", "observation_id", "collector_observation_id", "errors"}
)

FIXTURE_FIELDS = frozenset(
    {
        "synthetic",
        "description",
        "request_id",
        "now",
        "tenants",
        "devices",
        "subjects",
        "principals",
        "observations",
        "receipts",
        "cases",
    }
)


class ObservationContractError(ValueError):
    """Raised when a stored record, request or fixture violates the contract."""


class TenantOverrideError(ObservationContractError):
    """Raised when a client tries to override the trusted tenant scope."""


class ForbiddenReadError(ObservationContractError):
    """Raised when a request asks for raw evidence or collector execution."""


@dataclass(frozen=True)
class ReadRoute:
    tenant_id: str
    resource: str
    resource_id: str | None


METHOD_NOT_ALLOWED = "method_not_allowed"


def _headers(request_id: str, content_type: str) -> dict[str, str]:
    return {"X-Request-Id": request_id, "Content-Type": content_type}


def _problem(request_id: str, code: str) -> ReadResponse:
    spec = api_errors.ERROR_CATALOG[code]
    return ReadResponse(
        http_status=spec.http_status,
        headers=_headers(request_id, api_errors.PROBLEM_MEDIA_TYPE),
        document=api_errors.build_problem_document(request_id=request_id, code=code),
    )


def _ok(request_id: str, document: Mapping[str, Any]) -> ReadResponse:
    return ReadResponse(
        http_status=200,
        headers=_headers(request_id, "application/json"),
        document=dict(document),
    )


def _normalize_path(path: str) -> str:
    if (
        not isinstance(path, str)
        or not path.startswith("/")
        or "://" in path
        or "#" in path
        or any(char.isspace() for char in path)
    ):
        raise ObservationContractError("path must be absolute without whitespace")
    path = path.split("?", 1)[0]
    if any(segment in {".", ".."} for segment in path.split("/")):
        raise ObservationContractError("path traversal is not allowed")
    return path.rstrip("/") or "/"


def _route(method: str, path: str) -> ReadRoute | str | None:
    segments = [segment for segment in _normalize_path(path).split("/") if segment]
    if len(segments) < 5 or segments[:3] != ["api", "v1", "tenants"]:
        return None
    tenant_id = segments[3]
    if not _UUID.fullmatch(tenant_id):
        raise ObservationContractError("tenant id must be a lowercase UUID")
    if segments[4] != "observations":
        return None
    rest = segments[5:]
    if not rest:
        resource, resource_id = RESOURCE_OBSERVATIONS, None
    elif rest == ["receipts"]:
        resource, resource_id = RESOURCE_RECEIPTS, None
    elif len(rest) == 2 and rest[0] == "receipts" and _UUID.fullmatch(rest[1]):
        resource, resource_id = RESOURCE_RECEIPT, rest[1]
    elif len(rest) == 1 and rest[0] != "receipts":
        if not _UUID.fullmatch(rest[0]):
            raise ObservationContractError("observation id must be a lowercase UUID")
        resource, resource_id = RESOURCE_OBSERVATION, rest[0]
    else:
        return None
    if method != "GET":
        return METHOD_NOT_ALLOWED
    return ReadRoute(tenant_id, resource, resource_id)


def _parse_query(query: Any) -> dict[str, str]:
    if query is None:
        return {}
    if isinstance(query, Mapping):
        pairs = list(query.items())
    elif isinstance(query, str):
        text = query[1:] if query.startswith("?") else query
        pairs = parse_qsl(text, keep_blank_values=True, strict_parsing=False)
    else:
        raise ObservationContractError("query must be a string")
    params: dict[str, str] = {}
    for key, value in pairs:
        if not isinstance(key, str) or not isinstance(value, str):
            raise ObservationContractError("query must contain strings")
        if key in params:
            raise ObservationContractError(f"duplicate query parameter {key!r}")
        params[key] = value
    return params


def _validate_query(params: Mapping[str, str], resource: str) -> dict[str, Any]:
    allowed = ALLOWED_QUERY_KEYS[resource]
    validated: dict[str, Any] = {}
    for key, value in params.items():
        normalized = re.sub(r"[^a-z0-9]", "", key.lower())
        if normalized in TENANT_QUERY_KEYS:
            raise TenantOverrideError("tenant context is never taken from the query")
        if normalized in RAW_QUERY_KEYS:
            raise ForbiddenReadError("raw evidence is not served synchronously")
        if normalized in EXECUTION_QUERY_KEYS:
            raise ForbiddenReadError(
                "collector execution is not available synchronously"
            )
        if any(token in normalized for token in UNIT_QUERY_TOKENS):
            raise ForbiddenReadError(f"unit parameter {key!r} is not accepted")
        if key not in allowed:
            raise ObservationContractError(f"unknown query parameter {key!r}")
        value_limit = MAX_CURSOR_LENGTH if key == "cursor" else MAX_FILTER_LENGTH
        if not value or len(value) > value_limit:
            raise ObservationContractError(f"{key} must be 1..{value_limit} characters")
        if key == "device_id":
            if not _UUID.fullmatch(value):
                raise ObservationContractError("device_id must be a lowercase UUID")
        elif key == "source":
            if not _SOURCE.fullmatch(value):
                raise ObservationContractError("source is invalid")
        elif key == "quality_state":
            if value not in QUALITY_STATES:
                raise ObservationContractError(
                    "quality_state is not in the observation schema"
                )
        elif key == "limit":
            if not value.isdigit():
                raise ObservationContractError("limit must be an integer")
            limit = int(value)
            if not 1 <= limit <= MAX_PAGE_LIMIT:
                raise ObservationContractError(f"limit must be 1..{MAX_PAGE_LIMIT}")
            validated["limit"] = limit
            continue
        elif key == "cursor":
            if len(value) > MAX_CURSOR_LENGTH:
                raise ObservationContractError("cursor is too long")
        validated[key] = value
    return validated


def _record(raw: Any) -> ObservationRecord:
    if not isinstance(raw, Mapping) or set(raw) != OBSERVATION_FIELDS:
        raise ObservationContractError(
            f"observation must have exactly {sorted(OBSERVATION_FIELDS)}"
        )
    for name in ("observation_id", "tenant_id", "device_id", "source_id"):
        if not isinstance(raw[name], str) or not _UUID.fullmatch(raw[name]):
            raise ObservationContractError(f"{name} must be a lowercase UUID")
    for name in ("source_record_id", "source_namespace", "collector_version"):
        if not isinstance(raw[name], str) or not raw[name].strip():
            raise ObservationContractError(f"{name} must be non-empty")
    if raw["schema_version"] != OBSERVATION_SCHEMA_VERSION:
        raise ObservationContractError(
            f"schema_version must be {OBSERVATION_SCHEMA_VERSION}"
        )
    if not isinstance(raw["ingested_at"], str) or not _TIMESTAMP.fullmatch(
        raw["ingested_at"]
    ):
        raise ObservationContractError("ingested_at must be an ISO-8601 UTC timestamp")
    observed_at = raw["observed_at"]
    if observed_at is not None and (
        not isinstance(observed_at, str) or not _TIMESTAMP.fullmatch(observed_at)
    ):
        raise ObservationContractError(
            "observed_at must be null or an ISO-8601 UTC timestamp"
        )
    if not isinstance(raw["normalized_value"], Mapping):
        raise ObservationContractError("normalized_value must be an object")
    if raw["raw_value"] is not None and not isinstance(raw["raw_value"], Mapping):
        raise ObservationContractError("raw_value must be null or an object")
    catalog_id = raw["catalog_id"]
    confidence = raw["match_confidence"]
    if catalog_id is None:
        if confidence is not None:
            raise ObservationContractError("match_confidence requires catalog_id")
    else:
        if not isinstance(catalog_id, str) or not _UUID.fullmatch(catalog_id):
            raise ObservationContractError("catalog_id must be null or a UUID")
        if (
            isinstance(confidence, bool)
            or not isinstance(confidence, (int, float))
            or not 0 <= confidence <= 1
        ):
            raise ObservationContractError(
                "match_confidence must be 0..1 with catalog_id"
            )
    if raw["quality_state"] not in QUALITY_STATES:
        raise ObservationContractError("quality_state is not in the observation schema")
    reasons = raw["quality_reasons"]
    if not isinstance(reasons, list) or not all(
        isinstance(reason, str) for reason in reasons
    ):
        raise ObservationContractError("quality_reasons must be a list of strings")
    return ObservationRecord(
        observation_id=raw["observation_id"],
        tenant_id=raw["tenant_id"],
        device_id=raw["device_id"],
        source_id=raw["source_id"],
        source_record_id=raw["source_record_id"],
        source_namespace=raw["source_namespace"],
        collector_version=raw["collector_version"],
        schema_version=raw["schema_version"],
        observed_at=observed_at,
        ingested_at=raw["ingested_at"],
        normalized_value=dict(raw["normalized_value"]),
        raw_value=dict(raw["raw_value"]) if raw["raw_value"] is not None else None,
        catalog_id=catalog_id,
        match_confidence=confidence,
        quality_state=raw["quality_state"],
        quality_reasons=tuple(reasons),
    )


def _receipt(raw: Any) -> ReceiptRecord:
    if not isinstance(raw, Mapping) or set(raw) != RECEIPT_FIELDS:
        raise ObservationContractError(
            f"receipt must have exactly {sorted(RECEIPT_FIELDS)}"
        )
    for name in ("receipt_id", "tenant_id", "device_id", "batch_id"):
        if not isinstance(raw[name], str) or not _UUID.fullmatch(raw[name]):
            raise ObservationContractError(f"{name} must be a lowercase UUID")
    if not isinstance(raw["batch_version"], str) or not raw["batch_version"]:
        raise ObservationContractError("batch_version must be non-empty")
    if not isinstance(raw["received_at"], str) or not _TIMESTAMP.fullmatch(
        raw["received_at"]
    ):
        raise ObservationContractError("received_at must be an ISO-8601 UTC timestamp")
    counts = raw["counts"]
    if not isinstance(counts, Mapping) or set(counts) != set(RECEIPT_COUNT_KEYS):
        raise ObservationContractError(
            f"counts must have exactly {list(RECEIPT_COUNT_KEYS)}"
        )
    for name, value in counts.items():
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            raise ObservationContractError(f"count {name} must be an integer >= 0")
    records = raw["records"]
    if not isinstance(records, list):
        raise ObservationContractError("records must be a list")
    if len(records) != sum(counts.values()):
        raise ObservationContractError("records must match the receipt counts")
    normalized_records = []
    statuses = Counter()
    for index, entry in enumerate(records):
        if not isinstance(entry, Mapping) or set(entry) != RECEIPT_RECORD_FIELDS:
            raise ObservationContractError(f"records[{index}] is malformed")
        if entry["index"] != index:
            raise ObservationContractError(f"records[{index}].index must be {index}")
        if entry["status"] not in RECEIPT_RECORD_STATUSES:
            raise ObservationContractError(f"records[{index}].status is invalid")
        statuses[entry["status"]] += 1
        if entry["status"] == "rejected":
            if entry["observation_id"] is not None:
                raise ObservationContractError(
                    f"records[{index}] rejected record has an id"
                )
        elif not isinstance(entry["observation_id"], str) or not _UUID.fullmatch(
            entry["observation_id"]
        ):
            raise ObservationContractError(
                f"records[{index}].observation_id must be a UUID"
            )
        if entry["collector_observation_id"] is not None and not isinstance(
            entry["collector_observation_id"], str
        ):
            raise ObservationContractError(
                f"records[{index}].collector_observation_id is invalid"
            )
        errors = entry["errors"]
        if not isinstance(errors, list) or not all(
            isinstance(error, str) for error in errors
        ):
            raise ObservationContractError(f"records[{index}].errors must be strings")
        normalized_records.append(dict(entry))
    for status in RECEIPT_RECORD_STATUSES:
        if statuses[status] != counts[status]:
            raise ObservationContractError(
                f"counts[{status}] disagrees with the records"
            )
    return ReceiptRecord(
        receipt_id=raw["receipt_id"],
        tenant_id=raw["tenant_id"],
        device_id=raw["device_id"],
        batch_id=raw["batch_id"],
        batch_version=raw["batch_version"],
        received_at=raw["received_at"],
        counts=dict(counts),
        records=tuple(normalized_records),
    )


class ObservationReadStore:
    """Validated, read-only in-memory observation and receipt store."""

    def __init__(self, observations: list[Any], receipts: list[Any]) -> None:
        self._observations = {}
        for raw in observations:
            record = _record(raw)
            if record.observation_id in self._observations:
                raise ObservationContractError(
                    f"duplicate observation {record.observation_id}"
                )
            self._observations[record.observation_id] = record
        self._receipts = {}
        for raw in receipts:
            receipt = _receipt(raw)
            if receipt.receipt_id in self._receipts:
                raise ObservationContractError(
                    f"duplicate receipt {receipt.receipt_id}"
                )
            self._receipts[receipt.receipt_id] = receipt

    def observation(self, observation_id: str) -> ObservationRecord | None:
        return self._observations.get(observation_id)

    def observations(self) -> list[ObservationRecord]:
        return sorted(
            self._observations.values(),
            key=lambda record: (record.ingested_at, record.observation_id),
        )

    def receipt(self, receipt_id: str) -> ReceiptRecord | None:
        return self._receipts.get(receipt_id)

    def receipts(self) -> list[ReceiptRecord]:
        return sorted(
            self._receipts.values(),
            key=lambda receipt: (receipt.received_at, receipt.receipt_id),
        )


def _authenticate(principal: Any, request_id: str) -> ReadResponse | None:
    if principal is None:
        return _problem(request_id, "UAD_AUTH_UNAUTHENTICATED")
    if not isinstance(principal, (InteractiveUserPrincipal, CollectorServicePrincipal)):
        return _problem(request_id, "UAD_AUTH_UNAUTHENTICATED")
    return None


def _observation_view(record: ObservationRecord) -> dict[str, Any]:
    quality = record.quality_state
    conflicting = quality == "conflicting"
    return {
        "record_kind": "normalized_observation",
        "observation_id": record.observation_id,
        "device_id": record.device_id,
        "source": {
            "source_id": record.source_id,
            "source_record_id": record.source_record_id,
            "source_namespace": record.source_namespace,
            "collector_version": record.collector_version,
            "schema_version": record.schema_version,
        },
        "timestamps": {
            "observed_at": record.observed_at,
            "observed_at_status": "known"
            if record.observed_at is not None
            else "unknown",
            "ingested_at": record.ingested_at,
            "ordering": "ingested_at",
        },
        "normalized_facts": dict(record.normalized_value),
        "value_display": None if conflicting else dict(record.normalized_value),
        "quality": {
            "state": quality,
            "reasons": list(record.quality_reasons),
            "verified": quality == "observed",
            "unverified": quality != "observed",
            "conflicting": conflicting,
            "coerced": False,
        },
        "catalog_match": {
            "catalog_id": record.catalog_id,
            "match_confidence": record.match_confidence,
            "resolved": record.catalog_id is not None,
        },
        "raw_evidence": {
            "disposition": "redacted",
            "raw_present": record.raw_value is not None,
            "redacted_field_count": len(record.raw_value or {}),
            "reason": (
                "raw payloads are served only through the asynchronous authorized "
                "export surface"
            ),
        },
    }


def _receipt_view(receipt: ReceiptRecord) -> dict[str, Any]:
    nonzero = sum(1 for value in receipt.counts.values() if value > 0)
    return {
        "record_kind": "ingest_receipt",
        "receipt_id": receipt.receipt_id,
        "batch_id": receipt.batch_id,
        "batch_version": receipt.batch_version,
        "device_id": receipt.device_id,
        "received_at": receipt.received_at,
        "counts": dict(receipt.counts),
        "mixed_success": nonzero > 1,
        "records": [dict(record) for record in receipt.records],
        "raw_evidence": {
            "disposition": "redacted",
            "raw_present": True,
            "reason": "receipts carry status metadata only; raw payloads are never included",
        },
        "capabilities": dict(CAPABILITIES),
    }


def _collection(
    items: list[dict[str, Any]],
    *,
    id_field: str,
    binding: str,
    cursor: str | None,
    limit: int,
    secret: bytes,
    tenant_id: str,
    now: int,
) -> dict[str, Any]:
    start = 0
    if cursor is not None:
        position = pagination.decode_cursor(
            cursor, secret, resource=binding, tenant_id=tenant_id, now=now
        )
        ids = [item[id_field] for item in items]
        if position.last_key not in ids:
            raise api_errors.ContractValidationError(
                "UAD_REQ_INVALID_CURSOR", "cursor position is no longer present"
            )
        start = ids.index(position.last_key) + 1
    page = items[start : start + limit]
    next_cursor = None
    if page and start + limit < len(items):
        next_cursor = pagination.encode_cursor(
            pagination.CursorPosition(
                resource=binding,
                tenant_id=tenant_id,
                last_key=page[-1][id_field],
                direction="next",
                issued_at=now,
            ),
            secret,
        )
    return pagination.Page(
        cursor=cursor, next_cursor=next_cursor, items=tuple(page)
    ).to_dict()


def _filter_binding(filters: Mapping[str, Any]) -> str:
    if not filters:
        return ""
    return ":" + "&".join(f"{key}={filters[key]}" for key in sorted(filters))


def serve(
    store: ObservationReadStore,
    *,
    method: str,
    path: str,
    context: request_context.RequestContext,
    principal: Any,
    scopes: frozenset[str] | set[str],
    secret: bytes,
    query: Any = None,
    now: int = 0,
) -> ReadResponse:
    """Serve one authorized observation or receipt read."""
    if not isinstance(store, ObservationReadStore):
        raise ObservationContractError("store must be an ObservationReadStore")
    if not isinstance(context, request_context.RequestContext):
        raise ObservationContractError("context must be a RequestContext")
    request_id = context.request_id
    if (
        context.plane is not request_context.Plane.PRIVATE_USER_DEVICE
        or context.tenant_id is None
    ):
        return _problem(request_id, "UAD_AUTH_TENANT_MISMATCH")
    unauthenticated = _authenticate(principal, request_id)
    if unauthenticated is not None:
        return unauthenticated

    try:
        route = _route(method, path)
    except ObservationContractError:
        return _problem(request_id, "UAD_REQ_INVALID_FORMAT")
    if route is None:
        return _problem(request_id, "UAD_RESOURCE_NOT_FOUND")
    if route == METHOD_NOT_ALLOWED:
        return _problem(request_id, "UAD_AUTH_FORBIDDEN")

    scope = TenantScope.from_principal(principal)
    try:
        assert_client_tenant_matches(scope, route.tenant_id)
        assert_client_tenant_matches(scope, context.tenant_id)
    except ScopeError:
        return _problem(request_id, "UAD_AUTH_TENANT_MISMATCH")

    decision = boundaries.authorize(
        principal_kind=boundaries.PrincipalKind(principal.principal_type.value),
        scopes=scopes,
        method="GET",
        path=BASE_TEMPLATE.format(tenant_id=route.tenant_id),
        principal_tenant_id=principal.tenant_id,
        context_tenant_id=context.tenant_id,
        device_id=getattr(principal, "device_id", None),
    )
    if not decision.allowed:
        return _problem(request_id, decision.code or "UAD_AUTH_FORBIDDEN")

    try:
        params = _validate_query(_parse_query(query), route.resource)
    except TenantOverrideError:
        return _problem(request_id, "UAD_AUTH_TENANT_MISMATCH")
    except ForbiddenReadError:
        return _problem(request_id, "UAD_AUTH_FORBIDDEN")
    except ObservationContractError:
        return _problem(request_id, "UAD_REQ_INVALID_FORMAT")

    try:
        document = _dispatch(store, route, params=params, secret=secret, now=now)
    except KeyError:
        return _problem(request_id, "UAD_RESOURCE_NOT_FOUND")
    except api_errors.ContractValidationError:
        return _problem(request_id, "UAD_REQ_INVALID_CURSOR")
    return _ok(request_id, document)


def _dispatch(
    store: ObservationReadStore,
    route: ReadRoute,
    *,
    params: Mapping[str, Any],
    secret: bytes,
    now: int,
) -> dict[str, Any]:
    tenant_id = route.tenant_id
    if route.resource == RESOURCE_OBSERVATION:
        record = store.observation(route.resource_id or "")
        if record is None or record.tenant_id != tenant_id:
            raise KeyError(route.resource_id)
        return _observation_view(record)
    if route.resource == RESOURCE_RECEIPT:
        receipt = store.receipt(route.resource_id or "")
        if receipt is None or receipt.tenant_id != tenant_id:
            raise KeyError(route.resource_id)
        return _receipt_view(receipt)
    if route.resource == RESOURCE_OBSERVATIONS:
        filters = {
            key: params[key]
            for key in ("device_id", "source", "quality_state")
            if key in params
        }
        records = [
            record
            for record in store.observations()
            if record.tenant_id == tenant_id
            and (
                not filters.get("device_id") or record.device_id == filters["device_id"]
            )
            and (
                not filters.get("source")
                or record.source_namespace == filters["source"]
            )
            and (
                not filters.get("quality_state")
                or record.quality_state == filters["quality_state"]
            )
        ]
        items = [_observation_view(record) for record in records]
        return _collection(
            items,
            id_field="observation_id",
            binding="observations" + _filter_binding(filters),
            cursor=params.get("cursor"),
            limit=params.get("limit", DEFAULT_PAGE_LIMIT),
            secret=secret,
            tenant_id=tenant_id,
            now=now,
        )
    filters = {key: params[key] for key in ("device_id",) if key in params}
    receipts = [
        receipt
        for receipt in store.receipts()
        if receipt.tenant_id == tenant_id
        and (not filters.get("device_id") or receipt.device_id == filters["device_id"])
    ]
    items = [_receipt_view(receipt) for receipt in receipts]
    return _collection(
        items,
        id_field="receipt_id",
        binding="receipts" + _filter_binding(filters),
        cursor=params.get("cursor"),
        limit=params.get("limit", DEFAULT_PAGE_LIMIT),
        secret=secret,
        tenant_id=tenant_id,
        now=now,
    )


def load_fixture(path: str | Path) -> dict[str, Any]:
    """Read and lightly validate the synthetic observation read fixture."""
    source = Path(path)
    try:
        document = json.loads(source.read_text(encoding="utf-8"))
    except OSError as exc:
        raise ObservationContractError(f"{source}: cannot read fixture: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise ObservationContractError(f"{source}: invalid JSON: {exc}") from exc
    if not isinstance(document, dict) or document.get("synthetic") is not True:
        raise ObservationContractError("fixture must be a synthetic object")
    if set(document) != FIXTURE_FIELDS:
        raise ObservationContractError(
            f"fixture must have exactly {sorted(FIXTURE_FIELDS)}"
        )
    ids = [case.get("id") for case in document["cases"]]
    if (
        not ids
        or len(set(ids)) != len(ids)
        or not all(isinstance(value, str) for value in ids)
    ):
        raise ObservationContractError(
            "fixture case ids must be unique non-empty strings"
        )
    return document


def render_resource_table() -> str:
    """Render the read resources as Markdown."""
    lines = [
        "| resource | path | scope | raw evidence |",
        "|---|---|---|---|",
        "| observations | `GET /api/v1/tenants/{tenant_id}/observations` | tenant, optional device | redacted |",
        "| observation | `GET /api/v1/tenants/{tenant_id}/observations/{observation_id}` | tenant | redacted |",
        "| receipts | `GET /api/v1/tenants/{tenant_id}/observations/receipts` | tenant, optional device | absent |",
        "| receipt | `GET /api/v1/tenants/{tenant_id}/observations/receipts/{receipt_id}` | tenant | absent |",
    ]
    return "\n".join(lines)


def render_case_table(fixture: Mapping[str, Any]) -> str:
    """Render the fixture cases as Markdown."""
    lines = ["| case | expected |", "|---|---|"]
    for case in fixture["cases"]:
        expected = case["expected"]
        outcome = str(expected.get("http_status", "-"))
        for key in (
            "code",
            "items",
            "next_cursor",
            "observed_at",
            "value_display",
            "mixed_success",
        ):
            if key in expected:
                outcome += f" {key}={expected[key]}"
        lines.append(f"| `{case['id']}` | {outcome} |")
    return "\n".join(lines)
