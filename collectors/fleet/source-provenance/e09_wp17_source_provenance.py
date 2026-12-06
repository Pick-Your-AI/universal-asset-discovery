"""Fleet/osquery source provenance collector & offline replay harness (UAD-E09-WP17-T01).

Stdlib only (Python 3.12+). Phase 2 passive inventory source provenance
collector operating strictly after the Phase 1 passive inventory gate. Replays
only synthetic mock Fleet REST responses (``fleet-v4.62.0``) and recorded
osquery evidence (``5.14.1``) — zero live network calls, zero host scans, zero
elevated privileges, and zero subprocess or SQL execution.

Core guarantees:
- Preserves API endpoint class, server/agent versions, pack/query revision,
  carried source times (explicitly marking unknown upstream timestamps), and a
  tenant-isolated sanitized payload reference (``raw_ref``).
- Never stores response credentials or raw PII in sanitized payloads,
  envelopes, provenance records, quarantine records, or error messages.
- Validates SHA-256 content hashes and per-field RFC 6901 JSON Pointer
  backreferences from any normalized field to admitted sanitized evidence.
- Enforces three-collection separation: all envelopes, sanitized payload
  references, provenance records, and quarantine records stay strictly inside
  ``user_data`` with ``catalog_id: None`` and ``match_confidence: None``.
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
    "e09_wp17_source_provenance_policy",
    _HERE / "e09_wp17_source_provenance_policy.py",
)
wp15_norm = _load_sibling(
    "e09_wp15_query_result_normalization",
    _ROOT / "collectors/fleet/query-result-normalization/e09_wp15_query_result_normalization.py",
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
        "endpoint_class",
        "envelope_count",
        "quarantine_count",
        "quarantine_reasons",
        "redacted_fields",
        "observed_at_known",
        "creates_catalog_writes",
    }
)


class SourceProvenanceFixtureError(ValueError):
    """Raised when the source-provenance fixture or contract violates its schema."""


class ProvenanceAccessError(PermissionError):
    """Raised on unauthorized or cross-tenant sanitized payload access."""


class ProvenanceIntegrityError(ValueError):
    """Raised when content hash, sanitization, or field backreference verification fails."""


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


class SanitizedPayloadStore:
    """Tenant-isolated in-memory store holding sanitized raw_ref payload artifacts."""

    def __init__(self) -> None:
        self._objects: dict[str, tuple[str, str, bytes]] = {}

    def put(self, tenant_id: str, source_id: str, payload: Mapping[str, Any]) -> dict[str, Any]:
        forbidden = policy.payload_has_forbidden_keys(payload)
        if forbidden is not None:
            raise ProvenanceIntegrityError(
                f"refusing to store payload containing restricted/credential field {forbidden!r}"
            )
        raw_bytes = json.dumps(
            payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True
        ).encode("utf-8")
        size_bytes = len(raw_bytes)
        if size_bytes < 1 or size_bytes > policy.MAX_RAW_REF_BYTES:
            raise ProvenanceIntegrityError(f"sanitized payload size {size_bytes} out of bounds")
        hex_digest = hashlib.sha256(raw_bytes).hexdigest()
        digest = f"sha256:{hex_digest}"
        location = f"raw-store://user-data/fleet/{tenant_id}/{source_id}/{hex_digest}.json"
        self._objects[location] = (tenant_id, digest, raw_bytes)
        return {
            "digest": digest,
            "size_bytes": size_bytes,
            "media_type": "application/json",
            "location": location,
        }

    def get(self, tenant_id: str, location: str) -> bytes:
        entry = self._objects.get(location)
        if entry is None or entry[0] != tenant_id:
            raise ProvenanceAccessError("sanitized payload not found")
        return entry[2]

    def verify_ref(self, tenant_id: str, raw_ref: Mapping[str, Any]) -> tuple[bool, str, dict[str, Any] | None]:
        try:
            raw_bytes = self.get(tenant_id, str(raw_ref.get("location", "")))
        except ProvenanceAccessError:
            return False, "payload_not_accessible", None
        if len(raw_bytes) != raw_ref.get("size_bytes"):
            return False, policy.REASON_CONTENT_HASH_MISMATCH, None
        recomputed = f"sha256:{hashlib.sha256(raw_bytes).hexdigest()}"
        if recomputed != raw_ref.get("digest"):
            return False, policy.REASON_CONTENT_HASH_MISMATCH, None
        parsed = json.loads(raw_bytes.decode("utf-8"))
        forbidden = policy.payload_has_forbidden_keys(parsed)
        if forbidden is not None:
            return False, policy.REASON_RESPONSE_CREDENTIAL_EXPOSURE, None
        return True, "ok", parsed

    def tamper_for_test(self, location: str, tampered_bytes: bytes) -> None:
        """Overwrite stored bytes in memory for negative integrity tests."""
        entry = self._objects.get(location)
        if entry is None:
            raise ProvenanceAccessError("sanitized payload not found")
        self._objects[location] = (entry[0], entry[1], tampered_bytes)


@dataclass(frozen=True)
class FieldTraceVerification:
    verified: bool
    reason: str
    observation_id: str
    normalized_field: str
    source_column: str | None
    sanitized_json_pointer: str | None
    recomputed_digest: str | None
    expected_digest: str | None
    sanitized_raw_value: Any
    normalized_value: Any
    endpoint_class: str | None
    server_version: str | None
    agent_version: str | None
    pack_revision: str | None
    query_revision: str | None
    observed_at: str | None
    observed_at_known: bool | None
    upstream_timestamp_status: str | None


@dataclass(frozen=True)
class ProvenanceCollectionResult:
    case_id: str
    kind: str
    disposition: str
    endpoint_class: str | None
    envelopes: tuple[dict[str, Any], ...]
    provenance_records: tuple[dict[str, Any], ...]
    quarantine_records: tuple[dict[str, Any], ...]
    redacted_fields: tuple[str, ...]
    observed_at_known: bool | None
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


def _escape_json_pointer(token: str) -> str:
    return token.replace("~", "~0").replace("/", "~1")


def _resolve_json_pointer(doc: Any, pointer: str) -> Any:
    if pointer == "":
        return doc
    if not pointer.startswith("/"):
        raise ProvenanceIntegrityError(f"invalid JSON pointer {pointer!r}")
    cur = doc
    for raw_tok in pointer[1:].split("/"):
        tok = raw_tok.replace("~1", "/").replace("~0", "~")
        if isinstance(cur, Mapping) and tok in cur:
            cur = cur[tok]
        else:
            raise ProvenanceIntegrityError(f"JSON pointer {pointer!r} failed at {tok!r}")
    return cur


def _extra_secrets(config: Mapping[str, Any], headers_list: Sequence[Mapping[str, Any]]) -> tuple[str, ...]:
    secrets: list[str] = []
    tok = config.get("token")
    if isinstance(tok, str) and tok:
        secrets.append(tok)
    for hdrs in headers_list:
        for k, v in hdrs.items():
            if str(k).strip().lower() in policy.CREDENTIAL_HEADERS and isinstance(v, str) and v:
                secrets.append(v)
                if v.lower().startswith("bearer "):
                    secrets.append(v[7:].strip())
    return tuple(secrets)


def _detect_time_format(raw_time: Any, explicit_key: str | None) -> str:
    if raw_time is None:
        return "missing"
    if explicit_key == "unixTime" or isinstance(raw_time, int):
        return "unix_seconds"
    if isinstance(raw_time, str):
        text = raw_time.strip()
        if text.isdigit():
            return "unix_seconds"
        if text.endswith(" UTC") and explicit_key == "calendarTime":
            return "osquery_calendar_time"
        if text.endswith(" UTC"):
            return "osquery_calendar_time"
    return "rfc3339"


def _extract_source_times(
    *,
    row: Mapping[str, Any],
    batch_observed_at: Any,
    row_clock: Mapping[str, Any] | None,
    ingested_dt: datetime,
) -> tuple[dict[str, Any], dict[str, Any], list[str], str | None]:
    """Resolve primary and secondary source times without ever inventing missing timestamps."""
    raw_time: Any = None
    explicit_key: str | None = None
    origin = "none"
    for key in ("observed_at", "unixTime", "calendarTime"):
        if key in row:
            raw_time = row.get(key)
            explicit_key = key
            origin = "source_record"
            break
    if explicit_key is None and batch_observed_at is not None:
        raw_time = batch_observed_at
        explicit_key = "batch_observed_at"
        origin = "source_record"

    secondary_times: dict[str, dict[str, Any]] = {}
    for sec_key in ("detail_updated_at", "seen_time"):
        sec_val = row.get(sec_key)
        if sec_val is None:
            secondary_times[sec_key] = {"status": "unknown", "value": None}
        else:
            sec_dt, sec_err = policy.wp15_policy.parse_timestamp(sec_val)
            if sec_err is not None or sec_dt is None:
                return (
                    {},
                    {"origin": "none", "quality": "missing", "skew_ms": None},
                    [],
                    policy.REASON_INVALID_TIMESTAMP,
                )
            secondary_times[sec_key] = {
                "status": "present",
                "value": policy.wp15_policy.format_utc_iso(sec_dt),
                "raw": sec_val,
            }

    if raw_time is None:
        clock = {"origin": "none", "quality": "missing", "skew_ms": None}
        info = {
            "observed_at": None,
            "observed_at_known": False,
            "upstream_timestamp_status": "unknown_missing",
            "source_time_raw": None,
            "source_time_format": "missing",
            "source_times": secondary_times,
        }
        return info, clock, ["missing_observed_at"], None

    observed_dt, err = policy.wp15_policy.parse_timestamp(raw_time)
    if err is not None or observed_dt is None:
        return (
            {},
            {"origin": "none", "quality": "missing", "skew_ms": None},
            [],
            policy.REASON_INVALID_TIMESTAMP,
        )

    clock_quality = "unknown"
    skew_ms: int | None = None
    if isinstance(row_clock, Mapping):
        if row_clock.get("origin") in {"device", "collector", "source_record"}:
            origin = str(row_clock["origin"])
        if row_clock.get("quality") in {"synchronized", "unsynchronized", "unknown"}:
            clock_quality = str(row_clock["quality"])
        if isinstance(row_clock.get("skew_ms"), int) and not isinstance(row_clock.get("skew_ms"), bool):
            skew_ms = row_clock["skew_ms"]

    if observed_dt > ingested_dt and clock_quality == "synchronized":
        return (
            {},
            {"origin": origin, "quality": clock_quality, "skew_ms": skew_ms},
            [],
            policy.REASON_INVALID_CLOCK_COHERENCE,
        )

    reasons: list[str] = []
    if observed_dt > ingested_dt and clock_quality == "unsynchronized":
        reasons.append("unsynchronized_device_clock")
        status = "unsynchronized_ahead_of_ingest"
    else:
        status = f"present_{clock_quality}"

    info = {
        "observed_at": policy.wp15_policy.format_utc_iso(observed_dt),
        "observed_at_known": True,
        "upstream_timestamp_status": status,
        "source_time_raw": raw_time,
        "source_time_format": _detect_time_format(raw_time, explicit_key),
        "source_times": secondary_times,
    }
    return info, {"origin": origin, "quality": clock_quality, "skew_ms": skew_ms}, reasons, None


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
    extra_secrets: tuple[str, ...] = (),
) -> dict[str, Any]:
    return {
        "quarantine_id": _deterministic_uuid(
            "quarantine-provenance", f"{case_id}:{row_index}:{source_record_id}:{reason}"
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
        "detail": policy.scrub_text(detail, extra_secrets),
        "raw_digest": raw_digest,
    }


def _check_revisions(
    *,
    endpoint_spec: policy.EndpointClassSpec,
    request: Mapping[str, Any],
    recorded_meta: Mapping[str, Any],
    row: Mapping[str, Any],
) -> tuple[dict[str, Any], str | None, str]:
    """Extract and verify pack/query revisions against expected pins."""
    exp_pack_name = request.get("pack_name")
    exp_pack_rev = request.get("pack_revision")
    exp_query_name = request.get("query_name")
    exp_query_rev = request.get("query_revision")
    exp_sql_sha = request.get("query_sql_sha256")

    obs_pack_name = row.get("pack_name") if "pack_name" in row else recorded_meta.get("pack_name")
    obs_pack_rev = row.get("pack_revision") if "pack_revision" in row else recorded_meta.get("pack_revision")
    obs_query_name = row.get("query_name") if "query_name" in row else recorded_meta.get("query_name")
    obs_query_rev = row.get("query_revision") if "query_revision" in row else recorded_meta.get("query_revision")
    obs_sql_sha = row.get("query_sql_sha256") if "query_sql_sha256" in row else recorded_meta.get("query_sql_sha256")

    pack_name = obs_pack_name if obs_pack_name is not None else exp_pack_name
    query_name = obs_query_name if obs_query_name is not None else exp_query_name

    if exp_pack_rev is not None and obs_pack_rev is not None and obs_pack_rev != exp_pack_rev:
        return {}, policy.REASON_PACK_REVISION_MISMATCH, (
            f"pack_revision mismatch: expected {exp_pack_rev!r}, observed {obs_pack_rev!r}"
        )
    if endpoint_spec.requires_pack_revision:
        effective_pack_rev = obs_pack_rev if obs_pack_rev is not None else exp_pack_rev
        if not policy.validate_revision_token(effective_pack_rev):
            return {}, policy.REASON_PACK_REVISION_MISMATCH, "missing or invalid pack_revision"
    else:
        effective_pack_rev = obs_pack_rev if obs_pack_rev is not None else exp_pack_rev

    if exp_query_rev is not None and obs_query_rev is not None and obs_query_rev != exp_query_rev:
        return {}, policy.REASON_QUERY_REVISION_MISMATCH, (
            f"query_revision mismatch: expected {exp_query_rev!r}, observed {obs_query_rev!r}"
        )
    if endpoint_spec.requires_query_revision:
        if not policy.validate_revision_token(obs_query_rev):
            return {}, policy.REASON_MISSING_QUERY_REVISION, "missing or invalid observed query_revision"
        effective_query_rev = obs_query_rev
    else:
        effective_query_rev = obs_query_rev if obs_query_rev is not None else exp_query_rev

    if exp_sql_sha is not None and obs_sql_sha is not None and obs_sql_sha != exp_sql_sha:
        return {}, policy.REASON_QUERY_REVISION_MISMATCH, (
            f"query_sql_sha256 mismatch: expected {exp_sql_sha!r}, observed {obs_sql_sha!r}"
        )

    effective_sql_sha = obs_sql_sha if obs_sql_sha is not None else exp_sql_sha
    return (
        {
            "pack_name": pack_name,
            "pack_revision": effective_pack_rev,
            "query_name": query_name,
            "query_revision": effective_query_rev,
            "query_sql_sha256": effective_sql_sha,
        },
        None,
        "ok",
    )


def _strip_credentials_and_pii(
    raw_row: Mapping[str, Any],
    contract: policy.wp15_policy.ResultContract,
    header_redacted: Sequence[str],
) -> tuple[dict[str, Any], list[str], str | None]:
    """Filter raw row to allowlisted contract columns, stripping credentials & PII."""
    redacted: set[str] = set(header_redacted)
    allowlisted: dict[str, Any] = {}
    for key, val in raw_row.items():
        if policy.is_redacted_field_name(str(key)):
            redacted.add(str(key))
            continue
        if key in contract.columns:
            if policy.contains_credential_value(val):
                return {}, sorted(redacted | {str(key)}), str(key)
            allowlisted[str(key)] = val
            continue
        if key in {
            "source_record_id",
            "observed_at",
            "unixTime",
            "calendarTime",
            "clock",
            "detail_updated_at",
            "seen_time",
            "pack_name",
            "pack_revision",
            "query_name",
            "query_revision",
            "query_sql_sha256",
            "osquery_version",
            "expected_content_sha256",
        }:
            continue
    return allowlisted, sorted(redacted), None


def _execute_mock_fleet_rest(
    *,
    case: Mapping[str, Any],
    config: Mapping[str, Any],
    request: Mapping[str, Any],
    contract: policy.wp15_policy.ResultContract,
    endpoint_class: str,
    transport: RestTransport | None,
) -> tuple[str | None, list[dict[str, Any]], dict[str, Any], list[str], list[str], str]:
    """Execute bounded read-only mock Fleet REST handshake and single inventory read."""
    responses = case["recorded"].get("responses")
    if not isinstance(responses, Mapping):
        return policy.REJECTED_QUERY_SHAPE, [], {}, [], [], "recorded.responses must be an object"

    mock = transport or MockRestTransport(responses)
    headers_seen: list[Mapping[str, Any]] = []
    requests_made: list[str] = []

    def _call(method: str, url: str) -> tuple[int, dict[str, Any]]:
        resp = mock.request(method, url, {"Authorization": "Bearer [REDACTED]"}, 5.0)
        requests_made.append(f"{method.upper()} {url}")
        hdrs = resp.get("headers")
        if isinstance(hdrs, Mapping):
            headers_seen.append(hdrs)
        status = int(resp.get("status", 500))
        body = resp.get("body")
        return status, dict(body) if isinstance(body, Mapping) else {}

    # 1. Version & edition handshake
    ver_status, ver_body = _call("GET", "/api/v1/fleet/version")
    if ver_status in policy.REDIRECT_STATUS_CODES:
        return policy.REJECTED_REDIRECT, [], {}, [], requests_made, "redirect prohibited on /version"
    if ver_status != 200:
        return policy.REJECTED_AUTH if ver_status == 401 else policy.RETRYABLE_UPSTREAM_ERROR, [], {}, [], requests_made, f"/version status {ver_status}"
    server_version = str(ver_body.get("version", ""))
    server_edition = str(ver_body.get("edition", ""))
    if server_version != policy.FLEET_VERSION:
        return policy.NOT_YET_VERIFIED, [], {}, [], requests_made, f"unverified server version {server_version!r}"
    if server_edition not in policy.FLEET_EDITIONS or server_edition != config.get("fleet_edition", "free"):
        return policy.REJECTED_EDITION_GATED, [], {}, [], requests_made, f"server edition mismatch {server_edition!r}"

    # 2. Read-only /me handshake
    me_status, me_body = _call("GET", "/api/v1/fleet/me")
    if me_status in policy.REDIRECT_STATUS_CODES:
        return policy.REJECTED_REDIRECT, [], {}, [], requests_made, "redirect prohibited on /me"
    if me_status == 401:
        return policy.REJECTED_AUTH, [], {}, [], requests_made, "unauthorized /me"
    if me_status != 200:
        return policy.RETRYABLE_UPSTREAM_ERROR, [], {}, [], requests_made, f"/me status {me_status}"
    if me_body.get("tenant_id") != config["tenant_id"]:
        return policy.REJECTED_TENANT_MISMATCH, [], {}, [], requests_made, "tenant_id mismatch on /me"
    if me_body.get("org_id") != config.get("org_id"):
        return policy.REJECTED_ORG_SCOPE, [], {}, [], requests_made, "org_id mismatch on /me"
    user = me_body.get("user") if isinstance(me_body.get("user"), Mapping) else {}
    if not user.get("api_only") or user.get("global_role") not in policy.ALLOWED_READ_ONLY_ROLES:
        return policy.REJECTED_NON_READONLY_IDENTITY, [], {}, [], requests_made, "Fleet user must be api_only observer"

    # 3. Inventory GET
    path = str(request.get("path", ""))
    query_params = request.get("query") if isinstance(request.get("query"), Mapping) else {}
    url = f"{path}?{urlencode(sorted(query_params.items()))}" if query_params else path
    inv_status, inv_body = _call("GET", url)
    if inv_status in policy.REDIRECT_STATUS_CODES:
        return policy.REJECTED_REDIRECT, [], {}, [], requests_made, f"redirect {inv_status} rejected"
    if inv_status == 401:
        return policy.REJECTED_AUTH, [], {}, [], requests_made, "HTTP 401"
    if inv_status == 402:
        return policy.REJECTED_EDITION_GATED, [], {}, [], requests_made, "HTTP 402 edition gated"
    if inv_status == 403:
        return policy.REJECTED_PERMISSION, [], {}, [], requests_made, "HTTP 403 permission denied"
    if inv_status == 429:
        return policy.RETRYABLE_RATE_LIMITED, [], {}, [], requests_made, "HTTP 429 rate limited"
    if inv_status >= 500:
        return policy.RETRYABLE_UPSTREAM_ERROR, [], {}, [], requests_made, f"HTTP {inv_status}"
    if inv_status != 200:
        return policy.REJECTED_QUERY_SHAPE, [], {}, [], requests_made, f"unexpected HTTP {inv_status}"

    header_redacted: list[str] = []
    for hdrs in headers_seen:
        for k in hdrs:
            lk = str(k).strip().lower()
            if lk in policy.CREDENTIAL_HEADERS:
                tag = f"header:{lk}"
                if tag not in header_redacted:
                    header_redacted.append(tag)

    recorded_meta: dict[str, Any] = {
        "batch_observed_at": inv_body.get("observed_at"),
        "pack_name": inv_body.get("pack_name"),
        "pack_revision": inv_body.get("pack_revision"),
        "query_name": inv_body.get("query_name"),
        "query_revision": inv_body.get("query_revision"),
        "query_sql_sha256": inv_body.get("query_sql_sha256"),
        "server_version": server_version,
        "fleet_edition": server_edition,
        "extra_secrets": _extra_secrets(config, headers_seen),
    }

    rows: list[dict[str, Any]] = []
    if "host" in inv_body and isinstance(inv_body["host"], Mapping):
        rows = [dict(inv_body["host"])]
    elif "hosts" in inv_body and isinstance(inv_body["hosts"], list):
        rows = [dict(r) for r in inv_body["hosts"] if isinstance(r, Mapping)]
    elif "results" in inv_body and isinstance(inv_body["results"], list):
        rows = [dict(r) for r in inv_body["results"] if isinstance(r, Mapping)]

    for r in rows:
        agent_ver = r.get("osquery_version") or config.get("osquery_version")
        if agent_ver != policy.OSQUERY_PIN:
            return policy.NOT_YET_VERIFIED, [], recorded_meta, header_redacted, requests_made, (
                f"unverified agent osquery_version {agent_ver!r}"
            )
        platform_val = r.get("platform")
        if platform_val is not None:
            canon_os, _ = policy.wp15_policy.canonical_os(platform_val)
            if canon_os not in contract.platforms:
                return policy.UNSUPPORTED_FOR_OS, [], recorded_meta, header_redacted, requests_made, (
                    f"platform {platform_val!r} unsupported for {endpoint_class}"
                )

    return None, rows, recorded_meta, sorted(header_redacted), requests_made, "ok"


def _reject_result(
    *,
    case_id: str,
    kind: str,
    disposition: str,
    endpoint_class: str | None,
    detail: str,
    config: Mapping[str, Any],
    requests_made: Sequence[str] = (),
) -> ProvenanceCollectionResult:
    return ProvenanceCollectionResult(
        case_id=case_id,
        kind=kind,
        disposition=disposition,
        endpoint_class=endpoint_class,
        envelopes=(),
        provenance_records=(),
        quarantine_records=(),
        redacted_fields=(),
        observed_at_known=None,
        requests_made=tuple(requests_made),
        hardware_catalog_writes=(),
        software_catalog_writes=(),
        creates_catalog_writes=False,
        detail=policy.scrub_text(detail, _extra_secrets(config, ())),
    )


def _normalize_row_fields(
    row_columns: Mapping[str, Any],
    contract: policy.wp15_policy.ResultContract,
) -> tuple[dict[str, Any], list[str], str | None, str | None]:
    """Normalize allowlisted columns against contract ColumnSpecs."""
    normalized: dict[str, Any] = {}
    missing: list[str] = []
    for col_name, spec in contract.columns.items():
        if col_name not in row_columns:
            missing.append(col_name)
            continue
        norm_val, _, q_reason = wp15_norm._normalize_column_value(spec, row_columns[col_name])
        if q_reason is not None:
            return {}, missing, q_reason, col_name
        if norm_val is None:
            missing.append(col_name)
        else:
            normalized[spec.canonical_field] = norm_val
    return normalized, sorted(missing), None, None


def collect_provenance(
    case: Mapping[str, Any],
    *,
    transport: RestTransport | None = None,
    payload_store: SanitizedPayloadStore | None = None,
) -> ProvenanceCollectionResult:
    """Execute source provenance collection & sanitization for a single case."""
    case_id = str(case["id"])
    kind = str(case["kind"])
    config = case["config"]
    binding = case["device_binding"]
    request = case["request"]
    store = payload_store if payload_store is not None else SanitizedPayloadStore()

    # 1. Phase 1 gate & consent boundary
    if not config.get("phase1_gate_passed", False):
        return _reject_result(
            case_id=case_id,
            kind=kind,
            disposition=policy.REJECTED_GATE_NOT_MET,
            endpoint_class=None,
            detail="phase1 passive inventory gate not passed",
            config=config,
        )
    if not config.get("tenant_approved", False) or config.get("consent_purpose") != "passive_discovery":
        return _reject_result(
            case_id=case_id,
            kind=kind,
            disposition=policy.REJECTED_NOT_APPROVED,
            endpoint_class=None,
            detail="passive_discovery tenant consent required",
            config=config,
        )

    ingested_at_raw = config.get("ingested_at")
    ingested_dt, ingest_err = policy.wp15_policy.parse_timestamp(ingested_at_raw)
    if ingest_err is not None or ingested_dt is None:
        return _reject_result(
            case_id=case_id,
            kind=kind,
            disposition=policy.REJECTED_QUERY_SHAPE,
            endpoint_class=None,
            detail="invalid config.ingested_at",
            config=config,
        )
    ingested_at = policy.wp15_policy.format_utc_iso(ingested_dt)

    # 2. Endpoint class & capability gate
    declared_ep = request.get("endpoint_class")
    host_os = str(config.get("host_os", "")).strip().lower()
    osquery_version = str(config.get("osquery_version", policy.OSQUERY_PIN))
    fleet_version = str(config.get("fleet_version", policy.FLEET_VERSION))
    fleet_edition = str(config.get("fleet_edition", "free"))

    if kind == "mock-fleet-rest":
        endpoint_class, ep_disp, ep_detail = policy.classify_fleet_endpoint(
            str(request.get("method", "GET")),
            str(request.get("path", "")),
            request.get("query") if isinstance(request.get("query"), Mapping) else None,
            fleet_version=fleet_version,
            fleet_edition=fleet_edition,
            declared_endpoint_class=declared_ep,
        )
    else:
        endpoint_class, ep_disp, ep_detail = policy.classify_osquery_endpoint(
            request.get("mode"),
            declared_endpoint_class=declared_ep,
        )

    if ep_disp != policy.ACCEPTED or endpoint_class is None:
        return _reject_result(
            case_id=case_id,
            kind=kind,
            disposition=ep_disp,
            endpoint_class=None,
            detail=ep_detail,
            config=config,
        )
    endpoint_spec = policy.ENDPOINT_CLASSES[endpoint_class]

    # OS and version checks
    if host_os in policy.UNSUPPORTED_MOBILE_OSES:
        return _reject_result(
            case_id=case_id,
            kind=kind,
            disposition=policy.UNSUPPORTED_FOR_OS,
            endpoint_class=endpoint_class,
            detail=f"mobile OS {host_os!r} unsupported",
            config=config,
        )
    if host_os not in policy.KNOWN_RUNTIME_OSES:
        return _reject_result(
            case_id=case_id,
            kind=kind,
            disposition=policy.NOT_YET_VERIFIED,
            endpoint_class=endpoint_class,
            detail=f"host_os {host_os!r} not verified",
            config=config,
        )
    if osquery_version != policy.OSQUERY_PIN:
        return _reject_result(
            case_id=case_id,
            kind=kind,
            disposition=policy.NOT_YET_VERIFIED,
            endpoint_class=endpoint_class,
            detail=f"osquery_version {osquery_version!r} != {policy.OSQUERY_PIN!r}",
            config=config,
        )

    table = str(request.get("table", ""))
    contract_version = str(request.get("contract_version", "1.0.0"))
    if table in policy.wp15_policy.DEFERRED_PRIVILEGED_TABLES:
        return _reject_result(
            case_id=case_id,
            kind=kind,
            disposition=policy.OS_PERMISSION_LIMITED,
            endpoint_class=endpoint_class,
            detail=f"table {table!r} requires privileged scope",
            config=config,
        )
    if table in policy.wp15_policy.VERSION_GATED_TABLES:
        return _reject_result(
            case_id=case_id,
            kind=kind,
            disposition=policy.VERSION_GATED,
            endpoint_class=endpoint_class,
            detail=f"table {table!r} is version gated",
            config=config,
        )

    contract = policy.wp15_policy.get_contract(table, contract_version)
    if contract is None:
        return _reject_result(
            case_id=case_id,
            kind=kind,
            disposition=policy.REJECTED_QUERY_SHAPE,
            endpoint_class=endpoint_class,
            detail=f"unknown table/contract {table}@{contract_version}",
            config=config,
        )
    if host_os not in contract.platforms:
        return _reject_result(
            case_id=case_id,
            kind=kind,
            disposition=policy.UNSUPPORTED_FOR_OS,
            endpoint_class=endpoint_class,
            detail=f"table {table!r} unsupported on {host_os!r}",
            config=config,
        )

    if kind == "recorded-osquery" and request.get("query"):
        sql_disp, sql_detail = policy.wp15_policy.evaluate_osquery_sql(
            str(request["query"]), host_os, osquery_version
        )
        if sql_disp != policy.ACCEPTED:
            return _reject_result(
                case_id=case_id,
                kind=kind,
                disposition=sql_disp,
                endpoint_class=endpoint_class,
                detail=sql_detail,
                config=config,
            )

    # 3. Acquire recorded rows
    requests_made: list[str] = []
    header_redacted: list[str] = []
    recorded_meta: dict[str, Any] = {}
    if kind == "mock-fleet-rest":
        err_disp, rows, recorded_meta, header_redacted, requests_made, rest_detail = _execute_mock_fleet_rest(
            case=case,
            config=config,
            request=request,
            contract=contract,
            endpoint_class=endpoint_class,
            transport=transport,
        )
        if err_disp is not None:
            return _reject_result(
                case_id=case_id,
                kind=kind,
                disposition=err_disp,
                endpoint_class=endpoint_class,
                detail=rest_detail,
                config=config,
                requests_made=requests_made,
            )
    else:
        recorded = case["recorded"]
        if int(recorded.get("status", 0)) != 0:
            return _reject_result(
                case_id=case_id,
                kind=kind,
                disposition=policy.OS_PERMISSION_LIMITED,
                endpoint_class=endpoint_class,
                detail=str(recorded.get("message", "non-zero osquery status")),
                config=config,
            )
        recorded_meta = {
            "batch_observed_at": recorded.get("observed_at"),
            "pack_name": recorded.get("pack_name"),
            "pack_revision": recorded.get("pack_revision"),
            "query_name": recorded.get("query_name"),
            "query_revision": recorded.get("query_revision"),
            "query_sql_sha256": recorded.get("query_sql_sha256"),
            "expected_content_sha256": recorded.get("expected_content_sha256"),
            "server_version": None,
            "fleet_edition": config.get("fleet_edition"),
            "extra_secrets": _extra_secrets(config, ()),
        }
        raw_rows = recorded.get("rows")
        if not isinstance(raw_rows, list):
            return _reject_result(
                case_id=case_id,
                kind=kind,
                disposition=policy.REJECTED_QUERY_SHAPE,
                endpoint_class=endpoint_class,
                detail="recorded.rows must be a list",
                config=config,
            )
        rows = [dict(r) for r in raw_rows if isinstance(r, Mapping)]

    if not rows:
        return ProvenanceCollectionResult(
            case_id=case_id,
            kind=kind,
            disposition=policy.ACCEPTED_EMPTY,
            endpoint_class=endpoint_class,
            envelopes=(),
            provenance_records=(),
            quarantine_records=(),
            redacted_fields=tuple(header_redacted),
            observed_at_known=None,
            requests_made=tuple(requests_made),
            hardware_catalog_writes=(),
            software_catalog_writes=(),
            creates_catalog_writes=False,
            detail="empty result batch; zero observations emitted",
        )

    envelopes: list[dict[str, Any]] = []
    provenances: list[dict[str, Any]] = []
    quarantines: list[dict[str, Any]] = []
    all_redacted: set[str] = set(header_redacted)
    extra_secrets: tuple[str, ...] = tuple(recorded_meta.get("extra_secrets", ()))
    device_id = binding.get("device_id")
    binding_verified = bool(binding.get("verified", False))
    tenant_id = config["tenant_id"]
    source_id = config["source_id"]

    for idx, row in enumerate(rows):
        source_record_id = wp15_norm._derive_source_record_id(
            scope="rest" if kind == "mock-fleet-rest" else "osquery",
            table=table,
            contract_version=contract_version,
            row=row,
            contract=contract,
            row_index=idx,
        )

        # Strip credentials/PII FIRST so even quarantine records never retain them
        allowlisted_cols, row_redacted, cred_col = _strip_credentials_and_pii(
            row, contract, header_redacted
        )
        all_redacted.update(row_redacted)
        sanitized_digest_placeholder = f"sha256:{_sha256_canonical({'source_record_id': source_record_id, 'columns': allowlisted_cols})}"

        if not binding_verified or not policy.is_valid_uuid(device_id):
            quarantines.append(
                _build_quarantine_record(
                    case_id=case_id,
                    row_index=idx,
                    config=config,
                    device_id=None,
                    source_record_id=source_record_id,
                    observed_at=None,
                    ingested_at=ingested_at,
                    reason=policy.REASON_UNRESOLVED_DEVICE_BINDING,
                    field="device_id",
                    detail="device_binding must be verified with valid UUID",
                    raw_digest=sanitized_digest_placeholder,
                    extra_secrets=extra_secrets,
                )
            )
            continue

        if cred_col is not None:
            quarantines.append(
                _build_quarantine_record(
                    case_id=case_id,
                    row_index=idx,
                    config=config,
                    device_id=device_id,
                    source_record_id=source_record_id,
                    observed_at=None,
                    ingested_at=ingested_at,
                    reason=policy.REASON_RESPONSE_CREDENTIAL_EXPOSURE,
                    field=cred_col,
                    detail=f"credential-like material detected in allowlisted field {cred_col!r}",
                    raw_digest=sanitized_digest_placeholder,
                    extra_secrets=extra_secrets,
                )
            )
            continue

        # Check pack/query revision provenance
        rev_meta, rev_err, rev_detail = _check_revisions(
            endpoint_spec=endpoint_spec,
            request=request,
            recorded_meta=recorded_meta,
            row=row,
        )
        if rev_err is not None:
            quarantines.append(
                _build_quarantine_record(
                    case_id=case_id,
                    row_index=idx,
                    config=config,
                    device_id=device_id,
                    source_record_id=source_record_id,
                    observed_at=None,
                    ingested_at=ingested_at,
                    reason=rev_err,
                    field="query_revision" if "query" in rev_err else "pack_revision",
                    detail=rev_detail,
                    raw_digest=sanitized_digest_placeholder,
                    extra_secrets=extra_secrets,
                )
            )
            continue

        # Carried source times (never invent missing observed_at)
        time_info, clock, time_reasons, time_err = _extract_source_times(
            row=row,
            batch_observed_at=recorded_meta.get("batch_observed_at"),
            row_clock=row.get("clock") if isinstance(row.get("clock"), Mapping) else None,
            ingested_dt=ingested_dt,
        )
        if time_err is not None:
            quarantines.append(
                _build_quarantine_record(
                    case_id=case_id,
                    row_index=idx,
                    config=config,
                    device_id=device_id,
                    source_record_id=source_record_id,
                    observed_at=None,
                    ingested_at=ingested_at,
                    reason=time_err,
                    field="observed_at",
                    detail=f"timestamp validation failed: {time_err}",
                    raw_digest=sanitized_digest_placeholder,
                    extra_secrets=extra_secrets,
                )
            )
            continue

        if not allowlisted_cols:
            quarantines.append(
                _build_quarantine_record(
                    case_id=case_id,
                    row_index=idx,
                    config=config,
                    device_id=device_id,
                    source_record_id=source_record_id,
                    observed_at=time_info["observed_at"],
                    ingested_at=ingested_at,
                    reason=policy.REASON_EMPTY_ALLOWLIST_PROJECTION,
                    field=None,
                    detail="zero allowlisted columns remain after credential/PII redaction",
                    raw_digest=sanitized_digest_placeholder,
                    extra_secrets=extra_secrets,
                )
            )
            continue

        normalized_fields, missing_fields, norm_err, norm_field = _normalize_row_fields(
            allowlisted_cols, contract
        )
        if norm_err is not None:
            quarantines.append(
                _build_quarantine_record(
                    case_id=case_id,
                    row_index=idx,
                    config=config,
                    device_id=device_id,
                    source_record_id=source_record_id,
                    observed_at=time_info["observed_at"],
                    ingested_at=ingested_at,
                    reason=norm_err,
                    field=norm_field,
                    detail=f"normalization failed for {norm_field!r}: {norm_err}",
                    raw_digest=sanitized_digest_placeholder,
                    extra_secrets=extra_secrets,
                )
            )
            continue

        server_ver = recorded_meta.get("server_version")
        agent_ver = str(row.get("osquery_version") or osquery_version)
        sanitized_payload: dict[str, Any] = {
            "schema_version": policy.SCHEMA_VERSION,
            "collection_target": policy.COLLECTION_TARGET,
            "endpoint_class": endpoint_class,
            "server_version": server_ver,
            "fleet_edition": recorded_meta.get("fleet_edition"),
            "agent_version": agent_ver,
            "collector_version": policy.COLLECTOR_VERSION,
            "pack_name": rev_meta["pack_name"],
            "pack_revision": rev_meta["pack_revision"],
            "query_name": rev_meta["query_name"],
            "query_revision": rev_meta["query_revision"],
            "query_sql_sha256": rev_meta["query_sql_sha256"],
            "source_id": source_id,
            "source_record_id": source_record_id,
            "observed_at": time_info["observed_at"],
            "observed_at_known": time_info["observed_at_known"],
            "upstream_timestamp_status": time_info["upstream_timestamp_status"],
            "source_time_raw": time_info["source_time_raw"],
            "source_time_format": time_info["source_time_format"],
            "source_times": time_info["source_times"],
            "ingested_at": ingested_at,
            "redacted_fields": row_redacted,
            "columns": allowlisted_cols,
        }

        computed_sha256 = _sha256_canonical(sanitized_payload)
        expected_hash = row.get("expected_content_sha256") or recorded_meta.get("expected_content_sha256")
        if expected_hash is not None and expected_hash != computed_sha256:
            quarantines.append(
                _build_quarantine_record(
                    case_id=case_id,
                    row_index=idx,
                    config=config,
                    device_id=device_id,
                    source_record_id=source_record_id,
                    observed_at=time_info["observed_at"],
                    ingested_at=ingested_at,
                    reason=policy.REASON_CONTENT_HASH_MISMATCH,
                    field="raw_ref.digest",
                    detail=(
                        f"expected content sha256 {expected_hash!r} != computed {computed_sha256!r}"
                    ),
                    raw_digest=f"sha256:{computed_sha256}",
                    extra_secrets=extra_secrets,
                )
            )
            continue

        raw_ref = store.put(tenant_id, source_id, sanitized_payload)
        observation_id = _deterministic_uuid(
            "observation-provenance", f"{tenant_id}:{source_id}:{source_record_id}:{raw_ref['digest']}"
        )
        idem_key = envelope_contract.idempotency_key(tenant_id, source_id, source_record_id)
        evidence_id = f"uad-prov-v1/{tenant_id}/{raw_ref['digest'].split(':', 1)[1]}"

        quality_reasons = list(time_reasons)
        if row_redacted:
            quality_reasons.append("credentials_or_pii_redacted")
        quality_state = "observed"
        if not time_info["observed_at_known"] or row_redacted or quality_reasons:
            quality_state = "partial"

        env: dict[str, Any] = {
            "tenant_id": tenant_id,
            "device_id": device_id,
            "observation_id": observation_id,
            "idempotency_key": idem_key,
            "source_id": source_id,
            "source_record_id": source_record_id,
            "observed_at": time_info["observed_at"],
            "ingested_at": ingested_at,
            "clock": clock,
            "collector_version": policy.COLLECTOR_VERSION,
            "schema_version": policy.ENVELOPE_SCHEMA_VERSION,
            "consent": {
                "purpose": "passive_discovery",
                "consent_event_id": config["consent_event_id"],
            },
            "payload_schema": {
                "id": contract.payload_schema_id,
                "version": contract_version,
            },
            "raw_ref": raw_ref,
            "normalized_value": {
                "collection_target": policy.COLLECTION_TARGET,
                "source_table": table,
                "contract_version": contract_version,
                "endpoint_class": endpoint_class,
                "server_version": server_ver,
                "agent_version": agent_ver,
                "pack_name": rev_meta["pack_name"],
                "pack_revision": rev_meta["pack_revision"],
                "query_name": rev_meta["query_name"],
                "query_revision": rev_meta["query_revision"],
                "observed_at_known": time_info["observed_at_known"],
                "upstream_timestamp_status": time_info["upstream_timestamp_status"],
                "fields": normalized_fields,
                "missing_fields": missing_fields,
            },
            "catalog_id": None,
            "match_confidence": None,
            "quality": {
                "state": quality_state,
                "reasons": quality_reasons,
            },
        }
        schema_errs = envelope_contract.validate(env)
        if schema_errs:
            raise ProvenanceIntegrityError(f"emitted envelope failed schema validation: {schema_errs}")

        backrefs: dict[str, dict[str, Any]] = {}
        for col_name, spec in contract.columns.items():
            if spec.canonical_field not in normalized_fields:
                continue
            pointer = f"/columns/{_escape_json_pointer(col_name)}"
            backrefs[spec.canonical_field] = {
                "normalized_field": spec.canonical_field,
                "normalized_value": normalized_fields[spec.canonical_field],
                "source_column": col_name,
                "sanitized_json_pointer": pointer,
                "sanitized_raw_value": allowlisted_cols[col_name],
                "payload_digest": raw_ref["digest"],
                "payload_location": raw_ref["location"],
                "evidence_id": evidence_id,
            }

        provenances.append(
            {
                "evidence_id": evidence_id,
                "collection_target": policy.COLLECTION_TARGET,
                "tenant_id": tenant_id,
                "device_id": device_id,
                "observation_id": observation_id,
                "idempotency_key": idem_key,
                "source_id": source_id,
                "source_record_id": source_record_id,
                "endpoint_class": endpoint_class,
                "server_version": server_ver,
                "fleet_edition": recorded_meta.get("fleet_edition"),
                "agent_version": agent_ver,
                "collector_version": policy.COLLECTOR_VERSION,
                "pack_name": rev_meta["pack_name"],
                "pack_revision": rev_meta["pack_revision"],
                "query_name": rev_meta["query_name"],
                "query_revision": rev_meta["query_revision"],
                "query_sql_sha256": rev_meta["query_sql_sha256"],
                "observed_at": time_info["observed_at"],
                "observed_at_known": time_info["observed_at_known"],
                "upstream_timestamp_status": time_info["upstream_timestamp_status"],
                "source_time_raw": time_info["source_time_raw"],
                "source_time_format": time_info["source_time_format"],
                "source_times": time_info["source_times"],
                "ingested_at": ingested_at,
                "payload_ref": dict(raw_ref),
                "redacted_fields": row_redacted,
                "field_backreferences": backrefs,
            }
        )
        envelopes.append(env)

    if envelopes and not quarantines:
        has_partial = any(env["quality"]["state"] == "partial" for env in envelopes)
        disposition = policy.ACCEPTED_PARTIAL if (has_partial or all_redacted) else policy.ACCEPTED
    elif envelopes and quarantines:
        disposition = policy.ACCEPTED_PARTIAL
    else:
        disposition = policy.QUARANTINED

    obs_known_flag: bool | None = None
    if provenances:
        obs_known_flag = all(bool(p["observed_at_known"]) for p in provenances)

    return ProvenanceCollectionResult(
        case_id=case_id,
        kind=kind,
        disposition=disposition,
        endpoint_class=endpoint_class,
        envelopes=tuple(envelopes),
        provenance_records=tuple(provenances),
        quarantine_records=tuple(quarantines),
        redacted_fields=tuple(sorted(all_redacted)),
        observed_at_known=obs_known_flag,
        requests_made=tuple(requests_made),
        hardware_catalog_writes=(),
        software_catalog_writes=(),
        creates_catalog_writes=False,
        detail=f"admitted={len(envelopes)} quarantined={len(quarantines)}",
    )


def trace_field(
    result: ProvenanceCollectionResult,
    *,
    observation_id: str,
    normalized_field: str,
    payload_store: SanitizedPayloadStore,
    tenant_id: str,
) -> FieldTraceVerification:
    """Trace any normalized field back to its sanitized payload pointer and recomputed SHA-256."""
    env = next((e for e in result.envelopes if e["observation_id"] == observation_id), None)
    prov = next((p for p in result.provenance_records if p["observation_id"] == observation_id), None)
    if env is None or prov is None or env["tenant_id"] != tenant_id:
        raise ProvenanceAccessError("observation provenance not found")

    backref = prov["field_backreferences"].get(normalized_field)
    if backref is None:
        raise ProvenanceIntegrityError(f"no backreference for field {normalized_field!r}")

    raw_ref = env["raw_ref"]
    ok, reason, payload = payload_store.verify_ref(tenant_id, raw_ref)
    if not ok or payload is None:
        return FieldTraceVerification(
            verified=False,
            reason=reason,
            observation_id=observation_id,
            normalized_field=normalized_field,
            source_column=backref["source_column"],
            sanitized_json_pointer=backref["sanitized_json_pointer"],
            recomputed_digest=None,
            expected_digest=raw_ref["digest"],
            sanitized_raw_value=None,
            normalized_value=backref["normalized_value"],
            endpoint_class=prov["endpoint_class"],
            server_version=prov["server_version"],
            agent_version=prov["agent_version"],
            pack_revision=prov["pack_revision"],
            query_revision=prov["query_revision"],
            observed_at=prov["observed_at"],
            observed_at_known=prov["observed_at_known"],
            upstream_timestamp_status=prov["upstream_timestamp_status"],
        )

    raw_at_pointer = _resolve_json_pointer(payload, backref["sanitized_json_pointer"])
    table = env["normalized_value"]["source_table"]
    contract_ver = env["normalized_value"]["contract_version"]
    contract = policy.wp15_policy.get_contract(table, contract_ver)
    if contract is None or backref["source_column"] not in contract.columns:
        raise ProvenanceIntegrityError(f"missing contract for {table}@{contract_ver}")
    spec = contract.columns[backref["source_column"]]
    re_norm, _, norm_err = wp15_norm._normalize_column_value(spec, raw_at_pointer)
    if norm_err is not None or re_norm != env["normalized_value"]["fields"][normalized_field]:
        return FieldTraceVerification(
            verified=False,
            reason="backreference_normalization_mismatch",
            observation_id=observation_id,
            normalized_field=normalized_field,
            source_column=backref["source_column"],
            sanitized_json_pointer=backref["sanitized_json_pointer"],
            recomputed_digest=raw_ref["digest"],
            expected_digest=raw_ref["digest"],
            sanitized_raw_value=raw_at_pointer,
            normalized_value=re_norm,
            endpoint_class=prov["endpoint_class"],
            server_version=prov["server_version"],
            agent_version=prov["agent_version"],
            pack_revision=prov["pack_revision"],
            query_revision=prov["query_revision"],
            observed_at=prov["observed_at"],
            observed_at_known=prov["observed_at_known"],
            upstream_timestamp_status=prov["upstream_timestamp_status"],
        )

    return FieldTraceVerification(
        verified=True,
        reason="ok",
        observation_id=observation_id,
        normalized_field=normalized_field,
        source_column=backref["source_column"],
        sanitized_json_pointer=backref["sanitized_json_pointer"],
        recomputed_digest=raw_ref["digest"],
        expected_digest=raw_ref["digest"],
        sanitized_raw_value=raw_at_pointer,
        normalized_value=re_norm,
        endpoint_class=prov["endpoint_class"],
        server_version=prov["server_version"],
        agent_version=prov["agent_version"],
        pack_revision=prov["pack_revision"],
        query_revision=prov["query_revision"],
        observed_at=prov["observed_at"],
        observed_at_known=prov["observed_at_known"],
        upstream_timestamp_status=prov["upstream_timestamp_status"],
    )


def verify_result_backreferences(
    result: ProvenanceCollectionResult,
    *,
    payload_store: SanitizedPayloadStore,
    tenant_id: str,
) -> list[FieldTraceVerification]:
    """Verify every normalized field across every emitted envelope in a result."""
    verifications: list[FieldTraceVerification] = []
    for env in result.envelopes:
        for field_name in env["normalized_value"]["fields"]:
            verifications.append(
                trace_field(
                    result,
                    observation_id=env["observation_id"],
                    normalized_field=field_name,
                    payload_store=payload_store,
                    tenant_id=tenant_id,
                )
            )
    return verifications


def validate_fixture(document: Mapping[str, Any]) -> dict[str, Any]:
    """Fail-closed validation of ``source-provenance.json``."""
    if not isinstance(document, Mapping):
        raise SourceProvenanceFixtureError("fixture root must be a JSON object")
    missing_top = TOP_LEVEL_FIELDS - set(document.keys())
    extra_top = set(document.keys()) - TOP_LEVEL_FIELDS
    if missing_top or extra_top:
        raise SourceProvenanceFixtureError(
            f"fixture top-level keys mismatch: missing={sorted(missing_top)} extra={sorted(extra_top)}"
        )
    if document["schema_version"] != policy.SCHEMA_VERSION:
        raise SourceProvenanceFixtureError("schema_version must equal 1.0.0")
    if document["synthetic"] is not True:
        raise SourceProvenanceFixtureError("synthetic must be true")
    if not isinstance(document["description"], str) or not document["description"].strip():
        raise SourceProvenanceFixtureError("description must be non-empty")

    expected_pins = {"fleet": policy.FLEET_PIN, "osquery": policy.OSQUERY_PIN}
    if document["pins"] != expected_pins:
        raise SourceProvenanceFixtureError(f"pins must equal {expected_pins}")

    expected_license = {
        "expression": policy.UPSTREAM_LICENSE_EXPRESSION,
        "selected_route": None,
        "vendored_upstream_source": False,
    }
    if document["license"] != expected_license:
        raise SourceProvenanceFixtureError("license separation metadata mismatch")

    if document["capabilities"] != policy.capabilities():
        raise SourceProvenanceFixtureError("capabilities mismatch with policy")

    cases = document["cases"]
    if not isinstance(cases, list) or not cases:
        raise SourceProvenanceFixtureError("cases must be a non-empty list")

    seen_ids: set[str] = set()
    seen_tags: set[str] = set()
    for case in cases:
        if not isinstance(case, Mapping):
            raise SourceProvenanceFixtureError("each case must be an object")
        keys = set(case.keys())
        if not (CASE_REQUIRED_FIELDS <= keys) or not (keys <= CASE_REQUIRED_FIELDS | CASE_OPTIONAL_FIELDS):
            raise SourceProvenanceFixtureError(f"case {case.get('id')!r} has invalid fields")
        cid = case["id"]
        if not isinstance(cid, str) or not _CASE_ID_RE.fullmatch(cid) or cid in seen_ids:
            raise SourceProvenanceFixtureError(f"invalid or duplicate case id {cid!r}")
        seen_ids.add(cid)

        if case["kind"] not in policy.SOURCE_KINDS:
            raise SourceProvenanceFixtureError(f"{cid}: unknown kind {case['kind']!r}")

        config = case["config"]
        if not isinstance(config, Mapping):
            raise SourceProvenanceFixtureError(f"{cid}: config must be an object")
        for uuid_field in ("tenant_id", "source_id", "consent_event_id"):
            if not policy.is_valid_uuid(config.get(uuid_field)):
                raise SourceProvenanceFixtureError(f"{cid}: config.{uuid_field} must be a lowercase UUID")

        exp = case["expected"]
        if not isinstance(exp, Mapping) or set(exp.keys()) != EXPECTED_FIELDS:
            raise SourceProvenanceFixtureError(f"{cid}: expected must have exact fields {sorted(EXPECTED_FIELDS)}")
        if exp["disposition"] not in policy.DISPOSITIONS:
            raise SourceProvenanceFixtureError(f"{cid}: invalid expected disposition {exp['disposition']!r}")
        if exp["endpoint_class"] is not None and exp["endpoint_class"] not in policy.ENDPOINT_CLASSES:
            raise SourceProvenanceFixtureError(f"{cid}: invalid expected endpoint_class {exp['endpoint_class']!r}")
        if exp["creates_catalog_writes"] is not False:
            raise SourceProvenanceFixtureError(f"{cid}: creates_catalog_writes must be false")
        for reason in exp["quarantine_reasons"]:
            if reason not in policy.QUARANTINE_REASONS:
                raise SourceProvenanceFixtureError(f"{cid}: unknown quarantine reason {reason!r}")

        tags = case["tags"]
        if not isinstance(tags, list) or not tags or not all(isinstance(t, str) and t for t in tags):
            raise SourceProvenanceFixtureError(f"{cid}: tags must be a non-empty list of strings")
        seen_tags.update(tags)

    missing_tags = policy.REQUIRED_TAGS - seen_tags
    if missing_tags:
        raise SourceProvenanceFixtureError(f"fixture missing required coverage tags: {sorted(missing_tags)}")

    return dict(document)


def load_fixture(path: Path | str) -> dict[str, Any]:
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    return validate_fixture(raw)


def replay(
    fixture: Mapping[str, Any],
    *,
    payload_store: SanitizedPayloadStore | None = None,
) -> list[ProvenanceCollectionResult]:
    store = payload_store if payload_store is not None else SanitizedPayloadStore()
    return [collect_provenance(case, payload_store=store) for case in fixture["cases"]]


def replay_report(fixture_path: Path | str) -> ReplayReport:
    path = Path(fixture_path)
    raw_bytes = path.read_bytes()
    digest = hashlib.sha256(raw_bytes).hexdigest()
    fixture = validate_fixture(json.loads(raw_bytes.decode("utf-8")))
    store = SanitizedPayloadStore()
    outcomes: list[dict[str, Any]] = []
    passed = 0
    failed = 0

    for case in fixture["cases"]:
        res = collect_provenance(case, payload_store=store)
        exp = case["expected"]
        mismatches: list[str] = []
        if res.disposition != exp["disposition"]:
            mismatches.append(f"disposition {res.disposition!r} != {exp['disposition']!r}")
        if res.endpoint_class != exp["endpoint_class"]:
            mismatches.append(f"endpoint_class {res.endpoint_class!r} != {exp['endpoint_class']!r}")
        if len(res.envelopes) != exp["envelope_count"]:
            mismatches.append(f"envelope_count {len(res.envelopes)} != {exp['envelope_count']}")
        if len(res.quarantine_records) != exp["quarantine_count"]:
            mismatches.append(f"quarantine_count {len(res.quarantine_records)} != {exp['quarantine_count']}")
        actual_reasons = [q["reason"] for q in res.quarantine_records]
        if actual_reasons != exp["quarantine_reasons"]:
            mismatches.append(f"quarantine_reasons {actual_reasons!r} != {exp['quarantine_reasons']!r}")
        if list(res.redacted_fields) != exp["redacted_fields"]:
            mismatches.append(f"redacted_fields {list(res.redacted_fields)!r} != {exp['redacted_fields']!r}")
        if res.observed_at_known is not exp["observed_at_known"]:
            mismatches.append(f"observed_at_known {res.observed_at_known!r} != {exp['observed_at_known']!r}")
        if res.creates_catalog_writes is not exp["creates_catalog_writes"]:
            mismatches.append("creates_catalog_writes mismatch")

        # Verify content hash & field backreferences on every admitted observation
        if res.envelopes:
            verifications = verify_result_backreferences(
                res, payload_store=store, tenant_id=case["config"]["tenant_id"]
            )
            bad_traces = [v.normalized_field for v in verifications if not v.verified]
            if bad_traces:
                mismatches.append(f"failed backreferences: {bad_traces!r}")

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
                "endpoint_class": res.endpoint_class,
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
        "| case | kind | endpoint class | disposition | envelopes | quarantined | quarantine reasons | redacted fields |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for case in fixture["cases"]:
        exp = case["expected"]
        ep = f"`{exp['endpoint_class']}`" if exp["endpoint_class"] else "none"
        reasons = ", ".join(f"`{r}`" for r in exp["quarantine_reasons"]) if exp["quarantine_reasons"] else "none"
        redacted = ", ".join(f"`{r}`" for r in exp["redacted_fields"]) if exp["redacted_fields"] else "none"
        lines.append(
            f"| `{case['id']}` | {case['kind']} | {ep} | `{exp['disposition']}` | "
            f"{exp['envelope_count']} | {exp['quarantine_count']} | {reasons} | {redacted} |"
        )
    return "\n".join(lines)
