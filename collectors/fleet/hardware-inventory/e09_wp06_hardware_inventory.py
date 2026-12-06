"""Hardware inventory collector & recorded contract replay harness (UAD-E09-WP06-T01).

Stdlib only (Python 3.12+). Executes zero live network, socket, filesystem
scan, privilege elevation, or osquery runtime operations. Replays synthetic
mock Fleet REST responses (``fleet-v4.62.0``) and recorded osquery evidence
(``5.14.1``) strictly after the Phase 1 passive inventory gate.

Core guarantees:
- Host results map to a validated ``device_uuid`` or route to ``quarantine``
  (never fabricated from serials, MACs, or hostnames).
- Allowed hardware product facts carry typed units (``bytes``, ``cores``,
  ``sockets``, ``bits``, ``MHz``), explicit ``verification_state`` /
  ``field_status`` for missing or incompatible fields, and full source payload
  lineage.
- Prohibited raw asset identifiers (physical/board/chassis/CPU serials, asset
  tags, MAC/IP addresses, secrets) are excluded before persistence and separated
  from product identifiers.
- Hardware facts link to lineaged ``user_data`` observations and NEVER create
  new global products in ``hardware_catalog``.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import sys
from typing import Any, Protocol


def _load_policy():
    module_name = "e09_wp06_hardware_inventory_policy"
    existing = sys.modules.get(module_name)
    if existing is not None:
        return existing
    path = Path(__file__).resolve().with_name(f"{module_name}.py")
    spec = importlib.util.spec_from_file_location(module_name, path)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot load {path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


policy = _load_policy()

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
        "sku_catalog",
        "cases",
    }
)
CASE_REQUIRED_FIELDS = frozenset(
    {"id", "kind", "config", "request", "recorded", "expected", "tags"}
)
CASE_OPTIONAL_FIELDS = frozenset({"credentials", "device_registry", "notes"})
EXPECTED_FIELDS = frozenset(
    {
        "disposition",
        "mapping_status",
        "quarantine_reason",
        "facts",
        "missing_fields",
        "incompatible_fields",
        "excluded_columns",
        "creates_global_product",
    }
)


class HardwareInventoryError(ValueError):
    """Raised when the hardware inventory fixture or contract violates its schema."""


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
        self.consumed_counts: dict[str, int] = {}

    def request(
        self,
        method: str,
        url: str,
        headers: Mapping[str, str],
        timeout: float,
    ) -> Mapping[str, Any]:
        del headers, timeout
        path_and_query = url
        if "://" in url:
            path_and_query = "/" + url.split("://", 1)[1].split("/", 1)[1]
        key = f"{method.upper()} {path_and_query}"
        self.requests.append(key)
        self.consumed_counts[key] = self.consumed_counts.get(key, 0) + 1
        queue = self._queues.get(key)
        if not queue:
            return {"status": 404, "body": {"message": f"no mock response for {key}"}}
        return queue.pop(0)


@dataclass(frozen=True)
class HardwareInventoryResult:
    case_id: str
    kind: str
    source: str
    disposition: str
    mapping_status: str
    device_uuid: str | None
    quarantine_reason: str | None
    quarantine_record: dict[str, Any] | None
    facts: tuple[dict[str, Any], ...]
    product_identifiers: dict[str, Any]
    missing_fields: tuple[str, ...]
    incompatible_fields: tuple[str, ...]
    excluded_columns: tuple[str, ...]
    sku_conflict: dict[str, Any] | None
    source_lineage: dict[str, Any]
    creates_global_product: bool
    requests_made: tuple[str, ...]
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


def compute_digest(payload: Any) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _resolve_device_mapping(
    *,
    tenant_id: str,
    raw_uuid: Any,
    device_registry: Mapping[str, Mapping[str, str]] | None,
    source_record_id: str,
    observed_at: str,
    raw_payload_sha256: str,
) -> tuple[str, str | None, str | None, dict[str, Any] | None]:
    """Map host UUID to platform device_uuid or quarantine (never fabricates)."""
    if not policy.is_valid_uuid(raw_uuid):
        reason = "missing_device_uuid" if raw_uuid in (None, "") else "invalid_device_uuid"
        return (
            "quarantined",
            None,
            reason,
            {
                "collection": "user_data",
                "quarantine_id": f"q-{raw_payload_sha256[:16]}",
                "tenant_id": tenant_id,
                "reason": reason,
                "source_record_id": source_record_id,
                "observed_at": observed_at,
                "raw_payload_sha256": raw_payload_sha256,
            },
        )

    normalized_raw_uuid = str(raw_uuid).strip().lower()
    if device_registry is not None:
        tenant_map = device_registry.get(tenant_id)
        if not isinstance(tenant_map, Mapping) or normalized_raw_uuid not in tenant_map:
            return (
                "quarantined",
                None,
                "unregistered_device_uuid",
                {
                    "collection": "user_data",
                    "quarantine_id": f"q-{raw_payload_sha256[:16]}",
                    "tenant_id": tenant_id,
                    "reason": "unregistered_device_uuid",
                    "source_record_id": source_record_id,
                    "observed_at": observed_at,
                    "raw_payload_sha256": raw_payload_sha256,
                },
            )
        mapped_uuid = tenant_map[normalized_raw_uuid]
        if not policy.is_valid_uuid(mapped_uuid):
            return (
                "quarantined",
                None,
                "invalid_registry_device_uuid",
                {
                    "collection": "user_data",
                    "quarantine_id": f"q-{raw_payload_sha256[:16]}",
                    "tenant_id": tenant_id,
                    "reason": "invalid_registry_device_uuid",
                    "source_record_id": source_record_id,
                    "observed_at": observed_at,
                    "raw_payload_sha256": raw_payload_sha256,
                },
            )
        return "mapped", str(mapped_uuid).strip().lower(), None, None

    return "mapped", normalized_raw_uuid, None, None


def _extract_rows_from_recorded_osquery(
    recorded: Any,
    kind_format: str,
) -> tuple[str | None, list[dict[str, Any]] | None, str]:
    """Parse recorded osquery payloads (recorded-log or sandbox-json)."""
    if kind_format == "sandbox-json":
        if not isinstance(recorded, list):
            return policy.REJECTED_UNEXPECTED_RESULT, None, "sandbox-json recorded payload must be a list"
        if any(not isinstance(row, Mapping) for row in recorded):
            return policy.REJECTED_UNEXPECTED_RESULT, None, "sandbox-json rows must be JSON objects"
        return None, [dict(row) for row in recorded], "ok"

    if kind_format == "recorded-log":
        if not isinstance(recorded, Mapping):
            return policy.REJECTED_UNEXPECTED_RESULT, None, "recorded-log payload must be an object"
        status = recorded.get("status", 0)
        if isinstance(status, bool) or not isinstance(status, int):
            return policy.REJECTED_UNEXPECTED_RESULT, None, "recorded-log status must be an integer"
        if status != 0:
            msg = str(recorded.get("message", "")).lower()
            if any(tok in msg for tok in ("permission", "tcc", "access denied", "not permitted", "eacces")):
                return policy.OS_PERMISSION_LIMITED, None, f"osquery OS/permission denial: {recorded.get('message')}"
            if "no such table" in msg or "unsupported" in msg:
                return policy.UNSUPPORTED_FOR_OS, None, f"osquery table unsupported: {recorded.get('message')}"
            return policy.REJECTED_UNEXPECTED_RESULT, None, f"osquery non-zero status {status}"
        if "rows" in recorded:
            rows = recorded["rows"]
        elif "snapshot" in recorded:
            rows = recorded["snapshot"]
        elif "columns" in recorded and isinstance(recorded["columns"], Mapping):
            rows = [recorded["columns"]]
        else:
            return policy.REJECTED_UNEXPECTED_RESULT, None, "recorded-log missing rows/snapshot/columns"
        if not isinstance(rows, list) or any(not isinstance(r, Mapping) for r in rows):
            return policy.REJECTED_UNEXPECTED_RESULT, None, "recorded-log rows must be a list of objects"
        return None, [dict(r) for r in rows], "ok"

    return policy.REJECTED_UNEXPECTED_RESULT, None, f"unknown osquery recorded format {kind_format!r}"


def _scrub_and_collect_excluded(
    row: Mapping[str, Any],
    *,
    allowed_source_fields: Sequence[str] | frozenset[str],
) -> tuple[dict[str, Any], list[str]]:
    """Strip all prohibited serial/secret/asset fields before extraction/persistence."""
    cleaned: dict[str, Any] = {}
    excluded: list[str] = []
    allowed_set = frozenset(allowed_source_fields)
    for raw_key, raw_val in row.items():
        key_str = str(raw_key)
        if policy.is_prohibited_field(key_str):
            excluded.append(key_str)
            continue
        if key_str in policy.HOST_LOCAL_NON_PRODUCT_FIELDS:
            # Device UUID / hostname are never treated as product facts; keep uuid only for mapping elsewhere.
            if key_str in ("hostname", "computer_name", "local_hostname", "display_name"):
                excluded.append(key_str)
            continue
        if key_str in allowed_set:
            cleaned[key_str] = raw_val
    return cleaned, sorted(set(excluded))


def _extract_facts_from_row(
    cleaned_row: Mapping[str, Any],
    *,
    field_map: Mapping[str, str],
    source_id: str,
    source_record_id: str,
    observed_at: str,
    slot: dict[str, Any] | None = None,
) -> tuple[list[dict[str, Any]], list[str], list[str]]:
    """Convert cleaned source fields into typed hardware facts with explicit units."""
    facts: list[dict[str, Any]] = []
    missing_fields: list[str] = []
    incompatible_fields: list[str] = []

    for source_key, fact_key in field_map.items():
        if source_key not in cleaned_row:
            continue
        spec = policy.HARDWARE_FIELD_SPECS[fact_key]
        typed_val, verification_state, field_status = policy.normalize_typed_fact_value(
            spec, cleaned_row[source_key]
        )
        if field_status in ("null", "missing", "sentinel"):
            missing_fields.append(fact_key)
        elif field_status == "incompatible":
            incompatible_fields.append(source_key)

        fact_entry: dict[str, Any] = {
            "field": fact_key,
            "value": typed_val,
            "unit": spec.unit,
            "verification_state": verification_state,
            "field_status": field_status,
            "product_identifier": spec.product_identifier,
            "provenance": {
                "source_id": source_id,
                "source_record_id": source_record_id,
                "observed_at": observed_at,
                "source_field": source_key,
            },
        }
        if slot is not None:
            fact_entry["slot"] = dict(slot)
        facts.append(fact_entry)

    return facts, missing_fields, incompatible_fields


def _build_product_identifiers(facts: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    """Project ONLY non-unit, non-serial, present product identifiers."""
    identifiers: dict[str, Any] = {}
    for fact in facts:
        if not fact.get("product_identifier"):
            continue
        if fact.get("field_status") != "present":
            continue
        val = fact.get("value")
        if val is None:
            continue
        field_name = str(fact["field"])
        # Double-check zero prohibited raw asset leakage.
        if policy.is_prohibited_field(field_name) or field_name in policy.HOST_LOCAL_NON_PRODUCT_FIELDS:
            continue
        identifiers.setdefault(field_name, val)
    return dict(sorted(identifiers.items()))


def _detect_sku_mismatch(
    facts: list[dict[str, Any]],
    *,
    sku_catalog: Mapping[str, Mapping[str, str]] | None,
    secondary_claims: Mapping[str, Any] | None = None,
) -> dict[str, Any] | None:
    """Detect SKU-to-model catalog mismatch or cross-source hardware conflict."""
    reported_sku = next(
        (f["value"] for f in facts if f["field"] == "hardware.sku" and f["field_status"] == "present"),
        None,
    )
    reported_vendor = next(
        (f["value"] for f in facts if f["field"] == "hardware.vendor" and f["field_status"] == "present"),
        None,
    )
    reported_model = next(
        (f["value"] for f in facts if f["field"] == "hardware.model" and f["field_status"] == "present"),
        None,
    )

    if reported_sku and sku_catalog and reported_sku in sku_catalog:
        expected = sku_catalog[reported_sku]
        exp_vendor = expected.get("vendor")
        exp_model = expected.get("model")
        mismatches: list[str] = []
        if exp_vendor and reported_vendor and exp_vendor.casefold() != str(reported_vendor).casefold():
            mismatches.append("hardware.vendor")
        if exp_model and reported_model and exp_model.casefold() != str(reported_model).casefold():
            mismatches.append("hardware.model")
        if mismatches:
            for fact in facts:
                if fact["field"] in ("hardware.sku", *mismatches):
                    fact["verification_state"] = "conflicting"
                    fact["field_status"] = "conflicting"
            return {
                "status": "quarantined",
                "reason": "sku_mismatch",
                "sku": reported_sku,
                "reported": {"vendor": reported_vendor, "model": reported_model},
                "catalog_expected": {"vendor": exp_vendor, "model": exp_model},
                "conflicting_fields": mismatches,
            }

    if secondary_claims:
        sec_sku = secondary_claims.get("hardware_sku")
        sec_model = secondary_claims.get("hardware_model")
        if sec_sku and reported_sku and str(sec_sku) != str(reported_sku):
            for fact in facts:
                if fact["field"] == "hardware.sku":
                    fact["verification_state"] = "conflicting"
                    fact["field_status"] = "conflicting"
            return {
                "status": "quarantined",
                "reason": "sku_mismatch",
                "sku": reported_sku,
                "reported": {"sku": reported_sku, "model": reported_model},
                "secondary_reported": {"sku": sec_sku, "model": sec_model},
                "conflicting_fields": ["hardware.sku"],
            }
        if sec_model and reported_model and str(sec_model).casefold() != str(reported_model).casefold():
            for fact in facts:
                if fact["field"] == "hardware.model":
                    fact["verification_state"] = "conflicting"
                    fact["field_status"] = "conflicting"
            return {
                "status": "quarantined",
                "reason": "sku_mismatch",
                "sku": reported_sku,
                "reported": {"sku": reported_sku, "model": reported_model},
                "secondary_reported": {"sku": sec_sku, "model": sec_model},
                "conflicting_fields": ["hardware.model"],
            }

    return None


def _run_fleet_handshake(
    config: Mapping[str, Any],
    credentials: Mapping[str, Any] | None,
    transport: RestTransport,
) -> tuple[str | None, str, str, list[str], str]:
    """Validate Fleet origin, credentials, version pin, tenant/org scope, and Observer role."""
    requests_made: list[str] = []
    if not config.get("phase1_gate_passed", False):
        return policy.REJECTED_GATE_NOT_MET, "unknown", "unknown", requests_made, "Phase 1 passive inventory gate not passed"
    if not config.get("tenant_approved", False):
        return policy.REJECTED_NOT_APPROVED, "unknown", "unknown", requests_made, "Tenant not approved for Phase 2 collection"

    tenant_id = config.get("tenant_id")
    org_id = config.get("org_id")
    if not policy.is_valid_uuid(tenant_id) or not isinstance(org_id, str) or not org_id.strip():
        return policy.REJECTED_ORG_SCOPE, "unknown", "unknown", requests_made, "Invalid or missing tenant_id / org_id"

    origin_err = policy.validate_operator_origin(
        config.get("base_url"),
        dns_resolved=bool(config.get("operator_dns_resolved", False)),
        tls_verify=bool(config.get("tls_verify", False)),
    )
    if origin_err is not None:
        return origin_err, "unknown", "unknown", requests_made, f"Transport boundary rejected ({origin_err})"

    token = (credentials or {}).get("token")
    if not isinstance(token, str) or not token.strip():
        return policy.REJECTED_CREDENTIALS_MISSING, "unknown", "unknown", requests_made, "Observer API token missing"

    base_url = str(config["base_url"]).rstrip("/")
    headers = {"Authorization": f"Bearer {token}", "Accept": "application/json"}

    # 1. GET /api/v1/fleet/version
    ver_resp = transport.request("GET", f"{base_url}/api/v1/fleet/version", headers, 5.0)
    requests_made.append("GET /api/v1/fleet/version")
    ver_status = ver_resp.get("status")
    if ver_status == 401:
        return policy.REJECTED_AUTH, "unknown", "unknown", requests_made, "Fleet version handshake returned 401"
    if ver_status in policy.REDIRECT_STATUS_CODES:
        return policy.REJECTED_REDIRECT, "unknown", "unknown", requests_made, "Redirect prohibited on Fleet handshake"
    if ver_status != 200 or not isinstance(ver_resp.get("body"), Mapping):
        return policy.REJECTED_UNEXPECTED_RESULT, "unknown", "unknown", requests_made, "Malformed /version response"

    ver_body = ver_resp["body"]
    server_version = str(ver_body.get("version", "unknown"))
    edition = str(ver_body.get("edition", "unknown")).lower()
    if server_version != policy.FLEET_VERSION:
        return policy.NOT_YET_VERIFIED, server_version, edition, requests_made, f"Fleet version {server_version!r} differs from pin {policy.FLEET_VERSION}"
    if edition not in ("free", "premium"):
        return policy.REJECTED_UNEXPECTED_RESULT, server_version, edition, requests_made, f"Unknown Fleet edition {edition!r}"

    # 2. GET /api/v1/fleet/me
    me_resp = transport.request("GET", f"{base_url}/api/v1/fleet/me", headers, 5.0)
    requests_made.append("GET /api/v1/fleet/me")
    me_status = me_resp.get("status")
    if me_status == 401:
        return policy.REJECTED_AUTH, server_version, edition, requests_made, "Fleet /me handshake returned 401"
    if me_status == 403:
        return policy.REJECTED_PERMISSION, server_version, edition, requests_made, "Fleet /me handshake returned 403"
    if me_status != 200 or not isinstance(me_resp.get("body"), Mapping):
        return policy.REJECTED_UNEXPECTED_RESULT, server_version, edition, requests_made, "Malformed /me response"

    me_body = me_resp["body"]
    if me_body.get("tenant_id") != tenant_id or me_body.get("org_id") != org_id:
        return policy.REJECTED_ORG_SCOPE, server_version, edition, requests_made, "Handshake tenant_id or org_id mismatch"
    user = me_body.get("user")
    if not isinstance(user, Mapping) or user.get("api_only") is not True:
        return policy.REJECTED_NON_READONLY_IDENTITY, server_version, edition, requests_made, "Fleet token must belong to an api_only Observer user"
    if str(user.get("global_role", "")).lower() not in policy.ALLOWED_READ_ONLY_ROLES:
        return policy.REJECTED_NON_READONLY_IDENTITY, server_version, edition, requests_made, "Fleet token role must be observer or observer_plus"

    return None, server_version, edition, requests_made, "ok"


def _make_refusal(
    case_id: str,
    kind: str,
    source: str,
    disposition: str,
    detail: str,
    *,
    source_id: str,
    observed_at: str,
    requests_made: Sequence[str] = (),
    excluded_columns: Sequence[str] = (),
) -> HardwareInventoryResult:
    return HardwareInventoryResult(
        case_id=case_id,
        kind=kind,
        source=source,
        disposition=disposition,
        mapping_status="not_mapped",
        device_uuid=None,
        quarantine_reason=None,
        quarantine_record=None,
        facts=(),
        product_identifiers={},
        missing_fields=(),
        incompatible_fields=(),
        excluded_columns=tuple(sorted(set(excluded_columns))),
        sku_conflict=None,
        source_lineage={
            "source_id": source_id,
            "source_record_id": f"{source}:hardware:{case_id}",
            "observed_at": observed_at,
            "collector_version": "e09-wp06-1.0.0",
        },
        creates_global_product=False,
        requests_made=tuple(requests_made),
        detail=policy.scrub_text(detail),
    )


def collect(
    case: Mapping[str, Any],
    *,
    sku_catalog: Mapping[str, Mapping[str, str]] | None = None,
    transport: RestTransport | None = None,
) -> HardwareInventoryResult:
    """Execute one hardware inventory replay case strictly offline."""
    case_id = str(case["id"])
    kind = str(case["kind"])
    config = case["config"]
    request = case["request"]
    recorded = case["recorded"]
    device_registry = case.get("device_registry")
    source_id = str(config.get("source_id", "00000000-0000-4000-8000-000000000001"))
    observed_at = str(config.get("observed_at", "2026-01-01T00:00:00Z"))
    tenant_id = str(config.get("tenant_id", ""))
    runtime_os = config.get("os")
    expected_hardware_fields: Sequence[str] = tuple(config.get("expected_hardware_fields", ()))

    if kind in ("fleet-mock-rest", "hybrid-recorded"):
        source = "fleet"
        method = request.get("method")
        path = request.get("path")
        allowed_req, pre_disp, pre_detail = policy.evaluate_fleet_request(method, path)
        if not config.get("phase1_gate_passed", False):
            return _make_refusal(
                case_id, kind, source, policy.REJECTED_GATE_NOT_MET,
                "Phase 1 passive inventory gate not passed",
                source_id=source_id, observed_at=observed_at,
            )
        if not allowed_req:
            return _make_refusal(
                case_id, kind, source, pre_disp, pre_detail,
                source_id=source_id, observed_at=observed_at,
            )

        # OS gate for Fleet host hardware
        if runtime_os is not None:
            os_norm = str(runtime_os).strip().lower()
            if os_norm in policy.UNSUPPORTED_MOBILE_OSES:
                return _make_refusal(
                    case_id, kind, source, policy.UNSUPPORTED_FOR_OS,
                    f"Hardware collector unsupported on mobile OS {os_norm}",
                    source_id=source_id, observed_at=observed_at,
                )
            if os_norm not in policy.KNOWN_OSES:
                return _make_refusal(
                    case_id, kind, source, policy.NOT_YET_VERIFIED,
                    f"OS {os_norm!r} is not yet verified",
                    source_id=source_id, observed_at=observed_at,
                )

        mock_transport = transport or MockRestTransport(recorded.get("responses", {}))
        hs_err, _srv_ver, edition, reqs, hs_detail = _run_fleet_handshake(
            config, case.get("credentials"), mock_transport
        )
        if hs_err is not None:
            return _make_refusal(
                case_id, kind, source, hs_err, hs_detail,
                source_id=source_id, observed_at=observed_at, requests_made=reqs,
            )

        query_params = request.get("query") or {}
        if "team_id" in query_params and edition == "free":
            pass  # Let mock response 402 enforce edition gate, or fail closed if 200 returned without premium
        query_suffix = ""
        if isinstance(query_params, Mapping) and query_params:
            query_suffix = "?" + "&".join(f"{k}={query_params[k]}" for k in sorted(query_params))
        base_url = str(config["base_url"]).rstrip("/")
        op_key = f"GET {path}{query_suffix}"
        resp = mock_transport.request("GET", f"{base_url}{path}{query_suffix}", {"Accept": "application/json"}, 5.0)
        reqs.append(op_key)

        http_status = resp.get("status")
        if http_status == 401:
            return _make_refusal(case_id, kind, source, policy.REJECTED_AUTH, "HTTP 401 Unauthorized", source_id=source_id, observed_at=observed_at, requests_made=reqs)
        if http_status == 402:
            return _make_refusal(case_id, kind, source, policy.REJECTED_EDITION_GATED, "HTTP 402 Fleet Premium required", source_id=source_id, observed_at=observed_at, requests_made=reqs)
        if http_status == 403:
            return _make_refusal(case_id, kind, source, policy.REJECTED_PERMISSION, "HTTP 403 Forbidden", source_id=source_id, observed_at=observed_at, requests_made=reqs)
        if http_status in policy.REDIRECT_STATUS_CODES:
            return _make_refusal(case_id, kind, source, policy.REJECTED_REDIRECT, "HTTP redirect refused", source_id=source_id, observed_at=observed_at, requests_made=reqs)
        if http_status == 429:
            return _make_refusal(case_id, kind, source, policy.RETRYABLE_RATE_LIMITED, "HTTP 429 rate limited", source_id=source_id, observed_at=observed_at, requests_made=reqs)
        if isinstance(http_status, int) and http_status >= 500:
            return _make_refusal(case_id, kind, source, policy.RETRYABLE_UPSTREAM_ERROR, f"HTTP {http_status} upstream error", source_id=source_id, observed_at=observed_at, requests_made=reqs)
        if http_status != 200 or not isinstance(resp.get("body"), Mapping):
            return _make_refusal(case_id, kind, source, policy.REJECTED_UNEXPECTED_RESULT, "Unexpected Fleet host response", source_id=source_id, observed_at=observed_at, requests_made=reqs)

        body = resp["body"]
        raw_host = body.get("host") if "host" in body else None
        if raw_host is None and "hosts" in body:
            hosts_list = body["hosts"]
            if not isinstance(hosts_list, list):
                return _make_refusal(case_id, kind, source, policy.REJECTED_UNEXPECTED_RESULT, "Malformed hosts list", source_id=source_id, observed_at=observed_at, requests_made=reqs)
            if not hosts_list:
                return HardwareInventoryResult(
                    case_id=case_id, kind=kind, source=source, disposition=policy.ACCEPTED_EMPTY,
                    mapping_status="not_mapped", device_uuid=None, quarantine_reason=None, quarantine_record=None,
                    facts=(), product_identifiers={}, missing_fields=(), incompatible_fields=(),
                    excluded_columns=(), sku_conflict=None,
                    source_lineage={"source_id": source_id, "source_record_id": f"fleet:hardware:{case_id}", "observed_at": observed_at, "collector_version": "e09-wp06-1.0.0"},
                    creates_global_product=False, requests_made=tuple(reqs), detail="Empty host hardware result",
                )
            raw_host = hosts_list[0]
        if not isinstance(raw_host, Mapping):
            return _make_refusal(case_id, kind, source, policy.REJECTED_UNEXPECTED_RESULT, "Malformed host object", source_id=source_id, observed_at=observed_at, requests_made=reqs)

        # Team scope check
        allowed_teams = config.get("allowed_team_ids")
        if allowed_teams is not None:
            host_team = raw_host.get("team_id")
            if isinstance(host_team, bool) or not isinstance(host_team, int) or host_team not in allowed_teams:
                return _make_refusal(
                    case_id, kind, source, policy.REJECTED_ORG_SCOPE,
                    f"Host team_id {host_team!r} outside allowed_team_ids",
                    source_id=source_id, observed_at=observed_at, requests_made=reqs,
                )

        # Edition check if team_id query was used against free
        if "team_id" in query_params and edition == "free":
            return _make_refusal(
                case_id, kind, source, policy.REJECTED_EDITION_GATED,
                "team_id scope requires Fleet Premium",
                source_id=source_id, observed_at=observed_at, requests_made=reqs,
            )

        raw_digest = compute_digest(raw_host)
        source_record_id = f"fleet:hardware:{case_id}:{raw_digest[:16]}"
        mapping_status, device_uuid, quarantine_reason, quarantine_record = _resolve_device_mapping(
            tenant_id=tenant_id,
            raw_uuid=raw_host.get("uuid"),
            device_registry=device_registry,
            source_record_id=source_record_id,
            observed_at=observed_at,
            raw_payload_sha256=raw_digest,
        )

        # Scrub prohibited serial/secret/asset columns BEFORE persistence
        cleaned_row, excluded_cols = _scrub_and_collect_excluded(
            raw_host, allowed_source_fields=policy.CAPABILITY_BY_ID["fleet-host-detail"].allowed_fields
        )
        facts, missing_fields, incompatible_fields = _extract_facts_from_row(
            cleaned_row,
            field_map=policy.FLEET_FIELD_MAP,
            source_id=source_id,
            source_record_id=source_record_id,
            observed_at=observed_at,
        )

        # Check optional secondary osquery comparison in hybrid-recorded mode
        secondary_claims = None
        if kind == "hybrid-recorded" and isinstance(recorded.get("secondary_osquery_row"), Mapping):
            sec_cleaned, sec_excluded = _scrub_and_collect_excluded(
                recorded["secondary_osquery_row"],
                allowed_source_fields=policy.CAPABILITY_BY_ID["osquery-system-info"].allowed_fields,
            )
            excluded_cols = sorted(set(excluded_cols) | set(sec_excluded))
            secondary_claims = sec_cleaned

        # Ensure expected missing hardware fields are explicitly reported even if omitted from raw payload
        present_fact_keys = {f["field"] for f in facts}
        for exp_field in expected_hardware_fields:
            if exp_field not in present_fact_keys and exp_field in policy.HARDWARE_FIELD_SPECS:
                spec = policy.HARDWARE_FIELD_SPECS[exp_field]
                facts.append(
                    {
                        "field": exp_field,
                        "value": None,
                        "unit": spec.unit,
                        "verification_state": "unknown",
                        "field_status": "missing",
                        "product_identifier": spec.product_identifier,
                        "provenance": {
                            "source_id": source_id,
                            "source_record_id": source_record_id,
                            "observed_at": observed_at,
                            "source_field": exp_field,
                        },
                    }
                )
                missing_fields.append(exp_field)

        sku_conflict = _detect_sku_mismatch(
            facts, sku_catalog=sku_catalog, secondary_claims=secondary_claims
        )
        if mapping_status == "quarantined":
            disposition = policy.QUARANTINED
            facts = []  # Unmapped host does not emit product facts; raw lineage stays in quarantine
            product_identifiers: dict[str, Any] = {}
        elif sku_conflict is not None:
            disposition = policy.QUARANTINED
            quarantine_reason = "sku_mismatch"
            quarantine_record = {
                "collection": "user_data",
                "quarantine_id": f"q-sku-{raw_digest[:16]}",
                "tenant_id": tenant_id,
                "device_uuid": device_uuid,
                "reason": "sku_mismatch",
                "conflict": sku_conflict,
                "source_record_id": source_record_id,
                "observed_at": observed_at,
                "raw_payload_sha256": raw_digest,
            }
            product_identifiers = _build_product_identifiers(facts)
        elif missing_fields or incompatible_fields or excluded_cols:
            disposition = policy.ACCEPTED_PARTIAL
            product_identifiers = _build_product_identifiers(facts)
        else:
            disposition = policy.ACCEPTED
            product_identifiers = _build_product_identifiers(facts)

        return HardwareInventoryResult(
            case_id=case_id,
            kind=kind,
            source=source,
            disposition=disposition,
            mapping_status=mapping_status,
            device_uuid=device_uuid,
            quarantine_reason=quarantine_reason,
            quarantine_record=quarantine_record,
            facts=tuple(facts),
            product_identifiers=product_identifiers,
            missing_fields=tuple(sorted(set(missing_fields))),
            incompatible_fields=tuple(sorted(set(incompatible_fields))),
            excluded_columns=tuple(excluded_cols),
            sku_conflict=sku_conflict,
            source_lineage={
                "source_id": source_id,
                "source_record_id": source_record_id,
                "source_surface": path,
                "source_pin": policy.FLEET_PIN,
                "observed_at": observed_at,
                "raw_payload_sha256": raw_digest,
                "collector_version": "e09-wp06-1.0.0",
            },
            creates_global_product=False,
            requests_made=tuple(reqs),
            detail=f"Hardware inventory processed ({disposition})",
        )

    # ------------------------------------------------------------------ osquery-recorded
    source = "osquery"
    if not config.get("phase1_gate_passed", False):
        return _make_refusal(
            case_id, kind, source, policy.REJECTED_GATE_NOT_MET,
            "Phase 1 passive inventory gate not passed",
            source_id=source_id, observed_at=observed_at,
        )
    if not config.get("tenant_approved", False):
        return _make_refusal(
            case_id, kind, source, policy.REJECTED_NOT_APPROVED,
            "Tenant not approved for Phase 2 collection",
            source_id=source_id, observed_at=observed_at,
        )
    if not policy.is_valid_uuid(tenant_id) or not str(config.get("org_id", "")).strip():
        return _make_refusal(
            case_id, kind, source, policy.REJECTED_ORG_SCOPE,
            "Invalid or missing tenant_id / org_id",
            source_id=source_id, observed_at=observed_at,
        )

    evaluated = policy.evaluate_osquery_sql(
        request.get("query"),
        runtime_os=runtime_os,
        osquery_version=config.get("osquery_version"),
    )
    if not evaluated.allowed or evaluated.table is None:
        return _make_refusal(
            case_id, kind, source, evaluated.disposition, evaluated.detail,
            source_id=source_id, observed_at=observed_at,
        )

    rec_err, rows, rec_detail = _extract_rows_from_recorded_osquery(
        recorded, str(request.get("format", ""))
    )
    if rec_err is not None or rows is None:
        return _make_refusal(
            case_id, kind, source, rec_err or policy.REJECTED_UNEXPECTED_RESULT, rec_detail,
            source_id=source_id, observed_at=observed_at,
        )

    table = evaluated.table
    cap = policy.OSQUERY_TABLES[table]
    if len(rows) > policy.MAX_ROWS:
        rows = rows[: policy.MAX_ROWS]

    raw_digest = compute_digest(rows)
    source_record_id = f"osquery:{table}:{case_id}:{raw_digest[:16]}"

    if not rows:
        # Empty query result: verify device context if supplied, otherwise accepted_empty
        ctx_uuid = config.get("device_host_uuid")
        mapping_status = "mapped" if policy.is_valid_uuid(ctx_uuid) else "not_mapped"
        return HardwareInventoryResult(
            case_id=case_id, kind=kind, source=source, disposition=policy.ACCEPTED_EMPTY,
            mapping_status=mapping_status,
            device_uuid=str(ctx_uuid).lower() if mapping_status == "mapped" else None,
            quarantine_reason=None, quarantine_record=None,
            facts=(), product_identifiers={}, missing_fields=(), incompatible_fields=(),
            excluded_columns=(), sku_conflict=None,
            source_lineage={
                "source_id": source_id, "source_record_id": source_record_id,
                "source_surface": table, "source_pin": policy.OSQUERY_PIN,
                "observed_at": observed_at, "raw_payload_sha256": raw_digest,
                "collector_version": "e09-wp06-1.0.0",
            },
            creates_global_product=False, requests_made=(), detail="Empty recorded osquery hardware result",
        )

    # Resolve device_uuid from system_info.uuid or tenant-scoped device context
    raw_host_uuid = rows[0].get("uuid") if "uuid" in rows[0] else config.get("device_host_uuid")
    mapping_status, device_uuid, quarantine_reason, quarantine_record = _resolve_device_mapping(
        tenant_id=tenant_id,
        raw_uuid=raw_host_uuid,
        device_registry=device_registry,
        source_record_id=source_record_id,
        observed_at=observed_at,
        raw_payload_sha256=raw_digest,
    )

    all_facts: list[dict[str, Any]] = []
    all_missing: list[str] = []
    all_incompatible: list[str] = []
    all_excluded: list[str] = []
    field_map = policy.OSQUERY_FIELD_MAPS[table]

    for row in rows:
        cleaned_row, excluded_cols = _scrub_and_collect_excluded(
            row, allowed_source_fields=cap.allowed_fields
        )
        all_excluded.extend(excluded_cols)
        slot_info = None
        if table == "pci_devices" and isinstance(cleaned_row.get("pci_slot"), str):
            slot_info = {"pci_slot": cleaned_row["pci_slot"]}
        elif table == "cpu_info" and isinstance(cleaned_row.get("socket_designation"), str):
            slot_info = {"socket_designation": cleaned_row["socket_designation"]}

        row_facts, row_missing, row_incompat = _extract_facts_from_row(
            cleaned_row,
            field_map=field_map,
            source_id=source_id,
            source_record_id=source_record_id,
            observed_at=observed_at,
            slot=slot_info,
        )
        all_facts.extend(row_facts)
        all_missing.extend(row_missing)
        all_incompatible.extend(row_incompat)

    present_keys = {f["field"] for f in all_facts}
    for exp_field in expected_hardware_fields:
        if exp_field not in present_keys and exp_field in policy.HARDWARE_FIELD_SPECS:
            spec = policy.HARDWARE_FIELD_SPECS[exp_field]
            all_facts.append(
                {
                    "field": exp_field,
                    "value": None,
                    "unit": spec.unit,
                    "verification_state": "unknown",
                    "field_status": "missing",
                    "product_identifier": spec.product_identifier,
                    "provenance": {
                        "source_id": source_id,
                        "source_record_id": source_record_id,
                        "observed_at": observed_at,
                        "source_field": exp_field,
                    },
                }
            )
            all_missing.append(exp_field)

    sku_conflict = _detect_sku_mismatch(all_facts, sku_catalog=sku_catalog)
    excluded_sorted = tuple(sorted(set(all_excluded)))

    if mapping_status == "quarantined":
        disposition = policy.QUARANTINED
        all_facts = []
        product_identifiers = {}
    elif sku_conflict is not None:
        disposition = policy.QUARANTINED
        quarantine_reason = "sku_mismatch"
        quarantine_record = {
            "collection": "user_data",
            "quarantine_id": f"q-sku-{raw_digest[:16]}",
            "tenant_id": tenant_id,
            "device_uuid": device_uuid,
            "reason": "sku_mismatch",
            "conflict": sku_conflict,
            "source_record_id": source_record_id,
            "observed_at": observed_at,
            "raw_payload_sha256": raw_digest,
        }
        product_identifiers = _build_product_identifiers(all_facts)
    elif all_missing or all_incompatible or excluded_sorted:
        disposition = policy.ACCEPTED_PARTIAL
        product_identifiers = _build_product_identifiers(all_facts)
    else:
        disposition = policy.ACCEPTED
        product_identifiers = _build_product_identifiers(all_facts)

    return HardwareInventoryResult(
        case_id=case_id,
        kind=kind,
        source=source,
        disposition=disposition,
        mapping_status=mapping_status,
        device_uuid=device_uuid,
        quarantine_reason=quarantine_reason,
        quarantine_record=quarantine_record,
        facts=tuple(all_facts),
        product_identifiers=product_identifiers,
        missing_fields=tuple(sorted(set(all_missing))),
        incompatible_fields=tuple(sorted(set(all_incompatible))),
        excluded_columns=excluded_sorted,
        sku_conflict=sku_conflict,
        source_lineage={
            "source_id": source_id,
            "source_record_id": source_record_id,
            "source_surface": table,
            "source_pin": policy.OSQUERY_PIN,
            "observed_at": observed_at,
            "raw_payload_sha256": raw_digest,
            "collector_version": "e09-wp06-1.0.0",
        },
        creates_global_product=False,
        requests_made=(),
        detail=f"Recorded osquery hardware inventory processed ({disposition})",
    )


def build_observation(
    result: HardwareInventoryResult,
    *,
    observation_id: str,
    ingested_at: str,
) -> dict[str, Any]:
    """Build a ``schemas/observations/v1.json`` envelope for ``user_data``.

    Requires a mapped ``device_uuid``. Unmapped quarantined hosts remain in the
    quarantine store and must not emit device-keyed observation envelopes.
    """
    if result.disposition not in policy.OBSERVABLE_DISPOSITIONS:
        raise HardwareInventoryError(
            f"Refused disposition {result.disposition!r} cannot emit an observation envelope"
        )
    if not policy.is_valid_uuid(result.device_uuid):
        raise HardwareInventoryError(
            "Unmapped quarantined host has no valid device_uuid; retain in quarantine store"
        )
    if not policy.is_valid_uuid(observation_id):
        raise HardwareInventoryError("observation_id must be a valid UUID")

    if result.sku_conflict is not None:
        quality_state = "conflicting"
        reasons = ["sku_mismatch"]
    elif result.disposition == policy.ACCEPTED_PARTIAL:
        quality_state = "partial"
        reasons = []
        if result.missing_fields:
            reasons.append("missing_hardware_fields")
        if result.incompatible_fields:
            reasons.append("incompatible_hardware_fields")
        if result.excluded_columns:
            reasons.append("prohibited_columns_excluded")
    elif result.disposition == policy.ACCEPTED_EMPTY:
        quality_state = "unknown"
        reasons = ["empty_hardware_result"]
    else:
        quality_state = "observed"
        reasons = ["hardware_facts_observed"]

    return {
        "source_id": result.source_lineage["source_id"],
        "source_record_id": result.source_lineage["source_record_id"],
        "device_id": result.device_uuid,
        "observation_id": observation_id,
        "observed_at": result.source_lineage["observed_at"],
        "ingested_at": ingested_at,
        "collector_version": result.source_lineage["collector_version"],
        "schema_version": SCHEMA_VERSION,
        "raw_value": {
            "collection": "user_data",
            "source_surface": result.source_lineage.get("source_surface"),
            "source_pin": result.source_lineage.get("source_pin"),
            "raw_payload_sha256": result.source_lineage.get("raw_payload_sha256"),
            "excluded_columns": list(result.excluded_columns),
        },
        "normalized_value": {
            "collection": "user_data",
            "record_type": "hardware_inventory_observation",
            "disposition": result.disposition,
            "mapping_status": result.mapping_status,
            "facts": list(result.facts),
            "product_identifiers": dict(result.product_identifiers),
            "missing_fields": list(result.missing_fields),
            "incompatible_fields": list(result.incompatible_fields),
            "excluded_columns": list(result.excluded_columns),
            "sku_conflict": result.sku_conflict,
            "creates_global_product": False,
        },
        "catalog_id": None,
        "match_confidence": None,
        "quality": {
            "state": quality_state,
            "reasons": reasons,
        },
    }


def build_persistence_bundle(
    result: HardwareInventoryResult,
    *,
    observation_id: str,
    ingested_at: str,
) -> dict[str, Any]:
    """Build the three-collection persistence output (user_data only; 0 catalog writes)."""
    bundle: dict[str, Any] = {
        "user_data_observations": [],
        "user_data_quarantine": [],
        "hardware_catalog_writes": [],
        "creates_global_product": False,
    }
    if result.quarantine_record is not None:
        bundle["user_data_quarantine"].append(dict(result.quarantine_record))
    if result.disposition in policy.OBSERVABLE_DISPOSITIONS and policy.is_valid_uuid(result.device_uuid):
        bundle["user_data_observations"].append(
            build_observation(result, observation_id=observation_id, ingested_at=ingested_at)
        )
    return bundle


def validate_fixture(document: Any) -> Mapping[str, Any]:
    """Validate hardware-inventory.json strictly fail-closed."""
    if not isinstance(document, Mapping):
        raise HardwareInventoryError("fixture root must be a JSON object")
    unknown_top = set(document) - TOP_LEVEL_FIELDS
    if unknown_top:
        raise HardwareInventoryError(f"unknown top-level fields: {sorted(unknown_top)}")
    missing_top = TOP_LEVEL_FIELDS - set(document)
    if missing_top:
        raise HardwareInventoryError(f"missing top-level fields: {sorted(missing_top)}")

    if document["schema_version"] != SCHEMA_VERSION:
        raise HardwareInventoryError(f"schema_version must be {SCHEMA_VERSION!r}")
    if document["synthetic"] is not True:
        raise HardwareInventoryError("fixture synthetic flag must be true")
    if not isinstance(document["description"], str) or not document["description"].strip():
        raise HardwareInventoryError("description must be a non-empty string")
    if document["pins"] != {"fleet": policy.FLEET_PIN, "osquery": policy.OSQUERY_PIN}:
        raise HardwareInventoryError("pins mismatch")

    lic = document["license"]
    if not isinstance(lic, Mapping) or set(lic) != {"fleet", "osquery"}:
        raise HardwareInventoryError("license must contain fleet and osquery entries")
    for src in ("fleet", "osquery"):
        entry = lic[src]
        if not isinstance(entry, Mapping):
            raise HardwareInventoryError(f"license.{src} must be an object")
        if entry.get("selected_route") is not None or entry.get("vendored_upstream_source") is not False:
            raise HardwareInventoryError(f"license.{src} must keep selected_route=null and vendored_upstream_source=false")

    if document["capabilities"] != policy.capabilities():
        raise HardwareInventoryError("capabilities block drifted from policy.capabilities()")

    sku_catalog = document["sku_catalog"]
    if not isinstance(sku_catalog, Mapping):
        raise HardwareInventoryError("sku_catalog must be an object")
    for sku_key, sku_meta in sku_catalog.items():
        if not isinstance(sku_key, str) or not sku_key.strip():
            raise HardwareInventoryError("sku_catalog keys must be non-empty strings")
        if not isinstance(sku_meta, Mapping) or not {"vendor", "model"} <= set(sku_meta):
            raise HardwareInventoryError(f"sku_catalog[{sku_key!r}] must specify vendor and model")

    cases = document["cases"]
    if not isinstance(cases, list) or not cases:
        raise HardwareInventoryError("cases must be a non-empty list")

    seen_ids: set[str] = set()
    seen_tags: set[str] = set()
    for idx, case in enumerate(cases):
        if not isinstance(case, Mapping):
            raise HardwareInventoryError(f"cases[{idx}] must be an object")
        keys = set(case)
        missing_case = CASE_REQUIRED_FIELDS - keys
        unknown_case = keys - (CASE_REQUIRED_FIELDS | CASE_OPTIONAL_FIELDS)
        if missing_case or unknown_case:
            raise HardwareInventoryError(
                f"cases[{idx}] invalid keys missing={sorted(missing_case)} unknown={sorted(unknown_case)}"
            )
        cid = case["id"]
        if not isinstance(cid, str) or not _CASE_ID_RE.fullmatch(cid):
            raise HardwareInventoryError(f"invalid kebab-case case id {cid!r}")
        if cid in seen_ids:
            raise HardwareInventoryError(f"duplicate case id {cid!r}")
        seen_ids.add(cid)

        if case["kind"] not in policy.CASE_KINDS:
            raise HardwareInventoryError(f"{cid}: unknown kind {case['kind']!r}")
        tags = case["tags"]
        if not isinstance(tags, list) or not tags:
            raise HardwareInventoryError(f"{cid}: tags must be a non-empty list")
        bad_tags = set(tags) - policy.ALLOWED_TAGS
        if bad_tags:
            raise HardwareInventoryError(f"{cid}: unsupported tags {sorted(bad_tags)}")
        seen_tags.update(tags)

        exp = case["expected"]
        if not isinstance(exp, Mapping) or set(exp) != EXPECTED_FIELDS:
            raise HardwareInventoryError(f"{cid}: expected keys mismatch")
        if not isinstance(exp["facts"], list):
            raise HardwareInventoryError(f"{cid}: expected.facts must be a list")
        if exp["disposition"] not in policy.DISPOSITIONS:
            raise HardwareInventoryError(f"{cid}: unknown expected disposition {exp['disposition']!r}")
        if exp["creates_global_product"] is not False:
            raise HardwareInventoryError(f"{cid}: creates_global_product must be false")

    missing_tags = policy.REQUIRED_TAGS - seen_tags
    if missing_tags:
        raise HardwareInventoryError(f"missing required replay coverage tags: {sorted(missing_tags)}")

    return document


def load_fixture(path: Path | str) -> Mapping[str, Any]:
    raw = Path(path).read_text(encoding="utf-8")
    return validate_fixture(json.loads(raw))


def replay(document: Mapping[str, Any]) -> tuple[HardwareInventoryResult, ...]:
    sku_catalog = document.get("sku_catalog")
    return tuple(collect(case, sku_catalog=sku_catalog) for case in document["cases"])


def replay_report(fixture_path: Path | str) -> ReplayReport:
    path = Path(fixture_path)
    raw_bytes = path.read_bytes()
    digest = hashlib.sha256(raw_bytes).hexdigest()
    doc = validate_fixture(json.loads(raw_bytes.decode("utf-8")))
    results = replay(doc)

    outcomes: list[dict[str, Any]] = []
    passed = 0
    failed = 0
    for case, res in zip(doc["cases"], results):
        exp = case["expected"]
        unexpected: list[str] = []
        if res.disposition != exp["disposition"]:
            unexpected.append(f"disposition={res.disposition!r} != {exp['disposition']!r}")
        if res.mapping_status != exp["mapping_status"]:
            unexpected.append(f"mapping_status={res.mapping_status!r} != {exp['mapping_status']!r}")
        if res.quarantine_reason != exp["quarantine_reason"]:
            unexpected.append(f"quarantine_reason={res.quarantine_reason!r} != {exp['quarantine_reason']!r}")
        actual_facts = [
            {
                "field": f["field"],
                "value": f["value"],
                "unit": f["unit"],
                "verification_state": f["verification_state"],
                "field_status": f["field_status"],
            }
            for f in res.facts
        ]
        if actual_facts != exp["facts"]:
            unexpected.append(f"facts mismatch: {actual_facts!r} != {exp['facts']!r}")
        if list(res.missing_fields) != exp["missing_fields"]:
            unexpected.append(f"missing_fields={list(res.missing_fields)!r} != {exp['missing_fields']!r}")
        if list(res.incompatible_fields) != exp["incompatible_fields"]:
            unexpected.append(f"incompatible_fields={list(res.incompatible_fields)!r} != {exp['incompatible_fields']!r}")
        if list(res.excluded_columns) != exp["excluded_columns"]:
            unexpected.append(f"excluded_columns={list(res.excluded_columns)!r} != {exp['excluded_columns']!r}")
        if res.creates_global_product is not exp["creates_global_product"]:
            unexpected.append("creates_global_product mismatch")

        matched = not unexpected
        if matched:
            passed += 1
        else:
            failed += 1
        outcomes.append(
            {
                "case_id": res.case_id,
                "expected_disposition": exp["disposition"],
                "actual_disposition": res.disposition,
                "mapping_status": res.mapping_status,
                "quarantine_reason": res.quarantine_reason,
                "excluded_columns": list(res.excluded_columns),
                "matched": matched,
                "unexpected_outputs": unexpected,
            }
        )

    return ReplayReport(
        fixture_path=str(path),
        fixture_sha256=digest,
        case_count=len(outcomes),
        passed_count=passed,
        failed_count=failed,
        case_outcomes=tuple(outcomes),
        all_passed=(failed == 0),
    )


def render_case_table(document: Mapping[str, Any]) -> str:
    """Render the Markdown replay case table embedded in hardware-inventory.md."""
    lines = [
        "| case | kind | OS | expected disposition | mapping status | quarantine reason | excluded columns |",
        "|---|---|---|---|---|---|---|",
    ]
    for case in document["cases"]:
        exp = case["expected"]
        os_val = case["config"].get("os") or "null"
        q_reason = exp["quarantine_reason"] or "none"
        excl = ", ".join(f"`{c}`" for c in exp["excluded_columns"]) if exp["excluded_columns"] else "none"
        lines.append(
            f"| `{case['id']}` | {case['kind']} | {os_val} | "
            f"`{exp['disposition']}` | `{exp['mapping_status']}` | `{q_reason}` | {excl} |"
        )
    return "\n".join(lines)
