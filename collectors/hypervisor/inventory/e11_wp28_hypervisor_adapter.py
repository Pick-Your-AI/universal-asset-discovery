"""Scoped hypervisor inventory adapter (Python 3.12+ stdlib only).

Implements ``UAD-E11-WP28-T01`` (#851, parent ``UAD-E11-WP28`` #831):
- Consumes authorized, read-only hypervisor metadata API snapshots
  (``libvirt_ro``, ``proxmox_api_ro``, ``vsphere_rest_ro``, ``hyperv_wmi_ro``)
  with strict tenant scoping and least-privilege role enforcement.
- Models explicit ``hypervisor_host`` versus ``virtual_machine_guest``
  (``hosted_on``) relationships, prohibiting implicit host-guest collapse,
  guest-claimed host inventory, parent hypervisor mismatches, and cloned
  guest UUID inflation.
- Retains every observed endpoint alongside explicit ``denied`` (401/403/EACCES)
  and ``unavailable`` (404/503/timeout) states, ``elevated_attempted=False``,
  and ``unresolved_inputs`` without coercing missing fields to ``false`` or ``0``.
- Preserves raw payload lineage (``raw_payload_sha256``), suppresses unit/network
  identifiers from shared catalogs, emits ``schemas/observations/v1.json``
  envelopes in ``user_data``, and enforces passive Phase 1 fail-closed
  boundaries (ADR 0002).

100% offline: zero network calls, zero subprocesses, zero live hypervisor queries.
"""

from __future__ import annotations

from collections.abc import Mapping
import copy
from datetime import datetime
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import sys
from typing import Any
import uuid

_POLICY_PATH = Path(__file__).resolve().with_name("e11_wp28_hypervisor_policy.py")


def _load_policy_module() -> Any:
    mod_name = "e11_wp28_hypervisor_policy"
    existing = sys.modules.get(mod_name)
    if existing is not None and getattr(existing, "__file__", None) == str(_POLICY_PATH):
        return existing
    spec = importlib.util.spec_from_file_location(mod_name, _POLICY_PATH)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot load policy module at {_POLICY_PATH}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


POLICY = _load_policy_module()

_UUID_RE = re.compile(r"^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$")

_SECRET_VALUE_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
)

_ALLOWED_TOP_LEVEL_KEYS = frozenset(
    {
        "case_id",
        "description",
        "tags",
        "schema_version",
        "source_id",
        "device_id",
        "tenant_id",
        "authorized_tenants",
        "observation_id",
        "observed_at",
        "ingested_at",
        "hypervisor_profile",
        "hypervisor_id",
        "os_arch",
        "privilege_role",
        "elevated",
        "host_endpoints",
        "guest_endpoints",
        "expected",
    }
)


class HypervisorContractError(ValueError):
    """Raised when a hypervisor inventory contract invariant fails."""

    def __init__(self, code: str, message: str) -> None:
        self.code = code
        super().__init__(f"[{code}] {message}")


class HypervisorCatalogBoundaryError(HypervisorContractError):
    """Raised when unit, tenant, guest, or secret fields attempt catalog admission."""

    def __init__(self, message: str) -> None:
        super().__init__("catalog_boundary_violation", message)


def _canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def _sha256_prefixed(value: Any) -> str:
    return "sha256:" + hashlib.sha256(_canonical_json(value).encode("utf-8")).hexdigest()


def _parse_utc(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value.strip():
        return None
    candidate = value.strip()
    if candidate.endswith("Z"):
        candidate = candidate[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(candidate)
    except ValueError:
        return None
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        return None
    if parsed.utcoffset().total_seconds() != 0:
        return None
    return parsed


def _is_valid_uuid(value: Any) -> bool:
    if not isinstance(value, str):
        return False
    lowered = value.strip().lower()
    if not _UUID_RE.fullmatch(lowered):
        return False
    try:
        uuid.UUID(lowered)
    except ValueError:
        return False
    return True


def _scan_forbidden_keys(
    obj: Any,
    path: str = "$",
) -> tuple[list[str], list[str]]:
    """Return (passive_violation_paths, secret_paths) without echoing secret values."""
    passive_hits: list[str] = []
    secret_hits: list[str] = []
    if isinstance(obj, Mapping):
        for raw_key, val in obj.items():
            key = str(raw_key)
            key_lower = key.strip().lower()
            child_path = f"{path}.{key}"
            if key_lower in POLICY.PASSIVE_VIOLATION_KEYS:
                passive_hits.append(child_path)
            if key_lower in POLICY.SECRET_KEYS:
                secret_hits.append(child_path)
            sub_passive, sub_secret = _scan_forbidden_keys(val, child_path)
            passive_hits.extend(sub_passive)
            secret_hits.extend(sub_secret)
    elif isinstance(obj, (list, tuple)):
        for idx, item in enumerate(obj):
            sub_passive, sub_secret = _scan_forbidden_keys(item, f"{path}[{idx}]")
            passive_hits.extend(sub_passive)
            secret_hits.extend(sub_secret)
    elif isinstance(obj, str):
        for pat in _SECRET_VALUE_PATTERNS:
            if pat.search(obj):
                secret_hits.append(path)
                break
    return passive_hits, secret_hits


def _sanitize_fields(
    data: Mapping[str, Any],
    *,
    allowed_fields: frozenset[str],
    suppressed_fields: frozenset[str],
    endpoint_path: str,
) -> tuple[dict[str, Any], list[str], list[str], list[str]]:
    """Keep allowlisted fields, suppress unit/network keys, and track missing fields."""
    retained: dict[str, Any] = {}
    suppressed: list[str] = []
    dropped: list[str] = []
    missing: list[str] = []

    for key in sorted(data):
        val = data[key]
        key_str = str(key)
        key_lower = key_str.strip().lower()
        field_path = f"{endpoint_path}.{key_str}"
        if key_lower in POLICY.SUPPRESSED_UNIT_KEYS or key_str in suppressed_fields:
            suppressed.append(field_path)
            continue
        if key_str in allowed_fields:
            if val is None or (isinstance(val, str) and not val.strip()):
                retained[key_str] = None
                missing.append(key_str)
            else:
                retained[key_str] = copy.deepcopy(val)
        else:
            dropped.append(field_path)

    return retained, suppressed, dropped, sorted(set(missing))


def _classify_api_error(reply: Mapping[str, Any]) -> tuple[str, str, str, str]:
    """Map synthetic hypervisor API error reply to distinct state & reason.

    Returns ``(provider_status, capability_state, permission_state, reason_code)``.
    """
    kind = str(reply.get("kind", "")).strip().lower()
    http_status = reply.get("http_status")
    err_code = str(reply.get("error_code", "")).strip().upper()

    if kind == "unauthenticated" or http_status == 401:
        return "denied", "unknown", "unauthenticated", "authentication_required"
    if kind == "permission" or http_status == 403 or err_code in ("EACCES", "VIR_ERR_ACCESS_DENIED"):
        return "denied", "unknown", "denied", "access_denied"
    if kind == "not_found" or http_status == 404:
        return "unavailable", "unknown", "unavailable", "endpoint_not_found"
    if kind in ("service_unavailable", "timeout") or http_status in (502, 503, 504):
        return "unavailable", "unknown", "unavailable", "endpoint_unavailable"
    if kind == "unsupported":
        return "unsupported", "unsupported", "not_applicable", "unsupported_api_capability"
    return "malformed", "unknown", "unknown", "malformed_api_error"


def _rejected_result(
    *,
    code: str,
    path: str,
    detail: str,
    raw_sha256: str | None = None,
) -> dict[str, Any]:
    return {
        "contract_id": POLICY.CONTRACT_ID,
        "status": "rejected",
        "counts_as_pass": False,
        "errors": [{"code": code, "path": path, "detail": detail}],
        "observation": None,
        "raw_lineage": {
            "raw_payload_sha256": raw_sha256,
            "suppressed_fields": [],
            "dropped_fields": [],
            "raw_endpoints": [],
        },
        "endpoint_states": [],
        "unresolved_inputs": [],
        "correlated_host": None,
        "guest_relationships": [],
        "catalog_projection": {
            "hardware_catalog": {
                "target_schema": "hardware_catalog",
                "admissible": False,
                "denial_reasons": [code],
            },
            "software_catalog": {
                "target_schema": "software_catalog",
                "admissible": False,
                "entries": [],
                "rejected_entries": [],
            },
        },
        "passive_boundary": {
            "passive_only": True,
            "compute_opt_in_granted": False,
            "elevated_attempted": False,
            "privilege_changed": False,
            "zero_vm_control_commands": True,
        },
        "evidence_boundary": {
            "tier": "F0",
            "evidence_grade": "offline-synthetic",
            "actual_environment": "offline",
            "platform_matrix_status": "not-yet-verified",
            "operational_approval_granted": False,
        },
    }


def _evaluate_host_endpoint(
    entry: Any,
    idx: int,
    *,
    expected_api_source: str,
) -> tuple[dict[str, Any], dict[str, Any] | None, list[str], list[str]]:
    path = f"host_endpoints[{idx}]"
    if not isinstance(entry, Mapping):
        state = {
            "api_source": "unknown",
            "endpoint": "unknown",
            "endpoint_category": "host_metadata",
            "provider_status": "malformed",
            "capability_state": "unknown",
            "permission_state": "unknown",
            "error_code": "malformed_endpoint_entry",
            "elevated_attempted": False,
            "observed_fields": {},
            "missing_fields": [],
            "unresolved_reason": "malformed_endpoint_entry",
        }
        return state, None, [], []

    api_source = str(entry.get("api_source", "")).strip()
    endpoint = str(entry.get("endpoint", "")).strip()
    reply = entry.get("reply")
    kind_class, spec = POLICY.classify_api_target(api_source, endpoint)

    if (
        kind_class != "approved"
        or spec is None
        or spec.category not in ("host_metadata", "cluster_metadata")
        or api_source != expected_api_source
    ):
        if kind_class == "forbidden":
            reason = "forbidden_surface"
        elif kind_class == "approved" and api_source != expected_api_source:
            reason = "api_source_profile_mismatch"
        else:
            reason = "unlisted_host_endpoint"
        state = {
            "api_source": api_source or "unknown",
            "endpoint": endpoint or "unknown",
            "endpoint_category": "host_metadata",
            "provider_status": "unsupported",
            "capability_state": "unsupported",
            "permission_state": "not_applicable",
            "error_code": reason,
            "elevated_attempted": False,
            "observed_fields": {},
            "missing_fields": [],
            "unresolved_reason": reason,
        }
        return state, None, [], []

    if not isinstance(reply, Mapping):
        state = {
            "api_source": api_source,
            "endpoint": endpoint,
            "endpoint_category": spec.category,
            "provider_status": "malformed",
            "capability_state": "unknown",
            "permission_state": "unknown",
            "error_code": "malformed_reply",
            "elevated_attempted": False,
            "observed_fields": {},
            "missing_fields": [],
            "unresolved_reason": "malformed_reply",
        }
        return state, None, [], []

    reply_status = reply.get("status")
    if reply_status == "error":
        p_status, cap_state, perm_state, reason = _classify_api_error(reply)
        state = {
            "api_source": api_source,
            "endpoint": endpoint,
            "endpoint_category": spec.category,
            "provider_status": p_status,
            "capability_state": cap_state,
            "permission_state": perm_state,
            "error_code": reason,
            "http_status": reply.get("http_status"),
            "elevated_attempted": False,
            "observed_fields": {},
            "missing_fields": [],
            "unresolved_reason": reason,
        }
        return state, None, [], []

    if reply_status != "ok":
        state = {
            "api_source": api_source,
            "endpoint": endpoint,
            "endpoint_category": spec.category,
            "provider_status": "malformed",
            "capability_state": "unknown",
            "permission_state": "unknown",
            "error_code": "invalid_reply_status",
            "elevated_attempted": False,
            "observed_fields": {},
            "missing_fields": [],
            "unresolved_reason": "invalid_reply_status",
        }
        return state, None, [], []

    data = reply.get("data")
    if not isinstance(data, Mapping):
        state = {
            "api_source": api_source,
            "endpoint": endpoint,
            "endpoint_category": spec.category,
            "provider_status": "malformed",
            "capability_state": "unknown",
            "permission_state": "unknown",
            "error_code": "missing_data_object",
            "elevated_attempted": False,
            "observed_fields": {},
            "missing_fields": [],
            "unresolved_reason": "missing_data_object",
        }
        return state, None, [], []

    retained, suppressed, dropped, missing = _sanitize_fields(
        data,
        allowed_fields=spec.allowed_fields,
        suppressed_fields=spec.suppressed_fields,
        endpoint_path=f"{path}.{api_source}.{endpoint}",
    )
    p_status = "partial" if missing else "observed"
    state = {
        "api_source": api_source,
        "endpoint": endpoint,
        "endpoint_category": spec.category,
        "provider_status": p_status,
        "capability_state": p_status,
        "permission_state": "permitted",
        "error_code": None,
        "elevated_attempted": False,
        "observed_fields": retained,
        "missing_fields": missing,
        "unresolved_reason": "missing_fields" if missing else None,
    }
    raw_rec = {
        "api_source": api_source,
        "endpoint": endpoint,
        "category": spec.category,
        "status": p_status,
        "data": retained,
    }
    return state, raw_rec, suppressed, dropped


def _evaluate_guest_endpoint(
    entry: Any,
    idx: int,
    *,
    expected_api_source: str,
) -> tuple[dict[str, Any], list[dict[str, Any]], dict[str, Any] | None, list[str], list[str]]:
    path = f"guest_endpoints[{idx}]"
    if not isinstance(entry, Mapping):
        state = {
            "api_source": "unknown",
            "endpoint": "unknown",
            "endpoint_category": "guest_inventory",
            "provider_status": "malformed",
            "capability_state": "unknown",
            "permission_state": "unknown",
            "error_code": "malformed_endpoint_entry",
            "elevated_attempted": False,
            "item_count": 0,
            "missing_fields": [],
            "unresolved_reason": "malformed_endpoint_entry",
        }
        return state, [], None, [], []

    api_source = str(entry.get("api_source", "")).strip()
    endpoint = str(entry.get("endpoint", "")).strip()
    reply = entry.get("reply")
    kind_class, spec = POLICY.classify_api_target(api_source, endpoint)

    if (
        kind_class != "approved"
        or spec is None
        or spec.category != "guest_inventory"
        or api_source != expected_api_source
    ):
        if kind_class == "forbidden":
            reason = "forbidden_surface"
        elif kind_class == "approved" and api_source != expected_api_source:
            reason = "api_source_profile_mismatch"
        else:
            reason = "unlisted_guest_endpoint"
        state = {
            "api_source": api_source or "unknown",
            "endpoint": endpoint or "unknown",
            "endpoint_category": "guest_inventory",
            "provider_status": "unsupported",
            "capability_state": "unsupported",
            "permission_state": "not_applicable",
            "error_code": reason,
            "elevated_attempted": False,
            "item_count": 0,
            "missing_fields": [],
            "unresolved_reason": reason,
        }
        return state, [], None, [], []

    if not isinstance(reply, Mapping):
        state = {
            "api_source": api_source,
            "endpoint": endpoint,
            "endpoint_category": "guest_inventory",
            "provider_status": "malformed",
            "capability_state": "unknown",
            "permission_state": "unknown",
            "error_code": "malformed_reply",
            "elevated_attempted": False,
            "item_count": 0,
            "missing_fields": [],
            "unresolved_reason": "malformed_reply",
        }
        return state, [], None, [], []

    reply_status = reply.get("status")
    if reply_status == "error":
        p_status, cap_state, perm_state, reason = _classify_api_error(reply)
        state = {
            "api_source": api_source,
            "endpoint": endpoint,
            "endpoint_category": "guest_inventory",
            "provider_status": p_status,
            "capability_state": cap_state,
            "permission_state": perm_state,
            "error_code": reason,
            "http_status": reply.get("http_status"),
            "elevated_attempted": False,
            "item_count": 0,
            "missing_fields": [],
            "unresolved_reason": reason,
        }
        return state, [], None, [], []

    if reply_status != "ok":
        state = {
            "api_source": api_source,
            "endpoint": endpoint,
            "endpoint_category": "guest_inventory",
            "provider_status": "malformed",
            "capability_state": "unknown",
            "permission_state": "unknown",
            "error_code": "invalid_reply_status",
            "elevated_attempted": False,
            "item_count": 0,
            "missing_fields": [],
            "unresolved_reason": "invalid_reply_status",
        }
        return state, [], None, [], []

    guests = reply.get("guests")
    if not isinstance(guests, list):
        state = {
            "api_source": api_source,
            "endpoint": endpoint,
            "endpoint_category": "guest_inventory",
            "provider_status": "malformed",
            "capability_state": "unknown",
            "permission_state": "unknown",
            "error_code": "guests_must_be_list",
            "elevated_attempted": False,
            "item_count": 0,
            "missing_fields": [],
            "unresolved_reason": "guests_must_be_list",
        }
        return state, [], None, [], []

    if len(guests) == 0:
        state = {
            "api_source": api_source,
            "endpoint": endpoint,
            "endpoint_category": "guest_inventory",
            "provider_status": "observed_empty",
            "capability_state": "observed",
            "permission_state": "permitted",
            "error_code": None,
            "elevated_attempted": False,
            "item_count": 0,
            "missing_fields": [],
            "unresolved_reason": None,
        }
        raw_rec = {
            "api_source": api_source,
            "endpoint": endpoint,
            "category": "guest_inventory",
            "status": "observed_empty",
            "guests": [],
        }
        return state, [], raw_rec, [], []

    parsed_guests: list[dict[str, Any]] = []
    suppressed_all: list[str] = []
    dropped_all: list[str] = []
    missing_all: set[str] = set()
    malformed_item = False

    for g_idx, raw_guest in enumerate(guests):
        if not isinstance(raw_guest, Mapping):
            malformed_item = True
            continue
        retained, suppressed, dropped, missing = _sanitize_fields(
            raw_guest,
            allowed_fields=spec.allowed_fields,
            suppressed_fields=spec.suppressed_fields,
            endpoint_path=f"{path}.{api_source}.{endpoint}[{g_idx}]",
        )
        suppressed_all.extend(suppressed)
        dropped_all.extend(dropped)
        missing_all.update(missing)

        guest_id = retained.get("guest_id")
        if not guest_id or not isinstance(guest_id, str):
            malformed_item = True
            continue

        raw_power = str(retained.get("power_state") or "unknown").strip().lower()
        power_state = raw_power if raw_power in POLICY.GUEST_POWER_STATES else "unknown"
        arch_info = POLICY.normalize_hypervisor_arch(retained.get("guest_arch"))

        parsed_guests.append(
            {
                "api_source": api_source,
                "endpoint": endpoint,
                "attribution_source": f"{api_source}:{endpoint}",
                "guest_id": guest_id,
                "guest_uuid": retained.get("guest_uuid"),
                "guest_name": retained.get("guest_name"),
                "guest_type": retained.get("guest_type"),
                "power_state": power_state,
                "vcpus": retained.get("vcpus"),
                "memory_mb": retained.get("memory_mb"),
                "guest_os": retained.get("guest_os"),
                "guest_arch": arch_info["canonical_id"],
                "parent_hypervisor_id": retained.get("parent_hypervisor_id"),
                "relationship_type": retained.get("relationship_type") or "hosted_on",
                "declared_role": retained.get("role") or "virtual_machine_guest",
                "claims_host_inventory": bool(retained.get("claims_host_inventory", False)),
                "guest_tenant_id": retained.get("guest_tenant_id"),
                "raw_retained": retained,
            }
        )

    if malformed_item and not parsed_guests:
        state = {
            "api_source": api_source,
            "endpoint": endpoint,
            "endpoint_category": "guest_inventory",
            "provider_status": "malformed",
            "capability_state": "unknown",
            "permission_state": "unknown",
            "error_code": "malformed_guest_item",
            "elevated_attempted": False,
            "item_count": 0,
            "missing_fields": sorted(missing_all),
            "unresolved_reason": "malformed_guest_item",
        }
        return state, [], None, suppressed_all, dropped_all

    p_status = "partial" if (missing_all or malformed_item) else "observed"
    state = {
        "api_source": api_source,
        "endpoint": endpoint,
        "endpoint_category": "guest_inventory",
        "provider_status": p_status,
        "capability_state": p_status,
        "permission_state": "permitted",
        "error_code": None,
        "elevated_attempted": False,
        "item_count": len(parsed_guests),
        "missing_fields": sorted(missing_all),
        "unresolved_reason": "missing_fields" if missing_all else None,
    }
    raw_rec = {
        "api_source": api_source,
        "endpoint": endpoint,
        "category": "guest_inventory",
        "status": p_status,
        "guests": [item["raw_retained"] for item in parsed_guests],
    }
    return state, parsed_guests, raw_rec, suppressed_all, dropped_all


def _build_guest_relationships(
    guests: list[dict[str, Any]],
    *,
    host_hypervisor_id: str | None,
    tenant_id: str,
    supported_guest_types: tuple[str, ...],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]], bool]:
    """Validate explicit host-vs-guest relationships and detect conflicts/leaks.

    Returns ``(relationships, conflicts, unresolved_rel_inputs, cross_tenant_leak)``.
    """
    uuid_counts: dict[str, int] = {}
    for g in guests:
        g_uuid = g.get("guest_uuid")
        if isinstance(g_uuid, str) and g_uuid.strip():
            norm_uuid = g_uuid.strip().lower()
            uuid_counts[norm_uuid] = uuid_counts.get(norm_uuid, 0) + 1

    relationships: list[dict[str, Any]] = []
    conflicts: list[dict[str, Any]] = []
    unresolved_rel_inputs: list[dict[str, Any]] = []
    seen_cloned_uuids: set[str] = set()

    for g in guests:
        guest_tenant = g.get("guest_tenant_id")
        if guest_tenant is not None and str(guest_tenant).strip().lower() != tenant_id.lower():
            return [], [], [], True

        rel_reasons: list[str] = []
        rel_unresolved: list[str] = []

        if g["declared_role"] != "virtual_machine_guest" or g["claims_host_inventory"]:
            rel_reasons.append("guest_claimed_as_host")
            conflicts.append(
                {
                    "code": "guest_claimed_as_host",
                    "guest_id": g["guest_id"],
                    "declared_role": g["declared_role"],
                    "claims_host_inventory": g["claims_host_inventory"],
                }
            )

        if g["relationship_type"] != "hosted_on":
            rel_reasons.append("invalid_relationship_type")
            conflicts.append(
                {
                    "code": "invalid_relationship_type",
                    "guest_id": g["guest_id"],
                    "relationship_type": g["relationship_type"],
                }
            )

        parent_id = g.get("parent_hypervisor_id")
        if parent_id is None:
            rel_unresolved.append("missing_parent_hypervisor_id")
            unresolved_rel_inputs.append(
                {
                    "api_source": g["api_source"],
                    "endpoint": g["endpoint"],
                    "category": "guest_relationship",
                    "state": "unverified",
                    "reason_code": "missing_parent_hypervisor_link",
                    "missing_fields": ["parent_hypervisor_id"],
                    "next_action": (
                        f"Keep guest {g['guest_id']} relationship unverified until "
                        "parent_hypervisor_id is returned by authorized metadata API."
                    ),
                }
            )
        elif host_hypervisor_id is not None and parent_id != host_hypervisor_id:
            rel_reasons.append("parent_hypervisor_mismatch")
            conflicts.append(
                {
                    "code": "parent_hypervisor_mismatch",
                    "guest_id": g["guest_id"],
                    "expected_hypervisor_id": host_hypervisor_id,
                    "observed_parent_hypervisor_id": parent_id,
                }
            )

        g_uuid = g.get("guest_uuid")
        if g_uuid is None:
            rel_unresolved.append("missing_guest_uuid")
        elif uuid_counts.get(g_uuid.strip().lower(), 0) > 1:
            rel_reasons.append("cloned_guest_uuid_conflict")
            norm_uuid = g_uuid.strip().lower()
            if norm_uuid not in seen_cloned_uuids:
                seen_cloned_uuids.add(norm_uuid)
                conflicts.append(
                    {
                        "code": "cloned_guest_uuid_conflict",
                        "guest_uuid": norm_uuid,
                        "guest_ids": [
                            item["guest_id"]
                            for item in guests
                            if isinstance(item.get("guest_uuid"), str)
                            and item["guest_uuid"].strip().lower() == norm_uuid
                        ],
                    }
                )

        if guest_tenant is None:
            rel_unresolved.append("missing_guest_tenant_id")
            unresolved_rel_inputs.append(
                {
                    "api_source": g["api_source"],
                    "endpoint": g["endpoint"],
                    "category": "guest_relationship",
                    "state": "unverified",
                    "reason_code": "missing_guest_tenant_scope",
                    "missing_fields": ["guest_tenant_id"],
                    "next_action": (
                        f"Verify tenant ownership of guest {g['guest_id']} before "
                        "cross-system attribution."
                    ),
                }
            )

        g_type = g.get("guest_type")
        if g_type is not None and g_type not in supported_guest_types:
            rel_reasons.append("unsupported_guest_type_for_hypervisor")
            conflicts.append(
                {
                    "code": "unsupported_guest_type_for_hypervisor",
                    "guest_id": g["guest_id"],
                    "guest_type": g_type,
                    "supported_guest_types": list(supported_guest_types),
                }
            )

        if rel_reasons:
            rel_status = "conflicting"
            rel_verified = False
        elif rel_unresolved:
            rel_status = "unverified"
            rel_verified = False
        else:
            rel_status = "verified"
            rel_verified = True

        relationships.append(
            {
                "entity_role": "virtual_machine_guest",
                "guest_id": g["guest_id"],
                "guest_uuid": g_uuid,
                "guest_name": g["guest_name"],
                "guest_type": g_type,
                "power_state": g["power_state"],
                "vcpus": g["vcpus"],
                "memory_mb": g["memory_mb"],
                "guest_os": g["guest_os"],
                "guest_arch": g["guest_arch"],
                "parent_hypervisor_id": parent_id,
                "relationship_type": "hosted_on",
                "relationship_status": rel_status,
                "relationship_verified": rel_verified,
                "tenant_verified": guest_tenant is not None and not rel_reasons,
                "attribution_source": g["attribution_source"],
                "conflict_reasons": rel_reasons,
                "unresolved_fields": rel_unresolved,
            }
        )

    return relationships, conflicts, unresolved_rel_inputs, False


def _assert_catalog_safe(payload: Mapping[str, Any], target_schema: str) -> None:
    _, secret_hits = _scan_forbidden_keys(payload, target_schema)
    if secret_hits:
        raise HypervisorCatalogBoundaryError(
            f"Credential material forbidden in {target_schema}: {secret_hits}"
        )
    bad = sorted(k for k in payload if str(k).lower() in POLICY.FORBIDDEN_CATALOG_UNIT_KEYS)
    if bad:
        raise HypervisorCatalogBoundaryError(
            f"Unit, tenant, or guest-instance keys {bad} forbidden in {target_schema}"
        )


def project_hardware_catalog(
    correlated_host: Mapping[str, Any],
    *,
    admissible: bool,
    denial_reasons: list[str] | None = None,
    extra_fields: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Project unit-free, guest-free host hardware metadata into ``hardware_catalog``."""
    entry: dict[str, Any] = {
        "target_schema": "hardware_catalog",
        "admissible": admissible,
        "denial_reasons": list(denial_reasons or []),
        "platform_matrix_name": correlated_host.get("platform_matrix_name"),
        "os_arch": correlated_host.get("os_arch"),
        "host_architecture": correlated_host.get("host_architecture"),
        "cpu_vendor": correlated_host.get("cpu_vendor"),
        "cpu_model": correlated_host.get("cpu_model"),
        "cpus": correlated_host.get("cpus"),
        "sockets": correlated_host.get("sockets"),
        "cores_per_socket": correlated_host.get("cores_per_socket"),
        "threads_per_core": correlated_host.get("threads_per_core"),
        "memory_mb": correlated_host.get("memory_mb"),
        "system_manufacturer": correlated_host.get("system_manufacturer"),
        "system_product": correlated_host.get("system_product"),
        "bios_vendor": correlated_host.get("bios_vendor"),
        "bios_version": correlated_host.get("bios_version"),
        "tpm_present": correlated_host.get("tpm_present"),
        "tpm_version": correlated_host.get("tpm_version"),
    }
    if extra_fields:
        entry.update(extra_fields)
    _assert_catalog_safe(entry, "hardware_catalog")
    return entry


def project_software_catalog(
    correlated_host: Mapping[str, Any],
    *,
    host_admissible: bool,
    extra_fields: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Project unit-free hypervisor software metadata into ``software_catalog``.

    Guest VM OSes are never collapsed into the hypervisor host software entry.
    """
    product = correlated_host.get("hypervisor_product")
    version = correlated_host.get("hypervisor_version")
    arch = correlated_host.get("host_architecture", "unknown")

    reasons: list[str] = []
    if not host_admissible:
        reasons.append("host_not_admissible")
    if not product:
        reasons.append("missing_hypervisor_product")
    if not version:
        reasons.append("missing_hypervisor_version")
    if arch in ("unsupported", "opaque", "unknown"):
        reasons.append(f"architecture_{arch}")

    is_admissible = len(reasons) == 0
    entry: dict[str, Any] = {
        "target_schema": "software_catalog",
        "hypervisor_profile": correlated_host.get("hypervisor_profile"),
        "hypervisor_family": correlated_host.get("hypervisor_family"),
        "hypervisor_product": product,
        "hypervisor_version": version,
        "architecture": arch,
        "management_api": correlated_host.get("management_api"),
        "admissible": is_admissible,
    }
    if extra_fields:
        entry.update(extra_fields)
    _assert_catalog_safe(entry, "software_catalog")

    if is_admissible:
        return {
            "target_schema": "software_catalog",
            "admissible": True,
            "entries": [entry],
            "rejected_entries": [],
        }
    return {
        "target_schema": "software_catalog",
        "admissible": False,
        "entries": [],
        "rejected_entries": [
            {
                "hypervisor_product": product,
                "reasons": reasons,
            }
        ],
    }


def assert_host_guest_separation(
    correlated_host: Mapping[str, Any],
    guest_relationships: list[Mapping[str, Any]],
) -> None:
    """Fail closed if host and guest records collapse or share conflicting claims."""
    if correlated_host.get("entity_role") != "hypervisor_host":
        raise HypervisorContractError(
            "host_guest_collapse_forbidden",
            "correlated_host must declare entity_role='hypervisor_host'",
        )
    if not correlated_host.get("no_implicit_host_guest_collapse", False):
        raise HypervisorContractError(
            "host_guest_collapse_forbidden",
            "no_implicit_host_guest_collapse must be True",
        )
    host_id = correlated_host.get("hypervisor_id")
    for rel in guest_relationships:
        if rel.get("entity_role") != "virtual_machine_guest":
            raise HypervisorContractError(
                "guest_claimed_as_host",
                f"Guest {rel.get('guest_id')!r} attempted non-guest role {rel.get('entity_role')!r}",
            )
        if rel.get("guest_id") == host_id:
            raise HypervisorContractError(
                "host_guest_collapse_forbidden",
                f"Guest {rel.get('guest_id')!r} cannot share host hypervisor_id",
            )


def assert_cross_platform_parity_forbidden(
    source_platform: str,
    target_platform: str,
) -> None:
    """Fail closed if evidence from one platform/profile claims parity for another."""
    if source_platform != target_platform:
        raise HypervisorContractError(
            "cross_platform_parity_forbidden",
            f"Evidence from {source_platform!r} cannot verify or promote {target_platform!r}",
        )


def _next_action_for_unresolved(api_source: str, endpoint: str, reason: str) -> str:
    if reason in ("access_denied", "authentication_required"):
        return (
            f"Retain {api_source}:{endpoint} as denied/unknown under least-privilege "
            "read-only scope; never escalate privileges."
        )
    if reason in ("endpoint_not_found", "endpoint_unavailable"):
        return (
            f"Retain {api_source}:{endpoint} as unavailable/unknown; verify endpoint "
            "availability only on an approved isolated F3/F2 hypervisor lab."
        )
    if reason == "missing_fields":
        return f"Keep missing fields on {api_source}:{endpoint} explicit null without coercion."
    return f"Review unresolved input {api_source}:{endpoint} ({reason}) prior to promotion."


def correlate_hypervisor_inventory(payload: Any) -> dict[str, Any]:
    """Correlate a recorded hypervisor metadata API snapshot offline.

    Enforces authorized read-only scope, tenant isolation, explicit host vs
    guest relationship separation, retention of observed/denied/unavailable
    endpoint states, three-collection isolation, and passive discovery guards.
    """
    if not isinstance(payload, Mapping):
        return _rejected_result(
            code="malformed_payload",
            path="$",
            detail="Top-level payload must be a JSON object",
        )

    raw_sha256 = _sha256_prefixed(payload)

    passive_hits, secret_hits = _scan_forbidden_keys(payload)
    if secret_hits:
        return _rejected_result(
            code="secret_present",
            path=secret_hits[0],
            detail="Credential or secret material is forbidden and never echoed",
            raw_sha256=None,
        )
    if passive_hits:
        return _rejected_result(
            code="passive_discovery_violation",
            path=passive_hits[0],
            detail="Passive discovery forbids VM control, compute, or elevation actions",
            raw_sha256=raw_sha256,
        )

    priv_role = str(payload.get("privilege_role", "")).strip()
    if payload.get("elevated") is True or priv_role not in POLICY.ALLOWED_PRIVILEGE_ROLES:
        return _rejected_result(
            code="escalation_forbidden",
            path="privilege_role",
            detail="Hypervisor adapter requires unprivileged read-only role without elevation",
            raw_sha256=raw_sha256,
        )

    unknown_top = sorted(k for k in payload if str(k) not in _ALLOWED_TOP_LEVEL_KEYS)
    if unknown_top:
        return _rejected_result(
            code="unexpected_top_level_key",
            path=unknown_top[0],
            detail=f"Unexpected top-level key(s): {unknown_top}",
            raw_sha256=raw_sha256,
        )

    if payload.get("schema_version") != POLICY.SCHEMA_VERSION:
        return _rejected_result(
            code="unsupported_schema_version",
            path="schema_version",
            detail=f"Expected schema_version {POLICY.SCHEMA_VERSION!r}",
            raw_sha256=raw_sha256,
        )

    for uuid_field in ("source_id", "device_id", "tenant_id", "observation_id"):
        if not _is_valid_uuid(payload.get(uuid_field)):
            return _rejected_result(
                code="invalid_uuid",
                path=uuid_field,
                detail=f"{uuid_field} must be a valid lowercase UUID",
                raw_sha256=raw_sha256,
            )

    tenant_id = str(payload["tenant_id"]).strip().lower()
    auth_tenants = payload.get("authorized_tenants")
    if auth_tenants is not None:
        if not isinstance(auth_tenants, list) or tenant_id not in [
            str(t).strip().lower() for t in auth_tenants
        ]:
            return _rejected_result(
                code="cross_tenant_access_denied",
                path="tenant_id",
                detail="Tenant is outside authorized_tenants scope; zero rows leaked",
                raw_sha256=raw_sha256,
            )

    observed_dt = _parse_utc(payload.get("observed_at"))
    ingested_dt = _parse_utc(payload.get("ingested_at"))
    if observed_dt is None or ingested_dt is None or ingested_dt < observed_dt:
        return _rejected_result(
            code="invalid_timestamps",
            path="observed_at",
            detail="observed_at and ingested_at must be UTC RFC3339 timestamps with ingested_at >= observed_at",
            raw_sha256=raw_sha256,
        )

    profile_id = str(payload.get("hypervisor_profile", "")).strip()
    if profile_id not in POLICY.HYPERVISOR_PROFILES:
        res = _rejected_result(
            code="unsupported_hypervisor_profile",
            path="hypervisor_profile",
            detail=f"Unsupported hypervisor_profile {profile_id!r}",
            raw_sha256=raw_sha256,
        )
        res["status"] = "unsupported"
        return res

    profile_spec = POLICY.HYPERVISOR_PROFILES[profile_id]
    os_arch = str(payload.get("os_arch", "")).strip()
    if os_arch not in profile_spec["supported_os_arches"]:
        res = _rejected_result(
            code="unsupported_architecture",
            path="os_arch",
            detail=f"Unsupported os_arch {os_arch!r} for profile {profile_id!r}",
            raw_sha256=raw_sha256,
        )
        res["status"] = "unsupported"
        return res

    host_entries = payload.get("host_endpoints")
    guest_entries = payload.get("guest_endpoints")
    if not isinstance(host_entries, list) or not isinstance(guest_entries, list):
        return _rejected_result(
            code="malformed_endpoints",
            path="host_endpoints",
            detail="host_endpoints and guest_endpoints must both be lists",
            raw_sha256=raw_sha256,
        )

    endpoint_states: list[dict[str, Any]] = []
    raw_endpoints: list[dict[str, Any]] = []
    suppressed_fields: list[str] = []
    dropped_fields: list[str] = []
    unresolved_inputs: list[dict[str, Any]] = []

    expected_api = profile_spec["management_api"]
    for idx, entry in enumerate(host_entries):
        state, raw_rec, suppressed, dropped = _evaluate_host_endpoint(
            entry, idx, expected_api_source=expected_api
        )
        endpoint_states.append(state)
        suppressed_fields.extend(suppressed)
        dropped_fields.extend(dropped)
        if raw_rec is not None:
            raw_endpoints.append(raw_rec)
        if state["unresolved_reason"] is not None:
            unresolved_inputs.append(
                {
                    "api_source": state["api_source"],
                    "endpoint": state["endpoint"],
                    "category": state["endpoint_category"],
                    "state": state["provider_status"],
                    "reason_code": state["unresolved_reason"],
                    "missing_fields": list(state["missing_fields"]),
                    "next_action": _next_action_for_unresolved(
                        state["api_source"], state["endpoint"], state["unresolved_reason"]
                    ),
                }
            )

    all_guests: list[dict[str, Any]] = []
    for idx, entry in enumerate(guest_entries):
        state, guests, raw_rec, suppressed, dropped = _evaluate_guest_endpoint(
            entry, idx, expected_api_source=expected_api
        )
        endpoint_states.append(state)
        suppressed_fields.extend(suppressed)
        dropped_fields.extend(dropped)
        all_guests.extend(guests)
        if raw_rec is not None:
            raw_endpoints.append(raw_rec)
        if state["unresolved_reason"] is not None:
            unresolved_inputs.append(
                {
                    "api_source": state["api_source"],
                    "endpoint": state["endpoint"],
                    "category": "guest_inventory",
                    "state": state["provider_status"],
                    "reason_code": state["unresolved_reason"],
                    "missing_fields": list(state["missing_fields"]),
                    "next_action": _next_action_for_unresolved(
                        state["api_source"], state["endpoint"], state["unresolved_reason"]
                    ),
                }
            )

    # Merge observed host metadata fields and detect host conflicts.
    merged_host: dict[str, Any] = {}
    host_conflicts: list[dict[str, Any]] = []
    observed_host_arches: list[str] = []
    observed_products: list[str] = []

    for st in endpoint_states:
        if st["endpoint_category"] not in ("host_metadata", "cluster_metadata"):
            continue
        obs = st.get("observed_fields", {})
        if not obs:
            continue
        for k, v in obs.items():
            if v is None:
                continue
            if k == "architecture":
                norm_arch = POLICY.normalize_hypervisor_arch(v)["canonical_id"]
                if norm_arch not in observed_host_arches:
                    observed_host_arches.append(norm_arch)
            if k == "hypervisor_product" and v not in observed_products:
                observed_products.append(str(v))
            if k not in merged_host or merged_host[k] is None:
                merged_host[k] = v

    host_hypervisor_id = payload.get("hypervisor_id") or merged_host.get("hypervisor_id")
    if len(observed_products) > 1:
        host_conflicts.append(
            {
                "code": "host_product_conflict",
                "products": observed_products,
            }
        )

    expected_arch_token = os_arch.split("/", 1)[1].replace("-", "_")
    for arch_val in observed_host_arches:
        if arch_val != expected_arch_token:
            host_conflicts.append(
                {
                    "code": "host_architecture_conflict",
                    "expected_arch": expected_arch_token,
                    "observed_arch": arch_val,
                }
            )

    guest_relationships, rel_conflicts, rel_unresolved, cross_tenant_leak = _build_guest_relationships(
        all_guests,
        host_hypervisor_id=host_hypervisor_id,
        tenant_id=tenant_id,
        supported_guest_types=profile_spec["supported_guest_types"],
    )
    if cross_tenant_leak:
        return _rejected_result(
            code="cross_tenant_access_denied",
            path="guest_endpoints",
            detail="Guest record belongs to an unauthorized tenant; failing closed with zero rows leaked",
            raw_sha256=raw_sha256,
        )

    unresolved_inputs.extend(rel_unresolved)

    observed_endpoints = [
        f"{st['api_source']}:{st['endpoint']}"
        for st in endpoint_states
        if st["provider_status"] in ("observed", "observed_empty", "partial")
    ]
    denied_endpoints = [
        f"{st['api_source']}:{st['endpoint']}"
        for st in endpoint_states
        if st["provider_status"] == "denied"
    ]
    unavailable_endpoints = [
        f"{st['api_source']}:{st['endpoint']}"
        for st in endpoint_states
        if st["provider_status"] == "unavailable"
    ]
    unsupported_endpoints = [
        f"{st['api_source']}:{st['endpoint']}"
        for st in endpoint_states
        if st["provider_status"] == "unsupported"
    ]
    malformed_endpoints = [
        f"{st['api_source']}:{st['endpoint']}"
        for st in endpoint_states
        if st["provider_status"] == "malformed"
    ]

    host_arch_final = (
        observed_host_arches[0]
        if len(observed_host_arches) == 1
        else expected_arch_token if not observed_host_arches else "conflicting"
    )
    correlated_host: dict[str, Any] = {
        "entity_role": "hypervisor_host",
        "hypervisor_id": host_hypervisor_id,
        "hypervisor_profile": profile_id,
        "hypervisor_family": profile_spec["hypervisor_family"],
        "platform_matrix_name": "Hypervisors",
        "management_api": expected_api,
        "os_arch": os_arch,
        "host_architecture": host_arch_final,
        "hypervisor_product": merged_host.get("hypervisor_product"),
        "hypervisor_version": merged_host.get("hypervisor_version"),
        "cpu_vendor": merged_host.get("cpu_vendor"),
        "cpu_model": merged_host.get("cpu_model"),
        "cpus": merged_host.get("cpus"),
        "sockets": merged_host.get("sockets"),
        "cores_per_socket": merged_host.get("cores_per_socket"),
        "threads_per_core": merged_host.get("threads_per_core"),
        "memory_mb": merged_host.get("memory_mb"),
        "iommu_enabled": merged_host.get("iommu_enabled"),
        "bios_vendor": merged_host.get("bios_vendor"),
        "bios_version": merged_host.get("bios_version"),
        "system_manufacturer": merged_host.get("system_manufacturer"),
        "system_product": merged_host.get("system_product"),
        "tpm_present": merged_host.get("tpm_present"),
        "tpm_version": merged_host.get("tpm_version"),
        "cluster_name": merged_host.get("cluster_name"),
        "pool_name": merged_host.get("pool_name"),
        "quorum_state": merged_host.get("quorum_state"),
        "privilege_role": priv_role,
        "elevated": False,
        "guest_count": len(guest_relationships),
        "guest_ids": [rel["guest_id"] for rel in guest_relationships],
        "no_implicit_host_guest_collapse": True,
        "observed_endpoints": observed_endpoints,
        "denied_endpoints": denied_endpoints,
        "unavailable_endpoints": unavailable_endpoints,
        "unsupported_endpoints": unsupported_endpoints,
        "malformed_endpoints": malformed_endpoints,
        "host_conflicts": host_conflicts,
    }

    assert_host_guest_separation(correlated_host, []) if rel_conflicts else None

    all_conflicts = host_conflicts + rel_conflicts
    quality_reasons: list[str] = []
    if denied_endpoints:
        quality_reasons.append("api_access_denied")
    if unavailable_endpoints:
        quality_reasons.append("api_endpoint_unavailable")
    if any(st["provider_status"] == "partial" for st in endpoint_states):
        quality_reasons.append("partial_endpoint_fields")
    if any(st["provider_status"] == "observed_empty" for st in endpoint_states):
        quality_reasons.append("empty_guest_list_retained")
    if rel_unresolved:
        quality_reasons.append("unverified_guest_relationship")
    if host_conflicts:
        quality_reasons.append("host_metadata_conflict")
    if rel_conflicts:
        quality_reasons.append("host_guest_relationship_conflict")
    if unsupported_endpoints:
        quality_reasons.append("unsupported_api_surface_refused")
    if malformed_endpoints:
        quality_reasons.append("malformed_api_reply")

    if unsupported_endpoints:
        overall_status = "unsupported"
        quality_state = "unknown"
        counts_as_pass = False
    elif malformed_endpoints:
        overall_status = "malformed"
        quality_state = "unknown"
        counts_as_pass = False
    elif all_conflicts:
        overall_status = "conflicting"
        quality_state = "conflicting"
        counts_as_pass = False
    elif not observed_endpoints:
        overall_status = "unknown"
        quality_state = "unknown"
        counts_as_pass = False
    elif (
        denied_endpoints
        or unavailable_endpoints
        or any(st["provider_status"] == "partial" for st in endpoint_states)
        or rel_unresolved
    ):
        overall_status = "partial"
        quality_state = "partial"
        counts_as_pass = True
    else:
        overall_status = "complete"
        quality_state = "observed"
        counts_as_pass = True

    if not quality_reasons:
        quality_reasons.append("all_approved_endpoints_observed")

    case_id = str(payload.get("case_id") or payload["observation_id"])
    normalized_value = {
        "hypervisor_profile": profile_id,
        "platform_matrix_name": "Hypervisors",
        "os_arch": os_arch,
        "correlated_host": correlated_host,
        "guest_relationships": guest_relationships,
        "endpoint_states": endpoint_states,
        "unresolved_inputs": unresolved_inputs,
        "raw_payload_sha256": raw_sha256,
        "suppressed_fields": sorted(set(suppressed_fields)),
    }
    raw_value = {
        "hypervisor_profile": profile_id,
        "os_arch": os_arch,
        "raw_payload_sha256": raw_sha256,
        "endpoints": raw_endpoints,
        "denied_or_unavailable": [
            {
                "api_source": st["api_source"],
                "endpoint": st["endpoint"],
                "provider_status": st["provider_status"],
                "error_code": st["error_code"],
            }
            for st in endpoint_states
            if st["provider_status"] in ("denied", "unavailable", "unsupported", "malformed")
        ],
    }

    observation = {
        "source_id": str(payload["source_id"]).lower(),
        "source_record_id": f"hypervisor:{case_id}",
        "device_id": str(payload["device_id"]).lower(),
        "observation_id": str(payload["observation_id"]).lower(),
        "observed_at": payload["observed_at"],
        "ingested_at": payload["ingested_at"],
        "schema_version": POLICY.SCHEMA_VERSION,
        "collector_version": POLICY.COLLECTOR_VERSION,
        "raw_value": raw_value,
        "normalized_value": normalized_value,
        "catalog_id": None,
        "match_confidence": None,
        "quality": {
            "state": quality_state,
            "reasons": sorted(set(quality_reasons)),
        },
    }

    hw_denial_reasons: list[str] = []
    if all_conflicts:
        hw_denial_reasons.append("conflict_detected")
    if unsupported_endpoints:
        hw_denial_reasons.append("unsupported_api_surface_refused")
    if malformed_endpoints:
        hw_denial_reasons.append("malformed_api_reply")
    if not correlated_host["cpu_model"] and not correlated_host["hypervisor_product"]:
        hw_denial_reasons.append("missing_host_metadata")

    hw_admissible = len(hw_denial_reasons) == 0
    hardware_catalog = project_hardware_catalog(
        correlated_host,
        admissible=hw_admissible,
        denial_reasons=hw_denial_reasons,
    )
    software_catalog = project_software_catalog(
        correlated_host,
        host_admissible=not bool(all_conflicts or unsupported_endpoints or malformed_endpoints),
    )

    return {
        "contract_id": POLICY.CONTRACT_ID,
        "status": overall_status,
        "counts_as_pass": counts_as_pass,
        "errors": all_conflicts,
        "observation": observation,
        "raw_lineage": {
            "raw_payload_sha256": raw_sha256,
            "suppressed_fields": sorted(set(suppressed_fields)),
            "dropped_fields": sorted(set(dropped_fields)),
            "raw_endpoints": raw_endpoints,
        },
        "endpoint_states": endpoint_states,
        "unresolved_inputs": unresolved_inputs,
        "correlated_host": correlated_host,
        "guest_relationships": guest_relationships,
        "catalog_projection": {
            "hardware_catalog": hardware_catalog,
            "software_catalog": software_catalog,
        },
        "passive_boundary": {
            "passive_only": True,
            "compute_opt_in_granted": False,
            "elevated_attempted": False,
            "privilege_changed": False,
            "zero_vm_control_commands": True,
        },
        "evidence_boundary": {
            "tier": "F0",
            "evidence_grade": "offline-synthetic",
            "actual_environment": "offline",
            "platform_matrix_status": "not-yet-verified",
            "operational_approval_granted": False,
        },
    }


def load_fixture(path: Path | str) -> dict[str, Any]:
    """Load the synthetic hypervisor inventory fixture bundle."""
    return json.loads(Path(path).read_text(encoding="utf-8"))


def render_case_matrix_table(fixture: Mapping[str, Any]) -> str:
    """Render a deterministic Markdown table of all cases in the fixture bundle."""
    lines = [
        "| Case ID | Hypervisor Profile | Expected Status | Quality State | Guest Relationships | Retained Denied/Unavailable |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for case in fixture["cases"]:
        res = correlate_hypervisor_inventory(case)
        qual = res["observation"]["quality"]["state"] if res["observation"] else "rejected"
        denied_unavail = [
            f"{st['api_source']}:{st['endpoint']}={st['provider_status']}"
            for st in res["endpoint_states"]
            if st["provider_status"] in ("denied", "unavailable")
        ]
        du_text = ", ".join(f"`{x}`" for x in denied_unavail) if denied_unavail else "none"
        lines.append(
            f"| `{case['case_id']}` | `{case.get('hypervisor_profile', 'n/a')}` | `{res['status']}` "
            f"| `{qual}` | `{len(res['guest_relationships'])}` | {du_text} |"
        )
    return "\n".join(lines)
