"""Cloud infrastructure inventory collector (Python 3.12+ stdlib only).

Implements ``UAD-E11-WP29-T01`` (#852, parent ``UAD-E11-WP29`` #832):
- Collects and correlates read-only cloud provider metadata (``aws_imds:imds_v2``,
  ``azure_imds:instance_metadata_v2021``, ``gcp_metadata:metadata_v1``) and
  least-privilege read APIs (``aws_sts``, ``aws_ec2``, ``aws_iam``,
  ``azure_arm_compute``, ``azure_arm_auth``, ``gcp_compute``, ``gcp_iam``)
  independently per cloud provider profile without cross-provider parity.
- Validates declared ``account_scope``, ``region_scope`` (including zone-to-region
  consistency and opt-in states), and ``assumed_role`` least-privilege bounds.
- Retains every observed provider alongside explicit ``denied`` and
  ``unavailable`` provider states, ``elevated_attempted=False``, and
  ``unresolved_inputs`` without coercing missing/denied fields to ``0`` or
  ``false``.
- Preserves raw payload lineage (``raw_payload_sha256``), suppresses IPs/MACs/
  hostnames/VPCs/credentials from normalized projections, enforces three-collection
  isolation (``user_data``, ``hardware_catalog``, ``software_catalog``), and
  enforces passive Phase 1 fail-closed rules (ADR 0002).

100% offline: zero network calls, zero subprocesses, zero live cloud API calls.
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

_POLICY_PATH = Path(__file__).resolve().with_name("e11_wp29_cloud_policy.py")


def _load_policy_module() -> Any:
    mod_name = "e11_wp29_cloud_policy"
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
    re.compile(r"AIza[0-9A-Za-z_-]{20,}"),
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
        "expected_tenant_id",
        "observation_id",
        "observed_at",
        "ingested_at",
        "provider_profile",
        "account_scope",
        "region_scope",
        "assumed_role",
        "providers",
        "expected",
    }
)


class CloudInventoryContractError(ValueError):
    """Raised when a cloud infrastructure inventory contract invariant fails."""

    def __init__(self, code: str, message: str) -> None:
        self.code = code
        super().__init__(f"[{code}] {message}")


class CloudCatalogBoundaryError(CloudInventoryContractError):
    """Raised when unit, account, or credential fields attempt catalog admission."""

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


def _scan_forbidden_keys(obj: Any, path: str = "$") -> tuple[list[str], list[str]]:
    """Return ``(passive_violation_paths, secret_paths)`` without echoing secret values."""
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
    field_path_prefix: str,
) -> tuple[dict[str, Any], list[str], list[str], list[str]]:
    """Filter allowed fields, suppress sensitive unit/network fields, track nulls."""
    retained: dict[str, Any] = {}
    suppressed: list[str] = []
    dropped: list[str] = []
    missing: list[str] = []

    for key in sorted(data):
        val = data[key]
        key_str = str(key)
        key_lower = key_str.strip().lower()
        field_path = f"{field_path_prefix}.{key_str}"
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


def _classify_provider_error(reply: Mapping[str, Any]) -> tuple[str, str, str, str]:
    """Map synthetic cloud provider error reply to distinct state & reason.

    Returns ``(provider_status, capability_state, permission_state, reason_code)``.
    """
    kind = str(reply.get("kind", "")).strip().lower()
    http_status = reply.get("http_status")
    error_code = str(reply.get("error_code", "")).strip().lower()

    if (
        kind == "auth_failed"
        or http_status == 401
        or error_code in ("expiredtoken", "invalidclienttokenid", "unauthenticated")
    ):
        return "denied", "unknown", "auth_failed", "authentication_failed"
    if (
        kind == "permission"
        or http_status == 403
        or error_code in ("accessdenied", "unauthorizedoperation", "authorizationfailed", "permission_denied")
    ):
        return "denied", "unknown", "denied", "access_denied"
    if kind == "not_opted_in" or error_code == "optinrequired":
        return "unavailable", "unknown", "not_opted_in", "region_not_opted_in"
    if kind in ("not_found", "unavailable", "service_unavailable", "throttled") or http_status in (
        404,
        429,
        503,
    ):
        return "unavailable", "unknown", "unavailable", "provider_or_metadata_unavailable"
    if kind == "unsupported":
        return "unsupported", "unsupported", "not_applicable", "unsupported_provider_capability"
    return "malformed", "unknown", "unknown", "malformed_provider_error"


def _rejected_result(
    *,
    code: str,
    path: str,
    detail: str,
    raw_sha256: str | None = None,
    status: str = "rejected",
) -> dict[str, Any]:
    return {
        "contract_id": POLICY.CONTRACT_ID,
        "status": status,
        "counts_as_pass": False,
        "errors": [{"code": code, "path": path, "detail": detail}],
        "observation": None,
        "raw_lineage": {
            "raw_payload_sha256": raw_sha256,
            "suppressed_fields": [],
            "dropped_fields": [],
            "raw_providers": [],
        },
        "provider_states": [],
        "region_states": [],
        "unresolved_inputs": [],
        "scope_validation": None,
        "correlated_instances": [],
        "catalog_projection": {
            "hardware_catalog": {
                "target_schema": "hardware_catalog",
                "admissible": False,
                "denial_reasons": [code],
                "entries": [],
            },
            "software_catalog": {
                "target_schema": "software_catalog",
                "admissible": False,
                "denial_reasons": [code],
                "entries": [],
            },
        },
        "passive_boundary": {
            "passive_only": True,
            "compute_opt_in_granted": False,
            "elevated_attempted": False,
            "privilege_changed": False,
            "zero_device_control_commands": True,
            "zero_cloud_mutations": True,
        },
        "evidence_boundary": {
            "tier": "F0",
            "evidence_grade": "offline-synthetic",
            "actual_environment": "offline",
            "platform_matrix_status": "not-yet-verified",
            "operational_approval_granted": False,
        },
    }


def _evaluate_compute_instances(
    *,
    spec: Any,
    reply: Mapping[str, Any],
    provider_path: str,
    provider_profile: str,
) -> tuple[dict[str, Any], list[dict[str, Any]], dict[str, Any] | None, list[str], list[str]]:
    instances = reply.get("instances")
    if not isinstance(instances, list):
        state = {
            "provider": spec.provider,
            "target": spec.target,
            "category": spec.category,
            "least_privilege": spec.least_privilege,
            "provider_status": "malformed",
            "capability_state": "unknown",
            "permission_state": "unknown",
            "error_code": "instances_must_be_list",
            "elevated_attempted": False,
            "observed_fields": {},
            "item_count": 0,
            "missing_fields": [],
            "unresolved_reason": "instances_must_be_list",
        }
        return state, [], None, [], []

    if len(instances) == 0:
        state = {
            "provider": spec.provider,
            "target": spec.target,
            "category": spec.category,
            "least_privilege": spec.least_privilege,
            "provider_status": "observed_empty",
            "capability_state": "observed",
            "permission_state": "permitted",
            "error_code": None,
            "elevated_attempted": False,
            "observed_fields": {},
            "item_count": 0,
            "missing_fields": [],
            "unresolved_reason": None,
        }
        raw_rec = {
            "provider": spec.provider,
            "target": spec.target,
            "category": spec.category,
            "status": "observed_empty",
            "instances": [],
        }
        return state, [], raw_rec, [], []

    parsed: list[dict[str, Any]] = []
    suppressed_all: list[str] = []
    dropped_all: list[str] = []
    missing_all: set[str] = set()
    malformed_item = False

    for idx, raw_inst in enumerate(instances):
        if not isinstance(raw_inst, Mapping):
            malformed_item = True
            continue
        retained, suppressed, dropped, missing = _sanitize_fields(
            raw_inst,
            allowed_fields=POLICY.ALLOWED_INSTANCE_FIELDS,
            suppressed_fields=POLICY.SUPPRESSED_INSTANCE_FIELDS,
            field_path_prefix=f"{provider_path}.instances[{idx}]",
        )
        suppressed_all.extend(suppressed)
        dropped_all.extend(dropped)
        missing_all.update(missing)

        inst_id = retained.get("instance_id") or retained.get("vm_id")
        if not isinstance(inst_id, str) or not inst_id.strip():
            malformed_item = True
            continue

        acct = retained.get("account_id") or retained.get("subscription_id") or retained.get("project_id")
        region = retained.get("region") or retained.get("location")
        zone = retained.get("availability_zone") or retained.get("zone")
        inst_type = (
            retained.get("instance_type")
            or retained.get("vm_size")
            or retained.get("machine_type")
        )
        arch_info = POLICY.normalize_cloud_arch(retained.get("architecture"))

        parsed.append(
            {
                "provider_label": f"{spec.provider}:{spec.target}",
                "provider_profile": provider_profile,
                "instance_id": inst_id.strip(),
                "account_id": str(acct).strip() if acct is not None else None,
                "region": str(region).strip() if region is not None else None,
                "zone": str(zone).strip() if zone is not None else None,
                "instance_type": str(inst_type).strip() if inst_type is not None else None,
                "raw_architecture": retained.get("architecture"),
                "canonical_architecture": arch_info["canonical_id"],
                "architecture_bits": arch_info["bits"],
                "hypervisor": retained.get("hypervisor"),
                "virtualization_type": retained.get("virtualization_type"),
                "image_id": retained.get("image_id"),
                "os_family": retained.get("os_family"),
                "os_name": retained.get("os_name"),
                "os_version": retained.get("os_version"),
                "state": retained.get("state"),
                "raw_retained": retained,
            }
        )

    if malformed_item and not parsed:
        state = {
            "provider": spec.provider,
            "target": spec.target,
            "category": spec.category,
            "least_privilege": spec.least_privilege,
            "provider_status": "malformed",
            "capability_state": "unknown",
            "permission_state": "unknown",
            "error_code": "malformed_instance_item",
            "elevated_attempted": False,
            "observed_fields": {},
            "item_count": 0,
            "missing_fields": sorted(missing_all),
            "unresolved_reason": "malformed_instance_item",
        }
        return state, [], None, suppressed_all, dropped_all

    p_status = "partial" if (missing_all or malformed_item) else "observed"
    state = {
        "provider": spec.provider,
        "target": spec.target,
        "category": spec.category,
        "least_privilege": spec.least_privilege,
        "provider_status": p_status,
        "capability_state": p_status,
        "permission_state": "permitted",
        "error_code": None,
        "elevated_attempted": False,
        "observed_fields": {},
        "item_count": len(parsed),
        "missing_fields": sorted(missing_all),
        "unresolved_reason": "missing_fields" if missing_all else None,
    }
    raw_rec = {
        "provider": spec.provider,
        "target": spec.target,
        "category": spec.category,
        "status": p_status,
        "instances": [item["raw_retained"] for item in parsed],
    }
    return state, parsed, raw_rec, suppressed_all, dropped_all


def _evaluate_provider_entry(
    entry: Any,
    idx: int,
    *,
    provider_profile: str,
) -> tuple[dict[str, Any], list[dict[str, Any]], dict[str, Any] | None, list[str], list[str]]:
    path = f"providers[{idx}]"
    if not isinstance(entry, Mapping):
        state = {
            "provider": "unknown",
            "target": "unknown",
            "category": "unknown",
            "least_privilege": "unknown",
            "provider_status": "malformed",
            "capability_state": "unknown",
            "permission_state": "unknown",
            "error_code": "malformed_provider_entry",
            "elevated_attempted": False,
            "observed_fields": {},
            "item_count": 0,
            "missing_fields": [],
            "unresolved_reason": "malformed_provider_entry",
        }
        return state, [], None, [], []

    provider = str(entry.get("provider", "")).strip()
    target = str(entry.get("target", "")).strip()
    reply = entry.get("reply")
    kind_class, spec = POLICY.classify_provider_target(
        provider, target, provider_profile=provider_profile
    )

    if kind_class != "approved" or spec is None:
        reason = (
            "forbidden_provider"
            if kind_class == "forbidden"
            else "cross_provider_mismatch"
            if kind_class == "cross_provider_mismatch"
            else "unlisted_cloud_provider"
        )
        state = {
            "provider": provider or "unknown",
            "target": target or "unknown",
            "category": "unsupported",
            "least_privilege": "none",
            "provider_status": "unsupported",
            "capability_state": "unsupported",
            "permission_state": "not_applicable",
            "error_code": reason,
            "elevated_attempted": False,
            "observed_fields": {},
            "item_count": 0,
            "missing_fields": [],
            "unresolved_reason": reason,
        }
        return state, [], None, [], []

    if not isinstance(reply, Mapping):
        state = {
            "provider": provider,
            "target": target,
            "category": spec.category,
            "least_privilege": spec.least_privilege,
            "provider_status": "malformed",
            "capability_state": "unknown",
            "permission_state": "unknown",
            "error_code": "malformed_reply",
            "elevated_attempted": False,
            "observed_fields": {},
            "item_count": 0,
            "missing_fields": [],
            "unresolved_reason": "malformed_reply",
        }
        return state, [], None, [], []

    reply_status = reply.get("status")
    if reply_status == "error":
        p_status, cap_state, perm_state, reason = _classify_provider_error(reply)
        state = {
            "provider": provider,
            "target": target,
            "category": spec.category,
            "least_privilege": spec.least_privilege,
            "provider_status": p_status,
            "capability_state": cap_state,
            "permission_state": perm_state,
            "error_code": reason,
            "http_status": reply.get("http_status"),
            "cloud_error_code": reply.get("error_code"),
            "elevated_attempted": False,
            "observed_fields": {},
            "item_count": 0,
            "missing_fields": [],
            "unresolved_reason": reason,
        }
        return state, [], None, [], []

    if reply_status != "ok":
        state = {
            "provider": provider,
            "target": target,
            "category": spec.category,
            "least_privilege": spec.least_privilege,
            "provider_status": "malformed",
            "capability_state": "unknown",
            "permission_state": "unknown",
            "error_code": "invalid_reply_status",
            "elevated_attempted": False,
            "observed_fields": {},
            "item_count": 0,
            "missing_fields": [],
            "unresolved_reason": "invalid_reply_status",
        }
        return state, [], None, [], []

    if spec.category == "compute":
        return _evaluate_compute_instances(
            spec=spec,
            reply=reply,
            provider_path=f"{path}.{provider}.{target}",
            provider_profile=provider_profile,
        )

    data = reply.get("data")
    if not isinstance(data, Mapping):
        state = {
            "provider": provider,
            "target": target,
            "category": spec.category,
            "least_privilege": spec.least_privilege,
            "provider_status": "malformed",
            "capability_state": "unknown",
            "permission_state": "unknown",
            "error_code": "missing_data_object",
            "elevated_attempted": False,
            "observed_fields": {},
            "item_count": 0,
            "missing_fields": [],
            "unresolved_reason": "missing_data_object",
        }
        return state, [], None, [], []

    retained, suppressed, dropped, missing = _sanitize_fields(
        data,
        allowed_fields=spec.allowed_fields,
        suppressed_fields=spec.suppressed_fields,
        field_path_prefix=f"{path}.{provider}.{target}",
    )

    if spec.category == "metadata":
        expected_mode = POLICY.CLOUD_PROVIDER_PROFILES[provider_profile]["required_metadata_mode"]
        if retained.get("metadata_version") == "imds_v1":
            state = {
                "provider": provider,
                "target": target,
                "category": spec.category,
                "least_privilege": spec.least_privilege,
                "provider_status": "unsupported",
                "capability_state": "unsupported",
                "permission_state": "not_applicable",
                "error_code": "insecure_metadata_version",
                "elevated_attempted": False,
                "observed_fields": {},
                "item_count": 0,
                "missing_fields": [],
                "unresolved_reason": "insecure_metadata_version",
            }
            return state, [], None, suppressed, dropped
        if retained.get("metadata_version") is not None and retained.get("metadata_version") != expected_mode:
            state = {
                "provider": provider,
                "target": target,
                "category": spec.category,
                "least_privilege": spec.least_privilege,
                "provider_status": "unsupported",
                "capability_state": "unsupported",
                "permission_state": "not_applicable",
                "error_code": "unexpected_metadata_mode",
                "elevated_attempted": False,
                "observed_fields": {},
                "item_count": 0,
                "missing_fields": [],
                "unresolved_reason": "unexpected_metadata_mode",
            }
            return state, [], None, suppressed, dropped

    p_status = "partial" if missing else "observed"
    state = {
        "provider": provider,
        "target": target,
        "category": spec.category,
        "least_privilege": spec.least_privilege,
        "provider_status": p_status,
        "capability_state": p_status,
        "permission_state": "permitted",
        "error_code": None,
        "elevated_attempted": False,
        "observed_fields": retained,
        "item_count": 1,
        "missing_fields": missing,
        "unresolved_reason": "missing_fields" if missing else None,
    }
    raw_rec = {
        "provider": provider,
        "target": target,
        "category": spec.category,
        "status": p_status,
        "data": retained,
    }
    return state, [], raw_rec, suppressed, dropped


def _correlate_instances(
    *,
    metadata_obs: dict[str, Any] | None,
    compute_items: list[dict[str, Any]],
    provider_profile: str,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Correlate cloud compute instances across metadata and read-only control-plane APIs."""
    items_to_merge: list[dict[str, Any]] = list(compute_items)
    if metadata_obs:
        meta_fields = metadata_obs["observed_fields"]
        inst_id = meta_fields.get("instance_id") or meta_fields.get("vm_id")
        if isinstance(inst_id, str) and inst_id.strip():
            acct = (
                meta_fields.get("account_id")
                or meta_fields.get("subscription_id")
                or meta_fields.get("project_id")
            )
            region = meta_fields.get("region") or meta_fields.get("location")
            zone = meta_fields.get("availability_zone") or meta_fields.get("zone")
            inst_type = (
                meta_fields.get("instance_type")
                or meta_fields.get("vm_size")
                or meta_fields.get("machine_type")
            )
            arch_info = POLICY.normalize_cloud_arch(meta_fields.get("architecture"))
            items_to_merge.append(
                {
                    "provider_label": f"{metadata_obs['provider']}:{metadata_obs['target']}",
                    "provider_profile": provider_profile,
                    "instance_id": inst_id.strip(),
                    "account_id": str(acct).strip() if acct is not None else None,
                    "region": str(region).strip() if region is not None else None,
                    "zone": str(zone).strip() if zone is not None else None,
                    "instance_type": str(inst_type).strip() if inst_type is not None else None,
                    "raw_architecture": meta_fields.get("architecture"),
                    "canonical_architecture": arch_info["canonical_id"],
                    "architecture_bits": arch_info["bits"],
                    "hypervisor": meta_fields.get("hypervisor"),
                    "virtualization_type": meta_fields.get("virtualization_type"),
                    "image_id": meta_fields.get("image_id"),
                    "os_family": meta_fields.get("os_family"),
                    "os_name": meta_fields.get("os_name"),
                    "os_version": meta_fields.get("os_version"),
                    "state": "running",
                }
            )

    grouped: dict[tuple[str, str, str], dict[str, Any]] = {}
    conflicts: list[dict[str, Any]] = []

    for item in items_to_merge:
        key = (
            item["provider_profile"],
            item["instance_id"],
            item["canonical_architecture"],
        )
        existing = grouped.get(key)
        if existing is None:
            grouped[key] = {
                "provider_profile": item["provider_profile"],
                "instance_id": item["instance_id"],
                "account_id": item["account_id"],
                "region": item["region"],
                "zone": item["zone"],
                "instance_type": item["instance_type"],
                "canonical_architecture": item["canonical_architecture"],
                "architecture_bits": item["architecture_bits"],
                "hypervisor": item["hypervisor"],
                "virtualization_type": item["virtualization_type"],
                "image_id": item["image_id"],
                "os_family": item["os_family"],
                "os_name": item["os_name"],
                "os_version": item["os_version"],
                "state": item["state"],
                "observed_providers": [item["provider_label"]],
                "provider_count": 1,
                "metadata_conflict": False,
            }
            continue

        if item["provider_label"] not in existing["observed_providers"]:
            existing["observed_providers"].append(item["provider_label"])
        for attr in ("account_id", "region", "instance_type"):
            prev_val = existing.get(attr)
            new_val = item.get(attr)
            if prev_val is not None and new_val is not None and prev_val != new_val:
                existing["metadata_conflict"] = True
                conflicts.append(
                    {
                        "code": f"instance_{attr}_conflict",
                        "instance_id": existing["instance_id"],
                        "values": [prev_val, new_val],
                        "providers": list(existing["observed_providers"]),
                    }
                )
            elif prev_val is None and new_val is not None:
                existing[attr] = new_val
        for fill_attr in ("zone", "hypervisor", "virtualization_type", "image_id", "os_family", "os_name", "os_version"):
            if existing.get(fill_attr) is None and item.get(fill_attr) is not None:
                existing[fill_attr] = item[fill_attr]
        existing["provider_count"] = len(existing["observed_providers"])

    return list(grouped.values()), conflicts


def _assert_catalog_safe(payload: Mapping[str, Any], target_schema: str) -> None:
    _, secret_hits = _scan_forbidden_keys(payload, target_schema)
    if secret_hits:
        raise CloudCatalogBoundaryError(
            f"Credential material forbidden in {target_schema}: {secret_hits}"
        )
    bad = sorted(k for k in payload if str(k).lower() in POLICY.FORBIDDEN_CATALOG_UNIT_KEYS)
    if bad:
        raise CloudCatalogBoundaryError(
            f"Unit-specific or account-scoped keys {bad} forbidden in {target_schema}"
        )


def project_hardware_catalog(
    correlated_instances: list[Mapping[str, Any]],
    *,
    admissible: bool,
    denial_reasons: list[str] | None = None,
    extra_fields: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Project unit-free, account-free cloud compute hardware specs for ``hardware_catalog``."""
    entries: list[dict[str, Any]] = []
    seen: set[tuple[Any, ...]] = set()
    for inst in correlated_instances:
        arch = inst.get("canonical_architecture", "unknown")
        inst_type = inst.get("instance_type")
        if not inst_type or arch in ("unknown", "unsupported", "opaque"):
            continue
        dedup_key = (
            inst.get("provider_profile"),
            inst_type,
            arch,
            inst.get("hypervisor"),
            inst.get("virtualization_type"),
        )
        if dedup_key in seen:
            continue
        seen.add(dedup_key)
        entry: dict[str, Any] = {
            "target_schema": "hardware_catalog",
            "provider_profile": inst.get("provider_profile"),
            "instance_type": inst_type,
            "architecture": arch,
            "architecture_bits": inst.get("architecture_bits"),
            "hypervisor": inst.get("hypervisor"),
            "virtualization_type": inst.get("virtualization_type"),
            "admissible": admissible and not inst.get("metadata_conflict", False),
        }
        if extra_fields:
            entry.update(extra_fields)
        _assert_catalog_safe(entry, "hardware_catalog")
        if entry["admissible"]:
            entries.append(entry)

    if extra_fields and not entries:
        probe: dict[str, Any] = {"target_schema": "hardware_catalog", **extra_fields}
        _assert_catalog_safe(probe, "hardware_catalog")

    return {
        "target_schema": "hardware_catalog",
        "admissible": admissible and len(entries) > 0,
        "denial_reasons": list(denial_reasons or []),
        "entries": entries,
    }


def project_software_catalog(
    correlated_instances: list[Mapping[str, Any]],
    *,
    admissible: bool,
    denial_reasons: list[str] | None = None,
    extra_fields: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Project unit-free guest OS image/family metadata for ``software_catalog``."""
    entries: list[dict[str, Any]] = []
    seen: set[tuple[Any, ...]] = set()
    for inst in correlated_instances:
        os_name = inst.get("os_name")
        os_version = inst.get("os_version")
        arch = inst.get("canonical_architecture", "unknown")
        if not os_name or not os_version or arch in ("unknown", "unsupported", "opaque"):
            continue
        dedup_key = (inst.get("provider_profile"), inst.get("os_family"), os_name, os_version, arch)
        if dedup_key in seen:
            continue
        seen.add(dedup_key)
        entry: dict[str, Any] = {
            "target_schema": "software_catalog",
            "provider_profile": inst.get("provider_profile"),
            "os_family": inst.get("os_family"),
            "os_name": os_name,
            "os_version": os_version,
            "architecture": arch,
            "admissible": admissible and not inst.get("metadata_conflict", False),
        }
        if extra_fields:
            entry.update(extra_fields)
        _assert_catalog_safe(entry, "software_catalog")
        if entry["admissible"]:
            entries.append(entry)

    if extra_fields and not entries:
        probe: dict[str, Any] = {"target_schema": "software_catalog", **extra_fields}
        _assert_catalog_safe(probe, "software_catalog")

    return {
        "target_schema": "software_catalog",
        "admissible": admissible and len(entries) > 0,
        "denial_reasons": list(denial_reasons or []),
        "entries": entries,
    }


def assert_cross_provider_parity_forbidden(
    source_provider: str,
    target_provider: str,
) -> None:
    """Fail closed if verification from one cloud provider claims parity for another."""
    if source_provider != target_provider:
        raise CloudInventoryContractError(
            "cross_provider_parity_forbidden",
            f"Evidence from {source_provider!r} cannot verify or promote {target_provider!r}",
        )


def _next_action_for_unresolved(provider: str, target: str, reason: str) -> str:
    if reason in ("access_denied", "authentication_failed"):
        return (
            f"Retain {provider}:{target} as denied/unknown under least-privilege IAM role; "
            "do not escalate privileges or assume zero resources."
        )
    if reason in ("provider_or_metadata_unavailable", "region_not_opted_in"):
        return (
            f"Retain {provider}:{target} as unavailable/unknown; verify only inside an "
            "approved isolated cloud sandbox account."
        )
    if reason == "missing_fields":
        return f"Keep missing fields on {provider}:{target} explicit null without inference."
    return f"Review unresolved input {provider}:{target} ({reason}) prior to sandbox verification."


def _validate_scope_and_conflicts(
    *,
    provider_profile: str,
    declared_account_id: str,
    allowed_regions: list[str],
    provider_states: list[dict[str, Any]],
    correlated_instances: list[dict[str, Any]],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Validate account scope, region/zone scope, and region opt-in states."""
    scope_conflicts: list[dict[str, Any]] = []
    region_states: list[dict[str, Any]] = []
    allowed_region_set = set(allowed_regions)

    for st in provider_states:
        obs = st.get("observed_fields", {})
        if st["category"] == "identity" and obs:
            caller_acct = str(obs.get("account_id", "")).strip()
            if caller_acct and caller_acct != declared_account_id:
                scope_conflicts.append(
                    {
                        "code": "account_scope_conflict",
                        "source": f"{st['provider']}:{st['target']}",
                        "declared_account_id": declared_account_id,
                        "observed_account_id": caller_acct,
                    }
                )
        if st["category"] == "metadata" and obs:
            meta_acct = str(
                obs.get("account_id")
                or obs.get("subscription_id")
                or obs.get("project_id")
                or ""
            ).strip()
            if meta_acct and meta_acct != declared_account_id:
                scope_conflicts.append(
                    {
                        "code": "account_scope_conflict",
                        "source": f"{st['provider']}:{st['target']}",
                        "declared_account_id": declared_account_id,
                        "observed_account_id": meta_acct,
                    }
                )
            meta_region = obs.get("region") or obs.get("location")
            meta_zone = obs.get("availability_zone") or obs.get("zone")
            if isinstance(meta_region, str) and meta_region.strip():
                r_str = meta_region.strip()
                if r_str not in allowed_region_set:
                    scope_conflicts.append(
                        {
                            "code": "region_scope_conflict",
                            "source": f"{st['provider']}:{st['target']}",
                            "allowed_regions": allowed_regions,
                            "observed_region": r_str,
                        }
                    )
                derived = POLICY.derive_region_from_zone(provider_profile, meta_zone)
                if derived is not None and derived != r_str:
                    scope_conflicts.append(
                        {
                            "code": "region_zone_conflict",
                            "source": f"{st['provider']}:{st['target']}",
                            "observed_region": r_str,
                            "observed_zone": meta_zone,
                            "zone_derived_region": derived,
                        }
                    )
        if st["category"] == "scope" and obs and isinstance(obs.get("regions"), list):
            for reg_entry in obs["regions"]:
                if not isinstance(reg_entry, Mapping):
                    continue
                r_name = str(reg_entry.get("region_name", "")).strip()
                opt_status = str(reg_entry.get("opt_in_status", "unknown")).strip()
                if r_name:
                    region_states.append(
                        {
                            "region": r_name,
                            "opt_in_status": opt_status,
                            "in_allowed_scope": r_name in allowed_region_set,
                        }
                    )

    for inst in correlated_instances:
        inst_acct = inst.get("account_id")
        if inst_acct is not None and inst_acct != declared_account_id:
            scope_conflicts.append(
                {
                    "code": "account_scope_conflict",
                    "source": "compute_instance",
                    "instance_id": inst["instance_id"],
                    "declared_account_id": declared_account_id,
                    "observed_account_id": inst_acct,
                }
            )
        inst_region = inst.get("region")
        if inst_region is not None and inst_region not in allowed_region_set:
            scope_conflicts.append(
                {
                    "code": "region_scope_conflict",
                    "source": "compute_instance",
                    "instance_id": inst["instance_id"],
                    "allowed_regions": allowed_regions,
                    "observed_region": inst_region,
                }
            )
        derived = POLICY.derive_region_from_zone(provider_profile, inst.get("zone"))
        if derived is not None and inst_region is not None and derived != inst_region:
            scope_conflicts.append(
                {
                    "code": "region_zone_conflict",
                    "source": "compute_instance",
                    "instance_id": inst["instance_id"],
                    "observed_region": inst_region,
                    "observed_zone": inst.get("zone"),
                    "zone_derived_region": derived,
                }
            )

    return scope_conflicts, region_states


def collect_cloud_infrastructure_inventory(payload: Any) -> dict[str, Any]:
    """Evaluate a recorded cloud infrastructure inventory snapshot offline.

    Validates account scope, region/zone scope, assumed roles, least-privilege
    provider capabilities, explicit denied/unavailable states, three-collection
    separation, and passive Phase 1 boundaries.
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
            detail="Passive discovery forbids compute, provisioning, or escalation actions",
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

    for uuid_field in ("source_id", "device_id", "observation_id"):
        if not _is_valid_uuid(payload.get(uuid_field)):
            return _rejected_result(
                code="invalid_uuid",
                path=uuid_field,
                detail=f"{uuid_field} must be a valid lowercase UUID",
                raw_sha256=raw_sha256,
            )

    tenant_id = str(payload.get("tenant_id", "")).strip()
    expected_tenant_id = payload.get("expected_tenant_id")
    if not tenant_id:
        return _rejected_result(
            code="missing_tenant_id",
            path="tenant_id",
            detail="tenant_id is required for user_data isolation",
            raw_sha256=raw_sha256,
        )
    if expected_tenant_id is not None and str(expected_tenant_id).strip() != tenant_id:
        return _rejected_result(
            code="cross_tenant_violation",
            path="tenant_id",
            detail="Cross-tenant observation rejected fail-closed",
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

    provider_profile = str(payload.get("provider_profile", "")).strip().lower()
    if provider_profile not in POLICY.CLOUD_PROVIDER_PROFILES:
        return _rejected_result(
            code="unsupported_cloud_provider",
            path="provider_profile",
            detail=f"Unsupported cloud provider profile {provider_profile!r}",
            raw_sha256=raw_sha256,
            status="unsupported",
        )

    acct_scope = payload.get("account_scope")
    region_scope = payload.get("region_scope")
    if not isinstance(acct_scope, Mapping) or not isinstance(region_scope, Mapping):
        return _rejected_result(
            code="malformed_scope",
            path="account_scope",
            detail="account_scope and region_scope must be objects",
            raw_sha256=raw_sha256,
        )

    declared_account_id = str(acct_scope.get("account_id", "")).strip()
    if not POLICY.validate_account_id_for_provider(provider_profile, declared_account_id):
        return _rejected_result(
            code="invalid_account_scope",
            path="account_scope.account_id",
            detail=f"Invalid {provider_profile} account identifier",
            raw_sha256=raw_sha256,
        )

    allowed_regions = region_scope.get("allowed_regions")
    if (
        not isinstance(allowed_regions, list)
        or not allowed_regions
        or not all(POLICY.validate_region_for_provider(provider_profile, r) for r in allowed_regions)
    ):
        return _rejected_result(
            code="invalid_region_scope",
            path="region_scope.allowed_regions",
            detail=f"allowed_regions must be a non-empty list of valid {provider_profile} regions",
            raw_sha256=raw_sha256,
        )
    allowed_regions_clean = [str(r).strip() for r in allowed_regions]

    role_status, role_err = POLICY.validate_assumed_role(
        payload.get("assumed_role"),
        provider_profile=provider_profile,
        declared_account_id=declared_account_id,
    )
    if role_status == "overprivileged_rejected" and role_err is not None:
        return _rejected_result(
            code=role_err["code"],
            path=role_err["path"],
            detail=role_err["detail"],
            raw_sha256=raw_sha256,
        )
    if role_status == "malformed" and role_err is not None:
        return _rejected_result(
            code=role_err["code"],
            path=role_err["path"],
            detail=role_err["detail"],
            raw_sha256=raw_sha256,
            status="malformed",
        )

    providers_raw = payload.get("providers")
    if not isinstance(providers_raw, list):
        return _rejected_result(
            code="malformed_providers",
            path="providers",
            detail="providers must be a list",
            raw_sha256=raw_sha256,
        )

    provider_states: list[dict[str, Any]] = []
    raw_providers: list[dict[str, Any]] = []
    suppressed_fields: list[str] = []
    dropped_fields: list[str] = []
    unresolved_inputs: list[dict[str, Any]] = []
    compute_items: list[dict[str, Any]] = []
    metadata_obs: dict[str, Any] | None = None

    for idx, entry in enumerate(providers_raw):
        state, items, raw_rec, suppressed, dropped = _evaluate_provider_entry(
            entry, idx, provider_profile=provider_profile
        )
        provider_states.append(state)
        suppressed_fields.extend(suppressed)
        dropped_fields.extend(dropped)
        compute_items.extend(items)
        if state["category"] == "metadata" and state["provider_status"] in ("observed", "partial"):
            metadata_obs = state
        if raw_rec is not None:
            raw_providers.append(raw_rec)
        if state["unresolved_reason"] is not None:
            unresolved_inputs.append(
                {
                    "provider": state["provider"],
                    "target": state["target"],
                    "category": state["category"],
                    "state": state["provider_status"],
                    "reason_code": state["unresolved_reason"],
                    "missing_fields": list(state["missing_fields"]),
                    "next_action": _next_action_for_unresolved(
                        state["provider"], state["target"], state["unresolved_reason"]
                    ),
                }
            )

    if role_status in ("denied", "expired", "unknown"):
        unresolved_inputs.append(
            {
                "provider": "assumed_role",
                "target": str((payload.get("assumed_role") or {}).get("role_name", "unknown")),
                "category": "identity",
                "state": role_status,
                "reason_code": f"assumed_role_{role_status}",
                "missing_fields": [],
                "next_action": (
                    "Retain assumed_role as denied/expired/unknown; do not escalate or chain roles."
                ),
            }
        )

    correlated_instances, inst_conflicts = _correlate_instances(
        metadata_obs=metadata_obs,
        compute_items=compute_items,
        provider_profile=provider_profile,
    )

    scope_conflicts, region_states = _validate_scope_and_conflicts(
        provider_profile=provider_profile,
        declared_account_id=declared_account_id,
        allowed_regions=allowed_regions_clean,
        provider_states=provider_states,
        correlated_instances=correlated_instances,
    )

    for r_state in region_states:
        if r_state["in_allowed_scope"] and r_state["opt_in_status"] == "not-opted-in":
            unresolved_inputs.append(
                {
                    "provider": "region_scope",
                    "target": r_state["region"],
                    "category": "scope",
                    "state": "unavailable",
                    "reason_code": "region_not_opted_in",
                    "missing_fields": [],
                    "next_action": f"Region {r_state['region']} is not opted-in; retain as unavailable.",
                }
            )

    all_conflicts = list(inst_conflicts) + list(scope_conflicts)
    if role_status == "account_mismatch" and role_err is not None:
        all_conflicts.append(role_err)

    observed_providers = [
        f"{st['provider']}:{st['target']}"
        for st in provider_states
        if st["provider_status"] in ("observed", "observed_empty", "partial")
    ]
    denied_providers = [
        f"{st['provider']}:{st['target']}"
        for st in provider_states
        if st["provider_status"] == "denied"
    ]
    unavailable_providers = [
        f"{st['provider']}:{st['target']}"
        for st in provider_states
        if st["provider_status"] == "unavailable"
    ]
    unsupported_providers = [
        f"{st['provider']}:{st['target']}"
        for st in provider_states
        if st["provider_status"] == "unsupported"
    ]
    malformed_providers = [
        f"{st['provider']}:{st['target']}"
        for st in provider_states
        if st["provider_status"] == "malformed"
    ]

    quality_reasons: list[str] = []
    if denied_providers:
        quality_reasons.append("provider_access_denied")
    if unavailable_providers:
        quality_reasons.append("provider_unavailable")
    if any(st["provider_status"] == "partial" for st in provider_states):
        quality_reasons.append("partial_provider_fields")
    if any(st["provider_status"] == "observed_empty" for st in provider_states):
        quality_reasons.append("empty_compute_list_retained")
    if role_status in ("denied", "expired", "unknown"):
        quality_reasons.append(f"assumed_role_{role_status}")
    if all_conflicts:
        quality_reasons.extend(sorted({c["code"] for c in all_conflicts}))
    if unsupported_providers:
        quality_reasons.append("unsupported_provider_refused")
    if malformed_providers:
        quality_reasons.append("malformed_provider_reply")

    if unsupported_providers:
        overall_status = "unsupported"
        quality_state = "unknown"
        counts_as_pass = False
    elif malformed_providers:
        overall_status = "malformed"
        quality_state = "unknown"
        counts_as_pass = False
    elif all_conflicts:
        overall_status = "conflicting"
        quality_state = "conflicting"
        counts_as_pass = False
    elif not observed_providers:
        overall_status = "unknown"
        quality_state = "unknown"
        counts_as_pass = False
    elif (
        denied_providers
        or unavailable_providers
        or role_status in ("denied", "expired", "unknown")
        or any(st["provider_status"] == "partial" for st in provider_states)
    ):
        overall_status = "partial"
        quality_state = "partial"
        counts_as_pass = True
    else:
        overall_status = "complete"
        quality_state = "observed"
        counts_as_pass = True

    if not quality_reasons:
        quality_reasons.append("all_approved_cloud_providers_observed")

    profile_meta = POLICY.CLOUD_PROVIDER_PROFILES[provider_profile]
    scope_validation = {
        "provider_profile": provider_profile,
        "account_scope": {
            "declared_account_id": declared_account_id,
            "scope_mode": str(acct_scope.get("scope_mode", "single_account")),
            "validated": not any(c["code"] in ("account_scope_conflict", "assumed_role_account_mismatch") for c in all_conflicts),
        },
        "region_scope": {
            "allowed_regions": allowed_regions_clean,
            "multi_region_authorized": bool(region_scope.get("multi_region_authorized", False)),
            "validated": not any(c["code"] in ("region_scope_conflict", "region_zone_conflict") for c in all_conflicts),
        },
        "assumed_role": {
            "role_name": (payload.get("assumed_role") or {}).get("role_name"),
            "read_only_scoped": bool((payload.get("assumed_role") or {}).get("read_only_scoped", False)),
            "status": role_status,
            "escalation_attempted": False,
        },
        "conflicts": all_conflicts,
    }

    case_id = str(payload.get("case_id") or payload["observation_id"])
    normalized_value = {
        "provider_profile": provider_profile,
        "platform_matrix_name": profile_meta["matrix_platform"],
        "os_arch": profile_meta["os_arch"],
        "scope_validation": scope_validation,
        "correlated_instances": correlated_instances,
        "provider_states": provider_states,
        "region_states": region_states,
        "unresolved_inputs": unresolved_inputs,
        "observed_providers": observed_providers,
        "denied_providers": denied_providers,
        "unavailable_providers": unavailable_providers,
        "unsupported_providers": unsupported_providers,
        "raw_payload_sha256": raw_sha256,
        "suppressed_fields": sorted(set(suppressed_fields)),
    }
    raw_value = {
        "provider_profile": provider_profile,
        "raw_payload_sha256": raw_sha256,
        "providers": raw_providers,
        "denied_or_unavailable": [
            {
                "provider": st["provider"],
                "target": st["target"],
                "provider_status": st["provider_status"],
                "error_code": st["error_code"],
            }
            for st in provider_states
            if st["provider_status"] in ("denied", "unavailable", "unsupported", "malformed")
        ],
    }

    observation = {
        "source_id": str(payload["source_id"]).lower(),
        "source_record_id": f"cloud-infrastructure:{case_id}",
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

    catalog_denials: list[str] = []
    if all_conflicts:
        catalog_denials.extend(sorted({c["code"] for c in all_conflicts}))
    if unsupported_providers:
        catalog_denials.append("unsupported_provider_refused")
    if malformed_providers:
        catalog_denials.append("malformed_provider_reply")
    if not observed_providers:
        catalog_denials.append("no_observed_providers")

    catalog_admissible = len(catalog_denials) == 0
    hardware_catalog = project_hardware_catalog(
        correlated_instances,
        admissible=catalog_admissible,
        denial_reasons=catalog_denials,
    )
    software_catalog = project_software_catalog(
        correlated_instances,
        admissible=catalog_admissible,
        denial_reasons=catalog_denials,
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
            "raw_providers": raw_providers,
        },
        "provider_states": provider_states,
        "region_states": region_states,
        "unresolved_inputs": unresolved_inputs,
        "scope_validation": scope_validation,
        "observed_providers": observed_providers,
        "denied_providers": denied_providers,
        "unavailable_providers": unavailable_providers,
        "unsupported_providers": unsupported_providers,
        "correlated_instances": correlated_instances,
        "catalog_projection": {
            "hardware_catalog": hardware_catalog,
            "software_catalog": software_catalog,
        },
        "passive_boundary": {
            "passive_only": True,
            "compute_opt_in_granted": False,
            "elevated_attempted": False,
            "privilege_changed": False,
            "zero_device_control_commands": True,
            "zero_cloud_mutations": True,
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
    """Load the synthetic cloud infrastructure fixture bundle."""
    return json.loads(Path(path).read_text(encoding="utf-8"))


def render_case_matrix_table(fixture: Mapping[str, Any]) -> str:
    """Render a deterministic Markdown table of all cases in the fixture bundle."""
    lines = [
        "| Case ID | Cloud Profile | Expected Status | Quality State | Correlated Instances | Retained Denied/Unavailable |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for case in fixture["cases"]:
        res = collect_cloud_infrastructure_inventory(case)
        qual = res["observation"]["quality"]["state"] if res["observation"] else "rejected"
        denied_unavail = [
            f"{st['provider']}:{st['target']}={st['provider_status']}"
            for st in res["provider_states"]
            if st["provider_status"] in ("denied", "unavailable")
        ]
        du_text = ", ".join(f"`{x}`" for x in denied_unavail) if denied_unavail else "none"
        lines.append(
            f"| `{case['case_id']}` | `{case.get('provider_profile', 'n/a')}` | `{res['status']}` "
            f"| `{qual}` | `{len(res['correlated_instances'])}` | {du_text} |"
        )
    return "\n".join(lines)
