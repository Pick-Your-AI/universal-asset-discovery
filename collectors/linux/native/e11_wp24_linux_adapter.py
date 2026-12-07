"""Permission-aware Linux native inventory adapter (Python 3.12+ stdlib only).

Implements ``UAD-E11-WP24-T01`` (#847, parent ``UAD-E11-WP24`` #827):
- Correlates approved read-only Linux cpuinfo/sysfs/os-release/uname/cgroup
  system-information providers (``proc_cpuinfo``, ``sysfs_dmi``,
  ``sysfs_device_tree``, ``sysfs_cpu_topology``, ``os_release``,
  ``uname_kernel``, ``proc_cgroup``) and package providers (``dpkg_status``,
  ``rpm_sqlite``, ``apk_installed``, ``user_local_packages``) independently for
  ``Linux x86-64`` and ``Linux ARM64``.
- Supports rootless native hosts and namespace-isolated containers without ever
  inflating container/namespace scope to ``host_wide``.
- Retains every observed provider alongside explicit ``denied``
  (``EACCES`` / ``EPERM``) and ``unavailable`` (``ENOENT`` / ``ENODEV``)
  states, ``elevated_attempted=False``, explicit ``missing_fields`` (never
  coercing ``null`` to ``false`` or ``0``), and ``unresolved_inputs``.
- Preserves raw payload lineage (``raw_payload_sha256`` and sanitized raw
  provider records), suppresses unit serials/UUIDs/hostnames/container IDs/MACs
  from normalized values and shared catalogs, emits ``schemas/observations/v1.json``
  envelopes in ``user_data``, and enforces passive Phase 1 fail-closed boundaries
  (ADR 0002).

100% offline: zero network calls, zero subprocesses, zero live host queries.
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
import unicodedata
import uuid

_POLICY_PATH = Path(__file__).resolve().with_name("e11_wp24_linux_policy.py")


def _load_policy_module() -> Any:
    mod_name = "e11_wp24_linux_policy"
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
        "observation_id",
        "observed_at",
        "ingested_at",
        "platform_system",
        "platform_machine",
        "host_profile",
        "privilege_mode",
        "elevated",
        "runtime_environment",
        "namespace_isolated",
        "claim_host_wide",
        "system_providers",
        "package_providers",
        "expected",
    }
)


class LinuxNativeContractError(ValueError):
    """Raised when a Linux native inventory contract invariant fails."""

    def __init__(self, code: str, message: str) -> None:
        self.code = code
        super().__init__(f"[{code}] {message}")


class LinuxCatalogBoundaryError(LinuxNativeContractError):
    """Raised when unit-specific or credential fields attempt catalog admission."""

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


def _unicode_form(text: str) -> str:
    if text.isascii():
        return "ascii"
    if unicodedata.is_normalized("NFC", text):
        return "NFC"
    if unicodedata.is_normalized("NFD", text):
        return "NFD"
    return "mixed"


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


def _sanitize_provider_data(
    data: Mapping[str, Any],
    *,
    allowed_fields: frozenset[str],
    suppressed_fields: frozenset[str],
    provider_path: str,
) -> tuple[dict[str, Any], list[str], list[str], list[str]]:
    """Filter allowed fields, suppress unit identifiers, and track missing fields."""
    retained: dict[str, Any] = {}
    suppressed: list[str] = []
    dropped: list[str] = []
    missing: list[str] = []

    for key in sorted(data):
        val = data[key]
        key_str = str(key)
        key_lower = key_str.strip().lower()
        field_path = f"{provider_path}.{key_str}"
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
    """Map synthetic Linux provider error reply to distinct state & reason.

    Returns ``(provider_status, capability_state, permission_state, reason_code)``.
    """
    kind = str(reply.get("kind", "")).strip().lower()
    errno_val = reply.get("errno")

    if kind == "permission" or errno_val in (1, 13):
        return "denied", "unknown", "denied", "permission_denied"
    if kind == "not_found" or errno_val == 2:
        return "unavailable", "unknown", "not_applicable", "path_or_source_absent"
    if kind == "unavailable" or errno_val in (6, 19, 111):
        return "unavailable", "unknown", "unavailable", "source_unavailable"
    if kind == "unsupported" or errno_val == 95:
        return "unsupported", "unsupported", "not_applicable", "unsupported_provider_capability"
    return "malformed", "unknown", "unknown", "malformed_provider_error"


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
            "raw_providers": [],
        },
        "provider_states": [],
        "unresolved_inputs": [],
        "correlated_system": None,
        "correlated_packages": [],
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
            "zero_device_control_commands": True,
        },
        "evidence_boundary": {
            "tier": "F0",
            "evidence_grade": "offline-synthetic",
            "actual_environment": "offline",
            "platform_matrix_status": "not-yet-verified",
            "operational_approval_granted": False,
        },
    }


def _evaluate_system_provider(
    entry: Any,
    idx: int,
) -> tuple[dict[str, Any], dict[str, Any] | None, list[str], list[str]]:
    path = f"system_providers[{idx}]"
    if not isinstance(entry, Mapping):
        state = {
            "provider": "unknown",
            "target": "unknown",
            "provider_category": "system_info",
            "provider_status": "malformed",
            "capability_state": "unknown",
            "permission_state": "unknown",
            "error_code": "malformed_provider_entry",
            "elevated_attempted": False,
            "observed_fields": {},
            "missing_fields": [],
            "unresolved_reason": "malformed_provider_entry",
        }
        return state, None, [], []

    provider = str(entry.get("provider", "")).strip()
    target = str(entry.get("target", "")).strip()
    reply = entry.get("reply")
    kind_class, spec = POLICY.classify_provider_target(provider, target)

    if kind_class != "approved" or spec is None or spec.category != "system_info":
        reason = "forbidden_provider" if kind_class == "forbidden" else "unlisted_system_provider"
        state = {
            "provider": provider or "unknown",
            "target": target or "unknown",
            "provider_category": "system_info",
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
            "provider": provider,
            "target": target,
            "provider_category": "system_info",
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
        p_status, cap_state, perm_state, reason = _classify_provider_error(reply)
        state = {
            "provider": provider,
            "target": target,
            "provider_category": "system_info",
            "provider_status": p_status,
            "capability_state": cap_state,
            "permission_state": perm_state,
            "error_code": reason,
            "errno": reply.get("errno"),
            "elevated_attempted": False,
            "observed_fields": {},
            "missing_fields": [],
            "unresolved_reason": reason,
        }
        return state, None, [], []

    if reply_status != "ok":
        state = {
            "provider": provider,
            "target": target,
            "provider_category": "system_info",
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
            "provider": provider,
            "target": target,
            "provider_category": "system_info",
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

    retained, suppressed, dropped, missing = _sanitize_provider_data(
        data,
        allowed_fields=spec.allowed_fields,
        suppressed_fields=spec.suppressed_fields,
        provider_path=f"{path}.{provider}.{target}",
    )
    p_status = "partial" if missing else "observed"
    cap_state = "partial" if missing else "observed"
    state = {
        "provider": provider,
        "target": target,
        "provider_category": "system_info",
        "provider_status": p_status,
        "capability_state": cap_state,
        "permission_state": "permitted",
        "error_code": None,
        "elevated_attempted": False,
        "observed_fields": retained,
        "missing_fields": missing,
        "unresolved_reason": "missing_fields" if missing else None,
    }
    raw_rec = {
        "provider": provider,
        "target": target,
        "category": "system_info",
        "status": p_status,
        "data": retained,
    }
    return state, raw_rec, suppressed, dropped


def _evaluate_package_provider(
    entry: Any,
    idx: int,
    *,
    host_profile_id: str | None,
) -> tuple[dict[str, Any], list[dict[str, Any]], dict[str, Any] | None, list[str], list[str]]:
    path = f"package_providers[{idx}]"
    if not isinstance(entry, Mapping):
        state = {
            "provider": "unknown",
            "target": "unknown",
            "provider_category": "package",
            "provider_status": "malformed",
            "capability_state": "unknown",
            "permission_state": "unknown",
            "error_code": "malformed_provider_entry",
            "elevated_attempted": False,
            "item_count": 0,
            "missing_fields": [],
            "unresolved_reason": "malformed_provider_entry",
        }
        return state, [], None, [], []

    provider = str(entry.get("provider", "")).strip()
    target = str(entry.get("target", "")).strip()
    reply = entry.get("reply")
    kind_class, spec = POLICY.classify_provider_target(provider, target)

    if kind_class != "approved" or spec is None or spec.category != "package":
        reason = "forbidden_provider" if kind_class == "forbidden" else "unlisted_package_provider"
        state = {
            "provider": provider or "unknown",
            "target": target or "unknown",
            "provider_category": "package",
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
            "provider": provider,
            "target": target,
            "provider_category": "package",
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
        p_status, cap_state, perm_state, reason = _classify_provider_error(reply)
        state = {
            "provider": provider,
            "target": target,
            "provider_category": "package",
            "provider_status": p_status,
            "capability_state": cap_state,
            "permission_state": perm_state,
            "error_code": reason,
            "errno": reply.get("errno"),
            "elevated_attempted": False,
            "item_count": 0,
            "missing_fields": [],
            "unresolved_reason": reason,
        }
        return state, [], None, [], []

    if reply_status != "ok":
        state = {
            "provider": provider,
            "target": target,
            "provider_category": "package",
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

    packages = reply.get("packages")
    if not isinstance(packages, list):
        state = {
            "provider": provider,
            "target": target,
            "provider_category": "package",
            "provider_status": "malformed",
            "capability_state": "unknown",
            "permission_state": "unknown",
            "error_code": "packages_must_be_list",
            "elevated_attempted": False,
            "item_count": 0,
            "missing_fields": [],
            "unresolved_reason": "packages_must_be_list",
        }
        return state, [], None, [], []

    if len(packages) == 0:
        state = {
            "provider": provider,
            "target": target,
            "provider_category": "package",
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
            "provider": provider,
            "target": target,
            "category": "package",
            "status": "observed_empty",
            "packages": [],
        }
        return state, [], raw_rec, [], []

    parsed_items: list[dict[str, Any]] = []
    suppressed_all: list[str] = []
    dropped_all: list[str] = []
    missing_all: set[str] = set()
    malformed_item = False

    for pkg_idx, raw_pkg in enumerate(packages):
        if not isinstance(raw_pkg, Mapping):
            malformed_item = True
            continue
        retained, suppressed, dropped, missing = _sanitize_provider_data(
            raw_pkg,
            allowed_fields=spec.allowed_fields,
            suppressed_fields=spec.suppressed_fields,
            provider_path=f"{path}.{provider}.{target}[{pkg_idx}]",
        )
        suppressed_all.extend(suppressed)
        dropped_all.extend(dropped)
        missing_all.update(missing)

        pkg_id = retained.get("package_id")
        display_name = retained.get("display_name")
        if not pkg_id and not display_name:
            malformed_item = True
            continue

        arch_info = POLICY.normalize_linux_arch(
            retained.get("architecture"),
            host_profile_id=host_profile_id,
        )
        install_path = retained.get("install_path")
        if install_path is not None and not isinstance(install_path, str):
            malformed_item = True
            continue

        publisher = (
            retained.get("publisher")
            or retained.get("maintainer")
            or retained.get("vendor")
        )
        default_scope = "user" if provider == "user_local_packages" else "system"
        scope = str(retained.get("scope") or default_scope)
        parsed_items.append(
            {
                "provider": provider,
                "target": target,
                "provider_label": f"{provider}:{target}",
                "package_id": str(pkg_id or display_name),
                "display_name": str(display_name or pkg_id),
                "publisher": publisher,
                "version": retained.get("version"),
                "raw_architecture": retained.get("architecture"),
                "canonical_architecture": arch_info["canonical_id"],
                "architecture_bits": arch_info["bits"],
                "abi_mode": arch_info["abi_mode"],
                "install_path_exact": install_path,
                "install_path_unicode_form": (
                    _unicode_form(install_path) if install_path is not None else "absent"
                ),
                "scope": scope,
                "package_store": target,
                "source_channel": retained.get("source_channel"),
                "raw_retained": retained,
            }
        )

    if malformed_item and not parsed_items:
        state = {
            "provider": provider,
            "target": target,
            "provider_category": "package",
            "provider_status": "malformed",
            "capability_state": "unknown",
            "permission_state": "unknown",
            "error_code": "malformed_package_item",
            "elevated_attempted": False,
            "item_count": 0,
            "missing_fields": sorted(missing_all),
            "unresolved_reason": "malformed_package_item",
        }
        return state, [], None, suppressed_all, dropped_all

    p_status = "partial" if (missing_all or malformed_item) else "observed"
    state = {
        "provider": provider,
        "target": target,
        "provider_category": "package",
        "provider_status": p_status,
        "capability_state": p_status,
        "permission_state": "permitted",
        "error_code": None,
        "elevated_attempted": False,
        "item_count": len(parsed_items),
        "missing_fields": sorted(missing_all),
        "unresolved_reason": "missing_fields" if missing_all else None,
    }
    raw_rec = {
        "provider": provider,
        "target": target,
        "category": "package",
        "status": p_status,
        "packages": [item["raw_retained"] for item in parsed_items],
    }
    return state, parsed_items, raw_rec, suppressed_all, dropped_all


def _correlate_packages(
    items: list[dict[str, Any]],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Correlate Linux package observations without lossy collapsing.

    Installations with identical ``(package_id_norm, scope, canonical_architecture,
    abi_mode, install_path_exact)`` correlate across providers. Distinct
    architectures, ABIs (native vs compat vs QEMU-emulated), scopes (system vs
    user), or case/Unicode install paths stay separate. Version mismatches across
    providers for the same installation slot are flagged as
    ``version_conflict: True``.
    """
    grouped: dict[tuple[str, str, str, str, str], dict[str, Any]] = {}
    conflicts: list[dict[str, Any]] = []

    for item in items:
        pkg_norm = item["package_id"].strip().casefold()
        path_exact = item["install_path_exact"] if item["install_path_exact"] is not None else "<no-path>"
        corr_tuple = (
            pkg_norm,
            item["scope"],
            item["canonical_architecture"],
            item["abi_mode"],
            path_exact,
        )
        corr_key = hashlib.sha256("\x1f".join(corr_tuple).encode("utf-8")).hexdigest()

        existing = grouped.get(corr_tuple)
        if existing is None:
            grouped[corr_tuple] = {
                "correlation_key": corr_key,
                "package_id": item["package_id"],
                "display_name": item["display_name"],
                "publisher": item["publisher"],
                "version": item["version"],
                "versions_observed": [item["version"]] if item["version"] is not None else [],
                "raw_architectures": (
                    [item["raw_architecture"]] if item["raw_architecture"] is not None else []
                ),
                "canonical_architecture": item["canonical_architecture"],
                "architecture_bits": item["architecture_bits"],
                "abi_mode": item["abi_mode"],
                "scope": item["scope"],
                "package_stores": [item["package_store"]],
                "install_path_exact": item["install_path_exact"],
                "install_path_unicode_form": item["install_path_unicode_form"],
                "observed_providers": [item["provider_label"]],
                "provider_count": 1,
                "version_conflict": False,
            }
        else:
            if item["provider_label"] not in existing["observed_providers"]:
                existing["observed_providers"].append(item["provider_label"])
            if item["package_store"] not in existing["package_stores"]:
                existing["package_stores"].append(item["package_store"])
            if (
                item["raw_architecture"] is not None
                and item["raw_architecture"] not in existing["raw_architectures"]
            ):
                existing["raw_architectures"].append(item["raw_architecture"])
            if item["version"] is not None and item["version"] not in existing["versions_observed"]:
                existing["versions_observed"].append(item["version"])
            if len(existing["versions_observed"]) > 1:
                existing["version_conflict"] = True
                conflicts.append(
                    {
                        "code": "package_version_conflict",
                        "package_id": existing["package_id"],
                        "versions": list(existing["versions_observed"]),
                        "providers": list(existing["observed_providers"]),
                    }
                )
            if existing["publisher"] is None and item["publisher"] is not None:
                existing["publisher"] = item["publisher"]
            existing["provider_count"] = len(existing["observed_providers"])

    return list(grouped.values()), conflicts


def _assert_catalog_safe(payload: Mapping[str, Any], target_schema: str) -> None:
    _, secret_hits = _scan_forbidden_keys(payload, target_schema)
    if secret_hits:
        raise LinuxCatalogBoundaryError(
            f"Credential material forbidden in {target_schema}: {secret_hits}"
        )
    bad = sorted(k for k in payload if str(k).lower() in POLICY.FORBIDDEN_CATALOG_UNIT_KEYS)
    if bad:
        raise LinuxCatalogBoundaryError(
            f"Unit-specific keys {bad} forbidden in {target_schema}"
        )


def project_hardware_catalog(
    correlated_system: Mapping[str, Any],
    *,
    admissible: bool,
    denial_reasons: list[str] | None = None,
    extra_fields: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Project unit-free hardware metadata for ``hardware_catalog``."""
    entry: dict[str, Any] = {
        "target_schema": "hardware_catalog",
        "admissible": admissible,
        "denial_reasons": list(denial_reasons or []),
        "platform_matrix_name": correlated_system.get("platform_matrix_name"),
        "os_arch": correlated_system.get("os_arch"),
        "host_architecture": correlated_system.get("host_architecture"),
        "cpu_vendor_id": correlated_system.get("cpu_vendor_id"),
        "cpu_model": correlated_system.get("cpu_model"),
        "cpu_implementer": correlated_system.get("cpu_implementer"),
        "cpu_part": correlated_system.get("cpu_part"),
        "physical_cores": correlated_system.get("physical_cores"),
        "logical_processors": correlated_system.get("logical_processors"),
        "system_vendor": correlated_system.get("system_vendor"),
        "system_model": correlated_system.get("system_model"),
        "dt_model": correlated_system.get("dt_model"),
    }
    if extra_fields:
        entry.update(extra_fields)
    _assert_catalog_safe(entry, "hardware_catalog")
    return entry


def project_software_catalog(
    correlated_packages: list[Mapping[str, Any]],
    *,
    host_admissible: bool,
    extra_fields: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Project unit-free package metadata for ``software_catalog``."""
    entries: list[dict[str, Any]] = []
    rejected_entries: list[dict[str, Any]] = []

    for pkg in correlated_packages:
        arch = pkg.get("canonical_architecture", "unknown")
        is_admissible = (
            host_admissible
            and arch not in ("unsupported", "opaque", "unknown")
            and not pkg.get("version_conflict", False)
            and pkg.get("version") is not None
        )
        reasons: list[str] = []
        if not host_admissible:
            reasons.append("host_system_not_admissible")
        if arch in ("unsupported", "opaque", "unknown"):
            reasons.append(f"architecture_{arch}")
        if pkg.get("version_conflict", False):
            reasons.append("package_version_conflict")
        if pkg.get("version") is None:
            reasons.append("missing_version")

        entry: dict[str, Any] = {
            "target_schema": "software_catalog",
            "package_id": pkg.get("package_id"),
            "display_name": pkg.get("display_name"),
            "publisher": pkg.get("publisher"),
            "version": pkg.get("version"),
            "architecture": arch,
            "abi_mode": pkg.get("abi_mode"),
            "admissible": is_admissible,
        }
        if extra_fields:
            entry.update(extra_fields)
        _assert_catalog_safe(entry, "software_catalog")
        if is_admissible:
            entries.append(entry)
        else:
            rejected_entries.append({"package_id": pkg.get("package_id"), "reasons": reasons})

    return {
        "target_schema": "software_catalog",
        "admissible": host_admissible and len(entries) > 0,
        "entries": entries,
        "rejected_entries": rejected_entries,
    }


def assert_cross_architecture_parity_forbidden(
    source_profile: str,
    target_profile: str,
) -> None:
    """Fail closed if evidence from one Linux architecture claims parity for another."""
    if source_profile != target_profile:
        raise LinuxNativeContractError(
            "cross_arch_parity_forbidden",
            f"Evidence from {source_profile!r} cannot verify or promote {target_profile!r}",
        )


def _next_action_for_unresolved(provider: str, target: str, reason: str) -> str:
    if reason == "permission_denied":
        return (
            f"Retain {provider}:{target} as denied/unknown under rootless access; "
            "do not escalate privileges or coerce denied fields."
        )
    if reason in ("path_or_source_absent", "source_unavailable"):
        return (
            f"Retain {provider}:{target} as unavailable/unknown; verify source availability "
            "only on an approved isolated target environment."
        )
    if reason == "missing_fields":
        return f"Keep missing fields on {provider}:{target} explicit null without inference."
    return f"Review unresolved input {provider}:{target} ({reason}) prior to promotion."


def correlate_linux_native_inventory(payload: Any) -> dict[str, Any]:
    """Correlate a recorded Linux native inventory snapshot offline.

    Preserves all observed provider states as well as denied and unavailable
    provider states, handles rootless native hosts and namespace-isolated
    containers for Linux x86-64 and ARM64 independently, isolates unit data into
    ``schemas/observations/v1.json`` envelopes, and rejects passive, escalation,
    namespace-scope, or secret violations fail-closed.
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
            detail="Passive discovery forbids compute, write, or elevation actions",
            raw_sha256=raw_sha256,
        )

    priv_mode = str(payload.get("privilege_mode", "rootless")).strip()
    if payload.get("elevated") is True or priv_mode not in POLICY.UNPRIVILEGED_PRIVILEGE_MODES:
        return _rejected_result(
            code="escalation_forbidden",
            path="privilege_mode",
            detail="Linux native adapter requires unprivileged rootless or standard_user context",
            raw_sha256=raw_sha256,
        )

    runtime_env = str(payload.get("runtime_environment", "native_host")).strip()
    if runtime_env not in POLICY.ALLOWED_RUNTIME_ENVIRONMENTS:
        return _rejected_result(
            code="invalid_runtime_environment",
            path="runtime_environment",
            detail=f"Unsupported runtime_environment {runtime_env!r}",
            raw_sha256=raw_sha256,
        )

    default_ns = runtime_env == "container"
    ns_isolated = payload.get("namespace_isolated", default_ns)
    if not isinstance(ns_isolated, bool):
        return _rejected_result(
            code="invalid_namespace_flag",
            path="namespace_isolated",
            detail="namespace_isolated must be a boolean",
            raw_sha256=raw_sha256,
        )

    claim_host_wide = payload.get("claim_host_wide", False)
    if not isinstance(claim_host_wide, bool):
        return _rejected_result(
            code="invalid_claim_host_wide",
            path="claim_host_wide",
            detail="claim_host_wide must be a boolean",
            raw_sha256=raw_sha256,
        )

    if claim_host_wide and (ns_isolated or runtime_env == "container"):
        return _rejected_result(
            code="namespace_scope_violation",
            path="claim_host_wide",
            detail="Container or namespace-isolated execution cannot claim host-wide coverage",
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

    observed_dt = _parse_utc(payload.get("observed_at"))
    ingested_dt = _parse_utc(payload.get("ingested_at"))
    if observed_dt is None or ingested_dt is None or ingested_dt < observed_dt:
        return _rejected_result(
            code="invalid_timestamps",
            path="observed_at",
            detail="observed_at and ingested_at must be UTC RFC3339 timestamps with ingested_at >= observed_at",
            raw_sha256=raw_sha256,
        )

    raw_system = str(payload.get("platform_system", "")).strip()
    raw_machine = str(payload.get("platform_machine", "")).strip()
    host_profile_id = str(payload.get("host_profile", "")).strip()

    if raw_system.lower() != "linux":
        res = _rejected_result(
            code="unsupported_for_os",
            path="platform_system",
            detail=f"Linux native adapter refused non-Linux OS {raw_system!r}",
            raw_sha256=raw_sha256,
        )
        res["status"] = "unsupported"
        return res

    machine_arch = POLICY.normalize_linux_arch(raw_machine)
    if machine_arch["canonical_id"] == "unsupported" or host_profile_id not in POLICY.HOST_ARCHITECTURE_PROFILES:
        res = _rejected_result(
            code="unsupported_architecture",
            path="platform_machine",
            detail=f"Unsupported Linux host architecture/profile: machine={raw_machine!r}, profile={host_profile_id!r}",
            raw_sha256=raw_sha256,
        )
        res["status"] = "unsupported"
        return res

    profile_spec = POLICY.HOST_ARCHITECTURE_PROFILES[host_profile_id]
    sys_entries = payload.get("system_providers")
    pkg_entries = payload.get("package_providers")
    if not isinstance(sys_entries, list) or not isinstance(pkg_entries, list):
        return _rejected_result(
            code="malformed_providers",
            path="system_providers",
            detail="system_providers and package_providers must both be lists",
            raw_sha256=raw_sha256,
        )

    provider_states: list[dict[str, Any]] = []
    raw_providers: list[dict[str, Any]] = []
    suppressed_fields: list[str] = []
    dropped_fields: list[str] = []
    unresolved_inputs: list[dict[str, Any]] = []

    for idx, entry in enumerate(sys_entries):
        state, raw_rec, suppressed, dropped = _evaluate_system_provider(entry, idx)
        provider_states.append(state)
        suppressed_fields.extend(suppressed)
        dropped_fields.extend(dropped)
        if raw_rec is not None:
            raw_providers.append(raw_rec)
        if state["unresolved_reason"] is not None:
            unresolved_inputs.append(
                {
                    "provider": state["provider"],
                    "target": state["target"],
                    "category": "system_info",
                    "state": state["provider_status"],
                    "reason_code": state["unresolved_reason"],
                    "missing_fields": list(state["missing_fields"]),
                    "next_action": _next_action_for_unresolved(
                        state["provider"], state["target"], state["unresolved_reason"]
                    ),
                }
            )

    all_package_items: list[dict[str, Any]] = []
    for idx, entry in enumerate(pkg_entries):
        state, items, raw_rec, suppressed, dropped = _evaluate_package_provider(
            entry,
            idx,
            host_profile_id=host_profile_id,
        )
        provider_states.append(state)
        suppressed_fields.extend(suppressed)
        dropped_fields.extend(dropped)
        all_package_items.extend(items)
        if raw_rec is not None:
            raw_providers.append(raw_rec)
        if state["unresolved_reason"] is not None:
            unresolved_inputs.append(
                {
                    "provider": state["provider"],
                    "target": state["target"],
                    "category": "package",
                    "state": state["provider_status"],
                    "reason_code": state["unresolved_reason"],
                    "missing_fields": list(state["missing_fields"]),
                    "next_action": _next_action_for_unresolved(
                        state["provider"], state["target"], state["unresolved_reason"]
                    ),
                }
            )

    cpu_fields: dict[str, Any] = {}
    dmi_fields: dict[str, Any] = {}
    dt_fields: dict[str, Any] = {}
    topo_fields: dict[str, Any] = {}
    os_fields: dict[str, Any] = {}
    uname_fields: dict[str, Any] = {}
    cgroup_fields: dict[str, Any] = {}

    for st in provider_states:
        if st["provider_category"] != "system_info":
            continue
        obs = st.get("observed_fields", {})
        if not obs:
            continue
        if st["provider"] == "proc_cpuinfo":
            cpu_fields = obs
        elif st["provider"] == "sysfs_dmi":
            dmi_fields = obs
        elif st["provider"] == "sysfs_device_tree":
            dt_fields = obs
        elif st["provider"] == "sysfs_cpu_topology":
            topo_fields = obs
        elif st["provider"] == "os_release":
            os_fields = obs
        elif st["provider"] == "uname_kernel":
            uname_fields = obs
        elif st["provider"] == "proc_cgroup":
            cgroup_fields = obs

    in_container = runtime_env == "container" or bool(cgroup_fields.get("in_container", False))
    effective_ns_isolated = ns_isolated or in_container
    if claim_host_wide and effective_ns_isolated:
        return _rejected_result(
            code="namespace_scope_violation",
            path="claim_host_wide",
            detail="Cgroup indicates container/namespace scope; host-wide coverage claim rejected",
            raw_sha256=raw_sha256,
        )
    coverage_scope = "namespace_scoped" if effective_ns_isolated else "unprivileged_host_mount"

    # Architecture consistency checks across platform_machine, uname, cpuinfo, devicetree.
    arch_conflicts: list[dict[str, Any]] = []
    if raw_machine.lower() not in profile_spec["accepted_machine_labels"]:
        arch_conflicts.append(
            {
                "code": "host_machine_profile_mismatch",
                "expected_profile": host_profile_id,
                "observed_machine": raw_machine,
            }
        )
    if "machine" in uname_fields and uname_fields["machine"] is not None:
        uname_arch = POLICY.normalize_linux_arch(uname_fields["machine"])
        if uname_arch["canonical_id"] != profile_spec["host_arch"]:
            arch_conflicts.append(
                {
                    "code": "kernel_machine_conflict",
                    "expected_host_arch": profile_spec["host_arch"],
                    "uname_machine": uname_fields["machine"],
                    "normalized_uname_arch": uname_arch["canonical_id"],
                }
            )
    if "architecture" in cpu_fields and cpu_fields["architecture"] is not None:
        cpu_arch = POLICY.normalize_linux_arch(cpu_fields["architecture"])
        if cpu_arch["canonical_id"] != profile_spec["host_arch"]:
            arch_conflicts.append(
                {
                    "code": "cpu_architecture_conflict",
                    "expected_host_arch": profile_spec["host_arch"],
                    "cpuinfo_architecture": cpu_fields["architecture"],
                    "normalized_cpu_arch": cpu_arch["canonical_id"],
                }
            )
    if (
        profile_spec["host_arch"] == "arm64"
        and cpu_fields.get("vendor_id") in ("GenuineIntel", "AuthenticAMD")
    ):
        arch_conflicts.append(
            {
                "code": "cpu_vendor_arch_conflict",
                "expected_host_arch": profile_spec["host_arch"],
                "cpu_vendor_id": cpu_fields.get("vendor_id"),
            }
        )
    if "architecture" in dt_fields and dt_fields["architecture"] is not None:
        dt_arch = POLICY.normalize_linux_arch(dt_fields["architecture"])
        if dt_arch["canonical_id"] != profile_spec["host_arch"]:
            arch_conflicts.append(
                {
                    "code": "devicetree_architecture_conflict",
                    "expected_host_arch": profile_spec["host_arch"],
                    "dt_architecture": dt_fields["architecture"],
                }
            )

    correlated_packages, pkg_conflicts = _correlate_packages(all_package_items)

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

    correlated_system = {
        "host_profile": host_profile_id,
        "platform_matrix_name": profile_spec["platform_matrix_name"],
        "os_arch": profile_spec["os_arch"],
        "host_architecture": profile_spec["host_arch"],
        "raw_machine": raw_machine,
        "native_architectures": list(profile_spec["native_architectures"]),
        "compat_or_emulated_architectures": list(profile_spec["compat_or_emulated_architectures"]),
        "runtime_environment": runtime_env,
        "in_container": in_container,
        "namespace_isolated": effective_ns_isolated,
        "coverage_scope": coverage_scope,
        "host_wide_coverage_claimed": False,
        "container_runtime": cgroup_fields.get("container_runtime"),
        "cgroup_version": cgroup_fields.get("cgroup_version"),
        "os_id": os_fields.get("id"),
        "os_name": os_fields.get("pretty_name") or os_fields.get("name"),
        "os_version_id": os_fields.get("version_id"),
        "kernel_release": uname_fields.get("release"),
        "cpu_vendor_id": cpu_fields.get("vendor_id"),
        "cpu_model": cpu_fields.get("model_name"),
        "cpu_implementer": cpu_fields.get("cpu_implementer"),
        "cpu_part": cpu_fields.get("cpu_part"),
        "physical_cores": cpu_fields.get("cpu_cores"),
        "logical_processors": cpu_fields.get("logical_processors"),
        "smt_active": topo_fields.get("smt_active"),
        "system_vendor": dmi_fields.get("sys_vendor"),
        "system_model": dmi_fields.get("product_name"),
        "dt_model": dt_fields.get("model"),
        "dt_compatible": dt_fields.get("compatible"),
        "privilege_mode": priv_mode,
        "elevated": False,
        "observed_providers": observed_providers,
        "denied_providers": denied_providers,
        "unavailable_providers": unavailable_providers,
        "unsupported_providers": unsupported_providers,
        "malformed_providers": malformed_providers,
        "architecture_conflicts": arch_conflicts,
    }

    quality_reasons: list[str] = []
    if denied_providers:
        quality_reasons.append("provider_access_denied")
    if unavailable_providers:
        quality_reasons.append("provider_unavailable")
    if any(st["provider_status"] == "partial" for st in provider_states):
        quality_reasons.append("partial_provider_fields")
    if any(st["provider_status"] == "observed_empty" for st in provider_states):
        quality_reasons.append("empty_package_provider_retained")
    if effective_ns_isolated:
        quality_reasons.append("namespace_scoped_container")
    if arch_conflicts:
        quality_reasons.append("architecture_conflict")
    if pkg_conflicts:
        quality_reasons.append("package_version_conflict")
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
    elif arch_conflicts or pkg_conflicts:
        overall_status = "conflicting"
        quality_state = "conflicting"
        counts_as_pass = False
    elif not observed_providers:
        overall_status = "unknown"
        quality_state = "unknown"
        counts_as_pass = False
    elif denied_providers or unavailable_providers or any(
        st["provider_status"] == "partial" for st in provider_states
    ):
        overall_status = "partial"
        quality_state = "partial"
        counts_as_pass = True
    else:
        overall_status = "complete"
        quality_state = "observed"
        counts_as_pass = True

    if not quality_reasons:
        quality_reasons.append("all_approved_providers_observed")

    case_id = str(payload.get("case_id") or payload["observation_id"])
    normalized_value = {
        "host_profile": host_profile_id,
        "platform_matrix_name": profile_spec["platform_matrix_name"],
        "os_arch": profile_spec["os_arch"],
        "coverage_scope": coverage_scope,
        "host_wide_coverage_claimed": False,
        "correlated_system": correlated_system,
        "correlated_packages": correlated_packages,
        "provider_states": provider_states,
        "unresolved_inputs": unresolved_inputs,
        "raw_payload_sha256": raw_sha256,
        "suppressed_fields": sorted(set(suppressed_fields)),
    }
    raw_value = {
        "platform_system": raw_system,
        "platform_machine": raw_machine,
        "host_profile": host_profile_id,
        "runtime_environment": runtime_env,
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
        "source_record_id": f"linux-native:{case_id}",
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
    if arch_conflicts:
        hw_denial_reasons.append("architecture_conflict")
    if unsupported_providers:
        hw_denial_reasons.append("unsupported_provider_refused")
    if malformed_providers:
        hw_denial_reasons.append("malformed_provider_reply")
    if (
        not correlated_system["cpu_model"]
        and not correlated_system["cpu_implementer"]
        and not correlated_system["os_name"]
    ):
        hw_denial_reasons.append("missing_system_info_providers")

    hw_admissible = len(hw_denial_reasons) == 0
    hardware_catalog = project_hardware_catalog(
        correlated_system,
        admissible=hw_admissible,
        denial_reasons=hw_denial_reasons,
    )
    software_catalog = project_software_catalog(
        correlated_packages,
        host_admissible=not bool(arch_conflicts or unsupported_providers or malformed_providers),
    )

    return {
        "contract_id": POLICY.CONTRACT_ID,
        "status": overall_status,
        "counts_as_pass": counts_as_pass,
        "errors": arch_conflicts + pkg_conflicts,
        "observation": observation,
        "raw_lineage": {
            "raw_payload_sha256": raw_sha256,
            "suppressed_fields": sorted(set(suppressed_fields)),
            "dropped_fields": sorted(set(dropped_fields)),
            "raw_providers": raw_providers,
        },
        "provider_states": provider_states,
        "unresolved_inputs": unresolved_inputs,
        "correlated_system": correlated_system,
        "correlated_packages": correlated_packages,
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
    """Load the synthetic Linux native fixture bundle."""
    return json.loads(Path(path).read_text(encoding="utf-8"))


def render_case_matrix_table(fixture: Mapping[str, Any]) -> str:
    """Render a deterministic Markdown table of all cases in the fixture bundle."""
    lines = [
        "| Case ID | Host Profile | Runtime | Expected Status | Quality State | Correlated Packages | Retained Denied/Unavailable |",
        "| --- | --- | --- | --- | --- | --- | --- |",
    ]
    for case in fixture["cases"]:
        res = correlate_linux_native_inventory(case)
        qual = res["observation"]["quality"]["state"] if res["observation"] else "rejected"
        runtime = case.get("runtime_environment", "native_host")
        denied_unavail = [
            f"{st['provider']}:{st['target']}={st['provider_status']}"
            for st in res["provider_states"]
            if st["provider_status"] in ("denied", "unavailable")
        ]
        du_text = ", ".join(f"`{x}`" for x in denied_unavail) if denied_unavail else "none"
        lines.append(
            f"| `{case['case_id']}` | `{case.get('host_profile', 'n/a')}` | `{runtime}` "
            f"| `{res['status']}` | `{qual}` | `{len(res['correlated_packages'])}` | {du_text} |"
        )
    return "\n".join(lines)
