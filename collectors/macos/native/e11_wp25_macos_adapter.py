"""Permission-aware macOS native inventory adapter (Python 3.12+ stdlib only).

Implements ``UAD-E11-WP25-T01`` (#848, parent ``UAD-E11-WP25`` #828):
- Collects and correlates approved read-only macOS system-information providers
  (``sysctl_mib``, ``iokit_registry``, ``system_profiler_readonly``,
  ``rosetta_runtime``, ``launchd_service_query``, ``tcc_entitlement_probe``)
  and app/package providers (``app_bundle_plist``, ``pkgutil_receipts``,
  ``osquery_darwin``, ``homebrew_cask``, ``codesign_inspect``) independently
  for ``macOS Apple Silicon`` (``darwin/arm64``) and ``macOS Intel``
  (``darwin/x86-64``).
- Enforces code-signing and sandboxed entitlement boundaries (rejecting
  unsigned/ad-hoc binaries and forbidden entitlements fail-closed, while
  retaining absent TCC/privileged scopes as explicit ``denied`` / ``null``).
- Interprets Mach-O native, Universal, and Rosetta 2 translated binary
  architectures without cross-architecture collapse or parity inference.
- Preserves raw payload lineage, suppresses unit serials/UUIDs/hostnames/MACs
  from shared catalogs, emits ``schemas/observations/v1.json`` envelopes in
  ``user_data``, and enforces passive Phase 1 fail-closed boundaries (ADR 0002).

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

_POLICY_PATH = Path(__file__).resolve().with_name("e11_wp25_macos_policy.py")


def _load_policy_module() -> Any:
    mod_name = "e11_wp25_macos_policy"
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
        "collector_signing",
        "system_providers",
        "package_providers",
        "expected",
    }
)


class MacosNativeContractError(ValueError):
    """Raised when a macOS native inventory contract invariant fails."""

    def __init__(self, code: str, message: str) -> None:
        self.code = code
        super().__init__(f"[{code}] {message}")


class MacosCatalogBoundaryError(MacosNativeContractError):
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
    """Map synthetic macOS provider error reply to distinct state and reason.

    Returns ``(provider_status, capability_state, permission_state, reason_code)``.
    """
    kind = str(reply.get("kind", "")).strip().lower()
    errno_val = reply.get("errno")
    code_str = str(reply.get("error_code", "")).strip().lower()

    if kind == "tcc_denied" or code_str == "tcc_fda_not_granted":
        return "denied", "unknown", "denied", "tcc_fda_not_granted"
    if kind == "entitlement_absent" or code_str == "entitlement_absent":
        return "denied", "unknown", "restricted", "entitlement_absent"
    if kind == "permission" or errno_val in (1, 13):
        return "denied", "unknown", "denied", "access_denied"
    if kind == "not_found" or errno_val == 2:
        return "unavailable", "unknown", "not_applicable", "service_or_provider_absent"
    if kind == "service_unavailable":
        return "unavailable", "unknown", "unavailable", "service_unavailable"
    if kind in ("unsupported", "unsupported_for_architecture"):
        reason = (
            "unsupported_for_architecture"
            if kind == "unsupported_for_architecture"
            else "unsupported_provider_capability"
        )
        return "unsupported", "unsupported", "not_applicable", reason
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
        "signing_posture": None,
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
            "prompt_attempted": False,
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


def _validate_collector_signing(
    signing: Any,
    *,
    raw_sha256: str,
) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    """Validate collector code signing and entitlements posture."""
    if not isinstance(signing, Mapping):
        return None, _rejected_result(
            code="untrusted_signing_posture",
            path="collector_signing",
            detail="collector_signing metadata object is required",
            raw_sha256=raw_sha256,
        )

    if signing.get("privileged_authorization_present") is True:
        return None, _rejected_result(
            code="escalation_forbidden",
            path="collector_signing.privileged_authorization_present",
            detail="Privileged authorization is forbidden for passive macOS collector",
            raw_sha256=raw_sha256,
        )

    signing_type = str(signing.get("signing_type", "")).strip().lower()
    if (
        signing.get("signed") is not True
        or signing_type in POLICY.REJECTED_SIGNING_TYPES
        or signing_type not in POLICY.APPROVED_SIGNING_TYPES
    ):
        return None, _rejected_result(
            code="untrusted_signing_posture",
            path="collector_signing.signing_type",
            detail=f"Collector signing posture {signing_type!r} (signed={signing.get('signed')!r}) is not trusted",
            raw_sha256=raw_sha256,
        )

    hardened_runtime = bool(signing.get("hardened_runtime", False))
    if signing_type == "developer_id_application" and not hardened_runtime:
        return None, _rejected_result(
            code="hardened_runtime_required",
            path="collector_signing.hardened_runtime",
            detail="Developer ID Application signed collector requires hardened_runtime=True",
            raw_sha256=raw_sha256,
        )

    raw_entitlements = signing.get("entitlements_granted")
    if not isinstance(raw_entitlements, list) or not all(
        isinstance(e, str) and e.strip() for e in raw_entitlements
    ):
        return None, _rejected_result(
            code="malformed_entitlements",
            path="collector_signing.entitlements_granted",
            detail="entitlements_granted must be a list of non-empty entitlement strings",
            raw_sha256=raw_sha256,
        )

    entitlements = [e.strip() for e in raw_entitlements]
    forbidden_hits = [
        e for e in entitlements if e in POLICY.FORBIDDEN_COLLECTOR_ENTITLEMENTS
    ]
    if forbidden_hits:
        return None, _rejected_result(
            code="forbidden_entitlement",
            path="collector_signing.entitlements_granted",
            detail=f"Forbidden macOS entitlement(s) present: {forbidden_hits}",
            raw_sha256=raw_sha256,
        )

    unlisted_hits = [
        e for e in entitlements if e not in POLICY.ALLOWED_COLLECTOR_ENTITLEMENTS
    ]
    if unlisted_hits:
        return None, _rejected_result(
            code="forbidden_entitlement",
            path="collector_signing.entitlements_granted",
            detail=f"Unapproved macOS entitlement(s) present: {unlisted_hits}",
            raw_sha256=raw_sha256,
        )

    posture = {
        "signed": True,
        "signing_type": signing_type,
        "hardened_runtime": hardened_runtime,
        "notarized": bool(signing.get("notarized", False)),
        "sandboxed": "com.apple.security.app-sandbox" in entitlements,
        "entitlements_granted": sorted(set(entitlements)),
        "tcc_full_disk_access": bool(signing.get("tcc_full_disk_access", False)),
        "privileged_authorization_present": False,
    }
    return posture, None


def _make_error_state(
    *,
    provider: str,
    target: str,
    category: str,
    provider_status: str,
    capability_state: str,
    permission_state: str,
    error_code: str,
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    state: dict[str, Any] = {
        "provider": provider,
        "target": target,
        "provider_category": category,
        "provider_status": provider_status,
        "capability_state": capability_state,
        "permission_state": permission_state,
        "error_code": error_code,
        "elevated_attempted": False,
        "prompt_attempted": False,
        "missing_fields": [],
        "unresolved_reason": error_code,
    }
    if category == "system_info":
        state["observed_fields"] = {}
    else:
        state["item_count"] = 0
    if extra:
        state.update(extra)
    return state


def _evaluate_system_provider(
    entry: Any,
    idx: int,
) -> tuple[dict[str, Any], dict[str, Any] | None, list[str], list[str]]:
    path = f"system_providers[{idx}]"
    if not isinstance(entry, Mapping):
        return (
            _make_error_state(
                provider="unknown",
                target="unknown",
                category="system_info",
                provider_status="malformed",
                capability_state="unknown",
                permission_state="unknown",
                error_code="malformed_provider_entry",
            ),
            None,
            [],
            [],
        )

    provider = str(entry.get("provider", "")).strip()
    target = str(entry.get("target", "")).strip()
    reply = entry.get("reply")
    kind_class, spec = POLICY.classify_provider_target(provider, target)

    if kind_class != "approved" or spec is None or spec.category != "system_info":
        reason = "forbidden_provider" if kind_class == "forbidden" else "unlisted_system_provider"
        return (
            _make_error_state(
                provider=provider or "unknown",
                target=target or "unknown",
                category="system_info",
                provider_status="unsupported",
                capability_state="unsupported",
                permission_state="not_applicable",
                error_code=reason,
            ),
            None,
            [],
            [],
        )

    if not isinstance(reply, Mapping):
        return (
            _make_error_state(
                provider=provider,
                target=target,
                category="system_info",
                provider_status="malformed",
                capability_state="unknown",
                permission_state="unknown",
                error_code="malformed_reply",
            ),
            None,
            [],
            [],
        )

    reply_status = reply.get("status")
    if reply_status == "error":
        p_status, cap_state, perm_state, reason = _classify_provider_error(reply)
        return (
            _make_error_state(
                provider=provider,
                target=target,
                category="system_info",
                provider_status=p_status,
                capability_state=cap_state,
                permission_state=perm_state,
                error_code=reason,
                extra={"errno": reply.get("errno")},
            ),
            None,
            [],
            [],
        )

    if reply_status != "ok":
        return (
            _make_error_state(
                provider=provider,
                target=target,
                category="system_info",
                provider_status="malformed",
                capability_state="unknown",
                permission_state="unknown",
                error_code="invalid_reply_status",
            ),
            None,
            [],
            [],
        )

    data = reply.get("data")
    if not isinstance(data, Mapping):
        return (
            _make_error_state(
                provider=provider,
                target=target,
                category="system_info",
                provider_status="malformed",
                capability_state="unknown",
                permission_state="unknown",
                error_code="missing_data_object",
            ),
            None,
            [],
            [],
        )

    retained, suppressed, dropped, missing = _sanitize_provider_data(
        data,
        allowed_fields=spec.allowed_fields,
        suppressed_fields=spec.suppressed_fields,
        provider_path=f"{path}.{provider}.{target}",
    )
    p_status = "partial" if missing else "observed"
    state = {
        "provider": provider,
        "target": target,
        "provider_category": "system_info",
        "provider_status": p_status,
        "capability_state": p_status,
        "permission_state": "permitted",
        "error_code": None,
        "elevated_attempted": False,
        "prompt_attempted": False,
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
    rosetta2_installed: bool | None,
) -> tuple[dict[str, Any], list[dict[str, Any]], dict[str, Any] | None, list[str], list[str]]:
    path = f"package_providers[{idx}]"
    if not isinstance(entry, Mapping):
        return (
            _make_error_state(
                provider="unknown",
                target="unknown",
                category="package",
                provider_status="malformed",
                capability_state="unknown",
                permission_state="unknown",
                error_code="malformed_provider_entry",
            ),
            [],
            None,
            [],
            [],
        )

    provider = str(entry.get("provider", "")).strip()
    target = str(entry.get("target", "")).strip()
    reply = entry.get("reply")
    kind_class, spec = POLICY.classify_provider_target(provider, target)

    if kind_class != "approved" or spec is None or spec.category != "package":
        reason = "forbidden_provider" if kind_class == "forbidden" else "unlisted_package_provider"
        return (
            _make_error_state(
                provider=provider or "unknown",
                target=target or "unknown",
                category="package",
                provider_status="unsupported",
                capability_state="unsupported",
                permission_state="not_applicable",
                error_code=reason,
            ),
            [],
            None,
            [],
            [],
        )

    if not isinstance(reply, Mapping):
        return (
            _make_error_state(
                provider=provider,
                target=target,
                category="package",
                provider_status="malformed",
                capability_state="unknown",
                permission_state="unknown",
                error_code="malformed_reply",
            ),
            [],
            None,
            [],
            [],
        )

    reply_status = reply.get("status")
    if reply_status == "error":
        p_status, cap_state, perm_state, reason = _classify_provider_error(reply)
        return (
            _make_error_state(
                provider=provider,
                target=target,
                category="package",
                provider_status=p_status,
                capability_state=cap_state,
                permission_state=perm_state,
                error_code=reason,
                extra={"errno": reply.get("errno")},
            ),
            [],
            None,
            [],
            [],
        )

    if reply_status != "ok":
        return (
            _make_error_state(
                provider=provider,
                target=target,
                category="package",
                provider_status="malformed",
                capability_state="unknown",
                permission_state="unknown",
                error_code="invalid_reply_status",
            ),
            [],
            None,
            [],
            [],
        )

    packages = reply.get("packages")
    if not isinstance(packages, list):
        return (
            _make_error_state(
                provider=provider,
                target=target,
                category="package",
                provider_status="malformed",
                capability_state="unknown",
                permission_state="unknown",
                error_code="packages_must_be_list",
            ),
            [],
            None,
            [],
            [],
        )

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
            "prompt_attempted": False,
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

        bundle_id = retained.get("bundle_id")
        display_name = retained.get("display_name")
        if not bundle_id and not display_name:
            malformed_item = True
            continue

        install_path = retained.get("install_path")
        if install_path is not None and not isinstance(install_path, str):
            malformed_item = True
            continue

        arch_info = POLICY.interpret_rosetta_architecture(
            retained.get("architecture"),
            raw_slices=retained.get("architectures"),
            host_profile_id=host_profile_id,
            rosetta2_installed=rosetta2_installed,
            translated_by_rosetta=retained.get("translated_by_rosetta"),
        )
        scope = str(retained.get("scope") or ("user" if target == "~/Applications" else "system"))
        parsed_items.append(
            {
                "provider": provider,
                "target": target,
                "provider_label": f"{provider}:{target}",
                "bundle_id": str(bundle_id or display_name),
                "display_name": str(display_name or bundle_id),
                "publisher": retained.get("publisher"),
                "version": retained.get("version"),
                "short_version": retained.get("short_version"),
                "raw_architecture": arch_info["raw"],
                "canonical_architecture": arch_info["canonical_id"],
                "architecture_slices": list(arch_info["slices"]),
                "architecture_bits": arch_info["bits"],
                "execution_mode": arch_info["execution_mode"],
                "rosetta_status": arch_info["rosetta_status"],
                "rosetta_conflict": arch_info["rosetta_conflict"],
                "rosetta_conflict_reason": arch_info["conflict_reason"],
                "install_path_exact": install_path,
                "install_path_unicode_form": (
                    _unicode_form(install_path) if install_path is not None else "absent"
                ),
                "scope": scope,
                "signing_status": retained.get("signing_status"),
                "team_id": retained.get("team_id"),
                "hardened_runtime": retained.get("hardened_runtime"),
                "notarized": retained.get("notarized"),
                "entitlements_summary": retained.get("entitlements_summary"),
                "raw_retained": retained,
            }
        )

    if malformed_item and not parsed_items:
        return (
            _make_error_state(
                provider=provider,
                target=target,
                category="package",
                provider_status="malformed",
                capability_state="unknown",
                permission_state="unknown",
                error_code="malformed_package_item",
                extra={"missing_fields": sorted(missing_all)},
            ),
            [],
            None,
            suppressed_all,
            dropped_all,
        )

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
        "prompt_attempted": False,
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
    """Correlate macOS app/package observations without lossy collapsing.

    Distinct ``(bundle_id_norm, scope, canonical_architecture, execution_mode,
    install_path_exact)`` remain separate installations. Version, signing,
    or Rosetta translation mismatches within the same installation slot emit
    explicit conflict markers without dropping raw provider evidence.
    """
    grouped: dict[tuple[str, str, str, str, str], dict[str, Any]] = {}
    conflicts: list[dict[str, Any]] = []

    for item in items:
        if item["rosetta_conflict"]:
            conflicts.append(
                {
                    "code": "rosetta_architecture_conflict",
                    "bundle_id": item["bundle_id"],
                    "detail": item["rosetta_conflict_reason"],
                    "provider": item["provider_label"],
                }
            )

        bundle_norm = item["bundle_id"].strip().casefold()
        path_exact = (
            item["install_path_exact"] if item["install_path_exact"] is not None else "<no-path>"
        )
        corr_tuple = (
            bundle_norm,
            item["scope"],
            item["canonical_architecture"],
            item["execution_mode"],
            path_exact,
        )
        corr_key = hashlib.sha256("\x1f".join(corr_tuple).encode("utf-8")).hexdigest()

        existing = grouped.get(corr_tuple)
        if existing is None:
            grouped[corr_tuple] = {
                "correlation_key": corr_key,
                "bundle_id": item["bundle_id"],
                "display_name": item["display_name"],
                "publisher": item["publisher"],
                "version": item["version"],
                "versions_observed": [item["version"]] if item["version"] is not None else [],
                "raw_architectures": (
                    [item["raw_architecture"]] if item["raw_architecture"] is not None else []
                ),
                "canonical_architecture": item["canonical_architecture"],
                "architecture_slices": list(item["architecture_slices"]),
                "architecture_bits": item["architecture_bits"],
                "execution_mode": item["execution_mode"],
                "rosetta_status": item["rosetta_status"],
                "rosetta_conflict": item["rosetta_conflict"],
                "scope": item["scope"],
                "install_path_exact": item["install_path_exact"],
                "install_path_unicode_form": item["install_path_unicode_form"],
                "signing_status": item["signing_status"],
                "signing_statuses_observed": (
                    [item["signing_status"]] if item["signing_status"] is not None else []
                ),
                "team_id": item["team_id"],
                "hardened_runtime": item["hardened_runtime"],
                "notarized": item["notarized"],
                "entitlements_summary": list(item["entitlements_summary"] or []),
                "observed_providers": [item["provider_label"]],
                "provider_count": 1,
                "version_conflict": False,
                "signing_conflict": False,
            }
            continue

        if item["provider_label"] not in existing["observed_providers"]:
            existing["observed_providers"].append(item["provider_label"])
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
                    "bundle_id": existing["bundle_id"],
                    "versions": list(existing["versions_observed"]),
                    "providers": list(existing["observed_providers"]),
                }
            )
        if (
            item["signing_status"] is not None
            and item["signing_status"] not in existing["signing_statuses_observed"]
        ):
            existing["signing_statuses_observed"].append(item["signing_status"])
        if len(existing["signing_statuses_observed"]) > 1:
            existing["signing_conflict"] = True
            conflicts.append(
                {
                    "code": "app_signing_conflict",
                    "bundle_id": existing["bundle_id"],
                    "signing_statuses": list(existing["signing_statuses_observed"]),
                    "providers": list(existing["observed_providers"]),
                }
            )
        if existing["publisher"] is None and item["publisher"] is not None:
            existing["publisher"] = item["publisher"]
        if existing["signing_status"] is None and item["signing_status"] is not None:
            existing["signing_status"] = item["signing_status"]
        if existing["team_id"] is None and item["team_id"] is not None:
            existing["team_id"] = item["team_id"]
        if existing["hardened_runtime"] is None and item["hardened_runtime"] is not None:
            existing["hardened_runtime"] = item["hardened_runtime"]
        if existing["notarized"] is None and item["notarized"] is not None:
            existing["notarized"] = item["notarized"]
        if item["entitlements_summary"]:
            merged_ent = sorted(
                set(existing["entitlements_summary"]) | set(item["entitlements_summary"])
            )
            existing["entitlements_summary"] = merged_ent
        if item["rosetta_conflict"]:
            existing["rosetta_conflict"] = True
        existing["provider_count"] = len(existing["observed_providers"])

    return list(grouped.values()), conflicts


def _assert_catalog_safe(payload: Mapping[str, Any], target_schema: str) -> None:
    _, secret_hits = _scan_forbidden_keys(payload, target_schema)
    if secret_hits:
        raise MacosCatalogBoundaryError(
            f"Credential material forbidden in {target_schema}: {secret_hits}"
        )
    bad = sorted(k for k in payload if str(k).lower() in POLICY.FORBIDDEN_CATALOG_UNIT_KEYS)
    if bad:
        raise MacosCatalogBoundaryError(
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
        "is_apple_silicon": correlated_system.get("is_apple_silicon"),
        "hardware_model": correlated_system.get("hardware_model"),
        "chip_type": correlated_system.get("chip_type"),
        "cpu_brand": correlated_system.get("cpu_brand"),
        "physical_cores": correlated_system.get("physical_cores"),
        "logical_processors": correlated_system.get("logical_processors"),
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
    """Project unit-free app/package metadata for ``software_catalog``."""
    entries: list[dict[str, Any]] = []
    rejected_entries: list[dict[str, Any]] = []

    for pkg in correlated_packages:
        arch = pkg.get("canonical_architecture", "unknown")
        has_conflict = bool(
            pkg.get("version_conflict")
            or pkg.get("signing_conflict")
            or pkg.get("rosetta_conflict")
        )
        is_admissible = (
            host_admissible
            and arch not in ("unsupported", "opaque", "unknown")
            and not has_conflict
            and pkg.get("version") is not None
        )
        reasons: list[str] = []
        if not host_admissible:
            reasons.append("host_system_not_admissible")
        if arch in ("unsupported", "opaque", "unknown"):
            reasons.append(f"architecture_{arch}")
        if pkg.get("version_conflict"):
            reasons.append("package_version_conflict")
        if pkg.get("signing_conflict"):
            reasons.append("app_signing_conflict")
        if pkg.get("rosetta_conflict"):
            reasons.append("rosetta_architecture_conflict")
        if pkg.get("version") is None:
            reasons.append("missing_version")

        entry: dict[str, Any] = {
            "target_schema": "software_catalog",
            "bundle_id": pkg.get("bundle_id"),
            "display_name": pkg.get("display_name"),
            "publisher": pkg.get("publisher"),
            "version": pkg.get("version"),
            "architecture": arch,
            "execution_mode": pkg.get("execution_mode"),
            "signing_status": pkg.get("signing_status"),
            "admissible": is_admissible,
        }
        if extra_fields:
            entry.update(extra_fields)
        _assert_catalog_safe(entry, "software_catalog")
        if is_admissible:
            entries.append(entry)
        else:
            rejected_entries.append({"bundle_id": pkg.get("bundle_id"), "reasons": reasons})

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
    """Fail closed if evidence from one macOS architecture claims parity for another."""
    if source_profile != target_profile:
        raise MacosNativeContractError(
            "cross_arch_parity_forbidden",
            f"Evidence from {source_profile!r} cannot verify or promote {target_profile!r}",
        )


def _next_action_for_unresolved(provider: str, target: str, reason: str) -> str:
    if reason == "tcc_fda_not_granted":
        return (
            f"Retain {provider}:{target} as denied/unknown without TCC Full Disk Access; "
            "never prompt the user or mutate TCC.db."
        )
    if reason == "entitlement_absent":
        return (
            f"Retain {provider}:{target} as denied/restricted under sandboxed entitlements; "
            "do not add privileged entitlements or escalate."
        )
    if reason == "access_denied":
        return (
            f"Retain {provider}:{target} as denied/unknown under standard_user; "
            "do not escalate privileges or coerce denied fields."
        )
    if reason in ("service_or_provider_absent", "service_unavailable"):
        return (
            f"Retain {provider}:{target} as unavailable/unknown; verify availability "
            "only on an approved isolated F3 macOS lab host."
        )
    if reason == "missing_fields":
        return f"Keep missing fields on {provider}:{target} explicit null without inference."
    return f"Review unresolved input {provider}:{target} ({reason}) prior to F3 promotion."


def correlate_macos_native_inventory(payload: Any) -> dict[str, Any]:
    """Correlate a recorded macOS native inventory snapshot offline.

    Preserves observed, denied (TCC/entitlement/EPERM), and unavailable
    provider states, enforces code-signing & entitlement boundaries, interprets
    Mach-O native, Universal, and Rosetta 2 architectures independently for
    Apple Silicon and Intel, isolates unit data into ``schemas/observations/v1.json``
    envelopes, and rejects passive/escalation/secret violations fail-closed.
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
            detail="Passive discovery forbids compute, write, prompt, or elevation actions",
            raw_sha256=raw_sha256,
        )

    if (
        payload.get("elevated") is True
        or str(payload.get("privilege_mode", "standard_user")) != "standard_user"
    ):
        return _rejected_result(
            code="escalation_forbidden",
            path="privilege_mode",
            detail="macOS native adapter requires unprivileged standard_user context",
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

    signing_posture, signing_err = _validate_collector_signing(
        payload.get("collector_signing"), raw_sha256=raw_sha256
    )
    if signing_err is not None or signing_posture is None:
        assert signing_err is not None
        return signing_err

    raw_system = str(payload.get("platform_system", "")).strip()
    raw_machine = str(payload.get("platform_machine", "")).strip()
    host_profile_id = str(payload.get("host_profile", "")).strip()

    if raw_system.lower() not in ("darwin", "macos"):
        res = _rejected_result(
            code="unsupported_for_os",
            path="platform_system",
            detail=f"macOS native adapter refused non-Darwin OS {raw_system!r}",
            raw_sha256=raw_sha256,
        )
        res["status"] = "unsupported"
        res["signing_posture"] = signing_posture
        return res

    machine_arch = POLICY.normalize_macos_arch(raw_machine)
    if (
        machine_arch["canonical_id"] == "unsupported"
        or host_profile_id not in POLICY.HOST_ARCHITECTURE_PROFILES
    ):
        res = _rejected_result(
            code="unsupported_architecture",
            path="platform_machine",
            detail=f"Unsupported macOS host architecture/profile: machine={raw_machine!r}, profile={host_profile_id!r}",
            raw_sha256=raw_sha256,
        )
        res["status"] = "unsupported"
        res["signing_posture"] = signing_posture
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

    hw_fields: dict[str, Any] = {}
    kern_fields: dict[str, Any] = {}
    iokit_fields: dict[str, Any] = {}
    sp_fields: dict[str, Any] = {}
    rosetta_fields: dict[str, Any] = {}
    services_observed: list[dict[str, Any]] = []

    for st in provider_states:
        if st["provider_category"] != "system_info":
            continue
        obs = st.get("observed_fields", {})
        if not obs:
            continue
        if st["provider"] == "sysctl_mib" and st["target"] == "hw_machdep":
            hw_fields = obs
        elif st["provider"] == "sysctl_mib" and st["target"] == "kern_os":
            kern_fields = obs
        elif st["provider"] == "iokit_registry" and st["target"] == "IOPlatformExpertDevice":
            iokit_fields = obs
        elif st["provider"] == "system_profiler_readonly" and st["target"] == "SPHardwareDataType":
            sp_fields = obs
        elif st["provider"] == "rosetta_runtime" and st["target"] == "oahd_status":
            rosetta_fields = obs
        elif st["provider"] == "launchd_service_query":
            services_observed.append(obs)

    rosetta2_installed: bool | None = None
    if "rosetta2_installed" in rosetta_fields:
        val = rosetta_fields["rosetta2_installed"]
        if isinstance(val, bool):
            rosetta2_installed = val

    all_package_items: list[dict[str, Any]] = []
    for idx, entry in enumerate(pkg_entries):
        state, items, raw_rec, suppressed, dropped = _evaluate_package_provider(
            entry,
            idx,
            host_profile_id=host_profile_id,
            rosetta2_installed=rosetta2_installed,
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

    arch_conflicts: list[dict[str, Any]] = []
    if raw_machine.lower() not in profile_spec["accepted_machine_labels"]:
        arch_conflicts.append(
            {
                "code": "host_machine_profile_mismatch",
                "expected_profile": host_profile_id,
                "observed_machine": raw_machine,
            }
        )
    if "hw.machine" in hw_fields and hw_fields["hw.machine"] is not None:
        hw_machine_norm = POLICY.normalize_macos_arch(hw_fields["hw.machine"])
        if hw_machine_norm["canonical_id"] != profile_spec["host_arch"]:
            arch_conflicts.append(
                {
                    "code": "sysctl_machine_conflict",
                    "expected_host_arch": profile_spec["host_arch"],
                    "hw_machine": hw_fields["hw.machine"],
                }
            )
    if "hw.optional.arm64" in hw_fields and hw_fields["hw.optional.arm64"] is not None:
        arm_flag = bool(hw_fields["hw.optional.arm64"])
        if arm_flag != profile_spec["is_apple_silicon"]:
            arch_conflicts.append(
                {
                    "code": "arm64_capability_flag_conflict",
                    "expected_is_apple_silicon": profile_spec["is_apple_silicon"],
                    "hw_optional_arm64": hw_fields["hw.optional.arm64"],
                }
            )
    if not profile_spec["is_apple_silicon"] and rosetta2_installed is True:
        arch_conflicts.append(
            {
                "code": "rosetta_not_applicable_on_intel",
                "expected_is_apple_silicon": False,
                "rosetta2_installed": True,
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
        "is_apple_silicon": profile_spec["is_apple_silicon"],
        "raw_machine": raw_machine,
        "native_architectures": list(profile_spec["native_architectures"]),
        "translated_architectures": list(profile_spec["translated_architectures"]),
        "rosetta2_installed": rosetta2_installed,
        "os_product_version": kern_fields.get("kern.osproductversion"),
        "os_build": kern_fields.get("kern.osversion"),
        "kernel_release": kern_fields.get("kern.osrelease"),
        "hardware_model": hw_fields.get("hw.model") or sp_fields.get("machine_model") or iokit_fields.get("model"),
        "chip_type": sp_fields.get("chip_type"),
        "cpu_brand": hw_fields.get("machdep.cpu.brand_string") or sp_fields.get("cpu_type"),
        "physical_cores": hw_fields.get("hw.physicalcpu"),
        "logical_processors": hw_fields.get("hw.logicalcpu") or hw_fields.get("hw.ncpu"),
        "physical_memory_bytes": hw_fields.get("hw.memsize"),
        "privilege_mode": "standard_user",
        "elevated": False,
        "services": services_observed,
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
    if not signing_posture["notarized"]:
        quality_reasons.append("collector_notarization_unverified")
    if arch_conflicts:
        quality_reasons.append("architecture_conflict")
    if pkg_conflicts:
        quality_reasons.append("package_or_rosetta_conflict")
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
    elif (
        denied_providers
        or unavailable_providers
        or not signing_posture["notarized"]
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
        quality_reasons.append("all_approved_providers_observed")

    case_id = str(payload.get("case_id") or payload["observation_id"])
    normalized_value = {
        "host_profile": host_profile_id,
        "platform_matrix_name": profile_spec["platform_matrix_name"],
        "os_arch": profile_spec["os_arch"],
        "is_apple_silicon": profile_spec["is_apple_silicon"],
        "signing_posture": signing_posture,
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
        "raw_payload_sha256": raw_sha256,
        "signing_posture": signing_posture,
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
        "source_record_id": f"macos-native:{case_id}",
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
    if not correlated_system["hardware_model"] and not correlated_system["os_product_version"]:
        hw_denial_reasons.append("missing_system_info_providers")

    hw_admissible = len(hw_denial_reasons) == 0
    hardware_catalog = project_hardware_catalog(
        correlated_system,
        admissible=hw_admissible,
        denial_reasons=hw_denial_reasons,
    )
    software_catalog = project_software_catalog(
        correlated_packages,
        host_admissible=not bool(
            arch_conflicts or unsupported_providers or malformed_providers
        ),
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
        "signing_posture": signing_posture,
        "catalog_projection": {
            "hardware_catalog": hardware_catalog,
            "software_catalog": software_catalog,
        },
        "passive_boundary": {
            "passive_only": True,
            "compute_opt_in_granted": False,
            "elevated_attempted": False,
            "prompt_attempted": False,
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
    """Load the synthetic macOS native fixture bundle."""
    return json.loads(Path(path).read_text(encoding="utf-8"))


def render_case_matrix_table(fixture: Mapping[str, Any]) -> str:
    """Render a deterministic Markdown table of all cases in the fixture bundle."""
    lines = [
        "| Case ID | Host Profile | Expected Status | Quality State | Correlated Apps | Retained Denied/Unavailable |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for case in fixture["cases"]:
        res = correlate_macos_native_inventory(case)
        qual = res["observation"]["quality"]["state"] if res["observation"] else "rejected"
        denied_unavail = [
            f"{st['provider']}:{st['target']}={st['provider_status']}"
            for st in res["provider_states"]
            if st["provider_status"] in ("denied", "unavailable")
        ]
        du_text = ", ".join(f"`{x}`" for x in denied_unavail) if denied_unavail else "none"
        lines.append(
            f"| `{case['case_id']}` | `{case.get('host_profile', 'n/a')}` | `{res['status']}` "
            f"| `{qual}` | `{len(res['correlated_packages'])}` | {du_text} |"
        )
    return "\n".join(lines)
