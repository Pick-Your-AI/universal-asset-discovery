"""Virtual machine guest capability & identity correlation adapter (Python 3.12+ stdlib only).

Implements ``UAD-E11-WP26-T01`` (#849, parent ``UAD-E11-WP26`` #829):
- Separates platform-issued immutable ``device_id`` (``user_data``) from guest
  SMBIOS/DMI ``product_uuid`` and OS ``machine_id`` / ``MachineGuid``.
- Evaluates read-only guest hypervisor hints (``cpuid_leaf``, ``dmi_smbios``,
  ``virt_detector``, ``hypervisor_hint_channel``) with explicit
  ``guest_unverified_hint`` provenance, retaining ``denied`` and
  ``unavailable`` provider states without privilege escalation.
- Detects cloned guest identities (shared ``smbios_uuid``/``machine_id`` across
  distinct enrollments, duplicate collector credentials across distinct guest
  boots/instances, and non-unique all-zero/template UUIDs) without auto-merging.
- Prohibits any guest claim from implicitly creating, promoting, or updating
  host physical inventory (``Hypervisors`` / bare metal).
- Enforces PostgreSQL three-collection separation (``user_data``,
  ``hardware_catalog``, ``software_catalog``) and passive Phase 1 discovery
  (ADR 0002).

100% offline: zero network calls, zero subprocesses, zero live host queries.
"""

from __future__ import annotations

from collections.abc import Mapping
import copy
from datetime import datetime
import hashlib
import hmac
import importlib.util
import json
from pathlib import Path
import re
import sys
from typing import Any
import uuid

_POLICY_PATH = Path(__file__).resolve().with_name("e11_wp26_vm_policy.py")


def _load_policy_module() -> Any:
    mod_name = "e11_wp26_vm_policy"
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

_SYNTHETIC_TOKEN_SECRET = b"synthetic-vm-guest-token-hmac-key-0849"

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
        "guest_profile",
        "privilege_mode",
        "elevated",
        "target_inventory_scope",
        "providers",
        "prior_tenant_observations",
        "expected",
    }
)


class VmInventoryContractError(ValueError):
    """Raised when a Virtual Machine inventory contract invariant fails."""

    def __init__(self, code: str, message: str) -> None:
        self.code = code
        super().__init__(f"[{code}] {message}")


class VmCatalogBoundaryError(VmInventoryContractError):
    """Raised when unit-specific, host-claim, or secret fields attempt catalog admission."""

    def __init__(self, message: str) -> None:
        super().__init__("catalog_boundary_violation", message)


def _canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def _sha256_prefixed(value: Any) -> str:
    return "sha256:" + hashlib.sha256(_canonical_json(value).encode("utf-8")).hexdigest()


def _scoped_guest_token(
    tenant_id: str,
    token_kind: str,
    raw_value: str,
    *,
    hmac_key: bytes = _SYNTHETIC_TOKEN_SECRET,
) -> str:
    """Compute a tenant-scoped HMAC-SHA256 token for clone detection without raw storage."""
    msg = "\x1f".join((tenant_id.strip().lower(), token_kind, raw_value.strip().lower())).encode(
        "utf-8"
    )
    return "hmac-sha256:" + hmac.new(hmac_key, msg, hashlib.sha256).hexdigest()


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


def _scan_forbidden_inputs(
    obj: Any,
    path: str = "$",
) -> tuple[list[str], list[str], list[str]]:
    """Return (passive_violation_paths, secret_paths, host_claim_paths)."""
    passive_hits: list[str] = []
    secret_hits: list[str] = []
    host_claim_hits: list[str] = []
    if isinstance(obj, Mapping):
        for raw_key, val in obj.items():
            key = str(raw_key)
            key_lower = key.strip().lower()
            child_path = f"{path}.{key}"
            if key_lower in POLICY.PASSIVE_VIOLATION_KEYS:
                passive_hits.append(child_path)
            if key_lower in POLICY.SECRET_KEYS:
                secret_hits.append(child_path)
            if key_lower in POLICY.HOST_PROMOTION_CLAIM_KEYS and val not in (False, None, "", 0):
                host_claim_hits.append(child_path)
            if key_lower == "host_association_claimed" and val is True:
                host_claim_hits.append(child_path)
            if key_lower == "virt_role" and isinstance(val, str) and val.strip().lower() in (
                "host",
                "hypervisor",
                "bare_metal",
            ):
                host_claim_hits.append(child_path)
            sub_p, sub_s, sub_h = _scan_forbidden_inputs(val, child_path)
            passive_hits.extend(sub_p)
            secret_hits.extend(sub_s)
            host_claim_hits.extend(sub_h)
    elif isinstance(obj, (list, tuple)):
        for idx, item in enumerate(obj):
            sub_p, sub_s, sub_h = _scan_forbidden_inputs(item, f"{path}[{idx}]")
            passive_hits.extend(sub_p)
            secret_hits.extend(sub_s)
            host_claim_hits.extend(sub_h)
    elif isinstance(obj, str):
        for pat in _SECRET_VALUE_PATTERNS:
            if pat.search(obj):
                secret_hits.append(path)
                break
    return passive_hits, secret_hits, host_claim_hits


def _sanitize_provider_data(
    data: Mapping[str, Any],
    *,
    allowed_fields: frozenset[str],
    suppressed_fields: frozenset[str],
    provider_path: str,
) -> tuple[dict[str, Any], dict[str, Any], list[str], list[str], list[str]]:
    """Filter allowed fields, capture suppressed values for local tokenization, track missing."""
    retained: dict[str, Any] = {}
    suppressed_values: dict[str, Any] = {}
    suppressed_paths: list[str] = []
    dropped_paths: list[str] = []
    missing_fields: list[str] = []

    for key in sorted(data):
        val = data[key]
        key_str = str(key)
        key_lower = key_str.strip().lower()
        field_path = f"{provider_path}.{key_str}"
        if key_lower in POLICY.SUPPRESSED_UNIT_KEYS or key_str in suppressed_fields:
            suppressed_paths.append(field_path)
            if val is not None and (not isinstance(val, str) or val.strip()):
                suppressed_values[key_lower] = val
            continue
        if key_str in allowed_fields:
            if val is None or (isinstance(val, str) and not val.strip()):
                retained[key_str] = None
                missing_fields.append(key_str)
            else:
                retained[key_str] = copy.deepcopy(val)
        else:
            dropped_paths.append(field_path)

    return retained, suppressed_values, suppressed_paths, dropped_paths, sorted(set(missing_fields))


def _classify_provider_error(reply: Mapping[str, Any]) -> tuple[str, str, str, str]:
    """Map synthetic guest provider error reply to distinct state & reason."""
    kind = str(reply.get("kind", "")).strip().lower()
    errno_val = reply.get("errno")
    winerror = reply.get("winerror")

    if kind == "permission" or errno_val in (1, 13) or winerror == 5:
        return "denied", "unknown", "denied", "access_denied"
    if kind in ("not_found", "unavailable") or errno_val == 2 or winerror in (2, 1060):
        return "unavailable", "unknown", "not_applicable", "provider_or_node_absent"
    if kind == "unsupported":
        return "unsupported", "unsupported", "not_applicable", "unsupported_provider_capability"
    return "malformed", "unknown", "unknown", "malformed_provider_error"


def _rejected_result(
    *,
    code: str,
    path: str,
    detail: str,
    raw_sha256: str | None = None,
    clone_state: dict[str, Any] | None = None,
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
        "correlated_vm": None,
        "clone_assessment": clone_state
        or {
            "clone_status": "not_evaluated",
            "clone_suspected": False,
            "fence_required": code == "cloned_collector_credential",
            "credential_revocation_required": code == "cloned_collector_credential",
            "auto_merged": False,
            "merge_candidate_ids": [],
            "guest_uuid_uniqueness": "unknown",
        },
        "host_inventory_boundary": {
            "asset_role": "virtual_machine_guest",
            "host_inventory_claimed": False,
            "host_inventory_created": False,
            "host_inventory_updated": False,
            "host_association_state": "refused_fail_closed",
            "host_attribution_requires": "authorized_tenant_hypervisor_api",
        },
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


def _evaluate_provider(
    entry: Any,
    idx: int,
) -> tuple[dict[str, Any], dict[str, Any] | None, dict[str, Any], list[str], list[str]]:
    path = f"providers[{idx}]"
    if not isinstance(entry, Mapping):
        state = {
            "provider": "unknown",
            "target": "unknown",
            "provider_category": "unknown",
            "provider_status": "malformed",
            "capability_state": "unknown",
            "permission_state": "unknown",
            "error_code": "malformed_provider_entry",
            "elevated_attempted": False,
            "observed_fields": {},
            "missing_fields": [],
            "unresolved_reason": "malformed_provider_entry",
        }
        return state, None, {}, [], []

    provider = str(entry.get("provider", "")).strip()
    target = str(entry.get("target", "")).strip()
    reply = entry.get("reply")
    kind_class, spec = POLICY.classify_provider_target(provider, target)

    if kind_class != "approved" or spec is None:
        reason = "forbidden_provider" if kind_class == "forbidden" else "unlisted_vm_provider"
        state = {
            "provider": provider or "unknown",
            "target": target or "unknown",
            "provider_category": "unknown",
            "provider_status": "unsupported",
            "capability_state": "unsupported",
            "permission_state": "not_applicable",
            "error_code": reason,
            "elevated_attempted": False,
            "observed_fields": {},
            "missing_fields": [],
            "unresolved_reason": reason,
        }
        return state, None, {}, [], []

    if not isinstance(reply, Mapping):
        state = {
            "provider": provider,
            "target": target,
            "provider_category": spec.category,
            "provider_status": "malformed",
            "capability_state": "unknown",
            "permission_state": "unknown",
            "error_code": "malformed_reply",
            "elevated_attempted": False,
            "observed_fields": {},
            "missing_fields": [],
            "unresolved_reason": "malformed_reply",
        }
        return state, None, {}, [], []

    reply_status = reply.get("status")
    if reply_status == "error":
        p_status, cap_state, perm_state, reason = _classify_provider_error(reply)
        state = {
            "provider": provider,
            "target": target,
            "provider_category": spec.category,
            "provider_status": p_status,
            "capability_state": cap_state,
            "permission_state": perm_state,
            "error_code": reason,
            "errno": reply.get("errno"),
            "winerror": reply.get("winerror"),
            "elevated_attempted": False,
            "observed_fields": {},
            "missing_fields": [],
            "unresolved_reason": reason,
        }
        return state, None, {}, [], []

    if reply_status != "ok":
        state = {
            "provider": provider,
            "target": target,
            "provider_category": spec.category,
            "provider_status": "malformed",
            "capability_state": "unknown",
            "permission_state": "unknown",
            "error_code": "invalid_reply_status",
            "elevated_attempted": False,
            "observed_fields": {},
            "missing_fields": [],
            "unresolved_reason": "invalid_reply_status",
        }
        return state, None, {}, [], []

    data = reply.get("data")
    if not isinstance(data, Mapping):
        state = {
            "provider": provider,
            "target": target,
            "provider_category": spec.category,
            "provider_status": "malformed",
            "capability_state": "unknown",
            "permission_state": "unknown",
            "error_code": "missing_data_object",
            "elevated_attempted": False,
            "observed_fields": {},
            "missing_fields": [],
            "unresolved_reason": "missing_data_object",
        }
        return state, None, {}, [], []

    retained, suppressed_vals, suppressed_paths, dropped_paths, missing = _sanitize_provider_data(
        data,
        allowed_fields=spec.allowed_fields,
        suppressed_fields=spec.suppressed_fields,
        provider_path=f"{path}.{provider}.{target}",
    )
    p_status = "partial" if missing else "observed"
    state = {
        "provider": provider,
        "target": target,
        "provider_category": spec.category,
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
        "provider": provider,
        "target": target,
        "category": spec.category,
        "status": p_status,
        "data": retained,
    }
    return state, raw_rec, suppressed_vals, suppressed_paths, dropped_paths


def _assert_catalog_safe(payload: Mapping[str, Any], target_schema: str) -> None:
    _, secret_hits, host_claim_hits = _scan_forbidden_inputs(payload, target_schema)
    if secret_hits:
        raise VmCatalogBoundaryError(
            f"Credential material forbidden in {target_schema}: {secret_hits}"
        )
    if host_claim_hits:
        raise VmCatalogBoundaryError(
            f"Guest-to-host claim keys forbidden in {target_schema}: {host_claim_hits}"
        )
    bad = sorted(k for k in payload if str(k).lower() in POLICY.FORBIDDEN_CATALOG_UNIT_KEYS)
    if bad:
        raise VmCatalogBoundaryError(
            f"Unit-specific keys {bad} forbidden in {target_schema}"
        )


def project_hardware_catalog(
    correlated_vm: Mapping[str, Any],
    *,
    admissible: bool,
    denial_reasons: list[str] | None = None,
    extra_fields: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Project unit-free virtual hardware profile metadata for ``hardware_catalog``."""
    entry: dict[str, Any] = {
        "target_schema": "hardware_catalog",
        "admissible": admissible,
        "denial_reasons": list(denial_reasons or []),
        "platform_matrix_name": correlated_vm.get("platform_matrix_name"),
        "asset_role": "virtual_machine_guest",
        "guest_os": correlated_vm.get("guest_os"),
        "guest_arch": correlated_vm.get("guest_arch"),
        "hypervisor_family_hint": correlated_vm.get("hypervisor_family_hint"),
        "hypervisor_hint_trust": correlated_vm.get("hypervisor_hint_trust"),
        "dmi_sys_vendor": correlated_vm.get("dmi_sys_vendor"),
        "dmi_product_name": correlated_vm.get("dmi_product_name"),
        "paravirt_drivers": list(correlated_vm.get("paravirt_drivers") or []),
    }
    if extra_fields:
        entry.update(extra_fields)
    _assert_catalog_safe(entry, "hardware_catalog")
    return entry


def project_software_catalog(
    correlated_vm: Mapping[str, Any],
    *,
    admissible: bool,
    extra_fields: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Project unit-free guest OS & guest-tools package metadata for ``software_catalog``."""
    entries: list[dict[str, Any]] = []
    rejected_entries: list[dict[str, Any]] = []

    guest_os_name = correlated_vm.get("guest_os_name")
    guest_os_version = correlated_vm.get("guest_os_version")
    guest_arch = correlated_vm.get("guest_arch")
    if guest_os_name:
        os_entry: dict[str, Any] = {
            "target_schema": "software_catalog",
            "product_kind": "guest_operating_system",
            "name": guest_os_name,
            "version": guest_os_version,
            "architecture": guest_arch,
            "admissible": admissible and guest_os_version is not None,
        }
        if extra_fields:
            os_entry.update(extra_fields)
        _assert_catalog_safe(os_entry, "software_catalog")
        if os_entry["admissible"]:
            entries.append(os_entry)
        else:
            rejected_entries.append(
                {
                    "name": guest_os_name,
                    "reasons": ["run_not_admissible" if not admissible else "missing_version"],
                }
            )

    tools_channel = correlated_vm.get("guest_tools_channel")
    tools_version = correlated_vm.get("guest_tools_version")
    if tools_channel:
        tools_entry: dict[str, Any] = {
            "target_schema": "software_catalog",
            "product_kind": "guest_integration_tools",
            "name": tools_channel,
            "version": tools_version,
            "architecture": guest_arch,
            "admissible": admissible and tools_version is not None,
        }
        if extra_fields:
            tools_entry.update(extra_fields)
        _assert_catalog_safe(tools_entry, "software_catalog")
        if tools_entry["admissible"]:
            entries.append(tools_entry)
        else:
            rejected_entries.append(
                {
                    "name": tools_channel,
                    "reasons": ["run_not_admissible" if not admissible else "missing_version"],
                }
            )

    return {
        "target_schema": "software_catalog",
        "admissible": admissible and len(entries) > 0,
        "entries": entries,
        "rejected_entries": rejected_entries,
    }


def assert_guest_cannot_promote_to_host(
    *,
    source_role: str,
    target_inventory_scope: str,
    authorized_hypervisor_api: bool = False,
) -> None:
    """Fail closed when a guest claim tries to become host inventory."""
    if source_role == "virtual_machine_guest" and target_inventory_scope == "host":
        raise VmInventoryContractError(
            "guest_to_host_promotion_forbidden",
            "A VM guest claim cannot implicitly create or update host inventory",
        )
    if target_inventory_scope == "host" and not authorized_hypervisor_api:
        raise VmInventoryContractError(
            "unauthorized_host_inventory_claim",
            "Host inventory requires an authorized tenant-scoped hypervisor management API",
        )


def assert_cross_platform_parity_forbidden(source_row: str, target_row: str) -> None:
    """Fail closed if VM guest evidence claims verification for Hypervisors/Containers/Cloud."""
    if source_row != target_row:
        raise VmInventoryContractError(
            "cross_platform_parity_forbidden",
            f"Evidence from {source_row!r} cannot verify or promote {target_row!r}",
        )


def _next_action_for_unresolved(provider: str, target: str, reason: str) -> str:
    if reason == "access_denied":
        return (
            f"Retain {provider}:{target} as denied/unknown under standard_user; "
            "do not escalate privileges or coerce denied fields."
        )
    if reason == "provider_or_node_absent":
        return (
            f"Retain {provider}:{target} as unavailable/unknown; verify optional guest "
            "channel only in an approved F3 VM lab."
        )
    if reason == "non_unique_template_or_zero":
        return (
            "Exclude non-unique template/zero SMBIOS UUID from device identity; "
            "anchor guest strictly on server-issued platform device_id."
        )
    if reason == "cloned_local_identifier_collision":
        return (
            "Keep collided device_id records distinct in user_data; review merge_candidate "
            "with operator evidence before any manual merge."
        )
    if reason == "missing_fields":
        return f"Keep missing fields on {provider}:{target} explicit null without inference."
    return f"Review unresolved input {provider}:{target} ({reason}) prior to F3 promotion."


def _evaluate_clone_state(
    *,
    tenant_id: str,
    device_id: str,
    enrollment_id: str | None,
    raw_smbios_uuid: str | None,
    raw_machine_id: str | None,
    raw_boot_id: str | None,
    raw_instance_uuid: str | None,
    is_template_snapshot: bool,
    prior_observations: list[Mapping[str, Any]],
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Assess cloned guest identity & duplicate collector credential conditions."""
    non_unique_uuid = is_template_snapshot or POLICY.is_non_unique_guest_uuid(raw_smbios_uuid)
    if non_unique_uuid:
        guest_uuid_uniqueness = "non_unique_template_or_zero"
    elif raw_smbios_uuid:
        guest_uuid_uniqueness = "present_unverified_local_uuid"
    else:
        guest_uuid_uniqueness = "absent"

    smbios_token = (
        _scoped_guest_token(tenant_id, "smbios_uuid", raw_smbios_uuid)
        if (raw_smbios_uuid and not non_unique_uuid)
        else None
    )
    machine_token = (
        _scoped_guest_token(tenant_id, "machine_id", raw_machine_id)
        if raw_machine_id
        else None
    )
    boot_token = (
        _scoped_guest_token(tenant_id, "vm_boot_id", raw_boot_id)
        if raw_boot_id
        else None
    )
    instance_token = (
        _scoped_guest_token(tenant_id, "vm_instance_uuid", raw_instance_uuid)
        if raw_instance_uuid
        else None
    )

    merge_candidates: list[str] = []
    clone_conflicts: list[dict[str, Any]] = []
    credential_clone_hit = False
    collided_fields: list[str] = []

    for prior in prior_observations:
        if not isinstance(prior, Mapping):
            continue
        prior_tenant = str(prior.get("tenant_id", "")).strip().lower()
        if prior_tenant != tenant_id:
            # Strict tenant isolation: never correlate or leak across tenant boundaries.
            continue
        prior_dev = str(prior.get("device_id", "")).strip().lower()
        prior_enroll = str(prior.get("enrollment_id", "") or "").strip()
        prior_boot = prior.get("vm_boot_id") or prior.get("boot_id")
        prior_boot_tok = (
            _scoped_guest_token(tenant_id, "vm_boot_id", str(prior_boot))
            if prior_boot
            else None
        )
        prior_inst = prior.get("vm_instance_uuid")
        prior_inst_tok = (
            _scoped_guest_token(tenant_id, "vm_instance_uuid", str(prior_inst))
            if prior_inst
            else None
        )

        # Case 1: Same platform device_id (or enrollment_id) used by two distinct guest boots/instances.
        same_device_or_enroll = (
            (prior_dev and prior_dev == device_id)
            or (enrollment_id and prior_enroll and prior_enroll == enrollment_id)
        )
        distinct_instance_marker = (
            (boot_token and prior_boot_tok and boot_token != prior_boot_tok)
            or (instance_token and prior_inst_tok and instance_token != prior_inst_tok)
        )
        if same_device_or_enroll and distinct_instance_marker:
            credential_clone_hit = True
            clone_conflicts.append(
                {
                    "code": "cloned_collector_credential",
                    "device_id": device_id,
                    "prior_device_id": prior_dev or None,
                    "reason": "distinct_guest_instance_reused_platform_credential",
                }
            )
            continue

        # Case 2: Different platform device_id in same tenant shares SMBIOS UUID or machine_id.
        if prior_dev and prior_dev != device_id:
            prior_smbios = prior.get("smbios_uuid") or prior.get("product_uuid")
            prior_machine = prior.get("machine_id") or prior.get("machine_guid")
            prior_smbios_tok = (
                _scoped_guest_token(tenant_id, "smbios_uuid", str(prior_smbios))
                if (prior_smbios and not POLICY.is_non_unique_guest_uuid(str(prior_smbios)))
                else None
            )
            prior_machine_tok = (
                _scoped_guest_token(tenant_id, "machine_id", str(prior_machine))
                if prior_machine
                else None
            )
            matched_here: list[str] = []
            if smbios_token and prior_smbios_tok and smbios_token == prior_smbios_tok:
                matched_here.append("smbios_uuid")
            if machine_token and prior_machine_tok and machine_token == prior_machine_tok:
                matched_here.append("machine_id")
            if matched_here:
                collided_fields.extend(matched_here)
                if prior_dev not in merge_candidates:
                    merge_candidates.append(prior_dev)

    if credential_clone_hit:
        assessment = {
            "clone_status": "cloned_collector_credential",
            "clone_suspected": True,
            "fence_required": True,
            "credential_revocation_required": True,
            "auto_merged": False,
            "merge_candidate_ids": merge_candidates,
            "collided_token_kinds": sorted(set(collided_fields)),
            "guest_uuid_uniqueness": guest_uuid_uniqueness,
            "scoped_tokens": {
                "smbios_uuid_token": smbios_token,
                "machine_id_token": machine_token,
                "boot_id_token": boot_token,
            },
        }
        return assessment, clone_conflicts

    if merge_candidates:
        clone_conflicts.append(
            {
                "code": "cloned_local_identifier_collision",
                "device_id": device_id,
                "merge_candidate_ids": list(merge_candidates),
                "collided_token_kinds": sorted(set(collided_fields)),
            }
        )
        classification = "cloned_local_identifier_collision"
    elif non_unique_uuid:
        classification = "non_unique_template_or_zero"
    else:
        classification = "unique_observed"

    assessment = {
        "clone_status": classification,
        "clone_suspected": bool(merge_candidates),
        "fence_required": False,
        "credential_revocation_required": False,
        "auto_merged": False,
        "merge_candidate_ids": merge_candidates,
        "collided_token_kinds": sorted(set(collided_fields)),
        "guest_uuid_uniqueness": guest_uuid_uniqueness,
        "scoped_tokens": {
            "smbios_uuid_token": smbios_token,
            "machine_id_token": machine_token,
            "boot_id_token": boot_token,
        },
    }
    return assessment, clone_conflicts


def evaluate_vm_guest_inventory(
    payload: Any,
    *,
    prior_observations: list[Mapping[str, Any]] | None = None,
) -> dict[str, Any]:
    """Evaluate a recorded VM guest inventory payload offline.

    Preserves platform device UUID separation, unverified hypervisor hints,
    cloned guest detection, strict guest-to-host boundary enforcement,
    explicit denied/unavailable provider states, and three-collection isolation.
    """
    if not isinstance(payload, Mapping):
        return _rejected_result(
            code="malformed_payload",
            path="$",
            detail="Top-level payload must be a JSON object",
        )

    raw_sha256 = _sha256_prefixed(payload)

    passive_hits, secret_hits, host_claim_hits = _scan_forbidden_inputs(payload)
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
            detail="Passive discovery forbids compute, VM control, or elevation actions",
            raw_sha256=raw_sha256,
        )
    if host_claim_hits or str(payload.get("target_inventory_scope", "guest")).strip().lower() == "host":
        hit_path = host_claim_hits[0] if host_claim_hits else "target_inventory_scope"
        return _rejected_result(
            code="guest_to_host_promotion_forbidden",
            path=hit_path,
            detail="Guest VM inventory cannot implicitly create, promote, or claim host inventory",
            raw_sha256=raw_sha256,
        )

    if payload.get("elevated") is True or str(payload.get("privilege_mode", "standard_user")) != "standard_user":
        return _rejected_result(
            code="escalation_forbidden",
            path="privilege_mode",
            detail="VM guest adapter requires unprivileged standard_user context",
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

    observed_dt = _parse_utc(payload.get("observed_at"))
    ingested_dt = _parse_utc(payload.get("ingested_at"))
    if observed_dt is None or ingested_dt is None or ingested_dt < observed_dt:
        return _rejected_result(
            code="invalid_timestamps",
            path="observed_at",
            detail="observed_at and ingested_at must be UTC RFC3339 timestamps with ingested_at >= observed_at",
            raw_sha256=raw_sha256,
        )

    guest_profile_id = str(payload.get("guest_profile", "")).strip()
    if guest_profile_id not in POLICY.GUEST_PROFILES:
        res = _rejected_result(
            code="unsupported_guest_profile",
            path="guest_profile",
            detail=f"Unsupported VM guest_profile {guest_profile_id!r}",
            raw_sha256=raw_sha256,
        )
        res["status"] = "unsupported"
        return res

    profile_spec = POLICY.GUEST_PROFILES[guest_profile_id]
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
    suppressed_values_all: dict[str, Any] = {}
    suppressed_fields: list[str] = []
    dropped_fields: list[str] = []
    unresolved_inputs: list[dict[str, Any]] = []

    for idx, entry in enumerate(providers_raw):
        state, raw_rec, suppressed_vals, suppressed_paths, dropped_paths = _evaluate_provider(
            entry, idx
        )
        provider_states.append(state)
        suppressed_values_all.update(suppressed_vals)
        suppressed_fields.extend(suppressed_paths)
        dropped_fields.extend(dropped_paths)
        if raw_rec is not None:
            raw_providers.append(raw_rec)
        if state["unresolved_reason"] is not None:
            unresolved_inputs.append(
                {
                    "provider": state["provider"],
                    "target": state["target"],
                    "category": state["provider_category"],
                    "state": state["provider_status"],
                    "reason_code": state["unresolved_reason"],
                    "missing_fields": list(state["missing_fields"]),
                    "next_action": _next_action_for_unresolved(
                        state["provider"], state["target"], state["unresolved_reason"]
                    ),
                }
            )

    # Extract per-provider observed fields.
    identity_fields: dict[str, Any] = {}
    cpuid_fields: dict[str, Any] = {}
    dmi_fields: dict[str, Any] = {}
    virt_fields: dict[str, Any] = {}
    os_fields: dict[str, Any] = {}
    tools_fields: dict[str, Any] = {}

    for st in provider_states:
        obs = st.get("observed_fields", {})
        if not obs:
            continue
        if st["provider"] == "platform_identity":
            identity_fields = obs
        elif st["provider"] == "cpuid_leaf":
            cpuid_fields = obs
        elif st["provider"] == "dmi_smbios":
            dmi_fields = obs
        elif st["provider"] == "virt_detector":
            virt_fields = obs
        elif st["provider"] == "guest_os_id":
            os_fields = obs
        elif st["provider"] == "hypervisor_hint_channel":
            tools_fields = obs

    tenant_id = str(payload["tenant_id"]).strip().lower()
    device_id = str(payload["device_id"]).strip().lower()

    # Verify platform_device_uuid consistency with envelope device_id.
    identity_conflicts: list[dict[str, Any]] = []
    if (
        "platform_device_uuid" in identity_fields
        and identity_fields["platform_device_uuid"] is not None
        and str(identity_fields["platform_device_uuid"]).strip().lower() != device_id
    ):
        identity_conflicts.append(
            {
                "code": "platform_device_uuid_mismatch",
                "envelope_device_id": device_id,
                "provider_platform_device_uuid": identity_fields["platform_device_uuid"],
            }
        )

    raw_smbios_uuid = (
        str(suppressed_values_all.get("product_uuid") or suppressed_values_all.get("smbios_uuid") or "").strip()
        or None
    )
    raw_machine_id = (
        str(suppressed_values_all.get("machine_id") or suppressed_values_all.get("machine_guid") or "").strip()
        or None
    )
    raw_boot_id = (
        str(suppressed_values_all.get("vm_boot_id") or suppressed_values_all.get("boot_id") or "").strip()
        or None
    )
    raw_instance_uuid = str(suppressed_values_all.get("vm_instance_uuid") or "").strip() or None
    enrollment_id = str(suppressed_values_all.get("enrollment_id") or "").strip() or None
    is_template_snapshot = bool(dmi_fields.get("is_template_snapshot"))

    if (
        raw_smbios_uuid is not None
        and raw_smbios_uuid.lower() == device_id
        and not POLICY.is_non_unique_guest_uuid(raw_smbios_uuid)
    ):
        identity_conflicts.append(
            {
                "code": "platform_uuid_collapsed_to_guest_smbios",
                "device_id": device_id,
            }
        )

    combined_prior: list[Mapping[str, Any]] = []
    if isinstance(payload.get("prior_tenant_observations"), list):
        combined_prior.extend(payload["prior_tenant_observations"])
    if prior_observations:
        combined_prior.extend(prior_observations)

    clone_assessment, clone_conflicts = _evaluate_clone_state(
        tenant_id=tenant_id,
        device_id=device_id,
        enrollment_id=enrollment_id,
        raw_smbios_uuid=raw_smbios_uuid,
        raw_machine_id=raw_machine_id,
        raw_boot_id=raw_boot_id,
        raw_instance_uuid=raw_instance_uuid,
        is_template_snapshot=is_template_snapshot,
        prior_observations=combined_prior,
    )

    if clone_assessment["clone_status"] == "cloned_collector_credential":
        return _rejected_result(
            code="cloned_collector_credential",
            path="device_id",
            detail="Duplicate platform device_id or enrollment credential across distinct guest instances requires revocation and re-enrollment",
            raw_sha256=raw_sha256,
            clone_state=clone_assessment,
        )

    if clone_assessment["clone_status"] == "non_unique_template_or_zero":
        unresolved_inputs.append(
            {
                "provider": "dmi_smbios",
                "target": "system_product",
                "category": "identity",
                "state": "partial",
                "reason_code": "non_unique_template_or_zero",
                "missing_fields": ["unique_smbios_uuid"],
                "next_action": _next_action_for_unresolved(
                    "dmi_smbios", "system_product", "non_unique_template_or_zero"
                ),
            }
        )
    elif clone_assessment["clone_status"] == "cloned_local_identifier_collision":
        unresolved_inputs.append(
            {
                "provider": "platform_identity",
                "target": "uad_device_uuid_state",
                "category": "identity",
                "state": "conflicting",
                "reason_code": "cloned_local_identifier_collision",
                "missing_fields": [],
                "next_action": _next_action_for_unresolved(
                    "platform_identity",
                    "uad_device_uuid_state",
                    "cloned_local_identifier_collision",
                ),
            }
        )

    # Evaluate hypervisor hints across CPUID, DMI, virt_detector, and tools channel.
    cpuid_info = POLICY.classify_cpuid_vendor(cpuid_fields.get("vendor_signature"))
    cpuid_present = cpuid_fields.get("hypervisor_present")
    dmi_family = POLICY.classify_dmi_hypervisor_hint(
        dmi_fields.get("sys_vendor"),
        dmi_fields.get("product_name"),
        dmi_fields.get("bios_vendor"),
    )
    virt_type_raw = virt_fields.get("virt_type")
    virt_family = (
        str(virt_type_raw).strip().lower()
        if isinstance(virt_type_raw, str)
        and virt_type_raw.strip().lower() not in ("", "none", "none_detected", "unknown")
        else "unknown"
    )
    tools_family_raw = tools_fields.get("reported_hypervisor_family")
    tools_family = (
        str(tools_family_raw).strip().lower()
        if isinstance(tools_family_raw, str) and tools_family_raw.strip().lower() not in ("", "unknown")
        else "unknown"
    )

    hint_sources: dict[str, str] = {}
    if cpuid_info["hypervisor_family"] not in ("unknown", "opaque"):
        hint_sources["cpuid_leaf"] = cpuid_info["hypervisor_family"]
    if dmi_family != "unknown":
        hint_sources["dmi_smbios"] = dmi_family
    if virt_family != "unknown":
        hint_sources["virt_detector"] = virt_family
    if tools_family != "unknown":
        hint_sources["hypervisor_hint_channel"] = tools_family

    # Allow qemu_tcg alongside kvm as compatible QEMU family; any other distinct families conflict.
    normalized_families = {
        ("kvm" if v == "qemu_tcg" else v) for v in hint_sources.values()
    }
    hint_conflicts: list[dict[str, Any]] = []
    if len(normalized_families) > 1:
        hint_conflicts.append(
            {
                "code": "hypervisor_hint_conflict",
                "hint_sources": dict(hint_sources),
            }
        )

    # Check architecture consistency if guest_os_id reports os_arch.
    if os_fields.get("os_arch") and str(os_fields["os_arch"]).strip() != profile_spec["os_arch"]:
        identity_conflicts.append(
            {
                "code": "guest_os_arch_conflict",
                "expected_os_arch": profile_spec["os_arch"],
                "observed_os_arch": os_fields["os_arch"],
            }
        )

    if hint_conflicts:
        hypervisor_family_hint = "conflicting"
        hypervisor_hint_trust = "conflicting_guest_hints"
    elif cpuid_present is False and not hint_sources:
        hypervisor_family_hint = "unknown"
        hypervisor_hint_trust = "unverified_or_absent"
    elif hint_sources:
        hypervisor_family_hint = next(iter(normalized_families))
        hypervisor_hint_trust = "guest_unverified_hint"
    elif cpuid_present is True:
        hypervisor_family_hint = "unknown"
        hypervisor_hint_trust = "guest_unverified_hint"
    else:
        hypervisor_family_hint = "unknown"
        hypervisor_hint_trust = "unverified_or_absent"

    observed_providers = [
        f"{st['provider']}:{st['target']}"
        for st in provider_states
        if st["provider_status"] in ("observed", "partial")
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

    correlated_vm = {
        "guest_profile": guest_profile_id,
        "platform_matrix_name": profile_spec["platform_matrix_name"],
        "asset_role": "virtual_machine_guest",
        "guest_os": profile_spec["guest_os"],
        "guest_arch": profile_spec["guest_arch"],
        "os_arch": profile_spec["os_arch"],
        "platform_device_uuid": device_id,
        "credential_generation": identity_fields.get("credential_generation"),
        "enrollment_mode": identity_fields.get("enrollment_mode"),
        "cpuid_hypervisor_present": cpuid_present,
        "cpuid_vendor_signature": cpuid_info["raw_signature"],
        "hypervisor_family_hint": hypervisor_family_hint,
        "hypervisor_hint_trust": hypervisor_hint_trust,
        "hint_sources": hint_sources,
        "dmi_sys_vendor": dmi_fields.get("sys_vendor"),
        "dmi_product_name": dmi_fields.get("product_name"),
        "dmi_bios_vendor": dmi_fields.get("bios_vendor"),
        "paravirt_drivers": list(virt_fields.get("paravirt_drivers") or []),
        "guest_os_name": os_fields.get("os_name"),
        "guest_os_version": os_fields.get("os_version"),
        "guest_tools_channel": tools_fields.get("channel_type"),
        "guest_tools_version": tools_fields.get("guest_tools_version"),
        "privilege_mode": "standard_user",
        "elevated": False,
        "observed_providers": observed_providers,
        "denied_providers": denied_providers,
        "unavailable_providers": unavailable_providers,
        "unsupported_providers": unsupported_providers,
        "malformed_providers": malformed_providers,
    }

    all_conflicts = identity_conflicts + clone_conflicts + hint_conflicts

    quality_reasons: list[str] = []
    if denied_providers:
        quality_reasons.append("provider_access_denied")
    if unavailable_providers:
        quality_reasons.append("provider_unavailable")
    if any(st["provider_status"] == "partial" for st in provider_states):
        quality_reasons.append("partial_provider_fields")
    if clone_assessment["clone_status"] == "non_unique_template_or_zero":
        quality_reasons.append("non_unique_template_or_zero_uuid")
    if clone_conflicts:
        quality_reasons.append("cloned_guest_identity_collision")
    if hint_conflicts:
        quality_reasons.append("hypervisor_hint_conflict")
    if identity_conflicts:
        quality_reasons.append("platform_identity_conflict")
    if unsupported_providers:
        quality_reasons.append("unsupported_provider_refused")
    if malformed_providers:
        quality_reasons.append("malformed_provider_reply")
    if hypervisor_hint_trust == "unverified_or_absent" and not all_conflicts:
        quality_reasons.append("hypervisor_signals_absent_or_unverified")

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
    elif not observed_providers or hypervisor_hint_trust == "unverified_or_absent":
        overall_status = "unknown"
        quality_state = "unknown"
        counts_as_pass = False
    elif (
        denied_providers
        or unavailable_providers
        or any(st["provider_status"] == "partial" for st in provider_states)
        or clone_assessment["clone_status"] == "non_unique_template_or_zero"
    ):
        overall_status = "partial"
        quality_state = "partial"
        counts_as_pass = True
    else:
        overall_status = "complete"
        quality_state = "observed"
        counts_as_pass = True

    if not quality_reasons:
        quality_reasons.append("all_approved_guest_providers_observed")

    case_id = str(payload.get("case_id") or payload["observation_id"])
    # Ensure normalized_value keeps guest identity tokens (HMAC) and never raw SMBIOS UUID / machine_id.
    normalized_value = {
        "guest_profile": guest_profile_id,
        "platform_matrix_name": profile_spec["platform_matrix_name"],
        "os_arch": profile_spec["os_arch"],
        "asset_role": "virtual_machine_guest",
        "correlated_vm": correlated_vm,
        "clone_assessment": clone_assessment,
        "host_inventory_boundary": {
            "asset_role": "virtual_machine_guest",
            "host_inventory_claimed": False,
            "host_inventory_created": False,
            "host_inventory_updated": False,
            "host_association_state": "unverified_guest_hint_only",
            "host_attribution_requires": "authorized_tenant_hypervisor_api",
        },
        "provider_states": provider_states,
        "unresolved_inputs": unresolved_inputs,
        "raw_payload_sha256": raw_sha256,
        "suppressed_fields": sorted(set(suppressed_fields)),
    }
    raw_value = {
        "guest_profile": guest_profile_id,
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
        "source_record_id": f"vm-guest:{case_id}",
        "device_id": device_id,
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
        hw_denial_reasons.extend(c["code"] for c in all_conflicts)
    if unsupported_providers:
        hw_denial_reasons.append("unsupported_provider_refused")
    if malformed_providers:
        hw_denial_reasons.append("malformed_provider_reply")
    if hypervisor_hint_trust == "unverified_or_absent":
        hw_denial_reasons.append("hypervisor_signals_absent_or_unverified")

    hw_admissible = len(hw_denial_reasons) == 0
    hardware_catalog = project_hardware_catalog(
        correlated_vm,
        admissible=hw_admissible,
        denial_reasons=sorted(set(hw_denial_reasons)),
    )
    software_catalog = project_software_catalog(
        correlated_vm,
        admissible=hw_admissible,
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
        "unresolved_inputs": unresolved_inputs,
        "correlated_vm": correlated_vm,
        "clone_assessment": clone_assessment,
        "host_inventory_boundary": {
            "asset_role": "virtual_machine_guest",
            "host_inventory_claimed": False,
            "host_inventory_created": False,
            "host_inventory_updated": False,
            "host_association_state": "unverified_guest_hint_only",
            "host_attribution_requires": "authorized_tenant_hypervisor_api",
        },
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
    """Load the synthetic VM guest inventory fixture bundle."""
    return json.loads(Path(path).read_text(encoding="utf-8"))


def render_case_matrix_table(fixture: Mapping[str, Any]) -> str:
    """Render a deterministic Markdown table of all cases in the fixture bundle."""
    lines = [
        "| Case ID | Guest Profile | Expected Status | Quality State | Clone Status | Host Inventory Created |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for case in fixture["cases"]:
        res = evaluate_vm_guest_inventory(case)
        qual = res["observation"]["quality"]["state"] if res["observation"] else "rejected"
        clone_status = res["clone_assessment"]["clone_status"]
        host_created = str(res["host_inventory_boundary"]["host_inventory_created"]).lower()
        lines.append(
            f"| `{case['case_id']}` | `{case.get('guest_profile', 'n/a')}` | `{res['status']}` "
            f"| `{qual}` | `{clone_status}` | `{host_created}` |"
        )
    return "\n".join(lines)
