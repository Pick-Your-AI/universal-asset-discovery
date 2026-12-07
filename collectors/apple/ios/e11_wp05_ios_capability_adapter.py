"""Offline iOS capability adapter for permitted device signals (UAD-E11-WP05-T01).

Stdlib only (Python 3.12+). Never contacts a live device, never opens an MDM
session, and never infers presence outside the permitted scope.

Core guarantees:
- Returns documented OS and device descriptors from permitted surfaces.
- Explicitly marks device-wide software inventory ``unavailable`` to ordinary
  sandboxed iOS apps (``app_sandbox_isolation``), never inferring full device
  software from ``LSApplicationQueriesSchemes`` or absent data.
- Enforces restricted field checks (``UIDevice.name`` entitlement on iOS 16+,
  hardware identifiers withheld under ordinary apps and BYOD User Enrollment).
- Keeps unit identifiers and tenant/device IDs strictly inside ``user_data``,
  never in ``hardware_catalog`` or ``software_catalog`` projections.
- Enforces passive-only Phase 1 rules (zero device-control or workload commands,
  separate compute opt-in required).
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import sys
from typing import Any
import uuid


def _load_policy_module() -> Any:
    mod_name = "e11_wp05_ios_capability_policy"
    existing = sys.modules.get(mod_name)
    if existing is not None:
        return existing
    target = Path(__file__).resolve().with_name(f"{mod_name}.py")
    spec = importlib.util.spec_from_file_location(mod_name, target)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot load {target}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


policy = _load_policy_module()

SCHEMA_VERSION = "1.0.0"
COLLECTOR_VERSION = "ios-capability-adapter-1.0.0"
SOURCE = "apple_ios"

STATUS_COMPLETE = "complete"
STATUS_PARTIAL = "partial"
STATUS_DENIED = "denied"
STATUS_UNAVAILABLE = "unavailable"
STATUS_UNSUPPORTED = "unsupported"
STATUS_MALFORMED = "malformed"
STATUSES = frozenset(
    {
        STATUS_COMPLETE,
        STATUS_PARTIAL,
        STATUS_DENIED,
        STATUS_UNAVAILABLE,
        STATUS_UNSUPPORTED,
        STATUS_MALFORMED,
    }
)

REASON_PASSIVE_VIOLATION = "passive_phase1_violation"
REASON_COMPUTE_OPT_IN_DISALLOWED = "compute_opt_in_disallowed_for_passive_discovery"
REASON_CONSENT_MISSING = "consent_missing"
REASON_UNSUPPORTED_ENROLLMENT = "unsupported_enrollment_mode"
REASON_MDM_REQUIRES_ENROLLMENT = "mdm_channel_requires_enrollment"
REASON_MDM_ROUTE_DISABLED = "management_route_disabled"
REASON_APP_SANDBOX = "app_sandbox_isolation"
REASON_ENTITLEMENT_REQUIRED = "entitlement_required"
REASON_RESTRICTED_ID_REDACTED = "restricted_identifier_redacted"
REASON_URL_SCHEME_LIMIT = "url_scheme_query_limit_exceeded"
REASON_HARDWARE_WITHHELD = "hardware_identifiers_withheld"
REASON_UNEXPECTED_HARDWARE = "unexpected_hardware_identifiers"
REASON_MANAGED_APPS_ONLY = "managed_apps_only_required"
REASON_ENROLLMENT_MISMATCH = "enrollment_mode_mismatch"
REASON_MISSING_ENROLLMENT_ID = "missing_enrollment_id"
REASON_MISSING_UDID = "missing_udid"
REASON_PAYLOAD_NOT_OBJECT = "payload_not_an_object"
REASON_MISSING_DESCRIPTORS = "missing_required_descriptors"
REASON_MISSING_MDM_BLOCK = "missing_mdm_response_block"
REASON_APP_ITEM_INVALID = "application_item_not_an_object"
REASON_APPLICATION_LIMIT = "application_limit"

REQUIRED_FIXTURE_TAGS = frozenset(
    {
        "unmanaged",
        "managed_byod",
        "managed_supervised",
        "restricted_field",
        "negative_control",
        "passive_only",
        "malformed",
    }
)
ALLOWED_FIXTURE_TAGS = REQUIRED_FIXTURE_TAGS | frozenset(
    {"ipados", "redacted", "entitled", "ordinary_app", "authorized_mdm", "url_schemes"}
)

FIXTURE_FIELDS = frozenset(
    {"synthetic", "description", "ios_capability", "base_scope", "cases"}
)
IOS_META_FIELDS = frozenset(
    {"pinned_platform", "documentation_read_at", "project_platforms", "platform_matrix_status"}
)
CASE_FIELDS = frozenset({"id", "scope", "payload", "expected", "tags"})
CASE_OPTIONAL_FIELDS = frozenset({"notes"})
EXPECTED_FIELDS = frozenset(
    {
        "status",
        "partial_reasons",
        "device_wide_software_available",
        "installed_applications_scope",
        "device_descriptors",
        "self_app_bundle",
        "restricted_fields",
        "enrollment_identifiers",
        "redacted_fields",
        "user_data_fields",
    }
)

_UUID_RE = re.compile(r"^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$")
_UTC_TS_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$")
_CASE_ID_RE = re.compile(r"^[a-z][a-z0-9]*(?:-[a-z0-9]+)*$")

_SECRET_LIKE_KEYS = frozenset(
    {
        "PushToken",
        "FDE_PersonalRecoveryKeyCMS",
        "BootstrapToken",
        "RecoveryLockPassword",
        "password",
        "secret",
        "token",
        "private_key",
        "api_key",
    }
)
_ORDINARY_APP_FORBIDDEN_HW_KEYS = (
    policy.RESTRICTED_HARDWARE_IDS | policy.MDM_HARDWARE_USER_DATA | policy.MDM_ENVELOPE_RETAINED
)


class IosContractError(ValueError):
    """Raised when an iOS scope, payload contract, or fixture is invalid."""


def _parse_utc(value: Any, field_name: str) -> datetime:
    if not isinstance(value, str) or not _UTC_TS_RE.fullmatch(value):
        raise IosContractError(
            f"{field_name} must be an ISO-8601 UTC timestamp ending in Z"
        )
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00")).astimezone(timezone.utc)
    except ValueError as exc:
        raise IosContractError(f"{field_name} is not a valid timestamp") from exc


@dataclass(frozen=True)
class IosQueryScope:
    """Validated query context retained verbatim with every emitted record."""

    tenant_id: str
    device_id: str
    source_id: str
    platform: str
    os_version: str
    enrollment_mode: str
    channel: str
    queried_at: str
    ingested_at: str
    action: str = "passive_read"
    entitlements: tuple[str, ...] = ()
    managed_apps_only: bool | None = None
    consent_granted: bool = True
    compute_opt_in_granted: bool = False
    management_route_authorized: bool = False

    def __post_init__(self) -> None:
        for name, val in (
            ("tenant_id", self.tenant_id),
            ("device_id", self.device_id),
            ("source_id", self.source_id),
        ):
            if not isinstance(val, str) or not _UUID_RE.fullmatch(val):
                raise IosContractError(f"{name} must be a lowercase UUID")
        if self.platform not in policy.PROJECT_PLATFORMS:
            raise IosContractError(f"unsupported platform {self.platform!r}")
        try:
            policy.parse_os_version(self.os_version)
        except ValueError as exc:
            raise IosContractError(str(exc)) from exc
        if self.enrollment_mode not in policy.ALL_ENROLLMENT_MODES:
            raise IosContractError(
                f"unsupported enrollment_mode {self.enrollment_mode!r}"
            )
        if self.channel not in policy.CHANNELS:
            raise IosContractError(f"unsupported channel {self.channel!r}")
        queried_dt = _parse_utc(self.queried_at, "queried_at")
        ingested_dt = _parse_utc(self.ingested_at, "ingested_at")
        if ingested_dt < queried_dt:
            raise IosContractError("ingested_at cannot precede queried_at")
        if not isinstance(self.action, str) or not self.action:
            raise IosContractError("action must be a non-empty string")
        if not isinstance(self.entitlements, tuple) or not all(
            isinstance(e, str) and e for e in self.entitlements
        ):
            raise IosContractError("entitlements must be a tuple of non-empty strings")
        if self.managed_apps_only is not None and not isinstance(
            self.managed_apps_only, bool
        ):
            raise IosContractError("managed_apps_only must be null or a boolean")
        for flag_name, flag_val in (
            ("consent_granted", self.consent_granted),
            ("compute_opt_in_granted", self.compute_opt_in_granted),
            ("management_route_authorized", self.management_route_authorized),
        ):
            if not isinstance(flag_val, bool):
                raise IosContractError(f"{flag_name} must be a boolean")

    def to_dict(self) -> dict[str, Any]:
        return {
            "tenant_id": self.tenant_id,
            "device_id": self.device_id,
            "source_id": self.source_id,
            "platform": self.platform,
            "os_version": self.os_version,
            "enrollment_mode": self.enrollment_mode,
            "channel": self.channel,
            "queried_at": self.queried_at,
            "ingested_at": self.ingested_at,
            "action": self.action,
            "entitlements": list(self.entitlements),
            "managed_apps_only": self.managed_apps_only,
            "consent_granted": self.consent_granted,
            "compute_opt_in_granted": self.compute_opt_in_granted,
            "management_route_authorized": self.management_route_authorized,
        }


@dataclass(frozen=True)
class IosCapabilityReport:
    """Normalized offline record produced by the iOS capability adapter."""

    scope: IosQueryScope
    status: str
    partial_reasons: tuple[str, ...]
    device_descriptors: Mapping[str, Any]
    self_app_bundle: Mapping[str, Any]
    url_scheme_probes: Mapping[str, Any] | None
    device_wide_software: Mapping[str, Any]
    restricted_fields: Mapping[str, Mapping[str, Any]]
    enrollment_identifiers: Mapping[str, Any]
    redacted_fields: tuple[str, ...]
    user_data_fields: tuple[str, ...]
    unverified_fields: tuple[str, ...]
    capability_dispositions: Mapping[str, Mapping[str, Any]]
    observation_envelope: Mapping[str, Any]
    source_record_id: str
    raw_sha256: str
    platform_matrix_status: str = policy.PLATFORM_MATRIX_STATUS
    passive_discovery_only: bool = True
    zero_device_control_commands: bool = True
    compute_opt_in_granted: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "source": SOURCE,
            "source_record_id": self.source_record_id,
            "raw_sha256": self.raw_sha256,
            "collection": "user_data",
            "platform_matrix_status": self.platform_matrix_status,
            "query_scope": self.scope.to_dict(),
            "status": self.status,
            "partial_reasons": list(self.partial_reasons),
            "device_descriptors": dict(self.device_descriptors),
            "self_app_bundle": dict(self.self_app_bundle),
            "url_scheme_probes": dict(self.url_scheme_probes)
            if self.url_scheme_probes is not None
            else None,
            "device_wide_software": {
                **self.device_wide_software,
                "installed_applications": [
                    dict(app) for app in self.device_wide_software["installed_applications"]
                ]
                if self.device_wide_software.get("installed_applications") is not None
                else None,
            },
            "restricted_fields": {
                k: dict(v) for k, v in self.restricted_fields.items()
            },
            "enrollment_identifiers": dict(self.enrollment_identifiers),
            "redacted_fields": list(self.redacted_fields),
            "user_data_fields": list(self.user_data_fields),
            "unverified_fields": list(self.unverified_fields),
            "capability_dispositions": {
                k: dict(v) for k, v in self.capability_dispositions.items()
            },
            "observation_envelope": dict(self.observation_envelope),
            "passive_discovery_only": self.passive_discovery_only,
            "zero_device_control_commands": self.zero_device_control_commands,
            "compute_opt_in_granted": self.compute_opt_in_granted,
        }


def _canonical_bytes(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), default=str).encode(
        "utf-8"
    )


def _sha256_prefixed(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def _deterministic_uuid(seed: str) -> str:
    digest = bytearray(hashlib.sha256(seed.encode("utf-8")).digest()[:16])
    digest[6] = (digest[6] & 0x0F) | 0x40
    digest[8] = (digest[8] & 0x3F) | 0x80
    return str(uuid.UUID(bytes=bytes(digest)))


def _user_data_paths(value: Any, prefix: str = "") -> list[str]:
    paths: list[str] = []
    if isinstance(value, Mapping):
        for key, item in value.items():
            path = f"{prefix}.{key}" if prefix else str(key)
            if isinstance(item, (Mapping, list, tuple)):
                paths.extend(_user_data_paths(item, path))
            elif item is not None and policy.catalog_admission(path) == "user_data_only":
                paths.append(path)
    elif isinstance(value, (list, tuple)):
        for index, item in enumerate(value):
            paths.extend(_user_data_paths(item, f"{prefix}[{index}]"))
    return paths


def _retain(
    payload: Mapping[str, Any], allowed: frozenset[str]
) -> tuple[dict[str, Any], set[str]]:
    retained = {key: payload[key] for key in sorted(payload) if key in allowed}
    dropped = {str(key) for key in payload if key not in allowed}
    return retained, dropped


def _redact_mapping_for_raw(
    value: Any, redact_keys: set[str] | frozenset[str]
) -> Any:
    if isinstance(value, Mapping):
        out: dict[str, Any] = {}
        for k in sorted(value):
            if str(k) in redact_keys or str(k) in _SECRET_LIKE_KEYS:
                out[str(k)] = "[REDACTED-SYNTHETIC]"
            else:
                out[str(k)] = _redact_mapping_for_raw(value[k], redact_keys)
        return out
    if isinstance(value, list):
        return [_redact_mapping_for_raw(item, redact_keys) for item in value]
    return value


def _quality_state(status: str) -> str:
    if status == STATUS_COMPLETE:
        return "observed"
    if status == STATUS_PARTIAL:
        return "partial"
    return "unknown"


def _build_report(
    scope: IosQueryScope,
    payload: Any,
    *,
    status: str,
    partial_reasons: tuple[str, ...],
    device_descriptors: Mapping[str, Any] | None = None,
    self_app_bundle: Mapping[str, Any] | None = None,
    url_scheme_probes: Mapping[str, Any] | None = None,
    device_wide_software: Mapping[str, Any],
    restricted_fields: Mapping[str, Mapping[str, Any]] | None = None,
    enrollment_identifiers: Mapping[str, Any] | None = None,
    redacted_fields: set[str] | None = None,
    dispositions: Mapping[str, Mapping[str, Any]],
) -> IosCapabilityReport:
    if status not in STATUSES:
        raise IosContractError(f"unknown status {status!r}")
    raw_bytes = _canonical_bytes(payload)
    raw_sha = _sha256_prefixed(raw_bytes)
    source_record_id = f"apple-ios:{scope.channel}:{scope.enrollment_mode}:{raw_sha[7:23]}"

    descriptors = dict(device_descriptors or {})
    self_app = dict(self_app_bundle or {})
    enrollment = dict(enrollment_identifiers or {})
    restricted = {k: dict(v) for k, v in sorted((restricted_fields or {}).items())}
    redacted = tuple(sorted(redacted_fields or ()))

    provisional = {
        "query_scope": {
            "tenant_id": scope.tenant_id,
            "device_id": scope.device_id,
            "source_id": scope.source_id,
        },
        "device_descriptors": descriptors,
        "self_app_bundle": self_app,
        "installed_applications": list(device_wide_software.get("installed_applications") or ()),
        "enrollment_identifiers": enrollment,
    }
    user_data_fields = tuple(sorted(_user_data_paths(provisional)))

    unverified = [
        "platform_matrix.iphone",
        "platform_matrix.ipad",
    ]
    if not device_wide_software.get("device_wide_software_available", False):
        unverified.append("device_wide_software_inventory")
    for field_name in sorted(restricted):
        unverified.append(f"restricted.{field_name}")

    redact_for_raw = set(redacted) | set(_ORDINARY_APP_FORBIDDEN_HW_KEYS) | set(_SECRET_LIKE_KEYS)
    if scope.enrollment_mode != policy.SUPERVISED or scope.channel != policy.CHANNEL_AUTHORIZED_MDM:
        raw_safe = _redact_mapping_for_raw(payload, redact_for_raw)
    else:
        raw_safe = _redact_mapping_for_raw(payload, set(redacted) | set(_SECRET_LIKE_KEYS))

    normalized = {
        "platform": scope.platform,
        "enrollment_mode": scope.enrollment_mode,
        "channel": scope.channel,
        "status": status,
        "device_descriptors": descriptors,
        "self_app_bundle": self_app,
        "device_wide_software_available": bool(
            device_wide_software.get("device_wide_software_available", False)
        ),
        "installed_applications_scope": device_wide_software.get(
            "installed_applications_scope", "none"
        ),
    }

    quality_reasons = list(partial_reasons) or ["documented_ios_signals_observed"]
    envelope = {
        "source_id": scope.source_id,
        "source_record_id": source_record_id,
        "device_id": scope.device_id,
        "observation_id": _deterministic_uuid(
            f"{scope.source_id}|{source_record_id}|{scope.device_id}"
        ),
        "observed_at": scope.queried_at,
        "ingested_at": scope.ingested_at,
        "collector_version": COLLECTOR_VERSION,
        "schema_version": SCHEMA_VERSION,
        "raw_value": raw_safe,
        "normalized_value": normalized,
        "catalog_id": None,
        "match_confidence": None,
        "quality": {
            "state": _quality_state(status),
            "reasons": quality_reasons,
        },
    }

    return IosCapabilityReport(
        scope=scope,
        status=status,
        partial_reasons=tuple(partial_reasons),
        device_descriptors=descriptors,
        self_app_bundle=self_app,
        url_scheme_probes=dict(url_scheme_probes) if url_scheme_probes is not None else None,
        device_wide_software=dict(device_wide_software),
        restricted_fields=restricted,
        enrollment_identifiers=enrollment,
        redacted_fields=redacted,
        user_data_fields=user_data_fields,
        unverified_fields=tuple(unverified),
        capability_dispositions=dispositions,
        observation_envelope=envelope,
        source_record_id=source_record_id,
        raw_sha256=raw_sha,
    )


def _unavailable_software_block(
    *,
    status: str,
    reason_code: str,
    scope_label: str = "none",
) -> dict[str, Any]:
    return {
        "status": status,
        "reason_code": reason_code,
        "device_wide_software_available": False,
        "installed_applications_scope": scope_label,
        "installed_applications": None,
        "inferred": False,
        "uninstall_inferred": False,
    }


def _handle_ordinary_app(
    payload: Mapping[str, Any],
    scope: IosQueryScope,
    dispositions: Mapping[str, Mapping[str, Any]],
) -> IosCapabilityReport:
    reasons: list[str] = [REASON_APP_SANDBOX]
    redacted: set[str] = set()
    restricted: dict[str, dict[str, Any]] = {}

    raw_descriptors = payload.get("device_descriptors")
    if not isinstance(raw_descriptors, Mapping):
        return _build_report(
            scope,
            payload,
            status=STATUS_MALFORMED,
            partial_reasons=(REASON_MISSING_DESCRIPTORS,),
            device_wide_software=_unavailable_software_block(
                status=policy.STATUS_UNAVAILABLE, reason_code=REASON_APP_SANDBOX
            ),
            dispositions=dispositions,
        )

    descriptors, dropped_desc = _retain(raw_descriptors, policy.ORDINARY_APP_DESCRIPTORS)
    redacted |= dropped_desc

    # Strip any restricted hardware identifiers if smuggled inside device_descriptors or top level.
    for container in (payload, raw_descriptors):
        for hw_key in sorted(_ORDINARY_APP_FORBIDDEN_HW_KEYS | _SECRET_LIKE_KEYS):
            if hw_key in container:
                descriptors.pop(hw_key, None)
                redacted.add(hw_key)
                if hw_key in policy.RESTRICTED_HARDWARE_IDS or hw_key in policy.MDM_HARDWARE_USER_DATA:
                    restricted[hw_key] = {
                        "status": policy.STATUS_UNAVAILABLE,
                        "reason_code": REASON_APP_SANDBOX,
                        "inferred": False,
                    }
                    if REASON_RESTRICTED_ID_REDACTED not in reasons:
                        reasons.append(REASON_RESTRICTED_ID_REDACTED)

    # Check required baseline OS descriptors (UIDevice + ProcessInfo basics).
    for req_key in ("os_name", "os_version", "device_model"):
        if not isinstance(descriptors.get(req_key), str) or not descriptors[req_key]:
            return _build_report(
                scope,
                payload,
                status=STATUS_MALFORMED,
                partial_reasons=(REASON_MISSING_DESCRIPTORS,),
                device_wide_software=_unavailable_software_block(
                    status=policy.STATUS_UNAVAILABLE, reason_code=REASON_APP_SANDBOX
                ),
                redacted_fields=redacted,
                dispositions=dispositions,
            )

    # Enforce iOS 16+ UIDevice.name entitlement check.
    name_disp = dispositions["user_assigned_device_name"]
    if "user_assigned_device_name" in descriptors:
        if name_disp["status"] != policy.STATUS_AVAILABLE:
            descriptors.pop("user_assigned_device_name", None)
            redacted.add("user_assigned_device_name")
            restricted["user_assigned_device_name"] = {
                "status": name_disp["status"],
                "reason_code": name_disp["evidence"]["reason_code"],
                "inferred": False,
            }
            if REASON_ENTITLEMENT_REQUIRED not in reasons:
                reasons.append(REASON_ENTITLEMENT_REQUIRED)
    elif name_disp["status"] != policy.STATUS_AVAILABLE:
        restricted["user_assigned_device_name"] = {
            "status": name_disp["status"],
            "reason_code": name_disp["evidence"]["reason_code"],
            "inferred": False,
        }
        if REASON_ENTITLEMENT_REQUIRED not in reasons:
            reasons.append(REASON_ENTITLEMENT_REQUIRED)

    # Ordinary apps can never claim device-wide hardware IDs; record standard restricted markers.
    for hw_name in ("serial_number", "udid", "imei", "wifi_mac"):
        restricted.setdefault(
            hw_name,
            {
                "status": policy.STATUS_UNAVAILABLE,
                "reason_code": REASON_APP_SANDBOX,
                "inferred": False,
            },
        )

    # Self-app bundle metadata (Bundle.main) only.
    self_app: dict[str, Any] = {}
    raw_self = payload.get("self_app_bundle")
    if isinstance(raw_self, Mapping):
        self_app, dropped_self = _retain(raw_self, policy.SELF_APP_RETAINED)
        redacted |= dropped_self

    # Optional bounded LSApplicationQueriesSchemes probe (<= 50 schemes; never device-wide inventory).
    url_probes: dict[str, Any] | None = None
    raw_schemes = payload.get("declared_url_schemes")
    if isinstance(raw_schemes, list):
        clean_schemes = [str(s) for s in raw_schemes if isinstance(s, str) and s]
        truncated = len(clean_schemes) > policy.MAX_URL_QUERY_SCHEMES
        if truncated:
            clean_schemes = clean_schemes[: policy.MAX_URL_QUERY_SCHEMES]
            reasons.append(REASON_URL_SCHEME_LIMIT)
        url_probes = {
            "declared_schemes": clean_schemes,
            "max_schemes": policy.MAX_URL_QUERY_SCHEMES,
            "truncated": truncated,
            "not_device_wide_inventory": True,
        }

    # Drop any other top-level unpermitted keys by name.
    allowed_top = {"device_descriptors", "self_app_bundle", "declared_url_schemes", "attestation"}
    for key in payload:
        if key not in allowed_top:
            redacted.add(str(key))

    sw_block = _unavailable_software_block(
        status=policy.STATUS_UNAVAILABLE,
        reason_code=REASON_APP_SANDBOX,
        scope_label="self_app_only" if self_app else "none",
    )
    sw_block["device_wide_software_available"] = False
    restricted["device_wide_software_inventory"] = {
        "status": policy.STATUS_UNAVAILABLE,
        "reason_code": REASON_APP_SANDBOX,
        "inferred": False,
    }

    return _build_report(
        scope,
        payload,
        status=STATUS_PARTIAL,
        partial_reasons=tuple(reasons),
        device_descriptors=descriptors,
        self_app_bundle=self_app,
        url_scheme_probes=url_probes,
        device_wide_software=sw_block,
        restricted_fields=restricted,
        redacted_fields=redacted,
        dispositions=dispositions,
    )


def _handle_authorized_mdm(
    payload: Mapping[str, Any],
    scope: IosQueryScope,
    dispositions: Mapping[str, Mapping[str, Any]],
) -> IosCapabilityReport:
    if scope.enrollment_mode == policy.UNMANAGED:
        return _build_report(
            scope,
            payload,
            status=STATUS_UNSUPPORTED,
            partial_reasons=(REASON_MDM_REQUIRES_ENROLLMENT,),
            device_wide_software=_unavailable_software_block(
                status=policy.STATUS_UNAVAILABLE, reason_code=REASON_APP_SANDBOX
            ),
            dispositions=dispositions,
        )
    if not scope.management_route_authorized:
        return _build_report(
            scope,
            payload,
            status=STATUS_UNAVAILABLE,
            partial_reasons=(REASON_MDM_ROUTE_DISABLED,),
            device_wide_software=_unavailable_software_block(
                status=policy.STATUS_UNAVAILABLE, reason_code=REASON_MDM_ROUTE_DISABLED
            ),
            dispositions=dispositions,
        )

    reasons: list[str] = []
    redacted: set[str] = set()
    restricted: dict[str, dict[str, Any]] = {}
    enrollment = {
        key: payload[key]
        for key in sorted(payload)
        if key in policy.MDM_ENVELOPE_RETAINED
    }

    raw_dev = payload.get("QueryResponses")
    if not isinstance(raw_dev, Mapping):
        return _build_report(
            scope,
            payload,
            status=STATUS_MALFORMED,
            partial_reasons=(REASON_MISSING_MDM_BLOCK,),
            device_wide_software=_unavailable_software_block(
                status=policy.STATUS_UNAVAILABLE, reason_code=REASON_MISSING_MDM_BLOCK
            ),
            dispositions=dispositions,
        )

    descriptors, dropped_dev = _retain(raw_dev, policy.MDM_DEVICE_INFO_RETAINED)
    redacted |= dropped_dev

    if scope.enrollment_mode == policy.BYOD_USER_ENROLLMENT:
        leaked_hw = set(descriptors) & policy.MDM_HARDWARE_USER_DATA
        for key in leaked_hw:
            del descriptors[key]
        redacted |= leaked_hw
        for key in set(enrollment) & policy.MDM_HARDWARE_USER_DATA:
            del enrollment[key]
            redacted.add(key)
        reasons.append(REASON_HARDWARE_WITHHELD)
        if leaked_hw:
            reasons.append(REASON_UNEXPECTED_HARDWARE)
        if "EnrollmentID" not in enrollment:
            reasons.append(REASON_MISSING_ENROLLMENT_ID)
        for hw_name in sorted(policy.RESTRICTED_HARDWARE_IDS):
            restricted[hw_name] = {
                "status": policy.STATUS_RESTRICTED,
                "reason_code": REASON_HARDWARE_WITHHELD,
                "inferred": False,
            }
    else:  # supervised
        if "IsSupervised" in descriptors and descriptors["IsSupervised"] is not True:
            return _build_report(
                scope,
                payload,
                status=STATUS_MALFORMED,
                partial_reasons=(REASON_ENROLLMENT_MISMATCH,),
                device_wide_software=_unavailable_software_block(
                    status=policy.STATUS_UNAVAILABLE, reason_code=REASON_ENROLLMENT_MISMATCH
                ),
                dispositions=dispositions,
            )
        if "UDID" not in enrollment and "UDID" not in descriptors:
            reasons.append(REASON_MISSING_UDID)

    # InstalledApplicationList block (optional if only DeviceInformation queried, required if provided).
    raw_apps = payload.get("InstalledApplicationList")
    if scope.enrollment_mode == policy.BYOD_USER_ENROLLMENT and scope.managed_apps_only is False:
        return _build_report(
            scope,
            payload,
            status=STATUS_DENIED,
            partial_reasons=(REASON_MANAGED_APPS_ONLY,),
            device_wide_software=_unavailable_software_block(
                status=policy.STATUS_RESTRICTED,
                reason_code=REASON_MANAGED_APPS_ONLY,
            ),
            enrollment_identifiers=enrollment,
            dispositions=dispositions,
        )

    if raw_apps is None:
        sw_status = (
            policy.STATUS_RESTRICTED
            if scope.enrollment_mode == policy.BYOD_USER_ENROLLMENT
            else policy.STATUS_AVAILABLE
        )
        sw_reason = (
            "byod_managed_apps_only"
            if scope.enrollment_mode == policy.BYOD_USER_ENROLLMENT
            else "authorized_mdm_supervised"
        )
        sw_block = _unavailable_software_block(status=sw_status, reason_code=sw_reason)
    else:
        if (
            scope.enrollment_mode == policy.BYOD_USER_ENROLLMENT
            and scope.managed_apps_only is not True
        ):
            return _build_report(
                scope,
                payload,
                status=STATUS_DENIED,
                partial_reasons=(REASON_MANAGED_APPS_ONLY,),
                device_wide_software=_unavailable_software_block(
                    status=policy.STATUS_RESTRICTED,
                    reason_code=REASON_MANAGED_APPS_ONLY,
                ),
                enrollment_identifiers=enrollment,
                dispositions=dispositions,
            )
        if not isinstance(raw_apps, list):
            return _build_report(
                scope,
                payload,
                status=STATUS_MALFORMED,
                partial_reasons=(REASON_MISSING_MDM_BLOCK,),
                device_wide_software=_unavailable_software_block(
                    status=policy.STATUS_UNAVAILABLE, reason_code=REASON_MISSING_MDM_BLOCK
                ),
                dispositions=dispositions,
            )
        if len(raw_apps) > policy.MAX_APPLICATIONS:
            raw_apps = raw_apps[: policy.MAX_APPLICATIONS]
            reasons.append(REASON_APPLICATION_LIMIT)
        parsed_apps: list[dict[str, Any]] = []
        for idx, item in enumerate(raw_apps):
            if not isinstance(item, Mapping):
                return _build_report(
                    scope,
                    payload,
                    status=STATUS_MALFORMED,
                    partial_reasons=(f"{REASON_APP_ITEM_INVALID}[{idx}]",),
                    device_wide_software=_unavailable_software_block(
                        status=policy.STATUS_UNAVAILABLE,
                        reason_code=f"{REASON_APP_ITEM_INVALID}[{idx}]",
                    ),
                    dispositions=dispositions,
                )
            retained_app, dropped_app = _retain(item, policy.MDM_INSTALLED_APP_RETAINED)
            redacted |= dropped_app
            parsed_apps.append(retained_app)

        if scope.enrollment_mode == policy.BYOD_USER_ENROLLMENT:
            restricted["device_wide_software_inventory"] = {
                "status": policy.STATUS_RESTRICTED,
                "reason_code": "byod_managed_apps_only",
                "inferred": False,
            }
            if "byod_managed_apps_only" not in reasons:
                reasons.append("byod_managed_apps_only")
            sw_block = {
                "status": policy.STATUS_RESTRICTED,
                "reason_code": "byod_managed_apps_only",
                "device_wide_software_available": False,
                "installed_applications_scope": "managed_apps_only",
                "installed_applications": tuple(parsed_apps),
                "inferred": False,
                "uninstall_inferred": False,
            }
        else:
            sw_block = {
                "status": policy.STATUS_AVAILABLE,
                "reason_code": "authorized_mdm_supervised",
                "device_wide_software_available": True,
                "installed_applications_scope": "device_wide_mdm",
                "installed_applications": tuple(parsed_apps),
                "inferred": False,
                "uninstall_inferred": False,
            }

    allowed_top = {
        "QueryResponses",
        "InstalledApplicationList",
        "UDID",
        "EnrollmentID",
        "EnrollmentUserID",
        "Status",
    }
    for key in payload:
        if key not in allowed_top:
            redacted.add(str(key))

    status_val = STATUS_PARTIAL if reasons else STATUS_COMPLETE
    return _build_report(
        scope,
        payload,
        status=status_val,
        partial_reasons=tuple(reasons),
        device_descriptors=descriptors,
        device_wide_software=sw_block,
        restricted_fields=restricted,
        enrollment_identifiers=enrollment,
        redacted_fields=redacted,
        dispositions=dispositions,
    )


def adapt_ios_device_signals(payload: Any, scope: IosQueryScope) -> IosCapabilityReport:
    """Adapt recorded iOS signals under the validated query scope."""
    if not isinstance(scope, IosQueryScope):
        raise IosContractError("scope must be an IosQueryScope")

    dispositions = policy.resolve_all(
        os_version=scope.os_version,
        enrollment_mode=scope.enrollment_mode,
        channel=scope.channel,
        entitlements=scope.entitlements,
    )

    if scope.compute_opt_in_granted:
        return _build_report(
            scope,
            payload,
            status=STATUS_DENIED,
            partial_reasons=(REASON_COMPUTE_OPT_IN_DISALLOWED,),
            device_wide_software=_unavailable_software_block(
                status=policy.STATUS_UNSUPPORTED,
                reason_code=REASON_COMPUTE_OPT_IN_DISALLOWED,
            ),
            dispositions=dispositions,
        )

    if policy.classify_action(scope.action) != "passive_read":
        return _build_report(
            scope,
            payload,
            status=STATUS_UNSUPPORTED,
            partial_reasons=(REASON_PASSIVE_VIOLATION,),
            device_wide_software=_unavailable_software_block(
                status=policy.STATUS_UNSUPPORTED,
                reason_code=REASON_PASSIVE_VIOLATION,
            ),
            dispositions=dispositions,
        )

    if not scope.consent_granted:
        return _build_report(
            scope,
            payload,
            status=STATUS_DENIED,
            partial_reasons=(REASON_CONSENT_MISSING,),
            device_wide_software=_unavailable_software_block(
                status=policy.STATUS_UNAVAILABLE,
                reason_code=REASON_CONSENT_MISSING,
            ),
            dispositions=dispositions,
        )

    if scope.enrollment_mode == policy.UNKNOWN_ENROLLMENT:
        return _build_report(
            scope,
            payload,
            status=STATUS_UNSUPPORTED,
            partial_reasons=(REASON_UNSUPPORTED_ENROLLMENT,),
            device_wide_software=_unavailable_software_block(
                status=policy.STATUS_UNSUPPORTED,
                reason_code=REASON_UNSUPPORTED_ENROLLMENT,
            ),
            dispositions=dispositions,
        )

    if not isinstance(payload, Mapping):
        return _build_report(
            scope,
            payload,
            status=STATUS_MALFORMED,
            partial_reasons=(REASON_PAYLOAD_NOT_OBJECT,),
            device_wide_software=_unavailable_software_block(
                status=policy.STATUS_UNAVAILABLE,
                reason_code=REASON_PAYLOAD_NOT_OBJECT,
            ),
            dispositions=dispositions,
        )

    if scope.channel == policy.CHANNEL_ORDINARY_APP:
        return _handle_ordinary_app(payload, scope, dispositions)
    return _handle_authorized_mdm(payload, scope, dispositions)


def catalog_projection(report: IosCapabilityReport) -> dict[str, Any]:
    """Return strictly product-level hardware/software catalog projection."""
    if not isinstance(report, IosCapabilityReport):
        raise IosContractError("report must be an IosCapabilityReport")

    desc = report.device_descriptors
    hw_keys = (
        "device_model",
        "localized_model",
        "user_interface_idiom",
        "hardware_machine_identifier",
        "processor_count",
        "physical_memory_bytes",
        "ModelName",
        "Model",
        "ModelNumber",
        "ProductName",
    )
    hardware = {k: desc[k] for k in hw_keys if k in desc}

    os_keys = (
        "os_name",
        "os_version",
        "os_version_string",
        "build_version",
        "OSVersion",
        "BuildVersion",
        "SupplementalBuildVersion",
        "SupplementalOSVersionExtra",
    )
    operating_system = {k: desc[k] for k in os_keys if k in desc}

    apps: list[dict[str, Any]] = []
    if report.self_app_bundle:
        apps.append(
            {
                k: report.self_app_bundle[k]
                for k in ("bundle_identifier", "app_name", "app_version", "short_version")
                if k in report.self_app_bundle
            }
        )
    raw_apps = report.device_wide_software.get("installed_applications")
    if raw_apps:
        for app in raw_apps:
            apps.append(
                {
                    k: app[k]
                    for k in ("Identifier", "Name", "Version", "ShortVersion", "Source")
                    if k in app
                }
            )

    projection = {
        "hardware_catalog": hardware,
        "software_catalog": {
            "operating_system": operating_system,
            "applications": apps,
        },
        "catalog_id": None,
        "match_confidence": None,
    }
    leaks = _user_data_paths(projection)
    if leaks:
        raise IosContractError(
            f"catalog projection would carry user_data field {leaks[0]!r}"
        )
    return projection


def load_fixture(path: str | Path) -> dict[str, Any]:
    """Read and validate the synthetic iOS capability fixture JSON."""
    source = Path(path)
    try:
        text = source.read_text(encoding="utf-8")
    except OSError as exc:
        raise IosContractError(f"{source}: cannot read fixture: {exc}") from exc
    try:
        document = json.loads(text)
    except json.JSONDecodeError as exc:
        raise IosContractError(f"{source}: invalid JSON: {exc}") from exc
    return validate_fixture(document)


def validate_fixture(document: Any) -> dict[str, Any]:
    """Validate synthetic iOS fixture structure, metadata pins, and coverage."""
    if not isinstance(document, Mapping):
        raise IosContractError("fixture must be an object")
    keys = set(document)
    if keys != FIXTURE_FIELDS:
        raise IosContractError(
            f"fixture must have exactly {sorted(FIXTURE_FIELDS)}; got {sorted(keys)}"
        )
    if document["synthetic"] is not True:
        raise IosContractError("fixture must be labeled synthetic=true")
    if not isinstance(document["description"], str) or not document["description"].strip():
        raise IosContractError("description must be a non-empty string")

    meta = document["ios_capability"]
    if not isinstance(meta, Mapping) or set(meta) != IOS_META_FIELDS:
        raise IosContractError(
            f"ios_capability must have exactly {sorted(IOS_META_FIELDS)}"
        )
    if meta["pinned_platform"] != policy.PINNED_PLATFORM:
        raise IosContractError("ios_capability.pinned_platform does not match policy")
    if meta["documentation_read_at"] != policy.DOCUMENTATION_READ_AT:
        raise IosContractError("ios_capability.documentation_read_at does not match policy")
    if set(meta["project_platforms"]) != policy.PROJECT_PLATFORMS:
        raise IosContractError("ios_capability.project_platforms does not match policy")
    if meta["platform_matrix_status"] != policy.PLATFORM_MATRIX_STATUS:
        raise IosContractError("ios_capability.platform_matrix_status must stay not-yet-verified")

    base = document["base_scope"]
    if not isinstance(base, Mapping):
        raise IosContractError("base_scope must be an object")
    expected_scope_keys = {
        "tenant_id",
        "device_id",
        "source_id",
        "platform",
        "os_version",
        "enrollment_mode",
        "channel",
        "queried_at",
        "ingested_at",
        "action",
        "entitlements",
        "managed_apps_only",
        "consent_granted",
        "compute_opt_in_granted",
        "management_route_authorized",
    }
    if set(base) != expected_scope_keys:
        raise IosContractError(
            f"base_scope must have exactly {sorted(expected_scope_keys)}"
        )

    cases = document["cases"]
    if not isinstance(cases, list) or not cases:
        raise IosContractError("cases must be a non-empty list")

    seen_ids: set[str] = set()
    seen_tags: set[str] = set()
    for index, raw in enumerate(cases):
        where = f"cases[{index}]"
        if not isinstance(raw, Mapping):
            raise IosContractError(f"{where} must be an object")
        c_keys = set(raw)
        if CASE_FIELDS - c_keys:
            raise IosContractError(f"{where} missing fields: {sorted(CASE_FIELDS - c_keys)}")
        if c_keys - CASE_FIELDS - CASE_OPTIONAL_FIELDS:
            raise IosContractError(
                f"{where} has unknown fields: {sorted(c_keys - CASE_FIELDS - CASE_OPTIONAL_FIELDS)}"
            )
        cid = raw["id"]
        if not isinstance(cid, str) or not _CASE_ID_RE.fullmatch(cid):
            raise IosContractError(f"{where}.id must be kebab-case")
        if cid in seen_ids:
            raise IosContractError(f"{where}.id is duplicated")
        seen_ids.add(cid)

        if not isinstance(raw["scope"], Mapping):
            raise IosContractError(f"{where}.scope must be an object")
        if raw["scope"].keys() - expected_scope_keys:
            raise IosContractError(f"{where}.scope has unknown fields")

        exp = raw["expected"]
        if not isinstance(exp, Mapping) or set(exp) != EXPECTED_FIELDS:
            raise IosContractError(
                f"{where}.expected must have exactly {sorted(EXPECTED_FIELDS)}"
            )
        if exp["status"] not in STATUSES:
            raise IosContractError(f"{where}.expected.status is unknown")
        if not isinstance(exp["device_wide_software_available"], bool):
            raise IosContractError(
                f"{where}.expected.device_wide_software_available must be boolean"
            )
        if not isinstance(exp["installed_applications_scope"], str):
            raise IosContractError(
                f"{where}.expected.installed_applications_scope must be string"
            )
        for list_field in ("partial_reasons", "redacted_fields", "user_data_fields"):
            if not isinstance(exp[list_field], list) or not all(
                isinstance(x, str) for x in exp[list_field]
            ):
                raise IosContractError(f"{where}.expected.{list_field} must be list[str]")
        for obj_field in (
            "device_descriptors",
            "self_app_bundle",
            "restricted_fields",
            "enrollment_identifiers",
        ):
            if not isinstance(exp[obj_field], Mapping):
                raise IosContractError(f"{where}.expected.{obj_field} must be object")

        tags = raw["tags"]
        if not isinstance(tags, list) or not all(
            isinstance(t, str) and t in ALLOWED_FIXTURE_TAGS for t in tags
        ):
            raise IosContractError(f"{where}.tags are invalid")
        seen_tags.update(tags)

    if REQUIRED_FIXTURE_TAGS - seen_tags:
        raise IosContractError(
            f"missing required replay categories: {sorted(REQUIRED_FIXTURE_TAGS - seen_tags)}"
        )
    return dict(document)


def build_scope(base_scope: Mapping[str, Any], case_scope: Mapping[str, Any]) -> IosQueryScope:
    """Construct a validated IosQueryScope from base_scope + case overrides."""
    merged = {**base_scope, **case_scope}
    entitlements = tuple(merged.get("entitlements") or ())
    merged["entitlements"] = entitlements
    return IosQueryScope(**merged)


def render_case_table(fixture: Mapping[str, Any]) -> str:
    """Render the synthetic replay cases as a Markdown table."""
    lines = [
        "| case | channel | enrollment | platform | status | device_wide_sw |",
        "|---|---|---|---|---|---|",
    ]
    base = fixture["base_scope"]
    for case in fixture["cases"]:
        merged = {**base, **case["scope"]}
        exp = case["expected"]
        lines.append(
            f"| `{case['id']}` | {merged['channel']} | {merged['enrollment_mode']} | "
            f"{merged['platform']} | {exp['status']} | {str(exp['device_wide_software_available']).lower()} |"
        )
    return "\n".join(lines)
