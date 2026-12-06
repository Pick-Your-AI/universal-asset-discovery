"""Reusable offline dashboard journeys with controlled fixture backend (E15-21, UAD-E15-WP21-T01, #1154).

Stdlib only (Python 3.12+). Flat module (no ``__init__.py``) inside
``apps/dashboard/testing/journeys/`` so full-repo pytest runs never collide.

Provides a reusable, 100% offline journey runner and controlled fixture backend
exercising UAD's real E15 dashboard modules across all three independent
collections (``user_data``, ``hardware_catalog``, ``software_catalog``):

- **Domains verified**:
  1. ``inventory`` (E15-03): tenant-scoped device inventory, passive-only
     capability, explicit unmanaged/unknown/unobserved statuses, and two-source
     non-coercion;
  2. ``catalog`` (E15-05 & E15-07): shared-plane hardware and software catalogs,
     ``unit_data: "excluded"``, explicit unresolved revisions / unknown specs,
     explicit NOASSERTION/conflicting licenses, and fail-closed rejection of
     tenant context or unit fields;
  3. ``history`` (E15-10): chronological ``observed_at`` timeline, explicit
     ``Late arrival`` labeling, same-time disagreement non-coercion, null
     ``observed_at`` placed last, and expired evidence withholding;
  4. ``consent`` (E15-18): strict separation of ``passive_discovery`` and
     ``compute_participation`` (BOINC/Folding@home), plain-language scope,
     source, and revoke consequences, stale policy fail-closed, and zero
     workload dispatch;
  5. ``access_denial`` (E15-01/E15-03/E15-16/E15-18): revoked/expired/missing
     membership, missing scope, cross-tenant probe, collector denial, and
     assertive ``alert-region`` boundaries with zero leaked data;
  6. ``export`` (E15-16): bounded export with restricted-field masking,
     CWE-1236 formula neutralization, raw/credential stripping, receipt SHA-256
     provenance, and download-time revocation checks.
- **Controlled fixture backend & pending/error/tenant-switch journeys**:
  deterministic fault/latency injection (``loading``, ``slow`` >= 1500 ms,
  ``empty``, ``denied`` 401/402/403, ``error`` 400/404/422/429/500/503),
  ``tenant_epoch`` / ``request_seq`` stale async response fencing, and fail-closed
  tenant switches that purge private caches while keeping shared catalogs.
- **Masked local fixture snapshots**: captures deterministic snapshots with
  restricted unit/PII/credential/cursor fields masked or stripped, validates
  zero unmasked private identifiers, and diffs against pinned snapshots.
- **Preserved browser coverage limits**: explicitly records offline-exercised
  capabilities vs unexercised live browser capabilities and rejects any claim
  that offline checks substitute for a real browser or assistive device.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
import copy
from dataclasses import dataclass
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import sys
from typing import Any

ROOT = Path(__file__).resolve().parents[4]
_PACKAGES_DIR = ROOT / "packages"
for _path in (str(ROOT), str(_PACKAGES_DIR)):
    if _path not in sys.path:
        sys.path.insert(0, _path)

from services.api.architecture.contracts import (  # noqa: E402
    ERROR_CATALOG,
    Plane,
    boundaries,
    request_context,
    validate_tenant_id,
)
from services.api.catalog.hardware import hardware_catalog_api as hw_api  # noqa: E402
from services.api.catalog.software import software_catalog_api as sw_api  # noqa: E402
from apps.dashboard.architecture.shell import dashboard_a11y as shell_a11y  # noqa: E402
from apps.dashboard.architecture.shell import dashboard_security as shell_security  # noqa: E402
from apps.dashboard.devices.inventory import (  # noqa: E402
    e15_wp03_render_a_sortable_device_inventory_with_scope_an_model as inv_model,
)
from apps.dashboard.hardware.browse import hardware_browse_model as hw_browse  # noqa: E402
from apps.dashboard.software.browse import software_browse_model as sw_browse  # noqa: E402
from apps.dashboard.history.hardware import (  # noqa: E402
    e15_wp10_present_hardware_fact_timeline_by_observed_time as hw_history,
)
from apps.dashboard.consent.interface import (  # noqa: E402
    e15_wp18_show_grant_scope_source_and_revoke_consequences as consent_model,
)
from apps.dashboard.export.download import (  # noqa: E402
    e15_wp16_provide_tenant_scoped_bounded_export_with_warnin as export_model,
)

CONTRACT_VERSION = "1.0.0"
BROWSER_ENGINE_ID = "offline_python_harness"
SLOW_THRESHOLD_MS = shell_a11y.SLOW_THRESHOLD_MS if hasattr(shell_a11y, "SLOW_THRESHOLD_MS") else 1500
MASK_VALUE = "[MASKED]"
CURSOR_MASK_VALUE = "[CURSOR_MASKED]"
TIMESTAMP_MASK_VALUE = "[TIMESTAMP_MASKED]"

DENIED_HTTP_STATUSES = frozenset({401, 402, 403})
DEFAULT_STATUS_CODE: dict[int, str] = {
    400: "UAD_REQ_INVALID_FORMAT",
    401: "UAD_AUTH_UNAUTHENTICATED",
    403: "UAD_AUTH_FORBIDDEN",
    404: "UAD_RESOURCE_NOT_FOUND",
    429: "UAD_RATE_LIMITED",
    500: "UAD_INTERNAL",
    503: "UAD_DEPENDENCY_UNAVAILABLE",
}
STATUS_FALLBACK_MESSAGE: dict[int, str] = {
    402: "This feature is not available for this edition.",
    422: "The request could not be processed.",
}
GENERIC_ERROR_MESSAGE = "The request could not be completed."

PASSIVE_CAPABILITIES: dict[str, Any] = {
    "read_only": True,
    "passive_only": True,
    "compute_opt_in_required": True,
    "raw_export_allowed": False,
    "live_network_allowed": False,
    "actions": [],
}

STRIPPED_RAW_AND_CREDENTIAL_KEYS = frozenset(
    {
        "raw_payload",
        "raw_value",
        "raw_excerpt",
        "raw_blob",
        "ciphertext",
        "payload_bytes",
        "password",
        "secret",
        "token",
        "access_token",
        "refresh_token",
        "id_token",
        "api_key",
        "private_key",
        "credential",
        "authorization",
        "session_id",
    }
)

RESTRICTED_MASK_KEYS = frozenset(
    {
        "serial_number",
        "unit_serial",
        "serial",
        "hardware_serial",
        "device_id",
        "device_uuid",
        "udid",
        "enrollment_id",
        "mac_address",
        "mac_addr",
        "ip_address",
        "ip_addr",
        "hostname",
        "local_username",
        "username",
        "email",
        "account_id",
        "tenant_id",
        "raw_ref_id",
        "requested_by",
    }
)

CURSOR_MASK_KEYS = frozenset({"cursor", "next_cursor", "prev_cursor"})
VOLATILE_TIMESTAMP_KEYS = frozenset(
    {"captured_at", "generated_at", "requested_at", "expires_at", "refreshed_at"}
)

_UUID_RE = re.compile(r"\b[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}\b")
_EMAIL_RE = re.compile(r"\b[^@\s]+@[^@\s]+\.[^@\s]+\b")
_MAC_RE = re.compile(r"\b(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}\b")
_PRIVATE_HANDLE_RE = re.compile(r"\b(?:tnt|usr|enr|unit)_[0-9a-f]{8,}\b", re.IGNORECASE)
_PRIVATE_ASSIGN_RE = re.compile(
    r"(?i)\b(serial(?:_number)?|tenant_id|device_id|udid|enrollment(?:_id)?|"
    r"mac_address|email|token|secret|password|api_key|raw_payload|raw_value)\s*([:=])\s*([^\s,;]+)"
)
_SELECTION_KEY_RE = re.compile(r"^dev_[0-9a-f]{32}$")
_OPAQUE_CATALOG_HANDLE_RE = re.compile(r"^(?:prd|rev|rel|pkg)_[0-9a-f]{16}$")

DOMAIN_SPECS: tuple[dict[str, Any], ...] = (
    {
        "domain": "inventory",
        "route": "/inventory/devices",
        "plane": Plane.PRIVATE_USER_DEVICE.value,
        "collection": "user_data",
        "required_scope": "tenant:read",
        "backing_contract": "E15-03",
    },
    {
        "domain": "catalog",
        "route": "/catalog/hardware",
        "plane": Plane.SHARED_CATALOG.value,
        "collection": "hardware_catalog+software_catalog",
        "required_scope": "catalog:read",
        "backing_contract": "E15-05+E15-07",
    },
    {
        "domain": "history",
        "route": "/devices/{selection_key}/history/hardware",
        "plane": Plane.PRIVATE_USER_DEVICE.value,
        "collection": "user_data",
        "required_scope": "tenant:read",
        "backing_contract": "E15-10",
    },
    {
        "domain": "consent",
        "route": "/privacy/consents",
        "plane": Plane.PRIVATE_USER_DEVICE.value,
        "collection": "user_data",
        "required_scope": "consent:read",
        "backing_contract": "E15-18",
    },
    {
        "domain": "access_denial",
        "route": "/inventory/devices",
        "plane": Plane.PRIVATE_USER_DEVICE.value,
        "collection": "user_data",
        "required_scope": "fail-closed",
        "backing_contract": "E15-01+E13-03",
    },
    {
        "domain": "export",
        "route": "/privacy/exports",
        "plane": Plane.PRIVATE_USER_DEVICE.value,
        "collection": "user_data",
        "required_scope": "privacy:export",
        "backing_contract": "E15-16",
    },
)
DOMAIN_SPEC_BY_NAME: dict[str, dict[str, Any]] = {
    spec["domain"]: spec for spec in DOMAIN_SPECS
}

BOUNDARY_TABLE_SPEC: tuple[dict[str, Any], ...] = (
    {"state": "loading", "input": "loading=True, elapsed_ms=400", "boundary": "loading", "politeness": "polite", "aria_busy": True},
    {"state": "slow", "input": "loading=True, elapsed_ms=1500", "boundary": "slow", "politeness": "polite", "aria_busy": True},
    {"state": "ready", "input": "http_status=200, item_count>=1", "boundary": "ready", "politeness": "polite", "aria_busy": False},
    {"state": "empty", "input": "http_status=200, item_count=0", "boundary": "empty", "politeness": "polite", "aria_busy": False},
    {"state": "denied-401", "input": "http_status=401, code=UAD_AUTH_UNAUTHENTICATED", "boundary": "denied", "politeness": "assertive", "aria_busy": False},
    {"state": "denied-403", "input": "http_status=403, code=UAD_AUTH_FORBIDDEN", "boundary": "denied", "politeness": "assertive", "aria_busy": False},
    {"state": "error-400", "input": "http_status=400, code=UAD_REQ_INVALID_FORMAT", "boundary": "error", "politeness": "assertive", "aria_busy": False},
    {"state": "error-404", "input": "http_status=404, code=UAD_RESOURCE_NOT_FOUND", "boundary": "error", "politeness": "assertive", "aria_busy": False},
    {"state": "error-429", "input": "http_status=429, code=UAD_RATE_LIMITED", "boundary": "error", "politeness": "assertive", "aria_busy": False},
    {"state": "error-500", "input": "http_status=500, code=UAD_INTERNAL", "boundary": "error", "politeness": "assertive", "aria_busy": False},
    {"state": "error-503", "input": "http_status=503, code=UAD_DEPENDENCY_UNAVAILABLE", "boundary": "error", "politeness": "assertive", "aria_busy": False},
)

BROWSER_COVERAGE_CAPABILITIES: tuple[dict[str, Any], ...] = (
    {
        "capability": "route_and_plane_classification",
        "exercised": True,
        "layer": "offline_journey_harness",
        "limit_reason": None,
    },
    {
        "capability": "url_safety_and_query_validation",
        "exercised": True,
        "layer": "offline_journey_harness",
        "limit_reason": None,
    },
    {
        "capability": "shell_boundary_state_machine",
        "exercised": True,
        "layer": "offline_journey_harness",
        "limit_reason": None,
    },
    {
        "capability": "aria_landmarks_and_live_regions",
        "exercised": True,
        "layer": "offline_journey_harness",
        "limit_reason": None,
    },
    {
        "capability": "masked_local_fixture_snapshots",
        "exercised": True,
        "layer": "offline_journey_harness",
        "limit_reason": None,
    },
    {
        "capability": "tenant_switch_isolation_and_epoch_fencing",
        "exercised": True,
        "layer": "offline_journey_harness",
        "limit_reason": None,
    },
    {
        "capability": "passive_only_and_zero_compute_dispatch",
        "exercised": True,
        "layer": "offline_journey_harness",
        "limit_reason": None,
    },
    {
        "capability": "live_dom_rendering",
        "exercised": False,
        "layer": "live_browser_runtime",
        "limit_reason": "No live browser DOM engine runs in the stdlib-only offline Python harness.",
    },
    {
        "capability": "css_computed_layout_and_breakpoints",
        "exercised": False,
        "layer": "live_browser_runtime",
        "limit_reason": "CSS layout and 320px/640px/1024px responsive geometry require a browser engine.",
    },
    {
        "capability": "visual_pixel_contrast_and_focus_ring",
        "exercised": False,
        "layer": "live_browser_runtime",
        "limit_reason": "Rendered pixel contrast and focus-ring visibility cannot be measured offline.",
    },
    {
        "capability": "real_pointer_and_focus_events",
        "exercised": False,
        "layer": "live_browser_runtime",
        "limit_reason": "Real DOM focus movement and pointer hit-testing require a live browser.",
    },
    {
        "capability": "real_screen_reader_audio",
        "exercised": False,
        "layer": "assistive_device_runtime",
        "limit_reason": "NVDA/JAWS/VoiceOver/Orca verification requires manual device execution (E15-19).",
    },
    {
        "capability": "live_http_network_and_cookies",
        "exercised": False,
        "layer": "live_browser_runtime",
        "limit_reason": "Controlled offline fixture backend intercepts all requests with zero sockets or cookies.",
    },
)


class JourneyContractError(ValueError):
    """Raised when a journey, backend request, or snapshot violates contract rules."""

    def __init__(self, code: str, message: str, *, http_status: int = 400) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message
        self.http_status = http_status


class JourneySecurityError(JourneyContractError):
    """Raised when tenant isolation, shared-catalog purity, masking, or coverage honesty fails."""


def resolve_boundary_state(
    *,
    allowed: bool = True,
    denial_http_status: int = 403,
    denial_code: str | None = None,
    denial_message: str | None = None,
    loading: bool = False,
    elapsed_ms: int = 0,
    http_status: int = 200,
    error_code: str | None = None,
    item_count: int = 0,
) -> dict[str, Any]:
    """Resolve deterministic shell loading/slow/ready/empty/denied/error boundary state."""
    if isinstance(elapsed_ms, bool) or not isinstance(elapsed_ms, int) or elapsed_ms < 0:
        raise JourneyContractError("invalid_elapsed_ms", "elapsed_ms must be a non-negative integer")
    if not allowed:
        code = denial_code or DEFAULT_STATUS_CODE.get(denial_http_status, "UAD_AUTH_FORBIDDEN")
        spec = ERROR_CATALOG.get(code)
        if spec is not None and denial_http_status in DEFAULT_STATUS_CODE and spec.http_status != denial_http_status:
            raise JourneySecurityError(
                "ambiguous_error_mapping",
                f"{code} requires {spec.http_status}, got {denial_http_status}",
                http_status=400,
            )
        ann = shell_a11y.announce("denied", code if spec else None)
        msg = denial_message or ann["message"]
        return {
            "status": "denied",
            "http_status": denial_http_status,
            "code": code,
            "retryable": spec.retryable if spec else False,
            "message": msg,
            "aria_busy": False,
            "announcement": {**ann, "message": msg, "aria_atomic": True},
            "focus": ann["focus"],
        }
    if loading:
        status = "slow" if elapsed_ms >= SLOW_THRESHOLD_MS else "loading"
        ann = shell_a11y.announce(status)
        return {
            "status": status,
            "http_status": None,
            "code": None,
            "retryable": False,
            "message": ann["message"],
            "aria_busy": True,
            "announcement": {**ann, "aria_atomic": True},
            "focus": ann["focus"],
        }
    if http_status >= 400 or error_code is not None:
        code = error_code or DEFAULT_STATUS_CODE.get(http_status)
        spec = ERROR_CATALOG.get(code) if code is not None else None
        if code is not None and spec is None and http_status in DEFAULT_STATUS_CODE:
            raise JourneySecurityError(
                "unknown_error_code",
                f"{code!r} is not in canonical ERROR_CATALOG",
                http_status=400,
            )
        if spec is not None and http_status in DEFAULT_STATUS_CODE and spec.http_status != http_status:
            raise JourneySecurityError(
                "ambiguous_error_mapping",
                f"{code} requires {spec.http_status}, got {http_status}",
                http_status=400,
            )
        status = "denied" if http_status in DENIED_HTTP_STATUSES else "error"
        ann = shell_a11y.announce(status, code if spec else None)
        msg = ann["message"] if spec else STATUS_FALLBACK_MESSAGE.get(http_status, GENERIC_ERROR_MESSAGE)
        return {
            "status": status,
            "http_status": http_status,
            "code": code,
            "retryable": spec.retryable if spec else False,
            "message": msg,
            "aria_busy": False,
            "announcement": {**ann, "message": msg, "aria_atomic": True},
            "focus": ann["focus"],
        }
    status = "ready" if item_count > 0 else "empty"
    ann = shell_a11y.announce(status)
    return {
        "status": status,
        "http_status": 200,
        "code": None,
        "retryable": False,
        "message": ann["message"],
        "aria_busy": False,
        "announcement": {**ann, "aria_atomic": True},
        "focus": ann["focus"],
    }


def _redact_string(text: str) -> tuple[str, bool]:
    """Mask inline private identifiers in text while keeping opaque dev_/prd_/rev_/rel_ handles."""
    changed = False

    def _replace_assign(match: re.Match[str]) -> str:
        nonlocal changed
        changed = True
        return f"{match.group(1)}{match.group(2)}{MASK_VALUE}"

    out = _PRIVATE_ASSIGN_RE.sub(_replace_assign, text)
    for pattern in (_UUID_RE, _EMAIL_RE, _MAC_RE, _PRIVATE_HANDLE_RE):
        if pattern.search(out):
            changed = True
            out = pattern.sub(MASK_VALUE, out)
    return out, changed


def mask_snapshot_payload(
    payload: Any,
    *,
    mask_timestamps: bool = False,
) -> tuple[Any, dict[str, Any]]:
    """Produce a deterministic masked snapshot copy plus summary of masked/stripped keys."""
    stripped_keys: set[str] = set()
    masked_keys: set[str] = set()
    redacted_text_count = 0

    def _walk(node: Any) -> Any:
        nonlocal redacted_text_count
        if isinstance(node, Mapping):
            out: dict[str, Any] = {}
            for raw_k in sorted(node.keys(), key=str):
                k = str(raw_k)
                v = node[raw_k]
                norm_k = shell_security.normalize_key(k)
                if k in STRIPPED_RAW_AND_CREDENTIAL_KEYS or norm_k in {
                    "rawpayload",
                    "rawvalue",
                    "rawexcerpt",
                    "rawblob",
                    "password",
                    "secret",
                    "token",
                    "accesstoken",
                    "refreshtoken",
                    "idtoken",
                    "apikey",
                    "privatekey",
                    "credential",
                    "authorization",
                    "sessionid",
                }:
                    stripped_keys.add(k)
                    continue
                if k in CURSOR_MASK_KEYS:
                    masked_keys.add(k)
                    out[k] = None if v is None else CURSOR_MASK_VALUE
                    continue
                if k in RESTRICTED_MASK_KEYS or norm_k in {
                    "serial",
                    "serialnumber",
                    "unitserial",
                    "hardwareserial",
                    "deviceid",
                    "deviceuuid",
                    "udid",
                    "enrollmentid",
                    "macaddress",
                    "ipaddress",
                    "hostname",
                    "localusername",
                    "email",
                    "accountid",
                    "tenantid",
                }:
                    masked_keys.add(k)
                    out[k] = None if v is None else MASK_VALUE
                    continue
                if mask_timestamps and k in VOLATILE_TIMESTAMP_KEYS and v is not None:
                    masked_keys.add(k)
                    out[k] = TIMESTAMP_MASK_VALUE
                    continue
                out[k] = _walk(v)
            return out
        if isinstance(node, (list, tuple)):
            return [_walk(item) for item in node]
        if isinstance(node, str):
            redacted, changed = _redact_string(node)
            if changed:
                redacted_text_count += 1
            return redacted
        return node

    masked = _walk(payload)
    summary = {
        "masked_keys": sorted(masked_keys),
        "stripped_keys": sorted(stripped_keys),
        "redacted_text_count": redacted_text_count,
        "raw_returned": False,
    }
    return masked, summary


def assert_snapshot_masked(snapshot: Any, *, where: str = "snapshot") -> None:
    """Fail closed if a snapshot contains any unmasked restricted key, credential, or private value."""

    def _check(node: Any, path: str) -> None:
        if isinstance(node, Mapping):
            for raw_k, val in node.items():
                k = str(raw_k)
                norm_k = shell_security.normalize_key(k)
                child_path = f"{path}.{k}"
                if k in STRIPPED_RAW_AND_CREDENTIAL_KEYS or norm_k in {
                    "rawpayload",
                    "rawvalue",
                    "rawexcerpt",
                    "rawblob",
                    "password",
                    "secret",
                    "token",
                    "accesstoken",
                    "refreshtoken",
                    "idtoken",
                    "apikey",
                    "privatekey",
                    "credential",
                    "authorization",
                    "sessionid",
                }:
                    raise JourneySecurityError(
                        "snapshot_private_leak_detected",
                        f"{child_path} must be stripped from masked snapshots",
                        http_status=400,
                    )
                if k in RESTRICTED_MASK_KEYS or norm_k in {
                    "serial",
                    "serialnumber",
                    "unitserial",
                    "hardwareserial",
                    "deviceid",
                    "deviceuuid",
                    "udid",
                    "enrollmentid",
                    "macaddress",
                    "ipaddress",
                    "hostname",
                    "localusername",
                    "email",
                    "accountid",
                    "tenantid",
                }:
                    if val not in (None, MASK_VALUE):
                        raise JourneySecurityError(
                            "unmasked_restricted_field",
                            f"{child_path} must be masked ({MASK_VALUE}), got unmasked value",
                            http_status=400,
                        )
                if k in CURSOR_MASK_KEYS and val not in (None, CURSOR_MASK_VALUE):
                    raise JourneySecurityError(
                        "unmasked_cursor_field",
                        f"{child_path} must be masked ({CURSOR_MASK_VALUE}) or null",
                        http_status=400,
                    )
                _check(val, child_path)
        elif isinstance(node, (list, tuple)):
            for idx, item in enumerate(node):
                _check(item, f"{path}[{idx}]")
        elif isinstance(node, str):
            for label, pat in (
                ("uuid", _UUID_RE),
                ("email", _EMAIL_RE),
                ("mac", _MAC_RE),
                ("private_handle", _PRIVATE_HANDLE_RE),
            ):
                if pat.search(node):
                    raise JourneySecurityError(
                        "snapshot_private_leak_detected",
                        f"{path} contains unmasked {label}",
                        http_status=400,
                    )
            for match in _PRIVATE_ASSIGN_RE.finditer(node):
                if match.group(3) != MASK_VALUE:
                    raise JourneySecurityError(
                        "snapshot_private_leak_detected",
                        f"{path} contains unmasked private_assignment",
                        http_status=400,
                    )

    _check(snapshot, where)


def compare_masked_snapshots(actual: Any, expected: Any) -> dict[str, Any]:
    """Deterministically compare two masked snapshots and list any structural differences."""
    assert_snapshot_masked(actual, where="actual_snapshot")
    assert_snapshot_masked(expected, where="expected_snapshot")
    diffs: list[dict[str, Any]] = []

    def _diff(a: Any, e: Any, path: str) -> None:
        if type(a) is not type(e):
            diffs.append({"path": path, "actual": a, "expected": e})
            return
        if isinstance(a, Mapping):
            keys = sorted(set(a.keys()) | set(e.keys()), key=str)
            for k in keys:
                if k not in a:
                    diffs.append({"path": f"{path}.{k}", "actual": "<missing>", "expected": e[k]})
                elif k not in e:
                    diffs.append({"path": f"{path}.{k}", "actual": a[k], "expected": "<missing>"})
                else:
                    _diff(a[k], e[k], f"{path}.{k}")
            return
        if isinstance(a, list):
            if len(a) != len(e):
                diffs.append({"path": f"{path}.length", "actual": len(a), "expected": len(e)})
            for idx in range(min(len(a), len(e))):
                _diff(a[idx], e[idx], f"{path}[{idx}]")
            return
        if a != e:
            diffs.append({"path": path, "actual": a, "expected": e})

    _diff(actual, expected, "$")
    return {
        "matched": len(diffs) == 0,
        "diff_count": len(diffs),
        "diffs": diffs,
    }


def evaluate_browser_coverage(
    *,
    exercised_capabilities: Sequence[str] | set[str] | frozenset[str] | None = None,
    claim_live_browser: bool = False,
    claimed_exercised_override: Sequence[str] | None = None,
) -> dict[str, Any]:
    """Report actual offline browser coverage and reject falsified browser claims."""
    if claim_live_browser:
        raise JourneySecurityError(
            "browser_coverage_limit_misrepresented",
            "offline Python harness cannot claim live browser verification",
            http_status=400,
        )
    unexercised_names = {
        entry["capability"] for entry in BROWSER_COVERAGE_CAPABILITIES if not entry["exercised"]
    }
    if claimed_exercised_override:
        falsified = sorted(set(claimed_exercised_override) & unexercised_names)
        if falsified:
            raise JourneySecurityError(
                "browser_coverage_limit_misrepresented",
                f"unexercised browser capabilities cannot be marked exercised: {falsified}",
                http_status=400,
            )

    active = set(exercised_capabilities) if exercised_capabilities is not None else {
        entry["capability"] for entry in BROWSER_COVERAGE_CAPABILITIES if entry["exercised"]
    }
    exercised_list: list[str] = []
    unexercised_list: list[dict[str, str]] = []
    for entry in BROWSER_COVERAGE_CAPABILITIES:
        cap = entry["capability"]
        if entry["exercised"] and cap in active:
            exercised_list.append(cap)
        else:
            unexercised_list.append(
                {
                    "capability": cap,
                    "layer": entry["layer"],
                    "reason": entry["limit_reason"] or "Not exercised in this run.",
                }
            )
    return {
        "browser_engine": BROWSER_ENGINE_ID,
        "live_browser_verified": False,
        "limits_preserved": True,
        "exercised": exercised_list,
        "unexercised": unexercised_list,
        "exercised_count": len(exercised_list),
        "unexercised_count": len(unexercised_list),
    }


@dataclass(frozen=True)
class InjectedBoundary:
    """Controlled fault or latency response injected by the fixture backend."""

    loading: bool = False
    elapsed_ms: int = 0
    http_status: int = 200
    error_code: str | None = None
    empty_override: bool = False


class ControlledFixtureBackend:
    """Offline, deterministic fixture backend spanning user_data, hardware_catalog, and software_catalog."""

    def __init__(self, fixture: Mapping[str, Any]) -> None:
        if fixture.get("synthetic") is not True:
            raise JourneyContractError("non_synthetic_fixture", "fixture must declare synthetic=true")
        self._fixture = copy.deepcopy(dict(fixture))
        self._now_epoch = int(fixture["now_epoch"])
        self._now_utc = str(fixture["now_utc"])
        self._cursor_secret = str(fixture.get("cursor_secret", "synthetic-test-journey-cursor-key")).encode("utf-8")
        self._tenants: dict[str, dict[str, Any]] = copy.deepcopy(fixture["tenants"])
        self._hw_store = hw_api.HardwareCatalogStore(copy.deepcopy(fixture["catalogs"]["hardware_catalog"]))
        self._sw_store = sw_api.SoftwareCatalogStore(copy.deepcopy(fixture["catalogs"]["software_catalog"]))
        self._injected: dict[str, list[InjectedBoundary]] = {}
        self.request_log: list[dict[str, Any]] = []
        self.dispatch_sink = consent_model.WorkloadDispatchSink()

    @property
    def now_epoch(self) -> int:
        return self._now_epoch

    @property
    def now_utc(self) -> str:
        return self._now_utc

    @property
    def cursor_secret(self) -> bytes:
        return self._cursor_secret

    def advance_clock(self, seconds: int) -> str:
        if isinstance(seconds, bool) or not isinstance(seconds, int) or seconds < 0:
            raise JourneyContractError("invalid_clock_delta", "seconds must be an integer >= 0")
        self._now_epoch += seconds
        dt = datetime.fromtimestamp(self._now_epoch, tz=timezone.utc)
        self._now_utc = dt.strftime("%Y-%m-%dT%H:%M:%SZ")
        return self._now_utc

    def inject_boundary(
        self,
        domain: str,
        *,
        loading: bool = False,
        elapsed_ms: int = 0,
        http_status: int = 200,
        error_code: str | None = None,
        empty_override: bool = False,
    ) -> None:
        """Queue a controlled loading/slow/empty/denied/error response for the next request to domain."""
        self._injected.setdefault(domain, []).append(
            InjectedBoundary(
                loading=loading,
                elapsed_ms=elapsed_ms,
                http_status=http_status,
                error_code=error_code,
                empty_override=empty_override,
            )
        )

    def _pop_injection(self, domain: str) -> InjectedBoundary:
        queue = self._injected.get(domain)
        if queue:
            return queue.pop(0)
        return InjectedBoundary()

    def tenant_bundle(self, tenant_alias_or_id: str) -> dict[str, Any]:
        for alias, bundle in self._tenants.items():
            if tenant_alias_or_id in (alias, bundle["tenant_id"]):
                return copy.deepcopy(bundle)
        raise JourneyContractError("unknown_tenant", f"unknown synthetic tenant {tenant_alias_or_id!r}", http_status=404)

    def _log_request(
        self,
        *,
        domain: str,
        route: str,
        plane: str,
        collection: str,
        tenant_epoch: int,
        request_seq: int,
        boundary: Mapping[str, Any],
        stale_discarded: bool = False,
    ) -> None:
        self.request_log.append(
            {
                "domain": domain,
                "route": route,
                "plane": plane,
                "collection": collection,
                "tenant_epoch": tenant_epoch,
                "request_seq": request_seq,
                "boundary_status": boundary["status"],
                "http_status": boundary["http_status"],
                "error_code": boundary.get("code") if "code" in boundary else boundary.get("error_code"),
                "stale_discarded": stale_discarded,
            }
        )

    def fetch_inventory(
        self,
        *,
        tenant_id: str,
        authorized_tenants: frozenset[str],
        scopes: frozenset[str],
        session: inv_model.InventorySession,
        query_changes: Mapping[str, Any] | None = None,
        override_payload: Mapping[str, Any] | None = None,
        tenant_epoch: int = 1,
        request_seq: int = 1,
    ) -> dict[str, Any]:
        inj = self._pop_injection("inventory")
        bundle = self.tenant_bundle(tenant_id)
        payload = copy.deepcopy(dict(override_payload)) if override_payload is not None else copy.deepcopy(bundle["inventory_payload"])

        if inj.empty_override:
            payload["devices"] = []

        if inj.loading or inj.http_status >= 400 or inj.error_code is not None:
            boundary = resolve_boundary_state(
                allowed=True,
                loading=inj.loading,
                elapsed_ms=inj.elapsed_ms,
                http_status=inj.http_status,
                error_code=inj.error_code,
                item_count=0,
            )
            self._log_request(
                domain="inventory",
                route="/inventory/devices",
                plane=Plane.PRIVATE_USER_DEVICE.value,
                collection="user_data",
                tenant_epoch=tenant_epoch,
                request_seq=request_seq,
                boundary=boundary,
            )
            return {
                "domain": "inventory",
                "plane": Plane.PRIVATE_USER_DEVICE.value,
                "collection": "user_data",
                "route": "/inventory/devices",
                "access": {"status": "denied" if boundary["status"] == "denied" else "authorized", "code": boundary["code"]},
                "boundary": boundary,
                "content": {"state": boundary["status"], "items": [], "count": 0},
                "a11y": shell_a11y.a11y_contract(),
                "capabilities": dict(PASSIVE_CAPABILITIES),
            }

        if query_changes:
            doc = session.update_query(payload, now=self._now_epoch, **dict(query_changes))
        else:
            doc = session.render(payload, now=self._now_epoch)

        allowed = doc["access"]["status"] == "authorized"
        items = doc["content"]["items"]
        if not allowed:
            boundary = resolve_boundary_state(
                allowed=False,
                denial_http_status=403,
                denial_code=doc["access"].get("code") or "UAD_AUTH_FORBIDDEN",
                denial_message=doc["access"].get("message"),
            )
        else:
            boundary = resolve_boundary_state(allowed=True, http_status=200, item_count=len(items))

        self._log_request(
            domain="inventory",
            route=doc["route"]["path"],
            plane=Plane.PRIVATE_USER_DEVICE.value,
            collection="user_data",
            tenant_epoch=tenant_epoch,
            request_seq=request_seq,
            boundary=boundary,
        )
        return {
            "domain": "inventory",
            "plane": doc["route"]["plane"],
            "collection": doc["route"]["collection"],
            "route": doc["route"]["path"],
            "access": doc["access"],
            "boundary": boundary,
            "content": doc["content"],
            "a11y": shell_a11y.a11y_contract(),
            "capabilities": dict(PASSIVE_CAPABILITIES),
        }

    def fetch_catalog(
        self,
        *,
        kind: str = "hardware",
        tenant_id: str | None = None,
        scopes: frozenset[str] = frozenset({"catalog:read"}),
        category: str | None = None,
        product_id: str | None = None,
        override_catalog_doc: Mapping[str, Any] | None = None,
        tenant_epoch: int = 1,
        request_seq: int = 1,
    ) -> dict[str, Any]:
        if tenant_id is not None:
            raise JourneySecurityError(
                "tenant_context_on_shared_catalog",
                "shared catalog plane rejects tenant context",
                http_status=403,
            )
        if override_catalog_doc is not None:
            try:
                hw_api.assert_no_unit_data(dict(override_catalog_doc))
            except Exception as exc:
                raise JourneySecurityError(
                    "unit_record_in_shared_catalog",
                    f"shared catalog rejected unit-specific record: {exc}",
                    http_status=400,
                ) from exc

        inj = self._pop_injection("catalog")
        route = "/catalog/hardware" if kind == "hardware" else "/catalog/software"
        collection = "hardware_catalog" if kind == "hardware" else "software_catalog"

        if "catalog:read" not in scopes:
            boundary = resolve_boundary_state(
                allowed=False,
                denial_http_status=403,
                denial_code="UAD_AUTH_FORBIDDEN",
            )
            self._log_request(
                domain="catalog",
                route=route,
                plane=Plane.SHARED_CATALOG.value,
                collection=collection,
                tenant_epoch=tenant_epoch,
                request_seq=request_seq,
                boundary=boundary,
            )
            return {
                "domain": "catalog",
                "plane": Plane.SHARED_CATALOG.value,
                "collection": collection,
                "route": route,
                "access": {"status": "denied", "code": "UAD_AUTH_FORBIDDEN"},
                "boundary": boundary,
                "content": {"state": "denied", "cards": []},
                "a11y": shell_a11y.a11y_contract(),
                "capabilities": dict(PASSIVE_CAPABILITIES),
            }

        if inj.loading or inj.http_status >= 400 or inj.error_code is not None:
            boundary = resolve_boundary_state(
                allowed=True,
                loading=inj.loading,
                elapsed_ms=inj.elapsed_ms,
                http_status=inj.http_status,
                error_code=inj.error_code,
                item_count=0,
            )
            self._log_request(
                domain="catalog",
                route=route,
                plane=Plane.SHARED_CATALOG.value,
                collection=collection,
                tenant_epoch=tenant_epoch,
                request_seq=request_seq,
                boundary=boundary,
            )
            return {
                "domain": "catalog",
                "plane": Plane.SHARED_CATALOG.value,
                "collection": collection,
                "route": route,
                "access": {"status": "denied" if boundary["status"] == "denied" else "authorized", "code": boundary["code"]},
                "boundary": boundary,
                "content": {"state": boundary["status"], "cards": []},
                "a11y": shell_a11y.a11y_contract(),
                "capabilities": dict(PASSIVE_CAPABILITIES),
            }

        ctx = request_context.RequestContext(
            request_id=self._fixture["request_id"],
            plane=request_context.Plane.SHARED_CATALOG,
        )
        if kind == "hardware":
            api_path = (
                f"{hw_api.BASE_PATH}/products/{product_id}"
                if product_id
                else f"{hw_api.BASE_PATH}/products"
            )
            query = f"category={category}" if (category and not product_id) else None
            resp = hw_api.serve(
                self._hw_store,
                method="GET",
                path=api_path,
                context=ctx,
                principal_kind=boundaries.PrincipalKind.INTERACTIVE_USER,
                scopes=set(scopes),
                secret=self._cursor_secret,
                query=query,
                now=self._now_epoch,
            )
            if resp.http_status != 200:
                boundary = resolve_boundary_state(
                    allowed=True,
                    http_status=resp.http_status,
                    error_code=resp.document.get("code"),
                )
                view = {"state": boundary["status"], "collection": collection, "unit_data": "excluded", "cards": []}
            elif product_id:
                card = hw_browse.build_product_card(resp.document)
                view = {"state": "ready", "collection": collection, "unit_data": "excluded", "cards": [card]}
                boundary = resolve_boundary_state(allowed=True, http_status=200, item_count=1)
            else:
                page = copy.deepcopy(resp.document)
                if inj.empty_override:
                    page["items"] = []
                view = hw_browse.build_product_list(page, category=category)
                boundary = resolve_boundary_state(allowed=True, http_status=200, item_count=len(view["cards"]))
        elif kind == "software":
            api_path = (
                f"{sw_api.BASE_PATH}/products/{product_id}"
                if product_id
                else f"{sw_api.BASE_PATH}/products"
            )
            resp = sw_api.serve(
                self._sw_store,
                method="GET",
                path=api_path,
                context=ctx,
                principal_kind=boundaries.PrincipalKind.INTERACTIVE_USER,
                scopes=set(scopes),
                secret=self._cursor_secret,
                now=self._now_epoch,
            )
            if resp.http_status != 200:
                boundary = resolve_boundary_state(
                    allowed=True,
                    http_status=resp.http_status,
                    error_code=resp.document.get("code"),
                )
                view = {"state": boundary["status"], "collection": collection, "unit_data": "excluded", "cards": []}
            elif product_id:
                card = sw_browse.build_product_card(resp.document)
                view = {"state": "ready", "collection": collection, "unit_data": "excluded", "cards": [card]}
                boundary = resolve_boundary_state(allowed=True, http_status=200, item_count=1)
            else:
                page = copy.deepcopy(resp.document)
                if inj.empty_override:
                    page["items"] = []
                view = sw_browse.build_software_list(page)
                boundary = resolve_boundary_state(allowed=True, http_status=200, item_count=len(view["cards"]))
        else:
            raise JourneyContractError("invalid_catalog_kind", f"unsupported catalog kind {kind!r}")

        self._log_request(
            domain="catalog",
            route=route,
            plane=Plane.SHARED_CATALOG.value,
            collection=collection,
            tenant_epoch=tenant_epoch,
            request_seq=request_seq,
            boundary=boundary,
        )
        return {
            "domain": "catalog",
            "plane": Plane.SHARED_CATALOG.value,
            "collection": collection,
            "route": route,
            "access": {"status": "authorized", "code": None},
            "boundary": boundary,
            "content": view,
            "a11y": shell_a11y.a11y_contract(),
            "capabilities": dict(PASSIVE_CAPABILITIES),
        }

    def fetch_history(
        self,
        *,
        tenant_id: str,
        selection_key: str,
        membership: Mapping[str, Any] | None = None,
        scopes: frozenset[str] = frozenset({"tenant:read"}),
        query: str | None = None,
        override_payload: Mapping[str, Any] | None = None,
        tenant_epoch: int = 1,
        request_seq: int = 1,
    ) -> dict[str, Any]:
        inj = self._pop_injection("history")
        route_path = f"/devices/{selection_key}/history/hardware"
        full_path = f"{route_path}?{query}" if query else route_path

        if "tenant:read" not in scopes:
            boundary = resolve_boundary_state(
                allowed=False,
                denial_http_status=403,
                denial_code="UAD_AUTH_FORBIDDEN",
            )
            self._log_request(
                domain="history",
                route=route_path,
                plane=Plane.PRIVATE_USER_DEVICE.value,
                collection="user_data",
                tenant_epoch=tenant_epoch,
                request_seq=request_seq,
                boundary=boundary,
            )
            return {
                "domain": "history",
                "plane": Plane.PRIVATE_USER_DEVICE.value,
                "collection": "user_data",
                "route": route_path,
                "access": {"status": "denied", "code": "missing_scope"},
                "boundary": boundary,
                "content": {"state": "denied", "timeline": None},
                "a11y": shell_a11y.a11y_contract(),
                "capabilities": dict(PASSIVE_CAPABILITIES),
            }

        if inj.loading or inj.http_status >= 400 or inj.error_code is not None:
            boundary = resolve_boundary_state(
                allowed=True,
                loading=inj.loading,
                elapsed_ms=inj.elapsed_ms,
                http_status=inj.http_status,
                error_code=inj.error_code,
                item_count=0,
            )
            self._log_request(
                domain="history",
                route=route_path,
                plane=Plane.PRIVATE_USER_DEVICE.value,
                collection="user_data",
                tenant_epoch=tenant_epoch,
                request_seq=request_seq,
                boundary=boundary,
            )
            return {
                "domain": "history",
                "plane": Plane.PRIVATE_USER_DEVICE.value,
                "collection": "user_data",
                "route": route_path,
                "access": {"status": "denied" if boundary["status"] == "denied" else "authorized", "code": boundary["code"]},
                "boundary": boundary,
                "content": {"state": boundary["status"], "timeline": None},
                "a11y": shell_a11y.a11y_contract(),
                "capabilities": dict(PASSIVE_CAPABILITIES),
            }

        bundle = self.tenant_bundle(tenant_id)
        payload = copy.deepcopy(dict(override_payload)) if override_payload is not None else copy.deepcopy(bundle["history_payload"])
        if membership is not None:
            payload["membership"] = copy.deepcopy(dict(membership))
        if inj.empty_override:
            payload["device"]["records"] = []

        doc = hw_history.build_hardware_timeline(
            payload,
            path=full_path,
            current_tenant_id=validate_tenant_id(tenant_id),
            now=self._now_utc,
        )
        allowed = doc["access"]["status"] == "authorized"
        items = (doc["content"].get("timeline") or {}).get("entries", []) if allowed else []
        if not allowed:
            boundary = resolve_boundary_state(
                allowed=False,
                denial_http_status=403,
                denial_code="UAD_AUTH_FORBIDDEN",
                denial_message=doc["access"].get("message"),
            )
        else:
            boundary = resolve_boundary_state(allowed=True, http_status=200, item_count=len(items))

        self._log_request(
            domain="history",
            route=route_path,
            plane=Plane.PRIVATE_USER_DEVICE.value,
            collection="user_data",
            tenant_epoch=tenant_epoch,
            request_seq=request_seq,
            boundary=boundary,
        )
        return {
            "domain": "history",
            "plane": Plane.PRIVATE_USER_DEVICE.value,
            "collection": "user_data",
            "route": route_path,
            "access": doc["access"],
            "boundary": boundary,
            "content": doc["content"],
            "a11y": shell_a11y.a11y_contract(),
            "capabilities": dict(PASSIVE_CAPABILITIES),
        }

    def run_consent_action(
        self,
        *,
        tenant_id: str,
        membership: Mapping[str, Any] | None,
        scopes: frozenset[str],
        action: str = "view",
        action_params: Mapping[str, Any] | None = None,
        override_records: Sequence[Mapping[str, Any]] | None = None,
        override_policy_version: str | None = None,
        tenant_epoch: int = 1,
        request_seq: int = 1,
    ) -> dict[str, Any]:
        inj = self._pop_injection("consent")
        bundle = self.tenant_bundle(tenant_id)
        records = list(override_records) if override_records is not None else copy.deepcopy(bundle["consent_records"])
        policy_version = override_policy_version or str(bundle.get("current_policy_version", "notice-2026-01"))

        controller = consent_model.ConsentInterfaceController(
            tenant_id=tenant_id,
            membership=membership,
            scopes=scopes,
            current_policy_version=policy_version,
            now=self._now_utc,
            records=records,
            dispatch_sink=self.dispatch_sink,
        )
        params = dict(action_params or {})
        if action == "view":
            doc = controller.view(
                params.get("url_or_query"),
                loading=inj.loading,
                elapsed_ms=inj.elapsed_ms,
                http_status=inj.http_status,
                error_code=inj.error_code,
            )
            boundary = doc["boundary"]
        elif action == "grant":
            mutation = controller.grant_consent(**params)
            doc = controller.view()
            doc["mutation"] = mutation
            boundary = doc["boundary"]
        elif action == "deny":
            mutation = controller.deny_consent(**params)
            doc = controller.view()
            doc["mutation"] = mutation
            boundary = doc["boundary"]
        elif action == "revoke":
            mutation = controller.revoke_consent(**params)
            doc = controller.view()
            doc["mutation"] = mutation
            boundary = doc["boundary"]
        else:
            raise JourneyContractError("invalid_consent_action", f"unsupported consent action {action!r}")

        boundary = {**boundary, "code": boundary.get("code", boundary.get("error_code"))}
        self.dispatch_sink.assert_no_dispatch()
        self._log_request(
            domain="consent",
            route=consent_model.ROUTE_PATH,
            plane=Plane.PRIVATE_USER_DEVICE.value,
            collection="user_data",
            tenant_epoch=tenant_epoch,
            request_seq=request_seq,
            boundary=boundary,
        )
        return {
            "domain": "consent",
            "plane": Plane.PRIVATE_USER_DEVICE.value,
            "collection": "user_data",
            "route": consent_model.ROUTE_PATH,
            "access": doc.get("access") or doc["view"]["access"],
            "boundary": boundary,
            "content": doc,
            "workload_dispatch": {
                "emitted_count": self.dispatch_sink.count,
                "compute_dispatch_on_consent_ui": False,
            },
            "a11y": shell_a11y.a11y_contract(),
            "capabilities": dict(PASSIVE_CAPABILITIES),
        }

    def run_export_action(
        self,
        *,
        tenant_id: str,
        actor_spec: Mapping[str, Any],
        action: str = "view",
        action_params: Mapping[str, Any] | None = None,
        override_records: Sequence[Mapping[str, Any]] | None = None,
        controller: export_model.ExportDownloadController | None = None,
        tenant_epoch: int = 1,
        request_seq: int = 1,
    ) -> dict[str, Any]:
        inj = self._pop_injection("export")
        bundle = self.tenant_bundle(tenant_id)
        records = list(override_records) if override_records is not None else copy.deepcopy(bundle["export_records"])
        actor = export_model.ActorScope.from_mapping(dict(actor_spec))

        ctrl = controller or export_model.ExportDownloadController(
            actor=actor,
            records_by_tenant={tenant_id: records},
            clock_now=self._now_utc,
        )
        params = dict(action_params or {})

        if action == "view":
            dataset = params.get("dataset", "devices")
            export_format = params.get("export_format", "csv")
            view_url = params.get("url") or f"{export_model.ROUTE_PATH}?dataset={dataset}&format={export_format}"
            doc = export_model.build_export_view(
                actor=actor,
                records=records,
                url=view_url,
                selected_fields=params.get("selected_fields"),
                max_rows=params.get("max_rows"),
                max_bytes=params.get("max_bytes"),
                export_id=params.get("export_id", "exp_synthetic_view_01"),
                requested_at=self._now_utc,
                generated_at=self._now_utc,
                loading=inj.loading,
                elapsed_ms=inj.elapsed_ms,
                http_status=inj.http_status,
                error_code=inj.error_code,
            )
            boundary = doc["boundary"]
            access = doc["access"]
            content = doc
        elif action == "request_and_download":
            job = ctrl.request_export(
                export_id=params.get("export_id", "exp_synthetic_01"),
                dataset=params.get("dataset", "devices"),
                export_format=params.get("export_format", "csv"),
                selected_fields=params.get("selected_fields"),
                max_rows=params.get("max_rows"),
                max_bytes=params.get("max_bytes"),
                expires_at=params.get("expires_at", "2026-12-31T00:00:00Z"),
                client_tenant_id=params.get("client_tenant_id"),
            )
            if params.get("revoke_before_download"):
                ctrl.revoke_export(job.export_id)
            if params.get("invalidate_selection_key"):
                ctrl.invalidate_exports_for_record(params["invalidate_selection_key"])
            if params.get("downgrade_actor"):
                ctrl.actor = export_model.ActorScope.from_mapping(dict(params["downgrade_actor"]))
            if params.get("advance_seconds"):
                self.advance_clock(int(params["advance_seconds"]))
                ctrl.clock_now = self._now_utc

            export_bundle = ctrl.download_export(job.export_id, now=self._now_utc)
            verified = export_model.verify_export_receipt(export_bundle)
            row_count = export_bundle["receipt_provenance"]["counts"]["exported_rows"]
            boundary = resolve_boundary_state(allowed=True, http_status=200, item_count=row_count)
            access = {"status": "authorized", "allowed": True, "code": None}
            content = {
                "export_bundle": export_bundle,
                "receipt_verified": verified,
                "job_id": job.export_id,
            }
        else:
            raise JourneyContractError("invalid_export_action", f"unsupported export action {action!r}")

        self._log_request(
            domain="export",
            route=export_model.ROUTE_PATH,
            plane=Plane.PRIVATE_USER_DEVICE.value,
            collection="user_data",
            tenant_epoch=tenant_epoch,
            request_seq=request_seq,
            boundary=boundary,
        )
        return {
            "domain": "export",
            "plane": Plane.PRIVATE_USER_DEVICE.value,
            "collection": "user_data",
            "route": export_model.ROUTE_PATH,
            "access": access,
            "boundary": boundary,
            "content": content,
            "a11y": shell_a11y.a11y_contract(),
            "capabilities": dict(PASSIVE_CAPABILITIES),
        }


class DashboardJourneySession:
    """Reusable session runner tracking tenant state, caches, epoch fencing, and snapshots."""

    def __init__(
        self,
        backend: ControlledFixtureBackend,
        *,
        tenant_id: str,
        authorized_tenants: Sequence[str] | set[str] | frozenset[str],
        scopes: Sequence[str] | set[str] | frozenset[str],
        membership: Mapping[str, Any] | None = None,
        actor_spec: Mapping[str, Any] | None = None,
    ) -> None:
        self.backend = backend
        self.tenant_id = validate_tenant_id(tenant_id)
        self.authorized_tenants = frozenset(validate_tenant_id(t) for t in authorized_tenants)
        self.scopes = frozenset(scopes)
        self.membership = dict(membership) if membership is not None else {
            "status": "active" if self.tenant_id in self.authorized_tenants else "missing",
            "tenant_id": self.tenant_id,
        }
        self.actor_spec = dict(actor_spec) if actor_spec is not None else self._default_actor_spec()
        self.tenant_epoch = 1
        self.request_seq = 0
        self._private_cache: dict[str, Any] = {}
        self._shared_cache: dict[str, Any] = {}
        self.selected_key: str | None = None
        self.active_view: dict[str, Any] | None = None
        self.last_snapshot: dict[str, Any] | None = None
        self.discarded_stale_responses: list[dict[str, Any]] = []
        self._inv_session = self._new_inventory_session()

    def _default_actor_spec(self) -> dict[str, Any]:
        return {
            "tenant_id": self.tenant_id,
            "account_id": "acct_admin_synthetic_default",
            "role": "admin",
            "purpose": "asset_audit",
            "principal_kind": "interactive_user",
            "scopes": sorted(self.scopes),
            "membership": dict(self.membership),
        }

    def _new_inventory_session(self) -> inv_model.InventorySession:
        return inv_model.InventorySession(
            tenant_id=self.tenant_id,
            authorized_tenants=self.authorized_tenants,
            scopes=self.scopes,
            cursor_secret=self.backend.cursor_secret,
        )

    @property
    def private_cache_keys(self) -> tuple[str, ...]:
        return tuple(sorted(self._private_cache))

    @property
    def shared_cache_keys(self) -> tuple[str, ...]:
        return tuple(sorted(self._shared_cache))

    def _next_seq(self) -> int:
        self.request_seq += 1
        return self.request_seq

    def navigate_inventory(
        self,
        *,
        query_changes: Mapping[str, Any] | None = None,
        select_key: str | None = None,
        override_payload: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        seq = self._next_seq()
        if select_key is not None:
            self.selected_key = select_key
            changes = dict(query_changes or {})
            changes["selected_key"] = select_key
            query_changes = changes
        result = self.backend.fetch_inventory(
            tenant_id=self.tenant_id,
            authorized_tenants=self.authorized_tenants,
            scopes=self.scopes,
            session=self._inv_session,
            query_changes=query_changes,
            override_payload=override_payload,
            tenant_epoch=self.tenant_epoch,
            request_seq=seq,
        )
        self.active_view = result
        if result["access"].get("status") == "authorized" and result["boundary"]["status"] == "ready":
            self._private_cache[f"inventory:{self.tenant_id}"] = {
                "count": len(result["content"]["items"]),
                "selection_keys": [row["selection_key"] for row in result["content"]["items"]],
            }
        return result

    def navigate_catalog(
        self,
        *,
        kind: str = "hardware",
        pass_tenant_context: bool = False,
        category: str | None = None,
        product_id: str | None = None,
        override_catalog_doc: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        seq = self._next_seq()
        result = self.backend.fetch_catalog(
            kind=kind,
            tenant_id=self.tenant_id if pass_tenant_context else None,
            scopes=self.scopes,
            category=category,
            product_id=product_id,
            override_catalog_doc=override_catalog_doc,
            tenant_epoch=self.tenant_epoch,
            request_seq=seq,
        )
        self.active_view = result
        if result["boundary"]["status"] in ("ready", "empty"):
            cache_key = f"catalog:{kind}:{product_id or category or 'all'}"
            self._shared_cache[cache_key] = {
                "collection": result["collection"],
                "card_count": len(result["content"].get("cards", [])),
            }
        return result

    def navigate_history(
        self,
        *,
        selection_key: str,
        query: str | None = None,
        override_payload: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        seq = self._next_seq()
        self.selected_key = selection_key
        result = self.backend.fetch_history(
            tenant_id=self.tenant_id,
            selection_key=selection_key,
            membership=self.membership,
            scopes=self.scopes,
            query=query,
            override_payload=override_payload,
            tenant_epoch=self.tenant_epoch,
            request_seq=seq,
        )
        self.active_view = result
        if result["access"].get("status") == "authorized" and result["boundary"]["status"] == "ready":
            self._private_cache[f"history:{self.tenant_id}:{selection_key}"] = {
                "entry_count": len(result["content"]["timeline"]["entries"]),
            }
        return result

    def navigate_consent(
        self,
        *,
        action: str = "view",
        action_params: Mapping[str, Any] | None = None,
        override_records: Sequence[Mapping[str, Any]] | None = None,
        override_policy_version: str | None = None,
    ) -> dict[str, Any]:
        seq = self._next_seq()
        result = self.backend.run_consent_action(
            tenant_id=self.tenant_id,
            membership=self.membership,
            scopes=self.scopes,
            action=action,
            action_params=action_params,
            override_records=override_records,
            override_policy_version=override_policy_version,
            tenant_epoch=self.tenant_epoch,
            request_seq=seq,
        )
        self.active_view = result
        if result["access"].get("allowed") and result["boundary"]["status"] == "ready":
            self._private_cache[f"consent:{self.tenant_id}"] = {
                "item_count": len(result["content"].get("items", [])),
            }
        return result

    def navigate_export(
        self,
        *,
        action: str = "view",
        action_params: Mapping[str, Any] | None = None,
        override_records: Sequence[Mapping[str, Any]] | None = None,
        actor_override: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        seq = self._next_seq()
        actor = dict(actor_override) if actor_override is not None else dict(self.actor_spec)
        result = self.backend.run_export_action(
            tenant_id=self.tenant_id,
            actor_spec=actor,
            action=action,
            action_params=action_params,
            override_records=override_records,
            tenant_epoch=self.tenant_epoch,
            request_seq=seq,
        )
        self.active_view = result
        if result["access"].get("allowed") and result["boundary"]["status"] == "ready":
            self._private_cache[f"export:{self.tenant_id}"] = {"status": "ready"}
        return result

    def switch_tenant(
        self,
        new_tenant_id: str,
        *,
        authorized_tenants: Sequence[str] | set[str] | frozenset[str] | None = None,
        scopes: Sequence[str] | set[str] | frozenset[str] | None = None,
        membership: Mapping[str, Any] | None = None,
        actor_spec: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Switch tenant fail-closed: purge private cache, clear selection, bump epoch, keep shared cache."""
        validated = validate_tenant_id(new_tenant_id)
        if authorized_tenants is not None:
            self.authorized_tenants = frozenset(validate_tenant_id(t) for t in authorized_tenants)
        if scopes is not None:
            self.scopes = frozenset(scopes)

        self._private_cache.clear()
        self.selected_key = None
        self.active_view = None
        self.last_snapshot = None
        self.tenant_id = validated
        self.tenant_epoch += 1
        self.request_seq += 1

        if membership is not None:
            self.membership = dict(membership)
        else:
            self.membership = {
                "status": "active" if validated in self.authorized_tenants else "missing",
                "tenant_id": validated,
            }
        self.actor_spec = dict(actor_spec) if actor_spec is not None else self._default_actor_spec()
        self._inv_session = inv_model.InventorySession(
            tenant_id=self.tenant_id,
            authorized_tenants=self.authorized_tenants,
            scopes=self.scopes,
            cursor_secret=self.backend.cursor_secret,
        )
        return {
            "tenant_epoch": self.tenant_epoch,
            "request_seq": self.request_seq,
            "private_cache_keys": self.private_cache_keys,
            "shared_cache_keys": self.shared_cache_keys,
            "selected_key": self.selected_key,
            "authorized": self.tenant_id in self.authorized_tenants and self.membership.get("status") == "active",
        }

    def deliver_async_response(
        self,
        *,
        response_epoch: int,
        response_seq: int,
        response_tenant_id: str | None,
        payload: Mapping[str, Any],
    ) -> dict[str, Any]:
        """Fence delayed async responses so prior-tenant or superseded replies are discarded."""
        stale = (
            response_epoch != self.tenant_epoch
            or response_seq < self.request_seq
            or (response_tenant_id is not None and response_tenant_id != self.tenant_id)
        )
        if stale:
            record = {
                "response_epoch": response_epoch,
                "active_epoch": self.tenant_epoch,
                "response_seq": response_seq,
                "active_seq": self.request_seq,
                "reason": "stale_epoch_or_tenant",
            }
            self.discarded_stale_responses.append(record)
            return {"accepted": False, "discarded": True, "reason": record["reason"]}
        self._private_cache[f"async:{self.tenant_id}:{response_seq}"] = copy.deepcopy(dict(payload))
        return {"accepted": True, "discarded": False, "reason": None}

    def capture_masked_snapshot(
        self,
        *,
        step_id: str,
        view: Mapping[str, Any] | None = None,
        mask_timestamps: bool = False,
    ) -> dict[str, Any]:
        """Capture and validate a masked local fixture snapshot of the current or supplied view."""
        target = view if view is not None else self.active_view
        if target is None:
            raise JourneyContractError("no_active_view", "cannot capture snapshot before a view renders")
        masked_view, summary = mask_snapshot_payload(target, mask_timestamps=mask_timestamps)
        snapshot = {
            "snapshot_version": CONTRACT_VERSION,
            "step_id": step_id,
            "masked": True,
            "masking_summary": summary,
            "plane": masked_view["plane"],
            "collection": masked_view["collection"],
            "domain": masked_view["domain"],
            "route": masked_view["route"],
            "boundary_status": masked_view["boundary"]["status"],
            "aria_busy": masked_view["boundary"]["aria_busy"],
            "politeness": masked_view["boundary"]["announcement"]["aria_live"],
            "focus": masked_view["boundary"]["focus"],
            "capabilities": masked_view["capabilities"],
            "view": masked_view,
        }
        assert_snapshot_masked(snapshot, where=f"snapshot:{step_id}")
        self.last_snapshot = snapshot
        return snapshot

    def coverage_report(
        self,
        *,
        claim_live_browser: bool = False,
        claimed_exercised_override: Sequence[str] | None = None,
    ) -> dict[str, Any]:
        return evaluate_browser_coverage(
            claim_live_browser=claim_live_browser,
            claimed_exercised_override=claimed_exercised_override,
        )


def _execute_step(
    session: DashboardJourneySession,
    backend: ControlledFixtureBackend,
    step: Mapping[str, Any],
) -> dict[str, Any]:
    action = str(step["action"])
    step_id = str(step["step_id"])

    if inj := step.get("inject"):
        backend.inject_boundary(
            str(inj["domain"]),
            loading=bool(inj.get("loading", False)),
            elapsed_ms=int(inj.get("elapsed_ms", 0)),
            http_status=int(inj.get("http_status", 200)),
            error_code=inj.get("error_code"),
            empty_override=bool(inj.get("empty_override", False)),
        )

    if action == "inventory":
        view = session.navigate_inventory(
            query_changes=step.get("query_changes"),
            select_key=step.get("select_key"),
        )
    elif action == "catalog":
        view = session.navigate_catalog(
            kind=str(step.get("kind", "hardware")),
            pass_tenant_context=bool(step.get("pass_tenant_context", False)),
            category=step.get("category"),
            product_id=step.get("product_id"),
        )
    elif action == "history":
        view = session.navigate_history(
            selection_key=str(step["selection_key"]),
            query=step.get("query"),
        )
    elif action == "consent":
        view = session.navigate_consent(
            action=str(step.get("consent_action", "view")),
            action_params=step.get("action_params"),
            override_policy_version=step.get("override_policy_version"),
        )
    elif action == "export":
        view = session.navigate_export(
            action=str(step.get("export_action", "view")),
            action_params=step.get("action_params"),
            actor_override=step.get("actor_override"),
        )
    elif action == "switch_tenant":
        switch_result = session.switch_tenant(
            str(step["new_tenant_id"]),
            authorized_tenants=step.get("authorized_tenants"),
            scopes=step.get("scopes"),
            membership=step.get("membership"),
            actor_spec=step.get("actor_spec"),
        )
        return {
            "step_id": step_id,
            "action": action,
            "switch": switch_result,
            "snapshot": None,
        }
    elif action == "deliver_stale_async":
        fenced = session.deliver_async_response(
            response_epoch=int(step["response_epoch"]),
            response_seq=int(step["response_seq"]),
            response_tenant_id=step.get("response_tenant_id"),
            payload=step.get("payload", {"items": []}),
        )
        return {
            "step_id": step_id,
            "action": action,
            "async_delivery": fenced,
            "snapshot": None,
        }
    else:
        raise JourneyContractError("unknown_journey_action", f"unsupported step action {action!r}")

    snapshot = session.capture_masked_snapshot(
        step_id=step_id,
        view=view,
        mask_timestamps=bool(step.get("mask_timestamps", False)),
    )
    return {
        "step_id": step_id,
        "action": action,
        "view": view,
        "snapshot": snapshot,
    }


def run_journey(
    fixture: Mapping[str, Any],
    journey_spec: Mapping[str, Any],
) -> dict[str, Any]:
    """Execute a declarative reusable journey against a fresh ControlledFixtureBackend."""
    backend = ControlledFixtureBackend(fixture)
    init = journey_spec["initial_session"]
    tenant_id = init["tenant_id"]
    bundle = backend.tenant_bundle(tenant_id)
    session = DashboardJourneySession(
        backend,
        tenant_id=bundle["tenant_id"],
        authorized_tenants=init.get("authorized_tenants", [bundle["tenant_id"]]),
        scopes=init.get("scopes", ["tenant:read", "catalog:read", "consent:read", "consent:write", "privacy:export"]),
        membership=init.get("membership", bundle["membership"]),
        actor_spec=init.get("actor_spec", bundle.get("actor_admin")),
    )

    step_results: list[dict[str, Any]] = []
    domains_covered: list[str] = []
    for step in journey_spec["steps"]:
        res = _execute_step(session, backend, step)
        step_results.append(res)
        if res.get("view") is not None:
            domains_covered.append(str(res["view"]["domain"]))

    coverage = session.coverage_report()
    backend.dispatch_sink.assert_no_dispatch()
    return {
        "journey_id": journey_spec["id"],
        "contract_version": CONTRACT_VERSION,
        "steps": step_results,
        "domains_covered": sorted(set(domains_covered)),
        "workload_dispatch_count": backend.dispatch_sink.count,
        "discarded_stale_responses": list(session.discarded_stale_responses),
        "private_cache_keys": session.private_cache_keys,
        "shared_cache_keys": session.shared_cache_keys,
        "request_log": list(backend.request_log),
        "browser_coverage": coverage,
    }


def load_fixture(path: str | Path) -> dict[str, Any]:
    """Load and validate a synthetic E15-21 journey fixture JSON document."""
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(raw, dict) or raw.get("synthetic") is not True:
        raise JourneyContractError("invalid_fixture", "fixture must be a JSON object with synthetic=true")
    required = {
        "synthetic",
        "description",
        "now_epoch",
        "now_utc",
        "request_id",
        "tenants",
        "catalogs",
        "journeys",
        "negative_controls",
        "pinned_snapshots",
    }
    missing = sorted(required - set(raw.keys()))
    if missing:
        raise JourneyContractError("invalid_fixture", f"fixture missing required keys: {missing}")
    return raw


def render_domain_table() -> str:
    """Render the markdown domain table synchronized with docs/architecture/contracts/e15-21-testing-journeys.md."""
    lines = [
        "| domain | route | plane | collection | required_scope | backing_contract |",
        "|---|---|---|---|---|---|",
    ]
    for spec in DOMAIN_SPECS:
        lines.append(
            f"| `{spec['domain']}` | `{spec['route']}` | `{spec['plane']}` | "
            f"`{spec['collection']}` | `{spec['required_scope']}` | `{spec['backing_contract']}` |"
        )
    return "\n".join(lines)


def render_boundary_table() -> str:
    """Render the markdown boundary table synchronized with docs/architecture/contracts/e15-21-testing-journeys.md."""
    lines = [
        "| state | input | boundary | politeness | aria_busy |",
        "|---|---|---|---|---|",
    ]
    for row in BOUNDARY_TABLE_SPEC:
        lines.append(
            f"| `{row['state']}` | {row['input']} | {row['boundary']} | "
            f"{row['politeness']} | {row['aria_busy']} |"
        )
    return "\n".join(lines)


def render_coverage_table() -> str:
    """Render the markdown browser coverage limits table."""
    lines = [
        "| capability | exercised | layer | preserved_limit |",
        "|---|---|---|---|",
    ]
    for entry in BROWSER_COVERAGE_CAPABILITIES:
        limit = entry["limit_reason"] or "Verified offline"
        lines.append(
            f"| `{entry['capability']}` | `{entry['exercised']}` | `{entry['layer']}` | {limit} |"
        )
    return "\n".join(lines)


def render_case_table(fixture: Mapping[str, Any]) -> str:
    """Render the markdown table of synthetic journeys and negative controls."""
    lines = [
        "| case_id | kind | focus | expected |",
        "|---|---|---|---|",
    ]
    for j in fixture["journeys"]:
        lines.append(f"| `{j['id']}` | journey | {j['focus']} | {j['expected_summary']} |")
    for n in fixture["negative_controls"]:
        lines.append(f"| `{n['id']}` | negative_control | {n['focus']} | {n['expected_error']} |")
    return "\n".join(lines)
