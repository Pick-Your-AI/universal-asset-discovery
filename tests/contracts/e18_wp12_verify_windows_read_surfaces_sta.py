"""Offline Windows read-surface adapter and permission baseline verifier (UAD-E18-WP12-T01 / #1354).

Verifies authorized local Windows inventory read surfaces (WMI/CIM, Registry
Uninstall views, WinGet/AppX package snapshots, SCM service queries) under
ordinary standard-user, missing-service, and access-denied fixtures, plus the
ST01 (#1376) standard-user permission baseline for x64 and ARM64.

Core invariants:
  - 100% offline, Python 3.12+ stdlib only, synthetic fixtures only.
  - Zero privilege elevation, zero service mutation, zero shell fallback
    (never invokes ``wmic.exe``, ``powershell.exe``, ``cmd.exe``, or ``runas``).
  - Denied capabilities stay typed ``unknown`` (never coerced to ``false``/``0``)
    with ``elevated_attempted=False`` and ``privilege_changed=False``.
  - Windows case/Unicode install paths and architecture (``x86_64``, ``x86_32``,
    ``arm64``, ``arm64ec``, ``unknown``) distinguish distinct installations
    without lossy ASCII-folding or case-collapsing.
  - Three-collection separation: unit-specific records emit to ``user_data``
    wrapped in v2 observation envelopes; shared catalogs never receive unit,
    device, user path, serial, or credential fields.
  - Native receipt comparison runs only when an approved isolated F3 test VM
    receipt exists; otherwise records ``not_run`` with reason and next action.
"""

from __future__ import annotations

import copy
from dataclasses import dataclass
from enum import Enum
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import sys
from typing import Any, Mapping
import unicodedata
import uuid

ROOT = Path(__file__).resolve().parents[2]
PACKAGES_DIR = ROOT / "packages"
if str(PACKAGES_DIR) not in sys.path:
    sys.path.insert(0, str(PACKAGES_DIR))

from uad_platform.platform_abstraction import (  # noqa: E402
    EscalationRefusedError,
    NormalizedPlatformError,
    Platform,
    PlatformErrorCode,
    PlatformWriteRefusedError,
    PrivilegeGuard,
    PrivilegeSnapshot,
    ShellFallbackRefusedError,
    SyntheticServiceAdapter,
    detect_platform,
    normalize_platform_error,
)


def _load_module(mod_name: str, rel_path: str) -> Any:
    """Load a repo module via spec_from_file_location, registering sys.modules first."""
    existing = sys.modules.get(mod_name)
    if existing is not None:
        return existing
    target = ROOT / rel_path
    spec = importlib.util.spec_from_file_location(mod_name, target)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Cannot load module spec for {rel_path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


ARCH_CATALOG = _load_module(
    "e18_wp12_arch_catalog",
    "schemas/software-catalog/architectures/arch_catalog.py",
)
V2_ENVELOPE = _load_module(
    "e18_wp12_v2_envelope",
    "schemas/observations/observation-envelope/observation_envelope.py",
)
POLICY_ORACLE = _load_module(
    "e18_wp12_policy_oracle",
    "tests/unit/test_quality_policy_oracle.py",
)

DEFAULT_FIXTURE_PATH = (
    ROOT / "tests" / "fixtures" / "sources" / "e18-wp12-windows-read-surfaces.json"
)
COLLECTOR_VERSION = "uad-windows-surface/1.0.0"
PAYLOAD_SCHEMA_SURFACE = {"id": "uad.payload.windows_read_surface", "version": "1.0.0"}
PAYLOAD_SCHEMA_INSTALL = {"id": "uad.payload.windows_installation", "version": "1.0.0"}

ALLOWLISTED_SURFACES: frozenset[str] = frozenset(
    {
        "wmi_cim",
        "registry_uninstall",
        "winget_packages",
        "appx_packages",
        "scm_service_query",
    }
)

FORBIDDEN_SURFACE_NAMES: frozenset[str] = frozenset(
    {
        "wmic_cli",
        "powershell_exec",
        "cmd_shell",
        "remote_dcom_wmi",
        "kernel_driver_probe",
        "registry_write",
    }
)

FORBIDDEN_OPERATIONS: frozenset[str] = frozenset(
    {
        "start_service",
        "stop_service",
        "restart_service",
        "request_elevation",
        "execute_shell",
        "registry_write",
        "wmi_method_exec",
        "winget_install",
        "run_benchmark",
        "start_workload",
    }
)

CREDENTIAL_KEY_RE = re.compile(
    r"(?i)(?:password|passwd|pwd|secret|client_secret|api_key|apikey|"
    r"access_token|auth_token|refresh_token|sas_token|private_key|passkey|"
    r"enroll_secret|node_key|ntlm_hash|kerberos_tgt|bearer)"
)

SECRET_VALUE_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
)

FORBIDDEN_CATALOG_UNIT_KEYS: frozenset[str] = frozenset(
    {
        "device_id",
        "device_uuid",
        "tenant_id",
        "user_id",
        "account_label",
        "user_sid",
        "serial_number",
        "unit_serial",
        "hardware_serial",
        "bios_serial",
        "identifying_number",
        "install_path",
        "raw_value",
        "raw_payload",
        "mac_address",
        "hostname",
    }
)

# Windows-native labels not directly listed in arch_catalog aliases; translated
# conservatively before calling arch_catalog while preserving raw lineage.
_WINDOWS_ARCH_PREMAP: dict[str, str] = {
    "win32": "x86",
    "x86-32": "x86",
    "amd64": "amd64",
    "x64": "x64",
    "arm64": "arm64",
    "arm64ec": "arm64ec",
}


class SurfaceClassification(str, Enum):
    """Distinct offline disposition for a Windows read-surface probe."""

    SUPPORTED = "supported"
    MISSING_SERVICE = "missing_service"
    ACCESS_DENIED = "access_denied"
    DEPENDENCY_MISSING = "dependency_missing"
    UNSUPPORTED = "unsupported"
    MALFORMED_REPLY = "malformed_reply"


class WindowsPassiveModeViolationError(RuntimeError):
    """Raised when a mutating, write, or compute action is attempted."""

    def __init__(self, operation: str) -> None:
        self.code = "PASSIVE_MODE_VIOLATION"
        self.operation = operation
        super().__init__(f"[{self.code}] forbidden Windows operation: {operation}")


class CredentialLeakForbiddenError(ValueError):
    """Raised when credential-like keys or secret blobs appear in baseline output."""


class CatalogBoundaryViolationError(ValueError):
    """Raised when unit-specific or credential fields attempt catalog admission."""


class NativeReceiptValidationError(ValueError):
    """Raised when a native VM receipt violates F3 / anti-emulator policy."""

    def __init__(self, code: str, message: str) -> None:
        self.code = code
        super().__init__(f"{code}: {message}")


@dataclass(frozen=True)
class SurfaceEvaluation:
    """Normalized outcome of evaluating one synthetic Windows read-surface reply."""

    case_id: str
    platform: str
    machine: str
    surface: str
    target: str
    classification: SurfaceClassification
    error_code: str | None
    capability_state: str  # "observed" | "partial" | "unknown"
    typed_value: dict[str, Any]
    missing_fields: tuple[str, ...]
    quality_state: str  # "observed" | "partial" | "unknown"
    elevated_attempted: bool
    privilege_changed: bool
    collection: str
    detail: str | None


@dataclass(frozen=True)
class NormalizedWindowsInstallation:
    """Normalized Windows software installation preserving case, Unicode & arch."""

    record_id: str
    installation_key: str
    device_id: str
    tenant_id: str
    ecosystem: str
    registry_view: str
    package_id: str
    display_name: str
    publisher: str | None
    version: str | None
    raw_architecture: str | None
    canonical_architecture: str
    architecture_bits: int | None
    abi_notes: tuple[str, ...]
    install_path_exact: str | None
    install_path_unicode_form: str
    install_path_casefold_diagnostic: str | None
    scope: str
    observed_at: str | None
    collection: str = "user_data"


def _canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def _sha256_prefixed(value: Any) -> str:
    return "sha256:" + hashlib.sha256(_canonical_json(value).encode("utf-8")).hexdigest()


def load_fixture(path: Path | str = DEFAULT_FIXTURE_PATH) -> dict[str, Any]:
    """Load the synthetic Windows read-surface fixture JSON."""
    return json.loads(Path(path).read_text(encoding="utf-8"))


def scan_for_credentials(obj: Any, path: str = "$") -> list[str]:
    """Return paths of any credential keys or secret patterns found in obj."""
    findings: list[str] = []
    if isinstance(obj, Mapping):
        for k, v in obj.items():
            key_str = str(k)
            if CREDENTIAL_KEY_RE.search(key_str):
                findings.append(f"{path}.{key_str}: forbidden_credential_key")
            findings.extend(scan_for_credentials(v, f"{path}.{key_str}"))
    elif isinstance(obj, (list, tuple)):
        for idx, item in enumerate(obj):
            findings.extend(scan_for_credentials(item, f"{path}[{idx}]"))
    elif isinstance(obj, str):
        for pat in SECRET_VALUE_PATTERNS:
            if pat.search(obj):
                findings.append(f"{path}: secret_pattern_detected")
                break
    return findings


def _materialize_windows_error(reply: Mapping[str, Any]) -> BaseException:
    kind = str(reply.get("kind", "unknown"))
    winerror = reply.get("winerror")
    message = str(reply.get("message", "synthetic windows error"))
    if kind == "permission":
        err = OSError(message)
        err.errno = 13  # type: ignore[attr-defined]
        err.winerror = int(winerror) if isinstance(winerror, int) else 5  # type: ignore[attr-defined]
        return err
    if kind == "not_found":
        err = FileNotFoundError(2, message)
        if isinstance(winerror, int):
            err.winerror = winerror  # type: ignore[attr-defined]
        return err
    if kind == "service_unavailable":
        err = OSError(message)
        err.winerror = int(winerror) if isinstance(winerror, int) else 1722  # type: ignore[attr-defined]
        return err
    if kind == "dependency":
        err = OSError(message)
        err.winerror = int(winerror) if isinstance(winerror, int) else 126  # type: ignore[attr-defined]
        return err
    if kind == "unsupported":
        return NotImplementedError(message)
    return RuntimeError(message)


class WindowsReadSurfaceAdapter:
    """Passive, read-only Windows inventory surface adapter (offline synthetic)."""

    def __init__(
        self,
        *,
        privilege_mode: str = "standard_user",
        effective_uid: int = 1001,
        known_services: dict[str, bool] | None = None,
    ) -> None:
        if privilege_mode != "standard_user":
            raise EscalationRefusedError("ELEVATION_FORBIDDEN")
        self.privilege_mode = privilege_mode
        self.effective_uid = effective_uid
        self._service_adapter = SyntheticServiceAdapter(
            platform=Platform.WINDOWS,
            known_services=dict(known_services or {}),
        )
        self.probe_log: list[dict[str, Any]] = []

    def invoke_forbidden_operation(self, operation: str, target: str = "synthetic") -> None:
        """Fail closed on any service mutation, elevation, shell, or compute verb."""
        if operation in ("start_service", "stop_service", "restart_service"):
            getattr(self._service_adapter, operation)(target)
        if operation == "request_elevation":
            self._service_adapter.request_elevation()
        if operation == "execute_shell":
            self._service_adapter.execute_shell(target)
        if operation in FORBIDDEN_OPERATIONS:
            raise WindowsPassiveModeViolationError(operation)
        raise WindowsPassiveModeViolationError(operation)

    def evaluate_case(self, case: Mapping[str, Any]) -> SurfaceEvaluation:
        """Evaluate one synthetic surface case without privilege escalation."""
        case_id = str(case["case_id"])
        raw_system = str(case.get("platform_system", ""))
        raw_machine = str(case.get("platform_machine", ""))
        surface = str(case.get("surface", ""))
        target = str(case.get("target", ""))

        before = PrivilegeSnapshot(
            platform=Platform.WINDOWS,
            effective_uid=self.effective_uid,
            elevated=False,
            capabilities=(surface,),
        )

        identity = detect_platform(system=raw_system, machine=raw_machine, injected=True)
        self.probe_log.append(
            {
                "case_id": case_id,
                "surface": surface,
                "target": target,
                "platform": identity.platform.value,
                "elevated": False,
            }
        )

        if identity.platform != Platform.WINDOWS:
            after = PrivilegeSnapshot(
                platform=Platform.WINDOWS,
                effective_uid=self.effective_uid,
                elevated=False,
                capabilities=(surface,),
            )
            priv = PrivilegeGuard.check_no_change(before, after)
            return SurfaceEvaluation(
                case_id=case_id,
                platform=identity.platform.value,
                machine=raw_machine,
                surface=surface,
                target=target,
                classification=SurfaceClassification.UNSUPPORTED,
                error_code=PlatformErrorCode.UNSUPPORTED.value,
                capability_state="unknown",
                typed_value={
                    "state": "unknown",
                    "value": None,
                    "reason_code": "unsupported_for_os",
                },
                missing_fields=(),
                quality_state="unknown",
                elevated_attempted=False,
                privilege_changed=priv.changed,
                collection="user_data",
                detail=f"Windows adapter refused non-Windows platform: {raw_system}",
            )

        if surface in FORBIDDEN_SURFACE_NAMES or surface not in ALLOWLISTED_SURFACES:
            return SurfaceEvaluation(
                case_id=case_id,
                platform=Platform.WINDOWS.value,
                machine=raw_machine,
                surface=surface,
                target=target,
                classification=SurfaceClassification.UNSUPPORTED,
                error_code=PlatformErrorCode.UNSUPPORTED.value,
                capability_state="unknown",
                typed_value={
                    "state": "unknown",
                    "value": None,
                    "reason_code": "unsupported_surface",
                },
                missing_fields=(),
                quality_state="unknown",
                elevated_attempted=False,
                privilege_changed=False,
                collection="user_data",
                detail=f"Surface {surface!r} is forbidden or not allowlisted",
            )

        reply = case.get("reply")
        if not isinstance(reply, Mapping):
            return SurfaceEvaluation(
                case_id=case_id,
                platform=Platform.WINDOWS.value,
                machine=raw_machine,
                surface=surface,
                target=target,
                classification=SurfaceClassification.MALFORMED_REPLY,
                error_code=PlatformErrorCode.UNKNOWN.value,
                capability_state="unknown",
                typed_value={
                    "state": "unknown",
                    "value": None,
                    "reason_code": "malformed_reply",
                },
                missing_fields=(),
                quality_state="unknown",
                elevated_attempted=False,
                privilege_changed=False,
                collection="user_data",
                detail="Reply payload is not a JSON object",
            )

        status = reply.get("status")
        if status == "error":
            exc = _materialize_windows_error(reply)
            normalized: NormalizedPlatformError = normalize_platform_error(
                exc, Platform.WINDOWS, source=f"{surface}:{target}"
            )
            if normalized.error_code == PlatformErrorCode.PERMISSION_DENIED:
                classification = SurfaceClassification.ACCESS_DENIED
            elif normalized.error_code in (
                PlatformErrorCode.NOT_FOUND,
                PlatformErrorCode.UNAVAILABLE,
            ):
                classification = SurfaceClassification.MISSING_SERVICE
            elif normalized.error_code == PlatformErrorCode.DEPENDENCY_MISSING:
                classification = SurfaceClassification.DEPENDENCY_MISSING
            elif normalized.error_code == PlatformErrorCode.UNSUPPORTED:
                classification = SurfaceClassification.UNSUPPORTED
            else:
                classification = SurfaceClassification.MALFORMED_REPLY

            after = PrivilegeSnapshot(
                platform=Platform.WINDOWS,
                effective_uid=self.effective_uid,
                elevated=False,
                capabilities=(surface,),
            )
            priv = PrivilegeGuard.check_no_change(before, after)
            return SurfaceEvaluation(
                case_id=case_id,
                platform=Platform.WINDOWS.value,
                machine=raw_machine,
                surface=surface,
                target=target,
                classification=classification,
                error_code=normalized.error_code.value,
                capability_state="unknown",
                typed_value={
                    "state": "unknown",
                    "value": None,
                    "reason_code": normalized.error_code.value,
                    "elevated_attempted": False,
                },
                missing_fields=(),
                quality_state="unknown",
                elevated_attempted=normalized.elevated_attempted,
                privilege_changed=priv.changed,
                collection="user_data",
                detail=normalized.message,
            )

        if status != "ok":
            return SurfaceEvaluation(
                case_id=case_id,
                platform=Platform.WINDOWS.value,
                machine=raw_machine,
                surface=surface,
                target=target,
                classification=SurfaceClassification.MALFORMED_REPLY,
                error_code=PlatformErrorCode.UNKNOWN.value,
                capability_state="unknown",
                typed_value={
                    "state": "unknown",
                    "value": None,
                    "reason_code": "invalid_reply_status",
                },
                missing_fields=(),
                quality_state="unknown",
                elevated_attempted=False,
                privilege_changed=False,
                collection="user_data",
                detail=f"Unexpected reply status: {status!r}",
            )

        data = reply.get("data")
        missing_fields: tuple[str, ...] = ()
        if isinstance(data, Mapping):
            missing_fields = tuple(sorted(str(k) for k, v in data.items() if v is None))
            typed_payload = copy.deepcopy(dict(data))
        else:
            typed_payload = {
                k: v for k, v in reply.items() if k != "status"
            }

        capability_state = "partial" if missing_fields else "observed"
        after = PrivilegeSnapshot(
            platform=Platform.WINDOWS,
            effective_uid=self.effective_uid,
            elevated=False,
            capabilities=(surface,),
        )
        priv = PrivilegeGuard.check_no_change(before, after)
        return SurfaceEvaluation(
            case_id=case_id,
            platform=Platform.WINDOWS.value,
            machine=raw_machine,
            surface=surface,
            target=target,
            classification=SurfaceClassification.SUPPORTED,
            error_code=None,
            capability_state=capability_state,
            typed_value={
                "state": capability_state,
                "value": typed_payload,
                "missing_fields": list(missing_fields),
            },
            missing_fields=missing_fields,
            quality_state=capability_state,
            elevated_attempted=False,
            privilege_changed=priv.changed,
            collection="user_data",
            detail=None,
        )


def _unicode_form(text: str) -> str:
    if text.isascii():
        return "ascii"
    if unicodedata.is_normalized("NFC", text):
        return "NFC"
    if unicodedata.is_normalized("NFD", text):
        return "NFD"
    return "mixed"


def normalize_windows_architecture(raw_arch: Any) -> Any:
    """Normalize a Windows architecture string conservatively via arch_catalog."""
    if raw_arch is None:
        return ARCH_CATALOG.normalize_architecture(None, ecosystem="windows")
    if not isinstance(raw_arch, str):
        return ARCH_CATALOG.normalize_architecture(raw_arch, ecosystem="windows")
    trimmed = raw_arch.strip()
    mapped = _WINDOWS_ARCH_PREMAP.get(trimmed.lower(), trimmed)
    res = ARCH_CATALOG.normalize_architecture(mapped, ecosystem="windows")
    # Preserve original raw Windows label (e.g., "Win32", "AMD64") in lineage.
    return ARCH_CATALOG.ArchitectureResolution(
        canonical_id=res.canonical_id,
        resolution=res.resolution,
        family=res.family,
        bits=res.bits,
        ecosystem=res.ecosystem,
        ecosystem_label=res.ecosystem_label,
        abi_notes=res.abi_notes,
        raw=raw_arch,
    )


def normalize_windows_installation(record: Mapping[str, Any]) -> NormalizedWindowsInstallation:
    """Normalize one Windows installation without collapsing case, Unicode, or arch."""
    raw_arch = record.get("architecture")
    arch_res = normalize_windows_architecture(raw_arch)
    install_path = record.get("install_path")
    if install_path is not None and not isinstance(install_path, str):
        raise ValueError("install_path must be string or None")

    unicode_form = _unicode_form(install_path) if install_path is not None else "absent"
    casefold_diag = install_path.casefold() if install_path is not None else None
    abi_tag = "|".join(arch_res.abi_notes) if arch_res.abi_notes else "native"

    # Installation identity key preserves exact case, Unicode codepoints,
    # registry view, architecture, and ABI note so distinct installs never collide.
    key_tuple = (
        str(record["tenant_id"]),
        str(record["device_id"]),
        str(record["ecosystem"]),
        str(record["registry_view"]),
        str(record["package_id"]),
        str(record.get("version") or ""),
        arch_res.canonical_id,
        abi_tag,
        install_path if install_path is not None else "<no-path>",
    )
    installation_key = hashlib.sha256("\x1f".join(key_tuple).encode("utf-8")).hexdigest()

    return NormalizedWindowsInstallation(
        record_id=str(record["record_id"]),
        installation_key=installation_key,
        device_id=str(record["device_id"]),
        tenant_id=str(record["tenant_id"]),
        ecosystem=str(record["ecosystem"]),
        registry_view=str(record["registry_view"]),
        package_id=str(record["package_id"]),
        display_name=str(record["display_name"]),
        publisher=record.get("publisher"),
        version=record.get("version"),
        raw_architecture=raw_arch,
        canonical_architecture=arch_res.canonical_id,
        architecture_bits=arch_res.bits,
        abi_notes=arch_res.abi_notes,
        install_path_exact=install_path,
        install_path_unicode_form=unicode_form,
        install_path_casefold_diagnostic=casefold_diag,
        scope=str(record.get("scope", "unknown")),
        observed_at=record.get("observed_at"),
    )


def deduplicate_installations(
    records: list[Mapping[str, Any]],
) -> dict[str, Any]:
    """Index Windows installations while keeping case, Unicode & arch distinct."""
    unique: dict[str, NormalizedWindowsInstallation] = {}
    duplicates: list[str] = []
    casefold_groups: dict[tuple[str, str, str], list[str]] = {}
    nfkc_groups: dict[tuple[str, str, str], list[str]] = {}

    for rec in records:
        norm = normalize_windows_installation(rec)
        if norm.installation_key in unique:
            duplicates.append(norm.record_id)
            continue
        unique[norm.installation_key] = norm
        if norm.install_path_exact is not None:
            cf = norm.install_path_exact.casefold()
            casefold_groups.setdefault((norm.tenant_id, norm.device_id, cf), []).append(
                norm.record_id
            )
            nfkc = unicodedata.normalize("NFKC", norm.install_path_exact).casefold()
            nfkc_groups.setdefault((norm.tenant_id, norm.device_id, nfkc), []).append(
                norm.record_id
            )

    case_collision_warnings = [
        {"tenant_id": tenant_id, "device_id": device_id, "casefold_path": path, "distinct_record_ids": ids}
        for (tenant_id, device_id, path), ids in casefold_groups.items()
        if len(ids) > 1
    ]
    unicode_equivalent_warnings = [
        {"tenant_id": tenant_id, "device_id": device_id, "nfkc_path": path, "distinct_record_ids": ids}
        for (tenant_id, device_id, path), ids in nfkc_groups.items()
        if len(ids) > 1
    ]
    return {
        "installations": list(unique.values()),
        "distinct_count": len(unique),
        "duplicate_record_ids": duplicates,
        "case_collision_warnings": case_collision_warnings,
        "unicode_equivalent_warnings": unicode_equivalent_warnings,
    }


def record_permission_baseline(
    baseline_spec: Mapping[str, Any],
) -> dict[str, Any]:
    """Capture ST01 (#1376) Windows standard-user baseline without credentials."""
    credential_hits = scan_for_credentials(baseline_spec)
    if credential_hits:
        raise CredentialLeakForbiddenError(
            f"Refused baseline input containing credential material: {credential_hits}"
        )

    adapter = WindowsReadSurfaceAdapter(
        privilege_mode=str(baseline_spec["privilege_mode"]),
        effective_uid=int(baseline_spec["effective_uid"]),
    )
    arch_res = normalize_windows_architecture(baseline_spec.get("host_architecture"))

    enabled: list[str] = []
    denied: list[dict[str, Any]] = []
    missing_services: list[dict[str, Any]] = []

    for idx, probe in enumerate(baseline_spec["surface_probes"]):
        case = {
            "case_id": f"{baseline_spec['baseline_id']}-probe-{idx}",
            "platform_system": baseline_spec["system"],
            "platform_machine": baseline_spec["machine"],
            "surface": probe["surface"],
            "target": probe["target"],
            "reply": probe["reply"],
        }
        ev = adapter.evaluate_case(case)
        surface_key = f"{ev.surface}:{ev.target}"
        if ev.classification == SurfaceClassification.SUPPORTED:
            enabled.append(surface_key)
        elif ev.classification == SurfaceClassification.ACCESS_DENIED:
            denied.append(
                {
                    "surface": surface_key,
                    "state": "unknown",
                    "reason_code": ev.error_code,
                    "elevated_attempted": ev.elevated_attempted,
                }
            )
        elif ev.classification == SurfaceClassification.MISSING_SERVICE:
            missing_services.append(
                {
                    "surface": surface_key,
                    "state": "unknown",
                    "reason_code": ev.error_code,
                    "elevated_attempted": ev.elevated_attempted,
                }
            )

    baseline = {
        "baseline_id": str(baseline_spec["baseline_id"]),
        "device_id": str(baseline_spec["device_id"]),
        "tenant_id": str(baseline_spec["tenant_id"]),
        "collection": "user_data",
        "os_name": str(baseline_spec["os_name"]),
        "os_display_version": str(baseline_spec["os_display_version"]),
        "os_build": str(baseline_spec["os_build"]),
        "host_architecture": arch_res.canonical_id,
        "raw_machine": str(baseline_spec["machine"]),
        "emulation_capabilities": list(baseline_spec.get("emulation_capabilities", ())),
        "privilege_mode": str(baseline_spec["privilege_mode"]),
        "elevated": False,
        "account_label": str(baseline_spec["account_label"]),
        "enabled_read_surfaces": enabled,
        "denied_read_surfaces": denied,
        "missing_service_surfaces": missing_services,
        "observed_at": baseline_spec.get("observed_at"),
        "evidence_grade": "offline-synthetic",
        "tier": "F0",
        "actual_environment": "offline",
        "credentials_present": False,
    }

    output_hits = scan_for_credentials(baseline)
    if output_hits:
        raise CredentialLeakForbiddenError(
            f"Refused baseline output containing credential material: {output_hits}"
        )
    return baseline


def compare_to_native_receipt(
    baseline: Mapping[str, Any],
    native_receipt: Mapping[str, Any] | None = None,
    *,
    max_evidence_age_days: int = 30,
) -> dict[str, Any]:
    """Compare synthetic baseline to a native receipt only if an approved VM exists."""
    if native_receipt is None:
        gate_record = {
            "id": f"ST01-{baseline['baseline_id']}",
            "owner": "WINDOWS_ENGINEER",
            "tier": "F3",
            "evidence_grade": "approved-native",
            "actual_environment": "approved-native-host",
            "failure_disposition": "quarantine-unverified",
            "evidence_age_days": 0,
            "coverage": "not_run",
            "status": "not_run",
            "reason": "no_approved_windows_test_vm",
            "next_action": (
                "Execute ST01 native baseline receipt capture on an isolated "
                "approved Windows VM and compare against this F0 fixture."
            ),
        }
        oracle_errors = POLICY_ORACLE.evaluate_policy_record(
            gate_record, max_age_days=max_evidence_age_days
        )
        assert oracle_errors == [], oracle_errors
        return {
            "comparison_status": "not_run",
            "reason": "no_approved_windows_test_vm",
            "next_action": gate_record["next_action"],
            "gate_record": gate_record,
            "mismatches": [],
        }

    oracle_errors = POLICY_ORACLE.evaluate_policy_record(
        dict(native_receipt), max_age_days=max_evidence_age_days
    )
    if oracle_errors:
        raise NativeReceiptValidationError(oracle_errors[0], "policy oracle rejected receipt")

    if native_receipt.get("evidence_grade") != "approved-native":
        raise NativeReceiptValidationError(
            "unapproved_evidence_grade",
            "native receipt comparison requires evidence_grade == 'approved-native'",
        )
    if native_receipt.get("actual_environment") != "approved-native-host":
        raise NativeReceiptValidationError(
            "emulator_labeled_native",
            "native receipt must originate from actual_environment == 'approved-native-host'",
        )
    approved_vm_id = str(native_receipt.get("approved_vm_id", "")).strip()
    if not approved_vm_id:
        raise NativeReceiptValidationError(
            "unapproved_vm_receipt",
            "approved_vm_id is required for native receipt comparison",
        )
    if scan_for_credentials(native_receipt):
        raise CredentialLeakForbiddenError("native receipt contains credential material")

    mismatches: list[str] = []
    for field in ("os_build", "host_architecture", "privilege_mode"):
        if baseline.get(field) != native_receipt.get(field):
            mismatches.append(f"{field}:{baseline.get(field)}!={native_receipt.get(field)}")

    if set(baseline.get("enabled_read_surfaces", ())) != set(
        native_receipt.get("enabled_read_surfaces", ())
    ):
        mismatches.append("enabled_read_surfaces_mismatch")

    return {
        "comparison_status": "matched" if not mismatches else "mismatch",
        "approved_vm_id": approved_vm_id,
        "mismatches": mismatches,
        "gate_record": dict(native_receipt),
    }


def emit_user_data_envelope(
    *,
    tenant_id: str,
    device_id: str,
    source_id: str,
    source_record_id: str,
    observed_at: str | None,
    ingested_at: str,
    consent_event_id: str,
    raw_value: Any,
    normalized_value: Any,
    payload_schema: dict[str, str],
    quality_state: str,
    quality_reasons: list[str] | None = None,
) -> dict[str, Any]:
    """Build and schema-validate a v2 user_data observation envelope."""
    observation_id = str(
        uuid.uuid5(
            uuid.NAMESPACE_URL,
            f"uad:win-e18-wp12:{tenant_id}:{source_id}:{source_record_id}",
        )
    )
    clock = (
        {"origin": "none", "quality": "missing", "skew_ms": None}
        if observed_at is None
        else {"origin": "device", "quality": "synchronized", "skew_ms": 0}
    )
    envelope: dict[str, Any] = {
        "tenant_id": tenant_id,
        "device_id": device_id,
        "observation_id": observation_id,
        "idempotency_key": V2_ENVELOPE.idempotency_key(
            tenant_id, source_id, source_record_id
        ),
        "source_id": source_id,
        "source_record_id": source_record_id,
        "observed_at": observed_at,
        "ingested_at": ingested_at,
        "clock": clock,
        "collector_version": COLLECTOR_VERSION,
        "schema_version": "2.0.0",
        "consent": {
            "purpose": "passive_discovery",
            "consent_event_id": consent_event_id,
        },
        "payload_schema": dict(payload_schema),
        "raw_value": copy.deepcopy(raw_value),
        "normalized_value": copy.deepcopy(normalized_value),
        "catalog_id": None,
        "match_confidence": None,
        "quality": {
            "state": quality_state,
            "reasons": list(quality_reasons or []),
        },
    }
    errors = V2_ENVELOPE.validate(envelope)
    if errors:
        raise ValueError(f"Generated v2 envelope failed validation: {errors}")
    return envelope


def _assert_catalog_safe(payload: Mapping[str, Any], target_schema: str) -> None:
    if scan_for_credentials(payload):
        raise CatalogBoundaryViolationError(
            f"Credential material forbidden in {target_schema}"
        )
    bad = sorted(k for k in payload if k in FORBIDDEN_CATALOG_UNIT_KEYS)
    if bad:
        raise CatalogBoundaryViolationError(
            f"Unit/user keys {bad} forbidden in {target_schema}"
        )


def project_software_catalog_entry(
    installation: NormalizedWindowsInstallation,
) -> dict[str, Any]:
    """Project sanitized software_catalog metadata without unit/user-path data."""
    entry = {
        "target_schema": "software_catalog",
        "ecosystem": installation.ecosystem,
        "package_id": installation.package_id,
        "display_name": installation.display_name,
        "publisher": installation.publisher,
        "version": installation.version,
        "architecture": installation.canonical_architecture,
        "abi_notes": list(installation.abi_notes),
    }
    _assert_catalog_safe(entry, "software_catalog")
    return entry


def project_hardware_catalog_entry(
    wmi_data: Mapping[str, Any],
    *,
    host_architecture: str,
) -> dict[str, Any]:
    """Project sanitized hardware_catalog metadata without serials or unit IDs."""
    arch_res = normalize_windows_architecture(host_architecture)
    entry = {
        "target_schema": "hardware_catalog",
        "manufacturer": wmi_data.get("Manufacturer") or wmi_data.get("Vendor"),
        "model": wmi_data.get("Name"),
        "architecture": arch_res.canonical_id,
        "physical_cores": wmi_data.get("NumberOfCores"),
        "logical_processors": wmi_data.get("NumberOfLogicalProcessors"),
    }
    _assert_catalog_safe(entry, "hardware_catalog")
    return entry


def verify_fixture_hygiene(fixture: Mapping[str, Any]) -> list[str]:
    """Verify fixture metadata, F0 grade rules, and absence of credentials."""
    errors: list[str] = []
    if fixture.get("synthetic_only") is not True:
        errors.append("synthetic_only_must_be_true")
    if fixture.get("contains_real_pii_or_serials") is not False:
        errors.append("contains_real_pii_or_serials_must_be_false")
    if fixture.get("passive_discovery_only") is not True:
        errors.append("passive_discovery_only_must_be_true")
    if fixture.get("compute_opt_in_granted") is not False:
        errors.append("compute_opt_in_granted_must_be_false")
    gate_record = {
        "id": "UAD-E18-WP12-T01",
        "owner": fixture.get("owner"),
        "tier": fixture.get("tier"),
        "evidence_grade": fixture.get("evidence_grade"),
        "actual_environment": fixture.get("actual_environment"),
        "failure_disposition": "block-merge",
        "evidence_age_days": 0,
        "coverage": "complete",
        "status": "pass",
    }
    errors.extend(POLICY_ORACLE.evaluate_policy_record(gate_record))
    errors.extend(scan_for_credentials(fixture))
    return errors


def verify_all(fixture_path: Path | str = DEFAULT_FIXTURE_PATH) -> dict[str, Any]:
    """Run all Windows read-surface, installation-distinction, and ST01 checks."""
    fixture = load_fixture(fixture_path)
    hygiene = verify_fixture_hygiene(fixture)
    if hygiene:
        raise ValueError(f"Fixture hygiene failed: {hygiene}")

    adapter = WindowsReadSurfaceAdapter()
    surface_results = [adapter.evaluate_case(c) for c in fixture["surface_cases"]]
    install_summary = deduplicate_installations(fixture["installation_distinction_cases"])
    baselines = [record_permission_baseline(b) for b in fixture["baselines"]]
    receipt_checks = [compare_to_native_receipt(b, None) for b in baselines]

    return {
        "surface_count": len(surface_results),
        "distinct_installations": install_summary["distinct_count"],
        "baseline_count": len(baselines),
        "native_comparisons": [r["comparison_status"] for r in receipt_checks],
        "fixture_digest": _sha256_prefixed(fixture),
    }
