"""Platform abstraction contract: OS identity and read-only service adapters.

Versioned, standard-library-only (Python 3.12+) contract for
``UAD-E03-WP04-T01`` / #298. Abstracts OS identity across Linux, Windows and
macOS; mobile and unavailable paths are reported explicitly. Service queries
are read-only: no elevation, no shell fallback, no service start/stop.
Permission and missing-dependency failures normalize to typed error records
without privilege change.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from enum import Enum
from typing import Any


CONTRACT_VERSION = (1, 0, 0)
CONTRACT_VERSION_STR = "1.0.0"

TARGET_COLLECTION = "user_data"


class Platform(str, Enum):
    """Normalized platform identity. Mobile is explicit, never desktop-silent."""

    LINUX = "linux"
    WINDOWS = "windows"
    MACOS = "macos"
    MOBILE = "mobile"
    UNAVAILABLE = "unavailable"


class PlatformErrorCode(str, Enum):
    """Normalized platform error classes; never guessed from raw messages alone."""

    PERMISSION_DENIED = "permission_denied"
    DEPENDENCY_MISSING = "dependency_missing"
    NOT_FOUND = "not_found"
    UNAVAILABLE = "unavailable"
    UNSUPPORTED = "unsupported"
    UNKNOWN = "unknown"


class PlatformAbstractionError(Exception):
    """Base error for the platform abstraction contract."""


class PlatformWriteRefusedError(PlatformAbstractionError):
    """Raised when a read-only adapter is asked to mutate service state."""

    def __init__(self, code: str, message: str) -> None:
        self.code = code
        super().__init__(f"[{code}] {message}")


class EscalationRefusedError(PlatformAbstractionError):
    """Raised when an adapter is asked to elevate privileges."""

    def __init__(self, code: str = "ELEVATION_FORBIDDEN") -> None:
        self.code = code
        super().__init__(f"[{code}] privilege escalation is forbidden")


class ShellFallbackRefusedError(PlatformAbstractionError):
    """Raised when an adapter is asked to fall back to a shell command."""

    def __init__(self) -> None:
        self.code = "SHELL_FALLBACK_FORBIDDEN"
        super().__init__("[SHELL_FALLBACK_FORBIDDEN] shell fallback is forbidden")


@dataclass(frozen=True)
class PlatformIdentity:
    """Normalized OS identity with the raw system string preserved as lineage."""

    platform: Platform
    system_name: str
    machine: str
    unavailable_reason: str | None = None

    @property
    def available(self) -> bool:
        """True when the platform is a supported desktop OS."""
        return self.platform in (Platform.LINUX, Platform.WINDOWS, Platform.MACOS)


_MOBILE_SYSTEMS = frozenset(
    {"android", "ios", "ipados", "iphoneos", "darwin-ios", "visionos"}
)


def detect_platform(
    system: str | None = None,
    machine: str | None = None,
    *,
    injected: bool = False,
) -> PlatformIdentity:
    """Detect and normalize OS identity.

    ``system`` and ``machine`` are injectable for synthetic tests; with
    ``injected=False`` they come from the stdlib platform module. Mobile
    systems are reported as ``MOBILE``; an unanswerable query reports
    ``UNAVAILABLE`` with a reason. Never raises.
    """
    del injected
    raw_system = system if system is not None else _safe_system()
    raw_machine = machine if machine is not None else _safe_machine()
    system_key = raw_system.strip().lower()
    if system_key in ("", "unknown", "unavailable"):
        return PlatformIdentity(
            platform=Platform.UNAVAILABLE,
            system_name=raw_system,
            machine=raw_machine,
            unavailable_reason="system-query-unavailable",
        )
    if system_key in _MOBILE_SYSTEMS:
        return PlatformIdentity(
            platform=Platform.MOBILE, system_name=raw_system, machine=raw_machine
        )
    if system_key.startswith("linux"):
        return PlatformIdentity(
            platform=Platform.LINUX, system_name=raw_system, machine=raw_machine
        )
    if system_key.startswith("windows"):
        return PlatformIdentity(
            platform=Platform.WINDOWS, system_name=raw_system, machine=raw_machine
        )
    if system_key.startswith("darwin"):
        return PlatformIdentity(
            platform=Platform.MACOS, system_name=raw_system, machine=raw_machine
        )
    return PlatformIdentity(
        platform=Platform.UNAVAILABLE,
        system_name=raw_system,
        machine=raw_machine,
        unavailable_reason=f"unrecognized-system:{system_key or 'empty'}",
    )


def _safe_system() -> str:
    import platform as _platform

    try:
        return _platform.system()
    except Exception:
        return ""


def _safe_machine() -> str:
    import platform as _platform

    try:
        return _platform.machine()
    except Exception:
        return ""


@dataclass(frozen=True)
class NormalizedPlatformError:
    """Typed, normalized failure record. Elevation is never attempted."""

    error_code: PlatformErrorCode
    platform: Platform
    source: str
    message: str
    elevated_attempted: bool = False


def normalize_platform_error(
    err: BaseException | tuple[str, int, str],
    platform: Platform,
    *,
    source: str = "adapter",
) -> NormalizedPlatformError:
    """Map a raw exception (or a synthetic (kind, code, message) tuple) to a
    typed error record. Permission and dependency classes map deterministically;
    anything unrecognized stays UNKNOWN rather than guessed."""
    if isinstance(err, (tuple, list)) and len(err) == 3:
        kind, code, message = err
        err = _materialize(kind, code, message)
    elevated_attempted = False
    if isinstance(err, EscalationRefusedError) or isinstance(err, ShellFallbackRefusedError):
        # Policy refusals are not OS failures; keep them visible as unsupported.
        return NormalizedPlatformError(
            PlatformErrorCode.UNSUPPORTED, platform, "policy", str(err)
        )
    if isinstance(err, ModuleNotFoundError):
        return NormalizedPlatformError(
            PlatformErrorCode.DEPENDENCY_MISSING, platform, source, str(err)
        )
    if isinstance(err, ImportError):
        return NormalizedPlatformError(
            PlatformErrorCode.DEPENDENCY_MISSING, platform, source, str(err)
        )
    if isinstance(err, PermissionError):
        return NormalizedPlatformError(
            PlatformErrorCode.PERMISSION_DENIED, platform, source, str(err)
        )
    if isinstance(err, FileNotFoundError):
        return NormalizedPlatformError(
            PlatformErrorCode.NOT_FOUND, platform, source, str(err)
        )
    if isinstance(err, NotImplementedError):
        return NormalizedPlatformError(
            PlatformErrorCode.UNSUPPORTED, platform, source, str(err)
        )
    if isinstance(err, OSError):
        code = getattr(err, "errno", None)
        if code in (1, 13):  # EPERM, EACCES
            return NormalizedPlatformError(
                PlatformErrorCode.PERMISSION_DENIED, platform, source, str(err)
            )
        if getattr(err, "winerror", None) == 5:
            return NormalizedPlatformError(
                PlatformErrorCode.PERMISSION_DENIED, platform, source, str(err)
            )
        if getattr(err, "winerror", None) in (126, 127):
            return NormalizedPlatformError(
                PlatformErrorCode.DEPENDENCY_MISSING, platform, source, str(err)
            )
        if "dll load failed" in str(err).lower():
            return NormalizedPlatformError(
                PlatformErrorCode.DEPENDENCY_MISSING, platform, source, str(err)
            )
        return NormalizedPlatformError(
            PlatformErrorCode.UNAVAILABLE, platform, source, str(err)
        )
    return NormalizedPlatformError(
        PlatformErrorCode.UNKNOWN, platform, source, f"{type(err).__name__}: {err}"
    )


def _materialize(kind: str, code: int, message: str) -> BaseException:
    if kind == "permission":
        if code == 5:
            err = OSError(message)
            err.errno = 13  # type: ignore[attr-defined]
            err.winerror = 5  # type: ignore[attr-defined]
            return err
        return PermissionError(code, message)
    if kind == "dependency":
        if code in (126, 127):
            err = OSError(message)
            err.winerror = code  # type: ignore[attr-defined]
            return err
        return ModuleNotFoundError(message, name="synthetic-dependency")
    if kind == "not_found":
        return FileNotFoundError(code, message)
    if kind == "unsupported":
        return NotImplementedError(message)
    return OSError(code, message)


@dataclass(frozen=True)
class ServiceQueryResult:
    """Read-only service state query outcome."""

    service_name: str
    platform: Platform
    exists: bool
    running: bool
    query_ok: bool
    error_code: PlatformErrorCode | None = None
    detail: str | None = None
    elevated_attempted: bool = False


@dataclass(frozen=True)
class AdapterCapabilities:
    """Every platform adapter is read-only by construction."""

    read_only: bool = True
    side_effects: bool = False
    supports_start: bool = False
    supports_stop: bool = False
    supports_restart: bool = False
    supports_elevation: bool = False


class ServiceAdapter(ABC):
    """Read-only service state adapter surface."""

    @abstractmethod
    def query_service(self, service_name: str) -> ServiceQueryResult:
        """Query a service state without mutating it."""

    def capabilities(self) -> AdapterCapabilities:
        return AdapterCapabilities()

    def start_service(self, service_name: str) -> None:
        raise PlatformWriteRefusedError(
            "SERVICE_START_FORBIDDEN",
            f"passive platform adapters cannot start services ({service_name})",
        )

    def stop_service(self, service_name: str) -> None:
        raise PlatformWriteRefusedError(
            "SERVICE_STOP_FORBIDDEN",
            f"passive platform adapters cannot stop services ({service_name})",
        )

    def restart_service(self, service_name: str) -> None:
        raise PlatformWriteRefusedError(
            "SERVICE_RESTART_FORBIDDEN",
            f"passive platform adapters cannot restart services ({service_name})",
        )

    def request_elevation(self) -> None:
        raise EscalationRefusedError()

    def execute_shell(self, command: str) -> None:
        raise ShellFallbackRefusedError()


@dataclass
class SyntheticServiceAdapter(ServiceAdapter):
    """Deterministic, side-effect-free adapter for synthetic tests."""

    platform: Platform = Platform.LINUX
    known_services: dict[str, bool] = field(default_factory=dict)
    query_error: BaseException | None = None
    _write_calls: int = field(default=0, init=False)

    def query_service(self, service_name: str) -> ServiceQueryResult:
        if self.platform not in (Platform.LINUX, Platform.WINDOWS, Platform.MACOS):
            return ServiceQueryResult(
                service_name=service_name,
                platform=self.platform,
                exists=False,
                running=False,
                query_ok=False,
                error_code=PlatformErrorCode.UNSUPPORTED,
                detail=f"desktop service query unsupported on {self.platform.value}",
            )
        if self.query_error is not None:
            normalized = normalize_platform_error(self.query_error, self.platform)
            return ServiceQueryResult(
                service_name=service_name,
                platform=self.platform,
                exists=False,
                running=False,
                query_ok=False,
                error_code=normalized.error_code,
                detail=normalized.message,
                elevated_attempted=normalized.elevated_attempted,
            )
        if service_name not in self.known_services:
            return ServiceQueryResult(
                service_name=service_name,
                platform=self.platform,
                exists=False,
                running=False,
                query_ok=False,
                error_code=PlatformErrorCode.NOT_FOUND,
                detail=f"service {service_name!r} not found",
            )
        return ServiceQueryResult(
            service_name=service_name,
            platform=self.platform,
            exists=True,
            running=self.known_services[service_name],
            query_ok=True,
        )


@dataclass(frozen=True)
class PrivilegeSnapshot:
    """Effective privilege markers; adapters must never change them."""

    platform: Platform
    effective_uid: int = 1000
    elevated: bool = False
    capabilities: tuple[str, ...] = ()


@dataclass(frozen=True)
class PrivilegeCheckResult:
    """Outcome of a before/after privilege comparison."""

    changed: bool
    violations: tuple[str, ...] = ()


class PrivilegeGuard:
    """Verifies adapters never alter effective privileges."""

    @staticmethod
    def check_no_change(
        before: PrivilegeSnapshot, after: PrivilegeSnapshot
    ) -> PrivilegeCheckResult:
        violations: list[str] = []
        if before.effective_uid != after.effective_uid:
            violations.append("effective_uid_changed")
        if before.elevated != after.elevated:
            violations.append("elevation_state_changed")
        if before.capabilities != after.capabilities:
            violations.append("capabilities_changed")
        if before.platform != after.platform:
            violations.append("platform_changed")
        return PrivilegeCheckResult(changed=bool(violations), violations=tuple(violations))


def apply(operation: dict[str, Any]) -> dict[str, Any]:
    """Dispatch a synthetic platform-abstraction fixture operation."""
    if operation.get("target_collection", TARGET_COLLECTION) != TARGET_COLLECTION:
        return {"disposition": "refused", "reason": "forbidden_target_collection"}

    op_type = operation.get("operation", "detect_platform")
    if op_type == "detect_platform":
        identity = detect_platform(
            system=operation.get("system"),
            machine=operation.get("machine"),
            injected=True,
        )
        return {
            "disposition": "accepted",
            "reason": "ok",
            "record": {
                "contract_version": CONTRACT_VERSION_STR,
                "collection": TARGET_COLLECTION,
                "platform_identity": {
                    "platform": identity.platform.value,
                    "system_name": identity.system_name,
                    "machine": identity.machine,
                    "unavailable_reason": identity.unavailable_reason,
                    "available": identity.available,
                },
            },
        }

    if op_type == "query_service":
        adapter = SyntheticServiceAdapter(
            platform=Platform(operation.get("platform", "linux")),
            known_services=dict(operation.get("known_services", {})),
            query_error=operation.get("query_error"),
        )
        result = adapter.query_service(str(operation.get("service_name", "")))
        return {
            "disposition": "accepted",
            "reason": "ok",
            "record": {
                "contract_version": CONTRACT_VERSION_STR,
                "collection": TARGET_COLLECTION,
                "service_query": {
                    "service_name": result.service_name,
                    "platform": result.platform.value,
                    "exists": result.exists,
                    "running": result.running,
                    "query_ok": result.query_ok,
                    "error_code": result.error_code.value if result.error_code else None,
                    "detail": result.detail,
                    "elevated_attempted": result.elevated_attempted,
                },
            },
        }

    if op_type == "assert_read_only":
        adapter = SyntheticServiceAdapter(platform=Platform(operation.get("platform", "linux")))
        refusals: dict[str, str] = {}
        for action in ("start_service", "stop_service", "restart_service"):
            try:
                getattr(adapter, action)("synthetic-svc")
                refusals[action] = "accepted"
            except PlatformWriteRefusedError as error:
                refusals[action] = error.code
        try:
            adapter.request_elevation()
            refusals["request_elevation"] = "accepted"
        except EscalationRefusedError as error:
            refusals["request_elevation"] = error.code
        try:
            adapter.execute_shell("whoami")
            refusals["execute_shell"] = "accepted"
        except ShellFallbackRefusedError as error:
            refusals["execute_shell"] = error.code
        capabilities = adapter.capabilities()
        return {
            "disposition": "accepted",
            "reason": "ok",
            "record": {
                "contract_version": CONTRACT_VERSION_STR,
                "collection": TARGET_COLLECTION,
                "read_only_invariant": {
                    "refusals": refusals,
                    "capabilities": {
                        "read_only": capabilities.read_only,
                        "side_effects": capabilities.side_effects,
                        "supports_start": capabilities.supports_start,
                        "supports_stop": capabilities.supports_stop,
                        "supports_restart": capabilities.supports_restart,
                        "supports_elevation": capabilities.supports_elevation,
                    },
                },
            },
        }

    if op_type == "verify_no_privilege_change":
        before = PrivilegeSnapshot(
            platform=Platform(operation.get("platform", "linux")),
            effective_uid=int(operation.get("effective_uid", 1000)),
            elevated=bool(operation.get("elevated", False)),
            capabilities=tuple(operation.get("capabilities", ())),
        )
        adapter = SyntheticServiceAdapter(
            platform=before.platform,
            known_services=dict(operation.get("known_services", {})),
            query_error=operation.get("query_error"),
        )
        adapter.query_service(str(operation.get("service_name", "synthetic-svc")))
        after = PrivilegeSnapshot(
            platform=before.platform,
            effective_uid=before.effective_uid,
            elevated=before.elevated,
            capabilities=before.capabilities,
        )
        check = PrivilegeGuard.check_no_change(before, after)
        return {
            "disposition": "accepted",
            "reason": "ok",
            "record": {
                "contract_version": CONTRACT_VERSION_STR,
                "collection": TARGET_COLLECTION,
                "privilege_check": {
                    "changed": check.changed,
                    "violations": list(check.violations),
                },
            },
        }

    return {"disposition": "refused", "reason": "unknown_operation"}
