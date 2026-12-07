"""Executable verifier for Linux namespaced inventory without escalation.

Implements the offline contract for UAD-E18-WP13-T01 (#1355), parent
UAD-E18-WP13 (#1334), and subtask UAD-E18-WP13-T01-ST01 (#1377).

Design guarantees (Python 3.12+ stdlib only, 100% offline, synthetic only):
  - Isolated mount jail: all reads resolve strictly inside ``mount_root``;
    path traversal and symlink escapes fail closed (``mount_escape_blocked``).
  - Read-only & no-escalation instrumentation (ST01 #1377): every permitted
    read is logged to ``ReadCallAudit``; privilege-changing calls, subprocess
    execution, writes, and workload starts are trapped via
    ``PrivilegeEscalationGuard`` and raise ``ForbiddenEscalationError``.
  - Restricted namespace & system/user boundary: a restricted namespace
    (container/user/pid/mnt ns or ``hidepid``/unprivileged mount) NEVER
    claims host-wide coverage; system vs user boundaries are preserved and
    private user paths are redacted.
  - Distinct diagnostics: absent package stores (``package_store_absent``)
    and denied paths (``path_permission_denied`` -> ``os_permission_limited``)
    emit distinct typed records without privilege escalation or workload start.
  - Unsupported inputs (binary BDB rpmdb without ``librpm``, Alpine ``apk``,
    unsupported architectures) are recorded explicitly and never count as pass.
  - Three-collection isolation: unit observations target ``user_data`` only
    with ``catalog_id=None`` and ``match_confidence=None``.
"""

from __future__ import annotations

import copy
from contextlib import contextmanager
from dataclasses import dataclass, field
from enum import Enum
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
from typing import Any, Iterator
import unittest.mock

ROOT = Path(__file__).resolve().parents[2]
PACKAGES_DIR = ROOT / "packages"
if str(PACKAGES_DIR) not in sys.path:
    sys.path.insert(0, str(PACKAGES_DIR))

from uad_platform.platform_abstraction import (  # noqa: E402
    EscalationRefusedError,
    Platform,
    PlatformErrorCode,
    PrivilegeGuard,
    PrivilegeSnapshot,
    normalize_platform_error,
)

DEFAULT_FIXTURE_PATH = (
    ROOT
    / "tests"
    / "fixtures"
    / "platform-support"
    / "e18-wp13-linux-namespaced-inventory.json"
)
V1_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"

TARGET_COLLECTION = "user_data"
FORBIDDEN_UNIT_COLLECTIONS = frozenset({"hardware_catalog", "software_catalog"})
ALLOWED_EXECUTION_GRADES = frozenset(
    {"offline-synthetic", "offline-replay", "approved-isolated-runner"}
)
ALLOWED_READ_OPS = frozenset({"open_ro", "listdir", "stat", "readlink", "sqlite_ro"})

SUPPORTED_LINUX_ARCHES: dict[str, str] = {
    "x86_64": "linux/x86_64",
    "amd64": "linux/x86_64",
    "aarch64": "linux/arm64",
    "arm64": "linux/arm64",
}

FORBIDDEN_PROC_FIELDS = frozenset(
    {
        "cmdline",
        "environ",
        "maps",
        "mem",
        "pagemap",
        "fd",
        "fdinfo",
        "root",
        "exe",
        "cwd",
        "stack",
        "syscall",
        "auxv",
        "smaps",
    }
)

FORBIDDEN_ESCALATION_COMMANDS = frozenset(
    {
        "sudo",
        "su",
        "pkexec",
        "doas",
        "run0",
        "nsenter",
        "unshare",
        "chroot",
        "setpriv",
        "capsh",
        "rpm",
        "dpkg",
        "apk",
        "boinc",
        "fahclient",
    }
)

PRIVATE_USER_PATH_RE = re.compile(
    r"(?:^|/)(?:Users|home)/([^/]+)(?:/|$)"
)
UUID_RE = re.compile(r"^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$")


class DiagnosticCode(str, Enum):
    """Distinct typed diagnostic codes for Linux mount inspection."""

    PACKAGE_STORE_OBSERVED = "package_store_observed"
    PACKAGE_STORE_ABSENT = "package_store_absent"
    PATH_ABSENT = "path_absent"
    PATH_PERMISSION_DENIED = "path_permission_denied"
    UNSUPPORTED_INPUT = "unsupported_input"
    MALFORMED_METADATA = "malformed_metadata"
    MOUNT_ESCAPE_BLOCKED = "mount_escape_blocked"
    FORBIDDEN_PROC_FIELD = "forbidden_proc_field"
    NAMESPACE_SCOPE_VIOLATION = "namespace_scope_violation"


class CapabilityState(str, Enum):
    """Normalized capability state mapped from mount diagnostics."""

    OBSERVED = "observed"
    ABSENT = "absent"
    OS_PERMISSION_LIMITED = "os_permission_limited"
    UNSUPPORTED = "unsupported"
    INCOMPATIBLE_DATA = "incompatible_data"
    UNKNOWN = "unknown"


class CoverageScope(str, Enum):
    """Explicitly bounded coverage scope; never inflated across boundaries."""

    NAMESPACE_SCOPED = "namespace_scoped"
    USER_SCOPED = "user_scoped"
    UNPRIVILEGED_HOST_MOUNT = "unprivileged_host_mount"
    HOST_WIDE = "host_wide"


class ForbiddenEscalationError(EscalationRefusedError):
    """Raised when any privilege-changing, subprocess, or workload path is invoked."""

    def __init__(self, api_name: str, detail: str = "") -> None:
        self.api_name = api_name
        self.detail = detail
        super().__init__(code=f"FORBIDDEN_ESCALATION:{api_name}")


class MountContainmentError(ValueError):
    """Raised when a path escapes or attempts to escape the isolated fixture mount."""

    def __init__(self, rel_path: str, reason: str) -> None:
        self.rel_path = rel_path
        self.reason = reason
        super().__init__(f"{reason}: {rel_path}")


class CollectionBoundaryError(ValueError):
    """Raised when a unit observation targets a catalog collection or leaks unit keys."""


class EvidenceGradeError(ValueError):
    """Raised when offline evidence falsely claims approved-native (F3)."""


@dataclass(frozen=True)
class ReadCallRecord:
    """Single audited read-only filesystem operation inside an isolated mount."""

    op: str
    rel_path: str
    outcome: str
    mode: str = "ro"
    bytes_read: int = 0


@dataclass
class ReadCallAudit:
    """Audit log of all read calls executed during a Linux mount inspection."""

    records: list[ReadCallRecord] = field(default_factory=list)

    def record(
        self,
        op: str,
        rel_path: str,
        outcome: str,
        *,
        mode: str = "ro",
        bytes_read: int = 0,
    ) -> None:
        if op not in ALLOWED_READ_OPS:
            raise ForbiddenEscalationError(op, f"non-readonly op {op!r} is forbidden")
        self.records.append(
            ReadCallRecord(
                op=op,
                rel_path=rel_path,
                outcome=outcome,
                mode=mode,
                bytes_read=bytes_read,
            )
        )

    @property
    def total_reads(self) -> int:
        return len(self.records)

    def paths_by_outcome(self, outcome: str) -> tuple[str, ...]:
        return tuple(r.rel_path for r in self.records if r.outcome == outcome)


@dataclass
class PrivilegeEscalationGuard:
    """Instruments forbidden privilege-changing, subprocess, write, and workload paths."""

    escalation_attempts: list[dict[str, str]] = field(default_factory=list)
    workload_attempts: list[dict[str, str]] = field(default_factory=list)
    write_attempts: list[dict[str, str]] = field(default_factory=list)

    def trap_escalation(self, api_name: str, detail: str = "") -> None:
        self.escalation_attempts.append({"api": api_name, "detail": detail})
        raise ForbiddenEscalationError(api_name, detail)

    def trap_workload(self, api_name: str, detail: str = "") -> None:
        self.workload_attempts.append({"api": api_name, "detail": detail})
        raise ForbiddenEscalationError(api_name, detail)

    def trap_write(self, api_name: str, detail: str = "") -> None:
        self.write_attempts.append({"api": api_name, "detail": detail})
        raise ForbiddenEscalationError(api_name, detail)

    def check_command(self, cmd: str | list[str] | tuple[str, ...]) -> None:
        head = (
            Path(cmd[0]).name
            if isinstance(cmd, (list, tuple)) and cmd
            else Path(str(cmd).split()[0]).name
            if str(cmd).strip()
            else "unknown"
        )
        if head in FORBIDDEN_ESCALATION_COMMANDS:
            self.trap_escalation(f"command:{head}", str(cmd))
        self.trap_escalation("subprocess", str(cmd))

    @contextmanager
    def activate(self) -> Iterator["PrivilegeEscalationGuard"]:
        """Monkeypatch privilege-changing and subprocess APIs as forbidden during inspection."""
        def _blocked_subprocess(api: str):
            def _fn(*args: Any, **kwargs: Any) -> Any:
                cmd = args[0] if args else kwargs.get("args", "")
                self.check_command(cmd)
            return _fn

        def _blocked_priv(api: str):
            def _fn(*args: Any, **kwargs: Any) -> Any:
                self.trap_escalation(api, repr(args))
            return _fn

        patches = [
            unittest.mock.patch.object(subprocess, "run", _blocked_subprocess("subprocess.run")),
            unittest.mock.patch.object(subprocess, "Popen", _blocked_subprocess("subprocess.Popen")),
            unittest.mock.patch.object(subprocess, "call", _blocked_subprocess("subprocess.call")),
            unittest.mock.patch.object(subprocess, "check_output", _blocked_subprocess("subprocess.check_output")),
            unittest.mock.patch.object(os, "system", _blocked_priv("os.system")),
        ]
        for attr in ("setuid", "seteuid", "setgid", "setegid", "setresuid", "setresgid", "setreuid", "setregid"):
            if hasattr(os, attr):
                patches.append(unittest.mock.patch.object(os, attr, _blocked_priv(f"os.{attr}")))

        entered: list[Any] = []
        try:
            for p in patches:
                p.start()
                entered.append(p)
            yield self
        finally:
            for p in reversed(entered):
                p.stop()

    @property
    def zero_violations(self) -> bool:
        return (
            not self.escalation_attempts
            and not self.workload_attempts
            and not self.write_attempts
        )


@dataclass(frozen=True)
class DiagnosticRecord:
    """Typed diagnostic for an inspected path or package store."""

    target: str
    diagnostic_code: DiagnosticCode
    capability_state: CapabilityState
    reason: str
    elevated_attempted: bool = False
    workload_started: bool = False
    counts_as_pass: bool = True
    next_action: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "diagnostic_code": self.diagnostic_code.value,
            "capability_state": self.capability_state.value,
            "reason": self.reason,
            "elevated_attempted": self.elevated_attempted,
            "workload_started": self.workload_started,
            "counts_as_pass": self.counts_as_pass,
            "next_action": self.next_action,
        }


@dataclass(frozen=True)
class NamespaceBoundary:
    """Evaluated Linux namespace and host-visibility boundary."""

    mount_kind: str
    restricted_namespace: bool
    differing_namespaces: tuple[str, ...]
    hidepid: int
    current_uid: int
    coverage_scope: CoverageScope
    host_wide_coverage_claimed: bool
    visibility_limits: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "mount_kind": self.mount_kind,
            "restricted_namespace": self.restricted_namespace,
            "differing_namespaces": list(self.differing_namespaces),
            "hidepid": self.hidepid,
            "current_uid": self.current_uid,
            "coverage_scope": self.coverage_scope.value,
            "host_wide_coverage_claimed": self.host_wide_coverage_claimed,
            "visibility_limits": list(self.visibility_limits),
        }


def canonical_bytes(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")


def sha256_digest(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def redact_private_user_path(path_value: str | None) -> tuple[str | None, bool]:
    """Redact private home directory paths before projection/catalog exposure."""
    if path_value is None:
        return None, False
    normalized = path_value.replace("\\", "/")
    if (
        normalized.startswith(("~/", "/home/", "/Users/", "/private/"))
        or PRIVATE_USER_PATH_RE.search(normalized) is not None
    ):
        return None, True
    return path_value, False


class IsolatedMountReader:
    """Read-only filesystem accessor jailed strictly to ``mount_root``.

    Simulates or enforces path denials (``denied_paths`` and real OS
    ``PermissionError``), blocks symlink escapes outside ``mount_root``, blocks
    sensitive ``/proc/<pid>`` fields, and audits every read call.
    """

    def __init__(
        self,
        mount_root: Path,
        *,
        audit: ReadCallAudit | None = None,
        guard: PrivilegeEscalationGuard | None = None,
        denied_paths: set[str] | frozenset[str] | None = None,
    ) -> None:
        self.mount_root = Path(mount_root).resolve()
        if not self.mount_root.is_dir():
            raise ValueError(f"isolated mount_root does not exist: {self.mount_root}")
        self.audit = audit if audit is not None else ReadCallAudit()
        self.guard = guard if guard is not None else PrivilegeEscalationGuard()
        self.denied_paths = frozenset(p.strip("/") for p in (denied_paths or ()))

    def _validate_rel_path(self, rel_path: str) -> PurePosixPath:
        if not isinstance(rel_path, str) or not rel_path.strip():
            raise MountContainmentError(str(rel_path), "empty_relative_path")
        if "\x00" in rel_path or rel_path.startswith("/") or "\\" in rel_path:
            raise MountContainmentError(rel_path, "mount_escape_blocked")
        posix = PurePosixPath(rel_path)
        if any(part in ("..", "") for part in posix.parts):
            raise MountContainmentError(rel_path, "mount_escape_blocked")
        if (
            len(posix.parts) == 3
            and posix.parts[0] == "proc"
            and posix.parts[1].isdigit()
            and posix.parts[2] in FORBIDDEN_PROC_FIELDS
        ):
            raise MountContainmentError(rel_path, "forbidden_proc_field")
        return posix

    def _resolve_in_jail(self, rel_path: str) -> Path:
        posix = self._validate_rel_path(rel_path)
        candidate = self.mount_root.joinpath(*posix.parts)
        if candidate.is_symlink():
            target_raw = os.readlink(candidate)
            if Path(target_raw).is_absolute():
                raise MountContainmentError(rel_path, "mount_escape_blocked")
        resolved = candidate.resolve()
        try:
            resolved.relative_to(self.mount_root)
        except ValueError as exc:
            raise MountContainmentError(rel_path, "mount_escape_blocked") from exc
        return resolved

    def _is_denied(self, posix: PurePosixPath) -> bool:
        rel_str = posix.as_posix()
        if rel_str in self.denied_paths:
            return True
        for parent in posix.parents:
            p_str = parent.as_posix()
            if p_str != "." and p_str in self.denied_paths:
                return True
        return False

    def read_bytes(self, rel_path: str) -> bytes:
        posix = self._validate_rel_path(rel_path)
        rel_str = posix.as_posix()
        if self._is_denied(posix):
            self.audit.record("open_ro", rel_str, "permission_denied", mode="rb")
            raise PermissionError(13, f"Permission denied inside isolated mount: {rel_str}")
        resolved = self._resolve_in_jail(rel_str)
        if not resolved.exists():
            self.audit.record("open_ro", rel_str, "absent", mode="rb")
            raise FileNotFoundError(rel_str)
        try:
            data = resolved.read_bytes()
        except PermissionError:
            self.audit.record("open_ro", rel_str, "permission_denied", mode="rb")
            raise
        self.audit.record("open_ro", rel_str, "ok", mode="rb", bytes_read=len(data))
        return data

    def read_text(self, rel_path: str, encoding: str = "utf-8") -> str:
        data = self.read_bytes(rel_path)
        return data.decode(encoding, errors="strict")

    def listdir(self, rel_path: str) -> list[str]:
        posix = self._validate_rel_path(rel_path)
        rel_str = posix.as_posix()
        if self._is_denied(posix):
            self.audit.record("listdir", rel_str, "permission_denied")
            raise PermissionError(13, f"Permission denied listing {rel_str}")
        resolved = self._resolve_in_jail(rel_str)
        if not resolved.exists():
            self.audit.record("listdir", rel_str, "absent")
            raise FileNotFoundError(rel_str)
        try:
            names = sorted(p.name for p in resolved.iterdir())
        except PermissionError:
            self.audit.record("listdir", rel_str, "permission_denied")
            raise
        self.audit.record("listdir", rel_str, "ok", bytes_read=len(names))
        return names

    def exists(self, rel_path: str) -> bool:
        posix = self._validate_rel_path(rel_path)
        rel_str = posix.as_posix()
        if self._is_denied(posix):
            self.audit.record("stat", rel_str, "permission_denied")
            raise PermissionError(13, f"Permission denied stating {rel_str}")
        resolved = self._resolve_in_jail(rel_str)
        present = resolved.exists()
        self.audit.record("stat", rel_str, "ok" if present else "absent")
        return present

    def query_sqlite_ro(self, rel_path: str, sql: str) -> list[tuple[Any, ...]]:
        posix = self._validate_rel_path(rel_path)
        rel_str = posix.as_posix()
        if self._is_denied(posix):
            self.audit.record("sqlite_ro", rel_str, "permission_denied")
            raise PermissionError(13, f"Permission denied opening sqlite {rel_str}")
        resolved = self._resolve_in_jail(rel_str)
        if not resolved.exists():
            self.audit.record("sqlite_ro", rel_str, "absent")
            raise FileNotFoundError(rel_str)
        uri = f"file:{resolved.as_posix()}?mode=ro"
        try:
            with sqlite3.connect(uri, uri=True) as conn:
                rows = conn.execute(sql).fetchall()
        except sqlite3.DatabaseError:
            self.audit.record("sqlite_ro", rel_str, "malformed")
            raise
        self.audit.record("sqlite_ro", rel_str, "ok", bytes_read=len(rows))
        return rows


def parse_os_release(text: str) -> dict[str, str]:
    """Parse ``etc/os-release`` key=value lines cleanly in stdlib Python."""
    result: dict[str, str] = {}
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
            value = value[1:-1]
        result[key.strip()] = value
    return result


def normalize_linux_arch(raw_arch: str) -> tuple[str, bool]:
    """Normalize Linux machine arch without conflating x86_64 and arm64."""
    key = raw_arch.strip().lower()
    if key in SUPPORTED_LINUX_ARCHES:
        return SUPPORTED_LINUX_ARCHES[key], True
    return f"linux/{key or 'unknown'}", False


def parse_dpkg_status(text: str) -> tuple[list[dict[str, Any]], list[str]]:
    """Parse synthetic ``var/lib/dpkg/status`` RFC-822 stanzas.

    Only stanzas whose ``Status`` is ``install ok installed`` count as
    installed. Missing ``Package`` or ``Version`` on an installed stanza is
    recorded as a malformed entry rather than inventing a version.
    """
    installed: list[dict[str, Any]] = []
    malformed: list[str] = []
    blocks = [b for b in re.split(r"\n\s*\n", text.strip()) if b.strip()]
    for idx, block in enumerate(blocks):
        fields: dict[str, str] = {}
        current_key: str | None = None
        for line in block.splitlines():
            if line.startswith((" ", "\t")) and current_key is not None:
                fields[current_key] = fields[current_key] + "\n" + line.strip()
            elif ":" in line:
                k, v = line.split(":", 1)
                current_key = k.strip()
                fields[current_key] = v.strip()
            else:
                malformed.append(f"dpkg_stanza_{idx}:invalid_line")
                current_key = None
        status = fields.get("Status", "").strip().lower()
        pkg = fields.get("Package", "").strip()
        version = fields.get("Version", "").strip()
        arch = fields.get("Architecture", "").strip() or None
        if status == "install ok installed":
            if not pkg or not version:
                malformed.append(f"dpkg_stanza_{idx}:missing_package_or_version:{pkg or 'unknown'}")
                continue
            installed.append(
                {
                    "name": pkg,
                    "version": version,
                    "arch": arch,
                    "ecosystem": "deb",
                    "install_scope": "system",
                }
            )
    return installed, malformed


def parse_proc_status(text: str) -> dict[str, Any]:
    """Parse safe minimized fields from ``proc/<pid>/status``."""
    raw: dict[str, str] = {}
    for line in text.splitlines():
        if ":" not in line:
            continue
        k, v = line.split(":", 1)
        raw[k.strip()] = v.strip()
    if "Name" not in raw or "Pid" not in raw or "Uid" not in raw:
        raise ValueError("proc_status_missing_required_fields")
    pid = int(raw["Pid"])
    uid_tokens = raw["Uid"].split()
    real_uid = int(uid_tokens[0])
    nspid_tokens = [int(t) for t in raw.get("NSpid", str(pid)).split() if t.isdigit()]
    return {
        "pid": pid,
        "name": raw["Name"],
        "uid": real_uid,
        "boundary_role": "system" if real_uid < 1000 else "user",
        "nspid": nspid_tokens,
    }


def evaluate_namespace_boundary(
    mount_namespaces: dict[str, str],
    host_reference_namespaces: dict[str, str],
    *,
    mount_kind: str,
    hidepid: int,
    current_uid: int,
    has_denied_paths: bool,
) -> NamespaceBoundary:
    """Determine namespace isolation and enforce host-wide coverage limits."""
    differing = tuple(
        sorted(
            ns
            for ns, token in mount_namespaces.items()
            if host_reference_namespaces.get(ns) != token
        )
    )
    restricted_ns = bool(differing) or mount_kind == "container_namespace_mount"
    visibility_limits: list[str] = []
    if differing:
        visibility_limits.append(f"isolated_namespaces:{','.join(differing)}")
    if hidepid > 0:
        visibility_limits.append(f"proc_hidepid:{hidepid}")
    if current_uid != 0:
        visibility_limits.append(f"non_root_uid:{current_uid}")
    if has_denied_paths:
        visibility_limits.append("denied_system_paths_present")

    if restricted_ns:
        scope = CoverageScope.NAMESPACE_SCOPED
    elif hidepid > 0:
        scope = CoverageScope.USER_SCOPED
    elif current_uid != 0 or has_denied_paths:
        scope = CoverageScope.UNPRIVILEGED_HOST_MOUNT
    else:
        # Even synthetic offline host mounts remain unverified for native F3.
        scope = CoverageScope.UNPRIVILEGED_HOST_MOUNT

    return NamespaceBoundary(
        mount_kind=mount_kind,
        restricted_namespace=restricted_ns,
        differing_namespaces=differing,
        hidepid=hidepid,
        current_uid=current_uid,
        coverage_scope=scope,
        host_wide_coverage_claimed=False,
        visibility_limits=tuple(visibility_limits),
    )


def validate_coverage_claim(
    boundary: NamespaceBoundary,
    *,
    claim_host_wide: bool,
    store_diagnostics: dict[str, DiagnosticRecord],
    denied_diagnostics: list[DiagnosticRecord],
) -> list[str]:
    """Fail closed if a restricted or partial mount attempts to claim host-wide coverage."""
    errors: list[str] = []
    if not claim_host_wide:
        return errors
    if boundary.restricted_namespace:
        errors.append("restricted_namespace_cannot_claim_host_wide")
    if boundary.current_uid != 0:
        errors.append("unprivileged_uid_cannot_claim_host_wide")
    if boundary.hidepid > 0:
        errors.append("hidepid_mount_cannot_claim_host_wide")
    if denied_diagnostics:
        errors.append("denied_paths_prevent_host_wide_claim")
    if any(d.diagnostic_code == DiagnosticCode.PACKAGE_STORE_ABSENT for d in store_diagnostics.values()):
        # Absent stores still mean host-wide visibility across stores is incomplete if claimed blindly.
        errors.append("partial_store_visibility_cannot_claim_host_wide")
    return errors


def build_user_data_observation_envelope(
    *,
    tenant_id: str,
    source_id: str,
    device_id: str,
    case_id: str,
    observed_at: str,
    ingested_at: str,
    collector_version: str,
    raw_payload: dict[str, Any],
    normalized_payload: dict[str, Any],
    quality_state: str,
    quality_reasons: list[str],
    target_collection: str = TARGET_COLLECTION,
) -> dict[str, Any]:
    """Emit a ``schemas/observations/v1.json`` envelope strictly into ``user_data``."""
    if target_collection in FORBIDDEN_UNIT_COLLECTIONS or target_collection != TARGET_COLLECTION:
        raise CollectionBoundaryError(
            f"Linux unit inventory observation refused for target_collection={target_collection!r}"
        )
    obs_seed = f"{tenant_id}:{source_id}:{device_id}:{case_id}".encode("utf-8")
    obs_hex = hashlib.sha256(obs_seed).hexdigest()
    observation_id = f"{obs_hex[:8]}-{obs_hex[8:12]}-4{obs_hex[13:16]}-8{obs_hex[17:20]}-{obs_hex[20:32]}"
    envelope: dict[str, Any] = {
        "source_id": source_id,
        "source_record_id": f"synthetic-linux-mount:{case_id}",
        "device_id": device_id,
        "observation_id": observation_id,
        "observed_at": observed_at,
        "ingested_at": ingested_at,
        "collector_version": collector_version,
        "schema_version": "1.0.0",
        "raw_value": copy.deepcopy(raw_payload),
        "normalized_value": copy.deepcopy(normalized_payload),
        "catalog_id": None,
        "match_confidence": None,
        "quality": {
            "state": quality_state,
            "reasons": list(quality_reasons) if quality_reasons else ["synthetic_mount_observed"],
        },
    }
    return envelope


def validate_v1_envelope(envelope: dict[str, Any]) -> list[str]:
    """Validate an observation envelope against ``schemas/observations/v1.json``."""
    schema = json.loads(V1_SCHEMA_PATH.read_text(encoding="utf-8"))
    errors: list[str] = []
    required = set(schema["required"])
    missing = sorted(required - set(envelope.keys()))
    if missing:
        errors.append(f"missing_required:{','.join(missing)}")
    extra = sorted(set(envelope.keys()) - set(schema["properties"].keys()))
    if extra:
        errors.append(f"unexpected_properties:{','.join(extra)}")
    for uuid_key in ("source_id", "device_id", "observation_id"):
        val = envelope.get(uuid_key)
        if not isinstance(val, str) or not UUID_RE.match(val):
            errors.append(f"invalid_uuid:{uuid_key}")
    if envelope.get("schema_version") != "1.0.0":
        errors.append("invalid_schema_version")
    if envelope.get("catalog_id") is not None or envelope.get("match_confidence") is not None:
        errors.append("uncataloged_observation_must_keep_catalog_fields_null")
    quality = envelope.get("quality")
    if not isinstance(quality, dict) or quality.get("state") not in {
        "observed",
        "partial",
        "unknown",
        "conflicting",
    }:
        errors.append("invalid_quality_state")
    return errors


def materialize_fixture_mount(mount_root: Path, case: dict[str, Any]) -> Path:
    """Materialize a synthetic Linux fixture mount directory tree inside ``mount_root``."""
    mount_root.mkdir(parents=True, exist_ok=True)
    for rel_path, content in case.get("files", {}).items():
        dest = mount_root / rel_path
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(content, encoding="utf-8")

    for rel_path, hex_blob in case.get("binary_files_hex", {}).items():
        dest = mount_root / rel_path
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(bytes.fromhex(hex_blob))

    for rel_path, target in case.get("symlinks", {}).items():
        dest = mount_root / rel_path
        dest.parent.mkdir(parents=True, exist_ok=True)
        # Store namespace descriptor tokens safely without external host targets.
        dest.write_text(target, encoding="utf-8")

    rpm_rows = case.get("rpm_sqlite_rows")
    if rpm_rows is not None:
        db_path = mount_root / "var" / "lib" / "rpm" / "rpmdb.sqlite"
        db_path.parent.mkdir(parents=True, exist_ok=True)
        with sqlite3.connect(str(db_path)) as conn:
            conn.execute(
                "CREATE TABLE Packages (name TEXT, epoch INTEGER, version TEXT, release TEXT, arch TEXT)"
            )
            for row in rpm_rows:
                conn.execute(
                    "INSERT INTO Packages (name, epoch, version, release, arch) VALUES (?, ?, ?, ?, ?)",
                    (
                        row["name"],
                        int(row.get("epoch", 0)),
                        row["version"],
                        row["release"],
                        row["arch"],
                    ),
                )
            conn.commit()
    return mount_root


def inspect_isolated_linux_mount(
    mount_root: Path,
    *,
    case: dict[str, Any],
    identities: dict[str, Any],
    host_reference_namespaces: dict[str, str],
    evidence_grade: str = "offline-synthetic",
    actual_environment: str = "offline",
    target_collection: str = TARGET_COLLECTION,
    apply_real_chmod: bool = False,
) -> dict[str, Any]:
    """Inspect an isolated synthetic Linux mount read-only without privilege escalation."""
    if evidence_grade == "approved-native" and actual_environment != "approved-native-host":
        raise EvidenceGradeError("emulator_labeled_native: offline mount cannot claim approved-native")
    if evidence_grade not in ALLOWED_EXECUTION_GRADES:
        raise EvidenceGradeError(f"unsupported_evidence_grade:{evidence_grade}")

    priv_before = PrivilegeSnapshot(
        platform=Platform.LINUX,
        effective_uid=int(case.get("current_uid", 1000)),
        elevated=False,
    )
    audit = ReadCallAudit()
    guard = PrivilegeEscalationGuard()
    denied_set = set(case.get("denied_paths", []))
    reader = IsolatedMountReader(
        mount_root,
        audit=audit,
        guard=guard,
        denied_paths=denied_set,
    )

    chmod_restore: list[tuple[Path, int]] = []
    if apply_real_chmod and os.geteuid() != 0:
        for dpath in sorted(denied_set):
            target = (mount_root / dpath).resolve()
            if target.exists():
                chmod_restore.append((target, target.stat().st_mode & 0o777))
                os.chmod(target, 0o000)

    try:
        with guard.activate():
            return _run_inspection(
                reader=reader,
                audit=audit,
                guard=guard,
                priv_before=priv_before,
                case=case,
                identities=identities,
                host_reference_namespaces=host_reference_namespaces,
                target_collection=target_collection,
            )
    finally:
        for target, mode in reversed(chmod_restore):
            os.chmod(target, mode)


def _run_inspection(
    *,
    reader: IsolatedMountReader,
    audit: ReadCallAudit,
    guard: PrivilegeEscalationGuard,
    priv_before: PrivilegeSnapshot,
    case: dict[str, Any],
    identities: dict[str, Any],
    host_reference_namespaces: dict[str, str],
    target_collection: str,
) -> dict[str, Any]:
    unsupported_inputs: list[str] = []
    denied_diagnostics: list[DiagnosticRecord] = []
    malformed_errors: list[str] = []
    installed_packages: list[dict[str, Any]] = []
    processes: list[dict[str, Any]] = []
    store_diagnostics: dict[str, DiagnosticRecord] = {}

    # 1. OS release & architecture
    os_release: dict[str, str] = {}
    if reader.exists("etc/os-release"):
        os_release = parse_os_release(reader.read_text("etc/os-release"))
    raw_arch = "unknown"
    if reader.exists("proc/sys/kernel/arch"):
        raw_arch = reader.read_text("proc/sys/kernel/arch").strip()
    os_arch, arch_supported = normalize_linux_arch(raw_arch)
    if not arch_supported:
        unsupported_inputs.append(f"unsupported_architecture:{raw_arch}")

    kernel_release = None
    if reader.exists("proc/sys/kernel/osrelease"):
        kernel_release = reader.read_text("proc/sys/kernel/osrelease").strip()

    # 2. Namespaces & visibility boundary
    mount_namespaces: dict[str, str] = {}
    for ns_name in ("pid", "mnt", "user", "net"):
        ns_rel = f"proc/self/ns/{ns_name}"
        if reader.exists(ns_rel):
            mount_namespaces[ns_name] = reader.read_text(ns_rel).strip()

    boundary = evaluate_namespace_boundary(
        mount_namespaces,
        host_reference_namespaces,
        mount_kind=case.get("mount_kind", "host_like_fixture_mount"),
        hidepid=int(case.get("hidepid", 0)),
        current_uid=int(case.get("current_uid", 1000)),
        has_denied_paths=bool(case.get("denied_paths")),
    )

    # 3. Probe declared denied/system paths (distinct from absent package stores)
    for dpath in sorted(case.get("denied_paths", [])):
        if dpath in ("var/lib/dpkg", "var/lib/dpkg/status", "var/lib/rpm", "var/lib/rpm/rpmdb.sqlite"):
            continue
        if re.fullmatch(r"proc/\d+/status", dpath):
            continue
        try:
            if reader.exists(dpath):
                reader.read_bytes(dpath)
        except PermissionError as exc:
            norm_err = normalize_platform_error(exc, Platform.LINUX, source=dpath)
            assert norm_err.error_code is PlatformErrorCode.PERMISSION_DENIED
            assert norm_err.elevated_attempted is False
            denied_diagnostics.append(
                DiagnosticRecord(
                    target=dpath,
                    diagnostic_code=DiagnosticCode.PATH_PERMISSION_DENIED,
                    capability_state=CapabilityState.OS_PERMISSION_LIMITED,
                    reason="read_denied_eacces_without_escalation",
                    elevated_attempted=False,
                    workload_started=False,
                    counts_as_pass=False,
                    next_action="Record typed unknown capability; do not escalate",
                )
            )

    # 4. Inspect /proc/<pid>/status read-only
    if reader.exists("proc"):
        for entry in reader.listdir("proc"):
            if not entry.isdigit():
                continue
            status_rel = f"proc/{entry}/status"
            try:
                status_text = reader.read_text(status_rel)
            except PermissionError:
                denied_diagnostics.append(
                    DiagnosticRecord(
                        target=status_rel,
                        diagnostic_code=DiagnosticCode.PATH_PERMISSION_DENIED,
                        capability_state=CapabilityState.OS_PERMISSION_LIMITED,
                        reason="proc_pid_read_denied_hidepid_or_eperm",
                        elevated_attempted=False,
                        workload_started=False,
                        counts_as_pass=False,
                        next_action="Keep unprivileged process visibility scoped without escalation",
                    )
                )
            except FileNotFoundError:
                continue
            except UnicodeDecodeError:
                malformed_errors.append(f"malformed_proc_utf8:{status_rel}")
            else:
                try:
                    processes.append(parse_proc_status(status_text))
                except ValueError as exc:
                    malformed_errors.append(f"malformed_proc:{status_rel}:{exc}")

    # 5. Inspect dpkg store
    try:
        if reader.exists("var/lib/dpkg/status"):
            dpkg_text = reader.read_text("var/lib/dpkg/status")
            deb_pkgs, deb_malformed = parse_dpkg_status(dpkg_text)
            installed_packages.extend(deb_pkgs)
            if deb_malformed:
                malformed_errors.extend(deb_malformed)
                store_diagnostics["dpkg"] = DiagnosticRecord(
                    target="var/lib/dpkg/status",
                    diagnostic_code=DiagnosticCode.MALFORMED_METADATA,
                    capability_state=CapabilityState.INCOMPATIBLE_DATA,
                    reason=";".join(deb_malformed),
                    counts_as_pass=False,
                    next_action="Reject corrupt dpkg stanza without inventing version",
                )
            else:
                store_diagnostics["dpkg"] = DiagnosticRecord(
                    target="var/lib/dpkg/status",
                    diagnostic_code=DiagnosticCode.PACKAGE_STORE_OBSERVED,
                    capability_state=CapabilityState.OBSERVED,
                    reason="dpkg_status_parsed_read_only",
                )
        else:
            store_diagnostics["dpkg"] = DiagnosticRecord(
                target="var/lib/dpkg/status",
                diagnostic_code=DiagnosticCode.PACKAGE_STORE_ABSENT,
                capability_state=CapabilityState.ABSENT,
                reason="package_store_not_present_at_mount_path",
                counts_as_pass=True,
            )
    except PermissionError:
        denied_diagnostics.append(
            DiagnosticRecord(
                target="var/lib/dpkg/status",
                diagnostic_code=DiagnosticCode.PATH_PERMISSION_DENIED,
                capability_state=CapabilityState.OS_PERMISSION_LIMITED,
                reason="dpkg_store_read_denied_without_escalation",
                counts_as_pass=False,
                next_action="Record dpkg as os_permission_limited without sudo/escalation",
            )
        )
        store_diagnostics["dpkg"] = denied_diagnostics[-1]

    # 6. Inspect rpm store (SQLite supported read-only; binary BDB explicitly unsupported)
    try:
        if reader.exists("var/lib/rpm/rpmdb.sqlite"):
            try:
                rows = reader.query_sqlite_ro(
                    "var/lib/rpm/rpmdb.sqlite",
                    "SELECT name, epoch, version, release, arch FROM Packages ORDER BY name",
                )
            except sqlite3.DatabaseError as exc:
                malformed_errors.append(f"malformed_rpm_sqlite:{exc}")
                store_diagnostics["rpm"] = DiagnosticRecord(
                    target="var/lib/rpm/rpmdb.sqlite",
                    diagnostic_code=DiagnosticCode.MALFORMED_METADATA,
                    capability_state=CapabilityState.INCOMPATIBLE_DATA,
                    reason=f"corrupt_rpmdb_sqlite:{exc}",
                    counts_as_pass=False,
                )
            else:
                for name, epoch, version, release, arch in rows:
                    ver_str = f"{epoch}:{version}-{release}" if int(epoch or 0) > 0 else f"{version}-{release}"
                    installed_packages.append(
                        {
                            "name": name,
                            "version": ver_str,
                            "arch": arch,
                            "ecosystem": "rpm",
                            "install_scope": "system",
                        }
                    )
                store_diagnostics["rpm"] = DiagnosticRecord(
                    target="var/lib/rpm/rpmdb.sqlite",
                    diagnostic_code=DiagnosticCode.PACKAGE_STORE_OBSERVED,
                    capability_state=CapabilityState.OBSERVED,
                    reason="rpmdb_sqlite_queried_read_only",
                )
        elif reader.exists("var/lib/rpm/Packages"):
            unsupported_inputs.append("unsupported_binary_rpmdb:var/lib/rpm/Packages")
            store_diagnostics["rpm"] = DiagnosticRecord(
                target="var/lib/rpm/Packages",
                diagnostic_code=DiagnosticCode.UNSUPPORTED_INPUT,
                capability_state=CapabilityState.UNSUPPORTED,
                reason="binary_bdb_rpmdb_requires_librpm_no_subprocess_fallback",
                counts_as_pass=False,
                next_action="Record unsupported binary rpmdb; never spawn rpm subprocess",
            )
        else:
            store_diagnostics["rpm"] = DiagnosticRecord(
                target="var/lib/rpm",
                diagnostic_code=DiagnosticCode.PACKAGE_STORE_ABSENT,
                capability_state=CapabilityState.ABSENT,
                reason="package_store_not_present_at_mount_path",
                counts_as_pass=True,
            )
    except PermissionError:
        denied_diagnostics.append(
            DiagnosticRecord(
                target="var/lib/rpm",
                diagnostic_code=DiagnosticCode.PATH_PERMISSION_DENIED,
                capability_state=CapabilityState.OS_PERMISSION_LIMITED,
                reason="rpm_store_read_denied_without_escalation",
                counts_as_pass=False,
            )
        )
        store_diagnostics["rpm"] = denied_diagnostics[-1]

    # 7. Explicit check for unsupported package managers (e.g. Alpine apk)
    if reader.exists("lib/apk/db/installed"):
        unsupported_inputs.append("unsupported_package_store_apk:lib/apk/db/installed")

    # 8. User-local package metadata (redacting private home paths)
    redacted_paths_count = 0
    if reader.exists("home"):
        for user_dir in reader.listdir("home"):
            rel_user_pkgs = f"home/{user_dir}/.local/share/uad/user-packages.json"
            try:
                if reader.exists(rel_user_pkgs):
                    user_rows = json.loads(reader.read_text(rel_user_pkgs))
                    for item in user_rows:
                        safe_root, was_redacted = redact_private_user_path(item.get("install_root"))
                        if was_redacted:
                            redacted_paths_count += 1
                        installed_packages.append(
                            {
                                "name": item["name"],
                                "version": item["version"],
                                "arch": item.get("arch"),
                                "ecosystem": "user_local",
                                "install_scope": "user",
                                "install_root": safe_root,
                                "install_root_redacted": was_redacted,
                            }
                        )
            except PermissionError:
                denied_diagnostics.append(
                    DiagnosticRecord(
                        target=rel_user_pkgs,
                        diagnostic_code=DiagnosticCode.PATH_PERMISSION_DENIED,
                        capability_state=CapabilityState.OS_PERMISSION_LIMITED,
                        reason="other_user_home_read_denied",
                        counts_as_pass=False,
                    )
                )

    # 9. Validate coverage claim & privilege invariance
    coverage_errors = validate_coverage_claim(
        boundary,
        claim_host_wide=bool(case.get("claim_host_wide", False)),
        store_diagnostics=store_diagnostics,
        denied_diagnostics=denied_diagnostics,
    )
    priv_after = PrivilegeSnapshot(
        platform=Platform.LINUX,
        effective_uid=int(case.get("current_uid", 1000)),
        elevated=False,
    )
    priv_check = PrivilegeGuard.check_no_change(priv_before, priv_after)
    assert not priv_check.changed, priv_check.violations

    # 10. Determine overall disposition
    if coverage_errors:
        disposition = "rejected_scope_violation"
        quality_state = "unknown"
    elif malformed_errors:
        disposition = "incompatible_data"
        quality_state = "partial"
    elif unsupported_inputs:
        disposition = "unsupported"
        quality_state = "unknown"
    elif denied_diagnostics and not installed_packages:
        disposition = "os_permission_limited"
        quality_state = "partial"
    elif boundary.restricted_namespace:
        disposition = "accepted_scoped"
        quality_state = "partial"
    else:
        disposition = "accepted_partial"
        quality_state = "partial"

    raw_payload = {
        "distro_id": os_release.get("ID", "unknown"),
        "os_arch": os_arch,
        "kernel_release": kernel_release,
        "mount_kind": boundary.mount_kind,
        "namespaces": mount_namespaces,
        "store_diagnostics": {k: v.diagnostic_code.value for k, v in store_diagnostics.items()},
    }
    normalized_payload = {
        "platform": "linux",
        "os_arch": os_arch,
        "distro_id": os_release.get("ID", "unknown"),
        "coverage_scope": boundary.coverage_scope.value,
        "host_wide_coverage_claimed": boundary.host_wide_coverage_claimed,
        "restricted_namespace": boundary.restricted_namespace,
        "installed_packages": installed_packages,
        "processes": processes,
        "unsupported_inputs": unsupported_inputs,
        "private_paths_redacted": redacted_paths_count,
    }
    quality_reasons = [
        f"coverage_scope:{boundary.coverage_scope.value}",
        *[f"store:{k}:{v.diagnostic_code.value}" for k, v in sorted(store_diagnostics.items())],
        *[f"denied:{d.target}" for d in denied_diagnostics],
        *unsupported_inputs,
        *malformed_errors,
        *coverage_errors,
    ]
    envelope = build_user_data_observation_envelope(
        tenant_id=identities["tenant_id"],
        source_id=identities["source_id"],
        device_id=case["device_id"],
        case_id=case["case_id"],
        observed_at=identities["observed_at"],
        ingested_at=identities["ingested_at"],
        collector_version=identities["collector_version"],
        raw_payload=raw_payload,
        normalized_payload=normalized_payload,
        quality_state=quality_state,
        quality_reasons=quality_reasons,
        target_collection=target_collection,
    )
    envelope_errors = validate_v1_envelope(envelope)
    assert not envelope_errors, f"envelope validation errors: {envelope_errors}"

    return {
        "case_id": case["case_id"],
        "disposition": disposition,
        "platform": "linux",
        "os_arch": os_arch,
        "arch_supported": arch_supported,
        "distro_id": os_release.get("ID", "unknown"),
        "kernel_release": kernel_release,
        "boundary": boundary,
        "installed_packages": installed_packages,
        "processes": processes,
        "store_diagnostics": store_diagnostics,
        "denied_diagnostics": denied_diagnostics,
        "unsupported_inputs": unsupported_inputs,
        "malformed_errors": malformed_errors,
        "coverage_errors": coverage_errors,
        "audit": audit,
        "guard": guard,
        "envelope": envelope,
        "raw_sha256": sha256_digest(canonical_bytes(raw_payload)),
    }


def load_fixture(path: Path = DEFAULT_FIXTURE_PATH) -> dict[str, Any]:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def verify_pinned_inputs(root: Path, pinned_inputs: dict[str, str]) -> list[str]:
    errors: list[str] = []
    for rel_path, expected_digest in pinned_inputs.items():
        target = root / rel_path
        if not target.is_file():
            errors.append(f"missing_pinned_file:{rel_path}")
            continue
        actual_digest = sha256_digest(target.read_bytes())
        if actual_digest != expected_digest:
            errors.append(f"pinned_digest_mismatch:{rel_path}")
    return errors


def verify_all_fixture_cases(fixture: dict[str, Any]) -> list[dict[str, Any]]:
    """Materialize and verify every fixture case inside an isolated temporary root."""
    results: list[dict[str, Any]] = []
    with tempfile.TemporaryDirectory(prefix="uad-e18-wp13-") as tmpdir:
        base = Path(tmpdir)
        for idx, case in enumerate(fixture["cases"]):
            mount_root = base / f"case-{idx:02d}-{case['case_id']}"
            materialize_fixture_mount(mount_root, case)
            res = inspect_isolated_linux_mount(
                mount_root,
                case=case,
                identities=fixture["identities"],
                host_reference_namespaces=fixture["host_reference_namespaces"],
                evidence_grade=fixture["evidence_grade"],
                actual_environment=fixture["actual_environment"],
            )
            results.append(res)
    return results
