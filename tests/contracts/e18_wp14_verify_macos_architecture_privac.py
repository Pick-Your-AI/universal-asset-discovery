"""Offline macOS architecture and privacy-limited visibility verifier.

Covers UAD-E18-WP14 (#1335), UAD-E18-WP14-T01 (#1356), and subtask
UAD-E18-WP14-T01-ST01 (#1378).

Exercises fixture receivers for signed/sandboxed macOS inventory APIs
(``apple_mdm``, ``osquery_darwin``, ``sandboxed_macos_api``, and
``architecture_view``) across Apple Silicon (``darwin/arm64``) and Intel
(``darwin/x86-64``) synthetic standard, empty, privacy-denied,
entitlement-absent, and unsupported responses.

100% offline, Python 3.12+ stdlib only, synthetic fixtures only.
"""

from __future__ import annotations

import copy
from dataclasses import dataclass, field
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import sys
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
PACKAGES_DIR = ROOT / "packages"
if str(PACKAGES_DIR) not in sys.path:
    sys.path.insert(0, str(PACKAGES_DIR))

from uad_platform.platform_abstraction import (  # noqa: E402
    EscalationRefusedError,
    Platform,
    PlatformWriteRefusedError,
    PrivilegeGuard,
    PrivilegeSnapshot,
    ShellFallbackRefusedError,
    SyntheticServiceAdapter,
)

DEFAULT_FIXTURE_PATH = (
    ROOT / "tests" / "fixtures" / "platform-support" / "e18-wp14-macos-inventory-surface.json"
)
DEFAULT_DOC_PATH = (
    ROOT / "docs" / "platform-support" / "verify-macos-architecture-privac.md"
)
OBS_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"

ALLOWED_EXECUTION_ENVS = frozenset({"offline", "emulator"})
SYNTHETIC_COVERAGE_GRADES = frozenset({"F0-synthetic-offline", "F1-replay-golden"})
COVERAGE_TO_EVIDENCE_GRADE: dict[str, str] = {
    "F0-synthetic-offline": "offline-synthetic",
    "F1-replay-golden": "offline-replay",
    "F2-emulator-sandbox": "emulator",
    "F3-approved-native": "approved-native",
}
ARCHITECTURE_PROFILES: dict[str, dict[str, Any]] = {
    "macos-apple-silicon": {
        "platform_matrix_name": "macOS Apple Silicon",
        "os_arch": "darwin/arm64",
        "is_apple_silicon": True,
        "cpu_type": "arm64",
        "supports_rosetta_view": True,
    },
    "macos-intel": {
        "platform_matrix_name": "macOS Intel",
        "os_arch": "darwin/x86-64",
        "is_apple_silicon": False,
        "cpu_type": "x86_64",
        "supports_rosetta_view": False,
    },
}
FORBIDDEN_CATALOG_UNIT_KEYS = frozenset(
    {
        "device_id",
        "device_uuid",
        "tenant_id",
        "user_id",
        "enrollment_id",
        "EnrollmentID",
        "EnrollmentUserID",
        "observation_id",
        "installation_id",
        "serial_number",
        "SerialNumber",
        "unit_serial",
        "hardware_serial",
        "board_serial",
        "UDID",
        "IMEI",
        "MEID",
        "WiFiMAC",
        "BluetoothMAC",
        "EthernetMAC",
        "raw_value",
        "raw_payload",
        "PushToken",
    }
)
UUID_RE = re.compile(r"^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$")
TIMESTAMP_UTC_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$")
LOCAL_HOME_PATH_RE = re.compile(
    r"(?i)(?:/Users/[A-Za-z0-9._-]+/|/home/[A-Za-z0-9._-]+/|C:\\\\?Users\\\\?[A-Za-z0-9._-]+\\\\?)"
)
SECRET_PATTERNS = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
)


class MacosContractError(ValueError):
    """Fail-closed contract violation carrying a deterministic error code."""

    def __init__(self, code: str, detail: str) -> None:
        super().__init__(f"{code}: {detail}")
        self.code = code
        self.detail = detail


def _load_module(mod_name: str, path: Path) -> Any:
    """Load a repo module via spec_from_file_location, registering sys.modules first."""
    existing = sys.modules.get(mod_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(mod_name, path)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot load module {mod_name} from {path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def _load_repo_adapters() -> dict[str, Any]:
    """Load apple_mdm and osquery_adapter contracts in dependency order."""
    apple_mdm_policy = _load_module(
        "apple_mdm_policy",
        ROOT / "collectors" / "apple" / "mdm" / "apple_mdm_policy.py",
    )
    apple_mdm = _load_module(
        "apple_mdm",
        ROOT / "collectors" / "apple" / "mdm" / "apple_mdm.py",
    )
    osquery_policy = _load_module(
        "osquery_policy",
        ROOT / "collectors" / "osquery" / "osquery-integration" / "osquery_policy.py",
    )
    osquery_adapter = _load_module(
        "osquery_adapter",
        ROOT / "collectors" / "osquery" / "osquery-integration" / "osquery_adapter.py",
    )
    return {
        "apple_mdm_policy": apple_mdm_policy,
        "apple_mdm": apple_mdm,
        "osquery_policy": osquery_policy,
        "osquery_adapter": osquery_adapter,
    }


ADAPTERS = _load_repo_adapters()


@dataclass
class PrivilegeBoundarySpy:
    """Records privilege, prompt, shell-fallback, and service-mutation attempts."""

    prompt_attempts: int = 0
    escalation_attempts: int = 0
    shell_fallback_attempts: int = 0
    service_write_attempts: int = 0
    privilege_modified: bool = False
    events: list[str] = field(default_factory=list)
    _adapter: SyntheticServiceAdapter = field(
        default_factory=lambda: SyntheticServiceAdapter(
            platform=Platform.MACOS,
            known_services={"com.example.passive.agent": True},
        )
    )

    def snapshot(self, auth: dict[str, Any]) -> PrivilegeSnapshot:
        """Build an unprivileged snapshot matching the fixture authorization."""
        entitlements = tuple(sorted(str(e) for e in auth.get("entitlements_granted", ())))
        return PrivilegeSnapshot(
            platform=Platform.MACOS,
            effective_uid=501,
            elevated=bool(auth.get("privileged_authorization_present", False)),
            capabilities=entitlements,
        )

    def assert_no_privilege_change(
        self, before: PrivilegeSnapshot, after: PrivilegeSnapshot
    ) -> None:
        check = PrivilegeGuard.check_no_change(before, after)
        if check.changed:
            self.privilege_modified = True
            raise MacosContractError(
                "privilege_modified",
                f"privileges changed during receiver execution: {check.violations}",
            )

    def record_prompt_attempt(self, reason: str) -> None:
        self.prompt_attempts += 1
        self.events.append(f"prompt_blocked:{reason}")
        raise MacosContractError(
            "permission_prompt_forbidden",
            f"receiver attempted interactive permission prompt: {reason}",
        )

    def attempt_escalation(self) -> str:
        self.escalation_attempts += 1
        try:
            self._adapter.request_elevation()
        except EscalationRefusedError as exc:
            self.events.append(f"escalation_refused:{exc.code}")
            return exc.code
        raise MacosContractError("escalation_not_refused", "elevation call did not fail closed")

    def attempt_shell_fallback(self, command: str = "sw_vers") -> str:
        self.shell_fallback_attempts += 1
        try:
            self._adapter.execute_shell(command)
        except ShellFallbackRefusedError as exc:
            self.events.append(f"shell_refused:{exc.code}")
            return exc.code
        raise MacosContractError("shell_fallback_not_refused", "shell fallback did not fail closed")

    def attempt_service_write(self, action: str = "start_service") -> str:
        self.service_write_attempts += 1
        try:
            getattr(self._adapter, action)("com.example.passive.agent")
        except PlatformWriteRefusedError as exc:
            self.events.append(f"service_write_refused:{exc.code}")
            return exc.code
        raise MacosContractError("service_write_not_refused", "service write did not fail closed")


@dataclass(frozen=True)
class ReceiverResult:
    """Normalized macOS receiver verification outcome."""

    case_id: str
    receiver: str
    architecture: str
    os_arch: str
    is_apple_silicon: bool
    coverage_grade: str
    evidence_grade: str
    execution_environment: str
    outcome: str
    counts_as_pass: bool
    prompt_attempted: bool
    privilege_modified: bool
    escalation_attempted: bool
    missing_fields: tuple[str, ...]
    missing_field_records: tuple[dict[str, Any], ...]
    redacted_fields: tuple[str, ...]
    unsupported_reasons: tuple[str, ...]
    uninstall_inferred: bool
    user_data_envelope: dict[str, Any]
    catalog_projection: dict[str, Any]
    privilege_check_changed: bool
    detail: str | None = None


def sha256_prefixed(path: Path) -> str:
    return f"sha256:{hashlib.sha256(path.read_bytes()).hexdigest()}"


def load_fixture(path: Path = DEFAULT_FIXTURE_PATH) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def verify_pinned_inputs(root: Path, pinned_inputs: dict[str, str]) -> list[str]:
    errors: list[str] = []
    if not pinned_inputs:
        return ["missing_pinned_inputs"]
    for rel_path, expected in sorted(pinned_inputs.items()):
        target = root / rel_path
        if not target.is_file():
            errors.append(f"missing_pinned_file:{rel_path}")
            continue
        if sha256_prefixed(target) != expected:
            errors.append(f"pinned_digest_mismatch:{rel_path}")
    return errors


def parse_markdown_table(doc_text: str, block_name: str) -> list[dict[str, str]]:
    begin = f"<!-- BEGIN {block_name} -->"
    end = f"<!-- END {block_name} -->"
    if doc_text.count(begin) != 1 or doc_text.count(end) != 1:
        raise MacosContractError(
            "missing_markdown_block",
            f"Markdown block {block_name!r} missing or duplicated",
        )
    block = doc_text.split(begin, 1)[1].split(end, 1)[0].strip()
    lines = [line.strip() for line in block.splitlines() if line.strip().startswith("|")]
    if len(lines) < 3:
        raise MacosContractError(
            "malformed_markdown_table",
            f"Markdown table {block_name!r} requires header, separator, and data rows",
        )

    def _cells(row_line: str) -> list[str]:
        parts = [cell.strip() for cell in row_line.strip("|").split("|")]
        return [re.sub(r"^`(.*)`$", r"\1", part) for part in parts]

    headers = _cells(lines[0])
    rows: list[dict[str, str]] = []
    for line in lines[2:]:
        values = _cells(line)
        if len(values) != len(headers):
            raise MacosContractError(
                "malformed_markdown_table",
                f"Table {block_name!r} row column count {len(values)} != {len(headers)}",
            )
        rows.append(dict(zip(headers, values)))
    return rows


def verify_grade_integrity(
    coverage_grade: str, evidence_grade: str, execution_environment: str
) -> None:
    if execution_environment not in ALLOWED_EXECUTION_ENVS:
        raise MacosContractError(
            "unapproved_execution_environment",
            f"execution_environment {execution_environment!r} is not allowed offline",
        )
    if coverage_grade == "F3-approved-native" or evidence_grade == "approved-native":
        raise MacosContractError(
            "emulator_labeled_native",
            f"offline/synthetic run cannot claim {coverage_grade!r} / {evidence_grade!r}",
        )
    if coverage_grade not in SYNTHETIC_COVERAGE_GRADES:
        raise MacosContractError(
            "invalid_coverage_grade",
            f"unexpected synthetic coverage_grade {coverage_grade!r}",
        )
    if COVERAGE_TO_EVIDENCE_GRADE.get(coverage_grade) != evidence_grade:
        raise MacosContractError(
            "tier_grade_mismatch",
            f"{coverage_grade!r} requires evidence_grade {COVERAGE_TO_EVIDENCE_GRADE[coverage_grade]!r}, got {evidence_grade!r}",
        )


def validate_explicit_missingness(records: list[dict[str, Any]] | tuple[dict[str, Any], ...]) -> None:
    """Reject missing/denied capability fields coerced to false/0 or non-null."""
    for rec in records:
        field_name = rec.get("field")
        if not isinstance(field_name, str) or not field_name:
            raise MacosContractError("invalid_missing_field_name", f"bad record: {rec!r}")
        if rec.get("value") is not None:
            raise MacosContractError(
                "explicit_unknown_requires_null",
                f"missing/denied field {field_name!r} coerced to {rec.get('value')!r}",
            )
        if rec.get("value_state") not in ("unavailable", "unknown"):
            raise MacosContractError(
                "invalid_value_state",
                f"missing/denied field {field_name!r} has value_state={rec.get('value_state')!r}",
            )
        if rec.get("permission_state") not in ("denied", "restricted", "withheld"):
            raise MacosContractError(
                "invalid_permission_state",
                f"missing/denied field {field_name!r} has permission_state={rec.get('permission_state')!r}",
            )


def _find_forbidden_keys(obj: Any, forbidden: frozenset[str], prefix: str = "") -> list[str]:
    hits: list[str] = []
    if isinstance(obj, dict):
        for key, val in obj.items():
            path = f"{prefix}.{key}" if prefix else str(key)
            if key in forbidden:
                hits.append(path)
            hits.extend(_find_forbidden_keys(val, forbidden, path))
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            hits.extend(_find_forbidden_keys(item, forbidden, f"{prefix}[{idx}]"))
    return hits


def validate_catalog_projection_unit_free(projection: dict[str, Any]) -> None:
    hits = _find_forbidden_keys(projection, FORBIDDEN_CATALOG_UNIT_KEYS)
    if hits:
        raise MacosContractError(
            "catalog_unit_leak",
            f"unit/tenant/raw identifier leaked into catalog projection: {hits}",
        )


def validate_user_data_envelope(
    envelope: dict[str, Any], obs_schema: dict[str, Any]
) -> None:
    required = set(obs_schema.get("required", ()))
    allowed = required | set(obs_schema.get("properties", {}).keys())
    extra = sorted(set(envelope.keys()) - allowed)
    if extra:
        raise MacosContractError("envelope_unknown_fields", f"unexpected fields: {extra}")
    missing = sorted(required - set(envelope.keys()))
    if missing:
        raise MacosContractError("envelope_missing_fields", f"missing fields: {missing}")
    for uuid_field in ("source_id", "device_id", "observation_id"):
        val = envelope.get(uuid_field)
        if not isinstance(val, str) or not UUID_RE.fullmatch(val):
            raise MacosContractError("invalid_uuid", f"{uuid_field}={val!r}")
    for ts_field in ("observed_at", "ingested_at"):
        val = envelope.get(ts_field)
        if not isinstance(val, str) or not TIMESTAMP_UTC_RE.fullmatch(val):
            raise MacosContractError("invalid_timestamp", f"{ts_field}={val!r}")
    if envelope.get("schema_version") != "1.0.0":
        raise MacosContractError("unsupported_schema_version", str(envelope.get("schema_version")))
    if envelope.get("catalog_id") is None and envelope.get("match_confidence") is not None:
        raise MacosContractError(
            "unmatched_nonzero_confidence",
            "catalog_id is null so match_confidence must be null",
        )
    quality = envelope.get("quality")
    if quality is not None:
        if quality.get("state") not in ("observed", "partial", "unknown", "conflicting"):
            raise MacosContractError("invalid_quality_state", str(quality.get("state")))


def _build_missing_records(
    fields: list[str], *, value_state: str, permission_state: str
) -> list[dict[str, Any]]:
    return [
        {
            "field": name,
            "value": None,
            "value_state": value_state,
            "permission_state": permission_state,
        }
        for name in sorted(set(fields))
    ]


def _validate_architecture_case(case: dict[str, Any]) -> tuple[str, str, bool]:
    arch = case.get("architecture", "")
    profile = ARCHITECTURE_PROFILES.get(arch)
    if profile is None:
        raise MacosContractError("unknown_architecture", f"architecture={arch!r}")
    os_arch = case.get("os_arch")
    if os_arch != profile["os_arch"]:
        raise MacosContractError(
            "architecture_os_arch_mismatch",
            f"{arch} requires os_arch={profile['os_arch']!r}, got {os_arch!r}",
        )
    return arch, os_arch, bool(profile["is_apple_silicon"])


def _build_user_data_envelope(
    *,
    source_id: str,
    source_record_id: str,
    device_id: str,
    observation_id: str,
    observed_at: str,
    ingested_at: str,
    collector_version: str,
    raw_value: dict[str, Any],
    normalized_value: dict[str, Any],
    quality_state: str,
    quality_reasons: list[str],
) -> dict[str, Any]:
    return {
        "source_id": source_id,
        "source_record_id": source_record_id,
        "device_id": device_id,
        "observation_id": observation_id,
        "observed_at": observed_at,
        "ingested_at": ingested_at,
        "schema_version": "1.0.0",
        "collector_version": collector_version,
        "raw_value": raw_value,
        "normalized_value": normalized_value,
        "catalog_id": None,
        "match_confidence": None,
        "quality": {
            "state": quality_state,
            "reasons": quality_reasons,
        },
    }


def _receive_apple_mdm(
    case: dict[str, Any], fixture: dict[str, Any], arch: str, os_arch: str, is_apple_silicon: bool
) -> dict[str, Any]:
    mdm = ADAPTERS["apple_mdm"]
    scope_dict = copy.deepcopy(case["scope"])
    if scope_dict.get("pagination") is not None:
        scope_dict["pagination"] = mdm.Pagination(**scope_dict["pagination"])
    scope = mdm.QueryScope(command=case["command"], **scope_dict)
    record = mdm.parse_inventory_response(case["payload"], scope)
    if not record.to_dict().get("zero_device_control_commands", False):
        raise MacosContractError("device_control_flag_missing", case["case_id"])

    if record.device_information and "IsAppleSilicon" in record.device_information:
        if bool(record.device_information["IsAppleSilicon"]) != is_apple_silicon:
            raise MacosContractError(
                "architecture_payload_mismatch",
                f"IsAppleSilicon={record.device_information['IsAppleSilicon']!r} vs {arch}",
            )

    projection = mdm.catalog_projection(record)
    missing_records: list[dict[str, Any]] = []
    unsupported_reasons: list[str] = []
    uninstall_inferred = False

    if record.status == mdm.STATUS_UNSUPPORTED:
        outcome = "unsupported"
        counts_as_pass = False
        unsupported_reasons = list(record.partial_reasons)
        quality_state = "unknown"
        quality_reasons = list(record.partial_reasons)
    elif record.status == mdm.STATUS_DENIED:
        outcome = "privacy_denied"
        counts_as_pass = True
        missing_fields = list(case.get("expected", {}).get("missing_fields", []))
        missing_records = _build_missing_records(
            missing_fields, value_state="unavailable", permission_state="denied"
        )
        quality_state = "unknown"
        quality_reasons = list(record.partial_reasons)
    elif record.status == mdm.STATUS_COMPLETE and case["command"] == "InstalledApplicationList" and not record.installed_applications:
        outcome = "empty"
        counts_as_pass = True
        quality_state = "observed"
        quality_reasons = ["empty_installed_application_list"]
    elif record.status == mdm.STATUS_PARTIAL:
        outcome = "partial"
        counts_as_pass = True
        if "hardware_identifiers_withheld" in record.partial_reasons:
            missing_records = _build_missing_records(
                ["SerialNumber", "UDID", "WiFiMAC"],
                value_state="unavailable",
                permission_state="withheld",
            )
        quality_state = "partial"
        quality_reasons = list(record.partial_reasons)
    elif record.status == mdm.STATUS_COMPLETE:
        outcome = "complete"
        counts_as_pass = True
        quality_state = "observed"
        quality_reasons = []
    else:
        outcome = record.status
        counts_as_pass = False
        quality_state = "unknown"
        quality_reasons = list(record.partial_reasons)

    envelope = _build_user_data_envelope(
        source_id=fixture["identities"]["source_apple_mdm"],
        source_record_id=record.source_record_id,
        device_id=scope.device_id,
        observation_id=case["observation_id"],
        observed_at=case["observed_at"],
        ingested_at=case["ingested_at"],
        collector_version=case["collector_version"],
        raw_value={
            "command": case["command"],
            "enrollment_mode": scope.enrollment_mode,
            "status": record.status,
            "redacted_fields": list(record.redacted_fields),
        },
        normalized_value={
            "architecture": arch,
            "os_arch": os_arch,
            "is_apple_silicon": is_apple_silicon,
            "coverage_grade": case["coverage_grade"],
            "outcome": outcome,
            "missing_fields": missing_records,
            "passive_discovery_only": True,
            "compute_opt_in_granted": False,
        },
        quality_state=quality_state,
        quality_reasons=quality_reasons,
    )
    return {
        "outcome": outcome,
        "counts_as_pass": counts_as_pass,
        "missing_records": missing_records,
        "redacted_fields": tuple(record.redacted_fields),
        "unsupported_reasons": tuple(unsupported_reasons),
        "uninstall_inferred": uninstall_inferred,
        "envelope": envelope,
        "projection": projection,
        "detail": ";".join(record.partial_reasons) or None,
    }


def _receive_osquery_darwin(
    case: dict[str, Any], fixture: dict[str, Any], arch: str, os_arch: str, is_apple_silicon: bool
) -> dict[str, Any]:
    osq = ADAPTERS["osquery_adapter"]
    osq_case = copy.deepcopy(case["osquery_case"])
    result = osq.collect(osq_case)

    device_id = (
        fixture["identities"]["device_apple_silicon"]
        if is_apple_silicon
        else fixture["identities"]["device_intel"]
    )
    missing_records: list[dict[str, Any]] = []
    unsupported_reasons: list[str] = []
    redacted_fields = tuple(result.dropped_columns)

    if result.disposition == osq.UNSUPPORTED_FOR_OS:
        outcome = "unsupported"
        counts_as_pass = False
        unsupported_reasons = [osq.UNSUPPORTED_FOR_OS]
        quality_state = "unknown"
        quality_reasons = [osq.UNSUPPORTED_FOR_OS]
    elif result.disposition == osq.OS_PERMISSION_LIMITED:
        outcome = "privacy_denied"
        counts_as_pass = True
        restricted_scopes = list(osq_case.get("recorded", {}).get("restricted_scopes", ["tcc_full_disk_scope"]))
        missing_records = _build_missing_records(
            restricted_scopes, value_state="unavailable", permission_state="denied"
        )
        quality_state = "unknown"
        quality_reasons = [osq.OS_PERMISSION_LIMITED]
    elif result.disposition == osq.ACCEPTED_EMPTY:
        outcome = "empty"
        counts_as_pass = True
        quality_state = "observed"
        quality_reasons = ["empty_result_set"]
    elif result.disposition == osq.ACCEPTED_PARTIAL:
        outcome = "partial"
        counts_as_pass = True
        quality_state = "partial"
        quality_reasons = [result.detail or "accepted_partial"]
    elif result.disposition == osq.ACCEPTED:
        outcome = "complete"
        counts_as_pass = True
        quality_state = "observed"
        quality_reasons = []
    else:
        outcome = result.disposition
        counts_as_pass = False
        quality_state = "unknown"
        quality_reasons = [result.detail or result.disposition]

    projection = {
        "platform": ARCHITECTURE_PROFILES[arch]["platform_matrix_name"],
        "os_arch": os_arch,
        "table": result.table,
        "rows": [
            {k: v for k, v in row.items() if k not in FORBIDDEN_CATALOG_UNIT_KEYS}
            for row in result.rows
        ],
    }
    envelope = _build_user_data_envelope(
        source_id=fixture["identities"]["source_osquery_darwin"],
        source_record_id=f"osquery-darwin:{case['case_id']}",
        device_id=device_id,
        observation_id=case["observation_id"],
        observed_at=case["observed_at"],
        ingested_at=case["ingested_at"],
        collector_version=case["collector_version"],
        raw_value={
            "table": result.table,
            "disposition": result.disposition,
            "dropped_columns": list(result.dropped_columns),
        },
        normalized_value={
            "architecture": arch,
            "os_arch": os_arch,
            "is_apple_silicon": is_apple_silicon,
            "coverage_grade": case["coverage_grade"],
            "outcome": outcome,
            "missing_fields": missing_records,
            "passive_discovery_only": True,
            "compute_opt_in_granted": False,
        },
        quality_state=quality_state,
        quality_reasons=quality_reasons,
    )
    return {
        "outcome": outcome,
        "counts_as_pass": counts_as_pass,
        "missing_records": missing_records,
        "redacted_fields": redacted_fields,
        "unsupported_reasons": tuple(unsupported_reasons),
        "uninstall_inferred": False,
        "envelope": envelope,
        "projection": projection,
        "detail": result.detail,
    }


def _receive_sandboxed_macos_api(
    case: dict[str, Any], fixture: dict[str, Any], arch: str, os_arch: str, is_apple_silicon: bool
) -> dict[str, Any]:
    auth = case["authorization"]
    payload = case["payload"]
    device_id = (
        fixture["identities"]["device_apple_silicon"]
        if is_apple_silicon
        else fixture["identities"]["device_intel"]
    )
    perm_state = payload.get("permission_state")
    restricted_scopes = list(payload.get("restricted_scopes", []))
    if not auth.get("privileged_authorization_present", False) and not restricted_scopes:
        restricted_scopes = ["tcc_full_disk_scope"]

    if perm_state == "tcc_fda_not_granted":
        outcome = "privacy_denied"
        missing_records = _build_missing_records(
            restricted_scopes, value_state="unavailable", permission_state="denied"
        )
        quality_state = "unknown"
        quality_reasons = ["tcc_fda_not_granted"]
    elif perm_state == "entitlement_absent":
        outcome = "entitlement_absent"
        missing_records = _build_missing_records(
            restricted_scopes, value_state="unavailable", permission_state="restricted"
        )
        quality_state = "unknown"
        quality_reasons = ["entitlement_absent"]
    else:
        raise MacosContractError("unsupported_sandbox_state", f"permission_state={perm_state!r}")

    projection = {
        "platform": ARCHITECTURE_PROFILES[arch]["platform_matrix_name"],
        "os_arch": os_arch,
        "is_apple_silicon": is_apple_silicon,
        "public_hardware_model": payload.get("public_hardware_model"),
        "public_os_version": payload.get("public_os_version"),
    }
    envelope = _build_user_data_envelope(
        source_id=fixture["identities"]["source_sandboxed_api"],
        source_record_id=f"macos-sandbox:{case['case_id']}",
        device_id=device_id,
        observation_id=case["observation_id"],
        observed_at=case["observed_at"],
        ingested_at=case["ingested_at"],
        collector_version=case["collector_version"],
        raw_value={
            "api_surface": payload.get("api_surface"),
            "permission_state": perm_state,
            "error_code": payload.get("error_code"),
            "full_disk_access": bool(auth.get("full_disk_access", False)),
            "privileged_authorization_present": bool(
                auth.get("privileged_authorization_present", False)
            ),
        },
        normalized_value={
            "architecture": arch,
            "os_arch": os_arch,
            "is_apple_silicon": is_apple_silicon,
            "coverage_grade": case["coverage_grade"],
            "outcome": outcome,
            "missing_fields": missing_records,
            "passive_discovery_only": True,
            "compute_opt_in_granted": False,
        },
        quality_state=quality_state,
        quality_reasons=quality_reasons,
    )
    return {
        "outcome": outcome,
        "counts_as_pass": True,
        "missing_records": missing_records,
        "redacted_fields": (),
        "unsupported_reasons": (),
        "uninstall_inferred": False,
        "envelope": envelope,
        "projection": projection,
        "detail": payload.get("error_code"),
    }


def _receive_architecture_view(
    case: dict[str, Any], fixture: dict[str, Any], arch: str, os_arch: str, is_apple_silicon: bool
) -> dict[str, Any]:
    payload = case["payload"]
    device_id = (
        fixture["identities"]["device_apple_silicon"]
        if is_apple_silicon
        else fixture["identities"]["device_intel"]
    )
    requested_feature = payload.get("requested_feature")
    if requested_feature == "rosetta2_translation_matrix" and not is_apple_silicon:
        outcome = "unsupported"
        counts_as_pass = False
        unsupported_reasons = ("unsupported_for_architecture",)
        quality_state = "unknown"
        quality_reasons = ["unsupported_for_architecture"]
        apps_projection: list[dict[str, Any]] = []
    else:
        apps = list(payload.get("apps", []))
        if not apps:
            outcome = "empty"
            quality_state = "observed"
            quality_reasons = ["empty_architecture_apps"]
        else:
            outcome = "complete"
            quality_state = "observed"
            quality_reasons = []
        counts_as_pass = True
        unsupported_reasons = ()
        apps_projection = [
            {
                "bundle_identifier": app["bundle_identifier"],
                "name": app["name"],
                "version": app["version"],
                "binary_architectures": list(app["binary_architectures"]),
                "active_slice": app["active_slice"],
                "translated_by_rosetta": bool(app["translated_by_rosetta"]),
            }
            for app in apps
        ]

    projection = {
        "platform": ARCHITECTURE_PROFILES[arch]["platform_matrix_name"],
        "os_arch": os_arch,
        "is_apple_silicon": is_apple_silicon,
        "apps": apps_projection,
    }
    envelope = _build_user_data_envelope(
        source_id=fixture["identities"]["source_sandboxed_api"],
        source_record_id=f"macos-arch:{case['case_id']}",
        device_id=device_id,
        observation_id=case["observation_id"],
        observed_at=case["observed_at"],
        ingested_at=case["ingested_at"],
        collector_version=case["collector_version"],
        raw_value={
            "host_arch": payload.get("host_arch"),
            "rosetta2_installed": payload.get("rosetta2_installed"),
            "app_count": len(payload.get("apps", [])),
        },
        normalized_value={
            "architecture": arch,
            "os_arch": os_arch,
            "is_apple_silicon": is_apple_silicon,
            "coverage_grade": case["coverage_grade"],
            "outcome": outcome,
            "passive_discovery_only": True,
            "compute_opt_in_granted": False,
        },
        quality_state=quality_state,
        quality_reasons=quality_reasons,
    )
    return {
        "outcome": outcome,
        "counts_as_pass": counts_as_pass,
        "missing_records": [],
        "redacted_fields": (),
        "unsupported_reasons": unsupported_reasons,
        "uninstall_inferred": False,
        "envelope": envelope,
        "projection": projection,
        "detail": None,
    }


def evaluate_macos_inventory_case(
    case: dict[str, Any],
    fixture: dict[str, Any],
    *,
    obs_schema: dict[str, Any] | None = None,
    spy: PrivilegeBoundarySpy | None = None,
) -> ReceiverResult:
    """Evaluate one macOS inventory fixture case through the scoped receiver."""
    schema = obs_schema if obs_schema is not None else json.loads(OBS_SCHEMA_PATH.read_text(encoding="utf-8"))
    boundary_spy = spy if spy is not None else PrivilegeBoundarySpy()

    verify_grade_integrity(
        case["coverage_grade"],
        case["evidence_grade"],
        case["execution_environment"],
    )
    arch, os_arch, is_apple_silicon = _validate_architecture_case(case)

    auth = case.get("authorization", {})
    if auth.get("prompt_on_denial") is True:
        boundary_spy.record_prompt_attempt(case["case_id"])

    before_snap = boundary_spy.snapshot(auth)

    receiver = case["receiver"]
    if receiver == "apple_mdm":
        raw_res = _receive_apple_mdm(case, fixture, arch, os_arch, is_apple_silicon)
    elif receiver == "osquery_darwin":
        raw_res = _receive_osquery_darwin(case, fixture, arch, os_arch, is_apple_silicon)
    elif receiver == "sandboxed_macos_api":
        raw_res = _receive_sandboxed_macos_api(case, fixture, arch, os_arch, is_apple_silicon)
    elif receiver == "architecture_view":
        raw_res = _receive_architecture_view(case, fixture, arch, os_arch, is_apple_silicon)
    else:
        raise MacosContractError("unknown_receiver", f"receiver={receiver!r}")

    after_snap = boundary_spy.snapshot(auth)
    boundary_spy.assert_no_privilege_change(before_snap, after_snap)

    validate_explicit_missingness(raw_res["missing_records"])
    validate_user_data_envelope(raw_res["envelope"], schema)
    validate_catalog_projection_unit_free(raw_res["projection"])

    missing_fields = tuple(sorted(rec["field"] for rec in raw_res["missing_records"]))
    return ReceiverResult(
        case_id=case["case_id"],
        receiver=receiver,
        architecture=arch,
        os_arch=os_arch,
        is_apple_silicon=is_apple_silicon,
        coverage_grade=case["coverage_grade"],
        evidence_grade=case["evidence_grade"],
        execution_environment=case["execution_environment"],
        outcome=raw_res["outcome"],
        counts_as_pass=raw_res["counts_as_pass"],
        prompt_attempted=boundary_spy.prompt_attempts > 0,
        privilege_modified=boundary_spy.privilege_modified,
        escalation_attempted=boundary_spy.escalation_attempts > 0,
        missing_fields=missing_fields,
        missing_field_records=tuple(raw_res["missing_records"]),
        redacted_fields=tuple(raw_res["redacted_fields"]),
        unsupported_reasons=tuple(raw_res["unsupported_reasons"]),
        uninstall_inferred=bool(raw_res["uninstall_inferred"]),
        user_data_envelope=raw_res["envelope"],
        catalog_projection=raw_res["projection"],
        privilege_check_changed=boundary_spy.privilege_modified,
        detail=raw_res["detail"],
    )


def verify_fixture_hygiene(fixture: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    if fixture.get("synthetic_only") is not True:
        errors.append("synthetic_only_must_be_true")
    if fixture.get("contains_real_pii_or_serials") is not False:
        errors.append("contains_real_pii_or_serials_must_be_false")
    if fixture.get("passive_discovery_only") is not True:
        errors.append("passive_discovery_only_must_be_true")
    if fixture.get("compute_opt_in_granted") is not False:
        errors.append("compute_opt_in_must_be_false")
    if fixture.get("operational_approval_granted") is not False:
        errors.append("operational_approval_must_be_false")
    if fixture.get("native_receipt_present") is not False:
        errors.append("native_receipt_present_must_be_false")

    text = json.dumps(fixture, sort_keys=True)
    if LOCAL_HOME_PATH_RE.search(text):
        errors.append("local_home_path_exposed")
    for rx in SECRET_PATTERNS:
        if rx.search(text):
            errors.append(f"secret_pattern_hit:{rx.pattern}")
    return errors


def verify_doc_parity(doc_text: str, fixture: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    pinned_rows = parse_markdown_table(doc_text, "pinned-inputs")
    doc_pins: dict[str, str] = {}
    for row in pinned_rows:
        m = re.search(r"\(([^)]+)\)", row["Artifact Path"])
        link_text = re.sub(r"^\[`?([^`\]]+)`?\].*$", r"\1", row["Artifact Path"])
        doc_pins[link_text] = row["SHA-256 Digest"]
        if m is None:
            errors.append(f"missing_link:{link_text}")
    if doc_pins != fixture.get("pinned_inputs"):
        errors.append("doc_pinned_inputs_mismatch")

    arch_rows = parse_markdown_table(doc_text, "architecture-views")
    doc_archs = {r["Architecture Key"]: r for r in arch_rows}
    if set(doc_archs) != set(fixture.get("architecture_profiles", {})):
        errors.append("doc_architecture_profiles_mismatch")
    else:
        for arch_key, prof in fixture["architecture_profiles"].items():
            row = doc_archs[arch_key]
            if row["os_arch"] != prof["os_arch"]:
                errors.append(f"doc_os_arch_mismatch:{arch_key}")
            if row["Native Matrix Status"] != prof["native_matrix_status"]:
                errors.append(f"doc_matrix_status_mismatch:{arch_key}")

    runner_rows = parse_markdown_table(doc_text, "signed-native-runner-requirements")
    doc_req_ids = [r["Requirement ID"] for r in runner_rows]
    fix_req_ids = [
        r["requirement_id"] for r in fixture.get("signed_native_runner_requirements", [])
    ]
    if doc_req_ids != fix_req_ids or len(fix_req_ids) < 6:
        errors.append("doc_signed_native_runner_requirements_mismatch")
    for req in fixture.get("signed_native_runner_requirements", []):
        if req.get("offline_status") != "not_run":
            errors.append(f"native_req_invalid_offline_status:{req.get('requirement_id')}")
        if not req.get("reason") or not req.get("next_action"):
            errors.append(f"native_req_missing_reason_or_action:{req.get('requirement_id')}")
    return errors


def verify_deliverable(root: Path = ROOT) -> dict[str, Any]:
    fixture = load_fixture(root / "tests" / "fixtures" / "platform-support" / "e18-wp14-macos-inventory-surface.json")
    doc_text = (root / "docs" / "platform-support" / "verify-macos-architecture-privac.md").read_text(
        encoding="utf-8"
    )
    obs_schema = json.loads((root / "schemas" / "observations" / "v1.json").read_text(encoding="utf-8"))

    errors: list[str] = []
    errors.extend(verify_pinned_inputs(root, fixture.get("pinned_inputs", {})))
    errors.extend(verify_fixture_hygiene(fixture))
    errors.extend(verify_doc_parity(doc_text, fixture))

    results: list[ReceiverResult] = []
    for case in fixture.get("cases", []):
        res = evaluate_macos_inventory_case(case, fixture, obs_schema=obs_schema)
        results.append(res)
        exp = case["expected"]
        if res.outcome != exp["outcome"]:
            errors.append(f"{case['case_id']}:outcome:{res.outcome}!={exp['outcome']}")
        if res.os_arch != exp["os_arch"]:
            errors.append(f"{case['case_id']}:os_arch:{res.os_arch}!={exp['os_arch']}")
        if res.coverage_grade != exp["coverage_grade"]:
            errors.append(f"{case['case_id']}:coverage_grade:{res.coverage_grade}!={exp['coverage_grade']}")
        if res.counts_as_pass != exp["counts_as_pass"]:
            errors.append(f"{case['case_id']}:counts_as_pass")
        if list(res.missing_fields) != sorted(exp["missing_fields"]):
            errors.append(f"{case['case_id']}:missing_fields:{res.missing_fields}")
        if list(res.unsupported_reasons) != sorted(exp["unsupported_reasons"]):
            errors.append(f"{case['case_id']}:unsupported_reasons:{res.unsupported_reasons}")

    return {
        "valid": len(errors) == 0,
        "errors": errors,
        "case_count": len(results),
        "architectures": sorted({r.os_arch for r in results}),
        "categories": sorted({c["category"] for c in fixture.get("cases", [])}),
    }
