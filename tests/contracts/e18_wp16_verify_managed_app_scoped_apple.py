"""Executable verifier for managed & app-scoped Apple mobile reporting.

Implements offline verification for:
  - UAD-E18-WP16 (#1337): iOS/iPadOS testing
  - UAD-E18-WP16-T01 (#1358): Verify managed and app-scoped Apple mobile reporting
  - UAD-E18-WP16-T01-ST01 (#1380): Test expected management/report timing

Python 3.12+ standard library only, 100% offline, synthetic fixtures only.
Reuses ``collectors/apple/mdm/apple_mdm.py``,
``collectors/apple/mdm/apple_mdm_policy.py``, and
``packages/uad_provenance/source_provenance.py`` without modifying them.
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

ROOT = Path(__file__).resolve().parents[2]
PACKAGES_DIR = ROOT / "packages"
if str(PACKAGES_DIR) not in sys.path:
    sys.path.insert(0, str(PACKAGES_DIR))

from uad_provenance.source_provenance import canonical, sha256  # noqa: E402


def _load_repo_module(name: str, relative_path: str) -> Any:
    """Load a repository module by path, registering sys.modules prior to exec."""
    existing = sys.modules.get(name)
    if existing is not None:
        return existing
    target = ROOT / relative_path
    spec = importlib.util.spec_from_file_location(name, target)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load module at {relative_path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def _load_apple_mdm_modules() -> tuple[Any, Any]:
    """Load apple_mdm_policy and apple_mdm without mutating collectors/apple/mdm."""
    mdm_dir = str(ROOT / "collectors" / "apple" / "mdm")
    if mdm_dir not in sys.path:
        sys.path.insert(0, mdm_dir)
    policy = _load_repo_module(
        "apple_mdm_policy", "collectors/apple/mdm/apple_mdm_policy.py"
    )
    mdm = _load_repo_module("apple_mdm", "collectors/apple/mdm/apple_mdm.py")
    return policy, mdm


apple_mdm_policy, apple_mdm = _load_apple_mdm_modules()

SUPPORTED_MOBILE_PLATFORMS = frozenset({"ios", "ipados"})
DEVICE_CLASS_BY_PLATFORM = {"ios": "iPhone", "ipados": "iPad"}
ALLOWED_EXECUTION_GRADES = frozenset(
    {"offline-synthetic", "offline-replay", "emulator", "approved-isolated-runner"}
)
FORBIDDEN_LIVE_GRADES = frozenset(
    {"live-device", "production-mdm", "unapproved-runner", "approved-native"}
)
ALLOWED_FIXTURE_TIERS = frozenset(
    {"F0-synthetic-offline", "F1-replay-golden", "F2-emulator-sandbox"}
)
UNSUPPORTED_MOBILE_COLLECTORS = frozenset(
    {"boinc", "foldingathome", "osquery", "fleet_daemon", "fah"}
)
REQUIRED_COVERAGE_LABELS = frozenset(
    {
        "consented_managed_supervised",
        "consented_managed_supervised_shared",
        "consented_managed_byod_user_enrollment",
        "denied_byod_unscoped_apps",
        "disabled_management_route",
        "denied_management_route",
        "deferred_management_route",
        "unmanaged_sandbox_limited",
        "app_scoped_simulator",
        "unknown_enrollment_unsupported",
    }
)
DEFAULT_MAX_REPORT_DELAY_SECONDS = 900
DEFAULT_MAX_EVIDENCE_AGE_SECONDS = 30 * 86400

_UUID_RE = re.compile(r"^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$")
_UTC_TS_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$")

UNMANAGED_LIMITATIONS = (
    "app_sandbox_isolation",
    "no_cross_app_enumeration",
    "no_fleet_wide_app_inventory",
    "attestation_is_not_inventory",
)


class AppleMobileContractError(ValueError):
    """Raised when fixture or contract validation fails."""


class UnsupportedExecutionGradeError(AppleMobileContractError):
    """Raised when a non-synthetic or unapproved execution grade is requested."""


class PassiveModeViolationError(AppleMobileContractError):
    """Raised when a workload execution or device-control mutation is attempted."""


@dataclass(frozen=True)
class UnsupportedInputRecord:
    """Explicitly recorded unsupported or rejected input."""

    input_id: str
    kind: str
    platform: str | None
    value: Any
    status: str
    reason: str
    zero_device_control_commands: bool = True
    passive_discovery_only: bool = True


@dataclass(frozen=True)
class AppleMobileSurfaceReport:
    """Normalized offline evaluation of one Apple mobile reporting surface."""

    case_id: str
    platform: str
    device_class: str
    route: str
    coverage_label: str
    status: str
    collection: str
    tenant_id: str
    device_id: str
    execution_grade: str
    fixture_tier: str
    platform_matrix_status: str
    fleet_app_inventory_claimed: bool
    fleet_app_inventory_state: str
    installed_applications_complete: bool
    cross_app_inventory_supported: bool
    uninstall_inferred: bool
    attestation: str
    partial_reasons: tuple[str, ...]
    redacted_fields: tuple[str, ...]
    user_data_fields: tuple[str, ...]
    installed_applications: tuple[Mapping[str, Any], ...] | None
    device_information: Mapping[str, Any]
    app_scoped_context: Mapping[str, Any] | None
    unmanaged_limitations: tuple[str, ...]
    catalog_projection: Mapping[str, Any]
    source_record_id: str
    raw_sha256: str
    zero_device_control_commands: bool = True
    passive_discovery_only: bool = True
    compute_opt_in_granted: bool = False


@dataclass(frozen=True)
class ManagedSnapshotRecord:
    """Immutable append-only managed snapshot retained in user_data."""

    sequence: int
    snapshot_id: str
    tenant_id: str
    device_id: str
    platform: str
    device_class: str
    command: str
    enrollment_mode: str
    observed_at: str
    ingested_at: str
    evaluated_at: str
    delay_seconds: int
    age_seconds: int
    timing_state: str
    is_stale: bool
    stale_reasons: tuple[str, ...]
    source_record_id: str
    raw_sha256: str
    collection: str
    status: str
    installed_applications: tuple[Mapping[str, Any], ...]
    device_information: Mapping[str, Any]
    catalog_projection: Mapping[str, Any]
    zero_device_control_commands: bool = True


def _parse_utc(value: Any, field_name: str) -> datetime:
    if not isinstance(value, str) or not _UTC_TS_RE.fullmatch(value):
        raise AppleMobileContractError(
            f"{field_name} must be an ISO-8601 UTC timestamp ending in Z"
        )
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise AppleMobileContractError(
            f"{field_name} is not a valid calendar timestamp"
        ) from exc
    return parsed.astimezone(timezone.utc)


def validate_execution_grade(
    execution_grade: str,
    *,
    runner_approval_id: str | None = None,
) -> str:
    """Allow synthetic, replay, simulator, or explicitly approved isolated runner."""
    if execution_grade in FORBIDDEN_LIVE_GRADES:
        raise UnsupportedExecutionGradeError(
            f"execution_grade {execution_grade!r} is forbidden in offline verification"
        )
    if execution_grade not in ALLOWED_EXECUTION_GRADES:
        raise UnsupportedExecutionGradeError(
            f"unapproved execution_grade {execution_grade!r}"
        )
    if execution_grade == "approved-isolated-runner":
        if not isinstance(runner_approval_id, str) or not runner_approval_id.strip():
            raise UnsupportedExecutionGradeError(
                "approved-isolated-runner requires a non-empty runner_approval_id"
            )
    return execution_grade


def classify_unsupported_input(
    input_id: str,
    kind: str,
    value: Any,
    *,
    platform: str | None = None,
) -> UnsupportedInputRecord:
    """Classify and explicitly record an unsupported input without silent fallback."""
    if kind == "platform":
        if isinstance(value, str) and value.lower() in SUPPORTED_MOBILE_PLATFORMS:
            raise AppleMobileContractError(f"{value!r} is a supported mobile platform")
        return UnsupportedInputRecord(
            input_id=input_id,
            kind=kind,
            platform=platform,
            value=value,
            status="unsupported",
            reason="unsupported_platform",
        )
    if kind == "collector":
        if isinstance(value, str) and value.lower() in UNSUPPORTED_MOBILE_COLLECTORS:
            return UnsupportedInputRecord(
                input_id=input_id,
                kind=kind,
                platform=platform,
                value=value,
                status="unsupported",
                reason="unsupported_on_mobile_platform",
            )
        return UnsupportedInputRecord(
            input_id=input_id,
            kind=kind,
            platform=platform,
            value=value,
            status="unsupported",
            reason="unsupported_collector",
        )
    if kind == "mdm_command":
        if apple_mdm_policy.classify_command(value) == "refused":
            return UnsupportedInputRecord(
                input_id=input_id,
                kind=kind,
                platform=platform,
                value=value,
                status="unsupported",
                reason=apple_mdm.REASON_DEVICE_CONTROL,
            )
        raise AppleMobileContractError(f"command {value!r} is an allowed inventory command")
    if kind == "execution_grade":
        return UnsupportedInputRecord(
            input_id=input_id,
            kind=kind,
            platform=platform,
            value=value,
            status="unsupported",
            reason="unapproved_execution_grade",
        )
    return UnsupportedInputRecord(
        input_id=input_id,
        kind=kind,
        platform=platform,
        value=value,
        status="unsupported",
        reason="unsupported_input",
    )


def _assert_passive_request(command: str | None) -> None:
    if command in {
        "compute_start",
        "project_attach",
        "run_benchmarks",
        "fold",
        "pause",
        "EraseDevice",
        "DeviceLock",
        "InstallProfile",
        "RemoveProfile",
        "RestartDevice",
        "ClearPasscode",
    }:
        raise PassiveModeViolationError(
            f"active or device-control command {command!r} is forbidden"
        )


def _catalog_projection_with_null_links(
    *,
    device_information: Mapping[str, Any] | None = None,
    installed_applications: tuple[Mapping[str, Any], ...] = (),
) -> dict[str, Any]:
    hardware = {
        key: device_information[key]
        for key in ("ModelName", "Model", "ModelNumber", "ProductName", "IsAppleSilicon")
        if device_information and key in device_information
    }
    operating_system = {
        key: device_information[key]
        for key in ("OSVersion", "BuildVersion")
        if device_information and key in device_information
    }
    applications = [
        {
            key: app[key]
            for key in ("Identifier", "Name", "Version", "ShortVersion", "Source")
            if key in app
        }
        for app in installed_applications
    ]
    return {
        "hardware_catalog": hardware,
        "software_catalog": {
            "operating_system": operating_system,
            "applications": applications,
        },
        "catalog_id": None,
        "match_confidence": None,
    }


def _evaluate_mdm_case(
    case: Mapping[str, Any],
    *,
    execution_grade: str,
    runner_approval_id: str | None = None,
) -> AppleMobileSurfaceReport:
    platform = str(case["platform"]).lower()
    device_class = str(case["device_class"])
    tenant_id = str(case["tenant_id"])
    device_id = str(case["device_id"])
    scope_raw = case["scope"]
    pagination_raw = scope_raw.get("pagination")
    pagination = (
        apple_mdm.Pagination(**pagination_raw)
        if isinstance(pagination_raw, Mapping)
        else None
    )
    query_scope = apple_mdm.QueryScope(
        tenant_id=tenant_id,
        device_id=device_id,
        enrollment_mode=scope_raw["enrollment_mode"],
        command=case["command"],
        queried_at=scope_raw["queried_at"],
        managed_apps_only=scope_raw.get("managed_apps_only"),
        pagination=pagination,
    )

    if not case.get("route_enabled", False) or case.get("consent_state") != "active":
        digest = sha256(
            canonical({"case_id": case["case_id"], "route": "disabled", "scope": scope_raw})
        )
        return AppleMobileSurfaceReport(
            case_id=case["case_id"],
            platform=platform,
            device_class=device_class,
            route=str(case["route"]),
            coverage_label="disabled_management_route",
            status="unavailable",
            collection="user_data",
            tenant_id=tenant_id,
            device_id=device_id,
            execution_grade=execution_grade,
            fixture_tier=str(case["fixture_tier"]),
            platform_matrix_status="not-yet-verified",
            fleet_app_inventory_claimed=False,
            fleet_app_inventory_state="unknown",
            installed_applications_complete=False,
            cross_app_inventory_supported=False,
            uninstall_inferred=False,
            attestation="not_inventory",
            partial_reasons=("management_route_disabled", "absent_managed_data_yields_unknown"),
            redacted_fields=(),
            user_data_fields=("query_scope.device_id", "query_scope.tenant_id"),
            installed_applications=None,
            device_information={},
            app_scoped_context=None,
            unmanaged_limitations=("absent_managed_data_yields_unknown",),
            catalog_projection=_catalog_projection_with_null_links(),
            source_record_id=f"apple-mobile:disabled:{digest[7:23]}",
            raw_sha256=digest,
        )

    parsed = apple_mdm.parse_inventory_response(case["mdm_response"], query_scope)
    projection = apple_mdm.catalog_projection(parsed)
    projection["catalog_id"] = None
    projection["match_confidence"] = None

    enrollment = query_scope.enrollment_mode
    command = query_scope.command
    status = parsed.status
    apps = parsed.installed_applications

    if enrollment == apple_mdm_policy.UNKNOWN_ENROLLMENT:
        coverage_label = "unknown_enrollment_unsupported"
        fleet_claimed = False
        fleet_state = "unknown"
        apps_complete = False
        cross_app = False
        app_payload = None
    elif status == apple_mdm.STATUS_DENIED:
        if apple_mdm.REASON_MANAGED_APPS_ONLY in parsed.partial_reasons:
            coverage_label = "denied_byod_unscoped_apps"
        else:
            coverage_label = "denied_management_route"
        fleet_claimed = False
        fleet_state = "unknown"
        apps_complete = False
        cross_app = False
        app_payload = None
    elif status == apple_mdm.STATUS_DEFERRED:
        coverage_label = "deferred_management_route"
        fleet_claimed = False
        fleet_state = "unknown"
        apps_complete = False
        cross_app = False
        app_payload = None
    elif enrollment == apple_mdm_policy.BYOD_USER_ENROLLMENT:
        coverage_label = "consented_managed_byod_user_enrollment"
        fleet_claimed = False
        fleet_state = "managed_apps_only" if command == "InstalledApplicationList" else "unknown"
        apps_complete = False
        cross_app = False
        app_payload = apps
    elif parsed.device_information.get("IsMultiUser") is True:
        coverage_label = "consented_managed_supervised_shared"
        fleet_claimed = False
        fleet_state = "unknown"
        apps_complete = False
        cross_app = True
        app_payload = None
    elif command == "InstalledApplicationList" and status == apple_mdm.STATUS_COMPLETE:
        coverage_label = "consented_managed_supervised"
        fleet_claimed = True
        fleet_state = "observed" if apps else "observed_empty_managed"
        apps_complete = True
        cross_app = True
        app_payload = apps
    else:
        coverage_label = "consented_managed_supervised"
        fleet_claimed = False
        fleet_state = "unknown"
        apps_complete = False
        cross_app = True
        app_payload = None

    raw_digest = sha256(canonical(case["mdm_response"]))
    return AppleMobileSurfaceReport(
        case_id=case["case_id"],
        platform=platform,
        device_class=device_class,
        route=str(case["route"]),
        coverage_label=coverage_label,
        status=status,
        collection="user_data",
        tenant_id=tenant_id,
        device_id=device_id,
        execution_grade=validate_execution_grade(
            execution_grade, runner_approval_id=runner_approval_id
        ),
        fixture_tier=str(case["fixture_tier"]),
        platform_matrix_status="not-yet-verified",
        fleet_app_inventory_claimed=fleet_claimed,
        fleet_app_inventory_state=fleet_state,
        installed_applications_complete=apps_complete,
        cross_app_inventory_supported=cross_app,
        uninstall_inferred=False,
        attestation="not_inventory",
        partial_reasons=parsed.partial_reasons,
        redacted_fields=parsed.redacted_fields,
        user_data_fields=parsed.user_data_fields,
        installed_applications=app_payload,
        device_information=parsed.device_information,
        app_scoped_context=None,
        unmanaged_limitations=(),
        catalog_projection=projection,
        source_record_id=parsed.source_record_id,
        raw_sha256=raw_digest,
    )


def _evaluate_app_context_case(
    case: Mapping[str, Any],
    *,
    execution_grade: str,
    runner_approval_id: str | None = None,
) -> AppleMobileSurfaceReport:
    platform = str(case["platform"]).lower()
    device_class = str(case["device_class"])
    tenant_id = str(case["tenant_id"])
    device_id = str(case["device_id"])
    ctx = case["app_context_fixture"]
    if not isinstance(ctx, Mapping):
        raise AppleMobileContractError("app_context_fixture must be an object")
    if ctx.get("managed_enrollment") is not False:
        raise AppleMobileContractError(
            "app-scoped public context fixture must have managed_enrollment=false"
        )

    is_simulator = bool(ctx.get("is_simulator", False))
    coverage_label = (
        "app_scoped_simulator" if is_simulator else "unmanaged_sandbox_limited"
    )
    reasons = ["app_scoped_simulator_only"] if is_simulator else []
    reasons.extend(["unmanaged_app_sandbox_only", "absent_managed_data_yields_unknown"])

    self_app = {
        "Identifier": ctx["bundle_identifier"],
        "Name": ctx["app_name"],
        "Version": ctx["app_version"],
        "ShortVersion": ctx["short_version"],
        "Source": "PublicAppContext",
    }
    public_context = {
        "bundle_identifier": ctx["bundle_identifier"],
        "app_version": ctx["app_version"],
        "os_name": ctx["os_name"],
        "os_version": ctx["os_version"],
        "device_model_family": ctx["device_model_family"],
        "is_simulator": is_simulator,
        "simulator_runtime": ctx.get("simulator_runtime"),
        "public_store_region": ctx.get("public_store_region"),
        "scope_boundary": "app_container_only",
        "observed_self_app_only": True,
        "device_check_token_present": bool(ctx.get("device_check_token_present")),
        "app_attest_present": bool(ctx.get("app_attest_present")),
        "attestation_disposition": "not_inventory",
    }
    device_info_product = {
        "Model": ctx["device_model_family"],
        "OSVersion": ctx["os_version"],
    }
    projection = _catalog_projection_with_null_links(
        device_information=device_info_product,
        installed_applications=(self_app,),
    )
    raw_digest = sha256(canonical(ctx))
    return AppleMobileSurfaceReport(
        case_id=case["case_id"],
        platform=platform,
        device_class=device_class,
        route=str(case["route"]),
        coverage_label=coverage_label,
        status="partial",
        collection="user_data",
        tenant_id=tenant_id,
        device_id=device_id,
        execution_grade=validate_execution_grade(
            execution_grade, runner_approval_id=runner_approval_id
        ),
        fixture_tier=str(case["fixture_tier"]),
        platform_matrix_status="not-yet-verified",
        fleet_app_inventory_claimed=False,
        fleet_app_inventory_state="unknown",
        installed_applications_complete=False,
        cross_app_inventory_supported=False,
        uninstall_inferred=False,
        attestation="not_inventory",
        partial_reasons=tuple(reasons),
        redacted_fields=(),
        user_data_fields=("query_scope.device_id", "query_scope.tenant_id"),
        installed_applications=None,
        device_information={},
        app_scoped_context=public_context,
        unmanaged_limitations=UNMANAGED_LIMITATIONS,
        catalog_projection=projection,
        source_record_id=f"apple-mobile:app-context:{raw_digest[7:23]}",
        raw_sha256=raw_digest,
    )


def evaluate_surface_case(
    case: Mapping[str, Any],
    *,
    execution_grade: str | None = None,
    runner_approval_id: str | None = None,
) -> AppleMobileSurfaceReport:
    """Evaluate one Apple mobile surface case with strict unmanaged/managed separation."""
    platform = str(case.get("platform", "")).lower()
    if platform not in SUPPORTED_MOBILE_PLATFORMS:
        raise AppleMobileContractError(f"unsupported platform {platform!r}")
    grade = execution_grade or str(case["execution_grade"])
    validate_execution_grade(grade, runner_approval_id=runner_approval_id)
    _assert_passive_request(case.get("command"))

    route = str(case["route"])
    if route in {"apple_mdm", "disabled_management_route"}:
        return _evaluate_mdm_case(
            case, execution_grade=grade, runner_approval_id=runner_approval_id
        )
    if route in {"unmanaged_app_sandbox", "app_scoped_simulator"}:
        return _evaluate_app_context_case(
            case, execution_grade=grade, runner_approval_id=runner_approval_id
        )
    raise AppleMobileContractError(f"unsupported route {route!r}")


class AppleMobileSnapshotLedger:
    """Append-only managed snapshot ledger enforcing report/ingest timing semantics."""

    def __init__(
        self,
        *,
        max_report_delay_seconds: int = DEFAULT_MAX_REPORT_DELAY_SECONDS,
        max_evidence_age_seconds: int = DEFAULT_MAX_EVIDENCE_AGE_SECONDS,
        execution_grade: str = "offline-synthetic",
        runner_approval_id: str | None = None,
    ) -> None:
        validate_execution_grade(
            execution_grade, runner_approval_id=runner_approval_id
        )
        if max_report_delay_seconds < 0 or max_evidence_age_seconds < 0:
            raise AppleMobileContractError("timing thresholds must be non-negative")
        self.max_report_delay_seconds = max_report_delay_seconds
        self.max_evidence_age_seconds = max_evidence_age_seconds
        self.execution_grade = execution_grade
        self._snapshots: list[ManagedSnapshotRecord] = []
        self._by_id: dict[str, ManagedSnapshotRecord] = {}
        self.unsupported_inputs: list[UnsupportedInputRecord] = []

    def record_unsupported(
        self,
        input_id: str,
        kind: str,
        value: Any,
        *,
        platform: str | None = None,
    ) -> UnsupportedInputRecord:
        record = classify_unsupported_input(
            input_id, kind, value, platform=platform
        )
        self.unsupported_inputs.append(record)
        return record

    def _compute_staleness(
        self,
        *,
        tenant_id: str,
        device_id: str,
        command: str,
        observed_dt: datetime,
        ingested_dt: datetime,
        evaluated_dt: datetime,
        snapshot_id: str | None = None,
    ) -> tuple[int, int, str, bool, tuple[str, ...]]:
        delay_seconds = int((ingested_dt - observed_dt).total_seconds())
        age_seconds = int((evaluated_dt - observed_dt).total_seconds())
        reasons: list[str] = []
        if delay_seconds > self.max_report_delay_seconds:
            reasons.append("delayed_management_report")
        if age_seconds > self.max_evidence_age_seconds:
            reasons.append("observed_age_exceeded")

        # Check if any retained snapshot for the same (tenant, device, command)
        # has a strictly newer observed_at timestamp.
        for existing in self._snapshots:
            if (
                existing.snapshot_id != snapshot_id
                and existing.tenant_id == tenant_id
                and existing.device_id == device_id
                and existing.command == command
            ):
                existing_obs = _parse_utc(existing.observed_at, "existing.observed_at")
                if existing_obs > observed_dt:
                    reasons.append("superseded_by_newer_observation")
                    break

        is_stale = bool(reasons)
        timing_state = "stale" if is_stale else "fresh"
        return delay_seconds, age_seconds, timing_state, is_stale, tuple(reasons)

    def ingest_managed_snapshot(
        self,
        *,
        snapshot_id: str,
        tenant_id: str,
        device_id: str,
        platform: str,
        device_class: str,
        command: str,
        enrollment_mode: str,
        observed_at: str,
        ingested_at: str,
        evaluated_at: str,
        mdm_response: Mapping[str, Any],
    ) -> ManagedSnapshotRecord:
        """Parse and append an immutable managed snapshot without overwriting history."""
        if platform.lower() not in SUPPORTED_MOBILE_PLATFORMS:
            raise AppleMobileContractError(f"unsupported platform {platform!r}")
        if not _UUID_RE.fullmatch(tenant_id) or not _UUID_RE.fullmatch(device_id):
            raise AppleMobileContractError("tenant_id and device_id must be lowercase UUIDs")
        if not snapshot_id or not isinstance(snapshot_id, str):
            raise AppleMobileContractError("snapshot_id must be a non-empty string")

        observed_dt = _parse_utc(observed_at, "observed_at")
        ingested_dt = _parse_utc(ingested_at, "ingested_at")
        evaluated_dt = _parse_utc(evaluated_at, "evaluated_at")
        if ingested_dt < observed_dt:
            raise AppleMobileContractError(
                "negative_timestamp_skew: ingested_at cannot precede observed_at"
            )
        if evaluated_dt < ingested_dt:
            raise AppleMobileContractError(
                "negative_timestamp_skew: evaluated_at cannot precede ingested_at"
            )

        raw_digest = sha256(canonical(mdm_response))
        existing = self._by_id.get(snapshot_id)
        if existing is not None:
            if existing.raw_sha256 != raw_digest or existing.observed_at != observed_at:
                raise AppleMobileContractError(
                    f"append_only_violation: cannot overwrite snapshot {snapshot_id!r}"
                )
            return existing

        scope = apple_mdm.QueryScope(
            tenant_id=tenant_id,
            device_id=device_id,
            enrollment_mode=enrollment_mode,
            command=command,
            queried_at=observed_at,
        )
        parsed = apple_mdm.parse_inventory_response(mdm_response, scope)
        projection = apple_mdm.catalog_projection(parsed)
        projection["catalog_id"] = None
        projection["match_confidence"] = None

        delay_s, age_s, timing_state, is_stale, stale_reasons = self._compute_staleness(
            tenant_id=tenant_id,
            device_id=device_id,
            command=command,
            observed_dt=observed_dt,
            ingested_dt=ingested_dt,
            evaluated_dt=evaluated_dt,
            snapshot_id=snapshot_id,
        )

        record = ManagedSnapshotRecord(
            sequence=len(self._snapshots) + 1,
            snapshot_id=snapshot_id,
            tenant_id=tenant_id,
            device_id=device_id,
            platform=platform.lower(),
            device_class=device_class,
            command=command,
            enrollment_mode=enrollment_mode,
            observed_at=observed_at,
            ingested_at=ingested_at,
            evaluated_at=evaluated_at,
            delay_seconds=delay_s,
            age_seconds=age_s,
            timing_state=timing_state,
            is_stale=is_stale,
            stale_reasons=stale_reasons,
            source_record_id=parsed.source_record_id,
            raw_sha256=raw_digest,
            collection="user_data",
            status=parsed.status,
            installed_applications=parsed.installed_applications,
            device_information=parsed.device_information,
            catalog_projection=projection,
        )
        self._snapshots.append(record)
        self._by_id[snapshot_id] = record
        return record

    def snapshots_for_device(
        self, *, tenant_id: str, device_id: str
    ) -> tuple[ManagedSnapshotRecord, ...]:
        """Return retained snapshots in arrival order, strictly tenant-scoped."""
        return tuple(
            snap
            for snap in self._snapshots
            if snap.tenant_id == tenant_id and snap.device_id == device_id
        )

    def latest_snapshot(
        self, *, tenant_id: str, device_id: str, command: str
    ) -> ManagedSnapshotRecord | None:
        """Return the snapshot with the newest observed_at for a tenant/device/command."""
        candidates = [
            snap
            for snap in self._snapshots
            if snap.tenant_id == tenant_id
            and snap.device_id == device_id
            and snap.command == command
        ]
        if not candidates:
            return None
        return max(
            candidates,
            key=lambda s: (
                _parse_utc(s.observed_at, "observed_at"),
                _parse_utc(s.ingested_at, "ingested_at"),
            ),
        )

    def evaluate_snapshot_at(
        self, snapshot_id: str, *, evaluated_at: str
    ) -> ManagedSnapshotRecord:
        """Re-evaluate staleness of a retained snapshot at a new clock without mutating ledger."""
        snap = self._by_id[snapshot_id]
        observed_dt = _parse_utc(snap.observed_at, "observed_at")
        ingested_dt = _parse_utc(snap.ingested_at, "ingested_at")
        evaluated_dt = _parse_utc(evaluated_at, "evaluated_at")
        if evaluated_dt < ingested_dt:
            raise AppleMobileContractError(
                "negative_timestamp_skew: evaluated_at cannot precede ingested_at"
            )
        delay_s, age_s, timing_state, is_stale, stale_reasons = self._compute_staleness(
            tenant_id=snap.tenant_id,
            device_id=snap.device_id,
            command=snap.command,
            observed_dt=observed_dt,
            ingested_dt=ingested_dt,
            evaluated_dt=evaluated_dt,
            snapshot_id=snap.snapshot_id,
        )
        return ManagedSnapshotRecord(
            sequence=snap.sequence,
            snapshot_id=snap.snapshot_id,
            tenant_id=snap.tenant_id,
            device_id=snap.device_id,
            platform=snap.platform,
            device_class=snap.device_class,
            command=snap.command,
            enrollment_mode=snap.enrollment_mode,
            observed_at=snap.observed_at,
            ingested_at=snap.ingested_at,
            evaluated_at=evaluated_at,
            delay_seconds=delay_s,
            age_seconds=age_s,
            timing_state=timing_state,
            is_stale=is_stale,
            stale_reasons=stale_reasons,
            source_record_id=snap.source_record_id,
            raw_sha256=snap.raw_sha256,
            collection=snap.collection,
            status=snap.status,
            installed_applications=snap.installed_applications,
            device_information=snap.device_information,
            catalog_projection=snap.catalog_projection,
        )


def verify_fixture_hygiene(document: Any) -> list[str]:
    """Return a list of hygiene or contract violations in a fixture document."""
    errors: list[str] = []
    if not isinstance(document, Mapping):
        return ["fixture must be a JSON object"]
    if document.get("synthetic") is not True:
        errors.append("fixture.synthetic must be true")
    if document.get("contains_real_pii_or_serials") is not False:
        errors.append("fixture.contains_real_pii_or_serials must be false")
    if document.get("passive_discovery_only") is not True:
        errors.append("fixture.passive_discovery_only must be true")
    if document.get("compute_opt_in_granted") is not False:
        errors.append("fixture.compute_opt_in_granted must be false")
    if document.get("platform_matrix_status") != "not-yet-verified":
        errors.append("fixture.platform_matrix_status must stay not-yet-verified")

    cases = document.get("surface_cases")
    if not isinstance(cases, list) or not cases:
        errors.append("fixture.surface_cases must be a non-empty list")
        return errors

    seen_ids: set[str] = set()
    labels: set[str] = set()
    for idx, case in enumerate(cases):
        if not isinstance(case, Mapping):
            errors.append(f"surface_cases[{idx}] must be an object")
            continue
        cid = case.get("case_id")
        if not isinstance(cid, str) or not cid:
            errors.append(f"surface_cases[{idx}].case_id must be a non-empty string")
        elif cid in seen_ids:
            errors.append(f"duplicate case_id {cid!r}")
        else:
            seen_ids.add(cid)
        expected = case.get("expected")
        if not isinstance(expected, Mapping):
            errors.append(f"surface_cases[{idx}].expected must be an object")
            continue
        label = expected.get("coverage_label")
        if not isinstance(label, str) or not label:
            errors.append(f"surface_cases[{idx}].expected.coverage_label missing")
        else:
            labels.add(label)
        if case.get("fixture_tier") not in ALLOWED_FIXTURE_TIERS:
            errors.append(f"surface_cases[{idx}].fixture_tier must be F0/F1/F2")
    missing_labels = REQUIRED_COVERAGE_LABELS - labels
    if missing_labels:
        errors.append(f"missing required coverage labels: {sorted(missing_labels)}")
    return errors


def load_fixture(path: Path | str) -> dict[str, Any]:
    """Load and validate the synthetic Apple mobile inventory fixture."""
    document = json.loads(Path(path).read_text(encoding="utf-8"))
    errors = verify_fixture_hygiene(document)
    if errors:
        raise AppleMobileContractError("; ".join(errors))
    return document


def build_raw_digest(value: Any) -> str:
    """Compute canonical SHA-256 digest matching uad_provenance."""
    return "sha256:" + hashlib.sha256(canonical(value)).hexdigest()
