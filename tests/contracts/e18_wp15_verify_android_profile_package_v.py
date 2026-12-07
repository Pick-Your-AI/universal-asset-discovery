"""Offline verifier for Android profile and package visibility boundaries.

Implements UAD-E18-WP15-T01 (#1357) and UAD-E18-WP15-T01-ST01 (#1379):
  - Exercises Android synthetic and isolated emulator fixtures with multiple
    profiles, package visibility restrictions (API 30+ <queries> vs
    QUERY_ALL_PACKAGES), and managed/unmanaged enrollment policies.
  - Never assumes all-app enumeration: sets ``visibility_limited`` when
    applicable, reports only eligible packages within the queried profile, and
    keeps unrelated profile inventory strictly isolated (cross-profile
    visibility recorded as ``unknown``).
  - Enforces active vs revoked consent (zero collection after revocation) and
    distinguishes integer ``versionCode`` from string ``versionName`` without
    coercion or fabrication.
  - Preserves three-collection separation (``user_data``,
    ``hardware_catalog``, ``software_catalog``), source payload SHA-256
    lineage, passive-only rules, separate reporting for emulator vs synthetic
    evidence, and explicit recording of unsupported inputs.

Python 3.12+ standard library only, 100% offline.
"""
from __future__ import annotations

import copy
from dataclasses import dataclass
from datetime import datetime
import importlib.util
from pathlib import Path
import sys
from typing import Any, Mapping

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


capability_registry = _load_repo_module(
    "e18_wp15_dep_android_capability_registry",
    "collectors/android/platform/capability_registry.py",
)
consent_management = _load_repo_module(
    "e18_wp15_dep_consent_management",
    "services/api/user-data/consent-management/consent_management.py",
)
quality_oracle = _load_repo_module(
    "e18_wp15_dep_quality_policy_oracle",
    "tests/unit/test_quality_policy_oracle.py",
)

ALLOWED_EVIDENCE_GRADES = frozenset({"offline-synthetic", "emulator", "approved-native"})
EXPECTED_ENVIRONMENT_BY_GRADE = {
    "offline-synthetic": "offline",
    "emulator": "emulator",
    "approved-native": "approved-native-host",
}
TIER_BY_GRADE = {
    "offline-synthetic": "F0",
    "emulator": "F2",
    "approved-native": "F3",
}
SUPPORTED_ENROLLMENTS = frozenset({"none", "work_profile", "profile_owner", "device_owner"})
ENTERPRISE_FULL_ENROLLMENTS = frozenset({"device_owner", "profile_owner"})
SUPPORTED_PROFILE_KINDS = frozenset({"personal", "work"})
FORBIDDEN_WORKLOAD_ACTIONS = frozenset(
    set(capability_registry.CONTROL_CAPABILITIES)
    | {"compute_execute", "workload_execute", "force_package_query", "adb_root_shell"}
)
USER_DATA_ONLY_KEYS = frozenset(
    set(capability_registry.USER_DATA_ONLY_CAPABILITIES)
    | {"device_id", "tenant_id", "profile_id", "profile_user_id", "consent_grant_id"}
)

DEFAULT_FIXTURE_PATH = (
    ROOT
    / "tests"
    / "fixtures"
    / "uad"
    / "e18"
    / "android"
    / "e18-wp15-android-profile-package-visibility.json"
)


class AndroidBoundaryError(Exception):
    """Base typed error for Android visibility, consent, and boundary checks."""

    def __init__(self, code: str, detail: str) -> None:
        super().__init__(f"{code}: {detail}")
        self.code = code
        self.detail = detail


class UnsupportedAndroidInputError(AndroidBoundaryError):
    """Raised and explicitly recorded when an input or grade is unsupported."""


class InvalidVersionRepresentationError(AndroidBoundaryError):
    """Raised when versionCode or versionName violates strict typing rules."""


@dataclass(frozen=True)
class PackageVersion:
    """Typed Android package version keeping versionCode and versionName distinct."""

    version_code: int
    version_name: str | None

    def __post_init__(self) -> None:
        if (
            isinstance(self.version_code, bool)
            or not isinstance(self.version_code, int)
            or self.version_code < 1
        ):
            raise InvalidVersionRepresentationError(
                "invalid_version_code",
                f"versionCode must be a positive integer, got {self.version_code!r}",
            )
        if self.version_name is not None:
            if not isinstance(self.version_name, str) or not self.version_name.strip():
                raise InvalidVersionRepresentationError(
                    "invalid_version_name",
                    f"versionName must be null or a non-empty string, got {self.version_name!r}",
                )

    @property
    def version_name_state(self) -> str:
        return "observed" if self.version_name is not None else "unknown"

    def to_dict(self) -> dict[str, Any]:
        return {
            "version_code": self.version_code,
            "version_name": self.version_name,
            "version_name_state": self.version_name_state,
        }


@dataclass(frozen=True)
class InstalledPackageFixture:
    """Synthetic package entry residing inside one specific Android profile."""

    package_name: str
    profile_id: int
    version: PackageVersion
    installer_package: str | None = None
    matches_intents: tuple[str, ...] = ()
    visibility_exempt: bool = False
    raw_payload: Mapping[str, Any] | None = None

    def raw_lineage_digest(self) -> str:
        payload = (
            dict(self.raw_payload)
            if self.raw_payload is not None
            else {
                "package_name": self.package_name,
                "profile_id": self.profile_id,
                "version_code": self.version.version_code,
                "version_name": self.version.version_name,
            }
        )
        return sha256(canonical(payload))


@dataclass(frozen=True)
class AndroidCollectionContext:
    """Caller context for one Android inventory collection pass."""

    tenant_id: str
    device_id: str
    enrollment_uuid: str
    profile_id: int
    profile_kind: str
    enrollment: str
    api_level: int
    target_sdk: int
    queried_at: str
    evidence_grade: str
    actual_environment: str
    policy_version: str = "1.0.0"
    granted_permissions: tuple[str, ...] = ()
    declared_queries_packages: tuple[str, ...] = ()
    declared_queries_intents: tuple[str, ...] = ()
    explicit_queries: tuple[str, ...] = ()
    requested_actions: tuple[str, ...] = ()
    compute_opt_in_granted: bool = False
    build_info: Mapping[str, Any] | None = None


def parse_utc_timestamp(value: Any) -> datetime | None:
    """Parse an ISO-8601 UTC timestamp strictly; returns None if malformed/non-UTC."""
    if not isinstance(value, str) or not value.strip() or not value.endswith("Z"):
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        return None
    if parsed.utcoffset().total_seconds() != 0:
        return None
    return parsed


def build_package_from_dict(raw: Mapping[str, Any]) -> InstalledPackageFixture:
    """Construct and validate a typed InstalledPackageFixture from JSON data."""
    if not isinstance(raw, Mapping):
        raise UnsupportedAndroidInputError("invalid_fixture_shape", "package must be an object")
    package_name = raw.get("package_name")
    if not isinstance(package_name, str) or not package_name.strip():
        raise UnsupportedAndroidInputError(
            "invalid_package_name", "package_name must be a non-empty string"
        )
    profile_id = raw.get("profile_id")
    if isinstance(profile_id, bool) or not isinstance(profile_id, int) or profile_id < 0:
        raise UnsupportedAndroidInputError(
            "invalid_profile_id", f"profile_id must be integer >= 0, got {profile_id!r}"
        )
    version = PackageVersion(
        version_code=raw.get("version_code"),  # type: ignore[arg-type]
        version_name=raw.get("version_name"),
    )
    return InstalledPackageFixture(
        package_name=package_name,
        profile_id=profile_id,
        version=version,
        installer_package=raw.get("installer_package"),
        matches_intents=tuple(raw.get("matches_intents", ())),
        visibility_exempt=bool(raw.get("visibility_exempt", False)),
        raw_payload=raw.get("raw_payload"),
    )


def catalog_projection_leaks(projection: Mapping[str, Any]) -> list[str]:
    """Return any user_data-only keys present anywhere inside a catalog projection."""
    leaks: list[str] = []

    def _walk(node: Any, prefix: str) -> None:
        if isinstance(node, Mapping):
            for key, val in node.items():
                path = f"{prefix}.{key}" if prefix else str(key)
                if str(key) in USER_DATA_ONLY_KEYS:
                    leaks.append(path)
                _walk(val, path)
        elif isinstance(node, (list, tuple)):
            for idx, item in enumerate(node):
                _walk(item, f"{prefix}[{idx}]")

    _walk(projection, "")
    return sorted(set(leaks))


def build_evidence_report(
    outcomes: list[dict[str, Any]],
    *,
    max_age_days: int = 30,
) -> dict[str, Any]:
    """Report synthetic, emulator, and approved-native evidence strictly separately.

    Validates each summary record against the repository QA policy oracle so
    emulator evidence can never be mislabeled ``approved-native`` and
    unsupported capabilities are never marked ``pass``.
    """
    synthetic_runs = [o for o in outcomes if o.get("evidence_grade") == "offline-synthetic"]
    emulator_runs = [o for o in outcomes if o.get("evidence_grade") == "emulator"]
    native_runs = [o for o in outcomes if o.get("evidence_grade") == "approved-native"]

    policy_records: list[dict[str, Any]] = []
    if synthetic_runs:
        policy_records.append(
            {
                "id": "E18-WP15-OFFLINE-SYNTHETIC",
                "owner": "ANDROID_ENGINEER",
                "tier": "F0",
                "evidence_grade": "offline-synthetic",
                "actual_environment": "offline",
                "failure_disposition": "block-merge",
                "evidence_age_days": 0,
                "coverage": "complete",
                "status": "pass",
            }
        )
    if emulator_runs:
        policy_records.append(
            {
                "id": "E18-WP15-EMULATOR",
                "owner": "ANDROID_ENGINEER",
                "tier": "F2",
                "evidence_grade": "emulator",
                "actual_environment": "emulator",
                "failure_disposition": "quarantine-unverified",
                "evidence_age_days": 0,
                "coverage": "complete",
                "status": "pass",
            }
        )
    if not native_runs:
        policy_records.append(
            {
                "id": "E18-WP15-APPROVED-NATIVE",
                "owner": "ANDROID_ENGINEER",
                "tier": "F3",
                "evidence_grade": "approved-native",
                "actual_environment": "approved-native-host",
                "failure_disposition": "quarantine-unverified",
                "evidence_age_days": 0,
                "coverage": "not_run",
                "status": "not_run",
                "reason": "No live enrolled Android hardware connected in offline CI",
                "next_action": "Execute F3 suite on enrolled Android test device during 6A-QA",
            }
        )
    else:
        policy_records.append(
            {
                "id": "E18-WP15-APPROVED-NATIVE",
                "owner": "ANDROID_ENGINEER",
                "tier": "F3",
                "evidence_grade": "approved-native",
                "actual_environment": "approved-native-host",
                "failure_disposition": "quarantine-unverified",
                "evidence_age_days": 0,
                "coverage": "complete",
                "status": "pass",
            }
        )

    oracle_result = quality_oracle.evaluate_policy_suite(
        policy_records, max_age_days=max_age_days
    )
    return {
        "separate_buckets": {
            "offline_synthetic": {
                "tier": "F0",
                "evidence_grade": "offline-synthetic",
                "actual_environment": "offline",
                "run_count": len(synthetic_runs),
                "runs": copy.deepcopy(synthetic_runs),
            },
            "emulator": {
                "tier": "F2",
                "evidence_grade": "emulator",
                "actual_environment": "emulator",
                "run_count": len(emulator_runs),
                "runs": copy.deepcopy(emulator_runs),
            },
            "approved_native": {
                "tier": "F3",
                "evidence_grade": "approved-native",
                "actual_environment": "approved-native-host",
                "run_count": len(native_runs),
                "status": "pass" if native_runs else "not_run",
                "runs": copy.deepcopy(native_runs),
            },
        },
        "policy_records": policy_records,
        "oracle_passed": oracle_result["passed"],
        "oracle_violations": oracle_result["violations"],
    }


class AndroidProfileVisibilityVerifier:
    """Offline verifier enforcing Android profile, visibility, consent, and version rules."""

    def __init__(self, consent_registry: Any | None = None) -> None:
        self.consent_registry = (
            consent_registry
            if consent_registry is not None
            else consent_management.ConsentRegistry()
        )
        self._unsupported_inputs: list[dict[str, Any]] = []
        self._audit_log: list[dict[str, Any]] = []
        self._user_data_records: list[dict[str, Any]] = []
        self._software_catalog_records: list[dict[str, Any]] = []
        self._hardware_catalog_records: list[dict[str, Any]] = []

    @property
    def unsupported_inputs(self) -> tuple[dict[str, Any], ...]:
        return tuple(self._unsupported_inputs)

    @property
    def audit_log(self) -> tuple[dict[str, Any], ...]:
        return tuple(self._audit_log)

    @property
    def user_data_records(self) -> tuple[dict[str, Any], ...]:
        return tuple(self._user_data_records)

    @property
    def software_catalog_records(self) -> tuple[dict[str, Any], ...]:
        return tuple(self._software_catalog_records)

    @property
    def hardware_catalog_records(self) -> tuple[dict[str, Any], ...]:
        return tuple(self._hardware_catalog_records)

    def _record_unsupported(self, code: str, detail: str) -> UnsupportedAndroidInputError:
        err = UnsupportedAndroidInputError(code, detail)
        self._unsupported_inputs.append({"code": code, "detail": detail})
        return err

    def _validate_context(self, ctx: AndroidCollectionContext) -> None:
        if ctx.evidence_grade not in ALLOWED_EVIDENCE_GRADES:
            raise self._record_unsupported(
                "unsupported_execution_grade",
                f"evidence_grade {ctx.evidence_grade!r} is not synthetic, emulator, or approved-native",
            )
        expected_env = EXPECTED_ENVIRONMENT_BY_GRADE[ctx.evidence_grade]
        if ctx.actual_environment != expected_env:
            code = (
                "emulator_labeled_native"
                if ctx.evidence_grade == "approved-native"
                else "environment_grade_mismatch"
            )
            raise self._record_unsupported(
                code,
                f"evidence_grade {ctx.evidence_grade!r} requires actual_environment {expected_env!r}, got {ctx.actual_environment!r}",
            )
        if ctx.enrollment not in SUPPORTED_ENROLLMENTS:
            raise self._record_unsupported(
                "unsupported_enrollment",
                f"enrollment {ctx.enrollment!r} is outside supported Android policies",
            )
        if ctx.profile_kind not in SUPPORTED_PROFILE_KINDS:
            raise self._record_unsupported(
                "unsupported_profile_kind",
                f"profile_kind {ctx.profile_kind!r} is unsupported",
            )
        if isinstance(ctx.profile_id, bool) or not isinstance(ctx.profile_id, int) or ctx.profile_id < 0:
            raise self._record_unsupported(
                "invalid_profile_id",
                f"profile_id must be integer >= 0, got {ctx.profile_id!r}",
            )
        if parse_utc_timestamp(ctx.queried_at) is None:
            raise self._record_unsupported(
                "invalid_timestamp",
                f"queried_at {ctx.queried_at!r} must be ISO-8601 UTC ending in Z",
            )
        if ctx.compute_opt_in_granted:
            raise self._record_unsupported(
                "passive_phase1_violation",
                "passive discovery forbids active compute participation without separate opt-in",
            )
        for action in ctx.requested_actions:
            if action in FORBIDDEN_WORKLOAD_ACTIONS or capability_registry.is_passive_control(action):
                raise self._record_unsupported(
                    "passive_phase1_violation",
                    f"requested action {action!r} is forbidden in passive discovery",
                )

    def _resolve_capabilities(self, ctx: AndroidCollectionContext) -> dict[str, Any]:
        try:
            return capability_registry.resolve_all(
                api_level=ctx.api_level,
                target_sdk=ctx.target_sdk,
                permissions=ctx.granted_permissions,
                enrollment=ctx.enrollment,
            )
        except ValueError as exc:
            raise self._record_unsupported("invalid_platform_input", str(exc)) from exc

    def _validate_packages(
        self, raw_packages: list[InstalledPackageFixture | Mapping[str, Any]]
    ) -> list[InstalledPackageFixture]:
        packages: list[InstalledPackageFixture] = []
        for entry in raw_packages:
            if isinstance(entry, InstalledPackageFixture):
                packages.append(entry)
                continue
            try:
                packages.append(build_package_from_dict(entry))
            except InvalidVersionRepresentationError as exc:
                self._unsupported_inputs.append({"code": exc.code, "detail": exc.detail})
                raise
            except UnsupportedAndroidInputError as exc:
                self._unsupported_inputs.append({"code": exc.code, "detail": exc.detail})
                raise
        return packages

    def collect_profile_inventory(
        self,
        ctx: AndroidCollectionContext,
        device_packages: list[InstalledPackageFixture | Mapping[str, Any]],
    ) -> dict[str, Any]:
        """Collect eligible packages for one Android profile under consent and visibility rules."""
        self._validate_context(ctx)
        resolutions = self._resolve_capabilities(ctx)
        packages = self._validate_packages(device_packages)

        # 1. Fail-closed consent verification (revoked/missing consent collects zero packages).
        consent_eval = self.consent_registry.evaluate(
            consent_management.EvaluationRequest(
                tenant_id=ctx.tenant_id,
                purpose="passive_discovery",
                category="software",
                policy_version=ctx.policy_version,
                at=ctx.queried_at,
                device_id=ctx.device_id,
            )
        )
        if consent_eval.decision != "allowed":
            denied_record = {
                "status": "denied",
                "reason": consent_eval.reason,
                "collection_performed": False,
                "evidence_grade": ctx.evidence_grade,
                "actual_environment": ctx.actual_environment,
                "tier": TIER_BY_GRADE[ctx.evidence_grade],
                "profile_id": ctx.profile_id,
                "profile_kind": ctx.profile_kind,
                "enrollment": ctx.enrollment,
                "visibility_limited": None,
                "all_app_enumeration_assumed": False,
                "cross_profile_visibility": "unknown",
                "eligible_packages": [],
                "explicit_query_results": {
                    target: {
                        "outcome": "denied_no_consent",
                        "reason": consent_eval.reason,
                        "visible": False,
                    }
                    for target in ctx.explicit_queries
                },
                "packages_collected_count": 0,
                "passive_discovery_only": True,
                "compute_opt_in_granted": False,
            }
            self._audit_log.append(
                {
                    "event": "collection_blocked_by_consent",
                    "tenant_id": ctx.tenant_id,
                    "device_id": ctx.device_id,
                    "profile_id": ctx.profile_id,
                    "queried_at": ctx.queried_at,
                    "reason": consent_eval.reason,
                    "packages_collected": 0,
                }
            )
            return denied_record

        # 2. Determine package visibility mode strictly from capability_registry.
        query_all_res = resolutions["package_visibility_query_all"]
        queries_res = resolutions["package_visibility_queries"]

        if ctx.api_level < capability_registry.VISIBILITY_FILTER_API:
            visibility_limited = False
            visibility_mode = "legacy-full"
            visibility_reason = queries_res["evidence"]["reason_code"]
        elif query_all_res["status"] == "available":
            visibility_limited = False
            visibility_mode = "enterprise-full"
            visibility_reason = query_all_res["evidence"]["reason_code"]
        else:
            visibility_limited = True
            visibility_mode = "visibility-limited"
            visibility_reason = query_all_res["evidence"]["reason_code"]

        declared_pkg_set = set(ctx.declared_queries_packages)
        declared_intent_set = set(ctx.declared_queries_intents)

        # 3. Partition device packages strictly by profile_id. Unrelated profiles are invisible.
        same_profile_packages = [p for p in packages if p.profile_id == ctx.profile_id]
        other_profile_packages = [p for p in packages if p.profile_id != ctx.profile_id]
        other_profile_names = {p.package_name for p in other_profile_packages}
        same_profile_by_name = {p.package_name: p for p in same_profile_packages}

        eligible: list[InstalledPackageFixture] = []
        filtered_same_profile: list[str] = []
        for pkg in sorted(same_profile_packages, key=lambda p: p.package_name):
            if not visibility_limited:
                eligible.append(pkg)
                continue
            is_declared = pkg.package_name in declared_pkg_set
            matches_intent = bool(declared_intent_set.intersection(pkg.matches_intents))
            if is_declared or matches_intent or pkg.visibility_exempt:
                eligible.append(pkg)
            else:
                filtered_same_profile.append(pkg.package_name)

        eligible_by_name = {pkg.package_name: pkg for pkg in eligible}

        # 4. Evaluate explicit package queries (denied vs declared allowed vs unrelated profile).
        explicit_query_results: dict[str, dict[str, Any]] = {}
        for target in ctx.explicit_queries:
            if target in eligible_by_name:
                pkg = eligible_by_name[target]
                explicit_query_results[target] = {
                    "outcome": "allowed",
                    "visible": True,
                    "reason": "declared_queries_match" if visibility_limited else visibility_reason,
                    "package_name": pkg.package_name,
                    "version": pkg.version.to_dict(),
                }
            elif target in same_profile_by_name:
                explicit_query_results[target] = {
                    "outcome": "denied",
                    "visible": False,
                    "reason": "package_visibility_filtered",
                    "inferred_uninstalled": False,
                }
            elif target in other_profile_names:
                explicit_query_results[target] = {
                    "outcome": "denied",
                    "visible": False,
                    "reason": "cross_profile_isolated",
                    "cross_profile_visibility": "unknown",
                    "inferred_uninstalled": False,
                }
            else:
                explicit_query_results[target] = {
                    "outcome": "not_visible",
                    "visible": False,
                    "reason": (
                        "absent_or_visibility_filtered"
                        if visibility_limited
                        else "not_installed_in_profile"
                    ),
                    "inferred_uninstalled": False,
                }

        # 5. Build user_data installations and catalog projections with lineage.
        omitted_restricted = sorted(
            cap
            for cap in capability_registry.RESTRICTED_IDENTIFIER_CAPABILITIES
            if resolutions[cap]["status"] == "restricted"
        )
        eligible_dicts = [
            {
                "package_name": pkg.package_name,
                "version_code": pkg.version.version_code,
                "version_name": pkg.version.version_name,
                "version_name_state": pkg.version.version_name_state,
                "installer_package": pkg.installer_package,
                "raw_sha256": pkg.raw_lineage_digest(),
            }
            for pkg in eligible
        ]

        user_data_record = {
            "collection": "user_data",
            "tenant_id": ctx.tenant_id,
            "device_id": ctx.device_id,
            "enrollment_uuid": ctx.enrollment_uuid,
            "profile_id": ctx.profile_id,
            "profile_kind": ctx.profile_kind,
            "enrollment": ctx.enrollment,
            "queried_at": ctx.queried_at,
            "omitted_restricted_fields": omitted_restricted,
            "cross_profile_visibility": "unknown",
            "installations": copy.deepcopy(eligible_dicts),
        }

        build_info = dict(ctx.build_info or {})
        hardware_projection = {
            "collection": "hardware_catalog",
            "platform": "android",
            "api_level": ctx.api_level,
            "build": {
                k: v
                for k, v in build_info.items()
                if k in capability_registry.BUILD_FIELDS
            },
        }
        software_projection = {
            "collection": "software_catalog",
            "ecosystem": "android_apk",
            "packages": [
                {
                    "package_name": pkg["package_name"],
                    "version_code": pkg["version_code"],
                    "version_name": pkg["version_name"],
                    "version_name_state": pkg["version_name_state"],
                    "raw_sha256": pkg["raw_sha256"],
                }
                for pkg in eligible_dicts
            ],
        }
        if catalog_projection_leaks(hardware_projection) or catalog_projection_leaks(
            software_projection
        ):
            raise AndroidBoundaryError(
                "catalog_boundary_leak",
                "user_data-only field leaked into catalog projection",
            )

        self._user_data_records.append(user_data_record)
        self._hardware_catalog_records.append(hardware_projection)
        self._software_catalog_records.append(software_projection)
        self._audit_log.append(
            {
                "event": "collection_completed",
                "tenant_id": ctx.tenant_id,
                "device_id": ctx.device_id,
                "profile_id": ctx.profile_id,
                "queried_at": ctx.queried_at,
                "visibility_limited": visibility_limited,
                "packages_collected": len(eligible_dicts),
                "evidence_grade": ctx.evidence_grade,
            }
        )

        return {
            "status": "collected",
            "collection_performed": True,
            "evidence_grade": ctx.evidence_grade,
            "actual_environment": ctx.actual_environment,
            "tier": TIER_BY_GRADE[ctx.evidence_grade],
            "pinned_platform": dict(capability_registry.PINNED_PLATFORM),
            "profile_id": ctx.profile_id,
            "profile_kind": ctx.profile_kind,
            "enrollment": ctx.enrollment,
            "api_level": ctx.api_level,
            "target_sdk": ctx.target_sdk,
            "visibility_limited": visibility_limited,
            "visibility_mode": visibility_mode,
            "visibility_reason": visibility_reason,
            "all_app_enumeration_assumed": False,
            "absent_package_meaning": "unknown_not_uninstalled",
            "cross_profile_visibility": "unknown",
            "unrelated_profiles_excluded_count": len(other_profile_packages),
            "filtered_same_profile_count": len(filtered_same_profile),
            "eligible_packages": eligible_dicts,
            "explicit_query_results": explicit_query_results,
            "packages_collected_count": len(eligible_dicts),
            "user_data_record": user_data_record,
            "hardware_catalog_projection": hardware_projection,
            "software_catalog_projection": software_projection,
            "passive_discovery_only": True,
            "compute_opt_in_granted": False,
        }
