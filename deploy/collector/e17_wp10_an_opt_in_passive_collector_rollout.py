#!/usr/bin/env python3
"""Opt-in passive collector rollout contract, verifier, and dry-run engine.

Implements UAD-E17-WP10-T01 (#1287), parent UAD-E17-WP10 (#1266), and
subtask UAD-E17-WP10-T01-ST01 (#1310).

Python 3.12+ standard library only, 100% offline, synthetic fixtures only.
"""
from __future__ import annotations

import argparse
from dataclasses import dataclass, field
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import sys
import tempfile
from typing import Any, Callable, Mapping

COLLECTOR_DEPLOY_DIR = Path(__file__).resolve().parent
REPO_ROOT = COLLECTOR_DEPLOY_DIR.parents[1]
DEFAULT_MANIFEST_PATH = COLLECTOR_DEPLOY_DIR / "manifest.yaml"

USER_DATA_SCHEMA = "user_data"
FORBIDDEN_CATALOG_SCHEMAS = frozenset({"hardware_catalog", "software_catalog"})

CAPABILITY_PASSIVE_DISCOVERY = "passive_discovery"
CAPABILITY_COMPUTE_PARTICIPATION = "compute_participation"

STATUS_ALLOWED = "allowed"
STATUS_TENANT_DISABLED = "tenant_disabled"
STATUS_CONSENT_UNAVAILABLE = "consent_unavailable"
STATUS_CONSENT_REVOKED = "consent_revoked"
STATUS_PAUSED = "paused"
STATUS_SOURCE_UNAVAILABLE = "source_unavailable"
STATUS_ADAPTER_GATED = "adapter_gated"
STATUS_SOURCE_NOT_PERMITTED_FOR_CANARY = "source_not_permitted_for_canary"
STATUS_PLATFORM_UNSUPPORTED = "platform_unsupported"
STATUS_PLATFORM_UNKNOWN = "platform_unknown"
STATUS_COMPUTE_OPT_IN_BLOCKED = "compute_opt_in_blocked"
STATUS_INVALID_COLLECTION_BOUNDARY = "invalid_collection_boundary"

EXPECTED_STATUS_KEYS = frozenset(
    {
        STATUS_ALLOWED,
        STATUS_TENANT_DISABLED,
        STATUS_CONSENT_UNAVAILABLE,
        STATUS_CONSENT_REVOKED,
        STATUS_PAUSED,
        STATUS_SOURCE_UNAVAILABLE,
        STATUS_ADAPTER_GATED,
        STATUS_SOURCE_NOT_PERMITTED_FOR_CANARY,
        STATUS_PLATFORM_UNSUPPORTED,
        STATUS_PLATFORM_UNKNOWN,
        STATUS_COMPUTE_OPT_IN_BLOCKED,
        STATUS_INVALID_COLLECTION_BOUNDARY,
    }
)

EXPECTED_WAVE_SOURCES: dict[int, frozenset[str]] = {
    1: frozenset({"boinc", "foldingathome"}),
    2: frozenset({"fleet", "osquery"}),
    3: frozenset({"apple-mdm", "android", "network"}),
}

REQUIRED_LINEAGE_FIELDS = (
    "source_id",
    "source_record_id",
    "device_id",
    "observed_at",
    "ingested_at",
    "collector_version",
    "schema_version",
    "raw_value",
    "normalized_value",
)


class ManifestValidationError(ValueError):
    """Raised when deploy/collector/manifest.yaml violates rollout policy."""


class RolloutBoundaryError(ValueError):
    """Raised when a collection or execution boundary invariant is violated."""


@dataclass
class ConsentState:
    """Per-(tenant, device, source) consent & prompt-suppression state in user_data."""

    state: str = "missing"  # missing | pending | active | paused | revoked | expired | stale
    capability: str = CAPABILITY_PASSIVE_DISCOVERY
    policy_version: str = "1.0.0"
    prompt_count: int = 0
    prompt_suppressed: bool = False
    updated_at: str = "2026-12-06T00:00:00Z"


@dataclass
class DeviceRegistration:
    """Synthetic device binding scoped strictly inside user_data."""

    tenant_id: str
    device_id: str
    platform_id: str
    canary_permitted_sources: frozenset[str] | None = None
    installed_versions: dict[str, str] = field(default_factory=dict)
    consent_by_source: dict[str, ConsentState] = field(default_factory=dict)


def load_manifest(path: Path | None = None) -> dict[str, Any]:
    """Load deploy/collector/manifest.yaml using JSON-compatible YAML 1.2."""
    target = path or DEFAULT_MANIFEST_PATH
    try:
        data = json.loads(target.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise ManifestValidationError(f"cannot load manifest {target}: {exc}") from exc
    if not isinstance(data, dict):
        raise ManifestValidationError(f"manifest root must be an object: {target}")
    return data


def validate_collection_target(
    collection: str,
    record: Mapping[str, Any] | None = None,
) -> None:
    """Enforce PostgreSQL three-collection separation (unit records in user_data only)."""
    if collection in FORBIDDEN_CATALOG_SCHEMAS or collection != USER_DATA_SCHEMA:
        raise RolloutBoundaryError(
            f"unit-specific collector rollout/consent records belong only in "
            f"{USER_DATA_SCHEMA!r}, not {collection!r}"
        )
    if record is not None and record.get("target_collection") not in (None, USER_DATA_SCHEMA):
        raise RolloutBoundaryError(
            f"record target_collection={record.get('target_collection')!r} violates "
            f"{USER_DATA_SCHEMA!r} isolation"
        )


def _validate_policy_section(policy: Mapping[str, Any], violations: list[str]) -> None:
    required_true = (
        "passive_discovery_only",
        "separate_compute_opt_in_required",
        "fail_closed_on_disabled_tenant",
        "fail_closed_on_missing_or_revoked_consent",
        "fail_closed_on_unavailable_source",
        "fail_closed_on_unknown_platform",
    )
    for key in required_true:
        if policy.get(key) is not True:
            violations.append(f"rollout_policy.{key} must be true")

    required_false = (
        "compute_participation_default",
        "automatic_rollout",
        "implicit_enablement_allowed",
        "repeated_prompts_allowed",
        "launch_jobs_on_lifecycle_actions",
        "subprocess_exec_allowed",
    )
    for key in required_false:
        if policy.get(key) is not False:
            violations.append(f"rollout_policy.{key} must be false")

    if policy.get("max_prompts_per_eligibility_cycle") != 1:
        violations.append("rollout_policy.max_prompts_per_eligibility_cycle must be 1")

    actions = policy.get("lifecycle_actions")
    if not isinstance(actions, dict):
        violations.append("rollout_policy.lifecycle_actions must be an object")
        return

    for action_name in ("install", "pause", "upgrade", "revoke"):
        action = actions.get(action_name)
        if not isinstance(action, dict):
            violations.append(f"rollout_policy.lifecycle_actions.{action_name} missing")
            continue
        for flag in ("launch_jobs", "subprocess_exec", "starts_compute"):
            if action.get(flag) is not False:
                violations.append(f"lifecycle_actions.{action_name}.{flag} must be false")

    install = actions.get("install", {})
    if install.get("default_enabled") is not False or install.get("requires_opt_in") is not True:
        violations.append("lifecycle_actions.install must default disabled and require opt-in")
    if install.get("reprompts_user") is not False:
        violations.append("lifecycle_actions.install.reprompts_user must be false")

    pause = actions.get("pause", {})
    if pause.get("suspends_reads") is not True or pause.get("reprompts_user") is not False:
        violations.append("lifecycle_actions.pause must suspend reads without reprompting")

    upgrade = actions.get("upgrade", {})
    if (
        upgrade.get("preserves_consent_state") is not True
        or upgrade.get("preserves_revocation") is not True
        or upgrade.get("reprompts_user") is not False
    ):
        violations.append("lifecycle_actions.upgrade must preserve consent/revocation without reprompting")

    revoke = actions.get("revoke", {})
    if (
        revoke.get("blocks_reads") is not True
        or revoke.get("blocks_transmissions") is not True
        or revoke.get("suppresses_future_prompts") is not True
    ):
        violations.append("lifecycle_actions.revoke must block reads/transmissions and suppress prompts")


def _validate_waves_and_sources(manifest: Mapping[str, Any], violations: list[str]) -> None:
    waves = manifest.get("rollout_waves")
    if not isinstance(waves, list) or len(waves) != 3:
        violations.append("rollout_waves must define exactly 3 phased waves")
        return

    seen_orders: set[int] = set()
    for wave in waves:
        if not isinstance(wave, dict):
            violations.append("rollout_waves entries must be objects")
            continue
        order = wave.get("wave_order")
        if order not in EXPECTED_WAVE_SOURCES:
            violations.append(f"unexpected wave_order: {order!r}")
            continue
        seen_orders.add(order)
        declared = frozenset(wave.get("sources", []))
        if declared != EXPECTED_WAVE_SOURCES[order]:
            violations.append(
                f"wave {order} sources mismatch: expected {sorted(EXPECTED_WAVE_SOURCES[order])}, got {sorted(declared)}"
            )
        if wave.get("separate_compute_opt_in_required") is not True:
            violations.append(f"wave {order} must require separate compute opt-in")
        if order == 1:
            if wave.get("gate_status") != "opt_in_eligible" or wave.get("requires_separate_gate") is not False:
                violations.append("wave 1 (boinc/foldingathome) must be opt_in_eligible without separate gate")
        else:
            if wave.get("gate_status") != "gated_separate_approval" or wave.get("requires_separate_gate") is not True:
                violations.append(f"wave {order} must be gated_separate_approval with requires_separate_gate=true")
            if 1 not in wave.get("prerequisite_waves", []):
                violations.append(f"wave {order} must list wave 1 as prerequisite")

    if seen_orders != {1, 2, 3}:
        violations.append("rollout_waves must cover wave_order 1, 2, and 3")

    sources = manifest.get("sources")
    if not isinstance(sources, dict):
        violations.append("sources must be an object")
        return

    expected_all = frozenset().union(*EXPECTED_WAVE_SOURCES.values())
    if frozenset(sources) != expected_all:
        violations.append(f"sources must match {sorted(expected_all)}, got {sorted(sources)}")
        return

    for src_name, src in sources.items():
        if not isinstance(src, dict):
            violations.append(f"source {src_name} must be an object")
            continue
        wave = src.get("wave")
        if wave not in EXPECTED_WAVE_SOURCES or src_name not in EXPECTED_WAVE_SOURCES[wave]:
            violations.append(f"source {src_name} assigned to invalid wave {wave!r}")
        expected_gate = "opt_in_eligible" if wave == 1 else "gated_separate_approval"
        if src.get("rollout_gate") != expected_gate:
            violations.append(f"source {src_name} rollout_gate must be {expected_gate!r}")
        if src.get("compute_opt_in_separate") is not True:
            violations.append(f"source {src_name} must require separate compute opt-in")
        if src.get("capability_boundary") != CAPABILITY_PASSIVE_DISCOVERY:
            violations.append(f"source {src_name} capability_boundary must be {CAPABILITY_PASSIVE_DISCOVERY!r}")
        for list_key in ("allowed_read_operations", "forbidden_operations", "synthetic_source_markers"):
            if not isinstance(src.get(list_key), list) or not src[list_key]:
                violations.append(f"source {src_name}.{list_key} must be a non-empty list")


def _validate_platforms(manifest: Mapping[str, Any], violations: list[str]) -> None:
    platforms = manifest.get("platforms")
    sources = manifest.get("sources", {})
    if not isinstance(platforms, dict) or not platforms:
        violations.append("platforms must be a non-empty object")
        return

    for platform_id, plat in platforms.items():
        if not isinstance(plat, dict):
            violations.append(f"platform {platform_id} must be an object")
            continue
        if plat.get("packaging_model") != "separated_permissions_and_enablement":
            violations.append(f"platform {platform_id} must declare separated_permissions_and_enablement")
        perms = plat.get("source_permissions")
        enablement = plat.get("enablement")
        if not isinstance(perms, dict) or not isinstance(enablement, dict):
            violations.append(f"platform {platform_id} must separate source_permissions and enablement objects")
            continue
        if perms is enablement:
            violations.append(f"platform {platform_id} source_permissions and enablement must be distinct")

        for src_name, src_spec in sources.items():
            if src_name not in enablement or not isinstance(enablement[src_name], dict):
                violations.append(f"platform {platform_id}.enablement missing source {src_name}")
                continue
            en = enablement[src_name]
            if en.get("default_enabled") is not False:
                violations.append(f"platform {platform_id}.enablement.{src_name}.default_enabled must be false")
            if en.get("opt_in_required") is not True:
                violations.append(f"platform {platform_id}.enablement.{src_name}.opt_in_required must be true")

            supported = platform_id in src_spec.get("supported_platforms", [])
            if supported:
                if src_name not in perms or not isinstance(perms[src_name], dict):
                    violations.append(f"platform {platform_id}.source_permissions missing supported source {src_name}")
                elif not perms[src_name].get("allowed_read_operations"):
                    violations.append(f"platform {platform_id}.source_permissions.{src_name} needs allowed_read_operations")
                if src_spec.get("wave", 0) > 1 and en.get("eligible_for_opt_in") is not False:
                    violations.append(
                        f"platform {platform_id}.enablement.{src_name} must keep gated wave >1 eligible_for_opt_in=false"
                    )
            else:
                if src_name in perms:
                    violations.append(f"platform {platform_id}.source_permissions must omit unsupported source {src_name}")
                if en.get("eligible_for_opt_in") is not False or en.get("unsupported_reason") != STATUS_PLATFORM_UNSUPPORTED:
                    violations.append(
                        f"platform {platform_id}.enablement.{src_name} must mark unsupported platform ineligible"
                    )


def validate_manifest(manifest: Mapping[str, Any]) -> list[str]:
    """Validate passive collector rollout manifest; returns list of violations (empty = valid)."""
    violations: list[str] = []
    if manifest.get("schema_version") != "1.0.0":
        violations.append(f"unexpected schema_version: {manifest.get('schema_version')!r}")

    policy = manifest.get("rollout_policy")
    if not isinstance(policy, dict):
        violations.append("rollout_policy must be an object")
    else:
        _validate_policy_section(policy, violations)

    boundaries = manifest.get("collection_boundaries")
    if not isinstance(boundaries, dict):
        violations.append("collection_boundaries must be an object")
    else:
        if boundaries.get("unit_records_schema") != USER_DATA_SCHEMA:
            violations.append("collection_boundaries.unit_records_schema must be 'user_data'")
        if set(boundaries.get("forbidden_unit_schemas", [])) != FORBIDDEN_CATALOG_SCHEMAS:
            violations.append("collection_boundaries.forbidden_unit_schemas must block hardware_catalog and software_catalog")
        if boundaries.get("preserve_source_lineage") is not True or boundaries.get("explicit_unknowns") is not True:
            violations.append("collection_boundaries must preserve lineage and explicit unknowns")
        if tuple(boundaries.get("required_lineage_fields", [])) != REQUIRED_LINEAGE_FIELDS:
            violations.append("collection_boundaries.required_lineage_fields mismatch")

    canary = manifest.get("canary_policy")
    if not isinstance(canary, dict):
        violations.append("canary_policy must be an object")
    else:
        for flag in (
            "allow_single_source_scoping",
            "fail_closed_on_unpermitted_source",
            "require_explicit_tenant_opt_in",
            "require_explicit_device_opt_in",
        ):
            if canary.get(flag) is not True:
                violations.append(f"canary_policy.{flag} must be true")

    taxonomy = manifest.get("status_taxonomy")
    if not isinstance(taxonomy, dict) or frozenset(taxonomy) != EXPECTED_STATUS_KEYS:
        violations.append("status_taxonomy must define all distinct rollout statuses")
    else:
        for status_name, meta in taxonomy.items():
            if not isinstance(meta, dict):
                violations.append(f"status_taxonomy.{status_name} must be an object")
                continue
            if meta.get("jobs_launched") != 0:
                violations.append(f"status_taxonomy.{status_name}.jobs_launched must be 0")
            if status_name != STATUS_ALLOWED and (
                meta.get("read_permitted") is not False or meta.get("transmit_permitted") is not False
            ):
                violations.append(f"status_taxonomy.{status_name} must block reads and transmissions")

    _validate_waves_and_sources(manifest, violations)
    _validate_platforms(manifest, violations)
    return violations


def assert_valid_manifest(manifest: Mapping[str, Any]) -> None:
    """Raise ManifestValidationError if the rollout manifest fails any check."""
    violations = validate_manifest(manifest)
    if violations:
        raise ManifestValidationError("; ".join(violations))


class PassiveCollectorRolloutController:
    """Fail-closed state machine for opt-in passive collector rollout and dry-run checks.

    Guarantees:
    - Install, pause, upgrade, and revoke never launch jobs or invoke subprocesses.
    - Unavailable source, disabled tenant, and missing/revoked consent return distinct
      statuses without repeated prompts.
    - Canary devices receive only their explicitly permitted source(s).
    - Disabled tenants receive zero read attempts and zero transmission attempts.
    """

    def __init__(self, manifest: Mapping[str, Any]) -> None:
        assert_valid_manifest(manifest)
        self.manifest = manifest
        self._tenants_enabled: dict[str, bool] = {}
        self._devices: dict[tuple[str, str], DeviceRegistration] = {}
        self.audit_log: list[dict[str, Any]] = []

    def set_tenant_enabled(self, tenant_id: str, enabled: bool) -> None:
        self._tenants_enabled[tenant_id] = bool(enabled)

    def is_tenant_enabled(self, tenant_id: str) -> bool:
        return self._tenants_enabled.get(tenant_id, False)

    def register_device(
        self,
        tenant_id: str,
        device_id: str,
        platform_id: str,
        *,
        tenant_enabled: bool | None = None,
        canary_permitted_sources: set[str] | frozenset[str] | list[str] | tuple[str, ...] | None = None,
        collection: str = USER_DATA_SCHEMA,
    ) -> DeviceRegistration:
        validate_collection_target(collection, {"tenant_id": tenant_id, "device_id": device_id})
        if tenant_enabled is not None:
            self.set_tenant_enabled(tenant_id, tenant_enabled)
        permitted = (
            frozenset(canary_permitted_sources)
            if canary_permitted_sources is not None
            else None
        )
        reg = DeviceRegistration(
            tenant_id=tenant_id,
            device_id=device_id,
            platform_id=platform_id,
            canary_permitted_sources=permitted,
        )
        self._devices[(tenant_id, device_id)] = reg
        return reg

    def _get_device(self, tenant_id: str, device_id: str) -> DeviceRegistration:
        key = (tenant_id, device_id)
        if key not in self._devices:
            raise KeyError(f"unregistered device {(tenant_id, device_id)!r}")
        return self._devices[key]

    def _get_consent(self, reg: DeviceRegistration, source_id: str) -> ConsentState:
        return reg.consent_by_source.setdefault(source_id, ConsentState())

    def _record_lifecycle(
        self,
        action: str,
        tenant_id: str,
        device_id: str,
        source_id: str,
        details: Mapping[str, Any],
    ) -> dict[str, Any]:
        event = {
            "action": action,
            "collection": USER_DATA_SCHEMA,
            "tenant_id": tenant_id,
            "device_id": device_id,
            "source_id": source_id,
            "jobs_launched": 0,
            "subprocess_calls": 0,
            "prompt_emitted": False,
            **details,
        }
        self.audit_log.append(event)
        return event

    def install(
        self,
        tenant_id: str,
        device_id: str,
        source_id: str,
        *,
        version: str = "1.0.0",
        collection: str = USER_DATA_SCHEMA,
    ) -> dict[str, Any]:
        """Install passive collector metadata in disabled/opt-in-pending state (0 jobs launched)."""
        validate_collection_target(collection)
        reg = self._get_device(tenant_id, device_id)
        reg.installed_versions[source_id] = version
        consent = self._get_consent(reg, source_id)
        return self._record_lifecycle(
            "install",
            tenant_id,
            device_id,
            source_id,
            {
                "installed_version": version,
                "default_enabled": False,
                "consent_state": consent.state,
            },
        )

    def grant_consent(
        self,
        tenant_id: str,
        device_id: str,
        source_id: str,
        *,
        capability: str = CAPABILITY_PASSIVE_DISCOVERY,
        state: str = "active",
        policy_version: str = "1.0.0",
        collection: str = USER_DATA_SCHEMA,
    ) -> dict[str, Any]:
        """Record explicit opt-in consent for passive discovery; fail closed on compute."""
        validate_collection_target(collection)
        reg = self._get_device(tenant_id, device_id)
        if capability != CAPABILITY_PASSIVE_DISCOVERY:
            return self._record_lifecycle(
                "grant_consent",
                tenant_id,
                device_id,
                source_id,
                {
                    "status": STATUS_COMPUTE_OPT_IN_BLOCKED,
                    "capability": capability,
                    "accepted": False,
                },
            )
        consent = self._get_consent(reg, source_id)
        consent.state = state
        consent.capability = capability
        consent.policy_version = policy_version
        consent.prompt_suppressed = state in {"revoked", "active"}
        return self._record_lifecycle(
            "grant_consent",
            tenant_id,
            device_id,
            source_id,
            {
                "status": STATUS_ALLOWED if state == "active" else STATUS_CONSENT_UNAVAILABLE,
                "capability": capability,
                "consent_state": consent.state,
                "accepted": True,
            },
        )

    def pause(
        self,
        tenant_id: str,
        device_id: str,
        source_id: str,
        *,
        reason: str = "operator_paused",
        collection: str = USER_DATA_SCHEMA,
    ) -> dict[str, Any]:
        """Pause passive collection while preserving lineage and suppressing reprompts."""
        validate_collection_target(collection)
        reg = self._get_device(tenant_id, device_id)
        consent = self._get_consent(reg, source_id)
        if consent.state != "revoked":
            consent.state = "paused"
        consent.prompt_suppressed = True
        return self._record_lifecycle(
            "pause",
            tenant_id,
            device_id,
            source_id,
            {"status": STATUS_PAUSED, "reason": reason, "consent_state": consent.state},
        )

    def revoke(
        self,
        tenant_id: str,
        device_id: str,
        source_id: str,
        *,
        reason: str = "user_revoked",
        collection: str = USER_DATA_SCHEMA,
    ) -> dict[str, Any]:
        """Revoke consent immediately, blocking future reads/transmissions and prompts."""
        validate_collection_target(collection)
        reg = self._get_device(tenant_id, device_id)
        consent = self._get_consent(reg, source_id)
        consent.state = "revoked"
        consent.prompt_suppressed = True
        return self._record_lifecycle(
            "revoke",
            tenant_id,
            device_id,
            source_id,
            {
                "status": STATUS_CONSENT_REVOKED,
                "reason": reason,
                "consent_state": consent.state,
                "prompt_suppressed": True,
            },
        )

    def upgrade(
        self,
        tenant_id: str,
        device_id: str,
        source_id: str,
        *,
        target_version: str,
        collection: str = USER_DATA_SCHEMA,
    ) -> dict[str, Any]:
        """Upgrade collector package version while preserving consent/pause/revocation state."""
        validate_collection_target(collection)
        reg = self._get_device(tenant_id, device_id)
        prior_version = reg.installed_versions.get(source_id)
        reg.installed_versions[source_id] = target_version
        consent = self._get_consent(reg, source_id)
        return self._record_lifecycle(
            "upgrade",
            tenant_id,
            device_id,
            source_id,
            {
                "prior_version": prior_version,
                "target_version": target_version,
                "consent_state_preserved": consent.state,
                "prompt_suppressed": consent.prompt_suppressed,
            },
        )

    def _blocked_result(
        self,
        status: str,
        reason: str,
        *,
        tenant_id: str,
        device_id: str,
        source_id: str,
        platform_id: str,
        read_attempts: int = 0,
        transmission_attempts: int = 0,
        prompt_emitted: bool = False,
        prompt_count: int = 0,
    ) -> dict[str, Any]:
        return {
            "status": status,
            "reason": reason,
            "collection": USER_DATA_SCHEMA,
            "tenant_id": tenant_id,
            "device_id": device_id,
            "source_id": source_id,
            "platform_id": platform_id,
            "read_permitted": False,
            "transmit_permitted": False,
            "read_attempts": read_attempts,
            "transmission_attempts": transmission_attempts,
            "jobs_launched": 0,
            "subprocess_calls": 0,
            "prompt_emitted": prompt_emitted,
            "prompt_count": prompt_count,
            "observation": None,
        }

    def _probe_synthetic_source(
        self,
        source_id: str,
        source_root: Path,
    ) -> tuple[bool, str, dict[str, Any] | None]:
        """Read-only probe of synthetic source markers under source_root."""
        src_spec = self.manifest["sources"][source_id]
        markers: list[str] = src_spec["synthetic_source_markers"]
        candidate_dirs = [source_root / source_id, source_root]
        src_dir = next((d for d in candidate_dirs if d.is_dir()), None)
        if src_dir is None:
            return False, "source_directory_absent", None

        raw_payloads: dict[str, Any] = {}
        for marker in markers:
            marker_path = src_dir / marker
            if not marker_path.is_file():
                return False, f"missing_source_marker:{marker}", None
            if not os.access(marker_path, os.R_OK):
                return False, f"source_permission_denied:{marker}", None
            try:
                text = marker_path.read_text(encoding="utf-8")
            except OSError:
                return False, f"source_read_error:{marker}", None
            if not text.strip():
                return False, f"empty_source_marker:{marker}", None
            try:
                raw_payloads[marker] = json.loads(text)
            except ValueError:
                return False, f"invalid_source_marker:{marker}", None

        return True, "source_available", raw_payloads

    def evaluate_and_collect(
        self,
        tenant_id: str,
        device_id: str,
        source_id: str,
        *,
        source_root: Path,
        transport_fn: Callable[[dict[str, Any]], None] | None = None,
        collection: str = USER_DATA_SCHEMA,
        prompt_if_eligible: bool = False,
        approved_waves: frozenset[int] = frozenset({1}),
        observed_at: str | None = "2026-12-06T00:00:00Z",
        ingested_at: str = "2026-12-06T00:00:01Z",
    ) -> dict[str, Any]:
        """Evaluate gating rules and perform passive read-only collection if permitted."""
        try:
            validate_collection_target(collection)
        except RolloutBoundaryError as exc:
            return self._blocked_result(
                STATUS_INVALID_COLLECTION_BOUNDARY,
                str(exc),
                tenant_id=tenant_id,
                device_id=device_id,
                source_id=source_id,
                platform_id="unknown",
            )

        reg = self._get_device(tenant_id, device_id)
        platform_id = reg.platform_id
        platforms = self.manifest["platforms"]
        sources = self.manifest["sources"]

        if platform_id not in platforms:
            return self._blocked_result(
                STATUS_PLATFORM_UNKNOWN,
                f"unlisted_platform:{platform_id}",
                tenant_id=tenant_id,
                device_id=device_id,
                source_id=source_id,
                platform_id=platform_id,
            )

        if source_id not in sources:
            return self._blocked_result(
                STATUS_SOURCE_UNAVAILABLE,
                f"unknown_source:{source_id}",
                tenant_id=tenant_id,
                device_id=device_id,
                source_id=source_id,
                platform_id=platform_id,
            )

        src_spec = sources[source_id]
        enablement = platforms[platform_id]["enablement"][source_id]
        if enablement.get("unsupported_reason") == STATUS_PLATFORM_UNSUPPORTED:
            return self._blocked_result(
                STATUS_PLATFORM_UNSUPPORTED,
                f"{source_id}_unsupported_on_{platform_id}",
                tenant_id=tenant_id,
                device_id=device_id,
                source_id=source_id,
                platform_id=platform_id,
            )

        wave = src_spec["wave"]
        if wave not in approved_waves:
            return self._blocked_result(
                STATUS_ADAPTER_GATED,
                f"wave_{wave}_gated_separate_approval",
                tenant_id=tenant_id,
                device_id=device_id,
                source_id=source_id,
                platform_id=platform_id,
            )

        if not self.is_tenant_enabled(tenant_id):
            return self._blocked_result(
                STATUS_TENANT_DISABLED,
                "tenant_disabled_fail_closed",
                tenant_id=tenant_id,
                device_id=device_id,
                source_id=source_id,
                platform_id=platform_id,
            )

        if (
            reg.canary_permitted_sources is not None
            and source_id not in reg.canary_permitted_sources
        ):
            return self._blocked_result(
                STATUS_SOURCE_NOT_PERMITTED_FOR_CANARY,
                f"canary_scoped_to_{sorted(reg.canary_permitted_sources)}",
                tenant_id=tenant_id,
                device_id=device_id,
                source_id=source_id,
                platform_id=platform_id,
            )

        consent = self._get_consent(reg, source_id)
        if consent.state == "paused":
            return self._blocked_result(
                STATUS_PAUSED,
                "collector_paused",
                tenant_id=tenant_id,
                device_id=device_id,
                source_id=source_id,
                platform_id=platform_id,
                prompt_count=consent.prompt_count,
            )

        if consent.state == "revoked":
            return self._blocked_result(
                STATUS_CONSENT_REVOKED,
                "consent_revoked_fail_closed",
                tenant_id=tenant_id,
                device_id=device_id,
                source_id=source_id,
                platform_id=platform_id,
                prompt_count=consent.prompt_count,
            )

        if consent.state != "active":
            emit_prompt = (
                prompt_if_eligible
                and not consent.prompt_suppressed
                and consent.prompt_count == 0
                and consent.state in {"missing", "pending"}
            )
            if emit_prompt:
                consent.prompt_count += 1
                consent.prompt_suppressed = True
            return self._blocked_result(
                STATUS_CONSENT_UNAVAILABLE,
                f"consent_state_{consent.state}",
                tenant_id=tenant_id,
                device_id=device_id,
                source_id=source_id,
                platform_id=platform_id,
                prompt_emitted=emit_prompt,
                prompt_count=consent.prompt_count,
            )

        if consent.capability != CAPABILITY_PASSIVE_DISCOVERY:
            return self._blocked_result(
                STATUS_COMPUTE_OPT_IN_BLOCKED,
                "compute_requires_separate_opt_in",
                tenant_id=tenant_id,
                device_id=device_id,
                source_id=source_id,
                platform_id=platform_id,
                prompt_count=consent.prompt_count,
            )

        # Active consent & permitted canary/tenant/platform: probe synthetic source tree read-only.
        available, probe_reason, raw_payloads = self._probe_synthetic_source(source_id, source_root)
        if not available or raw_payloads is None:
            return self._blocked_result(
                STATUS_SOURCE_UNAVAILABLE,
                probe_reason,
                tenant_id=tenant_id,
                device_id=device_id,
                source_id=source_id,
                platform_id=platform_id,
                read_attempts=1,
                transmission_attempts=0,
                prompt_emitted=False,
                prompt_count=consent.prompt_count,
            )

        unknown_fields: list[str] = []
        if observed_at is None:
            unknown_fields.append("observed_at")
        for marker_payload in raw_payloads.values():
            if isinstance(marker_payload, Mapping):
                for key, val in marker_payload.items():
                    if val is None and key not in unknown_fields:
                        unknown_fields.append(key)

        collector_version = reg.installed_versions.get(source_id, src_spec["collector_version"])
        observation = {
            "target_collection": USER_DATA_SCHEMA,
            "tenant_id": tenant_id,
            "device_id": device_id,
            "platform_id": platform_id,
            "source_id": src_spec["source_id"],
            "source_key": source_id,
            "source_record_id": f"{source_id}:{tenant_id}:{device_id}",
            "observed_at": observed_at,
            "ingested_at": ingested_at,
            "collector_version": collector_version,
            "schema_version": src_spec["schema_version"],
            "raw_value": raw_payloads,
            "normalized_value": {
                "source_key": source_id,
                "platform_id": platform_id,
                "passive_discovery_only": True,
                "marker_count": len(raw_payloads),
            },
            "catalog_id": None,
            "match_confidence": None,
            "unknown_fields": sorted(unknown_fields),
        }

        transmission_attempts = 0
        if transport_fn is not None:
            transport_fn(observation)
            transmission_attempts = 1

        return {
            "status": STATUS_ALLOWED,
            "reason": "passive_discovery_permitted",
            "collection": USER_DATA_SCHEMA,
            "tenant_id": tenant_id,
            "device_id": device_id,
            "source_id": source_id,
            "platform_id": platform_id,
            "read_permitted": True,
            "transmit_permitted": True,
            "read_attempts": 1,
            "transmission_attempts": transmission_attempts,
            "jobs_launched": 0,
            "subprocess_calls": 0,
            "prompt_emitted": False,
            "prompt_count": consent.prompt_count,
            "observation": observation,
        }


def populate_synthetic_source_tree(root: Path) -> None:
    """Create disposable synthetic BOINC and Folding@home passive source markers."""
    boinc_dir = root / "boinc"
    boinc_dir.mkdir(parents=True, exist_ok=True)
    (boinc_dir / "client_state.json").write_text(
        json.dumps(
            {
                "synthetic": True,
                "client_version": "8.0.2",
                "host_cpid": "[REDACTED-SYNTHETIC]",
                "gpu_vram_bytes": None,
            }
        ),
        encoding="utf-8",
    )
    (boinc_dir / "host_info.json").write_text(
        json.dumps(
            {
                "synthetic": True,
                "p_ncpus": 8,
                "os_name": "Linux",
            }
        ),
        encoding="utf-8",
    )

    fah_dir = root / "foldingathome"
    fah_dir.mkdir(parents=True, exist_ok=True)
    (fah_dir / "bastet_snapshot.json").write_text(
        json.dumps(
            {
                "synthetic": True,
                "bastet_version": "8.5.0",
                "cpus": 8,
                "cuda_compute_capability": None,
            }
        ),
        encoding="utf-8",
    )


def run_rollout_dry_run(
    manifest: Mapping[str, Any] | None = None,
    *,
    source_root: Path | None = None,
) -> dict[str, Any]:
    """Execute offline dry-run on 1 allowed canary device and 3 blocked combinations."""
    loaded = manifest if manifest is not None else load_manifest()
    assert_valid_manifest(loaded)

    def _run_with_dir(root: Path) -> dict[str, Any]:
        populate_synthetic_source_tree(root)
        # Keep a separate empty root for the unavailable-source case.
        missing_root = root / "absent-source-tree"
        missing_root.mkdir(parents=True, exist_ok=True)

        transmissions: list[dict[str, Any]] = []
        ctrl = PassiveCollectorRolloutController(loaded)

        # 1. Allowed canary device (permitted ONLY boinc on linux-x86_64)
        canary_tenant = "tenant-synthetic-canary-01"
        canary_device = "00000000-0000-4000-8000-000000000101"
        ctrl.register_device(
            canary_tenant,
            canary_device,
            "linux-x86_64",
            tenant_enabled=True,
            canary_permitted_sources={"boinc"},
        )
        ctrl.install(canary_tenant, canary_device, "boinc")
        ctrl.grant_consent(canary_tenant, canary_device, "boinc")
        ctrl.install(canary_tenant, canary_device, "foldingathome")
        ctrl.grant_consent(canary_tenant, canary_device, "foldingathome")

        canary_boinc = ctrl.evaluate_and_collect(
            canary_tenant,
            canary_device,
            "boinc",
            source_root=root,
            transport_fn=transmissions.append,
        )
        canary_fah_blocked = ctrl.evaluate_and_collect(
            canary_tenant,
            canary_device,
            "foldingathome",
            source_root=root,
            transport_fn=transmissions.append,
        )
        canary_fleet_gated = ctrl.evaluate_and_collect(
            canary_tenant,
            canary_device,
            "fleet",
            source_root=root,
            transport_fn=transmissions.append,
        )

        # Blocked case 1: Disabled tenant -> zero reads, zero transmissions
        disabled_tenant = "tenant-synthetic-disabled-02"
        disabled_device = "00000000-0000-4000-8000-000000000202"
        ctrl.register_device(
            disabled_tenant,
            disabled_device,
            "linux-x86_64",
            tenant_enabled=False,
        )
        ctrl.install(disabled_tenant, disabled_device, "boinc")
        ctrl.grant_consent(disabled_tenant, disabled_device, "boinc")
        blocked_disabled_tenant = ctrl.evaluate_and_collect(
            disabled_tenant,
            disabled_device,
            "boinc",
            source_root=root,
            transport_fn=transmissions.append,
        )

        # Blocked case 2: Missing/revoked consent -> distinct status, zero reads, zero transmissions
        no_consent_tenant = "tenant-synthetic-enabled-03"
        no_consent_device = "00000000-0000-4000-8000-000000000303"
        ctrl.register_device(
            no_consent_tenant,
            no_consent_device,
            "linux-x86_64",
            tenant_enabled=True,
        )
        ctrl.install(no_consent_tenant, no_consent_device, "boinc")
        blocked_missing_consent = ctrl.evaluate_and_collect(
            no_consent_tenant,
            no_consent_device,
            "boinc",
            source_root=root,
            transport_fn=transmissions.append,
        )

        # Blocked case 3: Unavailable source -> distinct status, zero transmissions, no reprompt
        unavail_tenant = "tenant-synthetic-enabled-04"
        unavail_device = "00000000-0000-4000-8000-000000000404"
        ctrl.register_device(
            unavail_tenant,
            unavail_device,
            "linux-x86_64",
            tenant_enabled=True,
        )
        ctrl.install(unavail_tenant, unavail_device, "foldingathome")
        ctrl.grant_consent(unavail_tenant, unavail_device, "foldingathome")
        blocked_source_unavail = ctrl.evaluate_and_collect(
            unavail_tenant,
            unavail_device,
            "foldingathome",
            source_root=missing_root,
            transport_fn=transmissions.append,
        )

        all_results = [
            canary_boinc,
            canary_fah_blocked,
            canary_fleet_gated,
            blocked_disabled_tenant,
            blocked_missing_consent,
            blocked_source_unavail,
        ]
        return {
            "dry_run": True,
            "synthetic_only": True,
            "evaluated_at": datetime.now(timezone.utc).isoformat(),
            "allowed_canary": {
                "boinc": canary_boinc,
                "unpermitted_foldingathome": canary_fah_blocked,
                "gated_fleet": canary_fleet_gated,
            },
            "blocked_combinations": [
                blocked_disabled_tenant,
                blocked_missing_consent,
                blocked_source_unavail,
            ],
            "summary": {
                "total_transmissions": len(transmissions),
                "canary_permitted_sources_only": (
                    canary_boinc["status"] == STATUS_ALLOWED
                    and canary_fah_blocked["status"] == STATUS_SOURCE_NOT_PERMITTED_FOR_CANARY
                    and canary_fleet_gated["status"] == STATUS_ADAPTER_GATED
                    and len(transmissions) == 1
                    and transmissions[0]["source_key"] == "boinc"
                ),
                "disabled_tenant_zero_reads_and_transmissions": (
                    blocked_disabled_tenant["status"] == STATUS_TENANT_DISABLED
                    and blocked_disabled_tenant["read_attempts"] == 0
                    and blocked_disabled_tenant["transmission_attempts"] == 0
                ),
                "all_blocked_cases_fail_closed": all(
                    item["status"] != STATUS_ALLOWED and item["transmission_attempts"] == 0
                    for item in (
                        canary_fah_blocked,
                        canary_fleet_gated,
                        blocked_disabled_tenant,
                        blocked_missing_consent,
                        blocked_source_unavail,
                    )
                ),
                "jobs_launched": sum(item["jobs_launched"] for item in all_results),
                "subprocess_calls": sum(item["subprocess_calls"] for item in all_results),
            },
        }

    if source_root is not None:
        return _run_with_dir(source_root)
    with tempfile.TemporaryDirectory(prefix="uad-e17-wp10-dryrun-") as tmpdir:
        return _run_with_dir(Path(tmpdir))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Validate deploy/collector/manifest.yaml and run synthetic rollout dry-run."
    )
    parser.add_argument(
        "--manifest",
        type=Path,
        default=DEFAULT_MANIFEST_PATH,
        help="Path to collector rollout manifest",
    )
    parser.add_argument(
        "--check-manifest",
        action="store_true",
        help="Validate the collector rollout manifest and exit non-zero on violations.",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Run the offline synthetic rollout dry-run (1 canary + 3 blocked cases).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit structured JSON output.",
    )
    args = parser.parse_args(argv)

    try:
        manifest = load_manifest(args.manifest)
        violations = validate_manifest(manifest)
    except ManifestValidationError as exc:
        if args.json:
            print(json.dumps({"valid": False, "violations": [str(exc)]}, indent=2))
        else:
            print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    if violations:
        if args.json:
            print(json.dumps({"valid": False, "violations": violations}, indent=2))
        else:
            for item in violations:
                print(f"VIOLATION: {item}", file=sys.stderr)
        return 1

    if args.dry_run:
        report = run_rollout_dry_run(manifest)
        if args.json:
            print(json.dumps(report, indent=2))
        else:
            print(json.dumps(report["summary"], indent=2))
        summary = report["summary"]
        ok = (
            summary["canary_permitted_sources_only"]
            and summary["disabled_tenant_zero_reads_and_transmissions"]
            and summary["all_blocked_cases_fail_closed"]
            and summary["jobs_launched"] == 0
            and summary["subprocess_calls"] == 0
        )
        return 0 if ok else 1

    if args.check_manifest or not args.dry_run:
        payload = {"valid": True, "manifest": str(args.manifest), "violations": []}
        if args.json:
            print(json.dumps(payload, indent=2))
        else:
            print(f"PASS: {args.manifest} validated cleanly")
    return 0


if __name__ == "__main__":
    sys.exit(main())
