"""Deterministic load/deny plugin registry for passive collector adapters."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from .errors import DuplicatePluginError, PluginContractError
from .guard import guard_manifest_permissions, guard_runtime_action
from .manifest import RUNTIME_VERSION, PluginManifest, validate_manifest
from .output_validator import validate_observation_output


@dataclass(frozen=True)
class LoadDecision:
    """Auditable ALLOW or DENY outcome for a plugin load attempt."""

    decision: str
    plugin_id: str | None
    code: str
    reason: str
    field: str | None = None
    manifest: PluginManifest | None = None


class PluginRegistry:
    """In-memory registry enforcing unique plugin IDs, version compatibility, and passive guards."""

    def __init__(
        self,
        *,
        runtime_version: tuple[int, int, int] = RUNTIME_VERSION,
        require_signature: bool = False,
    ) -> None:
        self.runtime_version = runtime_version
        self.require_signature = require_signature
        self._plugins: dict[str, PluginManifest] = {}

    def register(self, raw_manifest: Any) -> PluginManifest:
        """Validate, guard, and register a plugin manifest or raise PluginContractError."""
        manifest = validate_manifest(raw_manifest, runtime_version=self.runtime_version)
        guard_manifest_permissions(manifest)

        if self.require_signature and manifest.signature is None:
            raise PluginContractError(
                "SIGNATURE_REQUIRED",
                f"Plugin {manifest.plugin_id!r} must include a signed manifest digest",
                field="signature",
            )

        if manifest.plugin_id in self._plugins:
            raise DuplicatePluginError(
                "DUPLICATE_PLUGIN_ID",
                f"Plugin ID {manifest.plugin_id!r} is already registered",
                field="plugin_id",
            )

        self._plugins[manifest.plugin_id] = manifest
        return manifest

    def evaluate_load(self, raw_manifest: Any) -> LoadDecision:
        """Evaluate a manifest and return a structured ALLOW or DENY decision."""
        plugin_id = raw_manifest.get("plugin_id") if isinstance(raw_manifest, dict) else None
        try:
            manifest = self.register(raw_manifest)
        except PluginContractError as exc:
            return LoadDecision(
                decision="DENY",
                plugin_id=plugin_id if isinstance(plugin_id, str) else None,
                code=exc.code,
                reason=exc.message,
                field=exc.field,
                manifest=None,
            )
        return LoadDecision(
            decision="ALLOW",
            plugin_id=manifest.plugin_id,
            code="LOADED",
            reason="Manifest passed schema, version, passive-permission, and isolation checks",
            manifest=manifest,
        )

    def authorize_action(self, plugin_id: str, action: str) -> None:
        """Authorize a runtime action for a registered plugin or raise PluginContractError."""
        manifest = self._plugins.get(plugin_id)
        if manifest is None:
            raise PluginContractError("PLUGIN_NOT_LOADED", f"Plugin {plugin_id!r} is not registered")
        guard_runtime_action(manifest, action)

    def validate_emission(
        self, plugin_id: str, record: Any, *, target_collection: str = "user_data"
    ) -> None:
        """Validate a plugin output observation before ingestion."""
        manifest = self._plugins.get(plugin_id)
        if manifest is None:
            raise PluginContractError("PLUGIN_NOT_LOADED", f"Plugin {plugin_id!r} is not registered")
        validate_observation_output(manifest, record, target_collection=target_collection)

    def list_plugins(self) -> tuple[str, ...]:
        """Return registered plugin IDs in registration order."""
        return tuple(self._plugins.keys())
