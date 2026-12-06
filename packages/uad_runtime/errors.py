"""Typed exceptions and stable denial reason codes for the collector plugin contract."""

from __future__ import annotations


class PluginContractError(Exception):
    """Base error for collector plugin validation, loading, and runtime guards."""

    def __init__(self, code: str, message: str, *, field: str | None = None) -> None:
        self.code = code
        self.message = message
        self.field = field
        detail = f"[{code}] {message}" + (f" (field: {field})" if field else "")
        super().__init__(detail)


class ManifestSchemaError(PluginContractError):
    """Raised when a plugin manifest fails structural or field validation."""


class VersionMismatchError(PluginContractError):
    """Raised when contract_version or runtime version bounds are incompatible."""


class PermissionViolationError(PluginContractError):
    """Raised when a manifest or runtime call requests undeclared or forbidden capabilities."""


class IsolationViolationError(PluginContractError):
    """Raised when isolation posture or resource budgets violate passive runtime policy."""


class DuplicatePluginError(PluginContractError):
    """Raised when attempting to register a plugin_id that is already loaded."""


class OutputValidationError(PluginContractError):
    """Raised when emitted observation records violate the v1 envelope or collection rules."""
