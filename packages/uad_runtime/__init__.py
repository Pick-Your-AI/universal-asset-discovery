"""Passive collector plugin architecture contract.

``uad_runtime`` is the importable, standard-library-only reference contract
for passive collector plugins (``UAD-E03-WP01-T01`` / issue #292). It declares
a Python floor of 3.12 (see ``pyproject.toml`` ``requires-python``), keeps zero
external runtime dependencies, and exposes manifest validation, the passive-only
permission guard, and output validation.
"""

from .errors import (
    DuplicatePluginError,
    IsolationViolationError,
    ManifestSchemaError,
    OutputValidationError,
    PermissionViolationError,
    PluginContractError,
    VersionMismatchError,
)
from .guard import (
    ALLOWED_PASSIVE_PERMISSIONS,
    FORBIDDEN_PERMISSIONS,
    FORBIDDEN_RUNTIME_ACTIONS,
    PASSIVE_ACTION_PERMISSIONS,
    guard_manifest_permissions,
    guard_runtime_action,
)
from .manifest import (
    RUNTIME_VERSION,
    RUNTIME_VERSION_STR,
    SUPPORTED_CONTRACT_VERSIONS,
    IsolationPolicy,
    PluginManifest,
    ResourceBudget,
    validate_manifest,
)
from .output_validator import validate_observation_output
from .registry import LoadDecision, PluginRegistry

# Declared runtime floor for this package. This is a contract floor, not an
# assertion about the currently executing interpreter (tests and docs tie to it).
PYTHON_FLOOR = (3, 12)
PYTHON_FLOOR_STR = "3.12"

__all__ = [
    "ALLOWED_PASSIVE_PERMISSIONS",
    "DuplicatePluginError",
    "FORBIDDEN_PERMISSIONS",
    "FORBIDDEN_RUNTIME_ACTIONS",
    "IsolationPolicy",
    "IsolationViolationError",
    "LoadDecision",
    "ManifestSchemaError",
    "OutputValidationError",
    "PASSIVE_ACTION_PERMISSIONS",
    "PYTHON_FLOOR",
    "PYTHON_FLOOR_STR",
    "PermissionViolationError",
    "PluginContractError",
    "PluginManifest",
    "PluginRegistry",
    "RUNTIME_VERSION",
    "RUNTIME_VERSION_STR",
    "ResourceBudget",
    "SUPPORTED_CONTRACT_VERSIONS",
    "VersionMismatchError",
    "guard_manifest_permissions",
    "guard_runtime_action",
    "validate_manifest",
    "validate_observation_output",
]
