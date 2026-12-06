"""Folding@home v8.5 discovery-only operation gate (#426).

Enforces the strict discovery-only boundary: no launch, registration,
start/resume, configuration, network fallback, or workload/benchmark
execution. Approved passive reads are allowlisted; every write/control
operation is refused fail-closed; any unverified read route is unsupported.
Standard library only (Python 3.12+).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum

CONTRACT_VERSION = (1, 0, 0)
CONTRACT_VERSION_STR = "1.0.0"


class OperationPolicy(str, Enum):
    ALLOW_READ = "ALLOW_READ"
    DENY_WRITE = "DENY_WRITE"
    UNSUPPORTED = "UNSUPPORTED"


class DiscoveryGateError(Exception):
    """Raised when a forbidden operation is attempted during discovery."""


# Static allowlist: approved passive read operations (receive-only surface).
ALLOWED_READ_OPERATIONS = frozenset(
    {
        "receive_initial_snapshot",
        "read_info",
        "read_gpus",
        "read_groups",
        "read_config_non_secret",
        "read_units_consented",
    }
)

# Write/control/launch operations refused fail-closed, with reasons.
FORBIDDEN_OPERATIONS: dict[str, str] = {
    "launch": "service launch/install prohibited in discovery",
    "register": "default-account enrollment prohibited in discovery",
    "start": "start/resume prohibited in discovery",
    "resume": "start/resume prohibited in discovery",
    "pause": "compute pause prohibited in discovery",
    "fold": "compute start requires explicit opt-in outside discovery",
    "finish": "compute finish prohibited in discovery",
    "config": "configuration mutation prohibited in discovery",
    "slot": "slot mutation prohibited in discovery",
    "set_slot": "slot mutation prohibited in discovery",
    "network_fallback": "network fallback prohibited in discovery",
    "run_benchmarks": "workload/benchmark execution prohibited in discovery",
    "workload": "workload execution prohibited in discovery",
}


def gate_operation(operation: str) -> OperationPolicy:
    """Classify a requested operation under the discovery-only contract."""
    if operation in ALLOWED_READ_OPERATIONS:
        return OperationPolicy.ALLOW_READ
    if operation in FORBIDDEN_OPERATIONS:
        return OperationPolicy.DENY_WRITE
    return OperationPolicy.UNSUPPORTED


def refusal_reason(operation: str) -> str:
    """Return the refusal reason for a denied or unsupported operation."""
    return FORBIDDEN_OPERATIONS.get(operation, "unverified read route unsupported")


def assert_discovery_only(operation: str) -> None:
    """Fail closed on any write/control operation."""
    policy = gate_operation(operation)
    if policy is OperationPolicy.DENY_WRITE:
        raise DiscoveryGateError(refusal_reason(operation))


@dataclass
class MockTransport:
    """Captures only approved reads; refuses everything else (fail-closed)."""

    captured: list[str] = field(default_factory=list)
    refused: list[str] = field(default_factory=list)
    unsupported: list[str] = field(default_factory=list)

    def attempt(self, operation: str) -> OperationPolicy:
        policy = gate_operation(operation)
        if policy is OperationPolicy.ALLOW_READ:
            self.captured.append(operation)
        elif policy is OperationPolicy.DENY_WRITE:
            self.refused.append(operation)
        else:
            self.unsupported.append(operation)
        return policy
