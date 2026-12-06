"""Passive Folding@home resource limitations contract (#430).

Specifies future bounded CPU/GPU/time and energy constraints, current
platform enforceability limits, owner ceilings, unresolved approval gates
and emergency-stop intent — as a mock-only policy evaluation. The adapter
enables no compute and accepts zero workload commands: a command-bearing
request is refused outright, and every decision is a pure policy outcome.

Rules (fail closed):
- workload command present -> refuse_command (never executed, never accepted);
- emergency-stop intent -> deny (intent recorded only);
- any claimed resource kind without an owner ceiling -> deny (missing ceiling);
- ceiling not owner-approved -> deny (unresolved approval gate);
- ceiling above the published platform limit -> deny (not enforceable);
- claim above the owner ceiling -> deny (ceiling exceeded);
- consent state not active, or expired at the evaluation time -> deny;
- otherwise allow.

Standard library only (Python 3.12+). The consent shape maps to the #428
workload-consent contract (state + expires_at), read inline here.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Any

CONTRACT_VERSION = (1, 0, 0)
CONTRACT_VERSION_STR = "1.0.0"

ALLOW = "allow"
DENY = "deny"
REFUSE_COMMAND = "refuse_command"

KINDS = (
    "cpu_threads",
    "gpu_slots",
    "memory_mb",
    "vram_mb",
    "time_hours_per_day",
    "energy_wh_per_day",
)

#: Current platform enforceability limits (mock-only, published).
PLATFORM_LIMITS = {
    "cpu_threads": 128,
    "gpu_slots": 8,
    "memory_mb": 1_048_576,
    "vram_mb": 131_072,
    "time_hours_per_day": 24,
    "energy_wh_per_day": 10_000,
}

#: Command-bearing keys the passive adapter must refuse.
WORKLOAD_COMMAND_KEYS = frozenset(
    {"cmd", "command", "start", "run", "finish", "pause_slot", "unpause_slot", "set_power"}
)


class ResourcePolicyError(ValueError):
    """Raised on a malformed ceiling, consent or request."""


@dataclass(frozen=True)
class OwnerCeiling:
    """An owner-set resource ceiling with its approval gate."""

    kind: str
    limit: int
    approved: bool


@dataclass(frozen=True)
class ResourceRequest:
    """Claimed resource use to evaluate; plus emergency-stop intent."""

    cpu_threads: int | None = None
    gpu_slots: int | None = None
    memory_mb: int | None = None
    vram_mb: int | None = None
    time_hours_per_day: int | None = None
    energy_wh_per_day: int | None = None
    emergency_stop: bool = False

    def claims(self) -> dict:
        return {kind: getattr(self, kind) for kind in KINDS if getattr(self, kind) is not None}


@dataclass(frozen=True)
class PolicyDecision:
    decision: str  # allow | deny | refuse_command
    reason: str | None
    unresolved_approvals: tuple[str, ...]
    command_accepted: bool = False  # always False: zero workload commands


def _parse_utc(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def _validate_ceiling(ceiling: OwnerCeiling) -> None:
    if ceiling.kind not in PLATFORM_LIMITS:
        raise ResourcePolicyError(f"unknown ceiling kind {ceiling.kind!r}")
    if isinstance(ceiling.limit, bool) or not isinstance(ceiling.limit, int) or ceiling.limit < 0:
        raise ResourcePolicyError(f"ceiling {ceiling.kind} limit must be a non-negative integer")
    if not isinstance(ceiling.approved, bool):
        raise ResourcePolicyError(f"ceiling {ceiling.kind} approval must be boolean")


def unresolved_approval_gates(ceilings: dict[str, OwnerCeiling]) -> tuple[str, ...]:
    return tuple(sorted(kind for kind, ceiling in ceilings.items() if not ceiling.approved))


def _request_claims(request: Any) -> tuple[dict, bool]:
    """Return (claims, has_command) for a ResourceRequest or a raw dict."""
    if isinstance(request, dict):
        if any(key in request for key in WORKLOAD_COMMAND_KEYS):
            return {}, True
        claims = {}
        for kind in KINDS:
            value = request.get(kind)
            if value is not None:
                if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                    raise ResourcePolicyError(f"{kind} must be a non-negative integer or absent")
                claims[kind] = value
        return claims, False
    if isinstance(request, ResourceRequest):
        return request.claims(), False
    raise ResourcePolicyError("request must be a ResourceRequest or an object")


def evaluate_policy(
    *,
    ceilings: dict[str, OwnerCeiling],
    consent: dict,
    request: ResourceRequest,
    now: str,
) -> PolicyDecision:
    """Mock-only policy evaluation; returns a decision, never an action."""
    if not isinstance(consent, dict):
        raise ResourcePolicyError("consent must be an object")
    try:
        reference = _parse_utc(now)
    except ValueError as error:
        raise ResourcePolicyError(f"now must be ISO-8601 UTC: {now!r}") from error

    for ceiling in ceilings.values():
        _validate_ceiling(ceiling)

    claims, has_command = _request_claims(request)
    if has_command:
        return PolicyDecision(
            decision=REFUSE_COMMAND,
            reason="workload commands are never accepted by the passive adapter",
            unresolved_approvals=unresolved_approval_gates(ceilings),
        )

    emergency_stop = (
        request.get("emergency_stop", False) if isinstance(request, dict) else request.emergency_stop
    )
    if emergency_stop:
        return PolicyDecision(
            decision=DENY,
            reason="emergency_stop_requested",
            unresolved_approvals=unresolved_approval_gates(ceilings),
        )

    consent_state = consent.get("state")
    if consent_state != "active":
        return PolicyDecision(
            decision=DENY,
            reason=f"consent_not_active:{consent_state}",
            unresolved_approvals=unresolved_approval_gates(ceilings),
        )
    expires_at = consent.get("expires_at")
    if not isinstance(expires_at, str):
        return PolicyDecision(
            decision=DENY,
            reason="consent_missing_expiry",
            unresolved_approvals=unresolved_approval_gates(ceilings),
        )
    try:
        if reference >= _parse_utc(expires_at):
            return PolicyDecision(
                decision=DENY,
                reason="consent_expired",
                unresolved_approvals=unresolved_approval_gates(ceilings),
            )
    except ValueError as error:
        raise ResourcePolicyError(f"consent expires_at must be ISO-8601 UTC: {expires_at!r}") from error

    unresolved = unresolved_approval_gates(ceilings)
    for kind, value in claims.items():
        ceiling = ceilings.get(kind)
        if ceiling is None:
            return PolicyDecision(
                decision=DENY,
                reason=f"missing_ceiling:{kind}",
                unresolved_approvals=unresolved,
            )
        if not ceiling.approved:
            return PolicyDecision(
                decision=DENY,
                reason=f"approval_unresolved:{kind}",
                unresolved_approvals=unresolved,
            )
        platform_limit = PLATFORM_LIMITS[kind]
        if ceiling.limit > platform_limit:
            return PolicyDecision(
                decision=DENY,
                reason=f"ceiling_above_platform_limit:{kind}",
                unresolved_approvals=unresolved,
            )
        if value > ceiling.limit:
            return PolicyDecision(
                decision=DENY,
                reason=f"ceiling_exceeded:{kind}",
                unresolved_approvals=unresolved,
            )

    if unresolved:
        return PolicyDecision(
            decision=DENY,
            reason="approval_unresolved",
            unresolved_approvals=unresolved,
        )
    return PolicyDecision(decision=ALLOW, reason=None, unresolved_approvals=())
