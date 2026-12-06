"""Read-only Folding@home v8.5 (Bastet) client discovery contract (#384).

Defines the passive discovery state machine and boundary checks: the adapter
observes only a pre-existing authorized client, sends zero command frames,
never installs/starts/configures the daemon, never enrolls an account, and
fails closed when the state snapshot is malformed. Bastet is GPL-3.0-only and
used strictly as an API reference (no linking or vendoring). Standard library
only (Python 3.12+).
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Any

CONTRACT_VERSION = (1, 0, 0)
CONTRACT_VERSION_STR = "1.0.0"

BASTET_WEBSOCKET_ENDPOINT = "ws://127.0.0.1:7396/api/websocket"
LEGACY_V7_TCP_PORT = 36330

# Bastet is GPL-3.0-only and CBang is LGPL-2.1-only. The adapter consumes the
# documented local WebSocket boundary as an API reference and never links or
# vendors either component.
LICENSE_BOUNDARY = {
    "bastet": "GPL-3.0-only",
    "cbang": "LGPL-2.1-only",
    "usage_mode": "api_reference_only",
    "link_or_vendor": False,
}


class DiscoveryState(str, Enum):
    """Read-only discovery outcomes. Every non-READY state has zero side effects."""

    MISSING = "missing"
    STOPPED = "stopped"
    UNSUPPORTED = "unsupported"
    PERMISSION_DENIED = "permission_denied"
    UNAVAILABLE = "unavailable"
    READY = "ready"


class Policy(str, Enum):
    ALLOW_PASSIVE_READ = "ALLOW_PASSIVE_READ"
    DENY_BY_DEFAULT = "DENY_BY_DEFAULT"


# Client -> backend command frames the passive adapter must never send.
FORBIDDEN_COMMANDS = frozenset({"state", "config", "link", "dump", "reset", "viz", "log"})

# "state" sub-actions that start/stop compute. Explicitly named for review.
FORBIDDEN_STATE_ACTIONS = frozenset({"fold", "pause", "finish"})

# Read-only branches present in the initial state snapshot.
ALLOWED_READ_BRANCHES = frozenset({"info", "gpus", "groups", "config", "units"})


class BoundaryError(Exception):
    """Raised when a frame or snapshot violates the passive contract."""


@dataclass(frozen=True)
class DiscoveryDecision:
    """Classification outcome plus an audit of any client side effects."""

    state: DiscoveryState
    reason: str
    side_effects: tuple[str, ...] = ()


def _is_bastet_v85(version: str | None) -> bool:
    if not version or not isinstance(version, str):
        return False
    return version.startswith("8.")


def classify_cmd(cmd: str, action: str | None = None) -> Policy:
    """Classify a client->backend command frame (deny-by-default)."""
    if cmd in FORBIDDEN_COMMANDS:
        return Policy.DENY_BY_DEFAULT
    if cmd == "state" and action in FORBIDDEN_STATE_ACTIONS:
        return Policy.DENY_BY_DEFAULT
    return Policy.DENY_BY_DEFAULT


def is_forbidden_state_action(action: str) -> bool:
    """True for compute start/stop actions (fold, pause, finish)."""
    return action in FORBIDDEN_STATE_ACTIONS


def assert_passive_frame(frame: Any) -> None:
    """Reject any client->backend command frame; the adapter is receive-only."""
    if isinstance(frame, dict) and "cmd" in frame:
        raise BoundaryError(f"command frame forbidden in passive discovery: {frame.get('cmd')!r}")


def validate_state_snapshot(snapshot: Any) -> dict:
    """Fail-closed schema check for the initial Bastet state snapshot."""
    if not isinstance(snapshot, dict):
        raise BoundaryError("state snapshot must be a JSON object")
    if "info" not in snapshot or not isinstance(snapshot["info"], dict):
        raise BoundaryError("state snapshot is missing the required 'info' object")
    info = snapshot["info"]
    if "version" not in info or not isinstance(info["version"], str) or not info["version"]:
        raise BoundaryError("state snapshot 'info.version' must be a non-empty string")
    return snapshot


def assess_client(evidence: dict) -> DiscoveryDecision:
    """Classify the client from observed evidence without any side effect.

    The adapter never installs, starts, or configures the daemon, never
    enrolls an account, never edits ``config.xml``, and never falls back to
    the unverified legacy v7 TCP transport.
    """
    installed = evidence.get("installed", False)
    running = evidence.get("running", False)
    version = evidence.get("version")
    reachable = evidence.get("reachable", False)
    origin_rejected = evidence.get("origin_rejected", False)

    if not installed:
        return DiscoveryDecision(
            DiscoveryState.MISSING,
            "fah-client not installed; no install attempted",
        )
    if not running:
        return DiscoveryDecision(
            DiscoveryState.STOPPED,
            "fah-client installed but not running; no start attempted",
        )
    if not _is_bastet_v85(version):
        return DiscoveryDecision(
            DiscoveryState.UNSUPPORTED,
            f"version {version!r} is not verified v8.5 Bastet; passive access not proven",
        )
    if not reachable:
        return DiscoveryDecision(
            DiscoveryState.UNAVAILABLE,
            "endpoint unreachable; no legacy v7 port 36330 fallback attempted",
        )
    if origin_rejected:
        return DiscoveryDecision(
            DiscoveryState.PERMISSION_DENIED,
            "Origin/CORS rejected; config.xml never edited",
        )
    return DiscoveryDecision(
        DiscoveryState.READY,
        "passive snapshot read available (receive initial state, then close)",
    )
