"""UAD agent updates contract. See packages/uad_agent_updates/README.md."""

from .agent_updates import (
    AGENT_SCOPE,
    CONTRACT_VERSION,
    VALID_CHANNELS,
    AgentUpdateStore,
    parse_version,
    run_fixture,
    sign_manifest,
    verify_signature,
)

__all__ = [
    "AGENT_SCOPE",
    "CONTRACT_VERSION",
    "VALID_CHANNELS",
    "AgentUpdateStore",
    "parse_version",
    "run_fixture",
    "sign_manifest",
    "verify_signature",
]
