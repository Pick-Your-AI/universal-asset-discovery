"""UAD agent authentication contract. See packages/uad_agent_authentication/README.md."""

from .agent_authentication import (
    CONTRACT_VERSION,
    SHORT_TTL_SECONDS,
    VALID_ROLES,
    AgentAuthStore,
    assert_no_secret_in_diagnostic,
    find_secret_keys,
)

__all__ = [
    "CONTRACT_VERSION",
    "SHORT_TTL_SECONDS",
    "VALID_ROLES",
    "AgentAuthStore",
    "assert_no_secret_in_diagnostic",
    "find_secret_keys",
]
