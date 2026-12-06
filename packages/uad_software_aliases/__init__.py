"""UAD software aliases contract. See packages/uad_software_aliases/README.md."""

from .software_aliases import (
    CONTRACT_VERSION,
    COLLECTION,
    VALID_CLAIM_ORIGINS,
    VALID_SCOPES,
    SoftwareAliasRegistry,
    find_forbidden_keys,
    normalize_display_name,
)

__all__ = [
    "CONTRACT_VERSION",
    "COLLECTION",
    "VALID_CLAIM_ORIGINS",
    "VALID_SCOPES",
    "SoftwareAliasRegistry",
    "find_forbidden_keys",
    "normalize_display_name",
]
