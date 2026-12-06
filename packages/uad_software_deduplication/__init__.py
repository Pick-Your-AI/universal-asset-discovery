"""UAD software deduplication contract. See packages/uad_software_deduplication/README.md."""

from .software_deduplication import (
    COLLECTION,
    CONTRACT_VERSION,
    MATCH_REVISION,
    ProductRecord,
    SoftwareDeduplicator,
    find_forbidden_keys,
)

__all__ = [
    "COLLECTION",
    "CONTRACT_VERSION",
    "MATCH_REVISION",
    "ProductRecord",
    "SoftwareDeduplicator",
    "find_forbidden_keys",
]
