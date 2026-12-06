"""UAD software product matching contract. See packages/uad_software_product_matching/README.md."""

from .software_product_matching import (
    CONFIDENCE_BY_METHOD,
    CONTRACT_VERSION,
    COLLECTION,
    MATCH_REVISION,
    SoftwareProductMatcher,
    find_forbidden_keys,
)

__all__ = [
    "CONFIDENCE_BY_METHOD",
    "CONTRACT_VERSION",
    "COLLECTION",
    "MATCH_REVISION",
    "SoftwareProductMatcher",
    "find_forbidden_keys",
]
