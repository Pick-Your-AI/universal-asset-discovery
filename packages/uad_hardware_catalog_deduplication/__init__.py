"""Hardware catalog deduplication package (UAD-E08-WP24-T01, #602)."""

from .e08_wp24_catalog_deduplication import (
    ALGORITHM_REVISION,
    COLLECTION,
    CONTRACT_VERSION,
    HardwareCatalogDeduplicator,
    find_forbidden_keys,
    find_source_byte_keys,
    normalize_form,
)

__all__ = [
    "ALGORITHM_REVISION",
    "COLLECTION",
    "CONTRACT_VERSION",
    "HardwareCatalogDeduplicator",
    "find_forbidden_keys",
    "find_source_byte_keys",
    "normalize_form",
]
