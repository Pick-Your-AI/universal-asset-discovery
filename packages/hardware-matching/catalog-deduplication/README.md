# catalog-deduplication

The importable implementation of the hardware catalog deduplication contract (`UAD-E08-WP24-T01`, #602) lives in the underscored package:

- Modules and tests: `packages/uad_hardware_catalog_deduplication/` (`e08_wp24_catalog_deduplication.py`, `tests/test_e08_wp24_catalog_deduplication.py`)
- Specification: `docs/planning/hardware-catalog/catalog-deduplication.md`
- Synthetic fixture: `tests/fixtures/uad/hardware-catalog/catalog-deduplication.json`

This directory intentionally contains zero Python files because Python cannot import hyphenated directory names directly.
