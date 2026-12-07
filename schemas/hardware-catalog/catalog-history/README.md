# Hardware Catalog History (`UAD-E08-WP27-T01`)

Reference schema and append-only bitemporal history store (`e08_wp27_catalog_history.py`) for `hardware_catalog` product and revision transitions, snapshot IDs, merges/unmerges, corrections, effective vs. ingest times, and canonical snapshot comparisons (`#605`, `UAD-E08-WP27-T01`).

## Files

- **Schema**: `schemas/hardware-catalog/catalog-history/schema.v1.json`
- **Implementation**: `schemas/hardware-catalog/catalog-history/e08_wp27_catalog_history.py`
- **Tests**: `schemas/hardware-catalog/catalog-history/test_e08_wp27_catalog_history.py`
- **Spec Doc**: `docs/planning/hardware-catalog/catalog-history.md`
- **Fixture**: `tests/fixtures/uad/hardware-catalog/catalog-history.json`

## Verification

```sh
PYTHONPATH=packages /tmp/uad-pytest-venv/bin/pytest -p no:cacheprovider -q schemas/hardware-catalog/catalog-history/
```
