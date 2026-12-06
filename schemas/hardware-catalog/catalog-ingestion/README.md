# Hardware Catalog Ingestion (`UAD-E08-WP21-T01`)

Reference schema and validator (`e08_wp21_catalog_ingestion.py`) for
`hardware_catalog` source snapshot staging, quarantine, promotion, and
provenance lineage (`#599`, `UAD-E08-WP21-T01`).

## Files

- **Schema**: `schemas/hardware-catalog/catalog-ingestion/schema.v1.json`
- **Implementation**: `schemas/hardware-catalog/catalog-ingestion/e08_wp21_catalog_ingestion.py`
- **Tests**: `schemas/hardware-catalog/catalog-ingestion/test_e08_wp21_catalog_ingestion.py`
- **Spec Doc**: `docs/planning/hardware-catalog/catalog-ingestion.md`
- **Fixture**: `tests/fixtures/uad/hardware-catalog/catalog-ingestion.json`

## Verification

```sh
PYTHONPATH=packages /tmp/uad-pytest-venv/bin/pytest -p no:cacheprovider -q schemas/hardware-catalog/catalog-ingestion/
```
