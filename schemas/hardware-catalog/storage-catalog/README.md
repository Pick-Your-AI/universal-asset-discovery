# UAD Storage Catalog (`UAD-E08-WP11-T01`)

Versioned contract (`schema.v1.json`) and Python 3.12+ stdlib reference store
(`e08_wp11_storage_catalog.py`) for `hardware_catalog` storage drive and
component products (#589).

- **Specification**: `docs/planning/hardware-catalog/storage-catalog.md`
- **Synthetic fixture**: `tests/fixtures/uad/hardware-catalog/storage-catalog.json`
- **Tests**: `schemas/hardware-catalog/storage-catalog/test_e08_wp11_storage_catalog.py`

Run tests offline:

```sh
PYTHONPATH=packages pytest -p no:cacheprovider -q schemas/hardware-catalog/storage-catalog/
```
