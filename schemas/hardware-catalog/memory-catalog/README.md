# UAD Memory Catalog (`UAD-E08-WP10-T01`, `#588`)

Product-level memory catalog contract for `hardware_catalog`.

- **Schema**: `schema.v1.json` (JSON Schema Draft 2020-12)
- **Reference Implementation & Validator**: `e08_wp10_memory_catalog.py` (Python 3.12+ stdlib only)
- **Specification**: `docs/planning/hardware-catalog/memory-catalog.md`
- **Synthetic Fixture**: `tests/fixtures/uad/hardware-catalog/memory-catalog.json`
- **Tests**: `test_e08_wp10_memory_catalog.py`

## Verification

```sh
PYTHONPATH=packages /tmp/uad-pytest-venv/bin/pytest -p no:cacheprovider -q schemas/hardware-catalog/memory-catalog/
```
