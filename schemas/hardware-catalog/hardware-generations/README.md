# Hardware Generations (`UAD-E08-WP06-T01`, `#531`)

Vendor-scoped hardware generation claims with controlled vocabularies and source dates, independent of product launch dates and product family.

## Files

- `hardware-generations.schema.json`: Versioned JSON Schema contract (`1.0.0`) for `hardware_catalog` generation records.
- `e08_wp06_hardware_generations.py`: Python 3.12+ stdlib-only reference store, validator, and document loader.
- `test_e08_wp06_hardware_generations.py`: Offline synthetic test suite replaying `tests/fixtures/uad/hardware-catalog/hardware-generations.json` plus boundary and failure tests.

## Specification & Fixture

- Planning spec: [`docs/planning/hardware-catalog/hardware-generations.md`](../../../docs/planning/hardware-catalog/hardware-generations.md)
- Fixture: [`tests/fixtures/uad/hardware-catalog/hardware-generations.json`](../../../tests/fixtures/uad/hardware-catalog/hardware-generations.json)

## Run Tests

```sh
PYTHONPATH=packages pytest -p no:cacheprovider -q schemas/hardware-catalog/hardware-generations/
```
