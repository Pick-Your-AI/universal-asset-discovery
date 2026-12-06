# Hardware Specifications (`UAD-E08-WP20-T01`)

Reference schema and validator (`e08_wp20_hardware_specifications.py`) for
`hardware_catalog` typed specification claims (`#598`, `UAD-E08-WP20-T01`).

## Files

- **Schema**: `schemas/hardware-catalog/hardware-specifications/schema.v1.json`
- **Implementation**: `schemas/hardware-catalog/hardware-specifications/e08_wp20_hardware_specifications.py`
- **Tests**: `schemas/hardware-catalog/hardware-specifications/test_e08_wp20_hardware_specifications.py`
- **Spec Doc**: `docs/planning/hardware-catalog/hardware-specifications.md`
- **Fixture**: `tests/fixtures/uad/hardware-catalog/hardware-specifications.json`

## Verification

```sh
PYTHONPATH=packages pytest -p no:cacheprovider -q schemas/hardware-catalog/hardware-specifications/
```
