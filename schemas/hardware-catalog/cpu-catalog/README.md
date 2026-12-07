# UAD CPU Catalog (`UAD-E08-WP08-T01`)

Contract and stdlib-only reference implementation for `schemas/hardware-catalog/cpu-catalog` (#586).

- **JSON Schema**: [`cpu-catalog.schema.json`](cpu-catalog.schema.json)
- **Implementation**: [`e08_wp08_cpu_catalog.py`](e08_wp08_cpu_catalog.py)
- **Tests**: [`test_e08_wp08_cpu_catalog.py`](test_e08_wp08_cpu_catalog.py)
- **Planning Spec**: [`docs/planning/hardware-catalog/cpu-catalog.md`](../../../docs/planning/hardware-catalog/cpu-catalog.md)
- **Synthetic Fixture**: [`tests/fixtures/uad/hardware-catalog/cpu-catalog.json`](../../../tests/fixtures/uad/hardware-catalog/cpu-catalog.json)

Run tests offline:

```sh
PYTHONPATH=packages pytest -p no:cacheprovider -q schemas/hardware-catalog/cpu-catalog/
```
