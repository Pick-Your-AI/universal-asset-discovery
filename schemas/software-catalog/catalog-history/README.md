# catalog-history

Catalog history contract (UAD-E10-WP24-T01, #733). Standard library only, Python 3.12+.

- **Contract module**: [software_catalog_history.py](software_catalog_history.py)
- **Tests**: [test_software_catalog_history.py](test_software_catalog_history.py)
- **Schema**: [catalog-history.schema.json](catalog-history.schema.json)
- **Fixture**: [tests/fixtures/uad/software-catalog/catalog-history.json](../../../tests/fixtures/uad/software-catalog/catalog-history.json)
- **Planning spec**: [docs/planning/software-catalog/catalog-history.md](../../../docs/planning/software-catalog/catalog-history.md)

Rules: append-only edition/version/build lifecycle transitions, corrections, supersession and source release in a versioned catalog history; old redirects and observations resolve at the correct as-of date; prior license and advisory assertions are never lost on later updates; submitted, observed and inferred claims stay distinct; tenant/device/installation/serial/user keys are refused at any depth. This directory intentionally holds zero `__init__.py` files.
