# licensing-metadata

Licensing metadata contract (UAD-E10-WP13-T01, #722). Standard library only, Python 3.12+.

- **Contract module**: [licensing_metadata.py](licensing_metadata.py)
- **Tests**: [test_licensing_metadata.py](test_licensing_metadata.py)
- **Schema**: [licensing-metadata.schema.json](licensing-metadata.schema.json)
- **Fixture**: [tests/fixtures/uad/software-catalog/licensing-metadata.json](../../../tests/fixtures/uad/software-catalog/licensing-metadata.json)
- **Planning spec**: [docs/planning/software-catalog/licensing-metadata.md](../../../docs/planning/software-catalog/licensing-metadata.md)

Rules: declared license claims stay separate from concluded review, attribution, source revision and the redistribution/commercial decision; public access is not a grant; submitted, observed and inferred claims stay distinct; unknown or custom licenses hold decisions; tenant/device/installation/serial/user keys are refused at any depth. This directory intentionally holds zero `__init__.py` files (flat unique basenames per the task).
