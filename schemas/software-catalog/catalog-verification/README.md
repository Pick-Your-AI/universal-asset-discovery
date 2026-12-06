# catalog-verification

Catalog verification contract (UAD-E10-WP23-T01, #732). Standard library only, Python 3.12+.

- **Contract module**: [catalog_verification.py](catalog_verification.py)
- **Tests**: [test_catalog_verification.py](test_catalog_verification.py)
- **Schema**: [catalog-verification.schema.json](catalog-verification.schema.json)
- **Fixture**: [tests/fixtures/uad/software-catalog/catalog-verification.json](../../../tests/fixtures/uad/software-catalog/catalog-verification.json)
- **Planning spec**: [docs/planning/software-catalog/catalog-verification.md](../../../docs/planning/software-catalog/catalog-verification.md)

Rules: version and build resolve only through the version matcher (#726), and an incomplete match stays unresolved; digests match only when two or more distinct non-inferred sources agree for the same scope; signatures are recorded with their scope and never treated as verified; competing license declarations are all kept and a reviewer selects one; unsupported claims are listed independently; a `verified` decision is refused while anything blocks it; submitted, observed and inferred claims stay distinct; tenant/device/installation/serial/user keys are refused at any depth (#731 rule). This directory intentionally holds zero `__init__.py` files.

```bash
PYTHONPATH=packages PYTHONDONTWRITEBYTECODE=1 pytest -p no:cacheprovider -q schemas/software-catalog/catalog-verification/
```
