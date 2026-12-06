# Software Editions (`UAD-E10-WP04-T01`)

Editions and product tiers under software products (#668), backed by publisher evidence and applicability. Standard library only, Python 3.12+. Zero device installation state.

- **Contract module**: [software_editions.py](software_editions.py)
- **Schema**: [software-editions.schema.json](software-editions.schema.json)
- **Tests**: [test_software_editions.py](test_software_editions.py)
- **Fixture**: [tests/fixtures/uad/software-catalog/editions.json](../../../tests/fixtures/uad/software-catalog/editions.json)
- **Planning spec**: [docs/planning/software-catalog/editions.md](../../../docs/planning/software-catalog/editions.md)

Key rules:

- Three separate qualifiers per release: `ui_edition` (what the product presents), `package_flavor` (how it is packaged) and `license_rights` (the contractual rights tier). License rights are never taken from the edition.
- An edition id is uuid5 over product id and a stable slug; renaming keeps the id and the name history, and former names still resolve.
- Registering or renaming an edition needs publisher evidence; each edition states the versions and platforms it applies to.
- Unknown stays unknown, with an explicit status (`no_claim`, `inferred_only`, `conflicting`, `unregistered_name`, `not_applicable`).
- The same version with a different qualifier is a different variant; variants are never consolidated automatically.
- Submitted, observed and inferred claims stay distinct; inferred claims never set a value.
- Tenant, device, installation and serial keys are refused at any depth. This directory intentionally holds zero `__init__.py` files.

```bash
PYTHONPATH=packages PYTHONDONTWRITEBYTECODE=1 pytest -p no:cacheprovider -q schemas/software-catalog/editions/
```
