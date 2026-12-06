# spdx-integration

SPDX integration contract (UAD-E10-WP14-T01, #723). Standard library only, Python 3.12+.

- **Contract module**: [spdx_integration.py](spdx_integration.py)
- **Pinned SPDX License List v3.29.0**: [spdx-license-list-3.29.0.json](spdx-license-list-3.29.0.json) (identifiers and deprecated flags; source tag, commit and file hashes inside)
- **Tests**: [test_spdx_integration.py](test_spdx_integration.py)
- **Schema**: [spdx-integration.schema.json](spdx-integration.schema.json)
- **Fixture**: [tests/fixtures/uad/software-catalog/spdx-integration.json](../../../tests/fixtures/uad/software-catalog/spdx-integration.json)
- **Planning spec**: [docs/planning/software-catalog/spdx-integration.md](../../../docs/planning/software-catalog/spdx-integration.md)

Rules: expressions follow the SPDX 3.0.1 grammar (precedence `+`, `WITH`, `AND`, `OR`) and keep their operators in a tree and in a canonical text that round-trips; `LicenseRef-`/`AdditionRef-` keep their document scope; unknown and deprecated identifiers follow the declared policy with an explicit status; `NOASSERTION` and `NONE` are whole values (SPDX 2.3 §7.15); parsing never verifies permission (decisions belong to #722); submitted, observed and inferred claims stay distinct; tenant/device/installation/serial/user keys are refused at any depth. This directory intentionally holds zero `__init__.py` files.

```bash
PYTHONPATH=packages PYTHONDONTWRITEBYTECODE=1 pytest -p no:cacheprovider -q schemas/software-catalog/spdx-integration/
```
