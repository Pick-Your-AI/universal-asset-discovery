# security-advisory-references

Security advisory references contract (UAD-E10-WP21-T01, #730). Standard library only, Python 3.12+.

- **Contract module**: [security_advisory_references.py](security_advisory_references.py)
- **Tests**: [test_security_advisory_references.py](test_security_advisory_references.py)
- **Schema**: [security-advisory-references.schema.json](security-advisory-references.schema.json) (pinned OSV schema revision 1.6.2)
- **Fixture**: [tests/fixtures/uad/software-catalog/security-advisory-references.json](../../../tests/fixtures/uad/software-catalog/security-advisory-references.json)
- **Planning spec**: [docs/planning/software-catalog/security-advisory-references.md](../../../docs/planning/software-catalog/security-advisory-references.md)

Rules: link official advisory IDs and aliases to exact ecosystem package version ranges with match status and evidence timestamp; no live probing or vulnerability reproduction; unknown advisories refuse and inapplicable packages stay inapplicable (no inference); withdrawn or updated references preserve their historic record; submitted, observed and inferred claims stay distinct; tenant/device/installation/serial/user keys are refused at any depth. Version range evaluation reuses the #721 comparator via importlib with `sys.modules[spec.name]` registered before exec_module. This directory intentionally holds zero `__init__.py` files.
