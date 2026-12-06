# Software Versions Catalog (`UAD-E10-WP05-T01`)

Raw release versions under software products, with ecosystem-aware version states and comparison. Zero device installation state.

- **Resolver**: [software_versions.py](software_versions.py)
- **Contract**: [software-versions.schema.json](software-versions.schema.json)
- **Tests**: [test_software_versions.py](test_software_versions.py)
- **Fixture**: [tests/fixtures/uad/software-catalog/versions.json](../../../tests/fixtures/uad/software-catalog/versions.json)
- **Planning spec**: [docs/planning/software-catalog/versions.md](../../../docs/planning/software-catalog/versions.md)

Key rules:

- Raw version strings are always preserved exactly — build metadata, Debian epochs, prerelease/postrelease markers and leading-zero vendor versions are never rewritten or coerced.
- Version state is comparable, opaque or unparseable, derived from the merged sibling comparator in package-identifiers; comparison always delegates to that single ordering implementation. No global coercion to SemVer.
- Claims keep explicit origins (submitted/observed/inferred).
- software_catalog refuses installation, device, tenant and user keys at any depth.
