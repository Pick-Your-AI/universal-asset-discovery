# Hardware aliases

Contract directory for hardware synonyms and rebrands (`UAD-E08-WP19-T01`, #597).

- `hardware_aliases.py` — the registry: locale, source, validity, alias type, and
  target entity type per alias; raw and normalized forms stored separately;
  collision-safe lookups; forbidden unit/tenant keys refused at admission.
- `hardware-aliases.schema.json` — JSON Schema (2020-12) for one alias record.
- `test_hardware_aliases.py` — offline contract tests driven by
  `tests/fixtures/uad/hardware-catalog/hardware-aliases.json`.

This directory is hyphenated and is imported flat (`from hardware_aliases import ...`),
matching the sibling schema contracts. The planning document lives at
`docs/planning/hardware-catalog/hardware-aliases.md`.
