# Hardware observations

Contract directory for per-device observed hardware facts (`UAD-E07-WP10-T01`, #515).

- `hardware_observations.py` — typed hardware facts with per-field provenance,
  verification states, optional confidence, slot/component lineage, nullable
  catalog revision pointers (exact / no_match / ambiguous), serial-like
  exclusion at admission, and redaction at the catalog boundary.
- `test_hardware_observations.py` — offline contract tests driven by
  `tests/fixtures/uad/tenant-device/hardware-observations.json`.

This directory is hyphenated and is imported flat (`from hardware_observations import ...`),
matching the sibling `device-observations` contract. The planning document lives
at `docs/planning/tenant-device/hardware-observations.md`.
