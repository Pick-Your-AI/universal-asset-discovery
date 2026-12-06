# Usage telemetry

Contract directory for the minimized, privacy-safe usage telemetry schema
(`UAD-E07-WP12-T01`, #517).

- `usage_telemetry.py` — allowlisted operational categories with documented
  units/time buckets/allowed purposes, consent gate (defaults OFF), fail-closed
  rejection of sensitive keys (no titles, commands, keystrokes, or content),
  negative-value/skew/retention validation, and tenant-scoped aggregation.
- `test_usage_telemetry.py` — offline contract tests driven by
  `tests/fixtures/uad/tenant-device/usage-telemetry.json`.

This directory is hyphenated and is imported flat (`from usage_telemetry import ...`),
matching the sibling `device-observations` contract. The planning document lives
at `docs/planning/tenant-device/usage-telemetry.md`.
