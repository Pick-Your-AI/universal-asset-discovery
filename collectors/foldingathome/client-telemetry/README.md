# Folding@home Client Telemetry (`UAD-E05-WP10-T01`)

Passive parser for bounded Folding@home v8.5 (Bastet) client status/health/connection telemetry. Receive-only: the adapter validates an already-received state snapshot with the sibling client contract (#384) and emits allowlisted minimal safe fields with explicit dispositions and a minimized lineage digest.

- **Parser**: [fah_telemetry.py](fah_telemetry.py)
- **Tests**: [test_fah_telemetry.py](test_fah_telemetry.py)
- **Fixture**: [tests/fixtures/planning/e05/telemetry.json](../../../tests/fixtures/planning/e05/telemetry.json)
- **Planning spec**: [docs/planning/e05/telemetry.md](../../../docs/planning/e05/telemetry.md)

Privacy: donor/account identity, raw work units, project data, credentials, tokens and network identity are forbidden at any depth and never enter the emitted record. Control plane: zero command frames, zero sockets, zero websocket/HTTP client imports.
