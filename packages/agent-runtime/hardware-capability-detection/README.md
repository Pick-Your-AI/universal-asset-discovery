# Hardware capability detection — pointer

This directory intentionally contains no Python files.

Repository convention (enforced by `scripts/uad-preflight-audit.py` check 7)
forbids `.py` files inside hyphenated directory names under `packages/`.
The E03 hardware capability detection contract therefore lives here:

- Implementation: `packages/uad_hardware_capability_detection/`
  (`hardware_capability_detection.py`, stdlib-only, contract version `1.0.0`)
- Tests: `packages/uad_hardware_capability_detection/tests/test_hardware_capability_detection.py`
- Synthetic fixtures: `tests/fixtures/planning/e03/hardware-detection.json`
- Contract spec: `docs/planning/e03/hardware-detection.md`

Work item: `UAD-E03-WP05-T01` (#300).
