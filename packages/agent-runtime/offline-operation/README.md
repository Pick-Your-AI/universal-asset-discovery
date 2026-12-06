# Offline operation — pointer

This directory intentionally contains no Python files.

Repository convention (enforced by `scripts/uad-preflight-audit.py` check 7)
forbids `.py` files inside hyphenated directory names under `packages/`.
The E03 offline operation contract therefore lives here:

- Implementation: `packages/uad_offline_operation/`
  (`offline_operation.py`, stdlib-only, contract version `1.0.0`)
- Tests: `packages/uad_offline_operation/tests/test_offline_operation.py`
- Synthetic fixtures: `tests/fixtures/planning/e03/offline-operation.json`
- Contract spec: `docs/planning/e03/offline.md`

Work item: `UAD-E03-WP10-T01` (#310).
