# Collector scheduling — pointer

This directory intentionally contains no Python files.

Repository convention (enforced by `scripts/uad-preflight-audit.py` check 7)
forbids `.py` files inside hyphenated directory names under `packages/`.
The E03 collector scheduling contract therefore lives here:

- Implementation: `packages/uad_collector_scheduling/`
  (`collector_scheduling.py`, stdlib-only, contract version `1.0.0`)
- Tests: `packages/uad_collector_scheduling/tests/test_collector_scheduling.py`
- Synthetic fixtures: `tests/fixtures/planning/e03/collector-scheduling.json`
- Contract spec: `docs/planning/e03/schedule.md`

Work item: `UAD-E03-WP07-T01` (#304).
