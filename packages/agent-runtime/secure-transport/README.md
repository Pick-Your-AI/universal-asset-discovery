# Secure transport — pointer

This directory intentionally contains no Python files.

Repository convention (enforced by `scripts/uad-preflight-audit.py` check 7)
forbids `.py` files inside hyphenated directory names under `packages/`.
The E03 secure-transport contract therefore lives here:

- Implementation: `packages/uad_transport/` (`transport.py`, stdlib-only,
  contract version `1.0.0`)
- Tests: `packages/uad_transport/test_secure_transport.py`
- Synthetic trust fixtures: `tests/fixtures/security/transport/`
- Contract spec: `docs/planning/e03/transport.md`

Work item: `UAD-E03-WP11-T01` (#312).
