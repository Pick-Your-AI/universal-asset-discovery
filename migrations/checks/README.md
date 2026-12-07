# Migration Journal Validation Checks

- **Work items:** `UAD-E17-WP09` ([#1265](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1265)) · `UAD-E17-WP09-T01` ([#1286](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1286)) · `UAD-E17-WP09-T01-ST01` ([#1309](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1309))
- **Contract documentation:** [`docs/release/gate-schema-changes-with-versioned-journal-valid.md`](../../docs/release/gate-schema-changes-with-versioned-journal-valid.md)

## Contents

- `e17_wp09_gate_schema_changes_with_versioned_journal_valid.py` — Versioned journal validator, expand/contract compatibility gate, single-run lease guard, lock-deadline enforcer, and disposable three-schema offline runner (Python 3.12+ stdlib only).
- `policy.json` — Machine-readable policy declaring migration/reader roles, lock/statement deadlines, single-run lease TTL bounds, compatibility window rules, and passive-discovery invariants.
- `fixtures/` — Synthetic N-1 snapshot (`n_minus_1_snapshot.json`), versioned reader queries (`readers.json`), and numbered expand/contract releases (`releases/0001_*`..`0003_*`).

## Quick Verification

```sh
python3 -B migrations/checks/e17_wp09_gate_schema_changes_with_versioned_journal_valid.py --check-only
python3 -B migrations/checks/e17_wp09_gate_schema_changes_with_versioned_journal_valid.py --check-only --json
PYTHONPATH=packages /tmp/uad-pytest-venv/bin/pytest -p no:cacheprovider -q tests/contracts/test_e17_wp09_gate_schema_changes_with_versioned_journal_valid.py
```
