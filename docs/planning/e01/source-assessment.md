# E01 Source Capability Assessment: Inputs, Expected Outputs and Owner Gates

- **Issue:** [#188](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/188) (`UAD-E01-WP07-T01`)
- **Opens:** E01 product foundation (parent `UAD-E01-WP07` #64)
- **Contract:** versioned rubric scoring candidate sources on exposed data, installation and join permissions, redistribution license and attribution; comparison never changes source systems
- **Test suite:** `docs/planning/e01/test_e01_source_assessment.py`
- **Boundary:** synthetic inputs only. No live network or endpoint calls, no tokens or secrets committed. The assessment is read-only: no installs, no mutations, no execution.

## 1. Purpose

Score each candidate source against a versioned rubric so a reviewer can recompute every result from pinned docs/code and spot invented columns. Scores carry source evidence, coverage, and an explicit reason whenever a dimension is unsupported or unknown.

## 2. Rubric

<!-- BEGIN rubric -->
| Dimension | Question answered |
| --- | --- |
| exposed_data | which asset facts the source exposes passively |
| install_permissions | privileges needed to install/run the source |
| join_permissions | privileges and keys needed to join its data with other sources |
| redistribution_license | license terms for redistributing the source's data/output |
| attribution | attribution obligation attached to that license |
<!-- END rubric -->

Rubric version `1.0.0`. Every score entry names its dimension, value, evidence (pinned doc/code reference), and coverage.

## 3. Scoring rules

<!-- BEGIN scoring -->
- Evidence must point into the pinned references; a reference outside the pin set is rejected (`unpinned_evidence`).
- A column cited by a score that is not in the source's approved column set is flagged (`invented_column`).
- An unsupported dimension records `unsupported` plus an explicit reason; an unknown dimension records `unknown` plus an explicit reason — never a silent gap.
- The total score is the deterministic sum of dimension values; a reviewer recomputes it and must arrive at the recorded total.
- Assessment actions are read-only: install, mutate, execute and uninstall actions are forbidden and never recorded.
<!-- END scoring -->

## 4. Verification

```text
PYTHONPATH=packages PYTHONDONTWRITEBYTECODE=1 pytest -p no:cacheprovider -q docs/planning/e01/
PYTHONDONTWRITEBYTECODE=1 python3 -B scripts/validation/validate_artifacts.py
git diff --check main...HEAD
python3 /tmp/uad-preflight-audit.py . main
```
