# Lifecycle Information (`UAD-E10-WP20-T01`)

- **Issue:** [#729](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/729)
- **Module:** `schemas/software-catalog/lifecycle-information/lifecycle_information.py` (zero `__init__.py`, unique basenames)
- **Schema:** `schemas/software-catalog/lifecycle-information/lifecycle-information.schema.json`
- **Fixture:** `tests/fixtures/uad/software-catalog/lifecycle-information.json` (synthetic only, zero secrets)
- **Depends on:** [end-of-life information](end-of-life-information.md) (#728)

## 1. Purpose

Model release phases and status with provenance, as-of times and clear screening for prerelease/yanked, maintained or archived releases. No EOL date is inferred here; EOL dates belong to the end-of-life-information contract (#728). Status changes are traceable, and simultaneous branch cohorts can carry different lifecycle states.

## 2. Statuses and screening

<!-- BEGIN statuses -->
| Status | Screening |
| --- | --- |
| prerelease | screened |
| maintained | clear |
| archived | clear |
| yanked | screened |
| restored | clear |
| unknown | clear |
<!-- END statuses -->

## 3. Input and output contract

<!-- BEGIN contract -->
- A claim requires: product, version, status, claim_origin (submitted | observed | inferred), source, as_of; cohort optional.
- Every apply appends a status_change record (from_status, to_status, as_of, claim_origin, source, cohort); history is never overwritten.
- A resolution returns the current status, the screened flag, the claim origin, the as-of time, and the full change history.
- Forbidden keys (tenant, device, installation, user, serial) are refused at any depth by the #714 scan.
<!-- END contract -->

## 4. Rules

<!-- BEGIN rules -->
- No EOL date is inferred: lifecycle state never synthesizes a date.
- Submitted, observed and inferred claims stay distinct; the resolution reports the claim origin.
- Branch cohorts (e.g. LTS vs rolling) resolve independently and never overwrite each other's history.
<!-- END rules -->

## 5. Verification

```text
PYTHONPATH=packages PYTHONDONTWRITEBYTECODE=1 pytest -p no:cacheprovider -q schemas/software-catalog/
PYTHONDONTWRITEBYTECODE=1 python3 -B scripts/validation/validate_artifacts.py
git diff --check main...HEAD
python3 /tmp/uad-preflight-audit.py . main
```
