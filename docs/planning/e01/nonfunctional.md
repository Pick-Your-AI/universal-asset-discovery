# E01 Nonfunctional Requirements

- **Issue:** [#225](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/225) (`UAD-E01-WP15-T01`)
- **Opens:** E01 product definition (parent `UAD-E01-WP15` #72)
- **Contract:** privacy isolation, availability, durability, diagnostics and maintainability
- **Test suite:** `docs/planning/e01/test_e01_nonfunctional.py`
- **Boundary:** synthetic inputs only. No live network, no tokens or secrets.

## 1. Purpose

Specify privacy isolation, availability, durability, diagnostics and
maintainability requirements with a target, owner and measurement. Publish a
requirements table that distinguishes hard constraints from SLOs that are not
yet agreed.

## 2. Distinguishing constraints from SLOs

- **Constraint** — a hard, always-verifiable rule. Violations are defects, not
  degraded service.
- **SLO not yet agreed** — a service-level objective whose target and
  measurement are captured but whose committed threshold is still open. An
  open SLO is never treated as a breach; it stays open until agreed.

## 3. Requirements table

| ID | Category | Target | Owner | Measurement | Status |
| --- | --- | --- | --- | --- | --- |
| NFR-PRI-1 | privacy isolation | No cross-tenant reads | privacy | tenant scoping enforced on every user_data query | constraint |
| NFR-PRI-2 | privacy isolation | Catalog writers see no unit identifiers | privacy | unit-key scan on catalog writes | constraint |
| NFR-AVA-1 | availability | 99.9% monthly ingest availability | platform | successful / total ingest requests | SLO not yet agreed |
| NFR-DUR-1 | durability | No observation loss after acknowledgement | platform | ack-vs-stored reconciliation | constraint |
| NFR-DUR-2 | durability | p95 ingest backlog below 1000 records | platform | queue depth p95 | SLO not yet agreed |
| NFR-DIA-1 | diagnostics | Every observation traceable to its source | platform | provenance envelope presence | constraint |
| NFR-MNT-1 | maintainability | Collector/schema versions within supported norms | platform | version skew against supported set | constraint |
| NFR-MNT-2 | maintainability | p95 deploy rollback below 30 minutes | platform | rollback duration | SLO not yet agreed |

## 4. Diagnostic tracing

- **Outage** and **backlog** are traced to their norm when the SLO is agreed;
  when the SLO is not yet agreed the finding stays `open`.
- **Version skew** is traced against the supported-version norm (a constraint)
  and reported as `within_norm` or `skewed`.

## 5. Relation to the three collections

Nonfunctional requirements apply across `user_data`, `hardware_catalog` and
`software_catalog` per the [three collections](../../architecture/three-collections.md)
contract; privacy isolation is the strongest boundary (unit records stay in
`user_data`).

## 6. Verification

```text
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=packages pytest -p no:cacheprovider -q docs/planning/e01/
PYTHONDONTWRITEBYTECODE=1 python3 -B scripts/validation/validate_artifacts.py
git diff --check main...HEAD
python3 /tmp/uad-preflight-audit.py <worktree> main
```
