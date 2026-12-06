# E00 Architecture Decision Record Process

- **Issue:** [#170](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/170) (`UAD-E00-WP11-T01`)
- **Opens:** E00 foundation (parent `UAD-E00-WP11` #54)
- **Contract:** architecture decision record template, index, status rubric and lint, offline-replayable
- **Test suite:** `docs/planning/e00/test_e00_adr_process.py`
- **Boundary:** synthetic inputs only. No live network, no tokens or secrets committed.

## 1. Purpose

Record architecture decisions with alternatives, criteria, owners, review
state and supersession. Unresolved licensing and privileges are kept as
**separate** decisions, never folded into one ADR.

## 2. ADR record

Each record carries:

| Field | Meaning |
| --- | --- |
| `adr_id` | Stable id (`ADR-0001`) |
| `title` | Decision title |
| `status` | `proposed` / `accepted` / `superseded` / `rejected` |
| `decision_date` | Date the decision was made (`null` while `proposed`) |
| `alternatives` | Considered options (non-empty; a lint error if empty) |
| `criteria` | Evaluation criteria |
| `owners` | Decision owners |
| `review_state` | Review state (`in_review` / `approved`) |
| `supersedes` | ADR ids this decision supersedes |
| `evidence_links` | Links to the decision evidence |

## 3. ADR template

```text
# ADR-<NNNN> — <title>

Status: proposed | accepted | superseded | rejected
Decision date: <YYYY-MM-DD> | (null while proposed)

## Context
## Alternatives
## Decision criteria
## Decision
## Owners and review
## Supersession
## Consequences
## Evidence links
```

## 4. Index

The ADR index is the ordered `ADR-NNNN` list. A decision that supersedes
another records the superseded id in `supersedes`; a superseded decision
points forward via `superseded_by` in its supersession section.

## 5. Status transition rubric

| From | To | Required |
| --- | --- | --- |
| `proposed` | `accepted` | decision date + owners + evidence links |
| `accepted` | `superseded` | a newer ADR records it in `supersedes` |
| `accepted` | `rejected` | explicit rejection with owners + evidence |
| `proposed` / `accepted` / `superseded` / `rejected` | — | transitions outside the rubric are refused |

## 6. Lint rules

`lint(adrs)` returns errors; a valid set returns `[]`:

- `missing_alternatives` — an ADR with no alternatives.
- `broken_supersedes_chain` — `supersedes` references a missing ADR id.
- `supersedes_cycle` — two ADRs that supersede each other.

## 7. Relation to the three collections

ADR process metadata is a governance artifact only. It does not touch the data
plane: PostgreSQL separation of `user_data`, `hardware_catalog`, and
`software_catalog` and all passive-discovery boundaries follow the
[three collections](../../architecture/three-collections.md) contract
unchanged.

## 8. Verification

```text
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=packages pytest -p no:cacheprovider -q docs/planning/e00/
PYTHONDONTWRITEBYTECODE=1 python3 -B scripts/validation/validate_artifacts.py
git diff --check main...HEAD
python3 /tmp/uad-preflight-audit.py <worktree> main
```
