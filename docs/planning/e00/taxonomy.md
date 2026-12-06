# E00 Taxonomy: Labels and Issue Types

- **Issue:** [#162](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/162) (`UAD-E00-WP07-T01`)
- **Opens:** E00 foundation (parent `UAD-E00-WP07` #50)
- **Contract:** issue types and labels by work kind, phase, status and risk; org types separated from repo labels; offline-replayable
- **Test suite:** `docs/planning/e00/test_e00_taxonomy.py`
- **Boundary:** synthetic inputs only. No live network or GitHub API calls, no tokens or secrets committed. This contract defines names, never mutates GitHub state.

## 1. Purpose

Define the issue taxonomy across four dimensions — work kind, phase, status and risk — with expected colors, descriptions and stable slugs, plus a migration mapping from legacy names. Work-kind and status entries are **organization issue types**; phase, source and risk entries are **repository labels**. The two namespaces never mix, conflicting labels are rejected, duplicate slugs are detected, exclusive status pairs are enforced, and unknown legacy types map to manual approval.

## 2. Organization issue types (work kind + status)

Work kind — exactly one per issue:

| Slug | Name | Color | Description |
| --- | --- | --- | --- |
| `kind-program` | Program | `0e8a16` | Top-level program issue owning the whole delivery |
| `kind-epic` | Epic | `3fb950` | Epic grouping related work packages |
| `kind-feature` | Feature | `bfd4f2` | User-visible capability work package |
| `kind-task` | Task | `d4c5f9` | Independently executable unit of work |
| `kind-subtask` | Subtask | `fbe8ea` | Nested step below a task |
| `kind-validation` | Validation | `e3b341` | Verification-only work |

Status — **exclusive**: exactly one per issue; two statuses on one issue are a conflict:

| Slug | Name | Color | Description |
| --- | --- | --- | --- |
| `status-backlog` | Backlog | `d4c5f9` | Captured, not yet ready |
| `status-ready` | Ready | `1f883d` | Approved and unblocked for work |
| `status-in-progress` | In Progress | `bfd4f2` | Work actively underway |
| `status-blocked` | Blocked | `d93f0b` | Waiting on a dependency |
| `status-done` | Done | `8250df` | Completed and verified |
| `status-needs-input` | Needs input | `fbe8ea` | Awaiting owner decision |

## 3. Repository labels (phase, source, risk)

Phase:

| Slug | Name | Color | Description |
| --- | --- | --- | --- |
| `phase-foundation` | Foundation | `0e8a16` | M0 foundation and architecture |
| `phase-architecture` | Architecture | `3fb950` | Cross-cutting design contracts |
| `phase-implementation` | Implementation | `bfd4f2` | Collector and service implementation |
| `phase-stabilization` | Stabilization | `1f883d` | Hardening, verification, release |

Source:

| Slug | Name | Color | Description |
| --- | --- | --- | --- |
| `source-cross-cutting` | Cross-cutting | `d4c5f9` | Platform-wide concern |
| `source-collector` | Collector | `bfd4f2` | Owned by a collector area |
| `source-service` | Service | `e3b341` | Owned by an ingest/service area |

Risk — **exclusive**: exactly one per issue:

| Slug | Name | Color | Description |
| --- | --- | --- | --- |
| `risk-critical` | Critical | `d93f0b` | Blocks program delivery |
| `risk-high` | High | `e99695` | Significant schedule risk |
| `risk-medium` | Medium | `e3b341` | Managed risk |
| `risk-low` | Low | `1f883d` | Routine work |

## 4. Migration mapping from legacy names

| Legacy name | New slug | Namespace | Automatic? |
| --- | --- | --- | --- |
| `type:program` | `kind-program` | org type | yes |
| `type:epic` | `kind-epic` | org type | yes |
| `type:feature` | `kind-feature` | org type | yes |
| `type:task` | `kind-task` | org type | yes |
| `type:subtask` | `kind-subtask` | org type | yes |
| `type:validation` | `kind-validation` | org type | yes |
| `Status: Backlog` | `status-backlog` | org type | yes |
| `Status: Ready` | `status-ready` | org type | yes |
| `Status: In Progress` | `status-in-progress` | org type | yes |
| `Status: Blocked` | `status-blocked` | org type | yes |
| `Status: Done` | `status-done` | org type | yes |
| `Status: Needs input` | `status-needs-input` | org type | yes |
| `phase:foundation` | `phase-foundation` | repo label | yes |
| `source:cross-cutting` | `source-cross-cutting` | repo label | yes |
| any other name | — | — | **manual approval** (never guessed) |

## 5. Hard rules

- **Org types vs repo labels**: `kind-*` and `status-*` exist only as organization issue types; `phase-*`, `source-*` and `risk-*` exist only as repository labels. Cross-placement is rejected.
- **Exclusive pairs**: `status-*` and `risk-*` are exclusive groups — assigning two members of one group to the same issue is a conflict (`conflicting_statuses` / `conflicting_risk`).
- **Duplicate slugs**: every slug is unique across both namespaces; a duplicate is detected and rejected before any mapping runs.
- **Unknown types**: an unmapped legacy name routes to manual approval (`manual_approval`) — it is never silently dropped and never guessed.

## 6. Baseline block (machine-checked)

<!-- BEGIN taxonomy-baseline -->
| kind | status | phase | risk | source |
| --- | --- | --- | --- | --- |
| kind-program=Program#0e8a16 | status-backlog=Backlog#d4c5f9 | phase-foundation=Foundation#0e8a16 | risk-critical=Critical#d93f0b | source-cross-cutting=Cross-cutting#d4c5f9 |
| kind-epic=Epic#3fb950 | status-ready=Ready#1f883d | phase-architecture=Architecture#3fb950 | risk-high=High#e99695 | source-collector=Collector#bfd4f2 |
| kind-feature=Feature#bfd4f2 | status-in-progress=In Progress#bfd4f2 | phase-implementation=Implementation#bfd4f2 | risk-medium=Medium#e3b341 | source-service=Service#e3b341 |
| kind-task=Task#d4c5f9 | status-blocked=Blocked#d93f0b | phase-stabilization=Stabilization#1f883d | risk-low=Low#1f883d | |
| kind-subtask=Subtask#fbe8ea | status-done=Done#8250df | | | |
| kind-validation=Validation#e3b341 | status-needs-input=Needs input#fbe8ea | | | |
<!-- END taxonomy-baseline -->

## 7. Relation to the three collections

This contract governs issue tracking metadata only. It does not touch the data plane: PostgreSQL separation of `user_data`, `hardware_catalog`, and `software_catalog` and all passive-discovery boundaries follow the [three collections](../../architecture/three-collections.md) contract unchanged.

## 8. Verification

```text
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=packages pytest -p no:cacheprovider -q docs/planning/e00/
PYTHONDONTWRITEBYTECODE=1 python3 -B scripts/validation/validate_artifacts.py
git diff --check main...HEAD
python3 /tmp/uad-preflight-audit.py <worktree> main
```
