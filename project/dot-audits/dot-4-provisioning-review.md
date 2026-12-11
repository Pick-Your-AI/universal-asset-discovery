# Dot 4 provisioning readback · Project #17

**Scope:** Read-only audit of the repository issue inventory and [organization Project #17](https://github.com/orgs/Pick-Your-AI/projects/17). Pinned base: [`bab5df8ad0b24d3b3986735a61bacbe7f2662504`](https://github.com/Pick-Your-AI/universal-asset-discovery/commit/bab5df8ad0b24d3b3986735a61bacbe7f2662504), committed **2026-12-05 05:25:51 UTC**. API observation window: **2026-12-05 06:38:06–06:39:43 UTC**. The provisioner was active; this is not an atomic snapshot.

## Counts and reconciliation

| Readback | Count and interpretation |
|---|---|
| Pinned plan and manifest | 1,508 planned: 1 program, 21 epics, 417 features, 517 tasks, 552 subtasks. The in-progress manifest records 445 verified entries (1 / 21 / 108 / 208 / 107), 444 expected native parents, 140 blocker edges, 445 recorded project item IDs and 445 issue prompt paths. Manifest SHA-256: `a294afc2c7172cbdb68eb53dc2960fbc5cb69675d2a9ab2153bef9f70e966e91`. |
| Repository REST, 06:38:06–11 UTC | 495 issues excluding PRs: 476 open, 19 closed. All 445 pinned issues were open with matching stable key, node ID and expected prompt ID/link. All 445 prompt paths exist at the pinned Git tree. |
| Project-filtered GitHub Search, 06:39:23–30 UTC | `repo:Pick-Your-AI/universal-asset-discovery is:issue project:Pick-Your-AI/17`: 476 unique issue numbers across five pages; no incomplete-results flag. It contained every pinned issue plus 31 newly indexed issues (#470–500: 21 features and 10 tasks). This matched the earlier 476-open repository cohort, not a project-wide cardinality. |
| Later simultaneous reads, 06:39:36 UTC | Repository GraphQL: 535 total, 516 open and 19 closed. Project-scoped open Search still returned 476, most recent indexed #500. Main `1bd992092f3cd3b5b69cb600e4cf914ff3961415` (06:38:45 UTC) independently exports 476 entries and 157 blocker edges, retaining all 445 pinned identity, parent, dependency, prompt and project-item fields. |

## Findings, highest priority first

1. **In progress, not a verified membership mismatch.** 1,032 planned keys were absent from the 476-entry verified export. At 06:39:36 UTC, the repository reported 40 more open issues than Project Search returned. Do not interpret this as 40 missing placements: indexing and ongoing provisioning are not atomic. The provisioner should reconcile them against a fresh export and project-scoped readback after the batch settles.
2. **No mismatches found in the pinned sample.** All 17 stable key/number pairs were found in Project #17’s filtered Search and each had one non-archived Project item reported by issue GraphQL, plus a timeline add event. All 16 expected native parents matched; root #1 returned `No parent issue found` as expected. All 17 pinned prompts matched Git blob hashes and issue-body links. All 12 incoming and 22 pinned-cohort outgoing edges sampled matched the native endpoints. The two additional outgoing links both point to newly indexed [#494](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/494), which independently reports blockers #440, #444, #447 and #493. The pinned full dependency map predicts both sampled additional edges.
3. **Historical duplicates, not active key conflicts.** #21–39 are all closed with native state reason `duplicate` and are outside the pinned canonical manifest and indexed Project cohort. No duplicate stable key appeared among open canonical issues in the paginated repository read.

## Exact native sample

Parent and blocker numbers are live REST results (`issues/{n}/parent`, `issues/{n}/dependencies/blocked_by`; reciprocal `dependencies/blocking` also read). A dash means none. All rows passed stable key, indexed Project #17 membership, and pinned prompt checks.

| Issue | Stable key | Parent | Blocked by |
| --- | --- | ---: | --- |
| #1 | UAD-000 | — | — |
| #2 | UAD-E00 | #1 | — |
| #8 | UAD-E06 | #1 | — |
| #18 | UAD-E16 | #1 | — |
| #41 | UAD-E20 | #1 | — |
| #44 | UAD-E00-WP01 | #2 | — |
| #146 | UAD-E06-WP01 | #8 | — |
| #150 | UAD-E00-WP01-T01 | #44 | — |
| #152 | UAD-E00-WP02-T01 | #45 | #150 |
| #198 | UAD-E00-WP06-T02-ST01 | #161 | — |
| #235 | UAD-E02-WP02-T01 | #77 | #233 |
| #294 | UAD-E03-WP02-T01 | #96 | #251, #292 |
| #352 | UAD-E04-WP03-T01 | #114 | #348 |
| #384 | UAD-E05-WP03-T01 | #131 | #380 |
| #440 | UAD-E06-WP01-T01 | #146 | #370, #426, #432 |
| #447 | UAD-E06-WP08-T01 | #410 | #278, #442, #443 |
| #462 | UAD-E05-WP17-T02-ST01 | #439 | — |

**Limits:** Direct Projects V2 GraphQL field/item enumeration returned `INSUFFICIENT_SCOPES` (`read:project`); REST organization-project item listing returned 404 with the existing route. Project-filtered Search and timeline events independently corroborated sampled membership, but exact live project item IDs, fields, archive state outside the sample, and any items in other repositories were not compared. The 444/140 figures are pinned full-cohort expectations, not a claim that all native links were re-read. No issues, Project fields or main-branch state were changed by this audit.
