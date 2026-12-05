# UAD-E18-WP08-T01 — Verify product and revision matching with ambiguous aliases

## Description
Test product/revision matching with synthetic vendor IDs, normalized model strings and ambiguous revisions; no hardware unit serials in catalog. Keep execution to synthetic or separately approved isolated runner evidence; record unsupported inputs explicitly.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1350)

## Parent
[UAD-E18-WP08](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1329)

## Objective and scope
Test product/revision matching with synthetic vendor IDs, normalized model strings and ambiguous revisions; no hardware unit serials in catalog. Keep execution to synthetic or separately approved isolated runner evidence; record unsupported inputs explicitly.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Test product/revision matching with synthetic vendor IDs, normalized model strings and ambiguous revisions; no hardware unit serials in catalog. Keep execution to synthetic or separately approved isolated runner evidence; record unsupported inputs explicitly.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
No required blocking issue.

## Task breakdown
- [UAD-E18-WP08-T01-ST01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1372)

## Acceptance criteria
- [ ] Exact product/revision maps deterministically; ambiguous candidates return uncertainty and evidence rather than a guessed match.

## Testing requirements
- Build two vendors sharing a model alias and two revisions of one product; permute input order and assert identical results.

## Deliverables
- `tests/matching/test_hardware_match.py`

## Agent role and prompt
[QA_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/QA_ENGINEER.md) · Prompt ID `UAD-E18-WP08-T01` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E18-WP08-T01.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1350 as QA_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
