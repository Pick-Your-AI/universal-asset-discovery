# UAD-E14-WP06-T01 — Encode referential and temporal invariants at the database boundary

## Description
Encode referential and temporal invariants at the database boundary. Deliver the checked contract at docs/architecture/contracts/e14-06-constraints-invariants.md and scope implementation or research evidence to db/constraints/invariants/.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1019)

## Parent
[UAD-E14-WP06](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1006)

## Objective and scope
Encode referential and temporal invariants at the database boundary. Deliver the checked contract at docs/architecture/contracts/e14-06-constraints-invariants.md and scope implementation or research evidence to db/constraints/invariants/.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Encode referential and temporal invariants at the database boundary. Deliver the checked contract at docs/architecture/contracts/e14-06-constraints-invariants.md and scope implementation or research evidence to db/constraints/invariants/.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
- [UAD-E14-WP02-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1015)
- [UAD-E14-WP03-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1016)
- [UAD-E14-WP04-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1017)

## Task breakdown
- [UAD-E14-WP06-T01-ST01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1051)
- [UAD-E14-WP06-T01-ST02](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1052)

## Acceptance criteria
- [ ] Reject cross-tenant refs and invalid dates; constrain enumerations without erasing unknown semantics

## Testing requirements
- Negative SQL fixtures and concurrent uniqueness tests

## Deliverables
- `db/constraints/invariants/`
- `docs/architecture/contracts/e14-06-constraints-invariants.md`

## Agent role and prompt
[DATABASE_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/DATABASE_ENGINEER.md) · Prompt ID `UAD-E14-WP06-T01` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E14-WP06-T01.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1019 as DATABASE_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
