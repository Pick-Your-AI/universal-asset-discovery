# UAD-E14-WP01-T01-ST02 — Verify the PostgreSQL architecture contract

## Description
Run the tests/contracts/uad/e14/architecture/storage/ checks against the fixtures. Observe the package-specific invariant: Define tenant access roles, catalog writers, migration owner and raw observation isolation without shared catalog unit details. Record command, exit, assertions and any unexercised capability.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1042)

## Parent
[UAD-E14-WP01-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1014)

## Objective and scope
Run the tests/contracts/uad/e14/architecture/storage/ checks against the fixtures. Observe the package-specific invariant: Define tenant access roles, catalog writers, migration owner and raw observation isolation without shared catalog unit details. Record command, exit, assertions and any unexercised capability.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Run the tests/contracts/uad/e14/architecture/storage/ checks against the fixtures. Observe the package-specific invariant: Define tenant access roles, catalog writers, migration owner and raw observation isolation without shared catalog unit details. Record command, exit, assertions and any unexercised capability.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
No required blocking issue.

## Task breakdown
This issue is the independently executable unit.

## Acceptance criteria
- [ ] The scoped report demonstrates: Define tenant access roles, catalog writers, migration owner and raw observation isolation without shared catalog unit details.

## Testing requirements
- Role/DDL design review uses a matrix of allowed vs denied cross-schema queries

## Deliverables
- `tests/contracts/uad/e14/architecture/storage/`
- `tests/fixtures/uad/e14/architecture/storage/`

## Agent role and prompt
[DATABASE_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/DATABASE_ENGINEER.md) · Prompt ID `UAD-E14-WP01-T01-ST02` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E14-WP01-T01-ST02.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1042 as DATABASE_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
