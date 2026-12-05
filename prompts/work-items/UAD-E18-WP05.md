# UAD-E18-WP05 — End-to-end testing

## Description
Trace synthetic BOINC and Folding@home passive discovery through ingest, catalog resolution and a user-scoped dashboard.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1326)

## Parent
[UAD-E18](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/20)

## Objective and scope
Trace synthetic BOINC and Folding@home passive discovery through ingest, catalog resolution and a user-scoped dashboard.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Trace synthetic BOINC and Folding@home passive discovery through ingest, catalog resolution and a user-scoped dashboard.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
No required blocking issue.

## Task breakdown
- [UAD-E18-WP05-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1347)

## Acceptance criteria
- [ ] Expected installations and lineage are visible to their tenant; an unrecognized capability stays unknown; workload-start counter stays zero.

## Testing requirements
- Run complete local fixture journey with two tenants and a mocked process-launch recorder; assert no dependency on live accounts.

## Deliverables
- `tests/e2e/test_passive_discovery_journey.py`

## Agent role and prompt
[QA_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/QA_ENGINEER.md) · Prompt ID `UAD-E18-WP05` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E18-WP05.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1326 as QA_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
