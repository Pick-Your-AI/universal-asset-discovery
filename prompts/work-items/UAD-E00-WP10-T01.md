# UAD-E00-WP10-T01 — Specify Automated GitHub provisioning: inputs, expected outputs and owner gates

## Description
Specify plan/apply separation, permission preflight, bounded retries and immutable action receipts; no project or issue writes by item planners. Dry-run CRUD plan against mocks, with owner-only exact plan review and reconciliation after partial responses.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/168)

## Parent
[UAD-E00-WP10](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/53)

## Objective and scope
Specify plan/apply separation, permission preflight, bounded retries and immutable action receipts; no project or issue writes by item planners. Dry-run CRUD plan against mocks, with owner-only exact plan review and reconciliation after partial responses.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Specify plan/apply separation, permission preflight, bounded retries and immutable action receipts; no project or issue writes by item planners. Dry-run CRUD plan against mocks, with owner-only exact plan review and reconciliation after partial responses.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
- [UAD-E00-WP09-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/166)

## Task breakdown
This issue is the independently executable unit.

## Acceptance criteria
- [ ] Dry-run CRUD plan against mocks, with owner-only exact plan review and reconciliation after partial responses.

## Testing requirements
- Review the contract against this case: Second plan is empty; 403, rate limit and lost response do not repeat writes blindly.

## Deliverables
- `docs/planning/e00/provisioning.md`

## Agent role and prompt
[TECHNICAL_PROGRAM_MANAGER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/TECHNICAL_PROGRAM_MANAGER.md) · Prompt ID `UAD-E00-WP10-T01` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E00-WP10-T01.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/168 as TECHNICAL_PROGRAM_MANAGER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
