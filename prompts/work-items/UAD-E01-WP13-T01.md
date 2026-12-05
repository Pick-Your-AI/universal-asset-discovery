# UAD-E01-WP13-T01 — Specify Platform compatibility matrix: inputs, expected outputs and owner gates

## Description
Combine evidence per version, OS/arch and collection context; record untested combinations with owners instead of empty cells. Publish capability matrix with independent support, access and license columns.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/221)

## Parent
[UAD-E01-WP13](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/70)

## Objective and scope
Combine evidence per version, OS/arch and collection context; record untested combinations with owners instead of empty cells. Publish capability matrix with independent support, access and license columns.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Combine evidence per version, OS/arch and collection context; record untested combinations with owners instead of empty cells. Publish capability matrix with independent support, access and license columns.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
- [UAD-E01-WP08-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/190)
- [UAD-E01-WP09-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/192)
- [UAD-E01-WP10-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/215)
- [UAD-E01-WP11-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/217)
- [UAD-E01-WP12-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/219)

## Task breakdown
This issue is the independently executable unit.

## Acceptance criteria
- [ ] Publish capability matrix with independent support, access and license columns.

## Testing requirements
- Review the contract against this case: Every claimed supported cell links a fixture or pinned upstream contract; no inherited parity.

## Deliverables
- `docs/planning/e01/compatibility.md`

## Agent role and prompt
[PRODUCT_MANAGER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/PRODUCT_MANAGER.md) · Prompt ID `UAD-E01-WP13-T01` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E01-WP13-T01.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/221 as PRODUCT_MANAGER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
