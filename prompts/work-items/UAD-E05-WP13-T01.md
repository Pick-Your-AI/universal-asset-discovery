# UAD-E05-WP13-T01 — Implement the Resource limitations deliverable

## Description
Specify future bounded CPU/GPU/time and energy constraints, platform enforceability, owner ceilings and emergency stop intent without enabling compute. Implement the scoped behavior or versioned contract in collectors/foldingathome/resource-limitations. Tie the implementation to its source and failure cases, and run the synthetic verification below.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/430)

## Parent
[UAD-E05-WP13](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/141)

## Objective and scope
Specify future bounded CPU/GPU/time and energy constraints, platform enforceability, owner ceilings and emergency stop intent without enabling compute. Implement the scoped behavior or versioned contract in collectors/foldingathome/resource-limitations. Tie the implementation to its source and failure cases, and run the synthetic verification below.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Specify future bounded CPU/GPU/time and energy constraints, platform enforceability, owner ceilings and emergency stop intent without enabling compute. Implement the scoped behavior or versioned contract in collectors/foldingathome/resource-limitations. Tie the implementation to its source and failure cases, and run the synthetic verification below.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
- [foldingathome](https://github.com/FoldingAtHome/fah-client-bastet)
- [cbang](https://github.com/CauldronDevelopmentLLC/cbang)

## Dependencies
- [UAD-E05-WP12-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/428)

## Task breakdown
This issue is the independently executable unit.

## Acceptance criteria
- [ ] Publish a mock-only policy evaluation contract, current platform limits and unresolved approval gates.
- [ ] The implementation or versioned contract passes the named fixture cases.

## Testing requirements
- Review the contract against this case: Policy fixtures reject missing ceilings and expired consent; adapter accepts no workload commands.

## Deliverables
- `collectors/foldingathome/resource-limitations`
- `docs/planning/e05/resource-controls.md`

## Agent role and prompt
[LICENSE_COMPLIANCE_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/LICENSE_COMPLIANCE_ENGINEER.md) · Prompt ID `UAD-E05-WP13-T01` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E05-WP13-T01.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/430 as LICENSE_COMPLIANCE_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
