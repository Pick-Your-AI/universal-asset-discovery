# UAD-E01 — Product Requirements and Source Research

## Description
Turn user needs, upstream interfaces, capability limitations, compatibility, performance and privacy into evidenced requirements and release gates.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/3)

## Parent
[UAD-000](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1)

## Objective and scope
Turn user needs, upstream interfaces, capability limitations, compatibility, performance and privacy into evidenced requirements and release gates.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Turn user needs, upstream interfaces, capability limitations, compatibility, performance and privacy into evidenced requirements and release gates.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
No required blocking issue.

## Task breakdown
- [UAD-E01-WP01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/57)
- [UAD-E01-WP02](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/58)
- [UAD-E01-WP03](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/59)
- [UAD-E01-WP04](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/60)
- [UAD-E01-WP05](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/61)
- [UAD-E01-WP06](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/62)
- [UAD-E01-WP07](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/64)
- [UAD-E01-WP08](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/65)
- [UAD-E01-WP09](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/66)
- [UAD-E01-WP10](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/67)
- [UAD-E01-WP11](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/68)
- [UAD-E01-WP12](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/69)
- [UAD-E01-WP13](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/70)
- [UAD-E01-WP14](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/71)
- [UAD-E01-WP15](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/72)
- [UAD-E01-WP16](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/73)
- [UAD-E01-WP17](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/74)
- [UAD-E01-WP18](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/75)

## Acceptance criteria
- [ ] All 18 work packages pass their linked verification criteria.
- [ ] Integration evidence resolves interface, privacy and release-readiness risks for this epic.

## Testing requirements
- Review the product requirements and source research deliverables against the milestone gate and linked acceptance results.

## Deliverables
- `docs/requirements`

## Agent role and prompt
[PRODUCT_MANAGER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/PRODUCT_MANAGER.md) · Prompt ID `UAD-E01` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E01.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/3 as PRODUCT_MANAGER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
