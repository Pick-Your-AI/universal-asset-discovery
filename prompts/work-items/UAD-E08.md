# UAD-E08 — Universal Hardware Catalog

## Description
Define product taxonomy, families, SKUs, generations, revisions, identifiers and specifications separately from physical units. Preserve uncertain matches, aliases, catalog evidence, merges and verification history.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/10)

## Parent
[UAD-000](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1)

## Objective and scope
Define product taxonomy, families, SKUs, generations, revisions, identifiers and specifications separately from physical units. Preserve uncertain matches, aliases, catalog evidence, merges and verification history.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Define product taxonomy, families, SKUs, generations, revisions, identifiers and specifications separately from physical units. Preserve uncertain matches, aliases, catalog evidence, merges and verification history.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
No required blocking issue.

## Task breakdown
- [UAD-E08-WP01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/504)
- [UAD-E08-WP02](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/505)
- [UAD-E08-WP03](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/506)
- [UAD-E08-WP04](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/507)
- [UAD-E08-WP05](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/508)
- [UAD-E08-WP06](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/509)
- [UAD-E08-WP07](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/510)
- [UAD-E08-WP08](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/511)
- [UAD-E08-WP09](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/565)
- [UAD-E08-WP10](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/566)
- [UAD-E08-WP11](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/567)
- [UAD-E08-WP12](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/568)
- [UAD-E08-WP13](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/569)
- [UAD-E08-WP14](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/570)
- [UAD-E08-WP15](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/571)
- [UAD-E08-WP16](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/572)
- [UAD-E08-WP17](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/573)
- [UAD-E08-WP18](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/574)
- [UAD-E08-WP19](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/575)
- [UAD-E08-WP20](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/576)
- [UAD-E08-WP21](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/577)
- [UAD-E08-WP22](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/578)
- [UAD-E08-WP23](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/579)
- [UAD-E08-WP24](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/580)
- [UAD-E08-WP25](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/581)
- [UAD-E08-WP26](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/582)
- [UAD-E08-WP27](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/583)

## Acceptance criteria
- [ ] All 27 work packages pass their linked verification criteria.
- [ ] Integration evidence resolves interface, privacy and release-readiness risks for this epic.

## Testing requirements
- Review the universal hardware catalog deliverables against the milestone gate and linked acceptance results.

## Deliverables
- `schemas/hardware-catalog`

## Agent role and prompt
[HARDWARE_CATALOG_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/HARDWARE_CATALOG_ENGINEER.md) · Prompt ID `UAD-E08` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E08.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/10 as HARDWARE_CATALOG_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
