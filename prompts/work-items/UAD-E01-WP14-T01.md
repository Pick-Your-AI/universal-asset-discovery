# UAD-E01-WP14-T01 — Specify Functional requirements: inputs, expected outputs and owner gates

## Description
Turn journeys into traceable acceptance for consent, inventory, normalization, catalog match, correction and export. Design one end-to-end synthetic success and one degraded flow per phase.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/223)

## Parent
[UAD-E01-WP14](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/71)

## Objective and scope
Turn journeys into traceable acceptance for consent, inventory, normalization, catalog match, correction and export. Design one end-to-end synthetic success and one degraded flow per phase.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Turn journeys into traceable acceptance for consent, inventory, normalization, catalog match, correction and export. Design one end-to-end synthetic success and one degraded flow per phase.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
- [UAD-E01-WP02-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/178)
- [UAD-E01-WP03-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/180)
- [UAD-E01-WP04-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/182)
- [UAD-E01-WP05-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/184)
- [UAD-E01-WP06-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/186)

## Task breakdown
This issue is the independently executable unit.

## Acceptance criteria
- [ ] Design one end-to-end synthetic success and one degraded flow per phase.

## Testing requirements
- Review the contract against this case: Map every feature to a requirement ID and an explicit out-of-scope failure response.

## Deliverables
- `docs/planning/e01/functional.md`

## Agent role and prompt
[PRODUCT_MANAGER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/PRODUCT_MANAGER.md) · Prompt ID `UAD-E01-WP14-T01` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E01-WP14-T01.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/223 as PRODUCT_MANAGER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
