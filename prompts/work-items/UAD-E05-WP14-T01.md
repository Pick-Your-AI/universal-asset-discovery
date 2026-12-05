# UAD-E05-WP14-T01 — Implement the Observation normalization deliverable

## Description
Project authorized CPU/GPU, hardware, capacity and health claims into the common typed observation envelope; no cross-family assumptions. Implement the scoped behavior or versioned contract in collectors/foldingathome/observation-normalization. Tie the implementation to its source and failure cases, and run the synthetic verification below.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/432)

## Parent
[UAD-E05-WP14](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/142)

## Objective and scope
Project authorized CPU/GPU, hardware, capacity and health claims into the common typed observation envelope; no cross-family assumptions. Implement the scoped behavior or versioned contract in collectors/foldingathome/observation-normalization. Tie the implementation to its source and failure cases, and run the synthetic verification below.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Project authorized CPU/GPU, hardware, capacity and health claims into the common typed observation envelope; no cross-family assumptions. Implement the scoped behavior or versioned contract in collectors/foldingathome/observation-normalization. Tie the implementation to its source and failure cases, and run the synthetic verification below.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
- [foldingathome](https://github.com/FoldingAtHome/fah-client-bastet)
- [cbang](https://github.com/CauldronDevelopmentLLC/cbang)

## Dependencies
- [UAD-E02-WP10-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/251)
- [UAD-E03-WP02-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/294)
- [UAD-E05-WP07-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/418)
- [UAD-E05-WP08-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/420)
- [UAD-E05-WP09-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/422)
- [UAD-E05-WP10-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/424)

## Task breakdown
This issue is the independently executable unit.

## Acceptance criteria
- [ ] Provide input-to-output mapping with units and unknown/support reason, keyed by client family and version.
- [ ] The implementation or versioned contract passes the named fixture cases.

## Testing requirements
- Review the contract against this case: Use equivalent two-version synthetic payloads and distinct missing/permission cases.

## Deliverables
- `collectors/foldingathome/observation-normalization`
- `docs/planning/e05/normalize.md`

## Agent role and prompt
[LICENSE_COMPLIANCE_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/LICENSE_COMPLIANCE_ENGINEER.md) · Prompt ID `UAD-E05-WP14-T01` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E05-WP14-T01.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/432 as LICENSE_COMPLIANCE_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
