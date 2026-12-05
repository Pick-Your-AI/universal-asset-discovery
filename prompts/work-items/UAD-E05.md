# UAD-E05 — Folding@home Integration

## Description
Verify the Bastet interface and CBang boundary. Ingest allowed CPU, GPU, acceleration and resource observations through a passive adapter. Isolate workload control and explicit consent.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/7)

## Parent
[UAD-000](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1)

## Objective and scope
Verify the Bastet interface and CBang boundary. Ingest allowed CPU, GPU, acceleration and resource observations through a passive adapter. Isolate workload control and explicit consent.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Verify the Bastet interface and CBang boundary. Ingest allowed CPU, GPU, acceleration and resource observations through a passive adapter. Isolate workload control and explicit consent.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
- [foldingathome](https://github.com/FoldingAtHome/fah-client-bastet)
- [cbang](https://github.com/CauldronDevelopmentLLC/cbang)

## Dependencies
No required blocking issue.

## Task breakdown
- [UAD-E05-WP01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/129)
- [UAD-E05-WP02](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/130)
- [UAD-E05-WP03](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/131)
- [UAD-E05-WP04](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/132)
- [UAD-E05-WP05](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/133)
- [UAD-E05-WP06](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/134)
- [UAD-E05-WP07](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/135)
- [UAD-E05-WP08](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/136)
- [UAD-E05-WP09](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/137)
- [UAD-E05-WP10](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/138)
- [UAD-E05-WP11](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/139)
- [UAD-E05-WP12](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/140)
- [UAD-E05-WP13](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/141)
- [UAD-E05-WP14](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/142)
- [UAD-E05-WP15](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/143)
- [UAD-E05-WP16](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/144)
- [UAD-E05-WP17](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/145)

## Acceptance criteria
- [ ] All 17 work packages pass their linked verification criteria.
- [ ] Integration evidence resolves interface, privacy and release-readiness risks for this epic.

## Testing requirements
- Review the folding@home integration deliverables against the milestone gate and linked acceptance results.

## Deliverables
- `collectors/foldingathome`

## Agent role and prompt
[FOLDING_AT_HOME_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/FOLDING_AT_HOME_ENGINEER.md) · Prompt ID `UAD-E05` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E05.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/7 as FOLDING_AT_HOME_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
