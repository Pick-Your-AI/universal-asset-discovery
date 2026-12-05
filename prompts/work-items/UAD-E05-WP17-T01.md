# UAD-E05-WP17-T01 — Specify Integration testing: inputs, expected outputs and owner gates

## Description
Run an isolated mock-client acceptance matrix across pinned supported read modes, absent/unsupported states and no-work policy; release is separate. Create fixture pack and no-work receipt covering normalize, lineage, budget and synchronization contracts.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/438)

## Parent
[UAD-E05-WP17](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/145)

## Objective and scope
Run an isolated mock-client acceptance matrix across pinned supported read modes, absent/unsupported states and no-work policy; release is separate. Create fixture pack and no-work receipt covering normalize, lineage, budget and synchronization contracts.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Run an isolated mock-client acceptance matrix across pinned supported read modes, absent/unsupported states and no-work policy; release is separate. Create fixture pack and no-work receipt covering normalize, lineage, budget and synchronization contracts.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
- [foldingathome](https://github.com/FoldingAtHome/fah-client-bastet)
- [cbang](https://github.com/CauldronDevelopmentLLC/cbang)

## Dependencies
- [UAD-E05-WP11-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/426)
- [UAD-E05-WP12-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/428)
- [UAD-E05-WP13-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/430)
- [UAD-E05-WP15-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/434)
- [UAD-E05-WP16-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/436)

## Task breakdown
This issue is the independently executable unit.

## Acceptance criteria
- [ ] Create fixture pack and no-work receipt covering normalize, lineage, budget and synchronization contracts.

## Testing requirements
- Review the contract against this case: Assert no client startup/installation or workload operations; qualify partial and failure paths in mocked CI.

## Deliverables
- `docs/planning/e05/tests.md`

## Agent role and prompt
[LICENSE_COMPLIANCE_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/LICENSE_COMPLIANCE_ENGINEER.md) · Prompt ID `UAD-E05-WP17-T01` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E05-WP17-T01.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/438 as LICENSE_COMPLIANCE_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
