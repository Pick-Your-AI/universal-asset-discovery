# UAD-E06 — Phase One Combined Compute Discovery

## Description
Integrate both passive adapters, preserve their independent evidence, normalize comparable measurements, surface conflicts and generate derived capability profiles.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/8)

## Parent
[UAD-000](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1)

## Objective and scope
Integrate both passive adapters, preserve their independent evidence, normalize comparable measurements, surface conflicts and generate derived capability profiles.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Integrate both passive adapters, preserve their independent evidence, normalize comparable measurements, surface conflicts and generate derived capability profiles.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
- [boinc](https://github.com/BOINC/boinc)
- [foldingathome](https://github.com/FoldingAtHome/fah-client-bastet)

## Dependencies
No required blocking issue.

## Task breakdown
- [UAD-E06-WP01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/146)
- [UAD-E06-WP02](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/147)
- [UAD-E06-WP03](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/148)
- [UAD-E06-WP04](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/406)
- [UAD-E06-WP05](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/407)
- [UAD-E06-WP06](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/408)
- [UAD-E06-WP07](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/409)
- [UAD-E06-WP08](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/410)
- [UAD-E06-WP09](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/470)
- [UAD-E06-WP10](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/471)
- [UAD-E06-WP11](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/472)
- [UAD-E06-WP12](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/473)

## Acceptance criteria
- [ ] All 12 work packages pass their linked verification criteria.
- [ ] Integration evidence resolves interface, privacy and release-readiness risks for this epic.

## Testing requirements
- Review the phase one combined compute discovery deliverables against the milestone gate and linked acceptance results.

## Deliverables
- `tests/integration/compute`

## Agent role and prompt
[INTEGRATION_TESTER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/INTEGRATION_TESTER.md) · Prompt ID `UAD-E06` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E06.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/8 as INTEGRATION_TESTER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
