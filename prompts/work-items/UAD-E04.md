# UAD-E04 — BOINC Integration

## Description
Adapt allowed BOINC host, CPU, GPU, capability, benchmarks and resource metadata while preserving unknown fields, version evidence and passive polling.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/6)

## Parent
[UAD-000](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1)

## Objective and scope
Adapt allowed BOINC host, CPU, GPU, capability, benchmarks and resource metadata while preserving unknown fields, version evidence and passive polling.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Adapt allowed BOINC host, CPU, GPU, capability, benchmarks and resource metadata while preserving unknown fields, version evidence and passive polling.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
- [boinc](https://github.com/BOINC/boinc)

## Dependencies
No required blocking issue.

## Task breakdown
- [UAD-E04-WP01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/112)
- [UAD-E04-WP02](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/113)
- [UAD-E04-WP03](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/114)
- [UAD-E04-WP04](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/115)
- [UAD-E04-WP05](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/117)
- [UAD-E04-WP06](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/118)
- [UAD-E04-WP07](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/119)
- [UAD-E04-WP08](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/120)
- [UAD-E04-WP09](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/121)
- [UAD-E04-WP10](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/122)
- [UAD-E04-WP11](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/123)
- [UAD-E04-WP12](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/124)
- [UAD-E04-WP13](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/125)
- [UAD-E04-WP14](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/126)
- [UAD-E04-WP15](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/127)
- [UAD-E04-WP16](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/128)

## Acceptance criteria
- [ ] All 16 work packages pass their linked verification criteria.
- [ ] Integration evidence resolves interface, privacy and release-readiness risks for this epic.

## Testing requirements
- Review the boinc integration deliverables against the milestone gate and linked acceptance results.

## Deliverables
- `collectors/boinc`

## Agent role and prompt
[BOINC_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/BOINC_ENGINEER.md) · Prompt ID `UAD-E04` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E04.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/6 as BOINC_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
