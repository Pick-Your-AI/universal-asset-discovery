# UAD-E11-WP11 — Fire OS discovery

## Description
Qualify Android-compatible passive APIs by Fire OS device/API level.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/766)

## Parent
[UAD-E11](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/13)

## Objective and scope
Qualify Android-compatible passive APIs by Fire OS device/API level.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Qualify Android-compatible passive APIs by Fire OS device/API level.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
No required blocking issue.

## Task breakdown
- [UAD-E11-WP11-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/782)

## Acceptance criteria
- [ ] Collector degrades without Google services; unsupported Fire models and package visibility remain unknown

## Testing requirements
- Fake Fire records at two API levels and no Google services

## Deliverables
- `collectors/fireos/collector/`
- `docs/architecture/contracts/e11-11-fireos-collector.md`
- `tests/fixtures/uad/e11/fireos/collector/`
- `tests/contracts/uad/e11/fireos/collector/`

## Agent role and prompt
[PLATFORM_COMPATIBILITY_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/PLATFORM_COMPATIBILITY_ENGINEER.md) · Prompt ID `UAD-E11-WP11` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E11-WP11.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/766 as PLATFORM_COMPATIBILITY_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
