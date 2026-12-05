# UAD-E04-WP07 — CPU capability collection

## Description
Map only exposed feature flags and versioned semantics; unknown is not unsupported and no benchmark is triggered.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/119)

## Parent
[UAD-E04](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/6)

## Objective and scope
Map only exposed feature flags and versioned semantics; unknown is not unsupported and no benchmark is triggered.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Map only exposed feature flags and versioned semantics; unknown is not unsupported and no benchmark is triggered.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
- [boinc](https://github.com/BOINC/boinc)

## Dependencies
No required blocking issue.

## Task breakdown
- [UAD-E04-WP07-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/360)
- [UAD-E04-WP07-T02](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/361)

## Acceptance criteria
- [ ] Publish per-field feature claims with evidence and normalization table.

## Testing requirements
- Use known, unknown, contradictory and absent CPU flag cases.

## Deliverables
- `docs/planning/e04/cpu-capability.md`
- `tests/fixtures/planning/e04/cpu-capability.json`

## Agent role and prompt
[LICENSE_COMPLIANCE_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/LICENSE_COMPLIANCE_ENGINEER.md) · Prompt ID `UAD-E04-WP07` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E04-WP07.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/119 as LICENSE_COMPLIANCE_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
