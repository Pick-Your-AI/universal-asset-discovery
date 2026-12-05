# UAD-E04-WP03-T01 — Specify BOINC client discovery assessment: inputs, expected outputs and owner gates

## Description
Detect an existing installed/running client through authorized local signals, without starting, installing, configuring or contacting another host. Specify version detection and probe states absent, stopped, unsupported and denied.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/352)

## Parent
[UAD-E04-WP03](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/114)

## Objective and scope
Detect an existing installed/running client through authorized local signals, without starting, installing, configuring or contacting another host. Specify version detection and probe states absent, stopped, unsupported and denied.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Detect an existing installed/running client through authorized local signals, without starting, installing, configuring or contacting another host. Specify version detection and probe states absent, stopped, unsupported and denied.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
- [boinc](https://github.com/BOINC/boinc)

## Dependencies
- [UAD-E04-WP01-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/348)

## Task breakdown
This issue is the independently executable unit.

## Acceptance criteria
- [ ] Specify version detection and probe states absent, stopped, unsupported and denied.

## Testing requirements
- Review the contract against this case: Run mocks for missing service, unknown binary version and local permission denial with zero launches.

## Deliverables
- `docs/planning/e04/discovery.md`

## Agent role and prompt
[LICENSE_COMPLIANCE_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/LICENSE_COMPLIANCE_ENGINEER.md) · Prompt ID `UAD-E04-WP03-T01` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E04-WP03-T01.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/352 as LICENSE_COMPLIANCE_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
