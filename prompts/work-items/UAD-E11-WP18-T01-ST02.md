# UAD-E11-WP18-T01-ST02 — Verify the SNMP integration contract

## Description
Run the tests/contracts/uad/e11/network/snmp/ checks against the fixtures. Observe the package-specific invariant: Accept approved system and entity fields from configured devices; read-only scope, no sets/sweeps, no secret fields. Record command, exit, assertions and any unexercised capability.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/862)

## Parent
[UAD-E11-WP18-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/841)

## Objective and scope
Run the tests/contracts/uad/e11/network/snmp/ checks against the fixtures. Observe the package-specific invariant: Accept approved system and entity fields from configured devices; read-only scope, no sets/sweeps, no secret fields. Record command, exit, assertions and any unexercised capability.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Run the tests/contracts/uad/e11/network/snmp/ checks against the fixtures. Observe the package-specific invariant: Accept approved system and entity fields from configured devices; read-only scope, no sets/sweeps, no secret fields. Record command, exit, assertions and any unexercised capability.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
No required blocking issue.

## Task breakdown
This issue is the independently executable unit.

## Acceptance criteria
- [ ] The scoped report demonstrates: Accept approved system and entity fields from configured devices; read-only scope, no sets/sweeps, no secret fields.

## Testing requirements
- Mocked transport success, timeout, unknown object and unauthorized endpoint without real network

## Deliverables
- `tests/contracts/uad/e11/network/snmp/`
- `tests/fixtures/uad/e11/network/snmp/`

## Agent role and prompt
[PLATFORM_COMPATIBILITY_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/PLATFORM_COMPATIBILITY_ENGINEER.md) · Prompt ID `UAD-E11-WP18-T01-ST02` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E11-WP18-T01-ST02.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/862 as PLATFORM_COMPATIBILITY_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
