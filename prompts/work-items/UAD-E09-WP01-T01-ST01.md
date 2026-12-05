# UAD-E09-WP01-T01-ST01 — Build and validate the fleet-architecture-assessment.json fixture

## Description
Create an executable data fixture for this planned recorded contract replay case with an expected result or refusal per input. Compare documented hosts/software variants and pinned osquery table metadata against fixture capability rows.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/628)

## Parent
[UAD-E09-WP01-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/606)

## Objective and scope
Create an executable data fixture for this planned recorded contract replay case with an expected result or refusal per input. Compare documented hosts/software variants and pinned osquery table metadata against fixture capability rows.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Create an executable data fixture for this planned recorded contract replay case with an expected result or refusal per input. Compare documented hosts/software variants and pinned osquery table metadata against fixture capability rows.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
- [fleet](https://github.com/fleetdm/fleet)
- [osquery](https://github.com/osquery/osquery)

## Dependencies
No required blocking issue.

## Task breakdown
This issue is the independently executable unit.

## Acceptance criteria
- [ ] The fixture asserts the documented result or reason for each listed case: Every proposed inventory field has a source/permission status; unverified features remain unknown or deferred; no endpoint assumed live.

## Testing requirements
- Run the planned recorded contract replay harness locally against fleet-architecture-assessment.json and retain case IDs, exact fixture digest, pass/refusal states and unexpected outputs.

## Deliverables
- `tests/fixtures/uad/fleet-osquery/fleet-architecture-assessment.json`

## Agent role and prompt
[FLEET_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/FLEET_ENGINEER.md) · Prompt ID `UAD-E09-WP01-T01-ST01` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E09-WP01-T01-ST01.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/628 as FLEET_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
