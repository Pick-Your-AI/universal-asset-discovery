# UAD-E08-WP01-T01-ST01 — Build and validate the hardware-taxonomy.json fixture

## Description
Create an executable data fixture for this planned catalog fixture validation case with an expected result or refusal per input. Validate CPU, accelerator, composite appliance and unknown-class fixtures with deterministic taxonomy revision selection.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/558)

## Parent
[UAD-E08-WP01-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/526)

## Objective and scope
Create an executable data fixture for this planned catalog fixture validation case with an expected result or refusal per input. Validate CPU, accelerator, composite appliance and unknown-class fixtures with deterministic taxonomy revision selection.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Create an executable data fixture for this planned catalog fixture validation case with an expected result or refusal per input. Validate CPU, accelerator, composite appliance and unknown-class fixtures with deterministic taxonomy revision selection.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
No required blocking issue.

## Task breakdown
This issue is the independently executable unit.

## Acceptance criteria
- [ ] The fixture asserts the documented result or reason for each listed case: Canonical class IDs stable across label changes; unclassified input preserved without inferred class.

## Testing requirements
- Run the planned catalog fixture validation harness locally against hardware-taxonomy.json and retain case IDs, exact fixture digest, pass/refusal states and unexpected outputs.

## Deliverables
- `tests/fixtures/uad/hardware-catalog/hardware-taxonomy.json`

## Agent role and prompt
[HARDWARE_CATALOG_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/HARDWARE_CATALOG_ENGINEER.md) · Prompt ID `UAD-E08-WP01-T01-ST01` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E08-WP01-T01-ST01.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/558 as HARDWARE_CATALOG_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
