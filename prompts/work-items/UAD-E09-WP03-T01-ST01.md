# UAD-E09-WP03-T01-ST01 — Build and validate the fleet-api-integration.json fixture

## Description
Create an executable data fixture for this planned recorded contract replay case with an expected result or refusal per input. Replay fake responses including empty pages, duplicate cursor, scope mismatch, 401/403, 429 and upstream incompatible field.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/672)

## Parent
[UAD-E09-WP03-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/650)

## Objective and scope
Create an executable data fixture for this planned recorded contract replay case with an expected result or refusal per input. Replay fake responses including empty pages, duplicate cursor, scope mismatch, 401/403, 429 and upstream incompatible field.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Create an executable data fixture for this planned recorded contract replay case with an expected result or refusal per input. Replay fake responses including empty pages, duplicate cursor, scope mismatch, 401/403, 429 and upstream incompatible field.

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
- [ ] The fixture asserts the documented result or reason for each listed case: Recorded pages consumed once, partial failures reported, redirected or write endpoints never used and no tokens included in results.

## Testing requirements
- Run the planned recorded contract replay harness locally against fleet-api-integration.json and retain case IDs, exact fixture digest, pass/refusal states and unexpected outputs.

## Deliverables
- `tests/fixtures/uad/fleet-osquery/fleet-api-integration.json`

## Agent role and prompt
[FLEET_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/FLEET_ENGINEER.md) · Prompt ID `UAD-E09-WP03-T01-ST01` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E09-WP03-T01-ST01.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/672 as FLEET_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
