# UAD-E03-WP05-T02 — Prepare synthetic acceptance evidence for hardware-detection

## Description
Author tests/fixtures/planning/e03/hardware-detection.json with inputs or preconditions, expected output and failure state. No device/user telemetry, credentials or live operations. Run multi-adapter and restricted permission fixtures; do not treat unknown VRAM as zero.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/301)

## Parent
[UAD-E03-WP05](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/99)

## Objective and scope
Author tests/fixtures/planning/e03/hardware-detection.json with inputs or preconditions, expected output and failure state. No device/user telemetry, credentials or live operations. Run multi-adapter and restricted permission fixtures; do not treat unknown VRAM as zero.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Author tests/fixtures/planning/e03/hardware-detection.json with inputs or preconditions, expected output and failure state. No device/user telemetry, credentials or live operations. Run multi-adapter and restricted permission fixtures; do not treat unknown VRAM as zero.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
No required blocking issue.

## Task breakdown
- [UAD-E03-WP05-T02-ST01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/332)

## Acceptance criteria
- [ ] The fixture exercises this behavior with explicit expected outcomes: Run multi-adapter and restricted permission fixtures; do not treat unknown VRAM as zero.

## Testing requirements
- Run multi-adapter and restricted permission fixtures; do not treat unknown VRAM as zero.

## Deliverables
- `tests/fixtures/planning/e03/hardware-detection.json`

## Agent role and prompt
[COLLECTOR_RUNTIME_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/COLLECTOR_RUNTIME_ENGINEER.md) · Prompt ID `UAD-E03-WP05-T02` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E03-WP05-T02.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/301 as COLLECTOR_RUNTIME_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
