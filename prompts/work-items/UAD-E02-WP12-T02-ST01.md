# UAD-E02-WP12-T02-ST01 — Verify the schema-versions failure or boundary case

## Description
Check the fixture’s negative or boundary case against the expected observation; identify any unsupported platforms or permissions, not a live pass. Reject unknown incompatible versions without losing queued envelopes; verify known defaults.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/320)

## Parent
[UAD-E02-WP12-T02](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/256)

## Objective and scope
Check the fixture’s negative or boundary case against the expected observation; identify any unsupported platforms or permissions, not a live pass. Reject unknown incompatible versions without losing queued envelopes; verify known defaults.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Check the fixture’s negative or boundary case against the expected observation; identify any unsupported platforms or permissions, not a live pass. Reject unknown incompatible versions without losing queued envelopes; verify known defaults.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
No required blocking issue.

## Task breakdown
This issue is the independently executable unit.

## Acceptance criteria
- [ ] Record fixture input, expected and observed outcomes separately for schema-versions.

## Testing requirements
- Reject unknown incompatible versions without losing queued envelopes; verify known defaults.

## Deliverables
- `tests/fixtures/planning/e02/schema-versions.json`

## Agent role and prompt
[DATA_ARCHITECT](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/DATA_ARCHITECT.md) · Prompt ID `UAD-E02-WP12-T02-ST01` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E02-WP12-T02-ST01.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/320 as DATA_ARCHITECT. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
