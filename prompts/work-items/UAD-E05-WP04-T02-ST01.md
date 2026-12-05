# UAD-E05-WP04-T02-ST01 — Verify the cbang failure or boundary case

## Description
Check the fixture’s negative or boundary case against the expected observation; identify any unsupported platforms or permissions, not a live pass. Validate differing CBang versions and unresolved dynamic link evidence without building clients.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/449)

## Parent
[UAD-E05-WP04-T02](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/413)

## Objective and scope
Check the fixture’s negative or boundary case against the expected observation; identify any unsupported platforms or permissions, not a live pass. Validate differing CBang versions and unresolved dynamic link evidence without building clients.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Check the fixture’s negative or boundary case against the expected observation; identify any unsupported platforms or permissions, not a live pass. Validate differing CBang versions and unresolved dynamic link evidence without building clients.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
- [foldingathome](https://github.com/FoldingAtHome/fah-client-bastet)
- [cbang](https://github.com/CauldronDevelopmentLLC/cbang)

## Dependencies
No required blocking issue.

## Task breakdown
This issue is the independently executable unit.

## Acceptance criteria
- [ ] Record fixture input, expected and observed outcomes separately for cbang.

## Testing requirements
- Validate differing CBang versions and unresolved dynamic link evidence without building clients.

## Deliverables
- `tests/fixtures/planning/e05/cbang.json`

## Agent role and prompt
[LICENSE_COMPLIANCE_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/LICENSE_COMPLIANCE_ENGINEER.md) · Prompt ID `UAD-E05-WP04-T02-ST01` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E05-WP04-T02-ST01.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/449 as LICENSE_COMPLIANCE_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
