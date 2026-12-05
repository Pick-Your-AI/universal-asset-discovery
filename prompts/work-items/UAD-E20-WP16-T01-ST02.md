# UAD-E20-WP16-T01-ST02 — Execute the collector compatibility maintenance fixture check

## Description
Run only the named synthetic controls and capture exact outputs in tests/fixtures/release/e20-wp16/receipt.json. No production, credentials, or real user/device telemetry.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1526)

## Parent
[UAD-E20-WP16-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1519)

## Objective and scope
Run only the named synthetic controls and capture exact outputs in tests/fixtures/release/e20-wp16/receipt.json. No production, credentials, or real user/device telemetry.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Run only the named synthetic controls and capture exact outputs in tests/fixtures/release/e20-wp16/receipt.json. No production, credentials, or real user/device telemetry.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
No required blocking issue.

## Task breakdown
This issue is the independently executable unit.

## Acceptance criteria
- [ ] Record expected versus actual disposition and artifact hashes for collector compatibility maintenance; a failed negative control blocks the receipt.

## Testing requirements
- Replay additive field, missing field and retired API fixtures against the prior and current compatibility matrix; absence means unknown.

## Deliverables
- `tests/fixtures/release/e20-wp16/receipt.json`

## Agent role and prompt
[RELEASE_MANAGER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/RELEASE_MANAGER.md) · Prompt ID `UAD-E20-WP16-T01-ST02` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E20-WP16-T01-ST02.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1526 as RELEASE_MANAGER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
