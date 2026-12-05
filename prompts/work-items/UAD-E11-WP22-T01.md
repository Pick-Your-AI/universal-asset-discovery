# UAD-E11-WP22-T01 — Build offline platform contract test harness with per-target skips and receipts

## Description
Build offline platform contract test harness with per-target skips and receipts. Deliver the checked contract at docs/architecture/contracts/e11-22-testing-platform.md and scope implementation or research evidence to collectors/testing/platform/.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/845)

## Parent
[UAD-E11-WP22](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/825)

## Objective and scope
Build offline platform contract test harness with per-target skips and receipts. Deliver the checked contract at docs/architecture/contracts/e11-22-testing-platform.md and scope implementation or research evidence to collectors/testing/platform/.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Build offline platform contract test harness with per-target skips and receipts. Deliver the checked contract at docs/architecture/contracts/e11-22-testing-platform.md and scope implementation or research evidence to collectors/testing/platform/.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
No required blocking issue.

## Task breakdown
- [UAD-E11-WP22-T01-ST01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/869)
- [UAD-E11-WP22-T01-ST02](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/870)

## Acceptance criteria
- [ ] Device/API fixtures cover managed and unmanaged behavior; device-runtime proof is never inferred from mock results

## Testing requirements
- CI checks expected fixture matrix, unknown coverage and honest skipped native checks

## Deliverables
- `collectors/testing/platform/`
- `docs/architecture/contracts/e11-22-testing-platform.md`

## Agent role and prompt
[PLATFORM_COMPATIBILITY_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/PLATFORM_COMPATIBILITY_ENGINEER.md) · Prompt ID `UAD-E11-WP22-T01` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E11-WP22-T01.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/845 as PLATFORM_COMPATIBILITY_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
