# UAD-E18-WP12-T01 — Verify Windows read surfaces and standard-user missingness

## Description
Test Windows adapter fixtures for authorized local inventory APIs with ordinary-user and denied service access. Keep execution to synthetic or separately approved isolated runner evidence; record unsupported inputs explicitly.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1354)

## Parent
[UAD-E18-WP12](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1333)

## Objective and scope
Test Windows adapter fixtures for authorized local inventory APIs with ordinary-user and denied service access. Keep execution to synthetic or separately approved isolated runner evidence; record unsupported inputs explicitly.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Test Windows adapter fixtures for authorized local inventory APIs with ordinary-user and denied service access. Keep execution to synthetic or separately approved isolated runner evidence; record unsupported inputs explicitly.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
No required blocking issue.

## Task breakdown
- [UAD-E18-WP12-T01-ST01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1376)

## Acceptance criteria
- [ ] Windows case/Unicode paths and architecture distinguish distinct installations; denied capability remains typed unknown and does not elevate.

## Testing requirements
- Feed synthetic supported, missing-service and access-denied replies; later require named approved runner evidence for real platform acceptance.

## Deliverables
- `tests/platform/windows/test_inventory_surface.py`

## Agent role and prompt
[WINDOWS_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/WINDOWS_ENGINEER.md) · Prompt ID `UAD-E18-WP12-T01` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E18-WP12-T01.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1354 as WINDOWS_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
