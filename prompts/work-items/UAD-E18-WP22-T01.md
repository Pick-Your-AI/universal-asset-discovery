# UAD-E18-WP22-T01 — Preserve defect-linked inventory fixtures and replay

## Description
Maintain defect-linked synthetic regressions for identity, stale snapshots, passive sources and consent changes. Keep execution to synthetic or separately approved isolated runner evidence; record unsupported inputs explicitly.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1408)

## Parent
[UAD-E18-WP22](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1386)

## Objective and scope
Maintain defect-linked synthetic regressions for identity, stale snapshots, passive sources and consent changes. Keep execution to synthetic or separately approved isolated runner evidence; record unsupported inputs explicitly.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Maintain defect-linked synthetic regressions for identity, stale snapshots, passive sources and consent changes. Keep execution to synthetic or separately approved isolated runner evidence; record unsupported inputs explicitly.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
No required blocking issue.

## Task breakdown
- [UAD-E18-WP22-T01-ST01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1429)

## Acceptance criteria
- [ ] Every included regression has fixed input and expected output and is linked to a tracked decision or issue without live evidence.

## Testing requirements
- Run golden fixtures before and after scoped edits; include duplicate source IDs on distinct tenants and daylight-transition timestamps.

## Deliverables
- `tests/regression/test_discovery_invariants.py`

## Agent role and prompt
[MACOS_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/MACOS_ENGINEER.md) · Prompt ID `UAD-E18-WP22-T01` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E18-WP22-T01.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1408 as MACOS_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
