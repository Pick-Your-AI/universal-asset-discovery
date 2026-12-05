# UAD-E17-WP03-T01 — Build provenance-bound component artifacts

## Description
Deliver the change at the indicated path. Consume a named source SHA, pinned toolchain and dependency locks; package API, dashboard and collector outputs separately with hashes and build metadata.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1280)

## Parent
[UAD-E17-WP03](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1259)

## Objective and scope
Deliver the change at the indicated path. Consume a named source SHA, pinned toolchain and dependency locks; package API, dashboard and collector outputs separately with hashes and build metadata.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Deliver the change at the indicated path. Consume a named source SHA, pinned toolchain and dependency locks; package API, dashboard and collector outputs separately with hashes and build metadata.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
No required blocking issue.

## Task breakdown
- [UAD-E17-WP03-T01-ST01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1303)

## Acceptance criteria
- [ ] Missing lock input fails; two clean offline builds produce matching normalized payload digests, or a filed reproducibility exception identifies the component.

## Testing requirements
- Build two scratch trees from identical input; change one dependency lock and verify recorded metadata changes.

## Deliverables
- `scripts/build-release`

## Agent role and prompt
[DEVOPS_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/DEVOPS_ENGINEER.md) · Prompt ID `UAD-E17-WP03-T01` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E17-WP03-T01.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1280 as DEVOPS_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
