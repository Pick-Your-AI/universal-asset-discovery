# UAD-E02-WP06 — Canonical device identity

## Description
Use server-issued immutable tenant device UUID and opaque scoped source matches; no global hardware fingerprinting.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/81)

## Parent
[UAD-E02](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/4)

## Objective and scope
Use server-issued immutable tenant device UUID and opaque scoped source matches; no global hardware fingerprinting.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Use server-issued immutable tenant device UUID and opaque scoped source matches; no global hardware fingerprinting.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
No required blocking issue.

## Task breakdown
- [UAD-E02-WP06-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/243)
- [UAD-E02-WP06-T02](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/244)

## Acceptance criteria
- [ ] Define enrollment, rotation, reinstall and merge-correction behavior with stable evidence.

## Testing requirements
- Two users on a shared host never conflate identity across tenants; test reset and UUID collision.

## Deliverables
- `docs/planning/e02/device-id.md`
- `tests/fixtures/planning/e02/device-id.json`

## Agent role and prompt
[DATA_ARCHITECT](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/DATA_ARCHITECT.md) · Prompt ID `UAD-E02-WP06` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E02-WP06.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/81 as DATA_ARCHITECT. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
