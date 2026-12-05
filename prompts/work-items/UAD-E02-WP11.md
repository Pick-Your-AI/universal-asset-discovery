# UAD-E02-WP11 — Source provenance

## Description
Bind claims to immutable source-specific match IDs, parser version and permission context; retain allowed raw originals separately from sanitized projections.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/86)

## Parent
[UAD-E02](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/4)

## Objective and scope
Bind claims to immutable source-specific match IDs, parser version and permission context; retain allowed raw originals separately from sanitized projections.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Bind claims to immutable source-specific match IDs, parser version and permission context; retain allowed raw originals separately from sanitized projections.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
No required blocking issue.

## Task breakdown
- [UAD-E02-WP11-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/253)
- [UAD-E02-WP11-T02](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/254)

## Acceptance criteria
- [ ] Specify source URI or device-local origin, lineage digests, private blob access and field redaction.

## Testing requirements
- Trace normalized GPU record to raw hash and reject inaccessible evidence across tenants.

## Deliverables
- `docs/planning/e02/provenance.md`
- `tests/fixtures/planning/e02/provenance.json`

## Agent role and prompt
[DATA_ARCHITECT](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/DATA_ARCHITECT.md) · Prompt ID `UAD-E02-WP11` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E02-WP11.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/86 as DATA_ARCHITECT. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
