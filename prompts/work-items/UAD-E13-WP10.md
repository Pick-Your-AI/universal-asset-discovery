# UAD-E13-WP10 — Software catalog APIs

## Description
Serve version/platform/package/license records with evidence.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/953)

## Parent
[UAD-E13](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/15)

## Objective and scope
Serve version/platform/package/license records with evidence.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Serve version/platform/package/license records with evidence.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
No required blocking issue.

## Task breakdown
- [UAD-E13-WP10-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/969)

## Acceptance criteria
- [ ] Preserve ecosystem-specific version syntax and unknown license; avoid conflating inventory row with product

## Testing requirements
- Synthetic differing package aliases, unverified license and unknown release dates

## Deliverables
- `services/api/catalog/software/`
- `docs/architecture/contracts/e13-10-catalog-software.md`
- `tests/fixtures/uad/e13/catalog/software/`
- `tests/contracts/uad/e13/catalog/software/`

## Agent role and prompt
[API_BACKEND_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/API_BACKEND_ENGINEER.md) · Prompt ID `UAD-E13-WP10` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E13-WP10.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/953 as API_BACKEND_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
