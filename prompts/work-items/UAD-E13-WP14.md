# UAD-E13-WP14 — Pagination

## Description
Use opaque stable cursor bound to sort, filters and tenant.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/957)

## Parent
[UAD-E13](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/15)

## Objective and scope
Use opaque stable cursor bound to sort, filters and tenant.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Use opaque stable cursor bound to sort, filters and tenant.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
No required blocking issue.

## Task breakdown
- [UAD-E13-WP14-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/973)

## Acceptance criteria
- [ ] Deterministic tie-break on ID and reject stale/tampered or cross-tenant tokens without row leaks

## Testing requirements
- Concurrent append, duplicate sort key, invalid cursor and tenant switch

## Deliverables
- `services/api/query/pagination/`
- `docs/architecture/contracts/e13-14-query-pagination.md`
- `tests/fixtures/uad/e13/query/pagination/`
- `tests/contracts/uad/e13/query/pagination/`

## Agent role and prompt
[API_BACKEND_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/API_BACKEND_ENGINEER.md) · Prompt ID `UAD-E13-WP14` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E13-WP14.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/957 as API_BACKEND_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
