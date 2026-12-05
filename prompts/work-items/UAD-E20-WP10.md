# UAD-E20-WP10 — Migration procedures

## Description
Rehearse forward migrations and evidence backfills without mixing the three PostgreSQL schemas.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1460)

## Parent
[UAD-E20](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/41)

## Objective and scope
Rehearse forward migrations and evidence backfills without mixing the three PostgreSQL schemas.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Rehearse forward migrations and evidence backfills without mixing the three PostgreSQL schemas.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
No required blocking issue.

## Task breakdown
- [UAD-E20-WP10-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1477)

## Acceptance criteria
- [ ] Preserve device UUID, all original timestamps and lineage; mutations and row-count reconciliations are recorded by schema.

## Testing requirements
- Run interruption, replay and malformed-row fixtures in disposable PostgreSQL; verify stable identities, quarantined invalid rows and no duplication.

## Deliverables
- `docs/release/migration.md`
- `tests/fixtures/release/e20-wp10/receipt.json`

## Agent role and prompt
[RELEASE_MANAGER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/RELEASE_MANAGER.md) · Prompt ID `UAD-E20-WP10` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E20-WP10.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1460 as RELEASE_MANAGER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
