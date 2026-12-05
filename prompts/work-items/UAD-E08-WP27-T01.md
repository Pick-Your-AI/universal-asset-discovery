# UAD-E08-WP27-T01 — Implement the Catalog history deliverable

## Description
Store append-only time/version transitions for product and revisions including snapshot ID, merges and corrections; document effective vs ingest times. hardware_catalog stores products/revisions and provenance, never individual unit serials or user/device observations. Keep unproven specs and licensing states explicit and do not publish unapproved source bytes. Implement the scoped behavior or versioned contract in schemas/hardware-catalog/catalog-history. Tie the implementation to its source and failure cases, and run the synthetic verification below.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/605)

## Parent
[UAD-E08-WP27](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/583)

## Objective and scope
Store append-only time/version transitions for product and revisions including snapshot ID, merges and corrections; document effective vs ingest times. hardware_catalog stores products/revisions and provenance, never individual unit serials or user/device observations. Keep unproven specs and licensing states explicit and do not publish unapproved source bytes. Implement the scoped behavior or versioned contract in schemas/hardware-catalog/catalog-history. Tie the implementation to its source and failure cases, and run the synthetic verification below.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Store append-only time/version transitions for product and revisions including snapshot ID, merges and corrections; document effective vs ingest times. hardware_catalog stores products/revisions and provenance, never individual unit serials or user/device observations. Keep unproven specs and licensing states explicit and do not publish unapproved source bytes. Implement the scoped behavior or versioned contract in schemas/hardware-catalog/catalog-history. Tie the implementation to its source and failure cases, and run the synthetic verification below.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
- [UAD-E08-WP24-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/602)
- [UAD-E08-WP25-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/603)

## Task breakdown
- [UAD-E08-WP27-T01-ST01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/627)

## Acceptance criteria
- [ ] Historical catalog IDs remain referentially resolvable; time travel reconstructs previous accepted state.
- [ ] The spec names the exact input contract, expected output shape and evidence or disposition for the cases in catalog-history.json.
- [ ] The implementation or versioned contract passes the named fixture cases.

## Testing requirements
- Replay late specification update, merge and unmerge, then compare two canonical as-of snapshots.

## Deliverables
- `schemas/hardware-catalog/catalog-history`
- `docs/planning/hardware-catalog/catalog-history.md`
- `tests/fixtures/uad/hardware-catalog/catalog-history.json`

## Agent role and prompt
[HARDWARE_CATALOG_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/HARDWARE_CATALOG_ENGINEER.md) · Prompt ID `UAD-E08-WP27-T01` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E08-WP27-T01.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/605 as HARDWARE_CATALOG_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
