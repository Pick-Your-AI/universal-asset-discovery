# UAD-E08-WP26-T01 — Implement the Catalog verification deliverable

## Description
Publish a claim checklist with reviewed sources, unit checks, redistribution decision and product/revision levels; record unresolved fields. hardware_catalog stores products/revisions and provenance, never individual unit serials or user/device observations. Keep unproven specs and licensing states explicit and do not publish unapproved source bytes. Implement the scoped behavior or versioned contract in packages/hardware-matching/catalog-verification. Tie the implementation to its source and failure cases, and run the synthetic verification below.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/604)

## Parent
[UAD-E08-WP26](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/582)

## Objective and scope
Publish a claim checklist with reviewed sources, unit checks, redistribution decision and product/revision levels; record unresolved fields. hardware_catalog stores products/revisions and provenance, never individual unit serials or user/device observations. Keep unproven specs and licensing states explicit and do not publish unapproved source bytes. Implement the scoped behavior or versioned contract in packages/hardware-matching/catalog-verification. Tie the implementation to its source and failure cases, and run the synthetic verification below.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Publish a claim checklist with reviewed sources, unit checks, redistribution decision and product/revision levels; record unresolved fields. hardware_catalog stores products/revisions and provenance, never individual unit serials or user/device observations. Keep unproven specs and licensing states explicit and do not publish unapproved source bytes. Implement the scoped behavior or versioned contract in packages/hardware-matching/catalog-verification. Tie the implementation to its source and failure cases, and run the synthetic verification below.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
- [UAD-E08-WP20-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/598)
- [UAD-E08-WP21-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/599)

## Task breakdown
- [UAD-E08-WP26-T01-ST01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/626)

## Acceptance criteria
- [ ] Each verified field has one eligible stable evidence locator; disputed claims remain unresolved.
- [ ] The spec names the exact input contract, expected output shape and evidence or disposition for the cases in catalog-verification.json.
- [ ] The implementation or versioned contract passes the named fixture cases.

## Testing requirements
- Sample source digest changes, unavailable source, unapproved license and unsupported revision assertion.

## Deliverables
- `packages/hardware-matching/catalog-verification`
- `docs/planning/hardware-catalog/catalog-verification.md`
- `tests/fixtures/uad/hardware-catalog/catalog-verification.json`

## Agent role and prompt
[HARDWARE_CATALOG_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/HARDWARE_CATALOG_ENGINEER.md) · Prompt ID `UAD-E08-WP26-T01` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E08-WP26-T01.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/604 as HARDWARE_CATALOG_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
