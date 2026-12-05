# UAD-E10-WP03-T01 — Implement the Product families deliverable

## Description
Represent versioned grouping of related products, attributed to publisher/source; do not treat family membership as dependency or interchangeability. software_catalog stores product/release/package and licensing claims, never device installations. Keep submitted, observed and inferred claims distinct. This contract can be designed in parallel; integrated catalog consumes approved identity and ingest contracts in Phase 3. Implement the scoped behavior or versioned contract in schemas/software-catalog/product-families. Tie the implementation to its source and failure cases, and run the synthetic verification below.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/669)

## Parent
[UAD-E10-WP03](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/648)

## Objective and scope
Represent versioned grouping of related products, attributed to publisher/source; do not treat family membership as dependency or interchangeability. software_catalog stores product/release/package and licensing claims, never device installations. Keep submitted, observed and inferred claims distinct. This contract can be designed in parallel; integrated catalog consumes approved identity and ingest contracts in Phase 3. Implement the scoped behavior or versioned contract in schemas/software-catalog/product-families. Tie the implementation to its source and failure cases, and run the synthetic verification below.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Represent versioned grouping of related products, attributed to publisher/source; do not treat family membership as dependency or interchangeability. software_catalog stores product/release/package and licensing claims, never device installations. Keep submitted, observed and inferred claims distinct. This contract can be designed in parallel; integrated catalog consumes approved identity and ingest contracts in Phase 3. Implement the scoped behavior or versioned contract in schemas/software-catalog/product-families. Tie the implementation to its source and failure cases, and run the synthetic verification below.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
- [UAD-E10-WP02-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/668)

## Task breakdown
- [UAD-E10-WP03-T01-ST01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/691)

## Acceptance criteria
- [ ] Renamed family keeps stable identity where evidenced; membership changes do not mutate product ID.
- [ ] The spec names the exact input contract, expected output shape and evidence or disposition for the cases in product-families.json.
- [ ] The implementation or versioned contract passes the named fixture cases.

## Testing requirements
- Test renamed suite and moved product; verify current and historical membership lists.

## Deliverables
- `schemas/software-catalog/product-families`
- `docs/planning/software-catalog/product-families.md`
- `tests/fixtures/uad/software-catalog/product-families.json`

## Agent role and prompt
[SOFTWARE_CATALOG_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/SOFTWARE_CATALOG_ENGINEER.md) · Prompt ID `UAD-E10-WP03-T01` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E10-WP03-T01.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/669 as SOFTWARE_CATALOG_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
