# UAD-E10-WP15-T01 — Implement the Software aliases deliverable

## Description
Record qualified alternate names with ecosystem, publisher, language, product/release scope and source; preserve ambiguity. software_catalog stores product/release/package and licensing claims, never device installations. Keep submitted, observed and inferred claims distinct. This contract can be designed in parallel; integrated catalog consumes approved identity and ingest contracts in Phase 3. Implement the scoped behavior or versioned contract in packages/software-matching/software-aliases. Tie the implementation to its source and failure cases, and run the synthetic verification below.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/724)

## Parent
[UAD-E10-WP15](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/703)

## Objective and scope
Record qualified alternate names with ecosystem, publisher, language, product/release scope and source; preserve ambiguity. software_catalog stores product/release/package and licensing claims, never device installations. Keep submitted, observed and inferred claims distinct. This contract can be designed in parallel; integrated catalog consumes approved identity and ingest contracts in Phase 3. Implement the scoped behavior or versioned contract in packages/software-matching/software-aliases. Tie the implementation to its source and failure cases, and run the synthetic verification below.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Record qualified alternate names with ecosystem, publisher, language, product/release scope and source; preserve ambiguity. software_catalog stores product/release/package and licensing claims, never device installations. Keep submitted, observed and inferred claims distinct. This contract can be designed in parallel; integrated catalog consumes approved identity and ingest contracts in Phase 3. Implement the scoped behavior or versioned contract in packages/software-matching/software-aliases. Tie the implementation to its source and failure cases, and run the synthetic verification below.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
- [UAD-E10-WP02-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/668)

## Task breakdown
- [UAD-E10-WP15-T01-ST01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/745)

## Acceptance criteria
- [ ] Alias-only matches with conflicting publishers return candidates, not an automatic link.
- [ ] The spec names the exact input contract, expected output shape and evidence or disposition for the cases in software-aliases.json.
- [ ] The implementation or versioned contract passes the named fixture cases.

## Testing requirements
- Test whitespace/case normalization, vendor rename, forks and identical package display names.

## Deliverables
- `packages/software-matching/software-aliases`
- `docs/planning/software-catalog/software-aliases.md`
- `tests/fixtures/uad/software-catalog/software-aliases.json`

## Agent role and prompt
[SOFTWARE_CATALOG_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/SOFTWARE_CATALOG_ENGINEER.md) · Prompt ID `UAD-E10-WP15-T01` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E10-WP15-T01.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/724 as SOFTWARE_CATALOG_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
