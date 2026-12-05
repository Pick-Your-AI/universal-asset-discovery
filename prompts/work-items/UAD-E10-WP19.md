# UAD-E10-WP19 — End-of-life information

## Description
Record published end-of-support/end-of-life dates by product/version/edition/platform with type, timezone/granularity, source and correction history. software_catalog stores product/release/package and licensing claims, never device installations. Keep submitted, observed and inferred claims distinct. This contract can be designed in parallel; integrated catalog consumes approved identity and ingest contracts in Phase 3.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/707)

## Parent
[UAD-E10](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/12)

## Objective and scope
Record published end-of-support/end-of-life dates by product/version/edition/platform with type, timezone/granularity, source and correction history. software_catalog stores product/release/package and licensing claims, never device installations. Keep submitted, observed and inferred claims distinct. This contract can be designed in parallel; integrated catalog consumes approved identity and ingest contracts in Phase 3.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Record published end-of-support/end-of-life dates by product/version/edition/platform with type, timezone/granularity, source and correction history. software_catalog stores product/release/package and licensing claims, never device installations. Keep submitted, observed and inferred claims distinct. This contract can be designed in parallel; integrated catalog consumes approved identity and ingest contracts in Phase 3.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
No required blocking issue.

## Task breakdown
- [UAD-E10-WP19-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/728)

## Acceptance criteria
- [ ] Unavailable EOL is unknown; extended support not equivalent to standard support; date disagreements surfaced.

## Testing requirements
- Test year-only dates, extended offering, late correction and same release with distinct support contracts.

## Deliverables
- `docs/planning/software-catalog/end-of-life-information.md`
- `tests/fixtures/uad/software-catalog/end-of-life-information.json`

## Agent role and prompt
[SOFTWARE_CATALOG_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/SOFTWARE_CATALOG_ENGINEER.md) · Prompt ID `UAD-E10-WP19` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E10-WP19.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/707 as SOFTWARE_CATALOG_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
