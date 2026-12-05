# UAD-E10-WP19-T01 — Implement the End-of-life information deliverable

## Description
Record published end-of-support/end-of-life dates by product/version/edition/platform with type, timezone/granularity, source and correction history. software_catalog stores product/release/package and licensing claims, never device installations. Keep submitted, observed and inferred claims distinct. This contract can be designed in parallel; integrated catalog consumes approved identity and ingest contracts in Phase 3. Implement the scoped behavior or versioned contract in schemas/software-catalog/end-of-life-information. Tie the implementation to its source and failure cases, and run the synthetic verification below.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/728)

## Parent
[UAD-E10-WP19](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/707)

## Objective and scope
Record published end-of-support/end-of-life dates by product/version/edition/platform with type, timezone/granularity, source and correction history. software_catalog stores product/release/package and licensing claims, never device installations. Keep submitted, observed and inferred claims distinct. This contract can be designed in parallel; integrated catalog consumes approved identity and ingest contracts in Phase 3. Implement the scoped behavior or versioned contract in schemas/software-catalog/end-of-life-information. Tie the implementation to its source and failure cases, and run the synthetic verification below.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Record published end-of-support/end-of-life dates by product/version/edition/platform with type, timezone/granularity, source and correction history. software_catalog stores product/release/package and licensing claims, never device installations. Keep submitted, observed and inferred claims distinct. This contract can be designed in parallel; integrated catalog consumes approved identity and ingest contracts in Phase 3. Implement the scoped behavior or versioned contract in schemas/software-catalog/end-of-life-information. Tie the implementation to its source and failure cases, and run the synthetic verification below.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
- [UAD-E10-WP05-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/714)

## Task breakdown
- [UAD-E10-WP19-T01-ST01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/749)

## Acceptance criteria
- [ ] Unavailable EOL is unknown; extended support not equivalent to standard support; date disagreements surfaced.
- [ ] The spec names the exact input contract, expected output shape and evidence or disposition for the cases in end-of-life-information.json.
- [ ] The implementation or versioned contract passes the named fixture cases.

## Testing requirements
- Test year-only dates, extended offering, late correction and same release with distinct support contracts.

## Deliverables
- `schemas/software-catalog/end-of-life-information`
- `docs/planning/software-catalog/end-of-life-information.md`
- `tests/fixtures/uad/software-catalog/end-of-life-information.json`

## Agent role and prompt
[SOFTWARE_CATALOG_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/SOFTWARE_CATALOG_ENGINEER.md) · Prompt ID `UAD-E10-WP19-T01` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E10-WP19-T01.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/728 as SOFTWARE_CATALOG_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
