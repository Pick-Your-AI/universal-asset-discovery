# UAD-E10-WP17-T01 — Implement the Version matching deliverable

## Description
Link normalized installations to product versions/builds under ecosystem rules; require evidence for enrichment from partial version string and leave variants unspecified. software_catalog stores product/release/package and licensing claims, never device installations. Keep submitted, observed and inferred claims distinct. This contract can be designed in parallel; integrated catalog consumes approved identity and ingest contracts in Phase 3. Implement the scoped behavior or versioned contract in packages/software-matching/version-matching. Tie the implementation to its source and failure cases, and run the synthetic verification below.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/726)

## Parent
[UAD-E10-WP17](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/705)

## Objective and scope
Link normalized installations to product versions/builds under ecosystem rules; require evidence for enrichment from partial version string and leave variants unspecified. software_catalog stores product/release/package and licensing claims, never device installations. Keep submitted, observed and inferred claims distinct. This contract can be designed in parallel; integrated catalog consumes approved identity and ingest contracts in Phase 3. Implement the scoped behavior or versioned contract in packages/software-matching/version-matching. Tie the implementation to its source and failure cases, and run the synthetic verification below.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Link normalized installations to product versions/builds under ecosystem rules; require evidence for enrichment from partial version string and leave variants unspecified. software_catalog stores product/release/package and licensing claims, never device installations. Keep submitted, observed and inferred claims distinct. This contract can be designed in parallel; integrated catalog consumes approved identity and ingest contracts in Phase 3. Implement the scoped behavior or versioned contract in packages/software-matching/version-matching. Tie the implementation to its source and failure cases, and run the synthetic verification below.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
- [UAD-E10-WP16-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/725)
- [UAD-E10-WP05-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/714)
- [UAD-E10-WP06-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/715)

## Task breakdown
- [UAD-E10-WP17-T01-ST01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/747)

## Acceptance criteria
- [ ] One matched version never implies a particular edition, build or architecture absent evidence.
- [ ] The spec names the exact input contract, expected output shape and evidence or disposition for the cases in version-matching.json.
- [ ] The implementation or versioned contract passes the named fixture cases.

## Testing requirements
- Test bundled OEM build text, truncated display version, missing epoch and two builds at one upstream version.

## Deliverables
- `packages/software-matching/version-matching`
- `docs/planning/software-catalog/version-matching.md`
- `tests/fixtures/uad/software-catalog/version-matching.json`

## Agent role and prompt
[SOFTWARE_CATALOG_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/SOFTWARE_CATALOG_ENGINEER.md) · Prompt ID `UAD-E10-WP17-T01` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E10-WP17-T01.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/726 as SOFTWARE_CATALOG_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
