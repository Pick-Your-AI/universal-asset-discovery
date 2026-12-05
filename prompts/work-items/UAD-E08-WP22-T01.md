# UAD-E08-WP22-T01 — Implement the Catalog matching deliverable

## Description
Implement ordered evidence-backed match rules using exact documented identifiers first and bounded aliases second; link algorithm revision and explanation to results. hardware_catalog stores products/revisions and provenance, never individual unit serials or user/device observations. Keep unproven specs and licensing states explicit and do not publish unapproved source bytes. Implement the scoped behavior or versioned contract in packages/hardware-matching/catalog-matching. Tie the implementation to its source and failure cases, and run the synthetic verification below.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/600)

## Parent
[UAD-E08-WP22](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/578)

## Objective and scope
Implement ordered evidence-backed match rules using exact documented identifiers first and bounded aliases second; link algorithm revision and explanation to results. hardware_catalog stores products/revisions and provenance, never individual unit serials or user/device observations. Keep unproven specs and licensing states explicit and do not publish unapproved source bytes. Implement the scoped behavior or versioned contract in packages/hardware-matching/catalog-matching. Tie the implementation to its source and failure cases, and run the synthetic verification below.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Implement ordered evidence-backed match rules using exact documented identifiers first and bounded aliases second; link algorithm revision and explanation to results. hardware_catalog stores products/revisions and provenance, never individual unit serials or user/device observations. Keep unproven specs and licensing states explicit and do not publish unapproved source bytes. Implement the scoped behavior or versioned contract in packages/hardware-matching/catalog-matching. Tie the implementation to its source and failure cases, and run the synthetic verification below.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
- [UAD-E02-WP13-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/278)
- [UAD-E08-WP07-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/532)
- [UAD-E08-WP16-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/594)
- [UAD-E08-WP17-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/595)
- [UAD-E08-WP18-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/596)
- [UAD-E08-WP19-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/597)

## Task breakdown
- [UAD-E08-WP22-T01-ST01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/622)

## Acceptance criteria
- [ ] Return exact, ambiguous or unmatched deterministically; unconfirmed revision and tied candidates do not auto-merge.
- [ ] The spec names the exact input contract, expected output shape and evidence or disposition for the cases in catalog-matching.json.
- [ ] The implementation or versioned contract passes the named fixture cases.

## Testing requirements
- Test PCI subsystem exact, shared USB identifier, SMBIOS placeholder, and alias collision with reason codes.

## Deliverables
- `packages/hardware-matching/catalog-matching`
- `docs/planning/hardware-catalog/catalog-matching.md`
- `tests/fixtures/uad/hardware-catalog/catalog-matching.json`

## Agent role and prompt
[HARDWARE_CATALOG_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/HARDWARE_CATALOG_ENGINEER.md) · Prompt ID `UAD-E08-WP22-T01` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E08-WP22-T01.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/600 as HARDWARE_CATALOG_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
