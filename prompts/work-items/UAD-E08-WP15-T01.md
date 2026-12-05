# UAD-E08-WP15-T01 — Implement the Firmware identification deliverable

## Description
Capture firmware family, version and applicable hardware revisions as product-level source facts; keep device-installed firmware only in user_data. hardware_catalog stores products/revisions and provenance, never individual unit serials or user/device observations. Keep unproven specs and licensing states explicit and do not publish unapproved source bytes. Implement the scoped behavior or versioned contract in schemas/hardware-catalog/firmware-identification. Tie the implementation to its source and failure cases, and run the synthetic verification below.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/593)

## Parent
[UAD-E08-WP15](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/571)

## Objective and scope
Capture firmware family, version and applicable hardware revisions as product-level source facts; keep device-installed firmware only in user_data. hardware_catalog stores products/revisions and provenance, never individual unit serials or user/device observations. Keep unproven specs and licensing states explicit and do not publish unapproved source bytes. Implement the scoped behavior or versioned contract in schemas/hardware-catalog/firmware-identification. Tie the implementation to its source and failure cases, and run the synthetic verification below.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Capture firmware family, version and applicable hardware revisions as product-level source facts; keep device-installed firmware only in user_data. hardware_catalog stores products/revisions and provenance, never individual unit serials or user/device observations. Keep unproven specs and licensing states explicit and do not publish unapproved source bytes. Implement the scoped behavior or versioned contract in schemas/hardware-catalog/firmware-identification. Tie the implementation to its source and failure cases, and run the synthetic verification below.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
- [UAD-E08-WP07-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/532)

## Task breakdown
- [UAD-E08-WP15-T01-ST01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/615)

## Acceptance criteria
- [ ] Same version text from distinct board model never collides; no automatic flash or upgrade instructions issued.
- [ ] The spec names the exact input contract, expected output shape and evidence or disposition for the cases in firmware-identification.json.
- [ ] The implementation or versioned contract passes the named fixture cases.

## Testing requirements
- Use two manufacturers with version 1.2 plus incompatible board revision and nullable installed version overflow.

## Deliverables
- `schemas/hardware-catalog/firmware-identification`
- `docs/planning/hardware-catalog/firmware-identification.md`
- `tests/fixtures/uad/hardware-catalog/firmware-identification.json`

## Agent role and prompt
[HARDWARE_CATALOG_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/HARDWARE_CATALOG_ENGINEER.md) · Prompt ID `UAD-E08-WP15-T01` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E08-WP15-T01.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/593 as HARDWARE_CATALOG_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
