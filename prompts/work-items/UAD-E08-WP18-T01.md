# UAD-E08-WP18-T01 — Implement the SMBIOS identification deliverable

## Description
Parse permitted manufacturer/product/family/board-version fields with placeholder suppression; keep serial/UUID fields out of catalog mapping. hardware_catalog stores products/revisions and provenance, never individual unit serials or user/device observations. Keep unproven specs and licensing states explicit and do not publish unapproved source bytes. Implement the scoped behavior or versioned contract in schemas/hardware-catalog/smbios-identification. Tie the implementation to its source and failure cases, and run the synthetic verification below.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/596)

## Parent
[UAD-E08-WP18](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/574)

## Objective and scope
Parse permitted manufacturer/product/family/board-version fields with placeholder suppression; keep serial/UUID fields out of catalog mapping. hardware_catalog stores products/revisions and provenance, never individual unit serials or user/device observations. Keep unproven specs and licensing states explicit and do not publish unapproved source bytes. Implement the scoped behavior or versioned contract in schemas/hardware-catalog/smbios-identification. Tie the implementation to its source and failure cases, and run the synthetic verification below.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Parse permitted manufacturer/product/family/board-version fields with placeholder suppression; keep serial/UUID fields out of catalog mapping. hardware_catalog stores products/revisions and provenance, never individual unit serials or user/device observations. Keep unproven specs and licensing states explicit and do not publish unapproved source bytes. Implement the scoped behavior or versioned contract in schemas/hardware-catalog/smbios-identification. Tie the implementation to its source and failure cases, and run the synthetic verification below.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
No required blocking issue.

## Task breakdown
- [UAD-E08-WP18-T01-ST01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/618)

## Acceptance criteria
- [ ] Generic OEM placeholders remain unmatched; board and system product candidates remain separate.
- [ ] The spec names the exact input contract, expected output shape and evidence or disposition for the cases in smbios-identification.json.
- [ ] The implementation or versioned contract passes the named fixture cases.

## Testing requirements
- Replay To Be Filled By O.E.M., UUID/serial bait, conflicting chassis vs baseboard names, and valid model.

## Deliverables
- `schemas/hardware-catalog/smbios-identification`
- `docs/planning/hardware-catalog/smbios-identification.md`
- `tests/fixtures/uad/hardware-catalog/smbios-identification.json`

## Agent role and prompt
[HARDWARE_CATALOG_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/HARDWARE_CATALOG_ENGINEER.md) · Prompt ID `UAD-E08-WP18-T01` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E08-WP18-T01.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/596 as HARDWARE_CATALOG_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
