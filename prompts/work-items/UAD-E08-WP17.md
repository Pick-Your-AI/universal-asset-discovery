# UAD-E08-WP17 — USB identifiers

## Description
Normalize USB VID/PID, optional revision and class/interface context independent of unit ID; attribute source and handle composite or bootloader forms. hardware_catalog stores products/revisions and provenance, never individual unit serials or user/device observations. Keep unproven specs and licensing states explicit and do not publish unapproved source bytes.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/573)

## Parent
[UAD-E08](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/10)

## Objective and scope
Normalize USB VID/PID, optional revision and class/interface context independent of unit ID; attribute source and handle composite or bootloader forms. hardware_catalog stores products/revisions and provenance, never individual unit serials or user/device observations. Keep unproven specs and licensing states explicit and do not publish unapproved source bytes.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Normalize USB VID/PID, optional revision and class/interface context independent of unit ID; attribute source and handle composite or bootloader forms. hardware_catalog stores products/revisions and provenance, never individual unit serials or user/device observations. Keep unproven specs and licensing states explicit and do not publish unapproved source bytes.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
No required blocking issue.

## Task breakdown
- [UAD-E08-WP17-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/595)

## Acceptance criteria
- [ ] Vendor-only code never resolves a product; interface and transport modes not counted as multiple physical products.

## Testing requirements
- Test composite fixture, reused vendor/product pair, invalid zero/hex and normal versus bootloader modes.

## Deliverables
- `docs/planning/hardware-catalog/usb-identifiers.md`
- `tests/fixtures/uad/hardware-catalog/usb-identifiers.json`

## Agent role and prompt
[HARDWARE_CATALOG_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/HARDWARE_CATALOG_ENGINEER.md) · Prompt ID `UAD-E08-WP17` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E08-WP17.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/573 as HARDWARE_CATALOG_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
