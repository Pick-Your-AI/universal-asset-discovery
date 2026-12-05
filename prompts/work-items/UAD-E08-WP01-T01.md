# UAD-E08-WP01-T01 — Implement the Hardware taxonomy deliverable

## Description
Define a versioned component-class vocabulary with explicit extension and unknown handling; distinguish chassis/device products and constituent components. hardware_catalog stores products/revisions and provenance, never individual unit serials or user/device observations. Keep unproven specs and licensing states explicit and do not publish unapproved source bytes. Implement the scoped behavior or versioned contract in schemas/hardware-catalog/hardware-taxonomy. Tie the implementation to its source and failure cases, and run the synthetic verification below.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/526)

## Parent
[UAD-E08-WP01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/504)

## Objective and scope
Define a versioned component-class vocabulary with explicit extension and unknown handling; distinguish chassis/device products and constituent components. hardware_catalog stores products/revisions and provenance, never individual unit serials or user/device observations. Keep unproven specs and licensing states explicit and do not publish unapproved source bytes. Implement the scoped behavior or versioned contract in schemas/hardware-catalog/hardware-taxonomy. Tie the implementation to its source and failure cases, and run the synthetic verification below.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Define a versioned component-class vocabulary with explicit extension and unknown handling; distinguish chassis/device products and constituent components. hardware_catalog stores products/revisions and provenance, never individual unit serials or user/device observations. Keep unproven specs and licensing states explicit and do not publish unapproved source bytes. Implement the scoped behavior or versioned contract in schemas/hardware-catalog/hardware-taxonomy. Tie the implementation to its source and failure cases, and run the synthetic verification below.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
No required blocking issue.

## Task breakdown
- [UAD-E08-WP01-T01-ST01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/558)

## Acceptance criteria
- [ ] Canonical class IDs stable across label changes; unclassified input preserved without inferred class.
- [ ] The spec names the exact input contract, expected output shape and evidence or disposition for the cases in hardware-taxonomy.json.
- [ ] The implementation or versioned contract passes the named fixture cases.

## Testing requirements
- Validate CPU, accelerator, composite appliance and unknown-class fixtures with deterministic taxonomy revision selection.

## Deliverables
- `schemas/hardware-catalog/hardware-taxonomy`
- `docs/planning/hardware-catalog/hardware-taxonomy.md`
- `tests/fixtures/uad/hardware-catalog/hardware-taxonomy.json`

## Agent role and prompt
[HARDWARE_CATALOG_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/HARDWARE_CATALOG_ENGINEER.md) · Prompt ID `UAD-E08-WP01-T01` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E08-WP01-T01.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/526 as HARDWARE_CATALOG_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
