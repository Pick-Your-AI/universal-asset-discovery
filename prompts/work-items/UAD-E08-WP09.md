# UAD-E08-WP09 — GPU catalog

## Description
Represent product/revision, memory variants, interface and documented capabilities with context; distinguish marketed device capability from runtime compatibility. hardware_catalog stores products/revisions and provenance, never individual unit serials or user/device observations. Keep unproven specs and licensing states explicit and do not publish unapproved source bytes.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/565)

## Parent
[UAD-E08](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/10)

## Objective and scope
Represent product/revision, memory variants, interface and documented capabilities with context; distinguish marketed device capability from runtime compatibility. hardware_catalog stores products/revisions and provenance, never individual unit serials or user/device observations. Keep unproven specs and licensing states explicit and do not publish unapproved source bytes.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Represent product/revision, memory variants, interface and documented capabilities with context; distinguish marketed device capability from runtime compatibility. hardware_catalog stores products/revisions and provenance, never individual unit serials or user/device observations. Keep unproven specs and licensing states explicit and do not publish unapproved source bytes.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
No required blocking issue.

## Task breakdown
- [UAD-E08-WP09-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/587)

## Acceptance criteria
- [ ] Laptop/desktop or memory variants remain distinguishable; unavailable runtime APIs are not inferred.

## Testing requirements
- Test same marketing name with differing VRAM, integrated shared memory, and contradictory source spec.

## Deliverables
- `docs/planning/hardware-catalog/gpu-catalog.md`
- `tests/fixtures/uad/hardware-catalog/gpu-catalog.json`

## Agent role and prompt
[HARDWARE_CATALOG_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/HARDWARE_CATALOG_ENGINEER.md) · Prompt ID `UAD-E08-WP09` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E08-WP09.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/565 as HARDWARE_CATALOG_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
