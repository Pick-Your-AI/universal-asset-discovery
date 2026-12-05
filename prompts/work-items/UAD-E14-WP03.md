# UAD-E14-WP03 — Hardware Catalog schema

## Description
Model product/revision/spec/source identities independently of device sightings.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1003)

## Parent
[UAD-E14](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/16)

## Objective and scope
Model product/revision/spec/source identities independently of device sightings.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Model product/revision/spec/source identities independently of device sightings.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
No required blocking issue.

## Task breakdown
- [UAD-E14-WP03-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1016)

## Acceptance criteria
- [ ] Unknown revision is explicit; enforce no serial, MAC, unit identifier or tenant ownership field

## Testing requirements
- Schema introspection and fixture with two revisions and conflicting specs

## Deliverables
- `db/hardware_catalog/tables/`
- `docs/architecture/contracts/e14-03-hardware_catalog-tables.md`
- `tests/fixtures/uad/e14/hardware_catalog/tables/`
- `tests/contracts/uad/e14/hardware_catalog/tables/`

## Agent role and prompt
[DATABASE_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/DATABASE_ENGINEER.md) · Prompt ID `UAD-E14-WP03` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E14-WP03.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1003 as DATABASE_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
