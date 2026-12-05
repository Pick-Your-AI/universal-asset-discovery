# UAD-E18-WP23-T01 — Define phase gates and exercise a synthetic promotion packet

## Description
Define evidence-driven acceptance in phase order: passive BOINC/Folding@home, Fleet/osquery, unified inventory, then extended sources. Keep execution to synthetic or separately approved isolated runner evidence; record unsupported inputs explicitly.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1409)

## Parent
[UAD-E18-WP23](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1387)

## Objective and scope
Define evidence-driven acceptance in phase order: passive BOINC/Folding@home, Fleet/osquery, unified inventory, then extended sources. Keep execution to synthetic or separately approved isolated runner evidence; record unsupported inputs explicitly.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Define evidence-driven acceptance in phase order: passive BOINC/Folding@home, Fleet/osquery, unified inventory, then extended sources. Keep execution to synthetic or separately approved isolated runner evidence; record unsupported inputs explicitly.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
No required blocking issue.

## Task breakdown
- [UAD-E18-WP23-T01-ST01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1430)

## Acceptance criteria
- [ ] Each phase records exact candidate, fixture/native coverage, pass/fail/not-run and accountable signoff; missing required receipt holds promotion.

## Testing requirements
- Exercise synthetic handoff packets with missing source permission, an unresolved license and valid passive collection.

## Deliverables
- `docs/quality/acceptance-checklist.md`

## Agent role and prompt
[MACOS_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/MACOS_ENGINEER.md) · Prompt ID `UAD-E18-WP23-T01` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E18-WP23-T01.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1409 as MACOS_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
