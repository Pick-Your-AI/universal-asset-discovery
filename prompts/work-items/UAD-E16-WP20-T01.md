# UAD-E16-WP20-T01 — Assemble third-party release notices

## Description
Generate notices from authorized inventory/license and attribution records, with exact applicable text included where required.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1222)

## Parent
[UAD-E16-WP20](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1206)

## Objective and scope
Generate notices from authorized inventory/license and attribution records, with exact applicable text included where required.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Generate notices from authorized inventory/license and attribution records, with exact applicable text included where required.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
No required blocking issue.

## Task breakdown
- [UAD-E16-WP20-T01-ST01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1253)
- [UAD-E16-WP20-T01-ST02](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1254)

## Acceptance criteria
- [ ] Each distributed component with a notice obligation appears once per scoped release and missing evidence blocks the notice check.

## Testing requirements
- Inspect a synthetic release with bundled/referenced components and two versions with distinct notices.

## Deliverables
- `docs/security/notices.md`
- `tests/fixtures/security/notices.json`

## Agent role and prompt
[LICENSE_COMPLIANCE_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/LICENSE_COMPLIANCE_ENGINEER.md) · Prompt ID `UAD-E16-WP20-T01` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E16-WP20-T01.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1222 as LICENSE_COMPLIANCE_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
