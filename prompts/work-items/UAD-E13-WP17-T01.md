# UAD-E13-WP17-T01 — Define compatibility rules for additive fields and version sunset

## Description
Define compatibility rules for additive fields and version sunset. Deliver the checked contract at docs/architecture/contracts/e13-17-versions-compat.md and scope implementation or research evidence to services/api/versions/compat/.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/976)

## Parent
[UAD-E13-WP17](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/960)

## Objective and scope
Define compatibility rules for additive fields and version sunset. Deliver the checked contract at docs/architecture/contracts/e13-17-versions-compat.md and scope implementation or research evidence to services/api/versions/compat/.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Define compatibility rules for additive fields and version sunset. Deliver the checked contract at docs/architecture/contracts/e13-17-versions-compat.md and scope implementation or research evidence to services/api/versions/compat/.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
No required blocking issue.

## Task breakdown
- [UAD-E13-WP17-T01-ST01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1031)
- [UAD-E13-WP17-T01-ST02](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1032)

## Acceptance criteria
- [ ] Versioned clients can negotiate known contract; breaking version has explicit migration/error behavior

## Testing requirements
- Golden prior and current payloads, unknown negotiation and enum extension

## Deliverables
- `services/api/versions/compat/`
- `docs/architecture/contracts/e13-17-versions-compat.md`

## Agent role and prompt
[API_BACKEND_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/API_BACKEND_ENGINEER.md) · Prompt ID `UAD-E13-WP17-T01` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E13-WP17-T01.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/976 as API_BACKEND_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
