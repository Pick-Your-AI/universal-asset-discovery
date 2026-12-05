# UAD-E13-WP08-T01 — Expose authorized receipt and normalized observation reads separately from raw

## Description
Expose authorized receipt and normalized observation reads separately from raw. Reconcile cross-epic gate: authenticated observation receipt. Deliver the checked contract at docs/architecture/contracts/e13-08-observations-resources.md and scope implementation or research evidence to services/api/observations/resources/.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/967)

## Parent
[UAD-E13-WP08](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/951)

## Objective and scope
Expose authorized receipt and normalized observation reads separately from raw. Reconcile cross-epic gate: authenticated observation receipt. Deliver the checked contract at docs/architecture/contracts/e13-08-observations-resources.md and scope implementation or research evidence to services/api/observations/resources/.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Expose authorized receipt and normalized observation reads separately from raw. Reconcile cross-epic gate: authenticated observation receipt. Deliver the checked contract at docs/architecture/contracts/e13-08-observations-resources.md and scope implementation or research evidence to services/api/observations/resources/.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
- [UAD-E12-WP02-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/854)
- [UAD-E13-WP03-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/914)

## Task breakdown
- [UAD-E13-WP08-T01-ST01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/987)
- [UAD-E13-WP08-T01-ST02](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/988)

## Acceptance criteria
- [ ] Read scopes distinguish projected facts and redacted raw evidence; no synchronous collector execution

## Testing requirements
- Synthetic missing, unauthorized, redacted and mixed-success receipt

## Deliverables
- `services/api/observations/resources/`
- `docs/architecture/contracts/e13-08-observations-resources.md`

## Agent role and prompt
[API_BACKEND_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/API_BACKEND_ENGINEER.md) · Prompt ID `UAD-E13-WP08-T01` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E13-WP08-T01.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/967 as API_BACKEND_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
