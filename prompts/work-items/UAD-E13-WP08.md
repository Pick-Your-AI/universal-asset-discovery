# UAD-E13-WP08 — Observation APIs

## Description
Expose authorized receipt and normalized observation reads separately from raw. Reconcile cross-epic gate: authenticated observation receipt.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/951)

## Parent
[UAD-E13](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/15)

## Objective and scope
Expose authorized receipt and normalized observation reads separately from raw. Reconcile cross-epic gate: authenticated observation receipt.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Expose authorized receipt and normalized observation reads separately from raw. Reconcile cross-epic gate: authenticated observation receipt.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
No required blocking issue.

## Task breakdown
- [UAD-E13-WP08-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/967)

## Acceptance criteria
- [ ] Read scopes distinguish projected facts and redacted raw evidence; no synchronous collector execution

## Testing requirements
- Synthetic missing, unauthorized, redacted and mixed-success receipt

## Deliverables
- `services/api/observations/resources/`
- `docs/architecture/contracts/e13-08-observations-resources.md`
- `tests/fixtures/uad/e13/observations/resources/`
- `tests/contracts/uad/e13/observations/resources/`

## Agent role and prompt
[API_BACKEND_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/API_BACKEND_ENGINEER.md) · Prompt ID `UAD-E13-WP08` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E13-WP08.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/951 as API_BACKEND_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
