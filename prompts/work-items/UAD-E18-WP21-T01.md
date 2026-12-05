# UAD-E18-WP21-T01 — Verify keyboard navigation and announced dashboard state

## Description
Test dashboard inventory and consent UI in a local browser with synthetic rows, including unsupported and error states. Keep execution to synthetic or separately approved isolated runner evidence; record unsupported inputs explicitly.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1407)

## Parent
[UAD-E18-WP21](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1385)

## Objective and scope
Test dashboard inventory and consent UI in a local browser with synthetic rows, including unsupported and error states. Keep execution to synthetic or separately approved isolated runner evidence; record unsupported inputs explicitly.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Test dashboard inventory and consent UI in a local browser with synthetic rows, including unsupported and error states. Keep execution to synthetic or separately approved isolated runner evidence; record unsupported inputs explicitly.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
No required blocking issue.

## Task breakdown
- [UAD-E18-WP21-T01-ST01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1428)

## Acceptance criteria
- [ ] Inventory filters, consent controls and modal return focus are keyboard-operable and have programmatically named controls and announced statuses.

## Testing requirements
- Use keyboard-only tab order and accessible-name assertions; run automated WCAG-oriented local scan and record manual screen-reader gaps.

## Deliverables
- `tests/ui/test_inventory_accessibility.py`

## Agent role and prompt
[MACOS_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/MACOS_ENGINEER.md) · Prompt ID `UAD-E18-WP21-T01` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E18-WP21-T01.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1407 as MACOS_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
