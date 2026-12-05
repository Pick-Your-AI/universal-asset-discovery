# UAD-E18-WP02 — Unit testing

## Description
Test pure normalization, timestamp parsing and consent-decision primitives without DB, network or host probes.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1323)

## Parent
[UAD-E18](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/20)

## Objective and scope
Test pure normalization, timestamp parsing and consent-decision primitives without DB, network or host probes.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Test pure normalization, timestamp parsing and consent-decision primitives without DB, network or host probes.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
No required blocking issue.

## Task breakdown
- [UAD-E18-WP02-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1344)

## Acceptance criteria
- [ ] Preserve UTC offset conversion, distinguish unknown from zero and keep source-owned IDs opaque.

## Testing requirements
- Table-drive empty values, conflicting offsets, UUID case and numeric zero with expected typed outputs.

## Deliverables
- `tests/unit/test_inventory_primitives.py`

## Agent role and prompt
[QA_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/QA_ENGINEER.md) · Prompt ID `UAD-E18-WP02` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E18-WP02.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1323 as QA_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
