# UAD-E16-WP08 — Usage telemetry privacy

## Description
Keep product health counters separate from user/device inventory; avoid UUIDs, serials, raw evidence and free-form labels in telemetry.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1194)

## Parent
[UAD-E16](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/18)

## Objective and scope
Keep product health counters separate from user/device inventory; avoid UUIDs, serials, raw evidence and free-form labels in telemetry.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Keep product health counters separate from user/device inventory; avoid UUIDs, serials, raw evidence and free-form labels in telemetry.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
No required blocking issue.

## Task breakdown
- [UAD-E16-WP08-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1210)

## Acceptance criteria
- [ ] Export schema has a finite label vocabulary; telemetry disabled does not prevent authorized inventory collection.

## Testing requirements
- Check emitted payloads with a memory sink and fictional PII sentinels; assert none appear.

## Deliverables
- `docs/security/telemetry.md`
- `tests/fixtures/security/telemetry.json`

## Agent role and prompt
[SECURITY_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/SECURITY_ENGINEER.md) · Prompt ID `UAD-E16-WP08` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E16-WP08.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1194 as SECURITY_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
