# UAD-E20-WP03-T01 — Define and verify unified read-model acceptance receipt

## Description
Qualify the unified view for assets independently observed by the first three sources before expanding collectors. Use only disposable or synthetic evidence; do not grant operational approval.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1470)

## Parent
[UAD-E20-WP03](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1453)

## Objective and scope
Qualify the unified view for assets independently observed by the first three sources before expanding collectors. Use only disposable or synthetic evidence; do not grant operational approval.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Qualify the unified view for assets independently observed by the first three sources before expanding collectors. Use only disposable or synthetic evidence; do not grant operational approval.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
- [UAD-E20-WP02-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1469)
- [UAD-E14-WP18-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1085)
- [UAD-E12-WP19-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/911)

## Task breakdown
- [UAD-E20-WP03-T01-ST01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1489)
- [UAD-E20-WP03-T01-ST02](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1490)

## Acceptance criteria
- [ ] Overlapping observations link to one device only with sufficient evidence; divergent observations remain attributable; unresolved matches stay visible.
- [ ] The unified read-model acceptance receipt lists version and input digests, observed outcomes, owner, and explicit non-covered cases.

## Testing requirements
- Replay known, ambiguous and conflicting hardware/software records across two fixture tenants; assert histories, timestamps and partition.

## Deliverables
- `docs/release/phase-three.md`
- `tests/fixtures/release/e20-wp03/receipt.json`

## Agent role and prompt
[RELEASE_MANAGER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/RELEASE_MANAGER.md) · Prompt ID `UAD-E20-WP03-T01` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E20-WP03-T01.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1470 as RELEASE_MANAGER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
