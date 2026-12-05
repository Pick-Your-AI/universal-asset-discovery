# UAD-E20-WP15 — Upstream dependency monitoring

## Description
Track supported dependency versions, advisories, licenses and release-note decisions without automatic promotion.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1513)

## Parent
[UAD-E20](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/41)

## Objective and scope
Track supported dependency versions, advisories, licenses and release-note decisions without automatic promotion.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Track supported dependency versions, advisories, licenses and release-note decisions without automatic promotion.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
No required blocking issue.

## Task breakdown
- [UAD-E20-WP15-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1518)

## Acceptance criteria
- [ ] A ledger distinguishes new upstream change from adopted upgrade, with exact source, version, impact and original maintainer.

## Testing requirements
- Replay fixture advisories with duplicate IDs, incompatible licenses and no fixed release; verify escalation without substituting guesses.

## Deliverables
- `docs/release/upstream-monitoring.md`
- `tests/fixtures/release/e20-wp15/receipt.json`

## Agent role and prompt
[RELEASE_MANAGER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/RELEASE_MANAGER.md) · Prompt ID `UAD-E20-WP15` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E20-WP15.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1513 as RELEASE_MANAGER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
