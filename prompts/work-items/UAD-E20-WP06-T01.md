# UAD-E20-WP06-T01 — Define and verify release decision and approval matrix

## Description
Require operational, privacy, provenance and review sign-off for the exact artifact before production promotion. Use only disposable or synthetic evidence; do not grant operational approval.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1473)

## Parent
[UAD-E20-WP06](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1456)

## Objective and scope
Require operational, privacy, provenance and review sign-off for the exact artifact before production promotion. Use only disposable or synthetic evidence; do not grant operational approval.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Require operational, privacy, provenance and review sign-off for the exact artifact before production promotion. Use only disposable or synthetic evidence; do not grant operational approval.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
- [UAD-E20-WP05-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1472)
- [UAD-E14-WP16-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1083)
- [UAD-E16-WP21-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1223)

## Task breakdown
- [UAD-E20-WP06-T01-ST01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1495)
- [UAD-E20-WP06-T01-ST02](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1496)

## Acceptance criteria
- [ ] A decision record binds image digest, schema version, validated restoration, known limitations, accountable owners and a documented stop.
- [ ] The release decision and approval matrix lists version and input digests, observed outcomes, owner, and explicit non-covered cases.

## Testing requirements
- Use a missing-evidence negative control and verify promotion remains blocked; rehearse rollback and incident ownership in a disposable environment.

## Deliverables
- `docs/release/production-readiness.md`
- `tests/fixtures/release/e20-wp06/receipt.json`

## Agent role and prompt
[RELEASE_MANAGER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/RELEASE_MANAGER.md) · Prompt ID `UAD-E20-WP06-T01` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E20-WP06-T01.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1473 as RELEASE_MANAGER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
