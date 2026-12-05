# UAD-E20-WP04-T01 — Define and verify restricted alpha release checklist

## Description
Produce a private synthetic-only alpha with opt-in testers, no live workload execution and no production records. Use only disposable or synthetic evidence; do not grant operational approval.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1471)

## Parent
[UAD-E20-WP04](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1454)

## Objective and scope
Produce a private synthetic-only alpha with opt-in testers, no live workload execution and no production records. Use only disposable or synthetic evidence; do not grant operational approval.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Produce a private synthetic-only alpha with opt-in testers, no live workload execution and no production records. Use only disposable or synthetic evidence; do not grant operational approval.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
- [UAD-E20-WP03-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1470)

## Task breakdown
- [UAD-E20-WP04-T01-ST01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1491)
- [UAD-E20-WP04-T01-ST02](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1492)

## Acceptance criteria
- [ ] One reviewed immutable artifact, explicit supported-platform list and documented open blockers; no provisional capability presented as verified.
- [ ] The restricted alpha release checklist lists version and input digests, observed outcomes, owner, and explicit non-covered cases.

## Testing requirements
- Install/uninstall the exact artifact into fresh fixtures on every claimed platform; exercise offline/denied data paths and redact evidence.

## Deliverables
- `docs/release/alpha.md`
- `tests/fixtures/release/e20-wp04/receipt.json`

## Agent role and prompt
[RELEASE_MANAGER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/RELEASE_MANAGER.md) · Prompt ID `UAD-E20-WP04-T01` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E20-WP04-T01.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1471 as RELEASE_MANAGER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
