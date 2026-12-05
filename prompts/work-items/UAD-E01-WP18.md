# UAD-E01-WP18 — Acceptance and release requirements

## Description
Define gates per phase for verified version, law/license/approval, isolation, synthetic tests and owner signoff; no automatic rollout.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/75)

## Parent
[UAD-E01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/3)

## Objective and scope
Define gates per phase for verified version, law/license/approval, isolation, synthetic tests and owner signoff; no automatic rollout.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Define gates per phase for verified version, law/license/approval, isolation, synthetic tests and owner signoff; no automatic rollout.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
No required blocking issue.

## Task breakdown
- [UAD-E01-WP18-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/231)
- [UAD-E01-WP18-T02](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/232)

## Acceptance criteria
- [ ] Provide traceability from Phase 1 source acceptance through dual-source unification and later expansion.

## Testing requirements
- Block readiness if consent or provenance proof is absent or any platform remains unqualified.

## Deliverables
- `docs/planning/e01/release.md`
- `tests/fixtures/planning/e01/release.json`

## Agent role and prompt
[PRODUCT_MANAGER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/PRODUCT_MANAGER.md) · Prompt ID `UAD-E01-WP18` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E01-WP18.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/75 as PRODUCT_MANAGER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
