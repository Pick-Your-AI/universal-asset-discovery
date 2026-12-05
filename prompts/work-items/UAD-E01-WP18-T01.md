# UAD-E01-WP18-T01 — Specify Acceptance and release requirements: inputs, expected outputs and owner gates

## Description
Define gates per phase for verified version, law/license/approval, isolation, synthetic tests and owner signoff; no automatic rollout. Provide traceability from Phase 1 source acceptance through dual-source unification and later expansion.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/231)

## Parent
[UAD-E01-WP18](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/75)

## Objective and scope
Define gates per phase for verified version, law/license/approval, isolation, synthetic tests and owner signoff; no automatic rollout. Provide traceability from Phase 1 source acceptance through dual-source unification and later expansion.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Define gates per phase for verified version, law/license/approval, isolation, synthetic tests and owner signoff; no automatic rollout. Provide traceability from Phase 1 source acceptance through dual-source unification and later expansion.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
- [UAD-E01-WP13-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/221)
- [UAD-E01-WP14-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/223)
- [UAD-E01-WP15-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/225)
- [UAD-E01-WP16-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/227)
- [UAD-E01-WP17-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/229)

## Task breakdown
This issue is the independently executable unit.

## Acceptance criteria
- [ ] Provide traceability from Phase 1 source acceptance through dual-source unification and later expansion.

## Testing requirements
- Review the contract against this case: Block readiness if consent or provenance proof is absent or any platform remains unqualified.

## Deliverables
- `docs/planning/e01/release.md`

## Agent role and prompt
[PRODUCT_MANAGER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/PRODUCT_MANAGER.md) · Prompt ID `UAD-E01-WP18-T01` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E01-WP18-T01.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/231 as PRODUCT_MANAGER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
