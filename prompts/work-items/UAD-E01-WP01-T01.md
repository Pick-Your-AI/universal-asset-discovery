# UAD-E01-WP01-T01 — Specify Product vision and scope: inputs, expected outputs and owner gates

## Description
Define user-controlled asset discovery and catalog referencing, not fleet administration or compute scheduling; constrain rollout to four phases. Produce a product charter with measurable trust, deployment and scope boundaries and an explicit non-goal for global device IDs.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/176)

## Parent
[UAD-E01-WP01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/57)

## Objective and scope
Define user-controlled asset discovery and catalog referencing, not fleet administration or compute scheduling; constrain rollout to four phases. Produce a product charter with measurable trust, deployment and scope boundaries and an explicit non-goal for global device IDs.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Define user-controlled asset discovery and catalog referencing, not fleet administration or compute scheduling; constrain rollout to four phases. Produce a product charter with measurable trust, deployment and scope boundaries and an explicit non-goal for global device IDs.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
No required blocking issue.

## Task breakdown
This issue is the independently executable unit.

## Acceptance criteria
- [ ] Produce a product charter with measurable trust, deployment and scope boundaries and an explicit non-goal for global device IDs.

## Testing requirements
- Review the contract against this case: Review charter against a passive-only user journey and an out-of-scope compute request.

## Deliverables
- `docs/planning/e01/vision.md`

## Agent role and prompt
[PRODUCT_MANAGER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/PRODUCT_MANAGER.md) · Prompt ID `UAD-E01-WP01-T01` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E01-WP01-T01.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/176 as PRODUCT_MANAGER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
