# UAD-E16-WP17-T01 — Specify reproducible SBOM for release outputs

## Description
Produce machine-readable inventory of exact shipped runtime/product artifacts with package identity, hashes, scope, supplier and unknown license fields.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1219)

## Parent
[UAD-E16-WP17](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1203)

## Objective and scope
Produce machine-readable inventory of exact shipped runtime/product artifacts with package identity, hashes, scope, supplier and unknown license fields.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Produce machine-readable inventory of exact shipped runtime/product artifacts with package identity, hashes, scope, supplier and unknown license fields.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
No required blocking issue.

## Task breakdown
- [UAD-E16-WP17-T01-ST01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1247)
- [UAD-E16-WP17-T01-ST02](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1248)

## Acceptance criteria
- [ ] SBOM verifies against schema, release digest and actual packaged dependency graph.

## Testing requirements
- Use a fixed synthetic release inventory and compare reproducible output across two runs.

## Deliverables
- `docs/security/sbom.md`
- `tests/fixtures/security/sbom.json`

## Agent role and prompt
[SECURITY_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/SECURITY_ENGINEER.md) · Prompt ID `UAD-E16-WP17-T01` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E16-WP17-T01.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1219 as SECURITY_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
