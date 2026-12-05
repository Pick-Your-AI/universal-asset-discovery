# UAD-E05-WP04 — CBang dependency assessment

## Description
Map linked CBang components and version in actual selected build, recording ABI, library provenance and license uncertainty.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/132)

## Parent
[UAD-E05](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/7)

## Objective and scope
Map linked CBang components and version in actual selected build, recording ABI, library provenance and license uncertainty.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Map linked CBang components and version in actual selected build, recording ABI, library provenance and license uncertainty.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
- [foldingathome](https://github.com/FoldingAtHome/fah-client-bastet)
- [cbang](https://github.com/CauldronDevelopmentLLC/cbang)

## Dependencies
No required blocking issue.

## Task breakdown
- [UAD-E05-WP04-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/412)
- [UAD-E05-WP04-T02](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/413)

## Acceptance criteria
- [ ] Produce dependency/interface matrix with evidence for any embedded use; recommend no reuse where unsupported.

## Testing requirements
- Validate differing CBang versions and unresolved dynamic link evidence without building clients.

## Deliverables
- `docs/planning/e05/cbang.md`
- `tests/fixtures/planning/e05/cbang.json`

## Agent role and prompt
[LICENSE_COMPLIANCE_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/LICENSE_COMPLIANCE_ENGINEER.md) · Prompt ID `UAD-E05-WP04` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E05-WP04.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/132 as LICENSE_COMPLIANCE_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
