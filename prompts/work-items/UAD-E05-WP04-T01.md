# UAD-E05-WP04-T01 — Specify CBang dependency assessment: inputs, expected outputs and owner gates

## Description
Map linked CBang components and version in actual selected build, recording ABI, library provenance and license uncertainty. Produce dependency/interface matrix with evidence for any embedded use; recommend no reuse where unsupported.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/412)

## Parent
[UAD-E05-WP04](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/132)

## Objective and scope
Map linked CBang components and version in actual selected build, recording ABI, library provenance and license uncertainty. Produce dependency/interface matrix with evidence for any embedded use; recommend no reuse where unsupported.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Map linked CBang components and version in actual selected build, recording ABI, library provenance and license uncertainty. Produce dependency/interface matrix with evidence for any embedded use; recommend no reuse where unsupported.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
- [foldingathome](https://github.com/FoldingAtHome/fah-client-bastet)
- [cbang](https://github.com/CauldronDevelopmentLLC/cbang)

## Dependencies
- [UAD-E05-WP01-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/380)

## Task breakdown
This issue is the independently executable unit.

## Acceptance criteria
- [ ] Produce dependency/interface matrix with evidence for any embedded use; recommend no reuse where unsupported.

## Testing requirements
- Review the contract against this case: Validate differing CBang versions and unresolved dynamic link evidence without building clients.

## Deliverables
- `docs/planning/e05/cbang.md`

## Agent role and prompt
[LICENSE_COMPLIANCE_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/LICENSE_COMPLIANCE_ENGINEER.md) · Prompt ID `UAD-E05-WP04-T01` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E05-WP04-T01.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/412 as LICENSE_COMPLIANCE_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
