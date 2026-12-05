# UAD-E10 — Universal Software Catalog

## Description
Model publishers, products, editions, versions, builds, architectures, packages, platform support, SPDX, dependencies, lifecycles, advisories and provenance independently from individual installations.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/12)

## Parent
[UAD-000](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1)

## Objective and scope
Model publishers, products, editions, versions, builds, architectures, packages, platform support, SPDX, dependencies, lifecycles, advisories and provenance independently from individual installations.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Model publishers, products, editions, versions, builds, architectures, packages, platform support, SPDX, dependencies, lifecycles, advisories and provenance independently from individual installations.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
No required blocking issue.

## Task breakdown
- UAD-E10-WP01
- UAD-E10-WP02
- UAD-E10-WP03
- UAD-E10-WP04
- UAD-E10-WP05
- UAD-E10-WP06
- UAD-E10-WP07
- UAD-E10-WP08
- UAD-E10-WP09
- UAD-E10-WP10
- UAD-E10-WP11
- UAD-E10-WP12
- UAD-E10-WP13
- UAD-E10-WP14
- UAD-E10-WP15
- UAD-E10-WP16
- UAD-E10-WP17
- UAD-E10-WP18
- UAD-E10-WP19
- UAD-E10-WP20
- UAD-E10-WP21
- UAD-E10-WP22
- UAD-E10-WP23
- UAD-E10-WP24

## Acceptance criteria
- [ ] All 24 work packages pass their linked verification criteria.
- [ ] Integration evidence resolves interface, privacy and release-readiness risks for this epic.

## Testing requirements
- Review the universal software catalog deliverables against the milestone gate and linked acceptance results.

## Deliverables
- `schemas/software-catalog`

## Agent role and prompt
[SOFTWARE_CATALOG_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/SOFTWARE_CATALOG_ENGINEER.md) · Prompt ID `UAD-E10` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E10.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/12 as SOFTWARE_CATALOG_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
