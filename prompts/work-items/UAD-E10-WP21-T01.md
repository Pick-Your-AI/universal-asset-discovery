# UAD-E10-WP21-T01 — Implement the Security advisory references deliverable

## Description
Link official advisory IDs and aliases to exact ecosystem package version ranges, match status and evidence timestamp; no live probing or vulnerability reproduction. software_catalog stores product/release/package and licensing claims, never device installations. Keep submitted, observed and inferred claims distinct. This contract can be designed in parallel; integrated catalog consumes approved identity and ingest contracts in Phase 3. Primary evidence: https://ossf.github.io/osv-schema/ ; pin schema revision for advisory-reference fixtures. Implement the scoped behavior or versioned contract in schemas/software-catalog/security-advisory-references. Tie the implementation to its source and failure cases, and run the synthetic verification below.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/730)

## Parent
[UAD-E10-WP21](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/709)

## Objective and scope
Link official advisory IDs and aliases to exact ecosystem package version ranges, match status and evidence timestamp; no live probing or vulnerability reproduction. software_catalog stores product/release/package and licensing claims, never device installations. Keep submitted, observed and inferred claims distinct. This contract can be designed in parallel; integrated catalog consumes approved identity and ingest contracts in Phase 3. Primary evidence: https://ossf.github.io/osv-schema/ ; pin schema revision for advisory-reference fixtures. Implement the scoped behavior or versioned contract in schemas/software-catalog/security-advisory-references. Tie the implementation to its source and failure cases, and run the synthetic verification below.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Link official advisory IDs and aliases to exact ecosystem package version ranges, match status and evidence timestamp; no live probing or vulnerability reproduction. software_catalog stores product/release/package and licensing claims, never device installations. Keep submitted, observed and inferred claims distinct. This contract can be designed in parallel; integrated catalog consumes approved identity and ingest contracts in Phase 3. Primary evidence: https://ossf.github.io/osv-schema/ ; pin schema revision for advisory-reference fixtures. Implement the scoped behavior or versioned contract in schemas/software-catalog/security-advisory-references. Tie the implementation to its source and failure cases, and run the synthetic verification below.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
- [UAD-E10-WP09-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/718)
- [UAD-E10-WP12-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/721)

## Task breakdown
- [UAD-E10-WP21-T01-ST01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/751)

## Acceptance criteria
- [ ] Unknown or inapplicable package does not become affected or safe by inference; withdrawn or updated references preserve historic record.
- [ ] The spec names the exact input contract, expected output shape and evidence or disposition for the cases in security-advisory-references.json.
- [ ] The implementation or versioned contract passes the named fixture cases.

## Testing requirements
- Parse synthetic OSV-style advisory records for disjoint ranges, aliases, withdrawals and unsupported version comparator.

## Deliverables
- `schemas/software-catalog/security-advisory-references`
- `docs/planning/software-catalog/security-advisory-references.md`
- `tests/fixtures/uad/software-catalog/security-advisory-references.json`

## Agent role and prompt
[SOFTWARE_CATALOG_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/SOFTWARE_CATALOG_ENGINEER.md) · Prompt ID `UAD-E10-WP21-T01` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E10-WP21-T01.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/730 as SOFTWARE_CATALOG_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
