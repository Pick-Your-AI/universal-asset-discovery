# UAD-E12-WP04-T01-ST01 — Build offline fixtures for Schema validation

## Description
Canonical fixtures for skew, schema mismatch, unknown extension and oversized nested data. Provide expected output and negative controls at tests/fixtures/uad/e12/validate/envelope/; label these as synthetic.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/877)

## Parent
[UAD-E12-WP04-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/856)

## Objective and scope
Canonical fixtures for skew, schema mismatch, unknown extension and oversized nested data. Provide expected output and negative controls at tests/fixtures/uad/e12/validate/envelope/; label these as synthetic.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Canonical fixtures for skew, schema mismatch, unknown extension and oversized nested data. Provide expected output and negative controls at tests/fixtures/uad/e12/validate/envelope/; label these as synthetic.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
No required blocking issue.

## Task breakdown
This issue is the independently executable unit.

## Acceptance criteria
- [ ] Fixtures and expected results cover: Canonical fixtures for skew, schema mismatch, unknown extension and oversized nested data.

## Testing requirements
- Load every fixture with the contract harness and verify each has an explicit expected outcome.

## Deliverables
- `tests/fixtures/uad/e12/validate/envelope/`

## Agent role and prompt
[DATA_INGESTION_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/DATA_INGESTION_ENGINEER.md) · Prompt ID `UAD-E12-WP04-T01-ST01` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E12-WP04-T01-ST01.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/877 as DATA_INGESTION_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
