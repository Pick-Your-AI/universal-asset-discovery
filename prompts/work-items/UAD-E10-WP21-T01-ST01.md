# UAD-E10-WP21-T01-ST01 — Build and validate the security-advisory-references.json fixture

## Description
Create an executable data fixture for this planned catalog fixture validation case with an expected result or refusal per input. Parse synthetic OSV-style advisory records for disjoint ranges, aliases, withdrawals and unsupported version comparator.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/751)

## Parent
[UAD-E10-WP21-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/730)

## Objective and scope
Create an executable data fixture for this planned catalog fixture validation case with an expected result or refusal per input. Parse synthetic OSV-style advisory records for disjoint ranges, aliases, withdrawals and unsupported version comparator.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Create an executable data fixture for this planned catalog fixture validation case with an expected result or refusal per input. Parse synthetic OSV-style advisory records for disjoint ranges, aliases, withdrawals and unsupported version comparator.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
No required blocking issue.

## Task breakdown
This issue is the independently executable unit.

## Acceptance criteria
- [ ] The fixture asserts the documented result or reason for each listed case: Unknown or inapplicable package does not become affected or safe by inference; withdrawn or updated references preserve historic record.

## Testing requirements
- Run the planned catalog fixture validation harness locally against security-advisory-references.json and retain case IDs, exact fixture digest, pass/refusal states and unexpected outputs.

## Deliverables
- `tests/fixtures/uad/software-catalog/security-advisory-references.json`

## Agent role and prompt
[SOFTWARE_CATALOG_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/SOFTWARE_CATALOG_ENGINEER.md) · Prompt ID `UAD-E10-WP21-T01-ST01` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E10-WP21-T01-ST01.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/751 as SOFTWARE_CATALOG_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
