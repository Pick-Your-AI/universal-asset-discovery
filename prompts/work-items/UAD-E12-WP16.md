# UAD-E12-WP16 — Historical replay

## Description
Replay raw or approved sanitized observations into isolated projection versions.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/892)

## Parent
[UAD-E12](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/14)

## Objective and scope
Replay raw or approved sanitized observations into isolated projection versions.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Replay raw or approved sanitized observations into isolated projection versions.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
No required blocking issue.

## Task breakdown
- [UAD-E12-WP16-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/908)

## Acceptance criteria
- [ ] Same pinned input/version produces same output with lineage and no outbound workload; checkpoint supports restart

## Testing requirements
- Dry run, nonmatching schema, interrupted window and duplicate replay

## Deliverables
- `services/ingest/replay/history/`
- `docs/architecture/contracts/e12-16-replay-history.md`
- `tests/fixtures/uad/e12/replay/history/`
- `tests/contracts/uad/e12/replay/history/`

## Agent role and prompt
[DATA_INGESTION_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/DATA_INGESTION_ENGINEER.md) · Prompt ID `UAD-E12-WP16` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E12-WP16.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/892 as DATA_INGESTION_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
