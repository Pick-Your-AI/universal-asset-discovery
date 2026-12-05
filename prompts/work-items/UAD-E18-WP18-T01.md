# UAD-E18-WP18-T01 — Measure normalization and database time at fixed batch sizes

## Description
Measure normalization and DB ingest independently using fixed deterministic synthetic batches and pinned resource profiles. Keep execution to synthetic or separately approved isolated runner evidence; record unsupported inputs explicitly.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1360)

## Parent
[UAD-E18-WP18](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1339)

## Objective and scope
Measure normalization and DB ingest independently using fixed deterministic synthetic batches and pinned resource profiles. Keep execution to synthetic or separately approved isolated runner evidence; record unsupported inputs explicitly.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Measure normalization and DB ingest independently using fixed deterministic synthetic batches and pinned resource profiles. Keep execution to synthetic or separately approved isolated runner evidence; record unsupported inputs explicitly.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
No required blocking issue.

## Task breakdown
- [UAD-E18-WP18-T01-ST01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1382)

## Acceptance criteria
- [ ] Report p50/p95, elapsed time and rows/sec by stage, fixture size, seed and runner; compare only like-for-like baselines.

## Testing requirements
- Run 100/1,000/10,000-row batches in a disposable environment, with warmups excluded and no external network.

## Deliverables
- `tests/performance/test_ingest_benchmark.py`

## Agent role and prompt
[MACOS_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/MACOS_ENGINEER.md) · Prompt ID `UAD-E18-WP18-T01` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E18-WP18-T01.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1360 as MACOS_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
