# Task agent prompt template

Execute the task identified by `{{stable_key}}` in `Pick-Your-AI/universal-asset-discovery`.

Before editing, read the live issue, its parent and children, linked dependencies, `AGENTS.md`, and relevant architecture documents. Assume the specialist role named by the issue.

Implement only the assigned scope. Preserve the three independent collections (`user_data`, `hardware_catalog`, `software_catalog`) and all raw source provenance. Do not fabricate platform capabilities, hardware revisions, specifications, or test results. Do not enable BOINC/Folding@home workloads without explicit user opt-in.

Deliver the changes, tests, documentation, and evidence required by the issue. Open/update a focused PR. Report files changed, commands/tests and outcomes, acceptance criteria evidence, blockers, follow-up dependencies, and handoff.

## Expanded execution guidance

# Invoking a task agent

```text
Execute <GitHub issue URL> as the role named in that issue. Read the live issue, parent,
native children, blocking issues, role prompt and issue-specific prompt. Then implement the stated deliverable and run the listed positive and failure checks.
Work within the stated scope and coordinate before editing a shared module. Open or update
a linked PR. Report the exact commit, changed files, commands, outcomes and per-criterion
evidence, including failures, unknowns and follow-up work. Request review before closure.
```
