# Task agent prompt template

Execute the task identified by `{{stable_key}}` in `Pick-Your-AI/universal-asset-discovery`.

Before editing, read the live issue, its parent and children, linked dependencies, `AGENTS.md`, and relevant architecture documents. Assume the specialist role named by the issue.

Implement only the assigned scope. Preserve the three independent collections (`user_data`, `hardware_catalog`, `software_catalog`) and all raw source provenance. Do not fabricate platform capabilities, hardware revisions, specifications, or test results. Do not enable BOINC/Folding@home workloads without explicit user opt-in.

Deliver the changes, tests, documentation, and evidence required by the issue. Open/update a focused PR. Report files changed, commands/tests and outcomes, acceptance criteria evidence, blockers, follow-up dependencies, and handoff.
