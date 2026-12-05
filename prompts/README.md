# Agent prompt library

- `orchestration/MASTER_ORCHESTRATOR.md` defines program-level coordination.
- `roles/` contains specialist responsibilities.
- `templates/` contains reusable issue prompt templates.
- `work-items/` contains issue-specific prompts keyed by stable UAD identifiers.

Every executable work item must link to a complete prompt containing its scope, parent/children, dependencies, role, implementation guidance, acceptance criteria, tests, deliverables, and handoff requirements. Prompt generation must be deterministic from the issue manifest.
