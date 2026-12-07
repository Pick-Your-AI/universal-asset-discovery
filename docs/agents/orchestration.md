# Single-Writer Agent Orchestration and Review Workflow (`UAD-E19-WP14-T01`)

- **Issue:** [UAD-E19-WP14-T01 (#1423)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1423) · subtask [UAD-E19-WP14-T01-ST01 (#1444)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1444)
- **Parent:** [UAD-E19-WP14 (#1401)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1401)
- **Synthetic workflow fixture:** [`tests/fixtures/agents/e19-wp14-orchestration.json`](../../tests/fixtures/agents/e19-wp14-orchestration.json)
- **Executable verifier:** [`tests/contracts/e19_wp14_define_single_writer_review_work.py`](../../tests/contracts/e19_wp14_define_single_writer_review_work.py)
- **Contract tests:** [`tests/contracts/test_e19_wp14_define_single_writer_review_work.py`](../../tests/contracts/test_e19_wp14_define_single_writer_review_work.py)
- **Grounded in:** [Three independent collections](../architecture/three-collections.md), [Agent prompt execution guide](../agent-prompts/README.md), [E00 project fields](../planning/e00/project-fields.md), [E00 workflows](../planning/e00/workflows.md), [E00 ownership](../planning/e00/ownership.md), [Master orchestrator](../../prompts/orchestration/MASTER_ORCHESTRATOR.md), [Agent dispatch](../../prompts/orchestration/AGENT_DISPATCH.md), [Documentation engineer role](../../prompts/roles/DOCUMENTATION_ENGINEER.md), [Technical reviewer role](../../prompts/roles/TECHNICAL_REVIEWER.md), [Observation schema v1](../../schemas/observations/v1.json), [Dual-source synthetic fixture](../../tests/fixtures/observations/dual-source.json)

## 1. Architectural Constraints and Synthetic Baseline

This document defines the single-writer review workflow for multi-agent work across the Universal Asset & Computational Discovery Platform. All workflow records, worker identities, board transition logs, and verification walkthroughs are **synthetic and source-pinned** (`synthetic_only: true`, `contains_real_pii_or_serials: false`).

1. **Three independent PostgreSQL schemas:** `user_data`, `hardware_catalog`, and `software_catalog` remain isolated. Unit-specific records (`device_id`, `tenant_id`, physical serials, raw observation envelopes, software installations, consent events) remain strictly inside `user_data`; `hardware_catalog` and `software_catalog` hold shared product metadata only and never store unit-specific keys or device UUIDs.
2. **Source payload lineage and explicit unverified fields:** Observation and verification examples remain source-pinned to [`schemas/observations/v1.json`](../../schemas/observations/v1.json) and [`tests/fixtures/observations/dual-source.json`](../../tests/fixtures/observations/dual-source.json). Every observation preserves `source_id`, `source_record_id`, `device_id`, `observed_at`, `ingested_at`, `collector_version`, `schema_version`, `raw_value`, `normalized_value`, `catalog_id`, and `match_confidence`. Unmatched or unverified fields stay explicit (`catalog_id: null`, `match_confidence: null`, `quality.state: "partial"` or `"unknown"`, or explicit `blocked_gate` reasons) and are never fabricated or inferred.
3. **Passive discovery and separate compute opt-in:** Passive discovery grants authorize read-only inspection only (`passive_discovery_only: true`, `compute_opt_in: false`). Workload execution or compute participation (`compute_participation`) always requires a separate explicit opt-in record with resource controls; agent orchestration workflows never imply or trigger compute participation.
4. **Source-pinned baseline:** Every authoritative reference input carries a pinned SHA-256 digest checked offline by [`tests/contracts/test_e19_wp14_define_single_writer_review_work.py`](../../tests/contracts/test_e19_wp14_define_single_writer_review_work.py).

<!-- BEGIN pinned-sources -->
| Pinned Input Path | SHA-256 Digest | Role in Orchestration Contract |
| --- | --- | --- |
| `docs/architecture/three-collections.md` | `sha256:384c479961941709c692fffdb858b4394788a87c440ce097c9b04bdd3eebabd6` | Three-collection boundary and canonical observation envelope |
| `docs/agent-prompts/README.md` | `sha256:a6051bbebac6ec7a469645a3417da20d09630bff59c83b8e2982b8d177a7f094` | Single-writer dispatch, commit-pinned handoff, and escalation baseline |
| `docs/planning/e00/project-fields.md` | `sha256:e6429aa2ca7fdd384baf1e1ad9b2e3b00a568a72beeff6763a733e9878261f75` | Typed work-record Status, Epic, Phase, Owner, and Dependency fields |
| `docs/planning/e00/workflows.md` | `sha256:f9d0dfb160ba4afb350f7d54689867f7467a759914dfaf967beea142c35fafab` | Transition matrix, owner-only terminal transitions, and automation self-write ban |
| `docs/planning/e00/ownership.md` | `sha256:c55c96577b1cd069a5b7b4349e3962037225226c8c5da2fc3ae26eead1a0cb4a` | Single writer per path, competing-writer refusal, and explicit signoff rules |
| `prompts/orchestration/MASTER_ORCHESTRATOR.md` | `sha256:8dd0fb01a058da88a94a29c0b48ea2e4f0270a15391170b638ceb362eb80edd0` | Central integrator rules and non-overlapping dispatch |
| `prompts/orchestration/AGENT_DISPATCH.md` | `sha256:5de7da7d58fd505afbf7a0fa617e2e2d2073c427b8eb1d4dc6f499fccb7604a4` | Ready-work selection, owner verification, and conflict escalation |
| `prompts/roles/DOCUMENTATION_ENGINEER.md` | `sha256:6a7a4359685c9f0f08cbbdec0d7d980cd28dbe3ad7cd39b3d06547c567aa7d46` | Scoped writer contract for documentation artifacts |
| `prompts/roles/TECHNICAL_REVIEWER.md` | `sha256:48fa3018726daad5ed8a609390ef7ac86c289ec9c12a75fb81fe4e5ee54a4edd` | Independent read-only verification and authorship evidence |
| `schemas/observations/v1.json` | `sha256:c7147eea501400f31445486aa0264b14b460fb93c7e19858c33b109c35a9c417` | Observation envelope v1 schema constraint |
| `tests/fixtures/observations/dual-source.json` | `sha256:2c652692c4446eb7a79cf6760e07f4d3ab87e14adff575a43e92143ea48d4cf6` | Synthetic observation fixture for `user_data` lineage checks |
<!-- END pinned-sources -->

## 2. Single-Writer Review Workflow Overview

The orchestrator dispatches bounded work items to non-overlapping writers, routes completed changes to independent read-only verifiers, enforces explicit permission ceilings, and stops safely on blocked gates without dropping ownership or retrying refused mutations.

```mermaid
flowchart LR
  ORCH["Master Orchestrator (orchestrator_dispatch_only)"]
  W1["Worker Alpha: docs scope (write_scoped_artifact)"]
  W2["Worker Beta: fixtures scope (write_scoped_artifact)"]
  W3["Worker Gamma: schema scope (write_scoped_artifact)"]
  COMP["Competing Writer Request -> REFUSED (competing_writer; owner_unchanged)"]
  RO["Read-Only Specialist (review_verify_only) -> Write Attempt REFUSED"]
  REV["Independent Verifier (TECHNICAL_REVIEWER != writer)"]
  GATE{"Gate & Safe Stop Check"}
  BLOCKED["status::blocked (GATE-SCHEMA-PIN-MISSING; owner_unchanged; no silent retry)"]
  OWNER["Human Release Owner (owner_only -> status::done)"]

  ORCH -- "disjoint lease: docs/agents/*" --> W1
  ORCH -- "disjoint lease: tests/fixtures/*" --> W2
  ORCH -- "disjoint lease: schemas/*" --> W3
  COMP -. "overlap attempt -> refused" .-> W1
  RO -. "write attempt -> read_only_write_refused" .-> W2
  W1 -- "commit SHA + evidence" --> REV
  W2 -- "commit SHA + evidence" --> REV
  W3 -- "missing pinned contract" --> GATE
  REV -- "independent pass (reviewer != writer)" --> GATE
  GATE -- "blocked gate -> safe stop (alpha/beta unaffected)" --> BLOCKED
  GATE -- "verified pass + signoff" --> OWNER
```

## 3. Typed Work Records

Every unit of agent work is tracked by a **typed work record** built on the stable option keys defined in [`docs/planning/e00/project-fields.md`](../planning/e00/project-fields.md) and the transition rules in [`docs/planning/e00/workflows.md`](../planning/e00/workflows.md). Free-form or untyped status overrides are rejected fail-closed.

<!-- BEGIN typed-work-records -->
| Field | Declared Type | Allowed Values / Format | Validation & Fail-Closed Rule |
| --- | --- | --- | --- |
| `work_id` | `string` | Stable UAD key or synthetic key (`UAD-E19-WP14-SYN-*`) | Must be unique across the board; duplicate `work_id` is refused |
| `issue_ref` | `string` | Canonical issue reference (`#1423`, `#1444`, `#99001` synthetic) | Must match `^#\d+$`; never inferred |
| `status` | `single_select` | `status::todo`, `status::ready`, `status::in_progress`, `status::blocked`, `status::done` | Unknown status fails closed (`unknown_status`); `status::done` is terminal |
| `phase` | `single_select` | `phase::planning`, `phase::execution`, `phase::review`, `phase::delivered` | Must align with `status` (`phase::delivered` only with `status::done`) |
| `epic` | `single_select` | `epic::e19-docs` (or declared `epic::*` option key) | Unknown option key fails closed (`unknown_epic`) |
| `writer` | `single_handle` | Single active writer ID (e.g., `worker-alpha-docs`) | Multi-writer list is refused (`single_writer_required`); never swapped silently |
| `reviewer` | `single_handle` | Independent verifier ID (`reviewer-tech-01`) | Must differ from `writer` (`reviewer == writer` fails with `self_review_forbidden`) |
| `owned_artifacts` | `path_list` | Non-empty list of disjoint repo-relative path prefixes | Overlap with another active `in_progress` or `blocked` record is refused (`overlapping_artifact_scope`) |
| `permission_ceiling` | `enum` | `read_only`, `write_scoped_artifact`, `review_verify_only`, `orchestrator_dispatch_only` | Operation exceeding ceiling fails closed (`permission_ceiling_exceeded`) |
| `dependency_refs` | `text` | Explicit `Refs #n` strings (`Refs #1401`) | Recorded as reference metadata; unresolved blockers force `status::blocked` |
| `blocked_gate` | `object_or_null` | `null` or `{gate_id, reason, owner_unchanged, unblock_criteria}` | Required whenever `status == status::blocked`; `null` otherwise |
| `evidence` | `object` | `{commit_sha, changed_paths, commands, outcome, unverified_fields}` | Required for review/done transitions; missing evidence refuses with `evidence_missing` |
<!-- END typed-work-records -->

### Work Record Invariants

- **Fixed field types:** Passing a list to `writer` or an undeclared status string fails validation immediately (`invalid_field_type`).
- **Explicit unverified fields:** Any check not executed locally must be listed in `evidence.unverified_fields` (e.g., `["live_github_sync_not_run"]`); omitting or synthesizing a pass fails verification (`unverified_fields_omitted`).
- **Mutation history:** Every accepted or refused operation appends an immutable entry to the synthetic board transition log containing `event_id`, `work_id`, `actor`, `action`, `disposition`, `reason`, and `owner_after`.

## 4. Non-Overlapping Writers and Disjoint Artifact Coordination

The orchestrator enforces **one writer per artifact scope** across active work records, matching [`docs/planning/e00/ownership.md`](../planning/e00/ownership.md):

<!-- BEGIN writer-leases -->
| Work ID | Assigned Writer | Disjoint Artifact Scope | Independent Reviewer | Initial Status | Target Disposition |
| --- | --- | --- | --- | --- | --- |
| `WORK-SYN-01` | `worker-alpha-docs` | `docs/agents/synthetic-guide.md` | `reviewer-tech-01` | `status::in_progress` | `verified_ready_for_owner_signoff` |
| `WORK-SYN-02` | `worker-beta-fixtures` | `tests/fixtures/agents/synthetic-sample.json` | `reviewer-privacy-01` | `status::in_progress` | `verified_ready_for_owner_signoff` |
| `WORK-SYN-03` | `worker-gamma-schema` | `schemas/agents/synthetic-record.json` | `reviewer-tech-01` | `status::in_progress` | `blocked_at_gate` (`GATE-SCHEMA-PIN-MISSING`) |
<!-- END writer-leases -->

### Single-Writer Enforcement Rules

1. **Disjoint scopes before dispatch:** Before moving a record to `status::in_progress`, the orchestrator checks `owned_artifacts` against all non-terminal (`status::in_progress`, `status::blocked`) records. Any shared file or nested prefix overlap is refused (`overlapping_artifact_scope`).
2. **Competing writer refusal:** If a second writer (`worker-beta-fixtures` or any competing writer) requests a write or lease on an artifact already owned by `worker-alpha-docs`, the workflow **refuses** the request (`disposition: "refused"`, `reason: "competing_writer"`), leaves `writer` unchanged (`owner_unchanged: "worker-alpha-docs"`), and leaves artifact contents untouched.
3. **Explicit handoff only:** Ownership transfers only via an explicit handoff event naming both `outgoing_writer` and `incoming_writer` after an accepted review and release signoff (`handoff_incomplete` otherwise).
4. **No silent retries on refused or duplicate mutations:** Every mutation carries a deterministic `mutation_id`. Replaying the same `mutation_id` (or re-submitting a refused competing write) returns `refused` / `duplicate_mutation_refused` with `silent_retry_attempted: false` and never mutates board state.

## 5. Independent Verification and Read-Only Specialist Roles

Verification is decoupled from authoring so no worker can validate or close its own change:

<!-- BEGIN role-ceilings -->
| Role ID | Role Class | Permission Ceiling | Allowed Actions | Forbidden Actions (Fail-Closed) |
| --- | --- | --- | --- | --- |
| `worker-alpha-docs` | `writer_specialist` | `write_scoped_artifact` | Read repo; write only within `owned_artifacts` (`WORK-SYN-01`); emit handoff evidence | Write outside scope (`scope_violation`); self-review (`self_review_forbidden`); mark `status::done`; start compute |
| `worker-beta-fixtures` | `writer_specialist` | `write_scoped_artifact` | Read repo; write only within `owned_artifacts` (`WORK-SYN-02`); run offline tests | Overwrite `WORK-SYN-01` (`competing_writer`); emit real PII/serials; self-approve |
| `worker-gamma-schema` | `writer_specialist` | `write_scoped_artifact` | Read repo; write only within `owned_artifacts` (`WORK-SYN-03`); report `blocked_gate` | Bypass missing schema pin; drop ownership on block; fabricate pass receipt |
| `reviewer-tech-01` | `read_only_specialist` | `review_verify_only` | Read artifacts; run offline checks; emit review verdict + commit-pinned findings | Mutate any artifact or writer lease (`read_only_write_refused`); transition to `status::done` |
| `reviewer-privacy-01` | `read_only_specialist` | `read_only` | Audit three-collection isolation, synthetic markers, and passive-only constraints | Any repository write or board lease mutation (`read_only_write_refused`) |
| `orchestrator-01` | `orchestrator` | `orchestrator_dispatch_only` | Dispatch disjoint work; record `status::blocked`; reject overlaps and automation self-writes | Edit scoped artifacts directly; clear `blocked_gate` without evidence; self-approve `automation` (`automation_self_write`) |
| `owner-release-01` | `release_owner` | `owner_signoff_authority` | Approve intake (`todo -> ready`) and terminal closure (`-> done`) after verified review | Bypass independent verification (`evidence_missing`); grant implicit compute execution |
<!-- END role-ceilings -->

### Independent Verification Checklist

1. **Author != Verifier:** `reviewer` MUST be distinct from `writer`; any review event where `actor == record.writer` fails closed (`self_review_forbidden`).
2. **Commit-pinned evidence:** Review receipts bind to an exact 40-character synthetic/local commit SHA, changed paths within `owned_artifacts`, offline test command outputs, and explicit `unverified_fields`.
3. **Failed review preservation:** When an independent reviewer records `verdict: "rejected"`, the work item does not clear ownership (`owner_unchanged: true`) and cannot advance to `status::done`.

## 6. Permission Ceilings, Blocked Gates, and Safe Stop Handling

Safe stop handling ensures that failures, missing prerequisites, and conflicting requests halt cleanly without corrupting board state or stalling unrelated parallel work.

<!-- BEGIN safe-stop-gates -->
| Gate / Stop Code | Trigger Condition | Board Disposition | Ownership Effect | Sibling Work & Retry Policy |
| --- | --- | --- | --- | --- |
| `GATE-COMPETING-WRITER` | Non-owner actor attempts write or claim on owned artifact | `refused` (`competing_writer`) | `owner_unchanged: true` | Zero artifact writes; no silent retry (`silent_retry_attempted: false`) |
| `GATE-READ-ONLY-CEILING` | `read_only` or `review_verify_only` specialist attempts write mutation | `refused` (`read_only_write_refused`) | `owner_unchanged: true` | Read-only inspection remains permitted; mutation rejected once |
| `GATE-SELF-REVIEW` | `writer` attempts to verify or sign off its own work record | `refused` (`self_review_forbidden`) | `owner_unchanged: true` | Must route to distinct `reviewer_specialist` |
| `GATE-SCHEMA-PIN-MISSING` | Required upstream contract pin or prerequisite gate is absent | `status::blocked` (`blocked_gate` recorded) | Remains with original writer (`worker-gamma-schema`) | Unrelated disjoint work (`WORK-SYN-01`, `WORK-SYN-02`) continues unobstructed |
| `GATE-DUPLICATE-MUTATION` | Replayed `mutation_id` or retried refused operation | `refused` (`duplicate_mutation_refused`) | `owner_unchanged: true` | Refused operations are never silently retried; logged once per attempt |
| `GATE-COMPUTE-OPT-IN` | Any workflow payload attempts workload start without separate `compute_participation` opt-in | `refused` (`compute_opt_in_required`) | `owner_unchanged: true` | Passive discovery only (`passive_discovery_only: true`) |
| `GATE-CATALOG-UNIT-LEAK` | Unit/tenant/serial keys routed to `hardware_catalog` or `software_catalog` | `refused` (`catalog_unit_leak_refused`) | `owner_unchanged: true` | Unit-specific records stay strictly inside `user_data` |
<!-- END safe-stop-gates -->

### Restart and Disposition Isolation (`ST01`)

When a coordinator or worker restarts after a safe stop:
- Any work item in `status::blocked` **retains its exact original `writer` and `blocked_gate` payload** across restart hydration; it is never reassigned automatically or silently reset to `status::ready`.
- Unrelated work items on disjoint scopes (`WORK-SYN-01`, `WORK-SYN-02`) **continue independently** toward independent verification and owner signoff.
- Previously refused `mutation_id` entries remain recorded in the transition log so post-restart replay cannot silently retry a refused mutation.

## 7. Tabletop Verification Scenarios (`T01` and `ST01`)

All tabletop scenarios below are replayed deterministically offline against [`tests/fixtures/agents/e19-wp14-orchestration.json`](../../tests/fixtures/agents/e19-wp14-orchestration.json):

<!-- BEGIN tabletop-scenarios -->
| Scenario ID | Scenario Title | Actors Involved | Expected Outcome / Disposition | Key Invariant Verified |
| --- | --- | --- | --- | --- |
| `TT-01` | Three disjoint synthetic workers coordinate with one writer and one blocked gate | `worker-alpha-docs`, `worker-beta-fixtures`, `worker-gamma-schema`, `reviewer-tech-01` | `WORK-SYN-01` & `WORK-SYN-02` pass review; `WORK-SYN-03` stops at `status::blocked` (`GATE-SCHEMA-PIN-MISSING`) | Disjoint paths, single writer per artifact, actual blocked gate reported |
| `TT-02` | Conflicting writer request against active single-writer lease | `worker-beta-fixtures` -> `WORK-SYN-01` (owned by `worker-alpha-docs`) | `refused` (`competing_writer`) | Ownership unchanged; zero mutations to `WORK-SYN-01` |
| `TT-03` | Read-only specialist role attempts artifact write | `reviewer-privacy-01` -> `WORK-SYN-02` | `refused` (`read_only_write_refused`); read audit succeeds | Permission ceiling strictly enforced for read-only specialists |
| `TT-04` | Self-review vs independent verification | `worker-alpha-docs` self-review vs `reviewer-tech-01` review on `WORK-SYN-01` | Self-review `refused` (`self_review_forbidden`); `reviewer-tech-01` `accepted` | Independent verifier (`reviewer != writer`) required before signoff |
| `TT-05` | Restart disposition and duplicate mutation refusal (`ST01`) | `orchestrator-01`, `worker-gamma-schema`, `worker-alpha-docs` | Duplicate mutation `refused` (`duplicate_mutation_refused`, `silent_retry_attempted: false`); `WORK-SYN-03` stays with `worker-gamma-schema`; `WORK-SYN-01` proceeds | Blocked work stays with original owner; unrelated safe work continues; zero silent retries |
| `TT-06` | Three-collection and passive-only boundary enforcement | `worker-beta-fixtures`, `reviewer-privacy-01` | Unit record accepted in `user_data`; catalog unit leak `refused` (`catalog_unit_leak_refused`); implicit compute `refused` (`compute_opt_in_required`) | `user_data` vs `hardware_catalog`/`software_catalog` isolation and passive-only discovery |
<!-- END tabletop-scenarios -->

## 8. Local Verification

```text
PYTHONPATH=packages /tmp/uad-pytest-venv/bin/pytest -p no:cacheprovider -q tests/contracts/test_e19_wp14_define_single_writer_review_work.py
python3 -B scripts/validation/validate_artifacts.py
python3 -B /tmp/uad-preflight-audit.py <worktree> main
```
