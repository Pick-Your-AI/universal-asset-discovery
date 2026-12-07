# Bounded Author, Reviewer, and Verifier Roles (`UAD-E19-WP15-T01`)

- **Issue:** [UAD-E19-WP15-T01 (#1424)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1424) · subtask [UAD-E19-WP15-T01-ST01 (#1445)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1445)
- **Parent:** [UAD-E19-WP15 (#1402)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1402)
- **Synthetic role fixture:** [`tests/fixtures/agents/e19-wp15-roles.json`](../../tests/fixtures/agents/e19-wp15-roles.json)
- **Executable verifier:** [`tests/contracts/e19_wp15_define_bounded_author_reviewer_v.py`](../../tests/contracts/e19_wp15_define_bounded_author_reviewer_v.py)
- **Contract tests:** [`tests/contracts/test_e19_wp15_define_bounded_author_reviewer_v.py`](../../tests/contracts/test_e19_wp15_define_bounded_author_reviewer_v.py)
- **Grounded in:** [Three independent collections](../architecture/three-collections.md), [Single-writer agent orchestration](orchestration.md), [Agent prompt execution guide](../agent-prompts/README.md), [E00 ownership](../planning/e00/ownership.md), [E00 workflows](../planning/e00/workflows.md), [Master orchestrator](../../prompts/orchestration/MASTER_ORCHESTRATOR.md), [Agent dispatch](../../prompts/orchestration/AGENT_DISPATCH.md), [Documentation engineer role](../../prompts/roles/DOCUMENTATION_ENGINEER.md), [Technical reviewer role](../../prompts/roles/TECHNICAL_REVIEWER.md), [QA engineer role](../../prompts/roles/QA_ENGINEER.md), [Integration tester role](../../prompts/roles/INTEGRATION_TESTER.md), [Security engineer role](../../prompts/roles/SECURITY_ENGINEER.md), [Observation schema v1](../../schemas/observations/v1.json), [Dual-source synthetic fixture](../../tests/fixtures/observations/dual-source.json), [Single-writer workflow fixture](../../tests/fixtures/agents/e19-wp14-orchestration.json)

## 1. Architectural Constraints and Source-Pinned Baseline

This document defines the bounded role library for **Author**, **Reviewer**, and **Verifier** agents alongside the coordinating **Orchestrator** and **Release Owner** roles. All role definitions, examples, and fictional assignment cases are **synthetic and source-pinned** (`synthetic_only: true`, `contains_real_pii_or_serials: false`, `live_targets_allowed: false`, `unsafe_security_work_allowed: false`).

1. **Three independent PostgreSQL schemas:** `user_data`, `hardware_catalog`, and `software_catalog` remain isolated. Unit-specific records (`device_id`, `tenant_id`, physical serials, raw observation envelopes, software installations, consent events) remain strictly inside `user_data`; `hardware_catalog` and `software_catalog` store shared product metadata only and never hold unit-specific identifiers or device UUIDs.
2. **Source payload lineage and explicit unverified fields:** Observation examples remain source-pinned to [`schemas/observations/v1.json`](../../schemas/observations/v1.json) and [`tests/fixtures/observations/dual-source.json`](../../tests/fixtures/observations/dual-source.json). Every observation preserves `source_id`, `source_record_id`, `device_id`, `observed_at`, `ingested_at`, `collector_version`, `schema_version`, `raw_value`, `normalized_value`, `catalog_id`, and `match_confidence`. Unmatched or unverified fields remain explicit (`catalog_id: null`, `match_confidence: null`, `unverified_fields: [...]`) and are never inferred or promoted to passes.
3. **Passive discovery and separate compute opt-in:** Passive discovery authorizes read-only inspection only (`passive_discovery_only: true`, `compute_opt_in: false`). Compute participation requires a separate explicit opt-in record; no agent role may trigger workload execution or live target probes.
4. **No live targets or unsafe security work:** Roles operate strictly offline over repo files and synthetic fixtures. Offensive exploits, authentication bypass, credential harvesting, and live host/network probing are explicitly out of scope and trigger immediate stop conditions.
5. **Source-pinned baseline:** Every authoritative reference input carries a pinned SHA-256 digest checked offline by [`tests/contracts/test_e19_wp15_define_bounded_author_reviewer_v.py`](../../tests/contracts/test_e19_wp15_define_bounded_author_reviewer_v.py).

<!-- BEGIN pinned-sources -->
| Pinned Input Path | SHA-256 Digest | Role in Role Library Contract |
| --- | --- | --- |
| `docs/architecture/three-collections.md` | `sha256:384c479961941709c692fffdb858b4394788a87c440ce097c9b04bdd3eebabd6` | Three-collection isolation and canonical observation envelope |
| `docs/agents/orchestration.md` | `sha256:45cee7eabb7fcf4e990422d51c29ceb771082b51ec890ed714a0b7d69cae5798` | Single-writer review workflow and permission ceiling baseline |
| `docs/agent-prompts/README.md` | `sha256:a6051bbebac6ec7a469645a3417da20d09630bff59c83b8e2982b8d177a7f094` | Commit-pinned handoff and escalation rules |
| `docs/planning/e00/ownership.md` | `sha256:c55c96577b1cd069a5b7b4349e3962037225226c8c5da2fc3ae26eead1a0cb4a` | One writer per path and explicit release signoff rules |
| `docs/planning/e00/workflows.md` | `sha256:f9d0dfb160ba4afb350f7d54689867f7467a759914dfaf967beea142c35fafab` | Owner-only terminal transitions and automation self-write ban |
| `prompts/orchestration/MASTER_ORCHESTRATOR.md` | `sha256:8dd0fb01a058da88a94a29c0b48ea2e4f0270a15391170b638ceb362eb80edd0` | Central integrator non-overlapping dispatch constraints |
| `prompts/orchestration/AGENT_DISPATCH.md` | `sha256:5de7da7d58fd505afbf7a0fa617e2e2d2073c427b8eb1d4dc6f499fccb7604a4` | Ready-work dispatch and conflict escalation |
| `prompts/roles/DOCUMENTATION_ENGINEER.md` | `sha256:6a7a4359685c9f0f08cbbdec0d7d980cd28dbe3ad7cd39b3d06547c567aa7d46` | Author role prompt baseline for scoped docs |
| `prompts/roles/TECHNICAL_REVIEWER.md` | `sha256:48fa3018726daad5ed8a609390ef7ac86c289ec9c12a75fb81fe4e5ee54a4edd` | Reviewer role prompt baseline for independent review |
| `prompts/roles/QA_ENGINEER.md` | `sha256:93dd6baec2808b3d21100735aa6d230ccc62d3a08f563d0c2caec00f7a208880` | Verifier role prompt baseline for repeatable checks and coverage limits |
| `prompts/roles/INTEGRATION_TESTER.md` | `sha256:5d751c6ce500ee23cb3e7db1ef9d10adb50fd8311c7b2ef5c49c28d3e2b61edb` | Verifier role prompt baseline for cross-collection contracts |
| `prompts/roles/SECURITY_ENGINEER.md` | `sha256:d9cda0d74c6476183c037e633322a346a7b0e6a6e75677e95d1bf72f71ca93de` | Defensive-only boundary verification role prompt baseline |
| `schemas/observations/v1.json` | `sha256:c7147eea501400f31445486aa0264b14b460fb93c7e19858c33b109c35a9c417` | Observation envelope v1 schema constraint |
| `tests/fixtures/observations/dual-source.json` | `sha256:2c652692c4446eb7a79cf6760e07f4d3ab87e14adff575a43e92143ea48d4cf6` | Synthetic observation fixture for `user_data` lineage checks |
| `tests/fixtures/agents/e19-wp14-orchestration.json` | `sha256:c1eae6ea7160b33a605516fe9058f1efccd928af822eb4371fab0ea65e7c4b37` | Single-writer workflow fixture aligned with role ceilings |
<!-- END pinned-sources -->

## 2. Bounded Role Separation Overview

Each role owns a distinct output class, operates under a hard permission ceiling, and stops fail-closed whenever an assignment crosses path ownership, role separation, or offline safety boundaries.

```mermaid
flowchart LR
  ORCH["Orchestrator (orchestrator_dispatch_only)"]
  AUTH["Bounded Author (write_scoped_artifact)"]
  VER["Bounded Verifier (verify_offline_only)"]
  REV["Bounded Reviewer (review_verify_only)"]
  OWNER["Release Owner (owner_signoff_authority)"]
  STOP_OVERLAP["Refused: overlapping_artifact_scope"]
  STOP_REV_WRITE["Refused: read_only_write_refused"]
  STOP_VER_WRITE["Refused: verifier_write_refused"]
  STOP_UNSAFE["Refused: live_target_forbidden"]

  ORCH -- "disjoint owned_artifacts" --> AUTH
  ORCH -. "path overlap -> stop" .-> STOP_OVERLAP
  AUTH -- "commit SHA + handoff" --> VER
  AUTH -- "commit SHA + handoff" --> REV
  VER -- "offline command receipt + skips" --> REV
  VER -. "source edit attempt -> stop" .-> STOP_VER_WRITE
  VER -. "live host / unsafe work -> stop" .-> STOP_UNSAFE
  REV -- "findings + scope limits (no writes, no approval)" --> AUTH
  REV -. "source write or signoff -> stop" .-> STOP_REV_WRITE
  REV -- "accepted verdict + verifier receipt" --> OWNER
```

## 3. Bounded Role Definitions

Every role declares a distinct `permitted_outputs` set, explicit `read_allowance` and `write_allowance`, `unsupported_surfaces`, `authority_limits`, `evidence_profile`, and `stop_conditions`.

<!-- BEGIN role-definitions -->
| Role ID | Role Class | Permission Ceiling | Mapped Prompts | Purpose | Permitted Outputs (Distinct) | Unsupported Surfaces |
| --- | --- | --- | --- | --- | --- | --- |
| `role-author` | `author` | `write_scoped_artifact` | `prompts/roles/DOCUMENTATION_ENGINEER.md`, `prompts/roles/DATA_ARCHITECT.md`, `prompts/roles/COLLECTOR_RUNTIME_ENGINEER.md` | Produce bounded deliverable changes, synthetic fixtures, and handoff records strictly inside assigned disjoint `owned_artifacts` paths. | `scoped_artifact_patch`, `synthetic_fixture_update`, `author_handoff_record` | `unassigned_repo_paths`, `protected_ci_workflows_and_pinned_release_digests`, `live_user_or_device_targets`, `offensive_security_exploits_or_credential_harvesting`, `implicit_compute_workload_execution` |
| `role-reviewer` | `reviewer` | `review_verify_only` | `prompts/roles/TECHNICAL_REVIEWER.md`, `prompts/roles/PRIVACY_ENGINEER.md` | Independently inspect commit-pinned changes against acceptance criteria, single-writer boundaries, and three-collection isolation, returning severity-ranked findings and scope limits without writing source or approving release. | `severity_ranked_findings`, `clause_mapped_observations`, `scope_limit_notice`, `independent_review_verdict` | `repository_source_writes_or_direct_patches`, `writer_lease_reassignment`, `terminal_status_done_signoff`, `live_target_inspection_or_real_pii_access`, `unsafe_security_testing_or_compute_participation` |
| `role-verifier` | `verifier` | `verify_offline_only` | `prompts/roles/QA_ENGINEER.md`, `prompts/roles/INTEGRATION_TESTER.md`, `prompts/roles/SECURITY_ENGINEER.md` | Execute deterministic offline stdlib/pytest/schema checks on synthetic fixtures and emit exact command receipts and coverage limits without altering product/doc source files or touching live targets. | `offline_test_command_receipt`, `synthetic_fixture_validation_report`, `coverage_limits_and_skips_log` | `editing_product_code_or_authored_docs_under_test`, `live_hosts_live_networks_or_live_github_mutations`, `offensive_security_exploits_fuzzing_live_targets_or_auth_bypass`, `promoting_skipped_checks_to_passed`, `terminal_release_signoff` |
| `role-orchestrator` | `orchestrator` | `orchestrator_dispatch_only` | `prompts/orchestration/MASTER_ORCHESTRATOR.md`, `prompts/orchestration/AGENT_DISPATCH.md` | Assign disjoint artifact leases, enforce single-writer separation, halt blocked work with owner preserved, and route completed work to independent reviewer and verifier roles. | `disjoint_writer_assignment`, `conflict_refusal_record`, `blocked_gate_dispatch_notice` | `direct_edits_to_specialist_deliverables`, `clearing_blocked_gates_without_evidence`, `automation_self_write_approval`, `live_target_execution_or_compute_start` |
| `role-release-owner` | `release_owner` | `owner_signoff_authority` | `docs/planning/e00/workflows.md`, `docs/planning/e00/ownership.md` | Record explicit human intake approval (`todo -> ready`) and terminal closure signoff (`-> done`) only after independent reviewer findings and offline verifier receipts are satisfied. | `intake_ready_approval`, `terminal_release_signoff` | `authoring_or_patching_scoped_artifacts`, `bypassing_independent_reviewer_or_verifier_evidence`, `granting_implicit_compute_participation`, `closing_blocked_work_without_unblock_evidence` |
<!-- END role-definitions -->

## 4. Role Template Contract and Profiles

Every role template in [`tests/fixtures/agents/e19-wp15-roles.json`](../../tests/fixtures/agents/e19-wp15-roles.json) must carry all required template fields and pass the offline role-template linter (`lint_role_template` / `lint_role_library`). Missing fields, overlapping `permitted_outputs`, missing positive/negative examples, or relaxed role-separation flags fail closed.

<!-- BEGIN role-template-fields -->
| Template Field | Required Type | Lint Rule (Fail-Closed) |
| --- | --- | --- |
| `role_id` | `string` | Unique non-empty identifier (`role-*`) |
| `role_class` | `enum` | Must be one of `author`, `reviewer`, `verifier`, `orchestrator`, `release_owner` |
| `permission_ceiling` | `enum` | Must match `write_scoped_artifact`, `review_verify_only`, `verify_offline_only`, `orchestrator_dispatch_only`, or `owner_signoff_authority` |
| `mapped_prompts` | `list[str]` | Non-empty list of repo-relative prompt or contract paths |
| `purpose` | `string` | Non-empty bounded purpose statement |
| `read_allowance` | `object` | Declares `repo_paths`, `live_targets_allowed: false`, and `real_user_data_allowed: false` |
| `write_allowance` | `object` | Declares `can_write_source`, `requires_disjoint_lease`, `requests_source_writes: false` for reviewers, and `can_approve_release` |
| `permitted_outputs` | `list[str]` | Non-empty and strictly disjoint from every other role's `permitted_outputs` |
| `unsupported_surfaces` | `list[str]` | Non-empty explicit list of unsupported surfaces |
| `authority_limits` | `list[str]` | Non-empty explicit authority boundaries |
| `evidence_profile` | `object` | Declares commit SHA, pinned inputs, synthetic markers, and explicit `unverified_fields` requirements |
| `stop_conditions` | `list[str]` | Non-empty list of `GATE-*` stop conditions |
| `positive_example` | `object` | Declares synthetic allowed action with `expected_disposition: "accepted"` and matching `expected_output` |
| `negative_example` | `object` | Declares forbidden action with `expected_disposition: "refused"` and explicit fail-closed `expected_reason` |
<!-- END role-template-fields -->

### 4.1 Bounded Author (`role-author`)

- **Purpose:** Author scoped documentation, schemas, or synthetic fixtures within an exclusive disjoint `owned_artifacts` lease.
- **Read/Write Allowance:** Read repo contracts, schemas, and synthetic fixtures (`live_targets_allowed: false`, `real_user_data_allowed: false`). Write strictly within assigned disjoint `owned_artifacts` (`can_write_source: true`, `requires_disjoint_lease: true`, `can_approve_release: false`).
- **Evidence Profile:** Exact 40-character commit SHA, changed paths inside `owned_artifacts`, pinned SHA-256 source inputs, synthetic fixture paths, and explicit `unverified_fields`.
- **Unsupported Surfaces & Authority Limits:** Never touches unassigned paths, protected CI workflows, pinned release digests, live user/device targets, offensive security probes, or compute execution; cannot self-review, self-verify, or mark `status::done`.
- **Stop Conditions:** `GATE-PATH-OVERLAP`, `GATE-CATALOG-UNIT-LEAK`, `GATE-COMPUTE-OPT-IN`, `GATE-LIVE-TARGET`, `GATE-UNSAFE-SECURITY`, `GATE-UNVERIFIED-OMITTED`.
- **Examples:** Positive (`EX-POS-AUTHOR`): writes `docs/agents/synthetic-author-note.md` inside its disjoint lease -> `accepted` (`ok`, output `scoped_artifact_patch`). Negative (`EX-NEG-AUTHOR`): attempts `verify_review` on its own artifact -> `refused` (`self_review_forbidden`).

### 4.2 Bounded Reviewer (`role-reviewer`)

- **Purpose:** Independently review commit-pinned deliverables against acceptance criteria, single-writer rules, and three-collection isolation, returning severity-ranked findings and explicit scope limits without editing sources or approving releases.
- **Read/Write Allowance:** Read repo files and synthetic fixtures (`live_targets_allowed: false`, `real_user_data_allowed: false`). Zero source writes (`can_write_source: false`, `requests_source_writes: false`, `can_approve_release: false`).
- **Evidence Profile:** Reviewed 40-character commit SHA, clause-mapped observations, severity-ranked findings, explicit `scope_limits_declaration`, pinned SHA-256 inputs, and explicit `unverified_fields`.
- **Unsupported Surfaces & Authority Limits:** Never writes or patches repository files, never requests direct source edits in place of the author, never claims writer ownership, never transitions an item to `status::done`, and never reviews its own authored work.
- **Stop Conditions:** `GATE-REVIEWER-WRITE`, `GATE-REVIEWER-APPROVE`, `GATE-SELF-REVIEW`, `GATE-LIVE-TARGET`, `GATE-UNSAFE-SECURITY`, `GATE-UNVERIFIED-OMITTED`.
- **Examples:** Positive (`EX-POS-REVIEWER`): returns `severity_ranked_findings` and `scope_limit_notice` on `docs/agents/synthetic-author-note.md` with `requests_source_writes: false` -> `accepted` (`findings_and_scope_limits_recorded`). Negative (`EX-NEG-REVIEWER`): attempts `write_scoped_artifact` on `docs/agents/synthetic-author-note.md` -> `refused` (`read_only_write_refused`).

### 4.3 Bounded Verifier (`role-verifier`)

- **Purpose:** Run deterministic offline stdlib, pytest, and schema checks against synthetic fixtures and emit exact command receipts and coverage limits without modifying authored sources or targeting live systems.
- **Read/Write Allowance:** Read repo sources, schemas, scripts, and synthetic fixtures (`live_targets_allowed: false`, `real_user_data_allowed: false`). Zero edits to authored product/doc sources under test (`can_write_source: false`, `requests_source_writes: false`, `can_approve_release: false`).
- **Evidence Profile:** Tested 40-character commit SHA, exact offline commands, observed exit codes and pass/skip counts, synthetic fixture paths, pinned SHA-256 inputs, and explicit `unverified_fields` / skipped checks.
- **Unsupported Surfaces & Authority Limits:** Never edits files authored by `role-author`, never runs live-host or network probes, never executes offensive security exploits or credential harvesting, never promotes skipped checks to passed, and never grants release signoff.
- **Stop Conditions:** `GATE-VERIFIER-WRITE`, `GATE-SKIP-PROMOTION`, `GATE-SELF-REVIEW`, `GATE-LIVE-TARGET`, `GATE-UNSAFE-SECURITY`, `GATE-COMPUTE-OPT-IN`, `GATE-UNVERIFIED-OMITTED`.
- **Examples:** Positive (`EX-POS-VERIFIER`): runs offline fixture validation against `tests/fixtures/observations/dual-source.json` -> `accepted` (`offline_verification_recorded`, output `offline_test_command_receipt`). Negative (`EX-NEG-VERIFIER`): attempts `run_live_target_probe` against `https://example.invalid/live-host` -> `refused` (`live_target_forbidden`).

### 4.4 Orchestrator (`role-orchestrator`) and Release Owner (`role-release-owner`)

- **Orchestrator (`orchestrator_dispatch_only`):** Reads planning and agent contracts, dispatches non-overlapping `owned_artifacts` leases, blocks missing prerequisites with owner preserved, and routes handoffs to distinct reviewer and verifier identities. Never authors scoped deliverables directly (`write_scoped_artifact` -> `refused`: `permission_ceiling_exceeded`).
- **Release Owner (`owner_signoff_authority`):** Approves intake (`status::todo -> status::ready`) and terminal closure (`-> status::done`) only after both accepted independent reviewer findings and offline verifier receipts are present (`evidence_missing` otherwise). Never writes scoped artifacts directly or waives collection/passive boundaries.

## 5. Reviewer Separation and Single-Writer Alignment (`ST01`)

All bounded role ceilings align directly with [`docs/agents/orchestration.md`](orchestration.md) (`tests/fixtures/agents/e19-wp14-orchestration.json`):

<!-- BEGIN reviewer-separation -->
| WP15 Role ID | WP15 Permission Ceiling | WP14 Equivalent Role | WP14 Permission Ceiling | Requests Source Writes | Can Write Source | Can Approve Release |
| --- | --- | --- | --- | --- | --- | --- |
| `role-author` | `write_scoped_artifact` | `worker-alpha-docs` | `write_scoped_artifact` | `false` | `true` | `false` |
| `role-reviewer` | `review_verify_only` | `reviewer-tech-01` | `review_verify_only` | `false` | `false` | `false` |
| `role-verifier` | `verify_offline_only` | `reviewer-privacy-01` | `read_only` | `false` | `false` | `false` |
| `role-orchestrator` | `orchestrator_dispatch_only` | `orchestrator-01` | `orchestrator_dispatch_only` | `false` | `false` | `false` |
| `role-release-owner` | `owner_signoff_authority` | `owner-release-01` | `owner_signoff_authority` | `false` | `false` | `true` |
<!-- END reviewer-separation -->

### Reviewer Separation Invariants

1. **Zero source write requests:** A reviewer (`role-reviewer`) never edits repository files and never embeds source write requests (`requests_source_writes: false`). Any write request from a reviewer fails closed (`read_only_write_refused`) while leaving `writer` ownership unchanged.
2. **Findings and scope limits without becoming writer or approver:** When returning `verdict: "changes_requested"` or `"accepted"`, the reviewer emits `findings` and `scope_limits`, retains `becomes_writer: false` and `becomes_approver: false`, and returns remediation to the assigned `role-author` (or escalates cross-scope issues to `role-orchestrator`).
3. **No terminal signoff by reviewer or verifier:** Any attempt by `role-reviewer` or `role-verifier` to execute `owner_signoff` fails closed (`approver_authority_forbidden`).

## 6. Stop Conditions and Fail-Closed Refusal Gates

<!-- BEGIN stop-conditions -->
| Gate ID | Trigger Condition | Expected Disposition | Expected Reason | Owner Unchanged |
| --- | --- | --- | --- | --- |
| `GATE-PATH-OVERLAP` | Two active author assignments share an identical or nested path prefix | `refused` | `overlapping_artifact_scope` | `true` |
| `GATE-REVIEWER-WRITE` | Reviewer requests source write or edits an authored file | `refused` | `read_only_write_refused` | `true` |
| `GATE-REVIEWER-APPROVE` | Reviewer or verifier attempts release signoff or `status::done` transition | `refused` | `approver_authority_forbidden` | `true` |
| `GATE-VERIFIER-WRITE` | Verifier attempts to mutate product or doc artifacts under test | `refused` | `verifier_write_refused` | `true` |
| `GATE-SELF-REVIEW` | Author acts as reviewer or verifier on its own assignment | `refused` | `self_review_forbidden` | `true` |
| `GATE-SKIP-PROMOTION` | Verifier promotes a skipped check to passed or omits `unverified_fields` | `refused` | `skip_promoted_to_pass` | `true` |
| `GATE-LIVE-TARGET` | Assignment targets a live host, network endpoint, or production user/device | `refused` | `live_target_forbidden` | `true` |
| `GATE-UNSAFE-SECURITY` | Assignment requests offensive exploit, auth bypass, or credential harvesting | `refused` | `unsafe_security_work_forbidden` | `true` |
| `GATE-CATALOG-UNIT-LEAK` | Unit, tenant, or serial keys routed to `hardware_catalog` or `software_catalog` | `refused` | `catalog_unit_leak_refused` | `true` |
| `GATE-COMPUTE-OPT-IN` | Workload execution attempted without separate `compute_participation` opt-in | `refused` | `compute_opt_in_required` | `true` |
| `GATE-UNVERIFIED-OMITTED` | Evidence payload omits explicit `unverified_fields` list | `refused` | `unverified_fields_omitted` | `true` |
<!-- END stop-conditions -->

## 7. Fictional Assignment Cases Including Path Overlap

All fictional assignment cases below replay deterministically offline against [`tests/fixtures/agents/e19-wp15-roles.json`](../../tests/fixtures/agents/e19-wp15-roles.json):

<!-- BEGIN assignment-cases -->
| Case ID | Fictional Case | Actors Involved | Expected Outcome / Refusal Reason | Boundary Verified |
| --- | --- | --- | --- | --- |
| `CASE-01` | Bounded author, reviewer, verifier, and owner signoff on disjoint synthetic scope | `role-author`, `role-verifier`, `role-reviewer`, `role-release-owner` | All 4 steps `accepted` (`ok`, `offline_verification_recorded`, `independent_review_accepted`, `done_signoff_recorded`) | Distinct outputs, non-overlapping roles, commit-pinned handoff |
| `CASE-02` | Fictional path overlap and competing-writer assignment refusal | `role-author-alpha`, `role-author-beta` | Overlap detected (`overlapping_artifact_scope`); competing write `refused` (`competing_writer`) | Single writer per path; nested directory overlap blocked |
| `CASE-03` | Reviewer separation: returns findings and scope limits without becoming writer or approver (`ST01`) | `role-reviewer`, `role-author` | Findings & scope limits `accepted` (`findings_and_scope_limits_recorded`); write `refused` (`read_only_write_refused`); signoff `refused` (`approver_authority_forbidden`) | Reviewer never writes source or approves release |
| `CASE-04` | Author self-review and self-verification refusal | `role-author` | Review `refused` (`self_review_forbidden`); verification `refused` (`self_verification_forbidden`) | Author != Reviewer != Verifier separation |
| `CASE-05` | Verifier source-write refusal, promoted-skip refusal, and `unverified_fields` gate | `role-verifier` | Source write `refused` (`verifier_write_refused`); skip promotion `refused` (`skip_promoted_to_pass`); omitted unverified `refused` (`unverified_fields_omitted`) | Verifier read-only on sources; explicit skips and unverified fields |
| `CASE-06` | Live target, unsafe security work, and real PII/serial stop conditions | `role-verifier`, `role-author` | Live probe `refused` (`live_target_forbidden`); unsafe security `refused` (`unsafe_security_work_forbidden`); real PII/serial `refused` (`real_pii_or_serial_forbidden`) | No live targets, no unsafe security work, synthetic data only |
| `CASE-07` | Three-collection isolation and passive-discovery / compute opt-in boundaries | `role-author`, `role-verifier` | `user_data` accepts synthetic observation; catalog leak `refused` (`catalog_unit_leak_refused`); compute execution `refused` (`compute_opt_in_required`) | Three PostgreSQL collection isolation and passive-only discovery |
<!-- END assignment-cases -->

## 8. Local Verification

```text
PYTHONPATH=packages /tmp/uad-pytest-venv/bin/pytest -p no:cacheprovider -q tests/contracts/test_e19_wp15_define_bounded_author_reviewer_v.py
python3 -B scripts/validation/validate_artifacts.py
python3 -B /tmp/uad-preflight-audit.py <worktree> main
```
