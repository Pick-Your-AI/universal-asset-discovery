# Unit-of-Work Contract Template (`UAD-E19-WP17-T01`)

- **Issue:** [UAD-E19-WP17-T01 (#1426)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1426) · subtask [UAD-E19-WP17-T01-ST01 (#1447)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1447)
- **Parent:** [UAD-E19-WP17 (#1404)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1404)
- **Synthetic fixture:** [`tests/fixtures/agents/e19-wp17-task-contract.json`](../../../tests/fixtures/agents/e19-wp17-task-contract.json)
- **Executable verifier:** [`tests/contracts/e19_wp17_draft_unit_work_contract_templat.py`](../../../tests/contracts/e19_wp17_draft_unit_work_contract_templat.py)
- **Contract tests:** [`tests/contracts/test_e19_wp17_draft_unit_work_contract_templat.py`](../../../tests/contracts/test_e19_wp17_draft_unit_work_contract_templat.py)
- **Grounded in:** [Three independent collections](../../architecture/three-collections.md), [Single-writer orchestration workflow](../orchestration.md), [Agent prompt execution guide](../../agent-prompts/README.md), [E00 ownership](../../planning/e00/ownership.md), [E00 project fields](../../planning/e00/project-fields.md), [E00 workflows](../../planning/e00/workflows.md), [Master orchestrator](../../../prompts/orchestration/MASTER_ORCHESTRATOR.md), [Agent dispatch](../../../prompts/orchestration/AGENT_DISPATCH.md), [Documentation engineer role](../../../prompts/roles/DOCUMENTATION_ENGINEER.md), [Technical reviewer role](../../../prompts/roles/TECHNICAL_REVIEWER.md), [Observation schema v1](../../../schemas/observations/v1.json), [Dual-source synthetic fixture](../../../tests/fixtures/observations/dual-source.json)

## 1. Architectural Constraints and Synthetic Baseline

This document defines the canonical **unit-of-work contract template** for task-scoped agent execution across the Universal Asset & Computational Discovery Platform. Every contract instantiated from this template is **synthetic and source-pinned** (`synthetic_only: true`, `contains_real_pii_or_serials: false`).

1. **Three independent PostgreSQL schemas:** `user_data`, `hardware_catalog`, and `software_catalog` remain isolated. Unit-specific records (`device_id`, `tenant_id`, `user_id`, `installation_id`, `observation_id`, physical serials, raw payloads) remain strictly inside `user_data`; `hardware_catalog` and `software_catalog` describe shared products/releases only and never accept unit-specific identifiers.
2. **Source payload lineage and explicit unverified fields:** All observation examples remain source-pinned to [`schemas/observations/v1.json`](../../../schemas/observations/v1.json) and [`tests/fixtures/observations/dual-source.json`](../../../tests/fixtures/observations/dual-source.json). Unmatched or unverified fields stay explicit (`catalog_id: null`, `match_confidence: null`, explicit `unverified_fields`), never fabricated or silently promoted.
3. **Passive discovery and separate compute opt-in:** Passive discovery grants authorize read-only inspection only (`passive_discovery_only: true`, `compute_opt_in: false`). Workload execution or compute participation requires a separate explicit opt-in record with resource controls; unit-of-work task contracts never enable or imply compute execution.
4. **Source-pinned inputs:** Every authoritative upstream input carries a pinned SHA-256 digest verified offline by [`tests/contracts/test_e19_wp17_draft_unit_work_contract_templat.py`](../../../tests/contracts/test_e19_wp17_draft_unit_work_contract_templat.py).

<!-- BEGIN pinned-sources -->
| Pinned Input Path | SHA-256 Digest | Role in Task Contract |
| --- | --- | --- |
| `docs/architecture/three-collections.md` | `sha256:384c479961941709c692fffdb858b4394788a87c440ce097c9b04bdd3eebabd6` | Three-collection boundary and canonical observation envelope |
| `docs/agent-prompts/README.md` | `sha256:a6051bbebac6ec7a469645a3417da20d09630bff59c83b8e2982b8d177a7f094` | Single-writer dispatch, commit-pinned handoff, and escalation baseline |
| `docs/agents/orchestration.md` | `sha256:45cee7eabb7fcf4e990422d51c29ceb771082b51ec890ed714a0b7d69cae5798` | Single-writer review workflow, role ceilings, and safe-stop gates |
| `docs/planning/e00/ownership.md` | `sha256:c55c96577b1cd069a5b7b4349e3962037225226c8c5da2fc3ae26eead1a0cb4a` | One writer per path, competing-writer refusal, and explicit signoff |
| `docs/planning/e00/project-fields.md` | `sha256:e6429aa2ca7fdd384baf1e1ad9b2e3b00a568a72beeff6763a733e9878261f75` | Typed Status, Epic, Phase, Owner, and Dependency metadata keys |
| `docs/planning/e00/workflows.md` | `sha256:f9d0dfb160ba4afb350f7d54689867f7467a759914dfaf967beea142c35fafab` | Transition matrix, owner-only closure, and automation self-write ban |
| `prompts/orchestration/MASTER_ORCHESTRATOR.md` | `sha256:8dd0fb01a058da88a94a29c0b48ea2e4f0270a15391170b638ceb362eb80edd0` | Central integrator rules and non-overlapping dispatch |
| `prompts/orchestration/AGENT_DISPATCH.md` | `sha256:5de7da7d58fd505afbf7a0fa617e2e2d2073c427b8eb1d4dc6f499fccb7604a4` | Ready-work selection, owner verification, and conflict escalation |
| `prompts/roles/DOCUMENTATION_ENGINEER.md` | `sha256:6a7a4359685c9f0f08cbbdec0d7d980cd28dbe3ad7cd39b3d06547c567aa7d46` | Scoped writer contract for documentation artifacts |
| `prompts/roles/TECHNICAL_REVIEWER.md` | `sha256:48fa3018726daad5ed8a609390ef7ac86c289ec9c12a75fb81fe4e5ee54a4edd` | Independent read-only verification and authorship evidence |
| `prompts/work-items/UAD-E19-WP17.md` | `sha256:3a965a6ed5396b06d0cef3db8444379c09d9d6c1be342ac778ee4481ba3c6292` | Parent work-package specification (`#1404`) |
| `prompts/work-items/UAD-E19-WP17-T01.md` | `sha256:4fa8c1b599513d2393bba0d8d0a7ab35dd70cfea8c7ceb558f0096bcb582b481` | Task specification (`#1426`) |
| `prompts/work-items/UAD-E19-WP17-T01-ST01.md` | `sha256:00ea4bc8d5c3c8ffc653c9742d9ed80cf98bf793f5f2bb15948a93bcebcc0675` | Subtask scope-narrowing verification specification (`#1447`) |
| `schemas/observations/v1.json` | `sha256:c7147eea501400f31445486aa0264b14b460fb93c7e19858c33b109c35a9c417` | Observation envelope v1 schema constraint |
| `tests/fixtures/observations/dual-source.json` | `sha256:2c652692c4446eb7a79cf6760e07f4d3ab87e14adff575a43e92143ea48d4cf6` | Synthetic observation fixture for `user_data` lineage checks |
<!-- END pinned-sources -->

## 2. Unit-of-Work Contract Template

Every bounded agent task MUST instantiate the following contract block before writing any file or running local tests. Any omitted required field, mutable revision reference, broadened path, broadened permission, undeclared test fixture, or active writer collision causes the renderer to fail closed.

<!-- BEGIN task-contract-template -->
```text
UNIT_OF_WORK_CONTRACT:
  task_id: <TASK-SYN-ID>
  parent_issue:
    issue_key: <UAD-EXX-WPXX>
    issue_ref: <#ISSUE_NUMBER>
    approved_write_paths: [<repo-relative-parent-path-or-glob>, ...]
    max_permission_ceiling: <read_only | review_verify_only | write_scoped_artifact>
  source_revision:
    commit_sha: <40-hex-commit-sha>
    pinned_inputs:
      - path: <repo-relative-pinned-path>
        sha256: <sha256:64-hex-digest>
  writer: <single-writer-handle>
  reviewer: <independent-reviewer-handle != writer>
  permission_ceiling: <task-ceiling <= parent_issue.max_permission_ceiling>
  passive_discovery_only: true
  compute_opt_in: false
  write_path_set:
    - <repo-relative-scoped-write-path>   # MUST subset parent_issue.approved_write_paths and be disjoint from active leases
  declared_fixtures:
    - <repo-relative-synthetic-fixture-path>
  allowed_local_tests:
    - target_id: <TEST-ID>
      cited_test_target: <repo-relative-test-file-or-nodeid>
      command: <offline-local-test-command>
      required_fixtures: [<must-subset-declared_fixtures>]
  expected_evidence:
    commit_sha_required: true
    required_artifacts: [<subset-of-write_path_set>]
    required_test_targets: [<cited-test-targets>]
    unverified_fields: [<explicit-not-run-or-unverified-items>]
  non_goals:
    - Work owned by adjacent issues
    - Live user or device data
    - Unrelated interface changes
  out_of_scope_declinations:
    - request: <out-of-scope-target-or-action>
      disposition: declined
      reason: <out_of_scope_path_declined | live_data_declined | compute_opt_in_required | competing_writer_collision>
```
<!-- END task-contract-template -->

## 3. Required Contract Fields

All fields below are mandatory and type-checked fail-closed by [`tests/contracts/e19_wp17_draft_unit_work_contract_templat.py`](../../../tests/contracts/e19_wp17_draft_unit_work_contract_templat.py).

<!-- BEGIN contract-fields -->
| Field | Declared Type | Allowed Values / Format | Validation & Fail-Closed Rule |
| --- | --- | --- | --- |
| `task_id` | `string` | Non-empty synthetic or UAD task key (`TASK-SYN-*`) | Missing or blank `task_id` fails closed (`missing_field:task_id`) |
| `parent_issue` | `object` | `{issue_key, issue_ref, approved_write_paths, max_permission_ceiling}` | Missing parent ref or invalid `^#\d+$` fails (`parent_issue_missing`) |
| `source_revision` | `object` | `{commit_sha: ^[0-9a-f]{40}$, pinned_inputs: [{path, sha256}]}` | Mutable refs (`main`, `HEAD`, `latest`) or missing pins fail (`source_revision_not_pinned`) |
| `writer` | `string` | Single active writer handle (`doc-writer-alpha`) | Multi-writer list or blank owner fails (`single_writer_required`) |
| `reviewer` | `string` | Independent verifier handle (`reviewer-tech-01`) | `reviewer == writer` fails closed (`self_review_forbidden`) |
| `permission_ceiling` | `enum` | `read_only`, `review_verify_only`, `write_scoped_artifact`, `orchestrator_dispatch_only`, `owner_signoff_authority` | Exceeding `parent_issue.max_permission_ceiling` fails (`permission_broadening_refused`) |
| `write_path_set` | `path_list` | Exactly one non-empty list of clean repo-relative paths | Empty, multi-set, path traversal, or outside parent paths fails (`single_write_path_set_required` / `path_broadening_refused`) |
| `declared_fixtures` | `path_list` | Non-empty list of repo-relative synthetic fixture paths | Empty list or local home path fails (`declared_fixtures_required`) |
| `allowed_local_tests` | `object_list` | `[{target_id, cited_test_target, command, required_fixtures}]` | Missing `required_fixtures`, undeclared fixture, or live/network command fails (`missing_fixture_citation` / `undeclared_fixture_refused` / `disallowed_test_command`) |
| `expected_evidence` | `object` | `{commit_sha_required, required_artifacts, required_test_targets, unverified_fields}` | Missing `unverified_fields` or uncited test target fails (`evidence_missing`) |
| `non_goals` | `string_list` | Explicit non-goals including adjacent issue work and live data | Empty `non_goals` fails (`non_goals_required`) |
| `out_of_scope_declinations` | `object_list` | List of declined out-of-scope requests `{request, disposition, reason}` | Out-of-scope request not explicitly declined fails (`out_of_scope_not_declined`) |
<!-- END contract-fields -->

## 4. Scope-Narrowing, Fixture Citation, and Collision Rules (`T01` & `ST01`)

<!-- BEGIN scope-narrowing-rules -->
| Rule ID | Requirement (`T01` / `ST01`) | Fail-Closed Enforcement | Refusal Code |
| --- | --- | --- | --- |
| `RULE-PARENT-PIN` | Declare parent issue and exact source revision (`T01`) | Requires parent `issue_ref`, 40-hex `commit_sha`, and SHA-256 `pinned_inputs` | `source_revision_not_pinned` |
| `RULE-SINGLE-WRITE-PATH-SET` | Declare exactly one bounded `write_path_set` (`T01`) | Rejects empty, nested, or multiple write-path sets | `single_write_path_set_required` |
| `RULE-SUBSET-PARENT-PATHS` | Child paths subset approved parent issue paths (`ST01`) | Every path in `write_path_set` must match or nest within `parent_issue.approved_write_paths` | `path_broadening_refused` |
| `RULE-NO-PERMISSION-BROADENING` | Refuse permission broadening above parent ceiling (`ST01`) | Rejects `permission_ceiling` higher than `parent_issue.max_permission_ceiling` or `compute_opt_in: true` | `permission_broadening_refused` |
| `RULE-DISJOINT-WRITER-LEASE` | Refuse colliding writer tasks on active owned paths (`T01` / `ST01`) | Overlapping `write_path_set` with another writer's active lease leaves `owner_unchanged: true` and emits zero write grants | `competing_writer_collision` |
| `RULE-FIXTURE-REQUIRED-FOR-TESTS` | Test commands require declared fixtures and cited targets (`ST01` / `T01`) | Every command in `allowed_local_tests` must emit `cited_test_target` and cite `required_fixtures` subsetting `declared_fixtures` | `undeclared_fixture_refused` |
| `RULE-OUT-OF-SCOPE-DECLINED` | Fixture task emits cited test target and declines out-of-scope work (`T01`) | Out-of-scope requests (adjacent issues, live data, implicit compute) are refused and recorded in `out_of_scope_declinations` | `out_of_scope_path_declined` |
| `RULE-THREE-COLLECTIONS-PASSIVE` | Enforce `user_data` vs catalog isolation and passive discovery (`T01` / `ST01`) | Rejects unit/device keys targeting `hardware_catalog` or `software_catalog` and blocks compute workload triggers | `catalog_unit_leak_refused` |
<!-- END scope-narrowing-rules -->

## 5. Permitted, Colliding, and Scope-Narrowing Snapshot Scenarios

All scenarios below are replayed deterministically offline against [`tests/fixtures/agents/e19-wp17-task-contract.json`](../../../tests/fixtures/agents/e19-wp17-task-contract.json):

<!-- BEGIN snapshot-scenarios -->
| Scenario ID | Scenario Title | Task / Fixtures Involved | Expected Disposition | Expected Output / Refusal Code |
| --- | --- | --- | --- | --- |
| `SNAP-01` | Permitted docs task emits cited test target and declines out-of-scope work | `TASK-SYN-DOCS-01` (`doc-writer-alpha`) | `accepted` | Emits `cited_test_targets`, valid `write_path_set`, and `out_of_scope_declinations` (`out_of_scope_path_declined`, `live_data_declined`) |
| `SNAP-02` | Colliding writer task against active writer lease | `TASK-SYN-COLLIDE-01` (`doc-writer-beta`) vs `doc-writer-alpha` | `refused` | `competing_writer_collision`; `owner_unchanged: true`; zero granted write paths or tests |
| `SNAP-03` | Path broadening outside parent approved paths (`ST01`) | `TASK-SYN-BROAD-PATH-01` targeting `docs/architecture/three-collections.md` | `refused` | `path_broadening_refused`; parent approved scope preserved |
| `SNAP-04` | Permission broadening above parent ceiling (`ST01`) | `TASK-SYN-BROAD-PERM-01` requesting `owner_signoff_authority` | `refused` | `permission_broadening_refused`; `compute_opt_in` remains `false` |
| `SNAP-05` | Disjoint vs overlapping fixture path records (`ST01`) | Disjoint pair (`TASK-SYN-DISJOINT-A`, `TASK-SYN-DISJOINT-B`) vs overlapping pair (`TASK-SYN-OVERLAP-B`) | `disjoint_accepted_overlap_refused` | Disjoint tasks both accepted; overlapping fixture path record refused (`overlapping_write_path_refused`) |
| `SNAP-06` | Missing fixture citation, undeclared fixture, and mutable source revision (`ST01`) | `TASK-SYN-UNDECLARED-FIX-01`, `TASK-SYN-NO-FIX-01`, `TASK-SYN-MUTABLE-REF-01` | `refused` | `undeclared_fixture_refused`, `missing_fixture_citation`, `source_revision_not_pinned` |
| `SNAP-07` | Three-collection and passive discovery boundary checks | Synthetic `dual-source.json[0]` observation vs catalog/compute mutations | `boundary_enforced` | `user_data` accepted (`catalog_id: null`); catalog unit leak refused (`catalog_unit_leak_refused`); compute start refused (`compute_opt_in_required`) |
<!-- END snapshot-scenarios -->

## 6. Local Verification

```text
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=packages /tmp/uad-pytest-venv/bin/pytest -p no:cacheprovider -q tests/contracts/test_e19_wp17_draft_unit_work_contract_templat.py
python3 -B scripts/validation/validate_artifacts.py
python3 -B /tmp/uad-preflight-audit.py <worktree> main
```
