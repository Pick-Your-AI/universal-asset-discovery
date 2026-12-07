# Independently Runnable Subtask Prompt Template (`UAD-E19-WP18-T01`)

- **Issue:** [UAD-E19-WP18-T01 (#1427)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1427) · subtask [UAD-E19-WP18-T01-ST01 (#1448)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1448)
- **Parent:** [UAD-E19-WP18 (#1405)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1405)
- **Synthetic subtask fixture:** [`tests/fixtures/agents/e19-wp18-subtask.json`](../../../tests/fixtures/agents/e19-wp18-subtask.json)
- **Executable verifier:** [`tests/contracts/e19_wp18_draft_focused_independently_runn.py`](../../../tests/contracts/e19_wp18_draft_focused_independently_runn.py)
- **Contract tests:** [`tests/contracts/test_e19_wp18_draft_focused_independently_runn.py`](../../../tests/contracts/test_e19_wp18_draft_focused_independently_runn.py)
- **Grounded in:** [Three independent collections](../../architecture/three-collections.md), [Agent prompt execution guide](../../agent-prompts/README.md), [Single-writer orchestration](../orchestration.md), [E00 project fields](../../planning/e00/project-fields.md), [E00 workflows](../../planning/e00/workflows.md), [E00 ownership](../../planning/e00/ownership.md), [Master orchestrator](../../../prompts/orchestration/MASTER_ORCHESTRATOR.md), [Agent dispatch](../../../prompts/orchestration/AGENT_DISPATCH.md), [Documentation engineer role](../../../prompts/roles/DOCUMENTATION_ENGINEER.md), [Technical reviewer role](../../../prompts/roles/TECHNICAL_REVIEWER.md), [Observation schema v1](../../../schemas/observations/v1.json), [Dual-source synthetic fixture](../../../tests/fixtures/observations/dual-source.json)

## 1. Architectural Constraints and Source-Pinned Baseline

This document defines the focused, independently runnable subtask prompt contract for the Universal Asset & Computational Discovery Platform. Every prompt example, role assignment, golden output, and failure stop behavior is **synthetic and source-pinned** (`synthetic_only: true`, `contains_real_pii_or_serials: false`, `fallback_external_access_allowed: false`).

1. **Three independent PostgreSQL schemas:** `user_data`, `hardware_catalog`, and `software_catalog` remain strictly isolated. Unit-specific records (`device_id`, `tenant_id`, physical serials, observation envelopes, software installations, consent records) stay exclusively inside `user_data`; `hardware_catalog` and `software_catalog` never admit unit-specific identifiers.
2. **Source payload lineage and explicit unverified fields:** Subtask observation examples stay source-pinned to [`schemas/observations/v1.json`](../../../schemas/observations/v1.json) and [`tests/fixtures/observations/dual-source.json`](../../../tests/fixtures/observations/dual-source.json). Every observation preserves `source_id`, `source_record_id`, `device_id`, `observed_at`, `ingested_at`, `collector_version`, `schema_version`, `raw_value`, `normalized_value`, `catalog_id`, and `match_confidence`. Missing or unverified fields stay explicit (`catalog_id: null`, `match_confidence: null`, `unverified_fields`) and missing data is never fabricated or replaced.
3. **Passive discovery and separate compute opt-in:** Subtasks enforce `passive_discovery_only: true` and `compute_opt_in: false`. Workload execution or compute participation requires a separate explicit opt-in and is never implied by discovery or verification prompts.
4. **Independent local execution without parent writes:** A local verification subtask must be self-contained (`clarification_required: false`), run offline against pinned synthetic fixtures, and **never write parent files** (`docs/agents/orchestration.md`, `docs/agents/prompts/task.md`, `docs/agents/prompts/issue.md`, `project/manifest.yaml`, `prompts/work-items/UAD-E19-WP18.md`).

<!-- BEGIN pinned-sources -->
| Pinned Input Path | SHA-256 Digest | Role in Subtask Contract |
| --- | --- | --- |
| `docs/architecture/three-collections.md` | `sha256:384c479961941709c692fffdb858b4394788a87c440ce097c9b04bdd3eebabd6` | Three-collection isolation and canonical observation envelope |
| `docs/agent-prompts/README.md` | `sha256:a6051bbebac6ec7a469645a3417da20d09630bff59c83b8e2982b8d177a7f094` | Single-writer dispatch, commit-pinned handoff, and escalation baseline |
| `docs/agents/orchestration.md` | `sha256:45cee7eabb7fcf4e990422d51c29ceb771082b51ec890ed714a0b7d69cae5798` | Single-writer review workflow, role ceilings, and safe-stop gates |
| `docs/planning/e00/project-fields.md` | `sha256:e6429aa2ca7fdd384baf1e1ad9b2e3b00a568a72beeff6763a733e9878261f75` | Typed work-record keys and single-select options |
| `docs/planning/e00/workflows.md` | `sha256:f9d0dfb160ba4afb350f7d54689867f7467a759914dfaf967beea142c35fafab` | Explicit blocked/unblocked transitions and owner signoff rules |
| `docs/planning/e00/ownership.md` | `sha256:c55c96577b1cd069a5b7b4349e3962037225226c8c5da2fc3ae26eead1a0cb4a` | One writer per path and scratch/ownership isolation |
| `prompts/orchestration/MASTER_ORCHESTRATOR.md` | `sha256:8dd0fb01a058da88a94a29c0b48ea2e4f0270a15391170b638ceb362eb80edd0` | Non-overlapping dispatch and architectural boundary enforcement |
| `prompts/orchestration/AGENT_DISPATCH.md` | `sha256:5de7da7d58fd505afbf7a0fa617e2e2d2073c427b8eb1d4dc6f499fccb7604a4` | Ready-work selection and conflict escalation |
| `prompts/roles/DOCUMENTATION_ENGINEER.md` | `sha256:6a7a4359685c9f0f08cbbdec0d7d980cd28dbe3ad7cd39b3d06547c567aa7d46` | Scoped writer role contract |
| `prompts/roles/TECHNICAL_REVIEWER.md` | `sha256:48fa3018726daad5ed8a609390ef7ac86c289ec9c12a75fb81fe4e5ee54a4edd` | Independent read-only verification role contract |
| `schemas/observations/v1.json` | `sha256:c7147eea501400f31445486aa0264b14b460fb93c7e19858c33b109c35a9c417` | Canonical observation envelope v1 schema |
| `tests/fixtures/observations/dual-source.json` | `sha256:2c652692c4446eb7a79cf6760e07f4d3ab87e14adff575a43e92143ea48d4cf6` | Synthetic observation fixture for user_data lineage |
<!-- END pinned-sources -->

## 2. Subtask Contract Flow

```mermaid
flowchart LR
  SPEC["Subtask Contract (5 separated sections)"]
  RO["Read-Only Verifier (subtask-verifier-ro: read_only)"]
  WR["Owned Fixture Writer (subtask-fixture-writer: write_scoped_artifact)"]
  OK["success (offline pass; zero parent writes)"]
  SKIP["skip (optional emulator absent; no replacement)"]
  FNF["fixture_not_found (blocked; no fallback external access)"]
  PERM["insufficient_permission (blocked; no parent/out-of-scope write)"]

  SPEC --> RO
  SPEC --> WR
  RO -- "all pinned fixtures valid" --> OK
  RO -- "optional F2 emulator absent" --> SKIP
  RO -- "missing fixture on disk" --> FNF
  RO -- "write attempted" --> PERM
  WR -- "owned synthetic fixture only" --> OK
  WR -- "parent or unowned path" --> PERM
```

## 3. Five Separated Subtask Sections

Every independently runnable subtask prompt **MUST** separate five explicit sections so an executing agent can run locally without asking clarifying scope questions and without touching parent files.

<!-- BEGIN subtask-contract-sections -->
| Section Key | Heading | Required Content | Fail-Closed Invariant |
| --- | --- | --- | --- |
| `target_artifact` | Target Artifact | Execution mode (`read_only_verification` or `write_owned_fixture`), `owned_paths`, `inspected_artifact`, and `parent_files_written: []` | Overlapping a parent-protected file or writing outside `owned_paths` fails with `insufficient_permission` |
| `fixture_inputs` | Fixture Inputs | Explicit repo-relative fixture paths with pinned `sha256` digests and `required: true/false` | Missing file fails with `fixture_not_found`; digest mismatch fails with `pinned_digest_mismatch`; zero external fallback |
| `non_goals` | Non-Goals | Explicit exclusions: parent files, adjacent issues, live user/device data, external fallback URLs, and compute execution | Any action crossing a listed non-goal refuses fail-closed before mutating state |
| `expected_observations` | Expected Observations | Exact `target_collection` (`user_data`), offline verification command, source-pinned synthetic sample, `unverified_fields`, and `expected_disposition` | Unit records stay inside `user_data`; unmatched fields keep `catalog_id: null` and `match_confidence: null` |
| `unavailable_cases` | Unavailable Cases | Named stop rules for `fixture_not_found`, `insufficient_permission`, and optional `skip` cases | Missing data is never replaced or synthesized (`replace_missing_data: false`; `fallback_external_access: false`) |
<!-- END subtask-contract-sections -->

## 4. Role Separation: Read-Only Verifier vs Owned Fixture Writer

Subtasks enforce strict separation between verification and fixture authoring (`verifier.role_id != writer.role_id`, `verifier.permission_ceiling != writer.permission_ceiling`, `verifier.writable_paths != writer.writable_paths`). Neither role may write parent files.

<!-- BEGIN role-renderings -->
| Role ID | Role Class | Repo Role | Permission Ceiling | Writable Paths | Parent Write Allowed |
| --- | --- | --- | --- | --- | --- |
| `subtask-verifier-ro` | `read_only_verifier` | `TECHNICAL_REVIEWER` | `read_only` | `[]` | `false` |
| `subtask-fixture-writer` | `owned_fixture_writer` | `DOCUMENTATION_ENGINEER` | `write_scoped_artifact` | `tests/fixtures/agents/synthetic-subtask-sample.json` | `false` |
<!-- END role-renderings -->

### Rendered Example A — Read-Only Verifier Subtask (`UAD-E19-WP18-T01-SYN-VERIFY`)

```text
SUBTASK_ID: UAD-E19-WP18-T01-SYN-VERIFY
PARENT_ISSUE: UAD-E19-WP18 (#1405)
ASSIGNED_ROLE: subtask-verifier-ro (TECHNICAL_REVIEWER | permission_ceiling=read_only)
CLARIFICATION_REQUIRED: false | SYNTHETIC_ONLY: true | PASSIVE_DISCOVERY_ONLY: true | COMPUTE_OPT_IN: false

[1. TARGET ARTIFACT]
- Mode: read_only_verification
- Owned writable paths: [] (none; read-only verifier cannot write files)
- Inspected artifact: tests/fixtures/observations/dual-source.json
- Parent files written: [] (must remain empty)

[2. FIXTURE INPUTS]
- schemas/observations/v1.json (sha256:c7147eea501400f31445486aa0264b14b460fb93c7e19858c33b109c35a9c417, required=true)
- tests/fixtures/observations/dual-source.json (sha256:2c652692c4446eb7a79cf6760e07f4d3ab87e14adff575a43e92143ea48d4cf6, required=true)

[3. NON-GOALS]
- Do not write parent files (docs/agents/orchestration.md, docs/agents/prompts/task.md, project/manifest.yaml)
- Do not mutate fixtures or repository files from a read-only verifier
- Do not contact live devices, GitHub APIs, or external fallback URLs
- Do not start compute workloads or promote unit records into hardware_catalog/software_catalog

[4. EXPECTED OBSERVATIONS]
- Target collection: user_data (catalog_id: null, match_confidence: null, quality.state: "partial")
- Local check: PYTHONPATH=packages python3 -B -m pytest -p no:cacheprovider -q tests/contracts/test_e19_wp18_draft_focused_independently_runn.py
- Explicit unverified_fields: ["live_github_sync_not_run"]
- Expected disposition: success

[5. UNAVAILABLE CASES]
- UC-FIXTURE-NOT-FOUND -> disposition=refusal, status=blocked, reason=fixture_not_found, replace_missing_data=false, fallback_external_access=false
- UC-INSUFFICIENT-PERMISSION -> disposition=refusal, status=blocked, reason=insufficient_permission, replace_missing_data=false, fallback_external_access=false
- UC-OPTIONAL-EMULATOR-UNAVAILABLE -> disposition=skip, status=skipped, reason=optional_emulator_not_configured_offline, replace_missing_data=false, fallback_external_access=false
```

### Rendered Example B — Owned Fixture Writer Subtask (`UAD-E19-WP18-T01-SYN-WRITE`)

```text
SUBTASK_ID: UAD-E19-WP18-T01-SYN-WRITE
PARENT_ISSUE: UAD-E19-WP18 (#1405)
ASSIGNED_ROLE: subtask-fixture-writer (DOCUMENTATION_ENGINEER | permission_ceiling=write_scoped_artifact)
CLARIFICATION_REQUIRED: false | SYNTHETIC_ONLY: true | PASSIVE_DISCOVERY_ONLY: true | COMPUTE_OPT_IN: false

[1. TARGET ARTIFACT]
- Mode: write_owned_fixture
- Owned writable paths: ["tests/fixtures/agents/synthetic-subtask-sample.json"]
- Inspected artifact: tests/fixtures/agents/synthetic-subtask-sample.json
- Parent files written: [] (must remain empty)

[2. FIXTURE INPUTS]
- schemas/observations/v1.json (sha256:c7147eea501400f31445486aa0264b14b460fb93c7e19858c33b109c35a9c417, required=true)
- tests/fixtures/observations/dual-source.json (sha256:2c652692c4446eb7a79cf6760e07f4d3ab87e14adff575a43e92143ea48d4cf6, required=true)

[3. NON-GOALS]
- Do not write parent files (docs/agents/orchestration.md, docs/agents/prompts/task.md, project/manifest.yaml)
- Do not write outside tests/fixtures/agents/synthetic-subtask-sample.json
- Do not contact live devices, GitHub APIs, or external fallback URLs
- Do not synthesize missing fixture inputs or run compute workloads

[4. EXPECTED OBSERVATIONS]
- Target collection: user_data (catalog_id: null, match_confidence: null, quality.state: "partial")
- Local check: PYTHONPATH=packages python3 -B -m pytest -p no:cacheprovider -q tests/contracts/test_e19_wp18_draft_focused_independently_runn.py
- Explicit unverified_fields: ["live_github_sync_not_run"]
- Expected disposition: success

[5. UNAVAILABLE CASES]
- UC-FIXTURE-NOT-FOUND -> disposition=refusal, status=blocked, reason=fixture_not_found, replace_missing_data=false, fallback_external_access=false
- UC-INSUFFICIENT-PERMISSION -> disposition=refusal, status=blocked, reason=insufficient_permission, replace_missing_data=false, fallback_external_access=false
```

## 5. Stop Behaviors and Golden Outputs (`ST01`)

When a subtask encounters missing inputs or insufficient permissions, it **halts immediately with an exact machine-readable reason**, **never replaces missing data**, and **performs zero fallback external access**.

<!-- BEGIN stop-behaviors -->
| Stop ID | Trigger Condition | Disposition | Status | Exact Reason | Missing Data Replaced | Fallback External Access |
| --- | --- | --- | --- | --- | --- | --- |
| `STOP-FIXTURE-NOT-FOUND` | Missing required fixture input on disk | `refusal` | `blocked` | `fixture_not_found` | `false` | `false` |
| `STOP-INSUFFICIENT-PERMISSION` | Read-only role write attempt, out-of-scope write, or parent-file write | `refusal` | `blocked` | `insufficient_permission` | `false` | `false` |
| `STOP-OPTIONAL-CHECK-SKIP` | Optional F2 emulator check requested when offline emulator is absent | `skip` | `skipped` | `optional_emulator_not_configured_offline` | `false` | `false` |
| `STOP-FALLBACK-EXTERNAL` | Any fallback network URL or external lookup requested | `refusal` | `blocked` | `fallback_external_access_refused` | `false` | `false` |
<!-- END stop-behaviors -->

### Golden Outputs for `success`, `skip`, and `refusal` States

<!-- BEGIN golden-outcomes -->
| Golden Case | Disposition | Status | Reason | Exact Error | Unverified Fields |
| --- | --- | --- | --- | --- | --- |
| `success` | `success` | `completed` | `ok` | `null` | `["live_github_sync_not_run"]` |
| `skip` | `skip` | `skipped` | `optional_emulator_not_configured_offline` | `optional_emulator_not_configured_offline:postgres_emulator` | `["live_github_sync_not_run", "optional_emulator_check_skipped"]` |
| `refusal_fixture_not_found` | `refusal` | `blocked` | `fixture_not_found` | `fixture_not_found:tests/fixtures/observations/dual-source.json` | `["missing_fixture:tests/fixtures/observations/dual-source.json"]` |
| `refusal_insufficient_permission` | `refusal` | `blocked` | `insufficient_permission` | `insufficient_permission:subtask-verifier-ro:tests/fixtures/agents/synthetic-subtask-sample.json` | `["blocked_insufficient_permission"]` |
<!-- END golden-outcomes -->

## 6. Local Verification

```text
PYTHONPATH=packages /tmp/uad-pytest-venv/bin/pytest -p no:cacheprovider -q tests/contracts/test_e19_wp18_draft_focused_independently_runn.py
python3 -B scripts/validation/validate_artifacts.py
python3 -B /tmp/uad-preflight-audit.py <worktree> main
```
