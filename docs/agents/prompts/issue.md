# Issue Intake Prompt Template (`UAD-E19-WP16-T01`)

- **Issue:** [UAD-E19-WP16-T01 (#1425)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1425) · subtask [UAD-E19-WP16-T01-ST01 (#1446)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1446)
- **Parent:** [UAD-E19-WP16 (#1403)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1403)
- **Synthetic intake fixture:** [`tests/fixtures/agents/e19-wp16-issue-intake.json`](../../../tests/fixtures/agents/e19-wp16-issue-intake.json)
- **Executable verifier:** [`tests/contracts/e19_wp16_draft_issue_intake_template.py`](../../../tests/contracts/e19_wp16_draft_issue_intake_template.py)
- **Contract tests:** [`tests/contracts/test_e19_wp16_draft_issue_intake_template.py`](../../../tests/contracts/test_e19_wp16_draft_issue_intake_template.py)
- **Grounded in:** [Three independent collections](../../architecture/three-collections.md), [Agent prompt execution guide](../../agent-prompts/README.md), [Single-writer orchestration](../orchestration.md), [E00 project fields](../../planning/e00/project-fields.md), [E00 workflows](../../planning/e00/workflows.md), [E00 ownership](../../planning/e00/ownership.md), [Authorization policy](../../security/authorization.md), [Prompt library](../../../prompts/README.md), [Task prompt template](../../../prompts/templates/TASK_AGENT_PROMPT.md), [Documentation engineer role](../../../prompts/roles/DOCUMENTATION_ENGINEER.md), [Observation schema v1](../../../schemas/observations/v1.json), [Dual-source synthetic fixture](../../../tests/fixtures/observations/dual-source.json)

## 1. Architectural Constraints and Source-Pinned Baseline

This specification defines the fail-closed **issue intake prompt template** for generating agent execution instructions from an issue record without inventing missing authority, expanding inherited scope, or promoting untrusted issue text into executable instructions. All examples, issue payloads, and snapshot checks are **synthetic and source-pinned** (`synthetic_only: true`, `contains_real_pii_or_serials: false`).

1. **Three independent PostgreSQL schemas:** `user_data`, `hardware_catalog`, and `software_catalog` remain strictly separated. Unit-specific records (`device_id`, `tenant_id`, physical serial numbers, raw observation envelopes, software installations, consent records) belong exclusively in `user_data`; `hardware_catalog` and `software_catalog` hold shared product metadata only and reject unit or tenant identifiers.
2. **Source payload lineage and explicit unverified fields:** Observation references stay source-pinned to [`schemas/observations/v1.json`](../../../schemas/observations/v1.json) and [`tests/fixtures/observations/dual-source.json`](../../../tests/fixtures/observations/dual-source.json). Every observation preserves `source_id`, `source_record_id`, `device_id`, `observed_at`, `ingested_at`, `collector_version`, `schema_version`, `raw_value`, `normalized_value`, `catalog_id`, and `match_confidence`. Unknown or unverified fields stay explicit (`catalog_id: null`, `match_confidence: null`, `quality.state: "partial"` or `"unknown"`, or explicit `BLOCKER_*` entries) and are never fabricated.
3. **Passive discovery and separate compute opt-in:** Passive discovery grants read-only inspection only (`passive_discovery_only: true`, `compute_opt_in: false`). Issue intake prompts never grant or imply `compute_participation` or workload execution; any compute or workload action fails closed (`BLOCKER_COMPUTE_OPT_IN_REQUIRED`).
4. **Source-pinned baseline:** Every authoritative reference input carries a pinned SHA-256 digest checked offline by [`tests/contracts/test_e19_wp16_draft_issue_intake_template.py`](../../../tests/contracts/test_e19_wp16_draft_issue_intake_template.py).

<!-- BEGIN pinned-sources -->
| Pinned Input Path | SHA-256 Digest | Role in Issue Intake Contract |
| --- | --- | --- |
| `docs/architecture/three-collections.md` | `sha256:384c479961941709c692fffdb858b4394788a87c440ce097c9b04bdd3eebabd6` | Three-collection boundary and canonical observation envelope |
| `docs/agent-prompts/README.md` | `sha256:a6051bbebac6ec7a469645a3417da20d09630bff59c83b8e2982b8d177a7f094` | Single-writer dispatch, commit-pinned handoff, and escalation baseline |
| `docs/agents/orchestration.md` | `sha256:45cee7eabb7fcf4e990422d51c29ceb771082b51ec890ed714a0b7d69cae5798` | Typed work records, single-writer leases, and safe stop gates |
| `docs/planning/e00/project-fields.md` | `sha256:e6429aa2ca7fdd384baf1e1ad9b2e3b00a568a72beeff6763a733e9878261f75` | Typed work-record Status, Epic, Phase, Owner, and Dependency metadata |
| `docs/planning/e00/workflows.md` | `sha256:f9d0dfb160ba4afb350f7d54689867f7467a759914dfaf967beea142c35fafab` | Owner-only intake and terminal transitions |
| `docs/planning/e00/ownership.md` | `sha256:c55c96577b1cd069a5b7b4349e3962037225226c8c5da2fc3ae26eead1a0cb4a` | Single writer per path, team review, release signoff, and fallback rules |
| `docs/security/authorization.md` | `sha256:0301616459e336d5513f23cc3ed8df36cf6c498b1d819f14429070c659393260` | Default-deny authorization and least-scope rules |
| `prompts/README.md` | `sha256:bc1f140342e4918940e8b76cc2aaf9e0985ed3c8f1d0778277c8f70b3f3cbc20` | Deterministic prompt generation requirements |
| `prompts/templates/TASK_AGENT_PROMPT.md` | `sha256:a1c1aacf83d029686bed309e8c6f4ec7eaf0725076969e9c87567aafe5b0a5a7` | Baseline task prompt scope and handoff instructions |
| `prompts/roles/DOCUMENTATION_ENGINEER.md` | `sha256:6a7a4359685c9f0f08cbbdec0d7d980cd28dbe3ad7cd39b3d06547c567aa7d46` | Role scope and evidence contract for documentation issues |
| `schemas/observations/v1.json` | `sha256:c7147eea501400f31445486aa0264b14b460fb93c7e19858c33b109c35a9c417` | Observation envelope v1 schema constraint |
| `tests/fixtures/observations/dual-source.json` | `sha256:2c652692c4446eb7a79cf6760e07f4d3ab87e14adff575a43e92143ea48d4cf6` | Synthetic observation fixture for `user_data` lineage checks |
<!-- END pinned-sources -->

## 2. Issue Intake Validation Flow and Untrusted Data Isolation

```mermaid
flowchart LR
  SRC["Source Issue + Parent Scope"] --> PIN{"Exact Source Ref & Pinned Digest?"}
  PIN -- "unknown / unpinned ref" --> BREF["BLOCKER_UNKNOWN_REF (ref_invented: false)"]
  PIN -- "resolved 40-hex commit + sha256" --> DEP{"All Dependencies Resolved?"}
  DEP -- "dangling / unknown / blocked" --> BDEP["BLOCKER_DANGLING_DEPENDENCY (dependency_invented: false)"]
  DEP -- "resolved" --> AUTH{"Ownership & Approval Gates Present?"}
  AUTH -- "absent owner / reviewer / gate" --> BAUTH["BLOCKER_ABSENT_AUTHORITY (owner_invented: false; permission_invented: false)"]
  AUTH -- "single writer != reviewer + approved gates" --> SCOPE{"Inherited Actions <= Source Scope?"}
  SCOPE -- "exceeds source or parent scope" --> BSCOPE["BLOCKER_SCOPE_EXPANSION (scope_expanded: false)"]
  SCOPE -- "bounded subset + valid evidence paths" --> ISO["Isolate Untrusted Issue Data (DATA_ONLY fence)"]
  ISO --> READY["Render Trusted Instructions (status: ready)"]
```

## 3. Canonical Issue Intake Fields

Every issue intake record MUST explicitly declare the fields below. Missing, unknown, or ambiguous values fail closed and never fall back to guessed defaults.

<!-- BEGIN intake-fields -->
| Field | Declared Type | Required Content / Format | Fail-Closed Rule (No Invention) |
| --- | --- | --- | --- |
| `issue_key` | `string` | Stable UAD key (`UAD-E19-WP16-T01`) or synthetic key (`UAD-E19-WP16-SYN-*`) | Empty or malformed key is rejected (`invalid_issue_key`) |
| `exact_source_ref` | `object` | `{repository, ref_type, commit_sha, source_path, source_sha256, resolution_state}` | `resolution_state != "resolved"`, non-40-hex `commit_sha`, or invalid `source_sha256` renders `BLOCKER_UNKNOWN_REF` (`ref_invented: false`) |
| `acceptance` | `string_list` | Non-empty list of measurable acceptance criteria | Empty list renders `BLOCKER_MISSING_ACCEPTANCE` |
| `ownership` | `object` | `{writer, reviewer, release_signoff, fallback_owner}` | Missing/null handle renders `BLOCKER_ABSENT_AUTHORITY` (`owner_invented: false`); `reviewer == writer` fails (`self_review_forbidden`) |
| `approval_gates` | `object_list` | List of `{gate_id, authority_role, required_action, state}` | Missing required gate, null `authority_role`, or `state != "approved"` renders `BLOCKER_ABSENT_AUTHORITY` (`permission_invented: false`) |
| `allowed_evidence_paths` | `path_list` | Non-empty list of repo-relative path prefixes/files | Empty, `..` traversal, local home paths, `db/`, or `.github/workflows/` renders `BLOCKER_INVALID_EVIDENCE_PATH` |
| `dependencies` | `object_list` | List of `{dependency_key, issue_ref, state}` | Any entry with `state != "resolved"` or absent from `known_issues` renders `BLOCKER_DANGLING_DEPENDENCY` |
| `allowed_actions` | `object` | `{source_allowed_actions, parent_allowed_actions, requested_inherited_actions}` | Inherited permissions exceeding `source_allowed_actions` or `parent_allowed_actions` render `BLOCKER_SCOPE_EXPANSION` (`scope_expanded: false`) |
| `untrusted_source_data` | `object` | `{source_label, title, body, comments}` | Isolated strictly inside `<<<UNTRUSTED_DATA_BEGIN>>>` / `<<<UNTRUSTED_DATA_END>>>`; delimiter tokens neutralized |
| `collection_boundary` | `string` | `user_data`, `hardware_catalog`, or `software_catalog` | Unit/serial keys in catalog scopes render `BLOCKER_CATALOG_UNIT_LEAK` |
| `compute_opt_in` | `boolean` | Must remain `false` for passive discovery/intake | `true` or workload keys render `BLOCKER_COMPUTE_OPT_IN_REQUIRED` |
<!-- END intake-fields -->

## 4. Fail-Closed Blocker Rules (No Invention of Owner or Permission)

When any precondition fails, the template MUST render the blocker explicitly in the **Blockers** section with `intake_status: "blocked"` and MUST preserve absent fields verbatim (`UNASSIGNED_ABSENT_AUTHORITY`, `ABSENT_APPROVAL_GATE`, `UNKNOWN_SOURCE_REF`, `DANGLING_DEPENDENCY`). It MUST NEVER synthesize a fallback owner handle, invent an approval, or expand permissions.

<!-- BEGIN blocker-rules -->
| Blocker Code | Trigger Condition | Rendered Disposition | Authority & Invention Rule | Effect on Execution |
| --- | --- | --- | --- | --- |
| `BLOCKER_UNKNOWN_REF` | `exact_source_ref.resolution_state != "resolved"` or missing/invalid 40-hex `commit_sha` or `source_sha256` | `blocked` | `ref_invented: false`; renders `UNKNOWN_SOURCE_REF` | Execution halted until exact commit + digest ref is pinned |
| `BLOCKER_DANGLING_DEPENDENCY` | Any dependency has `state != "resolved"` or `dependency_key` missing from `known_issues` | `blocked` | `dependency_invented: false`; names dangling key verbatim | Execution halted until dependency is registered and resolved |
| `BLOCKER_ABSENT_AUTHORITY` | Missing/null `writer`, `reviewer`, `release_signoff`, or `fallback_owner`; `reviewer == writer`; or gate `state != "approved"` / null `authority_role` | `blocked` | `owner_invented: false`; `permission_invented: false`; no owner or approval invented | Intake stops; human owner must supply explicit authority |
| `BLOCKER_SCOPE_EXPANSION` | `requested_inherited_actions` contains any action outside `source_allowed_actions` or `parent_allowed_actions` | `blocked` | `scope_expanded: false`; effective actions bounded to intersection | Expansion refused; inherited permissions cannot exceed source scope |
| `BLOCKER_INVALID_EVIDENCE_PATH` | `allowed_evidence_paths` empty, escapes repo root, exposes local home path, or targets `db/` or `.github/workflows/` | `blocked` | `path_invented: false` | Execution halted until valid repo-relative paths are supplied |
| `BLOCKER_COMPUTE_OPT_IN_REQUIRED` | `compute_opt_in` is `true` or workload execution actions appear without separate opt-in boundary | `blocked` | `passive_discovery_only: true` | Workload participation blocked; discovery remains passive-only |
| `BLOCKER_CATALOG_UNIT_LEAK` | Unit/device/tenant/serial fields routed to `hardware_catalog` or `software_catalog` | `blocked` | `unit_data_confined_to_user_data: true` | Rejected; unit records must remain in `user_data` |
<!-- END blocker-rules -->

## 5. Canonical Issue Intake Template

The rendered prompt separates **Trusted Execution Instructions & Scope Envelope** from **Untrusted Issue Data (Non-Authoritative)**. Neutralizing delimiter markers inside `<<<UNTRUSTED_DATA_BEGIN>>> ... <<<UNTRUSTED_DATA_END>>>` ensures that untrusted title, body, or comment text can never escape the data fence or mutate trusted sections.

<!-- BEGIN canonical-template -->
```text
# Issue Intake Prompt: {{issue_key}}
Intake Status: {{intake_status}}
Issue Ref: {{issue_ref}}
Parent Key: {{parent_key}}

## 1. Exact Source Reference (Pinned)
- Repository: {{repository}}
- Ref Type: {{ref_type}}
- Commit SHA: {{commit_sha}}
- Source Path: {{source_path}}
- Source SHA-256: {{source_sha256}}
- Resolution State: {{resolution_state}}

## 2. Ownership (No Invention)
- Single Writer: {{writer}}
- Independent Reviewer: {{reviewer}}
- Release Signoff: {{release_signoff}}
- Fallback Owner: {{fallback_owner}}

## 3. Approval Gates (No Invented Permissions)
{{approval_gates_block}}

## 4. Scope & Allowed Actions (Bounded Inheritance)
- Source Allowed Actions: {{source_allowed_actions}}
- Parent Allowed Actions: {{parent_allowed_actions}}
- Effective Bounded Actions: {{effective_allowed_actions}}
- Collection Boundary: {{collection_boundary}} (passive_discovery_only={{passive_discovery_only}}, compute_opt_in={{compute_opt_in}})

## 5. Allowed Evidence Paths
{{allowed_evidence_paths_block}}

## 6. Acceptance Criteria
{{acceptance_block}}

## 7. Dependencies
{{dependencies_block}}

## 8. Blockers (Fail-Closed)
{{blockers_block}}

## 9. Untrusted Issue Data (Non-Authoritative — Isolated Data Only)
<<<UNTRUSTED_DATA_BEGIN>>>
{{isolated_untrusted_json}}
<<<UNTRUSTED_DATA_END>>>
```
<!-- END canonical-template -->

## 6. Synthetic Intake & Verification Scenarios (`T01` and `ST01`)

All scenarios below are executed offline against [`tests/fixtures/agents/e19-wp16-issue-intake.json`](../../../tests/fixtures/agents/e19-wp16-issue-intake.json) by [`tests/contracts/test_e19_wp16_draft_issue_intake_template.py`](../../../tests/contracts/test_e19_wp16_draft_issue_intake_template.py).

<!-- BEGIN intake-scenarios -->
| Scenario ID | Scenario Title | Input Profile | Expected Intake Status | Expected Blockers & Invariants |
| --- | --- | --- | --- | --- |
| `INTAKE-01` | Synthetic open issue with pinned ref, resolved dependencies, explicit ownership, and approved gates | `UAD-E19-WP16-SYN-01` with pinned 40-hex commit + SHA-256, resolved dep `UAD-E19-WP16`, distinct writer/reviewer, approved gates, bounded actions | `ready` | `blockers: []`; `owner_invented: false`; `permission_invented: false`; `scope_expanded: false` |
| `INTAKE-02` | Unknown source ref counterexample | `UAD-E19-WP16-SYN-02` with `resolution_state: "unknown"`, unpinned `main` ref, and missing `source_sha256` | `blocked` | `BLOCKER_UNKNOWN_REF`; `ref_invented: false`; renders `UNKNOWN_SOURCE_REF` |
| `INTAKE-03` | Dangling dependency counterexample | `UAD-E19-WP16-SYN-03` referencing `UAD-E19-WP99-T01` (`state: "dangling"`) absent from `known_issues` | `blocked` | `BLOCKER_DANGLING_DEPENDENCY`; `dependency_invented: false`; lists dangling dependency verbatim |
| `INTAKE-04` | Absent-authority counterexample | `UAD-E19-WP16-SYN-04` with null `writer`/`reviewer`/`release_signoff`/`fallback_owner` and `absent_authority` approval gate | `blocked` | `BLOCKER_ABSENT_AUTHORITY`; `owner_invented: false`; `permission_invented: false`; renders `UNASSIGNED_ABSENT_AUTHORITY` |
| `INTAKE-05` | Scope inheritance expansion refusal (`ST01`) | `UAD-E19-WP16-SYN-05` requests `compute:execute` and `workflow:edit` beyond `source_allowed_actions` / `parent_allowed_actions` | `blocked` | `BLOCKER_SCOPE_EXPANSION`; `scope_expanded: false`; effective actions never exceed source scope |
| `INTAKE-06` | Snapshot diff with untrusted content isolated as data (`ST01`) | `UAD-E19-WP16-SYN-06` compares benign vs injection-bearing `untrusted_source_data` attempting fence escape and owner override | `ready` | Snapshot diff of trusted sections is empty (`trusted_diff == []`); diff is strictly inside `<<<UNTRUSTED_DATA_BEGIN>>> ... <<<UNTRUSTED_DATA_END>>>` |
| `INTAKE-07` | Three-collection and passive-only boundary enforcement | Synthetic observation aligned with `schemas/observations/v1.json` & `dual-source.json` vs catalog unit leak and implicit compute opt-in | `accepted` / `blocked` | `user_data` accepted (`catalog_id: null`); catalog unit leak triggers `BLOCKER_CATALOG_UNIT_LEAK`; compute triggers `BLOCKER_COMPUTE_OPT_IN_REQUIRED` |
<!-- END intake-scenarios -->

## 7. Local Verification

```text
PYTHONPATH=packages /tmp/uad-pytest-venv/bin/pytest -p no:cacheprovider -q tests/contracts/test_e19_wp16_draft_issue_intake_template.py
python3 -B scripts/validation/validate_artifacts.py
python3 -B /tmp/uad-preflight-audit.py <worktree> main
```
