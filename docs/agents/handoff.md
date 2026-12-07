# Custody and Evidence Receipt for Agent Handoff (`UAD-E19-WP21-T01`)

- **Issue:** [UAD-E19-WP21-T01 (#1467)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1467) · subtask [UAD-E19-WP21-T01-ST01 (#1484)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1484)
- **Parent:** [UAD-E19-WP21 (#1450)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1450)
- **Synthetic handoff fixture:** [`tests/fixtures/agents/e19-wp21-handoff.json`](../../tests/fixtures/agents/e19-wp21-handoff.json)
- **Executable verifier:** [`tests/contracts/e19_wp21_define_custody_evidence_receipt.py`](../../tests/contracts/e19_wp21_define_custody_evidence_receipt.py)
- **Contract tests:** [`tests/contracts/test_e19_wp21_define_custody_evidence_receipt.py`](../../tests/contracts/test_e19_wp21_define_custody_evidence_receipt.py)
- **Grounded in:** [Three independent collections](../architecture/three-collections.md), [Agent prompt execution guide](../agent-prompts/README.md), [Single-writer orchestration workflow](orchestration.md), [E00 project fields](../planning/e00/project-fields.md), [E00 workflows](../planning/e00/workflows.md), [E00 ownership](../planning/e00/ownership.md), [Master orchestrator](../../prompts/orchestration/MASTER_ORCHESTRATOR.md), [Agent dispatch](../../prompts/orchestration/AGENT_DISPATCH.md), [Documentation engineer role](../../prompts/roles/DOCUMENTATION_ENGINEER.md), [Technical reviewer role](../../prompts/roles/TECHNICAL_REVIEWER.md), [Observation schema v1](../../schemas/observations/v1.json), [Dual-source synthetic fixture](../../tests/fixtures/observations/dual-source.json)

## 1. Architectural Constraints and Source-Pinned Baseline

This document defines the custody and evidence receipt contract for transferring item ownership between a synthetic sender (outgoing writer) and receiver (incoming owner / verifier) across the Universal Asset & Computational Discovery Platform. All receipt examples, git revisions, artifact digests, test logs, and tabletop handoffs are **synthetic and source-pinned** (`synthetic_only: true`, `contains_real_pii_or_serials: false`).

1. **Three independent PostgreSQL schemas:** `user_data`, `hardware_catalog`, and `software_catalog` remain logically isolated. Any unit-specific record (`device_id`, `tenant_id`, enrollment identifiers, raw observation envelopes, physical serials) belongs strictly inside `user_data`; `hardware_catalog` and `software_catalog` never receive unit-specific keys.
2. **Source payload lineage and explicit unverified fields:** Observation references remain source-pinned to [`schemas/observations/v1.json`](../../schemas/observations/v1.json) and [`tests/fixtures/observations/dual-source.json`](../../tests/fixtures/observations/dual-source.json). Receipts preserve `exact_tests`, explicit `skips`, `unresolved_gates`, `unverified_fields`, and explicit `result_origin` labels (`synthetic` vs `native`) so synthetic runs are never promoted as native verification.
3. **Passive discovery and separate compute opt-in:** Passive discovery grants authorize read-only inspection only (`passive_discovery_only: true`, `compute_opt_in: false`). Agent handoff receipts never imply or trigger compute participation (`compute_participation`) or workload execution.
4. **Source-pinned baseline:** Every authoritative reference input carries a pinned SHA-256 digest checked offline by [`tests/contracts/test_e19_wp21_define_custody_evidence_receipt.py`](../../tests/contracts/test_e19_wp21_define_custody_evidence_receipt.py).

<!-- BEGIN pinned-sources -->
| Pinned Input Path | SHA-256 Digest | Role in Custody Receipt Contract |
| --- | --- | --- |
| `docs/architecture/three-collections.md` | `sha256:384c479961941709c692fffdb858b4394788a87c440ce097c9b04bdd3eebabd6` | Three-collection boundary and canonical observation envelope |
| `docs/agent-prompts/README.md` | `sha256:a6051bbebac6ec7a469645a3417da20d09630bff59c83b8e2982b8d177a7f094` | Single-writer dispatch, commit-pinned handoff, and escalation baseline |
| `docs/agents/orchestration.md` | `sha256:45cee7eabb7fcf4e990422d51c29ceb771082b51ec890ed714a0b7d69cae5798` | Single-writer review workflow, role ceilings, and safe-stop gates |
| `docs/planning/e00/project-fields.md` | `sha256:e6429aa2ca7fdd384baf1e1ad9b2e3b00a568a72beeff6763a733e9878261f75` | Typed work-record Status, Epic, Phase, Owner, and Dependency fields |
| `docs/planning/e00/workflows.md` | `sha256:f9d0dfb160ba4afb350f7d54689867f7467a759914dfaf967beea142c35fafab` | Transition matrix and owner-only terminal promotion rules |
| `docs/planning/e00/ownership.md` | `sha256:c55c96577b1cd069a5b7b4349e3962037225226c8c5da2fc3ae26eead1a0cb4a` | Single writer per path, competing-writer refusal, and explicit handoff transfer |
| `prompts/orchestration/MASTER_ORCHESTRATOR.md` | `sha256:8dd0fb01a058da88a94a29c0b48ea2e4f0270a15391170b638ceb362eb80edd0` | Central integrator coordination and non-overlapping assignment |
| `prompts/orchestration/AGENT_DISPATCH.md` | `sha256:5de7da7d58fd505afbf7a0fa617e2e2d2073c427b8eb1d4dc6f499fccb7604a4` | Verified owner, branch, exact commit, and evidence handoff |
| `prompts/roles/DOCUMENTATION_ENGINEER.md` | `sha256:6a7a4359685c9f0f08cbbdec0d7d980cd28dbe3ad7cd39b3d06547c567aa7d46` | Scoped writer contract for documentation deliverables |
| `prompts/roles/TECHNICAL_REVIEWER.md` | `sha256:48fa3018726daad5ed8a609390ef7ac86c289ec9c12a75fb81fe4e5ee54a4edd` | Independent read-only verification and commit-bound evidence |
| `schemas/observations/v1.json` | `sha256:c7147eea501400f31445486aa0264b14b460fb93c7e19858c33b109c35a9c417` | Observation envelope v1 schema constraint |
| `tests/fixtures/observations/dual-source.json` | `sha256:2c652692c4446eb7a79cf6760e07f4d3ab87e14adff575a43e92143ea48d4cf6` | Synthetic observation fixture for `user_data` lineage checks |
<!-- END pinned-sources -->

## 2. Custody and Evidence Receipt Lifecycle

A handoff never changes `writer` assignment until the receiver validates the receipt manifest, reconciles exact revision (`branch`, `ref`, `tree_sha`, `commit_sha`) and exact SHA-256 digests (`manifest_sha256`, `artifact_digests`), confirms zero double-writer conflicts, confirms no unsupported status promotion, and verifies explicit acknowledgment from `next_owner`.

```mermaid
flowchart LR
  SENDER["Synthetic Sender (Single Active Writer)"]
  MANIFEST["Custody Receipt Manifest (item, writer, branch/ref/tree, paths, exact tests/skips, unresolved gates, next_owner_acknowledgment)"]
  PARSE{"Validate Receipt Manifest Before Transfer"}
  RECONCILE{"Reconcile Exact Revision & SHA-256 Digest"}
  GATECHK{"Gates, Double-Writer & Promotion Check"}
  MISMATCH["UNRESOLVED (digest_mismatch / revision_mismatch; existing writer preserved)"]
  BLOCKED["BLOCKED (unresolved_gates or missing acknowledgment; existing writer preserved)"]
  REFUSED["REFUSED (double_writer_refused / unsupported_status_promotion; writer unchanged)"]
  COMPLETED["COMPLETED (exact match + explicit next_owner acknowledgment -> writer transferred)"]

  SENDER --> MANIFEST
  MANIFEST --> PARSE
  PARSE -- "schema / origin / hygiene error" --> REFUSED
  PARSE -- "manifest valid" --> RECONCILE
  RECONCILE -- "commit/tree/hash mismatch" --> MISMATCH
  RECONCILE -- "exact revision & hash match" --> GATECHK
  GATECHK -- "double writer or status promotion without evidence" --> REFUSED
  GATECHK -- "unresolved_gates non-empty or unacknowledged" --> BLOCKED
  GATECHK -- "all gates clear + explicit next owner acknowledgment" --> COMPLETED
```

## 3. Custody Receipt Manifest Fields

Every custody and evidence receipt is a typed manifest validated fail-closed before any writer reassignment occurs. Fields omitted, mistyped, or carrying unverified promotions fail validation immediately.

<!-- BEGIN receipt-fields -->
| Field | Declared Type | Allowed Values / Format | Fail-Closed Validation Rule |
| --- | --- | --- | --- |
| `receipt_id` | `string` | Unique synthetic ID (`RCPT-E19-WP21-SYN-*`) | Required non-empty unique identifier |
| `item` | `string` | Stable UAD work key (`UAD-E19-WP21-SYN-*`) | Required non-empty work-item key |
| `issue_ref` | `string` | Canonical issue ref (`#1467`, `#99101` synthetic) | Must match `^#\d+$`; never inferred |
| `writer` | `single_handle` | Single outgoing writer handle (`writer-alpha-docs`) | List or multi-writer handle is refused (`double_writer_refused`) |
| `next_owner` | `single_handle` | Single incoming owner handle (`writer-next-owner`) | Required non-empty single handle; cannot equal empty or list |
| `branch` | `string` | Non-empty branch name (`synthetic/e19-wp21-handoff-01`) | Required; must match receiver expectation on reconciliation |
| `ref` | `string` | Full git ref (`refs/heads/synthetic/e19-wp21-handoff-01`) | Must start with `refs/`; must match `branch` and receiver expectation |
| `tree_sha` | `string` | 40-hex lowercase git tree SHA | Must match `^[0-9a-f]{40}$`; mismatch marks handoff `unresolved` |
| `commit_sha` | `string` | 40-hex lowercase git commit SHA | Must match `^[0-9a-f]{40}$`; mismatch marks handoff `unresolved` |
| `paths` | `path_list` | Non-empty list of repo-relative paths | No local home paths (`/Users/...`, `/home/...`); no empty strings |
| `artifact_digests` | `object` | Map of `path -> sha256:<64-hex>` | Keys must exactly equal `paths`; every digest must match `^sha256:[0-9a-f]{64}$` |
| `exact_tests` | `object_list` | List of `{command, scope, result_origin, passed, failed, skipped}` | Non-empty; `result_origin` must be `synthetic` or `native` (labeled explicitly) |
| `skips` | `object_list` | List of `{check_id, reason, result_origin}` | Every skipped test count must be accounted for; skips never promote to `passed` |
| `unresolved_gates` | `object_list` | List of `{gate_id, reason, blocking, unblock_criteria}` | Must be `[]` for `completed`; non-empty forces `blocked` and forbids `status::done` |
| `unverified_fields` | `string_list` | Explicit list of checks not executed locally | Required list (may be `[]` only when all scopes verified); omitting fails closed |
| `status` | `single_select` | `status::todo`, `status::ready`, `status::in_progress`, `status::blocked`, `status::done` | `status::done` forbidden when `unresolved_gates` non-empty or tests fail/unverified |
| `architecture_boundary` | `object` | `{target_collection, passive_discovery_only, compute_opt_in, synthetic_only, contains_real_pii_or_serials}` | Must satisfy three-collection isolation and `compute_opt_in == false` |
| `manifest_sha256` | `string` | `sha256:<64-hex>` over the 17 sealed manifest fields | Recomputed canonical digest must equal `manifest_sha256` (`digest_mismatch` otherwise) |
| `next_owner_acknowledgment` | `object` | `{acknowledged_by, acknowledged, acknowledged_revision, acknowledged_manifest_sha256, timestamp_utc}` | Transfer requires `acknowledged == true`, `acknowledged_by == next_owner`, matching revision & digest |
| `handoff_disposition` | `enum` | `completed`, `blocked`, `unresolved` | Must align with reconciliation outcome; never promoted without evidence |
<!-- END receipt-fields -->

### Manifest Sealing & Native vs. Synthetic Labeling

1. **Canonical digest sealing:** `manifest_sha256` is the SHA-256 digest of the canonical sorted-key JSON encoding (`separators=(",", ":")`) of the 17 sealed manifest fields (`receipt_id` through `architecture_boundary`). `next_owner_acknowledgment` binds explicitly to both `commit_sha` (`acknowledged_revision`) and `manifest_sha256` (`acknowledged_manifest_sha256`) after sealing.
2. **Native and synthetic labels kept separate:** Every entry in `exact_tests` and `skips` MUST carry `result_origin` (`"synthetic"` or `"native"`). Claiming `result_origin: "native"` when the receipt's `architecture_boundary.synthetic_only` is `true` and no native execution is verified—or claiming `status::done` when native host checks were skipped—is rejected as `unsupported_status_promotion`.

## 4. Fail-Closed Reconciliation Gates

All custody handoff gates run deterministically before any writer assignment mutation is permitted.

<!-- BEGIN handoff-gates -->
| Gate ID | Trigger Condition | Handoff Disposition | Writer Assignment Effect | Required Safeguard |
| --- | --- | --- | --- | --- |
| `GATE-MANIFEST-PRECHECK` | Receipt missing required field, invalid format, or secret/home path leak | `refused` (`manifest_invalid`) | Existing `writer` preserved (`writer_changed: false`) | Validate receipt manifest before any writer transfer |
| `GATE-REVISION-MISMATCH` | `commit_sha`, `tree_sha`, `branch`, or `ref` differs from receiver expectation | `unresolved` (`revision_mismatch`) | Existing `writer` preserved (`writer_changed: false`) | Receiver refuses transfer and marks handoff unresolved |
| `GATE-DIGEST-MISMATCH` | Recomputed `manifest_sha256` or any `artifact_digests[path]` mismatches expected hash | `unresolved` (`digest_mismatch`) | Existing `writer` preserved (`writer_changed: false`) | Tampered or stale payload cannot alter writer ownership |
| `GATE-DOUBLE-WRITER` | Multi-writer list in `writer` or active lease collision with another writer on `item`/`paths` | `refused` (`double_writer_refused`) | Existing `writer` preserved (`writer_changed: false`) | Strictly one active writer per item and disjoint path set |
| `GATE-STATUS-PROMOTION` | `status::done` or `completed` claimed with `unresolved_gates`, failed/empty tests, promoted skips, or synthetic-as-native | `refused` (`unsupported_status_promotion`) | Existing `writer` preserved (`writer_changed: false`) | Status cannot advance past verified evidence and clear gates |
| `GATE-UNRESOLVED-BLOCK` | Receipt valid and digests match, but `unresolved_gates` is non-empty | `blocked` (`unresolved_gates_present`) | Existing `writer` preserved (`writer_changed: false`) | Explicit blocker kept visible until gate clears |
| `GATE-NEXT-OWNER-ACK` | `next_owner_acknowledgment.acknowledged != true` or wrong `acknowledged_by` / revision / digest | `blocked` (`acknowledgment_missing_or_mismatch`) | Existing `writer` preserved (`writer_changed: false`) | Writer assignment transfers only on explicit next-owner acknowledgment |
| `GATE-BOUNDARY-ISOLATION` | Unit/device keys routed to catalogs or implicit compute opt-in requested | `refused` (`catalog_unit_leak_refused` / `compute_opt_in_required`) | Existing `writer` preserved (`writer_changed: false`) | Three-collection isolation and passive-only boundary preserved |
<!-- END handoff-gates -->

## 5. Sender and Receiver Reconciliation Protocol

<!-- BEGIN reconciliation-steps -->
| Step | Actor | Action | Verification Check | Fail-Closed Outcome on Failure |
| --- | --- | --- | --- | --- |
| `STEP-01` | `sender` (`writer`) | Assemble custody receipt manifest | Populate `item`, `writer`, `next_owner`, `branch`, `ref`, `tree_sha`, `commit_sha`, `paths`, `artifact_digests`, `exact_tests`, `skips`, `unresolved_gates`, `unverified_fields`, `status`, `architecture_boundary` | Incomplete manifest rejected at `GATE-MANIFEST-PRECHECK` |
| `STEP-02` | `sender` (`writer`) | Seal `manifest_sha256` | Compute canonical SHA-256 over the 17 sealed fields | Digest mismatch rejected at `GATE-DIGEST-MISMATCH` |
| `STEP-03` | `next_owner` | Record explicit acknowledgment | Set `acknowledged: true`, `acknowledged_by == next_owner`, `acknowledged_revision == commit_sha`, `acknowledged_manifest_sha256 == manifest_sha256` | Missing or stale acknowledgment holds at `GATE-NEXT-OWNER-ACK` |
| `STEP-04` | `receiver` | Validate manifest before transfer | Parse receipt schema, hygiene, native/synthetic labels, and single-writer invariants | `manifest_invalid` / `double_writer_refused`; writer unchanged |
| `STEP-05` | `receiver` | Reconcile exact revision and hashes | Compare `branch`, `ref`, `tree_sha`, `commit_sha`, `manifest_sha256`, and `artifact_digests` against receiver state | `revision_mismatch` / `digest_mismatch`; handoff marked `unresolved`, writer unchanged |
| `STEP-06` | `receiver` | Verify gates and status promotion | Check `unresolved_gates == []`, zero failed tests, zero promoted skips, and valid status transition | `unsupported_status_promotion` or `blocked`; writer unchanged |
| `STEP-07` | `receiver` | Atomically transfer writer custody | Emit `completed` reconciliation receipt and update `writer` from `writer` to `next_owner` | Never reached unless Steps 01–06 all pass |
<!-- END reconciliation-steps -->

## 6. Tabletop Verification Scenarios (`T01` and `ST01`)

All tabletop scenarios below are executed deterministically offline against [`tests/fixtures/agents/e19-wp21-handoff.json`](../../tests/fixtures/agents/e19-wp21-handoff.json):

<!-- BEGIN tabletop-scenarios -->
| Scenario ID | Scenario Title | Actors Involved | Expected Handoff Disposition | Key Invariant Verified |
| --- | --- | --- | --- | --- |
| `TT-01` | Completed handoff with exact revision, matching digest, and explicit acknowledgment | `writer-alpha-docs` -> `writer-next-owner` (`receiver-verifier-01`) | `completed` (`handoff_completed`; `writer_changed: true`) | Exact revision and SHA-256 match, single writer, labeled synthetic tests, explicit next owner acknowledgment |
| `TT-02` | Blocked handoff due to unresolved gate and pending acknowledgment | `writer-alpha-docs` -> `writer-next-owner` (`receiver-verifier-01`) | `blocked` (`unresolved_gates_present`; `writer_changed: false`) | Unresolved gates prevent writer transfer and block unsupported promotion to `status::done` |
| `TT-03` | Mismatched digest handoff preserves existing writer and marks unresolved | `writer-alpha-docs` -> `writer-next-owner` (`receiver-verifier-01`) | `unresolved` (`digest_mismatch`; `writer_changed: false`) | Manifest validated before transfer; tampered/mismatched digest keeps existing writer and marks handoff `unresolved` |
| `TT-04` | Double writer and competing assignment refused fail-closed | `writer-alpha-docs`, `writer-competing-beta` (`receiver-verifier-01`) | `refused` (`double_writer_refused`; `writer_changed: false`) | Multi-writer list or competing active lease cannot overwrite single writer |
| `TT-05` | Unsupported status promotion refused for unresolved gates and promoted synthetic/skip claims | `writer-alpha-docs` (`receiver-verifier-01`) | `refused` (`unsupported_status_promotion`; `writer_changed: false`) | Cannot promote to `status::done` with unresolved gates, unverified native claims, or skipped checks counted as passes |
| `TT-06` | Three-collection isolation and passive-only boundary enforcement | `writer-alpha-docs`, `receiver-verifier-01` | `user_data` accepted; catalog leak & compute start `refused` | Observation lineage stays in `user_data`; catalog unit leaks and implicit compute opt-in fail closed |
<!-- END tabletop-scenarios -->

## 7. Local Verification

```text
PYTHONPATH=packages /tmp/uad-pytest-venv/bin/pytest -p no:cacheprovider -q tests/contracts/test_e19_wp21_define_custody_evidence_receipt.py
python3 -B scripts/validation/validate_artifacts.py
python3 -B /tmp/uad-preflight-audit.py <worktree> main
```
