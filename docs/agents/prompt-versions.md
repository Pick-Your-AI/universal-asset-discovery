# Prompt Template Provenance, Migration, and Stale-Template Detection (`UAD-E19-WP20-T01`)

- **Issue:** [UAD-E19-WP20-T01 (#1466)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1466) · subtask [UAD-E19-WP20-T01-ST01 (#1483)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1483)
- **Parent:** [UAD-E19-WP20 (#1449)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1449)
- **Synthetic provenance fixture:** [`tests/fixtures/agents/e19-wp20-prompt-versions.json`](../../tests/fixtures/agents/e19-wp20-prompt-versions.json)
- **Executable verifier:** [`tests/contracts/e19_wp20_record_template_provenance_migra.py`](../../tests/contracts/e19_wp20_record_template_provenance_migra.py)
- **Contract tests:** [`tests/contracts/test_e19_wp20_record_template_provenance_migra.py`](../../tests/contracts/test_e19_wp20_record_template_provenance_migra.py)
- **Grounded in:** [Three independent collections](../architecture/three-collections.md), [Agent prompt execution guide](../agent-prompts/README.md), [Single-writer orchestration](orchestration.md), [Prompt library README](../../prompts/README.md), [Task agent prompt template](../../prompts/templates/TASK_AGENT_PROMPT.md), [Subtask agent prompt template](../../prompts/templates/SUBTASK_AGENT_PROMPT.md), [Documentation engineer role](../../prompts/roles/DOCUMENTATION_ENGINEER.md), [Technical reviewer role](../../prompts/roles/TECHNICAL_REVIEWER.md), [Observation schema v1](../../schemas/observations/v1.json), [Dual-source synthetic fixture](../../tests/fixtures/observations/dual-source.json)

## 1. Architectural Constraints and Source-Pinned Baseline

This document defines the template provenance schema, exact-digest handoff pinning, evidence-preserving migration and rollback policy, and stale-template detection rules for agent prompt templates across the Universal Asset & Computational Discovery Platform. All template records, rendered manifests, handoff pins, and evidence receipts in this specification are **synthetic and source-pinned** (`synthetic_only: true`, `contains_real_pii_or_serials: false`).

1. **Three independent PostgreSQL schemas:** `user_data`, `hardware_catalog`, and `software_catalog` remain isolated. Unit-specific records (`device_id`, `tenant_id`, physical serials, raw observation payloads, software installations, consent state) stay strictly inside `user_data`. Prompt template provenance registries and shared catalog metadata never store unit-specific keys or device UUIDs.
2. **Source payload lineage and explicit unverified fields:** Observation examples align with [`schemas/observations/v1.json`](../../schemas/observations/v1.json) and [`tests/fixtures/observations/dual-source.json`](../../tests/fixtures/observations/dual-source.json), preserving `source_id`, `source_record_id`, `device_id`, `observed_at`, `ingested_at`, `collector_version`, `schema_version`, `raw_value`, `normalized_value`, `catalog_id`, and `match_confidence`. Unmatched or unexecuted checks remain explicit (`catalog_id: null`, `match_confidence: null`, non-empty `unverified_fields`) and are never fabricated.
3. **Passive discovery and separate compute opt-in:** Prompt templates, rendered manifests, and provenance records operate under `passive_discovery_only: true` and `compute_opt_in_default: false`. Workload execution or compute participation always requires a separate explicit opt-in record.
4. **Source-pinned baseline:** Every authoritative reference file is pinned by SHA-256 digest and verified offline by [`tests/contracts/test_e19_wp20_record_template_provenance_migra.py`](../../tests/contracts/test_e19_wp20_record_template_provenance_migra.py).

<!-- BEGIN pinned-sources -->
| Pinned Input Path | SHA-256 Digest | Role in Prompt Provenance Contract |
| --- | --- | --- |
| `docs/architecture/three-collections.md` | `sha256:384c479961941709c692fffdb858b4394788a87c440ce097c9b04bdd3eebabd6` | Three-collection boundary and canonical observation envelope |
| `docs/agent-prompts/README.md` | `sha256:a6051bbebac6ec7a469645a3417da20d09630bff59c83b8e2982b8d177a7f094` | Commit-pinned handoff and provenance baseline |
| `docs/agents/orchestration.md` | `sha256:45cee7eabb7fcf4e990422d51c29ceb771082b51ec890ed714a0b7d69cae5798` | Single-writer review workflow and typed work-record fields |
| `prompts/README.md` | `sha256:bc1f140342e4918940e8b76cc2aaf9e0985ed3c8f1d0778277c8f70b3f3cbc20` | Deterministic prompt generation from issue manifest |
| `prompts/templates/TASK_AGENT_PROMPT.md` | `sha256:a1c1aacf83d029686bed309e8c6f4ec7eaf0725076969e9c87567aafe5b0a5a7` | Repository task prompt template baseline |
| `prompts/templates/SUBTASK_AGENT_PROMPT.md` | `sha256:59fc27dbebc7479d3aa2c45c78df678df7e935b3da17495c4508402fdcb78822` | Repository subtask prompt template baseline |
| `prompts/roles/DOCUMENTATION_ENGINEER.md` | `sha256:6a7a4359685c9f0f08cbbdec0d7d980cd28dbe3ad7cd39b3d06547c567aa7d46` | Scoped documentation writer role contract |
| `prompts/roles/TECHNICAL_REVIEWER.md` | `sha256:48fa3018726daad5ed8a609390ef7ac86c289ec9c12a75fb81fe4e5ee54a4edd` | Independent read-only verifier role contract |
| `schemas/observations/v1.json` | `sha256:c7147eea501400f31445486aa0264b14b460fb93c7e19858c33b109c35a9c417` | Observation envelope v1 schema constraint |
| `tests/fixtures/observations/dual-source.json` | `sha256:2c652692c4446eb7a79cf6760e07f4d3ab87e14adff575a43e92143ea48d4cf6` | Synthetic observation fixture for `user_data` lineage checks |
<!-- END pinned-sources -->

## 2. Provenance, Rollback, and Stale-Template Lifecycle

Every prompt render and handoff binds the requested semantic version and role schema constraint to an exact `sha256` digest of the template bytes. Before any rendered output or saved manifest is used, the stale-template gate compares the requested digest, saved manifest digest, and actual rendered bytes. Any substituted byte invalidates the saved digest before use and surfaces a structured diff.

```mermaid
flowchart LR
  REG["Template Provenance Registry (semver + content_sha256 + role_schema_version + prior_versions)"]
  PIN["Handoff Exact Digest Pin (sha256 + 40-char commit_sha)"]
  GATE{"Render and Digest Gate"}
  PASS["Golden Match -> Validated for Use"]
  STALE["Substituted or Stale Bytes -> INVALIDATED_BEFORE_USE"]
  DIFF["Surface Diff and Byte Delta (requested vs rendered)"]
  ROLL["Compatible Rollback (same role_schema_version + backward_compatible)"]
  LEDGER["Preserve Old Evidence (append-only ledger; zero historical mutations)"]

  REG -- "bind exact template bytes" --> PIN
  PIN -- "render deterministically" --> GATE
  GATE -- "actual_sha256 == saved_manifest_digest == requested" --> PASS
  GATE -- "any byte mismatch" --> STALE
  STALE --> DIFF
  REG -- "select prior compatible digest" --> ROLL
  ROLL --> LEDGER
```

## 3. Template Provenance Schema and Exact-Digest Binding

Each registered prompt template version MUST carry every field below. Missing fields, mutable tags (`latest`, `main`), malformed semantic versions, or mismatches against the exact UTF-8 byte digest fail closed.

<!-- BEGIN provenance-fields -->
| Field | Declared Type | Format / Constraint | Fail-Closed Rule |
| --- | --- | --- | --- |
| `template_id` | `string` | Stable kebab-case identifier (e.g., `tmpl-task-agent-synthetic`) | Empty or unknown identifier fails validation |
| `semver` | `string` | Strict `MAJOR.MINOR.PATCH` semantic version (`1.0.0`, `1.1.0`, `2.0.0`) | Non-semver or mutable tag (`latest`) is rejected |
| `content_sha256` | `string` | `sha256:<64-hex>` computed over exact UTF-8 template bytes | Any 1-byte difference from template bytes fails closed |
| `byte_length` | `integer` | Exact byte length of `template_text.encode("utf-8")` | Length mismatch fails closed (`byte_length_mismatch`) |
| `role_schema_version` | `string` | Compatible role schema identifier (`role-schema/1.0`, `role-schema/2.0`) | Unknown or incompatible role schema is refused |
| `compatible_roles` | `list[string]` | Non-empty subset of declared roles (`DOCUMENTATION_ENGINEER`, `TECHNICAL_REVIEWER`, etc.) | Undeclared or empty role list fails closed |
| `prior_versions` | `list[object]` | Ordered entries `{semver, content_sha256, role_schema_version, compatibility}` | Broken chain or unpinned prior digest fails validation |
| `rollback_target` | `object_or_null` | `null` or `{semver, content_sha256}` of nearest backward-compatible prior version | Rollback across `breaking` boundary is refused |
| `handoff_digest_pin` | `string` | Exact `sha256:<64-hex>` binding handoff receipt to template bytes | Unpinned or mismatched handoff pin fails closed |
| `unverified_fields` | `list[string]` | Explicit unverified/deferred checks (e.g., `["live_github_sync_not_run"]`) | Missing or non-list `unverified_fields` fails closed |
<!-- END provenance-fields -->

## 4. Synthetic Template Registry and Compatibility Matrix

The synthetic registry tracks an initial baseline template (`1.0.0`), a backward-compatible minor upgrade (`1.1.0`) sharing `role-schema/1.0`, and a breaking major candidate (`2.0.0`) targeting `role-schema/2.0`. All digests below are computed directly from exact UTF-8 template bytes in [`tests/fixtures/agents/e19-wp20-prompt-versions.json`](../../tests/fixtures/agents/e19-wp20-prompt-versions.json).

<!-- BEGIN template-registry -->
| Template ID | SemVer | Status | Role Schema | Exact Content SHA-256 | Byte Length | Prior Versions | Rollback Target |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `tmpl-task-agent-synthetic` | `1.0.0` | `deprecated_compatible` | `role-schema/1.0` | `sha256:655486f917192a9f2f2260ffc7500f2e8600fa9f2a88aaa11e040eeb663e32d6` | `256` | `none` | `none` |
| `tmpl-task-agent-synthetic` | `1.1.0` | `active` | `role-schema/1.0` | `sha256:9645405c39321c44f17ec9c415f66f7d5e0b152be4e9084787f8547c89300492` | `292` | `1.0.0 (backward_compatible)` | `1.0.0` |
| `tmpl-task-agent-synthetic` | `2.0.0` | `candidate_breaking` | `role-schema/2.0` | `sha256:06ed4147620dc51d4f398bac1c0b84d3a65352fda3038126cfd4957401f4e230` | `323` | `1.1.0 (breaking)` | `none` |
<!-- END template-registry -->

## 5. Migration and Evidence-Preserving Rollback Policy

Template upgrades and rollbacks obey strict immutability and compatibility rules so artifact references always resolve to exact template bytes and historical verification receipts are never rewritten:

1. **Exact-digest handoff pinning:** Every handoff receipt pins `template_id`, `template_semver`, `template_content_sha256`, `rendered_sha256`, `role_schema_version`, and the 40-character `commit_sha`. Mutable labels (`latest`, branch names) or partial prefixes are rejected (`mutable_reference_forbidden`).
2. **Compatible rollback selection:** Rolling back from `1.1.0` inspects `prior_versions` and `rollback_target`, verifies `compatibility == "backward_compatible"` and matching `role_schema_version` (`role-schema/1.0`), verifies that the prior template's exact bytes still hash to `sha256:655486f917192a9f2f2260ffc7500f2e8600fa9f2a88aaa11e040eeb663e32d6`, and activates `1.0.0` by appending a new rollback record to `migration_log`.
3. **Immutable historical evidence:** Existing receipts in the evidence ledger (`EV-SYN-100` bound to `1.0.0`, `EV-SYN-110` bound to `1.1.0`) remain untouched and verifiable against their original template digests (`old_evidence_rewritten: false`). Attempting to rewrite or delete an existing receipt fails closed (`evidence_mutation_forbidden`).
4. **Cross-schema rollback refusal:** Rolling back from `2.0.0` (`role-schema/2.0`) to `1.1.0` (`role-schema/1.0`) is blocked because `prior_versions` marks `1.1.0` as `breaking` across incompatible role schemas (`incompatible_rollback_refused`).

<!-- BEGIN migration-policy -->
| Policy ID | Transition | Role Schema Change | Disposition | Rollback Allowed | Evidence Ledger Rule |
| --- | --- | --- | --- | --- | --- |
| `MIG-COMPAT-MINOR` | `1.0.0 -> 1.1.0` | `role-schema/1.0 -> role-schema/1.0` | `allowed_with_pin` | `true` | `append_only_preserve_old_receipts` |
| `MIG-BREAKING-MAJOR` | `1.1.0 -> 2.0.0` | `role-schema/1.0 -> role-schema/2.0` | `explicit_migration_required` | `false` | `refuse_silent_cross_schema_rollback` |
| `MIG-ROLLBACK-COMPAT` | `1.1.0 -> 1.0.0` | `role-schema/1.0 -> role-schema/1.0` | `rollback_to_compatible_digest` | `true` | `old_evidence_immutable_new_event_appended` |
| `MIG-EVIDENCE-REWRITE` | `any -> rewrite_prior_evidence` | `any` | `refused` | `false` | `evidence_mutation_forbidden` |
<!-- END migration-policy -->

## 6. Stale-Template Detection and Byte-Substitution Invalidation (`UAD-E19-WP20-T01-ST01`)

Stale-template detection prevents a worker or reviewer from silently using cached, stale, or tampered template bytes when the rendered prompt differs from the requested pin or saved manifest digest:

1. **Deterministic local render:** Render the template from validated synthetic metadata using strict `{{placeholder}}` substitution. Metadata strings are never evaluated as code or shell commands; missing placeholders or unknown role identifiers fail closed.
2. **Three-way digest verification:** Compute `actual_rendered_sha256` from the actual rendered bytes and compare against:
   - the requested source template digest (`requested_template_sha256`),
   - the saved manifest digest (`saved_manifest_digest`), and
   - the golden expected rendered digest (`golden_digest`).
3. **Fail-closed invalidation before use:** If **any single byte** is substituted in the template or rendered output, or if the requested version resolves to an older cached template (`1.1.0` requested vs `1.0.0` rendered), or if `saved_manifest_digest` disagrees with `golden_digest`, the validator immediately marks:
   - `saved_digest_valid: false`,
   - `usable: false`, and
   - `status: "invalidated_before_use"`.
4. **Structured difference surfacing:** Every invalidated check returns `requested_version`, `requested_digest`, `saved_manifest_digest`, `actual_digest`, `golden_digest`, `byte_delta`, and a unified diff (`unified_diff`) pinpointing the exact difference between the requested golden output and the actually rendered template.

<!-- BEGIN stale-detection-rules -->
| Rule ID | Trigger Condition | Disposition | Saved Digest Valid | Surfaced Difference Fields |
| --- | --- | --- | --- | --- |
| `STALE-BYTE-SUBSTITUTION` | Any single byte differs between requested/golden rendered bytes and actual rendered bytes | `invalidated_before_use` | `false` | `requested_digest, saved_manifest_digest, actual_digest, byte_delta, unified_diff` |
| `STALE-VERSION-DRIFT` | Requested version 1.1.0 resolves to older template bytes (1.0.0) at render time | `invalidated_before_use` | `false` | `requested_version, requested_digest, actual_digest, unified_diff` |
| `STALE-MANIFEST-MISMATCH` | Saved manifest digest differs from expected golden rendered digest or requested template pin | `invalidated_before_use` | `false` | `saved_manifest_digest, golden_digest, requested_digest` |
| `STALE-MUTABLE-PIN` | Handoff references mutable tag (latest, main) instead of sha256:<64-hex> digest | `refused` | `false` | `requested_digest, reason=mutable_reference_forbidden` |
<!-- END stale-detection-rules -->

## 7. Verification Scenarios (`T01` and `ST01`)

All verification scenarios below execute deterministically offline against [`tests/fixtures/agents/e19-wp20-prompt-versions.json`](../../tests/fixtures/agents/e19-wp20-prompt-versions.json):

<!-- BEGIN verification-scenarios -->
| Scenario ID | Verification Scope | Expected Outcome |
| --- | --- | --- |
| `PV-01` | Render old and new synthetic templates and verify exact byte hashes and compatibility records | Both 1.0.0 and 1.1.0 render deterministically with matching SHA-256 and role-schema/1.0 records |
| `PV-02` | Pin handoff to exact digest and reject mutable or mismatched references | Exact sha256 pin accepted; mutable tag or wrong digest refused fail-closed |
| `PV-03` | Compatible rollback selects prior compatible template without rewriting old evidence | Rollback 1.1.0 -> 1.0.0 selects 1.0.0 exact bytes; EV-SYN-100 and EV-SYN-110 stay immutable |
| `PV-04` | Cross-schema incompatible rollback and evidence rewrite attempts fail closed | 2.0.0 -> 1.1.0 rollback refused (incompatible_rollback_refused); evidence mutation refused |
| `PV-05` | Golden replay with matching manifest digests passes verification (ST01) | GOLDEN-MATCH-V110 and GOLDEN-MATCH-V100 validate with saved_digest_valid=true |
| `PV-06` | Stale-template detection invalidates saved digest on any substituted bytes before use (ST01) | Substituted bytes, version drift, or stale manifest digest invalidate saved digest and surface diff |
| `PV-07` | Three-collection isolation, raw lineage preservation, and passive-only boundaries hold | user_data accepts synthetic observation aligned with dual-source.json; catalog leak and compute opt-in refused |
<!-- END verification-scenarios -->

## 8. Local Verification

```text
PYTHONPATH=packages /tmp/uad-pytest-venv/bin/pytest -p no:cacheprovider -q tests/contracts/test_e19_wp20_record_template_provenance_migra.py
python3 -B scripts/validation/validate_artifacts.py
python3 -B /tmp/uad-preflight-audit.py <worktree> main
```
