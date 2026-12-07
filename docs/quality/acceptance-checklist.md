# UAD-E18-WP23-T01 — Phase-Ordered Acceptance Checklist and Synthetic Promotion Gate

This deliverable defines the evidence-driven acceptance checklist and synthetic promotion packet contract for **UAD-E18-WP23-T01 (#1409)**, parent **UAD-E18-WP23 (#1387)**, and subtask **UAD-E18-WP23-T01-ST01 (#1430)** (`MACOS_ENGINEER`).

All pre-release acceptance relies exclusively on synthetic fixtures or separately approved isolated runner evidence. Live user inventories, production credentials, and unredacted physical unit serials are prohibited. Passing synthetic dry-run gates never grants operational approval (`operational_approval_granted: false`) and never enables compute execution (`compute_opt_in_granted: false`).

## 1. Pinned Baseline Inputs

<!-- BEGIN pinned-inputs -->
| Artifact Path | Purpose | SHA-256 Digest |
| --- | --- | --- |
| [`docs/quality/strategy.md`](strategy.md) | Baseline fixture tiers, gate owners, negative controls, and approval policy | `sha256:f4c434c540277cff89c563a13b9742772bade2d5316f93cc34dc493ac78aa9d6` |
| [`docs/quality/define-fixture-grades-verify-acc.md`](define-fixture-grades-verify-acc.md) | Fixture grade policy and gate matrix companion specification | `sha256:c04cc01eff56291d23f1eca48d1035d4043f2ff8bf6cffdf8f9ab931b2089f09` |
| [`docs/architecture/three-collections.md`](../architecture/three-collections.md) | Three independent PostgreSQL schemas and canonical observation envelope | `sha256:384c479961941709c692fffdb858b4394788a87c440ce097c9b04bdd3eebabd6` |
| [`project/source-matrix.yaml`](../../project/source-matrix.yaml) | Canonical list of eight discovery sources | `sha256:8406f0bae4f73cf2fe3facc32e636655381bcb9e5e8387cabf0f4898e2c3fd16` |
| [`project/platform-matrix.yaml`](../../project/platform-matrix.yaml) | Canonical list of twenty-two platform targets and statuses | `sha256:d5e86199e2d2234652c7e535f062c565ee944ead73a9c2b45bfb4e5e4061e4f8` |
| [`schemas/observations/v1.json`](../../schemas/observations/v1.json) | Observation envelope schema v1.0.0 held in `user_data` | `sha256:c7147eea501400f31445486aa0264b14b460fb93c7e19858c33b109c35a9c417` |
| [`tests/fixtures/observations/dual-source.json`](../../tests/fixtures/observations/dual-source.json) | Dual-source synthetic observation fixture | `sha256:2c652692c4446eb7a79cf6760e07f4d3ab87e14adff575a43e92143ea48d4cf6` |
| [`docs/security/consent.md`](../security/consent.md) | Passive discovery consent and separate compute opt-in boundary | `sha256:3a836567028534e832c664696685b2a9c76f2825a0a90fea29f654275b1d0e58` |
<!-- END pinned-inputs -->

Related phase baseline runbooks: [`docs/release/roadmap.md`](../release/roadmap.md), [`docs/release/phase-one.md`](../release/phase-one.md), [`docs/release/phase-two.md`](../release/phase-two.md), [`docs/release/phase-three.md`](../release/phase-three.md), [`docs/release/platform-expansion.md`](../release/platform-expansion.md), and [`docs/requirements/acceptance.md`](../requirements/acceptance.md).

## 2. Canonical Phase Gate Order

Acceptance and synthetic promotion packets MUST proceed in strict phase order. No downstream phase may pass or promote while a prerequisite phase receipt is missing, failed, held, or `not_run`.

<!-- BEGIN phase-gates -->
| Phase ID | Order | Phase Scope | Prerequisites | Required Sources | Minimum Tier & Grade | Accountable Owner Role |
| --- | --- | --- | --- | --- | --- | --- |
| `PHASE-1` | `1` | Passive BOINC and Folding@home discovery | `none` | `boinc`, `foldingathome`, `cbang` | `F1` / `offline-replay` | `RELEASE_MANAGER` |
| `PHASE-2` | `2` | Fleet and osquery bounded read-only ingestion | `PHASE-1` | `fleet`, `osquery` | `F2` / `emulator` | `RELEASE_MANAGER` |
| `PHASE-3` | `3` | Unified inventory and three-collection isolation | `PHASE-1`, `PHASE-2` | `boinc`, `foldingathome`, `fleet`, `osquery` | `F1` / `offline-replay` | `DATA_ARCHITECT` |
| `PHASE-4` | `4` | Extended sources and platform permission matrix | `PHASE-1`, `PHASE-2`, `PHASE-3` | `android`, `apple-mdm`, `snmp` | `F2` / `emulator` | `MACOS_ENGINEER` |
<!-- END phase-gates -->

### Mandatory Per-Phase Receipt Fields

Every phase receipt in a promotion packet MUST record:

1. **Exact candidate binding (`candidate`):** `version`, 40-hex `commit_sha`, and `sha256:<64-hex>` `artifact_digest` matching the packet's root candidate verbatim.
2. **Fixture / native coverage (`coverage`):** `mode` (`synthetic_only`, `emulator`, `approved_native`, `mixed`, `not_run`), `tier` (`F0`-`F3`), `evidence_grade` (`offline-synthetic`, `offline-replay`, `emulator`, `approved-native`), `actual_environment` (`offline`, `emulator`, `approved-native-host`), `native_claims_supported` (boolean), `inferred_parity_claimed` (must be `false`), and `evidence_age_days` (`0 <= age <= 30`).
3. **Execution status (`status`):** `pass`, `fail`, or `not_run`. When `status == "not_run"`, non-empty `reason` and `next_action` are mandatory, and promotion is held (`held`) rather than silently passed.
4. **Accountable signoff (`signoff`):** `owner_role` (must exist in `prompts/roles/*.md`), `reviewer_id` (non-empty and distinct from `candidate.author_id`), `reviewer_kind` (must be `"human"`; advisory AI checks never approve or close a gate), `signed_at` (UTC ISO-8601 `Z`), and `decision` (`approved`, `held`, or `rejected`).
5. **Required receipt integrity (`receipt_present`, `receipt_ref`, `receipt_sha256`):** Missing any required phase receipt (`receipt_present: false` or omitted phase) holds promotion (`missing_required_receipt`).
6. **Source permissions (`source_permissions`):** Explicit permission record per source (`permission_status`: `granted`, `missing`, `revoked`, `not_applicable`, plus `scope`). Any `missing` or `revoked` required permission blocks promotion (`missing_source_permission`).
7. **License resolution (`licenses`):** Explicit license record per phase component/dependency (`spdx_id`, `license_status`: `resolved`, `unresolved`, `restricted`). Any `unresolved` license blocks promotion (`unresolved_license`).
8. **Consent proof and separate compute opt-in (`consent_proof`):** `passive_discovery_consent: true`, non-empty `consent_record_id`, `passive_discovery_only: true`, `compute_opt_in_granted: false` (unless an explicit independent `compute_opt_in_record_id` is recorded separately), and `separate_opt_in_enforced: true`.
9. **Explicit unresolved limitations (`unresolved_limitations`, `unknown_fields`, `unsupported_inputs`):** Unresolved limitations, `unknown` capabilities, and unsupported inputs MUST remain preserved across the packet and every phase receipt without coercion to `false`, `0`, or `pass`.

## 3. Promotion Packet Gate Rules and Hold/Reject Dispositions

<!-- BEGIN gate-rules -->
| Rule ID | Condition | Disposition | Violation Code |
| --- | --- | --- | --- |
| `RULE-01-PHASE-ORDER` | Phases evaluated strictly in order `PHASE-1` -> `PHASE-2` -> `PHASE-3` -> `PHASE-4`; out-of-order pass or unpassed prerequisite blocks downstream phases | `held` / `rejected` | `phase_order_violation` |
| `RULE-02-MISSING-RECEIPT` | Any required phase receipt missing, omitted, or `receipt_present: false` | `held` | `missing_required_receipt` |
| `RULE-03-REVISION-BINDING` | Phase receipt `candidate.version`, `commit_sha`, or `artifact_digest` differs from packet candidate, or pinned input SHA-256 drifts | `rejected` | `revision_binding_mismatch` |
| `RULE-04-UNSUPPORTED-NATIVE` | `evidence_grade == "approved-native"` or `native_claims_supported == true` when `actual_environment != "approved-native-host"` or `tier != "F3"` | `rejected` | `unsupported_native_claim` |
| `RULE-05-CONSENT-PROOF` | Missing passive consent proof (`passive_discovery_consent != true` or empty `consent_record_id`) | `rejected` | `missing_consent_proof` |
| `RULE-06-SEPARATE-OPT-IN` | Compute participation enabled or bundled without separate explicit opt-in (`separate_opt_in_enforced != true` or implicit `compute_opt_in_granted: true`) | `rejected` | `compute_opt_in_not_separate` |
| `RULE-07-SOURCE-PERMISSION` | Required phase source permission is `missing` or `revoked` | `held` | `missing_source_permission` |
| `RULE-08-UNRESOLVED-LICENSE` | Any required source/dependency license has `license_status == "unresolved"` or missing `spdx_id` | `held` | `unresolved_license` |
| `RULE-09-SIGNOFF-ACCOUNTABILITY` | Missing signoff, unknown role, author self-approval, or `reviewer_kind != "human"` | `held` / `rejected` | `ai_only_signoff_rejected` |
| `RULE-10-THREE-COLLECTIONS` | Unit-specific identifiers (`device_id`, `serial_number`, `tenant_id`, `raw_value`) placed in `hardware_catalog` or `software_catalog`, or invalid `user_data` envelope | `rejected` | `catalog_unit_leak` |
| `RULE-11-PRESERVED-LIMITATIONS` | Unsupported capability marked `pass`, inferred cross-platform parity claimed, or `unresolved_limitations` stripped when unknowns/unsupported inputs exist | `rejected` | `limitations_stripped` |
| `RULE-12-EVIDENCE-FRESHNESS` | Passing phase has `evidence_age_days > 30`, negative, boolean, or non-integer | `rejected` | `stale_or_invalid_evidence` |
<!-- END gate-rules -->

## 4. Explicit Recording of Unsupported Inputs and Unresolved Limitations

Per [`docs/quality/define-fixture-grades-verify-acc.md`](define-fixture-grades-verify-acc.md), unsupported capabilities and non-covered platform rows are always recorded explicitly and **never** count as `pass`:

<!-- BEGIN unsupported-dispositions -->
| Platform / Input Status | Recorded Disposition | Counts As Pass | Required Fields |
| --- | --- | --- | --- |
| `unsupported` | `unsupported` | `false` | `reason`, `next_action`, `failure_disposition` |
| `os-permission-limited` | `unsupported` | `false` | `reason`, `next_action`, `failure_disposition` |
| `requires-mdm` | `unsupported` | `false` | `reason`, `next_action`, `failure_disposition` |
| `requires-enterprise-enrollment` | `unsupported` | `false` | `reason`, `next_action`, `failure_disposition` |
| `requires-additional-collector` | `unsupported` | `false` | `reason`, `next_action`, `failure_disposition` |
| `not-yet-verified` | `not_run` | `false` | `reason`, `next_action`, `failure_disposition` |
<!-- END unsupported-dispositions -->

## 5. Three-Collection Separation and Passive Discovery Boundaries

<!-- BEGIN architectural-boundaries -->
| PostgreSQL Schema | Allowed Record Scope | Forbidden Scope | Passive / Lineage Invariant |
| --- | --- | --- | --- |
| `user_data` | Tenant/user identities, device UUIDs, unit observations, installations, consent proofs, audit history | Cross-tenant leakage or implicit compute execution | Preserve `source_id`, `source_record_id`, `device_id`, `observed_at`, `ingested_at`, `collector_version`, `schema_version`, `raw_value`, `normalized_value`, and explicit `unverified_fields` |
| `hardware_catalog` | Manufacturers, product families, models, SKUs, revisions, normalized specs, catalog provenance | `device_id`, `tenant_id`, `serial_number`, `raw_value`, or individual unit observations | Unknown hardware revisions remain explicit `unknown` until evidenced |
| `software_catalog` | Publishers, products, editions, releases, versions, architectures, SPDX/license metadata | `device_id`, `tenant_id`, `installation_id`, `raw_value`, or individual unit installations | Passive discovery operates with `compute_opt_in_granted: false` and `operational_approval_granted: false` |
<!-- END architectural-boundaries -->

## 6. Synthetic Promotion Packet Scenarios Exercised Offline

<!-- BEGIN verification-scenarios -->
| Scenario ID | Packet Condition | Expected Decision | Expected Promoted | Expected Primary Violations |
| --- | --- | --- | --- | --- |
| `PKT-01-VALID-PASSIVE-COLLECTION` | Complete 4-phase synthetic passive packet bound to exact candidate revision with human signoffs, valid consent proof, resolved licenses, and preserved limitations | `accepted_synthetic_dry_run` | `true` | `none` |
| `PKT-02-HELD-NOT-RUN-NATIVE-PHASE4` | Phases 1-3 pass cleanly; Phase 4 native lab run is `not_run` with explicit `reason` and `next_action` | `held` | `false` | `phase_not_run` |
| `PKT-03-MISSING-REQUIRED-RECEIPT` | Phase 2 receipt omitted or `receipt_present: false` | `held` | `false` | `missing_required_receipt` |
| `PKT-04-MISSING-SOURCE-PERMISSION` | Phase 2 Fleet/osquery source permission is `missing` while uncollected fields remain `unknown` | `held` | `false` | `missing_source_permission` |
| `PKT-05-UNRESOLVED-LICENSE` | Phase 1 `cbang` dependency carries `license_status: "unresolved"` | `held` | `false` | `unresolved_license` |
| `PKT-06-UNSUPPORTED-NATIVE-CLAIM` | Synthetic/emulator phase claims `approved-native` or `native_claims_supported: true` outside `approved-native-host` | `rejected` | `false` | `unsupported_native_claim` |
| `PKT-07-MISSING-CONSENT-PROOF` | Packet or phase omits `passive_discovery_consent` or `consent_record_id` | `rejected` | `false` | `missing_consent_proof` |
| `PKT-08-BUNDLED-COMPUTE-OPT-IN` | Passive packet sets `compute_opt_in_granted: true` without separate opt-in enforcement | `rejected` | `false` | `compute_opt_in_not_separate` |
| `PKT-09-REVISION-MISMATCH` | Phase 3 receipt `commit_sha` or `artifact_digest` differs from packet candidate | `rejected` | `false` | `revision_binding_mismatch` |
| `PKT-10-OUT-OF-ORDER-PHASE` | Phase 3 records `pass` while prerequisite Phase 2 is `fail` | `rejected` | `false` | `phase_order_violation` |
| `PKT-11-STRIPPED-LIMITATIONS` | Phase clears `unresolved_limitations` despite `unknown_fields` / `unsupported_inputs` | `rejected` | `false` | `limitations_stripped` |
| `PKT-12-CATALOG-UNIT-LEAK` | Unit `device_id` or `serial_number` enters `hardware_catalog` or `software_catalog` | `rejected` | `false` | `catalog_unit_leak` |
<!-- END verification-scenarios -->

## 7. Offline Verification

Executable verifier and fixture paths:

- **Synthetic promotion packet fixture:** [`tests/fixtures/quality/e18-wp23-promotion-packets.json`](../../tests/fixtures/quality/e18-wp23-promotion-packets.json)
- **Executable phase-gate verifier:** [`tests/contracts/e18_wp23_define_phase_gates_exercise_synt.py`](../../tests/contracts/e18_wp23_define_phase_gates_exercise_synt.py)
- **Offline contract test suite:** [`tests/contracts/test_e18_wp23_define_phase_gates_exercise_synt.py`](../../tests/contracts/test_e18_wp23_define_phase_gates_exercise_synt.py)

Run offline with Python 3.12+ standard library and `pytest`:

```sh
PYTHONPATH=packages pytest -p no:cacheprovider -q tests/contracts/test_e18_wp23_define_phase_gates_exercise_synt.py
```
