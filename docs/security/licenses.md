# License Compatibility and Unresolved License Intake (`UAD-E16-WP18-T01`)

- **Issue:** [#1220](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1220) (Parent: `UAD-E16-WP18` / [#1204](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1204); Subtasks: `UAD-E16-WP18-T01-ST01` / [#1249](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1249), `UAD-E16-WP18-T01-ST02` / [#1250](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1250))
- **Fixture:** [`tests/fixtures/security/licenses.json`](../../tests/fixtures/security/licenses.json) (synthetic only; zero secrets, credentials, or real PII/serials)
- **Contract implementation & tests:** [`e16_wp18_record_compatibility_and_unresolved_license_inta.py`](e16_wp18_record_compatibility_and_unresolved_license_inta.py), [`test_e16_wp18_record_compatibility_and_unresolved_license_inta.py`](test_e16_wp18_record_compatibility_and_unresolved_license_inta.py), [`test_e16_wp18_st01_build_a_license_evidence_table.py`](../../tests/contracts/test_e16_wp18_st01_build_a_license_evidence_table.py)
- **Grounding:** [Three independent collections](../architecture/three-collections.md), [ADR 0003 open decisions](../adrs/0003-open-decisions.md), [Upstream integration and licensing review](../../third-party/notices/upstream-review.md), [SPDX integration](../planning/software-catalog/spdx-integration.md), [Licensing metadata contract](../../schemas/software-catalog/licensing-metadata/licensing_metadata.py)

## 1. Architectural Invariants and Three-Collection Isolation

1. **Catalog license facts reside strictly in `software_catalog`.** Component/version/platform license evidence (`declared_license`, `detected_license`, `concluded_license`, `source_lineage`) belongs exclusively to `software_catalog`. Unit-specific installations, device enrollments, tenant identifiers, and physical serial numbers remain in `user_data` and are refused at any nesting depth (`forbidden_payload_field`).
2. **Declared, detected, and concluded licenses stay distinct.** Per `(component_id, version, platform)`, intake preserves:
   - `declared_license`: upstream package manifest declaration (`present`, `none`, `noassertion`, or `missing`) with `source_ref`;
   - `detected_license`: file/header inspection result (`single`, `dual_conflict`, `missing_text`, `unknown`, `obsolete`, or `marketing_label_only`) with `license_text_present` and `source_ref`;
   - `concluded_license`: explicit human compliance conclusion recorded separately without ever mutating `declared_license` or `detected_license`.
3. **Catalog license facts remain separate from permission to redistribute releases.** Recording a permissive SPDX expression (such as `MIT` or `BSD-3-Clause`) in `software_catalog` never auto-clears redistribution or release packaging (`auto_clear_allowed = false`). Release permission is governed separately by `approval_state` and the release gate (`hold` until explicitly `cleared` by an authorized approver).
4. **Missing, unknown, obsolete, or conflicting evidence produces `unknown` / `hold`, never a permissive default.** Absence of license text, conflicting dual expressions (e.g., `GPL-2.0-only` vs. `GPL-3.0-only` or declared vs. detected mismatch), `NOASSERTION` / `NONE`, obsolete/deprecated SPDX IDs (e.g., `GPL-2.0+`), and marketing labels keep `concluded_license.status = "unknown"` and `release_gate_status = "hold"`.
5. **Source payload lineage and unverified fields remain explicit.** Every intake record preserves `source_id`, `source_record_id`, `source_url`, `source_revision`, `license_text_ref` (explicitly `null` when missing), and timezone-aware UTC `retrieved_at`, alongside an explicit `unverified_fields` list.
6. **Passive discovery vs. compute participation.** Clean-room API-boundary components (`api_client_only`) remain distinct from bundled/linked distributions (`bundled_distribution`, `linked_library`), and optional compute components (`compute_worker_optional`) require separate explicit compute opt-in (`compute_opt_in_required = true`) independently of passive asset discovery.

## 2. License Evidence Table (`UAD-E16-WP18-T01-ST01`)

Each license evidence row captures `(component_id, version, platform)`, declared/detected/concluded expressions, classified condition, `distribution_use`, `source_ref`, `decision_owner`, `approval_state`, and `release_gate_status`. All entries below are synthetic catalog fixtures.

<!-- BEGIN license-evidence-table -->
| Component ID | Version | Platform | Declared Expression | Detected Expressions | Concluded Expression | Evidence Condition | Distribution Use | Source Ref | Decision Owner | Approval State | Release Gate |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `comp-synth-perm-01` | `1.2.0` | `linux-x86_64` | `MIT` | `MIT` | `unknown` | `permissive_verified` | `bundled_distribution` | `src-synth-npm-001#rev-synth-101` | `license_compliance_officer` | `evidence_pending` | `hold` |
| `comp-synth-conflict-01` | `2.0.0` | `linux-x86_64` | `Apache-2.0` | `GPL-2.0-only, GPL-3.0-only` | `unknown` | `conflicting_dual_expression` | `linked_library` | `src-synth-cmake-002#rev-synth-202` | `legal_counsel` | `evidence_pending` | `hold` |
| `comp-synth-missing-text-01` | `0.9.1` | `darwin-arm64` | `BSD-3-Clause` | `NONE` | `unknown` | `missing_license_text` | `bundled_distribution` | `src-synth-tar-003#rev-synth-303` | `license_compliance_officer` | `evidence_pending` | `hold` |
| `comp-synth-unknown-01` | `3.1.0` | `windows-x86_64` | `NOASSERTION` | `Custom-Unverified-Notice-Example` | `unknown` | `unknown_expression` | `internal_service` | `src-synth-pkg-004#rev-synth-404` | `legal_counsel` | `compatibility_review` | `hold` |
| `comp-synth-obsolete-01` | `1.0.4` | `linux-arm64` | `GPL-2.0+` | `GPL-2.0+` | `unknown` | `obsolete_expression` | `linked_library` | `src-synth-rpm-005#rev-synth-505` | `license_compliance_officer` | `compatibility_review` | `hold` |
| `comp-synth-api-boundary-01` | `4.0.0` | `cross-platform` | `GPL-3.0-only` | `GPL-3.0-only` | `unknown` | `copyleft_compatible` | `api_client_only` | `src-synth-api-006#rev-synth-606` | `license_compliance_officer` | `evidence_pending` | `hold` |
| `comp-synth-compute-01` | `1.5.0` | `linux-x86_64` | `LGPL-2.1-only` | `LGPL-2.1-only` | `unknown` | `copyleft_compatible` | `compute_worker_optional` | `src-synth-worker-007#rev-synth-707` | `legal_counsel` | `evidence_pending` | `hold` |
<!-- END license-evidence-table -->

## 3. Compatibility Classification Rules (`UAD-E16-WP18-T01`)

Intake classification is deterministic and fail-closed. No evidence condition grants automatic release clearance (`auto_clear_allowed = false`), and any missing, conflicting, obsolete, marketing-label, or unverified expression forces `concluded_fallback = unknown` and `release_gate_effect = hold`.

<!-- BEGIN compatibility-rules -->
| Evidence Condition | Concluded Fallback | Default Approval State | Auto-Clear Allowed | Requires Authorized Approval | Release Gate Effect |
| --- | --- | --- | --- | --- | --- |
| `permissive_verified` | `unknown` | `evidence_pending` | `false` | `true` | `hold` |
| `copyleft_compatible` | `unknown` | `evidence_pending` | `false` | `true` | `hold` |
| `missing_license_text` | `unknown` | `evidence_pending` | `false` | `true` | `hold` |
| `unknown_expression` | `unknown` | `evidence_pending` | `false` | `true` | `hold` |
| `conflicting_dual_expression` | `unknown` | `evidence_pending` | `false` | `true` | `hold` |
| `obsolete_expression` | `unknown` | `evidence_pending` | `false` | `true` | `hold` |
| `marketing_label_only` | `unknown` | `evidence_pending` | `false` | `true` | `hold` |
<!-- END compatibility-rules -->

## 4. Approval-State Progression and Release Gate (`UAD-E16-WP18-T01-ST02`)

### State Machine

Every license record starts in `evidence_pending` and progresses strictly through documented transitions:

- `evidence_pending`: initial intake state; release gate is `hold`.
- `compatibility_review`: active compliance/legal evaluation of declared, detected, and distribution-use compatibility; release gate remains `hold`.
- `authorized_exception`: time-bounded (`expires_at > issued_at`) scoped exception issued by `license_compliance_officer` or `legal_counsel`; release gate remains `hold` until resolved/cleared or explicitly evaluated against non-expired scope.
- `cleared`: release gate cleared only when backed by a non-empty authorized `issuer_id` / `issuer_role`, valid UTC `issued_at` and non-expired `expires_at` (`expires_at > evaluation_time`), verified `license_text_present = true`, and a non-`unknown` `concluded_license`.
- `rejected`: terminal denial (`release_gate_status = blocked`); cannot transition back to `cleared` directly.

<!-- BEGIN approval-transitions -->
| From State | To State | Allowed Roles | Requires Issuer | Requires Expiry | Requires Concluded License |
| --- | --- | --- | --- | --- | --- |
| `evidence_pending` | `compatibility_review` | `release_ops_reviewer, license_compliance_officer, legal_counsel` | `true` | `false` | `false` |
| `evidence_pending` | `rejected` | `license_compliance_officer, legal_counsel` | `true` | `false` | `false` |
| `compatibility_review` | `authorized_exception` | `license_compliance_officer, legal_counsel` | `true` | `true` | `false` |
| `compatibility_review` | `cleared` | `license_compliance_officer, legal_counsel` | `true` | `true` | `true` |
| `compatibility_review` | `rejected` | `license_compliance_officer, legal_counsel` | `true` | `false` | `false` |
| `authorized_exception` | `cleared` | `license_compliance_officer, legal_counsel` | `true` | `true` | `true` |
| `authorized_exception` | `rejected` | `license_compliance_officer, legal_counsel` | `true` | `false` | `false` |
| `cleared` | `rejected` | `license_compliance_officer, legal_counsel` | `true` | `false` | `false` |
<!-- END approval-transitions -->

### Fail-Closed Release Gate Invariants

1. **No issuer, no clearance.** Any approval or gate entry lacking a non-empty `issuer_id` or bearing an unauthorized `issuer_role` (such as `collector_service` or `automated_scanner`) is rejected (`missing_or_unauthorized_issuer`) and keeps the release gate on `hold`.
2. **Unknown approval state cannot clear.** Any state outside the five documented states (including `"unknown"`, `null`, or empty string) fails closed (`unknown_approval_state`, gate `hold`).
3. **Expired approval cannot clear.** Approvals with missing/naive timestamps or `expires_at <= evaluation_time_utc` fail closed (`expired_approval`, gate `hold`).
4. **Unresolved or text-less evidence cannot clear.** Even with an issuer and valid dates, `concluded_license.status == "unknown"` or `license_text_present == false` cannot pass the release gate (`unresolved_concluded_license` / `missing_license_text`, gate `hold`).
5. **Direct skipping forbidden.** `evidence_pending -> cleared` and `evidence_pending -> authorized_exception` are disallowed; records must enter `compatibility_review` first.

## 5. Doc-Sync Guarantee and Verification

`docs/security/test_e16_wp18_record_compatibility_and_unresolved_license_inta.py` parses all three marker-delimited tables (`license-evidence-table` in §2, `compatibility-rules` in §3, and `approval-transitions` in §4) and verifies exact alignment with `tests/fixtures/security/licenses.json`.

```text
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=packages /tmp/uad-pytest-venv/bin/pytest -p no:cacheprovider -q docs/security/test_e16_wp18_record_compatibility_and_unresolved_license_inta.py
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=packages /tmp/uad-pytest-venv/bin/pytest -p no:cacheprovider -q tests/contracts/test_e16_wp18_st01_build_a_license_evidence_table.py
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=packages /tmp/uad-pytest-venv/bin/pytest -p no:cacheprovider -q docs/security/
PYTHONDONTWRITEBYTECODE=1 python3 -B scripts/validation/validate_artifacts.py
git diff --check main...HEAD
python3 -B /tmp/uad-preflight-audit.py <worktree> main
```

## 6. ST01 License Evidence Scenarios and Negative Controls (`UAD-E16-WP18-T01-ST01`)

- **Sub-issue:** [#1249](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1249)
- **ST01 fixture block:** `st01_license_evidence_cases` in [`tests/fixtures/security/licenses.json`](../../tests/fixtures/security/licenses.json)
- **ST01 contract test suite:** [`tests/contracts/test_e16_wp18_st01_build_a_license_evidence_table.py`](../../tests/contracts/test_e16_wp18_st01_build_a_license_evidence_table.py)

Every ST01 scenario in `st01_license_evidence_cases.evidence_scenarios` verifies that `software_catalog` license evidence captures component identity (`component_id`, `version`, `platform`), declared/detected expressions, `distribution_use`, `source_lineage`, and `decision_owner`, while keeping catalog facts separate from permission to redistribute releases (`concluded_status = unknown`, `release_gate_status = hold`):

<!-- BEGIN st01-license-evidence-matrix -->
| Case ID | Kind | Evidence Condition | Distribution Use | Decision Owner | Concluded Status | Release Gate |
| --- | --- | --- | --- | --- | --- | --- |
| `st01_permissive_fact_stays_held` | `positive` | `permissive_verified` | `bundled_distribution` | `license_compliance_officer` | `unknown` | `hold` |
| `st01_copyleft_api_boundary_clean_room` | `positive` | `copyleft_compatible` | `api_client_only` | `license_compliance_officer` | `unknown` | `hold` |
| `st01_copyleft_compute_worker_opt_in` | `positive` | `copyleft_compatible` | `compute_worker_optional` | `legal_counsel` | `unknown` | `hold` |
| `st01_documentation_reference_fact` | `positive` | `permissive_verified` | `documentation_reference` | `license_compliance_officer` | `unknown` | `hold` |
| `st01_unknown_noassertion_expression` | `fail_closed` | `unknown_expression` | `internal_service` | `legal_counsel` | `unknown` | `hold` |
| `st01_obsolete_spdx_expression` | `fail_closed` | `obsolete_expression` | `linked_library` | `license_compliance_officer` | `unknown` | `hold` |
| `st01_conflicting_dual_expression` | `fail_closed` | `conflicting_dual_expression` | `linked_library` | `legal_counsel` | `unknown` | `hold` |
| `st01_declared_vs_detected_mismatch` | `fail_closed` | `conflicting_dual_expression` | `bundled_distribution` | `legal_counsel` | `unknown` | `hold` |
| `st01_missing_license_text` | `fail_closed` | `missing_license_text` | `bundled_distribution` | `license_compliance_officer` | `unknown` | `hold` |
| `st01_marketing_label_only` | `fail_closed` | `marketing_label_only` | `internal_service` | `license_compliance_officer` | `unknown` | `hold` |
<!-- END st01-license-evidence-matrix -->
