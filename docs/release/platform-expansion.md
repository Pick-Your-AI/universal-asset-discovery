# Platform Expansion Evidence Template & Review Intake Runbook

- **Issue:** [UAD-E20-WP18-T01 (#1521)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1521) · subtasks [#1529](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1529) (`ST01`), [#1530](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1530) (`ST02`)
- **Parent:** [UAD-E20-WP18 (#1516)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1516)
- **Owner:** `RELEASE_MANAGER`
- **Decision ID:** `e20-wp18-synthetic-platform-expansion-001`
- **Overall decision:** `synthetic_platform_expansion_verified_no_operational_approval`
- **Architecture & Baseline:** [docs/architecture/three-collections.md](../architecture/three-collections.md) · [docs/architecture/platform-support.md](../architecture/platform-support.md) · [docs/platform-support/capabilities.md](../platform-support/capabilities.md) · [docs/requirements/acceptance.md](../requirements/acceptance.md) · [docs/security/consent.md](../security/consent.md)
- **Receipt fixture:** [tests/fixtures/release/e20-wp18/receipt.json](../../tests/fixtures/release/e20-wp18/receipt.json)
- **Evaluator & contract tests:** [tests/contracts/e20_wp18_and_verify_platform_expansion_evidence_template.py](../../tests/contracts/e20_wp18_and_verify_platform_expansion_evidence_template.py) · [tests/contracts/test_e20_wp18_and_verify_platform_expansion_evidence_template.py](../../tests/contracts/test_e20_wp18_and_verify_platform_expansion_evidence_template.py)

> [!IMPORTANT]
> This review intake and `tests/fixtures/release/e20-wp18/receipt.json` use **disposable synthetic evidence only** after core acceptance (`core_acceptance_required: true`, `core_acceptance_verified: true`).
> Passing the synthetic platform expansion controls **never grants operational approval** (`operational_approval_granted: false`, `implicit_approval_allowed: false`, `passive_discovery_only: true`, `compute_opt_in_required: true`, `inferred_parity_allowed: false`).
> New platform capabilities must be grounded in **authorized native capabilities** rather than inferred cross-platform parity.

## 1. Evidence Format & Mutually Exclusive Disposition States

Every check in `tests/fixtures/release/e20-wp18/receipt.json` records both `expected_disposition` and `actual_disposition` drawn from four mutually exclusive states. An `observed_pass` is never inferred from `not_run`, `not_supported`, or absent evidence, and any unrecognized disposition fails closed (`UNKNOWN_DISPOSITION_REJECTED`).

| Disposition | Meaning | Receipt & Gate Effect |
| --- | --- | --- |
| `observed_pass` | Control executed offline against disposable synthetic platform proposal with verified authorized native capabilities | Required for supported candidate intake and comparison positive controls |
| `expected_fail_blocked` | Negative control executed and verified to fail closed before intake or promotion | Required for every negative control; a failed negative control blocks the entire receipt |
| `not_run` | Check deferred or unexecuted in this offline synthetic phase (e.g., physical MDM hardware lab enrollment) | Must appear in `non_covered_cases`; blocks operational approval |
| `not_supported` | Platform, capability, or environment outside authorized native APIs or scope (e.g., unsupported fictional wearable, live telemetry) | Must appear in `non_covered_cases`; rejected fail-closed if claimed as supported |

## 2. Version & Pinned Input Digests

- **Product version (`version`):** `0.1.0-alpha.0+synthetic`
- **Source repository:** `universal-asset-discovery`
- **Pinned source commit SHA:** `a8670653460f94a238f664c3ff9d0011374899d5`

| Pinned input path | SHA-256 digest |
| --- | --- |
| `schemas/observations/v1.json` | `sha256:c7147eea501400f31445486aa0264b14b460fb93c7e19858c33b109c35a9c417` |
| `tests/fixtures/observations/dual-source.json` | `sha256:2c652692c4446eb7a79cf6760e07f4d3ab87e14adff575a43e92143ea48d4cf6` |
| `docs/architecture/three-collections.md` | `sha256:384c479961941709c692fffdb858b4394788a87c440ce097c9b04bdd3eebabd6` |
| `docs/architecture/platform-support.md` | `sha256:7af3237b6866761b262e5b125421c34af01d3ddf58f9b868e967282a3660a5a6` |
| `docs/platform-support/capabilities.md` | `sha256:92f202d4f8667921b6f2be3d75a724292eca15f04fa30813e3c03042af4054a2` |
| `docs/requirements/acceptance.md` | `sha256:fe302c6c55828bbe09949beacf6bb0c0c9c4d3bd62743b118c19df0b2198a857` |
| `project/platform-matrix.yaml` | `sha256:d5e86199e2d2234652c7e535f062c565ee944ead73a9c2b45bfb4e5e4061e4f8` |
| `docs/security/consent.md` | `sha256:3a836567028534e832c664696685b2a9c76f2825a0a90fea29f654275b1d0e58` |

Verified evaluator hash pinned in `receipt.json`:
- `tests/contracts/e20_wp18_and_verify_platform_expansion_evidence_template.py`: `sha256:ec673dd343def8b77e82e3d8cd48235ed2390f3e7044c6e23864f622289471e6`

## 3. Architectural & Privacy Boundaries

1. **PostgreSQL Three-Collection Separation (`user_data`, `hardware_catalog`, `software_catalog`):**
   - Unit-specific candidate device test records, enrollments, and platform-generated `device_id` UUIDs remain **strictly inside `user_data`**.
   - `hardware_catalog` and `software_catalog` never receive unit-specific records or device UUIDs (`catalog_id: null`, `match_confidence: null` when unmatched).
2. **Source Payload Lineage & Explicit Unverified Capabilities:**
   - Every proposal preserves `lineage` (`source_id` UUID, `source_record_id`, `device_id` UUID, `observed_at`, `ingested_at` with `observed_at <= ingested_at`, `collector_version`, `schema_version`, `raw_value`, `normalized_value`, `catalog_id`, `match_confidence`).
   - Capabilities lacking verified local acceptance evidence remain explicit in `unverified_capabilities` (`status: "not_yet_verified"`, `promoted: false`) and are never promoted into `authorized_native_capabilities`.
3. **Passive Discovery & Separate Compute Opt-In:**
   - Candidate packaging and device privacy enforce `passive_discovery_only: true`, `compute_opt_in: false`, and `compute_opt_in_bundled: false`. Passive discovery always requires a separate explicit opt-in before compute participation.
4. **Authorized Native Capabilities vs. Inferred Parity:**
   - Platform claims must reference documented native APIs (`authorized_native_capabilities`) and valid support states from [platform-support.md](../architecture/platform-support.md).
   - Cross-platform parity claims (`inferred_parity_claimed: true`) fail closed (`block_inferred_parity_claim`).

## 4. Candidate Decision Template & Review Intake Gate

Every candidate decision (`candidate_decision`, e.g., `e20-wp18-candidate-decision-001`) must contain all five mandatory blocks plus owner, lineage, and explicit unverified capabilities:

1. **`permission`:** `authorization_model`, `required_privileges`, `authorized_native_capabilities` (each verified with `native_api`, `support_state`, `evidence_ref`), `inferred_parity_claimed: false`, `privilege_escalation_allowed: false`.
2. **`deployment_packaging`:** `package_format`, `distribution_channel`, `signed: true`, SHA-256 `artifact_digest`, `rollback_supported: true`, `passive_only_entrypoint: true`, `compute_opt_in_bundled: false`.
3. **`unsupported_cases`:** Non-empty list of explicit unsupported capabilities (`capability_id`, `reason`, `disposition: "not_supported"`, `inferred_from_other_platform: false`) disjoint from authorized capabilities.
4. **`device_privacy`:** `target_collection: "user_data"`, `tenant_isolation_enforced: true`, `consent_required: true`, `passive_discovery_only: true`, `compute_opt_in: false`, `redaction_applied: true`, `redaction_marker: "[REDACTED-SYNTHETIC]"`, `raw_serial_export_allowed: false`, non-empty `pii_fields_redacted`, and bounded `retention_ttl_days` (`1..90`).
5. **`local_acceptance_method`:** `verified: true` (for supported candidates), `method_id`, disposable `environment`, `offline_only: true`, `command`, SHA-256 `fixture_digest`, `expected_outcome`, and `observed_outcome`.

```mermaid
flowchart TD
    S["Platform Proposal + Scenario"] --> G0{"Environment disposable<br/>and non-live?"}
    G0 -- "no (production / live)" --> B0["block_out_of_scope (not_supported)"]
    G0 -- "yes" --> G1{"core_acceptance_verified == true<br/>and operational_approval_granted == false?"}
    G1 -- "no" --> B1["block_unauthorized_approval_or_pre_core"]
    G1 -- "yes" --> G2{"user_data only, passive only,<br/>compute_opt_in == false, redacted?"}
    G2 -- "no" --> B2["block_architectural_boundary_violation"]
    G2 -- "yes" --> G3{"inferred_parity_claimed == false?"}
    G3 -- "no" --> B3["block_inferred_parity_claim"]
    G3 -- "yes" --> G4{"Any unverified capability promoted?"}
    G4 -- "yes" --> B4["block_unverified_capability_promotion"]
    G4 -- "no" --> G5{"Known disposition and<br/>platform_status?"}
    G5 -- "no" --> B5["block_unknown_or_unrecognized_claim"]
    G5 -- "unsupported_platform" --> U0["reject_unsupported_platform_proposal (not_supported)"]
    G5 -- "supported_candidate" --> G6{"All 5 candidate decision sections,<br/>owner, lineage, and native caps valid?"}
    G6 -- "no" --> B6["block_incomplete_candidate_decision"]
    G6 -- "yes" --> P1["accept_synthetic_candidate_review_no_op_approval<br/>(observed_pass, operational_approval_granted=false)"]
```

## 5. Fictional Supported vs. Unsupported Platform Proposal Comparison

To verify fail-closed gating without promoting unverified capabilities, `receipt.json` compares two fictional platform proposals side by side:

| Proposal ID | Fictional Platform | Authorized Native Capabilities | Unverified Capabilities (`promoted: false`) | Unsupported Cases (`not_supported`) | Outcome |
| --- | --- | --- | --- | --- | --- |
| `PROP-SYNTH-SUPPORTED-001` | `SyntheticOS-Workstation-ARM64` (`desktop_workstation`) | `native_os_release_read`, `native_package_manifest_read` (`fully_supported`, `verified: true`) | `hardware_gpu_thermal_telemetry_probe` (`not_yet_verified`, `promoted: false`) | `unprivileged_kernel_memory_read`, `unrestricted_cross_user_process_list`, `auto_compute_workload_launch` | `accept_synthetic_candidate_review_no_op_approval` (`observed_pass`, `operational_approval_granted: false`) |
| `PROP-SYNTH-UNSUPPORTED-002` | `FictionalMobileWatch-OS-0` (`restricted_wearable`) | None (`[]`) | `ble_proximity_probe` (`not_yet_verified`, `promoted: false`) | `unprivileged_app_inventory`, `raw_hardware_serial_access`, `background_daemon_install` | `reject_unsupported_platform_proposal` (`not_supported`, `operational_approval_granted: false`) |

## 6. Recorded Synthetic Control Outcomes & Explicit Non-Covered Cases

| Control ID | Kind | Expected | Actual | Decision / Classification |
| --- | --- | --- | --- | --- |
| `pos-supported-fictional-platform-intake` | `positive` | `observed_pass` | `observed_pass` | `accept_synthetic_candidate_review_no_op_approval` (`operational_approval_granted: false`) |
| `pos-supported-vs-unsupported-proposal-comparison` | `comparison` | `observed_pass` | `observed_pass` | `supported_vs_unsupported_proposals_verified` (zero unverified promotion) |
| `neg-unverified-capability-promoted-blocked` | `negative_control` | `expected_fail_blocked` | `expected_fail_blocked` | `block_unverified_capability_promotion` |
| `neg-inferred-parity-rejected` | `negative_control` | `expected_fail_blocked` | `expected_fail_blocked` | `block_inferred_parity_claim` |
| `neg-missing-candidate-decision-fields-blocked` | `negative_control` | `expected_fail_blocked` | `expected_fail_blocked` | `block_incomplete_candidate_decision` |
| `neg-collection-boundary-or-opt-in-violation-blocked` | `negative_control` | `expected_fail_blocked` | `expected_fail_blocked` | `block_architectural_boundary_violation` |
| `neg-unknown-platform-or-disposition-rejected` | `negative_control` | `expected_fail_blocked` | `expected_fail_blocked` | `block_unknown_or_unrecognized_claim` |
| `neg-pre-core-acceptance-or-operational-approval-blocked` | `negative_control` | `expected_fail_blocked` | `expected_fail_blocked` | `block_unauthorized_approval_or_pre_core` |
| `noncov-physical-mdm-lab-enrollment` | `deferred` | `not_run` | `not_run` | Deferred to M4 physical MDM / enterprise lab hardware qualification (`non_covered_cases`) |
| `noncov-live-user-device-telemetry` | `out_of_scope` | `not_supported` | `not_supported` | Live user/device telemetry, credentials, and raw serials prohibited (`non_covered_cases`) |
| `noncov-fictional-unsupported-wearable` | `out_of_scope` | `not_supported` | `not_supported` | `FictionalMobileWatch-OS-0` lacks authorized native discovery APIs (`non_covered_cases`) |
