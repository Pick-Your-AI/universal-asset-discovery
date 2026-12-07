# Upstream Dependency Monitoring & Change Triage Ledger

- **Issue:** [UAD-E20-WP15-T01 (#1518)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1518) · subtasks [#1523](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1523) (`ST01`), [#1524](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1524) (`ST02`)
- **Parent:** [UAD-E20-WP15 (#1513)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1513)
- **Owner:** `RELEASE_MANAGER`
- **Decision ID:** `e20-wp15-synthetic-upstream-monitoring-001`
- **Overall decision:** `synthetic_upstream_triage_verified_no_operational_approval`
- **Architecture & Upstream References:** [docs/architecture/three-collections.md](../architecture/three-collections.md) · [third-party/notices/upstream-review.md](../../third-party/notices/upstream-review.md) · [docs/security/licenses.md](../security/licenses.md) · [docs/security/dependency-scanning.md](../security/dependency-scanning.md) · [docs/security/vulnerability-scanning.md](../security/vulnerability-scanning.md) · [docs/adrs/0003-open-decisions.md](../adrs/0003-open-decisions.md)
- **Receipt fixture:** [tests/fixtures/release/e20-wp15/receipt.json](../../tests/fixtures/release/e20-wp15/receipt.json)
- **Evaluator & contract tests:** [tests/contracts/e20_wp15_and_verify_upstream_change_triage_ledger.py](../../tests/contracts/e20_wp15_and_verify_upstream_change_triage_ledger.py) · [tests/contracts/test_e20_wp15_and_verify_upstream_change_triage_ledger.py](../../tests/contracts/test_e20_wp15_and_verify_upstream_change_triage_ledger.py)
- **ST01 contract tests (`#1523`):** [tests/contracts/test_e20_wp15_st01_upstream_change_triage_ledger.py](../../tests/contracts/test_e20_wp15_st01_upstream_change_triage_ledger.py)

> [!IMPORTANT]
> This runbook and `tests/fixtures/release/e20-wp15/receipt.json` use **disposable synthetic evidence only**.
> Tracking upstream versions, advisories, licenses, and release-note decisions **never enables automatic promotion** (`automatic_promotion_allowed: false`) and **never grants operational approval** (`operational_approval_granted: false`, `implicit_approval_allowed: false`, `passive_discovery_only: true`, `compute_opt_in_required: true`).

## 1. Evidence Format & Disposition States

Every check in `tests/fixtures/release/e20-wp15/receipt.json` carries both `expected_disposition` and `actual_disposition` drawn from four mutually exclusive states. An `observed_pass` is never inferred from `not_run`, `not_supported`, or missing entries, and any unknown disposition fails closed (`UNKNOWN_DISPOSITION_REJECTED`).

| Disposition | Meaning | Receipt & Gate Effect |
| --- | --- | --- |
| `observed_pass` | Control executed offline against disposable synthetic inputs with verified ledger/replay output | Required for every positive control |
| `expected_fail_blocked` | Negative control executed and verified to fail closed before automatic promotion, guess substitution, or invalid adoption | Required for every negative control; a failed negative control blocks the entire receipt |
| `not_run` | Check deferred or unexecuted in this offline synthetic phase (e.g., live upstream RSS/GitHub/OSV feed polling) | Must appear in `non_covered_cases`; blocks operational approval |
| `not_supported` | Environment, live host cohort, or operational promotion out of scope for this work item | Must appear in `non_covered_cases`; rejected fail-closed if submitted |

## 2. Version & Pinned Input Digests

- **Product version (`version`):** `0.1.0-alpha.0+synthetic`
- **Source repository:** `universal-asset-discovery`
- **Pinned source commit SHA:** `a8670653460f94a238f664c3ff9d0011374899d5`

| Pinned input path | SHA-256 digest |
| --- | --- |
| `schemas/observations/v1.json` | `sha256:c7147eea501400f31445486aa0264b14b460fb93c7e19858c33b109c35a9c417` |
| `tests/fixtures/observations/dual-source.json` | `sha256:2c652692c4446eb7a79cf6760e07f4d3ab87e14adff575a43e92143ea48d4cf6` |
| `docs/architecture/three-collections.md` | `sha256:384c479961941709c692fffdb858b4394788a87c440ce097c9b04bdd3eebabd6` |
| `third-party/notices/upstream-review.md` | `sha256:b4f7e2c5f7ee6460e324e44cf9dcc7497b8874205a37ce205e524fcf25a0d4d1` |
| `docs/security/licenses.md` | `sha256:a86da6e217f9ac7e3d8dc7a9cbf89b6382596bbfb19df82a9a897f4f2eed95d9` |
| `docs/security/dependency-scanning.md` | `sha256:9e69fe10256ac92b500cd388f511bd62113668ddff64d617f3f989469b4b2fd9` |
| `docs/security/vulnerability-scanning.md` | `sha256:c353252dd09b7361572a5c5a7d380e8b53a259e10eb3a59803e64f99f829d1cf` |
| `docs/adrs/0003-open-decisions.md` | `sha256:376c551655a33ed771b5c23a52d1141b9b4539abe6ba465ed94795d16d953bbb` |

Verified evaluator hash pinned in `receipt.json`:
- `tests/contracts/e20_wp15_and_verify_upstream_change_triage_ledger.py`: `sha256:83c496c9ee024341c6080042fb1abbaa3ea11cc997209bc463967f1b8beb1504`

## 3. Architectural & Three-Collection Boundaries

1. **PostgreSQL Three-Collection Separation (`user_data`, `hardware_catalog`, `software_catalog`):**
   - Supported dependency versions, upstream advisories, SPDX licenses, release-note triage decisions, and change-triage ledger records belong **strictly inside `software_catalog`**.
   - Unit-specific installations, device UUIDs (`device_id`, `tenant_id`, `user_id`, `subject_id`), physical serials, and raw endpoint payloads remain strictly inside `user_data` and are rejected fail-closed if present in any ledger entry or advisory payload (`block_collection_boundary_violation`).
2. **Source Payload Lineage & Explicit Unverified Fields:**
   - Every ledger entry preserves exact `source` metadata (`repository`, `release_tag`, `pinned_revision`, `source_url`, `source_id`, `source_record_id`, `observed_at`, `ingested_at` with `observed_at <= ingested_at`, and `raw_payload_digest`) alongside `original_maintainer`.
   - Unverified facts (such as missing fixed release, unresolved license compatibility, or unconfirmed link-boundary audit) remain explicitly listed in `unverified_fields` and block transition to `adopted_upgrade`.
3. **Passive Discovery & Compute Opt-In Separation:**
   - Upstream monitoring evaluates passive metadata only (`passive_discovery_only: true`, `compute_opt_in: false`, `compute_opt_in_required: true`).
   - Monitoring or adopting metadata for optional compute packages never enables BOINC or Folding@home workload execution without a separate explicit user opt-in in `user_data`.

## 4. Upstream Change Triage Ledger (`new_upstream_change` vs. `adopted_upgrade`)

The ledger separates newly observed upstream changes (`ledger_stage: "new_upstream_change"`, `adopted_version: null`) from human-reviewed adopted upgrades (`ledger_stage: "adopted_upgrade"`, `adopted_version == candidate_version`, `unverified_fields: []`, `human_review.approved: true`). Automatic promotion is permanently disabled (`automatic_promotion: false`).

| Entry ID | Dependency ID | Stage | Supported -> Candidate (Adopted) | Original Maintainer | License (`compatibility_status`) | Impact | Release-Note Decision |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `LEDGER-SYNTH-001` | `dep-osquery-schema-pack-synthetic` | `adopted_upgrade` | `1.4.2` -> `1.4.3` (`1.4.3`) | `osquery Upstream Maintainers (Linux Foundation)` | `Apache-2.0` (`compatible`) | `low`, `api_client_only`, `breaking: false` | `adopt_with_review` (`RELEASE_MANAGER`, zero `unverified_fields`) |
| `LEDGER-SYNTH-002` | `dep-boinc-rpc-adapter-synthetic` | `new_upstream_change` | `8.0.2` -> `8.0.4` (`null`) | `BOINC Upstream Maintainers (UC Berkeley)` | `LGPL-3.0-or-later` (`compatible`) | `medium`, `compute_worker_optional`, `breaking: false` | `hold_triage` (`RELEASE_MANAGER`, unverified static-link review) |
| `LEDGER-SYNTH-003` | `dep-cbang-support-lib-synthetic` | `new_upstream_change` | `1.8.0` -> `1.8.1` (`null`) | `Cauldron Development LLC` | `LGPL-2.1-only` (`compatible`) | `high`, `linked_library`, `breaking: false` | `escalate_no_fixed_release` (`SECURITY_ONCALL_RESPONDER`, `fixed_version_unavailable`) |
| `LEDGER-SYNTH-004` | `dep-fleet-bridge-ext-synthetic` | `new_upstream_change` | `4.52.0` -> `4.53.0` (`null`) | `Fleet Device Management Inc.` | `GPL-3.0-only` (`incompatible`) | `critical`, `bundled_distribution`, `breaking: true` | `escalate_incompatible_license` (`LICENSE_COMPLIANCE_OFFICER`) |

## 5. Advisory Replay & Fail-Closed Escalation Flow

```mermaid
flowchart TD
    S["Synthetic Advisory / Change Input"] --> G0{"Disposable synthetic env?"}
    G0 -- "no" --> B0["block_out_of_scope (not_supported)"]
    G0 -- "yes" --> G1{"auto_promote == false and<br/>operational_approval == false?"}
    G1 -- "no" --> B1["block_automatic_promotion_or_approval"]
    G1 -- "yes" --> G2{"software_catalog only,<br/>no unit/secret keys, compute_opt_in == false?"}
    G2 -- "no" --> B2["block_collection_boundary_violation /<br/>block_compute_opt_in_violation"]
    G2 -- "yes" --> G3{"Duplicate advisory_id?"}
    G3 -- "yes (preserve all records)" --> E1["escalate_duplicate_advisory_id<br/>-> SECURITY_ONCALL_RESPONDER"]
    G3 -- "no" --> G4{"License compatible?"}
    G4 -- "unknown" --> B3["block_unknown_version_or_license"]
    G4 -- "incompatible" --> E2["escalate_incompatible_license<br/>-> LICENSE_COMPLIANCE_OFFICER"]
    G4 -- "compatible" --> G5{"Advisory fixed_version<br/>present and pinned?"}
    G5 -- "no (null / unresolved)" --> E3["escalate_no_fixed_release<br/>-> SECURITY_ONCALL_RESPONDER (no guess)"]
    G5 -- "yes" --> G6{"Human review approved and<br/>unverified_fields empty?"}
    G6 -- "no" --> H1["record_new_upstream_change_hold"]
    G6 -- "yes" --> A1["record_adopted_upgrade_with_review"]
```

### Non-Guessing Replay Rules (`replay_advisory_batch`)

1. **Duplicate advisory IDs (`escalate_duplicate_advisory_id`):** Both conflicting and identical duplicate `advisory_id` entries preserve all `preserved_source_record_ids`, never overwrite or pick an arbitrary record, set `guessed_value_substituted: false`, `auto_promote_blocked: true`, `fixed_version: null`, and escalate to `SECURITY_ONCALL_RESPONDER`.
2. **Incompatible licenses (`escalate_incompatible_license`):** Any incompatible SPDX expression (`compatibility_status == "incompatible"` or copyleft/proprietary conflict inside `linked_library` / `bundled_distribution`) escalates to `LICENSE_COMPLIANCE_OFFICER` without guessing compatibility, blocks promotion, and marks `license_compatibility` in `unverified_fields` if unresolved.
3. **No fixed release (`escalate_no_fixed_release`):** Missing or unresolved `fixed_version` (`null`, `none`, `tbd`, `latest`, `assumed-patched`) stays `fixed_version: null` (`guessed_value_substituted: false`), records `fixed_version_unavailable` in `unverified_fields`, blocks promotion, and escalates to `SECURITY_ONCALL_RESPONDER`.

## 6. Recorded Synthetic Control Outcomes

| Control ID | Kind | Expected | Actual | Decision / Classification |
| --- | --- | --- | --- | --- |
| `pos-adopted-upgrade-with-review` | `positive` | `observed_pass` | `observed_pass` | `record_adopted_upgrade_with_review` (`adopted_upgrade`, zero `unverified_fields`) |
| `pos-new-upstream-change-hold` | `positive` | `observed_pass` | `observed_pass` | `record_new_upstream_change_hold` (`new_upstream_change`, `automatic_promotion: false`) |
| `pos-advisory-replay-escalates-without-guesses` | `positive` | `observed_pass` | `observed_pass` | `replay_advisories_escalated_without_guesses` (duplicate ID, incompatible license, no fixed release) |
| `neg-auto-promotion-rejected` | `negative_control` | `expected_fail_blocked` | `expected_fail_blocked` | `block_automatic_promotion_or_approval` (`automatic_promotion_and_operational_approval_forbidden`) |
| `neg-incompatible-license-adoption-blocked` | `negative_control` | `expected_fail_blocked` | `expected_fail_blocked` | `block_incompatible_or_unknown_license_adoption` (`incompatible_license:GPL-3.0-only`) |
| `neg-no-fixed-release-adoption-blocked` | `negative_control` | `expected_fail_blocked` | `expected_fail_blocked` | `block_unfixed_advisory_adoption` (`cannot_adopt_without_fixed_release`) |
| `neg-guess-substitution-rejected` | `negative_control` | `expected_fail_blocked` | `expected_fail_blocked` | `block_guess_substitution_forbidden` (`guess_substitution_forbidden`) |
| `neg-unknown-version-or-license-rejected` | `negative_control` | `expected_fail_blocked` | `expected_fail_blocked` | `block_unknown_version_or_license` (`unknown_or_invalid_version`) |
| `neg-user-data-collection-leak-blocked` | `negative_control` | `expected_fail_blocked` | `expected_fail_blocked` | `block_collection_boundary_violation` (`unit_or_secret_fields_forbidden_in_software_catalog`) |
| `neg-unknown-disposition-rejected` | `negative_control` | `expected_fail_blocked` | `expected_fail_blocked` | `UNKNOWN_DISPOSITION_REJECTED` (`unknown_disposition:'assumed_pass'`) |
| `live-upstream-feed-polling` | `deferred` | `not_run` | `not_run` | Deferred to M6 live operations integration (`non_covered_cases`) |
| `live-production-deployment-promotion` | `out_of_scope` | `not_supported` | `not_supported` | Live production deployment or operational approval rejected (`non_covered_cases`) |

## 7. Explicit Non-Covered Cases

- `live-upstream-feed-polling`: Live network polling of external GitHub Releases, OSV, or NVD advisory feeds (`not_run` in 100% offline synthetic verification; blocks operational approval).
- `live-production-deployment-promotion`: Live production dependency upgrades, host fleet mutation, or automated promotion (`not_supported` per scope and architectural boundaries).
- Operational release sign-off (`operational_approval_granted: false`, `automatic_promotion_allowed: false`).
