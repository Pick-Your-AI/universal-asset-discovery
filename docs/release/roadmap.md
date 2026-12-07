# Delivery roadmap

| Milestone | Release gate | Parallel work |
| --- | --- | --- |
| M0 Foundation and Architecture | The three-schema model, identity, observation envelope, and privacy and licensing decisions are reviewable. | Research upstream source contracts and compile platform permission evidence while architecture contracts take shape. |
| M1 BOINC and Folding@home Discovery | Both passive adapters produce validated CPU, GPU, and host records. The integration suite demonstrates source preservation, deterministic conflict handling, and zero workload starts. | Implement independent adapters against the versioned envelope and validate catalog matching against synthetic revisions. |
| M2 Fleet and osquery Integration | Enrolled hosts produce enriched hardware and software observations, and versions and privileges are evidenced per platform. | Verify signed query policy, source mapping, and endpoint enrollment independently of dashboard design. |
| M3 Unified Repository and Three Collections | All adapters reach unified ingestion, catalog matching and historical reads. Cross-tenant requests fail and no user/device records enter universal schemas. | Finish schema migrations and replay constraints independently of API design once the canonical contracts are stable. |
| M4 Mobile and Extended Platform Coverage | The matrix records real enrollment modes, OS limits, and measured discovery for each claimed capability. | Android, Apple MDM, desktop variants, networking and virtual/cloud sources can each run scoped capability experiments. |
| M5 API, Dashboard and Analytics | Versioned APIs and accessible UI cover device, catalog, provenance, search, export and consent workflows. | Dashboard implementation can use versioned mock contracts; integration waits for API acceptance. |
| M6 Security, Reliability and Production Readiness | Security tests, deletion, restore drills, upgrade/rollback, monitoring and accepted operational ownership are evidenced. | Run regression, performance, accessibility and release documentation against the same release candidate. |

Beginning with BOINC and Folding@home does not block research into other sources. Successful acceptance of the compute discovery gate precedes the Fleet and osquery deployment gate. The unified release consumes both accepted integrations. Alpha exercises synthetic and explicitly enrolled nonproduction inventories. Beta tests upgrade and rollback with a controlled cohort. Production follows backup, restore, privacy and operational readiness evidence.

Schedule dates depend on accepted ownership, measurable performance targets, and licensing decisions. Treat GitHub issue assignees as the owner record and the native dependency edges as execution prerequisites.

---

## Roadmap Governance, Dependency Map & Review Cadence (`UAD-E20-WP19-T01`)

- **Issue:** [UAD-E20-WP19-T01 (#1522)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1522) · subtasks [#1531](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1531) (`ST01`), [#1532](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1532) (`ST02`)
- **Parent:** [UAD-E20-WP19 (#1517)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1517)
- **Owner:** `RELEASE_MANAGER`
- **Decision ID:** `e20-wp19-synthetic-roadmap-001`
- **Overall decision:** `synthetic_roadmap_verified_no_operational_approval`
- **Architecture & Baseline:** [docs/architecture/three-collections.md](../architecture/three-collections.md) · [docs/requirements/acceptance.md](../requirements/acceptance.md) · [docs/release/phase-one.md](phase-one.md) · [docs/release/phase-two.md](phase-two.md) · [docs/release/automation.md](automation.md) · [docs/release/platform-expansion.md](platform-expansion.md) · [docs/quality/strategy.md](../quality/strategy.md)
- **Receipt fixture:** [tests/fixtures/release/e20-wp19/receipt.json](../../tests/fixtures/release/e20-wp19/receipt.json)
- **Evaluator & contract tests:** [tests/contracts/e20_wp19_and_verify_roadmap_dependency_map_and_review_cad.py](../../tests/contracts/e20_wp19_and_verify_roadmap_dependency_map_and_review_cad.py) · [tests/contracts/test_e20_wp19_and_verify_roadmap_dependency_map_and_review_cad.py](../../tests/contracts/test_e20_wp19_and_verify_roadmap_dependency_map_and_review_cad.py)

> [!IMPORTANT]
> This roadmap verification and `tests/fixtures/release/e20-wp19/receipt.json` use **disposable synthetic evidence only** (`environment: "local_lab_synthetic"`).
> Passing the synthetic roadmap controls **never grants operational approval**, **never promises workload execution**, and **never announces speculative calendar dates** (`operational_approval_granted: false`, `implicit_approval_allowed: false`, `speculative_dates_announced: false`, `workload_execution_promised: false`, `passive_discovery_only: true`, `compute_opt_in_required: true`).

### 1. Evidence Format & Mutually Exclusive Disposition States

Every milestone and check in `tests/fixtures/release/e20-wp19/receipt.json` records both `expected_disposition` and `actual_disposition` drawn from four mutually exclusive states. An `observed_pass` is never inferred from `not_run`, `not_supported`, or absent evidence, and any unrecognized disposition fails closed (`UNKNOWN_DISPOSITION_REJECTED`).

| Disposition | Meaning | Roadmap & Gate Effect |
| --- | --- | --- |
| `observed_pass` | Control or synthetic milestone gate executed offline against pinned inputs with verified evidence | Required for executed positive controls and synthetic core milestones (`M0`–`M3`) |
| `expected_fail_blocked` | Negative control executed and verified to fail closed before milestone advancement or approval | Required for every negative control; a failed negative control blocks the entire receipt |
| `not_run` | Deferred or unexecuted in this offline synthetic phase (e.g., M4 physical MDM lab, M6 backup/restore & human `6A` sign-off) | Must appear in `non_covered_cases`; blocks operational approval without serializing independent research |
| `not_supported` | Out-of-scope or prohibited commitment (e.g., speculative calendar dates, workload execution promises, live user/device telemetry) | Must appear in `non_covered_cases`; rejected fail-closed if claimed as supported |

### 2. Version & Pinned Input Digests

- **Product version (`version`):** `0.1.0-alpha.0+synthetic`
- **Source repository:** `universal-asset-discovery`
- **Pinned source commit SHA:** `573e580cfc365c662bb61f4ac68feb31e8eb7749`

| Pinned input path | SHA-256 digest |
| --- | --- |
| `schemas/observations/v1.json` | `sha256:c7147eea501400f31445486aa0264b14b460fb93c7e19858c33b109c35a9c417` |
| `tests/fixtures/observations/dual-source.json` | `sha256:2c652692c4446eb7a79cf6760e07f4d3ab87e14adff575a43e92143ea48d4cf6` |
| `docs/architecture/three-collections.md` | `sha256:384c479961941709c692fffdb858b4394788a87c440ce097c9b04bdd3eebabd6` |
| `docs/requirements/acceptance.md` | `sha256:fe302c6c55828bbe09949beacf6bb0c0c9c4d3bd62743b118c19df0b2198a857` |
| `docs/release/phase-one.md` | `sha256:5f7217ab99fcb1840f1acf422fffebed928d3f8bfe70a57538c5aa78aa53e479` |
| `docs/release/phase-two.md` | `sha256:3db03f2b268245eafdd9eed3fcf974f545abfd8014c2a5806ee2d1cb92650a41` |
| `docs/release/automation.md` | `sha256:f8579f885a54b2cefcd28da17b824430857c0c742286926cb39e17736ac0082f` |
| `docs/release/platform-expansion.md` | `sha256:4de7c2709559fcb03e5f48682b77d4975acf1c537779bba4cd10d38b4d2b913f` |
| `docs/quality/strategy.md` | `sha256:f4c434c540277cff89c563a13b9742772bade2d5316f93cc34dc493ac78aa9d6` |
| `project/platform-matrix.yaml` | `sha256:d5e86199e2d2234652c7e535f062c565ee944ead73a9c2b45bfb4e5e4061e4f8` |

Verified evaluator hash pinned in `receipt.json`:
- `tests/contracts/e20_wp19_and_verify_roadmap_dependency_map_and_review_cad.py`: `sha256:83ee3692b7d166e03f1b2dcd87fd0db2901311c40008bdbc4d99a0b28a053d86`

### 3. Architectural & Privacy Boundaries

1. **PostgreSQL Three-Collection Separation (`user_data`, `hardware_catalog`, `software_catalog`):**
   - Unit-specific device records, enrollments, consent state, and platform-generated `device_id` UUIDs remain **strictly inside `user_data`**.
   - `hardware_catalog` and `software_catalog` never receive unit-specific records or device UUIDs (`catalog_id: null`, `match_confidence: null` when unmatched).
2. **Source Payload Lineage & Explicit Unverified Fields:**
   - Roadmap verification fixtures preserve `lineage` (`source_id`, `source_record_id`, `device_id`, `observed_at <= ingested_at`, `collector_version`, `schema_version`, redacted `raw_value` with `[REDACTED-SYNTHETIC]`, `normalized_value`, `catalog_id`, `match_confidence`, and non-empty `unverified_fields`).
3. **Passive Discovery & Separate Compute Opt-In:**
   - Every roadmap phase and review cadence enforces `passive_discovery_only: true`, `compute_opt_in_default: false`, and `workload_execution_promised: false`. Passive discovery always requires a separate explicit opt-in before compute participation.

### 4. Dependency Map, Expected Evidence & Owner Decisions

The roadmap enforces a deterministic sequence from **passive first sources (`M1`)**, through **Fleet and osquery integration (`M2`)**, to **three-collection unification (`M3`)**, followed by **independently gated platform, UI, and production-readiness tracks (`M4`, `M5`, `M6`)**.

```mermaid
flowchart LR
    M0["M0 Foundation & Architecture<br/>(SOLUTION_ARCHITECT)"] --> M1["M1 Passive First: BOINC & Folding@home<br/>(RELEASE_MANAGER)"]
    M1 --> M2["M2 Fleet & osquery Integration<br/>(RELEASE_MANAGER)"]
    M1 --> M3["M3 Unified Three Collections<br/>(DATA_ARCHITECT)"]
    M2 --> M3
    M3 --> M4["M4 Mobile & Extended Platforms<br/>(Independently Gated)"]
    M3 --> M5["M5 API, Dashboard & Analytics<br/>(Independently Gated)"]
    M3 --> M6["M6 Security, Reliability & Prod Readiness<br/>(Independently Gated)"]
    M4 --> M6
    M5 --> M6
```

| Milestone | Dependencies | Expected Evidence | Owner | Owner Decision | Synthetic Disposition |
| --- | --- | --- | --- | --- | --- |
| `M0` | `none` | Three-schema contract (`user_data`, `hardware_catalog`, `software_catalog`), `schemas/observations/v1.json`, privacy/licensing ADRs | `SOLUTION_ARCHITECT` | `accept_synthetic_foundation_baseline_no_op_approval` | `observed_pass` |
| `M1` | `M0` | `docs/release/phase-one.md` & `e20-wp01/receipt.json` (passive BOINC/FAH, zero workload starts, deterministic conflict handling) | `RELEASE_MANAGER` | `accept_synthetic_passive_first_sources_no_op_approval` | `observed_pass` |
| `M2` | `M0`, `M1` | `docs/release/phase-two.md` & `e20-wp02/receipt.json` (read-only Fleet REST & recorded osquery, per-platform privilege evidence) | `RELEASE_MANAGER` | `accept_synthetic_fleet_osquery_gate_no_op_approval` | `observed_pass` |
| `M3` | `M1`, `M2` | `dual-source.json` unification, three-collection isolation, cross-tenant refusal, preserved raw lineage | `DATA_ARCHITECT` | `accept_synthetic_unification_boundary_no_op_approval` | `observed_pass` |
| `M4` | `M3` | `docs/release/platform-expansion.md` & `project/platform-matrix.yaml` (scoped enrollment & native API evidence; zero inferred parity) | `PLATFORM_COMPATIBILITY_ENGINEER` | `defer_live_hardware_lab_and_keep_synthetic_gate_no_op_approval` | `not_run` |
| `M5` | `M3` | Versioned mock/API contracts, accessible dashboard provenance, search, export, and consent flows | `FRONTEND_ENGINEER` | `accept_synthetic_contract_wait_for_m3_api_no_op_approval` | `observed_pass` |
| `M6` | `M3`, `M4`, `M5` | `docs/release/automation.md` promotion dry run, restore drills, security tests, and distinct human `6A` operational sign-offs | `RELEASE_MANAGER` | `hold_pending_live_backup_restore_and_6a_signoff` | `not_run` |

### 5. Parallel Research Non-Serialization & Evidence-Driven Review Cadence

1. **Stalled Platform Non-Serialization Rule:**
   - Independent research tracks (`track-android-research`, `track-snmp-network-research`, `track-dashboard-mock-contract`) may execute in parallel once `M0`/`M3` prerequisites for their own scope are satisfied.
   - When a peer platform track stalls (e.g., `track-fictional-stalled-platform` for `FictionalStalledMobile-OS-0` with status `stalled`), only that stalled platform's promotion gate remains blocked (`not_run` / `not_supported`); unrelated research tracks and unblocked milestones must **not** be artificially serialized (`artificially_serialized: false`).
   - Conversely, skipping actual blocking dependency edges (`M1 -> M2 -> M3`) or forcing unrelated research to wait behind a stalled platform fails closed (`block_missing_prerequisite_dependency` / `block_artificial_serialization`).
2. **Evidence-Driven Review Cadence (Zero Speculative Dates):**

| Cadence ID | Trigger | Expected Evidence | Owner | Decision Rule |
| --- | --- | --- | --- | --- |
| `cadence-milestone-gate-review` | Milestone evidence bundle or receipt submitted | Pinned SHA-256 digests, positive & negative control results, explicit `non_covered_cases`, owner sign-off | `RELEASE_MANAGER` | Advance milestone gate on verified evidence only; never announce speculative dates or grant operational approval |
| `cadence-dependency-non-serialization-review` | New platform proposal or stalled track status change | Dependency edge audit, parallel research track status, platform capability evidence | `PLATFORM_COMPATIBILITY_ENGINEER` | Isolate stalled platform to its own gate; verify independent tracks remain unblocked |
| `cadence-upstream-license-drift-review` | Upstream revision pin update or license notice change | Pinned commit/tag digest, license review disposition, compatibility matrix delta | `LICENSE_COMPLIANCE_ENGINEER` | Hold unverified revision promotions fail-closed until license & compatibility evidence is pinned |
| `cadence-security-privacy-boundary-review` | Schema, consent, retention, or export contract update | Three-collection boundary proof, `[REDACTED-SYNTHETIC]` audit, `compute_opt_in: false` check | `PRIVACY_ENGINEER` | Block merge/release on any unit record outside `user_data` or missing compute opt-in gate |

### 6. Recorded Synthetic Control Outcomes & Explicit Non-Covered Cases

| Control ID | Kind | Expected | Actual | Decision / Classification |
| --- | --- | --- | --- | --- |
| `pos-roadmap-dependency-sequence-and-cadence` | `positive` | `observed_pass` | `observed_pass` | `accept_synthetic_roadmap_sequence_no_op_approval` (`operational_approval_granted: false`) |
| `pos-stalled-platform-does-not-serialize-research` | `non_serialization` | `observed_pass` | `observed_pass` | `parallel_research_unblocked_despite_stalled_platform` |
| `neg-speculative-date-or-workload-promise-blocked` | `negative_control` | `expected_fail_blocked` | `expected_fail_blocked` | `block_speculative_date_or_workload_promise` |
| `neg-artificial-serialization-by-stalled-platform-blocked` | `negative_control` | `expected_fail_blocked` | `expected_fail_blocked` | `block_artificial_serialization` |
| `neg-skipped-prerequisite-dependency-blocked` | `negative_control` | `expected_fail_blocked` | `expected_fail_blocked` | `block_missing_prerequisite_dependency` |
| `neg-collection-boundary-or-opt-in-violation-blocked` | `negative_control` | `expected_fail_blocked` | `expected_fail_blocked` | `block_architectural_boundary_violation` |
| `neg-unknown-milestone-or-disposition-rejected` | `negative_control` | `expected_fail_blocked` | `expected_fail_blocked` | `block_unknown_or_unrecognized_claim` |
| `neg-operational-approval-or-live-target-blocked` | `negative_control` | `expected_fail_blocked` | `expected_fail_blocked` | `block_unauthorized_approval_or_live_target` |
| `noncov-live-m4-mdm-hardware-lab` | `deferred` | `not_run` | `not_run` | Physical Apple MDM / Android Enterprise lab qualification deferred (`non_covered_cases`) |
| `noncov-live-m6-backup-restore-and-6a-signoff` | `deferred` | `not_run` | `not_run` | Production backup/restore drill and human `6A` sign-off deferred (`non_covered_cases`) |
| `noncov-speculative-dates-and-workload-promises` | `out_of_scope` | `not_supported` | `not_supported` | Speculative calendar dates, live user/device telemetry, and workload execution promises out of scope (`non_covered_cases`) |
