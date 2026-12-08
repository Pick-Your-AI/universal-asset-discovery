# Phase Three Unified Read-Model Acceptance Receipt

- **Issue:** [UAD-E20-WP03-T01 (#1470)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1470) · subtasks [#1489](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1489) (`ST01`), [#1490](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1490) (`ST02`)
- **Parent:** [UAD-E20-WP03 (#1453)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1453)
- **Dependencies:** [UAD-E20-WP02-T01 (#1469)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1469) ([phase-two.md](phase-two.md)) · [UAD-E14-WP18-T01 (#1085)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1085) ([e14-18-testing-consistency.md](../architecture/contracts/e14-18-testing-consistency.md)) · [UAD-E12-WP19-T01 (#911)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/911) ([e12-19-observability-metrics.md](../architecture/contracts/e12-19-observability-metrics.md))
- **Role / Owner:** `RELEASE_MANAGER`
- **Receipt fixture:** [tests/fixtures/release/e20-wp03/receipt.json](../../tests/fixtures/release/e20-wp03/receipt.json)
- **Contract tests:** [tests/contracts/test_e20_wp03_and_verify_unified_read_model_acceptance_receipt.py](../../tests/contracts/test_e20_wp03_and_verify_unified_read_model_acceptance_receipt.py)

## 1. Scope, Evidence-Linking Boundary, and Architectural Constraints

This acceptance receipt qualifies the **unified read-model** for assets independently observed by the **first three sources** (**BOINC**, **Folding@home**, and **Fleet/osquery**) before expanding collectors. All evidence is disposable, synthetic, and redacted (`synthetic_only: true`, `contains_real_pii_or_serials: false`, `redacted: true`), executed 100% offline with zero network egress, zero subprocesses, zero mutating endpoints touched (`mutating_endpoints_touched: 0`), and **no operational approval granted** (`operational_approval_granted: false`).

1. **Evidence-backed device linking only.** Per [device_identity.py](../../packages/uad_identity/device_identity.py), overlapping observations across the first three sources (`boinc`, `foldingathome`, `fleet_osquery`) link to one canonical `device_uuid` only when tenant-scoped HMAC binding evidence exists for `(tenant_id, source_id, local_id)`. Reinstalled, unbound, or cross-tenant records stay separate (`merge_candidate` / `UnknownDevice` / `404`), and hardware-fingerprint auto-linking is prohibited.
2. **Divergent attribution and visible unresolved matches.** Divergent claims across sources remain attributable (`all_claim_ids`, `build_attribution`) with deterministic policy arbitration and explicit ties (`tie: true, decided_by: "tie_break"`), without overwriting original evidence. Ambiguous or unconfirmed hardware/software matches (`ambiguous_revision`, `same_display_name_alias_conflict`) keep `catalog_id: null` / `product_id: null` and `match_confidence: null` with separate candidate lists preserved.
3. **Three-collections separation and passive compute gate.** Per [three-collections.md](../architecture/three-collections.md), unit-specific records, raw lineage, consent state, and histories remain strictly inside `user_data`. `hardware_catalog` and `software_catalog` never receive `tenant_id`, `device_id`, `serial_number`, or `raw_payload`. Execution controls stay unset (`compute_opt_in: false`, `may_execute_compute: false`, `implicit_deploy_allowed: false`, `operational_approval_granted: false`), and passive discovery requires a separate opt-in before any compute participation.
4. **Two-tenant histories, timestamps, and monthly partitions.** Replay across two synthetic tenants verifies UTC `observed_at` vs `ingested_at` semantics (`known_at = valid_at` default stability, `later_evidence`, `changed_since_valid_at`, `same_instant_disagreement`, `observed_at: null` counted in `unknown_observed_time` without fabrication) and deterministic `RANGE (ingested_at)` monthly partition placement (`2026-02`, `2026-03`) with explicit `late` flags.

## 2. Evidence Disposition States (`observed_pass` vs `not_run` vs `not_supported`)

Every gate row in [receipt.json](../../tests/fixtures/release/e20-wp03/receipt.json) records both `expected_disposition` and `actual_disposition` using four distinct dispositions; `observed_pass` is never inferred from `not_run` or `not_supported`:

| Disposition | Meaning | Phase 3 Gate Effect |
| --- | --- | --- |
| `observed_pass` | Executed offline against pinned synthetic fixtures across the first three sources with verified output and zero cross-tenant writes | Required for executed positive matrix rows |
| `expected_fail_blocked` | Negative control executed and verified to fail closed (e.g., insufficient identity link, unit leak to catalog, compute opt-in, digest mismatch) | Required for negative controls; a failed negative control blocks the receipt |
| `not_run` | Deferred out of offline Phase 3 scope (e.g., live PostgreSQL 16+ partitioned RLS, live HTTP API server, native three-source lab hosts) | Never counted as pass; documented in `non_covered_cases`; blocks operational approval |
| `not_supported` | Capability or collector outside Phase 3 scope (e.g., fourth+ collectors, hardware-fingerprint auto-linking, compute participation) | Reported separately from `unknown`; documented in `non_covered_cases` |

### Reporting `unknown` vs `unsupported` Separately

- **`unknown` (`unknown_fields`):** The record or surface is in scope, but specific attributes or runtime targets are unverified offline (`hardware.board_revision`, `software.ecosystem_disambiguation`, `observation.observed_at`, `runtime.live_postgres_partition_rls`, `runtime.live_api_http_deployment`). Unknown fields stay explicitly `null` or listed in `unknown_fields` and are never coerced to `false`, `0`, or `observed_pass`.
- **`unsupported` (`not_supported` / `unsupported_fields`):** The collector family or linking mode is explicitly excluded from the Phase 3 contract (`collector.fourth_source_mdm_android`, `identity.hardware_fingerprint_auto_link`). It is reported with `actual_disposition: "not_supported"` and `status: "unsupported"`, never conflated with `unknown_fields`.

## 3. Pinned Versions, Input Digests, and Redaction Policy

- **Candidate version:** `0.1.0-alpha.0+synthetic` · **Schema / Contract version:** `2.0.0` / `1.0.0`
- **Source commit SHA:** `573e580cfc365c662bb61f4ac68feb31e8eb7749`
- **Pinned upstream revisions:** BOINC `2feb97963f86a2e483d399adbf627696b8b05b82` · Folding@home `7c4363ae7981ece320047e26200fc244442a91bf` · Fleet `fleet-v4.62.0` (`0105dc68e6d702a911db54f99206d0dfff8f0d3f`) · osquery `5.14.1`
- **Redaction policy:** Sensitive fields (`authorization_header`, `device_local_secret`, `hardware_serial`, `board_serial`, `hostname`, `primary_ip`, `primary_mac`, `raw_payload`, `user_email`) are scrubbed with `[REDACTED-SYNTHETIC]` prior to emitting the receipt bundle.

| Pinned Input Path | SHA-256 Digest |
| --- | --- |
| [docs/architecture/three-collections.md](../architecture/three-collections.md) | `sha256:384c479961941709c692fffdb858b4394788a87c440ce097c9b04bdd3eebabd6` |
| [docs/release/phase-one.md](phase-one.md) | `sha256:5f7217ab99fcb1840f1acf422fffebed928d3f8bfe70a57538c5aa78aa53e479` |
| [docs/release/phase-two.md](phase-two.md) | `sha256:3db03f2b268245eafdd9eed3fcf974f545abfd8014c2a5806ee2d1cb92650a41` |
| [tests/fixtures/release/e20-wp02/receipt.json](../../tests/fixtures/release/e20-wp02/receipt.json) | `sha256:569a7e416ad729ac4e0ad7e6234171b7c2c42c2d552e0f144e1ff15d191a3f73` |
| [docs/architecture/contracts/e14-18-testing-consistency.md](../architecture/contracts/e14-18-testing-consistency.md) | `sha256:4a6f756b0751a65dde0ef0e155c705bc2feeaa827a732036a736f14aceb5f6bd` |
| [database/testing/consistency/fixtures/consistency-cases.json](../../database/testing/consistency/fixtures/consistency-cases.json) | `sha256:71e2256dec1fc3b08bd0c4185e60854cb2e917b3670857d6bd6d8f35326ba4f1` |
| [database/testing/consistency/verify_db_testing_consistency.py](../../database/testing/consistency/verify_db_testing_consistency.py) | `sha256:aaa780877d7258c53f5ff13fa1836ae00f06fcda20ac4aab1f33e2e7d76fb3c2` |
| [docs/architecture/contracts/e12-19-observability-metrics.md](../architecture/contracts/e12-19-observability-metrics.md) | `sha256:e9eee2d24b1df86347b6cd67906101681aadf2f857484ad609f2f0766ead3256` |
| [services/ingest/observability/metrics/ingest_metrics.py](../../services/ingest/observability/metrics/ingest_metrics.py) | `sha256:7117537d2a3020c9a29714d7350b0da108067a071a10566fc06b49bcbdd9c703` |
| [services/ingest/observability/metrics/observability-metrics-fixtures.json](../../services/ingest/observability/metrics/observability-metrics-fixtures.json) | `sha256:678ef14b4ad76ae2803f8a5f72ae17a980edcacfadb4592894f5b20b104e22ee` |
| [packages/uad_identity/device_identity.py](../../packages/uad_identity/device_identity.py) | `sha256:04f337800fb95a09447bea6c1483940403e5c2cc60ecd654e51f728b5a17545f` |
| [services/ingest/matching/hardware/matching_hardware.py](../../services/ingest/matching/hardware/matching_hardware.py) | `sha256:88fb88ce11fb9a8d004e5e4dd593871ed604e94607ac9c94b9abb3ae6226439d` |
| [services/ingest/matching/software/matching_software.py](../../services/ingest/matching/software/matching_software.py) | `sha256:d3847b684b04a29b3d00e8e5f89b94e4bc609ca705a89be6105e019937e96d2f` |
| [services/ingest/matching/conflicts/matching_conflicts.py](../../services/ingest/matching/conflicts/matching_conflicts.py) | `sha256:445d026f555f905293aec3af2cec61333be2361c16c1cb8d5d487e2f4921a15f` |
| [services/api/history/as-of/history_as_of.py](../../services/api/history/as-of/history_as_of.py) | `sha256:cb4a754acbf102324f720bada058c60e0be157354eaa2ae71ed99f059d082dce` |
| [services/api/evidence/attribution/evidence_attribution.py](../../services/api/evidence/attribution/evidence_attribution.py) | `sha256:eba8a519201927c7dab73eca0aa05a790927ea06cb00a6093aabbbb6ca2547ba` |
| [database/partition/observations/partition_observations.sql](../../database/partition/observations/partition_observations.sql) | `sha256:9c6aaf39c6bc2ec1e026130ca6f6b068b44b96144ca5ae3947e5c0a234607b3d` |

## 4. Synthetic Unified Read-Model Acceptance Matrix

| Case ID | Surface | Expected -> Actual Disposition | Status / Reason | Owner |
| --- | --- | --- | --- | --- |
| `P3U-01-OVERLAPPING-THREE-SOURCES-LINKED` | `three_sources_unified` | `observed_pass` -> `observed_pass` | `ok` / `overlapping_three_sources_linked_with_evidence` | `SOLUTION_ARCHITECT` |
| `P3U-02-KNOWN-HARDWARE-AND-SOFTWARE-MATCHED` | `hardware_and_software_matching` | `observed_pass` -> `observed_pass` | `ok` / `known_hardware_and_software_catalog_matched` | `DATA_ARCHITECT` |
| `P3U-03-AMBIGUOUS-UNRESOLVED-MATCHES-VISIBLE` | `hardware_and_software_matching` | `observed_pass` -> `observed_pass` | `partial` / `ambiguous_and_unresolved_matches_preserved_visible` (unknown: `hardware.board_revision`, `software.ecosystem_disambiguation`) | `HARDWARE_CATALOG_ENGINEER` |
| `P3U-04-DIVERGENT-CLAIMS-ATTRIBUTABLE-AND-TIE-EXPLICIT` | `conflict_attribution` | `observed_pass` -> `observed_pass` | `ok` / `divergent_observations_attributable_and_reversible` | `DATA_INGESTION_ENGINEER` |
| `P3U-05-TWO-TENANT-HISTORIES-TIMESTAMPS-AND-PARTITIONS` | `history_and_partition` | `observed_pass` -> `observed_pass` | `partial` / `two_tenant_histories_timestamps_and_partitions_verified` (unknown: `observation.observed_at`) | `DATABASE_ENGINEER` |
| `P3U-06-CONSISTENCY-AND-OBSERVABILITY-DEPENDENCIES` | `consistency_and_metrics` | `observed_pass` -> `observed_pass` | `ok` / `dependency_consistency_and_observability_verified` | `RELEASE_MANAGER` |
| `P3U-07-UNSUPPORTED-FOURTH-SOURCE-AND-AUTOCONNECT-SEPARATE` | `extended_collectors` | `not_supported` -> `not_supported` | `unsupported` / `outside_first_three_sources_phase_three_scope` (`collector.fourth_source_mdm_android`, `identity.hardware_fingerprint_auto_link`) | `PLATFORM_COMPATIBILITY_ENGINEER` |
| `P3U-08-NEG-INSUFFICIENT-EVIDENCE-NO-AUTO-LINK` | `three_sources_unified` | `expected_fail_blocked` -> `expected_fail_blocked` | `refused` / `insufficient_evidence_or_cross_tenant_link_blocked` | `PRIVACY_ENGINEER` |
| `P3U-09-NEG-CATALOG-BOUNDARY-AND-TENANT-LEAK-BLOCKED` | `hardware_and_software_matching` | `expected_fail_blocked` -> `expected_fail_blocked` | `refused` / `unit_identifier_or_catalog_boundary_blocked` | `DATA_ARCHITECT` |
| `P3U-10-NEG-COMPUTE-OPT-IN-AND-DIGEST-MISMATCH-BLOCKED` | `three_sources_unified` | `expected_fail_blocked` -> `expected_fail_blocked` | `refused` / `compute_opt_in_or_digest_mismatch_blocked` | `SECURITY_ENGINEER` |
| `P3U-11-LIVE-POSTGRES-PARTITION-AND-API-DEFERRED` | `live_postgres_and_api` | `not_run` -> `not_run` | `not_run` / `offline_synthetic_scope_only` | `RELEASE_MANAGER` |

## 5. Runbook Decision and Fail-Closed Receipt Gate

- **Runbook decision (`overall_decision`):** `synthetic_phase_three_unified_read_model_verified_no_operational_approval`
- **Operational approval:** `false` (`operational_approval_granted: false`, `implicit_deploy_allowed: false`)

The offline gate verifier (`evaluate_phase_three_receipt`) fails closed and blocks the receipt on any of:
- Failed or unblocked negative control (`negative_control_failed`)
- Missing or mismatched SHA-256 input digest (`missing_input_digest`, `digest_mismatch`)
- Stale evidence (`evidence_age_days > 30` -> `stale_or_invalid_evidence`)
- Non-synthetic or unredacted data (`non_synthetic_fixture`, `unredacted_pii_or_serials`, `redaction_missing`)
- Any execution control enabled, `mutating_endpoints_touched > 0`, `cross_tenant_writes > 0`, `egress_attempts > 0`, or stubbed workload/network action calls > `0`
- Dependency gate failure (`phase_two_gate_passed`, `consistency_static_passed`, or `observability_exporter_validated` not `true`) or incomplete `qualified_sources` (must cover `boinc`, `foldingathome`, `fleet_osquery`)
- Missing `tenant_id`, `device_uuid`, `raw_lineage` in `user_data`, valid UTC timestamps, monthly `partition` (`YYYY-MM`), or valid `owner` role
- Fewer than two tested tenants, missing unknown/unresolved case, missing unsupported case, or `unknown_fields` conflated with `unsupported_fields`
- `not_run` counted as `observed_pass`, or `not_supported` omitted from `non_covered_cases`

## 6. Explicit Non-Covered Cases (`non_covered_cases`)

Per [docs/quality/strategy.md](../quality/strategy.md), none of the following non-covered items are counted as passes:

| Case ID | Disposition | Owner | Reason & Next Action |
| --- | --- | --- | --- |
| `NCC-P3-01-LIVE-POSTGRES-PARTITION-AND-CONSISTENCY` | `not_run` | `DATABASE_ENGINEER` | Offline qualification verifies partition DDL contracts and in-memory tenant histories; run live F2 PostgreSQL verification via `verify_db_testing_consistency.py --live` and `verify_db_partition_observations.py`. |
| `NCC-P3-02-LIVE-INGEST-TO-READ-API-SERVER` | `not_run` | `API_BACKEND_ENGINEER` | In-memory API read models and attribution builders ran offline without a live HTTP server; execute F2/F3 end-to-end API integration smoke against the isolated local stack. |
| `NCC-P3-03-NATIVE-THREE-SOURCE-LAB-HOSTS` | `not_run` | `PLATFORM_COMPATIBILITY_ENGINEER` | BOINC, Folding@home, and Fleet/osquery snapshots are synthetic fixtures; complete F3 native host verification across Linux, macOS, and Windows before expanding collectors. |
| `NCC-P3-04-FOURTH-PLUS-COLLECTOR-SOURCES` | `not_supported` | `PLATFORM_COMPATIBILITY_ENGINEER` | Collectors beyond the first three sources (Android, Apple MDM, network import, cloud/VM) are outside Phase 3 qualification scope and require separate source qualification. |
| `NCC-P3-05-HARDWARE-FINGERPRINT-AUTO-LINKING` | `not_supported` | `PRIVACY_ENGINEER` | Automatic cross-source device linking by hardware fingerprints or unverified display names is prohibited; require tenant-scoped HMAC binding evidence or operator-reviewed merge. |
| `NCC-P3-06-COMPUTE-PARTICIPATION-AND-LIVE-TELEMETRY` | `not_supported` | `RELEASE_MANAGER` | Compute execution, live user/device telemetry, production credentials, and unredacted physical serials require a separate compute opt-in and explicit human operational approval gate. |
