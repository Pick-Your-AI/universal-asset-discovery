# E01 Acceptance and Release Requirements: Inputs, Expected Outputs and Owner Gates

- **Issue:** [#231](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/231) (`UAD-E01-WP18-T01`), parent [`UAD-E01-WP18`](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/75)
- **Upstream Dependencies:** [Platform compatibility matrix](compatibility.md) (`#221`), [Functional requirements](functional.md) (`#223`), [Nonfunctional requirements](nonfunctional.md) (`#225`), [Performance requirements](performance.md) (`#227`), [Privacy requirements](privacy.md) (`#229`)
- **Upstream Research & Licenses:** [Source assessment](source-assessment.md) (`#188`), [BOINC research](boinc-research.md) (`#190`), [Folding@home research](fah-research.md) (`#192`), [Fleet research](fleet-research.md) (`#215`), [osquery research](osquery-research.md) (`#217`), [Mobile research](mobile-research.md) (`#219`), [Upstream review](../../../third-party/notices/upstream-review.md)
- **Grounding:** [Three collections](../../architecture/three-collections.md), [ADR 0001](../../adrs/0001-separate-collections.md), [ADR 0002](../../adrs/0002-passive-source-contract.md), [ADR 0003](../../adrs/0003-open-decisions.md), [Delivery roadmap](../../release/roadmap.md), [Release automation](../../release/automation.md), [Platform matrix](../../../project/platform-matrix.yaml)
- **Test suite:** `docs/planning/e01/test_e01_specify_acceptance_and_release_requirements_inpu.py`
- **Boundary:** synthetic inputs only. No live network or endpoint calls, no real user or device telemetry, no tokens or secrets committed, and **no automatic rollout**.

## 1. Purpose

Define the release-readiness inputs, expected outputs, and accountable owner gates for each delivery phase across five mandatory control dimensions:

1. **Verified version** — pinned source commits, collector versions, schema versions, and verifiable artifact digests; no inherited parity across versions, OSes, or CPU architectures.
2. **Law, license, and approval** — cleared upstream license boundaries ([upstream-review.md](../../../third-party/notices/upstream-review.md)), valid per-source passive consent, resolved privacy retention/export legal decisions, and human `6A` approvals ([ADR 0003](../../adrs/0003-open-decisions.md)).
3. **Isolation** — strict PostgreSQL separation of `user_data`, `hardware_catalog`, and `software_catalog`, tenant-scoped queries, zero unit identifiers in catalog schemas, preserved raw payload lineage with explicit unverified fields, and passive discovery separated from opt-in compute participation.
4. **Synthetic tests** — offline synthetic fixture validation, negative controls confirming fail-closed refusals, and synthetic latency/memory budgets ([performance.md](performance.md)); real user/device measurement is forbidden.
5. **Owner signoff (no automatic rollout)** — explicit named owner gates with independent human sign-offs (zero self-approval); automated checks are advisory only (`automatic_rollout: false`, `implicit_deploy_allowed: false`).

Readiness fails closed whenever consent proof is absent, provenance proof is absent, or any in-scope platform remains unqualified. Every phase traces explicitly from **Phase 1 source acceptance** (`M1`) through **dual-source unification** (`M2–M3`) to **later expansion** (`M4–M6`).

## 2. Inputs

Every release-readiness evaluation accepts a structured candidate record for a single target `phase_id`:

<!-- BEGIN inputs -->
| Input field | Type / allowed values | Required rule |
| --- | --- | --- |
| `phase_id` | `phase_1_source_acceptance`, `phase_2_dual_source_unification`, `phase_3_later_expansion` | identifies the target release phase; unknown phases refuse fail-closed |
| `predecessor_accepted` | boolean (`true` for Phase 1 root; must be `true` for Phase 2 and Phase 3) | enforces sequential traceability from Phase 1 through unification and expansion |
| `verified_versions` | `{commit_sha, collector_versions, schema_version, artifact_digest}` | 40-hex commit pin, pinned collector/schema versions, and `sha256:` digest (verified in Phase 3) |
| `consent_proof` | `{consent_present, consent_state, purpose, per_source_consent, compute_opt_in}` | `consent_present` must be `true`, `consent_state == "granted"`, `purpose == "passive_inventory"`, and `compute_opt_in` separate |
| `provenance_proof` | `{provenance_present, envelope_fields, raw_value_preserved, unverified_fields_explicit}` | requires `source_id`, `source_record_id`, `observed_at`, `ingested_at`, `collector_version`, `schema_version`, and immutable `raw_value` |
| `platform_qualifications` | non-empty list of `{platform, source, version, os_arch, support, gate_status, evidence_ref, inherited_parity}` | every in-scope platform must have `support == "supported"`, `gate_status == "evidence_pinned"`, non-empty `evidence_ref`, and `inherited_parity: false` |
| `isolation_checks` | `{tenant_scoped, catalog_unit_keys_stripped, separate_compute_opt_in, passive_workload_starts}` | `tenant_scoped: true`, `catalog_unit_keys_stripped: true`, `separate_compute_opt_in: true`, and `passive_workload_starts == 0` |
| `law_license_approval` | `{license_status, legal_pending, privacy_review_cleared}` | `license_status == "cleared"` (no unresolved `review_required` or `unknown`), `legal_pending: false`, `privacy_review_cleared: true` |
| `synthetic_tests` | `{synthetic_only, suite_passed, negative_controls_blocked, perf_within_budget}` | `synthetic_only: true` (real machine telemetry forbidden), all test/negative/budget flags `true` |
| `owner_signoffs` | `{approvers: {role: human_id}, automatic_rollout}` | every required phase owner role has a non-empty human approver, distinct approvers (no self-approval), and `automatic_rollout: false` |
<!-- END inputs -->

## 3. Expected outputs

Evaluating a candidate input returns a deterministic readiness record (`{phase_id, decision, blocking_reasons, automatic_rollout, open_owner_gates, trace_links}`) without mutating release state or triggering deployment:

<!-- BEGIN outputs -->
| Output / refusal | Meaning | Blocking trigger |
| --- | --- | --- |
| `ready` | `decision: "ready"`, `automatic_rollout: false`, `blocking_reasons: []` | all 5 gate dimensions, predecessor traceability, consent proof, provenance proof, and platform qualifications pass |
| `missing_consent_proof` | `decision: "blocked"` | `consent_proof` absent, `consent_present` false, `consent_state != "granted"`, or `purpose != "passive_inventory"` |
| `missing_provenance_proof` | `decision: "blocked"` | `provenance_proof` absent, any canonical envelope field missing, or `raw_value_preserved` false |
| `unqualified_platform` | `decision: "blocked"` | platform list empty, any platform `untested` / `not-yet-verified` / `unsupported` / `open_owner_gate`, missing evidence, or `inherited_parity: true` |
| `unverified_version` | `decision: "blocked"` | missing/invalid 40-hex commit SHA, unpinned collector/schema version, or missing/placeholder artifact digest |
| `law_license_approval_pending` | `decision: "blocked"` | upstream license status not `cleared`, `legal_pending: true`, or privacy review not cleared |
| `isolation_violation` | `decision: "blocked"` | missing tenant scoping, unit key in catalog, unverified field coerced/fabricated, compute opt-in bypassed, or `passive_workload_starts != 0` |
| `synthetic_test_gate_failed` | `decision: "blocked"` | `synthetic_only` false (`live_user_data_forbidden`), suite failed, negative controls unblocked, or performance budget exceeded |
| `owner_signoff_violation` | `decision: "blocked"` | missing required role signoff (`missing_owner_signoff`), duplicate approver (`self_approval_forbidden`), or `automatic_rollout: true` (`automatic_rollout_forbidden`) |
| `missing_predecessor_phase` | `decision: "blocked"` | `predecessor_accepted` false when evaluating `phase_2_dual_source_unification` or `phase_3_later_expansion` |
<!-- END outputs -->

## 4. Per-phase release gates

No phase advances automatically. Each phase defines explicit gate criteria across all five dimensions and inherits cleared prerequisites from its predecessor:

<!-- BEGIN phase_gates -->
| Phase ID | Roadmap Milestone | Verified Version Gate | Law / License / Approval Gate | Isolation Gate | Synthetic Tests Gate | Owner Signoff Gate | Rollout Policy | Predecessor |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `phase_1_source_acceptance` | `M1` | Pinned BOINC `6.10+` (`6.0` min RPC), FAH Bastet `v8.x`, and `schemas/observations/v1.json` with 40-hex commit pin | Per-source passive consent proof (`compute_opt_in: false`), GPLv3/LGPLv3/CBang-LGPL-2.1 boundary review recorded | `user_data` only for unit records, zero catalog unit keys, `workload_starts: 0`, read-only RPC/websocket ops | Offline BOINC/FAH contract suites pass on synthetic payloads; `passive-run` budget (`p95 <= 500ms`) satisfied | `platform-collectors`, `legal-licensing`, `security-privacy`, `product-management` | `no_automatic_rollout` | `none` |
| `phase_2_dual_source_unification` | `M2-M3` | Phase 1 pins + pinned osquery `5.18.1` and Fleet `fleet-v4.62.0`; zero inherited OS/arch parity | Independent per-source consent, Fleet API boundary vs `ee/` and osquery Apache-2.0/GPL-2.0-only cleared, privacy minimization/retention rules cleared | PostgreSQL `user_data` / `hardware_catalog` / `software_catalog` role isolation, tenant scoping, dual-source provenance & conflict lineage preserved | `dual-source.json` and 6-phase `functional.md` E2E/degraded suites pass; `ingestion` & `reconciliation` budgets and negative controls pass | `platform-collectors`, `privacy-owner`, `legal-licensing`, `catalog-curator`, `release-owner` | `no_automatic_rollout` | `phase_1_source_acceptance` |
| `phase_3_later_expansion` | `M4-M6` | Phase 2 pins + qualified `(source, version, os_arch, collection_context)` tuples per `compatibility.md` + verified `sha256:` artifact digest & SBOM/SLSA provenance | Mobile SDK/MDM terms cleared, legal-pending retention/export decisions resolved, distinct `6A` human approvals bound to artifact digest | Managed/MDM vs sandbox isolation, cross-tenant export & tombstone deletion drills verified, zero BYOD in pilot cohort (`2A`), separate compute opt-in enforced | Full regression, promotion dry-run negative controls (`neg-digest-mismatch`, `neg-absent-approval`), restore/rollback drills pass on synthetic/nonprod inputs (`not_run == 0`) | `mobile-platform`, `release-owner`, `independent-ops`, `independent-privacy-security-licensing` | `no_automatic_rollout` | `phase_2_dual_source_unification` |
<!-- END phase_gates -->

## 5. Owner gates

Every release gate names an accountable owner; unresolved or open gates keep readiness `blocked` until cleared by the designated human owner:

<!-- BEGIN owner_gates -->
| Owner Role | Accountable Scope | Required Evidence to Clear | Fail-Closed Condition |
| --- | --- | --- | --- |
| `platform-collectors` / `mobile-platform` | Verified versions and platform qualification | Exact `(source, version, os_arch, collection_context)` qualification backed by synthetic fixture or pinned contract (`evidence_pinned`) | Any in-scope platform `untested`, `not-yet-verified`, `open_owner_gate`, or relying on inherited parity |
| `privacy-owner` / `security-privacy` | Consent proof, minimization, isolation, and passive boundary | Valid per-source `consent_proof`, allowlist minimization, tenant isolation, `workload_starts: 0`, and tombstone deletion proof | Absent/revoked consent proof, cross-tenant exposure, or compute execution on passive path |
| `legal-licensing` | Upstream licenses, platform SDK terms, and retention/export legal decisions | Cleared [upstream-review.md](../../../third-party/notices/upstream-review.md) per-build review and resolved `legal_pending` retention/export policy | Unresolved `review_required`, `unknown` license state, or `legal_pending: true` |
| `catalog-curator` | Catalog isolation and provenance lineage | Sanitized product descriptors only in `hardware_catalog` / `software_catalog`, explicit `unverified_revision`, immutable `raw_value` | Any unit key (`device_uuid`, `serial_number`, `account_id`, `mac_address`) in catalog or missing provenance |
| `release-owner` / `independent-ops` | End-to-end synthetic verification and `6A` release approval | Passing synthetic test & promotion dry-run receipts, verified `sha256:` artifact digest, distinct human approvers, `automatic_rollout: false` | Missing signoff, self-approval (`same human` in two `6A` roles), placeholder digest, or `automatic_rollout: true` |
<!-- END owner_gates -->

## 6. Traceability matrix: Phase 1 through unification and later expansion

The traceability matrix links every upstream E01 specification and roadmap milestone from Phase 1 single-source acceptance through dual-source unification to later platform and production expansion:

<!-- BEGIN traceability -->
| Trace ID | Release Phase | Roadmap Milestone | Upstream E01 Specs & Requirement IDs | Gate Dimensions Enforced | Fail-Closed Block Condition |
| --- | --- | --- | --- | --- | --- |
| `TRACE-P1-01` | `phase_1_source_acceptance` | `M1` | [source-assessment.md](source-assessment.md) (`#188`), [boinc-research.md](boinc-research.md) (`#190`), [fah-research.md](fah-research.md) (`#192`) | `verified_version`, `isolation`, `synthetic_tests` | Unpinned BOINC/FAH client version, unproven nonmutating route, or compute/mutation verb reachable |
| `TRACE-P1-02` | `phase_1_source_acceptance` | `M1` | [privacy.md](privacy.md) (`#229`), [performance.md](performance.md) (`#227`: `passive-run`) | `law_license_approval`, `synthetic_tests`, `owner_signoff` | Missing per-source consent proof, real user machine benchmarked, or `passive-run` p95 exceeded |
| `TRACE-P2-01` | `phase_2_dual_source_unification` | `M2` | [fleet-research.md](fleet-research.md) (`#215`), [osquery-research.md](osquery-research.md) (`#217`), [compatibility.md](compatibility.md) (`#221`) | `verified_version`, `law_license_approval`, `owner_signoff` | Missing predecessor `phase_1_source_acceptance`, inherited OS/arch parity, or Fleet/osquery license/edition conflict |
| `TRACE-P2-02` | `phase_2_dual_source_unification` | `M3` | [functional.md](functional.md) (`#223`: `FR-CON-1`..`FR-EXP-2`), [nonfunctional.md](nonfunctional.md) (`#225`: `NFR-PRI-1`..`NFR-MNT-1`), [performance.md](performance.md) (`#227`: `ingestion`, `reconciliation`) | `isolation`, `synthetic_tests`, `verified_version` | Missing canonical provenance envelope, destroyed `raw_value`, unit key in catalog, cross-tenant read, or unverified field coerced to zero |
| `TRACE-P3-01` | `phase_3_later_expansion` | `M4` | [mobile-research.md](mobile-research.md) (`#219`), [compatibility.md](compatibility.md) (`#221`: `COMPAT-MOB-*`), [platform-matrix.yaml](../../../project/platform-matrix.yaml) | `verified_version`, `law_license_approval`, `owner_signoff` | Missing predecessor `phase_2_dual_source_unification`, any target platform left `untested` / `not-yet-verified` / `open_owner_gate`, or attestation conflated with inventory |
| `TRACE-P3-02` | `phase_3_later_expansion` | `M5-M6` | [privacy.md](privacy.md) (`#229`), [nonfunctional.md](nonfunctional.md) (`#225`), [automation.md](../../release/automation.md) (`#1474`), [ADR 0003](../../adrs/0003-open-decisions.md) (`1A-6A`) | `law_license_approval`, `isolation`, `synthetic_tests`, `owner_signoff` | Unresolved `legal_pending` retention/export decision, tombstoned record exported, artifact digest unverified, `self_approval`, or `automatic_rollout: true` |
<!-- END traceability -->

## 7. Relation to the three collections and trust boundaries

Per [three collections](../../architecture/three-collections.md) and [ADR 0001](../../adrs/0001-separate-collections.md):

- PostgreSQL separates `user_data`, `hardware_catalog`, and `software_catalog` with independent schema roles and lifecycle policies.
- Unit-specific records (`device_uuid`, `serial_number`, `account_id`, `mac_address`, consent records, raw observations, and installations) remain strictly inside `user_data` and never enter `hardware_catalog` or `software_catalog`.
- Source payload lineage (`source_id`, `source_record_id`, `observed_at`, `ingested_at`, `collector_version`, `schema_version`, and immutable `raw_value`) is preserved across all phases, and unverified or conflicting fields remain explicit.
- Per [ADR 0002](../../adrs/0002-passive-source-contract.md), passive discovery requires a separate explicit opt-in before any compute participation; passive consent never authorizes compute scheduling.
- Per [ADR 0003](../../adrs/0003-open-decisions.md) (`1A–6A`), there is **no automatic rollout**: promotion requires verified synthetic evidence and independent human owner sign-offs bound to the exact artifact digest.

## 8. Verification

```text
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=packages /tmp/uad-pytest-venv/bin/pytest -p no:cacheprovider -q docs/planning/e01/
PYTHONDONTWRITEBYTECODE=1 python3 -B scripts/validation/validate_artifacts.py
git diff --check cdadd841c6e7dd377f0c6dc068e96024a6ca0d61...HEAD
python3 -B /tmp/uad-preflight-audit.py . cdadd841c6e7dd377f0c6dc068e96024a6ca0d61
```
