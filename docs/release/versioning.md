# Versioning and Compatibility Decision

- **Issue:** [UAD-E20-WP08-T01 (#1475)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1475) · subtasks [#1499](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1499) (`ST01`), [#1500](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1500) (`ST02`)
- **Parent:** [UAD-E20-WP08 (#1458)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1458)
- **Owner:** `RELEASE_MANAGER`
- **Decision ID:** `e20-wp08-synthetic-versioning-001`
- **Receipt fixture:** [tests/fixtures/release/e20-wp08/receipt.json](../../tests/fixtures/release/e20-wp08/receipt.json)
- **Evaluator & contract tests:** [tests/contracts/e20_wp08_and_verify_versioning_and_compatibility_decision.py](../../tests/contracts/e20_wp08_and_verify_versioning_and_compatibility_decision.py) · [tests/contracts/test_e20_wp08_and_verify_versioning_and_compatibility_decision.py](../../tests/contracts/test_e20_wp08_and_verify_versioning_and_compatibility_decision.py)
- **Overall decision:** `synthetic_compatibility_verified_no_operational_approval` (`operational_approval_granted: false`, `implicit_deploy_allowed: false`)

## 1. Architectural boundaries and scope

- **Three independent collections:** PostgreSQL keeps `user_data`, `hardware_catalog`, and `software_catalog` separate. Unit-specific device records, observations, and installations remain confined to `user_data`. Source payload lineage is preserved unchanged, and unverified or unknown fields stay explicit (`unknown_fields`, `quality`).
- **Passive discovery only:** Passive inventory adapters require a separate opt-in before any computational workload execution (`passive_discovery_only: true`, `compute_opt_in_required: true`).
- **Disposable synthetic evidence only:** All checks in this decision use local synthetic fixtures (`local-lab-synthetic (1A)`). This decision records contract verification only and **does not grant operational approval**.

## 2. Independent version tracks

Release, API, collector, fixture, and schema versions evolve independently so a minor collector or fixture update never forces an unrelated API or schema major bump, and vice versa.

| Track | Current version | Version scheme | Supported versions & retirement windows (`[introduced_at, retired_at)`) | Public contract changes |
| --- | --- | --- | --- | --- |
| `release` | `0.1.0-alpha.0+synthetic` | SemVer + prerelease + build | `0.0.9-alpha.0+synthetic` (`sunset`, `2026-01-01T00:00:00+00:00` .. `2026-06-01T00:00:00+00:00`); `0.1.0-alpha.0+synthetic` (`active`, `2026-05-01T00:00:00+00:00` .. `null`) | `0.0.9-alpha.0+synthetic`: M0 baseline bundle; `0.1.0-alpha.0+synthetic`: adds API `1.1.0` additive tolerance and schema `1.2.0` envelope support without operational approval |
| `api` | `1.1.0` | Strict `MAJOR.MINOR.PATCH` | `0.9.0` (`sunset`, `2025-10-01T00:00:00+00:00` .. `2026-05-01T00:00:00+00:00`); `1.0.0` (`deprecated`, `2026-01-01T00:00:00+00:00` .. `2027-01-01T00:00:00+00:00`); `1.1.0` (`active`, `2026-04-01T00:00:00+00:00` .. `null`) | `0.9.0`: pre-v1 `name` -> `device_name` (requires migration to `1.0.0`); `1.0.0`: OpenAPI v1 baseline (`status in {active, stale}`); `1.1.0`: additive optional `device_label` (ignored by `1.0.0`) + enum extension `deleted` (breaking for `1.0.0` readers) |
| `collector` | `2.0.0` | Strict `MAJOR.MINOR.PATCH` | `1.5.0` (`deprecated`, `2026-01-01T00:00:00+00:00` .. `2026-10-01T00:00:00+00:00`); `1.3.0` (`active`, `2026-02-01T00:00:00+00:00` .. `null`); `2.0.0` (`active`, `2026-04-01T00:00:00+00:00` .. `null`) | `1.5.0`: `bastet-collector` v1.x emitting schema `1.0.0`/`1.1.0`; `1.3.0`: `generic-http-collector` supporting schema `1.0.0`..`1.2.0`; `2.0.0`: `bastet-collector` native schema `2.0.0` |
| `fixture` | `1.0.0` | Strict `MAJOR.MINOR.PATCH` | `0.9.0` (`sunset`, `2025-11-01T00:00:00+00:00` .. `2026-03-01T00:00:00+00:00`); `1.0.0` (`active`, `2026-01-01T00:00:00+00:00` .. `null`); `1.1.0` (`active`, `2026-05-01T00:00:00+00:00` .. `null`) | `0.9.0`: legacy unpinned fixture without UUID enforcement; `1.0.0`: SHA-256 pinned sanitized fixture; `1.1.0`: optional negative-control annotations |
| `schema` | `1.2.0` | Strict `MAJOR.MINOR.PATCH` | `1.0.0` (`deprecated`, `2026-01-01T00:00:00+00:00` .. `2026-09-01T00:00:00+00:00`); `1.1.0` (`active`, `2026-01-01T00:00:00+00:00` .. `null`); `1.2.0` (`active`, `2026-04-01T00:00:00+00:00` .. `null`); `2.0.0` (`active`, `2026-06-01T00:00:00+00:00` .. `null`) | `1.0.0`: `schemas/observations/v1.json`; `1.1.0`: optional `host_label`; `1.2.0`: optional `quality` object + `unknown_fields` preservation; `2.0.0`: breaking `tenant_id` requirement with no automatic v1->v2 converter |

## 3. Compatibility matrix & fail-closed rules

- **Exact & additive (`observed_pass`):**
  - Exact supported versions within their active/deprecated half-open window `[introduced_at, retired_at)` resolve to `exact_match`.
  - Same-major additive minor evolutions (e.g. API `1.1.0` additive `device_label` read by `1.0.0`; schema `1.1.0` -> `1.2.0` with declared defaults and `unknown_fields` preservation; fixture `1.1.0` -> `1.0.0`) resolve to `compatible_additive`.
- **Refused fail-closed (`expected_fail_blocked`):**
  - `refuse_breaking`: major schema bump without a declared converter (`1.0.0` -> `2.0.0` missing `tenant_id`), or API enum extension (`status=deleted`) sent to an older `1.0.0` client (`breaking_enum_extension`).
  - `refuse_unknown`: unknown or malformed versions (`unknown`, `?`, `""`, `9.9.9`, `1.2`, leading zeros) are quarantined/rejected without guessing.
  - `refuse_retired`: versions at or past `retired_at` (`status == sunset` or `at >= retired_at`, e.g. `api@0.9.0` retired `2026-05-01`).
  - `refuse_unsupported_pairing`: cross-track mismatches such as `collector@1.5.0` paired with `schema@2.0.0` (`unsupported_pairing:collector_to_schema`), or attempts to place unit records outside `user_data`.

## 4. Upgrade order and rollback policy

Every release executes upgrades in this fixed order to preserve mixed-version compatibility:

1. `schema` (`expand`): apply expand-only PostgreSQL migrations across `user_data`, `hardware_catalog`, and `software_catalog` keeping `N-1` and `N` readers active (reversible while dual-writing).
2. `api` (`rollout`): deploy version-negotiating API supporting `N-1` (`1.0.0`) and `N` (`1.1.0`) while failing closed on unknown/retired clients.
3. `collector` (`rollout`): roll forward passive collectors inside declared schema windows; quarantine unknown collector versions while keeping original schema buckets and provenance untouched.
4. `fixture` (`verify`): update synthetic fixtures and pin SHA-256 input digests before promotion.
5. `release` (`promote`): record the compatibility receipt after all positive controls are `observed_pass` and all negative controls are `expected_fail_blocked` (never grants implicit operational approval).
6. `schema` (`contract`): execute destructive contract cleanup only after retirement windows expire and `N-1` readers drain.

## 5. Evidence format and disposition states

Every control in `tests/fixtures/release/e20-wp08/receipt.json` distinguishes four explicit dispositions — `observed_pass` is never inferred from `not_run` or `not_supported`:

| Disposition | Meaning | Gate effect |
| --- | --- | --- |
| `observed_pass` | Executed offline against pinned inputs and verified compatible | Required for every positive control |
| `expected_fail_blocked` | Negative control executed and verified to refuse/block fail-closed | Required for every negative control; a negative control that fails to block invalidates the receipt |
| `not_run` | Check deferred or unexecuted in this offline synthetic suite | Must be documented in `non_covered_cases`; blocks operational approval |
| `not_supported` | Out-of-scope capability or environment for this release | Must be documented in `non_covered_cases`; blocks operational approval |

### Pinned input digests

| Input artifact | SHA-256 digest |
| --- | --- |
| `schemas/observations/v1.json` | `sha256:c7147eea501400f31445486aa0264b14b460fb93c7e19858c33b109c35a9c417` |
| `tests/fixtures/observations/dual-source.json` | `sha256:2c652692c4446eb7a79cf6760e07f4d3ab87e14adff575a43e92143ea48d4cf6` |
| `packages/uad_schema_versioning/schema_versioning.py` | `sha256:7c8025a8472cf073dd9a0f41d2dc7050e66cfa420f433c9defdde65160f1d3e8` |
| `packages/uad_collector_version_management/collector_version_management.py` | `sha256:280f9f5fbe5694904cbafafdddabbbb73a19124ab20fc4fe60a33ec719344f11` |
| `services/api/versions/compat/versions_compat.py` | `sha256:cee20daba911c390c4d7edd57c0209f25641929842158815874955fdda8d7e61` |

### Recorded synthetic control outcomes

| Control ID | Kind | Expected disposition | Observed disposition | Classification / Reason |
| --- | --- | --- | --- | --- |
| `pos-exact-baseline-match` | `positive` | `observed_pass` | `observed_pass` | `exact_match` across all 5 tracks |
| `pos-additive-api-and-schema` | `positive` | `observed_pass` | `observed_pass` | `compatible_additive` (API `1.1.0` additive field on `1.0.0`, schema `1.1.0` -> `1.2.0`) |
| `neg-breaking-api-enum-extension` | `negative_control` | `expected_fail_blocked` | `expected_fail_blocked` | `refuse_breaking` (`breaking_enum_extension`) |
| `neg-breaking-schema-major-without-converter` | `negative_control` | `expected_fail_blocked` | `expected_fail_blocked` | `refuse_breaking` (`incompatible_major_version`) |
| `neg-unknown-version-token` | `negative_control` | `expected_fail_blocked` | `expected_fail_blocked` | `refuse_unknown` (`unknown_version`) |
| `neg-unsupported-collector-schema-pairing` | `negative_control` | `expected_fail_blocked` | `expected_fail_blocked` | `refuse_unsupported_pairing` (`unsupported_pairing:collector_to_schema`) |
| `neg-retired-api-version` | `negative_control` | `expected_fail_blocked` | `expected_fail_blocked` | `refuse_retired` (`retired_version:api@0.9.0`) |
| `live-fleet-collector-rollout` | `out_of_scope` | `not_supported` | `not_supported` | Out of scope for synthetic 1A lab (`non_covered_cases`) |
| `live-pg-migration-dry-run` | `deferred` | `not_run` | `not_run` | Deferred to live PostgreSQL lane (`non_covered_cases`) |

## 6. Non-covered cases

- `live-fleet-collector-rollout`: Live fleet collector rollout across enrolled production endpoints (deferred per `1A`/`2A`).
- `live-pg-migration-dry-run`: Live PostgreSQL 16 expand/contract migration replay against a non-synthetic instance (`not_run` in offline contract suite).
- Compiled runtime binary distribution compatibility (`not_run` pending M2+ runtime decision in ADR 0003; `artifact_digests.checksum` is a zero placeholder).
- Real user or BYOD device cohorts and compute workload execution (excluded; passive discovery only).
