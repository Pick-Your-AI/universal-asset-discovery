# UAD-E18-WP01-T01 — Fixture Grades and Acceptance Gate Matrix Verification

This companion specification defines the executable contract and verification matrix for **UAD-E18-WP01-T01 (#1343)**, building directly on the pinned baseline in [`docs/quality/strategy.md`](strategy.md) without altering its SHA-256 digest.

All pre-release verification relies strictly on synthetic fixtures or separately approved isolated runner evidence. Live user inventories, production credentials, and physical unit serial numbers are prohibited.

## 1. Pinned Upstream Inputs

<!-- BEGIN pinned-inputs -->
| Artifact Path | Purpose | SHA-256 Digest |
| --- | --- | --- |
| [`docs/quality/strategy.md`](strategy.md) | Baseline fixture tiers, gate owners, negative controls, and approval policy | `sha256:f4c434c540277cff89c563a13b9742772bade2d5316f93cc34dc493ac78aa9d6` |
| [`docs/architecture/three-collections.md`](../architecture/three-collections.md) | Three independent PostgreSQL schemas and canonical observation envelope | `sha256:384c479961941709c692fffdb858b4394788a87c440ce097c9b04bdd3eebabd6` |
| [`project/source-matrix.yaml`](../../project/source-matrix.yaml) | Canonical list of eight discovery sources | `sha256:8406f0bae4f73cf2fe3facc32e636655381bcb9e5e8387cabf0f4898e2c3fd16` |
| [`project/platform-matrix.yaml`](../../project/platform-matrix.yaml) | Canonical list of twenty-two platform targets and statuses | `sha256:d5e86199e2d2234652c7e535f062c565ee944ead73a9c2b45bfb4e5e4061e4f8` |
| [`schemas/observations/v1.json`](../../schemas/observations/v1.json) | Observation envelope schema v1.0.0 held in `user_data` | `sha256:c7147eea501400f31445486aa0264b14b460fb93c7e19858c33b109c35a9c417` |
| [`tests/fixtures/observations/dual-source.json`](../../tests/fixtures/observations/dual-source.json) | Dual-source synthetic observation fixture | `sha256:2c652692c4446eb7a79cf6760e07f4d3ab87e14adff575a43e92143ea48d4cf6` |
<!-- END pinned-inputs -->

## 2. Synthetic Fixture Tiers and Evidence Grades

Every verification record binds a fixture tier (`F0`-`F3`), an evidence grade (`offline-synthetic`, `offline-replay`, `emulator`, `approved-native`), and the `actual_environment` where execution occurred (`offline`, `emulator`, `approved-native-host`).

<!-- BEGIN fixture-tiers -->
| Tier | Tier Name | Evidence Grade | Required Actual Environment | Isolated Execution Scope | Allowed Claims |
| --- | --- | --- | --- | --- | --- |
| `F0` | `F0-synthetic-offline` | `offline-synthetic` | `offline` | Offline Python/JSON schema and unit test runner | Schema validity, normalization, confidence math, refusal logic |
| `F1` | `F1-replay-golden` | `offline-replay` | `offline` | Versioned multi-source deterministic replay harness | Idempotency, provenance retention, conflict preservation, lineage anti-inflation |
| `F2` | `F2-emulator-sandbox` | `emulator` | `emulator` | Loopback sandbox (`dev/compose.yaml`, fake RPC servers) | Passive-only boundary enforcement, sandbox boot/seed/smoke/reset, schema isolation |
| `F3` | `F3-approved-native` | `approved-native` | `approved-native-host` | Separately approved isolated lab device or enrolled MDM test host | Exact OS release, architecture, collector version, and permission boundary claim |
<!-- END fixture-tiers -->

### Grade Integrity & Freshness Rules

1. **No Emulator-Labeled-Native Promotion**: `F0`, `F1`, and `F2` runs MUST NEVER emit `approved-native`. Any record claiming `evidence_grade: "approved-native"` when `actual_environment != "approved-native-host"` or `tier != "F3"` fails with `emulator_labeled_native` or `tier_grade_mismatch`.
2. **Evidence Freshness & Version Currency**: Passing evidence must have `0 <= evidence_age_days <= 30` (integer, non-boolean) and match the active `schema_version` (`1.0.0`) and non-superseded `collector_version`.
3. **Human-Independent Approval**: Advisory AI checks and `uad-preflight-audit.py` never approve or close a gate, never promote an evidence grade, and never flip `unsupported` to `pass`. Gate approval requires an independent human reviewer distinct from the author.

## 3. Acceptance Gate Matrix

Every source in [`project/source-matrix.yaml`](../../project/source-matrix.yaml), every platform row in [`project/platform-matrix.yaml`](../../project/platform-matrix.yaml), every safety invariant, and every `6A` independent review gate maps to an explicit owner role in `prompts/roles/*.md`, fixture tier, evidence grade, and failure disposition.

<!-- BEGIN gate-matrix -->
| Gate ID | Category | Target | Owner Role | Tier | Evidence Grade | Failure Disposition |
| --- | --- | --- | --- | --- | --- | --- |
| `SRC-BOINC` | `source` | `boinc` | `BOINC_ENGINEER` | `F1` | `offline-replay` | `block-merge` |
| `SRC-FOLDINGATHOME` | `source` | `foldingathome` | `FOLDING_AT_HOME_ENGINEER` | `F1` | `offline-replay` | `block-merge` |
| `SRC-FLEET` | `source` | `fleet` | `FLEET_ENGINEER` | `F2` | `emulator` | `quarantine-unverified` |
| `SRC-OSQUERY` | `source` | `osquery` | `OSQUERY_ENGINEER` | `F2` | `emulator` | `quarantine-unverified` |
| `SRC-CBANG` | `source` | `cbang` | `LICENSE_COMPLIANCE_ENGINEER` | `F0` | `offline-synthetic` | `block-release` |
| `SRC-ANDROID` | `source` | `android` | `ANDROID_ENGINEER` | `F3` | `approved-native` | `quarantine-unverified` |
| `SRC-APPLE-MDM` | `source` | `apple-mdm` | `APPLE_MDM_ENGINEER` | `F3` | `approved-native` | `quarantine-unverified` |
| `SRC-SNMP` | `source` | `snmp` | `PLATFORM_COMPATIBILITY_ENGINEER` | `F2` | `emulator` | `quarantine-unverified` |
| `PLAT-WINDOWS` | `platform` | `Windows x86-64 / ARM64` | `WINDOWS_ENGINEER` | `F3` | `approved-native` | `quarantine-unverified` |
| `PLAT-LINUX` | `platform` | `Linux x86-64 / ARM64 / Raspberry Pi` | `LINUX_ENGINEER` | `F2` | `emulator` | `block-release` |
| `PLAT-MACOS` | `platform` | `macOS Intel / Apple Silicon` | `MACOS_ENGINEER` | `F3` | `approved-native` | `quarantine-unverified` |
| `PLAT-MOBILE` | `platform` | `Android / iPhone / iPad / ChromeOS / Fire OS` | `PLATFORM_COMPATIBILITY_ENGINEER` | `F3` | `approved-native` | `quarantine-unverified` |
| `PLAT-BSD-NET-IOT-VIRT` | `platform` | `BSDs / Network / IoT / Embedded / VMs / Containers / Hypervisors / Cloud` | `PLATFORM_COMPATIBILITY_ENGINEER` | `F2` | `emulator` | `quarantine-unverified` |
| `INV-THREE-SCHEMAS` | `safety_invariant` | `three-independent-collections` | `DATA_ARCHITECT` | `F2` | `emulator` | `block-merge` |
| `INV-PASSIVE-DISCOVERY` | `safety_invariant` | `passive-only-discovery` | `INTEGRATION_TESTER` | `F1` | `offline-replay` | `block-merge` |
| `INV-PROVENANCE-LINEAGE` | `safety_invariant` | `source-provenance-and-confidence` | `DATA_INGESTION_ENGINEER` | `F1` | `offline-replay` | `block-merge` |
| `INV-TENANT-ISOLATION` | `safety_invariant` | `tenant-isolation-and-consent-deletion` | `PRIVACY_ENGINEER` | `F2` | `emulator` | `block-release` |
| `INV-UNPRIVILEGED-CI` | `safety_invariant` | `unprivileged-ci-and-secret-hygiene` | `DEVOPS_ENGINEER` | `F0` | `offline-synthetic` | `block-merge` |
| `6A-SEC` | `6A_independent_review` | `6A independent security and privacy gate` | `SECURITY_ENGINEER` | `F2` | `emulator` | `block-release` |
| `6A-ARCH` | `6A_independent_review` | `6A independent architecture and schema boundary gate` | `TECHNICAL_REVIEWER` | `F1` | `offline-replay` | `block-release` |
| `6A-SRE` | `6A_independent_review` | `6A independent backup restore and monitoring gate` | `SRE_ENGINEER` | `F2` | `emulator` | `block-release` |
| `6A-QA` | `6A_independent_review` | `6A independent QA evidence grade and negative-control gate` | `QA_ENGINEER` | `F1` | `offline-replay` | `block-release` |
<!-- END gate-matrix -->

## 4. Explicit Recording of Unsupported Inputs and Non-Covered States

Unsupported capabilities and non-covered matrix rows are recorded explicitly and **never** count as `pass`.

<!-- BEGIN unsupported-dispositions -->
| Platform / Input Status | Recorded Gate Status | Counts As Pass | Required Fields |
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
| `user_data` | Tenant/user identities, device UUIDs, unit observations, installations, consent, audit history | Cross-tenant leakage or implicit compute execution | Preserve `raw_value`, `observed_at`, `ingested_at`, `collector_version`, `schema_version`, and explicit `quality` unknowns |
| `hardware_catalog` | Manufacturers, product families, models, SKUs, revisions, normalized specs, catalog provenance | `device_id`, `tenant_id`, `serial_number`, `raw_value`, or individual unit observations | Unknown hardware revisions remain explicit `unknown` until evidenced |
| `software_catalog` | Publishers, products, editions, releases, versions, architectures, SPDX/license metadata | `device_id`, `tenant_id`, `installation_id`, `raw_value`, or individual unit installations | Passive discovery operates with `compute_opt_in_granted: false` and `operational_approval_granted: false` |
<!-- END architectural-boundaries -->
