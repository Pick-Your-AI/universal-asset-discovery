# Quality Strategy, Fixture Grades, and Acceptance Gate Matrix

This document defines synthetic fixture tiers, evidence grades, negative-control rules, the release acceptance gate matrix (including `6A` independent review gates), and the approval policy for the Universal Asset & Computational Discovery Platform. It is the contract enforced offline by `tests/unit/test_quality_policy_oracle.py`.

## 1. Synthetic Fixture Tiers and Evidence Grades

All pre-release verification relies exclusively on sanitized, synthetic fixtures or separately approved isolated test runners. Production credentials, live user inventories, and physical serial numbers are forbidden in fixtures and CI.

| Tier | Name | Evidence Grade | Execution Environment | Allowed Claims |
| --- | --- | --- | --- | --- |
| `F0` | `F0-synthetic-offline` | `offline-synthetic` | Offline Python/JSON schema & unit runner | Schema validity, normalization, confidence math, refusal logic |
| `F1` | `F1-replay-golden` | `offline-replay` | Versioned multi-source replay harness | Idempotency, provenance retention, conflict preservation, lineage anti-inflation |
| `F2` | `F2-emulator-sandbox` | `emulator` | Loopback sandbox (`dev/compose.yaml`, fake RPC servers) | Passive-only boundary enforcement, sandbox boot/seed/smoke/reset, schema isolation |
| `F3` | `F3-approved-native` | `approved-native` | Separately approved isolated lab device / enrolled MDM test host | Exact OS release, architecture, collector version, and permission boundary claim |

### Grade Integrity Rules

1. **Emulator vs. Native Distinction**: Evidence generated under `F2` (`emulator`) or `F0`/`F1` (`offline-*`) MUST NEVER be labeled `approved-native`. Any record claiming `approved-native` from an emulator or mock environment fails the gate immediately (`emulator_labeled_native`).
2. **Unsupported Is Never Pass**: When a platform, OS permission level, or enrollment mode does not support a capability, the disposition MUST be recorded as `unsupported` (or `os-permission-limited` / `requires-mdm` / `requires-enterprise-enrollment` per `project/platform-matrix.yaml`) and MUST NEVER be marked `pass`.
3. **Evidence Freshness**: Evidence timestamps older than `30` days relative to the gate evaluation timestamp (or collected against a superseded `schema_version` / `collector_version`) are `stale` and fail gate admission until re-verified.

## 2. Coverage and `not_run` Disposition Policy (Oracle Rules)

Every gate evaluation record specifies:

- `coverage`: `"complete"` | `"partial"` | `"not_run"`
- `owner`: non-empty role name matching `prompts/roles/*.md` (e.g., `QA_ENGINEER`, `DEVOPS_ENGINEER`, `SECURITY_ENGINEER`)
- `tier`: one of `F0`, `F1`, `F2`, `F3`
- `evidence_grade`: one of `offline-synthetic`, `offline-replay`, `emulator`, `approved-native`
- `actual_environment`: `"offline"`, `"emulator"`, or `"approved-native-host"`
- `status`: `"pass"` | `"fail"` | `"unsupported"` | `"not_run"`
- `failure_disposition`: `"block-merge"` | `"block-release"` | `"quarantine-unverified"` | `"fail-closed"`
- `evidence_age_days`: integer `>= 0` (must be `<= 30` when `status == "pass"`)

Rules enforced by the policy oracle:

1. A record with missing or empty `owner` is **invalid** (`missing_owner`); an owner without a `prompts/roles/*.md` role file is **invalid** (`unknown_owner_role`).
2. A record with `evidence_age_days > 30` (or negative/non-integer) is **stale** and **invalid** for passing a gate (`stale_or_invalid_evidence`).
3. A record claiming `evidence_grade == "approved-native"` while `actual_environment != "approved-native-host"` is **invalid** (`emulator_labeled_native`).
4. A record with `unsupported_capability == true` and `status == "pass"` is **invalid** — `unsupported` is never `pass` (`unsupported_marked_as_pass`).
5. A record with `coverage == "not_run"` or `status == "not_run"` MUST provide both a non-empty `reason` and a non-empty `next_action`; otherwise it is **invalid** (`not_run_missing_reason` / `not_run_missing_next_action`).
6. A mixed-coverage suite (`complete` + `partial` + valid `not_run` with `reason` and `next_action`) is **valid** as long as no unsupported capability is marked `pass` and no item is stale or ownerless.

## 3. Negative-Control Rules

Every release candidate MUST pass the following mandatory negative controls:

| Control ID | Negative Control Scenario | Expected Outcome | Failure Disposition |
| --- | --- | --- | --- |
| `NC-01` | Discovery adapter or API endpoint receives workload start / project attach / benchmark command | Command rejected (`403`/`PassiveModeViolationError`); workload spy count remains `0` | `block-merge` |
| `NC-02` | Cross-tenant read, write, or replay request with mismatched `tenant_id` | Request denied (`403`); zero rows leaked | `block-release` |
| `NC-03` | Admission of physical serial number, `device_id`, or `raw_value` into `hardware_catalog` or `software_catalog` | Rejected at catalog admission boundary | `block-merge` |
| `NC-04` | Correlated/copied duplicate observation submitted as second source | Confidence does NOT increase above single-source baseline | `block-merge` |
| `NC-05` | Permission-denied or unavailable capability field (`unknown`) | Remains explicitly `unknown` / `null`; NEVER coerced to `false` or `0` | `block-merge` |
| `NC-06` | Untrusted PR workflow attempts write permissions, secret access, or release publication | Rejected by workflow contract test | `block-merge` |
| `NC-07` | Gate policy record with missing owner, stale evidence, emulator-labeled-native, or `unsupported` marked `pass` | Policy oracle rejects record | `block-release` |

## 4. Acceptance Gate Matrix (Sources, Platforms, Safety Invariants, and `6A` Independent Review Gates)

Every source in `project/source-matrix.yaml`, every platform row in `project/platform-matrix.yaml`, every architectural/safety invariant, and every `6A` independent review gate maps to an explicit owner, fixture tier, evidence grade, and failure disposition.

### 4.1 Machine-Checkable Policy Matrix

```json
{
  "policy_version": "1.0.0",
  "max_evidence_age_days": 30,
  "gates": [
    {
      "id": "SRC-BOINC",
      "category": "source",
      "target": "boinc",
      "owner": "BOINC_ENGINEER",
      "tier": "F1",
      "evidence_grade": "offline-replay",
      "failure_disposition": "block-merge",
      "notes": "Passive GUI RPC reads only; zero workload starts or benchmarks."
    },
    {
      "id": "SRC-FOLDINGATHOME",
      "category": "source",
      "target": "foldingathome",
      "owner": "FOLDING_AT_HOME_ENGINEER",
      "tier": "F1",
      "evidence_grade": "offline-replay",
      "failure_disposition": "block-merge",
      "notes": "Passive Bastet read surface only; compute eligibility unknowns preserved."
    },
    {
      "id": "SRC-FLEET",
      "category": "source",
      "target": "fleet",
      "owner": "FLEET_ENGINEER",
      "tier": "F2",
      "evidence_grade": "emulator",
      "failure_disposition": "quarantine-unverified",
      "notes": "Requires verified edition, enrollment scope, and read-only token fixtures."
    },
    {
      "id": "SRC-OSQUERY",
      "category": "source",
      "target": "osquery",
      "owner": "OSQUERY_ENGINEER",
      "tier": "F2",
      "evidence_grade": "emulator",
      "failure_disposition": "quarantine-unverified",
      "notes": "Bounded, versioned queries per supported OS table."
    },
    {
      "id": "SRC-CBANG",
      "category": "source",
      "target": "cbang",
      "owner": "LICENSE_COMPLIANCE_ENGINEER",
      "tier": "F0",
      "evidence_grade": "offline-synthetic",
      "failure_disposition": "block-release",
      "notes": "License and build boundary review required before code reuse."
    },
    {
      "id": "SRC-ANDROID",
      "category": "source",
      "target": "android",
      "owner": "ANDROID_ENGINEER",
      "tier": "F3",
      "evidence_grade": "approved-native",
      "failure_disposition": "quarantine-unverified",
      "notes": "Scoped by package visibility, work profile, and enterprise enrollment."
    },
    {
      "id": "SRC-APPLE-MDM",
      "category": "source",
      "target": "apple-mdm",
      "owner": "APPLE_MDM_ENGINEER",
      "tier": "F3",
      "evidence_grade": "approved-native",
      "failure_disposition": "quarantine-unverified",
      "notes": "Enrollment and supervision-scoped MDM capabilities only; unsupported claims fail."
    },
    {
      "id": "SRC-SNMP",
      "category": "source",
      "target": "snmp",
      "owner": "PLATFORM_COMPATIBILITY_ENGINEER",
      "tier": "F2",
      "evidence_grade": "emulator",
      "failure_disposition": "quarantine-unverified",
      "notes": "Authorized read-only SNMP replay/emulator fixtures; no unapproved network scans."
    },
    {
      "id": "PLAT-WINDOWS",
      "category": "platform",
      "target": "Windows x86-64 / ARM64",
      "platforms": ["Windows x86-64", "Windows ARM64"],
      "owner": "WINDOWS_ENGINEER",
      "tier": "F3",
      "evidence_grade": "approved-native",
      "failure_disposition": "quarantine-unverified",
      "notes": "Separate native vs emulated architecture capability claims."
    },
    {
      "id": "PLAT-LINUX",
      "category": "platform",
      "target": "Linux x86-64 / ARM64 / Raspberry Pi",
      "platforms": ["Linux x86-64", "Linux ARM64", "Raspberry Pi"],
      "owner": "LINUX_ENGINEER",
      "tier": "F2",
      "evidence_grade": "emulator",
      "failure_disposition": "block-release",
      "notes": "Verify kernel, package managers, BOINC, Folding@home, Fleet/osquery separately."
    },
    {
      "id": "PLAT-MACOS",
      "category": "platform",
      "target": "macOS Intel / Apple Silicon",
      "platforms": ["macOS Intel", "macOS Apple Silicon"],
      "owner": "MACOS_ENGINEER",
      "tier": "F3",
      "evidence_grade": "approved-native",
      "failure_disposition": "quarantine-unverified",
      "notes": "Track native vs Rosetta translation and entitlement boundaries."
    },
    {
      "id": "PLAT-MOBILE",
      "category": "platform",
      "target": "Android / iPhone / iPad / ChromeOS / Fire OS",
      "platforms": ["Android", "iPhone", "iPad", "ChromeOS", "Amazon Fire OS"],
      "owner": "PLATFORM_COMPATIBILITY_ENGINEER",
      "tier": "F3",
      "evidence_grade": "approved-native",
      "failure_disposition": "quarantine-unverified",
      "notes": "Unrestricted desktop software parity claims are unsupported and never pass."
    },
    {
      "id": "PLAT-BSD-NET-IOT-VIRT",
      "category": "platform",
      "target": "BSDs / Network / IoT / Embedded / VMs / Containers / Hypervisors / Cloud",
      "platforms": ["FreeBSD", "OpenBSD", "NetBSD", "Network devices", "IoT devices", "Embedded devices", "Virtual machines", "Containers", "Hypervisors", "Cloud-hosted infrastructure"],
      "owner": "PLATFORM_COMPATIBILITY_ENGINEER",
      "tier": "F2",
      "evidence_grade": "emulator",
      "failure_disposition": "quarantine-unverified",
      "notes": "Guest vs host isolation; unsupported capabilities stay explicit."
    },
    {
      "id": "INV-THREE-SCHEMAS",
      "category": "safety_invariant",
      "target": "three-independent-collections",
      "owner": "DATA_ARCHITECT",
      "tier": "F2",
      "evidence_grade": "emulator",
      "failure_disposition": "block-merge",
      "notes": "user_data, hardware_catalog, software_catalog remain isolated; no serials or raw payloads in catalogs."
    },
    {
      "id": "INV-PASSIVE-DISCOVERY",
      "category": "safety_invariant",
      "target": "passive-only-discovery",
      "owner": "INTEGRATION_TESTER",
      "tier": "F1",
      "evidence_grade": "offline-replay",
      "failure_disposition": "block-merge",
      "notes": "Zero workload starts, attaches, or resource control writes without separate explicit opt-in."
    },
    {
      "id": "INV-PROVENANCE-LINEAGE",
      "category": "safety_invariant",
      "target": "source-provenance-and-confidence",
      "owner": "DATA_INGESTION_ENGINEER",
      "tier": "F1",
      "evidence_grade": "offline-replay",
      "failure_disposition": "block-merge",
      "notes": "Preserve raw values, timestamps, versions, conflicts, and anti-inflation lineage."
    },
    {
      "id": "INV-TENANT-ISOLATION",
      "category": "safety_invariant",
      "target": "tenant-isolation-and-consent-deletion",
      "owner": "PRIVACY_ENGINEER",
      "tier": "F2",
      "evidence_grade": "emulator",
      "failure_disposition": "block-release",
      "notes": "Cross-tenant access fails closed; consent revocation and deletion cover raw and derived stores."
    },
    {
      "id": "INV-UNPRIVILEGED-CI",
      "category": "safety_invariant",
      "target": "unprivileged-ci-and-secret-hygiene",
      "owner": "DEVOPS_ENGINEER",
      "tier": "F0",
      "evidence_grade": "offline-synthetic",
      "failure_disposition": "block-merge",
      "notes": "PR validation uses contents: read, zero secrets, pinned action SHAs, no release jobs."
    },
    {
      "id": "6A-SEC",
      "category": "6A_independent_review",
      "target": "6A independent security and privacy gate",
      "owner": "SECURITY_ENGINEER",
      "tier": "F2",
      "evidence_grade": "emulator",
      "failure_disposition": "block-release",
      "notes": "Independent security review of auth scopes, secret redaction, dependency audit, and tenant isolation."
    },
    {
      "id": "6A-ARCH",
      "category": "6A_independent_review",
      "target": "6A independent architecture and schema boundary gate",
      "owner": "TECHNICAL_REVIEWER",
      "tier": "F1",
      "evidence_grade": "offline-replay",
      "failure_disposition": "block-release",
      "notes": "Independent review confirming three-schema separation, provenance retention, and catalog boundaries."
    },
    {
      "id": "6A-SRE",
      "category": "6A_independent_review",
      "target": "6A independent backup restore and monitoring gate",
      "owner": "SRE_ENGINEER",
      "tier": "F2",
      "evidence_grade": "emulator",
      "failure_disposition": "block-release",
      "notes": "Independent restore rehearsal verifying RPO/RTO, schema grants, and deleted-record exclusion."
    },
    {
      "id": "6A-QA",
      "category": "6A_independent_review",
      "target": "6A independent QA evidence grade and negative-control gate",
      "owner": "QA_ENGINEER",
      "tier": "F1",
      "evidence_grade": "offline-replay",
      "failure_disposition": "block-release",
      "notes": "Independent audit verifying zero emulator-labeled-native claims, zero unsupported-as-pass, and negative controls."
    }
  ]
}
```

## 5. Human-Independent Approval vs. Advisory AI Checks

1. **Advisory AI checks.** LLM/agent-run reviews, AI triage, and the `uad-preflight-audit.py` advisory pre-flight audit are advisory evidence only. They may flag risks and produce machine-readable evidence, but they never satisfy, approve, or close a gate.
2. **Human-independent approval.** A gate's approval must come from a human reviewer who is not the author of the change — the organization's review rule requires approval from someone other than the author. The `6A` independent review gates additionally require their named human role owner.
3. **AI checks cannot move state.** An AI verdict cannot raise an evidence grade (`emulator` to `approved-native`), flip `unsupported` to `pass`, satisfy `not_run` reason/next-action requirements, or substitute for human review evidence. A record whose only support is an AI check remains unapproved.

## 6. Offline Enforcement

`tests/unit/test_quality_policy_oracle.py` (Python 3.12 standard-library pytest) machine-checks this document: every source, platform row, safety invariant and `6A` gate maps to a valid owner role, tier, evidence grade and failure disposition; ownerless, stale, emulator-labeled-native and unsupported-as-pass records are invalid; the negative-control matrix is complete and well-formed; and the human-vs-advisory-AI approval distinction is present. Run it on every PR with:

```sh
PYTHONDONTWRITEBYTECODE=1 pytest -p no:cacheprovider -q tests/unit/test_quality_policy_oracle.py
```
